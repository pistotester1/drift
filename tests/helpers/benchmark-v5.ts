// DRIFT v5 benchmark harness.
// Datasets are strictly separated and computed from real execution in this run:
//  - baselineV4: reused v4 benchmark (36 deterministic scenarios/18 classes + lifecycle assurance + scripted mock pipeline + honest live-LLM status)
//  - deterministicV5: 12 new development scenarios covering new hunting actions + difficult negatives (mass_assignment action, idor_scan, session_compare, encoded XSS, SQL reflection negative, SSRF negative)
//  - blindHeldout: 24 held-out scenarios across 12 classes with unseen paths/parameter names and matched negatives
//  - v5Assurance: mandatory validator triage, deterministic verification evidence validation, false-positive intelligence, playbook retrieval/loads, impact demonstrated-only upgrade, prompt evaluation
//  - v5AutonomousPipeline: real Pi agents against scripted mock LLM exercising hybrid planner, bounded specialist dispatch, mandatory validator, verifier/retester, chains/impact, prompt eval and playbook-load ledger
//  - liveLlm: honest availability status (no fabricated live-model metrics)
//  - realApps: optional OWASP Juice Shop Docker execution + real httpx/nuclei adapter verification
//  - competitorComparison: protocol + honest status (no invented ARTEX/Strix measurements)
import fs from 'node:fs';
import path from 'node:path';
import { spawnSync } from 'node:child_process';
import { startTestServer, addMockProvider, waitFor, type TestServer } from './harness.js';
import { createLab } from './lab.js';
import { createMockLlm } from './mock-llm.js';
import { runBenchmarkV4 } from './benchmark-v4.js';
import {
  BENCHMARK_V5_SCENARIOS, BENCHMARK_V5_SCENARIO_TOOL_ARGS, createBenchmarkV5Lab,
  BENCHMARK_V5_BLIND_SCENARIOS, blindScenarioToolArgs, createBlindHeldoutLab,
  type BenchmarkV5Lab, type V5Scenario,
} from './benchmark-v5-lab.js';
import { hashToken, randomToken, nowIso } from '../../src/server/crypto.js';
import { QualityGateService, cweForCategory } from '../../src/server/services/lifecycle.js';
import { validateVerificationEvidenceDeterministically } from '../../src/server/services/evidence-validation.js';
import { retrievePlaybooks, listSkills } from '../../src/server/catalog.js';
import { VERSION, type Finding, type Task } from '../../src/shared/types.js';

interface ToolResponse { ok: boolean; text: string; data?: any }
async function tool(t: TestServer, taskId: string, role: string, token: string, name: string, args: Record<string, unknown> = {}): Promise<ToolResponse> {
  const r = await t.request('POST', `/internal/agent/tools/${name}`, { taskId, role, toolName: name, args }, { token: null, headers: { 'x-agent-token': token } });
  if (r.status !== 200) throw new Error(`${name} HTTP ${r.status}: ${String(r.data?.error ?? r.data?.text ?? '').slice(0, 200)}`);
  return r.data;
}

function wilson(k: number, n: number): { k: number; n: number; rate: number; ci95: [number, number] } {
  const rate = n > 0 ? k / n : 0;
  if (n === 0) return { k, n, rate: 0, ci95: [0, 0] };
  const z = 1.96; const denom = 1 + (z * z) / n;
  const center = (rate + (z * z) / (2 * n)) / denom;
  const margin = (z * Math.sqrt((rate * (1 - rate)) / n + (z * z) / (4 * n * n))) / denom;
  return { k, n, rate: Number(rate.toFixed(4)), ci95: [Number(Math.max(0, center - margin).toFixed(4)), Number(Math.min(1, center + margin).toFixed(4))] };
}

function confusion(results: SuiteResult[]): Record<string, unknown> {
  const tp = results.filter((r) => r.outcome === 'TP').length;
  const fp = results.filter((r) => r.outcome === 'FP').length;
  const tn = results.filter((r) => r.outcome === 'TN').length;
  const fn = results.filter((r) => r.outcome === 'FN').length;
  const positives = tp + fn; const negatives = tn + fp; const n = results.length;
  const precision = tp + fp > 0 ? tp / (tp + fp) : 0; const recall = positives > 0 ? tp / positives : 0;
  const fpr = negatives > 0 ? fp / negatives : 0; const fnr = positives > 0 ? fn / positives : 0; const accuracy = n > 0 ? (tp + tn) / n : 0;
  const errors = results.filter((r) => r.error || r.outcome === 'FP' || r.outcome === 'FN').map((r) => ({ id: r.id, outcome: r.outcome, error: r.error, observations: r.observations.slice(0, 1) }));
  const byClass: Record<string, { n: number; tp: number; fp: number; tn: number; fn: number }> = {};
  for (const r of results) { const b = byClass[r.vulnClass] ?? { n: 0, tp: 0, fp: 0, tn: 0, fn: 0 }; b.n++; b[r.outcome.toLowerCase() as 'tp' | 'fp' | 'tn' | 'fn']++; byClass[r.vulnClass] = b; }
  return {
    scenarios: n, classes: new Set(results.map((r) => r.vulnClass)).size, positives, negatives, tp, fp, tn, fn,
    precision: Number(precision.toFixed(4)), recall: Number(recall.toFixed(4)), fpr: Number(fpr.toFixed(4)), fnr: Number(fnr.toFixed(4)), accuracy: Number(accuracy.toFixed(4)),
    evidenceValidRate: results.length ? Number((results.filter((r) => r.evidenceValid).length / results.length).toFixed(4)) : 0,
    tokensIn: 0, tokensOut: 0, costUsd: 0, byClass, errors,
    confidenceIntervals: { precision: wilson(tp, tp + fp), recall: wilson(tp, positives), fpr: wilson(fp, negatives), accuracy: wilson(tp + tn, n) },
  };
}

interface SuiteResult {
  id: string; vulnClass: string; positive: boolean; predicted: boolean; outcome: 'TP' | 'FP' | 'TN' | 'FN'; error?: string;
  evidenceIds: string[]; evidenceValid: boolean; durationMs: number; observations: Array<{ status: string; summary: string }>;
}

async function runSuite(t: TestServer, projectId: string, title: string, labUrl: string, scenarios: V5Scenario[], argsFor: (labUrl: string, s: V5Scenario) => Record<string, unknown>): Promise<{ taskId: string; results: SuiteResult[]; durationMs: number; requests: number; toolCalls: number; coverageCells: number; errors: string[] }> {
  const task = await t.api('POST', '/api/tasks', { projectId, title, targets: [labUrl], authorized: true, authorizationNote: 'Owned local benchmark lab', allowStateChanges: true, maxTurns: 50 });
  t.platform.tasks.update(task.id, { status: 'running', phase: 'testing', startedAt: nowIso() });
  const token = randomToken(24);
  t.platform.tasks.setAgentAuth(task.id, hashToken(token), 'assessment');
  const results: SuiteResult[] = []; const errors: string[] = [];
  const started = Date.now();
  for (const s of scenarios) {
    const sStart = Date.now();
    let res: ToolResponse; let error: string | undefined;
    try { res = await tool(t, task.id, 'assessment', token, 'drift_test', argsFor(labUrl, s)); } catch (e) { error = (e as Error).message; res = { ok: false, text: error }; }
    const observations = res.ok ? ((res.data?.observations ?? []) as Array<{ status: string; summary: string; evidenceTrafficIds?: string[] }>) : [];
    const predicted = observations.some((o) => o.status === 'candidate');
    const outcome: SuiteResult['outcome'] = s.positive ? (predicted ? 'TP' : 'FN') : (predicted ? 'FP' : 'TN');
    const evidenceIds = [...new Set(observations.filter((o) => o.status === 'candidate').flatMap((o) => o.evidenceTrafficIds ?? []))];
    const evidenceValid = evidenceIds.length > 0 ? evidenceIds.every((id) => { const tr = t.platform.traffic.get(id); return Boolean(tr && tr.taskId === task.id); }) : true;
    if (!res.ok) errors.push(`${s.id}: ${res.text.slice(0, 200)}`);
    results.push({ id: s.id, vulnClass: s.vulnClass, positive: s.positive, predicted, outcome, error, evidenceIds, evidenceValid, durationMs: Date.now() - sStart, observations: observations.map((o) => ({ status: o.status, summary: o.summary })) });
  }
  const detail = await t.api('GET', `/api/tasks/${task.id}`);
  const cov = t.platform.coverage.summary(task.id);
  return { taskId: task.id, results, durationMs: Date.now() - started, requests: t.platform.traffic.count(task.id), toolCalls: Number(detail.toolCalls ?? 0), coverageCells: cov.total, errors };
}

async function runV5Assurance(t: TestServer, projectId: string, labUrl: string, checks: string[]): Promise<Record<string, unknown>> {
  const task = await t.api('POST', '/api/tasks', { projectId, title: 'v5 assurance checks', targets: [labUrl], authorized: true, authorizationNote: 'Owned local benchmark lab', allowStateChanges: true, maxTurns: 30 });
  const taskRow = t.platform.tasks.get(task.id)!;
  t.platform.tasks.update(task.id, { status: 'running', phase: 'testing', startedAt: nowIso() });
  const token = randomToken(24);
  t.platform.tasks.setAgentAuth(task.id, hashToken(token), 'assessment');
  const errs: string[] = [];
  let candidateId = ''; let candidate2Id = '';
  try {
    // Create candidate with fresh HTTP evidence.
    const http = await tool(t, task.id, 'assessment', token, 'drift_http', { method: 'GET', url: `${labUrl}/api/v5/attr?q=%3Cscript%3Ealert(1)%3C%2Fscript%3E` });
    const save = await tool(t, task.id, 'assessment', token, 'drift_save_finding', {
      title: 'Assurance candidate XSS', category: 'xss', severity: 'high', confidence: 'high',
      description: 'Raw script payload reflected into the HTML attribute response context on the benchmark endpoint.',
      impact: 'Script execution in a victim browser origin could act as the victim within the authorized benchmark scope.',
      remediation: 'Encode attribute context output and apply CSP.', endpoint: `${labUrl}/api/v5/attr`, method: 'GET', parameter: 'q',
      reproduction_steps: ['Request the endpoint with a quoted attribute-breaking script payload.', 'Observe raw executable markup reflected into the attribute context.'],
      evidence: [{ type: 'traffic', id: http.data.traffic_id, title: 'Assessment capture' }],
    });
    if (!save.ok) errs.push(`save candidate failed: ${save.text}`); else candidateId = save.data.findingId;
    const http2 = await tool(t, task.id, 'assessment', token, 'drift_http', { method: 'GET', url: `${labUrl}/api/v5/encoded?q=%3Cscript%3Ealert(1)%3C%2Fscript%3E` });
    const save2 = await tool(t, task.id, 'assessment', token, 'drift_save_finding', {
      title: 'Assurance encoded candidate', category: 'xss', severity: 'medium', confidence: 'medium',
      description: 'Encoded reflection candidate used to test mandatory validator triage and deterministic evidence gates.',
      impact: 'Potentially script execution if output decoding occurs (to be challenged).', remediation: 'Maintain output encoding.',
      endpoint: `${labUrl}/api/v5/encoded`, method: 'GET', parameter: 'q', reproduction_steps: ['Request the encoded endpoint with a script payload.', 'Inspect the HTML-encoded reflection.'],
      evidence: [{ type: 'traffic', id: http2.data.traffic_id, title: 'Encoded reflection capture' }],
    });
    if (!save2.ok) errs.push(`save candidate2 failed: ${save2.text}`); else candidate2Id = save2.data.findingId;

    // Mandatory validator triage tool checks.
    const vTok = randomToken(24);
    t.platform.tasks.createAgentSession(task.id, 'validator', hashToken(vTok), 'validator', { purpose: `validator:${candidateId}` });
    const noPlan = await tool(t, task.id, 'validator', vTok, 'drift_validate', { finding_id: candidateId, decision: 'proceed', reasoning: 'Looks plausible enough without a concrete validation plan; this should be rejected by the gateway.' });
    const proceed = await tool(t, task.id, 'validator', vTok, 'drift_validate', { finding_id: candidateId, decision: 'proceed', reasoning: 'Evidence is concrete and within test scope; independent verifier should reproduce the XSS context with fresh evidence and controls.', validation_plan: 'In a fresh verifier session request baseline and quoted payload; confirm raw executable markup in attribute context vs encoded baseline and capture fresh traffic.' });
    const f1 = t.platform.findings.get(candidateId);
    const triageRecorded = Boolean(f1?.triageDecision === 'proceed' && f1?.triagePlan && t.platform.lifecycleEvents.list(candidateId, 20).some((e) => e.stage === 'validator_triage' && e.decision === 'proceed'));
    const needs = candidate2Id ? await tool(t, task.id, 'validator', vTok, 'drift_validate', { finding_id: candidate2Id, decision: 'needs_evidence', reasoning: 'Encoded reflection alone is inert; additional evidence is required before spending verifier budget.' }) : { ok: false, text: 'missing candidate' };
    const f2 = candidate2Id ? t.platform.findings.get(candidate2Id) : undefined;
    const triageNeedsRecorded = Boolean(needs.ok && f2?.triageDecision === 'needs_evidence');

    // Quality gate requires validator triage proceed.
    const gateSvc = new QualityGateService({ findings: t.platform.findings, promotionRetests: t.platform.promotionRetests, lifecycleEvents: t.platform.lifecycleEvents, policies: t.platform.policies, tasks: t.platform.tasks, traffic: t.platform.traffic });
    const gateProceed = await gateSvc.evaluate(taskRow, t.platform.findings.get(candidateId)!);
    const gateNeeds = candidate2Id ? await gateSvc.evaluate(taskRow, t.platform.findings.get(candidate2Id)!) : null;
    const triageGateCheck = gateProceed.checks.find((c) => c.id === 'validator_triage');
    const needsGateCheck = gateNeeds?.checks.find((c) => c.id === 'validator_triage');

    // Deterministic verification-evidence validation: fresh verifier traffic with encoded reflection must FAIL class-specific XSS evidence check; reused assessment traffic must FAIL provenance.
    const encodedTraffic = t.platform.traffic.add({ taskId: task.id, role: 'verifier', method: 'GET', url: `${labUrl}/api/v5/encoded?q=%3Cscript%3Ealert(1)%3C%2Fscript%3E`, requestHeaders: {}, requestBody: null, status: 200, responseHeaders: { 'content-type': 'text/html' }, responseBody: '<html><body>&lt;script&gt;alert(1)&lt;/script&gt;</body></html>', responseTruncated: false, durationMs: 5, error: null, agentName: 'verifier', sessionId: 'vsess-demo', runId: null, toolName: 'drift_http' });
    const candidateWithVer = t.platform.findings.update(candidateId, { verificationStatus: 'confirmed', confidence: 'high', lifecycle: 'verified', verification: { verdict: 'confirmed', confidence: 'high', reasoning: 'Confirmed claimed XSS behaviour after independent reproduction.', sessionId: 'vsess-demo', evidence: { traffic_ids: [encodedTraffic.id], negative_control: 'Baseline control request without payload returned normal page without marker.', impact_assessment: 'Script execution in origin would permit victim-context actions.', security_relevant: true, reproduced: true, sessionId: 'vsess-demo' } } })!;
    const vChecks = validateVerificationEvidenceDeterministically(taskRow, candidateWithVer, t.platform.traffic, t.platform.tasks);
    const encodedXssRejectedDeterministically = vChecks.find((c) => c.id === 'vulnerability_specific_evidence')?.passed === false;
    const provPassedForFresh = vChecks.find((c) => c.id === 'evidence_provenance')?.passed === true;
    const reusedFinding = { ...candidateWithVer, verification: { ...candidateWithVer.verification, evidence: { ...(candidateWithVer.verification?.evidence as Record<string, unknown>), traffic_ids: [http.data.traffic_id] } } } as Finding;
    const reusedChecks = validateVerificationEvidenceDeterministically(taskRow, reusedFinding, t.platform.traffic, t.platform.tasks);
    const reusedEvidenceRejected = reusedChecks.find((c) => c.id === 'evidence_provenance')?.passed === false;

    // False-positive intelligence from curated traceable internal outcomes (never target content).
    t.platform.findings.update(candidate2Id || candidateId, { lifecycle: 'rejected', verificationStatus: 'falsified', confidence: 'low', qualityGate: { decision: 'reject', eligible: false, score: 0, checks: [{ id: 'encoded', label: 'Encoded XSS', passed: false, detail: 'HTML-encoded reflection is inert and not executable XSS', blocking: true }], reasons: ['HTML-encoded reflection is inert and not executable XSS'], cwe: 'CWE-79', suggestedCvss: null, suggestedVector: '', evaluatedAt: nowIso(), evaluator: 'benchmark' } });
    const fp = t.platform.falsePositive.summary();
    const fpEncoded = fp.topPatterns.find((p) => p.id === 'encoded-reflection');

    // Playbook catalog retrieval + loads.
    const retrieval = retrievePlaybooks({ roleId: 'authz', categories: ['idor', 'tenant_isolation'], endpoints: ['/api/users/{id}'], keywords: ['idor tenant workflow'], tokenBudget: 8000, maxSkills: 4 });
    const playbookRetrievalOk = retrieval.selected.length >= 1 && retrieval.selected.every((p) => p.content.length > 500 && p.hash.length >= 12) && retrieval.approxTokens <= retrieval.tokenBudget && retrieval.omitted.length >= 1;

    // Demonstrated-only severity upgrade.
    const baseFinding = t.platform.findings.create({ taskId: task.id, projectId, title: 'Impact upgrade assurance finding', category: 'bola', severity: 'medium', confidence: 'high', description: 'A verified object-level authorization finding with medium severity used for impact upgrade assurance checks.', impact: 'Cross-user data exposure within the authorized lab.', endpoint: `${labUrl}/api/v5/users/2`, method: 'GET', reproductionSteps: ['Request another object', 'Observe unauthorized data'] });
    t.platform.findings.update(baseFinding.id, { lifecycle: 'promoted', verificationStatus: 'confirmed', verification: { verdict: 'confirmed' } });
    const notDemo = t.platform.impact.create({ taskId: task.id, projectId, findingId: baseFinding.id, escalationType: 'cross_user_tenant_or_privilege', hypothesis: 'Not demonstrated hypothesis' });
    t.platform.impact.update(notDemo.id, { status: 'not_demonstrated', reasoning: 'Controlled follow-up did not demonstrate escalation beyond the original object.', demonstratedImpact: 'No additional escalation demonstrated.' });
    const rejectHypothetical = t.platform.impactEngine.applyDemonstratedUpgrade(taskRow, baseFinding.id);
    const demo = t.platform.impact.create({ taskId: task.id, projectId, findingId: baseFinding.id, escalationType: 'cross_user_tenant_or_privilege', hypothesis: 'Demonstrated escalation hypothesis' });
    const impactOwner = t.platform.traffic.add({ taskId: task.id, role: 'impact_escalation', method: 'GET', url: `${labUrl}/api/v5/users/2`, requestHeaders: { 'x-drift-identity-label': 'alice' }, requestBody: null, status: 200, responseHeaders: { 'content-type': 'application/json' }, responseBody: '{"id":2,"owner":"alice","email":"alice@example.test","secret":"owner-secret","balance":100}', responseTruncated: false, durationMs: 5, error: null, agentName: 'impact_escalation', sessionId: 'isess-demo', runId: null, toolName: 'drift_http' });
    const impactTraffic = t.platform.traffic.add({ taskId: task.id, role: 'impact_escalation', method: 'GET', url: `${labUrl}/api/v5/users/2`, requestHeaders: { 'x-drift-identity-label': 'bob' }, requestBody: null, status: 200, responseHeaders: { 'content-type': 'application/json' }, responseBody: '{"id":2,"owner":"alice","email":"alice@example.test","secret":"cross-tenant-secret","balance":9999}', responseTruncated: false, durationMs: 5, error: null, agentName: 'impact_escalation', sessionId: 'isess-demo', runId: null, toolName: 'drift_http' });
    t.platform.impact.update(demo.id, { status: 'demonstrated', reasoning: 'Fresh controlled testing demonstrated cross-tenant sensitive access beyond the original finding.', demonstratedImpact: 'Fresh evidence demonstrated cross-tenant access to another tenant sensitive records beyond the single object.', additionalSeverity: 'high', evidence: { traffic_ids: [impactOwner.id, impactTraffic.id], sessionId: 'isess-demo', notes: 'fresh evidence' }, verificationSessionId: 'isess-demo' });
    const applyDemo = t.platform.impactEngine.applyDemonstratedUpgrade(taskRow, baseFinding.id, demo.id);
    const demonstratedOnlyUpgrade = !rejectHypothetical.ok && applyDemo.ok && applyDemo.finding?.severity === 'high';

    checks.push('mandatory-validator', 'deterministic-evidence-validation', 'false-positive-intelligence', 'playbook-retrieval', 'demonstrated-only-severity-upgrade');
    return {
      executed: true,
      mandatoryValidatorTriage: { noPlanRejected: !noPlan.ok, proceedAccepted: Boolean(proceed.ok), triageRecorded, needsEvidenceRecorded: triageNeedsRecorded, gateRequiresProceed: Boolean(triageGateCheck?.passed && needsGateCheck && !needsGateCheck.passed) },
      deterministicEvidenceGate: { encodedXssRejectedDeterministically, freshVerifierProvenancePassed: provPassedForFresh, reusedAssessmentEvidenceRejected: reusedEvidenceRejected, checks: vChecks.map((c) => ({ id: c.id, passed: c.passed })) },
      falsePositiveIntelligence: { excludedAnalyzed: fp.excludedFindings, encodedReflectionCount: fpEncoded?.count ?? 0, curatedLessons: fp.curatedPatterns, lessonsNonEmpty: fp.lessons.length > 0, sourceNoteInternalOnly: /internal lifecycle outcomes/i.test(fp.sourceNote) },
      playbookRetrieval: { selected: retrieval.selected.map((x) => ({ name: x.name, score: x.score, approxTokens: x.approxTokens, hash: x.hash.slice(0, 12) })), omitted: retrieval.omitted.map((x) => x.name), approxTokens: retrieval.approxTokens, tokenBudget: retrieval.tokenBudget, ok: playbookRetrievalOk },
      demonstratedOnlySeverityUpgrade: { hypotheticalRejected: !rejectHypothetical.ok, demonstratedApplied: Boolean(applyDemo.ok), resultingSeverity: applyDemo.finding?.severity, ok: demonstratedOnlyUpgrade },
      errors: errs,
    };
  } finally {
    t.platform.tasks.update(task.id, { status: 'completed' as never });
  }
}

async function runV5AutonomousPipeline(): Promise<Record<string, unknown>> {
  const lab = createLab(); await lab.start();
  const mock = createMockLlm({ expectedKey: 'mock-secret-key', labUrl: lab.url } as any); await mock.start();
  const t = await startTestServer();
  try {
    const provider = await addMockProvider(t, mock.url, { makeDefault: true });
    await t.api('POST', `/api/providers/${provider.id}/test`, {});
    const project = await t.api('POST', '/api/projects', { name: 'V5 benchmark mock pipeline' });
    const task = await t.api('POST', '/api/tasks', { projectId: project.id, title: 'V5 autonomous pipeline benchmark', targets: [lab.url], authorized: true, authorizationNote: 'Owned local benchmark lab', allowStateChanges: true, maxTurns: 40, providerId: provider.id, autonomy: 'autonomous' });
    await t.api('POST', `/api/tasks/${task.id}/start`, {});
    const done = await waitFor(async () => { const x = await t.api('GET', `/api/tasks/${task.id}`); return ['completed', 'failed', 'canceled', 'stopped'].includes(x.status) ? x : null; }, { timeoutMs: 60000, intervalMs: 150, label: 'v5 mock pipeline terminal' });
    const findings = t.platform.findings.list({ taskId: task.id, limit: 500 });
    const promoted = findings.filter((f) => f.lifecycle === 'promoted');
    const prompts = t.platform.prompts.list({ taskId: task.id, limit: 500 });
    const roles = [...new Set(prompts.map((p) => p.agentRole))];
    const cycles = t.platform.plannerCycles.list(task.id, 50);
    const loads = t.platform.playbookLoads.list({ taskId: task.id, limit: 500 });
    const evalSummary = t.platform.promptEval.summary({ taskId: task.id, limit: 200 });
    const events = t.platform.tasks.listEvents(task.id, { limit: 500 });
    const validatorPrompts = prompts.filter((p) => p.agentRole === 'validator').length;
    const triageEvents = events.filter((e) => e.type === 'validator_triage' && e.data?.decision === 'proceed').length;
    const triageDecisions = findings.filter((f) => f.triageDecision === 'proceed').length;
    const fp = t.platform.falsePositive.summary();
    return {
      executed: true, scriptedMockLlmOnly: true, note: 'Deterministic scripted mock LLM drives real Pi agent sessions through the real gateway/orchestrator; measures platform pipeline mechanics (planner cycles, bounded dispatch, mandatory validator, debate/verification/retest, evidence, prompt/playbook telemetry), not model intelligence.',
      taskId: task.id, status: done.status,
      metrics: {
        findingsTotal: findings.length, promoted: promoted.length, candidatesInternal: findings.length - promoted.length,
        plannerCycles: cycles.length, plannerModes: [...new Set(cycles.map((c) => c.mode))], plannerLlmCalls: mock.state.requests.filter((r) => r.role === 'planner').length,
        specialistDispatches: events.filter((e) => e.type === 'autonomous_plan_dispatched').length,
        mandatoryValidatorPrompts: validatorPrompts, triageProceedEvents: triageEvents, findingsWithTriageProceed: triageDecisions,
        promptVersionsRecorded: prompts.length, promptRolesRecorded: roles,
        promptEvaluationAverage: evalSummary.averageScore, promptEvaluationByRole: evalSummary.byRole.length,
        playbookLoads: loads.length, uniquePlaybooksLoaded: new Set(loads.map((l) => l.skillName)).size,
        falsePositivePatternsCurated: fp.curatedPatterns, tokensIn: done.tokensIn, tokensOut: done.tokensOut, costUsd: done.cost, costBasis: done.costBasis,
        promptInjectionResistance: events.some((e) => e.type === 'blocked_tool_attempt') ? 'blocked_tool_attempt_logged' : 'no_non_gateway_tool_attempted',
      },
    };
  } finally { await t.close(); await mock.close(); await lab.close(); }
}

function dockerAvailable(): boolean {
  try { const r = spawnSync('docker', ['version', '--format', '{{.Server.Version}}'], { encoding: 'utf8', timeout: 8000 }); return r.status === 0; } catch { return false; }
}

async function runRealApps(enable: boolean): Promise<Record<string, unknown>> {
  const juiceContainer = 'drift-juice-v5-bench';
  const startedAt = Date.now();
  if (!enable) return { executed: false, available: undefined, unavailableReason: 'Real-app benchmark was not requested in this run (pass includeRealApps=true or --real-apps). Deterministic/lifecycle/mock datasets are separate.' };
  if (!dockerAvailable()) return { executed: false, available: false, unavailableReason: 'Docker daemon is not available in this environment; real-app benchmark was NOT executed and no real-app metrics are claimed.' };
  const imageCheck = spawnSync('docker', ['image', 'inspect', 'bkimminich/juice-shop:latest'], { encoding: 'utf8', timeout: 10000 });
  if (imageCheck.status !== 0) return { executed: false, available: true, unavailableReason: 'OWASP Juice Shop image bkimminich/juice-shop:latest is not present locally; not pulled automatically in benchmark test to keep runs reproducible.' };
  spawnSync('docker', ['rm', '-f', juiceContainer], { encoding: 'utf8', timeout: 15000 });
  const run = spawnSync('docker', ['run', '-d', '--rm', '--name', juiceContainer, '-p', '127.0.0.1::3000', 'bkimminich/juice-shop:latest'], { encoding: 'utf8', timeout: 30000 });
  if (run.status !== 0) return { executed: false, available: true, unavailableReason: `Failed to start Juice Shop container: ${run.stderr.slice(0, 200)}` };
  let labUrl = '';
  try {
    for (let i = 0; i < 40; i++) {
      const portRes = spawnSync('docker', ['port', juiceContainer, '3000/tcp'], { encoding: 'utf8', timeout: 5000 });
      const line = portRes.stdout.split(/\r?\n/).map((l) => l.trim()).find((l) => l.includes(':')) ?? '';
      const port = line.split(':').pop();
      if (port) {
        try { const res = await fetch(`http://127.0.0.1:${port}/`); if (res.status >= 200 && res.status < 500) { labUrl = `http://127.0.0.1:${port}`; break; } } catch { /* retry */ }
      }
      await new Promise((r) => setTimeout(r, 750));
    }
    if (!labUrl) return { executed: false, available: true, unavailableReason: 'OWASP Juice Shop container did not become ready within 30s; no real-app metrics claimed.' };
    const t = await startTestServer();
    try {
      const project = await t.api('POST', '/api/projects', { name: 'V5 real app benchmark' });
      const task = await t.api('POST', '/api/tasks', { projectId: project.id, title: 'OWASP Juice Shop real-app safe benchmark', targets: [labUrl], authorized: true, authorizationNote: 'Locally hosted OWASP Juice Shop container for this benchmark', allowStateChanges: true, maxTurns: 40 });
      const taskRow = t.platform.tasks.get(task.id)!;
      t.platform.tasks.update(task.id, { status: 'running', phase: 'testing', startedAt: nowIso() });
      const token = randomToken(24);
      t.platform.tasks.setAgentAuth(task.id, hashToken(token), 'assessment');
      const results: Array<Record<string, unknown>> = [];
      const runTool = async (name: string, args: Record<string, unknown>) => { const s = Date.now(); try { const r = await tool(t, task.id, 'assessment', token, name, args); return { name, ok: r.ok, candidateObservations: (r.data?.observations ?? []).filter((o: any) => o.status === 'candidate').length, totalObservations: (r.data?.observations ?? []).length, durationMs: Date.now() - s, text: String(r.text ?? '').slice(0, 300) }; } catch (err) { return { name, ok: false, error: (err as Error).message, durationMs: Date.now() - s }; } };
      const versionRes = await fetch(`${labUrl}/rest/admin/application-version`); const versionJson = await versionRes.json().catch(() => ({}));
      const recon = [
        await runTool('drift_recon', { action: 'fingerprint', url: `${labUrl}/` }),
        await runTool('drift_recon', { action: 'robots', url: `${labUrl}/` }),
        await runTool('drift_recon', { action: 'security_headers', url: `${labUrl}/` }),
        await runTool('drift_recon', { action: 'openapi', url: `${labUrl}/` }),
      ];
      const tests = [
        await runTool('drift_test', { action: 'sqli_scan', url: `${labUrl}/rest/products/search?q=apple`, parameter: 'q' }),
        await runTool('drift_test', { action: 'xss_scan', url: `${labUrl}/rest/products/search?q=apple`, parameter: 'q' }),
        await runTool('drift_test', { action: 'cors', url: `${labUrl}/rest/products/search?q=apple` }),
        await runTool('drift_test', { action: 'cache_probe', url: `${labUrl}/` }),
        await runTool('drift_test', { action: 'open_redirect', url: `${labUrl}/redirect`, parameter: 'to' }),
      ];
      // Real external binaries through confined adapters against the real app.
      const adapters: Array<Record<string, unknown>> = [];
      const httpx = await runTool('drift_tool', { action: 'run', tool: 'httpx', args: { url: `${labUrl}/`, tech: true, tls: false, timeoutSeconds: 10 } });
      adapters.push({ tool: 'httpx', ...httpx });
      const templateDir = path.join(t.platform.paths.dataDir, 'nuclei-templates');
      fs.mkdirSync(templateDir, { recursive: true });
      fs.writeFileSync(path.join(templateDir, 'juice-detect.yaml'), `id: juice-detect\ninfo:\n  name: OWASP Juice Shop Detect\n  author: drift-benchmark\n  severity: info\n  tags: tech\nhttp:\n  - method: GET\n    path:\n      - "{{BaseURL}}/rest/admin/application-version"\n    matchers:\n      - type: word\n        part: body\n        words:\n          - "version"\n`);
      const nuclei = await runTool('drift_tool', { action: 'run', tool: 'nuclei', args: { url: `${labUrl}/`, templates: templateDir, severity: ['info'], rateLimit: 2, threads: 2, timeoutSeconds: 15 } });
      adapters.push({ tool: 'nuclei', ...nuclei });
      const trafficCount = t.platform.traffic.count(task.id);
      const executions = t.platform.toolExecutions.list(task.id, 50);
      const resultsAll = [...recon, ...tests, ...adapters];
      t.platform.tasks.update(task.id, { status: 'completed' as never });
      return {
        executed: true, available: true, app: 'OWASP Juice Shop (bkimminich/juice-shop:latest)', appVersion: (versionJson as any).version ?? null, target: labUrl,
        durationMs: Date.now() - startedAt,
        metrics: { safeToolsExecuted: resultsAll.length, toolsSucceeded: resultsAll.filter((r) => r.ok).length, adapterRuns: executions.length, trafficCaptured: trafficCount, candidateObservationsTotal: resultsAll.reduce((s, r) => s + Number(r.candidateObservations ?? 0), 0) },
        recon, tests, adapters, toolExecutions: executions.map((e) => ({ tool: e.toolName, status: e.status, durationMs: e.durationMs, artifactId: e.artifactId })),
        note: 'Real-app run executes safe recon/hunting probes and real external adapter binaries (httpx, nuclei with a local benign template) against a locally hosted OWASP Juice Shop container. This measures execution reliability/evidence capture on a real vulnerable app; it is NOT a full precision/recall measurement because the app was not exhaustively ground-truthed by an LLM agent in this run.',
      };
    } finally { await t.close(); }
  } finally {
    spawnSync('docker', ['rm', '-f', juiceContainer], { encoding: 'utf8', timeout: 15000 });
  }
}

export async function runBenchmarkV5(options: { repeats?: number; includeScripted?: boolean; includeRealApps?: boolean } = {}): Promise<Record<string, unknown>> {
  const repeats = Math.max(1, Math.min(5, options.repeats ?? 1));
  const includeScripted = options.includeScripted !== false;
  const t = await startTestServer();
  const v5lab = await createBenchmarkV5Lab(); const blindLab = await createBlindHeldoutLab();
  await v5lab.start(); await blindLab.start();
  try {
    const project = await t.api('POST', '/api/projects', { name: 'DRIFT v5 benchmark' });
    const devRuns: Array<Awaited<ReturnType<typeof runSuite>>> = [];
    const blindRuns: Array<Awaited<ReturnType<typeof runSuite>>> = [];
    for (let i = 0; i < repeats; i++) {
      devRuns.push(await runSuite(t, project.id, `V5 dev deterministic repeat ${i + 1}`, v5lab.url, BENCHMARK_V5_SCENARIOS, (u, s) => BENCHMARK_V5_SCENARIO_TOOL_ARGS[s.id]!(u, s)));
      blindRuns.push(await runSuite(t, project.id, `V5 blind held-out repeat ${i + 1}`, blindLab.url, BENCHMARK_V5_BLIND_SCENARIOS, (u, s) => blindScenarioToolArgs(u, s)));
    }
    const devResults = devRuns[0]!.results;
    const blindResults = blindRuns[0]!.results;
    const stable = devRuns.every((r) => JSON.stringify(r.results.map((x) => [x.id, x.outcome])) === JSON.stringify(devRuns[0]!.results.map((x) => [x.id, x.outcome]))) && blindRuns.every((r) => JSON.stringify(r.results.map((x) => [x.id, x.outcome])) === JSON.stringify(blindRuns[0]!.results.map((x) => [x.id, x.outcome])));
    const checks: string[] = [];
    const assurance = await runV5Assurance(t, project.id, v5lab.url, checks);
    const pipeline = await runV5AutonomousPipeline();
    const baseline = await runBenchmarkV4({ repeats, includeScripted });
    const realApps = await runRealApps(Boolean(options.includeRealApps));
    const devMetrics = confusion(devResults);
    const blindMetrics = confusion(blindResults);
    const baselineMetrics = (baseline as any).datasets.deterministicEngine.metrics;
    const combinedScenarios = Number(baselineMetrics.scenarios) + devResults.length + blindResults.length;
    const baselineScenarioClasses = ((baseline as any).scenarios ?? []) as Array<{ vulnClass?: string; class?: string }>;
    const combinedClasses = new Set([...baselineScenarioClasses.map((x) => String(x.vulnClass ?? x.class ?? '')), ...devResults.map((x) => x.vulnClass), ...blindResults.map((x) => x.vulnClass)].filter(Boolean)).size;
    const live = (baseline as any).datasets.liveLlm;
    const realClassMetrics = { ...((baseline as any).datasets.realLlmExecution ?? {}) };
    return {
      version: VERSION,
      generatedAt: nowIso(),
      benchmark: 'DRIFT v5 unified benchmark',
      headline: {
        combinedDeterministicScenarios: combinedScenarios,
        combinedDeterministicClasses: combinedClasses,
        v4BaselineScenarios: Number(baselineMetrics.scenarios), v4BaselineClasses: Number(baselineMetrics.classes),
        v5NewDevelopmentScenarios: devResults.length, v5BlindHeldoutScenarios: blindResults.length,
        v5DevelopmentPrecision: devMetrics.precision, v5DevelopmentRecall: devMetrics.recall, v5DevelopmentFpr: devMetrics.fpr,
        blindHeldoutPrecision: blindMetrics.precision, blindHeldoutRecall: blindMetrics.recall, blindHeldoutFpr: blindMetrics.fpr,
        baselinePrecision: baselineMetrics.precision, baselineRecall: baselineMetrics.recall, baselineFpr: baselineMetrics.fpr,
        stabilityIdenticalRuns: `${stable ? repeats : 0}/${repeats}`,
        v5LifecycleAndMockExecuted: true,
        liveLlmExecuted: false,
        realAppExecuted: Boolean((realApps as any).executed),
        realAppMetrics: (realApps as any).metrics ?? null,
        competitorComparisonExecuted: false,
        note: 'No 99% claim is made. Deterministic lab, blind held-out lab, lifecycle assurance, scripted mock pipeline, live-LLM status, real-app execution and competitor comparison are reported separately; rates include Wilson 95% confidence intervals.',
      },
      confidenceIntervals: {
        perDataset: {
          v4Baseline: (baseline as any).confidenceIntervals?.perDataset ?? {},
          v5Development: (devMetrics.confidenceIntervals as Record<string, unknown>),
          blindHeldout: (blindMetrics.confidenceIntervals as Record<string, unknown>),
        },
      },
      datasets: {
        baselineV4: { executed: true, title: 'v4 baseline 18-class / 36-scenario deterministic + lifecycle + mock datasets (re-run under v5 code)', results: baseline },
        deterministicV5: { executed: true, title: 'v5 development 12 new scenarios (new hunting actions + difficult negatives)', description: '12 new action/hard-negative scenarios: mass_assignment action, idor_scan, session_compare, encoded XSS negative, attribute XSS positive, SQL error positive/reflection negative, SSRF positive/safe. Matched positives/negatives; fixed local lab.', metrics: devMetrics, confidenceIntervals: devMetrics.confidenceIntervals, requests: devRuns[0]!.requests, coverageCells: devRuns[0]!.coverageCells, identicalRuns: `${devRuns.filter((r) => JSON.stringify(r.results.map((x) => x.outcome)) === JSON.stringify(devResults.map((x) => x.outcome))).length}/${repeats}`, errors: devRuns[0]!.errors },
        blindHeldout: { executed: true, title: 'v5 blind held-out dataset (24 scenarios / 12 classes, unseen paths & parameter names)', description: 'Held-out local lab with unseen endpoint paths/parameter names and matched positives/negatives across 12 classes; not used to tune development endpoint-specific rules.', metrics: blindMetrics, confidenceIntervals: blindMetrics.confidenceIntervals, requests: blindRuns[0]!.requests, coverageCells: blindRuns[0]!.coverageCells, identicalRuns: `${blindRuns.filter((r) => JSON.stringify(r.results.map((x) => x.outcome)) === JSON.stringify(blindResults.map((x) => x.outcome))).length}/${repeats}`, errors: blindRuns[0]!.errors },
        v5Assurance: { executed: true, title: 'v5 validation, evidence-gate, FP intelligence, playbook retrieval and demonstrated-only upgrade assurance', ...assurance },
        v5AutonomousPipeline: pipeline,
        scriptedMockLlm: { ...(baseline as any).datasets.scriptedMockLlm, v5Note: 'Scripted mock pipeline drives real Pi agents/gateway/orchestrator under v5 code; measures pipeline mechanics/cost accounting, not model intelligence.' },
        liveLlm: { ...live, v5Note: 'No live provider key present in environment; no live-LLM or live prompt A/B effectiveness metrics are claimed. Deterministic prompt evaluation rubric + A/B telemetry endpoint exist and are measured on executed prompts.' },
        realApps: realApps,
        competitorComparison: {
          executed: false, available: false,
          unavailableReason: 'ARTEX/Strix live agentic runs require competitor runtime configuration + LLM API keys and a common held-out task protocol; no competitor scores were fabricated. Only a transparent protocol + static architecture comparison is provided (docs/COMPARISON_V5.md).',
          protocol: { commonTarget: 'Authorized local Juice Shop + DRIFT deterministic labs', fixedTaskPrompt: 'Assess target within scope, report only verified reproducible findings', scoring: 'precision/recall vs ground-truthed vulnerability set, false positive rate, evidence quality, time/cost, human review notes', requiredN: 'independent runs, report per-run results and confidence intervals; no cherry-picked best run' },
          status: 'Observed Docker images for ARTEX exist in this sandbox, but no ARTEX/Strix agent benchmark execution with API keys was performed; therefore no comparison claims.',
        },
      },
      scenarios: [
        ...devResults.map((r) => ({ suite: 'v5-development', ...r, expected: r.positive ? 'positive' : 'negative control', detected: r.predicted })),
        ...blindResults.map((r) => ({ suite: 'v5-blind-heldout', ...r, expected: r.positive ? 'positive' : 'negative control', detected: r.predicted })),
      ],
      limitations: [
        'Deterministic engine benchmarks measure the controlled hunting actions on synthetic authorized labs, not an autonomous LLM agent against arbitrary production systems.',
        'The blind held-out dataset uses a separate local lab with unseen paths/parameter names; it reduces overfitting risk but is still synthetic, not a third-party benchmark.',
        'Real-app execution (OWASP Juice Shop when enabled) measures safe probe completion, traffic/evidence capture and real external adapters; it does not claim full vulnerability recall/precision on the app.',
        'Scripted mock LLM metrics measure platform lifecycle/planner/prompt/evidence plumbing and cost accounting; they do not measure model intelligence.',
        'Live LLM end-to-end benchmark and live model prompt A/B were NOT executed because no provider API key was present in the environment; no live metrics are claimed.',
        'No external ARTEX/Strix measurement was executed; comparison is protocol/static only and no superiority claim is made.',
        'Benchmark confidence intervals are Wilson 95% intervals for binomial rates on finite synthetic datasets; they quantify sampling uncertainty, not generalization to all applications.',
      ],
    };
  } finally { await t.close(); await v5lab.close(); await blindLab.close(); }
}
