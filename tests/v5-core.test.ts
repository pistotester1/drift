import test from 'node:test';
import assert from 'node:assert/strict';
import { startTestServer, addMockProvider, waitFor, type TestServer } from './helpers/harness.js';
import { createLab } from './helpers/lab.js';
import { createMockLlm } from './helpers/mock-llm.js';
import { hashToken, randomToken } from '../src/server/crypto.js';
import { emptyPolicyRules } from '../src/server/repositories/policies.js';
import { validateVerificationEvidenceDeterministically, validateRetestEvidenceDeterministically, recomputeFindingEvidenceIntegrity } from '../src/server/services/evidence-validation.js';
import { QualityGateService } from '../src/server/services/lifecycle.js';
import { composeSystemPrompt, type PlaybookContent } from '../src/server/agent/prompting/composer.js';
import { AGENT_PROMPT_ROLES, PROMPT_ROLE_IDS } from '../src/server/agent/prompting/roles.js';
import { CORE_PROMPT_VERSION } from '../src/server/agent/prompting/core.js';
import { buildSystemPromptWithMeta } from '../src/server/agent/prompts.js';
import { listSkills, retrievePlaybooks, recommendPlaybookBundles, getSkill, skillHash, SPECIALISTS } from '../src/server/catalog.js';
import { ChatIntentEngine, remainingCoverageExplanation } from '../src/server/services/chat-intents.js';
import type { Finding, Task } from '../src/shared/types.js';

async function tool(t: TestServer, taskId: string, role: string, token: string, name: string, args: Record<string, unknown> = {}): Promise<any> {
  const r = await t.request('POST', `/internal/agent/tools/${name}`, { taskId, role, toolName: name, args }, { token: null, headers: { 'x-agent-token': token } });
  assert.equal(r.status, 200, `${name} HTTP ${r.status}`);
  return r.data;
}

function addPromoted(t: TestServer, task: Task, opts: { title: string; category: string; severity: string; endpoint: string; method?: string; parameter?: string }): string {
  const f = t.platform.findings.create({
    taskId: task.id, projectId: task.projectId, title: opts.title, category: opts.category, severity: opts.severity as any, confidence: 'high',
    description: `Verified ${opts.category} issue on ${opts.endpoint} with reproducible security impact in the authorized lab.`,
    impact: 'Concrete unauthorized data/action impact demonstrated with controls.', remediation: 'Apply appropriate server-side control.',
    endpoint: opts.endpoint, method: opts.method ?? 'GET', parameter: opts.parameter ?? '', reproductionSteps: ['Baseline request', 'Attack request demonstrating impact'],
  });
  const tr = t.platform.traffic.add({ taskId: task.id, role: 'assessment', method: opts.method ?? 'GET', url: opts.endpoint, requestHeaders: {}, requestBody: null, status: 200, responseHeaders: { 'content-type': 'application/json' }, responseBody: '{"email":"a@example.test","secret":"x"}', responseTruncated: false, durationMs: 3, error: null });
  t.platform.findings.addEvidence(f.id, task.id, { kind: 'traffic', title: 'Verified evidence', trafficId: tr.id, contentText: 'evidence' });
  t.platform.findings.update(f.id, { verificationStatus: 'confirmed', lifecycle: 'promoted', promotedAt: new Date().toISOString(), policyEligible: true, cwe: 'CWE-79' });
  return f.id;
}

test('v5 planner: persistent goals/hypotheses/intents, dedupe + closed-hypothesis discipline, leases/heartbeats/recovery/retries, cycles and finish gate', async () => {
  const t = await startTestServer();
  try {
    const project = await t.api('POST', '/api/projects', { name: 'Planner v5' });
    const task = await t.api('POST', '/api/tasks', { projectId: project.id, title: 'Continuous planner test', targets: ['http://127.0.0.1:1'], scope: [{ type: 'url', value: 'http://127.0.0.1:1' }], authorized: true, authorizationNote: 'owned local test', allowStateChanges: true, maxTurns: 20 });
    t.platform.tasks.update(task.id, { status: 'running', phase: 'testing', startedAt: new Date().toISOString() });
    const tok = randomToken(24);
    t.platform.tasks.setAgentAuth(task.id, hashToken(tok), 'assessment');
    const plannerTok = randomToken(24);
    t.platform.tasks.createAgentSession(task.id, 'planner', hashToken(plannerTok), 'planner', { purpose: 'planner' });

    // Goals, hypotheses, close/reopen rules.
    const goal = await tool(t, task.id, 'planner', plannerTok, 'drift_planner', { action: 'goal', title: 'Validate tenant isolation across API', priority: 1 });
    assert.equal(goal.ok, true, goal.text);
    assert.equal(goal.data.kind, 'goal');
    const hyp = await tool(t, task.id, 'planner', plannerTok, 'drift_planner', { action: 'hypothesis', hypothesis: 'Tenant B can read tenant A order records via /api/orders', direction: 'tenant-isolation-orders', target: 'http://127.0.0.1:1/api/orders/1', vuln_class: 'tenant_isolation', specialist: 'authz', priority: 1 });
    assert.equal(hyp.ok, true, hyp.text);
    const hy2 = await tool(t, task.id, 'planner', plannerTok, 'drift_planner', { action: 'hypothesis', hypothesis: 'Tenant B can read tenant A order records via /api/orders', direction: 'tenant-isolation-orders' });
    assert.equal(hy2.data.id, hyp.data.id, 'hypothesis direction deduped');
    const closeNoReason = await tool(t, task.id, 'planner', plannerTok, 'drift_planner', { action: 'hypothesis', id: hyp.data.id, status: 'closed' });
    assert.equal(closeNoReason.ok, false);
    const closed = await tool(t, task.id, 'planner', plannerTok, 'drift_planner', { action: 'hypothesis', id: hyp.data.id, status: 'closed', close_reason: 'Tested with two tenants; server returned 403 consistently with control.' });
    assert.equal(closed.ok, true, closed.text);
    assert.equal(closed.data.status, 'closed');
    const dupClosed = await tool(t, task.id, 'planner', plannerTok, 'drift_planner', { action: 'intent', title: 'Retest closed direction', target: 'http://127.0.0.1:1/api/orders/1', direction: 'tenant-isolation-orders', vuln_class: 'tenant_isolation' });
    assert.equal(dupClosed.ok, false, 'closed-hypothesis direction cannot be re-added without reopen/new evidence');
    const reopenNoEvidence = await tool(t, task.id, 'planner', plannerTok, 'drift_planner', { action: 'hypothesis', id: hyp.data.id, status: 'open', reopen_reason: 'New header observed maybe bypasses control' });
    assert.equal(reopenNoEvidence.ok, false);
    const reopened = await tool(t, task.id, 'planner', plannerTok, 'drift_planner', { action: 'hypothesis', id: hyp.data.id, status: 'open', new_evidence: 'Cross-tenant response header X-Tenant-A appears on /api/orders/1', reopen_reason: 'New concrete signal justifies re-testing with a different identity header' });
    assert.equal(reopened.ok, true, reopened.text);
    assert.equal(reopened.data.status, 'open');

    // Intents + claims/leases/heartbeats/recovery/retries/failure.
    const intent = await tool(t, task.id, 'planner', plannerTok, 'drift_planner', { action: 'intent', title: 'Probe /api/orders/{id} cross-tenant access', target: 'http://127.0.0.1:1/api/orders/1', vuln_class: 'tenant_isolation', specialist: 'authz', priority: 1, parent_ids: [hyp.data.id], max_attempts: 2 });
    assert.equal(intent.ok, true, intent.text);
    assert.equal(intent.data.node.kind, 'intent');
    const intentId = intent.data.node.id;
    const claim = await tool(t, task.id, 'planner', plannerTok, 'drift_planner', { action: 'claim', id: intentId, worker: 'worker-a', lease_ms: 5000 });
    assert.equal(claim.ok, true, claim.text);
    assert.equal(claim.data.claimedBy, 'worker-a');
    assert.equal(claim.data.attempts, 1);
    const claimToken = claim.data.claimToken as string;
    assert.ok(claimToken && claim.data.leaseExpiresAt);
    const hb = await tool(t, task.id, 'planner', plannerTok, 'drift_planner', { action: 'heartbeat', id: intentId, claim_token: claimToken, lease_ms: 60000 });
    assert.equal(hb.ok, true, hb.text);
    assert.equal(hb.data.status, 'in_progress');
    const wrongComplete = await tool(t, task.id, 'planner', plannerTok, 'drift_planner', { action: 'complete', id: intentId, claim_token: 'wrong', status: 'done' });
    assert.equal(wrongComplete.ok, false);
    // Force lease expiry by direct update and recover via planner cycle.
    t.platform.exploration.update(task.id, intentId, { leaseExpiresAt: new Date(Date.now() - 1000).toISOString() });
    const cycle = await tool(t, task.id, 'planner', plannerTok, 'drift_planner', { action: 'cycle', trigger: 'lease_recovery_test' });
    assert.equal(cycle.ok, true, cycle.text);
    assert.ok(cycle.data.recovered.some((n: any) => n.id === intentId), 'expired lease recovered');
    const recovered = t.platform.exploration.get(intentId)!;
    assert.equal(recovered.status, 'open');
    assert.equal(recovered.claimToken, null);
    const claim2 = await tool(t, task.id, 'planner', plannerTok, 'drift_planner', { action: 'claim', id: intentId, worker: 'worker-b', lease_ms: 5000 });
    assert.equal(claim2.ok, true);
    assert.equal(claim2.data.attempts, 2);
    const fail2 = await tool(t, task.id, 'planner', plannerTok, 'drift_planner', { action: 'fail', id: intentId, claim_token: claim2.data.claimToken, error: 'worker crashed again' });
    assert.equal(fail2.ok, true);
    assert.equal(fail2.data.retryable, false);
    assert.equal(fail2.data.node.status, 'failed');

    // Trigger-driven replanning creates new investigation node for newly discovered high-value endpoint.
    const replan = await tool(t, task.id, 'planner', plannerTok, 'drift_planner', { action: 'replan', trigger: 'new_endpoint', detail: { endpoint: 'http://127.0.0.1:1/api/admin/users/7', source: 'test' } });
    assert.equal(replan.ok, true, replan.text);
    assert.ok(replan.data.generated.some((n: any) => /admin\/users\/7/.test(n.target)));
    assert.ok(replan.data.cycleId, 'planner cycle ledger id recorded');
    const cycles = await t.api('GET', `/api/planner-cycles?task_id=${task.id}`);
    assert.ok(cycles.length >= 2);
    assert.ok(cycles.some((c: any) => c.trigger === 'new_endpoint'));
    assert.ok(cycles.every((c: any) => Array.isArray(c.scores) && c.scores.length >= 1));
    const summary = await tool(t, task.id, 'planner', plannerTok, 'drift_planner', { action: 'summary' });
    assert.match(summary.text, /Exploration graph:/);
    assert.match(summary.text, /active lease|goals|hypotheses/);

    // Finish gate: high-value actionable frontier blocks premature drift_finish unless unresolved explicitly acknowledges it.
    const openIntent = await tool(t, task.id, 'planner', plannerTok, 'drift_planner', { action: 'intent', title: 'Check admin authz on /api/admin/users/7', target: 'http://127.0.0.1:1/api/admin/users/7', vuln_class: 'authz', specialist: 'authz', priority: 1 });
    assert.equal(openIntent.ok, true, openIntent.text);
    const early = await tool(t, task.id, 'assessment', tok, 'drift_finish', { summary: 'Finished early without acknowledging open high-value work.', coverage: ['baseline review'], unresolved: [] });
    assert.equal(early.ok, false, 'finish gate must block when actionable high-value frontier remains');
    assert.match(early.text, /frontier|hypothesis|exploration/i);
    const narrativeOnly = await tool(t, task.id, 'assessment', tok, 'drift_finish', { summary: 'Finished with narrative-only acknowledgement of untested high-value work.', coverage: ['baseline review'], unresolved: ['Admin authz frontier intentionally deferred to a follow-up task'] });
    assert.equal(narrativeOnly.ok, false, 'narrative-only unresolved entry must not bypass blocker binding');
    const taskNow = t.platform.tasks.get(task.id)!;
    const blockers = t.platform.planner.finishBlockers(taskNow);
    const waivers = [
      ...t.platform.plans.list(task.id).filter((i) => ['pending', 'in_progress'].includes(i.status)).map((i) => ({ blocker: `plan:${i.id}`, reason: 'Admin authz frontier intentionally deferred to a follow-up task.' })),
      ...blockers.frontier.map((x) => ({ blocker: `node:${x.node.id}`, reason: 'Admin authz frontier intentionally deferred to a follow-up task.' })),
      ...blockers.coverageGaps.map((g) => ({ blocker: `coverage:${g.method} ${g.endpoint}`, reason: 'Coverage gap intentionally deferred to a follow-up task.' })),
    ];
    const acknowledged = await tool(t, task.id, 'assessment', tok, 'drift_finish', { summary: 'Finished with explicit blocker-bound waivers for untested high-value work.', coverage: ['baseline review'], unresolved: ['Admin authz frontier intentionally deferred to a follow-up task'], waivers });
    assert.equal(acknowledged.ok, true, acknowledged.text);
  } finally { await t.close(); }
});

test('v5 mandatory validator triage: tool rules, quality gate requirement, deterministic evidence validation, retest gate and orchestrator reject path', { timeout: 60000 }, async () => {
  const lab = createLab(); await lab.start();
  const mock = createMockLlm({ expectedKey: 'mock-secret-key', labUrl: lab.url }); await mock.start();
  const t = await startTestServer();
  try {
    const provider = await addMockProvider(t, mock.url, { makeDefault: true });
    await t.api('POST', `/api/providers/${provider.id}/test`, {});
    const project = await t.api('POST', '/api/projects', { name: 'Validator v5' });
    const task = await t.api('POST', '/api/tasks', { projectId: project.id, title: 'Validator unit task', targets: [lab.url], authorized: true, authorizationNote: 'owned local lab', allowStateChanges: true, maxTurns: 20 });
    const taskRow = t.platform.tasks.get(task.id)!;
    t.platform.tasks.update(task.id, { status: 'running', phase: 'verification', startedAt: new Date().toISOString() });
    const atok = randomToken(24); t.platform.tasks.setAgentAuth(task.id, hashToken(atok), 'assessment');
    const http = await tool(t, task.id, 'assessment', atok, 'drift_http', { method: 'GET', url: `${lab.url}/search?q=x` });
    const saved = await tool(t, task.id, 'assessment', atok, 'drift_save_finding', {
      title: 'Candidate for triage checks', category: 'xss', severity: 'high', confidence: 'medium',
      description: 'Candidate finding with reflected payload observation requiring independent validator triage and verification.', impact: 'Script execution in browser context would affect a victim session.', remediation: 'Encode output and apply CSP.',
      endpoint: `${lab.url}/search`, method: 'GET', parameter: 'q', reproduction_steps: ['Request search with payload', 'Observe reflection'], evidence: [{ type: 'traffic', id: http.data.traffic_id, title: 'capture' }],
    });
    assert.equal(saved.ok, true, saved.text);
    const findingId = saved.data.findingId as string;
    const vTok = randomToken(24); t.platform.tasks.createAgentSession(task.id, 'validator', hashToken(vTok), 'validator', { purpose: `validator:${findingId}` });
    const noPlan = await tool(t, task.id, 'validator', vTok, 'drift_validate', { finding_id: findingId, decision: 'proceed', reasoning: 'No plan provided, should be rejected by gateway.' });
    assert.equal(noPlan.ok, false);
    const proceed = await tool(t, task.id, 'validator', vTok, 'drift_validate', { finding_id: findingId, decision: 'proceed', reasoning: 'Claim is testable and within scope; independent verifier should reproduce raw reflection context with controls.', validation_plan: 'Fresh verifier requests baseline and quoted script payload; confirm raw executable context differs from encoded baseline with fresh traffic.' });
    assert.equal(proceed.ok, true, proceed.text);
    const f = t.platform.findings.get(findingId)!;
    assert.equal(f.triageDecision, 'proceed');
    assert.match(f.triagePlan ?? '', /Fresh verifier/);
    assert.ok(f.triage && (f.triage as any).sessionId);
    assert.ok(t.platform.lifecycleEvents.list(findingId, 20).some((e) => e.stage === 'validator_triage' && e.decision === 'proceed'));

    // Quality gate requires triage proceed; validator decisions are single-shot and cannot be overwritten.
    const gateSvc = new QualityGateService({ findings: t.platform.findings, promotionRetests: t.platform.promotionRetests, lifecycleEvents: t.platform.lifecycleEvents, policies: t.platform.policies, tasks: t.platform.tasks, traffic: t.platform.traffic });
    const overwrite = await tool(t, task.id, 'validator', vTok, 'drift_validate', { finding_id: findingId, decision: 'needs_evidence', reasoning: 'Attempting to overwrite an already recorded validator triage decision.' });
    assert.equal(overwrite.ok, false);
    assert.equal(t.platform.findings.get(findingId)!.triageDecision, 'proceed');
    const gateProceed = await gateSvc.evaluate(taskRow, t.platform.findings.get(findingId)!);
    assert.equal(gateProceed.checks.find((c) => c.id === 'validator_triage')?.passed, true);
    // needs_evidence on a separate candidate is recorded and blocks quality-gate triage check.
    const second = t.platform.findings.create({ taskId: task.id, projectId: project.id, title: 'Second candidate for needs_evidence triage', category: 'xss', severity: 'medium', confidence: 'medium', description: 'Second candidate with encoded-only observation requiring evidence before verification.', impact: 'Potential script execution would need proof.', endpoint: `${lab.url}/search`, method: 'GET', parameter: 'q', reproductionSteps: ['baseline', 'encoded payload'] });
    const vt = await tool(t, task.id, 'validator', vTok, 'drift_validate', { finding_id: second.id, decision: 'needs_evidence', reasoning: 'Encoded reflection alone is inert; additional fresh executable-context evidence is required before verification.' });
    assert.equal(vt.ok, true, vt.text);
    const gateNeeds = await gateSvc.evaluate(taskRow, t.platform.findings.get(second.id)!);
    assert.equal(gateNeeds.checks.find((c) => c.id === 'validator_triage')?.passed, false);

    // Deterministic evidence provenance/hash/vulnerability checks.
    const verifyBase = t.platform.traffic.add({ taskId: task.id, role: 'verifier', method: 'GET', url: `${lab.url}/search?q=benign`, requestHeaders: {}, requestBody: null, status: 200, responseHeaders: { 'content-type': 'text/html' }, responseBody: '<html><body>normal baseline search page</body></html>', responseTruncated: false, durationMs: 4, error: null, agentName: 'verifier', sessionId: 'vs1', runId: null, toolName: 'drift_http' });
    const verifyTraffic = t.platform.traffic.add({ taskId: task.id, role: 'verifier', method: 'GET', url: `${lab.url}/search?q=%3Cscript%3Ealert(1)%3C%2Fscript%3E`, requestHeaders: {}, requestBody: null, status: 200, responseHeaders: { 'content-type': 'text/html' }, responseBody: '<html><body>raw <script>alert(1)</script> reflection</body></html>', responseTruncated: false, durationMs: 5, error: null, agentName: 'verifier', sessionId: 'vs1', runId: null, toolName: 'drift_http' });
    const verifiedFinding = t.platform.findings.update(findingId, { verificationStatus: 'confirmed', lifecycle: 'verified', confidence: 'high', verification: { verdict: 'confirmed', confidence: 'high', reasoning: 'Independent fresh verifier confirmed raw executable script reflection and impact.', sessionId: 'vs1', evidence: { traffic_ids: [verifyBase.id, verifyTraffic.id], negative_control: 'Baseline request with benign text did not contain script markup; raw payload differed only in injected context.', impact_assessment: 'Script execution in the victim browser origin enables session/action compromise.', security_relevant: true, reproduced: true, sessionId: 'vs1' } } })!;
    const checks = validateVerificationEvidenceDeterministically(taskRow, verifiedFinding, t.platform.traffic, t.platform.tasks);
    for (const id of ['evidence_provenance', 'negative_control', 'impact_assessment', 'security_relevance', 'reproduced', 'vulnerability_specific_evidence']) assert.equal(checks.find((c) => c.id === id)?.passed, true, `${id}: ${checks.find((c) => c.id === id)?.detail}`);
    // Reused assessment evidence must fail provenance.
    const reused = { ...verifiedFinding, verification: { ...verifiedFinding.verification, evidence: { ...(verifiedFinding.verification?.evidence as Record<string, unknown>), traffic_ids: [http.data.traffic_id] } } } as Finding;
    assert.equal(validateVerificationEvidenceDeterministically(taskRow, reused, t.platform.traffic, t.platform.tasks).find((c) => c.id === 'evidence_provenance')?.passed, false);
    // Encoded XSS fresh traffic must fail class-specific evidence check.
    const encTraffic = t.platform.traffic.add({ taskId: task.id, role: 'verifier', method: 'GET', url: `${lab.url}/search?q=%3Cscript%3Ealert(1)%3C%2Fscript%3E`, requestHeaders: {}, requestBody: null, status: 200, responseHeaders: { 'content-type': 'text/html' }, responseBody: '<html><body>&lt;script&gt;alert(1)&lt;/script&gt;</body></html>', responseTruncated: false, durationMs: 4, error: null, agentName: 'verifier', sessionId: 'vs2', runId: null, toolName: 'drift_http' });
    const encFinding = { ...verifiedFinding, verification: { ...verifiedFinding.verification, sessionId: 'vs2', evidence: { ...(verifiedFinding.verification?.evidence as Record<string, unknown>), traffic_ids: [encTraffic.id], sessionId: 'vs2' } } } as Finding;
    assert.equal(validateVerificationEvidenceDeterministically(taskRow, encFinding, t.platform.traffic, t.platform.tasks).find((c) => c.id === 'vulnerability_specific_evidence')?.passed, false);
    // Fabricated evidence ID and tampered hash detection.
    const fakeFinding = { ...verifiedFinding, evidence: [{ ...verifiedFinding.evidence[0]!, sha256: '0'.repeat(64) }] } as Finding;
    assert.equal(recomputeFindingEvidenceIntegrity(fakeFinding, t.platform.traffic, t.platform.tasks).some((x) => !x.ok), true);

    // Retest evidence reuse / provenance.
    const promo = t.platform.lifecycle.beginPromotionRetest(taskRow, t.platform.findings.get(findingId)!, 'rs1', 'run_v5_retest_rs1');
    t.platform.findings.update(findingId, { verificationStatus: 'confirmed', lifecycle: 'verified' });
    const reusedRetest = validateRetestEvidenceDeterministically(taskRow, t.platform.findings.get(findingId)!, { ...promo, sessionId: 'rs1', evidence: { traffic_ids: [verifyTraffic.id], sessionId: 'rs1', runId: 'run_v5_retest_rs1' }, status: 'completed', verdict: 'still_present' } as any, t.platform.traffic, t.platform.tasks);
    assert.equal(reusedRetest.find((c) => c.id === 'retest_evidence_provenance')?.passed, false);
    const retestBase = t.platform.traffic.add({ taskId: task.id, role: 'retest', method: 'GET', url: `${lab.url}/search?q=benign`, requestHeaders: {}, requestBody: null, status: 200, responseHeaders: { 'content-type': 'text/html' }, responseBody: '<html><body>normal retest baseline page</body></html>', responseTruncated: false, durationMs: 4, error: null, agentName: 'auto-retester', sessionId: 'rs1', runId: 'run_v5_retest_rs1', toolName: 'drift_http' });
    const retestTraffic = t.platform.traffic.add({ taskId: task.id, role: 'retest', method: 'GET', url: `${lab.url}/search?q=%3Cscript%3Ealert(1)%3C%2Fscript%3E`, requestHeaders: {}, requestBody: null, status: 200, responseHeaders: { 'content-type': 'text/html' }, responseBody: '<html><body>raw <script>alert(1)</script> reflection</body></html>', responseTruncated: false, durationMs: 5, error: null, agentName: 'auto-retester', sessionId: 'rs1', runId: 'run_v5_retest_rs1', toolName: 'drift_http' });
    const goodRetest = validateRetestEvidenceDeterministically(taskRow, t.platform.findings.get(findingId)!, { ...promo, sessionId: 'rs1', evidence: { traffic_ids: [retestBase.id, retestTraffic.id], sessionId: 'rs1', runId: 'run_v5_retest_rs1' }, status: 'completed', verdict: 'still_present', summary: 'Vulnerability still reproduces with fresh evidence', reasoning: 'Fresh retest observed raw script reflection with control comparison confirming security impact remains.' } as any, t.platform.traffic, t.platform.tasks);
    assert.equal(goodRetest.find((c) => c.id === 'retest_evidence_provenance')?.passed, true, goodRetest.find((c) => c.id === 'retest_evidence_provenance')?.detail);
    assert.equal(goodRetest.find((c) => c.id === 'retest_vulnerability_evidence')?.passed, true);

    // Orchestrator mandatory validator reject path: candidate excluded before verifier, no auto promotion.
    mock.state.validatorOutcome = 'reject';
    const rejectTask = await t.api('POST', '/api/tasks', { projectId: project.id, title: 'Validator reject orchestration task', targets: [lab.url], authorized: true, authorizationNote: 'owned local lab', allowStateChanges: true, maxTurns: 40, providerId: provider.id });
    t.platform.tasks.update(task.id, { status: 'completed' });
    await t.api('POST', `/api/tasks/${rejectTask.id}/start`, {});
    const done = await waitFor(async () => { const x = await t.api('GET', `/api/tasks/${rejectTask.id}`); return ['completed', 'failed', 'canceled', 'stopped'].includes(x.status) ? x : null; }, { timeoutMs: 30000, intervalMs: 150, label: 'validator reject task terminal' });
    assert.equal(done.status, 'completed', done.error);
    const events = await t.api('GET', `/api/tasks/${rejectTask.id}/events?limit=500`);
    assert.ok(events.some((e: any) => e.type === 'validator_triage_started'));
    assert.ok(events.some((e: any) => e.type === 'validator_triage_excluded'));
    const excluded = t.platform.findings.list({ taskId: rejectTask.id, limit: 100 });
    assert.ok(excluded.length >= 1);
    assert.ok(excluded.every((x) => x.lifecycle !== 'promoted'));
    assert.ok(excluded.some((x) => x.triageDecision === 'reject' && x.lifecycle === 'rejected'));
    const prompts = await t.api('GET', `/api/tasks/${rejectTask.id}/prompts?limit=100`);
    assert.ok(prompts.some((p: any) => p.agentRole === 'validator'));
    assert.ok(!prompts.some((p: any) => p.agentRole === 'verifier'), 'rejected candidates do not reach verifier');
  } finally { await t.close(); await mock.close(); await lab.close(); }
});

test('v5 advanced chains & impacts: relation graph, ranked multi-step paths, complete-sequence evidence gate, multiple ranked impact hypotheses and demonstrated-only severity upgrade endpoint', async () => {
  const lab = createLab(); await lab.start();
  const t = await startTestServer();
  try {
    const project = await t.api('POST', '/api/projects', { name: 'Chains v5' });
    const task = await t.api('POST', '/api/tasks', { projectId: project.id, title: 'Chain graph task', targets: [lab.url], scope: [{ type: 'url', value: lab.url }], authorized: true, authorizationNote: 'owned local lab', allowStateChanges: true, maxTurns: 20 });
    const taskRow = t.platform.tasks.get(task.id)!;
    t.platform.tasks.update(task.id, { status: 'running', phase: 'verification', startedAt: new Date().toISOString() });
    const token = randomToken(24); t.platform.tasks.setAgentAuth(task.id, hashToken(token), 'assessment');

    const leak = addPromoted(t, taskRow, { title: 'Info disclosure leaks password reset token', category: 'info_disclosure', severity: 'medium', endpoint: `${lab.url}/api/notes`, method: 'GET' });
    const bola = addPromoted(t, taskRow, { title: 'BOLA allows reading another account object', category: 'bola', severity: 'high', endpoint: `${lab.url}/api/users/2`, method: 'GET', parameter: 'id' });
    const biz = addPromoted(t, taskRow, { title: 'Business logic allows unauthorized role change', category: 'business_logic', severity: 'high', endpoint: `${lab.url}/api/notes`, method: 'POST', parameter: 'role' });
    const xss = addPromoted(t, taskRow, { title: 'Stored XSS in profile bio', category: 'xss', severity: 'high', endpoint: `${lab.url}/search`, method: 'GET', parameter: 'bio' });
    const csrf = addPromoted(t, taskRow, { title: 'CSRF on role change workflow', category: 'csrf', severity: 'medium', endpoint: `${lab.url}/api/notes`, method: 'POST' });

    const chains = t.platform.chainEngine.propose(taskRow);
    assert.ok(chains.length >= 2);
    const multi = chains.find((c) => c.componentFindingIds.length >= 3)!;
    assert.ok(multi, 'multi-step composed chain generated');
    assert.equal(multi.status, 'proposed');
    assert.ok((multi.relations?.length ?? 0) >= 2);
    assert.ok((multi.rationale?.length ?? 0) >= 2);
    assert.ok((multi.rankScore ?? 0) > 0);
    assert.ok(multi.relations!.every((r: any) => r.relation && r.relationClass && r.fromFindingId && r.toFindingId));
    assert.ok(chains.every((c) => (c.rankScore ?? 0) >= 0));
    const scores = chains.map((c) => c.rankScore ?? 0);
    assert.deepEqual(scores, scores.slice().sort((a, b) => b - a), 'proposals ranked by score descending');
    assert.equal(t.platform.chainEngine.propose(taskRow).length, 0, 'graph proposal idempotent');
    const graph = t.platform.chainEngine.graph(task.id);
    assert.ok(graph.edges.some((e: any) => e.relation === 'shared-origin'));
    assert.ok(graph.edges.some((e: any) => ['shared-endpoint', 'related-endpoint', 'shared-parameter', 'discloses-prerequisite', 'crosses-object-boundary', 'executes-in-victim-context'].includes(e.relation)));
    assert.ok(graph.edges.some((e: any) => e.relationClass && ['asset', 'identity', 'flow', 'trust'].includes(e.relationClass)));

    // Complete-sequence fresh proof requirement on verified chain.
    const ctok = randomToken(24);
    t.platform.tasks.createAgentSession(task.id, 'chain_analyst', hashToken(ctok), 'chain-analyst', { purpose: `chain:${multi.id}` });
    const reqs: any[] = [];
    for (const step of (multi.testSteps ?? []).slice(0, multi.componentFindingIds.length)) {
      const r = await tool(t, task.id, 'chain_analyst', ctok, 'drift_http', { method: step.method ?? 'GET', url: step.url });
      assert.equal(r.ok, true, r.text);
      reqs.push(r.data.traffic_id as string);
    }
    const partial = await tool(t, task.id, 'chain_analyst', ctok, 'drift_submit_chain', { chain_id: multi.id, verdict: 'verified', confidence: 'high', reasoning: 'Executed only a subset of the sequence, so complete-sequence proof is missing.', combined_impact: 'Combined impact claim that requires every step evidence.', evidence: { traffic_ids: reqs.slice(0, 2) } });
    assert.equal(partial.ok, false);
    assert.match(partial.text, /complete-sequence|fresh evidence/i);
    const verified = await tool(t, task.id, 'chain_analyst', ctok, 'drift_submit_chain', { chain_id: multi.id, verdict: 'verified', confidence: 'high', reasoning: 'Independently executed the full multi-step sequence with fresh requests for each component and validated each relation in order.', combined_impact: 'The complete sequence demonstrates combined privileged state/action impact beyond any individual component finding.', prerequisites: ['Verified component findings', 'Sequential execution'], evidence: { traffic_ids: reqs } });
    assert.equal(verified.ok, true, verified.text);
    assert.equal(t.platform.chains.get(multi.id)!.status, 'verified');

    // Multiple ranked impact hypotheses per finding, demonstrated-only severity upgrade endpoint.
    const impacts = t.platform.impactEngine.propose(taskRow);
    const bolaImpacts = impacts.filter((x) => x.findingId === bola);
    assert.ok(bolaImpacts.length >= 2, 'multiple ranked impact hypotheses per finding');
    assert.ok(bolaImpacts.every((x) => (x.rationale?.length ?? 0) >= 2 && (x.rankScore ?? 0) > 0));
    assert.deepEqual(bolaImpacts.map((x) => x.rankScore ?? 0), bolaImpacts.map((x) => x.rankScore ?? 0).slice().sort((a, b) => b - a));
    assert.equal(t.platform.impactEngine.propose(taskRow).length, 0, 'impact proposal idempotent');
    const notDemo = bolaImpacts[0]!;
    t.platform.impact.update(notDemo.id, { status: 'not_demonstrated', reasoning: 'Controlled follow-up did not demonstrate escalation beyond the original finding.', demonstratedImpact: 'No additional impact demonstrated.' });
    const blocked = await t.request('POST', `/api/impact-assessments/${notDemo.id}/apply-upgrade`, {});
    assert.equal(blocked.status, 400);
    assert.equal(t.platform.findings.get(bola)!.severity, 'high', 'not_demonstrated cannot alter severity');
    const demo = bolaImpacts[1]!;
    const demoOwnerTr = t.platform.traffic.add({ taskId: task.id, role: 'impact_escalation', method: 'GET', url: `${lab.url}/api/users/2`, requestHeaders: { 'x-drift-identity-label': 'victim' }, requestBody: null, status: 200, responseHeaders: { 'content-type': 'application/json' }, responseBody: '{"tenant":"beta","owner":"victim","email":"victim@example.test","secret":"victim-secret-value-123"}', responseTruncated: false, durationMs: 8, error: null, agentName: 'impact_escalation', sessionId: 'is1', runId: null, toolName: 'drift_http' });
    const demoTr = t.platform.traffic.add({ taskId: task.id, role: 'impact_escalation', method: 'GET', url: `${lab.url}/api/users/2`, requestHeaders: { 'x-drift-identity-label': 'attacker' }, requestBody: null, status: 200, responseHeaders: { 'content-type': 'application/json' }, responseBody: '{"tenant":"beta","owner":"victim","email":"victim@example.test","secret":"victim-secret-value-123"}', responseTruncated: false, durationMs: 8, error: null, agentName: 'impact_escalation', sessionId: 'is1', runId: null, toolName: 'drift_http' });
    t.platform.findings.update(bola, { severity: 'medium' });
    t.platform.impact.update(demo.id, { status: 'demonstrated', reasoning: 'Fresh controlled testing with a dedicated second tenant identity demonstrated cross-tenant sensitive record access beyond the original finding.', demonstratedImpact: 'Fresh evidence demonstrated unauthorized cross-tenant access to sensitive account records for a second tenant.', additionalSeverity: 'high', evidence: { traffic_ids: [demoOwnerTr.id, demoTr.id], notes: 'fresh impact testing' }, verificationSessionId: 'is1' });
    const upgraded = await t.api('POST', `/api/impact-assessments/${demo.id}/apply-upgrade`, {});
    assert.equal(upgraded.finding.severity, 'high');
    assert.equal(t.platform.findings.get(bola)!.severity, 'high');
    // Gateway action only accepted for roles with permission; operator/agent assessment can apply demonstrated upgrade.
    const toolApply = await tool(t, task.id, 'assessment', token, 'drift_impact', { action: 'apply_upgrade', finding_id: bola, assessment_id: demo.id });
    assert.equal(toolApply.ok, false, 'already at high; advisory severity does not exceed current severity');
  } finally { await t.close(); await lab.close(); }
});

test('v5 prompts/playbooks/prompt-eval: full playbook retrieval under token budget, bundles, v5 role enhancements, false-positive lessons, load ledger, evaluation & A/B API', async () => {
  const t = await startTestServer();
  try {
    assert.equal(CORE_PROMPT_VERSION, 'core-2026.12-v5.1');
    const skills = listSkills();
    assert.equal(skills.length, 38);
    for (const name of ['oauth-oidc-deep', 'graphql-advanced', 'multi-tenant-deep', 'business-workflow-modeling', 'race-advanced', 'file-handling-deep', 'password-reset-account-recovery', 'session-management-deep', 'modern-architecture-microservices', 'cloud-native-storage-cicd', 'llm-ai-application-security', 'websocket-realtime']) {
      assert.ok(getSkill(name), `${name} exists`);
      assert.ok(getSkill(name)!.content.length > 1200);
    }
    assert.equal(PROMPT_ROLE_IDS.length, 17);
    assert.equal(SPECIALISTS.length, 14);
    for (const id of PROMPT_ROLE_IDS) {
      const r = AGENT_PROMPT_ROLES[id]!;
      assert.match(r.version, /-2026\.12-v5/, `${id} version v5`);
      assert.ok(r.methodology.length >= 5 && r.knowledge.length >= 2 && r.evidence.length >= 1 && r.quality.length >= 2 && r.completion.length >= 1, `${id} enhanced`);
    }
    // Full content retrieval under budget, omitted explicit.
    const retr = retrievePlaybooks({ roleId: 'authz', categories: ['idor', 'tenant_isolation'], endpoints: ['/api/users/{id}', '/api/orders/1'], keywords: ['idor tenant isolation workflow'], tokenBudget: 5000, maxSkills: 4 });
    assert.ok(retr.selected.length >= 1);
    for (const pb of retr.selected) {
      assert.ok(pb.content.length > 800 && pb.hash === skillHash(getSkill(pb.name)!.content) && pb.reasons.length >= 1);
    }
    assert.ok(retr.approxTokens <= retr.tokenBudget);
    assert.ok(retr.omitted.length >= 1 && retr.omitted.every((o) => o.reason));
    const tight = retrievePlaybooks({ roleId: 'web', categories: ['xss'], keywords: ['reflected stored dom xss'], tokenBudget: 1400, maxSkills: 2 });
    assert.ok(tight.selected.length >= 1 && tight.selected.some((x) => x.truncated) === true || tight.omitted.length > 0);
    const bundles = recommendPlaybookBundles({ roleId: 'api', categories: ['tenant_isolation', 'business_logic'], endpoints: ['/api/org/orders'] });
    assert.ok(bundles.some((b) => b.skills.includes('multi-tenant-deep') && b.skills.includes('business-workflow-modeling')));

    // Composition includes full playbook content, unloaded names, FP lessons, validator plan and token budget accounting.
    const task = await t.api('POST', '/api/tasks', { projectId: (await t.api('POST', '/api/projects', { name: 'Prompt eval' })).id, title: 'Prompt retrieval task', targets: ['http://127.0.0.1:1'], scope: [{ type: 'url', value: 'http://127.0.0.1:1' }], authorized: true, authorizationNote: 'owned lab', maxTurns: 10 });
    const finding = t.platform.findings.create({ taskId: task.id, projectId: task.projectId, title: 'Prompt test finding', category: 'xss', severity: 'high', confidence: 'medium', description: 'Adequate description for prompt composition test with reflection context.', impact: 'Script execution in browser context.', endpoint: 'http://127.0.0.1:1/search', method: 'GET', parameter: 'q', reproductionSteps: ['baseline', 'payload'] });
    t.platform.findings.update(finding.id, { triageDecision: 'proceed', triagePlan: 'FRESH_PLAN_MARKER: request baseline then quoted payload, confirm executable context vs encoded control.' });
    const pbContent: PlaybookContent[] = retr.selected.map((p) => ({ name: p.name, title: p.title, hash: p.hash, score: p.score, reasons: p.reasons, content: p.content, approxTokens: p.approxTokens, truncated: p.truncated }));
    const composed = composeSystemPrompt({
      roleId: 'verifier', baseRole: 'verifier' as any, task, finding, findingBlock: 'SUBJECT_BLOCK: Candidate prompt test finding', memoryDigest: 'DURABLE_FACT_MARKER backend is Node',
      playbookContent: pbContent, unloadedSkills: ['graphql-advanced'], falsePositiveLessons: ['Encoded reflection is inert and not XSS; require raw executable context.'], validatorPlan: 'FRESH_PLAN_MARKER: request baseline then quoted payload, confirm executable context vs encoded control.',
      tokenBudget: 24000,
    });
    assert.equal(composed.roleId, 'verifier');
    assert.ok(composed.text.includes('## Loaded playbook:'));
    assert.ok(composed.text.includes(pbContent[0]!.content.slice(0, 120)));
    assert.ok(composed.text.includes(pbContent[0]!.hash));
    assert.ok(composed.text.includes('NOT loaded yet') && composed.text.includes('graphql-advanced'));
    assert.ok(composed.text.includes('FRESH_PLAN_MARKER'));
    assert.ok(composed.text.includes('FALSE-POSITIVE INTELLIGENCE') && composed.text.includes('Encoded reflection is inert'));
    assert.ok(composed.sectionTokens.playbooks > 100);
    assert.equal(composed.loadedPlaybooks.length, pbContent.length);
    assert.ok(composed.unloadedPlaybooks.includes('graphql-advanced'));
    assert.ok(composed.approxTokens <= composed.tokenBudget);
    // Tiny budget trims optional sections and records it.
    const trimmed = composeSystemPrompt({ roleId: 'api', task, playbookContent: pbContent, skillNames: pbContent.map((p) => p.name), tokenBudget: 3500 });
    assert.ok(trimmed.approxTokens <= trimmed.tokenBudget + 200);
    assert.ok(trimmed.sectionsTrimmed.length >= 1, 'budget trimming recorded');

    // Rendered prompt persistence, load ledger, evaluation + A/B APIs.
    const taskRow = t.platform.tasks.get(task.id)!;
    const built = buildSystemPromptWithMeta('assessment', taskRow, { project: t.platform.projects.get(task.projectId)!, playbookContent: pbContent, dynamic: { falsePositiveLessons: ['Encoded reflection is inert'] } });
    const p1 = t.platform.prompts.record({ taskId: task.id, agentRole: 'lead', version: built.composed.version, hash: built.composed.hash, systemPrompt: built.text, userPrompt: 'Assess', context: { ...built.composed, role: 'assessment' } });
    const p2 = t.platform.prompts.record({ taskId: task.id, agentRole: 'lead', version: 'lead-2026.12-v5.0', hash: 'legacyhash', systemPrompt: 'Minimal legacy prompt', userPrompt: 'Assess', context: {} });
    assert.ok(p1.id && p2.id);
    const evalSummary = await t.api('GET', `/api/prompts/evaluation?task_id=${task.id}`);
    assert.equal(evalSummary.promptsEvaluated, 2);
    assert.ok(evalSummary.averageScore > 0 && evalSummary.byRole.some((r: any) => r.agentRole === 'lead'));
    const ab = await t.api('GET', `/api/prompts/ab?agent_role=lead&version_a=lead-2026.12-v5.1&version_b=lead-2026.12-v5.0`);
    assert.equal(ab.liveLlmAbExecuted, false);
    assert.match(ab.conclusion, /rubric|Insufficient/i);
    assert.ok(ab.rubric.a > ab.rubric.b, 'enhanced v5 prompt scores above minimal legacy prompt');

    // Explicit drift_skill load records ledger + full content.
    t.platform.tasks.update(task.id, { status: 'running', phase: 'testing', startedAt: new Date().toISOString() });
    const tok = randomToken(24); t.platform.tasks.setAgentAuth(task.id, hashToken(tok), 'assessment');
    const load = await tool(t, task.id, 'assessment', tok, 'drift_skill', { action: 'load', names: ['oauth-oidc-deep', 'graphql-advanced'] });
    assert.equal(load.ok, true);
    assert.ok(load.data.loaded.length === 2 && load.data.loaded.every((x: any) => x.hash.length >= 12 && x.bytes > 1000));
    assert.ok(load.text.includes('## Completion criteria'));
    const rec = await tool(t, task.id, 'assessment', tok, 'drift_skill', { action: 'recommend', query: 'tenant isolation idor workflow', limit: 3 });
    assert.equal(rec.ok, true);
    assert.ok(rec.data.selected.length >= 1 && rec.data.selected.every((x: any) => x.approxTokens > 0));
    const loads = await t.api('GET', `/api/playbook-loads?task_id=${task.id}`);
    assert.ok(loads.loads.length >= 2 && loads.summary.some((s: any) => s.skillName === 'oauth-oidc-deep'));
    assert.ok(loads.loads.every((l: any) => l.skillHash && l.bytes > 500));
    const playbooksApi = await t.api('GET', '/api/playbooks?agent_role=authz&q=oauth%20tenant&token_budget=5000');
    assert.equal(playbooksApi.total, 38);
    assert.ok(playbooksApi.retrieval.selected.length >= 1 && playbooksApi.retrieval.omitted.length >= 1);
  } finally { await t.close(); }
});

test('v5 chat intelligence: structured NLU multi-intent/entities/specialist assignment, context resolution, remaining-coverage explanation, steering and target isolation', { timeout: 60000 }, async () => {
  const engine = new ChatIntentEngine();
  const multi = engine.parse('Focus more on API authorization and show remaining coverage', { taskId: 'tsk_0123456789abcdef', taskTarget: 'http://127.0.0.1:4100', taskStatus: 'running' });
  assert.deepEqual(multi.intents.map((i) => i.intent).sort(), ['coverage', 'steer']);
  assert.equal(multi.entities.specialist, 'authz');
  assert.ok((multi.entities.skillBundle ?? []).includes('multi-tenant-deep'));
  assert.ok(multi.taskPlan.length >= 2);
  const newHunt = engine.parse('Start hunting on http://127.0.0.1:4100 and focus on authentication session security', {});
  assert.ok(newHunt.intents.some((i) => i.intent === 'start_hunt') && newHunt.intents.some((i) => i.intent === 'steer'));
  assert.equal(newHunt.entities.specialist, 'auth');
  assert.ok((newHunt.entities.skillBundle ?? []).includes('oauth-oidc-deep'));
  const refFinding = engine.parse('Please retest that finding with fresh evidence', { taskId: 'tsk_0123456789abcdef', lastFindingId: 'fnd_aaaaaaaaaaaaaaaa' });
  assert.equal(refFinding.primary.intent, 'retest');
  assert.deepEqual(refFinding.entities.findingIds, ['fnd_aaaaaaaaaaaaaaaa']);
  const refTarget = engine.parse('What coverage remains there?', { taskId: 'tsk_0123456789abcdef', taskTarget: 'http://127.0.0.1:4100' });
  assert.equal(refTarget.primary.intent, 'coverage');
  assert.ok(refTarget.entities.targets.includes('http://127.0.0.1:4100'));
  const mismatch = engine.parse('Start hunting on http://127.0.0.1:9999', { taskId: 'tsk_0123456789abcdef', taskTarget: 'http://127.0.0.1:4100' });
  assert.match(mismatch.entities.targetMismatch ?? '', /different target|not retargeted/i);
  const authPlan = engine.parse('Target http://127.0.0.1:4100. Scope includes http://127.0.0.1:4100. Out of scope: /admin. This is my authorized lab. Allow state changes: yes. Guided mode.', {});
  assert.equal(authPlan.primary.intent, 'authorize');
  assert.equal(authPlan.entities.autonomy, 'guided');
  assert.equal(authPlan.entities.allowStateChanges, true);
  assert.ok(authPlan.entities.scopeIncludes?.includes('http://127.0.0.1:4100'));
  assert.ok(authPlan.taskPlan.some((x) => /Verify authoritative scope/i.test(x)));
  const covText = remainingCoverageExplanation({ taskId: 'tsk_x', coverageSummary: { total: 2, byStatus: { tested: 2 }, byClass: { xss: 1 }, gaps: [{ endpoint: '/api/users/1', method: 'GET', missingClasses: ['authz', 'idor'] }] }, graphSummary: 'Exploration graph: 3 nodes...', frontier: [{ node: { id: 'xpl_1', title: 'Test IDOR', status: 'open', specialist: 'authz', target: '/api/users/1' }, score: 34, reason: 'high-value auth/API endpoint' }], limitations: ['no tenant B account'] });
  assert.match(covText, /Remaining coverage explanation/);
  assert.match(covText, /missing authz, idor/);
  assert.match(covText, /Actionable exploration frontier/);
  assert.match(covText, /no tenant B account/);

  // Integration through ChatService with authorized manual policy, multi-intent start+steer, coverage, target isolation.
  const lab = createLab(); await lab.start();
  const mock = createMockLlm({ expectedKey: 'mock-secret-key', labUrl: lab.url, delayMs: 150, stateChangeTest: false }); await mock.start();
  const t = await startTestServer();
  try {
    const provider = await addMockProvider(t, mock.url, { makeDefault: true });
    await t.api('POST', `/api/providers/${provider.id}/test`, {});
    const conv = await t.api('POST', '/api/conversations', { title: 'V5 chat intelligence' });
    const res = await t.api('POST', `/api/conversations/${conv.id}/messages`, { content: `Target ${lab.url}. Scope includes ${lab.url}. This is my authorized lab; out of scope: none. Allow state changes: yes. Guided mode. Focus more on API authorization and tenant isolation` });
    assert.equal(res.status, 'task_started', JSON.stringify(res).slice(0, 500));
    assert.ok(res.taskId);
    assert.ok(res.parsedIntent?.taskPlan?.length >= 4);
    const taskId = res.taskId as string;
    const secondary = res.secondaryIntentResults ?? [];
    assert.ok(secondary.some((x: any) => x.intent === 'steer' && x.ok), `secondary steer executed: ${JSON.stringify(secondary)}`);
    const steerTask = await t.api('GET', `/api/tasks/${taskId}`);
    assert.match(steerTask.instructions, /Operator steer/);
    const exp = await t.api('GET', `/api/tasks/${taskId}/exploration`);
    assert.ok(exp.nodes.some((n: any) => n.kind === 'operator_focus' && n.specialist === 'authz' && /API authorization/i.test(n.title)));
    // Remaining coverage explanation tied to linked task.
    const cov = await t.api('POST', `/api/conversations/${conv.id}/messages`, { content: 'Show remaining coverage and untested gaps' });
    assert.equal(cov.status, 'coverage');
    assert.match(cov.assistantMessage.content, /Remaining coverage explanation/);
    assert.ok(cov.explanation && cov.coverage);
    // Target mismatch in existing conversation is refused without creating/retargeting a task.
    const beforeTasks = await t.api('GET', '/api/tasks');
    const mismatchRes = await t.api('POST', `/api/conversations/${conv.id}/messages`, { content: 'Start hunting on http://127.0.0.1:9' });
    assert.equal(mismatchRes.status, 'target_mismatch');
    assert.match(mismatchRes.assistantMessage.content, /did not retarget/i);
    const afterTasks = await t.api('GET', '/api/tasks');
    assert.equal(afterTasks.length, beforeTasks.length);
    // Context-resolved retest of promoted finding after task completes.
    const done = await waitFor(async () => { const x = await t.api('GET', `/api/tasks/${taskId}`); return ['completed', 'failed', 'canceled', 'stopped'].includes(x.status) ? x : null; }, { timeoutMs: 30000, intervalMs: 150, label: 'chat v5 task terminal' });
    assert.equal(done.status, 'completed', done.error);
    const promoted = await t.api('GET', `/api/findings?task_id=${taskId}`);
    assert.ok(promoted.length >= 1);
    const ctx1 = await t.api('POST', `/api/conversations/${conv.id}/messages`, { content: `Retest finding ${promoted[0].id} verify output encoding fix` });
    assert.equal(ctx1.status, 'retest_started');
  } finally { await t.close(); await mock.close(); await lab.close(); }
});
