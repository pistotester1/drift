import test, { after, before } from 'node:test';
import assert from 'node:assert/strict';
import { createPlatform, type Platform } from '../src/server/platform.js';
import { sha256 } from '../src/server/crypto.js';
import { formatTrafficEvidence } from '../src/server/repositories/findings.js';
import { startTestServer } from './helpers/harness.js';
import { makeTempDir } from './helpers/harness.js';
import { createLab, type Lab } from './helpers/lab.js';
import type { Finding, Task } from '../src/shared/types.js';

let lab: Lab;
const labHost = () => new URL(lab.url).hostname;
before(async () => { lab = createLab(); await lab.start(); });
after(async () => { await lab.close(); });

async function newTask(p: Platform, title: string, extra: { targets?: string[]; policyId?: string } = {}): Promise<Task> {
  const project = p.projects.list()[0] ?? p.projects.create({ name: 'Lifecycle Unit Project', client: 'QA' });
  return p.orchestrator.createTask({
    projectId: project.id, title, targets: extra.targets ?? [lab.url], authorized: true,
    authorizationNote: 'Owned local unit-test lab', allowStateChanges: true, maxTurns: 10, policyId: extra.policyId,
  });
}

function addEvidence(p: Platform, task: Task, finding: Finding, role: 'assessment' | 'verifier' | 'retest', path: string): string {
  const url = path.startsWith('http') ? path : `https://app.example.test${path}`;
  const tr = p.traffic.add({
    taskId: task.id, role, method: 'GET', url, requestHeaders: {}, requestBody: null, status: 200,
    responseHeaders: { 'content-type': 'text/html' }, responseBody: `<html><script>alert(1)</script>${path}</html>`, responseTruncated: false, durationMs: 5, error: null,
  });
  if (role === 'assessment') {
    p.findings.addEvidence(finding.id, task.id, { kind: 'traffic', title: 'Assessment capture', trafficId: tr.id, sha256: sha256(formatTrafficEvidence(tr)) });
  }
  return tr.id;
}

interface CandidateOpts {
  category?: string; severity?: Finding['severity']; endpoint?: string; parameter?: string; title?: string; description?: string; impact?: string; reproductionSteps?: string[];
  verified?: boolean; negativeControl?: string; impactAssessment?: string; securityRelevant?: boolean;
  autoRetest?: 'none' | 'still_present' | 'fixed' | 'inconclusive' | 'failed'; hashes?: boolean; cvssScore?: number;
  duplicateOf?: string | null;
}

function createCandidate(p: Platform, task: Task, n: number, opts: CandidateOpts = {}): { finding: Finding; verifyTrafficId: string; retestTrafficId: string } {
  const category = opts.category ?? 'xss';
  const endpoint = opts.endpoint ?? `${lab.url}/candidate-${n}`;
  const finding = p.findings.create({
    taskId: task.id, projectId: task.projectId, title: opts.title ?? `Candidate ${n} reflected XSS in query parameter`, category, severity: opts.severity ?? 'high', confidence: 'high',
    description: opts.description ?? 'The q parameter is reflected unencoded into HTML, allowing arbitrary script execution in the victim origin.',
    impact: opts.impact ?? 'An attacker can execute JavaScript in the application origin and access session-bound data or trigger actions as the victim.',
    remediation: 'HTML-encode output and deploy CSP.', endpoint, method: 'GET', parameter: opts.parameter ?? 'q',
    reproductionSteps: opts.reproductionSteps ?? ['Request the endpoint with the payload parameter.', 'Observe the unencoded payload in the HTML response.'],
    cvssScore: opts.cvssScore,
  });
  if (opts.duplicateOf) p.findings.update(finding.id, { duplicateOf: opts.duplicateOf });
  // v5 mandatory validator triage decision recorded before verification.
  p.findings.update(finding.id, { triageDecision: 'proceed', triagePlan: category === 'xss' ? 'Fresh verifier must request a benign baseline control and the XSS payload, confirm raw executable markup in active HTML context with no blocking CSP, and capture fresh traffic for both.' : 'Fresh verifier should capture baseline/control and attack traffic in a fresh session, compare state/identity behavior, and confirm the claimed class-specific security impact with fresh evidence.' });
  // Original assessment capture (machine evidence).
  const at = p.traffic.add({ taskId: task.id, role: 'assessment', method: 'GET', url: endpoint, requestHeaders: {}, requestBody: null, status: 200, responseHeaders: { 'content-type': 'text/html' }, responseBody: '<html>raw <script>alert(1)</script> response</html>', responseTruncated: false, durationMs: 5, error: null });
  p.findings.addEvidence(finding.id, task.id, { kind: 'traffic', title: 'Assessment capture', trafficId: at.id, ...(opts.hashes === false ? {} : { sha256: sha256(formatTrafficEvidence(at)) }) });

  const attackEndpoint = `${endpoint}${endpoint.includes('?') ? '&' : '?'}q=${encodeURIComponent('<script>alert(1)</script>')}`;
  const vtBase = p.traffic.add({ taskId: task.id, role: 'verifier', method: 'GET', url: endpoint, requestHeaders: {}, requestBody: null, status: 200, responseHeaders: { 'content-type': 'text/html' }, responseBody: '<html>fresh verifier baseline page without payload</html>', responseTruncated: false, durationMs: 4, error: null, agentName: 'verifier', sessionId: 'vs-unit', runId: null, toolName: 'drift_http' });
  const vt = p.traffic.add({ taskId: task.id, role: 'verifier', method: 'GET', url: attackEndpoint, requestHeaders: {}, requestBody: null, status: 200, responseHeaders: { 'content-type': 'text/html' }, responseBody: '<html>fresh verifier raw <script>alert(1)</script></html>', responseTruncated: false, durationMs: 4, error: null, agentName: 'verifier', sessionId: 'vs-unit', runId: null, toolName: 'drift_http' });
  const vtId = vt.id;
  let rtId = '';

  if (opts.verified !== false) {
    const evidence = {
      notes: 'Fresh independent verifier baseline and attack requests captured', traffic_ids: [vtBase.id, vtId], artifact_ids: [], sessionId: 'vs-unit',
      negative_control: opts.negativeControl ?? 'Baseline request without payload returned a normal page without the marker; attack condition differs.',
      impact_assessment: opts.impactAssessment ?? 'Fresh reproduction confirms script execution in the application origin with concrete security impact.',
      security_relevant: opts.securityRelevant ?? true, reproduced: true,
    };
    const verification = { verdict: 'confirmed', confidence: 'high', reasoning: 'Independently executed the request with fresh evidence and controls, reproducing the claimed impact.', evidence, verifiedByTaskId: task.id, role: 'verifier', sessionId: 'vs-unit', submittedAt: new Date().toISOString() };
    const round = p.findings.nextVerificationRound(finding.id, 'initial');
    p.findings.addVerification({ findingId: finding.id, taskId: task.id, round, kind: 'initial', verdict: 'confirmed', confidence: 'high', reasoning: verification.reasoning, evidence, trafficIds: [vtBase.id, vtId] });
    p.findings.update(finding.id, { verificationStatus: 'confirmed', confidence: 'high', verifiedAt: new Date().toISOString(), verification });
    p.lifecycle.recordVerification(task, p.findings.get(finding.id)!, 'confirmed', { reasoning: verification.reasoning });
  }
  if ((opts.autoRetest ?? 'still_present') !== 'none') {
    const f2 = p.findings.get(finding.id)!;
    const retestRunId = `run_v4_retest_${finding.id}`;
    const promo = p.lifecycle.beginPromotionRetest(task, f2, 'rs-unit', retestRunId);
    const rtBase = p.traffic.add({ taskId: task.id, role: 'retest', method: 'GET', url: endpoint, requestHeaders: {}, requestBody: null, status: 200, responseHeaders: { 'content-type': 'text/html' }, responseBody: '<html>fresh retest baseline without payload</html>', responseTruncated: false, durationMs: 4, error: null, agentName: 'auto-retester', sessionId: 'rs-unit', runId: retestRunId, toolName: 'drift_http' });
    const rt = p.traffic.add({ taskId: task.id, role: 'retest', method: 'GET', url: attackEndpoint, requestHeaders: {}, requestBody: null, status: 200, responseHeaders: { 'content-type': 'text/html' }, responseBody: opts.autoRetest === 'fixed' ? '<html>encoded &lt;script&gt;alert(1)&lt;/script&gt;</html>' : '<html>fresh retest raw <script>alert(1)</script></html>', responseTruncated: false, durationMs: 4, error: null, agentName: 'auto-retester', sessionId: 'rs-unit', runId: retestRunId, toolName: 'drift_http' });
    rtId = rt.id;
    const mode = opts.autoRetest ?? 'still_present';
    if (mode === 'failed') {
      p.lifecycle.failPromotionRetest(task, finding.id, promo, 'Retest session crashed before verdict');
    } else {
      p.lifecycle.completePromotionRetest(task, finding.id, promo, mode as 'still_present' | 'fixed' | 'inconclusive' | 'partial', `Retest outcome ${mode}: fresh evidence compared against original behavior.`, `Independently re-executed the request and observed ${mode} with fresh evidence and comparison control.`, { traffic_ids: [rtBase.id, rtId], notes: 'fresh retest evidence', sessionId: 'rs-unit', runId: retestRunId }, { original: { verifiedAt: new Date().toISOString() }, retest: { verdict: mode } });
    }
  }
  return { finding: p.findings.get(finding.id)!, verifyTrafficId: vtId, retestTrafficId: rtId };
}

test('v4 lifecycle: quality gate promotes only complete verified + auto-retested + in-scope + policy-eligible findings', async () => {
  const p = createPlatform({ dataDir: makeTempDir('drift-v4-gate-'), host: '127.0.0.1', port: 0 });
  try {
    const task = await newTask(p, 'Quality gate happy path');
    const { finding } = createCandidate(p, task, 1);
    assert.equal(finding.lifecycle, 'retested');
    const { finding: promoted, gate } = await p.lifecycle.evaluateAndApply(task, finding.id);
    assert.equal(gate.decision, 'promote');
    assert.equal(gate.eligible, true);
    assert.equal(gate.score, 100, `all checks pass: ${gate.reasons.join('; ')}`);
    assert.equal(promoted?.lifecycle, 'promoted');
    assert.ok(promoted?.promotedAt);
    assert.equal(promoted?.policyEligible, true);
    assert.equal(promoted?.cwe, 'CWE-79');
    assert.ok(promoted?.cvssScore !== null && promoted?.cvssScore !== undefined);
    assert.equal(promoted?.qualityGate?.decision, 'promote');
    const events = p.lifecycleEvents.list(finding.id, 50).map((e) => `${e.stage}:${e.decision}`);
    assert.ok(events.includes('independent_verification:confirmed'));
    assert.ok(events.includes('automatic_promotion_retest:started'));
    assert.ok(events.includes('automatic_promotion_retest:still_present'));
    assert.ok(events.includes('quality_gate:promote'));

    // Promoted finding leaves the candidate queue and appears in promoted listing.
    const queue = p.lifecycle.candidateQueue({ taskId: task.id });
    assert.ok(!queue.items.some((f) => f.id === finding.id));
    assert.ok(p.findings.list({ taskId: task.id, lifecycle: 'promoted' }).some((f) => f.id === finding.id));
    assert.ok(p.findings.list({ taskId: task.id, promotedOnly: true }).some((f) => f.id === finding.id));
  } finally { await p.close(); }
});

test('v4 lifecycle: quality gate rejects unverified, failed auto-retest, missing controls, weak hygiene, out-of-scope, policy-ineligible, duplicates, incomplete and CVSS-inconsistent candidates', async () => {
  const p = createPlatform({ dataDir: makeTempDir('drift-v4-gate-reject-'), host: '127.0.0.1', port: 0 });
  try {
    const task = await newTask(p, 'Quality gate negative cases');
    const expectReject = async (n: number, opts: CandidateOpts, failedCheck: string, extra: { task?: Task } = {}) => {
      const t = extra.task ?? task;
      const { finding } = createCandidate(p, t, n, opts);
      const { finding: after, gate } = await p.lifecycle.evaluateAndApply(t, finding.id);
      assert.equal(gate.decision, 'reject', `case ${n} (${failedCheck}) should reject; reasons=${gate.reasons.join(' | ')}`);
      assert.equal(gate.eligible, false);
      assert.equal(after?.lifecycle, 'rejected');
      assert.ok(after?.promotedAt === null || after?.promotedAt === undefined, 'rejected candidate has no promotedAt');
      const failing = gate.checks.filter((c) => c.blocking && !c.passed).map((c) => c.id);
      assert.ok(failing.includes(failedCheck), `case ${n}: expected failing ${failedCheck}, got ${failing.join(', ')} (${gate.reasons.join(' | ')})`);
      return { finding: after, gate };
    };

    await expectReject(2, { verified: false }, 'verification_status');
    await expectReject(3, { autoRetest: 'none' }, 'automatic_retest');
    await expectReject(4, { autoRetest: 'fixed' }, 'automatic_retest');
    await expectReject(5, { autoRetest: 'inconclusive' }, 'automatic_retest');
    await expectReject(6, { autoRetest: 'failed' }, 'automatic_retest');
    await expectReject(7, { negativeControl: 'short' }, 'negative_control');
    await expectReject(8, { impactAssessment: 'short' }, 'impact_assessment');
    await expectReject(9, { securityRelevant: false }, 'security_relevance');
    await expectReject(10, {
      title: 'Missing security header X-Frame-Options', category: 'other', severity: 'low',
      description: 'The application does not set the X-Frame-Options or Content-Security-Policy header on responses.',
      impact: 'Best practice hygiene improvement; no concrete exploit path was demonstrated.',
      reproductionSteps: ['Fetch the root page.', 'Observe missing X-Frame-Options header.'], negativeControl: 'Baseline header comparison documented.', impactAssessment: 'No security impact beyond best-practice guidance.',
    }, 'demonstrated_impact');
    await expectReject(11, { endpoint: 'http://127.0.0.1:1/out-of-scope' }, 'scope_eligibility');
    await expectReject(12, { description: 'Too short', impact: 'short', reproductionSteps: ['one'] }, 'report_completeness');
    await expectReject(13, { severity: 'medium', cvssScore: 9.8 }, 'cwe_cvss_consistency');
    await expectReject(14, { hashes: false }, 'evidence_hash_integrity');

    // Same-task duplicate of an already promoted finding must not promote.
    const dupTask = await newTask(p, 'Duplicate gate task');
    const first = createCandidate(p, dupTask, 100, { endpoint: `${lab.url}/dup-endpoint`, parameter: 'id' });
    const firstGate = await p.lifecycle.evaluateAndApply(dupTask, first.finding.id);
    assert.equal(firstGate.gate.decision, 'promote', firstGate.gate.reasons.join(' | '));
    const second = createCandidate(p, dupTask, 101, { endpoint: `${lab.url}/dup-endpoint`, parameter: 'id', duplicateOf: first.finding.id });
    const { gate: dupGate } = await p.lifecycle.evaluateAndApply(dupTask, second.finding.id);
    assert.equal(dupGate.decision, 'reject');
    assert.ok(dupGate.checks.find((c) => c.id === 'duplicate_free')?.passed === false);

    // Policy-excluded host and policy-excluded category must block with policy_eligibility failure.
    const policy = p.policyDiscovery.createManual({ target: labHost(), text: `In scope: ${labHost()}\nOut of scope: admin.example.test\nNot accepted vulnerability classes: xss` });
    assert.equal(policy.status, 'verified');
    assert.ok(policy.rules.excludedAssets.includes('admin.example.test'));
    assert.ok(policy.rules.excludedCategories.includes('xss'));
    const policyTask = await newTask(p, 'Policy-excluded task', { targets: [lab.url], policyId: policy.id });
    const { finding: excludedHost, gate: hostGate } = (() => {
      const c = createCandidate(p, policyTask, 200, { endpoint: 'https://admin.example.test/policy-host', category: 'bola' });
      return { finding: c.finding, gate: null as any };
    })();
    const hostRes = await p.lifecycle.evaluateAndApply(policyTask, excludedHost.id);
    assert.equal(hostRes.gate.decision, 'reject');
    assert.equal(hostRes.gate.checks.find((c) => c.id === 'policy_eligibility')?.passed, false);
    assert.equal(hostRes.finding?.policyEligible, false);
    const catCand = createCandidate(p, policyTask, 201, { endpoint: `${lab.url}/policy-cat`, category: 'xss' });
    const catRes = await p.lifecycle.evaluateAndApply(policyTask, catCand.finding.id);
    assert.equal(catRes.gate.decision, 'reject');
    assert.equal(catRes.gate.checks.find((c) => c.id === 'policy_eligibility')?.passed, false);
    assert.match(catRes.finding?.policyReason ?? '', /excluded by policy/i);

    // Partial/unverified policy blocks all candidates even if scope matches.
    const partialRules = { ...policy.rules, includedAssets: [labHost()], excludedAssets: [], excludedCategories: [] };
    const partial = p.policies.create({ projectId: task.projectId, target: labHost(), sourceType: 'url', rawText: 'unverified draft', rules: partialRules, status: 'partial' });
    const partialTask = await newTask(p, 'Partial policy task', { policyId: partial.id });
    await expectReject(202, { endpoint: `${lab.url}/partial-policy` }, 'policy_eligibility', { task: partialTask });

    // Operator policy with included assets narrower than task scope: out-of-policy endpoint fails.
    const narrow = p.policyDiscovery.createManual({ target: 'api.example.test', text: 'In scope: api.example.test\nOut of scope: none' });
    const narrowTask = await newTask(p, 'Narrow policy task', { targets: [lab.url], policyId: narrow.id });
    await expectReject(203, { endpoint: `${lab.url}/not-in-policy` }, 'policy_eligibility', { task: narrowTask });
  } finally { await p.close(); }
});

test('v4 API: main findings list exposes only promoted findings; candidates queue, lifecycle detail and counts keep internal states separate', async () => {
  const t = await startTestServer();
  try {
    const project = await t.api('POST', '/api/projects', { name: 'Lifecycle API Project' });
    const task = await t.api('POST', '/api/tasks', { projectId: project.id, title: 'Lifecycle API task', targets: ['https://app.example.test'], authorized: true, authorizationNote: 'owned lab', maxTurns: 10 });
    const promoted = t.platform.findings.create({
      taskId: task.id, projectId: project.id, title: 'Promoted XSS finding', category: 'xss', severity: 'high', confidence: 'high',
      description: 'Promoted finding with full verification and retest.', impact: 'Concrete script execution in application origin.', endpoint: 'https://app.example.test/promoted', method: 'GET', parameter: 'q', reproductionSteps: ['step one', 'step two'],
    });
    t.platform.findings.update(promoted.id, { verificationStatus: 'confirmed', lifecycle: 'promoted', promotedAt: new Date().toISOString(), policyEligible: true, cwe: 'CWE-79', qualityGate: { decision: 'promote', eligible: true, score: 100, checks: [{ id: 'verification_status', label: 'verified', passed: true, detail: 'ok', blocking: true }], reasons: [], cwe: 'CWE-79', suggestedCvss: 7.5, suggestedVector: 'v', evaluatedAt: new Date().toISOString(), evaluator: 'test' } });
    const candidate = t.platform.findings.create({
      taskId: task.id, projectId: project.id, title: 'Unverified candidate finding', category: 'sqli', severity: 'medium', confidence: 'medium',
      description: 'Candidate still awaiting verification and automatic retest.', impact: 'Potential database data exposure.', endpoint: 'https://app.example.test/candidate', method: 'GET', parameter: 'id', reproductionSteps: ['one', 'two'],
    });
    t.platform.findings.update(candidate.id, { lifecycle: 'candidate' });
    const rejected = t.platform.findings.create({
      taskId: task.id, projectId: project.id, title: 'Rejected duplicate candidate', category: 'xss', severity: 'medium', confidence: 'low',
      description: 'Rejected candidate that must remain in internal queue.', impact: 'None.', endpoint: 'https://app.example.test/rejected', method: 'GET', reproductionSteps: ['one', 'two'],
    });
    t.platform.findings.update(rejected.id, { lifecycle: 'rejected', verificationStatus: 'falsified', policyEligible: false, qualityGate: { decision: 'reject', eligible: false, score: 20, checks: [], reasons: ['duplicate'], cwe: 'CWE-79', suggestedCvss: 5.4, suggestedVector: 'v', evaluatedAt: new Date().toISOString(), evaluator: 'test' } });
    t.platform.lifecycleEvents.add({ findingId: candidate.id, taskId: task.id, stage: 'verification_queue', decision: 'queued', details: {} });

    const main = await t.api('GET', `/api/findings?task_id=${task.id}`);
    assert.deepEqual(main.map((f: any) => f.id), [promoted.id]);
    const all = await t.api('GET', `/api/findings?task_id=${task.id}&include_candidates=1`);
    assert.equal(all.length, 3);
    const internal = await t.api('GET', `/api/findings?task_id=${task.id}&lifecycle=rejected`);
    assert.deepEqual(internal.map((f: any) => f.id), [rejected.id]);

    const queue = await t.api('GET', `/api/candidates?task_id=${task.id}`);
    assert.equal(queue.total, 2);
    assert.ok(queue.items.some((f: any) => f.id === candidate.id) && queue.items.some((f: any) => f.id === rejected.id));
    assert.ok(!queue.items.some((f: any) => f.id === promoted.id));
    assert.equal(queue.byStage.verification_queue, 1);
    assert.equal(queue.byStage.excluded, 1);
    assert.ok(queue.floors.verification >= 1 && queue.floors.rejected >= 1);

    const counts = await t.api('GET', `/api/findings/counts?project_id=${project.id}`);
    assert.equal(counts.total, 1);
    assert.equal(counts.candidates, 2);
    assert.equal(counts.byVerification.confirmed, 1);

    const detail = await t.api('GET', `/api/findings/${candidate.id}`);
    assert.equal(detail.lifecycle, 'candidate');
    assert.ok(Array.isArray(detail.lifecycleEvents) && detail.lifecycleEvents.length >= 1);
    const lifecycleDetail = await t.api('GET', `/api/findings/${candidate.id}/lifecycle`);
    assert.equal(lifecycleDetail.finding.id, candidate.id);
    assert.ok(lifecycleDetail.events.some((e: any) => e.stage === 'verification_queue'));

    const taskDetail = await t.api('GET', `/api/tasks/${task.id}`);
    assert.equal(taskDetail.findingsCount, 1);
    assert.equal(taskDetail.candidatesCount, 2);
    assert.equal(taskDetail.candidates.total, 2);

    // Reports only include promoted findings, never internal candidates/falsified.
    const reportRes = await t.api('POST', `/api/tasks/${task.id}/report`, { formats: 'json' });
    const reportContent = await t.request('GET', `/api/reports/${reportRes[0].id}/content?inline=1`, undefined, { raw: true });
    const json = JSON.parse(String(reportContent.data));
    assert.equal(json.summary.total, 1);
    assert.equal(json.findings.length, 1);
    assert.equal(json.findings[0].id, promoted.id);
    assert.ok(!String(reportContent.data).includes('Unverified candidate finding'));
  } finally { await t.close(); }
});
