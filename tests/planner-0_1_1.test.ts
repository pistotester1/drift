import test from 'node:test';
import assert from 'node:assert/strict';
import { startTestServer, addMockProvider, waitFor, type TestServer } from './helpers/harness.js';
import { createLab } from './helpers/lab.js';
import { createMockLlm } from './helpers/mock-llm.js';
import { hashToken, randomToken } from '../src/server/crypto.js';

async function tool(t: TestServer, taskId: string, role: string, token: string, name: string, args: Record<string, unknown> = {}): Promise<any> {
  const r = await t.request('POST', `/internal/agent/tools/${name}`, { taskId, role, toolName: name, args }, { token: null, headers: { 'x-agent-token': token } });
  assert.equal(r.status, 200, `${name} HTTP ${r.status}`);
  return r.data;
}

test('0.1.1 planner: model-proposal validation, semantic near-duplicate prevention, attempt cap, context scoring and unseeded coverage-gap finish gate', { timeout: 30000 }, async () => {
  const t = await startTestServer();
  try {
    const project = await t.api('POST', '/api/projects', { name: 'Planner hardening 0.1.1' });
    const task = await t.api('POST', '/api/tasks', { projectId: project.id, title: 'Planner validation task', targets: ['http://127.0.0.1:1'], scope: [{ type: 'url', value: 'http://127.0.0.1:1' }], authorized: true, authorizationNote: 'owned local test', allowStateChanges: true, maxTurns: 30 });
    t.platform.tasks.update(task.id, { status: 'running', phase: 'testing', startedAt: new Date().toISOString() });
    const plannerTok = randomToken(24);
    t.platform.tasks.createAgentSession(task.id, 'planner', hashToken(plannerTok), 'planner', { purpose: 'planner' });

    // Deterministic proposal validation: unknown specialist, out-of-scope target, malformed priority/max_attempts.
    const badSpec = await tool(t, task.id, 'planner', plannerTok, 'drift_planner', { action: 'intent', title: 'Unknown specialist proposal', target: '/api/demo', specialist: 'evil-specialist' });
    assert.equal(badSpec.ok, false);
    assert.match(badSpec.text, /unknown specialist/i);
    const badScope = await tool(t, task.id, 'planner', plannerTok, 'drift_planner', { action: 'intent', title: 'Out of scope proposal', target: 'http://evil.example.test/api/admin/users', specialist: 'authz' });
    assert.equal(badScope.ok, false);
    assert.match(badScope.text, /outside task scope|scope/i);
    const badPriority = await tool(t, task.id, 'planner', plannerTok, 'drift_planner', { action: 'hypothesis', hypothesis: 'A falsifiable hypothesis for validation', priority: 'not-a-number' });
    assert.equal(badPriority.ok, false);
    assert.match(badPriority.text, /priority/i);
    const badAttempts = await tool(t, task.id, 'planner', plannerTok, 'drift_planner', { action: 'intent', title: 'Bad max attempts', target: '/api/demo', max_attempts: 0 });
    assert.equal(badAttempts.ok, false);
    assert.match(badAttempts.text, /max_attempts/i);

    // Semantic near-duplicate prevention: different numeric ids and IDOR/BOLA synonyms on the same canonical path/class family.
    const first = await tool(t, task.id, 'planner', plannerTok, 'drift_planner', { action: 'intent', title: 'Check order access controls for cross-user reads', target: '/api/orders/42', vuln_class: 'idor', specialist: 'authz', priority: 1 });
    assert.equal(first.ok, true, first.text);
    assert.equal(first.data.duplicate, false);
    const near = await tool(t, task.id, 'planner', plannerTok, 'drift_planner', { action: 'intent', title: 'Probe another order object authorization boundary', target: '/api/orders/99', vuln_class: 'bola', specialist: 'authz', priority: 1 });
    assert.equal(near.ok, true, near.text);
    assert.equal(near.data.duplicate, true, 'same canonical object path + authz class family is deduped');
    assert.equal(near.data.node.id, first.data.node.id);
    const addDup = await tool(t, task.id, 'planner', plannerTok, 'drift_planner', { action: 'add', title: 'Check order access controls for cross-user reads', target: '/api/orders/42', vuln_class: 'idor', specialist: 'authz', priority: 1 });
    assert.equal(addDup.ok, true, addDup.text);
    assert.equal(addDup.data.id, first.data.node.id, 'action=add shares semantic dedupe instead of bypassing it');
    assert.match(addDup.text, /duplicate/i);

    // Closed-hypothesis discipline includes paraphrases, not just exact direction strings.
    const hyp = await tool(t, task.id, 'planner', plannerTok, 'drift_planner', { action: 'hypothesis', hypothesis: 'Coupon stacking allows discount beyond the intended limit', target: '/api/coupons/apply', vuln_class: 'business_logic', specialist: 'business-logic', priority: 1 });
    assert.equal(hyp.ok, true, hyp.text);
    const closed = await tool(t, task.id, 'planner', plannerTok, 'drift_planner', { action: 'hypothesis', id: hyp.data.id, status: 'closed', close_reason: 'Tested stacked coupons with controls; server enforced single-use limit.' });
    assert.equal(closed.ok, true, closed.text);
    const eventsAfterClose = t.platform.tasks.listEvents(task.id, { limit: 200, order: 'desc' });
    assert.ok(eventsAfterClose.some((e) => e.type === 'planner_trigger' && (e.data?.trigger === 'hypothesis_falsified')), 'closing a hypothesis automatically fires hypothesis_falsified trigger');
    const paraphraseClosed = await tool(t, task.id, 'planner', plannerTok, 'drift_planner', { action: 'intent', title: 'Retry coupon stacking discount abuse', target: '/api/coupons/apply', vuln_class: 'business_logic', specialist: 'business-logic' });
    assert.equal(paraphraseClosed.ok, false, 'paraphrased direction colliding with closed hypothesis must not create duplicate work');
    assert.match(paraphraseClosed.text, /closed hypothesis/i);

    // Max-attempt enforcement in claimIntent and autoDispatchPlan.
    const bounded = await tool(t, task.id, 'planner', plannerTok, 'drift_planner', { action: 'intent', title: 'Check payment race invariant', target: '/api/payments/1', vuln_class: 'race_condition', specialist: 'business-logic', priority: 1, max_attempts: 2 });
    assert.equal(bounded.ok, true, bounded.text);
    const boundedId = bounded.data.node.id;
    const c1 = await tool(t, task.id, 'planner', plannerTok, 'drift_planner', { action: 'claim', id: boundedId, worker: 'w1' });
    assert.equal(c1.ok, true, c1.text);
    assert.equal(c1.data.attempts, 1);
    const f1 = await tool(t, task.id, 'planner', plannerTok, 'drift_planner', { action: 'fail', id: boundedId, claim_token: c1.data.claimToken, error: 'transient worker failure' });
    assert.equal(f1.ok, true);
    assert.equal(f1.data.retryable, true);
    assert.equal(f1.data.node.status, 'open');
    const c2 = await tool(t, task.id, 'planner', plannerTok, 'drift_planner', { action: 'claim', id: boundedId, worker: 'w2' });
    assert.equal(c2.ok, true, c2.text);
    assert.equal(c2.data.attempts, 2);
    const f2 = await tool(t, task.id, 'planner', plannerTok, 'drift_planner', { action: 'fail', id: boundedId, claim_token: c2.data.claimToken, error: 'final worker failure' });
    assert.equal(f2.ok, true);
    assert.equal(f2.data.retryable, false);
    assert.equal(f2.data.node.status, 'failed');
    const c3 = await tool(t, task.id, 'planner', plannerTok, 'drift_planner', { action: 'claim', id: boundedId, worker: 'w3' });
    assert.equal(c3.ok, false);
    assert.match(c3.text, /exhausted max attempts/i);
    const taskRow = t.platform.tasks.get(task.id)!;
    const dispatchable = t.platform.planner.autoDispatchPlan(taskRow, 6, { seed: false });
    assert.ok(!dispatchable.some((x) => x.node.id === boundedId), 'exhausted failed node is not dispatched again');

    // Per-session model proposal budget (8 active model-proposed nodes per planner run).
    let created = 0;
    let budgetError = '';
    const labels = ['alpha', 'bravo', 'charlie', 'delta', 'echo', 'foxtrot', 'golf', 'hotel', 'india'];
    for (const label of labels) {
      const res = await tool(t, task.id, 'planner', plannerTok, 'drift_planner', { action: 'intent', title: `Planner model budget probe ${label}`, target: `/svc-${label}.test/item-${label}`, vuln_class: 'xss', specialist: 'web', priority: 2 });
      if (res.ok && !res.data?.duplicate) created++;
      else { budgetError = String(res.text); break; }
    }
    assert.equal(created, 7, 'one existing active planner node + seven new nodes fills the per-cycle budget of eight');
    assert.match(budgetError, /proposal budget/i);

    // Context-aware score signals: confidence/cost/novelty are derived, not static kind constants.
    const cheap = t.platform.planner.addIntent(taskRow, { title: 'Cheap GET baseline probe', target: '/svc-cheap/read', vulnClass: 'info_disclosure', specialist: 'web', priority: 2, kind: 'intent', metadata: { confidence: 'low' }, createdBy: 'test' });
    const expensive = t.platform.planner.addIntent(taskRow, { title: 'Mutating multi-identity payment race probe', target: '/svc-expensive/transfer', vulnClass: 'race_condition', specialist: 'business-logic', priority: 1, kind: 'intent', metadata: { method: 'POST', estimatedRequests: 40, requiresMultiIdentity: true, confidence: 'high' }, createdBy: 'test' });
    assert.ok(cheap.node && expensive.node);
    const scored = t.platform.planner.scoreFrontier(taskRow);
    const cheapScore = scored.find((x) => x.node.id === cheap.node!.id)!;
    const expensiveScore = scored.find((x) => x.node.id === expensive.node!.id)!;
    assert.ok(cheapScore && expensiveScore);
    assert.ok(expensiveScore.cost > cheapScore.cost, 'mutating multi-request multi-identity work has higher cost');
    assert.ok(expensiveScore.confidence > cheapScore.confidence, 'confidence derived from evidence/uncertainty metadata');
    assert.ok(cheapScore.novelty >= 0 && cheapScore.novelty <= 100);
    assert.ok(expensiveScore.rationale.some((r) => /cost/i.test(r)));

    // Unique-specialist dispatch selection across similar same-specialist nodes.
    const dispatchTask = await t.api('POST', '/api/tasks', { projectId: project.id, title: 'Dispatch uniqueness task', targets: ['http://127.0.0.1:1'], scope: [{ type: 'url', value: 'http://127.0.0.1:1' }], authorized: true, authorizationNote: 'owned local test', allowStateChanges: true, maxTurns: 20 });
    t.platform.tasks.update(dispatchTask.id, { status: 'running', phase: 'testing', startedAt: new Date().toISOString() });
    const dt = t.platform.tasks.get(dispatchTask.id)!;
    t.platform.planner.addIntent(dt, { title: 'Web target A', target: '/api/a', vulnClass: 'xss', specialist: 'web', priority: 1, kind: 'operator_focus' });
    t.platform.planner.addIntent(dt, { title: 'Web target B', target: '/api/b', vulnClass: 'csrf', specialist: 'web', priority: 1, kind: 'operator_focus' });
    t.platform.planner.addIntent(dt, { title: 'API target C', target: '/api/c', vulnClass: 'authz', specialist: 'api', priority: 1, kind: 'operator_focus' });
    const selected = t.platform.planner.autoDispatchPlan(dt, 3, { seed: false });
    assert.equal(selected.length, 2);
    assert.equal(new Set(selected.map((x) => x.node.specialist)).size, selected.length, 'one item per specialist per dispatch batch');

    // Finish gate catches high-value coverage gaps even before planner.seed() has created nodes.
    const gapTask = await t.api('POST', '/api/tasks', { projectId: project.id, title: 'Unseeded coverage gap finish gate', targets: ['http://127.0.0.1:1'], scope: [{ type: 'url', value: 'http://127.0.0.1:1' }], authorized: true, authorizationNote: 'owned local test', allowStateChanges: true, maxTurns: 20 });
    t.platform.tasks.update(gapTask.id, { status: 'running', phase: 'testing', startedAt: new Date().toISOString() });
    t.platform.coverage.upsert({ taskId: gapTask.id, endpoint: '/api/admin/users', method: 'GET', vulnClass: 'http', identity: 'assessment', status: 'tested', waiverReason: 'coverage fixture without captured traffic for finish-gate test' });
    assert.equal(t.platform.exploration.list(gapTask.id, { limit: 100 }).length, 0, 'no exploration nodes seeded yet');
    const gapRow = t.platform.tasks.get(gapTask.id)!;
    const blockers = t.platform.planner.finishBlockers(gapRow);
    assert.ok(blockers.coverageGaps.some((g) => g.endpoint === '/api/admin/users' && g.missingClasses.length > 0), 'finish blockers include unseeded high-value coverage gaps');
    const aTok = randomToken(24);
    t.platform.tasks.setAgentAuth(gapTask.id, hashToken(aTok), 'assessment');
    const early = await tool(t, gapTask.id, 'assessment', aTok, 'drift_finish', { summary: 'Trying to finish while coverage gaps remain unprocessed.', coverage: ['mapped endpoint'], unresolved: [] });
    assert.equal(early.ok, false);
    assert.match(early.text, /coverage gap/i);
    const narrativeOnly = await tool(t, gapTask.id, 'assessment', aTok, 'drift_finish', { summary: 'Finished with narrative-only acknowledgement of deferred coverage gaps.', coverage: ['mapped endpoint'], unresolved: ['Admin user authorization classes intentionally deferred'] });
    assert.equal(narrativeOnly.ok, false, 'narrative acknowledgement alone must not bypass explicit blocker handles');
    const waiverList = blockers.coverageGaps.map((g) => ({ blocker: `coverage:${g.method} ${g.endpoint}`, reason: 'Admin user authorization classes intentionally deferred to a follow-up task.' }));
    const ack = await tool(t, gapTask.id, 'assessment', aTok, 'drift_finish', { summary: 'Finished with explicit blocker-bound waivers for deferred coverage gaps.', coverage: ['mapped endpoint'], unresolved: ['Admin user authorization classes intentionally deferred'], waivers: waiverList });
    assert.equal(ack.ok, true, ack.text);
  } finally { await t.close(); }
});

test('0.1.1 autonomous worker: thrown/failed specialist dispatch uses failIntent, reopens for retry, then stops at maxAttempts', { timeout: 30000 }, async () => {
  const t = await startTestServer();
  try {
    t.platform.settings.save({ plannerUseLlm: false, autonomousPlanning: true, plannerMaxCycles: 10, maxParallelSpecialists: 2 });
    const project = await t.api('POST', '/api/projects', { name: 'Worker failure accounting' });
    const task = await t.api('POST', '/api/tasks', { projectId: project.id, title: 'Worker failure task', targets: ['http://127.0.0.1:1'], scope: [{ type: 'url', value: 'http://127.0.0.1:1' }], authorized: true, authorizationNote: 'owned local test', allowStateChanges: true, maxTurns: 30, autonomy: 'autonomous' });
    t.platform.tasks.update(task.id, { status: 'running', phase: 'testing', startedAt: new Date().toISOString() });
    const row = t.platform.tasks.get(task.id)!;
    const res = t.platform.planner.addIntent(row, { title: 'Retry accounting for failing authz worker', target: '/api/admin/users/1', vulnClass: 'authz', specialist: 'authz', priority: 1, maxAttempts: 2, kind: 'operator_focus', createdBy: 'operator' });
    assert.ok(res.node);
    const nodeId = res.node!.id;
    const orch = t.platform.orchestrator as any;
    orch.delegate = async () => ({ ok: false, text: 'simulated specialist process crash', error: 'simulated specialist process crash' });
    await orch.runAutonomousPlannerCycle(task.id);
    const node = t.platform.exploration.get(nodeId)!;
    assert.equal(node.status, 'failed', 'failure retried once then terminal failed instead of blocked/done');
    assert.equal(node.attempts, 2);
    assert.match(String(node.metadata.lastError ?? ''), /simulated specialist process crash/);
    assert.equal(node.metadata.retryable, false);
    const events = t.platform.tasks.listEvents(task.id, { limit: 300, order: 'asc' });
    const dispatched = events.filter((e) => e.type === 'autonomous_plan_dispatched' && e.data?.nodeId === nodeId);
    assert.equal(dispatched.length, 2, 'retry consumed exactly one additional attempt');
    assert.ok(dispatched.every((e) => e.data?.ok === false));
    assert.equal(dispatched[0]!.data?.status, 'open');
    assert.equal(dispatched[0]!.data?.retryable, true);
    assert.equal(dispatched[1]!.data?.status, 'failed');
    assert.equal(dispatched[1]!.data?.retryable, false);
    assert.ok(!t.platform.planner.autoDispatchPlan(t.platform.tasks.get(task.id)!, 4, { seed: false }).some((x) => x.node.id === nodeId));
    assert.equal(t.platform.planner.claimIntent(t.platform.tasks.get(task.id)!, nodeId, 'late-worker').ok, false);
    t.platform.tasks.update(task.id, { status: 'completed', endedAt: new Date().toISOString() });
  } finally { await t.close(); }
});

test('0.1.1 autonomous planner: real bounded parallel specialist sessions, same-specialist collision protection, cycle cap and automatic event triggers', { timeout: 90000 }, async () => {
  const lab = createLab(); await lab.start();
  const mock = createMockLlm({ expectedKey: 'mock-secret-key', labUrl: lab.url, delayMs: 35 } as any);
  await mock.start();
  const t = await startTestServer();
  try {
    const provider = await addMockProvider(t, mock.url, { makeDefault: true });
    await t.api('POST', `/api/providers/${provider.id}/test`, {});
    await t.api('PUT', '/api/settings', { plannerUseLlm: false, autonomousPlanning: true, plannerMaxCycles: 1, maxParallelSpecialists: 2 });
    const project = await t.api('POST', '/api/projects', { name: 'Parallel planner 0.1.1' });
    const task = await t.api('POST', '/api/tasks', { projectId: project.id, title: 'Parallel autonomous dispatch', targets: [lab.url], authorized: true, authorizationNote: 'owned lab', allowStateChanges: true, maxTurns: 50, providerId: provider.id, autonomy: 'autonomous' });
    t.platform.tasks.update(task.id, { status: 'running', phase: 'testing', startedAt: new Date().toISOString() });
    const row = t.platform.tasks.get(task.id)!;
    const web = t.platform.planner.addIntent(row, { title: 'Operator focus web XSS review', target: `${lab.url}/search`, vulnClass: 'xss', specialist: 'web', priority: 1, kind: 'operator_focus', createdBy: 'operator' });
    const api = t.platform.planner.addIntent(row, { title: 'Operator focus API authorization review', target: `${lab.url}/api/users/2`, vulnClass: 'authz', specialist: 'api', priority: 1, kind: 'operator_focus', createdBy: 'operator' });
    assert.ok(web.node && api.node);
    const orch = t.platform.orchestrator as any;
    await orch.runAutonomousPlannerCycle(task.id);

    const events = t.platform.tasks.listEvents(task.id, { limit: 500, order: 'asc' });
    const cycleEvents = events.filter((e) => e.type === 'autonomous_plan_cycle');
    assert.equal(cycleEvents.length, 1, 'plannerMaxCycles=1 cap respected');
    const items = cycleEvents[0]!.data?.items as Array<{ nodeId: string; specialist: string }>;
    assert.equal(items.length, 2);
    assert.deepEqual(new Set(items.map((i) => i.specialist)), new Set(['web', 'api']));
    const cycles = t.platform.plannerCycles.list(task.id, 20);
    assert.equal(cycles.length, 1, 'cycle ledger respects maxCycles cap');
    assert.equal(cycles[0]!.selected.length, 2);

    const started = events.filter((e) => e.type === 'delegation_started' && ['web', 'api'].includes(String(e.data?.specialist)));
    const completed = events.filter((e) => e.type === 'delegation_completed' && ['web', 'api'].includes(String(e.data?.specialist)));
    assert.equal(started.length, 2);
    assert.equal(completed.length, 2);
    assert.ok(started[0]!.id < started[1]!.id || started[1]!.id < started[0]!.id);
    assert.ok(Math.max(started[0]!.id, started[1]!.id) < Math.min(completed[0]!.id, completed[1]!.id), 'different specialists overlap in real parallel Pi sessions instead of being serialized by a task-wide delegate lock');
    const dispatched = events.filter((e) => e.type === 'autonomous_plan_dispatched');
    assert.equal(dispatched.length, 2);
    assert.ok(dispatched.every((e) => e.data?.ok === true && e.data?.status === 'done'));
    // Specialist work after lead finish is permitted to call tools/save findings in autonomous planning.
    const specialistFindings = t.platform.findings.list({ taskId: task.id, limit: 100 }).filter((f) => String(f.source).startsWith('specialist:'));
    assert.ok(specialistFindings.length >= 1, 'dispatched specialist saved a real candidate finding through the gateway');
    // Automatic triggers were invoked/recorded by gateway + orchestrator paths and queued for next replanning cycle.
    const triggers = new Set(events.filter((e) => e.type === 'planner_trigger').map((e) => String(e.data?.trigger)));
    for (const trigger of ['new_endpoint', 'candidate_created', 'specialist_report']) assert.ok(triggers.has(trigger), `automatic planner trigger ${trigger} recorded`);
    assert.ok(events.some((e) => e.type === 'autonomous_planner_completed' && Number(e.data?.cycles) === 1));
    // Both nodes finalized done with claim tokens cleared.
    for (const id of [web.node!.id, api.node!.id]) {
      const n = t.platform.exploration.get(id)!;
      assert.equal(n.status, 'done');
      assert.equal(n.attempts, 1);
      assert.equal(n.claimToken, null);
      assert.equal(n.metadata.plannerScore !== undefined, true);
    }
    // Same-specialist concurrent delegate calls are serialized (different specialists above ran in parallel).
    const priorMax = Math.max(...events.map((e) => e.id));
    const leadSession = { id: 'test-lead', role: 'assessment' as const, name: 'lead' };
    await Promise.all([
      orch.delegate(row, leadSession, { specialist: 'web', assignment: 'Review /search reflection behavior with baseline controls and report.', max_turns: 4 }),
      orch.delegate(row, leadSession, { specialist: 'web', assignment: 'Check /search output encoding behavior with payload control and report.', max_turns: 4 }),
    ]);
    const after = t.platform.tasks.listEvents(task.id, { limit: 500, order: 'asc' }).filter((e) => e.id > priorMax);
    const webStarts = after.filter((e) => e.type === 'delegation_started' && e.data?.specialist === 'web');
    const webEnds = after.filter((e) => e.type === 'delegation_completed' && e.data?.specialist === 'web');
    assert.equal(webStarts.length, 2);
    assert.equal(webEnds.length, 2);
    assert.ok(webStarts[1]!.id > webEnds[0]!.id, 'same-specialist delegate invocations do not overlap');
    t.platform.tasks.update(task.id, { status: 'completed', endedAt: new Date().toISOString() });
  } finally { await t.close(); await mock.close(); await lab.close(); }
});
