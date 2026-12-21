import test from 'node:test';
import assert from 'node:assert/strict';
import { startTestServer, addMockProvider, waitFor, type TestServer } from './helpers/harness.js';
import { createLab } from './helpers/lab.js';
import { createMockLlm } from './helpers/mock-llm.js';
import { ChatIntentEngine } from '../src/server/services/chat-intents.js';
import { nowIso } from '../src/server/crypto.js';

function addPromoted(t: TestServer, task: any, title: string, category: string, endpoint: string): string {
  const f = t.platform.findings.create({
    taskId: task.id, projectId: task.projectId, title, category, severity: 'high', confidence: 'high',
    description: `Verified ${category} issue on ${endpoint} with reproducible security impact in the authorized lab.`,
    impact: 'Concrete unauthorized data/action impact demonstrated with controls.', remediation: 'Apply server-side control.',
    endpoint, method: 'GET', parameter: 'q', reproductionSteps: ['Baseline request', 'Attack request demonstrating impact'],
  });
  const tr = t.platform.traffic.add({ taskId: task.id, role: 'assessment', method: 'GET', url: endpoint, requestHeaders: {}, requestBody: null, status: 200, responseHeaders: { 'content-type': 'application/json' }, responseBody: '{"secret":"x"}', responseTruncated: false, durationMs: 3, error: null });
  t.platform.findings.addEvidence(f.id, task.id, { kind: 'traffic', title: 'Verified evidence', trafficId: tr.id, contentText: 'evidence' });
  t.platform.findings.update(f.id, { verificationStatus: 'confirmed', lifecycle: 'promoted', promotedAt: nowIso(), policyEligible: true });
  return f.id;
}

test('0.2.0 chat parsing: ambiguity objects for distinct targets / missing or multiple retest findings; pause+resume follows textual order; multi-intent actions recognized', () => {
  const engine = new ChatIntentEngine();
  const multiTarget = engine.parse('Start hunting on http://127.0.0.1:4100 and http://127.0.0.1:4101', {});
  assert.equal(multiTarget.entities.ambiguity?.type, 'multiple_targets');
  assert.deepEqual(multiTarget.entities.ambiguousTargets, ['http://127.0.0.1:4100', 'http://127.0.0.1:4101']);
  assert.equal(multiTarget.contextResolution.resolvedTarget, null);
  assert.equal(multiTarget.entities.ambiguity?.options?.length, 2);

  const retestMissing = engine.parse('Retest that finding with fresh evidence', { taskId: 'tsk_0123456789abcdef' });
  assert.equal(retestMissing.primary.intent, 'retest');
  assert.equal(retestMissing.entities.ambiguity?.type, 'retest_missing_finding');
  assert.equal(retestMissing.entities.findingIds.length, 0);

  const retestKnown = engine.parse('Retest that finding with fresh evidence', { taskId: 'tsk_0123456789abcdef', lastFindingId: 'fnd_aaaaaaaaaaaaaaaa' });
  assert.equal(retestKnown.entities.ambiguity, undefined);
  assert.deepEqual(retestKnown.entities.findingIds, ['fnd_aaaaaaaaaaaaaaaa']);

  const retestMany = engine.parse('Retest findings fnd_aaaaaaaaaaaaaaaa and fnd_bbbbbbbbbbbbbbbb', { taskId: 'tsk_0123456789abcdef' });
  assert.equal(retestMany.entities.ambiguity?.type, 'retest_multiple_findings');
  assert.equal(retestMany.entities.findingIds.length, 2);

  const resumeThenPause = engine.parse('Resume the assessment and pause it', { taskId: 'tsk_0123456789abcdef', taskStatus: 'paused' });
  assert.deepEqual(resumeThenPause.intents.map((i) => i.intent), ['resume', 'pause']);
  assert.equal(resumeThenPause.primary.intent, 'resume');
  const pauseThenResume = engine.parse('Pause the assessment and resume it', { taskId: 'tsk_0123456789abcdef', taskStatus: 'running' });
  assert.deepEqual(pauseThenResume.intents.map((i) => i.intent), ['pause', 'resume']);
  assert.equal(pauseThenResume.primary.intent, 'pause');

  const chainStatus = engine.parse('Check whether findings fnd_aaaaaaaaaaaaaaaa and fnd_bbbbbbbbbbbbbbbb can be chained and show status', { taskId: 'tsk_0123456789abcdef' });
  assert.ok(chainStatus.intents.some((i) => i.intent === 'chain'));
  assert.ok(chainStatus.intents.some((i) => i.intent === 'status'));
  assert.equal(chainStatus.primary.intent, 'chain');

  const stopPause = engine.parse('Pause and stop this assessment', { taskId: 'tsk_0123456789abcdef' });
  assert.equal(stopPause.primary.intent, 'stop');
  assert.ok(stopPause.intents.some((i) => i.intent === 'pause'));
});

test('0.2.0 chat clarification: multiple targets select nothing; retest without finding context clarifies; chain analysis clarifies missing/multiple/ambiguous components and never fabricates', { timeout: 60000 }, async () => {
  const t = await startTestServer();
  try {
    const project = await t.api('POST', '/api/projects', { name: 'Chat 0.2 clarification' });
    const task = await t.api('POST', '/api/tasks', { projectId: project.id, title: 'Ambiguous chain task', targets: ['http://127.0.0.1:4100'], scope: [{ type: 'url', value: 'http://127.0.0.1:4100' }], authorized: true, authorizationNote: 'owned local lab', allowStateChanges: true, maxTurns: 10 });
    const f1 = addPromoted(t, task, 'Finding one', 'xss', 'http://127.0.0.1:4100/one');
    const f2 = addPromoted(t, task, 'Finding two', 'bola', 'http://127.0.0.1:4100/two');
    const f3 = addPromoted(t, task, 'Finding three', 'csrf', 'http://127.0.0.1:4100/three');
    t.platform.tasks.update(task.id, { status: 'completed', phase: 'complete', endedAt: nowIso() });

    // Multiple distinct targets -> clarification and no task created.
    const convTargets = await t.api('POST', '/api/conversations', { title: 'Ambiguous targets' });
    const tasksBefore = (await t.api('GET', '/api/tasks')).length;
    const ambiguousTargets = await t.api('POST', `/api/conversations/${convTargets.id}/messages`, { content: 'Start hunting on http://127.0.0.1:4100 and http://127.0.0.1:4101. Scope includes both. This is my authorized lab.' });
    assert.equal(ambiguousTargets.status, 'clarification_required');
    assert.equal(ambiguousTargets.ambiguity.type, 'multiple_targets');
    assert.equal(ambiguousTargets.ambiguity.options.length, 2);
    assert.match(ambiguousTargets.assistantMessage.content, /multiple distinct targets/i);
    assert.match(ambiguousTargets.assistantMessage.content, /did not silently choose/i);
    assert.equal((await t.api('GET', '/api/tasks')).length, tasksBefore);
    assert.equal(ambiguousTargets.conversation.taskId, null);

    // Retest without finding context -> clarification, listing available verified findings; no retest task created.
    const conv = await t.api('POST', '/api/conversations', { title: 'Linked task conversation' });
    t.platform.conversations.update(conv.id, { taskId: task.id, context: { target: task.target, taskId: task.id } });
    const beforeRetestTasks = (await t.api('GET', '/api/tasks')).length;
    const missingRetest = await t.api('POST', `/api/conversations/${conv.id}/messages`, { content: 'Retest that finding with fresh evidence' });
    assert.equal(missingRetest.status, 'clarification_required');
    assert.equal(missingRetest.ambiguity.type, 'retest_missing_finding');
    assert.equal(missingRetest.ambiguity.options.length, 3);
    assert.match(missingRetest.assistantMessage.content, new RegExp(f1));
    assert.equal((await t.api('GET', '/api/tasks')).length, beforeRetestTasks);
    const multiRetest = await t.api('POST', `/api/conversations/${conv.id}/messages`, { content: `Retest findings ${f1} and ${f2}` });
    assert.equal(multiRetest.status, 'clarification_required');
    assert.equal(multiRetest.ambiguity.type, 'retest_multiple_findings');

    // Chain ambiguity cases: >2 promoted with no IDs, one ID only, three IDs -> clarification; no chain fabricated.
    const ambiguousChain = await t.api('POST', `/api/conversations/${conv.id}/messages`, { content: 'Check whether my verified findings can be chained' });
    assert.equal(ambiguousChain.status, 'clarification_required');
    assert.equal(ambiguousChain.ambiguity.type, 'chain_context');
    assert.equal(ambiguousChain.ambiguity.options.length, 3);
    assert.match(ambiguousChain.assistantMessage.content, /did not silently select/i);
    assert.equal(t.platform.chains.list({ taskId: task.id, limit: 50 }).length, 0);
    const oneChain = await t.api('POST', `/api/conversations/${conv.id}/messages`, { content: `Check whether finding ${f1} can be chained` });
    assert.equal(oneChain.status, 'clarification_required');
    assert.ok(oneChain.ambiguity.options.includes(f2) && oneChain.ambiguity.options.includes(f3));
    const threeChain = await t.api('POST', `/api/conversations/${conv.id}/messages`, { content: `Check whether findings ${f1}, ${f2} and ${f3} can be chained` });
    assert.equal(threeChain.status, 'clarification_required');
    assert.deepEqual(threeChain.ambiguity.options.sort(), [f1, f2, f3].sort());
    assert.equal(t.platform.chains.list({ taskId: task.id, limit: 50 }).length, 0);

    // Explicit pair on a completed task -> proposed hypothesis only (never verified without fresh evidence).
    const pairChain = await t.api('POST', `/api/conversations/${conv.id}/messages`, { content: `Check whether findings ${f1} and ${f2} can be chained` });
    assert.equal(pairChain.status, 'chain_proposed_inactive');
    assert.equal(pairChain.chain.status, 'proposed');
    assert.match(pairChain.assistantMessage.content, /NOT verified/i);
    assert.deepEqual(pairChain.chain.componentFindingIds.slice().sort(), [f1, f2].sort());
    assert.ok(t.platform.chains.list({ taskId: task.id, limit: 50 }).some((c) => c.id === pairChain.chain.id));

    // Insufficient findings (only one promoted) -> honest insufficient_findings.
    const taskIns = await t.api('POST', '/api/tasks', { projectId: project.id, title: 'Single finding chain task', targets: ['http://127.0.0.1:4100'], scope: [{ type: 'url', value: 'http://127.0.0.1:4100' }], authorized: true, authorizationNote: 'owned local lab', maxTurns: 10 });
    addPromoted(t, taskIns, 'Only finding', 'xss', 'http://127.0.0.1:4100/only');
    t.platform.tasks.update(taskIns.id, { status: 'completed', phase: 'complete', endedAt: nowIso() });
    const convIns = await t.api('POST', '/api/conversations', { title: 'Insufficient chain' });
    t.platform.conversations.update(convIns.id, { taskId: taskIns.id, context: { target: taskIns.target, taskId: taskIns.id } });
    const insufficient = await t.api('POST', `/api/conversations/${convIns.id}/messages`, { content: 'Check whether my verified findings can be chained' });
    assert.equal(insufficient.status, 'insufficient_findings');
    assert.equal(insufficient.promoted, 1);
  } finally { await t.close(); }
});

test('0.2.0 chat multi-intent execution: pause/resume/stop/cancel/retest/chain combine coherently with status/steer, conflicts are explicit, and action state is verified', { timeout: 120000 }, async () => {
  const lab = createLab(); await lab.start();
  const mock = createMockLlm({ expectedKey: 'mock-secret-key', labUrl: lab.url, delayMs: 500 }); await mock.start();
  const t = await startTestServer();
  try {
    const provider = await addMockProvider(t, mock.url, { makeDefault: true });
    await t.api('POST', `/api/providers/${provider.id}/test`, {});
    const project = await t.api('POST', '/api/projects', { name: 'Chat 0.2 multi-intent' });

    // 1) Pause + status on a live mock task, then resume + steer, then cancel + status.
    const task = await t.api('POST', '/api/tasks', { projectId: project.id, title: 'Multi-intent live task', targets: [lab.url], scope: [{ type: 'url', value: lab.url }], authorized: true, authorizationNote: 'owned local lab', allowStateChanges: true, maxTurns: 25, autonomy: 'guided' });
    await t.api('POST', `/api/tasks/${task.id}/start`, {});
    await waitFor(async () => { const x = await t.api('GET', `/api/tasks/${task.id}`); return x.status === 'running' ? x : null; }, { timeoutMs: 15000, intervalMs: 100, label: 'task running' });
    const conv = await t.api('POST', '/api/conversations', { title: 'Multi-intent controls' });
    t.platform.conversations.update(conv.id, { taskId: task.id, status: 'task_running', context: { target: task.target, taskId: task.id } });

    const paused = await t.api('POST', `/api/conversations/${conv.id}/messages`, { content: 'Pause and show status' });
    assert.equal(paused.status, 'paused');
    assert.equal(paused.task.status, 'paused');
    assert.match(paused.assistantMessage.content, /Paused task/i);
    assert.match(paused.assistantMessage.content, /Verified\/reportable findings/i);
    assert.ok((paused.secondaryIntentResults ?? []).some((r: any) => r.intent === 'status' && r.ok));
    assert.equal((await t.api('GET', `/api/tasks/${task.id}`)).status, 'paused');

    mock.state.delayMs = 150;
    const resumed = await t.api('POST', `/api/conversations/${conv.id}/messages`, { content: 'Resume and focus on API authorization' });
    assert.equal(resumed.status, 'resumed');
    assert.equal(resumed.task.status, 'running');
    assert.match(resumed.assistantMessage.content, /Resumed task/i);
    assert.match(resumed.assistantMessage.content, /Secondary intent — focus assigned/i);
    const steerResult = (resumed.secondaryIntentResults ?? []).find((r: any) => r.intent === 'steer');
    assert.ok(steerResult?.ok, JSON.stringify(resumed.secondaryIntentResults));
    assert.equal(steerResult.specialist, 'authz');
    const steeredTask = await t.api('GET', `/api/tasks/${task.id}`);
    assert.match(steeredTask.instructions, /Operator steer/);
    const exp = await t.api('GET', `/api/tasks/${task.id}/exploration`);
    assert.ok(exp.nodes.some((n: any) => n.kind === 'operator_focus' && n.specialist === 'authz' && /API authorization/i.test(n.title)));

    mock.state.delayMs = 0;
    const canceled = await t.api('POST', `/api/conversations/${conv.id}/messages`, { content: 'Cancel and show status' });
    assert.equal(canceled.status, 'canceled');
    assert.equal(canceled.task.status, 'canceled');
    assert.match(canceled.assistantMessage.content, /Canceled task/i);
    assert.match(canceled.assistantMessage.content, /Verified\/reportable findings/i);
    assert.ok((canceled.secondaryIntentResults ?? []).some((r: any) => r.intent === 'status' && r.ok));
    assert.equal((await t.api('GET', `/api/tasks/${task.id}`)).status, 'canceled');

    // 2) Stop + status on a running task without an active Pi run; pause secondary is skipped as superseded.
    const dummy = await t.api('POST', '/api/tasks', { projectId: project.id, title: 'Stop status dummy', targets: [lab.url], scope: [{ type: 'url', value: lab.url }], authorized: true, authorizationNote: 'owned local lab', maxTurns: 10 });
    t.platform.tasks.update(dummy.id, { status: 'running', phase: 'testing', startedAt: nowIso() });
    const convStop = await t.api('POST', '/api/conversations', { title: 'Stop status' });
    t.platform.conversations.update(convStop.id, { taskId: dummy.id, context: { target: dummy.target, taskId: dummy.id } });
    const stopped = await t.api('POST', `/api/conversations/${convStop.id}/messages`, { content: 'Stop and show status' });
    assert.equal(stopped.status, 'stopping');
    assert.match(stopped.assistantMessage.content, /Graceful stop requested/i);
    assert.match(stopped.assistantMessage.content, /Verified\/reportable findings/i);
    assert.ok((stopped.secondaryIntentResults ?? []).some((r: any) => r.intent === 'status' && r.ok));
    await waitFor(async () => { const x = await t.api('GET', `/api/tasks/${dummy.id}`); return ['stopped', 'completed', 'canceled'].includes(x.status) ? x : null; }, { timeoutMs: 10000, intervalMs: 100, label: 'dummy stopped' });

    const dummy2 = await t.api('POST', '/api/tasks', { projectId: project.id, title: 'Pause stop conflict', targets: [lab.url], scope: [{ type: 'url', value: lab.url }], authorized: true, authorizationNote: 'owned local lab', maxTurns: 10 });
    t.platform.tasks.update(dummy2.id, { status: 'running', phase: 'testing', startedAt: nowIso() });
    const convConflict = await t.api('POST', '/api/conversations', { title: 'Pause stop conflict' });
    t.platform.conversations.update(convConflict.id, { taskId: dummy2.id, context: { target: dummy2.target, taskId: dummy2.id } });
    const conflict = await t.api('POST', `/api/conversations/${convConflict.id}/messages`, { content: 'Pause and stop this assessment' });
    assert.equal(conflict.status, 'stopping');
    const pauseSkipped = (conflict.secondaryIntentResults ?? []).find((r: any) => r.intent === 'pause');
    assert.equal(pauseSkipped?.skipped, true);
    assert.match(pauseSkipped?.reason ?? '', /superseded/i);
    assert.match(conflict.assistantMessage.content, /pause skipped/i);
    await waitFor(async () => { const x = await t.api('GET', `/api/tasks/${dummy2.id}`); return ['stopped', 'completed', 'canceled'].includes(x.status) ? x : null; }, { timeoutMs: 10000, intervalMs: 100, label: 'conflict dummy stopped' });

    // 3) Retest finding + status: real retest task starts and completes; status appended; retest context remembered.
    const taskRetest = await t.api('POST', '/api/tasks', { projectId: project.id, title: 'Retest combo source', targets: [lab.url], scope: [{ type: 'url', value: lab.url }], authorized: true, authorizationNote: 'owned local lab', allowStateChanges: true, maxTurns: 20, providerId: provider.id });
    const findingId = addPromoted(t, taskRetest, 'Retest combo finding', 'xss', `${lab.url}/search`);
    t.platform.tasks.update(taskRetest.id, { status: 'completed', phase: 'complete', endedAt: nowIso() });
    const convRetest = await t.api('POST', '/api/conversations', { title: 'Retest plus status' });
    t.platform.conversations.update(convRetest.id, { taskId: taskRetest.id, context: { target: taskRetest.target, taskId: taskRetest.id } });
    const retestCombo = await t.api('POST', `/api/conversations/${convRetest.id}/messages`, { content: `Retest finding ${findingId} and show status` });
    assert.equal(retestCombo.status, 'retest_started');
    assert.match(retestCombo.assistantMessage.content, /Retest requested/i);
    assert.match(retestCombo.assistantMessage.content, /Verified\/reportable findings/i);
    assert.ok((retestCombo.secondaryIntentResults ?? []).some((r: any) => r.intent === 'status' && r.ok));
    const retestTaskId = retestCombo.taskId as string;
    assert.ok(retestTaskId && retestTaskId !== taskRetest.id);
    const retestDone = await waitFor(async () => { const x = await t.api('GET', `/api/tasks/${retestTaskId}`); return ['completed', 'failed', 'canceled', 'stopped'].includes(x.status) ? x : null; }, { timeoutMs: 30000, intervalMs: 150, label: 'retest combo terminal' });
    assert.equal(retestDone.status, 'completed', retestDone.error);
    const findingAfter = await t.api('GET', `/api/findings/${findingId}`);
    assert.ok(findingAfter.retests.length >= 1);
    assert.equal((await t.api('GET', `/api/conversations/${convRetest.id}`)).context.lastFindingId, findingId);

    // 4) Chain pair + status: proposed hypothesis plus status; no verification fabricated.
    const taskChain = await t.api('POST', '/api/tasks', { projectId: project.id, title: 'Chain combo source', targets: ['http://127.0.0.1:4100'], scope: [{ type: 'url', value: 'http://127.0.0.1:4100' }], authorized: true, authorizationNote: 'owned local lab', maxTurns: 10 });
    const c1 = addPromoted(t, taskChain, 'Chain combo one', 'xss', 'http://127.0.0.1:4100/a');
    const c2 = addPromoted(t, taskChain, 'Chain combo two', 'bola', 'http://127.0.0.1:4100/b');
    t.platform.tasks.update(taskChain.id, { status: 'completed', phase: 'complete', endedAt: nowIso() });
    const convChain = await t.api('POST', '/api/conversations', { title: 'Chain plus status' });
    t.platform.conversations.update(convChain.id, { taskId: taskChain.id, context: { target: taskChain.target, taskId: taskChain.id } });
    const chainCombo = await t.api('POST', `/api/conversations/${convChain.id}/messages`, { content: `Check whether findings ${c1} and ${c2} can be chained and show status` });
    assert.equal(chainCombo.status, 'chain_proposed_inactive');
    assert.equal(chainCombo.chain.status, 'proposed');
    assert.match(chainCombo.assistantMessage.content, /NOT verified/i);
    assert.match(chainCombo.assistantMessage.content, /Verified\/reportable findings/i);
    assert.ok((chainCombo.secondaryIntentResults ?? []).some((r: any) => r.intent === 'status' && r.ok));
    assert.equal((await t.api('GET', `/api/conversations/${convChain.id}`)).context.lastChainId, chainCombo.chain.id);
  } finally { await t.close(); await mock.close(); await lab.close(); }
});
