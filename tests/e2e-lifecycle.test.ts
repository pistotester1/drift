import test, { after, before } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import { addMockProvider, startTestServer, waitFor, type TestServer } from './helpers/harness.js';
import { createMockLlm, type MockLlm } from './helpers/mock-llm.js';
import { createLab, type Lab } from './helpers/lab.js';

let lab: Lab;
let mock: MockLlm;
let t: TestServer;
let projectId: string;
let dataDir: string;

async function waitTerminal(taskId: string, timeoutMs = 30000): Promise<any> {
  return waitFor(async () => {
    const task = await t.api('GET', `/api/tasks/${taskId}`);
    return ['completed', 'failed', 'canceled', 'stopped'].includes(task.status) ? task : null;
  }, { timeoutMs, intervalMs: 120, label: `task ${taskId} terminal` });
}

async function createStarted(title: string, extra: Record<string, unknown> = {}): Promise<any> {
  const task = await t.api('POST', '/api/tasks', { projectId, title, targets: [lab.url], authorized: true, authorizationNote: 'Owned local test lab', allowStateChanges: true, maxTurns: 40, ...extra });
  const started = await t.api('POST', `/api/tasks/${task.id}/start`, {});
  return started;
}

before(async () => {
  lab = createLab();
  await lab.start();
  mock = createMockLlm({ expectedKey: 'mock-secret-key', labUrl: lab.url });
  await mock.start();
  t = await startTestServer();
  dataDir = t.dataDir;
  await addMockProvider(t, mock.url, { makeDefault: true });
  const project = await t.api('POST', '/api/projects', { name: 'Lifecycle Project' });
  projectId = project.id;
});
after(async () => {
  mock.state.delayMs = 0;
  await t.close();
  await mock.close();
  await lab.close();
});

test('pause -> app restart -> data & session persist -> resume to completion', async () => {
  mock.state.delayMs = 500;
  const task = await createStarted('Pause and restart test');
  await waitFor(async () => {
    const events = await t.api('GET', `/api/tasks/${task.id}/events?limit=100`);
    return events.some((e: any) => e.type === 'tool_result') || null;
  }, { timeoutMs: 10000, label: 'first tool result before pause' });
  const paused = await t.api('POST', `/api/tasks/${task.id}/pause`, { reason: 'Operator checkpoint' });
  assert.equal(paused.status, 'paused');
  assert.equal(paused.pauseReason, 'Operator checkpoint');
  await waitFor(() => t.platform.orchestrator.activeRunCount() === 0, { timeoutMs: 8000, label: 'active run stopped' });
  const pausedDetail = await t.api('GET', `/api/tasks/${task.id}`);
  assert.ok(pausedDetail.sessionFile, 'Pi session file is persisted');
  assert.equal(fs.existsSync(pausedDetail.sessionFile), true, 'Pi session file exists on disk');
  const beforeRestartEvents = (await t.api('GET', `/api/tasks/${task.id}/events?limit=500`)).length;
  assert.ok(beforeRestartEvents >= 4);
  const checkpointKinds = pausedDetail.checkpoints.map((c: any) => c.kind);
  assert.ok(checkpointKinds.includes('pause'));

  // Simulate a full application restart on the same data directory (server closes; new process/platform object starts).
  await t.close({ keepFiles: true });
  t = await startTestServer({ dataDir });
  const afterRestart = await t.api('GET', `/api/tasks/${task.id}`);
  assert.equal(afterRestart.status, 'paused');
  assert.equal(afterRestart.pauseReason, 'Operator checkpoint');
  assert.equal(afterRestart.sessionFile, pausedDetail.sessionFile);
  assert.ok(afterRestart.checkpoints.length >= pausedDetail.checkpoints.length);
  assert.equal((await t.api('GET', `/api/tasks/${task.id}/events?limit=500`)).length, beforeRestartEvents, 'events survive restart');
  assert.equal((await t.api('GET', '/api/providers')).some((p: any) => p.hasKey), true, 'provider encrypted key survives restart');
  // Still paused? No active run after restart. Resume now.
  mock.state.delayMs = 0;
  const resumed = await t.api('POST', `/api/tasks/${task.id}/resume`, {});
  assert.ok(['running', 'completed'].includes(resumed.status));
  const done = await waitTerminal(task.id);
  assert.equal(done.status, 'completed', `resumed task failed: ${done.error}`);
  assert.equal(done.confirmedCount, 2);
  assert.equal(done.findingsCount, 2);
  const events = await t.api('GET', `/api/tasks/${task.id}/events?limit=500&order=asc`);
  assert.ok(events.some((e: any) => e.type === 'task_paused'));
  assert.ok(events.some((e: any) => e.type === 'task_resumed'));
  assert.ok(events.filter((e: any) => e.type === 'agent_started' && e.source === 'assessment').length >= 2, 'assessment agent resumed in a new Pi process');
});

test('cancel aborts immediately, preserves state and is not overwritten by the agent loop', async () => {
  mock.state.delayMs = 600;
  const task = await createStarted('Cancel test');
  await waitFor(async () => {
    const events = await t.api('GET', `/api/tasks/${task.id}/events?limit=100`);
    return events.some((e: any) => e.type === 'tool_result') || null;
  }, { timeoutMs: 10000, label: 'first tool result before cancel' });
  const canceled = await t.api('POST', `/api/tasks/${task.id}/cancel`, {});
  assert.equal(canceled.status, 'canceled');
  await waitFor(() => t.platform.orchestrator.activeRunCount() === 0, { timeoutMs: 8000, label: 'run killed after cancel' });
  await new Promise((r) => setTimeout(r, 900));
  const fresh = await t.api('GET', `/api/tasks/${task.id}`);
  assert.equal(fresh.status, 'canceled', 'status must remain canceled');
  assert.ok(fresh.endedAt);
  const events = await t.api('GET', `/api/tasks/${task.id}/events?limit=300`);
  assert.ok(events.some((e: any) => e.type === 'task_canceled'));
  assert.equal((await t.api('GET', `/api/reports?task_id=${task.id}`)).length, 0);
  mock.state.delayMs = 0;
});

test('graceful stop asks the agent to finish and checkpoints partial work', async () => {
  mock.state.delayMs = 150;
  const task = await createStarted('Graceful stop test');
  await waitFor(async () => {
    const cur = await t.api('GET', `/api/tasks/${task.id}`);
    return cur.turns >= 2 ? cur : null;
  }, { timeoutMs: 12000, label: 'two turns before stop' });
  const stopping = await t.api('POST', `/api/tasks/${task.id}/stop`, {});
  assert.ok(['stopping', 'stopped', 'completed'].includes(stopping.status), `unexpected status ${stopping.status}`);
  const terminal = await waitTerminal(task.id, 20000);
  assert.equal(terminal.status, 'stopped', `expected stopped, got ${terminal.status} (${terminal.error})`);
  const events = await t.api('GET', `/api/tasks/${task.id}/events?limit=300`);
  assert.ok(events.some((e: any) => e.type === 'stop_requested'));
  assert.ok(events.some((e: any) => e.type === 'task_stopped'));
  assert.ok(events.some((e: any) => e.type === 'agent_finished'), 'agent received the steer message and called finish');
  assert.equal((await t.api('GET', `/api/reports?task_id=${task.id}`)).length, 0, 'stopped task does not auto-report as completed');
  mock.state.delayMs = 0;
});

test('retest can be paused, resumed and blocks concurrent retests for the same finding', async () => {
  const completed = await waitFor(async () => {
    const tasks = await t.api('GET', '/api/tasks?kind=assessment');
    return tasks.find((x: any) => x.title === 'Pause and restart test' && x.status === 'completed') ?? null;
  }, { timeoutMs: 5000, label: 'completed assessment from first test' });
  const findings = await t.api('GET', `/api/findings?task_id=${completed.id}`);
  const xss = findings.find((f: any) => f.category === 'xss');
  assert.ok(xss);
  mock.state.delayMs = 450;
  const created = await t.api('POST', `/api/findings/${xss.id}/retest`, { start: true, notes: 'Pause/resume retest test' });
  const rtTaskId = created.task.id;
  await waitFor(async () => {
    const events = await t.api('GET', `/api/tasks/${rtTaskId}/events?limit=100`);
    return events.some((e: any) => e.type === 'tool_result') || null;
  }, { timeoutMs: 10000, label: 'retest first tool result' });
  const paused = await t.api('POST', `/api/tasks/${rtTaskId}/pause`, {});
  assert.equal(paused.status, 'paused');
  let retest = await t.api('GET', `/api/retests/${created.retest.id}`);
  assert.equal(retest.status, 'paused');
  assert.equal(retest.taskStatus, 'paused');
  // A concurrent retest for the same finding is rejected while one is paused.
  const conflict = await t.request('POST', `/api/findings/${xss.id}/retest`, { start: true });
  assert.equal(conflict.status, 409);
  // Resume with the vulnerability fixed -> verdict fixed.
  lab.state.fixed = true;
  mock.state.delayMs = 0;
  const resumed = await t.api('POST', `/api/tasks/${rtTaskId}/resume`, {});
  assert.ok(['running', 'completed'].includes(resumed.status));
  const done = await waitTerminal(rtTaskId);
  assert.equal(done.status, 'completed', `resumed retest failed: ${done.error}`);
  const finding = await t.api('GET', `/api/findings/${xss.id}`);
  assert.equal(finding.retestState, 'fixed');
  retest = (await t.api('GET', `/api/retests/${created.retest.id}`));
  assert.equal(retest.status, 'completed');
  assert.equal(retest.verdict, 'fixed');
  const events = await t.api('GET', `/api/tasks/${rtTaskId}/events?limit=400&order=asc`);
  assert.ok(events.some((e: any) => e.type === 'task_paused'));
  assert.ok(events.some((e: any) => e.type === 'retest_result'));
  lab.state.fixed = false;
});

test('restart creates a linked new task; active tasks cannot be deleted; max-turn budget fails safely', async () => {
  const stopped = await waitFor(async () => {
    const tasks = await t.api('GET', '/api/tasks?status=stopped');
    return tasks.find((x: any) => x.title === 'Graceful stop test') ?? null;
  }, { timeoutMs: 5000, label: 'stopped task' });
  mock.state.delayMs = 0;
  const restarted = await t.api('POST', `/api/tasks/${stopped.id}/restart`, { start: true });
  assert.notEqual(restarted.id, stopped.id);
  assert.equal(restarted.restartOf, stopped.id);
  const done = await waitTerminal(restarted.id);
  assert.equal(done.status, 'completed', `restarted task failed: ${done.error}`);
  assert.equal(done.confirmedCount, 2);
  assert.equal(done.restartOf, stopped.id);
  assert.equal((await t.api('GET', `/api/tasks/${stopped.id}`)).status, 'stopped', 'old task history remains');
  // Delete finished task and old stopped task
  await t.api('DELETE', `/api/tasks/${stopped.id}`);
  assert.equal((await t.request('GET', `/api/tasks/${stopped.id}`)).status, 404);
  assert.ok((await t.api('GET', `/api/reports?task_id=${restarted.id}`)).length === 3);

  // Active delete rejection
  mock.state.delayMs = 500;
  const active = await createStarted('Active delete guard');
  await waitFor(async () => (await t.api('GET', `/api/tasks/${active.id}`)).status === 'running', { timeoutMs: 5000 });
  const delActive = await t.request('DELETE', `/api/tasks/${active.id}`);
  assert.equal(delActive.status, 409);
  await t.api('POST', `/api/tasks/${active.id}/cancel`, {});
  await waitFor(() => t.platform.orchestrator.activeRunCount() === 0, { timeoutMs: 8000 });
  await t.api('DELETE', `/api/tasks/${active.id}`);
  assert.equal((await t.request('GET', `/api/tasks/${active.id}`)).status, 404);

  await t.api('DELETE', `/api/tasks/${restarted.id}`);
  assert.equal((await t.request('GET', `/api/tasks/${restarted.id}`)).status, 404);

  // Turn budget: mock needs 9 assessment turns; maxTurns=3 must abort and fail safely.
  mock.state.delayMs = 0;
  const limited = await createStarted('Turn limit test', { maxTurns: 3 });
  const failed = await waitTerminal(limited.id, 20000);
  assert.equal(failed.status, 'failed');
  assert.match(failed.error, /Turn limit reached \(3 assessment turns\)/);
  const events = await t.api('GET', `/api/tasks/${limited.id}/events?limit=300`);
  assert.ok(events.some((e: any) => e.type === 'turn_limit_reached'));
  assert.ok(events.some((e: any) => e.type === 'task_failed'));
  assert.ok((await t.api('GET', '/api/findings?task_id=' + limited.id)).every((f: any) => f.verificationStatus === 'pending'), 'no unverified claim was marked confirmed');
});
