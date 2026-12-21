import test, { after, before } from 'node:test';
import assert from 'node:assert/strict';
import { startTestServer, waitFor, type TestServer } from './helpers/harness.js';
import { createBenchmarkLab, type BenchmarkLab } from './helpers/benchmark-lab.js';
import { hashToken, randomToken } from '../src/server/crypto.js';
import { scoreActionRisk } from '../src/server/repositories/approvals.js';
import { defaultLimits } from '../src/server/repositories/settings.js';

let lab: BenchmarkLab;
let t: TestServer;

before(async () => {
  lab = createBenchmarkLab();
  await lab.start();
  t = await startTestServer();
});
after(async () => {
  await t.close();
  await lab.close();
});

test('v3 approvals: deterministic risk scoring and atomic single-decision race protects against timeout/cancel races', async () => {
  const low = scoreActionRisk('Browser evaluate_js', { action: 'evaluate_js' });
  assert.equal(low.level, 'low');
  const mediumPost = scoreActionRisk('HTTP POST https://lab.test/api/comments', { method: 'POST', url: 'https://lab.test/api/comments' });
  assert.equal(mediumPost.level, 'medium');
  const med = scoreActionRisk('HTTP PATCH https://lab.test/api/profile', { method: 'PATCH', url: 'https://lab.test/api/profile' });
  assert.equal(med.level, 'medium');
  const high = scoreActionRisk('HTTP DELETE https://lab.test/api/admin/users/1', { method: 'DELETE', url: 'https://lab.test/api/admin/users/1' });
  assert.equal(high.level, 'high');
  assert.ok(high.score > med.score && med.score > low.score && mediumPost.score >= low.score);
  assert.ok(high.reasons.length >= 2);

  const p = await t.api('POST', '/api/projects', { name: 'Approval Race Project' });
  const task = await t.api('POST', '/api/tasks', { projectId: p.id, title: 'Approval race task', targets: [lab.url], authorized: true, authorizationNote: 'Owned local lab', allowStateChanges: false });
  t.platform.tasks.update(task.id, { status: 'running', phase: 'testing', startedAt: new Date().toISOString() });
  // Start an approval request and race two decide calls.
  const reqPromise = t.platform.approvals.request({
    taskId: task.id,
    action: 'HTTP DELETE https://lab.test/api/admin/users/1',
    reason: 'State-changing HTTP request (DELETE).',
    details: { method: 'DELETE', url: 'https://lab.test/api/admin/users/1' },
    timeoutMs: 5000,
  });
  const pending = await waitFor(async () => {
    const rows = await t.api('GET', '/api/approvals?limit=50');
    return rows.find((a: any) => a.taskId === task.id && a.status === 'pending');
  }, { timeoutMs: 2000 });
  assert.ok(pending.risk);
  assert.equal(pending.risk.level, 'high');
  const [r1, r2] = await Promise.all([
    t.request('POST', `/api/approvals/${pending.id}/approve`, { note: 'first' }),
    t.request('POST', `/api/approvals/${pending.id}/approve`, { note: 'second' }),
  ]);
  const statuses = [r1.status, r2.status].sort();
  assert.deepEqual(statuses, [200, 409], `expected one success and one conflict, got ${JSON.stringify(statuses)}: ${JSON.stringify([r1.data, r2.data])}`);
  const decided = await reqPromise;
  assert.equal(decided.decision, 'approved');
  assert.equal(t.platform.tasks.get(task.id)!.status, 'running');

  // Timeout resolves as timeout and restores task status.
  const timeoutPromise = t.platform.approvals.request({ taskId: task.id, action: 'HTTP POST http://lab.test/write', reason: 'test timeout', details: { method: 'POST' }, timeoutMs: 80 });
  const timeoutRes = await timeoutPromise;
  assert.equal(timeoutRes.decision, 'timeout');
  assert.equal(t.platform.approvals.get(timeoutRes.approvalId)!.status, 'denied');
  assert.equal(t.platform.tasks.get(task.id)!.status, 'running');

  // Abort signal resolves as aborted and marks denied without leaving the task stuck.
  const ctrl = new AbortController();
  const abortPromise = t.platform.approvals.request({ taskId: task.id, action: 'HTTP POST http://lab.test/write2', reason: 'test abort', details: { method: 'POST' }, timeoutMs: 5000, signal: ctrl.signal });
  setTimeout(() => ctrl.abort(), 30);
  const abortRes = await abortPromise;
  assert.equal(abortRes.decision, 'aborted');
  const abortedRow = t.platform.approvals.get(abortRes.approvalId)!;
  assert.equal(abortedRow.status, 'denied');
  assert.match(abortedRow.decisionNote, /aborted/i);
  assert.equal(t.platform.tasks.get(task.id)!.status, 'running');

  // Pre-aborted signal never waits.
  const pre = new AbortController(); pre.abort();
  const preRes = await t.platform.approvals.request({ taskId: task.id, action: 'HTTP POST http://lab.test/write3', reason: 'pre-abort', details: { method: 'POST' }, timeoutMs: 5000, signal: pre.signal });
  assert.equal(preRes.decision, 'aborted');
  assert.equal(t.platform.tasks.get(task.id)!.status, 'running');

  // cancelPendingForTask settles waiters as aborted.
  const cancelPromise = t.platform.approvals.request({ taskId: task.id, action: 'HTTP POST http://lab.test/write4', reason: 'cancel-pending', details: { method: 'POST' }, timeoutMs: 5000 });
  await waitFor(async () => t.platform.approvals.list({ taskId: task.id, status: 'pending' }).length > 0, { timeoutMs: 2000 });
  t.platform.approvals.cancelPendingForTask(task.id, 'Task canceled by operator');
  assert.equal((await cancelPromise).decision, 'aborted');
});

test('v3 API: settings limits validation, system health governor/adapters, operator tool/test endpoints, and coverage recording', async () => {
  const project = await t.api('POST', '/api/projects', { name: 'Operator API Lab' });
  const task = await t.api('POST', '/api/tasks', { projectId: project.id, title: 'Operator API task', targets: [lab.url], authorized: true, authorizationNote: 'Owned local lab', allowStateChanges: false });
  t.platform.tasks.update(task.id, { status: 'running', phase: 'testing', startedAt: new Date().toISOString() });
  // Settings limits bounds clamp and persist.
  const saved = await t.api('PUT', '/api/settings', { limits: { ...defaultLimits(), maxRequestsPerTask: 1, maxToolCalls: 77777, burstRequests: 'not-a-number' } }).catch((e: any) => e);
  // invalid numeric rejected
  assert.ok(saved instanceof Error || saved.status >= 400 || saved?.error);
  const updated = await t.api('PUT', '/api/settings', { limits: { ...defaultLimits(), maxRequestsPerTask: 123, maxConcurrentPerHost: 2, maxToolCalls: 777 } });
  assert.equal(updated.limits.maxRequestsPerTask, 123);
  assert.equal(updated.limits.maxConcurrentPerHost, 2);
  assert.equal(updated.limits.maxToolCalls, 777);
  assert.equal(updated.limits.externalToolTimeoutSeconds, defaultLimits().externalToolTimeoutSeconds);
  // Restore defaults for subsequent tests.
  await t.api('PUT', '/api/settings', { limits: defaultLimits() });
  // Health includes v3 subsystems.
  const health = await t.api('GET', '/api/system/health');
  assert.equal(health.version, '0.2.1');
  assert.ok(health.governor && health.governor.limits);
  assert.ok(Array.isArray(health.adapters) && health.adapters.length === 9);
  assert.ok(health.counts.toolExecutions >= 0 && health.counts.evidenceManifests >= 0 && health.counts.coverageCells >= 0);
  assert.ok('activeRequests' in health.counts);
  // Operator test endpoint runs controlled test, records coverage and events.
  const testRes = await t.api('POST', `/api/tasks/${task.id}/tests`, { action: 'xss_scan', url: `${lab.url}/search`, parameter: 'q' });
  assert.equal(testRes.ok, true, JSON.stringify(testRes));
  assert.equal(testRes.data.observations[0].status, 'candidate');
  assert.ok(testRes.data.observations[0].evidenceTrafficIds.length >= 1);
  const cov = await t.api('GET', `/api/tasks/${task.id}/coverage`);
  assert.ok(cov.summary.total >= 1);
  assert.ok(cov.entries.some((e: any) => e.vulnClass === 'xss' && e.status === 'candidate' && e.evidenceTrafficIds.length > 0));
  // Manual coverage record validation and evidence ownership.
  const bad = await t.request('POST', `/api/tasks/${task.id}/coverage`, { endpoint: '/x', status: 'not-a-status' });
  assert.equal(bad.status, 400);
  const trafficId = testRes.data.observations[0].evidenceTrafficIds.slice(-1)[0];
  const rec = await t.api('POST', `/api/tasks/${task.id}/coverage`, { endpoint: '/search', method: 'get', vulnClass: 'xss', status: 'tested', evidenceTrafficIds: [trafficId], notes: 'operator confirmed cell' });
  assert.equal(rec.entry.method, 'GET');
  assert.ok(rec.summary.byStatus.tested >= 1);
  const badTraffic = await t.request('POST', `/api/tasks/${task.id}/coverage`, { endpoint: '/search', status: 'tested', evidenceTrafficIds: ['trf_does_not_exist'] });
  assert.equal(badTraffic.status, 400);
  // Operator generic tool endpoint allows passive/scope-checked tools but rejects agent-lifecycle/finding tools.
  const httpRes = await t.api('POST', `/api/tasks/${task.id}/tool`, { tool: 'drift_http', args: { method: 'GET', url: `${lab.url}/api/health` } });
  assert.equal(httpRes.ok, true, JSON.stringify(httpRes));
  assert.equal(httpRes.data.status, 200);
  const denied = await t.api('POST', `/api/tasks/${task.id}/tool`, { tool: 'drift_finish', args: { summary: 'operator cannot finish', coverage: ['x'], unresolved: [] } });
  assert.equal(denied.ok, false);
  assert.match(denied.text, /Operator execution is not allowed/);
  const verdictDenied = await t.api('POST', `/api/tasks/${task.id}/tool`, { tool: 'drift_save_finding', args: {} });
  assert.equal(verdictDenied.ok, false);
  // Out-of-scope operator test blocked and logged.
  const outside = await t.api('POST', `/api/tasks/${task.id}/tests`, { action: 'xss_scan', url: 'http://example.com/', parameter: 'q' });
  assert.equal(outside.ok, false);
  assert.match(outside.text, /SCOPE VIOLATION/);
  // Runs/tool-executions endpoints exist.
  const runs = await t.api('GET', `/api/tasks/${task.id}/runs`);
  assert.ok(Array.isArray(runs));
  const execs = await t.api('GET', `/api/tasks/${task.id}/tool-executions`);
  assert.ok(Array.isArray(execs));
  const traffic = await t.api('GET', `/api/tasks/${task.id}/traffic?limit=50`);
  assert.ok(traffic.length >= 1);
  assert.ok(traffic.some((r: any) => r.toolName === 'drift_test' || r.toolName === 'drift_http'));
});

test('v3 API: asset graph edges are created from crawl/API inventory and queryable', async () => {
  const project = await t.api('POST', '/api/projects', { name: 'Edge Graph Lab' });
  const task = await t.api('POST', '/api/tasks', { projectId: project.id, title: 'Edge graph task', targets: [lab.url], authorized: true, authorizationNote: 'Owned local lab', allowStateChanges: true });
  t.platform.tasks.update(task.id, { status: 'running', phase: 'recon', startedAt: new Date().toISOString() });
  const tok = randomToken(24);
  t.platform.tasks.setAgentAuth(task.id, hashToken(tok), 'assessment');
  const tool = async (name: string, args: Record<string, unknown>) => {
    const r = await t.request('POST', `/internal/agent/tools/${name}`, { taskId: task.id, role: 'assessment', toolName: name, args }, { token: null, headers: { 'x-agent-token': tok } });
    assert.equal(r.status, 200);
    return r.data;
  };
  const crawl = await tool('drift_recon', { action: 'crawl', url: lab.url, max_pages: 3 });
  assert.equal(crawl.ok, true, crawl.text);
  const inv = await tool('drift_recon', { action: 'api_inventory', url: lab.url, include_openapi: false, include_graphql: false });
  assert.equal(inv.ok, true, inv.text);
  const edges = await t.api('GET', `/api/assets/edges?project_id=${project.id}`);
  assert.ok(edges.length > 0, 'expected asset relationship edges');
  const relations = new Set(edges.map((e: any) => e.relation));
  assert.ok(relations.has('loads-script') || relations.has('form-submits-to'), `expected crawl relationships, got ${[...relations].join(', ')}`);
  assert.ok(relations.has('exposes-endpoint') || relations.has('references-endpoint'), `expected API/JS relationships, got ${[...relations].join(', ')}`);
  const filtered = await t.api('GET', `/api/assets/edges?project_id=${project.id}&relation=loads-script`);
  assert.ok(filtered.every((e: any) => e.relation === 'loads-script'));
});
