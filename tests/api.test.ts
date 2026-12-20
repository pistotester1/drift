import test, { after, before } from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import fs from 'node:fs';
import path from 'node:path';
import { startTestServer, type TestServer } from './helpers/harness.js';
import { createMockLlm, type MockLlm } from './helpers/mock-llm.js';

let t: TestServer;
let mock: MockLlm;
const SECRET = 'sk-supersecret-provider-key-1234567890';
const providerKey = 'provider-test-key';

function rawRequest(baseUrl: string, opts: { method?: string; path: string; headers?: Record<string, string>; body?: string }): Promise<{ status: number; headers: http.IncomingHttpHeaders; body: string }> {
  const u = new URL(baseUrl);
  return new Promise((resolve, reject) => {
    const req = http.request({ hostname: u.hostname, port: Number(u.port), method: opts.method ?? 'GET', path: opts.path, headers: opts.headers ?? {} }, (res) => {
      let body = '';
      res.on('data', (d) => { body += d; });
      res.on('end', () => resolve({ status: res.statusCode ?? 0, headers: res.headers, body }));
    });
    req.on('error', reject);
    if (opts.body) req.write(opts.body);
    req.end();
  });
}

before(async () => {
  mock = createMockLlm({ expectedKey: providerKey });
  await mock.start();
  t = await startTestServer();
});
after(async () => {
  await t.close();
  await mock.close();
});

test('auth: health public, API requires bearer/cookie, host header guard blocks DNS rebinding', async () => {
  const health = await t.request('GET', '/api/health', undefined, { token: null });
  assert.equal(health.status, 200);
  assert.equal(health.data.status, 'ok');
  for (const p of ['/api/system/status', '/api/providers', '/api/tasks', '/api/findings', '/api/dashboard', '/api/events']) {
    const r = await t.request('GET', p, undefined, { token: null });
    assert.equal(r.status, 401, `${p} must require auth`);
  }
  const wrong = await t.request('GET', '/api/providers', undefined, { token: 'wrong-token' });
  assert.equal(wrong.status, 401);
  const host = await rawRequest(t.baseUrl, { path: '/api/health', headers: { Host: 'evil.example:4310' } });
  assert.equal(host.status, 403);
  const hostApi = await rawRequest(t.baseUrl, { path: '/api/providers', headers: { Host: '127.0.0.1.evil.example', authorization: `Bearer ${t.token}` } });
  assert.equal(hostApi.status, 403);
  const localhost = await rawRequest(t.baseUrl, { path: '/api/health', headers: { Host: `localhost:${new URL(t.baseUrl).port}` } });
  assert.equal(localhost.status, 200);
  // Static dashboard sends security headers and sets the session cookie only for loopback.
  const index = await t.request('GET', '/', undefined, { token: null, raw: true });
  assert.equal(index.status, 200);
  assert.ok(String(index.headers.get('content-security-policy')).includes("default-src 'self'"));
  assert.equal(index.headers.get('x-content-type-options'), 'nosniff');
  assert.equal(index.headers.get('x-frame-options'), 'DENY');
  assert.ok(String(index.headers.get('set-cookie')).includes('ph_session='));
});

test('auth: cookie session works with CSRF + Origin checks; login endpoint rejects bad tokens', async () => {
  const root = await t.request('GET', '/', undefined, { token: null, raw: true });
  const cookie = String(root.headers.get('set-cookie')).split(';')[0];
  assert.ok(cookie.startsWith('ph_session='));
  const session = await t.request('GET', '/api/auth/session', undefined, { token: null, headers: { cookie } });
  assert.equal(session.status, 200);
  assert.equal(session.data.method, 'cookie');
  const noCsrf = await t.request('POST', '/api/projects', { name: 'CSRF test' }, { token: null, headers: { cookie } });
  assert.equal(noCsrf.status, 403);
  const badOrigin = await t.request('POST', '/api/projects', { name: 'CSRF test' }, { token: null, headers: { cookie, 'x-requested-with': 'ProofHound', origin: 'http://evil.example' } });
  assert.equal(badOrigin.status, 403);
  const ok = await t.request('POST', '/api/projects', { name: 'Cookie-created project' }, { token: null, headers: { cookie, 'x-requested-with': 'ProofHound', origin: t.baseUrl } });
  assert.equal(ok.status, 201);
  assert.equal(ok.data.name, 'Cookie-created project');
  const badLogin = await t.request('POST', '/api/auth/login', { token: 'nope' }, { token: null });
  assert.equal(badLogin.status, 401);
  const login = await t.request('POST', '/api/auth/login', { token: t.token }, { token: null });
  assert.equal(login.status, 200);
  assert.ok(String(login.headers.get('set-cookie')).includes('HttpOnly'));
  // No permissive CORS headers are ever returned.
  const cors = await t.request('GET', '/api/health', undefined, { token: null, headers: { origin: 'http://evil.example' } });
  assert.equal(cors.headers.get('access-control-allow-origin'), null);
});

test('providers: TokenRouter default, encrypted keys, no secret leakage, test + model refresh, deletion rules', async () => {
  const list = await t.api('GET', '/api/providers');
  const tr = list.find((p: any) => p.kind === 'tokenrouter');
  assert.ok(tr);
  assert.equal(tr.baseUrl, 'https://api.tokenrouter.com/v1');
  assert.equal(tr.apiType, 'openai-completions');
  assert.equal(tr.hasKey, false);
  assert.ok(tr.models.length >= 4);
  assert.ok(tr.models.some((m: any) => m.id === 'anthropic/claude-sonnet-4.6'));

  const created = await t.api('POST', '/api/providers', { name: 'Secret Provider', kind: 'openai-compatible', baseUrl: mock.url, apiKey: SECRET, defaultModel: 'mock-prover' });
  assert.equal(created.hasKey, true);
  assert.equal(created.keyHint, '••••7890');
  assert.ok(!JSON.stringify(created).includes(SECRET));
  const listAfter = await t.request('GET', '/api/providers');
  assert.ok(!listAfter.text.includes(SECRET));
  const audit = await t.request('GET', '/api/audit?limit=200');
  assert.ok(!audit.text.includes(SECRET));
  // Encrypted at rest: raw DB and WAL files must not contain the plaintext.
  for (const f of ['proofhound.db', 'proofhound.db-wal']) {
    const p = path.join(t.dataDir, f);
    if (fs.existsSync(p)) assert.equal(fs.readFileSync(p).includes(Buffer.from(SECRET)), false, `${f} contains plaintext key`);
  }
  const row = t.platform.providers.repo.getRow(created.id)!;
  assert.ok(row.api_key_encrypted?.startsWith('v1:'));
  assert.ok(!row.api_key_encrypted!.includes(SECRET));

  // Bad key against mock fails cleanly, without echoing key
  await t.api('PATCH', `/api/providers/${created.id}`, { apiKey: 'wrong-key-value' });
  const badTest = await t.api('POST', `/api/providers/${created.id}/test`, {});
  assert.equal(badTest.ok, false);
  assert.match(badTest.message, /Authentication failed/);
  assert.ok(!JSON.stringify(badTest).includes('wrong-key-value'));
  // Replace with the right key and refresh the model catalogue.
  const patched = await t.api('PATCH', `/api/providers/${created.id}`, { apiKey: providerKey, isDefault: true });
  assert.ok(!JSON.stringify(patched).includes(providerKey));
  const goodTest = await t.api('POST', `/api/providers/${created.id}/test`, {});
  assert.equal(goodTest.ok, true);
  assert.equal(goodTest.modelCount, 2);
  assert.deepEqual(goodTest.models.map((m: any) => m.id), ['mock-prover', 'mock-sonnet']);
  const fresh = await t.api('GET', `/api/providers/${created.id}`);
  assert.deepEqual(fresh.models.map((m: any) => m.id), ['mock-prover', 'mock-sonnet']);
  // Unreachable endpoint fails cleanly and is fast.
  const dead = await t.api('POST', '/api/providers', { name: 'Dead', kind: 'openai-compatible', baseUrl: 'http://127.0.0.1:9/v1', apiKey: 'x' });
  const deadTest = await t.api('POST', `/api/providers/${dead.id}/test`, {});
  assert.equal(deadTest.ok, false);
  assert.match(deadTest.message, /Connection failed/);
  await t.api('DELETE', `/api/providers/${dead.id}`);
  // Invalid provider payloads
  const badKind = await t.request('POST', '/api/providers', { name: 'x', kind: 'not-a-kind', baseUrl: 'https://example.com', apiKey: 'k' });
  assert.equal(badKind.status, 400);
  const badUrl = await t.request('POST', '/api/providers', { name: 'x', kind: 'openai-compatible', baseUrl: 'file:///etc/passwd' });
  assert.equal(badUrl.status, 400);
  const badCreds = await t.request('POST', '/api/providers', { name: 'x', kind: 'openai-compatible', baseUrl: 'https://user:pass@example.com/v1' });
  assert.equal(badCreds.status, 400);
});

test('settings: validation and persistence', async () => {
  const s = await t.api('GET', '/api/settings');
  assert.equal(s.autoVerify, true);
  const updated = await t.api('PUT', '/api/settings', { defaultMaxTurns: 77, stopGraceSeconds: 12, defaultProfile: 'web', autoVerify: true });
  assert.equal(updated.defaultMaxTurns, 77);
  assert.equal(updated.defaultProfile, 'web');
  assert.equal(updated.stopGraceSeconds, 12);
  const invalidProfile = await t.request('PUT', '/api/settings', { defaultProfile: 'evil' });
  assert.equal(invalidProfile.status, 400);
  const invalidThink = await t.request('PUT', '/api/settings', { agentRoles: { assessment: { providerId: '', model: '', thinking: 'warp' } } });
  assert.equal(invalidThink.status, 400);
  const missingProvider = await t.request('PUT', '/api/settings', { agentRoles: { verifier: { providerId: 'prv_missing', model: '', thinking: 'high' } } });
  assert.equal(missingProvider.status, 400);
});

test('projects, scopes, task lifecycle validation, queued edit, cancel/restart/delete and referential integrity', async () => {
  const proj = await t.api('POST', '/api/projects', { name: 'Integrity Project', client: 'QA', description: 'test' });
  assert.ok(proj.id.startsWith('prj_'));
  assert.equal((await t.request('POST', '/api/projects', { name: '' })).status, 400);
  // scopes
  assert.equal((await t.request('POST', `/api/projects/${proj.id}/scopes`, { type: 'url', value: 'ftp://example.com' })).status, 400);
  const sc = await t.api('POST', `/api/projects/${proj.id}/scopes`, { type: 'domain', value: 'example.test', allowSubdomains: true, ports: '80,443', notes: 'lab' });
  assert.equal(sc.value, 'example.test');
  assert.equal(sc.allowSubdomains, true);
  assert.equal(sc.ports, '80,443');
  // task creation requires explicit authorization, note, scope
  const authMissing = await t.request('POST', '/api/tasks', { projectId: proj.id, title: 'Missing auth', authorized: false, authorizationNote: 'x' });
  assert.equal(authMissing.status, 400);
  const noteMissing = await t.request('POST', '/api/tasks', { projectId: proj.id, title: 'Missing note', authorized: true, authorizationNote: '' });
  assert.equal(noteMissing.status, 400);
  const noScopeProj = await t.api('POST', '/api/projects', { name: 'No scope' });
  const noScope = await t.request('POST', '/api/tasks', { projectId: noScopeProj.id, title: 'No scope task', authorized: true, authorizationNote: 'owned lab' });
  assert.equal(noScope.status, 400);
  await t.api('DELETE', `/api/projects/${noScopeProj.id}`);
  // Invalid scope line is rejected
  const badScope = await t.request('POST', '/api/tasks', { projectId: proj.id, title: 'Bad scope', targets: ['domain bad domain!'], authorized: true, authorizationNote: 'owned lab' });
  assert.equal(badScope.status, 400);

  // Uses project scope when targets omitted; provider with no key should block start without changing state
  const tr = (await t.api('GET', '/api/providers')).find((p: any) => p.kind === 'tokenrouter');
  const task = await t.api('POST', '/api/tasks', { projectId: proj.id, title: 'Queued integrity task', goal: 'test', authorized: true, authorizationNote: 'owned test scope', providerId: tr.id, maxTurns: 9 });
  assert.equal(task.status, 'queued');
  assert.deepEqual(task.scope.map((s: any) => s.value), ['example.test']);
  assert.equal((await t.request('POST', `/api/tasks/${task.id}/start`, {})).status, 400, 'no API key configured');
  assert.equal((await t.api('GET', `/api/tasks/${task.id}`)).status, 'queued');
  const edited = await t.api('PATCH', `/api/tasks/${task.id}`, { title: 'Queued edited', maxTurns: 12, allowStateChanges: true, targets: ['https://app.example.test', 'domain example.test subdomains'] });
  assert.equal(edited.title, 'Queued edited');
  assert.equal(edited.maxTurns, 12);
  assert.equal(edited.allowDestructive, true);
  assert.equal(edited.scope.length, 2);
  // Invalid transitions
  assert.equal((await t.request('POST', `/api/tasks/${task.id}/pause`, {})).status, 409);
  assert.equal((await t.request('POST', `/api/tasks/${task.id}/resume`, {})).status, 409);
  assert.equal((await t.request('POST', `/api/tasks/${task.id}/stop`, {})).status, 409);
  // Events were recorded in order
  const events = await t.api('GET', `/api/tasks/${task.id}/events?order=asc`);
  assert.ok(events.some((e: any) => e.type === 'task_created'));
  assert.ok(events.some((e: any) => e.type === 'task_updated'));
  // Cancel queued allowed; double cancel idempotent; restart creates linked queued task
  const canceled = await t.api('POST', `/api/tasks/${task.id}/cancel`, {});
  assert.equal(canceled.status, 'canceled');
  assert.equal((await t.api('POST', `/api/tasks/${task.id}/cancel`, {})).status, 'canceled');
  const restarted = await t.api('POST', `/api/tasks/${task.id}/restart`, { start: false });
  assert.equal(restarted.status, 'queued');
  assert.equal(restarted.restartOf, task.id);
  assert.equal(restarted.title, 'Queued edited');
  assert.equal(restarted.maxTurns, 12);
  // Canceled task cannot be edited, restarted with start? start would fail key; delete lifecycle
  assert.equal((await t.request('PATCH', `/api/tasks/${task.id}`, { title: 'nope' })).status, 409);
  // Deleting project with tasks is rejected
  assert.equal((await t.request('DELETE', `/api/projects/${proj.id}`)).status, 409);
  await t.api('DELETE', `/api/tasks/${restarted.id}`);
  assert.equal((await t.request('GET', `/api/tasks/${restarted.id}`)).status, 404);
  // Canceled task events still exist; delete both tasks then project succeeds
  await t.api('DELETE', `/api/tasks/${task.id}`);
  const delProj = await t.api('DELETE', `/api/projects/${proj.id}`);
  assert.equal(delProj.ok, true);
  assert.equal((await t.request('GET', `/api/projects/${proj.id}`)).status, 404);
});

test('security: internal gateway auth, traversal, unknown IDs, dashboard shape, report content CSP', async () => {
  const noToken = await t.request('POST', '/internal/agent/tools/proofhound_scope', { taskId: 'tsk_x', role: 'assessment', toolName: 'proofhound_scope', args: {} }, { token: null });
  assert.equal(noToken.status, 401);
  const badAgent = await t.request('POST', '/internal/agent/tools/proofhound_scope', { taskId: 'tsk_x', role: 'assessment', toolName: 'proofhound_scope', args: {} }, { token: null, headers: { 'x-agent-token': 'bogus' } });
  assert.equal(badAgent.status, 200);
  assert.equal(badAgent.data.ok, false);
  // Path traversal attempts never return secrets or files outside web/dist.
  for (const p of ['/assets/%2e%2e/%2e%2e/api-token', '/assets/..%2f..%2fapi-token', '/%2e%2e/%2e%2e/etc/passwd', '/api/evidence/evd_missing/content', '/api/reports/rpt_missing/content', '/api/tasks/tsk_missing']) {
    const r = await t.request('GET', p, undefined, { raw: true });
    assert.ok([404, 400].includes(r.status), `${p} returned ${r.status}`);
    assert.ok(!r.text.includes(t.token));
    assert.ok(!r.text.includes('root:x:0:0'));
  }
  const dash = await t.api('GET', '/api/dashboard');
  assert.equal(typeof dash.tasksTotal, 'number');
  assert.ok(dash.findings.byVerification);
  // Create project for an empty report and inspect HTML CSP + content-disposition
  const proj = await t.api('POST', '/api/projects', { name: 'Report Project' });
  const reports = await t.api('POST', '/api/reports', { projectId: proj.id, formats: 'all' });
  assert.equal(reports.length, 3);
  const html = reports.find((r: any) => r.format === 'html');
  const content = await t.request('GET', `/api/reports/${html.id}/content?inline=1`, undefined, { raw: true });
  assert.equal(content.status, 200);
  assert.ok(content.headers.get('content-type')?.includes('text/html'));
  assert.ok(content.headers.get('content-security-policy')?.includes("default-src 'none'"));
  assert.ok(content.headers.get('content-security-policy')?.includes('img-src data:'));
  assert.ok(content.data.includes('ProofHound'));
  assert.ok(content.data.includes('No non-falsified findings were recorded'));
  const download = await t.request('GET', `/api/reports/${html.id}/content`, undefined, { raw: true });
  assert.ok(String(download.headers.get('content-disposition')).startsWith('attachment'));
  // Delete report and project
  await t.api('DELETE', `/api/reports/${html.id}`);
  assert.equal((await t.request('GET', `/api/reports/${html.id}`)).status, 404);
  await t.api('DELETE', `/api/projects/${proj.id}`);
  // System status must never reveal the API token value
  const status = await t.request('GET', '/api/system/status');
  assert.ok(!status.text.includes(t.token));
  assert.ok(!status.text.includes(SECRET));
  assert.equal(status.data.piVersion, '1.10.0');
  assert.equal(status.data.browser.available, true);
});
