import test, { after, before } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import http from 'node:http';
import net from 'node:net';
import path from 'node:path';
import { startTestServer, type TestServer } from './helpers/harness.js';
import { createBenchmarkLab, type BenchmarkLab } from './helpers/benchmark-lab.js';
import { hashToken, randomToken } from '../src/server/crypto.js';
import { normalizeScopeEntry } from '../src/server/repositories/projects.js';
import { ScopeEngine } from '../src/server/scope.js';
import { BrowserEgressProxy } from '../src/server/tools/browser-proxy.js';
import { Database } from '../src/server/db.js';
import { TrafficRepo } from '../src/server/repositories/traffic.js';

let lab: BenchmarkLab;
let t: TestServer;
let projectId: string;

before(async () => {
  lab = createBenchmarkLab();
  await lab.start();
  t = await startTestServer();
  const p = await t.api('POST', '/api/projects', { name: 'v3 Browser Security Lab' });
  projectId = p.id;
});
after(async () => {
  await t.close();
  await lab.close();
});

test('v3 browser security: browser profiles are isolated per full role, service workers blocked, traffic carries provenance', async () => {
  const task = await t.api('POST', '/api/tasks', { projectId, title: 'Browser isolation task', targets: [lab.url], authorized: true, authorizationNote: 'Owned local lab', allowStateChanges: true });
  t.platform.tasks.update(task.id, { status: 'running', phase: 'testing', startedAt: new Date().toISOString() });
  const atok = randomToken(24);
  t.platform.tasks.setAgentAuth(task.id, hashToken(atok), 'assessment');
  const stok = randomToken(24);
  t.platform.tasks.createAgentSession(task.id, 'specialist', hashToken(stok), 'web', { runId: 'run_specialist_web_1' });
  const call = async (role: string, tok: string, args: Record<string, unknown>): Promise<any> => {
    const r = await t.request('POST', '/internal/agent/tools/drift_browser', { taskId: task.id, role, toolName: 'drift_browser', args }, { token: null, headers: { 'x-agent-token': tok } });
    assert.equal(r.status, 200);
    return r.data;
  };
  const navA = await call('assessment', atok, { action: 'navigate', url: lab.url });
  assert.equal(navA.ok, true, navA.text);
  const setA = await call('assessment', atok, { action: 'evaluate_js', script: "localStorage.setItem('drift_iso','assessment-secret'); 'stored'" });
  assert.equal(setA.ok, true, setA.text);
  const sw = await call('assessment', atok, { action: 'evaluate_js', script: "typeof navigator.serviceWorker === 'undefined' ? 'no-sw-api' : navigator.serviceWorker.register('/sw.js').then(()=> 'registered').catch(e => 'sw-blocked:' + e.name)" });
  assert.equal(sw.ok, true, sw.text);
  assert.match(String(sw.data.result), /sw-blocked|no-sw-api/, `service worker registration must be blocked, got ${JSON.stringify(sw.data.result)}`);
  // Specialist gets a separate browser profile (no access to assessment localStorage/cookies).
  const navS = await call('specialist', stok, { action: 'navigate', url: lab.url });
  assert.equal(navS.ok, true, navS.text);
  const readS = await call('specialist', stok, { action: 'evaluate_js', script: "JSON.stringify({ ls: localStorage.getItem('drift_iso'), cookie: document.cookie })" });
  assert.equal(readS.ok, true, readS.text);
  const parsed = JSON.parse(String(readS.data.result));
  assert.equal(parsed.ls, null, 'specialist must not see assessment localStorage');
  assert.ok(!String(parsed.cookie).includes('assessment-secret'));
  // Distinct persistent profile directories exist per role.
  const taskProfileDir = path.join(t.platform.paths.browserProfilesDir, task.id);
  const roleDirs = fs.readdirSync(taskProfileDir);
  assert.ok(roleDirs.some((d) => /assessment/i.test(d)), `expected assessment profile dir in ${roleDirs.join(',')}`);
  assert.ok(roleDirs.some((d) => /specialist/i.test(d)), `expected specialist profile dir in ${roleDirs.join(',')}`);
  // Browser traffic provenance captured by the egress proxy.
  const traffic = await t.api('GET', `/api/tasks/${task.id}/traffic?limit=100`);
  const browserRows = traffic.filter((r: any) => r.toolName === 'drift_browser');
  assert.ok(browserRows.length >= 2, `expected browser proxy traffic records, got ${JSON.stringify(traffic.slice(0, 3))}`);
  assert.ok(browserRows.some((r: any) => String(r.role).startsWith('specialist') && r.runId === 'run_specialist_web_1'));
  // Close both roles cleanly.
  assert.equal((await call('assessment', atok, { action: 'close' })).ok, true);
  assert.equal((await call('specialist', stok, { action: 'close' })).ok, true);
  t.platform.tasks.update(task.id, { status: 'completed', phase: 'complete' });
});

test('v3 browser egress proxy: HTTP requests are scope-checked and pinned, CONNECT/WebSocket upgrades blocked out of scope, traffic recorded', async () => {
  const db = new Database(':memory:'); db.migrate(); db.exec('PRAGMA foreign_keys = OFF');
  const traffic = new TrafficRepo(db);
  const scope = new ScopeEngine([normalizeScopeEntry({ type: 'ip', value: '127.0.0.1', ports: String(new URL(lab.url).port) })]);
  const blocked: Array<{ url: string; reason: string }> = [];
  const proxy = new BrowserEgressProxy({
    taskId: 'tsk_browser_proxy_test', role: 'assessment', scope, traffic, agentName: 'probe-agent', sessionId: 'ags_proxy', runId: 'run_proxy_1', toolName: 'drift_browser',
    onBlocked: (url, reason) => blocked.push({ url, reason }),
  });
  await proxy.start();
  const proxyPort = Number(new URL(proxy.url).port);
  const proxyGet = (absoluteUrl: string): Promise<{ status: number; body: string }> => new Promise((resolve, reject) => {
    const req = http.request({ host: '127.0.0.1', port: proxyPort, method: 'GET', path: absoluteUrl, headers: { host: new URL(absoluteUrl).host } }, (res) => {
      let body = ''; res.on('data', (d) => { body += d; }); res.on('end', () => resolve({ status: res.statusCode ?? 0, body }));
    });
    req.on('error', reject); req.end();
  });
  const rawProxy = (payload: string): Promise<string> => new Promise((resolve, reject) => {
    const socket = net.connect(proxyPort, '127.0.0.1', () => { socket.write(payload); });
    let data = '';
    socket.on('data', (d) => { data += d.toString('utf8'); if (data.includes('\r\n\r\n')) socket.destroy(); });
    socket.on('close', () => resolve(data));
    socket.on('error', (err) => { if (data) resolve(data); else reject(err); });
    setTimeout(() => { socket.destroy(); resolve(data); }, 1500).unref();
  });
  try {
    const ok = await proxyGet(`${lab.url}/api/health`);
    assert.equal(ok.status, 200);
    assert.match(ok.body, /"status":"ok"/);
    const denied = await proxyGet('http://example.com/');
    assert.equal(denied.status, 403);
    assert.match(denied.body, /DRIFT scope\/egress block/);
    assert.ok(blocked.some((b) => b.url.includes('example.com') && /Out of scope/i.test(b.reason)));
    const connectDenied = await rawProxy('CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n');
    assert.match(connectDenied, /HTTP\/1\.1 403 Forbidden/);
    const upgradeDenied = await rawProxy('GET http://example.com/ws HTTP/1.1\r\nHost: example.com\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n');
    assert.match(upgradeDenied, /HTTP\/1\.1 403 Forbidden/);
    const rows = traffic.list('tsk_browser_proxy_test', { limit: 20 });
    const allowed = rows.find((r) => r.url.startsWith(lab.url));
    assert.ok(allowed, 'allowed proxy request must be recorded as traffic');
    assert.equal(allowed!.agentName, 'probe-agent');
    assert.equal(allowed!.sessionId, 'ags_proxy');
    assert.equal(allowed!.runId, 'run_proxy_1');
    assert.equal(allowed!.toolName, 'drift_browser');
    assert.ok(rows.some((r) => r.error && /Out of scope/i.test(r.error)), 'denied CONNECT/upgrade should be documented in traffic');
    const stats = traffic.list('tsk_browser_proxy_test', { limit: 20 });
    assert.ok(stats.length >= 1);
  } finally {
    await proxy.close();
    db.close();
  }
});
