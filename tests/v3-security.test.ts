import test, { after, before } from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import zlib from 'node:zlib';
import { startTestServer, waitFor, type TestServer } from './helpers/harness.js';
import { createLab, type Lab } from './helpers/lab.js';
import { normalizeScopeEntry } from '../src/server/repositories/projects.js';
import { ScopeEngine } from '../src/server/scope.js';
import { classifyIpAddress, isPrivateOrReservedIp } from '../src/server/security/network.js';
import { rawHttpRequest, executeHttpTool } from '../src/server/tools/http.js';
import { ResourceGovernor, ResourceLimitError } from '../src/server/services/governor.js';
import { hashToken, randomToken } from '../src/server/crypto.js';
import { defaultLimits } from '../src/server/repositories/settings.js';
import { parseModelsPayload, piProviderId, ProviderService } from '../src/server/providers/service.js';

const E = (e: Record<string, unknown>) => normalizeScopeEntry(e as never);

test('v3 security: IP classification covers IPv4/IPv6 private, loopback, mapped, documentation, NAT64 and public ranges', () => {
  for (const ip of ['127.0.0.1', '10.1.2.3', '172.16.0.1', '172.31.255.255', '192.168.1.1', '169.254.169.254', '100.64.0.1', '0.0.0.0', '224.0.0.1', '255.255.255.255', '::1', '::', 'fe80::1', 'fc00::1', 'fd12::1', 'ff02::1', '::ffff:127.0.0.1', '::ffff:10.0.0.1', '64:ff9b::7f00:1', '2001:db8::1']) {
    const cls = classifyIpAddress(ip);
    assert.equal(cls.public, false, `${ip} should be private/reserved (${cls.category})`);
    assert.equal(isPrivateOrReservedIp(ip), true);
  }
  for (const ip of ['8.8.8.8', '1.1.1.1', '93.184.216.34', '172.32.0.1', '172.15.255.255', '2606:4700:4700::1111', '2001:4860:4860::8888']) {
    assert.equal(classifyIpAddress(ip).public, true, `${ip} should be public`);
    assert.equal(isPrivateOrReservedIp(ip), false);
  }
  assert.equal(classifyIpAddress('not-an-ip').public, false);
});

test('v3 security: scope engine blocks private DNS answers, mixed-answer private selection, DNS failures, and supports explicit IP/CIDR and private reachability policy', async () => {
  const res = async (host: string, map: Record<string, string[]>): Promise<string[]> => {
    if (host === 'nxdomain.example.test') throw new Error('ENOTFOUND');
    return map[host] ?? [];
  };
  const mixedMap = { 'admin.example.test': ['127.0.0.1'], 'safe.example.test': ['93.184.216.34'], 'dual.example.test': ['127.0.0.1', '93.184.216.34'], 'meta.example.test': ['169.254.169.254'] };
  const sc = new ScopeEngine([E({ type: 'domain', value: 'example.test', allowSubdomains: true })], (h) => res(h, mixedMap));
  const priv = await sc.checkUrl('http://admin.example.test/');
  assert.equal(priv.allowed, false);
  assert.equal(priv.privateAddressBlocked, true);
  assert.match(priv.reason, /private\/reserved/i);
  const meta = await sc.checkUrl('http://meta.example.test/');
  assert.equal(meta.allowed, false);
  assert.match(meta.reason, /link-local|private\/reserved/i);
  const pub = await sc.checkUrl('https://safe.example.test/');
  assert.equal(pub.allowed, true);
  assert.equal(pub.pinnedAddress, '93.184.216.34');
  const dual = await sc.checkUrl('https://dual.example.test/');
  assert.equal(dual.allowed, true);
  assert.equal(dual.pinnedAddress, '93.184.216.34', 'must pin a public resolved address, never the private one');
  assert.deepEqual(dual.addresses?.sort(), ['127.0.0.1', '93.184.216.34']);
  const nx = await sc.checkUrl('https://nxdomain.example.test/');
  assert.equal(nx.allowed, false);
  assert.match(nx.reason, /DNS resolution failed/i);
  // Explicit IP scope permits local authorized targets and pins the IP (localhost hostname requires explicit IP or IP literal).
  const local = new ScopeEngine([E({ type: 'url', value: 'http://127.0.0.1:4100/app' })]);
  const localOk = await local.checkUrl('http://127.0.0.1:4100/app/items');
  assert.equal(localOk.allowed, true);
  assert.equal(localOk.pinnedAddress, '127.0.0.1');
  assert.equal((await local.checkUrl('http://127.0.0.1:4101/app')).allowed, false);
  const localhostScoped = new ScopeEngine([E({ type: 'domain', value: 'localhost' })]);
  assert.equal((await localhostScoped.checkUrl('http://localhost:8080/')).allowed, false, 'real resolver 127.0.0.1 must be blocked for domain scope');
  const explicitBoth = new ScopeEngine([E({ type: 'domain', value: 'localhost' }), E({ type: 'ip', value: '127.0.0.1' })]);
  const bothOk = await explicitBoth.checkUrl('http://localhost:8080/');
  assert.equal(bothOk.allowed, true, 'explicit IP scope plus domain scope permits authorized local lab');
  assert.equal(bothOk.pinnedAddress, '127.0.0.1');
  // Port validation with explicit port restriction.
  const portScoped = new ScopeEngine([E({ type: 'domain', value: 'rebind.test', ports: '8080' })], (h) => res(h, { 'rebind.test': ['127.0.0.1'] }));
  assert.equal((await portScoped.checkUrl('http://rebind.test:8080/')).allowed, false);
  assert.equal((await portScoped.checkHostPort('rebind.test', 8080)).allowed, false);
});

test('v3 security: DNS lookup cache TTL allows revalidation; rebinding to a private address is rejected on subsequent check', async () => {
  let address = '93.184.216.34';
  const sc = new ScopeEngine([E({ type: 'domain', value: 'rebind.test' })], async () => [address], { cacheTtlMs: 5 });
  const first = await sc.checkUrl('http://rebind.test/');
  assert.equal(first.allowed, true);
  assert.equal(first.pinnedAddress, '93.184.216.34');
  address = '127.0.0.1';
  await new Promise((r) => setTimeout(r, 15));
  const second = await sc.checkUrl('http://rebind.test/');
  assert.equal(second.allowed, false);
  assert.match(second.reason, /private\/reserved/i);
});

test('v3 security: HTTP client pins connections to validated IP without re-resolving hostname (DNS pinning proof)', async () => {
  let seenHost = '';
  let seenPath = '';
  const server = http.createServer((req, res) => { seenHost = String(req.headers.host ?? ''); seenPath = req.url ?? ''; res.writeHead(200, { 'content-type': 'text/plain' }); res.end('pinned-ok'); });
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', () => resolve()));
  const port = (server.address() as { port: number }).port;
  try {
    // Hostname is intentionally unresolvable: success proves the connection used the validated pinned IP rather than DNS.
    const res = await rawHttpRequest({ method: 'GET', url: `http://pinned.invalid:${port}/probe?x=1`, pinnedAddress: '127.0.0.1', timeoutMs: 5000 });
    assert.equal(res.status, 200);
    assert.equal(res.body, 'pinned-ok');
    assert.equal(seenHost, `pinned.invalid:${port}`);
    assert.equal(seenPath, '/probe?x=1');
    assert.equal(res.pinnedAddress, '127.0.0.1');
  } finally {
    await new Promise<void>((resolve) => server.close(() => resolve()));
  }
});

test('v3 security: HTTP resource bounds reject decompression bombs, cap response size, enforce total wall-clock deadline, and do not record bodies for GET', async () => {
  const server = http.createServer((req, res) => {
    const u = new URL(req.url || '/', 'http://127.0.0.1');
    if (u.pathname === '/bomb') {
      const big = Buffer.alloc(2 * 1024 * 1024, 0x41);
      const gz = zlib.gzipSync(big);
      res.writeHead(200, { 'content-type': 'text/plain', 'content-encoding': 'gzip' });
      res.end(gz);
      return;
    }
    if (u.pathname === '/large') {
      res.writeHead(200, { 'content-type': 'text/plain' });
      res.end('A'.repeat(50_000));
      return;
    }
    if (u.pathname === '/slow') {
      res.writeHead(200, { 'content-type': 'text/plain' });
      let n = 0;
      const timer = setInterval(() => { res.write('x'); n++; if (n >= 20) { clearInterval(timer); res.end(); } }, 120);
      req.on('close', () => clearInterval(timer));
      return;
    }
    res.writeHead(200, { 'content-type': 'text/plain' });
    res.end('ok');
  });
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', () => resolve()));
  const port = (server.address() as { port: number }).port;
  const base = `http://127.0.0.1:${port}`;
  try {
    const bomb = await rawHttpRequest({ method: 'GET', url: `${base}/bomb`, pinnedAddress: '127.0.0.1', maxDecompressedBytes: 10_000, maxResponseBytes: 500_000 });
    assert.equal(bomb.status, 200);
    assert.equal(bomb.decompressedLimitExceeded, true);
    assert.equal(bomb.bodyTruncated, true);
    assert.match(String(bomb.body), /exceeded .* bytes limit/);
    const large = await rawHttpRequest({ method: 'GET', url: `${base}/large`, pinnedAddress: '127.0.0.1', maxResponseBytes: 2048 });
    assert.equal(large.bodyTruncated, true);
    assert.ok(large.wireBytes <= 4096, `wire bytes should be bounded, got ${large.wireBytes}`);
    const started = Date.now();
    await assert.rejects(() => rawHttpRequest({ method: 'GET', url: `${base}/slow`, pinnedAddress: '127.0.0.1', timeoutMs: 700 }), /timed out/i);
    assert.ok(Date.now() - started < 1600, 'total deadline must fire promptly even during slow-drip response');
    // GET request body is not sent or recorded as sent evidence.
    const { Database } = await import('../src/server/db.js');
    const { TrafficRepo } = await import('../src/server/repositories/traffic.js');
    const db = new Database(':memory:'); db.migrate(); db.exec('PRAGMA foreign_keys = OFF');
    const traffic = new TrafficRepo(db);
    const sc = new ScopeEngine([E({ type: 'ip', value: '127.0.0.1' })]);
    const result = await executeHttpTool({ method: 'GET', url: `${base}/plain?secret=hidden`, body: 'BODY_SHOULD_NOT_BE_SENT', session: 'jar1' }, { taskId: 'tsk_test', role: 'assessment', scope: sc, traffic, cookieJars: new Map() });
    assert.equal(result.ok, true);
    const stored = traffic.get(result.traffic_id!);
    assert.equal(stored?.requestBody, null);
    assert.equal(result.request?.body, null);
    assert.match(String(stored?.url), /secret=%5BREDACTED%5D|secret=\[REDACTED\]|redacted/i);
    db.close();
  } finally {
    await new Promise<void>((resolve) => server.close(() => resolve()));
  }
});

test('v3 security: HTTP redirects block cross-origin state-changing hops and strip credentials/cookies across origins', async () => {
  let leakedAuth = '';
  let leakedCookie = '';
  const target = http.createServer((req, res) => { leakedAuth = String(req.headers.authorization ?? ''); leakedCookie = String(req.headers.cookie ?? ''); res.writeHead(200, { 'content-type': 'text/plain' }); res.end('target'); });
  await new Promise<void>((resolve) => target.listen(0, '127.0.0.1', () => resolve()));
  const targetPort = (target.address() as { port: number }).port;
  const origin = http.createServer((req, res) => {
    if (req.url === '/redirect-get') { res.writeHead(302, { location: `http://127.0.0.1:${targetPort}/land` }); res.end(); return; }
    if (req.url === '/redirect-post') { res.writeHead(307, { location: `http://127.0.0.1:${targetPort}/land` }); res.end(); return; }
    res.writeHead(200, { 'content-type': 'text/plain' }); res.end('origin');
  });
  await new Promise<void>((resolve) => origin.listen(0, '127.0.0.1', () => resolve()));
  const originPort = (origin.address() as { port: number }).port;
  const { Database } = await import('../src/server/db.js');
  const { TrafficRepo } = await import('../src/server/repositories/traffic.js');
  const db = new Database(':memory:'); db.migrate(); db.exec('PRAGMA foreign_keys = OFF');
  const traffic = new TrafficRepo(db);
  const sc = new ScopeEngine([E({ type: 'ip', value: '127.0.0.1' })]);
  const ctx = { taskId: 'tsk_redir', role: 'assessment', scope: sc, traffic, cookieJars: new Map() };
  try {
    const getRes = await executeHttpTool({ method: 'GET', url: `http://127.0.0.1:${originPort}/redirect-get`, headers: { Authorization: 'Bearer super-secret', Cookie: 'sid=secret' }, session: 's1' }, ctx);
    assert.equal(getRes.ok, true);
    assert.equal(getRes.status, 200);
    assert.equal(leakedAuth, '', 'Authorization must not leak across origin redirect');
    assert.equal(leakedCookie, '', 'cookies must not leak across origin redirect');
    const postRes = await executeHttpTool({ method: 'POST', url: `http://127.0.0.1:${originPort}/redirect-post`, headers: { 'content-type': 'application/json' }, body: '{"a":1}' }, ctx);
    assert.equal(postRes.ok, false);
    assert.match(String(postRes.error), /Blocked cross-origin redirect of state-changing request/);
  } finally {
    db.close();
    await new Promise<void>((resolve) => origin.close(() => resolve()));
    await new Promise<void>((resolve) => target.close(() => resolve()));
  }
});

test('v3 security: resource governor enforces request quotas, host concurrency (with abort), rate, tool calls and external tool runs', async () => {
  const limits = { ...defaultLimits(), maxRequestsPerTask: 3, maxRequestsPerHost: 2, maxConcurrentPerHost: 2, requestsPerSecond: 200, burstRequests: 5, maxToolCalls: 2, maxExternalToolRuns: 1 };
  const gov = new ResourceGovernor({ get: () => ({ limits }) } as never);
  const r1 = await gov.acquireRequest('t1', 'a.test');
  const r2 = await gov.acquireRequest('t1', 'a.test');
  await assert.rejects(() => gov.acquireRequest('t1', 'a.test'), /host a\.test|budget/i);
  // another host should work immediately with task remaining 1
  const r3 = await gov.acquireRequest('t1', 'b.test');
  await assert.rejects(() => gov.acquireRequest('t1', 'c.test'), /Request budget exhausted/);
  r1(); r2(); r3();
  // reset new task for concurrency/abort test
  limits.maxConcurrentPerHost = 1;
  const p1 = await gov.acquireRequest('t2', 'slow.test');
  const p2 = gov.acquireRequest('t2', 'slow.test');
  let p2Settled = false;
  p2.then(() => { p2Settled = true; }, () => { p2Settled = true; });
  await new Promise((r) => setTimeout(r, 30));
  assert.equal(p2Settled, false);
  const ctrl = new AbortController();
  const p3 = gov.acquireRequest('t2', 'slow.test', ctrl.signal);
  ctrl.abort();
  await assert.rejects(() => p3, ResourceLimitError);
  p1();
  (await p2)();
  gov.recordToolCall('t1'); gov.recordToolCall('t1');
  assert.throws(() => gov.recordToolCall('t1'), /Tool-call budget/);
  gov.recordExternalToolRun('t1');
  assert.throws(() => gov.recordExternalToolRun('t1'), /External-tool execution budget/);
  const stats = gov.stats('t1');
  assert.ok(stats.requests >= 3);
  assert.equal(stats.toolCalls, 2);
});

test('v3 security: evidence manifests are signed/hash-chained and live verification detects post-manifest tampering', async () => {
  const lab = createLab();
  await lab.start();
  const t = await startTestServer();
  try {
    const project = await t.api('POST', '/api/projects', { name: 'Manifest Project' });
    const task = await t.api('POST', '/api/tasks', { projectId: project.id, title: 'Manifest task', targets: [lab.url], authorized: true, authorizationNote: 'Owned lab', allowStateChanges: true });
    t.platform.tasks.update(task.id, { status: 'running', phase: 'testing' });
    const token = randomToken(24);
    t.platform.tasks.setAgentAuth(task.id, hashToken(token), 'assessment');
    const tool = async (name: string, args: Record<string, unknown>) => {
      const r = await t.request('POST', `/internal/agent/tools/${name}`, { taskId: task.id, role: 'assessment', toolName: name, args }, { token: null, headers: { 'x-agent-token': token } });
      assert.equal(r.status, 200);
      return r.data;
    };
    const httpRes = await tool('drift_http', { method: 'GET', url: `${lab.url}/app.js` });
    assert.equal(httpRes.ok, true);
    const saved = await tool('drift_save_finding', { title: 'Manifest evidence test finding', category: 'info_disclosure', severity: 'medium', description: 'Finding with captured traffic and a note used to test signed manifests.', endpoint: `${lab.url}/app.js`, method: 'GET', reproduction_steps: ['GET /app.js'], evidence: [{ type: 'traffic', id: httpRes.data.traffic_id }, { type: 'note', title: 'note', content: 'original note' }] });
    assert.equal(saved.ok, true);
    const m1 = await t.api('POST', `/api/tasks/${task.id}/evidence-manifest`, {});
    assert.equal(m1.seq, 1);
    assert.match(m1.digest, /^[a-f0-9]{64}$/);
    assert.match(m1.signature, /^[a-f0-9]{64}$/);
    assert.equal(m1.previousDigest, null);
    const m2 = await t.api('POST', `/api/tasks/${task.id}/evidence-manifest`, {});
    assert.equal(m2.seq, 2);
    assert.equal(m2.previousDigest, m1.digest);
    const list = await t.api('GET', `/api/tasks/${task.id}/evidence-manifests`);
    assert.equal(list.length, 2);
    const verified = await t.api('GET', `/api/evidence-manifests/${m2.id}/verify?live=1`);
    assert.equal(verified.ok, true);
    assert.equal(verified.signatureValid, true);
    assert.equal(verified.digestValid, true);
    assert.equal(verified.chainValid, true);
    assert.equal(verified.liveValid, true);
    assert.ok(verified.manifest.payload.findings[0].evidence.length === 2);
    assert.ok(verified.manifest.payload.findings[0].evidence[0].provenance);
    // Tamper finding note content -> live verification must detect digest mismatch.
    t.platform.db.run(`UPDATE finding_evidence SET content_text = ? WHERE finding_id = ? AND kind = 'note'`, 'TAMPERED NOTE', saved.data.findingId);
    const liveBad = await t.api('GET', `/api/evidence-manifests/${m2.id}/verify?live=1`);
    assert.equal(liveBad.liveValid, false);
    assert.equal(liveBad.ok, false);
    // Tamper manifest payload -> digest/signature invalid.
    t.platform.db.run(`UPDATE evidence_manifests SET payload_json = ? WHERE id = ?`, JSON.stringify({ tampered: true }), m1.id);
    const tamperM1 = await t.api('GET', `/api/evidence-manifests/${m1.id}/verify`);
    assert.equal(tamperM1.digestValid, false);
    assert.equal(tamperM1.signatureValid, false);
    const listAudit = await t.api('GET', '/api/audit?limit=200');
    assert.ok(listAudit.some((a: any) => a.action === 'evidence.manifest_created'));
  } finally {
    await t.close();
    await lab.close();
  }
});

test('v3 security: provider pricing parsing, live streaming/tool/JSON probe, retry behavior and weighted cost model', async () => {
  const parsed = parseModelsPayload({ data: [
    { id: 'vendor/model-x', object: 'model', context_length: 128000, pricing: { prompt: 0.5, completion: 1.5, cache_read: 0.1 }, tags: 'Text, Tools', supported_endpoint_types: ['openai', 'openai-response'] },
    { id: 'deepseek/deepseek-v4.1-flash-1214-free', object: 'model', tags: 'Text', supported_endpoint_types: ['openai'] },
    { id: 'vendor/small-rate', pricing: { input: 0.000002, output: 0.000006 } },
  ] }, 'tokenrouter');
  assert.equal(parsed[0].pricing?.input, 0.5);
  assert.equal(parsed[0].pricing?.output, 1.5);
  assert.equal(parsed[0].pricing?.cacheRead, 0.1);
  assert.deepEqual(parsed[0].tags, ['Text', 'Tools']);
  assert.deepEqual(parsed[0].supportedEndpoints, ['openai', 'openai-response']);
  assert.equal(parsed[1].free, true);
  assert.equal(parsed[1].pricing?.input, 0);
  assert.equal(parsed[2].pricing?.input, 2, 'sub-millicent per-token rates normalized to per-million');
  // Mock OpenAI-compatible server: first chat attempt returns 429 then succeeds; tool call + JSON response support.
  let calls = 0;
  let saw429 = false;
  const mock = http.createServer(async (req, res) => {
    let raw = ''; for await (const c of req) raw += c;
    if (req.url === '/v1/models') { res.writeHead(200, { 'content-type': 'application/json' }); res.end(JSON.stringify({ object: 'list', data: [{ id: 'mock-probe', context_length: 64000, pricing: { prompt: 1, completion: 2 }, tags: 'Tools' }] })); return; }
    if (req.url === '/v1/chat/completions' && req.method === 'POST') {
      calls++;
      const body = JSON.parse(raw);
      if (!saw429) { saw429 = true; res.writeHead(429, { 'content-type': 'application/json', 'retry-after': '0' }); res.end(JSON.stringify({ error: { message: 'rate limited' } })); return; }
      const wantsTool = Array.isArray(body.tools) && body.tools.length > 0;
      const wantsJson = body.response_format?.type === 'json_object';
      res.writeHead(200, { 'content-type': 'text/event-stream' });
      const send = (delta: Record<string, unknown>, finish: string | null = null) => res.write(`data: ${JSON.stringify({ id: 'x', object: 'chat.completion.chunk', choices: [{ index: 0, delta, finish_reason: finish }], usage: finish ? { prompt_tokens: 10, completion_tokens: 5, total_tokens: 15 } : undefined })}\n\n`);
      if (wantsTool) {
        send({ tool_calls: [{ index: 0, id: 'call_1', type: 'function', function: { name: 'drift_probe_echo', arguments: '{"text":"hello"}' } }] });
        send({}, 'tool_calls');
      } else if (wantsJson) {
        send({ content: '{"ok":true,"provider":"tokenrouter"}' });
        send({}, 'stop');
      } else {
        send({ content: 'DRIFT_' });
        send({ content: 'PROBE_OK' });
        send({}, 'stop');
      }
      res.write('data: [DONE]\n\n');
      res.end();
      return;
    }
    res.writeHead(404); res.end('nope');
  });
  await new Promise<void>((resolve) => mock.listen(0, '127.0.0.1', () => resolve()));
  const mockPort = (mock.address() as { port: number }).port;
  const t = await startTestServer();
  try {
    const prov = await t.api('POST', '/api/providers', { name: 'Probe Mock', kind: 'openai-compatible', baseUrl: `http://127.0.0.1:${mockPort}/v1`, apiKey: 'probe-secret-key', defaultModel: 'mock-probe' });
    const tested = await t.api('POST', `/api/providers/${prov.id}/test`, {});
    assert.equal(tested.ok, true);
    const probe = await t.api('POST', `/api/providers/${prov.id}/probe`, { thinking: 'low' });
    assert.equal(probe.ok, true, JSON.stringify(probe));
    assert.equal(probe.capabilities.chat, true);
    assert.equal(probe.capabilities.streaming, true);
    assert.equal(probe.capabilities.toolCalling, true);
    assert.equal(probe.capabilities.structuredJson, true);
    assert.ok(probe.steps.find((s: any) => s.name === 'chat_streaming').attempts >= 2, '429 first attempt should be retried');
    assert.ok(probe.steps.find((s: any) => s.name === 'chat_streaming').latencyMs < 5000);
    assert.ok(probe.usage?.prompt_tokens === 10 || probe.usage?.total_tokens === 15);
    assert.ok(!JSON.stringify(probe).includes('probe-secret-key'));
    assert.ok(calls >= 4);
    // piModelsConfig pricing fields
    const svc = t.platform.providers;
    const resolved = svc.resolveForRole('assessment', { providerId: prov.id, model: 'mock-probe', verifierProviderId: null, verifierModel: '', thinking: 'low' });
    const cfg = svc.piModelsConfig(resolved) as any;
    const modelCfg = cfg.providers[piProviderId(prov.id)].models[0];
    assert.equal(modelCfg.cost.input, 1);
    assert.equal(modelCfg.cost.output, 2);
    assert.equal(modelCfg.cost.cacheRead, 1);
  } finally {
    await t.close();
    await new Promise<void>((resolve) => mock.close(() => resolve()));
  }
});
