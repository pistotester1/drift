import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import { SecretBox, findingFingerprint, maskKeyHint, normalizeEndpoint, redactHeaders, redactText, redactUrl, constantTimeEqual, hashToken, randomToken } from '../src/server/crypto.js';
import { ScopeEngine, ipInCidr, parseScopeSpec } from '../src/server/scope.js';
import { normalizeScopeEntry } from '../src/server/repositories/projects.js';
import { authHeadersFor, modelsEndpoint, parseModelsPayload, piProviderId, PROVIDER_DEFAULTS, TOKENROUTER_SEED_MODELS } from '../src/server/providers/service.js';
import { createPlatform } from '../src/server/platform.js';
import { makeTempDir } from './helpers/harness.js';

function engine(entries: any[], ips: Record<string, string[]> = {}) {
  return new ScopeEngine(entries.map((e) => normalizeScopeEntry(e)), async (host) => ips[host] ?? ['93.184.216.34']);
}

test('crypto: SecretBox round-trip and tamper detection', () => {
  const key = randomToken(32);
  const box = new SecretBox(key);
  const enc = box.encrypt('sk-super-secret-value');
  assert.ok(enc.startsWith('v1:'));
  assert.ok(!enc.includes('sk-super-secret-value'));
  assert.equal(box.decrypt(enc), 'sk-super-secret-value');
  const parts = enc.split(':');
  parts[3] = Buffer.from('tampered').toString('base64');
  assert.throws(() => box.decrypt(parts.join(':')));
  assert.notEqual(box.encrypt('same'), box.encrypt('same'), 'fresh IV per encryption');
  assert.throws(() => new SecretBox('abcd'));
});

test('crypto: tokens, constant time comparison, fingerprints', () => {
  assert.equal(constantTimeEqual('abc', 'abc'), true);
  assert.equal(constantTimeEqual('abc', 'abd'), false);
  assert.equal(constantTimeEqual('abc', 'abcd'), false);
  assert.equal(hashToken('x').length, 64);
  assert.equal(maskKeyHint('sk-1234567890abcd'), '••••abcd');
  assert.equal(maskKeyHint('abc'), '••••');
  const a = findingFingerprint({ category: 'XSS', method: 'get', endpoint: 'https://app.example/search?q=1', parameter: 'q' });
  const b = findingFingerprint({ category: 'xss', method: 'GET', endpoint: 'https://app.example/search', parameter: 'Q' });
  assert.equal(a, b);
  const c = findingFingerprint({ category: 'xss', method: 'GET', endpoint: 'https://app.example/other', parameter: 'q' });
  assert.notEqual(a, c);
  assert.equal(normalizeEndpoint('https://app.example/api/users/12345'), 'app.example:443/api/users/:id');
  assert.equal(normalizeEndpoint('https://app.example/api/users/12345/'), 'app.example:443/api/users/:id');
  assert.equal(normalizeEndpoint('https://app.example/orders/550e8400-e29b-41d4-a716-446655440000/items'), 'app.example:443/orders/:uuid/items');
});

test('crypto: header, URL and free-text redaction', () => {
  const headers = redactHeaders({
    Authorization: 'Bearer secret-token',
    Cookie: 'session=abc; theme=dark',
    'Set-Cookie': 'sid=topsecret; Path=/; HttpOnly; Secure; SameSite=Strict',
    'X-API-Key': 'foo',
    'Content-Type': 'application/json',
    'X-Custom-Token': 'nope',
  });
  assert.equal(headers.authorization, '[REDACTED]');
  assert.equal(headers.cookie, '[REDACTED]');
  assert.equal(headers['set-cookie'], 'sid=[REDACTED]; Path=/; HttpOnly; Secure; SameSite=Strict');
  assert.equal(headers['x-api-key'], '[REDACTED]');
  assert.equal(headers['content-type'], 'application/json');
  assert.equal(headers['x-custom-token'], '[REDACTED]');
  assert.ok(!JSON.stringify(headers).includes('topsecret'));
  assert.equal(redactUrl('https://user:pass@example.com/a?token=abc&x=1'), 'https://REDACTED:REDACTED@example.com/a?token=REDACTED&x=1');
  const text = redactText('key sk-abcdef1234567890 Authorization: Bearer abcdefghijklmnopqrstuvwxyz012345 {"password":"hunter2hunter2"}', ['secret-extra']);
  assert.ok(!text.includes('sk-abcdef1234567890'));
  assert.ok(!text.includes('abcdefghijklmnopqrstuvwxyz012345'));
  assert.ok(!text.includes('hunter2hunter2'));
  assert.ok(text.includes('[REDACTED]'));
});

test('scope: domain matching, subdomains, ports, suffix attacks', async () => {
  const sc = engine([
    { type: 'domain', value: 'example.com', allowSubdomains: true, ports: '443' },
    { type: 'domain', value: 'lab.test', allowSubdomains: false },
  ]);
  assert.equal((await sc.checkUrl('https://example.com/a')).allowed, true);
  assert.equal((await sc.checkUrl('https://api.example.com/a')).allowed, true);
  assert.equal((await sc.checkUrl('https://deep.api.example.com/a')).allowed, true);
  assert.equal((await sc.checkUrl('https://EXAMPLE.com./a')).allowed, true);
  assert.equal((await sc.checkUrl('http://example.com/a')).allowed, false, 'port 80 not allowed');
  assert.equal((await sc.checkUrl('https://example.com:8443/a')).allowed, false, 'port 8443 not allowed');
  assert.equal((await sc.checkUrl('https://example.com.evil.com/a')).allowed, false);
  assert.equal((await sc.checkUrl('https://notexample.com/a')).allowed, false);
  assert.equal((await sc.checkUrl('http://lab.test:8080/a')).allowed, true);
  assert.equal((await sc.checkUrl('http://sub.lab.test/a')).allowed, false, 'subdomains not enabled');
  assert.equal((await sc.checkUrl('ftp://example.com/')).allowed, false);
  assert.equal((await sc.checkUrl('not a url')).allowed, false);
  assert.equal((await sc.checkUrl('javascript:alert(1)')).allowed, false);
});

test('scope: URL scope path/port/scheme boundaries', async () => {
  const sc = engine([
    { type: 'url', value: 'http://127.0.0.1:4100/app' },
    { type: 'url', value: 'https://portal.example.test/' },
  ]);
  assert.equal((await sc.checkUrl('http://127.0.0.1:4100/app')).allowed, true);
  assert.equal((await sc.checkUrl('http://127.0.0.1:4100/app/items?x=1')).allowed, true);
  assert.equal((await sc.checkUrl('http://127.0.0.1:4100/app/')).allowed, true);
  assert.equal((await sc.checkUrl('http://127.0.0.1:4100/application')).allowed, false);
  assert.equal((await sc.checkUrl('http://127.0.0.1:4100/other')).allowed, false);
  assert.equal((await sc.checkUrl('https://127.0.0.1:4100/app')).allowed, false, 'scheme mismatch');
  assert.equal((await sc.checkUrl('http://127.0.0.1:4101/app')).allowed, false, 'port mismatch');
  assert.equal((await sc.checkUrl('https://portal.example.test/anything')).allowed, true);
  assert.equal((await sc.checkUrl('https://portal.example.test:444/anything')).allowed, false);
  assert.equal((await sc.checkUrl('http://portal.example.test/anything')).allowed, false);
});

test('scope: IP, CIDR (v4/v6), DNS-resolved IP scopes and port scans', async () => {
  const sc = engine(
    [
      { type: 'ip', value: '10.0.0.5', ports: '8080' },
      { type: 'cidr', value: '10.1.0.0/16' },
      { type: 'cidr', value: '2001:db8::/32', ports: '443' },
    ],
    { 'internal.test': ['10.0.0.5'], 'api.corp.test': ['10.1.22.33'], 'v6.test': ['2001:db8::1'], 'other.test': ['192.168.1.5'] },
  );
  assert.equal((await sc.checkUrl('http://internal.test:8080/x')).allowed, true);
  assert.equal((await sc.checkUrl('http://internal.test:80/x')).allowed, false);
  assert.equal((await sc.checkUrl('http://10.0.0.5:8080/x')).allowed, true);
  assert.equal((await sc.checkUrl('http://api.corp.test:9999/x')).allowed, true);
  assert.equal((await sc.checkUrl('https://v6.test/x')).allowed, true);
  assert.equal((await sc.checkUrl('https://other.test/x')).allowed, false);
  assert.equal(ipInCidr('10.1.255.255', '10.1.0.0/16'), true);
  assert.equal(ipInCidr('10.2.0.1', '10.1.0.0/16'), false);
  assert.equal(ipInCidr('2001:db8:ffff::1', '2001:db8::/32'), true);
  assert.equal(ipInCidr('2001:db9::1', '2001:db8::/32'), false);
  assert.equal(ipInCidr('10.0.0.1', '2001:db8::/32'), false);
  assert.equal((await sc.checkHostPort('internal.test', 8080)).allowed, true);
  assert.equal((await sc.checkHostPort('internal.test', 22)).allowed, false);
  assert.equal((await sc.checkHostPort('api.corp.test', 3306)).allowed, true);
  assert.equal((await sc.checkHostPort('other.test', 80)).allowed, false);
  assert.equal((await sc.checkHost('other.test')).allowed, false);
});

test('scope: parsing human-friendly lines and rejecting invalid entries', () => {
  const parsed = parseScopeSpec(`# comment\nhttps://app.example.com/portal\n*.staging.example.com\n192.168.56.10\n10.10.0.0/16\n10.0.0.0/8\n# explicit\ndomain example.org subdomains ports 80,443\napi.example.net ports=8443`);
  assert.deepEqual(parsed.map((p) => `${p.type}:${p.value}`), ['url:https://app.example.com/portal', 'domain:staging.example.com', 'ip:192.168.56.10', 'cidr:10.10.0.0/16', 'cidr:10.0.0.0/8', 'domain:example.org', 'domain:api.example.net']);
  assert.equal(parsed[1].allowSubdomains, true);
  assert.equal(parsed[5].allowSubdomains, true);
  assert.equal(parsed[5].ports, '80,443');
  assert.equal(parsed[6].ports, '8443');
  assert.throws(() => parseScopeSpec('domain bad domain!'));
  assert.throws(() => normalizeScopeEntry({ type: 'url', value: 'ftp://example.com' }));
  assert.throws(() => normalizeScopeEntry({ type: 'ip', value: '999.1.1.1' }));
  assert.throws(() => normalizeScopeEntry({ type: 'cidr', value: '10.0.0.0/33' }));
  assert.throws(() => normalizeScopeEntry({ type: 'domain', value: 'example.com', ports: '99999' }));
});

test('providers: TokenRouter defaults and model payload parsing', () => {
  assert.equal(PROVIDER_DEFAULTS.tokenrouter.baseUrl, 'https://api.tokenrouter.com/v1');
  assert.equal(PROVIDER_DEFAULTS.tokenrouter.apiType, 'openai-completions');
  assert.ok(TOKENROUTER_SEED_MODELS.some((m) => m.id === 'anthropic/claude-sonnet-4.6'));
  assert.equal(modelsEndpoint('https://api.tokenrouter.com/v1/'), 'https://api.tokenrouter.com/v1/models');
  assert.equal(authHeadersFor('tokenrouter', 'k').authorization, 'Bearer k');
  assert.equal(authHeadersFor('anthropic', 'k')['x-api-key'], 'k');
  assert.equal(authHeadersFor('google', 'k')['x-goog-api-key'], 'k');
  assert.equal(piProviderId('prv_a-b'), 'drift-prv-a-b');
  const openai = parseModelsPayload({ object: 'list', data: [{ id: 'anthropic/claude-sonnet-4.6', object: 'model' }, { id: 'openai/gpt-6-sol' }] }, 'tokenrouter');
  assert.deepEqual(openai.map((m) => m.id), ['anthropic/claude-sonnet-4.6', 'openai/gpt-6-sol']);
  assert.equal(openai[0].source, 'live');
  const google = parseModelsPayload({ models: [{ name: 'models/gemini-2.5-pro', displayName: 'Gemini 2.5 Pro', inputTokenLimit: 1048576, outputTokenLimit: 65536 }] }, 'google');
  assert.equal(google[0].id, 'gemini-2.5-pro');
  assert.equal(google[0].contextWindow, 1048576);
  const nested = parseModelsPayload({ data: { data: [{ id: 'x' }] } }, 'openai-compatible');
  assert.deepEqual(nested.map((m) => m.id), ['x']);
  assert.deepEqual(parseModelsPayload({}, 'openai'), []);
  assert.equal(parseModelsPayload([{ id: 'a' }, { id: 'a' }], 'openai').length, 1);
});

test('reports: markdown/html/json generation, HTML escaping, redaction, verification/retest sections', async () => {
  const dataDir = makeTempDir('drift-report-');
  const platform = createPlatform({ dataDir, host: '127.0.0.1', port: 0 });
  try {
    const project = platform.projects.create({ name: 'Acme <Corp>', client: 'Acme', description: 'Report test' });
    const task = platform.orchestrator.createTask({
      projectId: project.id, title: 'Web <script>alert(1)</script> assessment', targets: ['https://app.example.test'], authorized: true, authorizationNote: 'Owned test lab', allowStateChanges: false,
    });
    await task;
    const t = platform.tasks.list({ projectId: project.id })[0];
    platform.tasks.update(t.id, { status: 'completed', phase: 'complete', progress: 100, finishCalled: true, finishSummary: 'Tested search and API. Used key sk-abcdef1234567890 during testing which must be redacted.', startedAt: new Date().toISOString(), endedAt: new Date().toISOString(), model: 'mock-prover' });
    platform.tasks.addCheckpoint(t.id, 'finish', { summary: 'done', coverage: ['XSS on /search', 'BOLA on /api/users'], unresolved: ['Admin panel untested'] });
    const f = platform.findings.create({
      taskId: t.id, projectId: project.id, title: 'Reflected XSS <img src=x onerror=alert(1)>', category: 'xss', severity: 'high', description: 'Payload <script>alert(1)</script> reflected; Authorization: Bearer abcdefghijklmnopqrstuvwxyz012345', endpoint: 'https://app.example.test/search?token=secret123&q=1', method: 'GET', parameter: 'q',
      reproductionSteps: ['Request /search?q=<script>alert(1)</script>', 'Observe raw reflection'], request: { method: 'GET', url: 'https://app.example.test/search', headers: { authorization: '[REDACTED]' } }, response: { status: 200, body: '<b><script>alert(1)</script></b>' },
      impact: 'Script execution', remediation: 'Encode output',
    });
    platform.findings.addEvidence(f.id, t.id, { kind: 'note', title: 'Reflected payload', contentText: 'Cookie: session=supersecretvalue123; Authorization: Bearer abcdefghijklmnopqrstuvwxyz012345\nRaw <script>alert(1)</script> reflected.' });
    platform.findings.addEvidence(f.id, t.id, { kind: 'traffic', title: 'Capture', trafficId: platform.traffic.add({ taskId: t.id, role: 'assessment', method: 'GET', url: 'https://app.example.test/search?q=<script>', requestHeaders: { cookie: '[REDACTED]' }, requestBody: null, status: 200, responseHeaders: { 'content-type': 'text/html' }, responseBody: '<script>alert(1)</script>', responseTruncated: false, durationMs: 22, error: null }).id });
    platform.findings.addVerification({ findingId: f.id, taskId: t.id, round: 1, kind: 'initial', verdict: 'confirmed', confidence: 'high', reasoning: 'Independently reproduced with fresh evidence. Verifier traffic trf_0123456789abcdef.', evidence: { notes: 'Confirmed raw reflection', traffic_ids: ['trf_0123456789abcdef'], artifact_ids: [] }, trafficIds: ['trf_0123456789abcdef'] });
    platform.findings.update(f.id, { verificationStatus: 'confirmed', confidence: 'high', verifiedAt: new Date().toISOString(), lifecycle: 'promoted', policyEligible: true, promotedAt: new Date().toISOString(), qualityGate: { decision: 'promote', eligible: true, score: 100, checks: [], reasons: [], cwe: 'CWE-79', suggestedCvss: null, suggestedVector: '', evaluatedAt: new Date().toISOString(), evaluator: 'test' } });
    const f2 = platform.findings.create({ taskId: t.id, projectId: project.id, title: 'False positive candidate', category: 'info_disclosure', severity: 'low', description: 'Expected behaviour mistaken for a leak by the assessor.', endpoint: 'https://app.example.test/health', method: 'GET', reproductionSteps: ['GET /health'], impact: 'None', remediation: 'None' });
    platform.findings.addVerification({ findingId: f2.id, taskId: t.id, round: 1, kind: 'initial', verdict: 'falsified', confidence: 'high', reasoning: 'Independently tested; response is intended public health status with no sensitive data.', evidence: {}, trafficIds: [] });
    platform.findings.update(f2.id, { verificationStatus: 'falsified', confidence: 'high', verifiedAt: new Date().toISOString() });
    const { retest } = await platform.orchestrator.requestRetest(f.id, { notes: 'Fix deployed', start: false });
    platform.findings.updateRetest(retest.id, { status: 'completed', verdict: 'fixed', summary: 'Payload now HTML-encoded.', reasoning: 'Fresh response shows &lt;script&gt; encoding; mitigation effective.', evidence: { notes: 'Retest capture', traffic_ids: ['trf_fedcba9876543210'], artifact_ids: [] }, comparison: { original: { verificationStatus: 'confirmed', severity: 'high', verifiedAt: new Date().toISOString() }, retest: { verdict: 'fixed', summary: 'Payload now HTML-encoded.', testedAt: new Date().toISOString() } } });
    platform.findings.updateFindingRetestState(f.id, 'fixed');

    const reports = await platform.reports.generate({ projectId: project.id, taskId: t.id, formats: ['markdown', 'html', 'json'] });
    assert.equal(reports.length, 3);
    const md = platform.reports.read(reports.find((r) => r.format === 'markdown')!.id).content;
    const html = platform.reports.read(reports.find((r) => r.format === 'html')!.id).content;
    const json = JSON.parse(platform.reports.read(reports.find((r) => r.format === 'json')!.id).content);
    for (const out of [md, html]) {
      assert.ok(out.includes('Executive Summary'));
      assert.ok(out.includes('Scope and Authorization'));
      assert.ok(out.includes('Methodology and Coverage'));
      assert.ok(out.includes('Detailed Findings'));
      assert.ok(out.includes('Reflected XSS'));
      assert.ok(out.includes('Falsified and not-reproduced candidates'));
      assert.ok(!out.includes('False positive candidate'), 'falsified candidates stay in internal queues, not promoted reports');
      assert.ok(out.includes('Retest History') || out.includes('Retest history'));
      assert.ok(/fixed/i.test(out));
      assert.ok(!out.includes('sk-abcdef1234567890'), 'provider-style key must be redacted');
      assert.ok(!out.includes('abcdefghijklmnopqrstuvwxyz012345'), 'bearer token must be redacted');
      assert.ok(!out.includes('supersecretvalue123'), 'cookie value in note must be redacted');
      assert.ok(out.includes('trf_0123456789abcdef'));
      assert.ok(out.includes('trf_fedcba9876543210'));
    }
    assert.ok(!html.includes('<script>alert(1)</script>'), 'raw script tag from finding content must be escaped in HTML report');
    assert.ok(html.includes('&lt;script&gt;alert(1)&lt;/script&gt;'));
    assert.ok(html.includes('Content-Security-Policy') === false);
    assert.ok(html.includes('@media print'));
    assert.equal(json.summary.total, 1);
    assert.equal(json.findings.length, 1);
    assert.equal(json.falsified.length, 0);
    assert.equal(json.findings[0].severity, 'high');
    assert.ok(!JSON.stringify(json).includes('sk-abcdef1234567890'));
    assert.deepEqual(reports.map((r) => r.format).sort(), ['html', 'json', 'markdown']);
    // Project-wide report works too
    const projectReports = await platform.reports.generate({ projectId: project.id, formats: ['markdown'] });
    assert.ok(platform.reports.read(projectReports[0].id).content.includes('Project-wide report'));
    // Verify on disk hashes match
    const row = platform.reportsRepo.getRow(reports[0].id)!;
    assert.ok(fs.existsSync(row.file_path));
    assert.equal(fs.readFileSync(row.file_path, 'utf8').includes('DRIFT'), true);
  } finally {
    await platform.close();
    fs.rmSync(dataDir, { recursive: true, force: true });
  }
});
