import test from 'node:test';
import assert from 'node:assert/strict';
import { startTestServer, type TestServer } from './helpers/harness.js';
import { createLab02, type Lab02 } from './helpers/lab-0_2.js';
import { hashToken, randomToken } from '../src/server/crypto.js';
import { analyzeVulnerabilityEvidence } from '../src/server/services/evidence-analysis.js';

async function tool(t: TestServer, taskId: string, role: string, token: string, name: string, args: Record<string, unknown> = {}): Promise<any> {
  const r = await t.request('POST', `/internal/agent/tools/${name}`, { taskId, role, toolName: name, args }, { token: null, headers: { 'x-agent-token': token } });
  assert.equal(r.status, 200, `${name} HTTP ${r.status}`);
  return r.data;
}

function runTest(t: TestServer, taskId: string, token: string, args: Record<string, unknown>): Promise<any> {
  return tool(t, taskId, 'assessment', token, 'drift_test', args);
}
function evidenceRows(t: TestServer, ids: string[]): any[] {
  return [...new Set(ids)].map((id) => t.platform.traffic.get(id)).filter(Boolean);
}
function tokenFor(exp: 'past' | 'future'): string {
  const header = Buffer.from(JSON.stringify({ alg: 'HS256', typ: 'JWT' })).toString('base64url');
  const payload = Buffer.from(JSON.stringify({ sub: 'alice', role: 'user', exp: Math.floor(Date.now() / 1000) + (exp === 'past' ? -3600 : 3600) })).toString('base64url');
  const sig = Buffer.from('sig').toString('base64url');
  return `${header}.${payload}.${sig}`;
}

test('0.2.0 hunting improvements: repeated SQLi boolean control rejects reflection echo, race proves persisted read-back invariant, cache poison requires cacheable sequential replay, session comparison filters own-tenant data', { timeout: 60000 }, async () => {
  const lab = createLab02(); await lab.start();
  const t = await startTestServer();
  try {
    const project = await t.api('POST', '/api/projects', { name: 'Hunting 0.2 improvements' });
    const task = await t.api('POST', '/api/tasks', { projectId: project.id, title: 'Hunting improvement task', targets: [lab.url], scope: [{ type: 'url', value: lab.url }], authorized: true, authorizationNote: 'owned local lab', allowStateChanges: true, maxTurns: 50 });
    t.platform.tasks.update(task.id, { status: 'running', phase: 'testing', startedAt: new Date().toISOString() });
    const tok = randomToken(24); t.platform.tasks.setAgentAuth(task.id, hashToken(tok), 'assessment');

    // SQLi boolean: truthful differential detected with repeated controls; echo-only variation rejected.
    const sqliPos = await runTest(t, task.id, tok, { action: 'sqli_scan', url: `${lab.url}/api/sqli-bool`, parameter: 'q', repeats: 2 });
    assert.equal(sqliPos.ok, true, sqliPos.text);
    const sqliCand = sqliPos.data.observations.find((o: any) => o.status === 'candidate');
    assert.ok(sqliCand, JSON.stringify(sqliPos.data.observations));
    assert.equal(sqliCand.details.repeats, 2);
    assert.equal(sqliCand.details.baselineStable, true);
    assert.equal(sqliCand.details.echoStrippingApplied, true);
    assert.match(sqliCand.summary, /repeated control pairs|echoes/i);
    const sqliNeg = await runTest(t, task.id, tok, { action: 'sqli_scan', url: `${lab.url}/api/sqli-echo`, parameter: 'q', repeats: 2 });
    assert.equal(sqliNeg.ok, true, sqliNeg.text);
    assert.ok(!sqliNeg.data.observations.some((o: any) => o.status === 'candidate'), 'reflected input echo alone is rejected after echo stripping');

    // Race: before/after state read-back required; transient response-only anomaly is inconclusive; safe atomic negative.
    const racePos = await runTest(t, task.id, tok, { action: 'race', readback_url: `${lab.url}/api/redeem-vuln-state?code=ONCE`, request: { method: 'GET', url: `${lab.url}/api/redeem-vuln?code=ONCE` }, count: 5, expected_success: 1 });
    assert.equal(racePos.ok, true, racePos.text);
    const raceCand = racePos.data.observations[0];
    assert.equal(raceCand.status, 'candidate');
    assert.equal(raceCand.confidence, 'high');
    assert.equal(raceCand.details.stateChanged, true);
    assert.equal(raceCand.details.stateProvesMultiple, true);
    assert.match(raceCand.summary, /before\/after read-back/i);
    assert.ok(raceCand.evidenceTrafficIds.length >= 7, 'before + 5 burst + after read-back traffic cited');
    const raceNeg = await runTest(t, task.id, tok, { action: 'race', readback_url: `${lab.url}/api/redeem-safe-state?code=ONCE`, request: { method: 'GET', url: `${lab.url}/api/redeem-safe?code=ONCE` }, count: 5, expected_success: 1 });
    assert.ok(!raceNeg.data.observations.some((o: any) => o.status === 'candidate'));
    const raceTransient = await runTest(t, task.id, tok, { action: 'race', readback_url: `${lab.url}/api/redeem-nostate-state?code=ONCE`, request: { method: 'GET', url: `${lab.url}/api/redeem-nostate?code=ONCE` }, count: 5, expected_success: 1 });
    assert.equal(raceTransient.ok, true);
    assert.equal(raceTransient.data.observations[0].status, 'inconclusive', 'response-level anomaly without persisted read-back change is not a candidate');
    const raceNoReadback = await runTest(t, task.id, tok, { action: 'race', request: { method: 'GET', url: `${lab.url}/api/redeem-vuln?code=ONCE` }, count: 5, expected_success: 1 });
    assert.equal(raceNoReadback.ok, false);
    assert.match(raceNoReadback.text, /readback_url is required/i);

    // Cache: poison must be cacheable AND survive sequential replay without poison header; no-store reflection rejected.
    const cachePos = await runTest(t, task.id, tok, { action: 'cache_probe', url: `${lab.url}/cache-vuln`, method: 'GET' });
    assert.equal(cachePos.ok, true, cachePos.text);
    const cacheCand = cachePos.data.observations.find((o: any) => o.status === 'candidate');
    assert.ok(cacheCand, JSON.stringify(cachePos.data.observations));
    assert.equal(cacheCand.details.replayWithoutHeader, undefined);
    assert.equal(cacheCand.details.replayReflected, true);
    assert.equal(cacheCand.details.replayHashSameAsPoison, true);
    assert.equal(cacheCand.details.cacheability.cacheable, true);
    assert.match(cacheCand.summary, /sequential replay/i);
    assert.ok(cacheCand.evidenceTrafficIds.length >= 3);
    const cacheNeg = await runTest(t, task.id, tok, { action: 'cache_probe', url: `${lab.url}/cache-safe`, method: 'GET' });
    assert.ok(!cacheNeg.data.observations.some((o: any) => o.status === 'candidate'));
    const cacheNoStore = await runTest(t, task.id, tok, { action: 'cache_probe', url: `${lab.url}/cache-nocache`, method: 'GET' });
    assert.ok(!cacheNoStore.data.observations.some((o: any) => o.status === 'candidate'), 'no-store unkeyed reflection is not reported as cache poisoning');
    assert.equal(cacheNoStore.data.observations[0].status, 'inconclusive');

    // Session comparison ownership filter: own-tenant response must not be flagged; cross-tenant baseline marker exposure is flagged.
    const own = await runTest(t, task.id, tok, { action: 'session_compare', url: `${lab.url}/api/tenant-own`, method: 'GET', baseline_identity: 'alice', attack_identity: 'bob', baseline_headers: { Cookie: 'sid=alice' }, attack_headers: { Cookie: 'sid=bob' }, expect_denied_for: ['bob'] });
    assert.equal(own.ok, true, own.text);
    assert.ok(!own.data.observations.some((o: any) => o.status === 'candidate'), 'attack received only its own tenant data -> not candidate');
    assert.equal(own.data.ownershipChecks.ownTenantFiltered, 1);
    const cross = await runTest(t, task.id, tok, { action: 'session_compare', url: `${lab.url}/api/tenant-cross`, method: 'GET', baseline_identity: 'alice', attack_identity: 'bob', baseline_headers: { Cookie: 'sid=alice' }, attack_headers: { Cookie: 'sid=bob' }, expect_denied_for: ['bob'] });
    assert.equal(cross.ok, true, cross.text);
    const crossCand = cross.data.observations.find((o: any) => o.status === 'candidate');
    assert.ok(crossCand, JSON.stringify(cross.data.observations));
    assert.ok(crossCand.details.ownershipBoundary.exposedBaselineMarkers.includes('alpha-only-secret') || crossCand.details.ownershipBoundary.exposedBaselineMarkers.some((m: string) => /alice|alpha/.test(m)));
  } finally { await t.close(); await lab.close(); }
});

test('0.2.0 new hunting actions: JWT trust, OAuth redirect_uri, GraphQL field/batch authz, API methods/content-type and session lifecycle', { timeout: 60000 }, async () => {
  const lab = createLab02(); await lab.start();
  const t = await startTestServer();
  try {
    const project = await t.api('POST', '/api/projects', { name: 'Hunting 0.2 auth actions' });
    const task = await t.api('POST', '/api/tasks', { projectId: project.id, title: 'Hunting auth actions task', targets: [lab.url], scope: [{ type: 'url', value: lab.url }], authorized: true, authorizationNote: 'owned local lab', allowStateChanges: true, maxTurns: 60 });
    t.platform.tasks.update(task.id, { status: 'running', phase: 'testing', startedAt: new Date().toISOString() });
    const tok = randomToken(24); t.platform.tasks.setAgentAuth(task.id, hashToken(tok), 'assessment');

    // JWT trust: alg=none accepted + expired token accepted + weak-secret claim tamper; safe rejects all.
    const jwtNone = await runTest(t, task.id, tok, { action: 'jwt_trust', url: `${lab.url}/api/auth/jwt-vuln`, method: 'GET' });
    assert.equal(jwtNone.ok, true, jwtNone.text);
    assert.ok(jwtNone.data.observations.some((o: any) => o.status === 'candidate' && /alg=none|unsigned/i.test(o.summary)));
    const jwtExpired = await runTest(t, task.id, tok, { action: 'jwt_trust', url: `${lab.url}/api/auth/jwt-vuln`, method: 'GET', token: tokenFor('past') });
    assert.ok(jwtExpired.data.observations.some((o: any) => o.status === 'candidate' && o.details.case === 'expired-token'));
    const jwtWeak = await runTest(t, task.id, tok, { action: 'jwt_trust', url: `${lab.url}/api/auth/jwt-vuln`, method: 'GET', token: tokenFor('future'), secret: 'shared-lab-secret' });
    assert.ok(jwtWeak.data.observations.some((o: any) => o.status === 'candidate' && o.details.case === 'weak-secret-claim-tamper'));
    const jwtSafe = await runTest(t, task.id, tok, { action: 'jwt_trust', url: `${lab.url}/api/auth/jwt-safe`, method: 'GET', token: tokenFor('past') });
    assert.equal(jwtSafe.ok, true, jwtSafe.text);
    assert.ok(!jwtSafe.data.observations.some((o: any) => o.status === 'candidate'), JSON.stringify(jwtSafe.data.observations));

    // OAuth redirect_uri validation.
    const oauthVuln = await runTest(t, task.id, tok, { action: 'oauth_redirect', url: `${lab.url}/oauth/authorize`, client_id: 'drift-client', redirect_uri: `${lab.url}/callback` });
    assert.equal(oauthVuln.ok, true, oauthVuln.text);
    const oauthCand = oauthVuln.data.observations.find((o: any) => o.status === 'candidate');
    assert.ok(oauthCand, JSON.stringify(oauthVuln.data.observations));
    assert.match(oauthCand.details.location ?? '', /drift[a-z0-9]+\.example/);
    const oauthSafe = await runTest(t, task.id, tok, { action: 'oauth_redirect', url: `${lab.url}/oauth/authorize-safe`, client_id: 'drift-client', redirect_uri: `${lab.url}/callback` });
    assert.ok(!oauthSafe.data.observations.some((o: any) => o.status === 'candidate'), JSON.stringify(oauthSafe.data.observations));

    // GraphQL field authorization + batching.
    const gqlVuln = await runTest(t, task.id, tok, { action: 'graphql_authz', url: `${lab.url}/graphql-vuln`, query: '{ adminUser { id email role secret } }', baseline_query: '{ me { id email role } }', baseline_headers: { Cookie: 'sid=alice' }, attack_headers: { Cookie: 'sid=bob' }, batch: true });
    assert.equal(gqlVuln.ok, true, gqlVuln.text);
    const gqlCand = gqlVuln.data.observations.find((o: any) => o.status === 'candidate' && o.details.attackSensitiveFields?.includes('secret'));
    assert.ok(gqlCand, JSON.stringify(gqlVuln.data.observations));
    assert.ok(gqlVuln.data.observations.some((o: any) => o.status === 'candidate' && Number(o.details?.batchCount) >= 2), 'GraphQL batch sensitive-data observation recorded');
    const gqlSafe = await runTest(t, task.id, tok, { action: 'graphql_authz', url: `${lab.url}/graphql-safe`, query: '{ adminUser { id email role secret } }', baseline_query: '{ me { id email role } }', baseline_headers: { Cookie: 'sid=alice' }, attack_headers: { Cookie: 'sid=alice' } });
    assert.ok(!gqlSafe.data.observations.some((o: any) => o.status === 'candidate'), JSON.stringify(gqlSafe.data.observations));

    // API method + content-type inconsistencies.
    const apiVuln = await runTest(t, task.id, tok, { action: 'api_methods', url: `${lab.url}/api/method-vuln`, baseline_method: 'GET', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ role: 'admin' }) });
    assert.equal(apiVuln.ok, true, apiVuln.text);
    assert.ok(apiVuln.data.observations.some((o: any) => o.status === 'candidate' && /method|content-type/i.test(o.summary)));
    const ctypeVuln = await runTest(t, task.id, tok, { action: 'api_methods', url: `${lab.url}/api/ctype-vuln`, baseline_method: 'GET', method: 'POST', content_type_method: 'POST', content_types: ['application/json', 'text/plain'], body: 'hello' });
    assert.ok(ctypeVuln.ok, ctypeVuln.text);
    assert.ok(ctypeVuln.data.observations.some((o: any) => o.status === 'candidate' && /content-type/i.test(o.summary)), JSON.stringify(ctypeVuln.data.observations));
    const apiSafe = await runTest(t, task.id, tok, { action: 'api_methods', url: `${lab.url}/api/method-safe`, baseline_method: 'GET' });
    assert.ok(!apiSafe.data.observations.some((o: any) => o.status === 'candidate'));

    // Session lifecycle: logout does not revoke token; safe revokes; fixation retains pre-auth token; safe rotates.
    const logoutVuln = await runTest(t, task.id, tok, { action: 'session_lifecycle', url: `${lab.url}/api/protected-session`, baseline_headers: { Authorization: 'Bearer sess-active' }, logout_url: `${lab.url}/api/logout-vuln` });
    assert.equal(logoutVuln.ok, true, logoutVuln.text);
    assert.ok(logoutVuln.data.observations.some((o: any) => o.status === 'candidate' && /logout|revok/i.test(o.summary)));
    const logoutSafe = await runTest(t, task.id, tok, { action: 'session_lifecycle', url: `${lab.url}/api/protected-session-safe`, baseline_headers: { Authorization: 'Bearer sess-active-safe' }, logout_url: `${lab.url}/api/logout-safe` });
    assert.ok(!logoutSafe.data.observations.some((o: any) => o.status === 'candidate'), JSON.stringify(logoutSafe.data.observations));
    assert.equal(logoutSafe.data.observations[0].status, 'negative');
    const fixVuln = await runTest(t, task.id, tok, { action: 'session_lifecycle', url: `${lab.url}/api/protected-session-safe`, baseline_headers: { Authorization: 'Bearer sess-active-safe' }, login_url: `${lab.url}/api/login-vuln`, login_body: { username: 'alice', password: 'x' }, pre_auth_headers: { Authorization: 'Bearer sessfix' } });
    assert.ok(fixVuln.data.observations.some((o: any) => o.status === 'candidate' && /fixation/i.test(o.summary)), JSON.stringify(fixVuln.data.observations));
    const fixSafe = await runTest(t, task.id, tok, { action: 'session_lifecycle', url: `${lab.url}/api/protected-session-safe`, baseline_headers: { Authorization: 'Bearer sess-active-safe' }, login_url: `${lab.url}/api/login-safe`, login_body: { username: 'alice', password: 'x' }, pre_auth_headers: { Authorization: 'Bearer sessfix' } });
    assert.ok(!fixSafe.data.observations.some((o: any) => o.status === 'candidate'), JSON.stringify(fixSafe.data.observations));
  } finally { await t.close(); await lab.close(); }
});

test('0.2.0 new hunting actions: file upload/download and WebSocket handshake authz/CSWSH with deterministic evidence', { timeout: 60000 }, async () => {
  const lab = createLab02(); await lab.start();
  const t = await startTestServer();
  try {
    const project = await t.api('POST', '/api/projects', { name: 'Hunting 0.2 file/ws actions' });
    const task = await t.api('POST', '/api/tasks', { projectId: project.id, title: 'Hunting file ws task', targets: [lab.url], scope: [{ type: 'url', value: lab.url }], authorized: true, authorizationNote: 'owned local lab', allowStateChanges: true, maxTurns: 60 });
    t.platform.tasks.update(task.id, { status: 'running', phase: 'testing', startedAt: new Date().toISOString() });
    const tok = randomToken(24); t.platform.tasks.setAgentAuth(task.id, hashToken(tok), 'assessment');

    // File upload: active HTML accepted + retrievable; safe rejects dangerous extension.
    const upVuln = await runTest(t, task.id, tok, { action: 'file_upload', url: `${lab.url}/upload-vuln` });
    assert.equal(upVuln.ok, true, upVuln.text);
    const upCand = upVuln.data.observations.find((o: any) => o.status === 'candidate');
    assert.ok(upCand, JSON.stringify(upVuln.data.observations));
    assert.match(upCand.details.retrievalContentType, /text\/html/);
    assert.match(upCand.details.filename, /^driftfile[a-z0-9]+\.html$/);
    const upRows = evidenceRows(t, upCand.evidenceTrafficIds);
    const upAnalysis = analyzeVulnerabilityEvidence({ category: 'file_upload', traffic: upRows, stage: 'verification' });
    assert.equal(upAnalysis.passed, true, upAnalysis.detail);
    const upSafe = await runTest(t, task.id, tok, { action: 'file_upload', url: `${lab.url}/upload-safe` });
    assert.ok(!upSafe.data.observations.some((o: any) => o.status === 'candidate'), JSON.stringify(upSafe.data.observations));

    // File download: anonymous denied, attack identity gets secret file; safe denies bob.
    const dlVuln = await runTest(t, task.id, tok, { action: 'file_download', url: `${lab.url}/download-vuln/secret.txt`, method: 'GET', control_headers: {}, baseline_headers: { Cookie: 'sid=alice' }, attack_headers: { Cookie: 'sid=bob' } });
    assert.equal(dlVuln.ok, true, dlVuln.text);
    const dlCand = dlVuln.data.observations.find((o: any) => o.status === 'candidate');
    assert.ok(dlCand, JSON.stringify(dlVuln.data.observations));
    const dlAnalysis = analyzeVulnerabilityEvidence({ category: 'file_download', traffic: evidenceRows(t, dlCand.evidenceTrafficIds), stage: 'verification' });
    assert.equal(dlAnalysis.passed, true, dlAnalysis.detail);
    const dlSafe = await runTest(t, task.id, tok, { action: 'file_download', url: `${lab.url}/download-safe/secret.txt`, method: 'GET', control_headers: {}, baseline_headers: { Cookie: 'sid=alice' }, attack_headers: { Cookie: 'sid=bob' } });
    assert.ok(!dlSafe.data.observations.some((o: any) => o.status === 'candidate'), JSON.stringify(dlSafe.data.observations));

    // WebSocket handshake authz: vuln accepts unauthenticated and credentialed cross-origin; safe enforces auth + Origin.
    const wsVuln = await runTest(t, task.id, tok, { action: 'websocket_authz', url: `${lab.url}/ws-vuln`, baseline_headers: { Cookie: 'sid=alice' }, control_headers: {}, origin: lab.url, attack_origin: 'https://evil.example' });
    assert.equal(wsVuln.ok, true, wsVuln.text);
    const wsCands = wsVuln.data.observations.filter((o: any) => o.status === 'candidate');
    assert.ok(wsCands.length >= 2, JSON.stringify(wsVuln.data.observations));
    assert.ok(wsCands.some((o: any) => /unauthenticated/i.test(o.summary)));
    assert.ok(wsCands.some((o: any) => /Cross-origin WebSocket hijacking/i.test(o.summary)));
    const wsAtt = wsCands.find((o: any) => /Cross-origin/i.test(o.summary));
    const wsAnalysis = analyzeVulnerabilityEvidence({ category: 'websocket', traffic: evidenceRows(t, wsAtt.evidenceTrafficIds), stage: 'verification' });
    assert.equal(wsAnalysis.passed, true, wsAnalysis.detail);
    const wsSafe = await runTest(t, task.id, tok, { action: 'websocket_authz', url: `${lab.url}/ws-safe`, baseline_headers: { Cookie: 'sid=alice' }, control_headers: {}, origin: lab.url, attack_origin: 'https://evil.example' });
    assert.equal(wsSafe.ok, true, wsSafe.text);
    assert.ok(!wsSafe.data.observations.some((o: any) => o.status === 'candidate'), JSON.stringify(wsSafe.data.observations));
    assert.match(wsSafe.data.observations[0].summary, /authorization enforced/i);
    assert.equal(wsSafe.data.baselineStatus, 101);
    assert.equal(wsSafe.data.crossOriginStatus, 403);

    // Coverage recorded for new classes.
    const cov = await t.api('GET', `/api/tasks/${task.id}/coverage`);
    const classes = new Set(cov.entries.map((e: any) => e.vulnClass));
    for (const c of ['file_upload', 'file_download', 'websocket']) assert.ok(classes.has(c), `coverage recorded for ${c}`);
  } finally { await t.close(); await lab.close(); }
});
