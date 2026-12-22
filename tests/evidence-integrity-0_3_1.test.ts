import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import { analyzeVulnerabilityEvidence, cspAllowsInlineExecution, parseCspHeader, validateImpactEvidenceDeterministically, type ArtifactInspection } from '../src/server/services/evidence-analysis.js';
import { startTestServer, type TestServer } from './helpers/harness.js';
import { createLab } from './helpers/lab.js';
import { hashToken, nowIso, randomToken, sha256 } from '../src/server/crypto.js';
import type { HttpTraffic, Task } from '../src/shared/types.js';

let seq = 0;
const HTML = { 'content-type': 'text/html; charset=utf-8' };
const JSON_H = { 'content-type': 'application/json' };
function tr(over: Partial<HttpTraffic> = {}): HttpTraffic {
  seq++;
  return {
    id: `trf_${String(seq).padStart(16, '0')}`, taskId: 'tsk_evidence_031', role: 'verifier', method: 'GET', url: 'https://app.example.test/',
    requestHeaders: {}, requestBody: null, status: 200, responseHeaders: JSON_H, responseBody: '', responseTruncated: false, durationMs: 5, error: null,
    ts: new Date(Date.UTC(2026, 0, 1, 0, 0, 0) + seq * 1000).toISOString(), agentName: 'verifier', sessionId: 'vs_031', runId: null, toolName: 'drift_http', ...over,
  };
}
function ident(label: string, extra: Record<string, string> = {}): Record<string, string> {
  return { cookie: `sid=${label}`, 'x-drift-identity-label': label, 'x-drift-request-fingerprint': `fp-${label}`, ...extra };
}
function evaluate(category: string, traffic: HttpTraffic[], artifactTexts: string[] = []) {
  return analyzeVulnerabilityEvidence({ category, traffic, artifactTexts, stage: 'verification' });
}
function artifact(id: string, text: string): ArtifactInspection {
  return { id, kind: 'artifact', role: 'impact_escalation', sessionId: 'is_031', runId: null, createdAt: nowIso(), recordedSha256: sha256(text), expectedSha256: sha256(text), actualSha256: sha256(text), size: Buffer.byteLength(text), actualSize: Buffer.byteLength(text), hashOk: true, hasContent: true, text, detail: 'verified' };
}

interface BenignFixture { name: string; category: string; traffic: HttpTraffic[]; artifacts?: string[] }
const benign: BenignFixture[] = [];
function addBenign(name: string, category: string, traffic: HttpTraffic[], artifacts?: string[]): void {
  benign.push({ name, category, traffic, artifacts });
}

// 1-10: authorization own-profile / own-tenant / public / placeholder benign authenticated responses.
{
  const alice = tr({ url: 'https://app.example.test/api/profile', requestHeaders: ident('alice'), responseBody: '{"id":1,"owner":"alice","email":"alice@example.test"}' });
  addBenign('authz own profile single request', 'bola', [alice]);
  const alice2 = tr({ url: 'https://app.example.test/api/profile', requestHeaders: ident('alice'), responseBody: '{"id":1,"owner":"alice","email":"alice@example.test"}' });
  const bob2 = tr({ url: 'https://app.example.test/api/profile', requestHeaders: ident('bob'), responseBody: '{"id":2,"owner":"bob","email":"bob@example.test"}' });
  addBenign('authz two identities each receive own profile', 'bola', [alice2, bob2]);
  const ta = tr({ url: 'https://app.example.test/api/tenant/records', requestHeaders: ident('alice'), responseBody: '{"tenant":"tenant-alpha","owner":"alice@example.test","email":"alice@example.test","secret":"alpha-secret-value"}' });
  const tb = tr({ url: 'https://app.example.test/api/tenant/records', requestHeaders: ident('bob'), responseBody: '{"tenant":"tenant-beta","owner":"bob@example.test","email":"bob@example.test","secret":"beta-secret-value"}' });
  addBenign('authz own-tenant data only for each identity', 'tenant_isolation', [ta, tb]);
  const enum1 = tr({ url: 'https://app.example.test/api/users/1', responseHeaders: JSON_H, responseBody: '{"id":1,"email":"a@example.test"}' });
  const enum2 = tr({ url: 'https://app.example.test/api/users/2', responseHeaders: JSON_H, responseBody: '{"id":2,"email":"b@example.test"}' });
  addBenign('authz different-object enumeration without identity/control', 'bola', [enum1, enum2]);
  const denied = tr({ url: 'https://app.example.test/api/orders/2', requestHeaders: ident('alice'), status: 403, responseBody: '{"error":"forbidden"}' });
  const emptyOk = tr({ url: 'https://app.example.test/api/orders/2', requestHeaders: ident('bob'), responseBody: '{"ok":true}' });
  addBenign('authz status-only difference with empty body', 'bola', [denied, emptyOk]);
  const pub1 = tr({ url: 'https://app.example.test/api/catalog', requestHeaders: ident('alice'), responseBody: '{"items":[{"id":1,"name":"Demo"}]}' });
  const pub2 = tr({ url: 'https://app.example.test/api/catalog', requestHeaders: ident('bob'), responseBody: '{"items":[{"id":1,"name":"Demo"}]}' });
  addBenign('authz public catalog identical data no owner markers', 'authz', [pub1, pub2]);
  const sameIdA = tr({ url: 'https://app.example.test/api/profile', requestHeaders: ident('alice'), responseBody: '{"owner":"alice","email":"alice@example.test"}' });
  const sameIdB = tr({ url: 'https://app.example.test/api/profile?tab=security', requestHeaders: ident('alice'), responseBody: '{"owner":"alice","email":"alice@example.test"}' });
  addBenign('authz same identity different URLs', 'authz', [sameIdA, sameIdB]);
  const placeholdersA = tr({ url: 'https://app.example.test/api/settings', requestHeaders: ident('alice'), responseBody: '{"email":null,"secret":"[REDACTED]","owner":"admin","tenant":"tenant-a","token":"placeholder"}' });
  const placeholdersB = tr({ url: 'https://app.example.test/api/settings', requestHeaders: ident('bob'), responseBody: '{"email":null,"secret":"[REDACTED]","owner":"admin","tenant":"tenant-a","token":"placeholder"}' });
  addBenign('authz sensitive-looking keys with placeholder/null values', 'bola', [placeholdersA, placeholdersB]);
  const ownTenantA = tr({ url: 'https://app.example.test/api/me/tenant', requestHeaders: ident('alice'), responseBody: '{"owner":"alice","tenant":"tenant-alice","email":"alice@example.test"}' });
  const ownTenantB = tr({ url: 'https://app.example.test/api/me/tenant', requestHeaders: ident('bob'), responseBody: '{"owner":"bob","tenant":"tenant-bob","email":"bob@example.test"}' });
  addBenign('authz tenant marker equals attacker own marker', 'tenant_isolation', [ownTenantA, ownTenantB]);
  const adminSelf = tr({ url: 'https://app.example.test/api/profile', requestHeaders: ident('alice'), responseBody: '{"role":"admin","admin":true,"owner":"alice"}' });
  const adminOther = tr({ url: 'https://app.example.test/api/profile', requestHeaders: ident('bob'), responseBody: '{"role":"admin","admin":true,"owner":"bob"}' });
  addBenign('authz separate admin self profiles', 'bfla', [adminSelf, adminOther]);
}

// 11-18: JWT / OAuth / session / GraphQL / API negative controls.
{
  const control = tr({ url: 'https://app.example.test/api/jwt-admin', requestHeaders: ident('control', { authorization: 'Bearer user-token' }), status: 403, responseBody: '{"error":"forbidden"}' });
  const validAdmin = tr({ url: 'https://app.example.test/api/jwt-admin', requestHeaders: ident('admin', { authorization: 'Bearer valid-signed-admin' }), responseBody: '{"admin":true,"role":"admin","secret":"valid-admin-secret-123","email":"admin@example.test"}' });
  addBenign('jwt valid signed admin token without token-mutation signal', 'jwt', [control, validAdmin]);
  const rejectedAttack = tr({ url: 'https://app.example.test/api/jwt-admin', requestHeaders: ident('attacker', { 'x-drift-test-case': 'jwt-alg-none' }), status: 401, responseBody: '{"error":"invalid token"}' });
  addBenign('jwt forged token rejected by server', 'jwt', [control, rejectedAttack]);
  const publicOk = tr({ url: 'https://app.example.test/api/jwt-admin', requestHeaders: ident('attacker', { 'x-drift-test-case': 'jwt-alg-none' }), responseBody: '{"welcome":true,"message":"public"}' });
  addBenign('jwt mutation accepted but only public non-sensitive response', 'jwt', [control, publicOk]);
  const oauthLegit = tr({ url: 'https://app.example.test/oauth/authorize?client_id=app&redirect_uri=https%3A%2F%2Fapp.example.test%2Fcallback&response_type=code', status: 302, responseHeaders: { location: 'https://app.example.test/callback?code=legit-code&state=abc' }, responseBody: '' });
  const oauthRejected = tr({ url: 'https://app.example.test/oauth/authorize?client_id=app&redirect_uri=https%3A%2F%2Fevil.example%2Fcb&response_type=code', status: 400, responseHeaders: JSON_H, responseBody: '{"error":"invalid redirect_uri"}' });
  addBenign('oauth external redirect_uri rejected', 'oauth', [oauthLegit, oauthRejected]);
  const openRedirectNoCode = tr({ url: 'https://app.example.test/oauth/authorize?redirect_uri=https%3A%2F%2Fevil.example%2Fnext', status: 302, responseHeaders: { location: 'https://evil.example/next' }, responseBody: '' });
  addBenign('oauth-looking endpoint external redirect without code/token', 'oauth', [oauthLegit, openRedirectNoCode]);
  const logoutBaseline = tr({ url: 'https://app.example.test/api/me', requestHeaders: ident('session1', { authorization: 'Bearer session-one-token' }), responseBody: '{"owner":"alice","email":"alice@example.test"}' });
  const logout = tr({ method: 'POST', url: 'https://app.example.test/api/logout', requestHeaders: ident('session1', { authorization: 'Bearer session-one-token' }), responseBody: '{"ok":true}' });
  const replayDenied = tr({ url: 'https://app.example.test/api/me', requestHeaders: ident('session1', { authorization: 'Bearer session-one-token' }), status: 401, responseBody: '{"error":"session revoked"}' });
  addBenign('session logout invalidates session replay', 'session', [logoutBaseline, logout, replayDenied]);
  const logoutPublic = tr({ url: 'https://app.example.test/api/me', requestHeaders: ident('session2', { authorization: 'Bearer session-two-token' }), responseBody: '{"ok":true}' });
  const logout2 = tr({ method: 'POST', url: 'https://app.example.test/api/logout', requestHeaders: ident('session2', { authorization: 'Bearer session-two-token' }), responseBody: '{"ok":true}' });
  const replayPublic = tr({ url: 'https://app.example.test/api/me', requestHeaders: ident('session2', { authorization: 'Bearer session-two-token' }), responseBody: '{"ok":true}' });
  addBenign('session post-logout replay only public non-sensitive response', 'session', [logoutPublic, logout2, replayPublic]);
  const loginPreHash = sha256('old-preauth-token').slice(0, 32);
  const loginRotated = tr({ method: 'POST', url: 'https://app.example.test/login', requestHeaders: { ...ident('login'), 'x-drift-test-case': 'session-fixation', 'x-drift-test-pre-auth-hash': loginPreHash, authorization: 'Bearer old-preauth-token' }, responseBody: '{"ok":true,"token":"fresh-rotated-token-xyz"}' });
  addBenign('session login rotates to fresh token', 'session', [loginRotated]);
  const gqlControl = tr({ method: 'POST', url: 'https://app.example.test/graphql', requestHeaders: ident('anon', { 'content-type': 'application/json' }), requestBody: '{"query":"{ products { id name } }"}', status: 401, responseHeaders: JSON_H, responseBody: '{"errors":[{"message":"unauthorized"}]}' });
  const gqlPublic = tr({ method: 'POST', url: 'https://app.example.test/graphql', requestHeaders: ident('bob', { 'content-type': 'application/json' }), requestBody: '{"query":"{ products { id name } }"}', responseHeaders: JSON_H, responseBody: '{"data":{"products":[{"id":1,"name":"Demo"}]}}' });
  addBenign('graphql public query no sensitive fields', 'graphql_authz', [gqlControl, gqlPublic]);
  const gqlOwnBase = tr({ method: 'POST', url: 'https://app.example.test/graphql', requestHeaders: ident('alice', { 'content-type': 'application/json' }), requestBody: '{"query":"{ me { id email } }"}', responseHeaders: JSON_H, responseBody: '{"data":{"me":{"id":1,"email":"alice@example.test"}}}' });
  const gqlOwnBob = tr({ method: 'POST', url: 'https://app.example.test/graphql', requestHeaders: ident('bob', { 'content-type': 'application/json' }), requestBody: '{"query":"{ me { id email } }"}', responseHeaders: JSON_H, responseBody: '{"data":{"me":{"id":2,"email":"bob@example.test"}}}' });
  addBenign('graphql each identity queries own profile', 'graphql_authz', [gqlOwnBase, gqlOwnBob]);
  const apiDenied = tr({ method: 'GET', url: 'https://app.example.test/api/items', requestHeaders: ident('alice'), status: 403, responseBody: '{"error":"forbidden"}' });
  const apiOk = tr({ method: 'POST', url: 'https://app.example.test/api/items', requestHeaders: ident('alice', { 'content-type': 'application/json' }), responseBody: '{"status":"ok","created":true}' });
  addBenign('api alternate method accepts but returns only status', 'api', [apiDenied, apiOk]);
  const apiDenied2 = tr({ method: 'GET', url: 'https://app.example.test/api/profile', requestHeaders: ident('alice'), status: 403, responseBody: '{"error":"forbidden"}' });
  const apiOwn = tr({ method: 'POST', url: 'https://app.example.test/api/profile', requestHeaders: ident('alice', { 'content-type': 'application/json' }), responseBody: '{"owner":"alice","name":"Alice","role":"user"}' });
  addBenign('api alternate method returns own profile data', 'api', [apiDenied2, apiOwn]);
}

// 19-28: XSS CSP/encoding/inert benign authenticated responses.
{
  const base = tr({ url: 'https://app.example.test/search?q=benign', requestHeaders: ident('alice'), responseHeaders: HTML, responseBody: '<html><body>normal</body></html>' });
  const encoded = tr({ url: 'https://app.example.test/search?q=%3Cscript%3Ealert(1)%3C%2Fscript%3E', requestHeaders: ident('alice'), responseHeaders: HTML, responseBody: '<html><body>&lt;script&gt;alert(1)&lt;/script&gt;</body></html>' });
  addBenign('xss html-encoded reflection', 'xss', [base, encoded]);
  const textarea = tr({ url: 'https://app.example.test/search?q=%3Cscript%3Ealert(1)%3C%2Fscript%3E', requestHeaders: ident('alice'), responseHeaders: HTML, responseBody: '<html><body><textarea><script>alert(1)</script></textarea></body></html>' });
  addBenign('xss raw markup inside inert textarea', 'xss', [base, textarea]);
  const comment = tr({ url: 'https://app.example.test/search?q=%3Cscript%3Ealert(1)%3C%2Fscript%3E', requestHeaders: ident('alice'), responseHeaders: HTML, responseBody: '<html><body><!-- <script>alert(1)</script> --></body></html>' });
  addBenign('xss raw markup inside html comment', 'xss', [base, comment]);
  const attr = tr({ url: 'https://app.example.test/search?q=%3Cscript%3Ealert(1)%3C%2Fscript%3E', requestHeaders: ident('alice'), responseHeaders: HTML, responseBody: '<html><body><div data-x="<script>alert(1)</script>"></div></body></html>' });
  addBenign('xss raw markup inside quoted attribute value', 'xss', [base, attr]);
  const jsonBody = tr({ url: 'https://app.example.test/search?q=%3Cscript%3Ealert(1)%3C%2Fscript%3E', requestHeaders: ident('alice'), responseHeaders: JSON_H, responseBody: '{"q":"<script>alert(1)</script>"}' });
  addBenign('xss raw markup in JSON content type', 'xss', [base, jsonBody]);
  const unsafeEval = tr({ url: 'https://app.example.test/search?q=%3Cscript%3Ealert(1)%3C%2Fscript%3E', requestHeaders: ident('alice'), responseHeaders: { ...HTML, 'content-security-policy': "default-src 'self'; script-src 'self' 'unsafe-eval'" }, responseBody: '<html><body><script>alert(1)</script></body></html>' });
  addBenign('xss CSP unsafe-eval does not permit inline script', 'xss', [base, unsafeEval]);
  const nonceMismatch = tr({ url: 'https://app.example.test/search?q=%3Cscript%3Ealert(1)%3C%2Fscript%3E', requestHeaders: ident('alice'), responseHeaders: { ...HTML, 'content-security-policy': "script-src 'nonce-expectedNonce' 'unsafe-inline'" }, responseBody: '<html><body><script>alert(1)</script></body></html>' });
  addBenign('xss CSP nonce present ignores unsafe-inline for non-matching payload', 'xss', [base, nonceMismatch]);
  const multiplePolicy = tr({ url: 'https://app.example.test/search?q=%3Cscript%3Ealert(1)%3C%2Fscript%3E', requestHeaders: ident('alice'), responseHeaders: { ...HTML, 'content-security-policy': "script-src 'unsafe-inline' 'self', default-src 'self'" }, responseBody: '<html><body><script>alert(1)</script></body></html>' });
  addBenign('xss multiple CSP policies where one lacks unsafe-inline', 'xss', [base, multiplePolicy]);
  const noControl = tr({ url: 'https://app.example.test/search?q=%3Cscript%3Ealert(1)%3C%2Fscript%3E', requestHeaders: ident('alice'), responseHeaders: HTML, responseBody: '<html><body><script>alert(1)</script></body></html>' });
  addBenign('xss raw markup without paired control', 'xss', [noControl]);
}

// 29-46: info disclosure placeholders, CORS policy combos, CSRF missing controls/tokens.
{
  const words = tr({ url: 'https://app.example.test/api/info', requestHeaders: ident('alice'), responseBody: '{"password":"[REDACTED]","secret":"changeme","api_key":"your_api_key_here","owner":"alice"}' });
  addBenign('info disclosure sensitive words with placeholder values', 'info_disclosure', [words]);
  const keyOnly = tr({ url: 'https://app.example.test/api/config', requestHeaders: ident('alice'), responseBody: '{"api_key":"example","token":"sample","private_key":"not-a-key","password":"test"}' });
  addBenign('info disclosure sensitive key names with sample placeholders', 'info_disclosure', [keyOnly]);
  const envDoc = tr({ url: 'https://app.example.test/docs', requestHeaders: ident('alice'), responseHeaders: { ...HTML, 'content-type': 'text/plain' }, responseBody: 'Set API_KEY=your_api_key_here and DB_PASSWORD=<password> in your local environment before running documentation examples.' });
  addBenign('info disclosure documentation placeholder env guidance', 'info_disclosure', [envDoc]);
  const errorText = tr({ url: 'https://app.example.test/error', requestHeaders: ident('alice'), responseBody: 'Invalid password or private key format; please use the documentation example.' });
  addBenign('info disclosure error text mentioning password/private key', 'info_disclosure', [errorText]);
  const corsBaseline = tr({ url: 'https://app.example.test/api/cors', requestHeaders: ident('alice'), responseBody: '{"user":"alice@example.test","secret":"alice-secret-value"}' });
  const wildcard = tr({ url: 'https://app.example.test/api/cors', requestHeaders: ident('alice', { origin: 'https://evil.example' }), responseHeaders: { ...JSON_H, 'access-control-allow-origin': '*', 'access-control-allow-credentials': 'true' }, responseBody: '{"user":"alice@example.test","secret":"alice-secret-value"}' });
  addBenign('cors wildcard ACAO with credentials is invalid browser policy', 'cors', [corsBaseline, wildcard]);
  const noCreds = tr({ url: 'https://app.example.test/api/cors', requestHeaders: { origin: 'https://evil.example' }, responseHeaders: { ...JSON_H, 'access-control-allow-origin': 'https://evil.example', 'access-control-allow-credentials': 'true' }, responseBody: '{"user":"alice@example.test","secret":"alice-secret-value"}' });
  addBenign('cors exact origin reflection but request has no credentials', 'cors', [corsBaseline, noCreds]);
  const publicBody = tr({ url: 'https://app.example.test/api/cors', requestHeaders: ident('alice', { origin: 'https://evil.example' }), responseHeaders: { ...JSON_H, 'access-control-allow-origin': 'https://evil.example', 'access-control-allow-credentials': 'true' }, responseBody: '{"ok":true,"items":[]}' });
  addBenign('cors reflection with credentials but no concrete sensitive values', 'cors', [corsBaseline, publicBody]);
  const missingControl = tr({ url: 'https://app.example.test/api/cors', requestHeaders: ident('alice', { origin: 'https://evil.example' }), responseHeaders: { ...JSON_H, 'access-control-allow-origin': 'https://evil.example', 'access-control-allow-credentials': 'true' }, responseBody: '{"user":"alice@example.test","secret":"alice-secret-value"}' });
  addBenign('cors reflection without clean baseline control', 'cors', [missingControl]);
  const sameOrigin = tr({ url: 'https://app.example.test/api/cors', requestHeaders: ident('alice', { origin: 'https://app.example.test' }), responseHeaders: { ...JSON_H, 'access-control-allow-origin': 'https://app.example.test', 'access-control-allow-credentials': 'true' }, responseBody: '{"user":"alice@example.test","secret":"alice-secret-value"}' });
  addBenign('cors same-origin reflection is not cross-origin proof', 'cors', [corsBaseline, sameOrigin]);
  addBenign('cors wrong origin reflected instead of attacker origin', 'cors', [corsBaseline, tr({ url: 'https://app.example.test/api/cors', requestHeaders: ident('alice', { origin: 'https://evil.example' }), responseHeaders: { ...JSON_H, 'access-control-allow-origin': 'https://trusted.example', 'access-control-allow-credentials': 'true' }, responseBody: '{"user":"alice@example.test","secret":"alice-secret-value"}' })]);
  const csrfBase = tr({ url: 'https://app.example.test/api/notes', requestHeaders: ident('alice'), responseBody: '{"notes":[]}' });
  const csrfPost = tr({ method: 'POST', url: 'https://app.example.test/api/notes', requestHeaders: ident('alice', { origin: 'https://evil.example', 'content-type': 'application/json' }), requestBody: '{"note":"csrf-marker-abcdef"}', status: 201, responseBody: '{"created":true,"note":"csrf-marker-abcdef"}' });
  const csrfRead = tr({ url: 'https://app.example.test/api/notes', requestHeaders: ident('alice'), responseBody: '{"notes":["csrf-marker-abcdef"]}' });
  addBenign('csrf same cookie cross-site request rejected because Origin missing', 'csrf', [csrfBase, { ...csrfPost, requestHeaders: ident('alice', { 'content-type': 'application/json' }) }, csrfRead]);
  addBenign('csrf same-origin request', 'csrf', [csrfBase, { ...csrfPost, requestHeaders: ident('alice', { origin: 'https://app.example.test', 'content-type': 'application/json' }) }, csrfRead]);
  addBenign('csrf cross-site request without cookie credentials', 'csrf', [csrfBase, { ...csrfPost, requestHeaders: { authorization: 'Bearer alice-token', origin: 'https://evil.example', 'content-type': 'application/json' } }, csrfRead]);
  addBenign('csrf cross-site request with anti-CSRF token', 'csrf', [csrfBase, { ...csrfPost, requestHeaders: ident('alice', { origin: 'https://evil.example', 'x-csrf-token': 'valid-token', 'content-type': 'application/json' }) }, csrfRead]);
  addBenign('csrf response echo only without persisted readback', 'csrf', [csrfBase, csrfPost]);
  addBenign('csrf marker already existed in baseline (no state change)', 'csrf', [tr({ url: 'https://app.example.test/api/notes', requestHeaders: ident('alice'), responseBody: '{"notes":["csrf-marker-abcdef"]}' }), csrfPost, csrfRead]);
}

// 45-58: redirects, cache, HPP, prototype pollution, race, injection negatives.
{
  const redirBase = tr({ url: 'https://app.example.test/redirect?next=%2Fhome', requestHeaders: ident('alice'), status: 302, responseHeaders: { location: '/home' }, responseBody: '' });
  const metaOnly = tr({ url: 'https://app.example.test/redirect?next=https%3A%2F%2Fevil.example%2Fnext', requestHeaders: ident('alice'), responseHeaders: HTML, responseBody: '<html><body><meta http-equiv="refresh" content="0;url=https://evil.example/next"></body></html>' });
  addBenign('open redirect meta refresh body only', 'open_redirect', [redirBase, metaOnly]);
  const localOnly = tr({ url: 'https://app.example.test/redirect?next=%2Faccount', requestHeaders: ident('alice'), status: 302, responseHeaders: { location: '/account' }, responseBody: '' });
  addBenign('open redirect local 302 only', 'open_redirect', [redirBase, localOnly]);
  const extNoControl = tr({ url: 'https://app.example.test/redirect?next=https%3A%2F%2Fevil.example%2Fnext', requestHeaders: ident('alice'), status: 302, responseHeaders: { location: 'https://evil.example/next' }, responseBody: '' });
  addBenign('open redirect external location without control', 'open_redirect', [extNoControl]);
  const cacheBase = tr({ url: 'https://app.example.test/page?_driftcb=base', requestHeaders: ident('alice'), responseHeaders: { ...HTML, 'cache-control': 'public, max-age=60' }, responseBody: '<html><a href="/x">home</a></html>' });
  const cacheReflect = tr({ url: 'https://app.example.test/page?_driftcb=1', requestHeaders: ident('alice', { 'x-forwarded-host': 'poisoned.example' }), responseHeaders: { ...HTML, 'cache-control': 'public, max-age=60' }, responseBody: '<html><a href="https://poisoned.example/x">home</a></html>' });
  addBenign('cache poisoning reflection without replay', 'cache_poisoning', [cacheBase, cacheReflect]);
  const cachePrivate = tr({ url: 'https://app.example.test/page?_driftcb=2', requestHeaders: ident('alice', { 'x-forwarded-host': 'poisoned.example' }), responseHeaders: { ...HTML, 'cache-control': 'private, no-store' }, responseBody: '<html><a href="https://poisoned.example/x">home</a></html>' });
  const cacheReplayPrivate = tr({ url: 'https://app.example.test/page?_driftcb=2', requestHeaders: ident('alice'), responseHeaders: { ...HTML, 'cache-control': 'private, no-store' }, responseBody: '<html><a href="https://poisoned.example/x">home</a></html>' });
  addBenign('cache poisoning non-cacheable private response replayed', 'cache_poisoning', [cacheBase, cachePrivate, cacheReplayPrivate]);
  const cacheReplayDifferent = tr({ url: 'https://app.example.test/page?_driftcb=3', requestHeaders: ident('alice'), responseHeaders: { ...HTML, 'cache-control': 'public, max-age=60' }, responseBody: '<html><a href="/x">home</a></html>' });
  addBenign('cache poisoning replay lacks reflected poison marker', 'cache_poisoning', [cacheBase, { ...cacheReflect, url: 'https://app.example.test/page?_driftcb=3' }, cacheReplayDifferent]);
  const staticNoSensitive = tr({ url: 'https://app.example.test/app.js', requestHeaders: ident('alice'), responseHeaders: { ...HTML, 'cache-control': 'public, max-age=60' }, responseBody: '<html><body><h1>Static app shell</h1></body></html>' });
  addBenign('cache deception static extension HTML without sensitive data', 'cache_deception', [tr({ url: 'https://app.example.test/app', requestHeaders: ident('alice'), responseHeaders: HTML, responseBody: 'shell' }), staticNoSensitive]);
  const hppBase = tr({ url: 'https://app.example.test/hpp?q=driftBase', requestHeaders: ident('alice'), responseBody: '{"effective":"driftBase","values":["driftBase"]}' });
  const hppConcat = tr({ url: 'https://app.example.test/hpp?q=driftBase&q=secondValue', requestHeaders: ident('alice'), responseBody: '{"effective":"driftBase,secondValue","values":["driftBase","secondValue"]}' });
  addBenign('hpp duplicates merely concatenated into scalar value', 'hpp', [hppBase, hppConcat]);
  const hppArray = tr({ url: 'https://app.example.test/hpp?q=driftBase&q=secondValue', requestHeaders: ident('alice'), responseBody: '{"values":["driftBase","secondValue"]}' });
  addBenign('hpp duplicate values only appear in array field', 'hpp', [hppBase, hppArray]);
  const protoBase = tr({ url: 'https://app.example.test/proto', requestHeaders: ident('alice'), responseBody: '{"ok":true}' });
  const proto500 = tr({ url: 'https://app.example.test/proto?__proto__%5Bppabc123%5D=1', requestHeaders: ident('alice'), status: 500, responseBody: 'Internal error' });
  addBenign('prototype pollution generic 500 status change', 'prototype_pollution', [protoBase, proto500]);
  const protoReflect = tr({ url: 'https://app.example.test/proto?__proto__%5Bppabc123%5D=1', requestHeaders: ident('alice'), responseBody: '{"echo":"__proto__[ppabc123]=1","ok":true}' });
  addBenign('prototype pollution payload plain reflection', 'prototype_pollution', [protoBase, protoReflect]);
  const protoSame = tr({ url: 'https://app.example.test/proto?__proto__%5Bppabc123%5D=1', requestHeaders: ident('alice'), responseBody: '{"ok":true}' });
  addBenign('prototype pollution unchanged response', 'prototype_pollution', [protoBase, protoSame]);
  const raceBefore = tr({ url: 'https://app.example.test/api/state', requestHeaders: ident('alice'), responseBody: '{"count":1,"ids":["one"]}' });
  const raceBurst = [tr({ url: 'https://app.example.test/api/redeem', requestHeaders: ident('alice'), responseBody: '{"redeemed":true,"id":"r1"}' }), tr({ url: 'https://app.example.test/api/redeem', requestHeaders: ident('alice'), responseBody: '{"redeemed":true,"id":"r2"}' })];
  const raceUnchanged = tr({ url: 'https://app.example.test/api/state', requestHeaders: ident('alice'), responseBody: '{"count":1,"ids":["one"]}' });
  addBenign('race burst with unchanged persisted state', 'race_condition', [raceBefore, ...raceBurst, raceUnchanged]);
  const raceIncrementOne = tr({ url: 'https://app.example.test/api/state', requestHeaders: ident('alice'), responseBody: '{"count":2,"ids":["one","r1"]}' });
  addBenign('race readback increment only one', 'race_condition', [raceBefore, ...raceBurst, raceIncrementOne]);
  addBenign('race burst responses without readback', 'race_condition', raceBurst);
  const sqlBase = tr({ url: 'https://app.example.test/api/search?q=hello', requestHeaders: ident('alice'), responseHeaders: HTML, responseBody: '<b>hello</b>' });
  const sqlEchoTrue = tr({ url: 'https://app.example.test/api/search?q=hello%27+AND+%271%27%3D%271', requestHeaders: ident('alice'), responseHeaders: HTML, responseBody: "<b>hello' AND '1'='1</b>" });
  const sqlEchoFalse = tr({ url: 'https://app.example.test/api/search?q=hello%27+AND+%271%27%3D%272', requestHeaders: ident('alice'), responseHeaders: HTML, responseBody: "<b>hello' AND '1'='2</b>" });
  addBenign('sqli boolean echo-only reflection', 'sqli', [sqlBase, sqlEchoTrue, sqlEchoFalse]);
  const dynTrue = tr({ url: 'https://app.example.test/api/items?q=x%27+AND+%271%27%3D%271', requestHeaders: ident('alice'), responseHeaders: JSON_H, responseBody: '{"items":[{"id":1}],"request_id":"req-1111","timestamp":1700000000000}' });
  const dynFalse = tr({ url: 'https://app.example.test/api/items?q=x%27+AND+%271%27%3D%272', requestHeaders: ident('alice'), responseHeaders: JSON_H, responseBody: '{"items":[{"id":1}],"request_id":"req-2222","timestamp":1700000000500}' });
  addBenign('sqli boolean difference only in dynamic request metadata', 'sqli', [tr({ url: 'https://app.example.test/api/items?q=hello', requestHeaders: ident('alice'), responseHeaders: JSON_H, responseBody: '{"items":[{"id":1}],"request_id":"req-0000","timestamp":1700000000000}' }), dynTrue, dynFalse]);
  const noBase = tr({ method: 'POST', url: 'https://app.example.test/api/login', requestHeaders: ident('alice', { 'content-type': 'application/json' }), requestBody: '{"username":"alice","password":"wrong"}', status: 401, responseHeaders: JSON_H, responseBody: '{"error":"invalid credentials"}' });
  const noKeys = tr({ method: 'POST', url: 'https://app.example.test/api/login', requestHeaders: ident('attack', { 'content-type': 'application/json' }), requestBody: '{"username":{"$ne":null},"password":{"$ne":null}}', responseHeaders: JSON_H, responseBody: '{"ok":true,"count":0}' });
  addBenign('nosqli operator returns keys but no concrete sensitive values', 'nosqli', [noBase, noKeys]);
  const noPublic = tr({ method: 'POST', url: 'https://app.example.test/api/login', requestHeaders: ident('alice', { 'content-type': 'application/json' }), requestBody: '{"username":"public","password":"public"}', responseHeaders: JSON_H, responseBody: '{"email":"public@example.test","owner":"public"}' });
  addBenign('nosqli control already returns same public data', 'nosqli', [noPublic, { ...noKeys, responseBody: '{"email":"public@example.test","owner":"public"}' }]);
  addBenign('ssti literal template reflection', 'ssti', [tr({ url: 'https://app.example.test/greet?name=hi', responseHeaders: HTML, responseBody: '<h1>hi</h1>' }), tr({ url: 'https://app.example.test/greet?name=%7B%7B7*7%7D%7D', responseHeaders: HTML, responseBody: '<h1>{{7*7}}</h1>' })]);
  addBenign('command injection literal marker echo', 'command_injection', [tr({ url: 'https://app.example.test/ping?host=example.test', responseHeaders: HTML, responseBody: 'PING example.test' }), tr({ url: 'https://app.example.test/ping?host=example.test%3Becho+driftcmd12345678', responseHeaders: HTML, responseBody: 'PING example.test; echo driftcmd12345678' })]);
  addBenign('xxe reflected entity declaration', 'xxe', [tr({ method: 'POST', url: 'https://app.example.test/xml', requestHeaders: { 'content-type': 'application/xml' }, requestBody: '<!DOCTYPE foo [<!ENTITY xxe "test">]><foo>&xxe;</foo>', responseHeaders: { 'content-type': 'application/xml' }, responseBody: '<error>Invalid <!ENTITY declaration in request</error>' })]);
  addBenign('path traversal reflected path text without file signature', 'path_traversal', [tr({ url: 'https://app.example.test/download?file=readme.txt', responseBody: 'hello' }), tr({ url: 'https://app.example.test/download?file=..%2F..%2Fetc%2Fpasswd', responseBody: 'Invalid path: ../../etc/passwd rejected' })]);
}

// 59-70: mass assignment / business logic / upload / download / websocket negatives.
{
  const maBase = tr({ url: 'https://app.example.test/api/profile', requestHeaders: ident('alice'), responseBody: '{"role":"user","owner":"alice"}' });
  const maEcho = tr({ method: 'PATCH', url: 'https://app.example.test/api/profile', requestHeaders: ident('alice', { 'content-type': 'application/json' }), requestBody: '{"role":"admin"}', responseBody: '{"role":"admin","owner":"alice"}' });
  addBenign('mass assignment response echo without persisted readback', 'mass_assignment', [maBase, maEcho]);
  const maReadSame = tr({ url: 'https://app.example.test/api/profile', requestHeaders: ident('alice'), responseBody: '{"role":"user","owner":"alice"}' });
  addBenign('mass assignment readback unchanged from baseline', 'mass_assignment', [maBase, { ...maEcho, requestBody: '{"role":"user"}' }, maReadSame]);
  addBenign('business logic tampered query returns only status ok', 'business_logic', [tr({ url: 'https://app.example.test/checkout?token=t1', responseBody: '{"next":"ok"}' }), tr({ url: 'https://app.example.test/checkout?token=t1&discount=100', responseHeaders: JSON_H, responseBody: '{"ok":true,"status":"ok"}' })]);
  const upBase = tr({ method: 'POST', url: 'https://app.example.test/upload', requestHeaders: {'content-type': 'multipart/form-data; boundary=x'}, requestBody: 'filename="safe-123.txt"\r\nContent-Type: text/plain\r\n\r\nsafe baseline text' });
  const upAttack = tr({ method: 'POST', url: 'https://app.example.test/upload', requestHeaders: {'content-type': 'multipart/form-data; boundary=x'}, requestBody: 'filename="driftfileabc.html"\r\nContent-Type: text/html\r\n\r\n<script>window.__driftUpload_abc=1</script>driftfileabc' });
  const upReadInactive = tr({ url: 'https://app.example.test/uploads/driftfileabc.html', requestHeaders: ident('alice'), responseHeaders: { ...HTML, 'content-type': 'text/html', 'content-disposition': 'attachment; filename="driftfileabc.html"' }, responseBody: '<script>window.__driftUpload_abc=1</script>driftfileabc' });
  addBenign('file upload served only as attachment', 'file_upload', [upBase, upAttack, upReadInactive]);
  const upReadJson = tr({ url: 'https://app.example.test/uploads/driftfileabc.html', requestHeaders: ident('alice'), responseHeaders: JSON_H, responseBody: '{"url":"/uploads/driftfileabc.html","marker":"driftfileabc"}' });
  addBenign('file upload retrieval JSON metadata only no active content', 'file_upload', [upBase, upAttack, upReadJson]);
  addBenign('file upload accepted+served but no baseline control traffic', 'file_upload', [upAttack, tr({ url: 'https://app.example.test/uploads/driftfileabc.html', requestHeaders: ident('alice'), responseHeaders: HTML, responseBody: '<html><body><script>window.__driftUpload_abc=1</script>driftfileabc</body></html>' })]);
  const dlBase = tr({ url: 'https://app.example.test/download/report.txt', requestHeaders: ident('alice'), responseHeaders: { 'content-type': 'text/plain', 'content-disposition': 'attachment; filename="report.txt"' }, responseBody: 'Quarterly public report' });
  addBenign('file download public text without sensitive values', 'file_download', [dlBase]);
  addBenign('file download sensitive-looking body but no control context', 'file_download', [tr({ url: 'https://app.example.test/download/secret.txt', requestHeaders: ident('alice'), responseBody: 'DB_PASSWORD=super-secret-db-value-1234' })]);
  const wsBase = tr({ url: 'https://app.example.test/ws/chat', requestHeaders: ident('alice', { origin: 'https://app.example.test', upgrade: 'websocket', connection: 'Upgrade' }), status: 101, responseHeaders: { upgrade: 'websocket' }, responseBody: '' });
  const wsOtherDenied = tr({ url: 'https://app.example.test/api/admin', requestHeaders: ident('bob'), status: 401, responseBody: '{"error":"unauthorized"}' });
  addBenign('websocket upgrade 101 plus unrelated 401 on another endpoint', 'websocket', [wsBase, wsOtherDenied]);
  const wsNoUpgradeHeader = tr({ url: 'https://app.example.test/ws/chat', requestHeaders: ident('alice'), status: 101, responseHeaders: { upgrade: 'websocket' }, responseBody: '' });
  addBenign('websocket 101 status without Upgrade/Connection handshake headers', 'websocket', [wsNoUpgradeHeader, tr({ url: 'https://app.example.test/ws/chat', requestHeaders: ident('bob', { origin: 'https://app.example.test' }), status: 403, responseBody: '{}' })]);
  const wsDeniedDifferentPath = tr({ url: 'https://app.example.test/ws/other', requestHeaders: ident('bob', { origin: 'https://app.example.test' }), status: 403, responseBody: '{}' });
  addBenign('websocket upgrade and denied control on different paths', 'websocket', [wsBase, wsDeniedDifferentPath]);
  const wsSameOrigin = tr({ url: 'https://app.example.test/ws/chat', requestHeaders: ident('bob', { origin: 'https://app.example.test', upgrade: 'websocket', connection: 'Upgrade' }), status: 101, responseHeaders: { upgrade: 'websocket' }, responseBody: '' });
  addBenign('websocket authenticated same-origin handshake accepted', 'websocket', [wsBase, wsSameOrigin]);
  addBenign('websocket CSWSH-looking origin but no legitimate-origin baseline or denied binding', 'websocket', [tr({ url: 'https://app.example.test/ws/chat', requestHeaders: ident('alice', { origin: 'https://evil.example', upgrade: 'websocket', connection: 'Upgrade' }), status: 101, responseHeaders: { upgrade: 'websocket' }, responseBody: '' }), tr({ url: 'https://app.example.test/ws/chat', requestHeaders: ident('alice', { origin: 'https://app.example.test' }), status: 401, responseBody: '{}' })]);
}

test('evidence integrity 0.3.1: >=50 benign authenticated-response fixtures produce zero confirmations', () => {
  assert.ok(benign.length >= 50, `expected at least 50 benign fixtures, got ${benign.length}`);
  const confirmed = benign.filter((f) => evaluate(f.category, f.traffic, f.artifacts ?? []).passed);
  assert.deepEqual(confirmed.map((f) => `${f.name} [${f.category}] -> ${evaluate(f.category, f.traffic, f.artifacts ?? []).detail}`), []);
});

test('evidence integrity 0.3.1: CSP parser handles multiple policies, nonces, hashes, unsafe-eval vs unsafe-inline and script directives', () => {
  assert.equal(parseCspHeader("script-src 'self' 'unsafe-inline', default-src 'self'").length, 2);
  assert.equal(cspAllowsInlineExecution("script-src 'self' 'unsafe-eval'", '<script>alert(1)</script>', 'script-tag').allowed, false);
  assert.equal(cspAllowsInlineExecution("script-src 'self' 'unsafe-inline'", '<script>alert(1)</script>', 'script-tag').allowed, true);
  assert.equal(cspAllowsInlineExecution("default-src 'self'; script-src 'unsafe-inline' 'nonce-abc'", '<script nonce="abc">alert(1)</script>', 'script-tag').allowed, true);
  assert.equal(cspAllowsInlineExecution("script-src 'unsafe-inline' 'nonce-abc'", '<script nonce="other">alert(1)</script>', 'script-tag').allowed, false);
  const script = '<script>alert(1)</script>';
  const hash = cryptoHashBase64('sha256', 'alert(1)');
  assert.equal(cspAllowsInlineExecution(`script-src 'sha256-${hash}'`, script, 'script-tag').allowed, true);
  assert.equal(cspAllowsInlineExecution(`script-src 'unsafe-inline', script-src 'self'`, '<script>alert(1)</script>', 'script-tag').allowed, false);
  assert.equal(cspAllowsInlineExecution(`default-src 'self'; script-src-elem 'unsafe-inline'`, '<script>alert(1)</script>', 'script-tag').allowed, true);
  assert.equal(cspAllowsInlineExecution(`script-src 'unsafe-inline'; script-src-attr 'none'`, '<img src=x onerror=alert(1)>', 'event-handler').allowed, false);
  assert.equal(cspAllowsInlineExecution(`script-src * 'unsafe-inline'`, '<script>alert(1)</script>', 'script-tag').allowed, true);
  assert.equal(cspAllowsInlineExecution(`script-src 'strict-dynamic' 'unsafe-inline'`, '<script>alert(1)</script>', 'script-tag').allowed, false);
});
function cryptoHashBase64(alg: 'sha256' | 'sha384' | 'sha512', text: string): string {
  return crypto.createHash(alg).update(text, 'utf8').digest('base64');
}
function cryptoHashHex(alg: 'sha256' | 'sha384' | 'sha512', text: string): string {
  return crypto.createHash(alg).update(text, 'utf8').digest('hex');
}

test('evidence integrity 0.3.1: positive proof fixtures pass for every important analyzer family', () => {
  const positives: Array<{ name: string; category: string; traffic: HttpTraffic[]; artifacts?: string[] }> = [];
  const pos = (name: string, category: string, traffic: HttpTraffic[], artifacts?: string[]) => positives.push({ name, category, traffic, artifacts });

  const xssBase = tr({ url: 'https://app.example.test/search?q=benign', requestHeaders: ident('alice'), responseHeaders: HTML, responseBody: '<html><body>clean</body></html>' });
  pos('xss active', 'xss', [xssBase, tr({ url: 'https://app.example.test/search?q=%3Cscript%3Ealert(1)%3C%2Fscript%3E', requestHeaders: ident('alice'), responseHeaders: HTML, responseBody: '<html><body><script>alert(1)</script></body></html>' })]);
  pos('xss csp unsafe-inline', 'xss', [xssBase, tr({ url: 'https://app.example.test/search?q=%3Cscript%3Ealert(1)%3C%2Fscript%3E', requestHeaders: ident('alice'), responseHeaders: { ...HTML, 'content-security-policy': "script-src 'self' 'unsafe-inline'" }, responseBody: '<html><body><script>alert(1)</script></body></html>' })]);
  pos('sqli error', 'sqli', [tr({ url: 'https://app.example.test/api/p?id=1', responseHeaders: JSON_H, responseBody: '{"items":[1]}' }), tr({ url: "https://app.example.test/api/p?id='", responseHeaders: JSON_H, responseBody: '{"error":"You have an error in your SQL syntax"}' })]);
  pos('sqli boolean normalized', 'sqli', [tr({ url: 'https://app.example.test/api/p?id=1', responseHeaders: JSON_H, responseBody: '{"items":[1],"request_id":"a"}' }), tr({ url: "https://app.example.test/api/p?id=1' AND '1'='1", responseHeaders: JSON_H, responseBody: '{"items":[1],"request_id":"b"}' }), tr({ url: "https://app.example.test/api/p?id=1' AND '1'='2", responseHeaders: JSON_H, responseBody: '{"items":[],"request_id":"c"}' })]);
  pos('nosqli operator bypass', 'nosqli', [tr({ method: 'POST', url: 'https://app.example.test/api/login', requestHeaders: { 'content-type': 'application/json' }, requestBody: '{"username":"alice","password":"wrong"}', status: 401, responseBody: '{"error":"invalid"}' }), tr({ method: 'POST', url: 'https://app.example.test/api/login', requestHeaders: { 'content-type': 'application/json' }, requestBody: '{"username":{"$ne":null},"password":{"$ne":null}}', responseBody: '{"email":"alice@example.test","secret":"session-token-a1b2c3d4"}' })]);
  pos('ssrf loopback marker', 'ssrf', [tr({ url: 'https://app.example.test/fetch?url=bad', responseBody: 'invalid url' }), tr({ url: 'https://app.example.test/fetch?url=http%3A%2F%2F127.0.0.1%3A9999%2Fdrift-oast-token', responseBody: 'FETCHED 200 drift-ssrf-callback' })]);
  const authOwner = tr({ url: 'https://app.example.test/api/orders/1', requestHeaders: ident('alice', { authorization: 'Bearer owner' }), responseBody: '{"id":1,"owner":"alice","email":"alice@example.test","secret":"alice-order-secret-123"}' });
  const authAttack = tr({ url: 'https://app.example.test/api/orders/1', requestHeaders: ident('bob', { authorization: 'Bearer attacker' }), responseBody: '{"id":1,"owner":"alice","email":"alice@example.test","secret":"alice-order-secret-123"}' });
  pos('bola exact object cross identity', 'bola', [authOwner, authAttack]);
  pos('tenant isolation cross tenant', 'tenant_isolation', [authOwner, authAttack]);
  pos('jwt alg none mutation', 'jwt', [tr({ url: 'https://app.example.test/api/admin', requestHeaders: ident('control', { authorization: 'Bearer user-token' }), status: 403, responseBody: '{"error":"forbidden"}' }), tr({ url: 'https://app.example.test/api/admin', requestHeaders: ident('attacker', { authorization: 'Bearer forged', 'x-drift-test-case': 'jwt-alg-none' }), responseBody: '{"admin":true,"role":"admin","secret":"admin-console-secret-123"}' })]);
  pos('oauth external redirect with code', 'oauth', [tr({ url: 'https://app.example.test/oauth/authorize?redirect_uri=https%3A%2F%2Fapp.example.test%2Fcallback', status: 302, responseHeaders: { location: 'https://app.example.test/callback?code=legit' }, responseBody: '' }), tr({ url: 'https://app.example.test/oauth/authorize?redirect_uri=https%3A%2F%2Fevil.example%2Fcb', status: 302, responseHeaders: { location: 'https://evil.example/cb?code=stolen' }, responseBody: '' })]);
  const sessionHeaders = ident('sess', { authorization: 'Bearer session-token-abc' });
  pos('session logout not revoked', 'session', [tr({ url: 'https://app.example.test/api/me', requestHeaders: sessionHeaders, responseBody: '{"owner":"alice","email":"alice@example.test"}' }), tr({ method: 'POST', url: 'https://app.example.test/api/logout', requestHeaders: { ...sessionHeaders, 'x-drift-test-case': 'session-logout' }, responseBody: '{"ok":true}' }), tr({ url: 'https://app.example.test/api/me', requestHeaders: sessionHeaders, responseBody: '{"owner":"alice","email":"alice@example.test"}' }), tr({ url: 'https://app.example.test/api/me', requestHeaders: ident('other'), status: 401, responseBody: '{"error":"unauthorized"}' })]);
  const preHash = cryptoHashHex('sha256', 'sessfix123').slice(0, 32);
  pos('session fixation hash proof', 'session', [tr({ method: 'POST', url: 'https://app.example.test/login', requestHeaders: { ...ident('login'), 'x-drift-test-case': 'session-fixation', 'x-drift-test-pre-auth-hash': preHash, authorization: 'Bearer sessfix123' }, responseBody: '{"token":"sessfix123"}' })]);
  pos('graphql protected field authz', 'graphql_authz', [tr({ method: 'POST', url: 'https://app.example.test/graphql', requestHeaders: ident('anon'), requestBody: '{"query":"{ adminUser { email secret } }"}', status: 401, responseBody: '{"errors":[{"message":"unauthorized"}]}' }), tr({ method: 'POST', url: 'https://app.example.test/graphql', requestHeaders: ident('alice'), requestBody: '{"query":"{ me { email } }"}', responseBody: '{"data":{"me":{"email":"alice@example.test"}}}' }), tr({ method: 'POST', url: 'https://app.example.test/graphql', requestHeaders: ident('bob'), requestBody: '{"query":"{ adminUser { email secret } }"}', responseBody: '{"data":{"adminUser":{"email":"admin@example.test","secret":"graphql-admin-secret-123"}}}' })]);
  pos('api method boundary', 'api', [tr({ method: 'GET', url: 'https://app.example.test/api/items', requestHeaders: ident('alice'), status: 403, responseBody: '{"error":"forbidden"}' }), tr({ method: 'PATCH', url: 'https://app.example.test/api/items', requestHeaders: ident('alice'), responseBody: '{"role":"admin","secret":"api-secret-value-123","email":"admin@example.test"}' })]);
  pos('mass assignment persisted', 'mass_assignment', [tr({ url: 'https://app.example.test/api/profile', requestHeaders: ident('alice'), responseBody: '{"role":"user","name":"alice"}' }), tr({ method: 'PATCH', url: 'https://app.example.test/api/profile', requestHeaders: ident('alice'), requestBody: '{"name":"alice","role":"admin"}', responseBody: '{"role":"admin","name":"alice"}' }), tr({ url: 'https://app.example.test/api/profile', requestHeaders: ident('alice'), responseBody: '{"role":"admin","name":"alice"}' })]);
  pos('business logic', 'business_logic', [tr({ url: 'https://app.example.test/api/workflow/step1', responseBody: '{"next":"t1"}' }), tr({ url: 'https://app.example.test/checkout?token=t1&discount=100', responseBody: '{"charged":0,"discountApplied":true,"status":"paid"}' })]);
  const rBefore = tr({ url: 'https://app.example.test/api/state?code=ONCE', responseBody: '{"count":0,"ids":[]}' });
  const rBurst = [tr({ url: 'https://app.example.test/api/redeem?code=ONCE', responseBody: '{"redeemed":true,"redemptionId":"rdm_1"}' }), tr({ url: 'https://app.example.test/api/redeem?code=ONCE', responseBody: '{"redeemed":true,"redemptionId":"rdm_2"}' })];
  const rAfter = tr({ url: 'https://app.example.test/api/state?code=ONCE', responseBody: '{"count":2,"ids":["rdm_1","rdm_2"]}' });
  pos('race persisted readback', 'race_condition', [rBefore, ...rBurst, rAfter]);
  const csrfB = tr({ url: 'https://app.example.test/api/notes', requestHeaders: ident('victim'), responseBody: '{"notes":[]}' });
  const csrfP = tr({ method: 'POST', url: 'https://app.example.test/api/notes', requestHeaders: ident('victim', { origin: 'https://evil.example', 'content-type': 'application/json' }), requestBody: '{"note":"csrf-marker-xyz"}', status: 201, responseBody: '{"created":true,"note":"csrf-marker-xyz"}' });
  const csrfR = tr({ url: 'https://app.example.test/api/notes', requestHeaders: ident('victim'), responseBody: '{"notes":["csrf-marker-xyz"]}' });
  pos('csrf cross-site persisted', 'csrf', [csrfB, csrfP, csrfR]);
  pos('open redirect real 302', 'open_redirect', [tr({ url: 'https://app.example.test/redirect?next=%2F', status: 302, responseHeaders: { location: '/' }, responseBody: '' }), tr({ url: 'https://app.example.test/redirect?next=https%3A%2F%2Fevil.example%2Fx', status: 302, responseHeaders: { location: 'https://evil.example/x' }, responseBody: '' })]);
  pos('open redirect browser artifact', 'open_redirect', [tr({ url: 'https://app.example.test/redirect?next=https%3A%2F%2Fevil.example%2Fx', status: 200, responseBody: 'navigating' }), tr({ url: 'https://app.example.test/redirect?next=%2F', status: 200, responseBody: 'home' })], ['{"navigated":true,"final_url":"https://evil.example/x"}']);
  const corsBase = tr({ url: 'https://app.example.test/api/cors', requestHeaders: ident('alice'), responseBody: '{"ok":true}' });
  const corsAtk = tr({ url: 'https://app.example.test/api/cors', requestHeaders: ident('alice', { origin: 'https://evil.example' }), responseHeaders: { ...JSON_H, 'access-control-allow-origin': 'https://evil.example', 'access-control-allow-credentials': 'true' }, responseBody: '{"user":"alice@example.test","secret":"alice-secret-value-123"}' });
  pos('cors exact credentialed sensitive', 'cors', [corsBase, corsAtk]);
  const cacheBase = tr({ url: 'https://app.example.test/page?_driftcb=base', requestHeaders: ident('alice'), responseHeaders: { ...HTML, 'cache-control': 'public, max-age=60' }, responseBody: '<html><a href="/x">home</a></html>' });
  const cacheAtk = tr({ url: 'https://app.example.test/page?_driftcb=x', requestHeaders: ident('alice', { 'x-forwarded-host': 'poisoned.example' }), responseHeaders: { ...HTML, 'cache-control': 'public, max-age=60', 'x-cache': 'MISS' }, responseBody: '<html><a href="https://poisoned.example/x">home</a></html>' });
  const cacheReplay = tr({ url: 'https://app.example.test/page?_driftcb=x', requestHeaders: ident('alice'), responseHeaders: { ...HTML, 'cache-control': 'public, max-age=60', 'x-cache': 'HIT', age: '1' }, responseBody: '<html><a href="https://poisoned.example/x">home</a></html>' });
  pos('cache poisoning replay', 'cache_poisoning', [cacheBase, cacheAtk, cacheReplay]);
  pos('cache deception', 'cache_deception', [tr({ url: 'https://app.example.test/account', requestHeaders: ident('alice'), responseHeaders: HTML, responseBody: 'account page' }), tr({ url: 'https://app.example.test/account.css', requestHeaders: ident('alice'), responseHeaders: { ...HTML, 'cache-control': 'public, max-age=60' }, responseBody: '<html><body>{"user":"alice@example.test","secret":"alice-secret-value-123"}</body></html>' })]);
  pos('hpp scalar selection', 'hpp', [tr({ url: 'https://app.example.test/hpp?q=firstVal', responseBody: '{"effective":"firstVal","values":["firstVal"]}' }), tr({ url: 'https://app.example.test/hpp?q=firstVal&q=secondVal', responseBody: '{"effective":"secondVal","values":["firstVal","secondVal"]}' })]);
  pos('prototype pollution explicit effect', 'prototype_pollution', [tr({ url: 'https://app.example.test/proto', responseBody: '{"ok":true}' }), tr({ url: 'https://app.example.test/proto?__proto__%5Bppabc123%5D=1', responseBody: '{"polluted":true,"keys":["__proto__[ppabc123]"]}' })]);
  pos('ssti arithmetic', 'ssti', [tr({ url: 'https://app.example.test/greet?name=hi', responseHeaders: HTML, responseBody: '<h1>hi</h1>' }), tr({ url: 'https://app.example.test/greet?name=%7B%7B7*7%7D%7D', responseHeaders: HTML, responseBody: '<h1>49</h1>' })]);
  pos('command injection quote split', 'command_injection', [tr({ url: 'https://app.example.test/ping?host=x', responseHeaders: HTML, responseBody: 'PING x' }), tr({ url: 'https://app.example.test/ping?host=x%3Becho+cmd%27%27abcdef123456', responseHeaders: HTML, responseBody: 'PING x cmdabcdef123456' })]);
  pos('path traversal file signature', 'path_traversal', [tr({ url: 'https://app.example.test/download?file=readme.txt', responseBody: 'hello' }), tr({ url: 'https://app.example.test/download?file=..%2F..%2Fetc%2Fpasswd', responseBody: 'root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin/nologin' })]);
  pos('xxe file signature', 'xxe', [tr({ method: 'POST', url: 'https://app.example.test/xml', requestHeaders: { 'content-type': 'application/xml' }, requestBody: '<foo>hello</foo>', responseBody: '<ok>hello</ok>' }), tr({ method: 'POST', url: 'https://app.example.test/xml', requestHeaders: { 'content-type': 'application/xml' }, requestBody: '<!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><foo>&xxe;</foo>', responseBody: 'root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin/nologin' })]);
  pos('info disclosure credential', 'info_disclosure', [tr({ url: 'https://app.example.test/api/config', requestHeaders: ident('alice'), responseBody: '{"api_key":"sk-live-1234567890abcdefghijklmnop"}' })]);
  pos('file upload active inline', 'file_upload', [tr({ method: 'POST', url: 'https://app.example.test/upload', requestBody: 'filename="safe.txt"\r\nContent-Type: text/plain\r\n\r\nhello' }), tr({ method: 'POST', url: 'https://app.example.test/upload', requestBody: 'filename="driftfilexyz.html"\r\nContent-Type: text/html\r\n\r\n<script>window.__driftUpload_xyz=1</script>driftfilexyz' }), tr({ url: 'https://app.example.test/uploads/driftfilexyz.html', responseHeaders: { ...HTML, 'content-disposition': 'inline; filename="driftfilexyz.html"' }, responseBody: '<html><body><script>window.__driftUpload_xyz=1</script>driftfilexyz</body></html>' })]);
  pos('file download sensitive control', 'file_download', [tr({ url: 'https://app.example.test/download/secret.txt', requestHeaders: ident('anon'), status: 401, responseBody: '{"error":"unauthorized"}' }), tr({ url: 'https://app.example.test/download/secret.txt', requestHeaders: ident('bob'), responseBody: 'DB_PASSWORD=super-secret-db-value-1234\nroot:x:0:0:root:/root:/bin/sh' })]);
  const wsLegit = tr({ url: 'https://app.example.test/ws/chat', requestHeaders: ident('alice', { origin: 'https://app.example.test', upgrade: 'websocket', connection: 'Upgrade' }), status: 101, responseHeaders: { upgrade: 'websocket' }, responseBody: '' });
  const wsAttack = tr({ url: 'https://app.example.test/ws/chat', requestHeaders: ident('alice', { origin: 'https://evil.example', upgrade: 'websocket', connection: 'Upgrade' }), status: 101, responseHeaders: { upgrade: 'websocket' }, responseBody: '' });
  const wsDenied = tr({ url: 'https://app.example.test/ws/chat', requestHeaders: ident('alice', { origin: 'https://app.example.test' }), status: 401, responseBody: '{}' });
  pos('websocket CSWSH bound', 'websocket', [wsLegit, wsAttack, wsDenied]);
  const wsAnonUpgrade = tr({ url: 'https://app.example.test/ws/chat', requestHeaders: { origin: 'https://app.example.test', upgrade: 'websocket', connection: 'Upgrade' }, status: 101, responseHeaders: { upgrade: 'websocket' }, responseBody: '' });
  pos('websocket unauth upgrade', 'websocket', [wsAnonUpgrade, tr({ url: 'https://app.example.test/ws/chat', requestHeaders: { origin: 'https://app.example.test' }, status: 401, responseBody: '{}' })]);

  const failed = positives.filter((p) => !evaluate(p.category, p.traffic, p.artifacts ?? []).passed);
  assert.deepEqual(failed.map((p) => `${p.name} [${p.category}]: ${evaluate(p.category, p.traffic, p.artifacts ?? []).detail}`), []);
});

test('evidence integrity 0.3.1: impact validation rejects weak rows/artifacts and enforces escalation-specific concrete proof', () => {
  const base = {
    findingId: 'fnd_impact031', assessmentId: 'imp_impact031', assessmentCreatedAt: new Date(Date.UTC(2026, 0, 1)).toISOString(),
    sessionId: 'is_031', traffic: [], artifacts: [], findingEndpoint: 'https://app.example.test/api/accounts/2',
    findingCategory: 'bola', escalationType: 'cross_user_tenant_or_privilege', demonstratedImpact: 'Fresh evidence demonstrated unauthorized cross-tenant account record access.',
    additionalSeverity: 'critical', findingSeverity: 'high', applicableEscalationTypes: ['cross_user_tenant_or_privilege'],
  };
  const weakRow = tr({ taskId: 'tsk_evidence_031', role: 'impact_escalation', sessionId: 'is_031', url: 'https://app.example.test/api/accounts/2', responseBody: '{"ok":true,"status":"success","sensitive":true}', ts: new Date(Date.UTC(2026, 0, 2)).toISOString() });
  const weak = validateImpactEvidenceDeterministically({ ...base, evidence: { traffic_ids: [weakRow.id], sessionId: 'is_031' }, traffic: [weakRow] });
  assert.equal(weak.some((c) => !c.passed), true);
  const arbitraryArt = artifact('art_weak', 'This is a long narrative claim that access was demonstrated but contains no concrete secret or structured interaction.');
  const artOnly = validateImpactEvidenceDeterministically({ ...base, evidence: { artifact_ids: [arbitraryArt.id], sessionId: 'is_031' }, artifacts: [arbitraryArt] });
  assert.equal(artOnly.some((c) => !c.passed), true, 'arbitrary non-empty artifact text is not impact substance');
  const singleRow = tr({ taskId: 'tsk_evidence_031', role: 'impact_escalation', sessionId: 'is_031', url: 'https://app.example.test/api/accounts/2', requestHeaders: ident('attacker'), responseBody: '{"owner":"victim","email":"victim@example.test","secret":"victim-secret-value-123"}', ts: new Date(Date.UTC(2026, 0, 2)).toISOString() });
  const single = validateImpactEvidenceDeterministically({ ...base, evidence: { traffic_ids: [singleRow.id], sessionId: 'is_031' }, traffic: [singleRow] });
  assert.equal(single.find((c) => c.id === 'impact_type_specific_evidence')?.passed, false, 'single weak identity row lacks paired distinct identity control');
  const ownerRow = tr({ taskId: 'tsk_evidence_031', role: 'impact_escalation', sessionId: 'is_031', url: 'https://app.example.test/api/accounts/2', requestHeaders: ident('victim'), responseBody: '{"owner":"victim","email":"victim@example.test","secret":"victim-secret-value-123"}', ts: new Date(Date.UTC(2026, 0, 2)).toISOString() });
  const good = validateImpactEvidenceDeterministically({ ...base, evidence: { traffic_ids: [ownerRow.id, singleRow.id], sessionId: 'is_031' }, traffic: [ownerRow, singleRow] });
  assert.equal(good.every((c) => c.passed), true, JSON.stringify(good));
  // Economic/state escalation requires persisted read-back or concrete invariant-violation state.
  const stateAttack = tr({ taskId: 'tsk_evidence_031', role: 'impact_escalation', sessionId: 'is_031', method: 'POST', url: 'https://app.example.test/api/checkout', requestHeaders: { 'content-type': 'application/json' }, requestBody: '{"discount":100}', responseBody: '{"charged":0,"discountApplied":true,"status":"paid"}', ts: new Date(Date.UTC(2026, 0, 2)).toISOString() });
  const stateRead = tr({ taskId: 'tsk_evidence_031', role: 'impact_escalation', sessionId: 'is_031', url: 'https://app.example.test/api/order/1', responseBody: '{"charged":0,"discountApplied":true,"status":"paid"}', ts: new Date(Date.UTC(2026, 0, 2, 0, 0, 5)).toISOString() });
  const stateGood = validateImpactEvidenceDeterministically({ ...base, findingCategory: 'business_logic', escalationType: 'economic_or_state_abuse', applicableEscalationTypes: ['economic_or_state_abuse'], findingEndpoint: 'https://app.example.test/api/checkout', evidence: { traffic_ids: [stateAttack.id, stateRead.id], sessionId: 'is_031' }, traffic: [stateAttack, stateRead] });
  assert.equal(stateGood.every((c) => c.passed), true, JSON.stringify(stateGood));
  const nestedArt = artifact('art_good', JSON.stringify({ schema: 'drift.oast.receipt/v1', endpoint: 'https://app.example.test/fetch', interactions: [{ method: 'GET', path: '/drift-ssrf-callback', id: 'oasti_test' }], token: 'oast_0123456789abcdef0123456789abcdef' }));
  // 0.5.0 hardening: unsigned/generic interaction JSON artifact text alone is not concrete OAST proof.
  const fabricatedInternal = validateImpactEvidenceDeterministically({ ...base, findingCategory: 'ssrf', escalationType: 'internal_network_service_access', applicableEscalationTypes: ['internal_network_service_access'], findingEndpoint: 'https://app.example.test/fetch', evidence: { artifact_ids: [nestedArt.id], sessionId: 'is_031' }, artifacts: [nestedArt] });
  assert.equal(fabricatedInternal.some((c) => !c.passed), true, 'fabricated/inline interaction JSON without ledger verification must be rejected');
  // Only receipts already verified against the OAST ledger/signature by OastService are accepted.
  const verifiedReceipt = {
    receiptId: 'oastr_test', artifactId: nestedArt.id, taskId: 'tsk_evidence_031', tokenId: 'oastt_test', token: 'oast_0123456789abcdef0123456789abcdef',
    vulnClass: 'ssrf', endpoint: 'https://app.example.test/fetch', method: 'GET', parameter: 'url', location: 'query',
    tokenCreatedAt: new Date(Date.UTC(2026, 0, 1)).toISOString(), tokenExpiresAt: new Date(Date.UTC(2026, 0, 2)).toISOString(), createdAt: new Date(Date.UTC(2026, 0, 1, 1)).toISOString(),
    interactions: [{ id: 'oasti_test', tokenId: 'oastt_test', taskId: 'tsk_evidence_031', token: 'oast_0123456789abcdef0123456789abcdef', method: 'GET', path: '/oast/callback/oast_0123456789abcdef0123456789abcdef', query: '', headers: {}, bodyPreview: '', contentType: '', remoteAddress: '127.0.0.1', userAgent: '', receivedAt: new Date(Date.UTC(2026, 0, 1, 1)).toISOString() }],
  };
  const internalGood = validateImpactEvidenceDeterministically({ ...base, findingCategory: 'ssrf', escalationType: 'internal_network_service_access', applicableEscalationTypes: ['internal_network_service_access'], findingEndpoint: 'https://app.example.test/fetch', evidence: { artifact_ids: [nestedArt.id], sessionId: 'is_031' }, artifacts: [nestedArt], oastReceipts: [verifiedReceipt], oastReceiptProblems: [] });
  assert.equal(internalGood.every((c) => c.passed), true, JSON.stringify(internalGood));
  const tamperedInternal = validateImpactEvidenceDeterministically({ ...base, findingCategory: 'ssrf', escalationType: 'internal_network_service_access', applicableEscalationTypes: ['internal_network_service_access'], findingEndpoint: 'https://app.example.test/fetch', evidence: { artifact_ids: [nestedArt.id], sessionId: 'is_031' }, artifacts: [nestedArt], oastReceipts: [], oastReceiptProblems: ['artifact art_good OAST receipt failed verification: invalid signature'] });
  assert.equal(tamperedInternal.find((c) => c.id === 'impact_oast_receipt_authenticity')?.passed, false);
});

test('evidence integrity 0.3.1: finish gate requires explicit blocker-to-waiver binding and coverage writes require evidence or justified waiver', { timeout: 60000 }, async () => {
  const lab = createLab(); await lab.start();
  const t: TestServer = await startTestServer();
  try {
    const project = await t.api('POST', '/api/projects', { name: 'Evidence 0.3.1 gate' });
    const task = await t.api('POST', '/api/tasks', { projectId: project.id, title: 'Finish gate waiver task', targets: [lab.url], scope: [{ type: 'url', value: lab.url }], authorized: true, authorizationNote: 'owned local lab', allowStateChanges: true, maxTurns: 20 });
    const taskRow: Task = t.platform.tasks.get(task.id)!;
    t.platform.tasks.update(task.id, { status: 'running', phase: 'testing', startedAt: nowIso() });
    const tok = randomToken(24);
    t.platform.tasks.setAgentAuth(task.id, hashToken(tok), 'assessment');
    const tool = async (role: string, token: string, name: string, args: Record<string, unknown>) => {
      const r = await t.request('POST', `/internal/agent/tools/${name}`, { taskId: task.id, role, toolName: name, args }, { token: null, headers: { 'x-agent-token': token } });
      return r.data;
    };
    const plan = await tool('assessment', tok, 'drift_plan', { action: 'add', title: 'Verify authorization coverage on protected API' });
    assert.equal(plan.ok, true);
    const http = await tool('assessment', tok, 'drift_http', { method: 'GET', url: `${lab.url}/api/users/2` });
    assert.equal(http.ok, true, http.text);
    // Coverage record enforcement.
    const covNoEvidence = await tool('assessment', tok, 'drift_coverage', { action: 'record', endpoint: '/api/private', method: 'GET', vuln_class: 'authz', status: 'tested' });
    assert.equal(covNoEvidence.ok, false);
    assert.match(covNoEvidence.text, /evidence_traffic_id|waiver/i);
    const covCandidateNoEvidence = await tool('assessment', tok, 'drift_coverage', { action: 'record', endpoint: '/api/private', method: 'GET', vuln_class: 'authz', status: 'candidate', waiver_reason: 'trying to waive a candidate without evidence' });
    assert.equal(covCandidateNoEvidence.ok, false);
    const covWaived = await tool('assessment', tok, 'drift_coverage', { action: 'record', endpoint: '/api/private', method: 'GET', vuln_class: 'authz', status: 'tested', waiver_reason: 'Endpoint requires a dedicated test tenant not provisioned in this run.' });
    assert.equal(covWaived.ok, true, covWaived.text);
    const covEvidence = await tool('assessment', tok, 'drift_coverage', { action: 'record', endpoint: '/api/users/2', method: 'GET', vuln_class: 'authz', status: 'tested', evidence_traffic_ids: [http.data.traffic_id] });
    assert.equal(covEvidence.ok, true, covEvidence.text);

    const blockers = t.platform.planner.finishBlockers(t.platform.tasks.get(task.id)!);
    const planItem = t.platform.plans.list(task.id).find((i) => i.id === plan.data.item.id)!;
    assert.ok(planItem);
    const waivers = [
      { blocker: `plan:${planItem.id}`, reason: 'Authorization plan item deferred by explicit test waiver.' },
      ...blockers.frontier.map((x) => ({ blocker: `node:${x.node.id}`, reason: 'Frontier item deferred by explicit test waiver.' })),
      ...blockers.coverageGaps.map((g) => ({ blocker: `coverage:${g.method} ${g.endpoint}`, reason: 'Coverage gap deferred by explicit test waiver.' })),
    ];
    // Narrative-only unresolved is rejected.
    const narrative = await tool('assessment', tok, 'drift_finish', { summary: 'Attempting narrative-only finish with open blocker.', coverage: ['scope reviewed'], unresolved: ['Everything remaining is acknowledged as out of scope'] });
    assert.equal(narrative.ok, false);
    assert.match(narrative.text, /blocker|waiver/i);
    // Partial waiver still rejected.
    const partial = await tool('assessment', tok, 'drift_finish', { summary: 'Attempting partial waiver finish.', coverage: ['scope reviewed'], waivers: waivers.slice(0, 1) });
    assert.equal(partial.ok, false);
    const ok = await tool('assessment', tok, 'drift_finish', { summary: 'Finished with explicit per-blocker waivers.', coverage: ['scope reviewed', 'safe recon'], waivers });
    assert.equal(ok.ok, true, ok.text);
    const finishCheckpoint = t.platform.tasks.listCheckpoints(task.id).find((c) => c.kind === 'finish_waivers');
    assert.ok(finishCheckpoint && Array.isArray((finishCheckpoint.state as any).waivers) && (finishCheckpoint.state as any).waivers.length >= 1);
  } finally { await t.close(); await lab.close(); }
});
