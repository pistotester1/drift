import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { createPlatform } from '../src/server/platform.js';
import { makeTempDir } from './helpers/harness.js';
import { newId, sha256 } from '../src/server/crypto.js';
import { formatTrafficEvidence } from '../src/server/repositories/findings.js';
import { analyzeVulnerabilityEvidence, inspectArtifact, validateImpactEvidenceDeterministically, validateValidationPlan } from '../src/server/services/evidence-analysis.js';
import { validateVerificationEvidenceDeterministically, recomputeFindingEvidenceIntegrity } from '../src/server/services/evidence-validation.js';
import type { HttpTraffic, Finding } from '../src/shared/types.js';

let seq = 0;
function tr(over: Partial<HttpTraffic> = {}): HttpTraffic {
  seq++;
  return {
    id: newId('trf'), taskId: 'tsk_test', role: 'verifier', method: 'GET', url: 'https://app.example.test/', requestHeaders: {}, requestBody: null, status: 200,
    responseHeaders: { 'content-type': 'text/html' }, responseBody: '', responseTruncated: false, durationMs: 5, error: null, ts: new Date(Date.UTC(2026, 0, 1, 0, 0, seq)).toISOString(),
    agentName: 'verifier', sessionId: 'vs_test', runId: null, toolName: 'drift_http', ...over,
  };
}
const html = { 'content-type': 'text/html; charset=utf-8' };
const json = { 'content-type': 'application/json' };

test('evidence hardening: XSS rejects encoded, inert raw contexts and CSP-blocked reflections; accepts active raw markup with clean control only', () => {
  const activeBase = tr({ role: 'verifier', url: 'https://app.test/search?q=benign', responseHeaders: html, responseBody: '<html><body>clean baseline</body></html>' });
  const activeAttack = tr({ role: 'verifier', url: 'https://app.test/search?q=%3Cscript%3Ealert(1)%3C%2Fscript%3E', responseHeaders: html, responseBody: '<html><body><div>search result: <script>alert(1)</script></div></body></html>' });
  assert.equal(analyzeVulnerabilityEvidence({ category: 'xss', traffic: [activeBase, activeAttack], stage: 'verification' }).passed, true);
  // Single attack without baseline is rejected.
  assert.equal(analyzeVulnerabilityEvidence({ category: 'xss', traffic: [activeAttack], stage: 'verification' }).passed, false);
  // Encoded reflection rejected.
  const encoded = tr({ role: 'verifier', url: 'https://app.test/search?q=%3Cscript%3Ealert(1)%3C%2Fscript%3E', responseHeaders: html, responseBody: '<html><body>&lt;script&gt;alert(1)&lt;/script&gt;</body></html>' });
  assert.equal(analyzeVulnerabilityEvidence({ category: 'xss', traffic: [activeBase, encoded], stage: 'verification' }).passed, false);
  // Raw markup inside inert textarea/title/comment rejected.
  for (const body of [
    '<html><body><textarea><script>alert(1)</script></textarea></body></html>',
    '<html><body><title><script>alert(1)</script></title></body></html>',
    '<html><body><!-- <script>alert(1)</script> --></body></html>',
    '<html><body><div data-x="<script>alert(1)</script>"></div></body></html>',
  ]) {
    const inert = tr({ role: 'verifier', url: activeAttack.url, responseHeaders: html, responseBody: body });
    assert.equal(analyzeVulnerabilityEvidence({ category: 'xss', traffic: [activeBase, inert], stage: 'verification' }).passed, false, body);
  }
  // JSON content-type is not executable HTML.
  const asJson = tr({ role: 'verifier', url: activeAttack.url, responseHeaders: json, responseBody: '{"q":"<script>alert(1)</script>"}' });
  assert.equal(analyzeVulnerabilityEvidence({ category: 'xss', traffic: [activeBase, asJson], stage: 'verification' }).passed, false);
  // Restrictive CSP blocks inline script unless execution marker artifact exists.
  const csp = tr({ role: 'verifier', url: 'https://app.test/search?q=%3Cscript%3Ewindow.__driftXss%3D1%3C%2Fscript%3E', responseHeaders: { ...html, 'content-security-policy': "default-src 'self'; script-src 'self'" }, responseBody: '<html><body><script>window.__driftXss=1</script></body></html>' });
  assert.equal(analyzeVulnerabilityEvidence({ category: 'xss', traffic: [activeBase, csp], stage: 'verification' }).passed, false);
  assert.equal(analyzeVulnerabilityEvidence({ category: 'xss', traffic: [activeBase, csp], artifactTexts: ['browser DOM marker: window.__driftXss=1 executed'], stage: 'verification' }).passed, true);
  // Arbitrary screenshot artifact does not prove execution.
  assert.equal(analyzeVulnerabilityEvidence({ category: 'xss', traffic: [activeBase, csp], artifactTexts: ['screenshot bytes with no marker'], stage: 'verification' }).passed, false);
});

test('evidence hardening: SQLi/NoSQLi require real error/boolean/operator proof rather than arbitrary differences or reasoning text', () => {
  const sqliBase = tr({ url: 'https://app.test/api/products?id=1', responseHeaders: json, responseBody: '{"products":[{"id":1}]}' });
  const sqliQuote = tr({ url: "https://app.test/api/products?id='", responseHeaders: json, responseBody: '{"error":"You have an error in your SQL syntax"}' });
  assert.equal(analyzeVulnerabilityEvidence({ category: 'sqli', traffic: [sqliBase, sqliQuote], stage: 'verification' }).passed, true);
  // Arbitrary different response with no DB error/paired boolean/operator proof rejected (reasoning ignored).
  const arbitrary = tr({ url: "https://app.test/api/products?id='abc'", responseHeaders: json, responseBody: '{"message":"no results"}' });
  assert.deepEqual(analyzeVulnerabilityEvidence({ category: 'sqli', traffic: [sqliBase, arbitrary], stage: 'verification' }).passed, false);
  // Reflection-only payload difference rejected.
  const reflectedBase = tr({ url: 'https://app.test/search?q=hello', responseHeaders: html, responseBody: '<b>hello</b>' });
  const reflectedQuote = tr({ url: "https://app.test/search?q='", responseHeaders: html, responseBody: "<b>'</b>" });
  assert.equal(analyzeVulnerabilityEvidence({ category: 'sqli', traffic: [reflectedBase, reflectedQuote], stage: 'verification' }).passed, false);
  // Matched true/false boolean pair passes.
  const tRes = tr({ url: "https://app.test/api/products?id=1' AND '1'='1", responseHeaders: json, responseBody: '{"products":[{"id":1}]}' });
  const fRes = tr({ url: "https://app.test/api/products?id=1' AND '1'='2", responseHeaders: json, responseBody: '{"products":[]}' });
  assert.equal(analyzeVulnerabilityEvidence({ category: 'sqli', traffic: [sqliBase, tRes, fRes], stage: 'verification' }).passed, true);
  // NoSQL operator auth bypass with denied baseline passes; error signature absent.
  const noBase = tr({ method: 'POST', url: 'https://app.test/api/login', requestHeaders: { 'content-type': 'application/json' }, requestBody: '{"username":"alice","password":"wrong"}', responseHeaders: json, responseBody: '{"error":"invalid credentials"}' });
  const noBaseStatus = { ...noBase, status: 401 } as HttpTraffic;
  const noAtk = tr({ method: 'POST', url: 'https://app.test/api/login', requestHeaders: { 'content-type': 'application/json' }, requestBody: '{"username":{"$ne":null},"password":{"$ne":null}}', responseHeaders: json, responseBody: '{"email":"alice@example.test","token":"sensitive-session-token"}' });
  assert.equal(analyzeVulnerabilityEvidence({ category: 'nosqli', traffic: [noBaseStatus, noAtk], stage: 'verification' }).passed, true);
  assert.equal(analyzeVulnerabilityEvidence({ category: 'nosqli', traffic: [noBaseStatus, { ...noBaseStatus, responseBody: '{"error":"invalid credentials"}' }], stage: 'verification' }).passed, false);
});

test('evidence hardening: SSRF rejects reasoning-only/callback-word claims and reflected URLs; accepts observable callback marker with baseline', () => {
  const base = tr({ url: 'https://app.test/fetch?url=driftBaselineNotAUrl', responseHeaders: html, responseBody: 'invalid url' });
  const noProof = tr({ url: 'https://app.test/fetch?url=https%3A%2F%2Fexample.test%2Fx', responseHeaders: html, responseBody: '<html>request queued for https://example.test/x</html>' });
  assert.equal(analyzeVulnerabilityEvidence({ category: 'ssrf', traffic: [base, noProof], stage: 'verification' }).passed, false);
  // Reflected callback URL is not proof; marker must come from server-side interaction.
  const reflected = tr({ url: 'https://app.test/fetch?url=http%3A%2F%2F127.0.0.1%3A9999%2Fdrift-oast-token', responseHeaders: html, responseBody: 'fetching http://127.0.0.1:9999/drift-oast-token' });
  assert.equal(analyzeVulnerabilityEvidence({ category: 'ssrf', traffic: [base, reflected], stage: 'verification' }).passed, false);
  const observed = tr({ url: 'https://app.test/fetch?url=http%3A%2F%2F127.0.0.1%3A9999%2Fdrift-oast-token', responseHeaders: html, responseBody: 'FETCHED 200 drift-ssrf-callback' });
  assert.equal(analyzeVulnerabilityEvidence({ category: 'ssrf', traffic: [base, observed], stage: 'verification' }).passed, true);
  // Baseline alone or missing baseline rejected.
  assert.equal(analyzeVulnerabilityEvidence({ category: 'ssrf', traffic: [observed], stage: 'verification' }).passed, false);
});

test('evidence hardening: authorization requires paired identity/object comparison and sensitive data; status-only/public/single-request claims rejected', () => {
  const alice = tr({ url: 'https://app.test/api/orders/2', requestHeaders: { cookie: 'sid=alice', 'x-drift-request-fingerprint': 'fp-alice' }, responseHeaders: json, responseBody: '{"id":2,"owner":"bob","email":"bob@example.test","secret":"bob-secret"}' });
  const bob = tr({ url: 'https://app.test/api/orders/2', requestHeaders: { cookie: 'sid=bob', 'x-drift-request-fingerprint': 'fp-bob' }, responseHeaders: json, responseBody: '{"id":2,"owner":"bob","email":"bob@example.test","secret":"bob-secret"}' });
  assert.equal(analyzeVulnerabilityEvidence({ category: 'bola', traffic: [alice, bob], stage: 'verification' }).passed, true);
  // Single request rejected.
  assert.equal(analyzeVulnerabilityEvidence({ category: 'bola', traffic: [bob], stage: 'verification' }).passed, false);
  // Status-only difference rejected.
  const denied = tr({ url: 'https://app.test/api/orders/2', requestHeaders: { 'x-drift-request-fingerprint': 'fp-alice' }, status: 403, responseHeaders: json, responseBody: '{"error":"forbidden"}' });
  const allowedEmpty = tr({ url: 'https://app.test/api/orders/2', requestHeaders: { 'x-drift-request-fingerprint': 'fp-bob' }, responseHeaders: json, responseBody: '{"ok":true}' });
  assert.equal(analyzeVulnerabilityEvidence({ category: 'bola', traffic: [denied, allowedEmpty], stage: 'verification' }).passed, false);
  // Different-object enumeration without a shared exact object/owner baseline is rejected under the strict contract.
  const obj1 = tr({ url: 'https://app.test/api/users/1', responseHeaders: json, responseBody: '{"id":1,"email":"a@example.test","name":"Alice"}' });
  const obj2 = tr({ url: 'https://app.test/api/users/2', responseHeaders: json, responseBody: '{"id":2,"email":"b@example.test","secret":"b@example.test-private-secret"}' });
  assert.equal(analyzeVulnerabilityEvidence({ category: 'bola', traffic: [obj1, obj2], stage: 'verification' }).passed, false);
  // Same URL, no identity difference, public data rejected.
  const sameA = tr({ url: 'https://app.test/api/profile', responseHeaders: json, responseBody: '{"name":"Alice","role":"user"}' });
  const sameB = tr({ url: 'https://app.test/api/profile', responseHeaders: json, responseBody: '{"name":"Alice","role":"user"}' });
  assert.equal(analyzeVulnerabilityEvidence({ category: 'bfla', traffic: [sameA, sameB], stage: 'verification' }).passed, false);
});

test('evidence hardening: mass assignment requires privileged over-posted field and persisted read-back versus baseline (response echo rejected)', () => {
  const baseGet = tr({ url: 'https://app.test/api/profile', responseHeaders: json, responseBody: '{"role":"user","name":"alice"}' });
  const basePatch = tr({ method: 'PATCH', url: 'https://app.test/api/profile', requestHeaders: { 'content-type': 'application/json' }, requestBody: '{"name":"alice","role":"user"}', responseHeaders: json, responseBody: '{"role":"user","name":"alice"}' });
  const attack = tr({ method: 'PATCH', url: 'https://app.test/api/profile', requestHeaders: { 'content-type': 'application/json' }, requestBody: '{"name":"alice","role":"admin"}', responseHeaders: json, responseBody: '{"role":"admin","name":"alice"}' });
  // Response echo only (no readback): rejected.
  assert.equal(analyzeVulnerabilityEvidence({ category: 'mass_assignment', traffic: [baseGet, basePatch, attack], stage: 'verification' }).passed, false);
  const readback = tr({ url: 'https://app.test/api/profile', responseHeaders: json, responseBody: '{"role":"admin","name":"alice"}' });
  assert.equal(analyzeVulnerabilityEvidence({ category: 'mass_assignment', traffic: [baseGet, basePatch, attack, readback], stage: 'verification' }).passed, true);
  // Readback unchanged baseline state rejected.
  const readbackSame = tr({ url: 'https://app.test/api/profile', responseHeaders: json, responseBody: '{"role":"user","name":"alice"}' });
  assert.equal(analyzeVulnerabilityEvidence({ category: 'mass_assignment', traffic: [baseGet, basePatch, attack, readbackSame], stage: 'verification' }).passed, false);
});

test('evidence hardening: business logic, race, CSRF require state/invariant/persisted proof, not just 2xx or reasoning', () => {
  const step1 = tr({ url: 'https://app.test/api/workflow/step1', responseHeaders: json, responseBody: '{"next":"/checkout?token=t1"}' });
  const tamper = tr({ url: 'https://app.test/checkout?token=t1&discount=100', responseHeaders: json, responseBody: '{"charged":0,"discountApplied":true,"status":"paid"}' });
  assert.equal(analyzeVulnerabilityEvidence({ category: 'business_logic', traffic: [step1, tamper], stage: 'verification' }).passed, true);
  const plain200 = tr({ url: 'https://app.test/checkout?token=t1', responseHeaders: json, responseBody: '{"ok":true}' });
  assert.equal(analyzeVulnerabilityEvidence({ category: 'business_logic', traffic: [step1, plain200], stage: 'verification' }).passed, false);
  // Race: multiple distinct successful redemption states plus before/after persisted state read-back required.
  const raceBefore = tr({ url: 'https://app.test/api/redeem-state?code=ONCE', responseHeaders: json, responseBody: '{"redeemedCount":0,"redemptionIds":[],"state":"available"}' });
  const burst = Array.from({ length: 4 }, () => tr({ url: 'https://app.test/api/redeem?code=ONCE', responseHeaders: json, responseBody: `{"redeemed":true,"redemptionId":"rdm_${Math.random().toString(36).slice(2)}"}` }));
  const persistedIds = burst.map((b) => JSON.parse(b.responseBody!).redemptionId);
  const raceAfter = tr({ url: 'https://app.test/api/redeem-state?code=ONCE', responseHeaders: json, responseBody: JSON.stringify({ redeemedCount: 4, redemptionIds: persistedIds, state: 'redeemed' }) });
  assert.equal(analyzeVulnerabilityEvidence({ category: 'race_condition', traffic: [raceBefore, ...burst, raceAfter], stage: 'verification' }).passed, true);
  assert.equal(analyzeVulnerabilityEvidence({ category: 'race_condition', traffic: burst, stage: 'verification' }).passed, false);
  const singleOk = burst.slice(0, 2);
  assert.equal(analyzeVulnerabilityEvidence({ category: 'race_condition', traffic: singleOk, stage: 'verification' }).passed, false);
  // CSRF: cross-site Origin + ambient cookie POST + pre-mutation baseline read + independent persisted read-back passes.
  const csrfBase = tr({ url: 'https://app.test/api/notes', requestHeaders: { cookie: 'sid=victim-session-1' }, responseHeaders: json, responseBody: '{"notes":[]}' });
  const csrfPost = tr({ method: 'POST', url: 'https://app.test/api/notes', requestHeaders: { origin: 'https://attacker.example', cookie: 'sid=victim-session-1', 'content-type': 'application/json' }, requestBody: '{"note":"csrf-marker-123"}', status: 201, responseHeaders: json, responseBody: '{"created":true,"note":"csrf-marker-123"}' });
  const csrfRead = tr({ url: 'https://app.test/api/notes', requestHeaders: { cookie: 'sid=victim-session-1' }, responseHeaders: json, responseBody: '{"notes":["csrf-marker-123"]}' });
  assert.equal(analyzeVulnerabilityEvidence({ category: 'csrf', traffic: [csrfBase, csrfPost, csrfRead], stage: 'verification' }).passed, true);
  const sameOrigin = tr({ ...csrfPost, requestHeaders: { ...csrfPost.requestHeaders, origin: 'https://app.test' } });
  assert.equal(analyzeVulnerabilityEvidence({ category: 'csrf', traffic: [csrfBase, sameOrigin, csrfRead], stage: 'verification' }).passed, false);
  const missingOrigin = tr({ ...csrfPost, requestHeaders: { cookie: 'sid=victim-session-1', 'content-type': 'application/json' } });
  assert.equal(analyzeVulnerabilityEvidence({ category: 'csrf', traffic: [csrfBase, missingOrigin, csrfRead], stage: 'verification' }).passed, false);
  const withToken = tr({ ...csrfPost, requestHeaders: { ...csrfPost.requestHeaders, 'x-csrf-token': 'valid-token' } });
  assert.equal(analyzeVulnerabilityEvidence({ category: 'csrf', traffic: [csrfBase, withToken, csrfRead], stage: 'verification' }).passed, false);
  const echoOnlyPost = tr({ ...csrfPost, responseBody: '{"created":true,"note":"csrf-marker-123"}' });
  assert.equal(analyzeVulnerabilityEvidence({ category: 'csrf', traffic: [csrfBase, echoOnlyPost], stage: 'verification' }).passed, false);
  assert.equal(analyzeVulnerabilityEvidence({ category: 'csrf', traffic: [csrfBase, csrfPost], stage: 'verification' }).passed, false);
});

test('evidence hardening: artifact integrity hashes actual bytes; ownership/freshness/reuse/validator-plan rules enforced', async () => {
  const p = createPlatform({ dataDir: makeTempDir('drift-evidence-hardening-'), host: '127.0.0.1', port: 0 });
  try {
    const project = p.projects.create({ name: 'Evidence Project' });
    const task = await p.orchestrator.createTask({ projectId: project.id, title: 'Evidence ownership task', targets: ['https://app.example.test'], authorized: true, authorizationNote: 'Owned test target', allowStateChanges: true, maxTurns: 10 });
    const finding = p.findings.create({ taskId: task.id, projectId: project.id, title: 'Artifact integrity candidate', category: 'xss', severity: 'high', confidence: 'high', description: 'Candidate with an artifact file for byte-level integrity verification.', impact: 'Script execution in origin.', endpoint: 'https://app.example.test/search', method: 'GET', parameter: 'q', reproductionSteps: ['baseline', 'attack'] });
    await new Promise((r) => setTimeout(r, 5));
    const artifactPath = path.join(p.paths.evidenceDir, `artifact-${Date.now()}.txt`);
    const content = 'raw verifier evidence file content';
    fs.writeFileSync(artifactPath, content);
    const art = p.tasks.addArtifact(task.id, { kind: 'artifact', role: 'verifier', sessionId: 'vs-art', runId: null, title: 'Verifier artifact', contentType: 'text/plain', filePath: artifactPath, sha256: sha256(content), size: Buffer.byteLength(content) });
    p.findings.addEvidence(finding.id, task.id, { kind: 'artifact', title: 'Verifier artifact', artifactId: art.id, sha256: sha256(content) });
    const detail = p.findings.get(finding.id)!;
    assert.equal(recomputeFindingEvidenceIntegrity(detail, p.traffic, p.tasks).every((x) => x.ok), true);
    // Tamper the file (metadata unchanged) -> integrity must fail from bytes.
    fs.writeFileSync(artifactPath, content + ' TAMPERED');
    assert.equal(recomputeFindingEvidenceIntegrity(detail, p.traffic, p.tasks).some((x) => !x.ok), true);
    assert.equal(inspectArtifact(p.tasks.getArtifactRow(art.id)!).hashOk, false);
    // Missing file fails.
    fs.rmSync(artifactPath);
    assert.equal(inspectArtifact(p.tasks.getArtifactRow(art.id)!).hashOk, false);

    // Verification provenance: missing sessionId fails; foreign/old/reused evidence fails; correct fresh paired evidence passes.
    const baseUrl = 'https://app.example.test/search?q=baseline';
    const attackUrl = 'https://app.example.test/search?q=%3Cscript%3Ealert(1)%3C%2Fscript%3E';
    const baseTr = p.traffic.add({ taskId: task.id, role: 'verifier', method: 'GET', url: baseUrl, requestHeaders: {}, requestBody: null, status: 200, responseHeaders: html, responseBody: '<html>baseline</html>', responseTruncated: false, durationMs: 2, error: null, agentName: 'verifier', sessionId: 'vs-1', runId: null, toolName: 'drift_http' });
    const attackTr = p.traffic.add({ taskId: task.id, role: 'verifier', method: 'GET', url: attackUrl, requestHeaders: {}, requestBody: null, status: 200, responseHeaders: html, responseBody: '<html><body><script>alert(1)</script></body></html>', responseTruncated: false, durationMs: 2, error: null, agentName: 'verifier', sessionId: 'vs-1', runId: null, toolName: 'drift_http' });
    const noSession: Finding = { ...p.findings.get(finding.id)!, evidence: [], verification: { verdict: 'confirmed', confidence: 'high', reasoning: 'test', evidence: { traffic_ids: [baseTr.id, attackTr.id], negative_control: 'baseline clean control', impact_assessment: 'script execution impact', security_relevant: true, reproduced: true } } };
    assert.equal(validateVerificationEvidenceDeterministically(task, noSession, p.traffic, p.tasks).find((c) => c.id === 'evidence_provenance')?.passed, false);
    const good: Finding = { ...noSession, verification: { ...noSession.verification, evidence: { ...(noSession.verification?.evidence as Record<string, unknown>), sessionId: 'vs-1' } } };
    const goodChecks = validateVerificationEvidenceDeterministically(task, good, p.traffic, p.tasks);
    assert.equal(goodChecks.find((c) => c.id === 'evidence_provenance')?.passed, true, goodChecks.find((c) => c.id === 'evidence_provenance')?.detail);
    assert.equal(goodChecks.find((c) => c.id === 'vulnerability_specific_evidence')?.passed, true, goodChecks.find((c) => c.id === 'vulnerability_specific_evidence')?.detail);
    // Reused assessment traffic fails.
    const assessmentTr = p.traffic.add({ taskId: task.id, role: 'assessment', method: 'GET', url: attackUrl, requestHeaders: {}, requestBody: null, status: 200, responseHeaders: html, responseBody: '<script>alert(1)</script>', responseTruncated: false, durationMs: 2, error: null, agentName: 'assessment', sessionId: 'as-1', runId: null, toolName: 'drift_http' });
    p.findings.addEvidence(finding.id, task.id, { kind: 'traffic', title: 'Assessment capture', trafficId: assessmentTr.id, sha256: sha256(formatTrafficEvidence(assessmentTr)) });
    const reuse: Finding = { ...p.findings.get(finding.id)!, verification: { ...good.verification, evidence: { ...(good.verification?.evidence as Record<string, unknown>), traffic_ids: [assessmentTr.id, attackTr.id] } } };
    assert.equal(validateVerificationEvidenceDeterministically(task, reuse, p.traffic, p.tasks).find((c) => c.id === 'evidence_provenance')?.passed, false);
    // Artifact role/session mismatch fails provenance.
    const badArt = p.tasks.addArtifact(task.id, { kind: 'artifact', role: 'assessment', sessionId: 'as-1', title: 'wrong role', contentType: 'text/plain', contentText: 'x', sha256: sha256('x'), size: 1 });
    const wrongArtifact: Finding = { ...good, verification: { ...good.verification, evidence: { ...(good.verification?.evidence as Record<string, unknown>), artifact_ids: [badArt.id] } } };
    assert.equal(validateVerificationEvidenceDeterministically(task, wrongArtifact, p.traffic, p.tasks).find((c) => c.id === 'evidence_provenance')?.passed, false);
    // Validator plan must be concrete and class-specific.
    assert.equal(validateValidationPlan('xss', 'validate it').ok, false);
    assert.equal(validateValidationPlan('xss', 'Please reproduce the issue in a fresh session using some baseline checks and capture traffic evidence.').ok, false); // missing XSS context terms
    assert.equal(validateValidationPlan('xss', 'Fresh verifier requests benign baseline then XSS payload; confirm raw executable markup in active HTML context with clean control and fresh traffic.').ok, true);
    assert.equal(validateValidationPlan('mass_assignment', 'Fresh verifier posts role admin and checks response only.').ok, false); // no read-back/control/class term? plan mentions role/admin and response only: class term role matches but missing evidence/control? includes? 'checks' no baseline/control/fresh/readback/persist -> false
    assert.equal(validateValidationPlan('mass_assignment', 'Fresh verifier sends baseline profile update and GET read-back, then over-posted role=admin update and follow-up GET read-back confirming persisted change vs baseline.').ok, true);
    // Impact evidence requires impact-owned fresh evidence, postdating attempt, verified artifact bytes.
    const assessment = p.impact.create({ taskId: task.id, projectId: project.id, findingId: finding.id, escalationType: 'cross_user_tenant_or_privilege', hypothesis: 'Cross-tenant escalation' });
    await new Promise((r) => setTimeout(r, 5));
    const impactOwnerTr = p.traffic.add({ taskId: task.id, role: 'impact_escalation', method: 'GET', url: 'https://app.example.test/api/orders/2', requestHeaders: { 'x-drift-identity-label': 'victim' }, requestBody: null, status: 200, responseHeaders: json, responseBody: '{"owner":"victim","email":"victim@example.test","secret":"victim-private-secret-1234"}', responseTruncated: false, durationMs: 3, error: null, agentName: 'impact_escalation', sessionId: 'is-1', runId: null, toolName: 'drift_http' });
    const impactTr = p.traffic.add({ taskId: task.id, role: 'impact_escalation', method: 'GET', url: 'https://app.example.test/api/orders/2', requestHeaders: { 'x-drift-identity-label': 'attacker' }, requestBody: null, status: 200, responseHeaders: json, responseBody: '{"owner":"victim","email":"victim@example.test","secret":"victim-private-secret-1234","balance":9999}', responseTruncated: false, durationMs: 3, error: null, agentName: 'impact_escalation', sessionId: 'is-1', runId: null, toolName: 'drift_http' });
    const impactChecks = validateImpactEvidenceDeterministically({ findingId: finding.id, assessmentId: assessment.id, assessmentCreatedAt: assessment.createdAt, sessionId: 'is-1', evidence: { traffic_ids: [impactOwnerTr.id, impactTr.id], sessionId: 'is-1' }, traffic: [impactOwnerTr, impactTr], artifacts: [], escalationType: 'cross_user_tenant_or_privilege', findingCategory: 'xss', findingEndpoint: 'https://app.example.test/api/orders/2', demonstratedImpact: 'Fresh evidence demonstrated unauthorized cross-user sensitive record access beyond the original finding.', additionalSeverity: 'critical', findingSeverity: 'high', applicableEscalationTypes: ['cross_user_tenant_or_privilege'] });
    assert.equal(impactChecks.every((c) => c.passed), true, JSON.stringify(impactChecks));
    const wrongImpact = validateImpactEvidenceDeterministically({ findingId: finding.id, assessmentId: assessment.id, assessmentCreatedAt: assessment.createdAt, sessionId: 'is-1', evidence: { traffic_ids: [attackTr.id] }, traffic: [attackTr], artifacts: [] });
    assert.equal(wrongImpact.some((c) => !c.passed), true);
  } finally { await p.close(); }
});
