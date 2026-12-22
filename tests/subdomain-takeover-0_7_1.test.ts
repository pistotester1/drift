import test from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import { startTestServer, type TestServer } from './helpers/harness.js';
import { hashToken, nowIso, randomToken } from '../src/server/crypto.js';
import { analyzeSubdomainTakeover, analyzeVulnerabilityEvidence } from '../src/server/services/evidence-analysis.js';
import { validateVerificationEvidenceDeterministically } from '../src/server/services/evidence-validation.js';
import { checkSubdomainTakeover } from '../src/server/tools/recon.js';
import { SUBDOMAIN_TAKEOVER_FINGERPRINTS, matchTakeoverCname, matchTakeoverResponse } from '../src/server/tools/subdomain-fingerprints.js';
import type { HttpTraffic } from '../src/shared/types.js';

async function agentTool(t: TestServer, taskId: string, role: string, token: string, name: string, args: Record<string, unknown> = {}): Promise<any> {
  const r = await t.request('POST', `/internal/agent/tools/${name}`, { taskId, role, toolName: name, args }, { token: null, headers: { 'x-agent-token': token } });
  assert.equal(r.status, 200, `${name} HTTP ${r.status}`);
  return r.data;
}

function mkTraffic(partial: Partial<HttpTraffic> = {}): HttpTraffic {
  return {
    id: partial.id ?? `trf_${Math.random().toString(16).slice(2, 18)}`, taskId: partial.taskId ?? 'tsk_test', role: partial.role ?? 'verifier', method: partial.method ?? 'GET',
    url: partial.url ?? 'http://takeover.test/', requestHeaders: partial.requestHeaders ?? {}, requestBody: partial.requestBody ?? '', status: partial.status ?? 200,
    responseHeaders: partial.responseHeaders ?? {}, responseBody: partial.responseBody ?? '', responseTruncated: false, durationMs: partial.durationMs ?? 10, error: null,
    ts: partial.ts ?? nowIso(), agentName: partial.agentName ?? 'verifier', sessionId: partial.sessionId ?? 'vs1', runId: partial.runId ?? 'run1', toolName: partial.toolName ?? 'drift_recon',
  };
}

interface TakeoverLab { url: string; requests: Array<{ path: string; cacheControl: string }>; start(): Promise<string>; close(): Promise<void>; }

async function createTakeoverLab(): Promise<TakeoverLab> {
  const requests: Array<{ path: string; cacheControl: string }> = [];
  const server = http.createServer((req, res) => {
    const u = new URL(req.url ?? '/', 'http://127.0.0.1');
    requests.push({ path: u.pathname, cacheControl: String(req.headers['cache-control'] ?? '') });
    const send = (status: number, body: string, type = 'text/html; charset=utf-8') => { res.writeHead(status, { 'content-type': type, 'cache-control': 'no-store' }); res.end(body); };
    if (u.pathname === '/github-unclaimed') return send(404, '<html><body>There isn\'t a GitHub Pages site here</body></html>');
    if (u.pathname === '/heroku-unclaimed') return send(404, '<html><body>No such app</body></html>');
    if (u.pathname === '/generic-404') return send(404, '<html><body>404 Not Found</body></html>');
    if (u.pathname === '/generic-403') return send(403, '<html><body>Forbidden</body></html>');
    if (u.pathname === '/wrong-provider') return send(404, '<html><body>No such app</body></html>');
    if (u.pathname === '/claimed') return send(200, '<html><body>Welcome to the configured site</body></html>');
    if (u.pathname === '/empty') return send(404, '');
    return send(404, '404 not found');
  });
  return {
    url: '', requests,
    async start() { await new Promise<void>((r) => server.listen(0, '127.0.0.1', () => r())); (this as any).url = `http://127.0.0.1:${(server.address() as any).port}`; return (this as any).url; },
    close: () => new Promise<void>((resolve) => { server.close(() => resolve()); server.closeAllConnections?.(); }),
  };
}

async function setupTask(t: TestServer, projectId: string, target: string, title: string): Promise<{ taskId: string; token: string }> {
  const task = await t.api('POST', '/api/tasks', { projectId, title, targets: [target], scope: [{ type: 'url', value: target }], authorized: true, authorizationNote: 'Owned local subdomain takeover verification lab', allowStateChanges: true, maxTurns: 30 });
  t.platform.tasks.update(task.id, { status: 'running', phase: 'testing', startedAt: nowIso() });
  const token = randomToken(24);
  t.platform.tasks.setAgentAuth(task.id, hashToken(token), 'assessment');
  return { taskId: task.id, token };
}

test('0.7.1 subdomain_takeover: static can-i-take-over-xyz fingerprint table, CNAME+provider-signature positive proof, CNAME-only/generic-404/wrong-provider/claimed negatives, scope enforcement and stale/ambiguous evidence', { timeout: 120000 }, async () => {
  // Static fingerprint table stays in-repo and matches providers/CNAMEs deterministically.
  assert.ok(SUBDOMAIN_TAKEOVER_FINGERPRINTS.length >= 10);
  assert.ok(SUBDOMAIN_TAKEOVER_FINGERPRINTS.every((f) => f.reference === 'can-i-take-over-xyz' && f.signatures.length > 0 && f.cnameSuffixes.length > 0));
  assert.equal(matchTakeoverCname('drifttest.github.io')?.provider, 'github-pages');
  assert.equal(matchTakeoverCname('DRIFTTEST.GITHUB.IO.')?.provider, 'github-pages');
  assert.equal(matchTakeoverCname('mybucket.s3.amazonaws.com')?.provider, 'aws-s3');
  assert.equal(matchTakeoverCname('evilgithub.io')?.provider ?? null, null, 'suffix must be a dot boundary');
  assert.equal(matchTakeoverCname('example.com') ?? null, null);
  assert.equal(matchTakeoverCname('foo.github.io.evil.com') ?? null, null);
  assert.equal(matchTakeoverCname('https://foo.github.io') ?? null, null, 'invalid CNAME target rejected');
  assert.equal(matchTakeoverResponse('github-pages', 'There isn\'t a GitHub Pages site here')?.matchedSignature, "There isn't a GitHub Pages site here");
  assert.equal(matchTakeoverResponse('github-pages', '404 Not Found'), null, 'generic 404 is not a provider signature');
  assert.equal(matchTakeoverResponse('nonexistent-provider', 'There isn\'t a GitHub Pages site here'), null);
  assert.equal(matchTakeoverResponse('heroku', 'There isn\'t a GitHub Pages site here'), null, 'provider signatures do not cross-match');

  // Direct helper contract with fetch stub: verified/missing CNAME/no-provider/generic-404/wrong-provider.
  let stubFetches = 0;
  const stubFetch = async () => { stubFetches++; return { status: 404, body: '<html>There isn\'t a GitHub Pages site here</html>', trafficIds: ['trf_stub'] }; };
  const noCname = await checkSubdomainTakeover({ host: 'takeover.example.test', url: 'http://takeover.example.test/' }, { resolveCname: async () => [], fetch: stubFetch });
  assert.equal(noCname.status, 'no_cname');
  assert.equal(noCname.candidate, false);
  assert.equal(stubFetches, 0, 'no fresh fetch when no live CNAME exists');
  const noProvider = await checkSubdomainTakeover({ host: 'takeover.example.test', cname: 'edge.example.net', url: 'http://takeover.example.test/' }, { fetch: stubFetch });
  assert.equal(noProvider.status, 'no_provider_match');
  assert.equal(noProvider.candidate, false);
  assert.equal(stubFetches, 0, 'no fresh fetch when CNAME does not map to a maintained provider fingerprint');
  const helperPositive = await checkSubdomainTakeover({ host: 'takeover.example.test', cname: 'drifttest.github.io', url: 'http://takeover.example.test/' }, { fetch: stubFetch });
  assert.equal(helperPositive.status, 'verified');
  assert.equal(helperPositive.candidate, true);
  assert.equal(helperPositive.proof?.schema, 'drift.subdomain_takeover_proof/v1');
  assert.equal(helperPositive.proof?.matchedSignature, "There isn't a GitHub Pages site here");

  const lab = await createTakeoverLab();
  await lab.start();
  const t = await startTestServer();
  try {
    const project = await t.api('POST', '/api/projects', { name: 'Subdomain takeover 0.7.1' });
    const { taskId, token } = await setupTask(t, project.id, lab.url, 'Takeover lab task');

    // Positive action: live provider CNAME passed by discovery + fresh scoped response with provider-specific unclaimed signature.
    const positive = await agentTool(t, taskId, 'assessment', token, 'drift_recon', {
      action: 'subdomain_takeover', scheme: 'http',
      subdomains: [{ host: 'takeover.example.test', cname: 'drifttest.github.io', url: `${lab.url}/github-unclaimed` }],
    });
    assert.equal(positive.ok, true, positive.text);
    assert.equal(positive.data.checked, 1);
    assert.equal(positive.data.candidates.length, 1);
    const posResult = positive.data.results[0];
    assert.equal(posResult.status, 'verified');
    assert.equal(posResult.candidate, true);
    assert.equal(posResult.provider, 'github-pages');
    assert.equal(posResult.proof.matchedSignature, "There isn't a GitHub Pages site here");
    assert.ok(posResult.trafficIds?.length >= 1);
    assert.ok(posResult.artifactId);
    const proofArtifact = t.platform.tasks.getArtifactRow(posResult.artifactId)!;
    assert.equal(proofArtifact.kind, 'subdomain_takeover_proof');
    assert.equal(proofArtifact.role, 'assessment');
    const proof = JSON.parse(String(proofArtifact.content_text));
    assert.equal(proof.schema, 'drift.subdomain_takeover_proof/v1');
    assert.equal(proof.candidate, true);
    assert.equal(proof.freshResponse.matchedSignature, "There isn't a GitHub Pages site here");
    assert.equal(proof.freshResponse.trafficId, posResult.trafficIds[0]);
    assert.ok(lab.requests.some((r) => r.path === '/github-unclaimed' && /no-cache/i.test(r.cacheControl)), 'fresh fetch explicitly disables cached response');
    const posTraffic = (posResult.trafficIds as string[]).map((id) => t.platform.traffic.get(id)!).filter(Boolean);
    assert.ok(posTraffic.length >= 1 && String(posTraffic[0]!.responseBody ?? '').includes("There isn't a GitHub Pages site here"));
    const analysis = analyzeSubdomainTakeover(posTraffic, [String(proofArtifact.content_text)]);
    assert.equal(analysis.passed, true, analysis.detail);
    assert.match(analysis.detail, /provider-specific unclaimed signature/i);
    assert.match(analysis.detail, /not only CNAME existence or a generic 404/i);
    assert.equal(analyzeVulnerabilityEvidence({ category: 'subdomain_takeover', traffic: posTraffic, artifactTexts: [String(proofArtifact.content_text)], stage: 'verification' }).passed, true);

    // Negative cases exercise real fresh local HTTP responses.
    const neg = await agentTool(t, taskId, 'assessment', token, 'drift_recon', {
      action: 'subdomain_takeover', scheme: 'http',
      subdomains: [
        { host: 'cname-only.example.test', cname: 'drifttest.github.io', url: `${lab.url}/generic-404` },
        { host: 'cname-only-403.example.test', cname: 'drifttest.github.io', url: `${lab.url}/generic-403` },
        { host: 'wrong-provider.example.test', cname: 'drifttest.github.io', url: `${lab.url}/wrong-provider` },
        { host: 'claimed.example.test', cname: 'drifttest.github.io', url: `${lab.url}/claimed` },
        { host: 'empty-body.example.test', cname: 'drifttest.github.io', url: `${lab.url}/empty` },
        { host: 'provider-other.example.test', cname: 'drift-test.herokuapp.com', url: `${lab.url}/heroku-unclaimed` },
      ],
    });
    assert.equal(neg.ok, true, neg.text);
    assert.equal(neg.data.candidates.length, 1, 'only the distinct Heroku CNAME+signature pair should be positive');
    assert.equal(neg.data.candidates[0].host, 'provider-other.example.test');
    const byHost = Object.fromEntries((neg.data.results as any[]).map((r) => [r.host, r]));
    for (const host of ['cname-only.example.test', 'cname-only-403.example.test', 'wrong-provider.example.test', 'claimed.example.test', 'empty-body.example.test']) {
      assert.equal(byHost[host].candidate, false, host);
      assert.equal(byHost[host].status, 'no_signature_match', host);
      assert.match(byHost[host].reason, /CNAME.*not enough|did not contain a provider-specific/i, `${host}: ${byHost[host].reason}`);
    }
    assert.match(byHost['cname-only.example.test'].reason, /generic 404 rejected/i);
    assert.equal(byHost['cname-only.example.test'].artifactId, undefined, 'negative checks do not mint proof artifacts');
    // CNAME target is checked even if supplied under a different host: Vercel signature does not satisfy GitHub Pages fingerprint.
    assert.equal(byHost['wrong-provider.example.test'].provider, 'github-pages');
    // Distinct provider works against its own signature.
    assert.equal(byHost['provider-other.example.test'].candidate, true);
    assert.equal(byHost['provider-other.example.test'].provider, 'heroku');
    assert.equal(byHost['provider-other.example.test'].proof.matchedSignature, 'No such app');

    // Scope enforcement happens before any out-of-scope fetch and is logged as scope violation.
    const scopeBlocked = await agentTool(t, taskId, 'assessment', token, 'drift_recon', {
      action: 'subdomain_takeover', scheme: 'http',
      subdomains: [{ host: 'outside.example.test', cname: 'drifttest.github.io', url: 'http://127.0.0.1:9/out-of-scope' }],
    });
    assert.equal(scopeBlocked.ok, false);
    assert.match(scopeBlocked.text, /SCOPE VIOLATION/i);
    assert.equal(lab.requests.some((r) => r.path === '/out-of-scope'), false);

    // Ambiguous/false-positive analyzer cases: CNAME alone, generic 404, wrong provider signature, missing/foreign traffic, malformed artifact.
    const host = 'takeover.example.test';
    const cname = 'drifttest.github.io';
    const sig = "There isn't a GitHub Pages site here";
    const cnameOnlyArtifact = JSON.stringify({ schema: 'drift.subdomain_takeover_proof/v1', host, cname, provider: 'github-pages', candidate: false, matchedSignature: '' });
    assert.equal(analyzeSubdomainTakeover([mkTraffic()], [cnameOnlyArtifact]).passed, false);
    assert.match(analyzeSubdomainTakeover([mkTraffic()], [cnameOnlyArtifact]).detail, /CNAME existence alone is never proof/i);
    const genericArtifact = JSON.stringify({ schema: 'drift.subdomain_takeover_proof/v1', host, cname, provider: 'github-pages', candidate: true, matchedSignature: sig, freshResponse: { status: 404, bodyPreview: '404 Not Found', matchedSignature: sig } });
    assert.equal(analyzeSubdomainTakeover([mkTraffic({ status: 404, responseBody: '404 Not Found' })], [genericArtifact]).passed, false, 'provider signature must actually appear in fresh response body');
    assert.match(analyzeSubdomainTakeover([mkTraffic({ status: 404, responseBody: '404 Not Found' })], [genericArtifact]).detail, /generic 404 rejected/i);
    const wrongProviderArtifact = JSON.stringify({ schema: 'drift.subdomain_takeover_proof/v1', host, cname, provider: 'github-pages', candidate: true, matchedSignature: 'No such app', freshResponse: { status: 404, bodyPreview: `<html>No such app</html>`, matchedSignature: 'No such app' } });
    assert.equal(analyzeSubdomainTakeover([mkTraffic({ status: 404, responseBody: '<html>No such app</html>' })], [wrongProviderArtifact]).passed, false, 'signature not belonging to matched provider rejected');
    const goodArtifact = JSON.stringify({ schema: 'drift.subdomain_takeover_proof/v1', host, cname, provider: 'github-pages', candidate: true, matchedSignature: sig, freshResponse: { status: 404, bodyPreview: `<html>${sig}</html>`, matchedSignature: sig } });
    assert.equal(analyzeSubdomainTakeover([], [goodArtifact]).passed, false, 'no fresh HTTP traffic rejected');
    assert.equal(analyzeSubdomainTakeover([mkTraffic({ status: 200, responseBody: 'claimed site' })], [goodArtifact]).passed, false, 'traffic not containing provider signature rejected');
    assert.equal(analyzeSubdomainTakeover([mkTraffic({ status: 404, responseBody: `<html>${sig}</html>` })], [goodArtifact]).passed, true);
    assert.equal(analyzeSubdomainTakeover([mkTraffic({ status: 200, responseBody: `<html>${sig}</html>` })], [JSON.stringify({ ...JSON.parse(goodArtifact), freshResponse: { status: 404, bodyPreview: `<html>${sig}</html>`, matchedSignature: sig } })],).passed, false, 'status mismatch with freshResponse rejected');
    assert.equal(analyzeSubdomainTakeover([mkTraffic({ status: 404, responseBody: `<html>${sig}</html>` })], [goodArtifact],).passed, true);

    // Stale/foreign assessment proof evidence cannot satisfy verifier provenance.
    const finding = t.platform.findings.create({ taskId, projectId: project.id, title: 'Subdomain takeover candidate', category: 'subdomain_takeover', severity: 'high', confidence: 'high', description: 'Subdomain CNAME points to GitHub Pages and fresh local response contains provider unclaimed signature.', impact: 'An attacker could claim the dangling provider resource and serve content on the organization subdomain.', remediation: 'Remove dangling DNS CNAME records and claim or reserve the provider resource name.', endpoint: `${lab.url}/github-unclaimed`, method: 'GET', parameter: '', reproductionSteps: ['cname check', 'fresh fetch'] });
    t.platform.findings.addEvidence(finding.id, taskId, { kind: 'note', title: 'Assessment note', contentText: 'Assessment subdomain takeover recon verified CNAME plus provider unclaimed signature.' });
    const vtok = randomToken(24);
    const vSession = t.platform.tasks.createAgentSession(taskId, 'verifier', hashToken(vtok), 'verifier', { findingId: finding.id, runId: 'run_takeover' });
    const staleFinding = t.platform.findings.update(finding.id, { verificationStatus: 'confirmed', lifecycle: 'verified', verification: { verdict: 'confirmed', confidence: 'high', reasoning: 'Reused assessment takeover evidence.', sessionId: vSession, runId: 'run_takeover', evidence: { traffic_ids: [posResult.trafficIds[0]], artifact_ids: [posResult.artifactId], sessionId: vSession, runId: 'run_takeover', negative_control: 'Assessment generic 404 control did not match provider signature.', impact_assessment: 'Takeover proof with provider unclaimed response.', security_relevant: true, reproduced: true } } })!;
    const staleChecks = validateVerificationEvidenceDeterministically(t.platform.tasks.get(taskId)!, staleFinding, t.platform.traffic, t.platform.tasks, t.platform.oast);
    assert.equal(staleChecks.find((c) => c.id === 'evidence_provenance')?.passed, false);
    assert.equal(staleChecks.find((c) => c.id === 'vulnerability_specific_evidence')?.passed, false);

    // Fresh verifier recon action reproduces with fresh response traffic and a verifier-owned proof artifact.
    const vTool = await agentTool(t, taskId, 'verifier', vtok, 'drift_recon', {
      action: 'subdomain_takeover', scheme: 'http',
      subdomains: [{ host: 'takeover.example.test', cname: 'drifttest.github.io', url: `${lab.url}/github-unclaimed` }],
    });
    assert.equal(vTool.ok, true, vTool.text);
    const vResult = vTool.data.results[0];
    assert.equal(vResult.candidate, true, JSON.stringify(vResult));
    assert.ok(vResult.artifactId && vResult.trafficIds.length >= 1);
    const vArtifact = t.platform.tasks.getArtifactRow(vResult.artifactId)!;
    assert.equal(vArtifact.role, 'verifier');
    assert.equal(vArtifact.session_id, vSession);
    const freshFinding = t.platform.findings.update(finding.id, { verificationStatus: 'confirmed', lifecycle: 'verified', verification: { verdict: 'confirmed', confidence: 'high', reasoning: 'Independent verifier recon reproduced provider CNAME and fresh provider-specific unclaimed response with clean generic-404 control.', sessionId: vSession, runId: 'run_takeover', evidence: { traffic_ids: vResult.trafficIds, artifact_ids: [vResult.artifactId], sessionId: vSession, runId: 'run_takeover', negative_control: 'Fresh generic 404 from local lab contained no provider unclaimed signature.', impact_assessment: 'Dangling provider CNAME confirmed by fresh provider-specific unclaimed response.', security_relevant: true, reproduced: true } } })!;
    const freshChecks = validateVerificationEvidenceDeterministically(t.platform.tasks.get(taskId)!, freshFinding, t.platform.traffic, t.platform.tasks, t.platform.oast);
    assert.equal(freshChecks.find((c) => c.id === 'evidence_provenance')?.passed, true, freshChecks.find((c) => c.id === 'evidence_provenance')?.detail);
    assert.equal(freshChecks.find((c) => c.id === 'vulnerability_specific_evidence')?.passed, true, freshChecks.find((c) => c.id === 'vulnerability_specific_evidence')?.detail);
  } finally {
    await t.close();
    await lab.close();
  }
});
