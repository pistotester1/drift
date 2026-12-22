import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import http from 'node:http';
import { execFile } from 'node:child_process';
import { startTestServer, makeTempDir, type TestServer } from './helpers/harness.js';
import { hashToken, nowIso, randomToken, sha256 } from '../src/server/crypto.js';
import { validateVerificationEvidenceDeterministically } from '../src/server/services/evidence-validation.js';
import { analyzeVulnerabilityEvidence } from '../src/server/services/evidence-analysis.js';
import type { HttpTraffic, Task } from '../src/shared/types.js';

async function agentTool(t: TestServer, taskId: string, role: string, token: string, name: string, args: Record<string, unknown> = {}): Promise<any> {
  const r = await t.request('POST', `/internal/agent/tools/${name}`, { taskId, role, toolName: name, args }, { token: null, headers: { 'x-agent-token': token } });
  assert.equal(r.status, 200, `${name} HTTP ${r.status}`);
  return r.data;
}

function runCli(t: TestServer, dataDir: string, args: string[]): Promise<{ stdout: string; stderr: string }> {
  return new Promise((resolve, reject) => {
    execFile(process.execPath, ['bin/drift.js', '--url', t.baseUrl, '--data-dir', dataDir, '--json', ...args], { cwd: process.cwd(), timeout: 20000 }, (err, stdout, stderr) => err ? reject(new Error(`${(err as Error).message}\n${stderr}`)) : resolve({ stdout, stderr }));
  });
}

async function createOastLab(): Promise<{ url: string; close(): Promise<void> }> {
  const server = http.createServer(async (req, res) => {
    let raw = '';
    for await (const c of req) raw += c;
    const u = new URL(req.url || '/', 'http://127.0.0.1');
    const send = (status: number, body: string, ct = 'application/json') => { res.writeHead(status, { 'content-type': ct }); res.end(body); };
    if (u.pathname === '/api/ssrf') {
      const target = u.searchParams.get('url') ?? '';
      if (!/^https?:\/\//i.test(target)) return send(400, '{"error":"missing url"}');
      try {
        const r = await fetch(target, { signal: AbortSignal.timeout(2000) });
        return send(200, `FETCHED ${r.status} ${await r.text()}`, 'text/plain');
      } catch (err) { return send(502, `FETCH_ERROR ${(err as Error).message}`, 'text/plain'); }
    }
    if (u.pathname === '/api/safe') return send(400, JSON.stringify({ blocked: true, url: u.searchParams.get('url') ?? '' }));
    if (u.pathname === '/api/xxe' || u.pathname === '/api/safe-xxe') {
      if (u.pathname === '/api/safe-xxe') return send(200, '<ok>no external entities</ok>', 'application/xml');
      const m = raw.match(/SYSTEM\s+"(https?:\/\/[^"]+)"/);
      if (m) {
        try { const r = await fetch(m[1], { signal: AbortSignal.timeout(2000) }); return send(200, `<ok>${await r.text()}</ok>`, 'application/xml'); }
        catch { return send(502, '<error>fetch failed</error>', 'application/xml'); }
      }
      return send(200, '<ok>plain</ok>', 'application/xml');
    }
    if (u.pathname === '/api/health') return send(200, '{"ok":true}');
    send(404, '{"error":"not found"}');
  });
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', () => resolve()));
  const port = (server.address() as { port: number }).port;
  return { url: `http://127.0.0.1:${port}`, close: () => new Promise<void>((resolve) => { server.close(() => resolve()); server.closeAllConnections?.(); }) };
}

test('0.5.0 OAST collaborator: schema v9 (current), token allocation/callback persistence, blind probes (SSRF/XXE), signed receipts, forgery/staleness rejection, CLI + restart persistence', { timeout: 90000 }, async () => {
  const dataDir = makeTempDir('drift-oast-050-');
  const lab = await createOastLab();
  let t = await startTestServer({ dataDir });
  try {
  // outer guard ensures lab/server close even on assertion failure
  let taskId = '';
  let projectId = '';
  let findingId = '';
  let verifierReceiptArtifactId = '';
  let verifierAttackTrafficId = '';
  let verifierBaselineTrafficId = '';
  let verifierSessionId = '';
  let receiptTokenId = '';
  let callbackUrlForRestart = '';
  try {
    assert.equal(t.platform.db.get<{ value: string }>(`SELECT value FROM schema_meta WHERE key = 'schema_version'`)?.value, '10');
    for (const table of ['oast_tokens', 'oast_interactions', 'oast_receipts', 'analysis_cache']) assert.ok(t.platform.db.columnNames(table).length > 0, `${table} should exist`);
    t.platform.db.migrate(); // idempotent
    assert.equal(t.platform.db.get<{ value: string }>(`SELECT value FROM schema_meta WHERE key = 'schema_version'`)?.value, '10');

    // Settings validation/bounds and public callback base configuration.
    const invalidUrl = await t.request('PUT', '/api/settings', { oastPublicUrl: 'ftp://oast.example.test' });
    assert.equal(invalidUrl.status, 400);
    const savedSettings = await t.api('PUT', '/api/settings', { oastTokenTtlSeconds: 99999999, oastMaxTokensPerTask: 99999, oastMaxInteractionsPerToken: 99999, oastPublicUrl: 'https://oast.example.test/' });
    assert.equal(savedSettings.oastTokenTtlSeconds, 604800);
    assert.equal(savedSettings.oastMaxTokensPerTask, 1000);
    assert.equal(savedSettings.oastMaxInteractionsPerToken, 500);
    assert.equal(savedSettings.oastPublicUrl, 'https://oast.example.test');

    const project = await t.api('POST', '/api/projects', { name: 'OAST blind validation' });
    projectId = project.id;
    const task = await t.api('POST', '/api/tasks', { projectId, title: 'OAST collaborator workflow', targets: [lab.url], scope: [{ type: 'url', value: lab.url }], authorized: true, authorizationNote: 'Owned local OAST lab', allowStateChanges: true, maxTurns: 40 });
    taskId = task.id;
    t.platform.tasks.update(taskId, { status: 'running', phase: 'testing', startedAt: nowIso() });
    const tok = randomToken(24);
    t.platform.tasks.setAgentAuth(taskId, hashToken(tok), 'assessment');
    const assessmentSessionId = t.platform.tasks.getAgentSessionByHash(taskId, hashToken(tok))!.id;

    // Configured public URL used for callback links.
    const publicAlloc = await agentTool(t, taskId, 'assessment', tok, 'drift_oast', { action: 'allocate', vuln_class: 'ssrf', endpoint: '/api/ssrf', method: 'GET', parameter: 'url', location: 'query' });
    assert.equal(publicAlloc.ok, true, publicAlloc.text);
    assert.ok(publicAlloc.data.token.callbackUrl.startsWith('https://oast.example.test/oast/callback/oast_'));
    assert.match(publicAlloc.data.token.token, /^oast_[a-f0-9]{32}$/);
    assert.equal((await agentTool(t, taskId, 'assessment', tok, 'drift_oast', { action: 'revoke', token: publicAlloc.data.token.id })).ok, true);
    await t.api('PUT', '/api/settings', { oastTokenTtlSeconds: 86400, oastMaxTokensPerTask: 100, oastMaxInteractionsPerToken: 50, oastPublicUrl: '' });

    // Assessment blind SSRF probe: baseline + callback URL injection; collaborator records a real callback.
    const probe = await agentTool(t, taskId, 'assessment', tok, 'drift_test', { action: 'oast_probe', url: `${lab.url}/api/ssrf`, parameter: 'url', location: 'query', vuln_class: 'ssrf', wait_ms: 1000 });
    assert.equal(probe.ok, true, probe.text);
    const obs = probe.data.observations[0];
    assert.equal(obs.status, 'candidate', JSON.stringify(obs));
    assert.equal(probe.data.interactions.length, 1);
    const assessmentTokenId = probe.data.oastTokenId;
    assert.ok(probe.data.callbackUrl.includes('/oast/callback/oast_'));
    const probeTrafficIds = [...new Set([...obs.evidenceTrafficIds])];
    assert.ok(probeTrafficIds.length >= 2);
    const attackTraffic = t.platform.traffic.get(probeTrafficIds.find((id: string) => decodeURIComponent(t.platform.traffic.get(id)!.url).includes('oast/callback'))!)!;
    const baselineTraffic = t.platform.traffic.get(probeTrafficIds.find((id: string) => !decodeURIComponent(t.platform.traffic.get(id)!.url).includes('oast/callback'))!)!;
    assert.ok(attackTraffic && baselineTraffic);
    assert.equal(t.platform.oast.listInteractions(taskId, assessmentTokenId).length, 1);

    // Assessment receipt artifact and finding save; forged receipt artifact is rejected by the gateway.
    const receiptRes = await agentTool(t, taskId, 'assessment', tok, 'drift_oast', { action: 'receipt', token: assessmentTokenId });
    assert.equal(receiptRes.ok, true, receiptRes.text);
    const assessmentArtifactId = receiptRes.data.artifactId;
    const verifiedArtifact = t.platform.oast.verifyReceiptArtifact(taskId, t.platform.tasks.getArtifactRow(assessmentArtifactId)!);
    assert.equal(verifiedArtifact.ok, true);
    assert.equal(receiptRes.data.receipt.interactionCount, 1);
    const save = await agentTool(t, taskId, 'assessment', tok, 'drift_save_finding', {
      title: 'Blind SSRF via OAST collaborator callback', category: 'ssrf', severity: 'high', confidence: 'high',
      description: 'The URL parameter causes the server to fetch an attacker-controlled URL; DRIFT OAST collaborator received a unique token callback after injection.',
      impact: 'Server-side request forgery lets an attacker make requests from the server network context, enabling internal service and metadata access.',
      remediation: 'Restrict outbound fetches with an allowlist and block private/link-local destinations.', endpoint: `${lab.url}/api/ssrf`, method: 'GET', parameter: 'url',
      reproduction_steps: ['Send a clean baseline request to the endpoint.', 'Inject a unique DRIFT OAST callback URL and observe the signed collaborator interaction receipt.'],
      evidence: [{ type: 'traffic', id: attackTraffic.id, title: 'OAST callback URL injection request' }, { type: 'traffic', id: baselineTraffic.id, title: 'Clean baseline control' }, { type: 'artifact', id: assessmentArtifactId, title: 'Signed OAST receipt artifact' }],
    });
    assert.equal(save.ok, true, save.text);
    findingId = save.data.findingId;

    const fakeText = JSON.stringify({ schema: 'drift.oast.receipt/v1', id: 'oastr_forged', taskId, token: 'oast_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa', interactions: [{ id: 'oasti_fake', method: 'GET', path: '/oast/callback/oast_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa' }], interactionCount: 1, digest: 'deadbeef', signature: 'forged' });
    const fakeArt = t.platform.tasks.addArtifact(taskId, { kind: 'oast_receipt', role: 'assessment', title: 'Forged OAST receipt', contentType: 'application/json', contentText: fakeText, sha256: sha256(fakeText), size: Buffer.byteLength(fakeText), sessionId: assessmentSessionId });
    const forgedSave = await agentTool(t, taskId, 'assessment', tok, 'drift_save_finding', {
      title: 'Forged OAST receipt candidate should fail', category: 'ssrf', severity: 'high', confidence: 'high', description: 'Attempt to save a candidate using a fabricated OAST receipt artifact.', impact: 'Should never be accepted.', endpoint: `${lab.url}/api/ssrf`, method: 'GET', parameter: 'url', reproduction_steps: ['forged'], evidence: [{ type: 'artifact', id: fakeArt.id }],
    });
    assert.equal(forgedSave.ok, false);
    assert.match(forgedSave.text, /OAST receipt failed verification/i);
    assert.equal(t.platform.oast.verifyReceiptArtifact(taskId, t.platform.tasks.getArtifactRow(fakeArt.id)!).ok, false);

    // Tampering with a real signed receipt artifact content invalidates digest/HMAC.
    const realRow = t.platform.tasks.getArtifactRow(assessmentArtifactId)!;
    const tamperedText = (realRow.content_text ?? '').replace('"interactionCount":1', '"interactionCount":2');
    assert.notEqual(tamperedText, realRow.content_text);
    const tamperedVerify = t.platform.oast.verifyReceiptText(taskId, tamperedText);
    assert.equal(tamperedVerify.ok, false);

    // Safe endpoint blind probe produces no candidate (honest inconclusive) and supports async poll + external headers/body sanitization.
    const safeProbe = await agentTool(t, taskId, 'assessment', tok, 'drift_test', { action: 'oast_probe', url: `${lab.url}/api/safe`, parameter: 'url', location: 'query', vuln_class: 'ssrf', wait_ms: 250 });
    assert.equal(safeProbe.ok, true, safeProbe.text);
    assert.equal(safeProbe.data.observations[0].status, 'inconclusive');
    assert.equal(safeProbe.data.interactions.length, 0);
    const asyncTokenId = safeProbe.data.oastTokenId;
    const asyncUrl = safeProbe.data.callbackUrl;
    const callbackRes = await fetch(`${asyncUrl}/delayed?notify=1`, { method: 'POST', headers: { 'content-type': 'text/plain', authorization: 'Bearer should-not-be-stored-secret', 'x-drift-oast-marker': 'marker-1' }, body: 'delayed-callback-body-marker' });
    assert.equal(callbackRes.status, 200);
    const poll = await agentTool(t, taskId, 'assessment', tok, 'drift_oast', { action: 'poll', token: asyncTokenId, wait_ms: 500 });
    assert.equal(poll.ok, true, poll.text);
    assert.equal(poll.data.interactions.length, 1, JSON.stringify(poll.data));
    assert.equal(poll.data.interactions[0].method, 'POST');
    assert.equal(poll.data.interactions[0].path.includes(asyncTokenId), path.posix.basename(poll.data.interactions[0].path).startsWith('oast_'));
    assert.equal(poll.data.interactions[0].bodyPreview, 'delayed-callback-body-marker');
    assert.equal(poll.data.interactions[0].headers['x-drift-oast-marker'], 'marker-1');
    assert.equal(JSON.stringify(poll.data.interactions[0].headers).includes('should-not-be-stored-secret'), false);

    // Blind XXE via body template callback; safe XML endpoint gives no callback.
    const xxeProbe = await agentTool(t, taskId, 'assessment', tok, 'drift_test', {
      action: 'oast_probe', url: `${lab.url}/api/xxe`, method: 'POST', vuln_class: 'xxe', wait_ms: 1000,
      baseline_body: '<foo>hello</foo>',
      attack_body_template: '<!DOCTYPE foo [<!ENTITY xxe SYSTEM "{{CALLBACK_URL}}">]><foo>&xxe;</foo>',
    });
    assert.equal(xxeProbe.ok, true, xxeProbe.text);
    assert.equal(xxeProbe.data.observations[0].status, 'candidate', JSON.stringify(xxeProbe.data.observations[0]));
    assert.equal(xxeProbe.data.observations[0].vulnClass, 'xxe');
    assert.ok(xxeProbe.data.interactions.length >= 1);
    const xxeTokenId = xxeProbe.data.oastTokenId;
    const xxeReceipt = await agentTool(t, taskId, 'assessment', tok, 'drift_oast', { action: 'receipt', token: xxeTokenId });
    assert.equal(xxeReceipt.ok, true, xxeReceipt.text);
    const xxeVerified = t.platform.oast.verifyReceiptArtifact(taskId, t.platform.tasks.getArtifactRow(xxeReceipt.data.artifactId)!);
    assert.equal(xxeVerified.ok, true);
    const xxeSafe = await agentTool(t, taskId, 'assessment', tok, 'drift_test', { action: 'oast_probe', url: `${lab.url}/api/safe-xxe`, method: 'POST', vuln_class: 'xxe', wait_ms: 250, baseline_body: '<foo>hello</foo>', attack_body_template: '<!DOCTYPE foo [<!ENTITY xxe SYSTEM "{{CALLBACK_URL}}">]><foo>&xxe;</foo>' });
    assert.equal(xxeSafe.ok, true, xxeSafe.text);
    assert.equal(xxeSafe.data.observations[0].status, 'inconclusive');

    // CLI parity: list/allocate/receipt via CLI REST endpoints.
    const cliList = JSON.parse((await runCli(t, dataDir, ['oast', 'list', taskId])).stdout);
    assert.ok(cliList.summary.interactions >= 2);
    const cliAlloc = JSON.parse((await runCli(t, dataDir, ['oast', 'allocate', taskId, '--vuln-class', 'xss', '--endpoint', '/feedback', '--parameter', 'message'])).stdout);
    assert.match(cliAlloc.token.callbackUrl, /\/oast\/callback\/oast_/);
    const cliReceipt = JSON.parse((await runCli(t, dataDir, ['oast', 'receipt', taskId, asyncTokenId])).stdout);
    assert.ok(t.platform.oast.verifyReceiptArtifact(taskId, t.platform.tasks.getArtifactRow(cliReceipt.artifactId)!).ok);

    // Verifier fresh OAST proof: allocate token/inject/poll/receipt in verifier session, then deterministic evidence checks pass.
    const vtok = randomToken(24);
    verifierSessionId = t.platform.tasks.createAgentSession(taskId, 'verifier', hashToken(vtok), 'verifier', { findingId, runId: 'run_verifier_oast' });
    const vAlloc = await agentTool(t, taskId, 'verifier', vtok, 'drift_oast', { action: 'allocate', vuln_class: 'ssrf', endpoint: '/api/ssrf', method: 'GET', parameter: 'url', location: 'query' });
    assert.equal(vAlloc.ok, true, vAlloc.text);
    const vProbe = await agentTool(t, taskId, 'verifier', vtok, 'drift_test', { action: 'oast_probe', url: `${lab.url}/api/ssrf`, parameter: 'url', location: 'query', vuln_class: 'ssrf', wait_ms: 1000 });
    assert.equal(vProbe.ok, true, vProbe.text);
    assert.equal(vProbe.data.observations[0].status, 'candidate', JSON.stringify(vProbe.data.observations[0]));
    const vTraffic = [...new Set(vProbe.data.observations[0].evidenceTrafficIds as string[])];
    assert.ok(vTraffic.length >= 2);
    const vReceipt = await agentTool(t, taskId, 'verifier', vtok, 'drift_oast', { action: 'receipt', token: vProbe.data.oastTokenId });
    assert.equal(vReceipt.ok, true, vReceipt.text);
    verifierReceiptArtifactId = vReceipt.data.artifactId;
    verifierAttackTrafficId = vTraffic.find((id) => decodeURIComponent(t.platform.traffic.get(id)!.url).includes('oast/callback'))!;
    verifierBaselineTrafficId = vTraffic.find((id) => !decodeURIComponent(t.platform.traffic.get(id)!.url).includes('oast/callback'))!;
    receiptTokenId = vProbe.data.oastTokenId;
    callbackUrlForRestart = vProbe.data.callbackUrl;
    const taskRow: Task = t.platform.tasks.get(taskId)!;
    const finding = t.platform.findings.update(findingId, {
      triageDecision: 'proceed', triagePlan: 'Fresh verifier must allocate a new OAST token, inject it with a clean baseline control, capture the collaborator callback, mint a signed receipt artifact and validate it.', verificationStatus: 'confirmed', confidence: 'high', lifecycle: 'verified',
      verification: { verdict: 'confirmed', confidence: 'high', reasoning: 'Independently reproduced the blind SSRF with a fresh OAST token and signed receipt artifact plus paired clean baseline.', sessionId: verifierSessionId, runId: 'run_verifier_oast', evidence: { traffic_ids: [verifierBaselineTrafficId, verifierAttackTrafficId], artifact_ids: [verifierReceiptArtifactId], sessionId: verifierSessionId, runId: 'run_verifier_oast', negative_control: 'Fresh baseline request to the same endpoint returned a clean error without any collaborator callback.', impact_assessment: 'Server-side fetch of the callback URL proves SSRF with concrete network-position impact.', security_relevant: true, reproduced: true } },
    })!;
    const checks = validateVerificationEvidenceDeterministically(taskRow, finding, t.platform.traffic, t.platform.tasks, t.platform.oast);
    assert.equal(checks.every((c) => c.passed), true, JSON.stringify(checks.filter((c) => !c.passed)));
    assert.equal(checks.find((c) => c.id === 'oast_receipt_authenticity')?.passed, true);
    assert.equal(checks.find((c) => c.id === 'vulnerability_specific_evidence')?.passed, true);

    const verifiedRow = t.platform.tasks.getArtifactRow(verifierReceiptArtifactId)!;
    const verifiedReceipt = t.platform.oast.verifyReceiptArtifact(taskId, verifiedRow);
    assert.equal(verifiedReceipt.ok, true);
    if (!verifiedReceipt.ok) throw new Error((verifiedReceipt as { error?: string }).error || 'receipt failed');
    const freshTraffic = [verifierBaselineTrafficId, verifierAttackTrafficId].map((id) => t.platform.traffic.get(id)!) as HttpTraffic[];
    assert.equal(analyzeVulnerabilityEvidence({ category: 'ssrf', traffic: freshTraffic, oastReceipts: [verifiedReceipt.verified], stage: 'verification' }).passed, true);
    // Unsigned artifact text / unsigned receipts are rejected.
    assert.equal(analyzeVulnerabilityEvidence({ category: 'ssrf', traffic: freshTraffic, artifactTexts: [String(verifiedRow.content_text)], stage: 'verification' }).passed, false);
    // Missing paired baseline control is rejected even with a valid receipt.
    assert.equal(analyzeVulnerabilityEvidence({ category: 'ssrf', traffic: [t.platform.traffic.get(verifierAttackTrafficId)!], oastReceipts: [verifiedReceipt.verified], stage: 'verification' }).passed, false);
    // XXE fallback accepts verified receipt with attack/control body traffic.
    const xxeRows = t.platform.traffic.list(taskId, { limit: 200 }).filter((x) => x.url.includes('/api/xxe'));
    const xxeAttackRow = xxeRows.find((x) => (x.requestBody ?? '').includes('SYSTEM'));
    const xxeBaseRow = xxeRows.find((x) => !(x.requestBody ?? '').includes('SYSTEM'));
    assert.ok(xxeAttackRow && xxeBaseRow);
    const xxeReceiptArtifact = t.platform.oast.verifyReceiptArtifact(taskId, t.platform.tasks.getArtifactRow(xxeReceipt.data.artifactId)!);
    assert.equal(xxeReceiptArtifact.ok, true);
    if (xxeReceiptArtifact.ok) assert.equal(analyzeVulnerabilityEvidence({ category: 'xxe', traffic: [xxeBaseRow!, xxeAttackRow!], oastReceipts: [xxeReceiptArtifact.verified], stage: 'verification' }).passed, true);
    assert.equal(analyzeVulnerabilityEvidence({ category: 'xxe', traffic: [xxeBaseRow!, xxeAttackRow!], artifactTexts: [JSON.stringify({ interactions: [{ path: '/oast/callback/x' }] })], stage: 'verification' }).passed, false);

    // Tampered/fake verifier receipt artifact fails provenance/auth checks.
    const fakeVerifierText = (verifiedRow.content_text ?? '').replace(/"interactionCount":1/, '"interactionCount":9');
    const fakeVerifierArt = t.platform.tasks.addArtifact(taskId, { kind: 'oast_receipt', role: 'verifier', title: 'Tampered verifier receipt', contentType: 'application/json', contentText: fakeVerifierText, sha256: sha256(fakeVerifierText), size: Buffer.byteLength(fakeVerifierText), sessionId: verifierSessionId, runId: 'run_verifier_oast' });
    const tamperedFinding = { ...finding, verification: { ...(finding.verification as Record<string, unknown>), evidence: { ...((finding.verification as Record<string, unknown>).evidence as Record<string, unknown>), artifact_ids: [fakeVerifierArt.id] } } } as typeof finding;
    const badChecks = validateVerificationEvidenceDeterministically(taskRow, tamperedFinding, t.platform.traffic, t.platform.tasks, t.platform.oast);
    assert.equal(badChecks.find((c) => c.id === 'oast_receipt_authenticity')?.passed, false);
    assert.equal(badChecks.find((c) => c.id === 'vulnerability_specific_evidence')?.passed, false);
    // Also fake artifact + no traffic fails.
    const noTrafficFinding = { ...tamperedFinding, verification: { ...(tamperedFinding.verification as Record<string, unknown>), evidence: { artifact_ids: [fakeVerifierArt.id], sessionId: verifierSessionId, runId: 'run_verifier_oast' } } } as typeof finding;
    const noTrafficChecks = validateVerificationEvidenceDeterministically(taskRow, noTrafficFinding, t.platform.traffic, t.platform.tasks, t.platform.oast);
    assert.equal(noTrafficChecks.find((c) => c.id === 'vulnerability_specific_evidence')?.passed, false);

    // Unknown/expired/revoked token callbacks are rejected.
    assert.equal((await fetch(`${t.baseUrl}/oast/callback/oast_${'0'.repeat(32)}`)).status, 404);
    const xxeTokenPublic = t.platform.oast.getToken(taskId, xxeTokenId)!;
    await t.api('DELETE', `/api/tasks/${taskId}/oast/tokens/${xxeTokenPublic.id}`);
    assert.equal((await fetch(xxeTokenPublic.callbackUrl)).status, 404);

    // Task detail exposes OAST summary; no raw authorization header from callback stored on disk.
    const detail: any = await t.api('GET', `/api/tasks/${taskId}`);
    assert.equal(detail.oast.enabled, true);
    assert.ok(detail.oast.interactions >= 3);
    assert.ok(detail.oast.receipts >= 3);
  } finally {
    await t.close({ keepFiles: true });
  }

  // Restart: tokens/interactions/signed receipts persist and verify; callbacks still work after restart.
  for (const f of fs.readdirSync(dataDir)) {
    if (!f.startsWith('drift.db')) continue;
    const bytes = fs.readFileSync(path.join(dataDir, f)).toString('latin1');
    assert.equal(bytes.includes('should-not-be-stored-secret'), false, `callback Authorization header leaked into ${f}`);
  }
  t = await startTestServer({ dataDir });
  try {
    const detail: any = await t.api('GET', `/api/tasks/${taskId}`);
    assert.ok(detail.oast.tokens >= 4);
    assert.ok(detail.oast.interactions >= 4);
    assert.ok(detail.oast.receipts >= 3);
    const passes = t.platform.oast.verifyReceiptArtifact(taskId, t.platform.tasks.getArtifactRow(verifierReceiptArtifactId)!);
    assert.equal(passes.ok, true, passes.ok ? '' : (passes as any).error);
    const restartedToken = t.platform.oast.getToken(taskId, receiptTokenId)!;
    assert.ok(restartedToken.token.length > 10);
    const postRestart = await fetch(`${t.baseUrl}/oast/callback/${restartedToken.token}`);
    assert.equal(postRestart.status, 200);
    const interactions = t.platform.oast.listInteractions(taskId, receiptTokenId);
    assert.ok(interactions.length >= 2);
    // Operator REST path can list/poll/mint receipt after restart.
    const apiSummary = await t.api('GET', `/api/tasks/${taskId}/oast`);
    assert.ok(apiSummary.tokens.length >= 4);
    const polled = await t.api('POST', `/api/tasks/${taskId}/oast/tokens/${receiptTokenId}/poll`, { wait_ms: 0 });
    assert.ok(polled.interactions.length >= 2);
    const apiReceipt = await t.api('POST', `/api/tasks/${taskId}/oast/tokens/${receiptTokenId}/receipt`, {});
    assert.equal(t.platform.oast.verifyReceiptArtifact(taskId, t.platform.tasks.getArtifactRow(apiReceipt.artifactId)!).ok, true);
    void projectId; void verifierAttackTrafficId; void verifierBaselineTrafficId; void verifierSessionId; void callbackUrlForRestart;
  } finally {
    await t.close();
  }
  } finally {
    await t.close().catch(() => undefined);
    await lab.close();
  }
});

test('0.5.0 OAST limits: per-task token budget, per-token interaction cap, disabled setting and secret-free errors', async () => {
  const t = await startTestServer();
  try {
    const project = await t.api('POST', '/api/projects', { name: 'OAST limits' });
    const task = await t.api('POST', '/api/tasks', { projectId: project.id, title: 'OAST limit task', targets: ['https://remote.example.test'], scope: [{ type: 'url', value: 'https://remote.example.test' }], authorized: true, authorizationNote: 'Local test only', maxTurns: 5 });
    t.platform.tasks.update(task.id, { status: 'running', phase: 'testing', startedAt: nowIso() });
    const tok = randomToken(24);
    t.platform.tasks.setAgentAuth(task.id, hashToken(tok), 'assessment');
    await t.api('PUT', '/api/settings', { oastMaxTokensPerTask: 1, oastMaxInteractionsPerToken: 1, oastTokenTtlSeconds: 60 });
    const first = await agentTool(t, task.id, 'assessment', tok, 'drift_oast', { action: 'allocate', vuln_class: 'ssrf', endpoint: '/fetch', method: 'GET', parameter: 'url' });
    assert.equal(first.ok, true, first.text);
    // Non-local target warning is honest without a public URL.
    assert.match(first.text, /oastPublicUrl|DRIFT_OAST_PUBLIC_URL/);
    const second = await agentTool(t, task.id, 'assessment', tok, 'drift_oast', { action: 'allocate', vuln_class: 'xss' });
    assert.equal(second.ok, false);
    assert.match(second.text, /token budget exhausted/i);
    const callbackUrl = first.data.token.callbackUrl as string;
    assert.equal((await fetch(callbackUrl)).status, 200);
    const limited = await fetch(callbackUrl);
    assert.equal(limited.status, 429);
    const interactions = await agentTool(t, task.id, 'assessment', tok, 'drift_oast', { action: 'interactions', token: first.data.token.id });
    assert.equal(interactions.data.interactions.length, 1);
    await t.api('PUT', '/api/settings', { oastEnabled: false });
    const disabled = await agentTool(t, task.id, 'assessment', tok, 'drift_oast', { action: 'allocate' });
    assert.equal(disabled.ok, false);
    assert.match(disabled.text, /disabled/i);
    await t.api('PUT', '/api/settings', { oastEnabled: true, oastMaxTokensPerTask: 100, oastMaxInteractionsPerToken: 50, oastTokenTtlSeconds: 86400 });
  } finally { await t.close(); }
});
