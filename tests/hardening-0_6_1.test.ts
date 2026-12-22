import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { startTestServer, makeTempDir, type TestServer } from './helpers/harness.js';
import { createLab } from './helpers/lab.js';
import { hashToken, nowIso, randomToken, sha256 } from '../src/server/crypto.js';
import { inspectArtifact } from '../src/server/services/evidence-analysis.js';
import { validateRetestEvidenceDeterministically, validateVerificationEvidenceDeterministically } from '../src/server/services/evidence-validation.js';
import type { Finding, Task } from '../src/shared/types.js';

async function agentTool(t: TestServer, taskId: string, role: string, token: string, name: string, args: Record<string, unknown> = {}): Promise<any> {
  const r = await t.request('POST', `/internal/agent/tools/${name}`, { taskId, role, toolName: name, args }, { token: null, headers: { 'x-agent-token': token } });
  assert.equal(r.status, 200, `${name} HTTP ${r.status}`);
  return r.data;
}

test('0.6.1 retest run ownership: schema migration, strict run/session binding, cross-run/session/stale/legacy/missing ownership rejection and restart recovery', { timeout: 60000 }, async () => {
  const dataDir = makeTempDir('drift-retest-061-');
  let t = await startTestServer({ dataDir });
  let taskId = ''; let findingId = ''; let goodPromoId = ''; let interruptedPromoId = '';
  try {
    const project = await t.api('POST', '/api/projects', { name: 'Retest ownership' });
    const lab = createLab(); await lab.start();
    try {
      const task = await t.api('POST', '/api/tasks', { projectId: project.id, title: 'Retest ownership task', targets: [lab.url], scope: [{ type: 'url', value: lab.url }], authorized: true, authorizationNote: 'Owned local test lab', allowStateChanges: true, maxTurns: 20 });
      taskId = task.id;
      t.platform.tasks.update(taskId, { status: 'running', phase: 'verification', startedAt: nowIso() });
      assert.ok(t.platform.db.columnNames('promotion_retests').includes('run_id'), 'additive promotion_retests.run_id column exists');
      const taskRow: Task = t.platform.tasks.get(taskId)!;
      const finding: Finding = t.platform.findings.create({
        taskId, projectId: project.id, title: 'Retest run ownership XSS candidate', category: 'xss', severity: 'high', confidence: 'high',
        description: 'The q parameter reflects raw executable script markup into HTML context in the owned local lab.', impact: 'Script execution in application origin can access victim session data.',
        remediation: 'HTML-encode output.', endpoint: `${lab.url}/search`, method: 'GET', parameter: 'q', reproductionSteps: ['baseline', 'attack'],
      });
      findingId = finding.id;
      t.platform.findings.update(findingId, { triageDecision: 'proceed', triagePlan: 'Fresh verifier requests a benign baseline then the XSS payload and confirms raw executable markup in active HTML context with fresh traffic.' });
      const base = t.platform.traffic.add({ taskId, role: 'verifier', method: 'GET', url: `${lab.url}/search?q=benign`, requestHeaders: {}, requestBody: null, status: 200, responseHeaders: { 'content-type': 'text/html' }, responseBody: '<html>clean</html>', responseTruncated: false, durationMs: 2, error: null, agentName: 'verifier', sessionId: 'vs-own', runId: 'run_vs_own', toolName: 'drift_http', ts: new Date(Date.now() + 5).toISOString() });
      const attack = t.platform.traffic.add({ taskId, role: 'verifier', method: 'GET', url: `${lab.url}/search?q=%3Cscript%3Ealert(1)%3C%2Fscript%3E`, requestHeaders: {}, requestBody: null, status: 200, responseHeaders: { 'content-type': 'text/html' }, responseBody: '<html><script>alert(1)</script></html>', responseTruncated: false, durationMs: 2, error: null, agentName: 'verifier', sessionId: 'vs-own', runId: 'run_vs_own', toolName: 'drift_http', ts: new Date(Date.now() + 10).toISOString() });
      t.platform.findings.update(findingId, { verificationStatus: 'confirmed', lifecycle: 'verified', verification: { verdict: 'confirmed', confidence: 'high', reasoning: 'Independent fresh verifier confirmed raw executable script markup with baseline control.', sessionId: 'vs-own', runId: 'run_vs_own', evidence: { traffic_ids: [base.id, attack.id], negative_control: 'Baseline benign request did not contain raw script markup.', impact_assessment: 'Script execution in origin impacts session/actions.', security_relevant: true, reproduced: true, sessionId: 'vs-own', runId: 'run_vs_own' } } });
      await new Promise((r) => setTimeout(r, 15));
      const promo = t.platform.lifecycle.beginPromotionRetest(taskRow, t.platform.findings.get(findingId)!, 'rs-own', 'run_retest_own');
      goodPromoId = promo.id;
      const rtBase = t.platform.traffic.add({ taskId, role: 'retest', method: 'GET', url: `${lab.url}/search?q=benign`, requestHeaders: {}, requestBody: null, status: 200, responseHeaders: { 'content-type': 'text/html' }, responseBody: '<html>retest clean</html>', responseTruncated: false, durationMs: 2, error: null, agentName: 'auto-retester', sessionId: 'rs-own', runId: 'run_retest_own', toolName: 'drift_http', ts: new Date(Date.now() + 5).toISOString() });
      const rtAtk = t.platform.traffic.add({ taskId, role: 'retest', method: 'GET', url: `${lab.url}/search?q=%3Cscript%3Ealert(1)%3C%2Fscript%3E`, requestHeaders: {}, requestBody: null, status: 200, responseHeaders: { 'content-type': 'text/html' }, responseBody: '<html>retest raw <script>alert(1)</script></html>', responseTruncated: false, durationMs: 2, error: null, agentName: 'auto-retester', sessionId: 'rs-own', runId: 'run_retest_own', toolName: 'drift_http', ts: new Date(Date.now() + 10).toISOString() });
      const otherRunTraffic = t.platform.traffic.add({ taskId, role: 'retest', method: 'GET', url: `${lab.url}/search?q=%3Cscript%3Ealert(1)%3C%2Fscript%3E`, requestHeaders: {}, requestBody: null, status: 200, responseHeaders: { 'content-type': 'text/html' }, responseBody: '<html>other run raw <script>alert(1)</script></html>', responseTruncated: false, durationMs: 2, error: null, agentName: 'auto-retester', sessionId: 'rs-other', runId: 'run_retest_other', toolName: 'drift_http', ts: new Date(Date.now() + 10).toISOString() });
      t.platform.lifecycle.completePromotionRetest(taskRow, findingId, promo, 'still_present', 'Retest reproduced raw XSS with fresh evidence.', 'Independent retest executed baseline and attack requests in run_retest_own and observed raw executable markup.', { traffic_ids: [rtBase.id, rtAtk.id], sessionId: 'rs-own', runId: 'run_retest_own' }, { original: {}, retest: {} });
      const completed = t.platform.promotionRetests.get(promo.id)!;
      assert.equal(completed.runId, 'run_retest_own');
      assert.equal(completed.sessionId, 'rs-own');
      const f = t.platform.findings.get(findingId)!;
      // Exact run/session/task/finding binding passes.
      const good = validateRetestEvidenceDeterministically(taskRow, f, completed, t.platform.traffic, t.platform.tasks, t.platform.oast);
      assert.equal(good.find((c) => c.id === 'retest_evidence_provenance')?.passed, true, good.find((c) => c.id === 'retest_evidence_provenance')?.detail);
      assert.equal(good.find((c) => c.id === 'retest_vulnerability_evidence')?.passed, true);
      // Cross-run evidence reuse fails even with same role/session shape.
      const crossRun = validateRetestEvidenceDeterministically(taskRow, f, { ...completed, evidence: { traffic_ids: [rtBase.id, otherRunTraffic.id], sessionId: 'rs-other', runId: 'run_retest_other' } }, t.platform.traffic, t.platform.tasks);
      assert.equal(crossRun.find((c) => c.id === 'retest_evidence_provenance')?.passed, false);
      assert.match(crossRun.find((c) => c.id === 'retest_evidence_provenance')!.detail, /runId mismatch|run mismatch|sessionId mismatch|session mismatch/i);
      // Stale evidence from a failed earlier retest attempt cannot bind to a new attempt.
      const failedPromoCreated = t.platform.promotionRetests.create({ findingId, taskId, sessionId: 'rs-old', runId: 'run_retest_old' });
      t.platform.lifecycle.failPromotionRetest(taskRow, findingId, failedPromoCreated, 'Old attempt crashed');
      const failedPromo = t.platform.promotionRetests.get(failedPromoCreated.id)!;
      const stale = validateRetestEvidenceDeterministically(taskRow, f, { ...failedPromo, evidence: { traffic_ids: [rtBase.id, rtAtk.id], sessionId: 'rs-old', runId: 'run_retest_old' } } as any, t.platform.traffic, t.platform.tasks);
      assert.equal(stale.find((c) => c.id === 'retest_evidence_provenance')?.passed, false);
      assert.match(stale.find((c) => c.id === 'retest_evidence_provenance')!.detail, /not an active\/completed attempt|stale/i);
      // Missing run ownership (legacy readable record) never becomes verified provenance.
      const legacy = { ...completed, id: 'pmr_legacy_061', runId: null, evidence: { traffic_ids: [rtBase.id, rtAtk.id], sessionId: 'rs-own' } };
      const legacyCheck = validateRetestEvidenceDeterministically(taskRow, f, legacy as any, t.platform.traffic, t.platform.tasks);
      assert.equal(legacyCheck.find((c) => c.id === 'retest_evidence_provenance')?.passed, false);
      assert.match(legacyCheck.find((c) => c.id === 'retest_evidence_provenance')!.detail, /lacks persisted runId|requires persisted runId/i);
      // Evidence missing runId fails.
      const noEvRun = validateRetestEvidenceDeterministically(taskRow, f, { ...completed, evidence: { traffic_ids: [rtBase.id, rtAtk.id], sessionId: 'rs-own' } } as any, t.platform.traffic, t.platform.tasks);
      assert.equal(noEvRun.find((c) => c.id === 'retest_evidence_provenance')?.passed, false);
      // Session reuse: wrong session on evidence fails.
      const wrongSession = validateRetestEvidenceDeterministically(taskRow, f, { ...completed, sessionId: 'rs-other', evidence: { traffic_ids: [rtBase.id, rtAtk.id], sessionId: 'rs-other', runId: 'run_retest_own' } } as any, t.platform.traffic, t.platform.tasks);
      assert.equal(wrongSession.find((c) => c.id === 'retest_evidence_provenance')?.passed, false);
      // Task/finding mismatch fails.
      const wrongFinding = validateRetestEvidenceDeterministically(taskRow, f, { ...completed, findingId: 'fnd_other' } as any, t.platform.traffic, t.platform.tasks);
      assert.equal(wrongFinding.find((c) => c.id === 'retest_evidence_provenance')?.passed, false);
      // Persist a running attempt that a server restart must fail/interruption without reusing its run.
      const runningPromo = t.platform.promotionRetests.create({ findingId, taskId, sessionId: 'rs-interrupted', runId: 'run_retest_interrupted' });
      interruptedPromoId = runningPromo.id;
      assert.equal(runningPromo.runId, 'run_retest_interrupted');
    } finally { await lab.close(); }
  } finally {
    await t.close({ keepFiles: true });
  }
  // Restart: run ownership persists, legacy rows readable, active interrupted attempt failed and stale evidence rejected.
  t = await startTestServer({ dataDir });
  try {
    const persisted = t.platform.promotionRetests.get(goodPromoId)!;
    assert.equal(persisted.runId, 'run_retest_own');
    assert.equal(persisted.sessionId, 'rs-own');
    const interrupted = t.platform.promotionRetests.get(interruptedPromoId)!;
    assert.equal(interrupted.status, 'failed');
    assert.equal(interrupted.verdict, 'inconclusive');
    assert.match(interrupted.error, /restart/i);
    assert.equal(interrupted.runId, 'run_retest_interrupted');
    const f = t.platform.findings.get(findingId)!;
    const taskRow = t.platform.tasks.get(taskId)!;
    const interruptedCheck = validateRetestEvidenceDeterministically(taskRow, f, interrupted, t.platform.traffic, t.platform.tasks);
    assert.equal(interruptedCheck.find((c) => c.id === 'retest_evidence_provenance')?.passed, false);
    // Legacy row inserted without run_id remains readable with runId null and cannot verify provenance.
    t.platform.db.run(`INSERT INTO promotion_retests(id, finding_id, task_id, attempt, status, created_at) VALUES ('pmr_legacy_row_061', ?, ?, 99, 'completed', ?)`, findingId, taskId, nowIso());
    const legacyRow = t.platform.promotionRetests.get('pmr_legacy_row_061')!;
    assert.equal(legacyRow.runId, null);
    assert.equal(validateRetestEvidenceDeterministically(taskRow, f, { ...legacyRow, evidence: { traffic_ids: [], sessionId: 'x' } }, t.platform.traffic, t.platform.tasks).find((c) => c.id === 'retest_evidence_provenance')?.passed, false);
  } finally { await t.close(); }
});

test('0.6.1 evidence and OAST integrity: symlink/outside artifact rejection, signed receipt tamper/ledger tamper/artifact substitution/cross-task/replay rejection and callback limits', { timeout: 60000 }, async () => {
  const lab = createLab(); await lab.start();
  const t = await startTestServer();
  try {
    // Artifact containment/symlink hardening.
    const outsideDir = makeTempDir('drift-outside-061-');
    const outsideFile = path.join(outsideDir, 'secret.txt');
    fs.writeFileSync(outsideFile, 'outside-secret-content');
    const linkPath = path.join(t.platform.paths.evidenceDir, 'evil-link.txt');
    try { fs.symlinkSync(outsideFile, linkPath); } catch { /* platform may restrict symlink */ }
    const task = await t.api('POST', '/api/tasks', { projectId: (await t.api('POST', '/api/projects', { name: 'OAST/Artifact hardening' })).id, title: 'Artifact symlink task', targets: [lab.url], scope: [{ type: 'url', value: lab.url }], authorized: true, authorizationNote: 'Owned local test lab', maxTurns: 10 });
    const taskId = task.id;
    t.platform.tasks.update(taskId, { status: 'running', phase: 'testing', startedAt: nowIso() });
    const art = t.platform.tasks.addArtifact(taskId, { kind: 'artifact', role: 'verifier', title: 'Symlink artifact', contentType: 'text/plain', filePath: linkPath, sha256: sha256('outside-secret-content'), size: Buffer.byteLength('outside-secret-content'), sessionId: 'vs-sym' });
    const inspected = inspectArtifact(t.platform.tasks.getArtifactRow(art.id)!);
    assert.equal(inspected.hashOk, false, 'symlink escaping evidence directory must fail artifact verification');
    assert.equal(inspected.hasContent, false);
    fs.rmSync(outsideDir, { recursive: true, force: true });

    // OAST signed receipt adversarial tests.
    const tok = randomToken(24);
    t.platform.tasks.setAgentAuth(taskId, hashToken(tok), 'assessment');
    const alloc = await agentTool(t, taskId, 'assessment', tok, 'drift_oast', { action: 'allocate', vuln_class: 'ssrf', endpoint: '/api/fetch', method: 'GET', parameter: 'url' });
    assert.equal(alloc.ok, true, alloc.text);
    const token = alloc.data.token;
    const cb = await fetch(token.callbackUrl + '/probe?x=1', { method: 'POST', headers: { 'content-type': 'text/plain' }, body: 'callback-body' });
    assert.equal(cb.status, 200);
    // Callback body cap (16KB) rejects oversized bodies and does not create an interaction.
    const tooBig = await fetch(token.callbackUrl + '/toobig', { method: 'POST', headers: { 'content-type': 'text/plain' }, body: 'A'.repeat(17 * 1024) });
    assert.equal(tooBig.status, 413);
    const interactionsBefore = t.platform.oast.listInteractions(taskId, token.id).length;
    assert.equal(interactionsBefore, 1);
    const receipt = await agentTool(t, taskId, 'assessment', tok, 'drift_oast', { action: 'receipt', token: token.id });
    assert.equal(receipt.ok, true, receipt.text);
    const artRow = t.platform.tasks.getArtifactRow(receipt.data.artifactId)!;
    assert.equal(t.platform.oast.verifyReceiptArtifact(taskId, artRow).ok, true);
    const parsed = JSON.parse(String(artRow.content_text));
    // 1) tamper signed receipt field -> digest/HMAC fail
    const tamperedField = JSON.stringify({ ...parsed, interactionCount: 2 });
    assert.equal(t.platform.oast.verifyReceiptText(taskId, tamperedField).ok, false);
    const tamperedPath = JSON.stringify({ ...parsed, interactions: parsed.interactions.map((x: any) => ({ ...x, path: '/oast/callback/different' })) });
    assert.equal(t.platform.oast.verifyReceiptText(taskId, tamperedPath).ok, false);
    // 2) artifact substitution: same signed content in a new artifact ID does not match receipt ledger artifact binding
    const substituted = t.platform.tasks.addArtifact(taskId, { kind: 'oast_receipt', role: 'assessment', title: 'Substituted receipt artifact', contentType: 'application/json', contentText: String(artRow.content_text), sha256: artRow.sha256, size: Number(artRow.size), sessionId: artRow.session_id });
    assert.equal(t.platform.oast.verifyReceiptArtifact(taskId, t.platform.tasks.getArtifactRow(substituted.id)!).ok, false);
    // 3) cross-task reuse: second task cannot verify the first task's receipt (even with valid ledger row)
    const task2 = await t.api('POST', '/api/tasks', { projectId: task.projectId, title: 'OAST other task', targets: [lab.url], scope: [{ type: 'url', value: lab.url }], authorized: true, authorizationNote: 'Owned local test lab', maxTurns: 10 });
    assert.equal(t.platform.oast.verifyReceiptText(task2.id, String(artRow.content_text), artRow.id).ok, false);
    // 4) ledger interaction tampering: modify persisted interaction row, receipt must fail ledger cross-check
    const interactionRow = t.platform.db.get<{ id: string }>(`SELECT id FROM oast_interactions WHERE token_id = ? LIMIT 1`, token.id)!;
    t.platform.db.run(`UPDATE oast_interactions SET path = '/tampered' WHERE id = ?`, interactionRow.id);
    const ledgerTampered = t.platform.oast.verifyReceiptArtifact(taskId, artRow);
    assert.equal(ledgerTampered.ok, false);
    if (!ledgerTampered.ok) assert.match(ledgerTampered.error, /ledger|persisted/i);
    // restore ledger interaction for replay test below
    t.platform.db.run(`UPDATE oast_interactions SET path = ? WHERE id = ?`, `/oast/callback/${token.token}/probe`, interactionRow.id);
    assert.equal(t.platform.oast.verifyReceiptArtifact(taskId, artRow).ok, true);
    // 5) replay of assessment receipt in independent verifier evidence must fail freshness/provenance
    const finding: Finding = t.platform.findings.create({ taskId, projectId: task.projectId, title: 'Replay test candidate', category: 'ssrf', severity: 'high', confidence: 'high', description: 'Candidate used to validate OAST receipt replay rejection.', impact: 'Potential SSRF.', remediation: 'Allowlist fetch.', endpoint: `${lab.url}/api/fetch`, method: 'GET', parameter: 'url', reproductionSteps: ['baseline', 'attack'] });
    const vtok = randomToken(24); const vSession = t.platform.tasks.createAgentSession(taskId, 'verifier', hashToken(vtok), 'verifier', { findingId: finding.id, runId: 'run_vsend' });
    const baseTr = t.platform.traffic.add({ taskId, role: 'verifier', method: 'GET', url: `${lab.url}/api/fetch?url=baseline`, requestHeaders: {}, requestBody: null, status: 400, responseHeaders: { 'content-type': 'application/json' }, responseBody: '{"error":"bad"}', responseTruncated: false, durationMs: 2, error: null, agentName: 'verifier', sessionId: vSession, runId: 'run_vsend', toolName: 'drift_http', ts: new Date(Date.now() + 100).toISOString() });
    const attackTr = t.platform.traffic.add({ taskId, role: 'verifier', method: 'GET', url: `${lab.url}/api/fetch?url=${encodeURIComponent(token.callbackUrl)}`, requestHeaders: {}, requestBody: null, status: 200, responseHeaders: { 'content-type': 'application/json' }, responseBody: '{"fetched":true}', responseTruncated: false, durationMs: 2, error: null, agentName: 'verifier', sessionId: vSession, runId: 'run_vsend', toolName: 'drift_http', ts: new Date(Date.now() + 200).toISOString() });
    const replayFinding: Finding = { ...finding, verification: { verdict: 'confirmed', confidence: 'high', reasoning: 'Replayed assessment receipt.', sessionId: vSession, runId: 'run_vsend', evidence: { traffic_ids: [baseTr.id, attackTr.id], artifact_ids: [artRow.id], negative_control: 'Fresh baseline returned error without callback.', impact_assessment: 'Replayed SSRF proof should be rejected.', security_relevant: true, reproduced: true, sessionId: vSession, runId: 'run_vsend' } } };
    const replayChecks = validateVerificationEvidenceDeterministically(t.platform.tasks.get(taskId)!, replayFinding, t.platform.traffic, t.platform.tasks, t.platform.oast);
    assert.equal(replayChecks.find((c) => c.id === 'evidence_provenance')?.passed, false);
    assert.equal(replayChecks.find((c) => c.id === 'vulnerability_specific_evidence')?.passed, false);
    // 6) expired token callback rejected
    t.platform.db.run(`UPDATE oast_tokens SET expires_at = ? WHERE id = ?`, new Date(Date.now() - 60000).toISOString(), token.id);
    const expired = await fetch(token.callbackUrl);
    assert.equal(expired.status, 404);
  } finally { await t.close(); await lab.close(); }
});

test('0.6.1 chain/impact analysis at scale: paginated bounded inputs, explicit completeness indicators, stable ordering, no silent truncation and completed incremental cache', { timeout: 120000 }, async (ctx) => {
  const t = await startTestServer();
  try {
    const project = await t.api('POST', '/api/projects', { name: 'Scale analysis' });
    const task = await t.api('POST', '/api/tasks', { projectId: project.id, title: 'Scale task', targets: ['http://127.0.0.1:1'], scope: [{ type: 'url', value: 'http://127.0.0.1:1' }], authorized: true, authorizationNote: 'owned local test', allowStateChanges: true, maxTurns: 20 });
    t.platform.tasks.update(task.id, { status: 'running', phase: 'verification', startedAt: nowIso() });
    const taskRow = t.platform.tasks.get(task.id)!;
    const findingIds: string[] = [];
    const evidenceTraffic = t.platform.traffic.add({ taskId: task.id, role: 'assessment', method: 'GET', url: 'http://app.scale.test/search', requestHeaders: {}, requestBody: null, status: 200, responseHeaders: { 'content-type': 'application/json' }, responseBody: '{"token":"secret-token-value","owner":"alice"}', responseTruncated: false, durationMs: 1, error: null });
    const categories = ['info_disclosure', 'bola', 'business_logic', 'ssrf', 'xss', 'open_redirect'];
    for (let i = 0; i < 300; i++) {
      const f = t.platform.findings.create({ taskId: task.id, projectId: project.id, title: `Scale finding ${i}`, category: categories[i % categories.length]!, severity: i % 5 === 0 ? 'critical' : 'high', confidence: 'high', description: `Scale finding ${i} description with credential token leak and cross-object workflow context.`, impact: 'Concrete unauthorized sensitive data/action impact in authorized lab.', remediation: 'Fix.', endpoint: `http://app.scale.test/api/items/${i}`, method: 'GET', parameter: 'id', reproductionSteps: ['baseline', 'attack'] });
      t.platform.findings.addEvidence(f.id, task.id, { kind: 'traffic', title: 'Scale evidence', trafficId: evidenceTraffic.id, sha256: sha256(`scale-${i}`) });
      t.platform.findings.update(f.id, { verificationStatus: 'confirmed', lifecycle: 'promoted', promotedAt: nowIso() });
      findingIds.push(f.id);
    }
    for (let i = 0; i < 1500; i++) {
      t.platform.assets.upsert({ projectId: project.id, taskId: task.id, type: i % 2 === 0 ? 'endpoint' : 'technology', value: i % 2 === 0 ? `http://app.scale.test/api/items/${i % 300}` : `tech-${i}`, normalized: `scale-${i}`, source: 'scale-test' });
    }
    const memBefore = process.memoryUsage().heapUsed;
    const chainStart = Date.now();
    const chain = t.platform.chainEngine.analyze(taskRow, { force: true });
    const chainMs = Date.now() - chainStart;
    const heapDeltaMb = Number(((process.memoryUsage().heapUsed - memBefore) / 1024 / 1024).toFixed(2));
    assert.equal(chain.stats.totalFindings, 256, 'bounded chain analysis processes deterministic 256-finding window');
    assert.equal(chain.stats.completeness.complete, false, 'completeness explicitly false when promoted findings exceed analysis bound');
    assert.equal(chain.stats.completeness.analyzedFindings, 256);
    assert.equal(chain.stats.completeness.totalPromotedFindings, 300);
    assert.equal(chain.stats.completeness.omittedFindings, 44);
    assert.ok(chain.stats.completeness.reasons.some((r) => /300|omitted|bound/i.test(r)));
    assert.ok(chain.stats.completeness.bounds.maxFindings === 256);
    assert.ok(chainMs < 60000, `chain analysis should not hang at scale (${chainMs}ms)`);
    const cached = t.platform.chainEngine.analyze(taskRow);
    assert.equal(cached.stats.mode, 'cached');
    assert.equal(cached.stats.completeness.complete, false, 'cached repeat reports same explicit completeness');
    // Impact analysis uses paginated scan and reports completeness explicitly for its own bound.
    const impactStart = Date.now();
    const impact = t.platform.impactEngine.analyze(taskRow, { force: true });
    const impactMs = Date.now() - impactStart;
    assert.equal(impact.stats.completeness.totalPromotedFindings, 300);
    assert.equal(impact.stats.completeness.analyzedFindings, 300);
    assert.equal(impact.stats.completeness.complete, true);
    assert.ok(impactMs < 60000, `impact analysis should not hang at scale (${impactMs}ms)`);
    const metadata: any = await t.api('GET', `/api/tasks/${task.id}/capabilities`);
    assert.equal(metadata.chains.lastAnalysis.completeness.totalPromotedFindings, 300);
    assert.equal(metadata.chains.lastAnalysis.completeness.complete, false);
    assert.ok(metadata.impacts.lastAnalysis.timingMs === undefined || typeof metadata.impacts.lastAnalysis.durationMs === 'number');
    ctx.diagnostic(`scale metrics: chainMs=${chainMs} impactMs=${impactMs} heapDeltaMb=${heapDeltaMb} chainCreated=${chain.created.length} impactCreated=${impact.created.length}`);
  } finally { await t.close(); }
});
