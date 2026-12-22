import test from 'node:test';
import assert from 'node:assert/strict';
import { execFile } from 'node:child_process';
import { startTestServer, type TestServer } from './helpers/harness.js';
import { normalizeDynamicForCompare, normalizeDynamicNoise, tokenizeForMining } from '../src/server/services/noise-normalization.js';
import { CURATED_FP_PATTERNS } from '../src/server/services/false-positive.js';
import { FP_MINING_MIN_MEMBERS, FP_MINING_MIN_TASKS, normalizeRejectionReasonForMining } from '../src/server/services/fp-pattern-mining.js';

function runCli(t: TestServer, dataDir: string, args: string[]): Promise<{ stdout: string; stderr: string }> {
  return new Promise((resolve, reject) => {
    execFile(process.execPath, ['bin/drift.js', '--url', t.baseUrl, '--data-dir', dataDir, '--json', ...args], { cwd: process.cwd(), timeout: 30000 }, (err, stdout, stderr) => err ? reject(new Error(`${(err as Error).message}\n${stderr}`)) : resolve({ stdout, stderr }));
  });
}

async function cliJson<T = any>(t: TestServer, dataDir: string, args: string[]): Promise<T> {
  const res = await runCli(t, dataDir, args);
  return JSON.parse(res.stdout) as T;
}

test('0.8.0 false-positive pattern mining: shared noise normalization, cross-task Jaccard clustering, curated exclusion, human confirmation/dismissal, lessons tags, audit provenance, API/CLI parity and no duplicate candidates', { timeout: 120000 }, async () => {
  // Shared normalization utility strips finding-specific noise while preserving meaningful distinctions.
  const rawA = 'Response for https://app.example.test/orders/88231 task tsk_abcdef123456 trace 8a8b8c8d-1111-2222-3333-1234567890ab at 2026-12-22T10:11:12Z returned status 403 with opaque token AbCdEfGhIjKlMnOpQrStUvWxYz0123456789';
  const normalized = normalizeDynamicNoise(rawA);
  assert.equal(normalized.includes('https://'), false, 'URL stripped');
  assert.equal(normalized.includes('tsk_abcdef123456'), false, 'prefixed entity ID stripped');
  assert.equal(normalized.includes('8a8b8c8d-1111'), false, 'UUID stripped');
  assert.equal(normalized.includes('2026-12-22T10:11:12Z'), false, 'timestamp stripped');
  assert.equal(normalized.includes('AbCdEfGhIjKlMnOp'), false, 'opaque long token stripped');
  assert.match(normalized, /status 403/, 'three-digit technical status code preserved');
  assert.match(normalized, /response/i);
  assert.equal(normalizeDynamicForCompare('{"request_id":"req_123","value":"xyz"}', ['xyz']), '{"request_id":"<DYNAMIC>","value":"<ECHO>"}');
  const miningTokens = tokenizeForMining('Checkout panel unchanged https://x.test/a/1 at 2026-12-22T10:11:12Z trf_0123456789abcdef');
  assert.ok(miningTokens.ngrams.has('checkout') && miningTokens.ngrams.has('checkout_panel'));
  assert.equal(normalizeRejectionReasonForMining('A https://x.test/1 B tsk_0123456789 C'), normalizeRejectionReasonForMining('A https://y.test/2 B tsk_fedcba987654 C'));
  assert.ok(CURATED_FP_PATTERNS.some((p) => p.id === 'encoded-reflection'));

  const t = await startTestServer();
  try {
    const projectA = await t.api('POST', '/api/projects', { name: 'FP Mining Engagement A' });
    const projectB = await t.api('POST', '/api/projects', { name: 'FP Mining Engagement B' });
    const mkTask = async (projectId: string, title: string) => t.api('POST', '/api/tasks', { projectId, title, targets: ['http://127.0.0.1:1'], scope: [{ type: 'url', value: 'http://127.0.0.1:1' }], authorized: true, authorizationNote: 'Owned local synthetic FP corpus lab', maxTurns: 5 });
    const taskA = await mkTask(projectA.id, 'FP corpus task A');
    const taskB = await mkTask(projectB.id, 'FP corpus task B');

    const reasonA = (i: number) => `Checkout confirmation panel remained visually unchanged after submission and no persisted downstream state appeared in snapshot; trace https://app.example.test/orders/${10000 + i} ref trf_${String(i + 1).padStart(16, 'a')} at 2026-12-22T10:${String(10 + i).padStart(2, '0')}:00Z`;
    const reasonB = 'Tooltip bubble disappeared unexpectedly while hovering over the rendered legend chart';
    const reasonC = 'Receipt total mismatch appeared during repeated shopping cart recalculation';
    const reasonD = 'HTML-encoded reflection is inert and not executable markup';
    const seed = (task: any, projectId: string, reason: string, idx: number) => {
      const f = t.platform.findings.create({
        taskId: task.id, projectId, title: `Synthetic rejected candidate ${idx}`, category: 'web', severity: 'medium', confidence: 'low',
        description: 'Synthetic rejected finding for global false-positive mining corpus verification.', impact: 'No demonstrated impact.', endpoint: `http://127.0.0.1:1/item/${idx}`, method: 'GET', parameter: 'id', reproductionSteps: ['step one', 'step two'],
      });
      t.platform.findings.update(f.id, { lifecycle: 'rejected', qualityGate: { decision: 'reject', eligible: false, score: 0, checks: [], reasons: [reason], evaluatedAt: new Date().toISOString() } });
      return f;
    };

    // Two recurring candidate clusters across engagements/tasks: A (6 members, 2 tasks) and B (5 members, 2 tasks).
    for (let i = 0; i < 3; i++) seed(taskA, projectA.id, reasonA(i), i);
    for (let i = 3; i < 6; i++) seed(taskB, projectB.id, reasonA(i), i);
    for (let i = 0; i < 2; i++) seed(taskA, projectA.id, reasonB, 10 + i);
    for (let i = 0; i < 3; i++) seed(taskB, projectB.id, reasonB, 12 + i);
    // Single-task recurring fluke (6 members, 1 task) must never surface as a standing lesson.
    for (let i = 0; i < 6; i++) seed(taskA, projectA.id, reasonC, 20 + i);
    // Curated-pattern-represented cluster across 2 tasks must be skipped by curated exclusion.
    for (let i = 0; i < 3; i++) seed(taskA, projectA.id, reasonD, 30 + i);
    for (let i = 0; i < 3; i++) seed(taskB, projectB.id, reasonD, 33 + i);

    // Schema v10 additive migration activates fp_discovered_patterns without rewriting released v9 history.
    assert.equal(t.platform.db.get<{ value: string }>(`SELECT value FROM schema_meta WHERE key = 'schema_version'`)?.value, '10');
    const fpCols = t.platform.db.columnNames('fp_discovered_patterns');
    for (const col of ['id', 'representative_text', 'member_count', 'first_seen', 'last_seen', 'category', 'status', 'reviewed_at', 'reviewed_by', 'review_note']) assert.ok(fpCols.includes(col), `fp_discovered_patterns.${col} exists`);

    // CLI `drift fp mine` triggers global mining and creates PENDING candidates only.
    const mined = await cliJson<any>(t, t.dataDir, ['fp', 'mine']);
    assert.equal(mined.corpusComplete, true);
    assert.equal(mined.created, 2, JSON.stringify(mined.diagnostics));
    assert.equal(mined.updated, 0);
    assert.equal(mined.skippedCurated, 1, 'curated represented cluster excluded');
    assert.equal(mined.skippedSingleTask, 1, 'single-task recurring fluke excluded');
    assert.equal(mined.minMembers, FP_MINING_MIN_MEMBERS);
    assert.equal(mined.minTasks, FP_MINING_MIN_TASKS);
    assert.ok(mined.threshold > 0 && mined.threshold < 1);
    const patternA = mined.patterns.find((p: any) => p.representativeText.includes('Checkout confirmation panel'));
    const patternB = mined.patterns.find((p: any) => p.representativeText.includes('Tooltip bubble'));
    assert.ok(patternA && patternB, 'both cross-task recurring reasons surfaced');
    assert.equal(patternA.status, 'pending');
    assert.equal(patternB.status, 'pending');
    assert.equal(patternA.memberCount, 6, 'correct member count after dynamic-noise normalization');
    assert.equal(patternA.distinctTasks, 2, 'correct distinct task count');
    assert.equal(patternA.category, 'web');
    assert.equal(patternA.memberIds.length, 6);
    assert.equal(patternB.memberCount, 5);
    assert.equal(patternB.distinctTasks, 2);
    assert.equal(mined.patterns.some((p: any) => p.representativeText.includes('Receipt total mismatch')), false, 'single-task fluke never surfaces');
    assert.equal(mined.patterns.some((p: any) => p.representativeText.includes('HTML-encoded reflection')), false, 'curated cluster excluded');
    const diagCurated = mined.diagnostics.find((d: any) => d.outcome === 'skipped-curated');
    assert.ok(diagCurated && diagCurated.curatedPatternId === 'encoded-reflection');
    const diagSingle = mined.diagnostics.find((d: any) => d.outcome === 'skipped-single-task');
    assert.ok(diagSingle && diagSingle.distinctTasks === 1);
    assert.ok(patternA.notes.includes('jaccard-ngram-leader-v1') && patternA.notes.includes('stability'));

    // GET /api/fp/discovered exposes global provenance and filters; pending patterns are not lessons yet.
    const listed = await t.api('GET', '/api/fp/discovered');
    assert.equal(listed.patterns.length, 2);
    assert.deepEqual(listed.counts, { pending: 2, confirmed: 0, dismissed: 0, total: 2 });
    assert.equal((await t.api('GET', '/api/fp/discovered?status=pending')).patterns.length, 2);
    assert.equal((await t.api('GET', '/api/fp/discovered?category=other')).patterns.length, 0);
    const badStatus = await t.request('GET', '/api/fp/discovered?status=bogus');
    assert.equal(badStatus.status, 400);
    const pendingLessons = t.platform.falsePositive.lessonsFor('verifier');
    assert.equal(pendingLessons.some((l) => l.includes('[discovered]')), false, 'pending patterns never influence lessonsFor()');
    assert.equal(pendingLessons.some((l) => l.includes('Checkout confirmation panel')), false);
    // Human confirmation is mandatory; dismissed/pending never influence lessons.
    const confirmed = await cliJson<any>(t, t.dataDir, ['fp', 'confirm', patternA.id, '--note', 'Operator reviewed synthetic cluster; safe standing lesson']);
    assert.equal(confirmed.pattern.status, 'confirmed');
    assert.ok(confirmed.pattern.reviewedAt);
    assert.equal(confirmed.pattern.reviewedBy, 'operator');
    assert.equal(confirmed.pattern.reviewNote, 'Operator reviewed synthetic cluster; safe standing lesson');
    const dismissed = await cliJson<any>(t, t.dataDir, ['fp', 'dismiss', patternB.id, '--note', 'Likely target-specific artifact; keep audit only']);
    assert.equal(dismissed.pattern.status, 'dismissed');
    assert.ok(dismissed.pattern.reviewedAt);
    const listedAfter = await t.api('GET', '/api/fp/discovered');
    assert.deepEqual(listedAfter.counts, { pending: 0, confirmed: 1, dismissed: 1, total: 2 });
    assert.equal((await t.api('GET', '/api/fp/discovered?status=confirmed')).patterns[0].id, patternA.id);
    assert.equal((await t.api('GET', '/api/fp/discovered?status=dismissed')).patterns[0].id, patternB.id);
    assert.equal((await t.api('GET', `/api/fp/discovered/${patternB.id}`)).pattern.reviewNote, 'Likely target-specific artifact; keep audit only');

    // Confirmed pattern appears in lessonsFor tagged [discovered]; curated entries tagged [curated]; dismissed never appears.
    for (const role of ['verifier', 'lead', 'planner', 'web']) {
      const lessons = t.platform.falsePositive.lessonsFor(role);
      assert.ok(lessons.some((l) => l.startsWith('[discovered] ') && l.includes('Checkout confirmation panel')), `${role}: confirmed discovered lesson included\n${lessons.join('\n')}`);
      assert.equal(lessons.some((l) => l.includes('Tooltip bubble')), false, `${role}: dismissed pattern excluded`);
      assert.ok(lessons.some((l) => l.startsWith('[curated] ')), `${role}: curated patterns tagged [curated]`);
    }
    const summary = await t.api('GET', '/api/false-positive-intelligence');
    assert.equal(summary.discoveredPatterns.confirmed, 1);
    assert.equal(summary.discoveredPatterns.dismissed, 1);
    assert.ok(summary.lessons.some((l: string) => l.startsWith('[discovered] ') && l.includes('Checkout confirmation panel')));
    assert.equal(summary.lessons.some((l: string) => l.includes('Tooltip bubble')), false);
    assert.ok(summary.lessons.some((l: string) => l.startsWith('[curated] ')));

    // Review decisions are final for audit integrity; API returns 409/404 and does not mutate status.
    const conflict = await t.request('POST', `/api/fp/discovered/${patternB.id}/confirm`, { note: 'attempt to override dismissal' });
    assert.equal(conflict.status, 409);
    const missing = await t.request('POST', `/api/fp/discovered/fpp_missing/confirm`, {});
    assert.equal(missing.status, 404);
    const idempotent = await t.api('POST', `/api/fp/discovered/${patternA.id}/confirm`, { note: 'repeat confirm' });
    assert.equal(idempotent.pattern.status, 'confirmed');

    // Repeated mining updates existing candidates (including confirmed/dismissed) without creating duplicates or changing review status.
    const minedAgain = await t.api('POST', '/api/fp/mine', {});
    assert.equal(minedAgain.created, 0, 'repeated mining does not create duplicate candidates');
    assert.equal(minedAgain.updated, 2);
    assert.equal(minedAgain.eligibleClusters, 2);
    const afterRepeat = await t.api('GET', '/api/fp/discovered');
    assert.equal(afterRepeat.patterns.length, 2);
    assert.equal(afterRepeat.patterns.find((p: any) => p.id === patternA.id).status, 'confirmed');
    assert.equal(afterRepeat.patterns.find((p: any) => p.id === patternB.id).status, 'dismissed');
    assert.equal(afterRepeat.patterns.find((p: any) => p.id === patternA.id).reviewedBy, 'operator');
    // Dismissed pattern remains auditable and never enters lessons.
    assert.equal(t.platform.falsePositive.lessonsFor('verifier').some((l) => l.includes('Tooltip bubble')), false);
    // Deleting the synthetic corpus target does not scope learning to a task: both engagements remain represented.
    const crossTaskMembers = afterRepeat.patterns.find((p: any) => p.id === patternA.id).memberIds;
    assert.equal(crossTaskMembers.length, 6, 'global corpus includes members from both tasks/engagements');
    // CLI discovered list parity.
    const cliListed = await cliJson<any>(t, t.dataDir, ['fp', 'discovered', '--status', 'confirmed']);
    assert.equal(cliListed.patterns.length, 1);
    assert.equal(cliListed.patterns[0].id, patternA.id);
  } finally {
    await t.close();
  }
});
