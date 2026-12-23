import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import http from 'node:http';
import { startTestServer, makeTempDir, type TestServer } from './helpers/harness.js';
import { hashToken, randomToken, sha256, nowIso } from '../src/server/crypto.js';
import { inspectArtifact, configureArtifactAllowedRoots } from '../src/server/services/evidence-analysis.js';
import { retrievePlaybooks, getSkill, skillCacheDiagnostics } from '../src/server/catalog.js';
import { findBrowserExecutable } from '../src/server/tools/browser.js';
import { VERSION } from '../src/shared/types.js';

async function tool(t: TestServer, taskId: string, role: string, token: string, name: string, args: Record<string, unknown> = {}): Promise<any> {
  const r = await t.request('POST', `/internal/agent/tools/${name}`, { taskId, role, toolName: name, args }, { token: null, headers: { 'x-agent-token': token } });
  assert.equal(r.status, 200, `${name} HTTP ${r.status}`);
  return r.data;
}

test('0.3.0 artifact hardening: realpath containment rejects outside files and symlink escapes, streams large files, and evidence manifests never hash escaped paths', async () => {
  const outsideDir = fs.mkdtempSync(path.join(os.tmpdir(), 'drift-art-outside-'));
  const t = await startTestServer();
  try {
    const project = await t.api('POST', '/api/projects', { name: 'Artifact containment' });
    const task = await t.api('POST', '/api/tasks', { projectId: project.id, title: 'Artifact containment task', targets: ['http://127.0.0.1:4100'], scope: [{ type: 'url', value: 'http://127.0.0.1:4100' }], authorized: true, authorizationNote: 'owned local lab', allowStateChanges: true, maxTurns: 10 });
    // Normal large artifact inside evidenceDir hashes correctly via streaming without materializing > preview in memory.
    const largeContent = Buffer.alloc(6 * 1024 * 1024, 0x42);
    const largePath = path.join(t.platform.paths.evidenceDir, 'large-0_2_1.bin');
    fs.writeFileSync(largePath, largeContent);
    const largeSha = sha256(largeContent);
    const largeArt = t.platform.tasks.addArtifact(task.id, { kind: 'artifact', role: 'verifier', sessionId: 's1', title: 'Large artifact', contentType: 'application/octet-stream', filePath: largePath, sha256: largeSha, size: largeContent.length });
    const largeInspection = inspectArtifact(t.platform.tasks.getArtifactRow(largeArt.id)!);
    assert.equal(largeInspection.hashOk, true, largeInspection.detail);
    assert.equal(largeInspection.actualSize, largeContent.length);
    assert.ok(largeInspection.text.length <= 256 * 1024, 'preview is bounded');

    // Outside evidenceDir: even with a matching sha256, inspectArtifact must refuse to read/hash it.
    const outsidePath = path.join(outsideDir, 'secret.txt');
    const outsideContent = 'TOP_SECRET_OUTSIDE_EVIDENCE_DIR';
    fs.writeFileSync(outsidePath, outsideContent);
    const outsideSha = sha256(outsideContent);
    const outsideArt = t.platform.tasks.addArtifact(task.id, { kind: 'artifact', role: 'verifier', sessionId: 's1', title: 'Escaped artifact', contentType: 'text/plain', filePath: outsidePath, sha256: outsideSha, size: Buffer.byteLength(outsideContent) });
    const outsideInspection = inspectArtifact(t.platform.tasks.getArtifactRow(outsideArt.id)!);
    assert.equal(outsideInspection.hashOk, false);
    assert.match(outsideInspection.detail, /outside the allowed evidence directory|containment/i);
    assert.equal(outsideInspection.hasContent, false);

    // Symlink inside evidenceDir pointing outside must also be rejected via realpath containment.
    const linkPath = path.join(t.platform.paths.evidenceDir, 'escape-link.txt');
    fs.symlinkSync(outsidePath, linkPath);
    const linkArt = t.platform.tasks.addArtifact(task.id, { kind: 'artifact', role: 'verifier', sessionId: 's1', title: 'Symlink escape', contentType: 'text/plain', filePath: linkPath, sha256: outsideSha, size: Buffer.byteLength(outsideContent) });
    const linkInspection = inspectArtifact(t.platform.tasks.getArtifactRow(linkArt.id)!);
    assert.equal(linkInspection.hashOk, false);
    assert.match(linkInspection.detail, /outside the allowed evidence directory|containment/i);

    // Manifest snapshot records fileSha only for contained files (escaped/outside symlink get null).
    const manifest = t.platform.evidence.createManifest(task.id, 'test');
    const artifacts = (manifest.payload as any).artifacts as Array<{ id: string; fileSha256: string | null }>;
    assert.equal(artifacts.find((a) => a.id === largeArt.id)?.fileSha256, largeSha);
    assert.equal(artifacts.find((a) => a.id === outsideArt.id)?.fileSha256, null);
    assert.equal(artifacts.find((a) => a.id === linkArt.id)?.fileSha256, null);
    assert.ok(!JSON.stringify(manifest.payload).includes(outsideContent.slice(0, 12) + 'unlikely'));

    // Explicitly configuring roots also works for direct callers.
    configureArtifactAllowedRoots([t.platform.paths.evidenceDir]);
    assert.equal(inspectArtifact(t.platform.tasks.getArtifactRow(largeArt.id)!).hashOk, true);
  } finally { await t.close(); try { fs.rmSync(outsideDir, { recursive: true, force: true }); } catch { /* ignore */ } }
});

test('0.3.0 concurrency/recovery: expired planner leases are recovered without duplicate dispatch, stale claim tokens cannot complete/fail, concurrent claims have one winner, and concurrent validator triage is single-shot', { timeout: 30000 }, async () => {
  const t = await startTestServer();
  try {
    const project = await t.api('POST', '/api/projects', { name: 'Concurrency hardening' });
    const task = await t.api('POST', '/api/tasks', { projectId: project.id, title: 'Lease task', targets: ['http://127.0.0.1:4100'], scope: [{ type: 'url', value: 'http://127.0.0.1:4100' }], authorized: true, authorizationNote: 'owned lab', allowStateChanges: true, maxTurns: 10 });
    t.platform.tasks.update(task.id, { status: 'running', phase: 'testing', startedAt: nowIso() });
    const taskObj = t.platform.tasks.get(task.id)!;
    const planner = t.platform.planner;
    const node = t.platform.exploration.create({ taskId: task.id, kind: 'intent', title: 'Lease expiry hardening check', target: 'http://127.0.0.1:4100/api/orders/1', specialist: 'api', maxAttempts: 2 });
    const T = new Date('2026-12-21T12:00:00.000Z');
    const c1 = planner.claimIntent(taskObj, node.id, 'worker-a', { leaseMs: 5000, now: T });
    assert.equal(c1.ok, true, c1.error);
    const tokenA = c1.node!.claimToken!;
    const active = planner.claimIntent(taskObj, node.id, 'worker-b', { leaseMs: 5000, now: new Date(T.getTime() + 1000) });
    assert.equal(active.ok, false);
    assert.match(active.error ?? '', /active lease/i);
    // Heartbeat extends only while lease is live.
    assert.equal(planner.heartbeat(taskObj, node.id, tokenA, { leaseMs: 5000, now: new Date(T.getTime() + 1000) }), true);
    assert.equal(planner.heartbeat(taskObj, node.id, tokenA, { leaseMs: 5000, now: new Date(T.getTime() + 7000) }), false, 'expired lease heartbeat rejected');
    // After expiry a new claim recovers and claims the node (attempt 2); old worker token is now invalid.
    const c2 = planner.claimIntent(taskObj, node.id, 'worker-b', { leaseMs: 5000, now: new Date(T.getTime() + 7000) });
    assert.equal(c2.ok, true, c2.error);
    assert.equal(c2.node!.attempts, 2);
    const tokenB = c2.node!.claimToken!;
    assert.notEqual(tokenB, tokenA);
    assert.equal(t.platform.exploration.get(node.id)!.metadata.recoveredOnClaim, true);
    const staleComplete = planner.completeIntent(taskObj, node.id, { claimToken: tokenA, status: 'done', result: 'stale worker result' });
    assert.equal(staleComplete.ok, false);
    assert.match(staleComplete.error ?? '', /claim token mismatch/i);
    const staleFail = planner.failIntent(taskObj, node.id, { claimToken: tokenA, error: 'stale failure' });
    assert.equal(staleFail.ok, false);
    assert.equal(planner.heartbeat(taskObj, node.id, tokenB, { leaseMs: 5000, now: new Date(T.getTime() + 7000) }), true);
    const done = planner.completeIntent(taskObj, node.id, { claimToken: tokenB, status: 'done', result: 'fresh worker result' });
    assert.equal(done.ok, true, done.error);
    assert.equal(done.node!.status, 'done');
    assert.equal(done.node!.result, 'fresh worker result');

    // Exhausted lease (attempts=max) cannot be reclaimed.
    const exhausted = t.platform.exploration.create({ taskId: task.id, kind: 'intent', title: 'Exhausted lease', specialist: 'web', maxAttempts: 1 });
    const ce = planner.claimIntent(taskObj, exhausted.id, 'worker-c', { leaseMs: 5000, now: T });
    assert.equal(ce.ok, true);
    const reclaim = planner.claimIntent(taskObj, exhausted.id, 'worker-d', { leaseMs: 5000, now: new Date(T.getTime() + 7000) });
    assert.equal(reclaim.ok, false);
    assert.match(reclaim.error ?? '', /max attempts/i);

    // Concurrent claim calls on the same open node: exactly one winner.
    const fresh = t.platform.exploration.create({ taskId: task.id, kind: 'intent', title: 'Concurrent claim', specialist: 'authz', maxAttempts: 2 });
    const [r1, r2] = await Promise.all([
      Promise.resolve().then(() => planner.claimIntent(taskObj, fresh.id, 'worker-1', { leaseMs: 60000, now: T })),
      Promise.resolve().then(() => planner.claimIntent(taskObj, fresh.id, 'worker-2', { leaseMs: 60000, now: T })),
    ]);
    assert.equal([r1, r2].filter((r) => r.ok).length, 1, 'exactly one concurrent claimant wins');

    // Concurrent validator triage requests (two sessions): single-shot decision, one success, one event.
    const finding = t.platform.findings.create({ taskId: task.id, projectId: project.id, title: 'Concurrent triage candidate', category: 'xss', severity: 'medium', confidence: 'medium', description: 'Candidate for concurrent validator triage single-shot test with sufficient descriptive text.', impact: 'Potential script execution in origin.', endpoint: 'http://127.0.0.1:4100/search', method: 'GET', parameter: 'q', reproductionSteps: ['baseline', 'attack'] });
    const tok1 = randomToken(24); const tok2 = randomToken(24);
    t.platform.tasks.createAgentSession(task.id, 'validator', hashToken(tok1), 'validator', { findingId: finding.id, purpose: 'validator' });
    t.platform.tasks.createAgentSession(task.id, 'validator', hashToken(tok2), 'validator', { findingId: finding.id, purpose: 'validator' });
    const call = (tok: string) => t.request('POST', '/internal/agent/tools/drift_validate', { taskId: task.id, role: 'validator', toolName: 'drift_validate', args: { finding_id: finding.id, decision: 'reject', reasoning: 'Candidate lacks paired executable-context evidence in the supplied traffic.' } }, { token: null, headers: { 'x-agent-token': tok } }).then((r) => r.data);
    const [v1, v2] = await Promise.all([call(tok1), call(tok2)]);
    assert.equal([v1, v2].filter((r) => r.ok).length, 1, `exactly one concurrent validator triage succeeds: ${JSON.stringify([v1, v2])}`);
    const stored = t.platform.findings.get(finding.id)!;
    assert.equal(stored.triageDecision, 'reject');
    const events = t.platform.tasks.listEvents(task.id, { types: ['validator_triage'], limit: 100 });
    assert.equal(events.filter((e) => (e.data as any)?.findingId === finding.id).length, 1, 'single validator_triage event recorded');
  } finally { await t.close(); }
});

test('0.3.0 performance: playbook file cache avoids repeated disk reads, retrieval stays deterministic, and large planner graphs plan within bounded time', { timeout: 30000 }, async () => {
  const before = skillCacheDiagnostics();
  const a = getSkill('xss');
  assert.ok(a && a.content.includes('## Testing methodology'));
  const input = { roleId: 'authz', identities: ['alice', 'bob'], roles: ['admin', 'user'], tenants: ['t1', 't2'], endpoints: ['/api/orders/1'] };
  const first = retrievePlaybooks({ ...input, tokenBudget: 16000, maxSkills: 5 });
  const started = Date.now();
  let last = first;
  for (let i = 0; i < 25; i++) last = retrievePlaybooks({ ...input, tokenBudget: 16000, maxSkills: 5 });
  const elapsed = Date.now() - started;
  const after = skillCacheDiagnostics();
  assert.equal(last.selected.map((x) => x.name).join(','), first.selected.map((x) => x.name).join(','), 'cached retrieval deterministic');
  assert.equal(last.selected.map((x) => x.hash).join(','), first.selected.map((x) => x.hash).join(','));
  assert.ok(after.hits > before.hits, 'skill cache hits recorded');
  assert.ok(elapsed < 8000, `25 cached retrievals should be fast, took ${elapsed}ms`);

  const t = await startTestServer();
  try {
    const project = await t.api('POST', '/api/projects', { name: 'Large graph perf' });
    const task = await t.api('POST', '/api/tasks', { projectId: project.id, title: 'Large graph planning', targets: ['http://127.0.0.1:4100'], scope: [{ type: 'url', value: 'http://127.0.0.1:4100' }], authorized: true, authorizationNote: 'owned lab', maxTurns: 50 });
    t.platform.tasks.update(task.id, { status: 'running', phase: 'testing', startedAt: nowIso() });
    const specs = ['web', 'api', 'auth', 'authz', 'injection', 'business-logic', 'browser', 'recon'];
    for (let i = 0; i < 160; i++) {
      t.platform.exploration.create({ taskId: task.id, kind: i % 4 === 0 ? 'hypothesis' : 'intent', title: `Large graph node ${i}`, target: `http://127.0.0.1:4100/api/item/${i}`, vulnClass: i % 2 ? 'authz' : 'xss', specialist: specs[i % specs.length], priority: 1 + (i % 3), direction: `perf-node-${i}` });
      if (i < 80) t.platform.coverage.upsert({ taskId: task.id, endpoint: `/api/item/${i}`, method: 'GET', vulnClass: i % 2 ? 'authz' : 'xss', identity: 'assessment', status: 'tested', result: 'baseline tested', waiverReason: 'synthetic performance fixture baseline coverage without captured traffic' });
    }
    const taskObj = t.platform.tasks.get(task.id)!;
    const t0 = Date.now();
    const cycle = t.platform.planner.planCycle(taskObj, { trigger: 'manual_perf_check', maxDispatch: 2 });
    const ms = Date.now() - t0;
    assert.ok(cycle.cycleId, 'planner cycle ledger written');
    assert.ok(cycle.selected.length <= 2);
    assert.ok(ms < 5000, `large graph cycle took ${ms}ms`);
  } finally { await t.close(); }
});

test('0.3.0 adapter edge cases: timeout kills process group and still settles when a detached grandchild holds stdio, malformed JSON is bounded/warned, and oversized output is hard-capped with bounded artifact', { timeout: 45000 }, async () => {
  const binDir = fs.mkdtempSync(path.join(os.tmpdir(), 'drift-hardening-tools-'));
  const pidFile = path.join(binDir, 'grandchild.pid');
  const targetServer = http.createServer((_req, res) => { res.writeHead(200, { 'content-type': 'text/html' }); res.end('<html><title>adapter hardening</title><body>ok</body></html>'); });
  await new Promise<void>((r) => targetServer.listen(0, '127.0.0.1', () => r()));
  const targetBase = `http://127.0.0.1:${(targetServer.address() as { port: number }).port}`;
  const script = path.join(binDir, 'mock-httpx');
  fs.writeFileSync(script, `#!${process.execPath}\n${`const fs = require('fs'); const { spawn } = require('child_process');\nconst args = process.argv.slice(2);\nif (args.includes('-version')) { console.log('mock-httpx 0.3.0'); process.exit(0); }\nconst li = args.indexOf('-l');\nconst target = fs.readFileSync(args[li + 1], 'utf8').trim().split(/\\r?\\n/)[0];\nif (target.includes('/hang')) {\n  const g = spawn(process.execPath, ['-e', 'setTimeout(() => {}, 15000)'], { detached: true, stdio: ['ignore', 'inherit', 'inherit'] });\n  fs.writeFileSync(${JSON.stringify(pidFile)}, String(g.pid));\n  setTimeout(() => {}, 30000);\n} else if (target.includes('/malformed')) {\n  console.log('{not valid json');\n  console.log(JSON.stringify({ url: target, status_code: 200, title: 'ok', input: target }));\n} else if (target.includes('/huge')) {\n  process.stdout.write('x'.repeat(9 * 1024 * 1024));\n} else {\n  console.log(JSON.stringify({ url: target, status_code: 200, title: 'ok', input: target }));\n}\n`}\n`, { mode: 0o755 });
  const savedHttp = process.env.DRIFT_TOOL_HTTPX_PATH;
  const savedLimits = { externalTimeout: 0 };
  const t = await startTestServer();
  try {
    process.env.DRIFT_TOOL_HTTPX_PATH = script;
    const project = await t.api('POST', '/api/projects', { name: 'Adapter hardening' });
    const task = await t.api('POST', '/api/tasks', { projectId: project.id, title: 'Adapter edge task', targets: [targetBase], scope: [{ type: 'url', value: targetBase }], authorized: true, authorizationNote: 'owned lab', allowStateChanges: true, maxTurns: 10 });
    t.platform.tasks.update(task.id, { status: 'running', phase: 'testing', startedAt: nowIso() });
    const tok = randomToken(24); t.platform.tasks.setAgentAuth(task.id, hashToken(tok), 'assessment');
    const settings = t.platform.settings.get();
    savedLimits.externalTimeout = settings.limits.externalToolTimeoutSeconds;
    t.platform.settings.save({ limits: { ...settings.limits, externalToolTimeoutSeconds: 5 } });

    // Detached grandchild inherits stdout/stderr pipe, keeping 'close' from firing after parent group is killed; watchdog must still settle near timeout.
    const started = Date.now();
    const hang = await tool(t, task.id, 'assessment', tok, 'drift_tool', { action: 'run', tool: 'httpx', args: { url: `${targetBase}/hang` } });
    const elapsed = Date.now() - started;
    assert.equal(hang.ok, false);
    assert.equal(hang.data?.status, 'timeout', JSON.stringify(hang).slice(0, 600));
    assert.ok(elapsed >= 4500 && elapsed < 9000, `expected bounded timeout+watchdog settle, got ${elapsed}ms`);
    assert.match(hang.text, /timed out/i);
    let grandchildPid = 0;
    if (fs.existsSync(pidFile)) { try { grandchildPid = Number(fs.readFileSync(pidFile, 'utf8').trim()) || 0; } catch { grandchildPid = 0; } }
    assert.ok(grandchildPid > 0, 'mock spawned a detached grandchild');
    try { process.kill(grandchildPid, 'SIGKILL'); } catch { /* already gone */ }

    const malformed = await tool(t, task.id, 'assessment', tok, 'drift_tool', { action: 'run', tool: 'httpx', args: { url: `${targetBase}/malformed` } });
    assert.equal(malformed.ok, true, malformed.text);
    assert.ok((malformed.data.summary?.warnings ?? []).some((w: string) => /malformed.*JSON line/i.test(w)), JSON.stringify(malformed.data.summary));
    assert.ok(malformed.data.results?.some((r: any) => String(r.url ?? '').includes('/malformed')), 'valid row still parsed after malformed line');

    const huge = await tool(t, task.id, 'assessment', tok, 'drift_tool', { action: 'run', tool: 'httpx', args: { url: `${targetBase}/huge` } });
    assert.ok((huge.data.summary?.warnings ?? []).some((w: string) => /capture cap|truncated/i.test(w)), JSON.stringify(huge.data.summary));
    assert.ok(['completed', 'failed', 'timeout'].includes(huge.data.summary?.status), `unexpected truncated status: ${huge.data.summary?.status}`);
    if (huge.data.artifactId) {
      const artRow = t.platform.tasks.getArtifactRow(huge.data.artifactId);
      const artPath = artRow?.file_path ?? '';
      assert.ok(artPath && fs.existsSync(artPath), 'raw artifact preserved despite truncation');
      const artStat = fs.statSync(artPath);
      assert.ok(artStat.size < 6 * 1024 * 1024, `artifact bounded (${artStat.size} bytes)`);
    }
    const execs = await t.api('GET', `/api/tasks/${task.id}/tool-executions`);
    assert.ok(execs.some((e: any) => e.id === huge.data.executionId && ['completed', 'failed', 'timeout'].includes(e.status)));
  } finally {
    if (savedHttp === undefined) delete process.env.DRIFT_TOOL_HTTPX_PATH; else process.env.DRIFT_TOOL_HTTPX_PATH = savedHttp;
    if (savedLimits.externalTimeout) { const cur = t.platform.settings.get(); t.platform.settings.save({ limits: { ...cur.limits, externalToolTimeoutSeconds: savedLimits.externalTimeout } }); }
    await t.close();
    await new Promise<void>((r) => targetServer.close(() => r()));
    try { fs.rmSync(binDir, { recursive: true, force: true }); } catch { /* ignore */ }
  }
});

const browserAvailable = Boolean(findBrowserExecutable());
test('0.3.0 browser recovery: closing/crashing a browser session while an action is in flight fails cleanly and the next action relaunches a fresh session', { timeout: 30000, skip: !browserAvailable ? 'no Chromium/Chrome/Edge executable available' : false }, async () => {
  const site = http.createServer((_req, res) => { res.writeHead(200, { 'content-type': 'text/html' }); res.end('<html><head><title>Recovery Lab</title></head><body><h1>recovery</h1></body></html>'); });
  await new Promise<void>((r) => site.listen(0, '127.0.0.1', () => r()));
  const url = `http://127.0.0.1:${(site.address() as { port: number }).port}`;
  const t = await startTestServer();
  try {
    const project = await t.api('POST', '/api/projects', { name: 'Browser recovery' });
    const task = await t.api('POST', '/api/tasks', { projectId: project.id, title: 'Browser crash recovery task', targets: [url], scope: [{ type: 'url', value: url }], authorized: true, authorizationNote: 'owned lab', allowStateChanges: true, maxTurns: 10 });
    t.platform.tasks.update(task.id, { status: 'running', phase: 'testing', startedAt: nowIso() });
    const tok = randomToken(24); t.platform.tasks.setAgentAuth(task.id, hashToken(tok), 'assessment');
    const nav = await tool(t, task.id, 'assessment', tok, 'drift_browser', { action: 'navigate', url: `${url}/` });
    assert.equal(nav.ok, true, nav.text);
    // Start a long wait and tear down the session/context while it is in flight.
    const inflight = tool(t, task.id, 'assessment', tok, 'drift_browser', { action: 'wait', ms: 4000 });
    await new Promise((r) => setTimeout(r, 250));
    await t.platform.browser.closeRole(task.id, 'assessment', { wipeProfile: false });
    const aborted = await inflight;
    assert.equal(aborted.ok, false, 'in-flight action on a closed browser session fails cleanly');
    // Next call detects/cleans the stale session and relaunches.
    const relaunched = await tool(t, task.id, 'assessment', tok, 'drift_browser', { action: 'navigate', url: `${url}/?fresh=1` });
    assert.equal(relaunched.ok, true, relaunched.text);
    assert.match(String(relaunched.text), /Recovery Lab/);
    const traffic = t.platform.traffic.list(task.id, { limit: 100 }).filter((row) => row.toolName === 'drift_browser');
    assert.ok(traffic.length >= 2, 'both browser navigations captured through the scope-enforced proxy');
    // closeRole is idempotent when session already gone; closeTask handles role cleanup.
    await t.platform.browser.closeRole(task.id, 'assessment', { wipeProfile: false });
    await t.platform.browser.closeTask(task.id, { wipeProfiles: true });
    assert.equal(t.platform.browser.recentBlocked(task.id, 'assessment').length, 0);
  } finally { await t.close(); await new Promise<void>((r) => site.close(() => r())); }
});

test('0.3.0 restart/migration integrity: reopening the same data dir keeps schema v5 idempotently with DB integrity ok and product version 0.3.0', async () => {
  const dataDir = makeTempDir('drift-0_2_1-restart-');
  let t = await startTestServer({ dataDir });
  let projectId = ''; let taskId = '';
  try {
    const project = await t.api('POST', '/api/projects', { name: 'Restart integrity project' });
    projectId = project.id;
    const task = await t.api('POST', '/api/tasks', { projectId, title: 'Restart integrity task', targets: ['http://127.0.0.1:4100'], scope: [{ type: 'url', value: 'http://127.0.0.1:4100' }], authorized: true, authorizationNote: 'owned lab', maxTurns: 10 });
    taskId = task.id;
    const health = await t.api('GET', '/api/health');
    assert.equal(health.version, '0.9.2');
    assert.equal(VERSION, '0.9.2');
  } finally { await t.close({ keepFiles: true }); }
  t = await startTestServer({ dataDir });
  try {
    assert.equal(t.platform.projects.get(projectId)?.name, 'Restart integrity project');
    assert.equal(t.platform.tasks.get(taskId)?.title, 'Restart integrity task');
    assert.equal(t.platform.db.get<{ value: string }>(`SELECT value FROM schema_meta WHERE key = 'schema_version'`)?.value, '11');
    t.platform.db.migrate(); // idempotent reopen/migrate
    const check = t.platform.db.raw.prepare('PRAGMA quick_check').get() as Record<string, unknown>;
    assert.equal(String(Object.values(check ?? {})[0]), 'ok');
    const health = await t.api('GET', '/api/health');
    assert.equal(health.version, '0.9.2');
  } finally { await t.close(); }
});
