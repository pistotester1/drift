import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import http from 'node:http';
import { spawnSync } from 'node:child_process';
import { startTestServer, addMockProvider, waitFor, makeTempDir, freePort, type TestServer } from './helpers/harness.js';
import { createLab } from './helpers/lab.js';
import { createMockLlm } from './helpers/mock-llm.js';
import { createPlatform } from '../src/server/platform.js';
import { Database } from '../src/server/db.js';
import { hashToken, randomToken, nowIso } from '../src/server/crypto.js';

async function tool(t: TestServer, taskId: string, role: string, token: string, name: string, args: Record<string, unknown> = {}): Promise<any> {
  const r = await t.request('POST', `/internal/agent/tools/${name}`, { taskId, role, toolName: name, args }, { token: null, headers: { 'x-agent-token': token } });
  assert.equal(r.status, 200, `${name} HTTP ${r.status}`);
  return r.data;
}

const externalBinaryVersionArgs: Array<[string, string[]]> = [['nuclei', ['-version']], ['httpx', ['-version']], ['ffuf', ['-V']], ['katana', ['-version']], ['subfinder', ['-version']], ['semgrep', ['--version']]];
const hasExternalBinaries = externalBinaryVersionArgs.every(([b, args]) => spawnSync(b, args, { encoding: 'utf8', timeout: 5000 }).status === 0);

test('v5 real external security binaries installed and executed through confined adapters (httpx, nuclei, ffuf, katana, semgrep availability)', { timeout: 90000, skip: !hasExternalBinaries ? 'optional external security binaries (nuclei/httpx/ffuf/katana/subfinder/semgrep) are not installed in this environment' : false }, async () => {
  const lab = await createLab(); await lab.start();
  const t = await startTestServer();
  try {
    const list = await t.platform.adapters.list(true) as any;
    const byName = new Map<string, any>(list.adapters.map((a: any) => [a.name, a]));
    for (const name of ['nuclei', 'httpx', 'ffuf', 'katana', 'subfinder', 'semgrep']) {
      const a = byName.get(name);
      assert.ok(a, `${name} adapter present`);
      assert.equal(a.available, true, `${name} binary available: ${JSON.stringify(a)}`);
      assert.ok(a.version && a.version !== 'unavailable' && a.version !== 'not-probed', `${name} version: ${a.version}`);
    }
    assert.equal(byName.get('httpx').binary, 'httpx');
    const project = await t.api('POST', '/api/projects', { name: 'Real adapters v5' });
    const task = await t.api('POST', '/api/tasks', { projectId: project.id, title: 'Real adapter execution', targets: [lab.url], authorized: true, authorizationNote: 'owned local lab', allowStateChanges: true, maxTurns: 30 });
    t.platform.tasks.update(task.id, { status: 'running', phase: 'testing', startedAt: nowIso() });
    const token = randomToken(24); t.platform.tasks.setAgentAuth(task.id, hashToken(token), 'assessment');
    // httpx real run
    const httpx = await tool(t, task.id, 'assessment', token, 'drift_tool', { action: 'run', tool: 'httpx', args: { url: `${lab.url}/`, tech: true, tls: false, timeoutSeconds: 10, rateLimit: 5, threads: 2 } });
    assert.equal(httpx.ok, true, httpx.text);
    assert.equal(httpx.data.status, 'completed');
    assert.ok(httpx.data.results.length >= 1);
    assert.ok(httpx.data.artifactId.startsWith('art_'));
    assert.ok(httpx.text.includes('http') || httpx.data.results.length >= 1);
    // nuclei real run with local benign detection template
    const tdir = path.join(t.platform.paths.dataDir, 'nuclei-templates');
    fs.mkdirSync(tdir, { recursive: true });
    fs.writeFileSync(path.join(tdir, 'lab-detect.yaml'), `id: lab-detect\ninfo:\n  name: DRIFT Lab Detect\n  author: drift-test\n  severity: info\n  tags: tech\nhttp:\n  - method: GET\n    path:\n      - "{{BaseURL}}/"\n    matchers:\n      - type: word\n        part: body\n        words:\n          - "DRIFT Vulnerable Lab"\n`);
    const nuclei = await tool(t, task.id, 'assessment', token, 'drift_tool', { action: 'run', tool: 'nuclei', args: { url: `${lab.url}/`, templates: tdir, severity: ['info'], rateLimit: 2, threads: 2, timeoutSeconds: 15 } });
    assert.equal(nuclei.ok, true, nuclei.text);
    assert.equal(nuclei.data.status, 'completed');
    assert.ok(nuclei.data.observations.some((o: any) => /DRIFT Lab Detect|lab-detect/.test(o.title)), JSON.stringify(nuclei.data.observations).slice(0, 500));
    assert.ok(nuclei.data.observations.every((o: any) => o.status === 'candidate')); // external findings are leads only
    // ffuf real run
    const ffuf = await tool(t, task.id, 'assessment', token, 'drift_tool', { action: 'run', tool: 'ffuf', args: { url: `${lab.url}/FUZZ`, words: ['search', 'does-not-exist'], method: 'GET', autoCalibration: false, matchCodes: ['200'], rateLimit: 5, threads: 1, timeoutSeconds: 10, maxTimeSeconds: 15 } });
    assert.equal(ffuf.ok, true, ffuf.text);
    assert.equal(ffuf.data.status, 'completed');
    assert.ok(ffuf.data.results.some((r: any) => r.url?.includes('/search') && Number(r.status) === 200), JSON.stringify(ffuf.data.results).slice(0, 500));
    // katana real crawl
    const katana = await tool(t, task.id, 'assessment', token, 'drift_tool', { action: 'run', tool: 'katana', args: { url: `${lab.url}/`, depth: 1, jsCrawl: false, forms: true, rateLimit: 5, threads: 1, timeoutSeconds: 10, maxDurationSeconds: 20 } });
    assert.equal(katana.ok, true, katana.text);
    assert.equal(katana.data.status, 'completed');
    // semgrep real static scan against a source file in task workspace
    const workspace = path.join(t.platform.paths.workspaceDir, task.id);
    fs.mkdirSync(path.join(workspace, 'src'), { recursive: true });
    fs.writeFileSync(path.join(workspace, 'src', 'app.js'), 'const q = userInput;\nconst html = "<div>" + q + "</div>";\n');
    fs.writeFileSync(path.join(workspace, 'rules.yml'), `rules:\n  - id: drift-test-html-concat\n    languages: [javascript]\n    message: Raw HTML concatenation sink\n    severity: WARNING\n    pattern: '"<div>" + $X'\n`);
    const semgrep = await tool(t, task.id, 'assessment', token, 'drift_tool', { action: 'run', tool: 'semgrep', args: { codePath: 'src', config: 'rules.yml', timeoutSeconds: 30 } });
    assert.equal(semgrep.ok, true, semgrep.text);
    assert.equal(semgrep.data.status, 'completed');
    assert.ok(semgrep.data.observations.some((o: any) => /Raw HTML concatenation|drift-test-html-concat/.test(o.summary + o.title)), semgrep.text.slice(0, 800));
    // Ledger + artifact preservation
    const executions = t.platform.toolExecutions.list(task.id, 20);
    assert.ok(executions.length >= 5);
    assert.ok(executions.every((e) => e.status === 'completed' && e.artifactId));
  } finally { await t.close(); await lab.close(); }
});

test('v5 DB migration: v4 and v3 fixture databases upgrade idempotently to schema v5 preserving data and enabling new tables/fields', async () => {
  const dirs: string[] = [];
  // ---- v4 -> v5 ----
  const dataDir4 = makeTempDir('drift-v4-migrate-'); dirs.push(dataDir4);
  let t = await startTestServer({ dataDir: dataDir4 });
  const proj = await t.api('POST', '/api/projects', { name: 'Migration v4 project' });
  const task = await t.api('POST', '/api/tasks', { projectId: proj.id, title: 'Migration v4 task', targets: ['http://127.0.0.1:1'], scope: [{ type: 'url', value: 'http://127.0.0.1:1' }], authorized: true, authorizationNote: 'owned migration test', maxTurns: 5 });
  const finding = t.platform.findings.create({ taskId: task.id, projectId: proj.id, title: 'Preserved finding from v4', category: 'xss', severity: 'high', confidence: 'high', description: 'Finding created before simulated downgrade to v4 schema.', impact: 'Concrete impact preserved.', endpoint: 'http://127.0.0.1:1/search', method: 'GET', parameter: 'q', reproductionSteps: ['step 1', 'step 2'] });
  const node = t.platform.exploration.create({ taskId: task.id, kind: 'hypothesis', title: 'Preserved exploration node', target: 'http://127.0.0.1:1/api/users/1', vulnClass: 'authz', specialist: 'authz', priority: 1, direction: 'preserved-dir' });
  const chain = t.platform.chains.create({ taskId: task.id, projectId: proj.id, title: 'Preserved chain', hypothesis: 'Preserved chain hypothesis text long enough for migration.', severity: 'high', confidence: 'low', combinedImpact: 'Hypothesis only', componentFindingIds: [finding.id] });
  const dbFile = path.join(dataDir4, 'drift.db');
  const ids = { proj: proj.id, task: task.id, finding: finding.id, node: node.id, chain: chain.id };
  await t.close({ keepFiles: true });
  {
    const db = new Database(dbFile);
    db.exec('PRAGMA foreign_keys = OFF;');
    db.exec('DROP TABLE IF EXISTS planner_cycles; DROP TABLE IF EXISTS playbook_loads;');
    for (const [table, cols] of Object.entries({
      exploration_nodes: ['direction', 'claimed_by', 'claim_token', 'claimed_at', 'last_heartbeat_at', 'lease_expires_at', 'attempts', 'max_attempts', 'result', 'close_reason', 'reopen_reason', 'parent_ids_json'],
      findings: ['triage_decision', 'triage_plan_json', 'triage_json'],
      chains: ['rank_score', 'rationale_json', 'relations_json'],
      impact_assessments: ['rank_score', 'rationale_json'],
    })) {
      const existing = db.columnNames(table);
      for (const col of cols) if (existing.includes(col)) db.exec(`ALTER TABLE ${table} DROP COLUMN ${col};`);
    }
    db.exec(`INSERT INTO schema_meta(key, value) VALUES ('schema_version', '4') ON CONFLICT(key) DO UPDATE SET value = '4';`);
    db.close();
  }
  t = await startTestServer({ dataDir: dataDir4 });
  try {
    const version = t.platform.db.get<{ value: string }>(`SELECT value FROM schema_meta WHERE key = 'schema_version'`);
    assert.equal(version?.value, '11');
    assert.equal(t.platform.projects.get(ids.proj)?.name, 'Migration v4 project');
    assert.equal(t.platform.tasks.get(ids.task)?.title, 'Migration v4 task');
    const migratedFinding = t.platform.findings.get(ids.finding)!;
    assert.equal(migratedFinding.title, 'Preserved finding from v4');
    assert.equal(migratedFinding.triageDecision, '');
    const migratedNode = t.platform.exploration.get(ids.node)!;
    assert.equal(migratedNode.title, 'Preserved exploration node');
    assert.equal(migratedNode.direction, ''); // direction was introduced in v5; default applied on migration
    assert.equal(migratedNode.attempts, 0);
    const migratedChain = t.platform.chains.get(ids.chain)!;
    assert.equal(migratedChain.title, 'Preserved chain');
    assert.equal(migratedChain.rankScore, 0);
    const cycle = t.platform.plannerCycles.create({ taskId: ids.task, trigger: 'migration_test', mode: 'deterministic', summary: 'post-migration cycle' });
    assert.equal(t.platform.plannerCycles.list(ids.task).length, 1);
    const load = t.platform.playbookLoads.record({ taskId: ids.task, role: 'assessment', skillName: 'xss', skillHash: 'h', bytes: 100 });
    assert.ok(cycle.id.startsWith('plc_') && load.id.startsWith('pbl_'));
    const settings = t.platform.settings.get();
    assert.equal(settings.plannerUseLlm, true);
    assert.equal(settings.validatorMandatory, true);
    assert.equal(settings.maxParallelSpecialists, 2);
    assert.equal(t.platform.falsePositive.summary().curatedPatterns, 10);
  } finally { await t.close(); }
  // ---- v3 -> v5 ----
  const dataDir3 = makeTempDir('drift-v3-migrate-'); dirs.push(dataDir3);
  t = await startTestServer({ dataDir: dataDir3 });
  const proj3 = await t.api('POST', '/api/projects', { name: 'Migration v3 project' });
  const task3 = await t.api('POST', '/api/tasks', { projectId: proj3.id, title: 'Migration v3 task', targets: ['http://127.0.0.1:1'], scope: [{ type: 'url', value: 'http://127.0.0.1:1' }], authorized: true, authorizationNote: 'owned migration test', maxTurns: 5 });
  const f3 = t.platform.findings.create({ taskId: task3.id, projectId: proj3.id, title: 'Preserved v3 finding', category: 'sqli', severity: 'high', confidence: 'medium', description: 'Finding created before simulated v3 downgrade.', impact: 'Concrete impact preserved.', endpoint: 'http://127.0.0.1:1/api/products', method: 'GET', parameter: 'id', reproductionSteps: ['step 1', 'step 2'] });
  await t.close({ keepFiles: true });
  {
    const db = new Database(path.join(dataDir3, 'drift.db'));
    db.exec('PRAGMA foreign_keys = OFF;');
    // Simulate a genuine v3 database: newer additive indexes that reference v4+ columns must not exist in v3.
    db.exec('DROP INDEX IF EXISTS idx_findings_task_lifecycle; DROP INDEX IF EXISTS idx_findings_project_lifecycle;');
    for (const table of ['planner_cycles', 'playbook_loads', 'exploration_edges', 'exploration_nodes', 'collab_messages', 'chain_components', 'chains', 'impact_assessments', 'policies', 'prompt_versions', 'conversation_messages', 'conversations']) {
      db.exec(`DROP TABLE IF EXISTS ${table};`);
    }
    for (const [table, cols] of Object.entries({
      tasks: ['autonomy', 'policy_id', 'conversation_id'],
      findings: ['lifecycle', 'cwe', 'quality_gate_json', 'policy_eligible', 'policy_reason', 'promoted_at', 'chain_ids_json', 'triage_decision', 'triage_plan_json', 'triage_json'],
    })) {
      const existing = db.columnNames(table);
      for (const col of cols) if (existing.includes(col)) db.exec(`ALTER TABLE ${table} DROP COLUMN ${col};`);
    }
    db.exec(`INSERT INTO schema_meta(key, value) VALUES ('schema_version', '3') ON CONFLICT(key) DO UPDATE SET value = '3';`);
    db.close();
  }
  t = await startTestServer({ dataDir: dataDir3 });
  try {
    const version = t.platform.db.get<{ value: string }>(`SELECT value FROM schema_meta WHERE key = 'schema_version'`);
    assert.equal(version?.value, '11');
    assert.equal(t.platform.projects.get(proj3.id)?.name, 'Migration v3 project');
    const ft = t.platform.findings.get(f3.id)!;
    assert.equal(ft.title, 'Preserved v3 finding');
    assert.equal(ft.lifecycle, 'candidate');
    assert.equal(ft.qualityGate, null);
    assert.equal(t.platform.exploration.list(task3.id).length, 0);
    const n = t.platform.exploration.create({ taskId: task3.id, kind: 'hypothesis', title: 'Post-v3-exploration node works' });
    assert.ok(n.id.startsWith('xpl_'));
    const c = t.platform.plannerCycles.create({ taskId: task3.id, trigger: 'v3_migration', summary: 'ok' });
    assert.ok(c.id.startsWith('plc_'));
    const pol = t.platform.policyDiscovery.createManual({ projectId: proj3.id, target: 'http://127.0.0.1:1', text: 'In scope: http://127.0.0.1:1\nThis is my authorized lab.' });
    assert.equal(pol.status, 'verified');
  } finally { await t.close(); }
});

test('v5 resilience: provider outage preserves state, browser session recovery after close, and large-evidence capture stays bounded', { timeout: 90000 }, async () => {
  // Provider outage mock: /models works (provider validation passes), chat completions always 500.
  let outageChatAttempts = 0;
  const outage = http.createServer(async (req, res) => {
    let raw = ''; for await (const c of req) raw += c;
    if (req.url === '/v1/models') { res.writeHead(200, { 'content-type': 'application/json' }); res.end(JSON.stringify({ object: 'list', data: [{ id: 'mock-prover', object: 'model' }] })); return; }
    if (/chat\/completions|\/messages|generateContent/i.test(req.url ?? '')) outageChatAttempts++;
    res.writeHead(500, { 'content-type': 'application/json' }); res.end(JSON.stringify({ error: { message: 'simulated provider outage', type: 'server_error' } }));
  });
  await new Promise<void>((r) => outage.listen(0, '127.0.0.1', () => r()));
  const outagePort = (outage.address() as { port: number }).port;
  const t = await startTestServer();
  const lab = createLab(); await lab.start();
  const bigServer = http.createServer((req, res) => {
    if (req.url === '/big') { res.writeHead(200, { 'content-type': 'text/plain' }); res.end('A'.repeat(4_000_000)); return; }
    res.writeHead(404); res.end('no');
  });
  await new Promise<void>((r) => bigServer.listen(0, '127.0.0.1', () => r()));
  const bigUrl = `http://127.0.0.1:${(bigServer.address() as { port: number }).port}`;
  try {
    const provider = await addMockProvider(t, `http://127.0.0.1:${outagePort}/v1`, { name: 'Outage Mock', key: 'mock-secret-key', makeDefault: true });
    const testRes = await t.api('POST', `/api/providers/${provider.id}/test`, {});
    assert.equal(testRes.ok, true, 'provider model catalogue endpoint reachable even though completions will fail');
    const project = await t.api('POST', '/api/projects', { name: 'Resilience v5' });
    const task = await t.api('POST', '/api/tasks', { projectId: project.id, title: 'Provider outage resilience', targets: [lab.url], authorized: true, authorizationNote: 'owned local lab', allowStateChanges: true, maxTurns: 8, providerId: provider.id, autonomy: 'guided' });
    await t.api('POST', `/api/tasks/${task.id}/start`, {});
    const done = await waitFor(async () => { const x = await t.api('GET', `/api/tasks/${task.id}`); return ['completed', 'failed', 'canceled', 'stopped'].includes(x.status) ? x : null; }, { timeoutMs: 45000, intervalMs: 250, label: 'provider outage terminal' });
    assert.equal(done.status, 'failed', `provider outage task should fail safely, got ${done.status}`);
    assert.ok(done.error && /provider|HTTP 500|500|retry|request|turn limit/i.test(done.error), `error recorded: ${done.error}`);
    assert.ok(outageChatAttempts >= 1, 'provider chat completion outage was actually exercised');
    const events = await t.api('GET', `/api/tasks/${task.id}/events?limit=500`);
    assert.ok(events.length >= 1, 'events preserved across provider outage');
    assert.ok(events.some((e: any) => /provider|retry|failed|timeout/i.test(String(e.type) + ' ' + String(e.message))), 'provider failure/retry visible in event log');
    // No unverified finding can leak as promoted/reportable during provider outage.
    const promoted = await t.api('GET', `/api/findings?task_id=${task.id}`);
    assert.equal(promoted.length, 0);

    // Browser session recovery after close/crash-equivalent context teardown.
    const btask = await t.api('POST', '/api/tasks', { projectId: project.id, title: 'Browser recovery', targets: [lab.url], authorized: true, authorizationNote: 'owned local lab', allowStateChanges: true, maxTurns: 10 });
    t.platform.tasks.update(btask.id, { status: 'running', phase: 'testing', startedAt: nowIso() });
    const btok = randomToken(24); t.platform.tasks.setAgentAuth(btask.id, hashToken(btok), 'assessment');
    const n1 = await tool(t, btask.id, 'assessment', btok, 'drift_browser', { action: 'navigate', url: `${lab.url}/` });
    assert.equal(n1.ok, true, n1.text);
    await t.platform.browser.closeRole(btask.id, 'assessment');
    const n2 = await tool(t, btask.id, 'assessment', btok, 'drift_browser', { action: 'navigate', url: `${lab.url}/search?q=hello` });
    assert.equal(n2.ok, true, `browser session relaunched after close: ${n2.text}`);
    assert.ok(t.platform.traffic.list(btask.id, { limit: 100 }).filter((r) => r.toolName === 'drift_browser').length >= 2);
    await t.platform.browser.closeRole(btask.id, 'assessment', { wipeProfile: true });

    // Large evidence capture bounded / no crash.
    const ltask = await t.api('POST', '/api/tasks', { projectId: project.id, title: 'Large evidence', targets: [bigUrl], scope: [{ type: 'url', value: bigUrl }], authorized: true, authorizationNote: 'owned local lab', allowStateChanges: true, maxTurns: 10 });
    t.platform.tasks.update(ltask.id, { status: 'running', phase: 'testing', startedAt: nowIso() });
    const ltok = randomToken(24); t.platform.tasks.setAgentAuth(ltask.id, hashToken(ltok), 'assessment');
    const big = await tool(t, ltask.id, 'assessment', ltok, 'drift_http', { method: 'GET', url: `${bigUrl}/big` });
    assert.equal(big.ok, true, big.text);
    const tr = t.platform.traffic.get(big.data.traffic_id);
    assert.ok(tr, 'large response traffic record stored');
    assert.ok((tr!.responseBody ?? '').length <= 5_000_000, 'stored response bounded by configured decompressed/response limit');
    assert.ok(tr!.responseTruncated === true || (tr!.responseBody ?? '').length <= 3_000_050);
    const notes = 'Long evidence note '.repeat(500);
    const noteRes = await tool(t, ltask.id, 'assessment', ltok, 'drift_memory', { action: 'remember', category: 'behavior', title: 'Large response observation bounded', content: notes + 'end-marker' });
    assert.equal(noteRes.ok, true, noteRes.text);
    const saved = await tool(t, ltask.id, 'assessment', ltok, 'drift_save_finding', { title: 'Large evidence retention check', category: 'info_disclosure', severity: 'medium', confidence: 'medium', description: 'Large response handling check with bounded evidence retention in the platform.', impact: 'Bounded storage prevents resource exhaustion while retaining evidence provenance.', endpoint: `${bigUrl}/big`, method: 'GET', reproduction_steps: ['GET /big', 'Observe bounded retained response and evidence hash'], evidence: [{ type: 'traffic', id: big.data.traffic_id, title: 'large capture' }] });
    assert.equal(saved.ok, true, saved.text);
    const detail = await t.api('GET', `/api/findings/${saved.data.findingId}`);
    assert.ok(detail.evidence.length >= 1 && detail.evidence.every((e: any) => typeof e.sha256 === 'string' && e.sha256.length === 64));
  } finally {
    await t.close(); await lab.close();
    await new Promise<void>((r) => outage.close(() => r()));
    await new Promise<void>((r) => bigServer.close(() => r()));
  }
});
