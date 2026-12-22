import test, { after, before } from 'node:test';
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import fs from 'node:fs';
import http from 'node:http';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { createMockLlm, type MockLlm } from './helpers/mock-llm.js';
import { createLab, type Lab } from './helpers/lab.js';
import { freePort, makeTempDir, waitFor } from './helpers/harness.js';

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..', '..');
const bin = path.join(root, 'bin', 'drift.js');
let lab: Lab;
let mock: MockLlm;
let dataDir: string;
let port: number;
let baseUrl: string;

interface CliResult { code: number | null; stdout: string; stderr: string }

function runCli(args: string[], opts: { input?: string; timeoutMs?: number; env?: Record<string, string> } = {}): Promise<CliResult> {
  return new Promise((resolve, reject) => {
    const env = { ...process.env, ...(opts.env ?? {}) };
    delete env.DRIFT_URL;
    delete env.DRIFT_API_TOKEN;
    delete env.DRIFT_HOME;
    const child = spawn(process.execPath, [bin, ...args], { env, cwd: root, stdio: ['pipe', 'pipe', 'pipe'] });
    let stdout = '';
    let stderr = '';
    child.stdout.setEncoding('utf8');
    child.stderr.setEncoding('utf8');
    child.stdout.on('data', (d) => { stdout += d; });
    child.stderr.on('data', (d) => { stderr += d; });
    const timer = setTimeout(() => {
      child.kill('SIGKILL');
      reject(new Error(`CLI timed out: drift ${args.join(' ')}\nstdout:\n${stdout.slice(-1000)}\nstderr:\n${stderr.slice(-1000)}`));
    }, opts.timeoutMs ?? 30000);
    child.on('error', (err) => { clearTimeout(timer); reject(err); });
    child.on('exit', (code) => {
      clearTimeout(timer);
      resolve({ code, stdout, stderr });
    });
    if (opts.input !== undefined) child.stdin.end(opts.input);
    else child.stdin.end();
  });
}

function base(args: string[]): string[] {
  return [...args, '--data-dir', dataDir, '--port', String(port)];
}

async function cliJson<T = any>(args: string[], opts: { input?: string; timeoutMs?: number; expectFail?: boolean } = {}): Promise<T> {
  const res = await runCli(base([...args, '--json']), opts);
  if (!opts.expectFail) assert.equal(res.code, 0, `drift ${args.join(' ')} failed (${res.code}):\n${res.stderr}\n${res.stdout}`);
  try {
    return JSON.parse(res.stdout) as T;
  } catch (e) {
    throw new Error(`CLI output for "${args.join(' ')}" was not JSON:\nstdout: ${res.stdout.slice(0, 1000)}\nstderr: ${res.stderr.slice(0, 1000)}`);
  }
}

async function health(): Promise<boolean> {
  try {
    const r = await fetch(`${baseUrl}/api/health`, { signal: AbortSignal.timeout(800) });
    return r.ok;
  } catch {
    return false;
  }
}

before(async () => {
  lab = createLab();
  await lab.start();
  mock = createMockLlm({ expectedKey: 'mock-secret-key', labUrl: lab.url });
  await mock.start();
  dataDir = makeTempDir('drift-cli-');
  port = await freePort();
  baseUrl = `http://127.0.0.1:${port}`;
});
after(async () => {
  // Ensure the daemon is stopped even if a test failed mid-way.
  if (await health()) await runCli(base(['stop']), { timeoutMs: 20000 }).catch(() => undefined);
  await mock.close();
  await lab.close();
  fs.rmSync(dataDir, { recursive: true, force: true });
});

test('CLI: background daemon lifecycle, doctor, provider management, project + scope creation', async () => {
  const start = await runCli(base(['start', '--json']));
  assert.equal(start.code, 0, start.stderr);
  const started = JSON.parse(start.stdout);
  assert.equal(started.running, true);
  assert.equal(started.url, baseUrl);
  assert.equal(await health(), true);

  const status = await cliJson(['status']);
  assert.equal(status.running, true);
  assert.equal(status.platform, process.platform);
  assert.equal(status.piVersion, '1.10.0');
  assert.equal(status.providers.total, 1);

  const doctor = await cliJson(['doctor']);
  assert.equal(doctor.ok, true);
  assert.ok(doctor.checks.find((c: any) => c.name.includes('Pi agent bundle')).ok);
  assert.ok(doctor.checks.find((c: any) => c.name.includes('Chromium')).ok);

  const providers = await cliJson(['providers', 'list']);
  assert.equal(providers.length, 1);
  assert.equal(providers[0].kind, 'tokenrouter');
  assert.equal(providers[0].hasKey, false);
  assert.equal(providers[0].baseUrl, 'https://api.tokenrouter.com/v1');

  const added = await cliJson(['providers', 'add', '--kind', 'openai-compatible', '--name', 'Mock LLM', '--base-url', mock.url, '--key', 'mock-secret-key', '--default-model', 'mock-prover', '--default']);
  assert.equal(added.hasKey, true);
  assert.ok(!JSON.stringify(added).includes('mock-secret-key'));
  const tested = await cliJson(['providers', 'test', added.id]);
  assert.equal(tested.ok, true);
  assert.equal(tested.modelCount, 2);
  const models = await cliJson(['providers', 'models', added.id]);
  assert.deepEqual(models.map((m: any) => m.id), ['mock-prover', 'mock-sonnet']);
  const setKey = await cliJson(['providers', 'set-key', added.id, '--key-stdin'], { input: 'mock-secret-key\n' });
  assert.equal(setKey.hasKey, true);
  const defaulted = await cliJson(['providers', 'default', added.id]);
  assert.equal(defaulted.isDefault, true);

  // Bad provider test exits non-zero and prints failure
  const bad = await runCli(base(['providers', 'test', added.id, '--key', 'x'])); // --key is not an option on test -> commander error
  assert.notEqual(bad.code, 0);

  const project = await cliJson(['projects', 'create', 'CLI Lab', '--client', 'QA']);
  assert.ok(project.id.startsWith('prj_'));
  const savedSettings = await cliJson(['settings', 'set', '--max-turns', '44', '--verifier-provider', added.id, '--verifier-model', 'mock-sonnet', '--auto-verify', 'on', '--thinking', 'low']);
  assert.equal(savedSettings.defaultMaxTurns, 44);
  assert.equal(savedSettings.agentRoles.verifier.providerId, added.id);
  assert.equal(savedSettings.agentRoles.verifier.model, 'mock-sonnet');
  assert.equal(savedSettings.agentRoles.assessment.thinking, 'low');
  const settingsShown = await cliJson(['settings', 'show']);
  assert.equal(settingsShown.defaultMaxTurns, 44);
  const badSetting = await runCli(base(['settings', 'set', '--auto-verify', 'maybe']));
  assert.notEqual(badSetting.code, 0);
  const scoped = await cliJson(['projects', 'scope', 'add', project.id, '--type', 'url', '--value', lab.url, '--notes', 'local lab']);
  assert.equal(scoped.type, 'url');
  const projectShow = await cliJson(['projects', 'show', project.id]);
  assert.equal(projectShow.scopes.length, 1);
  const scopeList = await cliJson(['projects', 'scope', 'list', project.id]);
  assert.equal(scopeList.length, 1);
});

test('CLI: task create/start/watch/logs, pause/resume, findings list/show, report download', async () => {
  const projects = await cliJson(['projects', 'list']);
  const projectId = projects[0].id;
  // Missing authorization must fail cleanly with guidance
  const noAuthRun = await runCli(base(['tasks', 'create', '--project', projectId, '--title', 'No auth', '--target', lab.url]));
  assert.notEqual(noAuthRun.code, 0);
  assert.match(noAuthRun.stderr, /authorization/i);

  // Pause/resume via CLI
  mock.state.delayMs = 450;
  const slow = await cliJson(['tasks', 'create', '--project', projectId, '--title', 'CLI pause test', '--target', lab.url, '--authorized', '--authorization-note', 'Owned local lab', '--allow-state-changes', '--start']);
  assert.equal(slow.status, 'running');
  await waitFor(async () => {
    const t = await cliJson(['tasks', 'show', slow.id]);
    return t.turns >= 1 ? t : null;
  }, { timeoutMs: 10000, intervalMs: 200, label: 'CLI task first turn' });
  const paused = await cliJson(['tasks', 'pause', slow.id]);
  assert.equal(paused.status, 'paused');
  const resumed = await cliJson(['tasks', 'resume', slow.id]);
  assert.ok(['running', 'completed'].includes(resumed.status));
  mock.state.delayMs = 0;
  // Watch as JSON lines until terminal; must exit on its own.
  const watch = await runCli(base(['tasks', 'watch', slow.id, '--json']), { timeoutMs: 40000 });
  assert.equal(watch.code, 0, watch.stderr);
  const watchLines = watch.stdout.trim().split('\n').filter(Boolean).map((l) => JSON.parse(l));
  assert.ok(watchLines.some((x) => x.kind === 'task' && x.task.id === slow.id));
  const finalLine = [...watchLines].reverse().find((x) => x.kind === 'task' && ['completed', 'failed', 'canceled', 'stopped'].includes(x.task.status));
  assert.equal(finalLine?.task.status, 'completed');

  const logs = await cliJson(['tasks', 'logs', slow.id, '--limit', '500']);
  assert.ok(logs.length > 5);
  assert.ok(logs.some((e: any) => e.type === 'task_paused'));
  assert.ok(logs.some((e: any) => e.type === 'verification_result'));

  const findings = await cliJson(['findings', 'list', '--task', slow.id]);
  assert.equal(findings.length, 2);
  assert.ok(findings.every((f: any) => f.verificationStatus === 'confirmed'));
  const xss = findings.find((f: any) => f.category === 'xss');
  const detail = await cliJson(['findings', 'show', xss.id]);
  assert.match(detail.description, /q parameter/);
  assert.ok(detail.evidence.length >= 2);

  // Plain terminal views (non-JSON) render tables and details without crashing.
  const table = await runCli(base(['findings', 'list', '--task', slow.id]));
  assert.equal(table.code, 0);
  assert.match(table.stdout, /Reflected XSS/);
  const showOut = await runCli(base(['findings', 'show', xss.id]));
  assert.equal(showOut.code, 0);
  assert.match(showOut.stdout, /Independent verification/);
  assert.match(showOut.stdout, /Reproduction steps/);

  const reports = await cliJson(['reports', 'list', '--task', slow.id]);
  assert.ok(reports.length >= 4);
  assert.ok(reports.some((r: any) => r.format === 'sarif'));
  const md = reports.find((r: any) => r.format === 'markdown');
  const outFile = path.join(dataDir, 'downloaded-report.md');
  const dl = await cliJson(['reports', 'download', md.id, '--out', outFile]);
  assert.equal(dl.ok, true);
  assert.ok(fs.existsSync(outFile));
  assert.match(fs.readFileSync(outFile, 'utf8'), /Reflected XSS in search query parameter/);
});

test('CLI: approvals approve from terminal, retest from findings command, audit and REPL', async () => {
  const projects = await cliJson(['projects', 'list']);
  const projectId = projects[0].id;
  mock.state.stateChangeTest = true;
  mock.state.delayMs = 0;
  const approvalTask = await cliJson(['tasks', 'create', '--project', projectId, '--title', 'CLI approval test', '--target', lab.url, '--authorized', '--authorization-note', 'Owned local lab', '--start']);
  const pending = await waitFor(async () => {
    const list = await cliJson(['approvals', 'list']);
    return list.find((a: any) => a.taskId === approvalTask.id && a.status === 'pending') ?? null;
  }, { timeoutMs: 10000, intervalMs: 250, label: 'CLI pending approval' });
  assert.match(pending.action, /HTTP POST/);
  const approved = await cliJson(['approvals', 'approve', pending.id, '--note', 'Approved via CLI test']);
  assert.equal(approved.status, 'approved');
  const watch = await runCli(base(['tasks', 'watch', approvalTask.id, '--json']), { timeoutMs: 30000 });
  assert.equal(watch.code, 0, watch.stderr);
  const final = (await cliJson(['tasks', 'show', approvalTask.id]));
  assert.equal(final.status, 'completed');
  mock.state.stateChangeTest = false;

  // Retest from CLI after fix
  const findings = await cliJson(['findings', 'list', '--task', approvalTask.id]);
  const xss = findings.find((f: any) => f.category === 'xss');
  lab.state.fixed = true;
  const retestRes = await cliJson(['findings', 'retest', xss.id, '--notes', 'Fixed in CLI test']);
  assert.equal(retestRes.retest.attempt, 1);
  const rtWatch = await runCli(base(['tasks', 'watch', retestRes.task.id, '--json']), { timeoutMs: 30000 });
  assert.equal(rtWatch.code, 0, rtWatch.stderr);
  const retests = await cliJson(['retests', 'list', '--finding', xss.id]);
  assert.equal(retests[0].verdict, 'fixed');
  assert.equal(retests[0].taskStatus, 'completed');
  const findingAfter = await cliJson(['findings', 'show', xss.id]);
  assert.equal(findingAfter.retestState, 'fixed');
  const retestShow = await cliJson(['retests', 'show', retests[0].id]);
  assert.equal(retestShow.verdict, 'fixed');
  lab.state.fixed = false;

  const audit = await cliJson(['audit', '--limit', '100']);
  assert.ok(audit.some((a: any) => a.action === 'approval.approved' && a.entityId === pending.id));
  assert.ok(audit.some((a: any) => a.action === 'finding.retest_requested' && a.entityId === xss.id));

  // REPL: non-interactive piped session with shortcuts
  const repl = await runCli(base(['repl']), {
    input: ['providers list --json', `use task ${approvalTask.id}`, 'context', 'findings --verification confirmed --json', 'show', 'exit'].join('\n') + '\n',
    timeoutMs: 25000,
  });
  assert.equal(repl.code, 0, repl.stderr);
  assert.match(repl.stdout, /Mock LLM/);
  assert.match(repl.stdout, new RegExp(approvalTask.id));
  assert.match(repl.stdout, /Reflected XSS/);
  assert.match(repl.stdout, /BOLA/);
  assert.match(repl.stdout, /DRIFT/);

  // CLI stop and offline status
  const stopped = await cliJson(['stop']);
  assert.equal(stopped.stopped, true);
  assert.equal(await health(), false);
  const offline = await cliJson(['status']);
  assert.equal(offline.running, false);
});

test('CLI: auto-starts a background server on first data command (fresh data dir) and stops cleanly', async () => {
  const freshDir = makeTempDir('drift-autostart-');
  const freshPort = await freePort();
  const freshUrl = `http://127.0.0.1:${freshPort}`;
  try {
    const res = await runCli(['providers', 'list', '--json', '--data-dir', freshDir, '--port', String(freshPort)], { timeoutMs: 30000 });
    assert.equal(res.code, 0, res.stderr);
    assert.match(res.stderr, /started it at/);
    const list = JSON.parse(res.stdout);
    assert.equal(list.length, 1);
    assert.equal(list[0].kind, 'tokenrouter');
    const h = await fetch(`${freshUrl}/api/health`).then((r) => r.json()) as any;
    assert.equal(h.status, 'ok');
    // stop the auto-started daemon
    const stop = await runCli(['stop', '--data-dir', freshDir, '--port', String(freshPort), '--json']);
    assert.equal(stop.code, 0);
    assert.equal(JSON.parse(stop.stdout).stopped, true);
  } finally {
    await runCli(['stop', '--data-dir', freshDir, '--port', String(freshPort)], { timeoutMs: 15000 }).catch(() => undefined);
    fs.rmSync(freshDir, { recursive: true, force: true });
  }
});


test('CLI v2: catalog, assets, knowledge CRUD, plan management, integrations, system health, evidence integrity and SARIF', async () => {
  const projects = await cliJson(['projects', 'list']);
  const projectId = projects[0].id;
  const tasks = await cliJson(['tasks', 'list']);
  const completed = tasks.find((t: any) => t.status === 'completed' && t.kind === 'assessment');
  assert.ok(completed, 'a completed assessment task exists from earlier CLI tests');
  const findings = await cliJson(['findings', 'list', '--task', completed.id]);
  const xss = findings.find((f: any) => f.category === 'xss');
  assert.ok(xss);

  // Agent / tool / skill catalog views.
  const agents = await cliJson(['agents']);
  assert.equal(agents.catalog.specialists.length, 14);
  assert.equal(agents.settings.agentRoles.verifier.model, 'mock-sonnet');
  const tools = await cliJson(['tools']);
  assert.ok(tools.catalog.tools.length >= 17);
  assert.ok(tools.catalog.tools.some((t: any) => t.name === 'drift_delegate' && t.roles.join(',') === 'assessment'));
  const skills = await cliJson(['skills']);
  assert.equal(skills.catalog.skills.length, 38);
  const authz = await cliJson(['skills', 'show', 'authz-testing']);
  assert.equal(authz.name, 'authz-testing');
  assert.match(authz.content, /access matrix/i);
  const agentsText = await runCli(base(['agents']));
  assert.equal(agentsText.code, 0);
  assert.match(agentsText.stdout, /Assessment Lead/);
  assert.match(agentsText.stdout, /Access Control Specialist/);

  // Attack surface query + delete.
  const summary = await cliJson(['assets', 'summary', '--project', projectId]);
  assert.ok(summary.total >= 1);
  const assets = await cliJson(['assets', 'list', '--project', projectId, '--type', 'endpoint', '--limit', '50']);
  assert.ok(assets.length >= 1);
  const victim = assets[0];
  const removed = await cliJson(['assets', 'remove', victim.id]);
  assert.equal(removed.ok, true);
  const afterAssets = await cliJson(['assets', 'list', '--project', projectId, '--type', 'endpoint', '--limit', '50']);
  assert.ok(!afterAssets.some((a: any) => a.id === victim.id));

  // Knowledge add -> list -> update -> delete.
  const entry = await cliJson(['knowledge', 'add', '--project', projectId, '--title', 'CLI memory', '--content', 'API uses rotating refresh tokens.', '--category', 'technology', '--key', 'cli-stack', '--confidence', 'medium', '--tags', 'stack,cli']);
  assert.equal(entry.key, 'cli-stack');
  assert.ok(entry.id.startsWith('knw_'));
  const found = await cliJson(['knowledge', 'list', '--project', projectId, '--category', 'technology', '--search', 'rotating']);
  assert.ok(found.some((k: any) => k.id === entry.id));
  const updated = await cliJson(['knowledge', 'update', entry.id, '--title', 'CLI memory updated', '--content', 'API uses rotating refresh tokens with 15m TTL.', '--confidence', 'high', '--tags', 'stack,cli,updated']);
  assert.equal(updated.title, 'CLI memory updated');
  assert.equal(updated.confidence, 'high');
  assert.deepEqual(updated.tags, ['stack', 'cli', 'updated']);
  // Upsert by same key updates instead of duplicating.
  const second = await cliJson(['knowledge', 'add', '--project', projectId, '--title', 'CLI memory second write', '--content', 'Upserted by key.', '--category', 'technology', '--key', 'cli-stack']);
  assert.equal(second.id, entry.id);
  assert.equal(second.title, 'CLI memory second write');
  const kDel = await cliJson(['knowledge', 'delete', entry.id]);
  assert.equal(kDel.ok, true);
  assert.ok(!(await cliJson(['knowledge', 'list', '--project', projectId, '--search', 'CLI memory'])).length);

  // Plan add -> show -> update -> delete.
  const planAdd = await cliJson(['plan', 'add', completed.id, 'CLI plan item: verify authz', '--phase', 'testing', '--priority', '1', '--notes', 'Use two identities']);
  assert.equal(planAdd.item.title, 'CLI plan item: verify authz');
  const planShow = await cliJson(['plan', 'show', completed.id]);
  assert.ok(planShow.items.some((i: any) => i.id === planAdd.item.id));
  const planUpd = await cliJson(['plan', 'update', completed.id, planAdd.item.id, '--status', 'done', '--notes', 'Verified with two sessions']);
  assert.equal(planUpd.item.status, 'done');
  assert.match(planUpd.item.notes, /two sessions/);
  const planDel = await cliJson(['plan', 'delete', completed.id, planAdd.item.id]);
  assert.equal(planDel.ok, true);
  assert.equal(planDel.counts.total, 0);

  // Webhook integration: add, list, test delivery, update, enable/disable, remove.
  const received: string[] = [];
  const receiver = http.createServer(async (req, res) => {
    let raw = ''; for await (const c of req) raw += c;
    received.push(String(req.headers['x-drift-event'] ?? ''));
    res.writeHead(200, { 'content-type': 'application/json; charset=utf-8' }); res.end('{"ok":true}');
  });
  await new Promise<void>((resolve) => receiver.listen(0, '127.0.0.1', () => resolve()));
  const hookPort = (receiver.address() as { port: number }).port;
  const secret = 'cli-webhook-secret-999';
  try {
    const hook = await cliJson(['integrations', 'add', '--name', 'CLI hook', '--endpoint', `http://127.0.0.1:${hookPort}/event`, '--events', 'webhook.test,task.completed', '--secret', secret]);
    assert.equal(hook.hasSecret, true);
    assert.ok(!JSON.stringify(hook).includes(secret));
    const list = await cliJson(['integrations', 'list']);
    assert.ok(list.some((w: any) => w.id === hook.id));
    assert.ok(!JSON.stringify(list).includes(secret));
    const tested = await cliJson(['integrations', 'test', hook.id]);
    assert.equal(tested.ok, true);
    assert.equal(tested.status, 200);
    assert.ok(received.includes('webhook.test'));
    const disabled = await cliJson(['integrations', 'disable', hook.id]);
    assert.equal(disabled.enabled, false);
    const enabled = await cliJson(['integrations', 'enable', hook.id]);
    assert.equal(enabled.enabled, true);
    const patched = await cliJson(['integrations', 'update', hook.id, '--name', 'CLI hook renamed', '--events', 'webhook.test', '--clear-secret']);
    assert.equal(patched.name, 'CLI hook renamed');
    assert.equal(patched.hasSecret, false);
    const delHook = await cliJson(['integrations', 'remove', hook.id]);
    assert.equal(delHook.ok, true);
    assert.ok(!(await cliJson(['integrations', 'list'])).some((w: any) => w.id === hook.id));
  } finally {
    await new Promise<void>((resolve) => receiver.close(() => resolve()));
  }

  // Evidence integrity verification from the terminal.
  const integrity = await cliJson(['findings', 'integrity', xss.id]);
  assert.equal(integrity.ok, true);
  assert.ok(integrity.items.length >= 2);
  assert.match(integrity.digest, /^[a-f0-9]{64}$/);
  const integrityText = await runCli(base(['findings', 'integrity', xss.id]));
  assert.equal(integrityText.code, 0);
  assert.match(integrityText.stdout, /Evidence integrity verified/);

  // SARIF report generation and download from the terminal.
  const sarifReports = await cliJson(['reports', 'create', '--task', completed.id, '--format', 'sarif']);
  assert.equal(sarifReports.length, 1);
  assert.equal(sarifReports[0].format, 'sarif');
  const shown = await cliJson(['reports', 'show', sarifReports[0].id]);
  const parsed = JSON.parse(shown.content);
  assert.equal(parsed.version, '2.1.0');
  assert.equal(parsed.runs[0].tool.driver.name, 'DRIFT');
  const sarifOut = path.join(dataDir, 'report.sarif');
  const downloaded = await cliJson(['reports', 'download', sarifReports[0].id, '--out', sarifOut]);
  assert.equal(downloaded.format, 'sarif');
  assert.ok(fs.existsSync(sarifOut));
  assert.equal(JSON.parse(fs.readFileSync(sarifOut, 'utf8')).version, '2.1.0');

  // Detailed system health (may exit non-zero if a real check fails such as low disk).
  const health = await cliJson(['system', 'health'], { expectFail: true });
  assert.equal(health.version, '0.7.0');
  assert.equal(health.checks.find((c: any) => c.id === 'database').status, 'ok');
  assert.ok(health.checks.some((c: any) => c.id === 'storage'));
  assert.ok(health.counts.assets >= 1);
  assert.ok(Array.isArray(health.recentErrors));
  const healthText = await runCli(base(['system', 'health']));
  assert.match(healthText.stdout, /DRIFT system health/);
  assert.match(healthText.stdout, /SQLite database integrity/);
});
