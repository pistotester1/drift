import test, { after, before } from 'node:test';
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { createLab, type Lab } from './helpers/lab.js';
import { createMockLlm, type MockLlm } from './helpers/mock-llm.js';
import { freePort, makeTempDir, waitFor } from './helpers/harness.js';

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..', '..');
const bin = path.join(root, 'bin', 'drift.js');
let lab: Lab;
let mock: MockLlm;
let dataDir: string;
let port: number;
let baseUrl: string;
let token: string;

interface CliResult { code: number | null; stdout: string; stderr: string }
function runCli(args: string[], opts: { timeoutMs?: number } = {}): Promise<CliResult> {
  return new Promise((resolve, reject) => {
    const env = { ...process.env };
    delete env.DRIFT_URL; delete env.DRIFT_API_TOKEN; delete env.DRIFT_HOME;
    const child = spawn(process.execPath, [bin, ...args], { env, cwd: root, stdio: ['pipe', 'pipe', 'pipe'] });
    let stdout = ''; let stderr = '';
    child.stdout.setEncoding('utf8'); child.stderr.setEncoding('utf8');
    child.stdout.on('data', (d) => { stdout += d; });
    child.stderr.on('data', (d) => { stderr += d; });
    const timer = setTimeout(() => { child.kill('SIGKILL'); reject(new Error(`CLI timed out: drift ${args.join(' ')}\n${stdout.slice(-500)}\n${stderr.slice(-500)}`)); }, opts.timeoutMs ?? 60000);
    child.on('error', (err) => { clearTimeout(timer); reject(err); });
    child.on('exit', (code) => { clearTimeout(timer); resolve({ code, stdout, stderr }); });
    child.stdin.end();
  });
}
function base(args: string[]): string[] { return [...args, '--data-dir', dataDir, '--port', String(port)]; }
async function cliJson<T = any>(args: string[], opts: { expectFail?: boolean; timeoutMs?: number } = {}): Promise<T> {
  const res = await runCli(base([...args, '--json']), opts);
  if (!opts.expectFail) assert.equal(res.code, 0, `drift ${args.join(' ')} failed (${res.code}):\n${res.stderr}\n${res.stdout}`);
  try { return JSON.parse(res.stdout) as T; } catch { throw new Error(`CLI output for ${args.join(' ')} not JSON:\n${res.stdout.slice(0, 1200)}\n${res.stderr.slice(0, 1200)}`); }
}

before(async () => {
  lab = createLab(); await lab.start();
  mock = createMockLlm({ expectedKey: 'mock-secret-key', labUrl: lab.url });
  await mock.start();
  dataDir = makeTempDir('drift-v4-cli-');
  port = await freePort();
  baseUrl = `http://127.0.0.1:${port}`;
});
after(async () => {
  try { await runCli(base(['stop']), { timeoutMs: 20000 }); } catch { /* ignore */ }
  await mock?.close(); await lab?.close();
  fs.rmSync(dataDir, { recursive: true, force: true });
});

test('CLI v4: chat/policy-expiry, candidates, prompts, exploration, chains, impacts, policies, steer, benchmark and parity', { timeout: 120000 }, async () => {
  const start = await runCli(base(['start', '--json']));
  assert.equal(start.code, 0, start.stderr);
  token = fs.readFileSync(path.join(dataDir, 'api-token'), 'utf8').trim();
  const api = async (method: string, p: string): Promise<any> => {
    const res = await fetch(`${baseUrl}${p}`, { method, headers: { authorization: `Bearer ${token}`, accept: 'application/json' } });
    return res.json();
  };

  // Provider pointing at local deterministic mock.
  const prov = await cliJson(['providers', 'add', '--kind', 'openai-compatible', '--name', 'CLI Mock', '--base-url', mock.url, '--key', 'mock-secret-key', '--default-model', 'mock-prover', '--default']);
  const tested = await cliJson(['providers', 'test', prov.id]);
  assert.equal(tested.ok, true, JSON.stringify(tested));

  // Policy API via CLI: manual add/list/show/update/delete.
  const pol = await cliJson(['policies', 'add', '--target', 'app.example.test', '--text', 'In scope: app.example.test\nOut of scope: admin.example.test\nNot accepted vulnerability classes: csrf']);
  assert.equal(pol.policy.status, 'verified');
  const polId = pol.policy.id as string;
  const listed = await cliJson(['policies', 'list']);
  assert.ok(listed.some((x: any) => x.id === polId));
  const shownPol = await cliJson(['policies', 'show', polId]);
  assert.match(shownPol.summary, /Included assets: app\.example\.test/);
  assert.ok(shownPol.policy.rules.excludedCategories.includes('csrf'));
  const patchedPol = await cliJson(['policies', 'update', polId, '--status', 'partial']);
  assert.equal(patchedPol.policy.status, 'partial');
  const delPol = await cliJson(['policies', 'delete', polId]);
  assert.equal(delPol.ok, true);
  assert.ok(!(await cliJson(['policies', 'list'])).some((x: any) => x.id === polId));

  // Chat: no-auth asks; manual authorization starts guided task; findings become promoted; candidate queue stays separate.
  const conv = await cliJson(['chat', 'new', '--title', 'CLI Chat E2E']);
  assert.ok(conv.id.startsWith('cnv_'));
  const ask = await cliJson(['chat', 'send', conv.id, 'Start', 'hunting', 'on', lab.url]);
  assert.equal(ask.status, 'awaiting_authorization');
  assert.equal(ask.taskId, undefined);
  const started = await cliJson(['chat', 'send', conv.id, 'Target', lab.url + '.', 'Scope', 'includes', lab.url + '.', 'This', 'is', 'my', 'authorized', 'lab;', 'out', 'of', 'scope:', 'none.', 'Allow', 'state', 'changes:', 'yes.', 'Guided', 'mode.']);
  assert.equal(started.status, 'task_started', JSON.stringify(started).slice(0, 800));
  const taskId = started.taskId as string;
  assert.equal(started.task.autonomy, 'guided');
  assert.equal(started.policy.status, 'verified');
  assert.equal(started.policy.sourceType, 'manual');
  const done = await waitFor(async () => { const x = await api('GET', `/api/tasks/${taskId}`); return ['completed', 'failed', 'canceled', 'stopped'].includes(x.status) ? x : null; }, { timeoutMs: 45000, intervalMs: 150, label: 'CLI chat task terminal' });
  assert.equal(done.status, 'completed', done.error);
  assert.equal(done.confirmedCount, 2);
  const convShow = await cliJson(['chat', 'show', conv.id]);
  assert.ok(convShow.messages.length >= 4);
  assert.equal(convShow.context.task.id, taskId);
  assert.equal((await cliJson(['chat', 'list'])).some((c: any) => c.id === conv.id), true);

  const findings = await cliJson(['findings', 'list', '--task', taskId]);
  assert.equal(findings.length, 2);
  assert.ok(findings.every((f: any) => f.lifecycle === 'promoted' && f.verificationStatus === 'confirmed'));
  const allFindings = await cliJson(['findings', 'list', '--task', taskId, '--include-candidates']);
  assert.equal(allFindings.length, 2);
  const queue = await cliJson(['candidates', 'list', '--task', taskId]);
  assert.equal(queue.total, 0);
  const lifecycle = await cliJson(['candidates', 'show', findings[0].id]);
  assert.equal(lifecycle.finding.id, findings[0].id);
  assert.ok(lifecycle.events.length >= 4);
  assert.equal(lifecycle.finding.lifecycle, 'promoted');
  assert.equal(lifecycle.finding.qualityGate.decision, 'promote');

  // Prompts: 17 role definitions, rendered trace and rendered prompt detail.
  const prompts = await cliJson(['prompts', 'list']);
  assert.equal(prompts.roles.length, 17);
  assert.ok(prompts.usage.length >= 4);
  const role = await cliJson(['prompts', 'show', 'chain_analyst']);
  assert.equal(role.id, 'chain_analyst');
  assert.ok(/^chain[-_]analyst-/.test(role.version));
  const history = await cliJson(['prompts', 'history', '--task', taskId, '--limit', '100']);
  assert.ok(history.length >= 4);
  assert.ok(history.some((p: any) => p.agentRole === 'verifier') && history.some((p: any) => p.agentRole === 'retester'));
  const rendered = await cliJson(['prompts', 'show', history[0].id]);
  assert.ok(rendered.systemPrompt.includes('[DRIFT AGENT ROLE:'));
  assert.ok(rendered.context.selectedSkills.length >= 1);

  // Exploration, chains, impacts and planner commands.
  const exp = await cliJson(['exploration', 'show', taskId]);
  assert.ok(Array.isArray(exp.nodes));
  const seed = await cliJson(['exploration', 'seed', taskId]);
  assert.equal(Array.isArray(seed.created), true);
  const graph = await cliJson(['chains', 'graph', taskId]);
  assert.ok(Array.isArray(graph.chains));
  const proposed = await cliJson(['chains', 'propose', taskId]);
  assert.ok(Array.isArray(proposed.chains));
  const chainsList = await cliJson(['chains', 'list', '--task', taskId]);
  assert.ok(Array.isArray(chainsList));
  const impacts = await cliJson(['impacts', 'list', '--task', taskId]);
  assert.ok(impacts.length >= 2);
  assert.ok(impacts.every((x: any) => x.status === 'not_demonstrated'));
  const impactShow = await cliJson(['impacts', 'show', impacts[0].id]);
  assert.equal(impactShow.id, impacts[0].id);
  assert.equal(impactShow.status, 'not_demonstrated');

  // v5 prompt evaluation/A-B and playbook retrieval CLI parity.
  const evalCli = await cliJson(['prompts', 'eval', '--task', taskId]);
  assert.ok(evalCli.promptsEvaluated >= 4);
  assert.ok(evalCli.averageScore > 50);
  assert.ok(evalCli.byRole.some((r: any) => r.agentRole === 'lead'));
  const abCli = await cliJson(['prompts', 'ab', '--role', 'lead', '--a', 'lead-2026.12-v5.1', '--b', 'lead-2026.12-v4.1']);
  assert.equal(abCli.liveLlmAbExecuted, false);
  assert.ok(abCli.rubric && abCli.outcomes?.a && abCli.outcomes?.b);
  const pbCli = await cliJson(['playbooks', '--role', 'authz', '--query', 'tenant isolation idor', '--budget', '5000']);
  assert.equal(pbCli.total, 38);
  assert.ok(pbCli.retrieval.selected.length >= 1 && pbCli.retrieval.omitted.length >= 0);
  const settingsCli = await cliJson(['settings', 'show']);
  assert.equal(settingsCli.validatorMandatory, true);
  assert.equal(settingsCli.plannerUseLlm, true);

  // Task steer + cancel via CLI on an active task (mock delay keeps it running).
  mock.state.delayMs = 500;
  const active = await cliJson(['tasks', 'create', '--project', done.projectId, '--title', 'CLI steer task', '--target', lab.url, '--authorized', '--authorization-note', 'Owned lab', '--allow-state-changes', '--max-turns', '10', '--autonomy', 'guided', '--start']);
  await waitFor(async () => { const x = await api('GET', `/api/tasks/${active.id}`); return x.status === 'running' ? x : null; }, { timeoutMs: 15000, intervalMs: 100, label: 'CLI steer task running' });
  const steerText = await runCli(base(['tasks', 'steer', active.id, 'Focus more on API authorization']));
  assert.equal(steerText.code, 0, steerText.stderr);
  const steered = await cliJson(['tasks', 'show', active.id]);
  assert.match(steered.instructions, /Operator steer/);
  assert.match(steered.instructions, /API authorization/);
  mock.state.delayMs = 0;
  await cliJson(['tasks', 'cancel', active.id]);
  await waitFor(async () => { const x = await api('GET', `/api/tasks/${active.id}`); return x.status === 'canceled' ? x : null; }, { timeoutMs: 15000, intervalMs: 100, label: 'CLI steer task canceled' });

  // Benchmark CLI reads latest v4 artifact.
  const bench = await cliJson(['benchmark']);
  assert.ok(/BENCHMARK_(?:V5|V4|0_\d)\.json/.test(bench.latest?.file ?? ''), JSON.stringify(bench).slice(0, 300));
  assert.ok((bench.latest.data.datasets?.deterministicEngine?.metrics?.scenarios >= 36) || (bench.latest.data.headline?.combinedDeterministicScenarios >= 72), 'newest benchmark artifact exposes measured deterministic coverage');
  const benchText = await runCli(base(['benchmark']));
  assert.equal(benchText.code, 0, benchText.stderr);
  assert.match(benchText.stdout, /DRIFT benchmark results/);
  assert.match(benchText.stdout, /deterministic/i);
  assert.match(benchText.stdout, /lifecycle/i);
});
