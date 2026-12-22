import test, { after, before } from 'node:test';
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import fs from 'node:fs';
import http from 'node:http';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { createBenchmarkLab, type BenchmarkLab } from './helpers/benchmark-lab.js';
import { freePort, makeTempDir, waitFor } from './helpers/harness.js';

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..', '..');
const bin = path.join(root, 'bin', 'drift.js');
let lab: BenchmarkLab;
let probeServer: http.Server;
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
    let stdout = ''; let stderr = '';
    child.stdout.setEncoding('utf8'); child.stderr.setEncoding('utf8');
    child.stdout.on('data', (d) => { stdout += d; });
    child.stderr.on('data', (d) => { stderr += d; });
    const timer = setTimeout(() => { child.kill('SIGKILL'); reject(new Error(`CLI timed out: drift ${args.join(' ')}\n${stdout.slice(-500)}\n${stderr.slice(-500)}`)); }, opts.timeoutMs ?? 30000);
    child.on('error', (err) => { clearTimeout(timer); reject(err); });
    child.on('exit', (code) => { clearTimeout(timer); resolve({ code, stdout, stderr }); });
    if (opts.input !== undefined) child.stdin.end(opts.input); else child.stdin.end();
  });
}
function base(args: string[]): string[] { return [...args, '--data-dir', dataDir, '--port', String(port)]; }
async function cliJson<T = any>(args: string[], opts: { input?: string; timeoutMs?: number; expectFail?: boolean } = {}): Promise<T> {
  const res = await runCli(base([...args, '--json']), opts);
  if (!opts.expectFail) assert.equal(res.code, 0, `drift ${args.join(' ')} failed (${res.code}):\n${res.stderr}\n${res.stdout}`);
  try { return JSON.parse(res.stdout) as T; } catch { throw new Error(`CLI output for "${args.join(' ')}" was not JSON:\nstdout: ${res.stdout.slice(0, 1000)}\nstderr: ${res.stderr.slice(0, 1000)}`); }
}
async function health(): Promise<boolean> {
  try { const r = await fetch(`${baseUrl}/api/health`, { signal: AbortSignal.timeout(800) }); return r.ok; } catch { return false; }
}

before(async () => {
  lab = createBenchmarkLab();
  await lab.start();
  probeServer = http.createServer(async (req, res) => {
    let raw = ''; for await (const c of req) raw += c;
    if (req.url === '/v1/models') { res.writeHead(200, { 'content-type': 'application/json' }); res.end(JSON.stringify({ object: 'list', data: [{ id: 'mock-probe', context_length: 64000, pricing: { prompt: 1, completion: 2 }, tags: 'Text,Tools' }] })); return; }
    if (req.url === '/v1/chat/completions' && req.method === 'POST') {
      const body = JSON.parse(raw || '{}');
      const wantsTool = Array.isArray(body.tools) && body.tools.length > 0;
      const wantsJson = body.response_format?.type === 'json_object';
      res.writeHead(200, { 'content-type': 'text/event-stream' });
      const send = (delta: Record<string, unknown>, finish: string | null = null) => res.write(`data: ${JSON.stringify({ id: 'x', object: 'chat.completion.chunk', choices: [{ index: 0, delta, finish_reason: finish }], usage: finish ? { prompt_tokens: 8, completion_tokens: 4, total_tokens: 12 } : undefined })}\n\n`);
      if (wantsTool) { send({ tool_calls: [{ index: 0, id: 'call_1', type: 'function', function: { name: 'drift_probe_echo', arguments: '{"text":"hello"}' } }] }); send({}, 'tool_calls'); }
      else if (wantsJson) { send({ content: '{"ok":true,"provider":"tokenrouter"}' }); send({}, 'stop'); }
      else { send({ content: 'DRIFT_' }); send({ content: 'PROBE_OK' }); send({}, 'stop'); }
      res.write('data: [DONE]\n\n'); res.end(); return;
    }
    res.writeHead(404); res.end('no');
  });
  await new Promise<void>((resolve) => probeServer.listen(0, '127.0.0.1', () => resolve()));
  dataDir = makeTempDir('drift-v3-cli-');
  port = await freePort();
  baseUrl = `http://127.0.0.1:${port}`;
});
after(async () => {
  if (await health()) await runCli(base(['stop']), { timeoutMs: 20000 }).catch(() => undefined);
  await new Promise<void>((resolve) => probeServer.close(() => resolve()));
  await lab.close();
  fs.rmSync(dataDir, { recursive: true, force: true });
});

test('CLI v3: providers probe, settings limits, tasks test/coverage/traffic/tool/adapters, evidence manifests and asset edges', async () => {
  const start = await runCli(base(['start', '--json']));
  assert.equal(start.code, 0, start.stderr);
  const probePort = (probeServer.address() as { port: number }).port;
  // Provider + live probe
  const prov = await cliJson(['providers', 'add', '--kind', 'openai-compatible', '--name', 'Probe Mock', '--base-url', `http://127.0.0.1:${probePort}/v1`, '--key', 'cli-probe-secret', '--default-model', 'mock-probe', '--default']);
  const tested = await cliJson(['providers', 'test', prov.id]);
  assert.equal(tested.ok, true, JSON.stringify(tested));
  const probed = await cliJson(['providers', 'probe', prov.id, '--thinking', 'low']);
  assert.equal(probed.ok, true, JSON.stringify(probed));
  assert.equal(probed.capabilities.chat, true);
  assert.equal(probed.capabilities.streaming, true);
  assert.equal(probed.capabilities.toolCalling, true);
  assert.equal(probed.capabilities.structuredJson, true);
  assert.ok(!JSON.stringify(probed).includes('cli-probe-secret'));
  const probeText = await runCli(base(['providers', 'probe', prov.id]));
  assert.equal(probeText.code, 0, probeText.stderr);
  assert.match(probeText.stdout, /Model probe/);
  assert.match(probeText.stdout, /toolCalling=true/);

  // Settings limits flags
  const settingsSet = await cliJson(['settings', 'set', '--max-requests-per-task', '333', '--max-tool-calls', '444', '--external-tool-timeout-seconds', '45']);
  assert.equal(settingsSet.limits.maxRequestsPerTask, 333);
  assert.equal(settingsSet.limits.maxToolCalls, 444);
  assert.equal(settingsSet.limits.externalToolTimeoutSeconds, 45);
  const shown = await cliJson(['settings', 'show']);
  assert.equal(shown.limits.maxRequestsPerTask, 333);

  // Project + task (queued; operator tool execution still works)
  const project = await cliJson(['projects', 'create', 'CLI v3 Lab']);
  const task = await cliJson(['tasks', 'create', '--project', project.id, '--title', 'CLI v3 engine test', '--target', lab.url, '--authorized', '--authorization-note', 'Owned local lab', '--allow-state-changes']);
  assert.ok(task.id.startsWith('tsk_'));
  const testRes = await cliJson(['tasks', 'test', task.id, '--action', 'xss_scan', '--target-url', `${lab.url}/search`, '--parameter', 'q']);
  assert.equal(testRes.ok, true, JSON.stringify(testRes));
  assert.equal(testRes.data.observations[0].status, 'candidate');
  const testText = await runCli(base(['tasks', 'test', task.id, '--action', 'cors', '--target-url', `${lab.url}/api/cors-vuln`]));
  assert.equal(testText.code, 0, testText.stderr);
  assert.match(testText.stdout, /candidate/i);

  // Coverage list + record
  const cov = await cliJson(['tasks', 'coverage', task.id]);
  assert.ok(cov.summary.total >= 2);
  assert.ok(cov.entries.some((e: any) => e.vulnClass === 'xss' && e.status === 'candidate'));
  const rec = await cliJson(['tasks', 'coverage', task.id, '--record', '--endpoint', '/manual', '--method', 'POST', '--vuln-class', 'business_logic', '--status', 'negative', '--parameter', 'role', '--location', 'json', '--waiver-reason', 'Operator CLI fixture records a cell without captured traffic evidence.', '--notes', 'operator cell']);
  assert.equal(rec.entry.endpoint, '/manual');
  assert.equal(rec.entry.method, 'POST');
  const covText = await runCli(base(['tasks', 'coverage', task.id]));
  assert.equal(covText.code, 0, covText.stderr);
  assert.match(covText.stdout, /Coverage/);

  // Runs, tools, traffic, artifacts lists
  assert.deepEqual(await cliJson(['tasks', 'runs', task.id]), []);
  assert.deepEqual(await cliJson(['tasks', 'tools', task.id]), []);
  const traffic = await cliJson(['tasks', 'traffic', task.id, '--limit', '50']);
  assert.ok(traffic.length >= 3);
  assert.ok(traffic.some((r: any) => r.toolName === 'drift_test'));
  assert.deepEqual(await cliJson(['tasks', 'artifacts', task.id]), []);

  // Operator generic tool: recon crawl then asset edges
  const crawl = await cliJson(['tasks', 'tool', task.id, 'drift_recon', '--args', JSON.stringify({ action: 'crawl', url: lab.url, max_pages: 3 })]);
  assert.equal(crawl.ok, true, JSON.stringify(crawl));
  const edges = await cliJson(['assets', 'edges', '--project', project.id]);
  assert.ok(edges.length > 0);
  const edgeText = await runCli(base(['assets', 'edges', '--project', project.id]));
  assert.equal(edgeText.code, 0, edgeText.stderr);
  assert.match(edgeText.stdout, /loads-script|form-submits-to/);
  // Disallowed operator tool exits non-zero.
  const denied = await runCli(base(['tasks', 'tool', task.id, 'drift_finish', '--args', '{"summary":"no","coverage":["x"],"unresolved":[]}', '--json']));
  assert.equal(denied.code, 1);
  assert.match(denied.stdout, /Operator execution is not allowed/);

  // Evidence manifest create/list/show/verify live
  const manifest = await cliJson(['evidence', 'create', task.id]);
  assert.equal(manifest.seq, 1);
  assert.match(manifest.digest, /^[a-f0-9]{64}$/);
  const manifests = await cliJson(['evidence', 'list', task.id]);
  assert.equal(manifests.length, 1);
  const shownManifest = await cliJson(['evidence', 'show', manifest.id]);
  assert.equal(shownManifest.id, manifest.id);
  const verified = await cliJson(['evidence', 'verify', manifest.id, '--live']);
  assert.equal(verified.ok, true);
  assert.equal(verified.liveValid, true);
  const verifyText = await runCli(base(['evidence', 'verify', manifest.id]));
  assert.equal(verifyText.code, 0, verifyText.stderr);
  assert.match(verifyText.stdout, /Verification passed/);

  // Adapters list CLI
  const adapters = await cliJson(['adapters', 'list']);
  assert.equal(adapters.adapters.length, 9);
  const adapterText = await runCli(base(['adapters', 'list']));
  assert.equal(adapterText.code, 0, adapterText.stderr);
  assert.match(adapterText.stdout, /nuclei/);

  // System health JSON includes v3 governor/adapters
  const healthJson = await cliJson(['system', 'health']);
  assert.equal(healthJson.version, '0.7.1');
  assert.ok(healthJson.governor);
  assert.ok(healthJson.adapters.length === 9);

  // Clean stop
  const stop = await runCli(base(['stop', '--json']));
  assert.equal(stop.code, 0, stop.stderr);
});
