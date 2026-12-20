import test, { after, before } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { startTestServer, waitFor, type TestServer } from './helpers/harness.js';
import { createBenchmarkLab, type BenchmarkLab } from './helpers/benchmark-lab.js';
import { hashToken, randomToken } from '../src/server/crypto.js';

let lab: BenchmarkLab;
let t: TestServer;
let taskId: string;
let projectId: string;
let token: string;
let binDir: string;
let nucleiTemplates: string;
const savedEnv: Record<string, string | undefined> = {};

async function tool(role: string, tok: string, name: string, args: Record<string, unknown>): Promise<any> {
  const r = await t.request('POST', `/internal/agent/tools/${name}`, { taskId, role, toolName: name, args }, { token: null, headers: { 'x-agent-token': tok } });
  assert.equal(r.status, 200);
  return r.data;
}

function writeExec(name: string, body: string): string {
  const file = path.join(binDir, name);
  fs.writeFileSync(file, `#!${process.execPath}\n${body}\n`, { mode: 0o755 });
  return file;
}

before(async () => {
  lab = createBenchmarkLab();
  await lab.start();
  t = await startTestServer();
  const p = await t.api('POST', '/api/projects', { name: 'Adapter Lab' });
  projectId = p.id;
  const task = await t.api('POST', '/api/tasks', { projectId, title: 'Adapter confinement tests', targets: [lab.url], authorized: true, authorizationNote: 'Owned lab', allowStateChanges: true });
  taskId = task.id;
  t.platform.tasks.update(taskId, { status: 'running', phase: 'testing', startedAt: new Date().toISOString() });
  token = randomToken(24);
  t.platform.tasks.setAgentAuth(taskId, hashToken(token), 'assessment');
  binDir = fs.mkdtempSync(path.join(os.tmpdir(), 'drift-mock-tools-'));
  nucleiTemplates = path.join(t.platform.paths.dataDir, 'nuclei-templates');
  fs.mkdirSync(nucleiTemplates, { recursive: true });
  writeExec('mock-httpx', String.raw`
const fs = require('fs');
const args = process.argv.slice(2);
if (args.includes('-version')) { console.log('mock-httpx 1.0.0'); process.exit(0); }
const li = args.indexOf('-l');
const targets = fs.readFileSync(args[li + 1], 'utf8').trim().split(/\r?\n/).filter(Boolean);
if (targets.some((x) => x.includes('/slow-')) ) { setTimeout(() => {}, 30000); }
const rows = [];
for (const target of targets) {
  const u = new URL(target);
  rows.push({ url: target, status_code: 200, title: 'Mock ' + u.pathname, tech: ['NodeMock'], webserver: 'mock-server', host: u.hostname, port: Number(u.port), scheme: u.protocol.replace(':',''), input: target, method: 'GET' });
}
rows.push({ url: 'http://example.com/out-of-scope', status_code: 200, title: 'Outside', tech: ['OutOfScopeTech'] });
process.stdout.write(rows.map((r) => JSON.stringify(r)).join('\n') + '\n');
`);
  writeExec('mock-nuclei', String.raw`
const args = process.argv.slice(2);
if (args.includes('-version')) { console.log('mock-nuclei 1.0.0'); process.exit(0); }
const ui = args.indexOf('-u');
const url = args[ui + 1];
process.stdout.write(JSON.stringify({ 'template-id': 'mock-reflected-xss', info: { name: 'Mock Reflected XSS', severity: 'medium', tags: ['xss'], description: 'Mock template match' }, type: 'http', 'matched-at': url + '/search?q=1', 'template-path': 'mock.yaml', 'extracted-results': ['mock'] }) + '\n');
process.stdout.write(JSON.stringify({ 'template-id': 'out-of-scope-match', info: { name: 'Out Of Scope', severity: 'high', tags: ['cve'] }, 'matched-at': 'http://example.com/search?q=1' }) + '\n');
`);
  savedEnv.DRIFT_TOOL_HTTPX_PATH = process.env.DRIFT_TOOL_HTTPX_PATH;
  savedEnv.DRIFT_TOOL_NUCLEI_PATH = process.env.DRIFT_TOOL_NUCLEI_PATH;
  process.env.DRIFT_TOOL_HTTPX_PATH = path.join(binDir, 'mock-httpx');
  process.env.DRIFT_TOOL_NUCLEI_PATH = path.join(binDir, 'mock-nuclei');
});
after(async () => {
  for (const [k, v] of Object.entries(savedEnv)) { if (v === undefined) delete process.env[k]; else process.env[k] = v; }
  try { fs.rmSync(binDir, { recursive: true, force: true }); } catch { /* ignore */ }
  await t.close();
  await lab.close();
});

test('v3 adapters: catalogue exposes adapters and version probing; availability uses configured binary paths', async () => {
  const data = await t.api('GET', '/api/adapters');
  assert.ok(Array.isArray(data.adapters));
  assert.equal(data.adapters.length, 9);
  const httpx = data.adapters.find((a: any) => a.name === 'httpx');
  assert.equal(httpx.available, true);
  assert.equal(httpx.binary, 'mock-httpx');
  assert.ok(httpx.allowedInputKeys.includes('url'));
  const probed = await t.api('GET', '/api/adapters?probe=1');
  const p = probed.adapters.find((a: any) => a.name === 'httpx');
  assert.match(p.version, /mock-httpx 1\.0\.0/);
});

test('v3 adapters: httpx runs through confined adapter, scope-filters results/assets, stores raw artifact, ledger and event', async () => {
  const res = await tool('assessment', token, 'drift_tool', { action: 'run', tool: 'httpx', args: { url: `${lab.url}/`, tech: true } });
  assert.equal(res.ok, true, res.text);
  const d = res.data;
  assert.equal(d.tool, 'httpx');
  assert.equal(d.status, 'completed');
  assert.match(d.executionId, /^tex_/);
  assert.match(d.artifactId, /^art_/);
  assert.ok(Array.isArray(d.results) && d.results.length >= 1);
  assert.ok(d.results.every((r: any) => r.url.startsWith(lab.url)), 'out-of-scope result row must be filtered from results');
  assert.ok(d.summary.droppedAssets >= 1, 'out-of-scope asset must be dropped by post-filter');
  assert.ok(!d.results.some((r: any) => JSON.stringify(r).includes('example.com')));
  assert.equal(d.summary.droppedResults, 1);
  assert.match(res.text, /Scope blocks/);
  // Execution ledger
  const execs = await t.api('GET', `/api/tasks/${taskId}/tool-executions`);
  const row = execs.find((e: any) => e.id === d.executionId);
  assert.ok(row);
  assert.equal(row.status, 'completed');
  assert.equal(row.toolName, 'httpx');
  assert.equal(row.artifactId, d.artifactId);
  assert.ok(Array.isArray(row.command) && row.command[0] === 'mock-httpx');
  // Raw output artifact includes stdout & warnings, hashed
  const art = await fetch(`${t.baseUrl}/api/artifacts/${d.artifactId}/content`, { headers: { authorization: `Bearer ${t.token}` } });
  assert.equal(art.status, 200);
  const artifactText = await art.text();
  assert.match(artifactText, /mock-httpx/);
  assert.match(artifactText, /example\.com\/out-of-scope/, 'raw artifact preserves unfiltered tool output for audit');
  // Scope-filtered assets were ingested for lab, not for example.com
  const assets = await t.api('GET', `/api/assets?project_id=${projectId}&search=${encodeURIComponent(lab.url)}`);
  assert.ok(assets.some((a: any) => a.type === 'endpoint' && a.value.startsWith(lab.url)));
  const outAssets = await t.api('GET', `/api/assets?project_id=${projectId}&search=example.com`);
  assert.ok(!outAssets.some((a: any) => a.value.includes('example.com')));
  // Event recorded
  const evs = await t.api('GET', `/api/tasks/${taskId}/events?limit=100&types=tool_execution`);
  assert.ok(evs.some((e: any) => e.type === 'tool_execution' && e.data?.executionId === d.executionId));
});

test('v3 adapters: nuclei matches become lead observations only for in-scope targets, drop out-of-scope matches, validate template path and input keys', async () => {
  const res = await tool('assessment', token, 'drift_tool', { action: 'run', tool: 'nuclei', args: { url: `${lab.url}/`, templates: nucleiTemplates, severity: 'high,medium' } });
  assert.equal(res.ok, true, res.text);
  const d = res.data;
  assert.equal(d.observations.length, 1, JSON.stringify(d.observations));
  const obs = d.observations[0];
  assert.equal(obs.vulnClass, 'xss');
  assert.equal(obs.status, 'candidate');
  assert.ok(obs.endpoint.startsWith(lab.url));
  assert.ok(d.blocked.some((b: any) => b.url.includes('example.com') && /Out-of-scope/.test(b.reason)));
  assert.ok(d.summary.droppedObservations >= 1);
  assert.match(res.text, /LEADS, not confirmed findings/);
  // Coverage cell recorded for the candidate lead
  const cov = await t.api('GET', `/api/tasks/${taskId}/coverage`);
  assert.ok(cov.entries.some((e: any) => e.vulnClass === 'xss' && e.status === 'candidate' && String(e.result).startsWith('adapter:nuclei')));
  // Disallowed template directory is rejected before execution.
  const badTemplates = await tool('assessment', token, 'drift_tool', { action: 'run', tool: 'nuclei', args: { url: `${lab.url}/`, templates: '/tmp/evil-templates' } });
  assert.equal(badTemplates.ok, false);
  assert.match(badTemplates.text, /templates must come from/);
  // Unknown input key rejected.
  const badKey = await tool('assessment', token, 'drift_tool', { action: 'run', tool: 'nuclei', args: { url: `${lab.url}/`, templates: nucleiTemplates, shell: 'rm -rf /' } });
  assert.equal(badKey.ok, false);
  assert.match(badKey.text, /unsupported input key/);
  // Out-of-scope target is blocked before any process spawns.
  const countBefore = (await t.api('GET', `/api/tasks/${taskId}/tool-executions`)).length;
  const out = await tool('assessment', token, 'drift_tool', { action: 'run', tool: 'httpx', args: { url: 'http://example.com/' } });
  assert.equal(out.ok, false);
  assert.match(out.text, /SCOPE VIOLATION/);
  const countAfter = (await t.api('GET', `/api/tasks/${taskId}/tool-executions`)).length;
  assert.equal(countAfter, countBefore, 'out-of-scope adapter request must not create a tool execution/process');
});

test('v3 adapters: timeout, cancellation, resource budget and no-shell argv handling', async () => {
  // Operator API route parity
  const runRes = await t.api('POST', `/api/tasks/${taskId}/adapters/run`, { tool: 'httpx', args: { url: `${lab.url}/` } });
  assert.equal(runRes.ok, true, JSON.stringify(runRes));
  // Abort signal cancellation via service directly.
  const ctrl = new AbortController();
  const task = t.platform.tasks.get(taskId)!;
  const pending = t.platform.adapters.run(task, { role: 'assessment', session: { id: 'operator', role: 'assessment', name: 'operator', runId: null, findingId: null } }, { action: 'run', tool: 'httpx', args: { url: `${lab.url}/slow-page` } }, ctrl.signal);
  setTimeout(() => ctrl.abort(), 100);
  const canceled = await pending;
  assert.equal(canceled.ok, false);
  assert.match(canceled.text, /canceled/i);
  // Timeout bound (5s minimum enforced by settings bounds) using a sleeping mock process.
  const cur = t.platform.settings.get();
  t.platform.settings.save({ limits: { ...cur.limits, externalToolTimeoutSeconds: 5 } });
  try {
    const started = Date.now();
    const timedOut = await tool('assessment', token, 'drift_tool', { action: 'run', tool: 'httpx', args: { url: `${lab.url}/slow-page` } });
    const elapsed = Date.now() - started;
    assert.equal(timedOut.ok, false);
    assert.match(timedOut.text, /timed out/i);
    assert.ok(elapsed >= 4500 && elapsed < 12000, `expected timeout near 5s, got ${elapsed}ms`);
    const execs = await t.api('GET', `/api/tasks/${taskId}/tool-executions`);
    assert.ok(execs.some((e: any) => e.status === 'timeout'));
  } finally {
    t.platform.settings.save({ limits: cur.limits });
  }
  // No shell: a target URL containing shell metacharacters is passed as a literal target file entry and never expanded.
  const marker = path.join(binDir, 'PWNED');
  const urlWithMeta = `${lab.url}/search?q=$(touch${'%20'}${marker})%3Btouch${'%20'}${marker}`;
  const res = await tool('assessment', token, 'drift_tool', { action: 'run', tool: 'httpx', args: { url: urlWithMeta } });
  assert.equal(res.ok, true, res.text);
  assert.equal(fs.existsSync(marker), false, 'shell metacharacters must never execute');
});
