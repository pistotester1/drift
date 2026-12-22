import fs from 'node:fs';
import path from 'node:path';
import { spawn } from 'node:child_process';
import { URL } from 'node:url';
import { getAdapter, ADAPTERS } from './registry.js';
import type { AdapterDefinition, AdapterParsed } from './types.js';
import type { Task, ToolExecution } from '../../../shared/types.js';
import type { RuntimePaths } from '../../config.js';
import type { ScopeEngine } from '../../scope.js';
import { ScopeViolation } from '../recon.js';
import type { TaskRepo } from '../../repositories/tasks.js';
import type { TrafficRepo } from '../../repositories/traffic.js';
import type { AssetRepo } from '../../repositories/assets.js';
import type { ToolExecutionRepo } from '../../repositories/tool-executions.js';
import type { CoverageRepo } from '../../repositories/coverage.js';
import type { ResourceGovernor } from '../../services/governor.js';
import { ResourceLimitError } from '../../services/governor.js';
import { BrowserEgressProxy } from '../browser-proxy.js';
import { newId, nowIso, redactText, sha256 } from '../../crypto.js';
import { EventBus } from '../../events.js';
import type { AgentRole, AgentSessionInfo, DelegateResult } from '../gateway.js';

export interface AdapterServiceDeps {
  paths: RuntimePaths;
  tasks: TaskRepo;
  traffic: TrafficRepo;
  assets: AssetRepo;
  toolExecutions: ToolExecutionRepo;
  coverage: CoverageRepo;
  governor: ResourceGovernor;
  bus: EventBus;
  scopeFor: (task: Task) => ScopeEngine;
}

const MAX_OUTPUT = 4 * 1024 * 1024;
const MAX_OUTPUT_HARD = 8 * 1024 * 1024;

function envKey(adapter: AdapterDefinition): string {
  return `DRIFT_TOOL_${adapter.name.toUpperCase().replace(/[^A-Z0-9]/g, '_')}_PATH`;
}

function isExecutable(file: string): boolean {
  try {
    const st = fs.statSync(file);
    if (!st.isFile()) return false;
    if (process.platform === 'win32') return true;
    fs.accessSync(file, fs.constants.X_OK);
    return true;
  } catch { return false; }
}

export function resolveAdapterBinary(adapter: AdapterDefinition, env: NodeJS.ProcessEnv = process.env): string | null {
  const names = [adapter.binary, ...(adapter.binaryAliases ?? [])];
  const ext = process.platform === 'win32' ? ['.exe', '.cmd', '.bat', ''] : [''];
  const candidates: string[] = [];
  const key = envKey(adapter);
  if (env[key]) candidates.push(env[key]!);
  if (env.DRIFT_TOOLS_DIR) for (const n of names) for (const e of ext) candidates.push(path.join(env.DRIFT_TOOLS_DIR, n + e));
  for (const dir of String(env.PATH ?? '').split(path.delimiter).filter(Boolean)) for (const n of names) for (const e of ext) candidates.push(path.join(dir, n + e));
  for (const c of candidates) {
    if (!c || !isExecutable(c)) continue;
    // Avoid known name collisions on Linux (e.g. Python 'httpx' CLI shadowing ProjectDiscovery httpx): scripts with #! are not the Go binary.
    if (adapter.name === 'httpx' && process.platform !== 'win32') {
      try {
        const fd = fs.openSync(c, 'r'); const buf = Buffer.alloc(512); const n = fs.readSync(fd, buf, 0, 512, 0); fs.closeSync(fd);
        const head = buf.subarray(0, n).toString('utf8');
        // Skip Python 'httpx' CLI console-script collisions, but allow operator-provided Node/mock scripts and the Go binary.
        if (/^#!.*python/i.test(head) && /httpx/.test(head)) continue;
      } catch { /* keep */ }
    }
    return c;
  }
  return null;
}

const versionCache = new Map<string, string>();

function probeVersion(binary: string, args: string[]): Promise<string> {
  let stamp = '';
  try { const st = fs.statSync(binary); stamp = `${st.mtimeMs}@${st.size}`; } catch { /* keep */ }
  const cacheKey = `${binary}|${stamp}|${args.join(' ')}`;
  const cached = versionCache.get(cacheKey);
  if (cached) return Promise.resolve(cached);
  return new Promise((resolve) => {
    let out = '';
    let done = false;
    let timer: NodeJS.Timeout | undefined;
    const finish = (v: string) => { if (done) return; done = true; if (timer) clearTimeout(timer); versionCache.set(cacheKey, v); resolve(v); };
    let child;
    try {
      child = spawn(binary, args, { shell: false, stdio: ['ignore', 'pipe', 'pipe'], windowsHide: true });
    } catch { resolve('unknown'); return; }
    timer = setTimeout(() => { killTree(child); try { child.stdout?.destroy(); child.stderr?.destroy(); } catch { /* ignore */ } finish('unknown'); }, 4000);
    timer.unref?.();
    child.stdout?.on('data', (d: Buffer) => { if (out.length < 500) out += d.toString('utf8'); });
    child.stderr?.on('data', (d: Buffer) => { if (out.length < 500) out += d.toString('utf8'); });
    child.on('error', () => finish('unknown'));
    child.on('exit', () => { const line = out.split(/\r?\n/).map((l) => l.trim()).find(Boolean) ?? 'unknown'; finish(redactText(line).slice(0, 120)); });
    child.on('close', () => { const line = out.split(/\r?\n/).map((l) => l.trim()).find(Boolean) ?? 'unknown'; finish(redactText(line).slice(0, 120)); });
  });
}

function killTree(child: ReturnType<typeof spawn>): void {
  try {
    if (process.platform !== 'win32' && child.pid) {
      try { process.kill(-child.pid, 'SIGKILL'); return; } catch { /* fallthrough */ }
    }
    child.kill('SIGKILL');
  } catch { /* ignore */ }
}

function parsePorts(ports: string): number[] {
  const out: number[] = [];
  for (const part of ports.split(',')) {
    const p = part.trim();
    const m = p.match(/^(\d+)-(\d+)$/);
    if (m) {
      const a = Number(m[1]); const b = Number(m[2]);
      const capped = Math.min(b, a + 199);
      for (let x = a; x <= capped; x++) out.push(x);
    } else {
      const n = Number(p);
      if (Number.isInteger(n)) out.push(n);
    }
  }
  return [...new Set(out.filter((x) => x >= 1 && x <= 65535))].slice(0, 200);
}

/**
 * Confined external security tool execution service. Tools are only reachable via the
 * gateway `drift_tool`; every adapter has fixed argv construction (no shell), input/scope
 * validation, isolated workspace, timeout/cancellation process-tree kill, bounded output,
 * raw artifact preservation, structured JSON parsing, asset ingestion and execution audit.
 */
export class AdapterService {
  constructor(private readonly deps: AdapterServiceDeps) {}

  setScopeResolver(fn: (task: Task) => ScopeEngine): void {
    this.deps.scopeFor = fn;
  }

  async list(probe = false): Promise<Record<string, unknown>> {
    const out: Record<string, unknown>[] = [];
    for (const a of ADAPTERS) {
      const binary = resolveAdapterBinary(a);
      let version = 'unavailable';
      if (binary) version = probe ? await probeVersion(binary, a.versionArgs) : (versionCache.get(`${binary}|${a.versionArgs.join(' ')}`) ?? 'not-probed');
      out.push({ name: a.name, title: a.title, description: a.description, license: a.license, capabilities: a.capabilities, proxies: a.proxies, passiveOptIn: Boolean(a.passiveOptIn), available: Boolean(binary), binary: binary ? path.basename(binary) : null, version, allowedInputKeys: a.allowedInputKeys });
    }
    return { adapters: out, note: 'External adapters run only via the scope-enforced gateway (drift_tool) with fixed argv, no shell, isolated workspaces and structured output parsing. Binary paths are operator-configured via DRIFT_TOOLS_DIR or DRIFT_TOOL_<NAME>_PATH.' };
  }

  async run(task: Task, context: { role: AgentRole; session: AgentSessionInfo }, args: Record<string, unknown>, signal?: AbortSignal): Promise<DelegateResult> {
    const action = String(args.action ?? 'run').toLowerCase();
    if (!['run', 'list', 'status'].includes(action)) return { ok: false, text: 'ERROR: action must be "run", "list" or "status".', error: 'invalid action' };
    if (action === 'list' || action === 'status') {
      const list = await this.list(action === 'list' && args.probe === true);
      return { ok: true, text: JSON.stringify(list, null, 2), data: list };
    }
    const toolName = String(args.tool ?? '').trim().toLowerCase();
    const adapter = getAdapter(toolName);
    if (!adapter) return { ok: false, text: `ERROR: unknown external tool "${toolName}". Available adapters: ${ADAPTERS.map((a) => a.name).join(', ')}. Use action="list" for capabilities/availability.`, error: 'unknown tool' };
    const inputRaw = args.args && typeof args.args === 'object' ? (args.args as Record<string, unknown>) : {};
    const input: Record<string, unknown> = { ...inputRaw };
    if (adapter.name === 'nuclei' && !input.templates && process.env.DRIFT_NUCLEI_TEMPLATES_DIR) input.templates = process.env.DRIFT_NUCLEI_TEMPLATES_DIR;
    if (adapter.name === 'nuclei' && input.templates) {
      const tdir = path.resolve(String(input.templates));
      const allowedRoots = [process.env.DRIFT_NUCLEI_TEMPLATES_DIR, path.join(this.deps.paths.dataDir, 'nuclei-templates')].filter(Boolean).map((x) => path.resolve(String(x)));
      if (!allowedRoots.some((root) => tdir === root || tdir.startsWith(root + path.sep))) return { ok: false, text: 'ERROR: nuclei templates must come from the operator-configured DRIFT_NUCLEI_TEMPLATES_DIR or <dataDir>/nuclei-templates. Auto-downloaded/arbitrary paths are not allowed.', error: 'templates path not allowed' };
    }
    for (const key of Object.keys(input)) {
      if (!adapter.allowedInputKeys.includes(key)) return { ok: false, text: `ERROR: unsupported input key "${key}" for ${adapter.name}. Allowed: ${adapter.allowedInputKeys.join(', ')}.`, error: 'invalid input' };
    }
    const binary = resolveAdapterBinary(adapter);
    if (!binary) return { ok: false, text: `ERROR: external tool "${adapter.name}" is not installed or not configured. Set DRIFT_TOOL_${adapter.name.toUpperCase().replace(/[^A-Z0-9]/g, '_')}_PATH or install it under DRIFT_TOOLS_DIR.`, error: 'tool not available' };
    try {
      this.deps.governor.recordExternalToolRun(task.id);
    } catch (err) {
      if (err instanceof ResourceLimitError) return { ok: false, text: `RESOURCE LIMIT — ${err.message}`, error: err.message };
      throw err;
    }
    const limits = this.deps.governor.limits();
    const execId = newId('tex');
    const sourceLabel = context.role === 'specialist' ? `specialist:${context.session.name || 'general'}` : context.role;
    const agentName = context.session.name || context.role;
    const scope = this.deps.scopeFor(task);
    const workDir = path.join(this.deps.paths.workspaceDir, task.id, 'tool-runs', execId);
    fs.mkdirSync(workDir, { recursive: true, mode: 0o700 });
    const started = Date.now();
    let proxy: BrowserEgressProxy | undefined;
    let execution: ToolExecution | undefined;
    const blocked: Array<{ url: string; reason: string }> = [];
    const cleanup = async () => {
      if (proxy) { await proxy.close().catch(() => undefined); proxy = undefined; }
    };
    try {
      if (adapter.proxies) {
        proxy = new BrowserEgressProxy({
          taskId: task.id, role: sourceLabel, scope, traffic: this.deps.traffic, governor: this.deps.governor,
          agentName, sessionId: context.session.id, runId: context.session.runId ?? null, toolName: `adapter:${adapter.name}`,
          onBlocked: (url, reason) => { blocked.push({ url, reason }); },
        });
        await proxy.start();
      }
      const build = adapter.build({ proxyUrl: proxy?.url, workDir, dataDir: this.deps.paths.dataDir, limits, input });
      // Scope validation BEFORE any process is spawned.
      for (const t of build.scopeTargets) {
        if (t.kind === 'url') {
          const c = await scope.checkUrl(t.value);
          if (!c.allowed) throw new ScopeViolation(c.reason);
        } else if (t.kind === 'hostPort') {
          const c = await scope.checkHostPort(t.value, t.port ?? 80);
          if (!c.allowed) throw new ScopeViolation(c.reason);
        } else if (t.kind === 'host') {
          const c = await scope.checkHost(t.value);
          if (!c.allowed) throw new ScopeViolation(c.reason);
          if (adapter.name === 'naabu') {
            const pIdx = build.argv.indexOf('-p');
            const portsStr = pIdx >= 0 ? build.argv[pIdx + 1] ?? '' : '';
            const ports = parsePorts(portsStr);
            if (!ports.length) throw new ScopeViolation('naabu requires explicit ports');
            for (const p of ports) {
              const pc = await scope.checkHostPort(t.value, p);
              if (!pc.allowed) throw new ScopeViolation(`port ${p}: ${pc.reason}`);
            }
          }
        } else if (t.kind === 'dns') {
          const c = await scope.checkHost(t.value);
          if (!c.allowed) throw new ScopeViolation(c.reason);
        }
      }
      execution = this.deps.toolExecutions.create({ id: execId, taskId: task.id, toolName: adapter.name, action: 'run', command: [path.basename(binary), ...build.argv.map((a) => (/https?:\/\//.test(a) ? a : a))], createdByRole: sourceLabel, agentName, runId: context.session.runId ?? null });
      for (const [name, content] of Object.entries(build.files ?? {})) {
        const safe = path.basename(name);
        if (!safe || safe !== name) throw new Error('unsafe adapter workspace filename');
        fs.writeFileSync(path.join(workDir, safe), content, { mode: 0o600 });
      }
      const version = await probeVersion(binary, adapter.versionArgs);
      const cwd = adapter.name === 'semgrep' ? path.join(this.deps.paths.workspaceDir, task.id) : workDir;
      fs.mkdirSync(cwd, { recursive: true });
      const env: NodeJS.ProcessEnv = {};
      for (const k of ['PATH', 'Path', 'SystemRoot', 'SYSTEMROOT', 'WINDIR', 'ComSpec', 'PATHEXT', 'TEMP', 'TMP', 'TMPDIR', 'LANG', 'LC_ALL', 'TZ']) if (process.env[k] !== undefined) env[k] = process.env[k];
      env.HOME = workDir; env.USERPROFILE = workDir; env.NO_COLOR = '1'; env.FORCE_COLOR = '0';
      const timeoutMs = Math.max(5, Math.min(900, limits.externalToolTimeoutSeconds)) * 1000;
      const execResult = await new Promise<{ code: number | null; signal: NodeJS.Signals | null; stdout: string; stderr: string; timedOut: boolean; canceled: boolean; truncated: boolean; spawnError?: string }>((resolve) => {
        let stdout = ''; let stderr = ''; let outBytes = 0; let errBytes = 0; let timedOut = false; let canceled = false; let truncated = false; let settled = false;
        let timer: NodeJS.Timeout | undefined;
        let forceTimer: NodeJS.Timeout | undefined;
        let child: ReturnType<typeof spawn>;
        let onAbort: () => void = () => undefined;
        const finish = (res: { code: number | null; signal: NodeJS.Signals | null; spawnError?: string }) => {
          if (settled) return;
          settled = true;
          if (timer) clearTimeout(timer);
          if (forceTimer) clearTimeout(forceTimer);
          signal?.removeEventListener('abort', onAbort);
          resolve({ ...res, stdout, stderr, timedOut, canceled, truncated });
        };
        // Kill the process group and guarantee the promise settles even if an escaped/detached descendant keeps inherited stdio open.
        const stopTree = (kind: 'timeout' | 'cancel' | 'hardcap') => {
          if (kind === 'timeout') timedOut = true;
          else if (kind === 'cancel') canceled = true;
          else truncated = true;
          if (child) killTree(child);
          if (!forceTimer) {
            forceTimer = setTimeout(() => {
              try { child?.stdout?.destroy(); child?.stderr?.destroy(); } catch { /* ignore */ }
              finish({ code: null, signal: 'SIGKILL' });
            }, 1200);
            forceTimer.unref?.();
          }
        };
        try {
          child = spawn(binary, build.argv, { cwd, env, shell: false, detached: process.platform !== 'win32', stdio: ['ignore', 'pipe', 'pipe'], windowsHide: true });
        } catch (err) {
          resolve({ code: null, signal: null, stdout: '', stderr: '', timedOut: false, canceled: false, truncated: false, spawnError: (err as Error).message });
          return;
        }
        timer = setTimeout(() => stopTree('timeout'), timeoutMs);
        timer.unref?.();
        onAbort = () => stopTree('cancel');
        if (signal?.aborted) onAbort();
        else signal?.addEventListener('abort', onAbort, { once: true });
        child.stdout?.on('data', (c: Buffer) => {
          const total = outBytes + c.length;
          outBytes = total;
          if (stdout.length < MAX_OUTPUT) stdout += c.subarray(0, Math.max(0, MAX_OUTPUT - stdout.length)).toString('utf8');
          if (total > MAX_OUTPUT) truncated = true;
          if (total > MAX_OUTPUT_HARD) stopTree('hardcap');
        });
        child.stderr?.on('data', (c: Buffer) => {
          const total = errBytes + c.length;
          errBytes = total;
          if (stderr.length < 512 * 1024) stderr += c.subarray(0, Math.max(0, 512 * 1024 - stderr.length)).toString('utf8');
          if (total > MAX_OUTPUT) truncated = true;
          if (total > MAX_OUTPUT_HARD) stopTree('hardcap');
        });
        child.on('error', (err) => finish({ code: null, signal: null, spawnError: (err as Error).message }));
        child.on('close', (code, sig) => finish({ code, signal: sig }));
      });
      const durationMs = Date.now() - started;
      // ZAP baseline writes JSON report to file; use it when present.
      let parseSource = execResult.stdout;
      if (adapter.name === 'zap') {
        const rIdx = build.argv.indexOf('-J');
        const reportFile = rIdx >= 0 ? path.join(workDir, path.basename(build.argv[rIdx + 1] ?? 'zap-report.json')) : path.join(workDir, 'zap-report.json');
        if (fs.existsSync(reportFile)) parseSource = fs.readFileSync(reportFile, 'utf8');
      }
      let parsed: AdapterParsed;
      try {
        parsed = adapter.parse(parseSource, execResult.stderr, input);
      } catch (err) {
        parsed = { format: 'text', observations: [], assets: [], results: [], stats: {}, warnings: [`Adapter parser failed: ${(err as Error).message}`] };
      }
      const badJsonLines = Number(parsed.stats.badLines ?? 0);
      if (badJsonLines > 0 && !parsed.warnings.some((w) => /malformed/i.test(w))) parsed.warnings.push(`${badJsonLines} malformed JSON line(s) ignored`);
      if (execResult.truncated) parsed.warnings.push('Tool output exceeded capture cap; truncated preview preserved and raw output artifact is bounded.');
      // Scope post-filter observations.
      let droppedObservations = 0;
      const observations = [];
      for (const obs of parsed.observations) {
        if (obs.method === 'SOURCE') { observations.push(obs); continue; }
        let urlToCheck = obs.endpoint;
        let allowed = false;
        if (/^https?:\/\//i.test(urlToCheck)) { allowed = (await scope.checkUrl(urlToCheck)).allowed; }
        else if (/^[a-z0-9.-]+(:\d+)?(\/.*)?$/i.test(urlToCheck)) {
          // Host or host:port + path: validate with an http URL against scope.
          for (const scheme of ['https', 'http']) {
            try { const u = new URL(`${scheme}://${urlToCheck}`); if ((await scope.checkUrl(u.toString())).allowed) { urlToCheck = u.toString(); allowed = true; break; } } catch { /* ignore */ }
          }
        }
        if (allowed) observations.push({ ...obs, endpoint: urlToCheck });
        else { droppedObservations++; blocked.push({ url: obs.endpoint, reason: 'Out-of-scope result removed after adapter parse' }); }
      }
      // Scope post-filter assets.
      let droppedAssets = 0;
      const acceptedAssets: Array<{ type: string; value: string; name?: string; metadata?: Record<string, unknown> }> = [];
      for (const a of parsed.assets.slice(0, 500)) {
        let ok = false;
        if (a.type === 'domain' || a.type === 'ip') ok = (await scope.checkHost(a.value)).allowed;
        else if (a.type === 'endpoint') ok = /^https?:\/\//i.test(a.value) ? (await scope.checkUrl(a.value)).allowed : false;
        else if (a.type === 'service' || a.type === 'certificate') {
          const m = a.value.match(/^(.+?):(\d+)$/);
          if (m) ok = (await scope.checkHostPort(m[1]!.replace(/^\[|\]$/g, ''), Number(m[2]))).allowed;
        } else if (a.type === 'technology') ok = true;
        if (ok) acceptedAssets.push(a); else droppedAssets++;
      }
      for (const a of acceptedAssets) { try { this.deps.assets.upsert({ projectId: task.projectId, taskId: task.id, type: a.type, value: a.value, name: a.name, source: `adapter:${adapter.name}`, metadata: a.metadata ?? {} }); } catch { /* best effort */ } }
      // Scope post-filter normalized result rows too; raw unfiltered output stays in the audit artifact.
      let droppedResults = 0;
      const acceptedResults: Array<Record<string, unknown>> = [];
      for (const r of parsed.results.slice(0, 500)) {
        let allowed = true;
        let checked = false;
        const candidates = [r.url, r.uri, r.matchedAt, typeof r.endpoint === 'string' && /^https?:\/\//i.test(r.endpoint) ? r.endpoint : undefined].filter((x): x is string => typeof x === 'string' && /^https?:\/\//i.test(x));
        for (const u of candidates) {
          checked = true;
          if (!(await scope.checkUrl(u)).allowed) { allowed = false; break; }
        }
        if (!checked && typeof r.host === 'string' && r.host && !/^[a-z]+:\/\//i.test(r.host) && /^[a-z0-9:.\-\[\]]+$/i.test(r.host)) {
          const port = Number(r.port ?? 0);
          if (Number.isInteger(port) && port > 0 && port <= 65535) {
            checked = true;
            if (!(await scope.checkHostPort(r.host, port)).allowed) allowed = false;
          } else if (!r.ip && !/^\d+$/.test(String(r.host))) {
            checked = true;
            if (!(await scope.checkHost(r.host)).allowed) allowed = false;
          }
        }
        if (allowed) acceptedResults.push(r);
        else { droppedResults++; blocked.push({ url: String(r.url ?? r.uri ?? r.matchedAt ?? r.host ?? 'result'), reason: 'Out-of-scope result row removed after adapter parse' }); }
      }
      // Persist raw tool output as a hashed artifact with provenance.
      const artifactText = JSON.stringify({ tool: adapter.name, version, exitCode: execResult.code, timedOut: execResult.timedOut, canceled: execResult.canceled, argvSummary: build.summary, stdout: execResult.stdout.slice(0, MAX_OUTPUT), stderr: redactText(execResult.stderr.slice(0, 256 * 1024)), warnings: parsed.warnings });
      const artFile = path.join(this.deps.paths.evidenceDir, `tool-${execId}.json`);
      fs.writeFileSync(artFile, artifactText, { mode: 0o600 });
      const artifact = this.deps.tasks.addArtifact(task.id, {
        kind: 'tool_output', role: sourceLabel, agentName, sessionId: context.session.id, runId: context.session.runId ?? null,
        title: `${adapter.title} output — ${build.summary}`.slice(0, 200), contentType: 'application/json; charset=utf-8', filePath: artFile, sha256: sha256(artifactText), size: Buffer.byteLength(artifactText),
      });
      const status: ToolExecution['status'] = execResult.canceled ? 'canceled' : execResult.timedOut ? 'timeout' : execResult.spawnError ? 'failed' : (execResult.code === 0 || observations.length > 0 || acceptedResults.length > 0) ? 'completed' : 'failed';
      const errText = execResult.spawnError ? redactText(execResult.spawnError) : status === 'timeout' ? `Execution timed out after ${Math.round(timeoutMs / 1000)}s` : status === 'canceled' ? 'Canceled by operator/abort signal' : status === 'failed' ? redactText(execResult.stderr.split(/\r?\n/).filter(Boolean).slice(-3).join(' | ').slice(0, 500) || `Exit code ${execResult.code}`) : '';
      const summary = { tool: adapter.name, version, status, exitCode: execResult.code, durationMs, observations: observations.length, results: acceptedResults.length, assets: acceptedAssets.length, droppedObservations, droppedAssets, droppedResults, warnings: parsed.warnings, blocked };
      const finished = this.deps.toolExecutions.finish(execId, { status, exitCode: execResult.code, durationMs, error: errText, output: { summary, stats: parsed.stats, warnings: parsed.warnings, observations: observations.map((o) => ({ title: o.title, vulnClass: o.vulnClass, severity: o.severity ?? null, confidence: o.confidence ?? null, endpoint: o.endpoint, method: o.method ?? null, status: o.status ?? 'candidate', summary: o.summary.slice(0, 600) })), results: acceptedResults.slice(0, 200), blocked, artifactId: artifact.id }, artifactId: artifact.id });
      // Record coverage cells for candidate observations where possible.
      for (const o of observations.slice(0, 100)) {
        try {
          let endpointPath = o.endpoint;
          try { endpointPath = new URL(o.endpoint).pathname; } catch { /* host or source */ }
          this.deps.coverage.upsert({ taskId: task.id, runId: context.session.runId ?? null, endpoint: endpointPath.slice(0, 300), method: (o.method && o.method !== 'SOURCE' ? o.method : 'GET').toUpperCase(), vulnClass: o.vulnClass, identity: sourceLabel, source: `adapter:${adapter.name}`, status: o.status === 'candidate' ? 'candidate' : 'tested', result: `adapter:${adapter.name}`, notes: o.summary.slice(0, 400), evidenceTrafficIds: [], evidenceArtifactIds: [artifact.id] });
        } catch { /* ignore */ }
      }
      try {
        const ev = this.deps.tasks.addEvent(task.id, { type: 'tool_execution', level: status === 'completed' ? 'info' : 'warn', source: sourceLabel, message: `${adapter.title}: ${status} — ${observations.length} observation(s), ${parsed.results.length} result(s) in ${durationMs}ms (exit ${execResult.code ?? 'n/a'})`, data: { executionId: execId, tool: adapter.name, status, summary, artifactId: artifact.id, runId: context.session.runId ?? null } });
        this.deps.bus.emit('task.event', { taskId: task.id, event: ev });
      } catch { /* ignore */ }
      const data = { executionId: execId, tool: adapter.name, version, status, exitCode: execResult.code, durationMs, artifactId: artifact.id, summary, stats: parsed.stats, warnings: parsed.warnings, observations, results: acceptedResults.slice(0, 100), blocked, outOfScopeDropped: droppedObservations + droppedAssets + droppedResults };
      const lines = [
        `${adapter.title} ${version} — ${status} (exit ${execResult.code ?? 'n/a'}, ${durationMs}ms)`,
        `Execution-ID: ${execId} | Raw-output Artifact-ID: ${artifact.id}`,
        `Summary: ${observations.length} observation(s) (${observations.filter((o) => o.status === 'candidate').length} candidate lead(s)), ${acceptedResults.length} parsed result(s), ${acceptedAssets.length} asset(s), ${droppedObservations + droppedAssets + droppedResults} out-of-scope/unsupported item(s) dropped.`,
        ...(parsed.warnings.length ? [`Warnings: ${parsed.warnings.join(' | ')}`] : []),
        ...(errText ? [`Error: ${errText}`] : []),
        ...(blocked.length ? [`Scope blocks (${blocked.length}): ${blocked.slice(0, 5).map((b) => b.url).join(', ')}`] : []),
        observations.length ? `Observations JSON:\n${JSON.stringify(observations.slice(0, 30), null, 2).slice(0, 30000)}` : 'No normalized observations.',
        observations.some((o) => o.status === 'candidate') ? 'External scanner matches are LEADS, not confirmed findings. Independently validate each in-scope finding with fresh evidence before submitting/saving; cite the raw output Artifact-ID and fresh traffic IDs.' : '',
      ].filter(Boolean);
      return { ok: status !== 'failed' && status !== 'timeout' && status !== 'canceled', text: lines.join('\n'), data, error: errText || undefined };
    } catch (err) {
      if (err instanceof ScopeViolation) {
        try { this.deps.toolExecutions.finish(execId, { status: 'blocked', error: err.message }); } catch { /* ignore */ }
        return { ok: false, text: `SCOPE VIOLATION — external tool execution blocked: ${err.message}`, error: err.message, data: { scopeViolation: true } };
      }
      const msg = redactText((err as Error).message);
      if (execution) { try { this.deps.toolExecutions.finish(execId, { status: 'failed', error: msg, durationMs: Date.now() - started }); } catch { /* ignore */ } }
      return { ok: false, text: `ERROR: external tool ${adapter.name} failed: ${msg}`, error: msg };
    } finally {
      await cleanup();
    }
  }
}

export function adapterToolSchema(): string[] { return ADAPTERS.map((a) => a.name); }
