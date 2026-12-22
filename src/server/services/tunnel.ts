import fs from 'node:fs';
import path from 'node:path';
import { spawn, type ChildProcess } from 'node:child_process';
import type { Task, TaskReachability } from '../../shared/types.js';
import { redactText } from '../crypto.js';
import type { EventBus } from '../events.js';
import type { ReachabilityRepo } from '../repositories/reachability.js';
import type { SettingsRepo } from '../repositories/settings.js';
import type { TaskRepo } from '../repositories/tasks.js';

export interface TunnelProvisionerOptions {
  reachability: ReachabilityRepo;
  settings: SettingsRepo;
  tasks: TaskRepo;
  bus: EventBus;
  /** Local port where DRIFT serves /oast/callback/* (may be 0 before HTTP bind; read dynamically). */
  port: () => number;
  env?: NodeJS.ProcessEnv;
  timeoutMs?: number;
}

interface TunnelRuntime {
  taskId: string;
  method: 'cloudflared' | 'ngrok';
  url: string;
  child: ChildProcess;
  stopping: boolean;
  exited: Promise<void>;
}

interface StartExternalResult {
  url: string;
  child: ChildProcess;
  exited: Promise<void>;
}

export const BLIND_CHANNEL_CLASSES = ['ssrf', 'xxe', 'command_injection', 'ssti', 'xss', 'sqli'];

export function isLocalTarget(target: string): boolean {
  const raw = String(target ?? '').trim();
  if (!raw) return true;
  let host = '';
  try {
    const url = new URL(/^[a-z][a-z0-9+.-]*:\/\//i.test(raw) ? raw : `http://${raw}`);
    host = url.hostname.toLowerCase();
  } catch {
    host = raw.toLowerCase().replace(/^\[|\]$/g, '').split('/')[0]?.split(':')[0] ?? '';
  }
  if (!host) return true;
  if (host === 'localhost' || host.endsWith('.localhost')) return true;
  if (host === '127.0.0.1' || host === '0.0.0.0' || host === '::1' || host === '[::1]') return true;
  if (/^127\.\d{1,3}\.\d{1,3}\.\d{1,3}$/.test(host)) return true;
  return false;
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

export function resolveTunnelBinary(names: string[], envKeys: string[], env: NodeJS.ProcessEnv = process.env): string | null {
  const ext = process.platform === 'win32' ? ['.exe', '.cmd', '.bat', ''] : [''];
  for (const key of envKeys) {
    const explicit = String(env[key] ?? '').trim();
    if (explicit) {
      if (isExecutable(explicit)) return explicit;
      return null; // explicit override configured but unusable; never silently fall through PATH
    }
  }
  for (const dir of String(env.PATH ?? '').split(path.delimiter).filter(Boolean)) {
    for (const name of names) {
      for (const e of ext) {
        const candidate = path.join(dir, name + e);
        if (isExecutable(candidate)) return candidate;
      }
    }
  }
  return null;
}

function cleanTunnelEnv(base: NodeJS.ProcessEnv): NodeJS.ProcessEnv {
  const keep = ['PATH', 'Path', 'HOME', 'USERPROFILE', 'HOMEDRIVE', 'HOMEPATH', 'SystemRoot', 'SYSTEMROOT', 'WINDIR', 'windir', 'COMSPEC', 'ComSpec', 'PATHEXT', 'APPDATA', 'LOCALAPPDATA', 'PROGRAMDATA', 'PROGRAMFILES', 'PROGRAMFILES(X86)', 'TEMP', 'TMP', 'TMPDIR', 'LANG', 'LC_ALL', 'TZ'];
  const env: NodeJS.ProcessEnv = {};
  for (const k of keep) if (base[k] !== undefined) env[k] = base[k];
  return env;
}

function killTree(child: ChildProcess): void {
  try {
    if (process.platform !== 'win32' && child.pid) {
      try { process.kill(-child.pid, 'SIGKILL'); return; } catch { /* fall through */ }
    }
    child.kill('SIGKILL');
  } catch { /* ignore */ }
}

function parseHttpUrl(candidate: string): URL | null {
  try {
    const u = new URL(candidate.replace(/[),.;'"\]]+$/g, ''));
    if (u.protocol !== 'https:') return null;
    if (u.username || u.password) return null;
    if (!u.hostname || u.hostname.includes('..')) return null;
    return u;
  } catch { return null; }
}

export function parseCloudflaredUrl(text: string): string | null {
  const matches = text.match(/https:\/\/[a-z0-9][a-z0-9.-]*\.trycloudflare\.com/ig) ?? [];
  for (const m of matches) {
    const u = parseHttpUrl(m);
    if (u && /^[a-z0-9][a-z0-9-]*\.trycloudflare\.com$/i.test(u.hostname)) return u.origin;
  }
  return null;
}

export function parseNgrokUrl(text: string): string | null {
  const candidates: string[] = [];
  for (const line of text.split(/\r?\n/)) {
    const trimmed = line.trim();
    if (!trimmed) continue;
    if (trimmed.startsWith('{')) {
      try {
        const obj = JSON.parse(trimmed) as Record<string, unknown>;
        if (typeof obj.url === 'string') candidates.push(obj.url);
        if (typeof obj.addr === 'string' && /^https:\/\//i.test(obj.addr)) candidates.push(obj.addr);
      } catch { /* fall through to regex */ }
    }
    for (const m of trimmed.matchAll(/https:\/\/[a-z0-9][a-z0-9.-]*\.ngrok(?:-free)?\.(?:app|dev|io)/ig)) candidates.push(m[0]);
  }
  for (const c of candidates) {
    const u = parseHttpUrl(c);
    if (u && /^[a-z0-9][a-z0-9-]*(?:\.[a-z0-9-]+)*\.ngrok(?:-free)?\.(?:app|dev|io)$/i.test(u.hostname)) return u.origin;
  }
  return null;
}

/**
 * Automatic OAST reachability provisioner. For non-local targets it tries:
 *  1) cloudflared quick tunnel (`cloudflared tunnel --url http://localhost:<port>`),
 *  2) ngrok agent (`ngrok http <port> --log stdout --log-format json`) when NGROK_AUTHTOKEN is set,
 *  3) manual fallback to settings.oastPublicUrl / DRIFT_OAST_PUBLIC_URL, otherwise an explicit
 *     capability_degraded event and persisted degraded metadata (never silent inconclusive results).
 * Child processes run confined (fixed argv, shell:false, isolated env, bounded output, process-group kill).
 */
export class TunnelProvisioner {
  private readonly runtimes = new Map<string, TunnelRuntime>();
  private readonly inflight = new Map<string, Promise<TaskReachability>>();

  constructor(private readonly opts: TunnelProvisionerOptions) {}

  private env(): NodeJS.ProcessEnv { return this.opts.env ?? process.env; }

  private timeoutMs(): number {
    const raw = this.opts.timeoutMs ?? Number(this.env().DRIFT_TUNNEL_TIMEOUT_MS ?? 20000);
    return Math.max(200, Math.min(120000, Number.isFinite(raw) ? raw : 20000));
  }

  get(taskId: string): TaskReachability | null { return this.opts.reachability.get(taskId); }

  isLocal(task: Task): boolean { return isLocalTarget(task.target); }

  async ensureForTask(task: Task): Promise<TaskReachability> {
    const existing = this.inflight.get(task.id);
    if (existing) return existing;
    const promise = this.doEnsure(task).finally(() => this.inflight.delete(task.id));
    this.inflight.set(task.id, promise);
    return promise;
  }

  private async doEnsure(task: Task): Promise<TaskReachability> {
    if (isLocalTarget(task.target)) {
      const cur = this.opts.reachability.get(task.id);
      if (cur && cur.method === 'local' && cur.status === 'local') return cur;
      return this.opts.reachability.upsert(task.id, { method: 'local', status: 'local', publicUrl: null, publicUrlConfigured: false, failureReason: '' });
    }
    const live = this.runtimes.get(task.id);
    if (live && !live.stopping && live.child.exitCode === null) {
      const cur = this.opts.reachability.get(task.id);
      if (cur && cur.status === 'ready' && cur.publicUrl === live.url) return cur;
      await this.stop(task.id);
    }
    const settings = this.opts.settings.get();
    const env = this.env();
    const failures: string[] = [];
    const autoTunnel = settings.oastAutoTunnel !== false && settings.oastEnabled !== false;
    if (!autoTunnel) {
      failures.push(settings.oastEnabled === false ? 'OAST collaborator disabled by settings (oastEnabled=false)' : 'automatic tunnel provisioning disabled by settings (oastAutoTunnel=false)');
    } else {
      const cloudflared = resolveTunnelBinary(['cloudflared'], ['DRIFT_TOOL_CLOUDFLARED_PATH', 'DRIFT_CLOUDFLARED_PATH'], env);
      if (cloudflared) {
        try {
          const result = await this.startExternal(task.id, 'cloudflared', cloudflared, ['tunnel', '--url', `http://localhost:${this.opts.port()}`], cleanTunnelEnv(env), parseCloudflaredUrl);
          this.registerRuntime(task.id, 'cloudflared', result);
          const row = this.opts.reachability.upsert(task.id, { method: 'cloudflared', status: 'ready', publicUrl: result.url, publicUrlConfigured: true, failureReason: '' });
          this.emitProvisioned(task, row);
          return row;
        } catch (err) {
          failures.push(`cloudflared failed: ${(err as Error).message}`);
        }
      } else {
        failures.push('cloudflared unavailable (binary not found on PATH or DRIFT_TOOL_CLOUDFLARED_PATH)');
      }
      const ngrokToken = String(env.NGROK_AUTHTOKEN ?? '').trim();
      if (ngrokToken) {
        const ngrok = resolveTunnelBinary(['ngrok'], ['DRIFT_TOOL_NGROK_PATH', 'DRIFT_NGROK_PATH'], env);
        if (ngrok) {
          const childEnv = { ...cleanTunnelEnv(env), NGROK_AUTHTOKEN: ngrokToken };
          try {
            const result = await this.startExternal(task.id, 'ngrok', ngrok, ['http', String(this.opts.port()), '--log', 'stdout', '--log-format', 'json'], childEnv, parseNgrokUrl, [ngrokToken]);
            this.registerRuntime(task.id, 'ngrok', result);
            const row = this.opts.reachability.upsert(task.id, { method: 'ngrok', status: 'ready', publicUrl: result.url, publicUrlConfigured: true, failureReason: '' });
            this.emitProvisioned(task, row);
            return row;
          } catch (err) {
            failures.push(`ngrok failed: ${(err as Error).message}`);
          }
        } else {
          failures.push('NGROK_AUTHTOKEN is set but ngrok binary is unavailable');
        }
      } else {
        failures.push('ngrok unavailable (NGROK_AUTHTOKEN not set)');
      }
    }
    const manualRaw = String(settings.oastPublicUrl || env.DRIFT_OAST_PUBLIC_URL || '').trim();
    if (manualRaw) {
      let manual: URL | null = null;
      try { manual = new URL(manualRaw); } catch { manual = null; }
      if (manual && ['http:', 'https:'].includes(manual.protocol) && !manual.username && !manual.password) {
        const normalized = manualRaw.replace(/\/+$/, '');
        const row = this.opts.reachability.upsert(task.id, { method: 'manual', status: 'configured', publicUrl: normalized, publicUrlConfigured: true, failureReason: failures.join('; ') });
        this.emitProvisioned(task, row);
        return row;
      }
      failures.push('configured manual oastPublicUrl is not a valid http(s) URL without embedded credentials');
    } else {
      failures.push('no manual oastPublicUrl or DRIFT_OAST_PUBLIC_URL configured');
    }
    const reason = failures.join('; ');
    const row = this.opts.reachability.upsert(task.id, { method: 'manual', status: 'degraded', publicUrl: null, publicUrlConfigured: false, failureReason: reason });
    this.emitDegraded(task, row);
    return row;
  }

  private registerRuntime(taskId: string, method: 'cloudflared' | 'ngrok', result: StartExternalResult): void {
    const runtime: TunnelRuntime = { taskId, method, url: result.url, child: result.child, stopping: false, exited: result.exited };
    this.runtimes.set(taskId, runtime);
    void result.exited.then(() => {
      if (runtime.stopping || this.runtimes.get(taskId) !== runtime) return;
      this.runtimes.delete(taskId);
      const cur = this.opts.reachability.get(taskId);
      if (cur && cur.status === 'ready' && cur.publicUrl === runtime.url) {
        const reason = `${method} process exited unexpectedly (code ${result.child.exitCode ?? 'n/a'}${result.child.signalCode ? `, signal ${result.child.signalCode}` : ''})`;
        const degraded = this.opts.reachability.upsert(taskId, { method, status: 'degraded', publicUrl: null, publicUrlConfigured: false, failureReason: reason });
        const task = this.opts.tasks.get(taskId);
        if (task) this.emitDegraded(task, degraded);
      }
    });
  }

  private emitProvisioned(task: Task, row: TaskReachability): void {
    if (!this.opts.tasks.get(task.id)) return;
    const message = row.method === 'manual'
      ? `OAST reachability configured manually: ${row.publicUrl}${row.failureReason ? ` (fallback after: ${row.failureReason})` : ''}`
      : `OAST public reachability provisioned via ${row.method}: ${row.publicUrl}`;
    const ev = this.opts.tasks.addEvent(task.id, { type: 'tunnel_provisioned', level: 'info', source: 'tunnel', message, data: { method: row.method, status: row.status, publicUrl: row.publicUrl, publicUrlConfigured: row.publicUrlConfigured, failureReason: row.failureReason || null } });
    this.opts.bus.emit('task.event', { taskId: task.id, event: ev });
  }

  private emitDegraded(task: Task, row: TaskReachability): void {
    if (!this.opts.tasks.get(task.id)) return;
    const detail = row.failureReason || 'no public callback URL available';
    const message = `Capability degraded: no public OAST callback URL is available for this non-local target (${detail}). Blind-channel vulnerability classes (${BLIND_CHANNEL_CLASSES.join(', ')}) may remain inconclusive without a public URL; configure oastPublicUrl / DRIFT_OAST_PUBLIC_URL, install cloudflared, or provide NGROK_AUTHTOKEN to restore reachability.`;
    const data = {
      capability: 'oast_public_reachability', method: row.method, status: row.status, publicUrlConfigured: row.publicUrlConfigured,
      failureReason: detail, affectedClasses: BLIND_CHANNEL_CLASSES,
      guidance: 'Configure settings.oastPublicUrl or DRIFT_OAST_PUBLIC_URL to a reverse proxy forwarding /oast/callback/*, install cloudflared on PATH, or set NGROK_AUTHTOKEN with the ngrok CLI.',
    };
    const ev = this.opts.tasks.addEvent(task.id, { type: 'capability_degraded', level: 'warn', source: 'tunnel', message, data });
    this.opts.bus.emit('task.event', { taskId: task.id, event: ev });
    this.opts.bus.emit('capability.degraded', { taskId: task.id, ...data });
  }

  private startExternal(
    taskId: string,
    method: 'cloudflared' | 'ngrok',
    binary: string,
    args: string[],
    env: NodeJS.ProcessEnv,
    parse: (text: string) => string | null,
    redactSecrets: string[] = [],
  ): Promise<StartExternalResult> {
    void taskId;
    const timeoutMs = this.timeoutMs();
    return new Promise<StartExternalResult>((resolve, reject) => {
      let child: ChildProcess;
      try {
        child = spawn(binary, args, { shell: false, detached: process.platform !== 'win32', stdio: ['ignore', 'pipe', 'pipe'], windowsHide: true, env });
      } catch (err) {
        reject(new Error(`could not spawn ${method}: ${(err as Error).message}`));
        return;
      }
      let output = '';
      let settled = false;
      let resolveExited!: () => void;
      const exited = new Promise<void>((r) => { resolveExited = r; });
      let exitResolved = false;
      const markExited = () => { if (!exitResolved) { exitResolved = true; resolveExited(); } };
      const snippet = () => {
        const clean = redactText(output, redactSecrets).replace(/NGROK_AUTHTOKEN\S*/gi, '[REDACTED]').replace(/\s+/g, ' ').trim();
        return clean ? `; output: ${clean.slice(-240)}` : '';
      };
      const timer = setTimeout(() => {
        if (settled) return;
        settled = true;
        killTree(child);
        reject(new Error(`${method} did not report a public URL within ${timeoutMs}ms${snippet()}`));
      }, timeoutMs);
      timer.unref?.();
      const fail = (message: string) => {
        if (settled) return;
        settled = true;
        clearTimeout(timer);
        killTree(child);
        reject(new Error(`${message}${snippet()}`));
      };
      const onData = (chunk: Buffer) => {
        output += chunk.toString('utf8');
        if (output.length > 65536) output = output.slice(-65536);
        if (settled) return;
        const url = parse(output);
        if (url) {
          settled = true;
          clearTimeout(timer);
          resolve({ url, child, exited });
        }
      };
      child.stdout?.on('data', onData);
      child.stderr?.on('data', onData);
      child.on('error', (err) => fail(`${method} process error: ${err.message}`));
      child.on('exit', (code, signal) => {
        markExited();
        fail(`${method} exited before reporting a public URL (code ${code ?? 'n/a'}${signal ? `, signal ${signal}` : ''})`);
      });
      child.on('close', () => markExited());
    });
  }

  async stop(taskId: string): Promise<void> {
    const runtime = this.runtimes.get(taskId);
    if (!runtime) return;
    runtime.stopping = true;
    this.runtimes.delete(taskId);
    if (runtime.child.exitCode === null) killTree(runtime.child);
    await Promise.race([runtime.exited, new Promise<void>((resolve) => { const t = setTimeout(resolve, 1500); t.unref?.(); })]);
  }

  async stopAll(): Promise<void> {
    const ids = [...this.runtimes.keys()];
    await Promise.allSettled(ids.map((id) => this.stop(id)));
  }

  async closeAll(): Promise<void> { await this.stopAll(); }

  activeTaskIds(): string[] { return [...this.runtimes.keys()]; }
}
