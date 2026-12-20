import fs from 'node:fs';
import path from 'node:path';
import { spawn } from 'node:child_process';
import { defaultDataDir, packageRoot, runtimePaths, ensureRuntimeDirs } from '../server/config.js';
import { VERSION } from '../shared/types.js';

export class ApiError extends Error {
  constructor(
    public readonly status: number,
    message: string,
    public readonly code = 'error',
    public readonly details?: unknown,
  ) {
    super(message);
  }
}

export interface CliOptions {
  url?: string;
  dataDir?: string;
  json?: boolean;
  port?: number;
  host?: string;
}

export interface ClientContext {
  dataDir: string;
  url: string;
  token: string;
}

export function resolveDataDir(opts: CliOptions): string {
  return path.resolve(opts.dataDir || defaultDataDir());
}

export function readToken(dataDir: string): string {
  if (process.env.PROOFHOUND_API_TOKEN) return process.env.PROOFHOUND_API_TOKEN.trim();
  const file = runtimePaths(dataDir).apiTokenFile;
  try {
    return fs.readFileSync(file, 'utf8').trim();
  } catch {
    return '';
  }
}

export function resolveUrl(opts: CliOptions, dataDir: string): string {
  if (opts.url) return opts.url.replace(/\/+$/, '');
  if (process.env.PROOFHOUND_URL) return process.env.PROOFHOUND_URL.replace(/\/+$/, '');
  const infoFile = runtimePaths(dataDir).serverInfoFile;
  try {
    const info = JSON.parse(fs.readFileSync(infoFile, 'utf8')) as { url?: string };
    if (info.url) return info.url.replace(/\/+$/, '');
  } catch {
    /* fall through */
  }
  const port = Number(opts.port || process.env.PROOFHOUND_PORT || 4310);
  const host = opts.host || '127.0.0.1';
  return `http://${host}:${port}`;
}

async function ping(url: string, timeoutMs = 1500): Promise<boolean> {
  try {
    const res = await fetch(`${url}/api/health`, { signal: AbortSignal.timeout(timeoutMs) });
    if (!res.ok) return false;
    const j = (await res.json()) as { status?: string; version?: string };
    return j.status === 'ok';
  } catch {
    return false;
  }
}

export async function waitForHealth(url: string, timeoutMs = 20000): Promise<boolean> {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    if (await ping(url, 800)) return true;
    await new Promise((r) => setTimeout(r, 200));
  }
  return false;
}

export function tailFile(file: string, lines = 20): string {
  try {
    const text = fs.readFileSync(file, 'utf8').trim().split('\n');
    return text.slice(-lines).join('\n');
  } catch {
    return '';
  }
}

export interface StartDaemonOptions {
  dataDir: string;
  url: string;
  host?: string;
  port?: number;
}

/** Start the server as a detached background process (cross-platform). */
export async function startDaemon(opts: StartDaemonOptions): Promise<{ started: boolean; pid?: number; alreadyRunning: boolean; logFile: string }> {
  const dataDir = path.resolve(opts.dataDir);
  const paths = runtimePaths(dataDir);
  ensureRuntimeDirs(paths);
  const logFile = path.join(paths.logsDir, 'server.log');
  if (await ping(opts.url, 1200)) return { started: false, alreadyRunning: true, logFile };
  let parsed: URL;
  try {
    parsed = new URL(opts.url);
  } catch {
    throw new Error(`Invalid server URL: ${opts.url}`);
  }
  const host = opts.host || parsed.hostname.replace(/^\[|\]$/g, '');
  const port = opts.port ?? Number(parsed.port || (parsed.protocol === 'https:' ? 443 : 80));
  if (!['127.0.0.1', 'localhost', '::1', '0.0.0.0', '::'].includes(host)) {
    throw new Error(`ProofHound server is not reachable at ${opts.url} and cannot be auto-started for non-local host "${host}". Start it manually or check --url.`);
  }
  const bin = path.join(packageRoot(), 'bin', 'proofhound.js');
  const fd = fs.openSync(logFile, 'a');
  fs.writeSync(fd, `\n[${new Date().toISOString()}] starting proofhound server on ${host}:${port} (data: ${dataDir})\n`);
  const child = spawn(process.execPath, [bin, 'serve', '--host', host, '--port', String(port), '--data-dir', dataDir, '--quiet'], {
    detached: true,
    stdio: ['ignore', fd, fd],
    windowsHide: true,
    cwd: dataDir,
    env: { ...process.env, PROOFHOUND_HOME: dataDir },
  });
  child.unref();
  fs.closeSync(fd);
  const ok = await waitForHealth(opts.url, 25000);
  if (!ok) {
    const tail = tailFile(logFile, 15);
    throw new Error(`ProofHound server did not become ready at ${opts.url}.${tail ? `\nRecent log output:\n${tail}` : ''}`);
  }
  return { started: true, pid: child.pid, alreadyRunning: false, logFile };
}

export async function stopDaemon(url: string, token: string): Promise<boolean> {
  try {
    const res = await fetch(`${url}/api/system/shutdown`, { method: 'POST', headers: { authorization: `Bearer ${token}`, 'content-type': 'application/json' }, body: '{}' });
    if (!res.ok) return false;
  } catch {
    return false;
  }
  const deadline = Date.now() + 15000;
  while (Date.now() < deadline) {
    if (!(await ping(url, 600))) return true;
    await new Promise((r) => setTimeout(r, 250));
  }
  return false;
}

export class ApiClient {
  constructor(readonly ctx: ClientContext) {}

  async request<T = unknown>(method: string, apiPath: string, body?: unknown, opts: { timeoutMs?: number; raw?: boolean; headers?: Record<string, string> } = {}): Promise<T> {
    const url = `${this.ctx.url}${apiPath}`;
    const headers: Record<string, string> = { accept: 'application/json', ...(opts.headers ?? {}) };
    if (this.ctx.token) headers.authorization = `Bearer ${this.ctx.token}`;
    const init: RequestInit = { method, headers, signal: AbortSignal.timeout(opts.timeoutMs ?? 120000) };
    if (body !== undefined) {
      headers['content-type'] = 'application/json';
      init.body = JSON.stringify(body);
    }
    let res: Response;
    try {
      res = await fetch(url, init);
    } catch (err) {
      const e = err as Error & { cause?: { code?: string; message?: string } };
      throw new ApiError(0, `Cannot reach ProofHound server at ${this.ctx.url}: ${e.cause?.code || e.cause?.message || e.message}`);
    }
    if (opts.raw) {
      if (!res.ok) return this.handleError(res) as Promise<T>;
      return res as unknown as T;
    }
    const text = await res.text();
    let data: unknown = null;
    try {
      data = text ? JSON.parse(text) : null;
    } catch {
      data = text;
    }
    if (!res.ok) {
      const errObj = (data as { error?: { message?: string; code?: string; details?: unknown } } | null)?.error;
      throw new ApiError(res.status, errObj?.message || `HTTP ${res.status}`, errObj?.code || 'error', errObj?.details);
    }
    return data as T;
  }

  private async handleError(res: Response): Promise<never> {
    let message = `HTTP ${res.status}`;
    let code = 'error';
    let details: unknown;
    try {
      const j = (await res.json()) as { error?: { message?: string; code?: string; details?: unknown } };
      if (j.error) {
        message = j.error.message || message;
        code = j.error.code || code;
        details = j.error.details;
      }
    } catch {
      /* ignore */
    }
    throw new ApiError(res.status, message, code, details);
  }

  get<T = unknown>(apiPath: string, opts: { timeoutMs?: number } = {}): Promise<T> {
    return this.request<T>('GET', apiPath, undefined, opts);
  }
  post<T = unknown>(apiPath: string, body: unknown = {}, opts: { timeoutMs?: number } = {}): Promise<T> {
    return this.request<T>('POST', apiPath, body, opts);
  }
  patch<T = unknown>(apiPath: string, body: unknown = {}, opts: { timeoutMs?: number } = {}): Promise<T> {
    return this.request<T>('PATCH', apiPath, body, opts);
  }
  put<T = unknown>(apiPath: string, body: unknown = {}, opts: { timeoutMs?: number } = {}): Promise<T> {
    return this.request<T>('PUT', apiPath, body, opts);
  }
  delete<T = unknown>(apiPath: string): Promise<T> {
    return this.request<T>('DELETE', apiPath);
  }

  /** Stream Server-Sent Events from an authenticated endpoint. */
  async *sse(apiPath: string, signal?: AbortSignal): AsyncGenerator<{ event: string; data: unknown }> {
    const headers: Record<string, string> = { accept: 'text/event-stream' };
    if (this.ctx.token) headers.authorization = `Bearer ${this.ctx.token}`;
    const res = await fetch(`${this.ctx.url}${apiPath}`, { headers, signal });
    if (!res.ok || !res.body) throw new ApiError(res.status, `SSE connection failed (HTTP ${res.status})`);
    const reader = res.body.getReader();
    const decoder = new TextDecoder();
    let buffer = '';
    try {
      while (true) {
        const { done, value } = await reader.read();
        if (done) break;
        buffer += decoder.decode(value, { stream: true }).replace(/\r\n/g, '\n');
        let idx: number;
        while ((idx = buffer.indexOf('\n\n')) >= 0) {
          const block = buffer.slice(0, idx);
          buffer = buffer.slice(idx + 2);
          let event = 'message';
          const dataLines: string[] = [];
          for (const line of block.split('\n')) {
            if (line.startsWith(':')) continue;
            if (line.startsWith('event:')) event = line.slice(6).trim();
            else if (line.startsWith('data:')) dataLines.push(line.slice(5).trimStart());
          }
          if (!dataLines.length) continue;
          let data: unknown = dataLines.join('\n');
          try {
            data = JSON.parse(String(data));
          } catch {
            /* keep string */
          }
          yield { event, data };
        }
      }
    } finally {
      try {
        reader.releaseLock();
      } catch {
        /* ignore */
      }
    }
  }
}

/** Ensure the server is running (auto-starting a local daemon when needed) and return an authenticated client. */
export async function getClient(opts: CliOptions): Promise<ApiClient> {
  const dataDir = resolveDataDir(opts);
  const url = resolveUrl(opts, dataDir);
  let token = readToken(dataDir);
  const alive = await ping(url, 1200);
  if (!alive) {
    const parsed = new URL(url);
    const localHosts = ['127.0.0.1', 'localhost', '::1', '[::1]'];
    if (!localHosts.includes(parsed.hostname) && !process.env.PROOFHOUND_NO_AUTOSTART) {
      throw new ApiError(0, `ProofHound server is not reachable at ${url}.`);
    }
    if (!process.env.PROOFHOUND_NO_AUTOSTART) {
      const started = await startDaemon({ dataDir, url });
      if (started.started) {
        process.stderr.write(`ProofHound server was not running; started it at ${url}\n`);
      }
      token = readToken(dataDir);
    }
  }
  if (!token) {
    throw new ApiError(0, `No API token found. Expected ${runtimePaths(dataDir).apiTokenFile} (or set PROOFHOUND_API_TOKEN / use --data-dir to point at the server's data directory).`);
  }
  return new ApiClient({ dataDir, url, token });
}

export { VERSION };
