import net from 'node:net';
import tls from 'node:tls';

/**
 * Controlled raw HTTP transport used by protocol-level differential probes (request smuggling).
 * It intentionally bypasses the normal HTTP client (which normalizes headers/connection reuse) so
 * a probe can send an exact byte sequence over one pinned-IP connection. It still requires a
 * caller-validated pinned address from ScopeEngine, never performs DNS resolution itself, enforces
 * byte caps/timeouts and exposes no shell or arbitrary network target selection.
 */
export interface RawHttpConnectionOptions {
  host: string;
  port: number;
  /** Address validated by ScopeEngine.checkUrl; the socket connects only to this IP. */
  pinnedAddress?: string;
  tls?: boolean;
  servername?: string;
  rejectUnauthorized?: boolean;
  timeoutMs?: number;
  maxResponseBytes?: number;
  signal?: AbortSignal;
}

export interface RawHttpReadResult {
  data: Buffer;
  firstByteMs: number | null;
  durationMs: number;
  truncated: boolean;
  ended: boolean;
  error: string | null;
}

export interface ParsedRawResponse {
  status: number | null;
  statusLine: string;
  headers: Record<string, string>;
  body: string;
  raw: string;
}

export function parseRawHttpResponses(raw: string): ParsedRawResponse[] {
  const text = String(raw ?? '');
  const out: ParsedRawResponse[] = [];
  let offset = 0;
  while (offset < text.length && out.length < 12) {
    while (offset < text.length && (text[offset] === '\r' || text[offset] === '\n')) offset++;
    if (offset >= text.length) break;
    if (!/^HTTP\/1\.[01]\s+\d{3}/.test(text.slice(offset, offset + 16))) {
      const next = text.indexOf('HTTP/1.', offset);
      if (next < 0) break;
      const lineStart = next > 0 && (text[next - 1] === '\n' || text[next - 1] !== undefined) ? next : next;
      if (lineStart <= offset) break;
      offset = lineStart;
      if (!/^HTTP\/1\.[01]\s+\d{3}/.test(text.slice(offset, offset + 16))) break;
    }
    const lineEnd = text.indexOf('\n', offset);
    if (lineEnd < 0) break;
    const statusLine = text.slice(offset, lineEnd).replace(/\r$/, '');
    const m = statusLine.match(/^HTTP\/1\.[01]\s+(\d{3})/);
    if (!m) { offset = lineEnd + 1; continue; }
    const headerEndCrlf = text.indexOf('\r\n\r\n', offset);
    const headerEndLf = text.indexOf('\n\n', offset);
    let headerEnd = -1; let bodyStart = -1;
    if (headerEndCrlf >= 0 && (headerEndLf < 0 || headerEndCrlf <= headerEndLf)) { headerEnd = headerEndCrlf; bodyStart = headerEndCrlf + 4; }
    else if (headerEndLf >= 0) { headerEnd = headerEndLf; bodyStart = headerEndLf + 2; }
    if (headerEnd < 0) {
      const rest = text.slice(offset);
      out.push({ status: Number(m[1]), statusLine, headers: {}, body: '', raw: rest });
      break;
    }
    const headerText = text.slice(offset, headerEnd);
    const headers: Record<string, string> = {};
    for (const line of headerText.split(/\r?\n/).slice(1)) {
      const idx = line.indexOf(':');
      if (idx > 0) headers[line.slice(0, idx).trim().toLowerCase()] = line.slice(idx + 1).trim();
    }
    const contentLengthHeader = headers['content-length'];
    const contentLength = contentLengthHeader !== undefined && /^\d+$/.test(contentLengthHeader) ? Number(contentLengthHeader) : null;
    let nextOffset: number;
    let body: string;
    if (/chunked/i.test(headers['transfer-encoding'] ?? '')) {
      let pos = bodyStart;
      const bodyParts: string[] = [];
      while (pos < text.length) {
        const lineEnd = text.indexOf('\n', pos);
        if (lineEnd < 0) { pos = text.length; break; }
        const sizeLine = text.slice(pos, lineEnd).replace(/\r$/, '').split(';')[0]!.trim();
        const size = parseInt(sizeLine, 16);
        pos = lineEnd + 1;
        if (!Number.isFinite(size)) break;
        if (size === 0) {
          // consume trailing headers/blank line
          const trailerEndCrlf = text.indexOf('\r\n\r\n', pos - 2);
          if (trailerEndCrlf >= 0) pos = trailerEndCrlf + 4;
          else {
            const trailerEndLf = text.indexOf('\n\n', pos);
            pos = trailerEndLf >= 0 ? trailerEndLf + 2 : Math.min(text.length, pos + 2);
          }
          break;
        }
        bodyParts.push(text.slice(pos, pos + size));
        pos += size;
        if (text[pos] === '\r' && text[pos + 1] === '\n') pos += 2;
        else if (text[pos] === '\n') pos += 1;
      }
      body = bodyParts.join('');
      nextOffset = pos;
    } else if (contentLength !== null) {
      const end = bodyStart + contentLength;
      body = text.slice(bodyStart, Math.min(text.length, end));
      nextOffset = Math.min(text.length, end);
    } else {
      body = text.slice(bodyStart);
      nextOffset = text.length;
    }
    const rawSeg = text.slice(offset, nextOffset);
    out.push({ status: Number(m[1]), statusLine, headers, body, raw: rawSeg });
    if (nextOffset <= offset) break;
    offset = nextOffset;
  }
  return out;
}

export class RawHttpConnection {
  private socket: net.Socket | tls.TLSSocket | null = null;
  private unread = Buffer.alloc(0);
  private truncated = false;
  private ended = false;
  private socketError: string | null = null;
  private readonly listeners = new Set<() => void>();
  private readonly maxBytes: number;

  constructor(private readonly opts: RawHttpConnectionOptions) {
    this.maxBytes = Math.max(256, Math.min(1024 * 1024, Number(opts.maxResponseBytes ?? 65536) || 65536));
  }

  private notify(): void {
    for (const fn of [...this.listeners]) { try { fn(); } catch { /* ignore */ } }
  }

  connect(): Promise<void> {
    if (this.socket && !this.socket.destroyed) return Promise.resolve();
    const connectHost = this.opts.pinnedAddress || this.opts.host;
    const port = Number(this.opts.port);
    const timeoutMs = Math.max(200, Math.min(10000, Number(this.opts.timeoutMs ?? 3000) || 3000));
    return new Promise<void>((resolve, reject) => {
      let settled = false;
      let socket: net.Socket | tls.TLSSocket;
      try {
        if (this.opts.tls) {
          socket = tls.connect(
            { host: connectHost, port, servername: this.opts.servername || (net.isIP(this.opts.host) ? undefined : this.opts.host), rejectUnauthorized: this.opts.rejectUnauthorized !== false, timeout: timeoutMs },
            () => { if (!settled) { settled = true; cleanupConnect(); resolve(); } },
          );
        } else {
          socket = net.connect({ host: connectHost, port }, () => { if (!settled) { settled = true; cleanupConnect(); resolve(); } });
        }
      } catch (err) {
        reject(new Error(`raw connection failed: ${(err as Error).message}`));
        return;
      }
      this.socket = socket;
      const timer = setTimeout(() => {
        if (settled) return;
        settled = true;
        cleanupConnect();
        try { socket.destroy(); } catch { /* ignore */ }
        reject(new Error(`raw connection timed out after ${timeoutMs}ms`));
      }, timeoutMs);
      timer.unref?.();
      const onError = (err: Error) => {
        this.socketError = err.message;
        this.notify();
        if (settled) return;
        settled = true;
        cleanupConnect();
        reject(new Error(`raw connection error: ${err.message}`));
      };
      const cleanupConnect = () => {
        clearTimeout(timer);
        socket.removeListener('error', onError);
        this.opts.signal?.removeEventListener('abort', onAbort);
      };
      const onAbort = () => {
        if (settled) return;
        settled = true;
        cleanupConnect();
        try { socket.destroy(); } catch { /* ignore */ }
        reject(new Error('raw connection aborted'));
      };
      socket.once('error', onError);
      if (this.opts.signal) {
        if (this.opts.signal.aborted) { onAbort(); return; }
        this.opts.signal.addEventListener('abort', onAbort, { once: true });
      }
      socket.setNoDelay?.(true);
      socket.on('data', (chunk: Buffer) => {
        if (this.unread.length < this.maxBytes) {
          const remaining = this.maxBytes - this.unread.length;
          const part = chunk.length > remaining ? chunk.subarray(0, remaining) : chunk;
          this.unread = Buffer.concat([this.unread, part]);
          if (chunk.length > remaining) this.truncated = true;
        } else this.truncated = true;
        this.notify();
      });
      socket.on('end', () => { this.ended = true; this.notify(); });
      socket.on('close', () => { this.ended = true; this.notify(); });
      socket.on('error', (err: Error) => { this.socketError = err.message; this.notify(); });
    });
  }

  async send(rawRequest: string | Buffer, opts: { signal?: AbortSignal } = {}): Promise<void> {
    if (!this.socket || this.socket.destroyed) await this.connect();
    const socket = this.socket!;
    const buf = Buffer.isBuffer(rawRequest) ? rawRequest : Buffer.from(String(rawRequest), 'utf8');
    await new Promise<void>((resolve, reject) => {
      let settled = false;
      const timer = setTimeout(() => { if (settled) return; settled = true; cleanup(); reject(new Error('raw request write timed out')); }, Math.max(500, Number(this.opts.timeoutMs ?? 3000)));
      timer.unref?.();
      const cleanup = () => { clearTimeout(timer); opts.signal?.removeEventListener('abort', onAbort); };
      const onAbort = () => { if (settled) return; settled = true; cleanup(); reject(new Error('raw request aborted')); };
      if (opts.signal?.aborted) { reject(new Error('raw request aborted')); return; }
      opts.signal?.addEventListener('abort', onAbort, { once: true });
      socket.write(buf, (err) => { if (settled) return; settled = true; cleanup(); if (err) reject(err); else resolve(); });
    });
  }

  /**
   * Read bytes until the peer is quiet for `quietMs`, the max wait timeout elapses, or the connection
   * closes. Captures first-byte latency separately so timing comparisons are not inflated by the
   * quiet-window wait used to catch unsolicited second responses.
   */
  read(opts: { timeoutMs?: number; quietMs?: number } = {}): Promise<RawHttpReadResult> {
    const timeoutMs = Math.max(100, Math.min(10000, Number(opts.timeoutMs ?? 1500) || 1500));
    const quietMs = Math.max(20, Math.min(1000, Number(opts.quietMs ?? 160) || 160));
    const started = Date.now();
    const initialLen = this.unread.length;
    return new Promise<RawHttpReadResult>((resolve) => {
      let finished = false;
      let quietTimer: NodeJS.Timeout | undefined;
      let hardTimer: NodeJS.Timeout | undefined;
      let firstByteMs: number | null = initialLen > 0 ? 0 : null;
      const finish = () => {
        if (finished) return;
        finished = true;
        if (quietTimer) clearTimeout(quietTimer);
        if (hardTimer) clearTimeout(hardTimer);
        this.listeners.delete(onChange);
        const data = this.unread;
        this.unread = Buffer.alloc(0);
        const truncated = this.truncated;
        this.truncated = false;
        const error = data.length ? null : this.socketError;
        this.socketError = null;
        resolve({ data, firstByteMs, durationMs: Date.now() - started, truncated, ended: this.ended, error });
      };
      const scheduleQuiet = () => {
        if (quietTimer) clearTimeout(quietTimer);
        quietTimer = setTimeout(finish, quietMs);
        quietTimer.unref?.();
      };
      const onChange = () => {
        if (this.unread.length > initialLen) {
          if (firstByteMs === null) firstByteMs = Date.now() - started;
          scheduleQuiet();
        }
        if (this.ended) {
          // allow final buffered bytes to be delivered in this tick
          setImmediate(finish);
        }
      };
      this.listeners.add(onChange);
      hardTimer = setTimeout(finish, timeoutMs);
      hardTimer.unref?.();
      if (this.unread.length > initialLen) scheduleQuiet();
      if (this.ended) setImmediate(finish);
    });
  }

  close(): void {
    const socket = this.socket;
    this.socket = null;
    this.ended = true;
    this.notify();
    if (socket && !socket.destroyed) {
      try { socket.destroy(); } catch { /* ignore */ }
    }
  }
}

export interface RawHttpExchangeResult extends RawHttpReadResult {
  responses: ParsedRawResponse[];
  requestBytes: number;
}

/** Convenience helper: one fresh connection, one raw request, read responses and close. */
export async function rawHttpExchange(
  opts: RawHttpConnectionOptions,
  rawRequest: string | Buffer,
  readOpts?: { timeoutMs?: number; quietMs?: number },
  sendOpts?: { signal?: AbortSignal },
): Promise<RawHttpExchangeResult> {
  const conn = new RawHttpConnection(opts);
  try {
    await conn.connect();
    const requestBytes = Buffer.isBuffer(rawRequest) ? rawRequest.length : Buffer.byteLength(rawRequest, 'utf8');
    await conn.send(rawRequest, sendOpts);
    const res = await conn.read(readOpts);
    return { ...res, requestBytes, responses: parseRawHttpResponses(res.data.toString('utf8')) };
  } finally {
    conn.close();
  }
}

export function buildRawHttpRequest(parts: {
  method: string;
  path: string;
  host: string;
  headers?: Record<string, string>;
  body?: string;
}): string {
  const method = String(parts.method || 'GET').toUpperCase().replace(/[^A-Z]/g, '');
  const path = parts.path.startsWith('/') ? parts.path : `/${parts.path}`;
  const headers = parts.headers ?? {};
  const lines = [`${method} ${path} HTTP/1.1`, `Host: ${parts.host}`];
  for (const [k, v] of Object.entries(headers)) {
    if (/[\r\n]/.test(k) || /[\r\n]/.test(String(v))) continue;
    lines.push(`${k}: ${String(v)}`);
  }
  const body = parts.body ?? '';
  return `${lines.join('\r\n')}\r\n\r\n${body}`;
}

/** Validate that a caller-supplied URL can be used for raw probing (http/https + pinned address). */
export function rawTargetFromUrl(url: string): { hostname: string; port: number; tls: boolean; hostHeader: string; basePath: string; origin: string } | null {
  try {
    const u = new URL(url);
    if (!['http:', 'https:'].includes(u.protocol)) return null;
    const hostname = u.hostname.replace(/^\[|\]$/g, '');
    const tlsProtocol = u.protocol === 'https:';
    const port = u.port ? Number(u.port) : tlsProtocol ? 443 : 80;
    if (!Number.isInteger(port) || port < 1 || port > 65535) return null;
    return { hostname, port, tls: tlsProtocol, hostHeader: u.host, basePath: `${u.pathname || '/'}${u.search || ''}`, origin: u.origin };
  } catch { return null; }
}
