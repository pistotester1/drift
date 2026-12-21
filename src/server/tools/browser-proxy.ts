import http from 'node:http';
import net from 'node:net';
import { URL } from 'node:url';
import { pinnedLookup } from '../security/network.js';
import type { ScopeEngine } from '../scope.js';
import type { TrafficRepo } from '../repositories/traffic.js';
import type { ResourceGovernor } from '../services/governor.js';
import { redactHeaders, redactRequestHeaders, redactUrl } from '../crypto.js';

export interface BrowserProxyContext {
  taskId: string;
  role: string;
  scope: ScopeEngine;
  traffic?: TrafficRepo;
  governor?: ResourceGovernor;
  agentName?: string;
  sessionId?: string | null;
  runId?: string | null;
  toolName?: string;
  onBlocked?: (url: string, reason: string) => void;
}

const HOP_BY_HOP = new Set(['proxy-connection', 'proxy-authorization', 'connection', 'keep-alive', 'te', 'trailer', 'upgrade']);

/**
 * Local outbound HTTP/CONNECT proxy used by every Chromium context.
 * All browser egress (requests, subresources, redirects, service workers, WebSockets, HTTPS CONNECT)
 * is validated by ScopeEngine and connected to the validated pinned IP, closing DNS-rebinding and
 * service-worker scope-bypass gaps in Playwright's route interception alone.
 */
export class BrowserEgressProxy {
  private readonly server = http.createServer();
  private readonly sockets = new Set<net.Socket>();
  private port = 0;

  constructor(private readonly ctx: BrowserProxyContext) {}

  get url(): string {
    return `http://127.0.0.1:${this.port}`;
  }

  async start(): Promise<number> {
    this.server.on('connection', (socket) => {
      this.sockets.add(socket);
      socket.on('close', () => this.sockets.delete(socket));
    });
    this.server.on('request', (req, res) => { void this.handleRequest(req, res); });
    this.server.on('connect', (req, socket, head) => { void this.handleConnect(req, socket as net.Socket, head); });
    this.server.on('upgrade', (req, socket, head) => { void this.handleUpgrade(req, socket as net.Socket, head); });
    this.server.on('clientError', (_err, socket) => {
      try { socket.end('HTTP/1.1 400 Bad Request\r\n\r\n'); } catch { /* ignore */ }
    });
    await new Promise<void>((resolve, reject) => {
      this.server.once('error', reject);
      this.server.listen(0, '127.0.0.1', () => resolve());
    });
    const addr = this.server.address();
    this.port = typeof addr === 'object' && addr ? addr.port : 0;
    return this.port;
  }

  async close(): Promise<void> {
    for (const s of this.sockets) {
      try { s.destroy(); } catch { /* ignore */ }
    }
    this.sockets.clear();
    await new Promise<void>((resolve) => this.server.close(() => resolve()));
  }

  private provenance() {
    return {
      agentName: this.ctx.agentName ?? this.ctx.role,
      sessionId: this.ctx.sessionId ?? null,
      runId: this.ctx.runId ?? null,
      toolName: this.ctx.toolName ?? 'drift_browser',
    };
  }

  private recordTraffic(input: { method: string; url: string; reqHeaders: Record<string, string>; reqBody: string | null; status: number | null; respHeaders: Record<string, string>; respBody: string | null; durationMs: number; error: string | null; truncated: boolean }): void {
    try {
      this.ctx.traffic?.add({
        taskId: this.ctx.taskId,
        role: this.ctx.role,
        method: input.method,
        url: redactUrl(input.url),
        requestHeaders: redactRequestHeaders(input.reqHeaders),
        requestBody: input.reqBody,
        status: input.status,
        responseHeaders: redactHeaders(input.respHeaders),
        responseBody: input.respBody,
        responseTruncated: input.truncated,
        durationMs: input.durationMs,
        error: input.error,
        ts: new Date().toISOString(),
        ...this.provenance(),
      });
    } catch {
      /* evidence recording must never break browsing */
    }
  }

  private deny(target: string, reason: string, res?: http.ServerResponse, method = 'GET'): void {
    try { this.ctx.onBlocked?.(target, reason); } catch { /* ignore */ }
    const body = `DRIFT scope/egress block: ${reason}`;
    this.recordTraffic({
      method,
      url: target,
      reqHeaders: {},
      reqBody: null,
      status: 403,
      respHeaders: { 'content-type': 'text/plain; charset=utf-8', 'x-drift-blocked': 'scope' },
      respBody: body,
      durationMs: 0,
      error: `Out of scope / egress blocked: ${reason}`,
      truncated: false,
    });
    if (res) {
      try {
        res.writeHead(403, { 'content-type': 'text/plain; charset=utf-8', 'x-drift-blocked': 'scope' });
        res.end(body);
      } catch { /* ignore */ }
    }
  }

  private async handleRequest(req: http.IncomingMessage, res: http.ServerResponse): Promise<void> {
    const started = Date.now();
    // Client disconnects (browser cancel/navigation/context close) must never surface as uncaught socket errors.
    res.on('error', () => { /* client aborted */ });
    req.on('error', () => { /* client aborted */ });
    const rawUrl = String(req.url ?? '');
    let target: URL;
    try {
      target = new URL(rawUrl);
    } catch {
      try { res.writeHead(400, { 'content-type': 'text/plain' }); res.end('Absolute proxy URL required'); } catch { /* ignore */ }
      return;
    }
    if (!['http:', 'https:'].includes(target.protocol)) {
      this.deny(rawUrl, `Unsupported protocol ${target.protocol}`, res, String(req.method ?? 'GET'));
      return;
    }
    if (String(req.headers['service-worker'] ?? '').toLowerCase() === 'script' || String(req.headers['sec-fetch-dest'] ?? '').toLowerCase() === 'serviceworker') {
      this.deny(target.toString(), 'Service worker script requests are blocked by DRIFT browser policy', res, String(req.method ?? 'GET'));
      return;
    }
    const check = await this.ctx.scope.checkUrl(target.toString());
    if (!check.allowed || !check.pinnedAddress) {
      this.deny(target.toString(), check.reason, res, String(req.method ?? 'GET'));
      return;
    }
    const host = target.host;
    const limit = this.ctx.governor?.limits();
    const maxBytes = limit?.maxDecompressedBytes ?? 5_000_000;
    let release: (() => void) | undefined;
    try {
      if (this.ctx.governor) release = await this.ctx.governor.acquireRequest(this.ctx.taskId, host);
    } catch (err) {
      try { res.writeHead(429, { 'content-type': 'text/plain' }); res.end((err as Error).message); } catch { /* ignore */ }
      return;
    }
    const forwardHeaders: Record<string, string | string[] | undefined> = { ...req.headers };
    for (const k of Object.keys(forwardHeaders)) if (HOP_BY_HOP.has(k.toLowerCase())) delete forwardHeaders[k];
    forwardHeaders.host = target.host;
    const mod = target.protocol === 'https:' ? await import('node:https') : await import('node:http');
    let released = false;
    const done = () => { if (!released) { released = true; release?.(); } };
    const reqChunks: Buffer[] = [];
    let reqBytes = 0;
    req.on('data', (c: Buffer) => { reqBytes += c.length; if (reqBytes <= 200_000) reqChunks.push(c); });
    const upstream = mod.request(
      target,
      {
        method: req.method,
        headers: forwardHeaders as http.OutgoingHttpHeaders,
        ...(target.protocol === 'https:' ? { servername: net.isIP(target.hostname) ? undefined : target.hostname, rejectUnauthorized: true } : {}),
        lookup: pinnedLookup(check.pinnedAddress),
      } as http.RequestOptions,
      (upRes) => {
        const respHeaders: Record<string, string> = {};
        for (const [k, v] of Object.entries(upRes.headers)) if (v !== undefined) respHeaders[k] = Array.isArray(v) ? v.join('\n') : String(v);
        try {
          res.writeHead(upRes.statusCode ?? 502, upRes.rawHeaders);
        } catch { /* ignore */ }
        const chunks: Buffer[] = [];
        let total = 0;
        let truncated = false;
        upRes.on('data', (c: Buffer) => {
          total += c.length;
          if (total <= maxBytes) {
            chunks.push(c);
            try { res.write(c); } catch { /* ignore */ }
          } else {
            truncated = true;
            try { res.destroy(); } catch { /* ignore */ }
            try { upRes.destroy(); } catch { /* ignore */ }
          }
        });
        const finish = () => {
          done();
          const contentType = String(upRes.headers['content-type'] ?? '');
          const textual = /^(text\/|application\/(json|xml|javascript|ecmascript|x-www-form-urlencoded|graphql)|.*\+json|.*\+xml)/i.test(contentType);
          const body = textual ? Buffer.concat(chunks).subarray(0, 256 * 1024).toString('utf8') : null;
          this.recordTraffic({
            method: String(req.method ?? 'GET'),
            url: target.toString(),
            reqHeaders: this.flattenHeaders(req.headers),
            reqBody: reqChunks.length && reqBytes <= 200_000 ? Buffer.concat(reqChunks).toString('utf8') : null,
            status: upRes.statusCode ?? null,
            respHeaders,
            respBody: truncated ? `${body ?? ''}\n[truncated at proxy limit]` : body,
            durationMs: Date.now() - started,
            error: null,
            truncated,
          });
        };
        upRes.on('end', () => { try { res.end(); } catch { /* ignore */ } finish(); });
        upRes.on('error', (err) => { try { res.destroy(); } catch { /* ignore */ } finish(); this.recordErrorProxy(req, target, err, started); });
      },
    );
    upstream.on('error', (err) => {
      done();
      const message = `Browser proxy upstream error: ${err.message}`;
      if (!res.headersSent) {
        try { res.writeHead(502, { 'content-type': 'text/plain' }); res.end(message); } catch { /* ignore */ }
      } else {
        try { res.destroy(); } catch { /* ignore */ }
      }
      this.recordTraffic({
        method: String(req.method ?? 'GET'),
        url: target.toString(),
        reqHeaders: this.flattenHeaders(req.headers),
        reqBody: null,
        status: null,
        respHeaders: {},
        respBody: null,
        durationMs: Date.now() - started,
        error: message,
        truncated: false,
      });
    });
    req.pipe(upstream);
  }

  private recordErrorProxy(_req: http.IncomingMessage, _target: URL, _err: Error, _started: number): void {
    /* error traffic is recorded by callers where useful */
  }

  private flattenHeaders(headers: http.IncomingHttpHeaders): Record<string, string> {
    const out: Record<string, string> = {};
    for (const [k, v] of Object.entries(headers)) if (v !== undefined) out[k] = Array.isArray(v) ? v.join('\n') : String(v);
    return out;
  }

  private async handleConnect(req: http.IncomingMessage, socket: net.Socket, head: Buffer): Promise<void> {
    const started = Date.now();
    socket.on('error', () => { /* client aborted */ });
    const raw = String(req.url ?? '');
    let host = '';
    let port = 443;
    try {
      const parsed = new URL(`https://${raw}`);
      host = parsed.hostname.replace(/^\[|\]$/g, '');
      port = parsed.port ? Number(parsed.port) : 443;
      if (!host || !Number.isInteger(port) || port < 1 || port > 65535) throw new Error('bad target');
    } catch {
      socket.end('HTTP/1.1 400 Bad Request\r\n\r\n');
      return;
    }
    const targetUrl = `https://${host.includes(':') ? `[${host}]` : host}${port === 443 ? '' : `:${port}`}/`;
    const check = await this.ctx.scope.checkHostPort(host, port);
    if (!check.allowed || !check.pinnedAddress) {
      this.deny(targetUrl, check.reason, undefined, 'CONNECT');
      socket.end(`HTTP/1.1 403 Forbidden\r\nContent-Type: text/plain\r\n\r\nDRIFT scope/egress block: ${check.reason}\r\n`);
      return;
    }
    let release: (() => void) | undefined;
    try {
      if (this.ctx.governor) release = await this.ctx.governor.acquireRequest(this.ctx.taskId, `${host}:${port}`);
    } catch (err) {
      socket.end(`HTTP/1.1 429 Too Many Requests\r\nContent-Type: text/plain\r\n\r\n${(err as Error).message}\r\n`);
      return;
    }
    const limit = this.ctx.governor?.limits();
    const maxTunnelBytes = Math.max(1_000_000, (limit?.maxDecompressedBytes ?? 5_000_000) * 4);
    let tunnelBytes = 0;
    let recorded = false;
    const record = (status: number | null, error: string | null) => {
      if (recorded) return;
      recorded = true;
      release?.();
      this.recordTraffic({
        method: 'CONNECT',
        url: targetUrl,
        reqHeaders: this.flattenHeaders(req.headers),
        reqBody: null,
        status,
        respHeaders: {},
        respBody: `[encrypted browser tunnel to pinned ${check.pinnedAddress}${error ? ` — ${error}` : ''}]`,
        durationMs: Date.now() - started,
        error,
        truncated: tunnelBytes > maxTunnelBytes,
      });
    };
    const upstream = net.connect({ host: check.pinnedAddress, port });
    upstream.setTimeout(30000, () => { try { upstream.destroy(new Error('Tunnel idle timeout')); } catch { /* ignore */ } });
    upstream.once('connect', () => {
      (upstream as net.Socket & { __pinned?: string }).__pinned = check.pinnedAddress;
      try { socket.write('HTTP/1.1 200 Connection Established\r\n\r\n'); } catch { /* ignore */ }
      if (head.length) upstream.write(head);
      const onData = (chunk: Buffer) => {
        tunnelBytes += chunk.length;
        if (tunnelBytes > maxTunnelBytes) {
          try { upstream.destroy(new Error('Tunnel byte limit exceeded')); } catch { /* ignore */ }
          try { socket.destroy(); } catch { /* ignore */ }
        }
      };
      socket.on('data', onData);
      upstream.pipe(socket);
      socket.pipe(upstream);
    });
    upstream.on('error', (err) => {
      try { socket.end(`HTTP/1.1 502 Bad Gateway\r\nContent-Type: text/plain\r\n\r\n${err.message}\r\n`); } catch { /* ignore */ }
      record(null, `Proxy tunnel failed: ${err.message}`);
    });
    socket.on('error', () => { try { upstream.destroy(); } catch { /* ignore */ } });
    socket.on('close', () => { record(200, null); upstream.destroy(); });
    upstream.on('close', () => { record(200, null); });
  }

  private async handleUpgrade(req: http.IncomingMessage, socket: net.Socket, head: Buffer): Promise<void> {
    const started = Date.now();
    socket.on('error', () => { /* client aborted */ });
    const raw = String(req.url ?? '');
    let target: URL;
    try {
      target = new URL(raw);
      if (!['http:', 'https:', 'ws:', 'wss:'].includes(target.protocol)) throw new Error('bad protocol');
    } catch {
      socket.end('HTTP/1.1 400 Bad Request\r\n\r\n');
      return;
    }
    const wsScopeUrl = `${target.protocol === 'wss:' || target.protocol === 'https:' ? 'https' : 'http'}://${target.host}/`;
    const port = target.port ? Number(target.port) : target.protocol === 'wss:' || target.protocol === 'https:' ? 443 : 80;
    const check = await this.ctx.scope.checkHostPort(target.hostname.replace(/^\[|\]$/g, ''), port);
    if (!check.allowed || !check.pinnedAddress) {
      this.deny(wsScopeUrl, check.reason, undefined, String(req.method ?? 'GET'));
      socket.end('HTTP/1.1 403 Forbidden\r\n\r\n');
      return;
    }
    const upstream = net.connect({ host: check.pinnedAddress, port });
    upstream.once('connect', () => {
      const headers = this.flattenHeaders(req.headers);
      const lines = [`${req.method ?? 'GET'} ${target.pathname}${target.search} HTTP/1.1`];
      for (const [k, v] of Object.entries(headers)) {
        if (k.toLowerCase() === 'proxy-connection') continue;
        lines.push(`${k}: ${k.toLowerCase() === 'host' ? target.host : v}`);
      }
      upstream.write(lines.join('\r\n') + '\r\n\r\n');
      if (head.length) upstream.write(head);
      socket.pipe(upstream);
      upstream.pipe(socket);
      this.recordTraffic({
        method: String(req.method ?? 'GET'),
        url: wsScopeUrl,
        reqHeaders: headers,
        reqBody: null,
        status: 101,
        respHeaders: {},
        respBody: '[websocket/proxy upgrade tunnel established]',
        durationMs: Date.now() - started,
        error: null,
        truncated: false,
      });
    });
    upstream.on('error', () => { try { socket.end('HTTP/1.1 502 Bad Gateway\r\n\r\n'); } catch { /* ignore */ } });
    socket.on('error', () => { try { upstream.destroy(); } catch { /* ignore */ } });
    socket.on('close', () => { try { upstream.destroy(); } catch { /* ignore */ } });
  }
}
