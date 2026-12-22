import http from 'node:http';
import https from 'node:https';
import net from 'node:net';
import zlib from 'node:zlib';
import { URL } from 'node:url';
import { redactHeaders, redactRequestHeaders, redactUrl, sha256 } from '../crypto.js';
import type { ScopeEngine } from '../scope.js';
import type { TrafficRepo } from '../repositories/traffic.js';
import type { HttpTraffic } from '../../shared/types.js';
import { pinnedLookup } from '../security/network.js';
import { ResourceLimitError, type ResourceGovernor } from '../services/governor.js';
import type { OastService } from '../services/oast.js';
import type { BrowserManager } from './browser.js';
import type { TaskRepo } from '../repositories/tasks.js';

export interface RawHttpResponse {
  status: number;
  statusText: string;
  headers: Record<string, string>;
  rawHeaders: Record<string, string | string[]>;
  body: string | null;
  bodyBytes: number;
  wireBytes: number;
  bodyTruncated: boolean;
  decompressedLimitExceeded: boolean;
  durationMs: number;
  binary: boolean;
  pinnedAddress?: string;
}

export interface RawHttpRequestOptions {
  method: string;
  url: string;
  headers?: Record<string, string>;
  body?: string | null;
  timeoutMs?: number;
  insecureTls?: boolean;
  signal?: AbortSignal;
  /** Connect ONLY to this validated IP (DNS pinning); Host/SNI remain the URL hostname. */
  pinnedAddress?: string;
  /** Hard cap on raw response bytes read from the socket. */
  maxResponseBytes?: number;
  /** Hard cap on decompressed response bytes. */
  maxDecompressedBytes?: number;
  /** Keep Connection/Upgrade headers and resolve a 101 Switching Protocols handshake (WebSocket probes). */
  allowUpgrade?: boolean;
}

/** Maximum bytes persisted in the traffic body/Pi output. */
export const MAX_RESPONSE_BYTES = 512 * 1024;
const TEXTUAL_RE = /^(text\/|application\/(json|xml|javascript|ecmascript|x-www-form-urlencoded|graphql|ld\+json|problem\+json|yaml|x-yaml|hal\+json|vnd\.api\+json)|.*\+json|.*\+xml)/i;

function flattenRawHeaders(rawHeaders: string[]): Record<string, string | string[]> {
  const out: Record<string, string | string[]> = {};
  for (let i = 0; i < rawHeaders.length; i += 2) {
    const key = rawHeaders[i].toLowerCase();
    const val = rawHeaders[i + 1] ?? '';
    const existing = out[key];
    if (existing === undefined) out[key] = val;
    else if (Array.isArray(existing)) existing.push(val);
    else out[key] = [existing, val];
  }
  return out;
}

function headersToStringRecord(raw: Record<string, string | string[]>): Record<string, string> {
  const out: Record<string, string> = {};
  for (const [k, v] of Object.entries(raw)) out[k] = Array.isArray(v) ? v.join('\n') : v;
  return out;
}

/** Low-level HTTP(S) request with DNS pinning, total deadline, bounded capture/decompression and full redirect/TLS control. */
export function rawHttpRequest(opts: RawHttpRequestOptions): Promise<RawHttpResponse> {
  return new Promise((resolve, reject) => {
    let u: URL;
    try {
      u = new URL(opts.url);
    } catch {
      reject(new Error(`Invalid URL: ${opts.url}`));
      return;
    }
    const started = Date.now();
    const method = opts.method.toUpperCase();
    const headers: Record<string, string> = {};
    for (const [k, v] of Object.entries(opts.headers ?? {})) {
      const lower = k.toLowerCase();
      if (['content-length', 'transfer-encoding', 'accept-encoding'].includes(lower)) continue;
      if (lower === 'connection' && !opts.allowUpgrade) continue;
      headers[lower] = String(v);
    }
    headers['accept-encoding'] = 'gzip, deflate, br';
    let payload: Buffer | null = null;
    if (opts.body !== undefined && opts.body !== null && !['GET', 'HEAD'].includes(method)) {
      payload = Buffer.isBuffer(opts.body) ? opts.body : Buffer.from(String(opts.body), 'utf8');
      headers['content-length'] = String(payload.length);
    }
    const mod = u.protocol === 'https:' ? https : http;
    const timeoutMs = Math.min(Math.max(opts.timeoutMs ?? 30000, 1000), 120000);
    const maxWire = Math.min(Math.max(opts.maxResponseBytes ?? 3_000_000, 1024), 32 * 1024 * 1024);
    const maxDecompressed = Math.min(Math.max(opts.maxDecompressedBytes ?? 5_000_000, 1024), 64 * 1024 * 1024);
    let settled = false;
    let totalTimer: NodeJS.Timeout | undefined;
    const finish = (fn: () => void) => {
      if (settled) return;
      settled = true;
      if (totalTimer) clearTimeout(totalTimer);
      opts.signal?.removeEventListener('abort', onAbort);
      fn();
    };
    let req: http.ClientRequest;
    const onAbort = () => {
      try { req.destroy(new Error('Request aborted')); } catch { /* ignore */ }
      finish(() => reject(new Error('Request aborted')));
    };
    const requestOptions: Record<string, unknown> = {
      method,
      headers,
      timeout: timeoutMs,
      rejectUnauthorized: opts.insecureTls ? false : true,
    };
    if (u.protocol === 'https:') {
      // Preserve SNI/hostname certificate verification while connecting to the pinned IP.
      requestOptions.servername = net.isIP(u.hostname.replace(/^\[|\]$/g, '')) ? undefined : u.hostname;
    }
    if (opts.pinnedAddress) {
      // Node's lookup option is supported by http/https.request but not perfectly typed.
      requestOptions.lookup = pinnedLookup(opts.pinnedAddress);
    }
    req = mod.request(u, requestOptions as http.RequestOptions, (res) => {
      const chunks: Buffer[] = [];
      let wireTotal = 0;
      let wireTruncated = false;
      let responded = false;
      const finalize = () => {
        if (responded) return;
        responded = true;
        if (totalTimer) clearTimeout(totalTimer);
        const rawHeaders = flattenRawHeaders(res.rawHeaders);
        const headerRecord = headersToStringRecord(rawHeaders);
        const contentType = String(res.headers['content-type'] ?? '');
        const binary = contentType ? !TEXTUAL_RE.test(contentType) : false;
        let wireBuf = Buffer.concat(chunks);
        const encoding = String(res.headers['content-encoding'] ?? '').toLowerCase();
        let decompressedLimitExceeded = false;
        let decodeFailed = false;
        try {
          if (encoding === 'gzip') wireBuf = zlib.gunzipSync(wireBuf, { maxOutputLength: maxDecompressed });
          else if (encoding === 'deflate') wireBuf = zlib.inflateSync(wireBuf, { maxOutputLength: maxDecompressed });
          else if (encoding === 'br') wireBuf = zlib.brotliDecompressSync(wireBuf, { maxOutputLength: maxDecompressed });
        } catch (err) {
          const code = (err as NodeJS.ErrnoException).code;
          if (code === 'ERR_BUFFER_TOO_LARGE') decompressedLimitExceeded = true;
          else decodeFailed = true;
          wireBuf = Buffer.alloc(0);
        }
        const decodedBytes = wireBuf.length;
        let body: string | null;
        let binaryOut = false;
        if (decompressedLimitExceeded) {
          body = `[response omitted: decompressed body exceeded ${maxDecompressed} bytes limit]`;
          binaryOut = true;
        } else if (decodeFailed) {
          body = `[response omitted: decompression failed (${encoding}); wire bytes=${wireTotal}]`;
          binaryOut = true;
        } else if (binary && method !== 'HEAD') {
          body = `[binary response omitted: content-type=${contentType || 'unknown'}, bytes=${decodedBytes}, sha256=${sha256(wireBuf)}]`;
          binaryOut = true;
        } else if (method === 'HEAD') {
          body = '';
        } else {
          const cap = Math.min(MAX_RESPONSE_BYTES, wireBuf.length);
          body = wireBuf.subarray(0, cap).toString('utf8');
          if (wireBuf.length > MAX_RESPONSE_BYTES) wireTruncated = true;
        }
        const bodyTruncated = wireTruncated || decompressedLimitExceeded || decodeFailed;
        finish(() => resolve({
          status: res.statusCode ?? 0,
          statusText: res.statusMessage ?? '',
          headers: headerRecord,
          rawHeaders,
          body,
          bodyBytes: decodedBytes,
          wireBytes: wireTotal,
          bodyTruncated,
          decompressedLimitExceeded,
          durationMs: Date.now() - started,
          binary: binaryOut,
          pinnedAddress: opts.pinnedAddress,
        }));
      };
      res.on('data', (chunk: Buffer) => {
        if (responded) return;
        wireTotal += chunk.length;
        if (wireTotal > maxWire) {
          wireTruncated = true;
          // Keep only bytes up to the cap and stop reading to avoid resource abuse.
          const allowed = chunk.subarray(0, Math.max(0, maxWire - (wireTotal - chunk.length)));
          if (allowed.length) chunks.push(allowed);
          wireTotal = maxWire;
          res.destroy();
          try { req.destroy(); } catch { /* ignore */ }
          finalize();
          return;
        }
        chunks.push(chunk);
      });
      res.on('end', finalize);
      res.on('error', (err) => {
        if (responded) return;
        finish(() => reject(err));
      });
      res.on('aborted', () => {
        if (!responded) finalize();
      });
    });
    if (opts.allowUpgrade) {
      req.on('upgrade', (res, socket, _head) => {
        const rawHeaders = flattenRawHeaders(res.rawHeaders);
        const headerRecord = headersToStringRecord(rawHeaders);
        try { socket.destroy(); } catch { /* ignore */ }
        finish(() => resolve({
          status: res.statusCode ?? 101,
          statusText: res.statusMessage ?? 'Switching Protocols',
          headers: headerRecord,
          rawHeaders,
          body: null,
          bodyBytes: 0,
          wireBytes: 0,
          bodyTruncated: false,
          decompressedLimitExceeded: false,
          durationMs: Date.now() - started,
          binary: false,
          pinnedAddress: opts.pinnedAddress,
        }));
      });
    }
    if (opts.signal) {
      if (opts.signal.aborted) {
        onAbort();
        return;
      }
      opts.signal.addEventListener('abort', onAbort, { once: true });
    }
    // True wall-clock deadline (not only an idle/socket timeout) so slow-drip responses are bounded.
    totalTimer = setTimeout(() => {
      try { req.destroy(new Error(`Request timed out after ${timeoutMs}ms`)); } catch { /* ignore */ }
      finish(() => reject(new Error(`Request timed out after ${timeoutMs}ms`)));
    }, timeoutMs);
    totalTimer.unref?.();
    req.on('timeout', () => {
      try { req.destroy(new Error(`Request timed out after ${timeoutMs}ms`)); } catch { /* ignore */ }
      finish(() => reject(new Error(`Request timed out after ${timeoutMs}ms`)));
    });
    req.on('error', (err) => {
      finish(() => reject(err));
    });
    if (payload) req.write(payload);
    req.end();
  });
}

export interface HttpToolParams {
  method?: string;
  url: string;
  headers?: Record<string, string>;
  body?: string;
  follow_redirects?: boolean;
  timeout_ms?: number;
  insecure_tls?: boolean;
  session?: string;
  allow_upgrade?: boolean;
}

export interface HttpToolContext {
  taskId: string;
  role: string;
  scope: ScopeEngine;
  traffic: TrafficRepo;
  cookieJars: Map<string, Map<string, string>>;
  signal?: AbortSignal;
  onScopeViolation?: (url: string, reason: string) => void;
  governor?: ResourceGovernor;
  agentName?: string;
  sessionId?: string | null;
  runId?: string | null;
  toolName?: string;
  maxResponseBytes?: number;
  maxDecompressedBytes?: number;
  /** Header names supplied from stored identity credentials that must always be redacted in traffic/tool output. */
  sensitiveHeaders?: string[];
  /** First-class OAST collaborator for blind callback probes. */
  oast?: OastService;
  /** Browser manager for first-class DOM XSS execution probes. */
  browser?: BrowserManager;
  /** Task repo for trusted browser/recon proof artifacts. */
  tasks?: TaskRepo;
}

export interface HttpToolResult {
  ok: boolean;
  error?: string;
  request?: { method: string; url: string; headers: Record<string, string>; body: string | null };
  status?: number;
  status_text?: string;
  headers?: Record<string, string>;
  body?: string | null;
  body_bytes?: number;
  wire_bytes?: number;
  body_truncated?: boolean;
  decompressed_limit_exceeded?: boolean;
  duration_ms?: number;
  final_url?: string;
  traffic_id?: string;
  traffic_ids?: string[];
  redirect_chain?: Array<{ status: number; location: string; traffic_id: string }>;
  pinned_address?: string;
  resource_limit?: boolean;
}

const SAFE_METHODS = new Set(['GET', 'HEAD', 'OPTIONS']);
const ALL_METHODS = new Set(['GET', 'HEAD', 'OPTIONS', 'POST', 'PUT', 'PATCH', 'DELETE', 'TRACE']);

export function isStateChangingHttp(method: string): boolean {
  return !SAFE_METHODS.has((method || 'GET').toUpperCase());
}

function applyCookieJar(jar: Map<string, string> | undefined, header: string | undefined): string | undefined {
  if (!jar || jar.size === 0) return header;
  const explicit = new Map<string, string>();
  for (const part of (header ?? '').split(';')) {
    const idx = part.indexOf('=');
    if (idx > 0) explicit.set(part.slice(0, idx).trim(), part.slice(idx + 1).trim());
  }
  for (const [k, v] of jar) if (!explicit.has(k)) explicit.set(k, v);
  return [...explicit.entries()].map(([k, v]) => `${k}=${v}`).join('; ');
}

function updateCookieJar(jar: Map<string, string>, setCookie: string | undefined): void {
  if (!setCookie) return;
  for (const line of setCookie.split('\n')) {
    const first = line.split(';')[0] ?? '';
    const idx = first.indexOf('=');
    if (idx <= 0) continue;
    const name = first.slice(0, idx).trim();
    const value = first.slice(idx + 1).trim();
    if (/max-age=0/i.test(line) || value === 'deleted') jar.delete(name);
    else jar.set(name, value);
  }
}

/**
 * Execute an HTTP request for an agent with strict scope + DNS-pinned connections, redirect control,
 * cookie jars, resource governor enforcement, bounded decompression and redacted traffic capture.
 */
export async function executeHttpTool(params: HttpToolParams, ctx: HttpToolContext): Promise<HttpToolResult> {
  const method = (params.method ?? 'GET').toUpperCase();
  if (!ALL_METHODS.has(method)) return { ok: false, error: `Unsupported HTTP method: ${method}` };
  let currentUrl = String(params.url ?? '').trim();
  if (!currentUrl) return { ok: false, error: 'url is required' };
  let headersIn: Record<string, string> = {};
  if (params.headers && typeof params.headers === 'object') {
    for (const [k, v] of Object.entries(params.headers)) headersIn[k] = String(v);
  }
  // SESSION: scope cookie jars per task+role+run+session name so verifier runs and specialist sessions never bleed cookies.
  const jarScope = `${ctx.taskId}:${ctx.role}:${ctx.sessionId ?? ctx.runId ?? 'run'}:${params.session ?? ''}`;
  const jar = params.session ? ctx.cookieJars.get(jarScope) ?? new Map<string, string>() : undefined;
  if (params.session && jar) ctx.cookieJars.set(jarScope, jar);
  let body: string | null = params.body !== undefined && params.body !== null ? String(params.body) : null;
  let currentMethod = method;
  const follow = params.follow_redirects !== false;
  const timeoutMs = Math.min(Math.max(Number(params.timeout_ms ?? 30000) || 30000, 1000), 120000);
  const trafficIds: string[] = [];
  const redirectChain: Array<{ status: number; location: string; traffic_id: string }> = [];
  let redirects = 0;
  let lastPinned: string | undefined;
  let jarOrigin: string | null = null;
  const limits = ctx.governor?.limits();
  const maxResponseBytes = ctx.maxResponseBytes ?? limits?.maxResponseBytes;
  const maxDecompressedBytes = ctx.maxDecompressedBytes ?? limits?.maxDecompressedBytes;

  const saveTraffic = (input: { url: string; reqHeaders: Record<string, string>; reqBody: string | null; status: number | null; respHeaders: Record<string, string>; respBody: string | null; truncated: boolean; durationMs: number; error: string | null }): string => {
    const t: HttpTraffic = ctx.traffic.add({
      taskId: ctx.taskId,
      role: ctx.role,
      method: currentMethod,
      url: redactUrl(input.url),
      requestHeaders: redactRequestHeaders(input.reqHeaders, ctx.sensitiveHeaders ?? []),
      requestBody: input.reqBody,
      status: input.status,
      responseHeaders: redactHeaders(input.respHeaders),
      responseBody: input.respBody,
      responseTruncated: input.truncated,
      durationMs: input.durationMs,
      error: input.error,
      agentName: ctx.agentName ?? ctx.role,
      sessionId: ctx.sessionId ?? null,
      runId: ctx.runId ?? null,
      toolName: ctx.toolName ?? '',
    });
    trafficIds.push(t.id);
    return t.id;
  };

  while (true) {
    const check = await ctx.scope.checkUrl(currentUrl);
    if (!check.allowed) {
      ctx.onScopeViolation?.(currentUrl, check.reason);
      return { ok: false, error: `Scope violation: ${check.reason}`, traffic_ids: trafficIds, redirect_chain: redirectChain };
    }
    if (!check.pinnedAddress) {
      ctx.onScopeViolation?.(currentUrl, 'No validated pinned IP address');
      return { ok: false, error: 'Scope violation: no validated pinned IP address for target host', traffic_ids: trafficIds, redirect_chain: redirectChain };
    }
    lastPinned = check.pinnedAddress;
    const reqHeaders: Record<string, string> = { ...headersIn };
    const currentOrigin = new URL(currentUrl).origin;
    if (jar) {
      if (!jarOrigin) jarOrigin = currentOrigin;
      if (jarOrigin === currentOrigin) {
        const cookie = applyCookieJar(jar, reqHeaders.cookie ?? reqHeaders.Cookie);
        for (const k of Object.keys(reqHeaders)) if (k.toLowerCase() === 'cookie') delete reqHeaders[k];
        if (cookie) reqHeaders.cookie = cookie;
      }
    }
    const effectiveReqBody = currentMethod === 'GET' || currentMethod === 'HEAD' ? null : body;
    let release: (() => void) | undefined;
    try {
      if (ctx.governor) {
        const host = new URL(currentUrl).host;
        release = await ctx.governor.acquireRequest(ctx.taskId, host, ctx.signal);
      }
    } catch (err) {
      if (err instanceof ResourceLimitError) {
        return { ok: false, error: err.message, resource_limit: true, traffic_ids: trafficIds, redirect_chain: redirectChain };
      }
      return { ok: false, error: (err as Error).message, traffic_ids: trafficIds, redirect_chain: redirectChain };
    }
    let res: RawHttpResponse;
    const hopStarted = Date.now();
    try {
      res = await rawHttpRequest({
        method: currentMethod,
        url: currentUrl,
        headers: reqHeaders,
        body: effectiveReqBody,
        timeoutMs,
        insecureTls: Boolean(params.insecure_tls),
        signal: ctx.signal,
        pinnedAddress: check.pinnedAddress,
        maxResponseBytes,
        maxDecompressedBytes,
        allowUpgrade: Boolean(params.allow_upgrade),
      });
    } catch (err) {
      release?.();
      const message = (err as Error).message || 'Request failed';
      const tid = saveTraffic({ url: currentUrl, reqHeaders, reqBody: effectiveReqBody, status: null, respHeaders: {}, respBody: null, truncated: false, durationMs: Date.now() - hopStarted, error: message });
      return {
        ok: false,
        error: `Request failed: ${message}`,
        traffic_id: tid,
        traffic_ids: trafficIds,
        redirect_chain: redirectChain,
        final_url: currentUrl,
        pinned_address: lastPinned,
      };
    }
    release?.();
    if (jar && res.headers['set-cookie'] && (!jarOrigin || jarOrigin === new URL(currentUrl).origin)) updateCookieJar(jar, res.headers['set-cookie']);
    const storedBody = res.body !== null && res.body.length > MAX_RESPONSE_BYTES ? res.body.slice(0, MAX_RESPONSE_BYTES) : res.body;
    const tid = saveTraffic({
      url: currentUrl,
      reqHeaders,
      reqBody: effectiveReqBody,
      status: res.status,
      respHeaders: res.headers,
      respBody: storedBody,
      truncated: res.bodyTruncated,
      durationMs: res.durationMs,
      error: null,
    });
    const location = res.headers.location;
    const isRedirect = [301, 302, 303, 307, 308].includes(res.status) && Boolean(location);
    if (isRedirect && follow) {
      if (redirects >= 5) {
        return {
          ok: false,
          error: 'Too many redirects (limit 5)',
          status: res.status,
          headers: res.headers,
          body: storedBody,
          final_url: currentUrl,
          traffic_id: tid,
          traffic_ids: trafficIds,
          redirect_chain: redirectChain,
          pinned_address: lastPinned,
        };
      }
      let nextUrl: string;
      try {
        nextUrl = new URL(location!, currentUrl).toString();
      } catch {
        return { ok: true, status: res.status, status_text: res.statusText, headers: res.headers, body: storedBody, body_bytes: res.bodyBytes, wire_bytes: res.wireBytes, body_truncated: res.bodyTruncated, decompressed_limit_exceeded: res.decompressedLimitExceeded, duration_ms: res.durationMs, final_url: currentUrl, traffic_id: tid, traffic_ids: trafficIds, redirect_chain: redirectChain, pinned_address: lastPinned };
      }
      redirectChain.push({ status: res.status, location: redactUrl(nextUrl), traffic_id: tid });
      const nextOrigin = new URL(nextUrl).origin;
      if (nextOrigin !== new URL(currentUrl).origin) {
        // Never forward credentials/body across origins, and never carry a state-changing request across an origin boundary under the original approval.
        for (const k of Object.keys(headersIn)) if (/^(authorization|proxy-authorization|cookie)$/i.test(k)) delete headersIn[k];
        if (!['GET', 'HEAD', 'OPTIONS'].includes(currentMethod)) {
          return {
            ok: false,
            error: 'Blocked cross-origin redirect of state-changing request (would require fresh operator approval)',
            status: res.status,
            status_text: res.statusText,
            headers: res.headers,
            body: storedBody,
            traffic_id: tid,
            traffic_ids: trafficIds,
            redirect_chain: redirectChain,
            pinned_address: lastPinned,
          };
        }
        body = null;
      }
      const nextCheck = await ctx.scope.checkUrl(nextUrl);
      if (!nextCheck.allowed || !nextCheck.pinnedAddress) {
        ctx.onScopeViolation?.(nextUrl, nextCheck.reason);
        return {
          ok: false,
          error: `Blocked redirect to out-of-scope URL: ${nextCheck.reason}`,
          status: res.status,
          status_text: res.statusText,
          headers: res.headers,
          body: storedBody,
          body_bytes: res.bodyBytes,
          wire_bytes: res.wireBytes,
          body_truncated: res.bodyTruncated,
          duration_ms: res.durationMs,
          final_url: currentUrl,
          traffic_id: tid,
          traffic_ids: trafficIds,
          redirect_chain: redirectChain,
          pinned_address: lastPinned,
        };
      }
      currentUrl = nextUrl;
      redirects++;
      if (res.status === 303 || ((res.status === 301 || res.status === 302) && currentMethod === 'POST')) {
        currentMethod = 'GET';
        body = null;
        delete headersIn['content-type'];
        delete headersIn['Content-Type'];
      }
      continue;
    }
    return {
      ok: res.status > 0,
      status: res.status,
      status_text: res.statusText,
      headers: res.headers,
      body: storedBody,
      body_bytes: res.bodyBytes,
      wire_bytes: res.wireBytes,
      body_truncated: res.bodyTruncated,
      decompressed_limit_exceeded: res.decompressedLimitExceeded,
      duration_ms: res.durationMs,
      final_url: currentUrl,
      traffic_id: tid,
      traffic_ids: trafficIds,
      redirect_chain: redirectChain,
      pinned_address: lastPinned,
      request: { method: currentMethod, url: redactUrl(currentUrl), headers: redactHeaders(reqHeaders, { sensitiveNames: ctx.sensitiveHeaders ?? [] }), body: effectiveReqBody },
    };
  }
}
