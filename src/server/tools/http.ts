import http from 'node:http';
import https from 'node:https';
import zlib from 'node:zlib';
import { URL } from 'node:url';
import { redactHeaders, redactUrl, sha256 } from '../crypto.js';
import type { ScopeEngine } from '../scope.js';
import type { TrafficRepo } from '../repositories/traffic.js';
import type { HttpTraffic } from '../../shared/types.js';

export interface RawHttpResponse {
  status: number;
  statusText: string;
  headers: Record<string, string>;
  rawHeaders: Record<string, string | string[]>;
  body: string | null;
  bodyBytes: number;
  bodyTruncated: boolean;
  durationMs: number;
  binary: boolean;
}

export interface RawHttpRequestOptions {
  method: string;
  url: string;
  headers?: Record<string, string>;
  body?: string | null;
  timeoutMs?: number;
  insecureTls?: boolean;
  signal?: AbortSignal;
}

const MAX_RESPONSE_BYTES = 512 * 1024;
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

/** Low-level HTTP(S) request with full control over redirects, TLS and capture. */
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
      if (['connection', 'content-length', 'transfer-encoding', 'accept-encoding'].includes(lower)) continue;
      headers[lower] = String(v);
    }
    headers['accept-encoding'] = 'gzip, deflate, br';
    let payload: Buffer | null = null;
    if (opts.body !== undefined && opts.body !== null && !['GET', 'HEAD'].includes(method)) {
      payload = Buffer.isBuffer(opts.body) ? opts.body : Buffer.from(String(opts.body), 'utf8');
      headers['content-length'] = String(payload.length);
    }
    const mod = u.protocol === 'https:' ? https : http;
    const req = mod.request(
      u,
      {
        method,
        headers,
        rejectUnauthorized: opts.insecureTls ? false : true,
        timeout: Math.min(Math.max(opts.timeoutMs ?? 30000, 1000), 120000),
      },
      (res) => {
        const chunks: Buffer[] = [];
        let total = 0;
        let truncated = false;
        const contentType = String(res.headers['content-type'] ?? '');
        const binary = contentType ? !TEXTUAL_RE.test(contentType) : false;
        res.on('data', (chunk: Buffer) => {
          total += chunk.length;
          if (total <= MAX_RESPONSE_BYTES) chunks.push(chunk);
          else truncated = true;
        });
        res.on('end', () => {
          if (opts.signal?.aborted) {
            reject(new Error('Request aborted'));
            return;
          }
          let buf = Buffer.concat(chunks).slice(0, MAX_RESPONSE_BYTES);
          const encoding = String(res.headers['content-encoding'] ?? '').toLowerCase();
          try {
            if (encoding === 'gzip') buf = zlib.gunzipSync(buf);
            else if (encoding === 'deflate') buf = zlib.inflateSync(buf);
            else if (encoding === 'br') buf = zlib.brotliDecompressSync(buf);
          } catch {
            /* keep raw bytes if decompression fails */
          }
          const rawHeaders = flattenRawHeaders(res.rawHeaders);
          const headerRecord = headersToStringRecord(rawHeaders);
          let body: string | null;
          let binaryOut = false;
          if (binary && method !== 'HEAD') {
            body = `[binary response omitted: content-type=${contentType || 'unknown'}, bytes=${total}, sha256=${sha256(buf)}]`;
            binaryOut = true;
          } else if (method === 'HEAD') {
            body = '';
          } else {
            body = buf.toString('utf8');
          }
          resolve({
            status: res.statusCode ?? 0,
            statusText: res.statusMessage ?? '',
            headers: headerRecord,
            rawHeaders,
            body,
            bodyBytes: total,
            bodyTruncated: truncated,
            durationMs: Date.now() - started,
            binary: binaryOut,
          });
        });
        res.on('error', reject);
      },
    );
    const onAbort = () => {
      req.destroy(new Error('Request aborted'));
    };
    if (opts.signal) {
      if (opts.signal.aborted) {
        req.destroy(new Error('Request aborted'));
      } else {
        opts.signal.addEventListener('abort', onAbort, { once: true });
      }
    }
    req.on('timeout', () => {
      req.destroy(new Error(`Request timed out after ${opts.timeoutMs ?? 30000}ms`));
    });
    req.on('error', (err) => {
      opts.signal?.removeEventListener('abort', onAbort);
      reject(err);
    });
    req.on('close', () => opts.signal?.removeEventListener('abort', onAbort));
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
}

export interface HttpToolContext {
  taskId: string;
  role: string;
  scope: ScopeEngine;
  traffic: TrafficRepo;
  cookieJars: Map<string, Map<string, string>>;
  signal?: AbortSignal;
  onScopeViolation?: (url: string, reason: string) => void;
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
  body_truncated?: boolean;
  duration_ms?: number;
  final_url?: string;
  traffic_id?: string;
  traffic_ids?: string[];
  redirect_chain?: Array<{ status: number; location: string; traffic_id: string }>;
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
 * Execute an HTTP request for an agent with scope enforcement, redirect control,
 * cookie-jar support and redacted traffic capture.
 */
export async function executeHttpTool(params: HttpToolParams, ctx: HttpToolContext): Promise<HttpToolResult> {
  const method = (params.method ?? 'GET').toUpperCase();
  if (!ALL_METHODS.has(method)) return { ok: false, error: `Unsupported HTTP method: ${method}` };
  let currentUrl = String(params.url ?? '').trim();
  if (!currentUrl) return { ok: false, error: 'url is required' };
  // Basic SSRF-ish input hygiene: reject non-http schemes before parsing.
  let headersIn: Record<string, string> = {};
  if (params.headers && typeof params.headers === 'object') {
    for (const [k, v] of Object.entries(params.headers)) headersIn[k] = String(v);
  }
  const jar = params.session ? ctx.cookieJars.get(`${ctx.taskId}:${params.session}`) ?? new Map<string, string>() : undefined;
  if (params.session && jar) ctx.cookieJars.set(`${ctx.taskId}:${params.session}`, jar);
  let body: string | null = params.body !== undefined && params.body !== null ? String(params.body) : null;
  let currentMethod = method;
  let follow = params.follow_redirects !== false;
  const timeoutMs = Math.min(Math.max(Number(params.timeout_ms ?? 30000) || 30000, 1000), 120000);
  const trafficIds: string[] = [];
  const redirectChain: Array<{ status: number; location: string; traffic_id: string }> = [];
  let redirects = 0;

  const saveTraffic = (input: { url: string; reqHeaders: Record<string, string>; reqBody: string | null; status: number | null; respHeaders: Record<string, string>; respBody: string | null; truncated: boolean; durationMs: number; error: string | null }): string => {
    const t: HttpTraffic = ctx.traffic.add({
      taskId: ctx.taskId,
      role: ctx.role,
      method: currentMethod,
      url: redactUrl(input.url),
      requestHeaders: redactHeaders(input.reqHeaders),
      requestBody: input.reqBody,
      status: input.status,
      responseHeaders: redactHeaders(input.respHeaders),
      responseBody: input.respBody,
      responseTruncated: input.truncated,
      durationMs: input.durationMs,
      error: input.error,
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
    const reqHeaders: Record<string, string> = { ...headersIn };
    if (jar) {
      const cookie = applyCookieJar(jar, reqHeaders.cookie ?? reqHeaders.Cookie);
      if (cookie) reqHeaders.cookie = cookie;
      for (const k of Object.keys(reqHeaders)) if (k.toLowerCase() === 'cookie') delete reqHeaders[k];
      reqHeaders.cookie = cookie ?? '';
      if (!reqHeaders.cookie) delete reqHeaders.cookie;
    }
    let res: RawHttpResponse;
    try {
      res = await rawHttpRequest({
        method: currentMethod,
        url: currentUrl,
        headers: reqHeaders,
        body: currentMethod === 'GET' || currentMethod === 'HEAD' ? null : body,
        timeoutMs,
        insecureTls: Boolean(params.insecure_tls),
        signal: ctx.signal,
      });
    } catch (err) {
      const message = (err as Error).message || 'Request failed';
      const tid = saveTraffic({ url: currentUrl, reqHeaders, reqBody: body, status: null, respHeaders: {}, respBody: null, truncated: false, durationMs: 0, error: message });
      return {
        ok: false,
        error: `Request failed: ${message}`,
        traffic_id: tid,
        traffic_ids: trafficIds,
        redirect_chain: redirectChain,
        final_url: currentUrl,
      };
    }
    if (jar && res.headers['set-cookie']) updateCookieJar(jar, res.headers['set-cookie']);
    const storedBody = res.body !== null && res.body.length > MAX_RESPONSE_BYTES ? res.body.slice(0, MAX_RESPONSE_BYTES) : res.body;
    const tid = saveTraffic({
      url: currentUrl,
      reqHeaders,
      reqBody: body,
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
        };
      }
      let nextUrl: string;
      try {
        nextUrl = new URL(location!, currentUrl).toString();
      } catch {
        return { ok: true, status: res.status, status_text: res.statusText, headers: res.headers, body: storedBody, body_bytes: res.bodyBytes, body_truncated: res.bodyTruncated, duration_ms: res.durationMs, final_url: currentUrl, traffic_id: tid, traffic_ids: trafficIds, redirect_chain: redirectChain };
      }
      redirectChain.push({ status: res.status, location: nextUrl, traffic_id: tid });
      const nextCheck = await ctx.scope.checkUrl(nextUrl);
      if (!nextCheck.allowed) {
        ctx.onScopeViolation?.(nextUrl, nextCheck.reason);
        return {
          ok: false,
          error: `Blocked redirect to out-of-scope URL: ${nextCheck.reason}`,
          status: res.status,
          status_text: res.statusText,
          headers: res.headers,
          body: storedBody,
          body_bytes: res.bodyBytes,
          body_truncated: res.bodyTruncated,
          duration_ms: res.durationMs,
          final_url: currentUrl,
          traffic_id: tid,
          traffic_ids: trafficIds,
          redirect_chain: redirectChain,
        };
      }
      currentUrl = nextUrl;
      redirects++;
      if ((res.status === 303 || ((res.status === 301 || res.status === 302) && currentMethod === 'POST'))) {
        currentMethod = 'GET';
        body = null;
        delete headersIn['content-type'];
        delete headersIn['Content-Type'];
      }
      continue;
    }
    return {
      ok: res.status > 0 && res.status < 500 ? true : true,
      status: res.status,
      status_text: res.statusText,
      headers: res.headers,
      body: storedBody,
      body_bytes: res.bodyBytes,
      body_truncated: res.bodyTruncated,
      duration_ms: res.durationMs,
      final_url: currentUrl,
      traffic_id: tid,
      traffic_ids: trafficIds,
      redirect_chain: redirectChain,
      request: { method: currentMethod, url: redactUrl(currentUrl), headers: redactHeaders(reqHeaders), body: currentMethod === 'GET' || currentMethod === 'HEAD' ? null : body },
    };
  }
}
