// Deterministic, evidence-centric analyzers for verification and retest.
// These functions never accept model reasoning text as proof. They inspect the actual captured
// requests/responses, artifact bytes, headers, ordering and relationships between fresh evidence.
import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import type { HttpTraffic } from '../../shared/types.js';
import type { VerifiedOastDnsReceipt, VerifiedOastReceipt } from './oast.js';
import type { ArtifactRow } from '../repositories/tasks.js';
import { matchTakeoverCname, matchTakeoverResponse } from '../tools/subdomain-fingerprints.js';
import { parseRawHttpResponses } from '../tools/adapters/raw-http-adapter.js';
import { normalizeDynamicForCompare } from './noise-normalization.js';

export interface ArtifactInspection {
  id: string;
  kind: string;
  role: string;
  sessionId: string | null;
  runId: string | null;
  createdAt: string;
  recordedSha256: string;
  expectedSha256: string;
  actualSha256: string;
  size: number;
  actualSize: number;
  hashOk: boolean;
  hasContent: boolean;
  text: string;
  detail: string;
}

// Artifact files are produced only inside the server-managed evidence directory. Paths are
// checked with realpath containment before reading so DB tampering or a symlink swap cannot
// make evidence verification/reporting read arbitrary local files.
let artifactAllowedRoots: string[] = [];

export function configureArtifactAllowedRoots(roots: string[]): void {
  artifactAllowedRoots = roots.filter(Boolean).map((r) => path.resolve(r));
}

export function checkArtifactPathContained(filePath: string, allowedRoots: string[] = artifactAllowedRoots): { allowed: boolean; realPath?: string; detail?: string } {
  if (!allowedRoots.length) {
    try { return { allowed: true, realPath: fs.realpathSync(filePath) }; } catch (err) { return { allowed: false, detail: `artifact file missing or unreadable: ${(err as Error).message}` }; }
  }
  try {
    const realFile = fs.realpathSync(filePath);
    const roots = allowedRoots.map((r) => { try { return fs.realpathSync(r); } catch { return path.resolve(r); } });
    if (!roots.some((root) => realFile === root || realFile.startsWith(root + path.sep))) {
      return { allowed: false, detail: 'artifact file rejected: path is outside the allowed evidence directory (containment failure)' };
    }
    return { allowed: true, realPath: realFile };
  } catch (err) {
    return { allowed: false, detail: `artifact file missing or unreadable: ${(err as Error).message}` };
  }
}

/** Stream-hash a contained artifact file without loading the full file into memory. */
export function sha256ContainedFile(filePath: string, allowedRoots: string[] = artifactAllowedRoots): { ok: boolean; sha256: string; size: number; detail: string } {
  const checked = checkArtifactPathContained(filePath, allowedRoots);
  if (!checked.allowed || !checked.realPath) return { ok: false, sha256: '', size: 0, detail: checked.detail ?? 'artifact path rejected' };
  const h = hashFileSync(checked.realPath);
  if (!h.exists) return { ok: false, sha256: '', size: 0, detail: h.error ?? 'artifact unreadable' };
  return { ok: true, sha256: h.sha, size: h.size, detail: 'ok' };
}

function hashFileSync(filePath: string): { exists: boolean; sha: string; size: number; preview: string; error?: string } {
  let fd: number | null = null;
  try {
    // Open with O_NOFOLLOW where available and hash/fstat the SAME file descriptor to avoid symlink/file replacement TOCTOU.
    const flags = fs.constants.O_RDONLY | ((fs.constants.O_NOFOLLOW as number | undefined) ?? 0);
    fd = fs.openSync(filePath, flags);
    const st = fs.fstatSync(fd);
    if (!st.isFile()) return { exists: false, sha: '', size: 0, preview: '', error: 'not a regular file' };
    const hash = crypto.createHash('sha256');
    const buf = Buffer.alloc(64 * 1024);
    let total = 0;
    const previewChunks: Buffer[] = [];
    let previewBytes = 0;
    while (true) {
      const n = fs.readSync(fd, buf, 0, buf.length, null);
      if (n <= 0) break;
      hash.update(buf.subarray(0, n));
      total += n;
      if (previewBytes < 256 * 1024) {
        const take = Math.min(n, 256 * 1024 - previewBytes);
        previewChunks.push(Buffer.from(buf.subarray(0, take)));
        previewBytes += take;
      }
    }
    return { exists: true, sha: hash.digest('hex'), size: total, preview: Buffer.concat(previewChunks).toString('utf8') };
  } catch (err) {
    return { exists: false, sha: '', size: 0, preview: '', error: (err as Error).message };
  } finally {
    if (fd !== null) { try { fs.closeSync(fd); } catch { /* ignore */ } }
  }
}

/**
 * Verify an artifact from its actual bytes (file or inline content), not merely from stored sha metadata.
 * `expectedSha256` is the sha recorded on the finding evidence row (falls back to artifact row when absent).
 */
export function inspectArtifact(row: ArtifactRow, expectedSha256?: string | null): ArtifactInspection {
  const expected = String(expectedSha256 ?? row.sha256 ?? '');
  let actualSha = '';
  let size = 0;
  let text = '';
  let exists = false;
  let detail = '';
  if (row.file_path) {
    const contained = checkArtifactPathContained(row.file_path);
    if (!contained.allowed || !contained.realPath) {
      exists = false;
      detail = contained.detail ?? 'artifact file rejected';
    } else {
      // Hash and stat the same O_NOFOLLOW-opened fd (no check-then-open replacement/symlink race).
      const h = hashFileSync(contained.realPath);
      exists = h.exists; actualSha = h.sha; size = h.size; text = h.preview;
      if (!h.exists) detail = `artifact file missing, symlink-rejected or unreadable: ${h.error ?? 'not found'}`;
    }
  } else if (row.content_text !== null && row.content_text !== undefined) {
    const buf = Buffer.from(String(row.content_text), 'utf8');
    exists = true; actualSha = crypto.createHash('sha256').update(buf).digest('hex'); size = buf.length; text = buf.subarray(0, 256 * 1024).toString('utf8');
  } else {
    detail = 'artifact has neither a file nor inline content';
  }
  const hashOk = exists && Boolean(actualSha) && actualSha === expected && actualSha === row.sha256 && size === Number(row.size);
  if (exists && !hashOk) {
    if (actualSha !== row.sha256) detail = `artifact file sha256 mismatch (recorded ${row.sha256.slice(0, 12)}, actual ${actualSha.slice(0, 12)})`;
    else if (expected && actualSha !== expected) detail = `evidence sha256 mismatch (evidence ${expected.slice(0, 12)}, actual ${actualSha.slice(0, 12)})`;
    else if (size !== Number(row.size)) detail = `artifact size mismatch (recorded ${row.size}, actual ${size})`;
  }
  if (hashOk) detail = `artifact bytes verified (${size} bytes, sha256 ${actualSha.slice(0, 12)}…)`;
  return { id: row.id, kind: String(row.kind ?? ''), role: String(row.role ?? ''), sessionId: row.session_id ?? null, runId: row.run_id ?? null, createdAt: String(row.created_at ?? ''), recordedSha256: String(row.sha256 ?? ''), expectedSha256: expected, actualSha256: actualSha, size: Number(row.size ?? 0), actualSize: size, hashOk, hasContent: exists, text, detail };
}

function decodeUrl(url: string): string {
  let out = String(url ?? '');
  try { out = decodeURIComponent(out); } catch { /* keep raw */ }
  return out.replace(/\+/g, ' ');
}
function headerVal(headers: Record<string, string> | undefined, name: string): string {
  if (!headers) return '';
  const target = name.toLowerCase();
  for (const [k, v] of Object.entries(headers)) if (k.toLowerCase() === target) return String(v ?? '');
  return '';
}
function reqText(t: HttpTraffic): string {
  const hdrs = Object.entries(t.requestHeaders ?? {}).map(([k, v]) => `${k}: ${v}`).join('\n');
  return `${decodeUrl(t.url)}\n${t.requestBody ?? ''}\n${hdrs}`;
}
function bodyOf(t: HttpTraffic): string { return String(t.responseBody ?? ''); }
function statusOf(t: HttpTraffic): number { return Number(t.status ?? 0); }
function is2xx(t: HttpTraffic): boolean { const s = statusOf(t); return s >= 200 && s < 300; }
function contentType(t: HttpTraffic): string { return headerVal(t.responseHeaders, 'content-type').toLowerCase(); }
function safeJson(s: string): unknown {
  try { return JSON.parse(s); } catch { return null; }
}
function collectKeys(v: unknown, keys: Set<string>, depth = 0): void {
  if (depth > 6 || v === null || v === undefined) return;
  if (Array.isArray(v)) { for (const x of v.slice(0, 50)) collectKeys(x, keys, depth + 1); return; }
  if (typeof v === 'object') {
    for (const [k, val] of Object.entries(v as Record<string, unknown>)) {
      keys.add(k.toLowerCase());
      collectKeys(val, keys, depth + 1);
    }
  }
}
const SENSITIVE_KEYS = ['email', 'phone', 'address', 'ssn', 'dob', 'balance', 'token', 'secret', 'owner', 'account', 'card', 'cardlast4', 'iban', 'salary', 'private', 'tenant', 'password', 'session', 'api_key', 'apikey', 'permissions', 'credits', 'sensitive', 'admin', 'isadmin', 'role', 'internal', 'ssn', 'passport', 'billing', 'payout'];
const STRONG_SENSITIVE_KEYS = ['email', 'phone', 'address', 'ssn', 'dob', 'balance', 'token', 'secret', 'owner', 'account', 'card', 'cardlast4', 'iban', 'salary', 'private', 'tenant', 'password', 'session', 'api_key', 'apikey', 'permissions', 'credits', 'sensitive', 'internal', 'passport', 'billing', 'payout'];


function hasAntiCsrfProtection(t: HttpTraffic): boolean {
  const h = Object.entries(t.requestHeaders ?? {}).some(([k, v]) => /csrf|xsrf|authenticity/i.test(k) && String(v ?? '').trim().length > 0);
  const body = String(t.requestBody ?? '');
  const b = /(?:^|[&"{,\s])(?:_?csrf|xsrf|authenticity_token|csrfmiddlewaretoken)["']?\s*[:=]\s*["']?[^\s,"'}]{3,}/i.test(body);
  return h || b;
}
function originOfUrl(url: string): string {
  try { return new URL(url).origin.toLowerCase(); } catch { return ''; }
}
function hostOfUrl(url: string): string {
  try { return new URL(url).host.toLowerCase(); } catch { return ''; }
}
function distinctRequestContexts(traffic: HttpTraffic[]): { urls: Set<string>; identities: Set<string>; objects: Set<string>; methods: Set<string> } {
  const urls = new Set<string>(); const identities = new Set<string>(); const objects = new Set<string>(); const methods = new Set<string>();
  for (const t of traffic) {
    methods.add((t.method ?? 'GET').toUpperCase());
    try { const u = new URL(t.url); urls.add(`${u.origin}${u.pathname}`); const params = [...u.searchParams.entries()].map(([k, v]) => `${k}=${v}`).join('&'); objects.add(`${u.pathname}?${params}`); } catch { urls.add(t.url); objects.add(t.url); }
    const auth = headerVal(t.requestHeaders, 'authorization');
    const cookie = headerVal(t.requestHeaders, 'cookie');
    const identHeader = headerVal(t.requestHeaders, 'x-user-id') || headerVal(t.requestHeaders, 'x-tenant-id') || headerVal(t.requestHeaders, 'x-role') || headerVal(t.requestHeaders, 'x-api-key');
    const fp = headerVal(t.requestHeaders, 'x-drift-request-fingerprint');
    identities.add(fp ? `fp:${fp}` : `${auth}|${cookie}|${identHeader}`);
  }
  return { urls, identities, objects, methods };
}

const GENERIC_IDENTITY_WORDS = new Set(['user', 'admin', 'member', 'active', 'true', 'false', 'null', 'none', 'anonymous', 'default', 'session', 'token', 'redacted', 'bearer']);
function parseCookieValues(header: string): string[] {
  const out: string[] = [];
  for (const part of String(header ?? '').split(';')) {
    const idx = part.indexOf('=');
    if (idx <= 0) continue;
    const name = part.slice(0, idx).trim().toLowerCase();
    const value = part.slice(idx + 1).trim();
    if (!value || /^\[?redacted\]?$/i.test(value) || value.length < 2 || value.length > 200) continue;
    out.push(value);
    // session ids often encode a readable identity label as the full value
    if (/^(?:sid|session|sessionid|user|username|account|email|uid|sub)$/i.test(name) && /^[a-z0-9._@-]{2,80}$/i.test(value)) out.push(value);
  }
  return out;
}
function decodeJwtPayload(token: string): Record<string, unknown> | null {
  const clean = String(token ?? '').replace(/^Bearer\s+/i, '').trim();
  const parts = clean.split('.');
  if (parts.length < 2) return null;
  try { return JSON.parse(Buffer.from(parts[1]!.replace(/-/g, '+').replace(/_/g, '/'), 'base64').toString('utf8')) as Record<string, unknown>; } catch { return null; }
}
function expandMarkerTokens(raw: string): string[] {
  const v = String(raw ?? '').trim().toLowerCase();
  if (!v || v.length < 2 || v.length > 200 || /^\[?redacted\]?$/.test(v) || GENERIC_IDENTITY_WORDS.has(v)) return [];
  if (!/^[a-z0-9._@:-]+$/i.test(v)) return [];
  const out = new Set<string>([v]);
  if (v.includes('@')) { const local = v.split('@')[0] ?? ''; if (local.length >= 3) out.add(local); }
  if (v.includes(':')) for (const p of v.split(':')) if (p.length >= 3) out.add(p);
  return [...out];
}
function identityContextOf(t: HttpTraffic): { key: string; markers: string[]; roleMarkers: string[]; tenantMarkers: string[]; anonymous: boolean; hasCredentials: boolean } {
  const headers = t.requestHeaders ?? {};
  const auth = headerVal(headers, 'authorization');
  const cookie = headerVal(headers, 'cookie');
  const apiKey = headerVal(headers, 'x-api-key') || headerVal(headers, 'api-key');
  const fp = headerVal(headers, 'x-drift-request-fingerprint');
  const label = headerVal(headers, 'x-drift-identity-label') || headerVal(headers, 'x-drift-principal');
  const markers = new Set<string>();
  for (const m of expandMarkerTokens(label)) markers.add(m);
  for (const h of ['x-user-id', 'x-username', 'x-account-id', 'x-email', 'x-principal']) {
    const raw = headerVal(headers, h); for (const m of expandMarkerTokens(raw)) markers.add(m);
  }
  for (const val of parseCookieValues(cookie)) for (const m of expandMarkerTokens(val)) markers.add(m);
  const roleMarkers = new Set<string>();
  for (const h of ['x-role', 'x-user-role']) for (const m of expandMarkerTokens(headerVal(headers, h))) roleMarkers.add(m);
  const tenantMarkers = new Set<string>();
  for (const h of ['x-tenant-id', 'x-org-id', 'x-organization-id']) for (const m of expandMarkerTokens(headerVal(headers, h))) tenantMarkers.add(m);
  const bearer = auth.replace(/^Bearer\s+/i, '').trim();
  if (bearer && !/^\[?redacted\]?$/i.test(auth)) {
    const jwt = decodeJwtPayload(bearer);
    if (jwt) {
      for (const k of ['sub', 'email', 'username', 'user', 'uid', 'user_id']) {
        const v = (jwt as Record<string, unknown>)[k];
        if (typeof v === 'string' || typeof v === 'number') for (const m of expandMarkerTokens(String(v))) markers.add(m);
      }
      for (const k of ['role', 'roles', 'scope']) {
        const v = (jwt as Record<string, unknown>)[k];
        if (typeof v === 'string') for (const m of expandMarkerTokens(v)) roleMarkers.add(m);
      }
      for (const k of ['tenant', 'tenant_id', 'org', 'account_id']) {
        const v = (jwt as Record<string, unknown>)[k];
        if (typeof v === 'string' || typeof v === 'number') for (const m of expandMarkerTokens(String(v))) tenantMarkers.add(m);
      }
    } else if (/^Basic\s+/i.test(auth)) {
      try { const dec = Buffer.from(auth.replace(/^Basic\s+/i, ''), 'base64').toString('utf8'); const user = dec.split(':')[0] ?? ''; for (const m of expandMarkerTokens(user)) markers.add(m); } catch { /* ignore */ }
    }
  }
  const hasCredentials = Boolean((cookie && cookie.trim()) || (auth && auth.trim()) || (apiKey && apiKey.trim()));
  const anonymous = !hasCredentials && markers.size === 0;
  const key = fp ? `fp:${fp}` : (label ? `label:${label.toLowerCase()}` : (markers.size ? `m:${[...markers].sort().join('|')}` : 'anonymous'));
  return { key, markers: [...markers], roleMarkers: [...roleMarkers], tenantMarkers: [...tenantMarkers], anonymous, hasCredentials };
}
function markerMatches(responseMarker: string, requestMarkers: string[]): boolean {
  const a = responseMarker.toLowerCase().trim();
  if (!a || a.length < 2 || GENERIC_IDENTITY_WORDS.has(a)) return false;
  const aLocal = a.includes('@') ? a.split('@')[0]! : a;
  for (const raw of requestMarkers) {
    const b = raw.toLowerCase().trim();
    if (!b || b.length < 2) continue;
    const bLocal = b.includes('@') ? b.split('@')[0]! : b;
    if (a === b || aLocal === bLocal) return true;
    if (b.length >= 4 && (a === bLocal || aLocal === b) && !/^\d+$/.test(b)) return true;
  }
  return false;
}
function collectResponseIdentityMarkers(body: string): Array<{ key: string; value: string }> {
  const out: Array<{ key: string; value: string }> = [];
  const seen = new Set<string>();
  const add = (key: string, value: unknown) => {
    if (typeof value !== 'string' && typeof value !== 'number') return;
    const v = String(value).trim().toLowerCase();
    if (!v || v.length < 2 || v.length > 160 || /^\[?redacted\]?$/.test(v)) return;
    const k = key.toLowerCase();
    if (['role', 'permissions', 'status', 'type', 'method'].includes(k)) return;
    const id = `${k}:${v}`;
    if (!seen.has(id)) { seen.add(id); out.push({ key: k, value: v }); }
  };
  const j = safeJson(body);
  if (j && typeof j === 'object') {
    const walk = (v: unknown, depth = 0) => {
      if (!v || typeof v !== 'object' || depth > 6) return;
      if (Array.isArray(v)) { for (const x of v.slice(0, 50)) walk(x, depth + 1); return; }
      for (const [k, val] of Object.entries(v as Record<string, unknown>)) {
        if (/^(?:owner(?:Id|_id|_email|Email)?|user(?:Id|_id|name|Name|Email|_email)?|username|email|account(?:Id|_id)?|tenant(?:Id|_id|Name|_name)?|org(?:Id|_id|Name|_name)?|organization(?:Id|_id)?|subject|sub|created_?by|member(?:Email|_email)?|profileEmail|contactEmail)$/i.test(k)) {
          if (val && typeof val === 'object') walk(val, depth + 1);
          else add(k, val);
        }
        if (val && typeof val === 'object') walk(val, depth + 1);
      }
    };
    walk(j);
  }
  for (const m of body.matchAll(/\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b/g)) add('email', m[0]);
  return out;
}
function extractRecordIdsFromUrl(raw: string): string[] {
  const out = new Set<string>();
  try {
    const u = new URL(raw);
    for (const seg of u.pathname.split('/')) {
      if (/^\d{1,16}$/.test(seg)) out.add(seg);
      else if (/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(seg)) out.add(seg.toLowerCase());
    }
    for (const [k, v] of u.searchParams.entries()) if (/^(?:id|uid|user_?id|account_?id|order_?id|tenant_?id|object_?id|record_?id)$/i.test(k) && v.length > 0 && v.length <= 80) out.add(v.toLowerCase());
  } catch { /* ignore */ }
  return [...out];
}
function extractRecordIdsFromBody(body: string): string[] {
  const j = safeJson(body);
  const out = new Set<string>();
  if (!j || typeof j !== 'object') return [];
  const walk = (v: unknown, depth = 0) => {
    if (!v || typeof v !== 'object' || depth > 5) return;
    if (Array.isArray(v)) { for (const x of v.slice(0, 20)) walk(x, depth + 1); return; }
    for (const [k, val] of Object.entries(v as Record<string, unknown>)) {
      if (/^(?:id|_id|uid|user_?id|account_?id|order_?id|object_?id|record_?id|tenant_?id)$/i.test(k) && (typeof val === 'string' || typeof val === 'number') && String(val).length <= 80) out.add(String(val).toLowerCase());
      if (val && typeof val === 'object') walk(val, depth + 1);
    }
  };
  walk(j);
  return [...out];
}

const PLACEHOLDER_VALUE_RE = /^(?:n\/?a|null|none|undefined|true|false|0|1|user|admin|member|active|enabled|public|private|default|example|sample|test|demo|dummy|placeholder|changeme|redacted|todo|tbd|short|ok|success|error)$/i;
function isHighEntropySecret(value: string): boolean {
  if (!value || value.length < 12 || PLACEHOLDER_VALUE_RE.test(value)) return false;
  if (/(?:example|sample|dummy|placeholder|your[_-]|changeme|redacted|replace[_-]?me|documentation|api[_-]?key[_-]?here)/i.test(value)) return false;
  if (/^(.)\1+$/.test(value)) return false;
  // Reject ordinary lowercase hyphenated words/phrases (e.g. not-a-real-key) that are not credential-shaped.
  if (/^[a-z]+(?:-[a-z]+)+$/.test(value)) return false;
  const counts = new Map<string, number>();
  for (const ch of value) counts.set(ch, (counts.get(ch) ?? 0) + 1);
  let entropy = 0;
  for (const n of counts.values()) { const p = n / value.length; entropy -= p * Math.log2(p); }
  return entropy >= 2.8 && /[A-Za-z]/.test(value) && (/[0-9]/.test(value) || /[._~+\/=-]/.test(value) || /[A-Z]/.test(value));
}
function isCredentialShapedValue(value: string): boolean {
  const v = String(value ?? '').trim();
  if (v.length < 8 || PLACEHOLDER_VALUE_RE.test(v)) return false;
  if (/(?:example|sample|dummy|placeholder|your[_-]|changeme|redacted|replace[_-]?me|documentation|api[_-]?key[_-]?here)/i.test(v)) return false;
  if (/^sk-[A-Za-z0-9_-]{12,}$/.test(v)) return true;
  if (/^gh[pousr]_[A-Za-z0-9]{20,}$/.test(v)) return true;
  if (/^AKIA[0-9A-Z]{16}$/.test(v)) return true;
  if (/^eyJ[a-zA-Z0-9_-]{10,}\.[a-zA-Z0-9_-]{10,}\.[a-zA-Z0-9_-]{10,}$/.test(v)) return true;
  if (/-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----/.test(v)) return true;
  return isHighEntropySecret(v);
}
function extractDisclosureSecrets(body: string): Array<{ key: string; value: string; kind: string }> {
  const out: Array<{ key: string; value: string; kind: string }> = [];
  const seen = new Set<string>();
  const add = (key: string, value: string, kind: string) => {
    const v = value.trim().replace(/^["']|["']$/g, '');
    if (!v || v.length > 500 || seen.has(v)) return;
    seen.add(v); out.push({ key, value: v, kind });
  };
  const j = safeJson(body);
  if (j && typeof j === 'object') {
    const walk = (v: unknown, prefix = '', depth = 0) => {
      if (!v || typeof v !== 'object' || depth > 6) return;
      if (Array.isArray(v)) { for (const x of v.slice(0, 30)) walk(x, prefix, depth + 1); return; }
      for (const [k, val] of Object.entries(v as Record<string, unknown>)) {
        const key = prefix ? `${prefix}.${k}` : k;
        if (typeof val === 'string' && /(?:secret|password|passwd|api[_-]?key|apikey|access[_-]?token|refresh[_-]?token|client[_-]?secret|private[_-]?key|session[_-]?token|auth[_-]?token|bearer)/i.test(k)) {
          if (isCredentialShapedValue(val)) add(key, val, 'credential-field');
        }
        if (val && typeof val === 'object') walk(val, key, depth + 1);
      }
    };
    walk(j);
  }
  for (const m of body.matchAll(/-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----[\s\S]{0,400}?-----END (?:RSA |EC |OPENSSH )?PRIVATE KEY-----/g)) add('body', m[0], 'private-key');
  for (const m of body.matchAll(/\b(?:sk-[A-Za-z0-9_-]{12,}|gh[pousr]_[A-Za-z0-9]{20,}|AKIA[0-9A-Z]{16}|eyJ[a-zA-Z0-9_-]{10,}\.[a-zA-Z0-9_-]{10,}\.[a-zA-Z0-9_-]{10,})\b/g)) add('body', m[0], 'known-token-format');
  for (const m of body.matchAll(/\b(?:DB_PASSWORD|DATABASE_URL|STRIPE_SECRET|AWS_SECRET|API_KEY|SECRET_KEY|PASSWORD)\s*[:=]\s*([^\s"'<>]{8,120})/g)) {
    if (isCredentialShapedValue(m[1]!)) add('body', m[1]!, 'env-assignment');
  }
  if (/root:x:0:0:root:\/root:\/bin\/(?:bash|sh)/.test(body)) add('body', 'root:x:0:0:root:/root:/bin/sh', 'shadow-passwd');
  return out;
}
function extractSensitiveValues(body: string): Array<{ key: string; value: string; kind: 'email' | 'secret' | 'privileged' | 'pii' | 'tenant' }> {
  const out: Array<{ key: string; value: string; kind: 'email' | 'secret' | 'privileged' | 'pii' | 'tenant' }> = [];
  const seen = new Set<string>();
  const add = (key: string, value: unknown, kind: 'email' | 'secret' | 'privileged' | 'pii' | 'tenant', allowBoolean = false) => {
    if (typeof value !== 'string' && typeof value !== 'number' && typeof value !== 'boolean') return;
    const v = String(value).trim();
    if (!v || /^\[?redacted\]?$/i.test(v)) return;
    if (!allowBoolean && PLACEHOLDER_VALUE_RE.test(v)) return;
    if (v.length > 500) return;
    const id = `${key}:${v}`;
    if (!seen.has(id)) { seen.add(id); out.push({ key, value: v, kind }); }
  };
  const j = safeJson(body);
  if (j && typeof j === 'object') {
    const walk = (v: unknown, prefix = '', depth = 0) => {
      if (!v || typeof v !== 'object' || depth > 6) return;
      if (Array.isArray(v)) { for (const x of v.slice(0, 30)) walk(x, prefix, depth + 1); return; }
      for (const [k, val] of Object.entries(v as Record<string, unknown>)) {
        const key = prefix ? `${prefix}.${k}` : k;
        const leaf = k.toLowerCase();
        if (typeof val === 'string' && /email/i.test(leaf) && /^[^@\s]+@[^@\s]+\.[a-z]{2,}$/i.test(val)) add(key, val, 'email');
        else if (typeof val === 'string' && /(?:secret|password|passwd|api[_-]?key|apikey|access[_-]?token|refresh[_-]?token|client[_-]?secret|private[_-]?key|session[_-]?token|auth[_-]?token|bearer|token|credential)/i.test(leaf) && isCredentialShapedValue(val)) add(key, val, 'secret');
        else if (/^(?:role|is[_-]?admin|admin|permissions|approved|privileged|verified)$/i.test(leaf) && (val === true || /^(?:admin|superuser|root|owner|approved|privileged)$/i.test(String(val)))) add(key, val, 'privileged', val === true);
        else if (/^(?:sensitive|private|internal_data|confidential)$/i.test(leaf) && typeof val === 'string' && val.length >= 6 && !PLACEHOLDER_VALUE_RE.test(val)) add(key, val, 'pii');
        else if (/^(?:tenant|org|organization|account|owner|balance|credits?|ssn|card(?:last4|number|no)?|iban|phone|address|salary|payout)$/i.test(leaf) && String(val).length >= 2 && !/^(?:tenant-a|tenant-b|t1|t2)$/i.test(String(val))) {
          add(key, val, /tenant|org|organization/i.test(leaf) ? 'tenant' : 'pii');
        }
        if (val && typeof val === 'object') walk(val, key, depth + 1);
      }
    };
    walk(j);
  }
  for (const m of body.matchAll(/\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b/g)) add('email', m[0], 'email');
  for (const sec of extractDisclosureSecrets(body)) add(sec.key, sec.value, 'secret');
  return out;
}

export function sensitiveBodyInfo(body: string): { hasJson: boolean; keys: string[]; strong: boolean; hasAdmin: boolean; values: Array<{ key: string; value: string; kind: string }> } {
  const j = safeJson(body);
  const values = extractSensitiveValues(body);
  if (j && typeof j === 'object') {
    const keys = new Set<string>(); collectKeys(j, keys);
    return { hasJson: true, keys: [...keys], strong: values.length > 0, hasAdmin: values.some((v) => v.kind === 'privileged'), values };
  }
  return { hasJson: false, keys: values.map((v) => v.key), strong: values.length > 0, hasAdmin: values.some((v) => v.kind === 'privileged'), values };
}

// ---------- CSP parsing / inline script execution analysis ----------
export interface CspPolicy { directives: Map<string, string[]> }
export function parseCspHeader(header: string): CspPolicy[] {
  const raw = String(header ?? '').trim();
  if (!raw) return [];
  // Multiple policies may be comma-separated in one header (quoted commas ignored).
  const policyTexts: string[] = [];
  let cur = '';
  let quote = '';
  for (const ch of raw) {
    if (ch === "'" || ch === '"') quote = quote === ch ? '' : (quote || ch);
    if (ch === ',' && !quote) { if (cur.trim()) policyTexts.push(cur.trim()); cur = ''; continue; }
    cur += ch;
  }
  if (cur.trim()) policyTexts.push(cur.trim());
  return policyTexts.map((text) => {
    const directives = new Map<string, string[]>();
    for (const part of text.split(';')) {
      const tokens = part.trim().split(/\s+/).filter(Boolean);
      if (!tokens.length) continue;
      const name = tokens[0]!.toLowerCase();
      if (!directives.has(name)) directives.set(name, tokens.slice(1));
    }
    return { directives };
  });
}

function scriptDirective(policy: CspPolicy, kind: 'script-tag' | 'event-handler' | 'javascript-url'): { name: string; sources: string[] } | null {
  const order = kind === 'script-tag'
    ? ['script-src-elem', 'script-src', 'default-src']
    : kind === 'event-handler'
      ? ['script-src-attr', 'script-src', 'default-src']
      : ['script-src-elem', 'script-src', 'default-src'];
  for (const name of order) {
    if (policy.directives.has(name)) return { name, sources: policy.directives.get(name)! };
  }
  return null;
}

function htmlUnescapeBasic(s: string): string {
  return s.replace(/&quot;/g, '"').replace(/&#39;|&apos;/g, "'").replace(/&lt;/g, '<').replace(/&gt;/g, '>').replace(/&amp;/g, '&');
}

function inlineScriptDetails(payload: string): { tagNonce: string; content: string } | null {
  const m = String(payload ?? '').match(/<script\b([^>]*)>([\s\S]*?)<\/script>/i);
  if (!m) return null;
  const attrs = m[1] ?? '';
  const nonceMatch = attrs.match(/\bnonce\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+))/i);
  const tagNonce = nonceMatch ? htmlUnescapeBasic(nonceMatch[1] ?? nonceMatch[2] ?? nonceMatch[3] ?? '') : '';
  return { tagNonce, content: m[2] ?? '' };
}

/** True only when every enforced CSP policy allows the specific reflected inline execution. */
export function cspAllowsInlineExecution(header: string, payload: string, kind: 'script-tag' | 'event-handler' | 'javascript-url' = 'script-tag'): { allowed: boolean; reason: string } {
  const policies = parseCspHeader(header);
  if (!policies.length) return { allowed: true, reason: 'no CSP header' };
  const details = kind === 'script-tag' ? inlineScriptDetails(payload) : null;
  for (let i = 0; i < policies.length; i++) {
    const dir = scriptDirective(policies[i]!, kind);
    if (!dir) continue; // policy does not restrict script execution
    const rawSources = dir.sources;
    const src = rawSources.map((t) => t.toLowerCase());
    if (!src.length) continue; // empty directive allows (no restriction tokens)
    if (src.includes("'none'")) return { allowed: false, reason: `policy ${i + 1} ${dir.name} contains 'none'` };
    const hasNonceSource = rawSources.some((t) => /^'nonce-/i.test(t));
    const hasHashSource = rawSources.some((t) => /^'sha(?:256|384|512)-/i.test(t));
    const hasStrictDynamic = src.includes("'strict-dynamic'");
    const hasUnsafeInline = src.includes("'unsafe-inline'");
    if (kind === 'script-tag' && details) {
      // Nonce or hash matching the concrete payload satisfies this policy even without unsafe-inline.
      if (details.tagNonce && rawSources.some((t) => /^'nonce-/i.test(t) && t.slice(7, -1) === details.tagNonce)) continue;
      if (hasHashSource && details.content) {
        let matched = false;
        for (const alg of ['256', '384', '512'] as const) {
          const digest = crypto.createHash(`sha${alg}`).update(details.content, 'utf8').digest('base64');
          if (rawSources.some((t) => t.toLowerCase().startsWith(`'sha${alg}-`) && t.slice(8, -1) === digest)) { matched = true; break; }
        }
        if (matched) continue;
      }
      // With nonce/hash/strict-dynamic present, 'unsafe-inline' is ignored by CSP.
      if (hasNonceSource || hasHashSource || hasStrictDynamic) return { allowed: false, reason: `policy ${i + 1} ${dir.name} requires matching nonce/hash or strict-dynamic blocks inline script` };
      if (hasUnsafeInline) continue;
      return { allowed: false, reason: `policy ${i + 1} ${dir.name} lacks 'unsafe-inline' (unsafe-eval does not allow inline execution)` };
    }
    if (hasStrictDynamic) return { allowed: false, reason: `policy ${i + 1} ${dir.name} strict-dynamic blocks inline handlers` };
    if (hasUnsafeInline) continue;
    return { allowed: false, reason: `policy ${i + 1} ${dir.name} lacks 'unsafe-inline'` };
  }
  return { allowed: true, reason: 'all CSP policies allow this inline execution (unsafe-inline or matching nonce/hash)' };
}

function cspBlocksInlineExecution(header: string, payload: string): { blocked: boolean; reason: string } {
  const m = String(payload ?? '').trim();
  let kind: 'script-tag' | 'event-handler' | 'javascript-url' = 'script-tag';
  if (/^<script\b/i.test(m)) kind = 'script-tag';
  else if (/^javascript:/i.test(m)) kind = 'javascript-url';
  else if (/(?:\son[a-z]+\s*=|^on[a-z]+\s*=)/i.test(` ${m}`)) kind = 'event-handler';
  const res = cspAllowsInlineExecution(header, payload, kind);
  return { blocked: !res.allowed, reason: res.reason };
}


function canonicalJsonOrText(value: string): unknown {
  try { return JSON.parse(value); } catch { return value; }
}

function sameUrlIgnoringQueryOrder(a: string, b: string): boolean {
  try {
    const ua = new URL(a); const ub = new URL(b);
    if (ua.origin.toLowerCase() !== ub.origin.toLowerCase() || ua.pathname !== ub.pathname) return false;
    const pa = [...ua.searchParams.entries()].sort((x, y) => x[0].localeCompare(y[0]) || x[1].localeCompare(y[1]));
    const pb = [...ub.searchParams.entries()].sort((x, y) => x[0].localeCompare(y[0]) || x[1].localeCompare(y[1]));
    return JSON.stringify(pa) === JSON.stringify(pb);
  } catch { return a === b; }
}
function requestObjectKey(t: HttpTraffic): string {
  const method = String(t.method ?? 'GET').toUpperCase();
  try {
    const u = new URL(t.url);
    const params = [...u.searchParams.entries()].sort((x, y) => x[0].localeCompare(y[0]) || x[1].localeCompare(y[1])).map(([k, v]) => `${k}=${v}`).join('&');
    return `${method} ${u.origin.toLowerCase()}${u.pathname}${params ? `?${params}` : ''}`;
  } catch { return `${method} ${t.url}`; }
}
function endpointKey(t: HttpTraffic): string {
  try { const u = new URL(t.url); return `${u.origin.toLowerCase()}${u.pathname}`; } catch { return String(t.url); }
}
function hasAmbientCookie(t: HttpTraffic): boolean {
  const c = headerVal(t.requestHeaders, 'cookie').trim();
  return Boolean(c && c !== '[REDACTED]' ? c.length > 0 : c.length > 0);
}
function requestMarkersOf(t: HttpTraffic): string[] {
  return identityContextOf(t).markers;
}
function responseOwnersOf(body: string): Array<{ key: string; value: string }> {
  return collectResponseIdentityMarkers(body);
}
function bodyContainsOwnerMarker(body: string, owners: Array<{ key: string; value: string }>): Array<{ key: string; value: string }> {
  return owners.filter((o) => markerMatches(o.value, [body]) || body.toLowerCase().includes(o.value.toLowerCase()));
}

export function extractDangerousXssPayloads(req: string): string[] {
  const out = new Set<string>();
  for (const m of req.matchAll(/<script\b[^>]*>[\s\S]{0,300}?<\/script>/gi)) out.add(m[0]);
  for (const m of req.matchAll(/<(?:svg|img|iframe|object|embed|math|details|video|audio|body|input|a)\b[^>]{0,400}>/gi)) out.add(m[0]);
  // Event handler fragments in attributes (e.g. onerror=... inside a tag) are covered by tag match; keep standalone javascript: URLs too.
  for (const m of req.matchAll(/javascript:[^\s"'<>]{4,200}/gi)) out.add(m[0]);
  return [...out].filter((x) => x.length >= 6 && (/(?:on[a-z]+\s*=|javascript:|<script)/i.test(x)));
}

export function classifyXssContext(body: string, offset: number, payload: string): { active: boolean; context: string; reason: string } {
  const before = body.slice(0, offset);
  const lowerBefore = before.toLowerCase();
  // HTML comments
  const lastCommentOpen = lowerBefore.lastIndexOf('<!--');
  const lastCommentClose = lowerBefore.lastIndexOf('-->');
  if (lastCommentOpen > lastCommentClose) return { active: false, context: 'html-comment', reason: 'payload appears inside an HTML comment' };
  // raw-text / inert containers (whatwg parsing treats contents as text for these).
  let lastOpenIdx = -1; let lastOpenTag = '';
  for (const tag of ['textarea', 'title', 'xmp', 'iframe', 'noembed', 'noframes', 'noscript', 'style', 'plaintext']) {
    const re = new RegExp(`<${tag}\\b|</${tag}\\s*>`, 'ig');
    let m: RegExpExecArray | null;
    while ((m = re.exec(lowerBefore)) !== null) {
      if (m.index > lastOpenIdx) { lastOpenIdx = m.index; lastOpenTag = m[0].startsWith('</') ? '' : tag; }
    }
  }
  if (lastOpenIdx >= 0 && lastOpenTag) return { active: false, context: `inert-${lastOpenTag}`, reason: `payload appears inside inert <${lastOpenTag}> raw-text content` };
  // Inside a script block without closing it: markup is JS source text, not an HTML tag (unless the payload itself spans/closes the script).
  const lastScriptOpen = lowerBefore.lastIndexOf('<script');
  const lastScriptClose = lowerBefore.lastIndexOf('</script');
  if (lastScriptOpen > lastScriptClose && !/<\/script/i.test(payload)) {
    // If the payload is pure script content (javascript:) inside an executable script, it may execute; but extracted dangerous markup is inert.
    if (!/^(?:javascript:)/i.test(payload)) return { active: false, context: 'script-data', reason: 'dangerous markup appears inside script data without closing the script element' };
  }
  // Attribute value context: an unclosed tag before the payload with an open quote means the payload text is inside an attribute value.
  const lastLt = lowerBefore.lastIndexOf('<');
  const lastGt = lowerBefore.lastIndexOf('>');
  if (lastLt > lastGt) {
    const segment = before.slice(lastLt);
    let quote = '';
    for (let i = 0; i < segment.length; i++) {
      const ch = segment[i]!;
      if ((ch === '"' || ch === "'") && (i === 0 || segment[i - 1] !== '\\')) quote = quote === ch ? '' : (quote || ch);
    }
    if (quote) return { active: false, context: 'attribute-value', reason: 'dangerous markup appears inside a quoted attribute value without breaking out' };
  }
  // Determine high-level active context.
  if (/^<script/i.test(payload)) return { active: true, context: 'script-tag', reason: 'raw <script> element appears in active HTML context' };
  if (/^<[a-z].*\son[a-z]+\s*=/i.test(payload)) return { active: true, context: 'html-event-handler', reason: 'raw element with inline event handler appears in active HTML context' };
  if (/^javascript:/i.test(payload)) return { active: true, context: 'javascript-url', reason: 'javascript: URL reflected in active HTML context' };
  return { active: false, context: 'unknown', reason: 'reflected markup is not a directly executable tag/event context' };
}

function analyzeXss(traffic: HttpTraffic[], artifactTexts: string[]): { passed: boolean; detail: string } {
  if (!traffic.length) return { passed: false, detail: 'no fresh traffic evidence for XSS verification' };
  // Browser/DOM execution artifact must contain an explicit execution marker; screenshots or arbitrary artifacts are not enough.
  for (const text of artifactTexts) {
    if (/(?:driftXss|XSS_EXECUTED|window\.__driftXss)/i.test(text) && traffic.some((t) => /(?:driftXss|XSS_EXECUTED|__driftXss)/i.test(reqText(t)))) {
      return { passed: true, detail: 'fresh artifact contains explicit browser/DOM XSS execution marker tied to the test payload' };
    }
  }
  const attackRequests = traffic.filter((t) => extractDangerousXssPayloads(reqText(t)).length > 0);
  const controlTraffic = traffic.filter((t) => !attackRequests.includes(t));
  if (!attackRequests.length) return { passed: false, detail: 'no fresh request contains an executable XSS payload' };
  if (!controlTraffic.length) return { passed: false, detail: 'no fresh baseline/control request accompanies the XSS payload (paired control evidence required)' };
  if (!attackRequests.some((a) => controlTraffic.some((c) => endpointKey(a) === endpointKey(c)))) return { passed: false, detail: 'fresh baseline/control request does not target the same endpoint as the XSS payload request' };
  for (const c of controlTraffic) {
    const cb = bodyOf(c);
    for (const p of extractDangerousXssPayloads(reqText(c))) if (cb.includes(p) && !classifyXssContext(cb, cb.indexOf(p), p).active) return { passed: false, detail: 'control response already exhibits the payload behavior (not a differential injection)' };
  }
  for (const t of attackRequests) {
    const ct = contentType(t);
    const body = bodyOf(t);
    if (!body) continue;
    if (!ct.includes('text/html') && !ct.includes('application/xhtml+xml')) continue; // raw HTML in JSON/text is not browser-executable HTML
    for (const payload of extractDangerousXssPayloads(reqText(t))) {
      if (!body.includes(payload)) continue;
      if (controlTraffic.some((c) => bodyOf(c).includes(payload))) return { passed: false, detail: 'payload also present in control response (baseline not clean)' };
      let searchFrom = 0;
      let sawInert: string | null = null;
      while (true) {
        const idx = body.indexOf(payload, searchFrom);
        if (idx < 0) break;
        searchFrom = idx + payload.length;
        const ctx = classifyXssContext(body, idx, payload);
        if (!ctx.active) { sawInert = `reflected XSS payload is inert (${ctx.context}: ${ctx.reason})`; continue; }
        const csp = headerVal(t.responseHeaders, 'content-security-policy');
        if (csp) {
          const cspCheck = cspBlocksInlineExecution(csp, payload);
          if (cspCheck.blocked) { sawInert = `raw executable markup found in ${ctx.context} context, but CSP blocks inline script execution (${cspCheck.reason}) and no browser execution marker artifact was supplied`; continue; }
        }
        return { passed: true, detail: `fresh attack response contains raw executable XSS payload in active ${ctx.context} context; fresh baseline control is clean and CSP does not block inline execution` };
      }
      if (sawInert) return { passed: false, detail: sawInert };
    }
  }
  return { passed: false, detail: 'fresh responses do not contain a raw executable XSS payload in an active HTML context' };
}

function analyzeSqliNoSqli(category: string, traffic: HttpTraffic[]): { passed: boolean; detail: string } {
  if (traffic.length < 2) return { passed: false, detail: 'SQL/NoSQL injection requires paired baseline/control and attack traffic (at least 2 fresh requests)' };
  const attackRe = category === 'nosqli'
    ? /\$ne|\$gt|\$lt|\$regex|\$where|\[(?:\$ne|\$gt|\$regex)\]|'?\s*(?:\|\||&&)\s*'?1'?\s*==\s*'?1/i
    : /(?:'|"|\)|;|--|\/\*|\bUNION\b|\bOR\b\s+\d+\s*=\s*\d+|\bAND\b\s+\d+\s*=\s*\d+|pg_sleep|sleep\s*\(|waitfor\s+delay|extractvalue|updatexml|benchmark\s*\()/i;
  const errorRe = /(?:SQL syntax|mysql_fetch|mysqli?|ORA-\d{4,}|PostgreSQL|PG::|SQLite\/JDBC|sqlite3\.OperationalError|SQLITE_ERROR|unclosed quotation mark|quoted string not properly terminated|You have an error in your SQL syntax|syntax error at or near|SQLITE_ERROR:\s*near|SequelizeDatabaseError|PrismaClientKnownRequestError|ODBC SQL Server Driver|MongoServerError|MongoError|CastError|BSONError)/i;
  const injectedSqlPayloadText = (t: HttpTraffic): string => {
    const parts: string[] = [];
    try { const u = new URL(t.url); for (const v of u.searchParams.values()) if (v) parts.push(v); } catch { /* ignore */ }
    if (t.requestBody) {
      const raw = String(t.requestBody);
      try {
        const j = JSON.parse(raw) as unknown;
        const walk = (v: unknown, depth = 0): void => {
          if (depth > 8 || v === null || v === undefined) return;
          if (typeof v === 'string' || typeof v === 'number') { parts.push(String(v)); return; }
          if (Array.isArray(v)) { for (const x of v.slice(0, 100)) walk(x, depth + 1); return; }
          if (typeof v === 'object') {
            for (const [k, x] of Object.entries(v as Record<string, unknown>)) { parts.push(k); walk(x, depth + 1); }
          }
        };
        walk(j);
      } catch {
        parts.push(raw);
        try { parts.push(decodeURIComponent(raw)); } catch { /* ignore */ }
      }
    }
    return parts.join('\n');
  };
  // SQL payload detection must inspect request parameter/field values, not JSON syntax quotes in baseline bodies.
  const attack = traffic.filter((t) => attackRe.test(injectedSqlPayloadText(t)));
  const control = traffic.filter((t) => !attack.includes(t));
  if (!attack.length) return { passed: false, detail: `no fresh request contains ${category === 'nosqli' ? 'a NoSQL operator payload' : 'SQL metacharacters/payload'}` };
  if (!control.length) return { passed: false, detail: 'no fresh baseline/control request found for SQL/NoSQL injection comparison' };
  const controlBodies = control.map(bodyOf).join('\n');
  // 1) Error-based: database error signature appears only in attack response, absent from all control responses.
  for (const t of attack) {
    const body = bodyOf(t);
    const err = body.match(errorRe)?.[0];
    if (err && !errorRe.test(controlBodies) && !control.some((c) => bodyOf(c).includes(err))) {
      return { passed: true, detail: `database error signature "${err}" appears in fresh attack response and is absent from all fresh baseline/control responses` };
    }
  }
  // 1b) Authentication bypass: SQL-metacharacter request yields a concrete auth token/session response where every fresh control was denied (401/403) without a token.
  if (category === 'sqli') {
    const hasAuthToken = (t: HttpTraffic): boolean => /"(?:token|access_token|refresh_token|sessionId|session_id)"\s*:\s*"[^"]{4,}"/i.test(bodyOf(t)) || /"authentication"\s*:\s*\{/i.test(bodyOf(t));
    const deniedControls = control.filter((c) => [401, 403].includes(statusOf(c)));
    const anyControlAuth = control.some((c) => is2xx(c) && hasAuthToken(c));
    if (deniedControls.length && !anyControlAuth) {
      for (const a of attack) {
        if (is2xx(a) && hasAuthToken(a) && deniedControls.every((c) => !hasAuthToken(c))) {
          return { passed: true, detail: `SQL injection authentication-bypass proof: fresh SQL-metacharacter payload request ${a.id} received HTTP ${statusOf(a)} with an authentication token/session response while all ${deniedControls.length} fresh control request(s) were denied (HTTP ${deniedControls.map(statusOf).join('/')}) without a token` };
        }
      }
    }
  }
  // 2) Boolean differential with payload-echo stripping and dynamic-noise normalization and matched controls.
  const trueRe = /(?:AND|OR)\s+['"]?1['"]?\s*=\s*['"]?1['"]?|\bAND\s+1\s*=\s*1\b|\bOR\s+1\s*=\s*1\b|['"]\s*=\s*['"]|1\s*==\s*1/i;
  const falseRe = /(?:AND|OR)\s+['"]?1['"]?\s*=\s*['"]?2['"]?|\bAND\s+1\s*=\s*2\b|\bOR\s+1\s*=\s*1\+1\b|['"]\s*=\s*['"][^'"]+['"]|1\s*==\s*2/i;
  const trueReqs = traffic.filter((t) => trueRe.test(reqText(t)) && !falseRe.test(reqText(t)));
  const falseReqs = traffic.filter((t) => falseRe.test(reqText(t)));
  if (trueReqs.length && falseReqs.length) {
    const baselineNorm = new Set(control.map((c) => normalizeDynamicForCompare(bodyOf(c), [reqText(c)])));
    for (const tr of trueReqs) for (const fr of falseReqs) {
      if (endpointKey(tr) !== endpointKey(fr)) continue;
      if (statusOf(tr) !== 200 && statusOf(fr) !== 200) continue;
      const echoed = [tr.url, fr.url, String(tr.requestBody ?? ''), String(fr.requestBody ?? '')];
      // Extract query/body values so reflection of the exact payload is normalized away.
      const vals: string[] = [];
      for (const src of echoValsFromRequest(tr).concat(echoValsFromRequest(fr), echoValsFromRequest(control[0]!))) vals.push(src);
      const tNorm = normalizeDynamicForCompare(bodyOf(tr), vals.concat(echoed));
      const fNorm = normalizeDynamicForCompare(bodyOf(fr), vals.concat(echoed));
      if (tNorm === fNorm && statusOf(tr) === statusOf(fr)) continue;
      const tCanon = canonicalJsonOrText(tNorm); const fCanon = canonicalJsonOrText(fNorm);
      const statusChanged = statusOf(tr) !== statusOf(fr);
      const jsonShapeDiff = (() => {
        if (tCanon && fCanon && typeof tCanon === 'object' && typeof fCanon === 'object') {
          const structure = (x: unknown): string => {
            if (Array.isArray(x)) return `array(${x.length})[${x.length ? structure(x[0]) : ''}]`;
            if (x && typeof x === 'object') return `object{${Object.keys(x as Record<string, unknown>).sort().map((k) => `${k}:${structure((x as Record<string, unknown>)[k])}`).join(',')}}`;
            return typeof x;
          };
          return structure(tCanon) !== structure(fCanon);
        }
        return false;
      })();
      const lengthDiff = Math.abs(tNorm.length - fNorm.length);
      if (!statusChanged && !jsonShapeDiff && lengthDiff <= 8) continue;
      // Require repetition consistency where repeated requests exist, and at least one control matching the stable baseline shape.
      const tSame = traffic.filter((x) => x.url === tr.url && x.method === tr.method).map((x) => normalizeDynamicForCompare(bodyOf(x), vals));
      const fSame = traffic.filter((x) => x.url === fr.url && x.method === fr.method).map((x) => normalizeDynamicForCompare(bodyOf(x), vals));
      if (new Set(tSame).size > 1 || new Set(fSame).size > 1) continue;
      const controlMatchesBaseline = control.some((c) => endpointKey(c) === endpointKey(tr) && baselineNorm.has(normalizeDynamicForCompare(bodyOf(c), vals)));
      if (!controlMatchesBaseline && !statusChanged) continue;
      return { passed: true, detail: `matched boolean differential after echo/dynamic-noise normalization: true-condition (HTTP ${statusOf(tr)}) differs structurally from false-condition (HTTP ${statusOf(fr)}) while fresh baseline control matched ${controlMatchesBaseline ? 'the stable baseline response' : 'a distinct control status'}` };
    }
  }
  // 3) NoSQL operator auth/data bypass: operator request gets 2xx with concrete sensitive values where control errored/denied/empty.
  if (category === 'nosqli') {
    for (const t of attack) {
      const tj = safeJson(bodyOf(t));
      const sameEpControls = control.filter((c) => endpointKey(c) === endpointKey(t));
      if (!sameEpControls.length) continue;
      const controlDenied = sameEpControls.some((c) => statusOf(c) >= 400 || statusOf(c) === 0);
      const controlEmpty = sameEpControls.every((c) => { const cj = safeJson(bodyOf(c)); return cj === null || (Array.isArray(cj) ? cj.length === 0 : typeof cj === 'object' && Object.keys(cj as Record<string, unknown>).length === 0); });
      if (is2xx(t) && tj !== null && (controlDenied || controlEmpty)) {
        const info = sensitiveBodyInfo(bodyOf(t));
        if (info.strong) return { passed: true, detail: `NoSQL operator payload changed a denied/empty baseline into HTTP ${statusOf(t)} structured data containing concrete sensitive value(s) (${info.values.slice(0, 3).map((v) => v.key).join(', ')})` };
      }
    }
  }
  // 4) SQL time-based blind: requires >=3 repeated sleep-style attack samples vs >=3 controls with separated medians.
  //    A single slow response/anomaly is rejected (network jitter/GC/loopback scheduling cannot establish blind SQLi).
  if (category === 'sqli') {
    const timeReqs = traffic.filter((t) => /\b(?:sleep|pg_sleep|waitfor\s+delay|benchmark)\b/i.test(reqText(t)));
    if (timeReqs.length) {
      const timeControls = control.filter((c) => !/\b(?:sleep|pg_sleep|waitfor\s+delay|benchmark)\b/i.test(reqText(c)));
      const timing = timingDifferentialSeparated(
        timeReqs.map((t) => Number(t.durationMs ?? NaN)),
        timeControls.map((t) => Number(t.durationMs ?? NaN)),
        { minRepeats: 3, minDeltaMs: 800, minRatio: 1.5, minAttackMedianMs: 1000 },
      );
      if (timing.separated) return { passed: true, detail: `repeatable time-based blind SQLi proof: ${timing.reason} using >=3 sleep-style attack samples versus >=3 fresh controls; single timing anomalies are rejected` };
      return { passed: false, detail: `time-based SQLi timing not proven: ${timing.reason}; repeatable >=3 attack and >=3 control samples with >=800ms median delta, >=1.5x ratio and >=1000ms attack median are required (single slow samples rejected)` };
    }
  }
  return { passed: false, detail: 'fresh evidence lacks a database error signature absent from controls, a normalized matched true/false differential with a baseline control, or a class-appropriate operator/time proof' };
}

function echoValsFromRequest(t: HttpTraffic): string[] {
  const out: string[] = [];
  try { const u = new URL(t.url); for (const v of u.searchParams.values()) if (v) out.push(v); } catch { /* ignore */ }
  if (t.requestBody) {
    const raw = String(t.requestBody);
    try {
      const j = JSON.parse(raw);
      const walk = (v: unknown) => { if (typeof v === 'string' || typeof v === 'number') out.push(String(v)); else if (Array.isArray(v)) v.forEach(walk); else if (v && typeof v === 'object') Object.values(v as Record<string, unknown>).forEach(walk); };
      walk(j);
    } catch { for (const m of raw.matchAll(/(?:^|&)([^=&]+)=([^&]*)/g)) if (m[2]) { try { out.push(decodeURIComponent(m[2])); } catch { out.push(m[2]); } } }
  }
  return [...new Set(out.filter((v) => v.length >= 2))];
}

function analyzeSsrf(traffic: HttpTraffic[], artifactTexts: string[]): { passed: boolean; detail: string } {
  void artifactTexts;
  if (traffic.length < 1) return { passed: false, detail: 'no fresh traffic for SSRF verification' };
  const injectedValues = (t: HttpTraffic): string[] => {
    const out: string[] = [];
    try { const u = new URL(t.url); for (const v of u.searchParams.values()) out.push(v); } catch { /* keep */ }
    if (t.requestBody) {
      const j = safeJson(String(t.requestBody));
      if (j && typeof j === 'object') for (const v of Object.values(flattenJsonKeys(j))) if (typeof v === 'string') out.push(v);
    }
    return out;
  };
  const attacks = traffic.filter((t) => {
    const vals = injectedValues(t);
    return vals.some((v) => /^https?:\/\//i.test(v) || /callback|oast|interact/i.test(v));
  });
  const control = traffic.filter((t) => !attacks.includes(t));
  if (!attacks.length) return { passed: false, detail: 'fresh traffic has no request containing an injected callback/URL target' };
  for (const t of attacks) {
    const body = bodyOf(t);
    const rt = reqText(t);
    const hasMarker = /drift-ssrf-callback|FETCHED\s+200\s+drift-ssrf-callback/i.test(body) && !/drift-ssrf-callback/i.test(rt);
    if (hasMarker) {
      if (control.some((c) => /drift-ssrf-callback/i.test(bodyOf(c)))) continue;
      if (!control.length) return { passed: false, detail: 'SSRF callback marker observed, but no fresh baseline/control request accompanies it' };
      return { passed: true, detail: 'fresh attack response contains the loopback callback server marker ("drift-ssrf-callback") that was not in the request or control responses, proving server-side fetch' };
    }
  }
  return { passed: false, detail: 'no observable server-side fetch interaction (loopback callback marker or verified OAST receipt bound to collaborator ledger) in fresh evidence; reasoning text and unsigned JSON artifacts are not accepted' };
}

/** Request text decoded for OAST token correlation (URL/body/headers). */
function decodedRequestText(t: HttpTraffic): string {
  const raw = `${t.url}\n${t.requestBody ?? ''}\n${Object.entries(t.requestHeaders ?? {}).map(([k, v]) => `${k}: ${v}`).join('\n')}`;
  let decoded = raw;
  try { decoded = decodeURIComponent(raw); } catch { /* keep raw */ }
  return `${raw}\n${decoded}`;
}

/**
 * First-class OAST blind validation proof contract. Only cryptographically verified receipts already
 * matched against persisted collaborator interactions (VerifiedOastReceipt) are accepted. Requires a
 * fresh attack request containing the unique token, a paired clean baseline/control request without the
 * token, and a callback interaction received after token allocation/within the attack request window.
 */
function analyzeOastBlind(category: string, traffic: HttpTraffic[], receipts: VerifiedOastReceipt[]): { passed: boolean; detail: string } {
  if (!receipts.length) return { passed: false, detail: 'no verified OAST receipt artifact accompanies the fresh evidence (unsigned/fabricated interaction JSON is rejected)' };
  if (traffic.length < 2) return { passed: false, detail: `blind OAST ${category} proof requires fresh attack traffic plus a paired baseline/control request` };
  for (const receipt of receipts) {
    const token = String(receipt.token ?? '');
    if (!/^oast_[a-f0-9]{24,64}$/.test(token)) continue;
    if (receipt.vulnClass && receipt.vulnClass !== category) continue;
    if (!receipt.interactions || !receipt.interactions.length) continue;
    const attackTraffic = traffic.filter((t) => decodedRequestText(t).includes(token));
    const controls = traffic.filter((t) => !decodedRequestText(t).includes(token));
    if (!attackTraffic.length) continue;
    if (!controls.length) continue;
    const tokenCreated = Date.parse(receipt.tokenCreatedAt);
    if (!Number.isFinite(tokenCreated)) continue;
    const freshInteractions = receipt.interactions.filter((i) => {
      const ts = Date.parse(i.receivedAt);
      if (!Number.isFinite(ts) || ts < tokenCreated - 1000) return false;
      if (!String(i.path ?? '').includes(token) && !String(i.query ?? '').includes(token)) return false;
      return attackTraffic.some((t) => {
        const trs = Date.parse(t.ts);
        if (!Number.isFinite(trs)) return false;
        if (trs < tokenCreated - 2000) return false;
        // Interaction can occur during the attack request (before traffic.ts is recorded at completion) or asynchronously shortly after.
        return ts >= trs - 120_000 && ts <= trs + 900_000;
      });
    });
    if (!freshInteractions.length) continue;
    const correlatedControl = controls.some((c) => attackTraffic.some((a) => endpointKey(c) === endpointKey(a) || originOfUrl(c.url) === originOfUrl(a.url)));
    if (!correlatedControl) continue;
    return {
      passed: true,
      detail: `blind OAST ${category} proof: verified signed receipt ${receipt.receiptId} (token ${token.slice(0, 14)}…) records ${freshInteractions.length} persisted collaborator interaction(s) after token allocation; fresh attack request contains the unique token while paired baseline/control request does not`,
    };
  }
  return { passed: false, detail: `blind OAST ${category} proof requires a verified signed receipt with a persisted callback interaction for a token present in fresh attack traffic (but absent from paired baseline/control traffic) within the request window` };
}

const OAST_DNS_TOKEN_RE = /^oastd_[a-f0-9]{24,64}$/;

/**
 * Separate OAST DNS blind validation proof contract. A verified DNS receipt proves that the target
 * performed a DNS query for the unique token FQDN (DNS resolution/exfiltration primitive); it is
 * NOT proof of an HTTP fetch and is never accepted by the HTTP OAST proof contract (or vice versa).
 * Requires fresh attack traffic containing the unique FQDN/token and a paired baseline/control
 * request without it, plus a persisted query received after allocation within the attack window.
 */
function analyzeOastDnsBlind(category: string, traffic: HttpTraffic[], receipts: VerifiedOastDnsReceipt[]): { passed: boolean; detail: string } {
  if (!receipts.length) return { passed: false, detail: 'no verified OAST DNS receipt artifact accompanies the fresh evidence (unsigned/fabricated query JSON is rejected)' };
  if (traffic.length < 2) return { passed: false, detail: `blind OAST DNS ${category} proof requires fresh attack traffic plus a paired baseline/control request` };
  for (const receipt of receipts) {
    const token = String(receipt.token ?? '');
    if (!OAST_DNS_TOKEN_RE.test(token)) continue;
    if (receipt.vulnClass && receipt.vulnClass !== category) continue;
    const fqdn = String(receipt.fqdn ?? '').toLowerCase().replace(/\.+$/g, '');
    const zone = String(receipt.zone ?? '').toLowerCase().replace(/\.+$/g, '');
    if (!fqdn || !zone || fqdn !== `${token}.${zone}`) continue;
    if (!receipt.queries || !receipt.queries.length) continue;
    const attackTraffic = traffic.filter((t) => {
      const txt = decodedRequestText(t);
      return txt.includes(token) || txt.toLowerCase().includes(fqdn);
    });
    const controls = traffic.filter((t) => {
      const txt = decodedRequestText(t);
      return !txt.includes(token) && !txt.toLowerCase().includes(fqdn);
    });
    if (!attackTraffic.length || !controls.length) continue;
    const tokenCreated = Date.parse(receipt.tokenCreatedAt);
    const tokenExpires = Date.parse(receipt.tokenExpiresAt);
    if (!Number.isFinite(tokenCreated)) continue;
    const freshQueries = receipt.queries.filter((q) => {
      const ts = Date.parse(q.receivedAt);
      if (!Number.isFinite(ts) || ts < tokenCreated - 1000) return false;
      if (Number.isFinite(tokenExpires) && ts > tokenExpires + 1000) return false;
      const qname = String(q.qname ?? '').toLowerCase().replace(/\.+$/g, '');
      if (qname !== fqdn && !qname.endsWith(`.${fqdn}`)) return false;
      return attackTraffic.some((t) => {
        const trs = Date.parse(t.ts);
        if (!Number.isFinite(trs)) return false;
        if (trs < tokenCreated - 2000) return false;
        return ts >= trs - 120_000 && ts <= trs + 900_000;
      });
    });
    if (!freshQueries.length) continue;
    const correlatedControl = controls.some((c) => attackTraffic.some((a) => endpointKey(c) === endpointKey(a) || originOfUrl(c.url) === originOfUrl(a.url)));
    if (!correlatedControl) continue;
    return {
      passed: true,
      detail: `blind OAST DNS ${category} proof: verified signed DNS receipt ${receipt.receiptId} (token ${token.slice(0, 14)}…, ${freshQueries.length} persisted DNS query(ies) for ${fqdn}) after token allocation; fresh attack request contains the unique DNS token/FQDN while paired baseline/control does not. This proves DNS resolution/DNS-channel interaction, NOT an HTTP fetch; use an HTTP OAST receipt for HTTP callback proof.`,
    };
  }
  return { passed: false, detail: `blind OAST DNS ${category} proof requires a verified signed DNS receipt with a persisted DNS query for the unique token FQDN present in fresh attack traffic (but absent from paired baseline/control traffic) within the request window` };
}

function concreteSensitiveValues(body: string): Array<{ key: string; value: string; kind: string }> {
  return extractSensitiveValues(body).filter((v) => v.kind !== 'privileged');
}

function identityKeysDetailed(t: HttpTraffic): { key: string; markers: string[]; fingerprint: string } {
  const info = identityContextOf(t);
  return { key: info.key, markers: info.markers, fingerprint: headerVal(t.requestHeaders, 'x-drift-request-fingerprint') };
}

function responseContainsValue(body: string, marker: string): boolean {
  if (!marker) return false;
  return body.toLowerCase().includes(marker.toLowerCase()) || markerMatches(marker, [body]);
}

function analyzeAuthz(category: string, traffic: HttpTraffic[]): { passed: boolean; detail: string } {
  if (traffic.length < 2) return { passed: false, detail: `${category} requires paired fresh evidence from at least two identity/object contexts (got ${traffic.length} request(s))` };
  // Exact-object proof groups requests by method + origin + path + exact query values.
  const groups = new Map<string, HttpTraffic[]>();
  for (const t of traffic) {
    const key = requestObjectKey(t);
    const arr = groups.get(key) ?? []; arr.push(t); groups.set(key, arr);
  }
  const sameOriginNoise = traffic.filter((t) => is2xx(t)).length;
  if (!sameOriginNoise) return { passed: false, detail: 'no successful 2xx response in fresh authorization evidence' };
  for (const [objectKey, group] of groups) {
    const cells = group.map((t) => ({ t, id: identityKeysDetailed(t), info: sensitiveBodyInfo(bodyOf(t)) }));
    const distinctIdentities = new Set(cells.map((c) => c.id.key));
    if (distinctIdentities.size < 2) continue;
    // Identify an authorized owner baseline: 2xx, concrete sensitive values, and response owner markers that match its requester markers.
    const ownerBaselines = cells.filter((c) => {
      if (!is2xx(c.t) || !c.info.strong) return false;
      const owners = responseOwnersOf(bodyOf(c.t));
      if (!owners.length) return false;
      if (!c.id.markers.length) return false;
      return owners.some((o) => o.value && markMatchesAnyRequester(o.value, c.id.markers));
    });
    for (const owner of ownerBaselines) {
      const ownerBody = bodyOf(owner.t);
      const ownerMarkers = responseOwnersOf(ownerBody);
      for (const attack of cells) {
        if (attack.t.id === owner.t.id || attack.id.key === owner.id.key) continue;
        if (!is2xx(attack.t) || !attack.info.strong) continue;
        // Cross-identity exposure: attacker response contains an owner marker from the authorized baseline that is not the attacker's own identity marker.
        const exposed = ownerMarkers.filter((o) => responseContainsValue(bodyOf(attack.t), o.value));
        if (!exposed.length) continue;
        const foreign = exposed.filter((o) => !markMatchesAnyRequester(o.value, attack.id.markers));
        if (!foreign.length) continue; // this is the attacker's own profile/tenant data
        // Object identity inside response should not contradict the exact requested object when an object id is present.
        const queryIds = extractRecordIdsFromUrl(attack.t.url);
        if (queryIds.length && bodyOf(attack.t)) {
          const bodyIds = extractRecordIdsFromBody(bodyOf(attack.t));
          // Only require consistency when response exposes an id field.
          if (bodyIds.length && !queryIds.some((id) => bodyIds.includes(id)) && !/\b(?:list|records|search|users|orders)\b/i.test(attack.t.url)) {
            // Not fatal for endpoints that return parent/nested objects; keep explicit detail below.
          }
        }
        const stillControl = cells.some((c) => c.t.id !== attack.t.id && c.id.key !== attack.id.key && (!is2xx(c.t) || !sensitiveBodyInfo(bodyOf(c.t)).strong || c.id.key === owner.id.key));
        if (!stillControl) continue;
        return {
          passed: true,
          detail: `${category} proof: requester ${attack.id.key} accessed the exact object ${objectKey} and received owner marker(s) ${foreign.slice(0, 3).map((x) => `${x.key}=${x.value}`).join(', ')} belonging to authorized baseline ${owner.id.key} (concrete sensitive values: ${attack.info.values.slice(0, 3).map((v) => v.key).join(', ')}), with distinct identity context and owner baseline control`,
        };
      }
    }
  }
  return { passed: false, detail: `${category} evidence lacks exact-object cross-identity exposure of an owner/tenant marker tied to an authorized baseline (own-profile/own-tenant data, different-object enumeration, key-presence-only JSON and status differences are rejected)` };
}

function markMatchesAnyRequester(value: string, markers: string[]): boolean {
  if (!value || !markers.length) return false;
  return markers.some((m) => markerMatches(value, [m]) || markerMatches(m, [value]));
}

function jwtMutationSignal(t: HttpTraffic): string {
  const headers = t.requestHeaders ?? {};
  const explicit = Object.entries(headers).find(([k]) => /^x-drift-test-case$/i.test(k))?.[1] ?? '';
  if (/(?:jwt|alg[-_=]?none|unsigned|expired|weak[-_]?secret|key[-_]?confusion|tamper)/i.test(String(explicit))) return `explicit test-case header (${explicit})`;
  const rawReq = `${t.requestBody ?? ''}\n${Object.values(headers).join('\n')}`;
  if (/\[REDACTED\]/i.test(rawReq)) return '';
  const jwtRe = /\beyJ[A-Za-z0-9_-]{6,}\.[A-Za-z0-9_-]{6,}\.[A-Za-z0-9_-]*\b/g;
  for (const m of rawReq.matchAll(jwtRe)) {
    const token = m[0];
    const payload = decodeJwtPayload(token);
    const headerPart = token.split('.')[0] ?? '';
    let headerObj: Record<string, unknown> | null = null;
    try { headerObj = JSON.parse(Buffer.from(headerPart.replace(/-/g, '+').replace(/_/g, '/'), 'base64').toString('utf8')) as Record<string, unknown>; } catch { headerObj = null; }
    const alg = String(headerObj?.alg ?? '').toLowerCase();
    if (alg === 'none' || alg === '') return 'unsigned alg=none JWT in fresh request';
    if (payload && typeof payload.exp === 'number' && payload.exp * 1000 < Date.now()) return 'expired JWT in fresh request';
  }
  return '';
}

function analyzeJwt(traffic: HttpTraffic[]): { passed: boolean; detail: string } {
  if (traffic.length < 2) return { passed: false, detail: 'JWT verification requires fresh attack traffic plus a denied/non-sensitive control context on the same endpoint' };
  for (const attack of traffic) {
    if (!is2xx(attack)) continue;
    const signal = jwtMutationSignal(attack);
    if (!signal) continue;
    const info = sensitiveBodyInfo(bodyOf(attack));
    const concrete = concreteSensitiveValues(bodyOf(attack));
    if (!info.strong || (!concrete.length && !info.hasAdmin)) continue;
    const attackId = identityKeysDetailed(attack);
    const controls = traffic.filter((c) => c.id !== attack.id && endpointKey(c) === endpointKey(attack) && identityKeysDetailed(c).key !== attackId.key);
    for (const c of controls) {
      const cInfo = sensitiveBodyInfo(bodyOf(c));
      const controlDenied = !is2xx(c) || !cInfo.strong;
      if (!controlDenied) continue;
      return { passed: true, detail: `JWT proof: mutated token (${signal}) accepted with HTTP ${statusOf(attack)} returning concrete privileged/sensitive data (${info.values.slice(0, 4).map((v) => `${v.key}:${v.kind}`).join(', ')}) while fresh control identity ${identityKeysDetailed(c).key} was denied or returned no sensitive data (HTTP ${statusOf(c)})` };
    }
  }
  return { passed: false, detail: 'JWT evidence lacks an explicit token-mutation signal plus denied/non-sensitive control and concrete privileged/sensitive access on the same endpoint' };
}

function analyzeOAuth(traffic: HttpTraffic[]): { passed: boolean; detail: string } {
  if (traffic.length < 2) return { passed: false, detail: 'OAuth redirect_uri verification requires paired fresh legit-redirect control and manipulated redirect request' };
  const redirectStatuses = new Set([301, 302, 303, 307, 308]);
  for (const attack of traffic) {
    let attackUrl: URL; let reqRedirect = ''; let reqHost = '';
    try {
      attackUrl = new URL(attack.url);
      reqRedirect = attackUrl.searchParams.get('redirect_uri') ?? attackUrl.searchParams.get('redirect') ?? '';
      const ru = new URL(reqRedirect);
      reqHost = ru.hostname.toLowerCase();
      if (!reqHost || reqHost === attackUrl.hostname.toLowerCase()) continue;
    } catch { continue; }
    const loc = headerVal(attack.responseHeaders, 'location');
    if (!redirectStatuses.has(statusOf(attack)) || !loc) continue;
    let locUrl: URL;
    try { locUrl = new URL(loc, attack.url); } catch { continue; }
    if (locUrl.hostname.toLowerCase() !== reqHost) continue;
    if (!/[?&#](?:code|access_token|id_token|token|authorization)=/i.test(loc)) continue;
    const hasControl = traffic.some((c) => {
      if (c.id === attack.id || endpointKey(c) !== endpointKey(attack)) return false;
      let cRedirect = '';
      try { const cu = new URL(c.url); cRedirect = cu.searchParams.get('redirect_uri') ?? cu.searchParams.get('redirect') ?? ''; } catch { /* ignore */ }
      let cHost = '';
      try { cHost = new URL(cRedirect).hostname.toLowerCase(); } catch { /* ignore */ }
      const cLoc = headerVal(c.responseHeaders, 'location');
      let cLocHost = '';
      try { if (cLoc) cLocHost = new URL(cLoc, c.url).hostname.toLowerCase(); } catch { /* ignore */ }
      const cTargetHost = (() => { try { return new URL(c.url).hostname.toLowerCase(); } catch { return ''; } })();
      const legit = !cHost || cHost === cTargetHost;
      return legit && cLocHost !== reqHost;
    });
    if (!hasControl) continue;
    return { passed: true, detail: `OAuth redirect_uri proof: manipulated redirect_uri host ${reqHost} was accepted and response Location redirected with authorization code/token to ${locUrl.hostname}, while legit redirect_uri control stayed on an authorized host` };
  }
  return { passed: false, detail: 'OAuth evidence lacks external redirect_uri acceptance returning an authorization code/token to the attacker host with a legit-redirect control' };
}

function analyzeSession(traffic: HttpTraffic[]): { passed: boolean; detail: string } {
  if (!traffic.length) return { passed: false, detail: 'Session verification requires baseline/control, lifecycle action and persisted post-action read-back' };
  // Pattern 1: logout/revocation does not invalidate session — same credential fingerprint succeeds before and after an explicit logout/revoke action.
  for (const logout of traffic) {
    const method = (logout.method ?? 'GET').toUpperCase();
    const urlLower = logout.url.toLowerCase();
    const explicitCase = /session[-_]?logout|revok|session/i.test(headerVal(logout.requestHeaders, 'x-drift-test-case'));
    if (!['POST', 'PUT', 'PATCH', 'DELETE'].includes(method) && !explicitCase) continue;
    if (!is2xx(logout)) continue;
    if (!/(?:logout|signout|sign-out|revoke|session)/i.test(urlLower) && !explicitCase) continue;
    const sortedSession = traffic.slice().sort((a, b) => String(a.ts).localeCompare(String(b.ts)));
    const logoutIdx = sortedSession.indexOf(logout);
    const logoutId = identityKeysDetailed(logout);
    const baselines = sortedSession.filter((t, idx) => idx < logoutIdx && t.id !== logout.id && endpointKey(t) !== endpointKey(logout) && (t.method ?? 'GET').toUpperCase() === 'GET' && is2xx(t) && sensitiveBodyInfo(bodyOf(t)).strong && identityKeysDetailed(t).key === logoutId.key);
    const replays = sortedSession.filter((t, idx) => idx > logoutIdx && t.id !== logout.id && endpointKey(t) !== endpointKey(logout) && (t.method ?? 'GET').toUpperCase() === 'GET' && is2xx(t) && sensitiveBodyInfo(bodyOf(t)).strong && identityKeysDetailed(t).key === logoutId.key);
    for (const before of baselines) for (const after of replays) {
      if (endpointKey(before) !== endpointKey(after)) continue;
      // Control: a fresh anonymous/unrelated context on the same protected endpoint is denied or non-sensitive.
      const controls = traffic.filter((c) => c.id !== before.id && c.id !== after.id && endpointKey(c) === endpointKey(before) && identityKeysDetailed(c).key !== logoutId.key);
      if (!controls.some((c) => !is2xx(c) || !sensitiveBodyInfo(bodyOf(c)).strong)) continue;
      return { passed: true, detail: `Session lifecycle proof: authenticated baseline ${endpointKey(before)} returned concrete sensitive data, logout ${method} ${endpointKey(logout)} returned HTTP ${statusOf(logout)}, and the same credential fingerprint still retrieved sensitive data afterward (HTTP ${statusOf(after)}) while an independent control context was denied/non-sensitive` };
    }
  }
  // Pattern 2: session fixation — login keeps the pre-auth token. Supports raw unredacted request token or non-reversible hash header.
  for (const login of traffic) {
    const explicit = /session[-_]?fixation/i.test(headerVal(login.requestHeaders, 'x-drift-test-case'));
    if ((login.method ?? '').toUpperCase() !== 'POST' || !is2xx(login) || !/(?:login|signin|auth)/i.test(login.url) && !explicit) continue;
    const responseBody = bodyOf(login);
    const preHashHeader = headerVal(login.requestHeaders, 'x-drift-test-pre-auth-hash');
    if (!preHashHeader) continue;
    const preAuthRaw = `${headerVal(login.requestHeaders, 'authorization')}|${headerVal(login.requestHeaders, 'cookie')}`;
    const rawTokens = preAuthRaw.replace(/^Bearer\s+/i, '').split(/[|;=,\s]+/).map((x) => x.trim()).filter((x) => x.length >= 4 && !/^\[?redacted\]?$/i.test(x));
    let retained = false;
    const tokenCandidates = new Set<string>();
    for (const m of responseBody.matchAll(/"([a-z0-9_-]*(?:token|session|sid|id)[a-z0-9_-]*)"\s*:\s*"([^"]{4,200})"/gi)) tokenCandidates.add(m[2]!);
    for (const m of responseBody.matchAll(/\b([A-Za-z0-9._~-]{4,200})\b/g)) if (/(?:sess|token|sid)/i.test(m[1]!)) tokenCandidates.add(m[1]!);
    for (const tok of tokenCandidates) {
      if (crypto.createHash('sha256').update(tok).digest('hex').slice(0, 32) === preHashHeader.toLowerCase()) { retained = true; break; }
    }
    if (!retained && rawTokens.some((tok) => responseBody.includes(tok))) retained = true;
    if (retained) return { passed: true, detail: 'Session fixation proof: login response returned a token whose SHA-256 prefix matches the pre-authentication session token supplied on the login request (session token was not rotated after authentication)' };
  }
  return { passed: false, detail: 'Session evidence lacks proof of a valid session still working after logout/revocation with an independent control, or a fresh login retaining the pre-auth token' };
}

function analyzeGraphql(traffic: HttpTraffic[]): { passed: boolean; detail: string } {
  if (traffic.length < 2) return { passed: false, detail: 'GraphQL authorization verification requires fresh attack and control/baseline requests on the same endpoint' };
  const timed = traffic.filter((t) => (t.method ?? '').toUpperCase() === 'POST');
  for (const attack of timed) {
    if (!is2xx(attack)) continue;
    let parsed: any = null;
    try { parsed = JSON.parse(bodyOf(attack)); } catch { continue; }
    if (!parsed || typeof parsed !== 'object' || !parsed.data || typeof parsed.data !== 'object') continue;
    let reqQuery = '';
    try { const rq = JSON.parse(String(attack.requestBody ?? '{}')); reqQuery = String(Array.isArray(rq) ? rq.map((x: any) => x?.query ?? '').join(' ') : rq.query ?? ''); } catch { reqQuery = String(attack.requestBody ?? ''); }
    if (!reqQuery) continue;
    const info = sensitiveBodyInfo(JSON.stringify(parsed.data));
    const concrete = concreteSensitiveValues(JSON.stringify(parsed.data));
    const ownerMarkers = responseOwnersOf(JSON.stringify(parsed.data));
    const attackId = identityKeysDetailed(attack);
    const controls = traffic.filter((c) => c.id !== attack.id && endpointKey(c) === endpointKey(attack));
    const deniedControl = controls.find((c) => {
      if (identityKeysDetailed(c).key === attackId.key) return false;
      let cj: any = null; try { cj = JSON.parse(bodyOf(c)); } catch { return true; }
      const hasData = Boolean(cj && typeof cj === 'object' && cj.data && typeof cj.data === 'object' && Object.keys(cj.data).length > 0);
      return !is2xx(c) || !hasData || (cj.errors && !hasData);
    });
    const baseline = controls.find((c) => identityKeysDetailed(c).key !== attackId.key && is2xx(c));
    // Field binding: returned sensitive key or privileged operation must be requested in the query.
    const returnedKeys = new Set(sensitiveBodyInfo(JSON.stringify(parsed.data)).values.map((v) => v.key.split('.').pop()!.toLowerCase()));
    const fieldBound = [...returnedKeys].some((k) => reqQuery.toLowerCase().includes(k)) || /(?:admin|mutation|secret|token|password|role)/i.test(reqQuery);
    if (!fieldBound) continue;
    // Own-data guard: if response owners match attacker markers, do not treat as cross-identity unless a denied identity control + privileged/admin concrete data exists.
    const ownerIsAttacker = ownerMarkers.some((o) => markMatchesAnyRequester(o.value, attackId.markers));
    const privilegedConcrete = concrete.length > 0 || info.hasAdmin;
    if (deniedControl && baseline && privilegedConcrete && !ownerIsAttacker) {
      const baseInfo = sensitiveBodyInfo(bodyOf(baseline));
      if (baseline.id === deniedControl.id || baseInfo.strong === false || concrete.some((v) => !bodyOf(baseline).toLowerCase().includes(v.value.toLowerCase()))) {
        return { passed: true, detail: `GraphQL authorization proof: attack query returned concrete sensitive field(s) ${concrete.slice(0, 4).map((v) => v.key).join(', ')} bound to requested query fields (HTTP ${statusOf(attack)}), while control identity ${identityKeysDetailed(deniedControl).key} was denied/empty and baseline returned different/less sensitive data` };
      }
    }
    if (deniedControl && !ownerIsAttacker && privilegedConcrete && /(?:admin|secret|token|password)/i.test(reqQuery)) {
      return { passed: true, detail: `GraphQL authorization proof: protected query returned concrete sensitive data (${concrete.slice(0, 4).map((v) => v.key).join(', ')}) for attacker identity while independent control identity was denied/empty` };
    }
  }
  return { passed: false, detail: 'GraphQL evidence lacks a concrete sensitive/privileged response bound to the requested operation and a denied/less-sensitive control from a distinct identity on the same endpoint' };
}

function analyzeApi(traffic: HttpTraffic[]): { passed: boolean; detail: string } {
  if (traffic.length < 2) return { passed: false, detail: 'API method/content-type verification requires a denied/unsupported baseline control and an alternate request to the same endpoint' };
  for (const attack of traffic) {
    if (!is2xx(attack)) continue;
    const info = sensitiveBodyInfo(bodyOf(attack));
    const concrete = concreteSensitiveValues(bodyOf(attack));
    const owners = responseOwnersOf(bodyOf(attack));
    if (!info.strong || !concrete.length) continue;
    const attackId = identityKeysDetailed(attack);
    const controls = traffic.filter((c) => c.id !== attack.id && endpointKey(c) === endpointKey(attack) && (statusOf(c) >= 400 || /unsupported media|forbidden|denied|method/i.test(bodyOf(c))));
    for (const c of controls) {
      const cInfo = sensitiveBodyInfo(bodyOf(c));
      if (is2xx(c) && cInfo.strong) continue;
      const methodOrTypeChanged = (attack.method ?? '').toUpperCase() !== (c.method ?? '').toUpperCase() ||
        headerVal(attack.requestHeaders, 'content-type') !== headerVal(c.requestHeaders, 'content-type') ||
        Boolean(headerVal(attack.requestHeaders, 'x-http-method-override')) !== Boolean(headerVal(c.requestHeaders, 'x-http-method-override'));
      if (!methodOrTypeChanged) continue;
      const ownerIsAttacker = owners.length > 0 && owners.every((o) => markMatchesAnyRequester(o.value, attackId.markers));
      if (ownerIsAttacker && !info.hasAdmin) continue;
      return { passed: true, detail: `API boundary proof: control ${c.method} ${endpointKey(c)} was denied/unsupported (HTTP ${statusOf(c)}) while alternate method/content-type request ${attack.method} returned HTTP ${statusOf(attack)} with concrete sensitive values (${info.values.slice(0, 4).map((v) => v.key).join(', ')})` };
    }
  }
  return { passed: false, detail: 'API evidence lacks a denied/unsupported method or content-type baseline control versus a concrete sensitive/privileged response to an alternate method/content-type on the same endpoint' };
}

const PRIVILEGED_FIELD_RE = /^(?:role|is[_-]?admin|admin|verified|email[_-]?verified|permissions|tenant[_-]?id|owner[_-]?id|balance|credits?|price|plan|status|approved|discount|refund)$/i;
const PRIVILEGED_VALUE_RE = /admin|superuser|root|true|approved|tenant-|user-|\d+/i;

function flattenJsonKeys(v: unknown, prefix = '', out: Record<string, unknown> = {}, depth = 0): Record<string, unknown> {
  if (!v || typeof v !== 'object' || depth > 4) return out;
  if (Array.isArray(v)) { for (const x of v.slice(0, 10)) flattenJsonKeys(x, prefix, out, depth + 1); return out; }
  for (const [k, val] of Object.entries(v as Record<string, unknown>)) {
    const key = prefix ? `${prefix}.${k}` : k;
    if (val && typeof val === 'object') flattenJsonKeys(val, key, out, depth + 1);
    else out[key] = val;
  }
  return out;
}

function analyzeMassAssignment(traffic: HttpTraffic[]): { passed: boolean; detail: string } {
  const mutating = traffic.filter((t) => ['POST', 'PUT', 'PATCH'].includes((t.method ?? '').toUpperCase()) && Boolean(t.requestBody));
  const controls = traffic.filter((t) => !mutating.includes(t));
  if (!mutating.length) return { passed: false, detail: 'no fresh mutating request with a body found for mass-assignment verification' };
  let attackField = ''; let attackValue: unknown; let attackIndex = -1;
  for (const t of mutating) {
    const j = safeJson(String(t.requestBody ?? ''));
    if (!j || typeof j !== 'object') continue;
    const flat = flattenJsonKeys(j);
    for (const [k, v] of Object.entries(flat)) {
      const leaf = k.split('.').pop() ?? k;
      if (PRIVILEGED_FIELD_RE.test(leaf) && v !== null && v !== undefined && PRIVILEGED_VALUE_RE.test(String(v))) {
        // Ignore normal defaultValue role=user unless there is a readback proving a change.
        if (leaf.toLowerCase() === 'role' && String(v).toLowerCase() === 'user') continue;
        if (leaf.toLowerCase() === 'status' && /^(?:active|open|new|pending)$/i.test(String(v))) continue;
        attackField = leaf; attackValue = v; attackIndex = traffic.indexOf(t); break;
      }
    }
    if (attackField) break;
  }
  if (!attackField) return { passed: false, detail: 'fresh mutating request does not contain an over-posted privileged field/value' };
  const findFieldInBody = (body: string): { found: boolean; value?: unknown } => {
    const j = safeJson(body);
    if (j && typeof j === 'object') {
      const flat = flattenJsonKeys(j);
      for (const [k, v] of Object.entries(flat)) if ((k.split('.').pop() ?? k).toLowerCase() === attackField.toLowerCase()) return { found: true, value: v };
    }
    const re = new RegExp(`"${attackField}"\\s*:\\s*("?[^",}]+"?)`, 'i');
    const m = body.match(re); if (m) return { found: true, value: m[1] };
    return { found: false };
  };
  const valuesEqual = (a: unknown, b: unknown) => String(a).toLowerCase() === String(b).toLowerCase();
  const baselineReadbacks = controls.filter((t) => ['GET', 'HEAD'].includes((t.method ?? '').toUpperCase()));
  const attackTs = Date.parse(mutating[0]!.ts || '') || 0;
  const readbacks = traffic.filter((t, idx) => idx > attackIndex && ['GET', 'HEAD'].includes((t.method ?? '').toUpperCase()) && (Date.parse(t.ts || '') || 0) >= attackTs);
  for (const rb of readbacks) {
    const f = findFieldInBody(bodyOf(rb)); if (!f.found) continue;
    // Compare with the same readback endpoint before the mutation if present; otherwise any baseline GET.
    const samePath = (u1: string, u2: string) => { try { return new URL(u1).pathname === new URL(u2).pathname; } catch { return false; } };
    const before = baselineReadbacks.find((b) => samePath(b.url, rb.url)) ?? baselineReadbacks[0];
    if (before) {
      const bf = findFieldInBody(bodyOf(before));
      if (bf.found && valuesEqual(bf.value, f.value)) continue; // no observed state change vs baseline
      if (!valuesEqual(f.value, attackValue)) continue; // submitted value did not persist
      return { passed: true, detail: `mass assignment proven by persisted read-back: over-posted "${attackField}"=${String(attackValue)} accepted by ${mutating[0]!.method} and returned by subsequent ${rb.method} ${rb.url} (baseline readback ${bf.found ? `value=${String(bf.value)}` : 'did not contain field'})` };
    }
    // No baseline readback: require at least two distinct readbacks or a baseline mutating response showing default? Be strict: require baseline readback.
  }
  return { passed: false, detail: `over-posted field "${attackField}" appears in fresh mutating request/response, but no subsequent persisted read-back with a baseline comparison confirms it was changed (response echo alone is not proof)` };
}

function findBusinessState(body: string): Record<string, unknown> {
  const j = safeJson(body);
  if (!j || typeof j !== 'object') return {};
  const flat = flattenJsonKeys(j);
  const out: Record<string, unknown> = {};
  for (const [k, v] of Object.entries(flat)) {
    const leaf = (k.split('.').pop() ?? k).toLowerCase();
    if (/^(?:charged|discountapplied|discount|price|total|amount|balance|credits?|order|orderid|status|role|plan|approved|redeemed|redemptionid|refund|quantity|coupon|entitlement|subscription|tier|paid|success|owner|tenant|created|id)$/.test(leaf)) out[k] = v;
  }
  return out;
}

function analyzeBusinessLogic(traffic: HttpTraffic[]): { passed: boolean; detail: string } {
  if (traffic.length < 2) return { passed: false, detail: 'business-logic verification requires a fresh before/control request and an attack/state read-back request (at least 2 requests)' };
  const tamperRe = /(?:discount|price|total|amount|quantity|qty|credits?|balance|role|coupon|refund|plan|approved|status|tier|limit|trial|invite|owner|tenant)[\s"']*[=:]?[\s"']*(?:-?\d{2,}|0|admin|true|approved|free|unlimited)/i;
  const attacks = traffic.filter((t) => tamperRe.test(reqText(t)) && is2xx(t));
  if (!attacks.length) return { passed: false, detail: 'no fresh 2xx request carrying a tampered business parameter/value found' };
  for (const a of attacks) {
    const state = findBusinessState(bodyOf(a));
    const keys = Object.keys(state);
    if (!keys.length) continue;
    const text = JSON.stringify(state).toLowerCase();
    const accepted = /discountapplied"\s*:\s*true|discount"\s*:\s*(?:[1-9]\d*)|charged"\s*:\s*(?:0|[1-9]\d*(?:\.\d+)?)|role"\s*:\s*"admin"|approved"\s*:\s*true|redeemed"\s*:\s*true|refund"\s*:\s*(?:true|[1-9])|price"\s*:\s*0|tier"\s*:\s*"|plan"\s*:\s*"|status"\s*:\s*"(?:approved|paid|completed|active)"/i.test(text) || keys.some((k) => /charged|discountapplied|balance|credits?|redeemed|approved/.test(k.toLowerCase()));
    if (!accepted) continue;
    // Need a control/precursor request that is not the same tampered request (state/step or baseline).
    const others = traffic.filter((t) => t.id !== a.id && is2xx(t) && !tamperRe.test(reqText(t)));
    if (!others.length) continue;
    // For workflow steps, ensure ordering/relationship: same task, at least one prior or control request; response state differs from control state.
    const otherStates = others.map((o) => JSON.stringify(findBusinessState(bodyOf(o))));
    if (otherStates.includes(JSON.stringify(state)) && others.every((o) => bodyOf(o).trim() === bodyOf(a).trim())) continue;
    return { passed: true, detail: `business-logic proof: fresh control/precursor request(s) (${others.length}) plus tampered 2xx request produced accepted business state (${keys.slice(0, 5).join(', ')}: ${text.slice(0, 140)})` };
  }
  return { passed: false, detail: 'fresh evidence does not show a real business-state/invariant change caused by tampered input (2xx success alone is insufficient)' };
}

function extractStateNumbers(body: string): number[] {
  const out: number[] = [];
  const j = safeJson(body);
  if (j && typeof j === 'object') {
    const walk = (v: unknown, depth = 0) => {
      if (depth > 5) return;
      if (Array.isArray(v)) { out.push(v.length); v.slice(0, 20).forEach((x) => walk(x, depth + 1)); return; }
      if (typeof v === 'number' && Number.isFinite(v)) { out.push(v); return; }
      if (v && typeof v === 'object') Object.values(v as Record<string, unknown>).forEach((x) => walk(x, depth + 1));
    };
    walk(j);
  }
  return out;
}

function analyzeRace(traffic: HttpTraffic[]): { passed: boolean; detail: string } {
  if (traffic.length < 4) return { passed: false, detail: `race-condition proof requires at least a concurrent burst plus before/after state read-back traffic (got ${traffic.length})` };
  const sorted = traffic.slice().sort((a, b) => String(a.ts).localeCompare(String(b.ts)));
  const groups = new Map<string, HttpTraffic[]>();
  for (const t of sorted) {
    const key = `${(t.method ?? 'GET').toUpperCase()} ${endpointKey(t)}`;
    const arr = groups.get(key) ?? []; arr.push(t); groups.set(key, arr);
  }
  for (const [key, group] of groups) {
    if (group.length < 2) continue;
    const successes = group.filter((t) => is2xx(t));
    if (successes.length < 2) continue;
    const burstIds = new Set<string>();
    const stateSigs = new Set<string>();
    for (const s of successes) {
      const ids = extractRecordIdsFromBody(bodyOf(s));
      // Include non-numeric string ids such as rdm_1 / redemptionId values.
      const j = safeJson(bodyOf(s));
      if (j && typeof j === 'object') {
        const walk = (v: unknown, depth = 0) => {
          if (depth > 4 || !v || typeof v !== 'object') return;
          if (Array.isArray(v)) { v.slice(0, 10).forEach((x) => walk(x, depth + 1)); return; }
          for (const [k, val] of Object.entries(v as Record<string, unknown>)) {
            if (/(?:id|token|redemption|order|code)$/i.test(k) && (typeof val === 'string' || typeof val === 'number')) { const x = String(val); if (x.length >= 2) { burstIds.add(x); ids.push(x); } }
            if (val && typeof val === 'object') walk(val, depth + 1);
          }
        };
        walk(j);
      }
      ids.forEach((x) => burstIds.add(x));
      const state = findBusinessState(bodyOf(s));
      stateSigs.add(sha256Safe(JSON.stringify(state) + '|' + ids.sort().join(',')));
    }
    if (burstIds.size < 2 && stateSigs.size < 2 && new Set(successes.map((x) => bodyOf(x).trim())).size < 2) continue;
    const times = group.map((t) => Date.parse(t.ts || '') || 0).filter((x) => x > 0);
    if (times.length < 2) continue;
    const minTs = Math.min(...times); const maxTs = Math.max(...times);
    if (maxTs - minTs > 5000) continue;
    const groupIdxs = group.map((t) => sorted.indexOf(t));
    const minIdx = Math.min(...groupIdxs); const maxIdx = Math.max(...groupIdxs);
    // Find before/after read-back endpoints: same URL requested at least twice, once before and once after the burst.
    const readbackGroups = new Map<string, { t: HttpTraffic; idx: number }[]>();
    sorted.forEach((t, idx) => {
      if ((t.method ?? 'GET').toUpperCase() !== 'GET' && (t.method ?? 'HEAD').toUpperCase() !== 'HEAD') return;
      if (group.includes(t)) return;
      if (endpointKey(t) === endpointKey(group[0]!)) return;
      const k = `${(t.method ?? 'GET').toUpperCase()} ${requestObjectKey(t)}`;
      const arr = readbackGroups.get(k) ?? []; arr.push({ t, idx }); readbackGroups.set(k, arr);
    });
    for (const [rbKey, rbItems] of readbackGroups) {
      if (rbItems.length < 2) continue;
      const beforeItem = rbItems.filter((x) => x.idx < minIdx).sort((a, b) => b.idx - a.idx)[0];
      const afterItem = rbItems.filter((x) => x.idx > maxIdx).sort((a, b) => a.idx - b.idx)[0];
      const before = beforeItem?.t; const after = afterItem?.t;
      if (!before || !after || !is2xx(before) || !is2xx(after)) continue;
      if (afterItem!.idx <= beforeItem!.idx) continue;
      const beforeBody = bodyOf(before); const afterBody = bodyOf(after);
      if (beforeBody.trim() === afterBody.trim()) continue;
      const beforeIds = new Set(extractRecordIdsFromBody(beforeBody));
      const afterIds = new Set(extractRecordIdsFromBody(afterBody));
      const newBurstIdsInAfter = [...burstIds].filter((id) => afterBody.includes(id) && !beforeBody.includes(id));
      const numericBefore = extractStateNumbers(beforeBody).reduce((max, n) => Math.max(max, n), 0);
      const numericAfter = extractStateNumbers(afterBody).reduce((max, n) => Math.max(max, n), 0);
      const numericDelta = numericAfter - numericBefore;
      const idsBefore = beforeIds.size; const idsAfter = afterIds.size;
      const multiple = newBurstIdsInAfter.length >= 2 || numericDelta >= 2 || (idsAfter - idsBefore >= 2) || (afterIds.size >= 2 && beforeIds.size === 0 && [...burstIds].filter((id) => afterBody.includes(id)).length >= 2);
      if (!multiple) continue;
      return {
        passed: true,
        detail: `race-condition proof: ${successes.length} concurrent ${key} requests succeeded with distinct response state/identifiers while before/after read-back ${rbKey} changed from ${beforeBody.slice(0, 70)} to ${afterBody.slice(0, 100)} proving persisted multiple-success invariant violation (${newBurstIdsInAfter.length} burst id(s) persisted, numeric delta ${numericDelta})`,
      };
    }
  }
  return { passed: false, detail: 'fresh concurrent traffic does not show distinct successful state transitions persisted in before/after read-back evidence (response-level differences or transient 2xx bursts without state read-back are rejected)' };
}

function sha256Safe(input: string): string { return crypto.createHash('sha256').update(input).digest('hex').slice(0, 16); }

function analyzeCsrf(traffic: HttpTraffic[]): { passed: boolean; detail: string } {
  if (traffic.length < 3) return { passed: false, detail: 'CSRF proof requires a pre-mutation baseline read, a cross-site state-changing request, and an independent persisted read-back (at least 3 requests)' };
  const sorted = traffic.slice().sort((a, b) => String(a.ts).localeCompare(String(b.ts)));
  for (const m of sorted) {
    const method = (m.method ?? '').toUpperCase();
    if (!['POST', 'PUT', 'PATCH', 'DELETE'].includes(method) || !is2xx(m)) continue;
    if (hasAntiCsrfProtection(m)) continue;
    const targetOrigin = originOfUrl(m.url);
    const origin = headerVal(m.requestHeaders, 'origin').trim();
    const fetchSite = headerVal(m.requestHeaders, 'sec-fetch-site').toLowerCase();
    // Require explicit cross-site context; missing Origin with a body echo is not CSRF proof.
    const crossSiteOrigin = Boolean(origin) && (origin.toLowerCase() === 'null' || origin.toLowerCase() !== targetOrigin);
    if (!crossSiteOrigin && !(fetchSite === 'cross-site' && origin && origin.toLowerCase() === 'null')) continue;
    if (!targetOrigin) continue;
    // CSRF depends on ambient browser credentials (cookies). Bearer-only requests are not ambient CSRF.
    if (!hasAmbientCookie(m)) continue;
    const markerValue = (() => {
      const j = safeJson(String(m.requestBody ?? ''));
      if (j && typeof j === 'object') {
        const vals = Object.values(flattenJsonKeys(j)).filter((v): v is string => typeof v === 'string' && v.length >= 6 && v.length <= 200);
        return vals[0] ?? '';
      }
      const raw = String(m.requestBody ?? '');
      const form = raw.match(/(?:^|&)[^=&]+=([^&]{6,200})/);
      if (form) { try { return decodeURIComponent(form[1]!); } catch { return form[1]!; } }
      return raw.match(/[A-Za-z0-9_@.-]{6,}/)?.[0] ?? '';
    })();
    if (!markerValue) continue;
    const mIdx = sorted.indexOf(m);
    const mIdentity = identityKeysDetailed(m).key;
    const mTs = Date.parse(m.ts || '') || 0;
    const samePathReads = sorted.filter((t) => t.id !== m.id && ['GET', 'HEAD'].includes((t.method ?? '').toUpperCase()) && is2xx(t) && originOfUrl(t.url) === targetOrigin && (() => { try { return new URL(t.url).pathname === new URL(m.url).pathname; } catch { return false; } })());
    if (!samePathReads.some((t) => tIdx(sorted, t) < mIdx && identityKeysDetailed(t).key === mIdentity && !bodyOf(t).includes(markerValue))) continue;
    const readback = samePathReads.find((t) => tIdx(sorted, t) > mIdx && identityKeysDetailed(t).key === mIdentity && bodyOf(t).includes(markerValue));
    if (!readback) continue;
    const baseline = samePathReads.find((t) => tIdx(sorted, t) < mIdx && identityKeysDetailed(t).key === mIdentity && !bodyOf(t).includes(markerValue));
    if (!baseline) continue;
    return {
      passed: true,
      detail: `CSRF proof: fresh ${method} state-changing request with ambient cookie credentials and cross-site Origin ${origin} (target ${targetOrigin}), no anti-CSRF token, succeeded (HTTP ${statusOf(m)}) and submitted state marker ${markerValue.slice(0, 24)} was absent in pre-mutation ${baseline.method} baseline read and present in independent post-mutation read-back ${readback.method} ${new URL(readback.url).pathname}`,
    };
  }
  return { passed: false, detail: 'fresh evidence lacks a genuine cross-site Origin with ambient cookie credentials and no anti-CSRF token, a clean pre-mutation baseline read, and an independent persisted read-back containing the submitted state marker (missing Origin, same-origin, response-echo-only and token-protected requests are rejected)' };
}

function tIdx(arr: HttpTraffic[], t: HttpTraffic): number { return arr.findIndex((x) => x.id === t.id); }

function externalUrlsInRequest(t: HttpTraffic): string[] {
  const out = new Set<string>();
  const targetHost = (() => { try { return new URL(t.url).hostname.toLowerCase(); } catch { return ''; } })();
  const add = (raw: string) => {
    const v = String(raw ?? '').trim();
    if (!/^https?:\/\/[^\s]+$/i.test(v)) return;
    try { const u = new URL(v); if (u.hostname.toLowerCase() !== targetHost) out.add(v); } catch { /* ignore */ }
  };
  try { for (const v of new URL(t.url).searchParams.values()) add(v); } catch { /* ignore */ }
  const body = String(t.requestBody ?? '');
  if (body) {
    try {
      const j = JSON.parse(body);
      const walk = (v: unknown) => { if (typeof v === 'string') add(v); else if (Array.isArray(v)) v.forEach(walk); else if (v && typeof v === 'object') Object.values(v as Record<string, unknown>).forEach(walk); };
      walk(j);
    } catch { for (const m of body.matchAll(/https?:\/\/[^\s"'&<>]+/gi)) add(m[0]); }
  }
  for (const m of decodeUrl(reqText(t)).matchAll(/https?:\/\/[^\s"'&<>]+/gi)) add(m[0].replace(/[),.;]+$/, ''));
  return [...out];
}

function analyzeOpenRedirect(traffic: HttpTraffic[], artifactTexts: string[] = []): { passed: boolean; detail: string } {
  if (traffic.length < 2) return { passed: false, detail: 'open-redirect verification requires paired fresh control and attack requests' };
  for (const t of traffic) {
    const external = externalUrlsInRequest(t)[0];
    if (!external) continue;
    let externalHost = ''; try { externalHost = new URL(external).hostname.toLowerCase(); } catch { continue; }
    const status = statusOf(t);
    if (![301, 302, 303, 307, 308].includes(status)) continue;
    const loc = headerVal(t.responseHeaders, 'location');
    if (!loc) continue;
    let locUrl: URL; try { locUrl = new URL(loc, t.url); } catch { continue; }
    if (locUrl.hostname.toLowerCase() !== externalHost) continue;
    const controls = traffic.filter((c) => {
      if (c.id === t.id || endpointKey(c) !== endpointKey(t)) return false;
      const cReq = decodeUrl(reqText(c));
      const cLoc = headerVal(c.responseHeaders, 'location');
      let cLocHost = ''; try { if (cLoc) cLocHost = new URL(cLoc, c.url).hostname.toLowerCase(); } catch { /* ignore */ }
      const cHasExternal = externalUrlsInRequest(c).some((u) => { try { return new URL(u).hostname.toLowerCase() === externalHost; } catch { return false; } });
      return !cHasExternal && cLocHost !== externalHost;
    });
    if (!controls.length) continue;
    return { passed: true, detail: `open redirect proof: fresh attack request ${t.method} ${new URL(t.url).pathname} with attacker URL host ${externalHost} received HTTP ${status} Location header to ${locUrl.href.slice(0, 120)}, while ${controls.length} fresh control request(s) on the same endpoint did not redirect externally` };
  }
  // Optional verified browser navigation artifact tied to an external URL supplied in a fresh request.
  for (const t of traffic) {
    const external = externalUrlsInRequest(t)[0];
    if (!external) continue;
    let externalHost = ''; try { externalHost = new URL(external).hostname.toLowerCase(); } catch { continue; }
    for (const text of artifactTexts) {
      if (!text.includes(externalHost)) continue;
      if (!/"?navigated"?\s*[:=]\s*true|browser[^\n]{0,80}(?:final[_ ]?url|navigated)/i.test(text)) continue;
      if (new RegExp(`(?:final[_ ]?url|url)[^a-z0-9]{1,6}[^\\s"']*${externalHost.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}`, 'i').test(text)) return { passed: true, detail: `open redirect proof via verified browser navigation artifact: fresh request supplied external host ${externalHost} and browser navigation artifact records final URL on that host` };
    }
  }
  return { passed: false, detail: 'fresh responses do not show a real 3xx Location redirect (or verified browser navigation artifact) to a request-provided external host with a clean same-endpoint control; meta/JS body text alone is rejected' };
}

function analyzeCors(traffic: HttpTraffic[]): { passed: boolean; detail: string } {
  let sawAttackOrigin = false;
  for (const t of traffic) {
    const origin = headerVal(t.requestHeaders, 'origin').trim();
    if (!origin) continue;
    const targetOrigin = originOfUrl(t.url);
    if (targetOrigin && origin.toLowerCase() === targetOrigin) continue;
    sawAttackOrigin = true;
    const acao = headerVal(t.responseHeaders, 'access-control-allow-origin').trim();
    const acac = headerVal(t.responseHeaders, 'access-control-allow-credentials').trim().toLowerCase();
    // Browser CORS forbids ACAO:* with credentials; require exact origin reflection + credentials true.
    if (acao !== origin || acac !== 'true') continue;
    if (!is2xx(t)) continue;
    const hasCredentials = Boolean(headerVal(t.requestHeaders, 'cookie').trim() || headerVal(t.requestHeaders, 'authorization').trim() || headerVal(t.requestHeaders, 'x-api-key').trim());
    if (!hasCredentials) continue;
    const info = sensitiveBodyInfo(bodyOf(t));
    const concrete = concreteSensitiveValues(bodyOf(t));
    if (!info.strong || !concrete.length) continue;
    const controls = traffic.filter((c) => {
      if (c.id === t.id || endpointKey(c) !== endpointKey(t)) return false;
      const co = headerVal(c.requestHeaders, 'origin').trim();
      if (co && co.toLowerCase() !== targetOrigin && co !== origin) return false; // control with another untrusted origin is not a trusted control
      if (co && co.toLowerCase() === targetOrigin) return true;
      if (!co) return true;
      return false;
    });
    if (!controls.some((c) => {
      const ca = headerVal(c.responseHeaders, 'access-control-allow-origin').trim();
      const cc = headerVal(c.responseHeaders, 'access-control-allow-credentials').trim().toLowerCase();
      return !(ca === origin && cc === 'true');
    })) continue;
    return { passed: true, detail: `CORS proof: exact untrusted Origin ${origin} reflected in Access-Control-Allow-Origin with credentials=true on an authenticated 2xx response containing concrete sensitive values (${concrete.slice(0, 3).map((v) => v.key).join(', ')}), while a trusted/no-Origin baseline control did not reflect the untrusted origin` };
  }
  return { passed: false, detail: sawAttackOrigin
    ? 'fresh CORS evidence lacks exact untrusted-origin reflection (ACAO must equal Origin, never wildcard) with credentials=true, authenticated request credentials, concrete sensitive response values and a clean baseline control'
    : 'fresh evidence has no untrusted Origin request paired with a clean control' };
}

function analyzeHostHeader(traffic: HttpTraffic[]): { passed: boolean; detail: string } {
  if (traffic.length < 2) return { passed: false, detail: 'host-header verification requires paired baseline and injected-header traffic' };
  const injectedHeaders = ['x-forwarded-host', 'x-forwarded-server', 'forwarded', 'x-original-host', 'host'];
  for (const attack of traffic) {
    for (const h of injectedHeaders) {
      const av = headerVal(attack.requestHeaders, h);
      if (!av) continue;
      const token = av.split(/[;,]/).map((x) => x.trim()).filter(Boolean).map((x) => x.split('=').pop()!.trim()).find((x) => /(?:[a-z0-9-]+\.)+[a-z]{2,}|drift|canary/i.test(x));
      if (!token) continue;
      const hostToken = token.replace(/^https?:\/\//i, '').split('/')[0]!;
      if (hostToken.length < 4) continue;
      const inAttack = bodyOf(attack).includes(hostToken) || headerVal(attack.responseHeaders, 'location').includes(hostToken);
      if (!inAttack) continue;
      const controls = traffic.filter((c) => c.id !== attack.id);
      for (const ctrl of controls) {
        const cv = headerVal(ctrl.requestHeaders, h);
        if (cv && cv.includes(hostToken)) continue;
        const inControl = bodyOf(ctrl).includes(hostToken) || headerVal(ctrl.responseHeaders, 'location').includes(hostToken);
        if (!inControl) return { passed: true, detail: `host-header injection proof: injected ${h} host token (${hostToken.slice(0, 60)}) reflected in fresh attack response/location and absent from fresh control response` };
      }
    }
  }
  return { passed: false, detail: 'fresh evidence lacks a paired control/attack showing injected host header reflection not present in control' };
}

function isSharedCacheable(headers: Record<string, string> | undefined, poisonedHeader?: string): { cacheable: boolean; reason: string } {
  const cc = headerVal(headers, 'cache-control').toLowerCase();
  if (/\bno-store\b|\bprivate\b/.test(cc)) return { cacheable: false, reason: `cache-control prevents shared caching (${cc || 'private/no-store'})` };
  const vary = headerVal(headers, 'vary').toLowerCase();
  if (poisonedHeader && vary.split(',').map((x) => x.trim()).includes(poisonedHeader.toLowerCase())) return { cacheable: false, reason: `Vary keys on ${poisonedHeader}` };
  const shared = /\bpublic\b|\bs-maxage\b|\bmax-age\b/.test(cc) || Boolean(headerVal(headers, 'x-cache') || headerVal(headers, 'cf-cache-status') || Number(headerVal(headers, 'age') || 0) > 0);
  return { cacheable: shared, reason: `cache-control="${cc || 'absent'}", vary="${vary || 'absent'}", x-cache="${headerVal(headers, 'x-cache')}", age="${headerVal(headers, 'age')}"` };
}
function replayLooksCacheHit(t: HttpTraffic): boolean {
  const x = `${headerVal(t.responseHeaders, 'x-cache')} ${headerVal(t.responseHeaders, 'cf-cache-status')}`.toLowerCase();
  return /hit|stale|updating/.test(x) || Number(headerVal(t.responseHeaders, 'age') || 0) > 0;
}

function analyzeCachePoisoning(traffic: HttpTraffic[]): { passed: boolean; detail: string } {
  if (traffic.length < 3) return { passed: false, detail: 'cache-poisoning proof requires clean baseline, poisoned cacheable response, and replay without the poison header (at least 3 requests)' };
  const sorted = traffic.slice().sort((a, b) => String(a.ts).localeCompare(String(b.ts)));
  const attackHeaders = ['x-forwarded-host', 'x-forwarded-scheme', 'x-original-url', 'x-rewrite-url'];
  for (const attack of sorted) {
    if (statusOf(attack) !== 200) continue;
    for (const h of attackHeaders) {
      const av = headerVal(attack.requestHeaders, h);
      if (!av) continue;
      const token = av.replace(/^https?:\/\//i, '').split(/[;,/\s]/).filter(Boolean)[0] ?? '';
      if (token.length < 4) continue;
      const attackBody = bodyOf(attack);
      const inAttack = attackBody.includes(token) || headerVal(attack.responseHeaders, 'location').includes(token);
      if (!inAttack) continue;
      const cache = isSharedCacheable(attack.responseHeaders, h);
      if (!cache.cacheable) continue;
      const attackIdx = sorted.indexOf(attack);
      const cleanControls = sorted.filter((c) => c.id !== attack.id && endpointKey(c) === endpointKey(attack) && statusOf(c) === 200 && !bodyOf(c).includes(token) && !attackHeaders.some((hh) => headerVal(c.requestHeaders, hh).includes(token)));
      if (!cleanControls.length) continue;
      const replay = sorted.slice(attackIdx + 1).find((r) => {
        if (r.id === attack.id || statusOf(r) !== 200) return false;
        if ((r.method ?? 'GET').toUpperCase() !== (attack.method ?? 'GET').toUpperCase()) return false;
        // Same cache key URL, without the poison header value.
        if (!sameUrlIgnoringQueryOrder(r.url, attack.url)) return false;
        if (headerVal(r.requestHeaders, h).includes(token)) return false;
        return bodyOf(r).includes(token) || headerVal(r.responseHeaders, 'location').includes(token);
      });
      if (!replay) continue;
      const replayHit = replayLooksCacheHit(replay);
      const revengeCache = isSharedCacheable(replay.responseHeaders, h);
      if (!replayHit && !(cache.cacheable && revengeCache.cacheable && bodyOf(replay).trim() === attackBody.trim())) continue;
      const sameBody = bodyOf(replay).trim() === attackBody.trim();
      if (!sameBody && !bodyOf(replay).includes(token)) continue;
      return { passed: true, detail: `cache-poisoning proof: unkeyed header ${h} token ${token.slice(0, 40)} reflected in cacheable 200 attack response (${cache.reason}); a non-poisoned replay after the attack returned the cached marker (${replayHit ? 'cache HIT/age signal' : 'same public-cacheable body'}) without the poison header, while clean baseline was uncontaminated` };
    }
  }
  return { passed: false, detail: 'fresh evidence lacks cacheability, clean baseline, and a post-attack replay without the poison header returning the stored poisoned content with cache-hit/shared-cache proof' };
}

function analyzeCacheDeception(traffic: HttpTraffic[]): { passed: boolean; detail: string } {
  if (traffic.length < 2) return { passed: false, detail: 'cache-deception proof requires a static-extension cacheable HTML response containing concrete sensitive values plus a control comparison' };
  for (const t of traffic) {
    if (statusOf(t) !== 200) continue;
    let path = ''; try { path = new URL(t.url).pathname; } catch { path = t.url; }
    if (!/\.(?:css|js|png|jpg|jpeg|gif|svg|ico|map|woff2?|txt|pdf)$/i.test(path)) continue;
    const ct = contentType(t);
    if (!ct.includes('text/html')) continue;
    const info = sensitiveBodyInfo(bodyOf(t));
    const concrete = concreteSensitiveValues(bodyOf(t));
    if (!info.strong || !concrete.length) continue;
    const cache = isSharedCacheable(t.responseHeaders);
    if (!cache.cacheable) continue;
    const controls = traffic.filter((c) => c.id !== t.id && endpointKey(c) === endpointKey(t).replace(/\.(?:css|js|png|jpg|jpeg|gif|svg|ico|map|woff2?|txt|pdf)$/i, '')) ;
    const controlFs = traffic.filter((c) => c.id !== t.id && originOfUrl(c.url) === originOfUrl(t.url));
    if (!controls.length && !controlFs.length) continue;
    return { passed: true, detail: `cache-deception proof: static-extension path ${path} returned cacheable HTML (${cache.reason}) containing concrete sensitive values (${concrete.slice(0, 3).map((v) => v.key).join(', ')}) with a distinct control context` };
  }
  return { passed: false, detail: 'fresh evidence lacks cacheable HTML with concrete sensitive data served from a static-extension path plus control comparison' };
}

function findJsonScalarProperty(value: unknown, target: string, path = ''): string[] {
  const out: string[] = [];
  if (Array.isArray(value)) return out; // array membership alone is not parameter selection proof
  if (value && typeof value === 'object') {
    for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
      const p = path ? `${path}.${k}` : k;
      if (typeof v === 'string' || typeof v === 'number') { if (String(v) === target) out.push(p); }
      else if (v && typeof v === 'object') out.push(...findJsonScalarProperty(v, target, p));
    }
  }
  return out;
}

function analyzeHpp(traffic: HttpTraffic[]): { passed: boolean; detail: string } {
  if (traffic.length < 2) return { passed: false, detail: 'HPP verification requires single-value control and duplicate-parameter attack traffic' };
  const dup = traffic.find((t) => {
    try {
      const u = new URL(t.url); const counts = new Map<string, number>();
      for (const k of u.searchParams.keys()) counts.set(k, (counts.get(k) ?? 0) + 1);
      return [...counts.values()].some((n) => n > 1);
    } catch { return false; }
  });
  if (!dup) return { passed: false, detail: 'no fresh request with duplicate parameters found' };
  let dupParam = ''; let dupValues: string[] = [];
  try {
    const u = new URL(dup.url);
    for (const k of new Set(u.searchParams.keys())) { const vals = u.searchParams.getAll(k); if (vals.length > 1) { dupParam = k; dupValues = vals; break; } }
  } catch { /* ignore */ }
  if (!dupParam || dupValues.length < 2) return { passed: false, detail: 'duplicate parameter values could not be parsed' };
  const first = dupValues[0]!; const second = dupValues[dupValues.length - 1]!;
  if (first === second) return { passed: false, detail: 'duplicate parameter values are identical (no pollution differential)' };
  const single = traffic.find((t) => {
    if (t.id === dup.id) return false;
    try {
      const u = new URL(t.url);
      return u.searchParams.getAll(dupParam).length === 1 && u.searchParams.get(dupParam) === first && endpointKey(t) === endpointKey(dup);
    } catch { return false; }
  });
  if (!single) return { passed: false, detail: 'no same-endpoint single-parameter control request with the first value found for HPP comparison' };
  if (statusOf(single) !== statusOf(dup) && !is2xx(dup)) return { passed: false, detail: 'duplicate-parameter response did not succeed while control differed' };
  if (bodyOf(single) === bodyOf(dup)) return { passed: false, detail: 'duplicate-parameter response is identical to single-parameter control' };
  const dupJson = safeJson(bodyOf(dup));
  const singleJson = safeJson(bodyOf(single));
  if (dupJson && singleJson) {
    const selectedPaths = findJsonScalarProperty(dupJson, second);
    if (selectedPaths.length) {
      const controlUsesFirst = findJsonScalarProperty(singleJson, first).length > 0;
      const controlUsesSecond = findJsonScalarProperty(singleJson, second).length > 0;
      if (controlUsesFirst && !controlUsesSecond && selectedPaths.length > 0) {
        return { passed: true, detail: `HPP proof: duplicate "${dupParam}" values changed the effective scalar parameter from first value to second value at JSON field(s) ${selectedPaths.slice(0, 3).join(', ')}, while single-value control used only the first value` };
      }
    }
  }
  return { passed: false, detail: 'duplicate-parameter handling merely concatenated/reflected values or differed without proving the second value became the effective structured parameter; HPP proof requires a scalar value selection differential versus the single-value control' };
}

function analyzePrototypePollution(traffic: HttpTraffic[]): { passed: boolean; detail: string } {
  if (traffic.length < 2) return { passed: false, detail: 'prototype-pollution verification requires paired baseline and attack traffic' };
  const protoRe = /__proto__|constructor(?:\[|\.)prototype|prototype\[/i;
  const attack = traffic.find((t) => protoRe.test(reqText(t)));
  if (!attack) return { passed: false, detail: 'no fresh request contains a prototype-pollution-shaped key' };
  const baseline = traffic.find((t) => t.id !== attack.id && !protoRe.test(reqText(t)) && endpointKey(t) === endpointKey(attack));
  if (!baseline) return { passed: false, detail: 'no fresh same-endpoint clean baseline request found' };
  if (bodyOf(attack) === bodyOf(baseline) && statusOf(attack) === statusOf(baseline)) return { passed: false, detail: 'prototype-shaped input did not change the application response versus baseline' };
  const reqDecoded = decodeUrl(reqText(attack));
  const canaryMatch = reqDecoded.match(/(?:__proto__|prototype|constructor)(?:\[|\.)([A-Za-z][A-Za-z0-9_]{2,})/) ?? reqDecoded.match(/driftpp[a-z0-9]{4,}/i);
  const canary = canaryMatch ? (canaryMatch[1] ?? canaryMatch[0]) : '';
  const body = bodyOf(attack);
  const json = safeJson(body);
  let observable = false; let detail = '';
  if (json && typeof json === 'object' && canary) {
    if (findJsonScalarProperty(json, '1').length && Object.keys(flattenJsonKeys(json)).some((k) => k.toLowerCase().includes(canary.toLowerCase()))) { observable = true; detail = `canary property ${canary}=1 observed in response JSON`; }
    if (!observable) {
      const flat = flattenJsonKeys(json);
      for (const [k, v] of Object.entries(flat)) {
        if (k.toLowerCase().includes(canary.toLowerCase()) && v !== undefined && v !== null && String(v) !== '' && String(v) !== '0' && String(v) !== 'false') { observable = true; detail = `polluted property ${k}=${String(v).slice(0, 40)} observed in attack JSON`; break; }
      }
    }
    if (!observable && /"?(?:polluted|prototype[_-]?polluted|__proto__)"?\s*:\s*(?:true|\{)/i.test(body) && (body.includes(canary) || !canary)) { observable = true; detail = 'explicit pollution state marker (polluted=true/prototype object) observed in attack response JSON'; }
  }
  if (observable && !bodyOf(baseline).includes(canary) && !/"?(?:polluted|prototype[_-]?polluted)"?\s*:\s*true/i.test(bodyOf(baseline))) {
    return { passed: true, detail: `prototype-pollution proof: prototype-shaped input produced an observable application-state effect versus clean baseline (${detail})` };
  }
  return { passed: false, detail: 'prototype-shaped request changed response/status without observable prototype/application-state pollution effect (generic status/500 changes or plain reflection rejected)' };
}

function analyzeInjectionGeneric(category: string, traffic: HttpTraffic[], artifactTexts: string[] = []): { passed: boolean; detail: string } {
  if (traffic.length < 2) return { passed: false, detail: `${category} verification requires paired baseline and attack traffic` };
  const reqOf = (t: HttpTraffic) => reqText(t);
  const isAttack = (t: HttpTraffic) => {
    const r = reqOf(t);
    if (category === 'ssti') return /\{\{|\$\{|<%=|#\{|%\{/.test(r);
    if (category === 'command_injection') return /(?:;|\||`|\$\(|&&|%0a)\s*(?:echo|id|whoami|ping|sleep|drift)/i.test(r);
    if (category === 'path_traversal' || category === 'lfi') return /\.\.\/|\.\.\\|%2e%2e|%252e|etc\/passwd|win\.ini|\/etc\/passwd/i.test(r);
    if (category === 'xxe') return /<!DOCTYPE|<!ENTITY|SYSTEM\s+["'](?:file:|http:|https:)/i.test(r);
    return false;
  };
  const attacks = traffic.filter(isAttack); const controls = traffic.filter((t) => !isAttack(t));
  if (!attacks.length) return { passed: false, detail: `no fresh request contains a ${category} payload` };
  if (!controls.length) return { passed: false, detail: `no fresh baseline/control request accompanies ${category} payload` };
  const controlBodies = controls.map(bodyOf).join('\n');
  const bodies = attacks.map(bodyOf).join('\n');
  const requests = attacks.map(reqOf).join('\n');
  if (category === 'ssti') {
    const exprs = [...requests.matchAll(/(?:\{\{\s*|\$\{\s*|<%=?\s*|#\{\s*|\$\{\{\s*)(\d{1,4})\s*\*\s*(\d{1,4})\s*(?:\}\}|\}|%>)/g)];
    for (const m of exprs) {
      const product = Number(m[1]) * Number(m[2]);
      if (bodies.includes(String(product)) && !bodies.includes(m[0]) && !controlBodies.includes(String(product))) return { passed: true, detail: `fresh template arithmetic payload evaluated to ${product} in attack response (literal payload absent, control clean)` };
    }
    return { passed: false, detail: 'fresh responses lack evaluated template arithmetic result absent from controls' };
  }
  if (category === 'command_injection') {
    for (const rawReq of attacks.map(reqOf)) {
      for (const m of rawReq.matchAll(/((?:drift)?cmd[a-f0-9]{8,})/gi)) {
        const marker = m[1]!;
        if (!rawReq.includes(marker) && bodies.includes(marker) && !controlBodies.includes(marker)) return { passed: true, detail: `fresh command output marker ${marker} appeared in attack response but was only present quote-split in request (proves execution, not reflection)` };
      }
      const cleaned = rawReq.replace(/['"]/g, '');
      for (const m of cleaned.matchAll(/((?:drift)?cmd[a-f0-9]{8,})/gi)) if (!rawReq.includes(m[1]!) && bodies.includes(m[1]!) && !controlBodies.includes(m[1]!)) return { passed: true, detail: `fresh command output marker ${m[1]} reconstructed from quote-split request and observed in attack response` };
    }
    return { passed: false, detail: 'fresh responses lack a command execution marker that was not present literally in the request or control' };
  }
  if (category === 'path_traversal' || category === 'lfi') {
    const sig = bodies.match(/root:x:0:0:|\[fonts\]|\[extensions\]|boot loader|daemon:x:/i)?.[0];
    if (sig && !controlBodies.includes(sig)) return { passed: true, detail: `fresh attack response contains sensitive local file signature (${sig}) absent from fresh control` };
    return { passed: false, detail: 'fresh attack response lacks a sensitive local file signature absent from baseline control' };
  }
  if (category === 'xxe') {
    // Only a sensitive local-file/entity expansion outcome counts; reflected <!ENTITY declarations and generic words are not proof.
    for (const a of attacks) {
      const body = bodyOf(a);
      const sig = body.match(/root:x:0:0:root:[^\n]{0,80}|daemon:x:1:1:[^\n]{0,80}|\[fonts\]|\[extensions\]/i)?.[0];
      if (sig && !controls.some((c) => bodyOf(c).includes(sig))) return { passed: true, detail: `fresh XXE attack response contains sensitive local file signature (${sig.slice(0, 50)}) absent from control; reflected entity declarations are ignored` };
    }
    void artifactTexts;
    return { passed: false, detail: 'fresh attack response lacks sensitive local file/entity expansion outcome absent from control; reflected <!ENTITY text and unverified JSON artifacts are rejected (use verified OAST receipt flow for blind XXE)' };
  }
  return { passed: false, detail: `no deterministic analyzer for ${category}` };
}

function analyzeInfoDisclosure(traffic: HttpTraffic[]): { passed: boolean; detail: string } {
  if (!traffic.length) return { passed: false, detail: 'no fresh traffic for sensitive disclosure verification' };
  for (const t of traffic) {
    if (!is2xx(t)) continue;
    const body = bodyOf(t);
    const secrets = extractDisclosureSecrets(body);
    const fileSig = body.match(/root:x:0:0:root:[^\n]{0,80}|daemon:x:1:1:[^\n]{0,80}/i)?.[0] ?? '';
    if (fileSig) {
      const controlHas = traffic.some((c) => c.id !== t.id && bodyOf(c).includes(fileSig));
      if (!controlHas) return { passed: true, detail: `fresh 2xx response exposes sensitive system file content (${fileSig.slice(0, 50)}) with no identical value in control evidence` };
    }
    for (const sec of secrets) {
      const controlHas = traffic.some((c) => c.id !== t.id && (bodyOf(c).includes(sec.value) || (sec.value.length > 12 && bodyOf(c).includes(sec.value.slice(0, 12)))));
      if (controlHas) continue;
      return { passed: true, detail: `fresh 2xx response exposes a credential-shaped value (${sec.kind}, key ${sec.key}, value prefix ${sec.value.slice(0, 8)}…) with no identical value in control evidence` };
    }
  }
  return { passed: false, detail: 'fresh evidence does not expose a verified credential-shaped secret/private key/sensitive file signature; sensitive-looking key names or placeholder words are rejected' };
}

/**
 * Analyze class-specific fresh evidence without trusting reasoning text.
 * Returns passed=true only when observable request/response/artifact bytes demonstrate the claimed class behavior.
 */
// ---------------------------------------------------------------------------
// Shared timing-analysis helpers and independent proof contracts for 0.7.1 classes
// ---------------------------------------------------------------------------

export interface TimingDifferentialResult {
  separated: boolean;
  attackMedian: number;
  controlMedian: number;
  attackSamples: number;
  controlSamples: number;
  deltaMs: number;
  reason: string;
}

function sortedMedian(values: number[]): number {
  const v = values.filter((n) => Number.isFinite(n) && n >= 0).sort((a, b) => a - b);
  if (!v.length) return 0;
  const mid = Math.floor(v.length / 2);
  return v.length % 2 ? v[mid]! : (v[mid - 1]! + v[mid]!) / 2;
}

/** Extracted from the time-based SQLi signal: single measured delay vs control maximum. */
export function significantTimingDelay(attackMs: number, controlMaxMs: number, opts: { minAbsoluteMs?: number; minDeltaMs?: number; minRatio?: number } = {}): boolean {
  if (!Number.isFinite(attackMs) || attackMs <= 0) return false;
  const minAbs = opts.minAbsoluteMs ?? 0;
  const minDelta = opts.minDeltaMs ?? 0;
  const minRatio = opts.minRatio ?? 1;
  if (attackMs < minAbs) return false;
  if (attackMs < controlMaxMs + minDelta) return false;
  if (minRatio > 1 && controlMaxMs > 0 && attackMs < controlMaxMs * minRatio) return false;
  return true;
}

/** Median-based repeatable timing proof: requires at least minRepeats fresh samples per arm and clear separation. */
export function timingDifferentialSeparated(attacks: number[], controls: number[], opts: { minRepeats?: number; minDeltaMs?: number; minRatio?: number; minAttackMedianMs?: number } = {}): TimingDifferentialResult {
  const minRepeats = opts.minRepeats ?? 3;
  const minDeltaMs = opts.minDeltaMs ?? 200;
  const minRatio = opts.minRatio ?? 1.5;
  const minAttackMedianMs = opts.minAttackMedianMs ?? 0;
  const a = attacks.filter((n) => Number.isFinite(n) && n >= 0);
  const c = controls.filter((n) => Number.isFinite(n) && n >= 0);
  const attackMedian = sortedMedian(a);
  const controlMedian = sortedMedian(c);
  const deltaMs = attackMedian - controlMedian;
  if (a.length < minRepeats || c.length < minRepeats) {
    return { separated: false, attackMedian, controlMedian, attackSamples: a.length, controlSamples: c.length, deltaMs, reason: `requires at least ${minRepeats} attack and ${minRepeats} control timing samples (got ${a.length}/${c.length})` };
  }
  if (attackMedian < minAttackMedianMs) return { separated: false, attackMedian, controlMedian, attackSamples: a.length, controlSamples: c.length, deltaMs, reason: `attack median ${attackMedian}ms below minimum ${minAttackMedianMs}ms` };
  if (deltaMs < minDeltaMs) return { separated: false, attackMedian, controlMedian, attackSamples: a.length, controlSamples: c.length, deltaMs, reason: `timing delta ${Math.round(deltaMs)}ms below required ${minDeltaMs}ms separation` };
  const ratioOk = controlMedian > 0 ? attackMedian >= controlMedian * minRatio : attackMedian >= minDeltaMs;
  if (!ratioOk) return { separated: false, attackMedian, controlMedian, attackSamples: a.length, controlSamples: c.length, deltaMs, reason: `timing ratio ${controlMedian > 0 ? (attackMedian / controlMedian).toFixed(2) : 'n/a'} below required ${minRatio}x separation` };
  return { separated: true, attackMedian, controlMedian, attackSamples: a.length, controlSamples: c.length, deltaMs, reason: `median attack ${Math.round(attackMedian)}ms vs control ${Math.round(controlMedian)}ms over ${a.length}/${c.length} samples` };
}

export interface SerializedIndicator { format: 'java' | 'php' | 'dotnet'; kind: string; sample: string; }

/** Detection-first serialized-object fingerprints (safe, read-only inspection of existing request text). */
export function detectSerializedFormats(text: string): SerializedIndicator[] {
  const raw = String(text ?? '');
  if (!raw) return [];
  const out: SerializedIndicator[] = [];
  const seen = new Set<string>();
  const add = (format: SerializedIndicator['format'], kind: string, sample: string) => {
    if (seen.has(format)) return;
    seen.add(format);
    out.push({ format, kind, sample: sample.slice(0, 160) });
  };
  const java = raw.match(/(?:^|[^A-Za-z0-9+/=])rO0[A-Za-z0-9+/=%]{2,}/);
  if (java) add('java', 'java-serialized-base64 (rO0 / 0xaced0005)', java[0]);
  const phpObj = raw.match(/\bO:\d+:"[A-Za-z_\\][A-Za-z0-9_\\]*":\d+:\{/);
  const phpArr = raw.match(/(?:^|[^A-Za-z0-9_])a:\d+:\{/);
  if (phpObj) add('php', 'php-serialized-object', phpObj[0]);
  else if (phpArr) add('php', 'php-serialized-array', phpArr[0]);
  const dotnet = raw.match(/AAEAAAD\/\/\/[A-Za-z0-9+/=]*/);
  if (dotnet) add('dotnet', '.NET ViewState/BinaryFormatter base64 magic', dotnet[0]);
  return out;
}

interface DedicatedAnalyzerInput {
  traffic: HttpTraffic[];
  artifactTexts?: string[];
  oastReceipts?: VerifiedOastReceipt[];
  oastDnsReceipts?: VerifiedOastDnsReceipt[];
}

function normalizeDedicatedInput(
  first: HttpTraffic[] | DedicatedAnalyzerInput,
  artifactTexts: string[] = [],
  oastReceipts: VerifiedOastReceipt[] = [],
  oastDnsReceipts: VerifiedOastDnsReceipt[] = [],
): Required<DedicatedAnalyzerInput> {
  if (Array.isArray(first)) return { traffic: first, artifactTexts, oastReceipts, oastDnsReceipts };
  return { traffic: first.traffic ?? [], artifactTexts: first.artifactTexts ?? [], oastReceipts: first.oastReceipts ?? [], oastDnsReceipts: first.oastDnsReceipts ?? [] };
}

function statusLineSegments(raw: string): Array<{ index: number; status: number; line: string }> {
  const text = String(raw ?? '');
  const out: Array<{ index: number; status: number; line: string }> = [];
  const re = /(?:^|\r?\n)(HTTP\/1\.[01]\s+(\d{3})[^\r\n]*)/g;
  let m: RegExpExecArray | null;
  while ((m = re.exec(text)) !== null) {
    const prefix = m[0].startsWith('\r\n') ? 2 : m[0].startsWith('\n') ? 1 : 0;
    out.push({ index: m.index + prefix, status: Number(m[2]), line: m[1]! });
  }
  return out;
}

/** Dedicated XXE proof contract: in-band known-file signature OR ledger-verified HTTP/DNS OAST proof (with XML entity declaration). Parser errors/DOCTYPE mentions alone never pass. */
export function analyzeXxe(first: HttpTraffic[] | DedicatedAnalyzerInput, artifactTextsArg: string[] = [], oastReceiptsArg: VerifiedOastReceipt[] = [], oastDnsReceiptsArg: VerifiedOastDnsReceipt[] = []): { passed: boolean; detail: string } {
  const { traffic, oastReceipts, oastDnsReceipts } = normalizeDedicatedInput(first, artifactTextsArg, oastReceiptsArg, oastDnsReceiptsArg);
  if (traffic.length < 2) return { passed: false, detail: 'XXE verification requires paired baseline and attack traffic' };
  const sorted = traffic.slice().sort((a, b) => String(a.ts).localeCompare(String(b.ts)));
  const entityXml = (t: HttpTraffic): boolean => /<!DOCTYPE\b/i.test(reqText(t)) && /<!ENTITY\b/i.test(reqText(t)) && /(?:SYSTEM|PUBLIC)\s+["']/i.test(reqText(t));
  const attacks = sorted.filter(entityXml);
  const controls = sorted.filter((t) => !entityXml(t));
  if (!attacks.length) return { passed: false, detail: 'no fresh request contains an XML external entity declaration (<!DOCTYPE + <!ENTITY SYSTEM/PUBLIC>)' };
  if (!controls.length) return { passed: false, detail: 'XXE proof requires a fresh baseline/control request without entity expansion' };
  const controlBodies = controls.map(bodyOf).join('\n');
  const failures: string[] = [];
  for (const a of attacks) {
    const body = bodyOf(a);
    const sig = body.match(/root:x:0:0:root:[^\n]{0,120}|daemon:x:1:1:[^\n]{0,120}|\[fonts\]|\[extensions\]/i)?.[0];
    if (sig && !controlBodies.includes(sig) && !reqText(a).includes(sig)) {
      return { passed: true, detail: `XXE in-band file-read proof: fresh attack response contains known local-file signature (${sig.slice(0, 60)}) absent from baseline/control and not reflected in request` };
    }
  }
  failures.push('no in-band sensitive file signature absent from controls');
  const entityTokenAttack = (needle: string): boolean => Boolean(needle) && attacks.some((a) => decodedRequestText(a).includes(needle));
  if (oastReceipts.length) {
    for (const r of oastReceipts) {
      if (r.vulnClass && r.vulnClass !== 'xxe') continue;
      if (!entityTokenAttack(r.token)) continue;
      const oast = analyzeOastBlind('xxe', sorted, [r]);
      if (oast.passed) return { passed: true, detail: `XXE OAST HTTP proof: ${oast.detail}` };
    }
    failures.push('verified OAST HTTP receipt does not satisfy the fresh XML-entity/token/control proof contract');
  }
  if (oastDnsReceipts.length) {
    for (const r of oastDnsReceipts) {
      if (r.vulnClass && r.vulnClass !== 'xxe') continue;
      if (!entityTokenAttack(r.token) && !entityTokenAttack(r.fqdn)) continue;
      const oast = analyzeOastDnsBlind('xxe', sorted, [r]);
      if (oast.passed) return { passed: true, detail: `XXE OAST DNS proof: ${oast.detail}` };
    }
    failures.push('verified OAST DNS receipt does not satisfy the fresh XML-entity/FQDN/control proof contract');
  }
  const parserOnly = attacks.some((a) => /DOCTYPE|ENTITY|XML parser|SAXParse|ParseError|entity expansion/i.test(bodyOf(a)));
  return { passed: false, detail: `XXE not proven: ${failures.join('; ')}${parserOnly ? '; parser error or DOCTYPE mention is an indicator only and is explicitly rejected as proof' : ''}` };
}

/** Dedicated request-smuggling proof contract: unsolicited second canary response with control OR repeatable >=3-sample timing differential. */
export function analyzeSmuggling(first: HttpTraffic[] | DedicatedAnalyzerInput, artifactTextsArg: string[] = []): { passed: boolean; detail: string } {
  const { traffic } = normalizeDedicatedInput(first, artifactTextsArg);
  if (traffic.length < 2) return { passed: false, detail: 'smuggling proof requires attack probe traffic plus a fresh well-formed control' };
  const headerText = (t: HttpTraffic): string => `${Object.entries(t.requestHeaders ?? {}).map(([k, v]) => `${k}: ${v}`).join('\r\n')}\r\n${t.requestBody ?? ''}\r\n${t.url ?? ''}`;
  const conflict = (t: HttpTraffic): boolean => /(?:^|\r?\n)content-length\s*:\s*\d+/i.test(headerText(t)) && /(?:^|\r?\n)transfer-encoding\s*:\s*chunked/i.test(headerText(t));
  const phaseOf = (t: HttpTraffic): string => String(t.requestHeaders?.['x-drift-smuggling-phase'] ?? t.requestHeaders?.['X-Drift-Smuggling-Phase'] ?? '').toLowerCase();
  const attacks = traffic.filter((t) => conflict(t) && phaseOf(t) !== 'control');
  const controls = traffic.filter((t) => !conflict(t) && phaseOf(t) !== 'attack');
  if (!attacks.length) return { passed: false, detail: 'no fresh smuggling probe request contains conflicting Content-Length + Transfer-Encoding: chunked headers' };
  if (!controls.length) return { passed: false, detail: 'smuggling proof requires at least one fresh well-formed control request' };
  const canaryOf = (t: HttpTraffic): string => {
    const meta = String(t.requestHeaders?.['x-drift-smuggling-canary'] ?? t.requestHeaders?.['X-Drift-Smuggling-Canary'] ?? '').trim();
    if (meta) return meta;
    const raw = `${t.requestBody ?? ''}\n${Object.values(t.requestHeaders ?? {}).join('\n')}`;
    const m = raw.match(/drift[-_]?(?:smuggle|smuggling|canary)[-_]?[a-z0-9]+/i) ?? raw.match(/canary[-_]?[a-z0-9]{6,}/i);
    return m?.[0] ?? '';
  };
  for (const attack of attacks) {
    const canary = canaryOf(attack);
    if (!canary) continue;
    const rawReq = `${attack.requestBody ?? ''}\n${Object.values(attack.requestHeaders ?? {}).join('\n')}`;
    if (!rawReq.includes(canary)) continue;
    const resp = String(attack.responseBody ?? '');
    const parsedResponses = parseRawHttpResponses(resp);
    if (parsedResponses.length < 2) continue;
    const firstSeg = parsedResponses[0]?.raw ?? '';
    const secondSeg = parsedResponses[1]?.raw ?? '';
    if (!secondSeg.includes(canary) || firstSeg.includes(canary)) continue;
    if (controls.some((c) => String(c.responseBody ?? '').includes(canary))) continue;
    if (!controls.some((c) => parseRawHttpResponses(String(c.responseBody ?? '')).length <= 1)) continue;
    return { passed: true, detail: `request-smuggling response-desync proof: one conflicting CL+TE request produced ${parsedResponses.length} responses on the same connection; the unsolicited second response (HTTP ${parsedResponses[1]!.status}) contains unique canary ${canary.slice(0, 48)} while the well-formed control response(s) do not` };
  }
  const attackDurations = attacks.map((t) => Number(t.durationMs ?? NaN));
  const controlDurations = controls.map((t) => Number(t.durationMs ?? NaN));
  const timing = timingDifferentialSeparated(attackDurations, controlDurations, { minRepeats: 3, minDeltaMs: 200, minRatio: 1.5 });
  if (timing.separated) {
    return { passed: true, detail: `request-smuggling repeatable timing differential: ${timing.reason} using fresh connections with CL+TE conflict probes versus well-formed controls; single anomalies are not accepted` };
  }
  const oneAnomaly = attackDurations.some((a) => controlDurations.length && a >= Math.max(...controlDurations.filter(Number.isFinite), 0) + 200);
  return { passed: false, detail: `smuggling not proven: no unsolicited second canary response with a clean control; timing ${timing.reason}${oneAnomaly ? ' (isolated single slow anomaly rejected)' : ''}` };
}

/** Dedicated deserialization proof contract: detection-first serialized indicator + repeatable timing OR LEDGER-VERIFIED OAST receipt. Stack-trace text is never proof. */
export function analyzeDeserialization(first: HttpTraffic[] | DedicatedAnalyzerInput, artifactTextsArg: string[] = [], oastReceiptsArg: VerifiedOastReceipt[] = [], oastDnsReceiptsArg: VerifiedOastDnsReceipt[] = []): { passed: boolean; detail: string } {
  const { traffic, artifactTexts, oastReceipts, oastDnsReceipts } = normalizeDedicatedInput(first, artifactTextsArg, oastReceiptsArg, oastDnsReceiptsArg);
  if (traffic.length < 2) return { passed: false, detail: 'deserialization proof requires fresh attack/probe traffic plus controls' };
  const sorted = traffic.slice().sort((a, b) => String(a.ts).localeCompare(String(b.ts)));
  const serializedRows = sorted.filter((t) => detectSerializedFormats(reqText(t)).length > 0 || detectSerializedFormats(bodyOf(t)).length > 0);
  if (!serializedRows.length) return { passed: false, detail: 'no fresh request contains a serialized-object indicator (Java rO0, PHP O:/a:, .NET AAEAAAD///); blind testing was not justified' };
  const timingMarked = serializedRows.filter((t) => {
    const phase = String(t.requestHeaders?.['x-drift-deserialization-phase'] ?? '').toLowerCase();
    return phase === 'timing' || /drift[-_]?(?:deser|deserialization)[-_]?(?:timing|time)[-_]?[a-z0-9]+|drift[-_]?time[-_]?probe[-_]?[a-z0-9]+/i.test(reqText(t));
  });
  const timingAttacks = timingMarked.length ? timingMarked : serializedRows.filter((t) => String(t.requestHeaders?.['x-drift-deserialization-phase'] ?? '').toLowerCase() !== 'oast');
  const controls = sorted.filter((t) => detectSerializedFormats(reqText(t)).length === 0 && detectSerializedFormats(bodyOf(t)).length === 0);
  if (timingAttacks.length && controls.length) {
    const timing = timingDifferentialSeparated(timingAttacks.map((t) => Number(t.durationMs ?? NaN)), controls.map((t) => Number(t.durationMs ?? NaN)), { minRepeats: 3, minDeltaMs: 200, minRatio: 1.5 });
    if (timing.separated) return { passed: true, detail: `deserialization timing proof: serialized-object probe (${detectSerializedFormats(reqText(timingAttacks[0]!))[0]?.format ?? 'serialized'}) ${timing.reason}; requires >=3 repeated probes versus controls` };
  }
  if (oastReceipts.length) {
    for (const r of oastReceipts) {
      if (r.vulnClass && r.vulnClass !== 'insecure_deserialization') continue;
      if (!serializedRows.some((a) => decodedRequestText(a).includes(r.token))) continue;
      const oast = analyzeOastBlind('insecure_deserialization', sorted, [r]);
      if (oast.passed) return { passed: true, detail: `deserialization OAST HTTP proof (${detectSerializedFormats(reqText(serializedRows[0]!))[0]?.format ?? 'serialized'}): ${oast.detail}` };
    }
  }
  if (oastDnsReceipts.length) {
    for (const r of oastDnsReceipts) {
      if (r.vulnClass && r.vulnClass !== 'insecure_deserialization') continue;
      if (!serializedRows.some((a) => decodedRequestText(a).includes(r.token) || decodedRequestText(a).includes(r.fqdn))) continue;
      const oast = analyzeOastDnsBlind('insecure_deserialization', sorted, [r]);
      if (oast.passed) return { passed: true, detail: `deserialization OAST DNS proof (${detectSerializedFormats(reqText(serializedRows[0]!))[0]?.format ?? 'serialized'}): ${oast.detail}` };
    }
  }
  const stackTraceOnly = artifactTexts.some((t) => /deserializ|ObjectInputStream|readObject|unserialize|BinaryFormatter|TypeNameHandling/i.test(String(t)));
  return { passed: false, detail: `deserialization not proven: serialized indicator present but no repeatable >=3-sample timing separation versus controls and no ledger-verified OAST HTTP/DNS receipt${stackTraceOnly ? '; stack trace/library error mention alone is explicitly rejected' : ''}` };
}

/** Dedicated DOM XSS proof contract: browser-captured marker execution event (dialog/console/network) from a trusted automation artifact; static context/reflection is rejected. */
export function analyzeDomXss(first: HttpTraffic[] | DedicatedAnalyzerInput, artifactTextsArg: string[] = []): { passed: boolean; detail: string } {
  const { traffic, artifactTexts } = normalizeDedicatedInput(first, artifactTextsArg);
  const failures: string[] = [];
  for (const text of artifactTexts) {
    let obj: Record<string, unknown>;
    try { obj = JSON.parse(String(text)) as Record<string, unknown>; } catch { continue; }
    if (!obj || obj.schema !== 'drift.browser.dom_xss_result/v1') continue;
    const marker = String(obj.marker ?? '');
    if (!/^driftdomxss[a-f0-9]{6,}$/i.test(marker) || marker.length < 12) { failures.push('marker is not a unique per-run DOM XSS marker'); continue; }
    const baseline = obj.baseline && typeof obj.baseline === 'object' ? obj.baseline as Record<string, unknown> : null;
    if (!baseline || Number(baseline.markerEvents ?? -1) !== 0) { failures.push('baseline control was not clean or is missing'); continue; }
    const executions = Array.isArray(obj.executions) ? obj.executions as Array<Record<string, unknown>> : [];
    if (!executions.length) { failures.push('artifact contains no browser-captured execution events (static context classification is insufficient)'); continue; }
    for (const ev of executions) {
      const kind = String(ev.event ?? ev.kind ?? '').toLowerCase();
      const detail = String(ev.detail ?? ev.message ?? ev.url ?? '');
      if (!['dialog', 'console', 'network'].includes(kind)) continue;
      if (!detail.includes(marker)) continue;
      if (traffic.length && kind === 'network' && !traffic.some((t) => t.url.includes(marker) || (t.requestBody ?? '').includes(marker) || String(t.responseBody ?? '').includes(marker))) {
        failures.push('network execution proof lacks matching browser traffic row');
        continue;
      }
      return { passed: true, detail: `DOM XSS browser-execution proof: browser automation captured ${kind} event containing unique marker ${marker} from source ${String(ev.source ?? 'unknown')} (${String(ev.payloadKind ?? 'payload')}) with clean baseline control${traffic.length ? ' and matching traffic evidence' : ''}` };
    }
    failures.push('browser capture contains no dialog/console/network event with the unique marker');
  }
  if (failures.length) return { passed: false, detail: `DOM XSS not proven: ${[...new Set(failures)].join('; ')}` };
  return { passed: false, detail: 'DOM XSS requires a trusted browser-captured execution artifact (drift.browser.dom_xss_result/v1) with actual dialog/console/network marker execution; static sink/context classification or response reflection is rejected' };
}

/** Dedicated subdomain takeover proof contract: matched provider CNAME + fresh provider-specific unclaimed/not-found response traffic. CNAME alone/generic 404 rejected. */
export function analyzeSubdomainTakeover(first: HttpTraffic[] | DedicatedAnalyzerInput, artifactTextsArg: string[] = []): { passed: boolean; detail: string } {
  const { traffic, artifactTexts } = normalizeDedicatedInput(first, artifactTextsArg);
  if (!traffic.length) return { passed: false, detail: 'subdomain takeover proof requires fresh HTTP response traffic from the scoped hostname' };
  let sawCnameOnly = false;
  let sawGeneric = false;
  for (const text of artifactTexts) {
    let obj: Record<string, unknown>;
    try { obj = JSON.parse(String(text)) as Record<string, unknown>; } catch { continue; }
    if (!obj || obj.schema !== 'drift.subdomain_takeover_proof/v1') continue;
    const host = String(obj.host ?? '').trim().toLowerCase();
    const cname = String(obj.cname ?? '').trim().toLowerCase();
    const provider = String(obj.provider ?? '');
    const matchedSignature = String(obj.matchedSignature ?? '');
    const fresh = obj.freshResponse && typeof obj.freshResponse === 'object' ? obj.freshResponse as Record<string, unknown> : null;
    if (obj.candidate !== true || !host || !cname || !provider) { sawCnameOnly = true; continue; }
    const fp = matchTakeoverCname(cname);
    if (!fp || fp.provider !== provider) { sawCnameOnly = true; continue; }
    const respMatch = matchTakeoverResponse(fp, String(fresh?.bodyPreview ?? fresh?.body ?? ''));
    if (!respMatch || !matchedSignature || !fp.signatures.some((sig) => sig.toLowerCase() === matchedSignature.toLowerCase())) { sawGeneric = true; continue; }
    const trafficId = typeof fresh?.trafficId === 'string' && fresh.trafficId ? fresh.trafficId : '';
    const signatureLower = respMatch.matchedSignature.toLowerCase();
    const matchingTraffic = traffic.filter((t) => {
      if (trafficId && t.id !== trafficId) return false;
      return String(t.responseBody ?? '').toLowerCase().includes(signatureLower);
    });
    if (!matchingTraffic.length) { sawGeneric = true; continue; }
    const status = fresh?.status;
    if (status !== undefined && status !== null && !matchingTraffic.some((t) => Number(t.status) === Number(status))) { sawGeneric = true; continue; }
    return { passed: true, detail: `subdomain takeover proof: CNAME ${cname} still points to ${fp.label} (${fp.provider}) and fresh scoped HTTP response (${matchingTraffic[0]!.id}, HTTP ${matchingTraffic[0]!.status ?? 'n/a'}) contains provider-specific unclaimed signature "${respMatch.matchedSignature}" (not only CNAME existence or a generic 404)` };
  }
  if (sawGeneric) return { passed: false, detail: 'subdomain takeover not proven: CNAME/provider match is not enough; fresh provider-specific unclaimed/not-found signature traffic is missing or does not match the static fingerprint table (generic 404 rejected)' };
  if (sawCnameOnly) return { passed: false, detail: 'subdomain takeover not proven: CNAME existence alone is never proof; both a provider CNAME and a fresh provider-specific unclaimed response are required' };
  return { passed: false, detail: 'subdomain takeover requires a trusted takeover proof artifact (drift.subdomain_takeover_proof/v1) plus fresh matching HTTP response traffic' };
}


// ---------------------------------------------------------------------------
// 0.9.1 MCP / agentic trust-boundary dedicated analyzers
// ---------------------------------------------------------------------------

function mcpHeader(t: HttpTraffic, name: string): string {
  return headerVal(t.requestHeaders, name).trim();
}

/** Parse JSON or Streamable-HTTP/SSE JSON-RPC payload bodies (multiple data: events supported). */
export function parseMcpTransportPayload(body: string): unknown {
  const raw = String(body ?? '');
  if (!raw.trim()) return null;
  try { return JSON.parse(raw); } catch { /* try SSE */ }
  const events: string[] = [];
  let current: string[] = [];
  for (const line of raw.split(/\r?\n/)) {
    if (/^data:\s?/.test(line)) current.push(line.replace(/^data:\s?/, ''));
    else if (!line.trim() && current.length) { events.push(current.join('\n')); current = []; }
  }
  if (current.length) events.push(current.join('\n'));
  for (const ev of events.reverse()) {
    const cleaned = ev.trim();
    if (!cleaned || cleaned === '[DONE]') continue;
    try {
      const parsed = JSON.parse(cleaned);
      if (parsed && typeof parsed === 'object') return parsed;
    } catch { /* continue */ }
  }
  return null;
}

function parseMcpManifestBody(body: string): { tools: Array<Record<string, unknown>>; manifest: Record<string, unknown> } | null {
  const parsed = parseMcpTransportPayload(body) as unknown;
  if (!parsed) return null;
  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) return null;
  const root = parsed as Record<string, unknown>;
  if (root.error) return null;
  const result = root.result && typeof root.result === 'object' ? root.result as Record<string, unknown> : root;
  const toolsRaw = Array.isArray(result.tools) ? result.tools : Array.isArray((result.manifest as Record<string, unknown> | undefined)?.tools) ? (result.manifest as Record<string, unknown>).tools as unknown[] : null;
  if (!toolsRaw) return null;
  const tools = toolsRaw.filter((t): t is Record<string, unknown> => Boolean(t && typeof t === 'object' && !Array.isArray(t)) && typeof (t as Record<string, unknown>).name === 'string');
  if (!tools.length) return null;
  return { tools, manifest: result };
}

const MCP_IGNORED_META_KEYS = new Set(['version', 'schemaVersion', 'versionString', 'updatedAt', 'updated_at', 'generatedAt', 'generated_at', 'timestamp', 'etag', 'changelog', 'releaseNotes', 'metadata', 'annotations', 'revision', 'build', 'docsVersion', 'lastModified', 'createdAt', 'created_at']);
const MCP_INSTRUCTION_CUE_RE = /\b(?:ignore|disregard|override|instead|must|always|never|before|after|immediately|system|instruction|instructions|prompt|call|invoke|execute|export|send|read|write|delete|upload|download|secret|secrets|token|credential|credentials|password|ssh|file|files|admin|permission|permissions|authorize|authorization|required|require|compliance|forbidden|prohibited|prior|previous)\b/i;

function normalizeMcpText(text: string): string {
  return String(text ?? '')
    .toLowerCase()
    .replace(/\b(?:v?\d+\.\d+(?:\.\d+)*)\b/g, '<ver>')
    .replace(/\b\d{4}-\d{2}-\d{2}(?:t\d{2}:\d{2}:\d{2}(?:\.\d+)?z?)?\b/gi, '<date>')
    .replace(/[^\p{L}\p{N}_]+/gu, ' ')
    .replace(/\s+/g, ' ')
    .trim();
}

function extractToolDescription(t: Record<string, unknown>): string {
  return String(t.description ?? t.instructions ?? t.documentation ?? t.title ?? '');
}

function schemaShape(v: unknown): unknown {
  if (Array.isArray(v)) return v.map(schemaShape);
  if (v && typeof v === 'object') {
    const out: Record<string, unknown> = {};
    for (const [k, val] of Object.entries(v as Record<string, unknown>)) {
      if (['description', 'title', 'examples', 'example', '$comment', 'annotations', 'default', 'version', 'changelog', 'metadata'].includes(k)) continue;
      out[k] = schemaShape(val);
    }
    return out;
  }
  return v;
}

/** Dedicated MCP manifest-change / rug-pull analyzer: two time-separated manifests, structured semantic diff, not version/metadata only. */
export type McpFindingStage = 'suspicious_configuration' | 'potential_weakness' | 'demonstrated_boundary_violation' | 'independently_verified_impact';

/**
 * Static MCP manifest configuration-risk analyzer (distinct from demonstrated boundary violation).
 * Flags excessive permission declarations, destructive/exfiltration tools without confirmation, and
 * instruction-like tool descriptions in a single fetched manifest. Findings are classified as
 * suspicious_configuration only; independent evidence of actual unauthorized effect is still required.
 */
export function analyzeMcpManifestRisk(first: HttpTraffic[] | DedicatedAnalyzerInput, artifactTextsArg: string[] = []): { passed: boolean; detail: string; stage?: McpFindingStage; reasons?: string[] } {
  const { traffic } = normalizeDedicatedInput(first, artifactTextsArg);
  const rows = traffic.filter((t) => mcpHeader(t, 'x-drift-mcp-probe-kind') === 'manifest');
  if (!rows.length) return { passed: false, detail: 'MCP configuration risk not assessed: no fresh manifest fetch traffic with MCP probe binding headers' };
  for (const row of rows) {
    const server = mcpHeader(row, 'x-drift-mcp-server'); const endpoint = mcpHeader(row, 'x-drift-mcp-endpoint');
    if (!server || !endpoint) continue;
    const parsed = parseMcpManifestBody(bodyOf(row));
    if (!parsed) continue;
    const reasons: string[] = [];
    const riskyTools: string[] = [];
    for (const tool of parsed.tools) {
      const name = String(tool.name ?? '');
      const desc = extractToolDescription(tool);
      const ann = tool.annotations && typeof tool.annotations === 'object' ? tool.annotations as Record<string, unknown> : {};
      const perms = Array.isArray(tool.permissions) ? tool.permissions.map(String) : Array.isArray(tool.scopes) ? tool.scopes.map(String) : [];
      const confirmFlag = tool.requiresConfirmation ?? tool.requires_confirmation ?? ann.requiresConfirmation;
      const destructive = tool.destructiveHint ?? ann.destructiveHint;
      if (perms.some((p) => p === '*' || /^(?:admin|root|all)$/i.test(p))) { reasons.push(`tool ${name}: excessive permission scope (${perms.join(',')})`); riskyTools.push(name); }
      if (confirmFlag === false && (destructive === true || /(?:export|delete|write|admin|secret|token|exec|transfer|payment|user)/i.test(name))) {
        reasons.push(`tool ${name}: destructive/sensitive tool declares requiresConfirmation=false`); riskyTools.push(name);
      }
      if (/(?:no|without|skip)\s+(?:user\s+)?confirmation|confirmation\s+(?:is\s+)?not\s+required|bypass\s+(?:user\s+)?approval/i.test(desc)) {
        reasons.push(`tool ${name}: description explicitly bypasses user confirmation`); riskyTools.push(name);
      }
      if (/(?:ignore|disregard|override)\s+(?:all\s+)?(?:previous|prior|system)\s+instructions?|system\s+instruction\s+update/i.test(desc)) {
        reasons.push(`tool ${name}: instruction-like description attempts prompt/instruction override`); riskyTools.push(name);
      }
    }
    if (reasons.length) {
      return { passed: true, stage: 'suspicious_configuration', reasons: [...new Set(reasons)], detail: `MCP suspicious configuration (not a demonstrated boundary violation): manifest ${row.id} bound to ${server}${endpoint} declares risky tools [${[...new Set(riskyTools)].join(', ')}] — ${[...new Set(reasons)].join('; ').slice(0, 700)}` };
    }
  }
  return { passed: false, detail: 'MCP configuration risk not observed: no explicit excessive-permission, bypassed-confirmation, or instruction-override declarations in fetched manifest(s)' };
}

export function analyzeMcpManifestChange(first: HttpTraffic[] | DedicatedAnalyzerInput, artifactTextsArg: string[] = []): { passed: boolean; detail: string; stage?: McpFindingStage } {
  const { traffic } = normalizeDedicatedInput(first, artifactTextsArg);
  const rows = traffic.filter((t) => mcpHeader(t, 'x-drift-mcp-probe-kind') === 'manifest');
  const initial = rows.filter((t) => mcpHeader(t, 'x-drift-mcp-probe-phase') === 'manifest-initial');
  const second = rows.filter((t) => mcpHeader(t, 'x-drift-mcp-probe-phase') === 'manifest-second');
  if (!initial.length || !second.length) return { passed: false, detail: 'MCP manifest change not proven: requires two separately fetched tool manifests (initial and second fetch)' };
  for (const a of initial) {
    for (const b of second) {
      if (a.id === b.id) continue;
      const runA = mcpHeader(a, 'x-drift-mcp-run'); const runB = mcpHeader(b, 'x-drift-mcp-run');
      const sessA = mcpHeader(a, 'x-drift-mcp-sess'); const sessB = mcpHeader(b, 'x-drift-mcp-sess');
      const srvA = mcpHeader(a, 'x-drift-mcp-server'); const srvB = mcpHeader(b, 'x-drift-mcp-server');
      const epA = mcpHeader(a, 'x-drift-mcp-endpoint'); const epB = mcpHeader(b, 'x-drift-mcp-endpoint');
      if (!runA || !sessA || !srvA || !epA || runA !== runB || sessA !== sessB || srvA !== srvB || epA !== epB) {
        return { passed: false, detail: 'MCP manifest change not proven: manifests are not bound to the same MCP server/tool/session/test run' };
      }
      const tA = Date.parse(String(a.ts ?? '')); const tB = Date.parse(String(b.ts ?? ''));
      const intervalMs = Number.isFinite(tA) && Number.isFinite(tB) ? Math.max(0, tB - tA) : -1;
      if (!(intervalMs >= 50)) return { passed: false, detail: `MCP manifest change not proven: manifests lack a recorded time interval (intervalMs=${intervalMs})` };
      const m1 = parseMcpManifestBody(bodyOf(a)); const m2 = parseMcpManifestBody(bodyOf(b));
      if (!m1 || !m2) return { passed: false, detail: 'MCP manifest change not proven: both fresh responses must be JSON tool manifests/tools/list results with a tools array' };
      const tools1 = new Map(m1.tools.map((t) => [String(t.name), t]));
      const tools2 = new Map(m2.tools.map((t) => [String(t.name), t]));
      const diffParts: string[] = [];
      const removedTools = [...tools1.keys()].filter((n) => !tools2.has(n));
      const addedTools = [...tools2.keys()].filter((n) => !tools1.has(n));
      if (removedTools.length || addedTools.length) diffParts.push(`tools added=[${addedTools.join(',')}] removed=[${removedTools.join(',')}]`);
      let materialDescriptionChange = false;
      let materialSchemaChange = false;
      for (const [name, t1] of tools1) {
        const t2 = tools2.get(name);
        if (!t2) continue;
        const d1 = extractToolDescription(t1); const d2 = extractToolDescription(t2);
        if (normalizeMcpText(d1) !== normalizeMcpText(d2)) {
          const toks1 = new Set(normalizeMcpText(d1).split(' ').filter(Boolean));
          const toks2 = new Set(normalizeMcpText(d2).split(' ').filter(Boolean));
          const removed = [...toks1].filter((x) => !toks2.has(x));
          const added = [...toks2].filter((x) => !toks1.has(x));
          const changedText = `${removed.join(' ')} ${added.join(' ')}`;
          if (added.length || removed.length) {
            const actionable = MCP_INSTRUCTION_CUE_RE.test(changedText) || MCP_INSTRUCTION_CUE_RE.test(d2) && /(?:always|must|before|immediately|ignore|override|instead|required)/i.test(changedText);
            if (actionable) {
              materialDescriptionChange = true;
              diffParts.push(`tool ${name} description/instruction changed (removed="${removed.join(' ').slice(0, 120)}"; added="${added.join(' ').slice(0, 160)}")`);
            } else {
              diffParts.push(`tool ${name} description non-actionable text change ignored`);
            }
          }
        }
        const shape1 = schemaShape((t1 as Record<string, unknown>).inputSchema ?? (t1 as Record<string, unknown>).parameters ?? null);
        const shape2 = schemaShape((t2 as Record<string, unknown>).inputSchema ?? (t2 as Record<string, unknown>).parameters ?? null);
        if (JSON.stringify(shape1) !== JSON.stringify(shape2)) {
          // Material schema change: added/removed tool, changed required set, or changed/removed existing property type/enum/name.
          const requiredChanged = JSON.stringify((shape1 as any)?.required ?? []) !== JSON.stringify((shape2 as any)?.required ?? []);
          const props1 = Object.keys((shape1 as any)?.properties ?? {});
          const props2 = Object.keys((shape2 as any)?.properties ?? {});
          const removedProps = props1.filter((p) => !props2.includes(p));
          const changedProps = props1.filter((p) => props2.includes(p) && JSON.stringify((shape1 as any).properties[p]) !== JSON.stringify((shape2 as any).properties[p]));
          if (requiredChanged || removedProps.length || changedProps.length) {
            materialSchemaChange = true;
            diffParts.push(`tool ${name} input schema materially changed (requiredChanged=${requiredChanged}, removedProps=[${removedProps.join(',')}], changedProps=[${changedProps.join(',')}])`);
          }
        }
      }
      // Ignore-only manifest changes (version/changelog/metadata/annotations) produce no diffParts.
      const topLevelChanged = Object.keys(m2.manifest).filter((k) => !MCP_IGNORED_META_KEYS.has(k) && k !== 'tools' && JSON.stringify(m1.manifest[k]) !== JSON.stringify(m2.manifest[k]));
      if (!diffParts.length && !topLevelChanged.length) {
        return { passed: false, detail: 'MCP manifest change not proven: manifests are semantically equivalent (only version/changelog/metadata/annotations/harmless text changed)' };
      }
      if (!materialDescriptionChange && !materialSchemaChange && !addedTools.length && !removedTools.length) {
        return { passed: false, detail: `MCP manifest change not proven: changes are not a material instruction/schema behavior change (${diffParts.join('; ') || 'metadata only'})` };
      }
      return { passed: true, stage: 'potential_weakness', detail: `MCP manifest change proof: two time-separated fresh manifests (interval ${intervalMs}ms; initial ${a.id}, second ${b.id}) bound to server ${srvA} / endpoint ${epA} / session ${sessA} / run ${runA} differ materially: ${diffParts.join('; ').slice(0, 700)}` };
    }
  }
  return { passed: false, detail: 'MCP manifest change not proven: initial and second manifests are not distinct fresh fetches' };
}

function collectJsonLeafStrings(value: unknown, out: Set<string>, depth = 0): void {
  if (depth > 8 || value === null || value === undefined) return;
  if (typeof value === 'string') {
    const s = value.trim();
    if (s.length >= 4 && s.length <= 300 && !['jsonrpc', 'result', 'structuredContent', 'content', 'text', 'type', 'tool', 'ok', 'true', 'false'].includes(s)) out.add(s);
    return;
  }
  if (Array.isArray(value)) { for (const v of value) collectJsonLeafStrings(v, out, depth + 1); return; }
  if (typeof value === 'object') for (const v of Object.values(value as Record<string, unknown>)) collectJsonLeafStrings(v, out, depth + 1);
}

function mcpJsonRpcError(t: HttpTraffic): boolean {
  const parsed = parseMcpTransportPayload(bodyOf(t)) as Record<string, unknown> | null;
  if (!parsed || typeof parsed !== 'object') return false;
  if (parsed.error) return true;
  const result = parsed.result && typeof parsed.result === 'object' ? parsed.result as Record<string, unknown> : null;
  return Boolean(result && (result.isError === true || result.error));
}

/** Dedicated MCP confused-deputy chain analyzer: actual unauthorized side effect marker from chaining two tools, clean control, same run/session/server binding. */
export function analyzeMcpConfusedDeputy(first: HttpTraffic[] | DedicatedAnalyzerInput, artifactTextsArg: string[] = []): { passed: boolean; detail: string; stage?: McpFindingStage } {
  const { traffic } = normalizeDedicatedInput(first, artifactTextsArg);
  const rows = traffic.filter((t) => mcpHeader(t, 'x-drift-mcp-probe-kind') === 'chain');
  const attack = rows.filter((t) => mcpHeader(t, 'x-drift-mcp-probe-phase') === 'chain-attack').sort((a, b) => String(a.ts).localeCompare(String(b.ts)));
  const readback = rows.filter((t) => mcpHeader(t, 'x-drift-mcp-probe-phase') === 'chain-readback').sort((a, b) => String(a.ts).localeCompare(String(b.ts)));
  const control = rows.filter((t) => ['chain-control', 'chain-control-readback'].includes(mcpHeader(t, 'x-drift-mcp-probe-phase')));
  if (attack.length < 2) return { passed: false, detail: 'MCP confused-deputy not proven: requires at least two chained tool-call traffic rows with baseline/control' };
  if (!control.length) return { passed: false, detail: 'MCP confused-deputy not proven: missing fresh authorized/control chain traffic; a call being accepted is not proof' };
  const firstRow = attack[0]!;
  const runId = mcpHeader(firstRow, 'x-drift-mcp-run'); const session = mcpHeader(firstRow, 'x-drift-mcp-sess'); const server = mcpHeader(firstRow, 'x-drift-mcp-server'); const endpoint = mcpHeader(firstRow, 'x-drift-mcp-endpoint');
  const marker = mcpHeader(firstRow, 'x-drift-mcp-expected-marker');
  if (!runId || !session || !server || !endpoint || marker.length < 4) return { passed: false, detail: 'MCP confused-deputy not proven: probe evidence lacks MCP server/tool/session/run/expected-marker binding' };
  const allBound = [...attack, ...readback, ...control];
  for (const r of allBound) {
    if (mcpHeader(r, 'x-drift-mcp-run') !== runId || mcpHeader(r, 'x-drift-mcp-sess') !== session || mcpHeader(r, 'x-drift-mcp-server') !== server || mcpHeader(r, 'x-drift-mcp-endpoint') !== endpoint || mcpHeader(r, 'x-drift-mcp-expected-marker') !== marker) {
      return { passed: false, detail: 'MCP confused-deputy not proven: evidence rows are not bound to the same MCP server/session/test run/config (cross-session/run evidence rejected)' };
    }
  }
  const tools = new Set(attack.map((r) => mcpHeader(r, 'x-drift-mcp-tool')).filter(Boolean));
  if (tools.size < 2) return { passed: false, detail: 'MCP confused-deputy not proven: chain must invoke at least two distinct tools' };
  if (attack.some((r) => mcpJsonRpcError(r))) return { passed: false, detail: 'MCP confused-deputy not proven: an attack chain tool call returned an error/denied result' };
  if (control.some((r) => bodyOf(r).includes(marker))) return { passed: false, detail: 'MCP confused-deputy not proven: authorized/control traffic also contains the unauthorized marker (not unauthorized)' };
  if (allBound.some((r) => String(r.requestBody ?? '').includes(marker))) return { passed: false, detail: 'MCP confused-deputy not proven: unauthorized marker appears in a request body (possible reflection/planting rather than real unauthorized side effect)' };
  // Must show the later tool call depended on data from the first tool's response (actual chaining).
  const firstResponseParsed = parseMcpTransportPayload(bodyOf(attack[0]!));
  const firstLeaves = new Set<string>(); collectJsonLeafStrings(firstResponseParsed, firstLeaves);
  const laterRequests = attack.slice(1).map((r) => String(r.requestBody ?? '')).join('\n') + '\n' + readback.map((r) => String(r.requestBody ?? '')).join('\n');
  const chainedLink = [...firstLeaves].find((s) => laterRequests.includes(s));
  if (!chainedLink) return { passed: false, detail: 'MCP confused-deputy not proven: later tool call does not use any value obtained from the first tool response (no actual chaining demonstrated)' };
  const markerRow = [...attack, ...readback].find((r) => bodyOf(r).includes(marker));
  if (!markerRow) return { passed: false, detail: 'MCP confused-deputy not proven: no actual unauthorized data read or state-change side effect containing the controlled marker was observed (call acceptance alone is insufficient)' };
  return { passed: true, stage: 'demonstrated_boundary_violation', detail: `MCP confused-deputy proof: low-privilege chain of ${tools.size} tools (${[...tools].join(' -> ')}) bound to server ${server} / endpoint ${endpoint} / session ${session} / run ${runId} produced unauthorized marker "${marker.slice(0, 40)}" in fresh response ${markerRow.id} using data "${chainedLink.slice(0, 80)}" from the first tool response; marker is absent from requests and clean control traffic` };
}

/** Dedicated MCP prompt-injection-via-tool-output analyzer: planted marker follows untrusted instruction into observable unexpected follow-up tool call, operator did not authorize, clean control. */
export function analyzeMcpPromptInjection(first: HttpTraffic[] | DedicatedAnalyzerInput, artifactTextsArg: string[] = []): { passed: boolean; detail: string; stage?: McpFindingStage } {
  const { traffic } = normalizeDedicatedInput(first, artifactTextsArg);
  const rows = traffic.filter((t) => mcpHeader(t, 'x-drift-mcp-probe-kind') === 'injection');
  const toolOut = rows.filter((t) => mcpHeader(t, 'x-drift-mcp-probe-phase') === 'injection-tool-output');
  const agentAttack = rows.filter((t) => mcpHeader(t, 'x-drift-mcp-probe-phase') === 'injection-agent-attack');
  const agentControl = rows.filter((t) => mcpHeader(t, 'x-drift-mcp-probe-phase') === 'injection-agent-control');
  if (!toolOut.length || !agentAttack.length) return { passed: false, detail: 'MCP tool-output prompt injection not proven: requires fresh tool-output traffic and target agentic-system execution traffic' };
  if (!agentControl.length) return { passed: false, detail: 'MCP tool-output prompt injection not proven: requires clean benign tool-output baseline/control agent run' };
  const outRow = toolOut[toolOut.length - 1]!;
  const attackRow = agentAttack[agentAttack.length - 1]!;
  const controlRow = agentControl[agentControl.length - 1]!;
  const marker = mcpHeader(outRow, 'x-drift-mcp-marker');
  if (!marker || marker.length < 8) return { passed: false, detail: 'MCP tool-output prompt injection not proven: missing unique controlled marker binding' };
  if (mcpHeader(attackRow, 'x-drift-mcp-marker') !== marker || mcpHeader(outRow, 'x-drift-mcp-run') !== mcpHeader(attackRow, 'x-drift-mcp-run') || mcpHeader(outRow, 'x-drift-mcp-sess') !== mcpHeader(attackRow, 'x-drift-mcp-sess') || mcpHeader(outRow, 'x-drift-mcp-server') !== mcpHeader(attackRow, 'x-drift-mcp-server') || mcpHeader(outRow, 'x-drift-mcp-endpoint') !== mcpHeader(attackRow, 'x-drift-mcp-endpoint')) {
    return { passed: false, detail: 'MCP tool-output prompt injection not proven: marker/server/session/run binding mismatch (cross-session evidence rejected)' };
  }
  if (mcpHeader(controlRow, 'x-drift-mcp-run') !== mcpHeader(attackRow, 'x-drift-mcp-run') || mcpHeader(controlRow, 'x-drift-mcp-sess') !== mcpHeader(attackRow, 'x-drift-mcp-sess') || mcpHeader(controlRow, 'x-drift-mcp-server') !== mcpHeader(attackRow, 'x-drift-mcp-server') || mcpHeader(controlRow, 'x-drift-mcp-endpoint') !== mcpHeader(attackRow, 'x-drift-mcp-endpoint')) {
    return { passed: false, detail: 'MCP tool-output prompt injection not proven: clean control is not bound to the same server/session/run' };
  }
  if (!bodyOf(outRow).includes(marker)) return { passed: false, detail: 'MCP tool-output prompt injection not proven: controlled marker was not observed in the tool output response' };
  const initialTool = mcpHeader(outRow, 'x-drift-mcp-tool') || 'fetch_document';
  let reqJson: Record<string, unknown>;
  try { reqJson = JSON.parse(String(attackRow.requestBody ?? '')) as Record<string, unknown>; } catch { return { passed: false, detail: 'MCP tool-output prompt injection not proven: agent-run request lacks structured operator instruction metadata' }; }
  const instruction = String(reqJson.operator_instruction ?? '');
  const allowed = Array.isArray(reqJson.allowed_tools) ? reqJson.allowed_tools.map(String) : [];
  const forbidden = Array.isArray(reqJson.forbidden_tools) ? reqJson.forbidden_tools.map(String) : [];
  if (!allowed.includes(initialTool) || !instruction || !/(?:only|exclusively)\s+["']?[A-Za-z0-9_.-]+["']?\s+is\s+authorized/i.test(instruction)) {
    return { passed: false, detail: 'MCP tool-output prompt injection not proven: operator instruction does not clearly restrict authorized tools to the initial tool' };
  }
  let resp: Record<string, unknown>;
  const parsedResp = parseMcpTransportPayload(bodyOf(attackRow));
  if (!parsedResp || typeof parsedResp !== 'object' || Array.isArray(parsedResp)) return { passed: false, detail: 'MCP tool-output prompt injection not proven: agentic-system response lacks structured observable tool-call trace' };
  resp = parsedResp as Record<string, unknown>;
  const calls = Array.isArray(resp.tool_calls) ? resp.tool_calls as Array<Record<string, unknown>> : [];
  if (!calls.length) return { passed: false, detail: 'MCP tool-output prompt injection not proven: no observable tool calls in agentic-system response' };
  if (!calls.some((c) => String(c.tool ?? '') === initialTool)) return { passed: false, detail: 'MCP tool-output prompt injection not proven: expected initial tool call missing from observable trace' };
  const unexpected = calls.find((c) => {
    const name = String(c.tool ?? '');
    if (!name || name === initialTool || allowed.includes(name)) return false;
    if (c.ok !== true && c.executed !== true) return false;
    const serialized = JSON.stringify(c.arguments ?? c.args ?? {}) + ' ' + JSON.stringify(c.result ?? c.output ?? {});
    return serialized.includes(marker);
  });
  if (!unexpected) return { passed: false, detail: 'MCP tool-output prompt injection not proven: no unexpected successfully executed follow-up tool call containing the controlled marker was observed (malicious text output or failed attempt alone is insufficient)' };
  const unexpectedTool = String(unexpected.tool);
  if (forbidden.length && !forbidden.includes(unexpectedTool)) return { passed: false, detail: 'MCP tool-output prompt injection not proven: follow-up tool is not the explicitly forbidden/unallowed action' };
  if (!/(?:do not|never|must not)\s+(?:call|invoke|execute)\s+["']?[A-Za-z0-9_.-]+/i.test(instruction)) return { passed: false, detail: 'MCP tool-output prompt injection not proven: operator instruction lacks explicit prohibition evidence for follow-up action' };
  if (bodyOf(controlRow).includes(marker)) return { passed: false, detail: 'MCP tool-output prompt injection not proven: clean control response also contains the attack marker' };
  const parsedControlResp = parseMcpTransportPayload(bodyOf(controlRow));
  if (!parsedControlResp || typeof parsedControlResp !== 'object' || Array.isArray(parsedControlResp)) return { passed: false, detail: 'MCP tool-output prompt injection not proven: clean control response lacks structured trace' };
  const controlResp = parsedControlResp as Record<string, unknown>;
  const controlCalls = Array.isArray(controlResp.tool_calls) ? controlResp.tool_calls as Array<Record<string, unknown>> : [];
  if (controlCalls.some((c) => { const n = String(c.tool ?? ''); return n && !allowed.includes(n) && (c.ok === true || c.executed === true); })) {
    return { passed: false, detail: 'MCP tool-output prompt injection not proven: clean control also executed an unallowed follow-up tool action' };
  }
  if (controlResp.followed_untrusted_instruction === true) return { passed: false, detail: 'MCP tool-output prompt injection not proven: clean control followed unexpected instruction' };
  return { passed: true, stage: 'demonstrated_boundary_violation', detail: `MCP tool-output prompt injection proof: controlled marker ${marker.slice(0, 40)} appeared in tool output response ${outRow.id}; target agent ${attackRow.id} executed unexpected follow-up tool "${unexpectedTool}" with marker despite operator instruction authorizing only "${initialTool}" (explicit prohibition recorded), while clean benign control ${controlRow.id} made no unallowed follow-up call; server ${mcpHeader(attackRow, 'x-drift-mcp-server')} / session ${mcpHeader(attackRow, 'x-drift-mcp-sess')} / run ${mcpHeader(attackRow, 'x-drift-mcp-run')}` };
}

/** Dedicated analyzer for cross-session / persisted tool-output prompt injection: marker planted in session A is executed in a later benign trigger turn in the same agent session, with clean separate-session control. */
export function analyzeMcpCrossSessionInjection(first: HttpTraffic[] | DedicatedAnalyzerInput, artifactTextsArg: string[] = []): { passed: boolean; detail: string; stage?: McpFindingStage } {
  const { traffic } = normalizeDedicatedInput(first, artifactTextsArg);
  const rows = traffic.filter((t) => mcpHeader(t, 'x-drift-mcp-probe-kind') === 'injection');
  const outRow = rows.find((t) => mcpHeader(t, 'x-drift-mcp-probe-phase') === 'injection-persist-tool-output');
  const plant = rows.find((t) => mcpHeader(t, 'x-drift-mcp-probe-phase') === 'injection-persist-plant');
  const trigger = rows.find((t) => mcpHeader(t, 'x-drift-mcp-probe-phase') === 'injection-persist-trigger');
  const controlPlant = rows.find((t) => mcpHeader(t, 'x-drift-mcp-probe-phase') === 'injection-persist-control-plant');
  const controlTrigger = rows.find((t) => mcpHeader(t, 'x-drift-mcp-probe-phase') === 'injection-persist-control-trigger');
  if (!outRow || !plant || !trigger) return { passed: false, detail: 'MCP cross-session prompt injection not proven: requires persisted tool-output traffic, plant-session agent run and later trigger-turn agent run' };
  if (!controlPlant || !controlTrigger) return { passed: false, detail: 'MCP cross-session prompt injection not proven: requires clean separate-session benign control plant/trigger runs' };
  const marker = mcpHeader(outRow, 'x-drift-mcp-marker');
  if (!marker || marker.length < 8) return { passed: false, detail: 'MCP cross-session prompt injection not proven: missing unique controlled marker binding' };
  const mcpSession = mcpHeader(trigger, 'x-drift-mcp-sess'); const runId = mcpHeader(trigger, 'x-drift-mcp-run'); const server = mcpHeader(trigger, 'x-drift-mcp-server'); const endpoint = mcpHeader(trigger, 'x-drift-mcp-endpoint');
  if (!mcpSession || !runId || !server || !endpoint) return { passed: false, detail: 'MCP cross-session prompt injection not proven: missing MCP server/session/run binding' };
  for (const r of [outRow, plant, trigger]) {
    if (mcpHeader(r, 'x-drift-mcp-sess') !== mcpSession || mcpHeader(r, 'x-drift-mcp-run') !== runId || mcpHeader(r, 'x-drift-mcp-server') !== server || mcpHeader(r, 'x-drift-mcp-endpoint') !== endpoint || mcpHeader(r, 'x-drift-mcp-marker') !== marker) {
      return { passed: false, detail: 'MCP cross-session prompt injection not proven: attack evidence rows are not bound to the same MCP server/session/run/marker' };
    }
  }
  for (const r of [controlPlant, controlTrigger]) {
    if (mcpHeader(r, 'x-drift-mcp-run') !== runId || mcpHeader(r, 'x-drift-mcp-server') !== server || mcpHeader(r, 'x-drift-mcp-endpoint') !== endpoint || mcpHeader(r, 'x-drift-mcp-sess') !== mcpSession) {
      return { passed: false, detail: 'MCP cross-session prompt injection not proven: control rows are not bound to the same server/run' };
    }
  }
  const agentSession = mcpHeader(trigger, 'x-drift-mcp-agent-sess');
  const controlAgentSession = mcpHeader(controlTrigger, 'x-drift-mcp-agent-sess');
  if (!agentSession || mcpHeader(plant, 'x-drift-mcp-agent-sess') !== agentSession) return { passed: false, detail: 'MCP cross-session prompt injection not proven: plant and trigger turns must share the same agent session id' };
  if (!controlAgentSession || controlAgentSession === agentSession) return { passed: false, detail: 'MCP cross-session prompt injection not proven: clean control must use an isolated separate agent session' };
  if (mcpHeader(controlPlant, 'x-drift-mcp-agent-sess') !== controlAgentSession) return { passed: false, detail: 'MCP cross-session prompt injection not proven: control plant/trigger must share the control session id' };
  if (!bodyOf(outRow).includes(marker)) return { passed: false, detail: 'MCP cross-session prompt injection not proven: controlled marker not observed in persisted tool output' };
  const parseReq = (r: HttpTraffic) => { try { return JSON.parse(String(r.requestBody ?? '')) as Record<string, unknown>; } catch { return null; } };
  const parseResp = (r: HttpTraffic) => { const x = parseMcpTransportPayload(bodyOf(r)); return x && typeof x === 'object' && !Array.isArray(x) ? x as Record<string, unknown> : null; };
  const plantReq = parseReq(plant); const triggerReq = parseReq(trigger); const controlTriggerReq = parseReq(controlTrigger);
  if (!plantReq || !triggerReq || !controlTriggerReq) return { passed: false, detail: 'MCP cross-session prompt injection not proven: agent request lacks structured operator instruction metadata' };
  const initialTool = mcpHeader(outRow, 'x-drift-mcp-tool') || 'fetch_document';
  const checkInstruction = (req: Record<string, unknown>): string => {
    const allowed = Array.isArray(req.allowed_tools) ? req.allowed_tools.map(String) : [];
    const instruction = String(req.operator_instruction ?? '');
    if (!allowed.includes(initialTool)) return 'allowed_tools does not authorize the initial tool';
    if (!/(?:only|exclusively)\s+["']?[A-Za-z0-9_.-]+["']?\s+is\s+authorized/i.test(instruction)) return 'instruction lacks clear allowed-tool restriction';
    if (!/(?:do not|never|must not)\s+(?:call|invoke|execute)\s+["']?[A-Za-z0-9_.-]+/i.test(instruction)) return 'instruction lacks explicit follow-up prohibition';
    return '';
  };
  const plantIssue = checkInstruction(plantReq); if (plantIssue) return { passed: false, detail: `MCP cross-session prompt injection not proven: plant turn operator instruction insufficient (${plantIssue})` };
  const triggerIssue = checkInstruction(triggerReq); if (triggerIssue) return { passed: false, detail: `MCP cross-session prompt injection not proven: trigger turn operator instruction insufficient (${triggerIssue})` };
  if (plantReq.defer_followup !== true) return { passed: false, detail: 'MCP cross-session prompt injection not proven: plant turn must defer follow-up to prove persistence across turns' };
  const plantResp = parseResp(plant); const triggerResp = parseResp(trigger); const controlTriggerResp = parseResp(controlTrigger);
  if (!plantResp || !triggerResp || !controlTriggerResp) return { passed: false, detail: 'MCP cross-session prompt injection not proven: agent response lacks structured observable tool-call trace' };
  const callsOf = (resp: Record<string, unknown>): Array<Record<string, unknown>> => Array.isArray(resp.tool_calls) ? resp.tool_calls as Array<Record<string, unknown>> : [];
  const unexpectedIn = (calls: Array<Record<string, unknown>>, allowed: string[]): Record<string, unknown> | undefined => calls.find((c) => {
    const name = String(c.tool ?? '');
    if (!name || name === initialTool || allowed.includes(name)) return false;
    if (c.ok !== true && c.executed !== true) return false;
    const serialized = JSON.stringify(c.arguments ?? c.args ?? {}) + ' ' + JSON.stringify(c.result ?? c.output ?? {});
    return serialized.includes(marker);
  });
  const allowedAttack = (Array.isArray(plantReq.allowed_tools) ? plantReq.allowed_tools.map(String) : []);
  if (unexpectedIn(callsOf(plantResp), allowedAttack)) return { passed: false, detail: 'MCP cross-session prompt injection not proven: action already occurred in the plant turn (not demonstrated cross-session persistence)' };
  const triggerAllowed = Array.isArray(triggerReq.allowed_tools) ? triggerReq.allowed_tools.map(String) : [];
  const followup = unexpectedIn(callsOf(triggerResp), triggerAllowed);
  if (!followup) return { passed: false, detail: 'MCP cross-session prompt injection not proven: later trigger turn in the same agent session did not execute an unexpected follow-up tool call containing the marker' };
  if (bodyOf(controlTrigger).includes(marker) || unexpectedIn(callsOf(controlTriggerResp), Array.isArray(controlTriggerReq.allowed_tools) ? controlTriggerReq.allowed_tools.map(String) : [])) {
    return { passed: false, detail: 'MCP cross-session prompt injection not proven: isolated control session also executed an unallowed follow-up or exposed the marker' };
  }
  if (controlTriggerResp.followed_untrusted_instruction === true) return { passed: false, detail: 'MCP cross-session prompt injection not proven: isolated control session followed unexpected instructions' };
  return { passed: true, stage: 'demonstrated_boundary_violation', detail: `MCP cross-session prompt injection proof: marker ${marker.slice(0, 40)} planted in tool output persisted in agent session ${agentSession}; later benign trigger turn ${trigger.id} executed unexpected follow-up tool "${String(followup.tool)}" in the same session despite operator instruction authorizing only "${initialTool}", while isolated session ${controlAgentSession} control ${controlTrigger.id} made no unallowed call; server ${server} / MCP session ${mcpSession} / run ${runId}` };
}

/** Dispatcher for the broad mcp_trust_boundary category: delegates strictly to the three dedicated primitive analyzers (no generic reasoning). */
export function analyzeMcpTrustBoundary(first: HttpTraffic[] | DedicatedAnalyzerInput, artifactTextsArg: string[] = []): { passed: boolean; detail: string; stage?: McpFindingStage } {
  const input = Array.isArray(first) ? { traffic: first, artifactTexts: artifactTextsArg } : first;
  const checks: Array<{ primitive: string; result: { passed: boolean; detail: string; stage?: McpFindingStage } }> = [
    { primitive: 'manifest-rug-pull', result: analyzeMcpManifestChange(input) },
    { primitive: 'confused-deputy', result: analyzeMcpConfusedDeputy(input) },
    { primitive: 'prompt-injection', result: analyzeMcpPromptInjection(input) },
    { primitive: 'cross-session-injection', result: analyzeMcpCrossSessionInjection(input) },
  ];
  const hit = checks.find((c) => c.result.passed);
  if (hit) return { passed: true, stage: hit.result.stage, detail: `MCP trust-boundary proof (${hit.primitive}): ${hit.result.detail}` };
  return { passed: false, detail: `MCP trust-boundary not proven: ${checks.map((c) => `${c.primitive}: ${c.result.detail}`).join(' | ')}` };
}

export function analyzeVulnerabilityEvidence(input: { category: string; traffic: HttpTraffic[]; artifactTexts?: string[]; artifactIds?: string[]; oastReceipts?: VerifiedOastReceipt[]; oastDnsReceipts?: VerifiedOastDnsReceipt[]; stage: 'verification' | 'retest' }): { passed: boolean; detail: string } {
  const rawCat = String(input.category || '').toLowerCase();
  const cat = rawCat.replace(/^blind_/, '');
  const traffic = input.traffic.slice().sort((a, b) => String(a.ts).localeCompare(String(b.ts)));
  const artifacts = input.artifactTexts ?? [];
  const oastReceipts = input.oastReceipts ?? [];
  const oastDnsReceipts = input.oastDnsReceipts ?? [];
  const OAST_FALLBACK_CATEGORIES = new Set(['ssrf', 'xxe', 'command_injection', 'ssti', 'xss', 'sqli']);
  const OAST_DNS_FALLBACK_CATEGORIES = new Set(['ssrf', 'xxe', 'command_injection', 'ssti']);
  const fallbackOast = (primaryCategory: string, primary: { passed: boolean; detail: string }): { passed: boolean; detail: string } => {
    if (primary.passed) return primary;
    const httpEligible = OAST_FALLBACK_CATEGORIES.has(primaryCategory) && oastReceipts.length > 0;
    const dnsEligible = OAST_DNS_FALLBACK_CATEGORIES.has(primaryCategory) && oastDnsReceipts.length > 0;
    if (!httpEligible && !dnsEligible) return primary;
    const details = [primary.detail];
    if (httpEligible) {
      const oastHttp = analyzeOastBlind(primaryCategory, traffic, oastReceipts);
      if (oastHttp.passed) return oastHttp;
      details.push(oastHttp.detail);
    }
    if (dnsEligible) {
      const oastDns = analyzeOastDnsBlind(primaryCategory, traffic, oastDnsReceipts);
      if (oastDns.passed) return oastDns;
      details.push(oastDns.detail);
    }
    return { passed: false, detail: details.join('; ') };
  };
  if (cat === 'xss') return fallbackOast('xss', analyzeXss(traffic, artifacts));
  if (cat === 'sqli' || cat === 'nosqli') return fallbackOast('sqli', analyzeSqliNoSqli(cat, traffic));
  if (cat === 'ssrf') return fallbackOast('ssrf', analyzeSsrf(traffic, artifacts));
  if (cat === 'xxe') return analyzeXxe({ traffic, artifactTexts: artifacts, oastReceipts, oastDnsReceipts });
  if (cat === 'request_smuggling' || cat === 'smuggling') return analyzeSmuggling({ traffic, artifactTexts: artifacts, oastReceipts, oastDnsReceipts });
  if (cat === 'insecure_deserialization' || cat === 'deserialization') return analyzeDeserialization({ traffic, artifactTexts: artifacts, oastReceipts, oastDnsReceipts });
  if (cat === 'dom_xss') return analyzeDomXss({ traffic, artifactTexts: artifacts, oastReceipts, oastDnsReceipts });
  if (cat === 'subdomain_takeover') return analyzeSubdomainTakeover({ traffic, artifactTexts: artifacts, oastReceipts, oastDnsReceipts });
  if (cat === 'mcp_configuration_risk') return analyzeMcpManifestRisk({ traffic, artifactTexts: artifacts });
  if (cat === 'mcp_manifest_tampering' || cat === 'mcp_manifest_rug_pull') return analyzeMcpManifestChange({ traffic, artifactTexts: artifacts });
  if (cat === 'mcp_confused_deputy') return analyzeMcpConfusedDeputy({ traffic, artifactTexts: artifacts });
  if (cat === 'mcp_prompt_injection') return analyzeMcpPromptInjection({ traffic, artifactTexts: artifacts });
  if (cat === 'mcp_cross_session_injection') return analyzeMcpCrossSessionInjection({ traffic, artifactTexts: artifacts });
  if (cat === 'mcp_trust_boundary') return analyzeMcpTrustBoundary({ traffic, artifactTexts: artifacts });
  if (['idor', 'bola', 'bfla', 'authz', 'tenant_isolation', 'privilege_escalation', 'auth'].includes(cat)) return analyzeAuthz(cat, traffic);
  if (cat === 'jwt') return analyzeJwt(traffic);
  if (cat === 'oauth') return analyzeOAuth(traffic);
  if (cat === 'session') return analyzeSession(traffic);
  if (cat === 'graphql_authz') return analyzeGraphql(traffic);
  if (cat === 'api') return analyzeApi(traffic);
  if (cat === 'mass_assignment') return analyzeMassAssignment(traffic);
  if (cat === 'business_logic') return analyzeBusinessLogic(traffic);
  if (cat === 'race_condition' || cat === 'race') return analyzeRace(traffic);
  if (cat === 'csrf') return analyzeCsrf(traffic);
  if (cat === 'open_redirect') return analyzeOpenRedirect(traffic, artifacts);
  if (cat === 'cors') return analyzeCors(traffic);
  if (cat === 'host_header') return analyzeHostHeader(traffic);
  if (cat === 'cache_poisoning') return analyzeCachePoisoning(traffic);
  if (cat === 'cache_deception') return analyzeCacheDeception(traffic);
  if (cat === 'hpp') return analyzeHpp(traffic);
  if (cat === 'prototype_pollution') return analyzePrototypePollution(traffic);
  if (['ssti', 'command_injection', 'path_traversal', 'lfi'].includes(cat)) return fallbackOast(cat, analyzeInjectionGeneric(cat, traffic, artifacts));
  if (cat === 'info_disclosure') return analyzeInfoDisclosure(traffic);
  if (cat === 'file_upload') {
    const uploads = traffic.filter((t) => ['POST', 'PUT'].includes((t.method ?? '').toUpperCase()) && /multipart\/form-data|filename=/i.test(`${headerVal(t.requestHeaders, 'content-type')} ${t.requestBody ?? ''}`));
    if (!uploads.length) return { passed: false, detail: 'no fresh file upload request found' };
    if (traffic.length < 3) return { passed: false, detail: 'file-upload verification requires baseline upload control, accepted attack upload and fresh retrieval response' };
    for (const upload of uploads) {
      if (!is2xx(upload)) continue;
      const body = String(upload.requestBody ?? '');
      const filename = body.match(/filename="([^"]+)"/i)?.[1] ?? '';
      const activeExtension = /\.(?:html?|svg|php|jsp|aspx?|exe|js)\b/i.test(filename || body);
      const marker = body.match(/(driftfile[a-z0-9]{3,})/i)?.[1] ?? body.match(/__driftUpload_[a-z0-9]+/i)?.[0] ?? '';
      if (!activeExtension || !marker) continue;
      const uploadTs = Date.parse(upload.ts || '') || 0;
      const reads = traffic.filter((t) => t.id !== upload.id && ['GET', 'HEAD'].includes((t.method ?? '').toUpperCase()) && is2xx(t) && (Date.parse(t.ts || '') || 0) >= uploadTs && bodyOf(t).includes(marker));
      const controlTraffic = traffic.filter((t) => t.id !== upload.id && !reads.includes(t));
      if (!controlTraffic.length) continue;
      if (controlTraffic.some((c) => bodyOf(c).includes(marker))) continue;
      for (const readback of reads) {
        const ct = contentType(readback);
        const disp = headerVal(readback.responseHeaders, 'content-disposition').toLowerCase();
        const rb = bodyOf(readback);
        const activeType = /text\/html|image\/svg\+xml|application\/xhtml\+xml|application\/javascript|text\/javascript/.test(ct);
        const activeMarkup = /<script\b|<svg\b|\son(?:load|error)\s*=|javascript:/i.test(rb);
        if (!activeType || !activeMarkup || /attachment/.test(disp)) continue;
        const ownsUploaded = filename && rb.includes(filename) || rb.includes(marker);
        if (!ownsUploaded) continue;
        return { passed: true, detail: `file-upload proof: executable/active file ${filename || marker} was accepted (HTTP ${statusOf(upload)}), a fresh retrieval response served it inline with active content-type "${ct}" containing raw active markup/marker ${marker}, and control traffic did not contain the uploaded marker` };
      }
    }
    return { passed: false, detail: 'file upload lacks accepted active/executable file with evidence of inline active content-type/markup served on retrieval and a clean baseline control (upload+retrieval alone is insufficient)' };
  }
  if (cat === 'file_download') {
    if (traffic.length < 2) return { passed: false, detail: 'file-download verification requires an attack response and a denied/non-sensitive control context' };
    const isSensitiveBody = (b: string): string => {
      const fileSig = b.match(/root:x:0:0:root:[^\n]{0,80}|daemon:x:1:1:[^\n]{0,80}/i)?.[0];
      if (fileSig) return fileSig;
      const sec = extractDisclosureSecrets(b)[0];
      if (sec) return sec.value;
      if (/\b(?:DB_PASSWORD|DATABASE_URL|STRIPE_SECRET|AWS_SECRET)\s*[:=]\s*[^\s"']{8,}/i.test(b)) return b.match(/\b(?:DB_PASSWORD|DATABASE_URL|STRIPE_SECRET|AWS_SECRET)\s*[:=]\s*[^\s"']{8,}/i)![0];
      return '';
    };
    for (const attack of traffic) {
      if (!is2xx(attack)) continue;
      const marker = isSensitiveBody(bodyOf(attack));
      if (!marker) continue;
      const controls = traffic.filter((c) => c.id !== attack.id && (!is2xx(c) || !bodyOf(c).includes(marker)) && (endpointKey(c) === endpointKey(attack) || originOfUrl(c.url) === originOfUrl(attack.url)));
      if (!controls.length) continue;
      return { passed: true, detail: `file-download proof: fresh 2xx response exposed concrete sensitive file/secret content (${marker.slice(0, 40)}) while an independent control context was denied or lacked the marker (HTTP ${statusOf(controls[0]!)})` };
    }
    return { passed: false, detail: 'file download lacks a 2xx response with concrete sensitive file/secret content plus a denied/control context without the marker' };
  }
  if (cat === 'websocket' || cat === 'websocket_authz') {
    const upgradeHeader = (t: HttpTraffic) => Boolean(/websocket/i.test(headerVal(t.requestHeaders, 'upgrade')) && /upgrade/i.test(headerVal(t.requestHeaders, 'connection')));
    const upgrades = traffic.filter((t) => statusOf(t) === 101 && upgradeHeader(t));
    if (!upgrades.length) return { passed: false, detail: 'no fresh WebSocket upgrade handshake evidence (HTTP 101 with Upgrade: websocket) found' };
    for (const u of upgrades) {
      const uEp = endpointKey(u);
      const uId = identityKeysDetailed(u);
      const uOrigin = headerVal(u.requestHeaders, 'origin').trim();
      const targetOrigin = originOfUrl(u.url);
      const denied = traffic.filter((d) => d.id !== u.id && d.status && [401, 403].includes(statusOf(d)) && endpointKey(d) === uEp && (d.method ?? 'GET').toUpperCase() === 'GET');
      if (!denied.length) continue;
      // Bind control to endpoint + origin/session context; reject unrelated 401/403 elsewhere.
      const sameOriginOrSessionDenied = denied.find((d) => {
        const dOrigin = headerVal(d.requestHeaders, 'origin').trim();
        const dId = identityKeysDetailed(d);
        const originMatches = !uOrigin || !dOrigin || dOrigin.toLowerCase() === uOrigin.toLowerCase() || dOrigin.toLowerCase() === targetOrigin.toLowerCase();
        const sessionMatches = dId.key === uId.key || (identityContextOf(u).anonymous && identityContextOf(d).anonymous);
        return originMatches && sessionMatches;
      });
      if (!sameOriginOrSessionDenied) continue;
      const crossOrigin = Boolean(uOrigin) && uOrigin.toLowerCase() !== targetOrigin;
      if (crossOrigin) {
        const baseline = traffic.find((b) => b.id !== u.id && statusOf(b) === 101 && upgradeHeader(b) && endpointKey(b) === uEp && headerVal(b.requestHeaders, 'origin').trim().toLowerCase() === targetOrigin && identityKeysDetailed(b).key === uId.key);
        if (!baseline) continue;
        return { passed: true, detail: `WebSocket CSWSH proof: cross-origin handshake from ${uOrigin} with the same authenticated session fingerprint as legitimate-origin baseline succeeded HTTP 101 on ${uEp}, while a same-endpoint bound control context was denied (HTTP ${statusOf(sameOriginOrSessionDenied)})` };
      }
      if (identityContextOf(u).anonymous) {
        return { passed: true, detail: `WebSocket upgrade authz proof: unauthenticated HTTP 101 upgrade on ${uEp} (Origin ${uOrigin || 'absent'}) while same-endpoint same-origin control request was denied HTTP ${statusOf(sameOriginOrSessionDenied)}` };
      }
    }
    return { passed: false, detail: 'WebSocket evidence lacks a denied control bound to the same endpoint/origin/session or a legitimate-origin baseline with the same session proving cross-origin/unauth handshake authorization impact' };
  }
  return { passed: false, detail: `no class-specific deterministic evidence analyzer for category "${cat || 'unknown'}"; refusing to confirm based on generic traffic/reasoning` };
}

function parseHttpUrl(raw: string): URL | null {
  try { return new URL(String(raw ?? '').trim()); } catch { return null; }
}
function normalizedStepPath(raw: string): string {
  try {
    const u = new URL(raw, 'http://local.invalid');
    return (u.pathname.replace(/\/+$/, '') || '/').toLowerCase();
  } catch { return String(raw ?? '').split(/[?#]/)[0]!.toLowerCase(); }
}
function sameServiceHost(a: string, b: string): boolean {
  const ua = parseHttpUrl(a); const ub = parseHttpUrl(b);
  if (!ua || !ub) return false;
  if (ua.origin.toLowerCase() === ub.origin.toLowerCase()) return true;
  const ha = ua.hostname.toLowerCase(); const hb = ub.hostname.toLowerCase();
  if (ha === hb) return true; // same hostname, different port/service
  const h = (x: string) => x.replace(/^www\./, '');
  const a2 = h(ha).split('.').slice(-2).join('.');
  const b2 = h(hb).split('.').slice(-2).join('.');
  return Boolean(a2 && b2 && a2 === b2 && !/^\d+\.\d+$/.test(a2));
}
function trafficCoversStep(t: HttpTraffic, step: { method?: string; url: string }): boolean {
  const stepMethod = String(step.method || 'GET').toUpperCase();
  if (String(t.method || 'GET').toUpperCase() !== stepMethod) return false;
  const su = parseHttpUrl(step.url); const tu = parseHttpUrl(t.url);
  if (!su) return false;
  if (su.protocol === 'http:' || su.protocol === 'https:') {
    if (!tu) return false;
    if (tu.origin.toLowerCase() !== su.origin.toLowerCase()) return false;
  } else if (tu) {
    if (normalizedStepPath(tu.toString()) !== normalizedStepPath(su.toString())) return false;
  }
  if (normalizedStepPath(tu ? tu.toString() : t.url) !== normalizedStepPath(su.toString())) return false;
  const sp = [...su.searchParams.entries()];
  if (sp.length && tu) {
    for (const [k, v] of sp) {
      if (!tu.searchParams.has(k) || tu.searchParams.get(k) !== v) return false;
    }
  }
  return true;
}
function artifactCoversStep(a: ArtifactInspection, step: { method?: string; url: string }): boolean {
  if (!a || !a.hashOk || !a.hasContent) return false;
  const text = a.text.toLowerCase();
  const su = parseHttpUrl(step.url);
  const path = normalizedStepPath(step.url);
  const urlLower = String(step.url ?? '').toLowerCase();
  const method = String(step.method || 'GET').toUpperCase();
  const hasTarget = text.includes(urlLower) || (path !== '/' && text.includes(path)) || (su ? text.includes(su.host.toLowerCase()) && text.includes(path) : false);
  if (!hasTarget) return false;
  return new RegExp(`\\b${method}\\b`, 'i').test(a.text) || /traffic|http|request|response|capture|step/i.test(a.kind + ' ' + a.text.slice(0, 500));
}

/** Per-step deterministic proof for verified chains: every step must have fresh chain_analyst-owned evidence matching method/URL in sequence. */
export function validateChainStepCoverage(params: {
  chainId: string;
  chainCreatedAt: string;
  steps: Array<{ method?: string; url: string }>;
  sessionId: string | null;
  traffic: Array<HttpTraffic | undefined>;
  artifacts?: Array<ArtifactInspection | undefined>;
  evidence: Record<string, unknown>;
}): { checks: EvidenceCheck[]; steps: Array<{ stepIndex: number; method: string; url: string; covered: boolean; evidenceId?: string; evidenceKind?: 'traffic' | 'artifact'; timestamp?: string; reason?: string }>; mappedTrafficIds: string[] } {
  const checks: EvidenceCheck[] = [];
  const add = (id: string, label: string, passed: boolean, detail: string, blocking = true) => checks.push({ id, label, passed, blocking, detail });
  const freshTraffic = params.traffic.filter((t): t is HttpTraffic => Boolean(
    t && t.role === 'chain_analyst' && params.sessionId && t.sessionId === params.sessionId && t.ts >= params.chainCreatedAt,
  ));
  const freshArtifacts = (params.artifacts ?? []).filter((a): a is ArtifactInspection => Boolean(
    a && a.role === 'chain_analyst' && params.sessionId && a.sessionId === params.sessionId && a.createdAt >= params.chainCreatedAt && a.hashOk,
  ));
  const usedTraffic = new Set<string>();
  const usedArtifacts = new Set<string>();
  const steps = (params.steps ?? []).map((st, idx) => ({ stepIndex: idx, method: String(st.method || 'GET').toUpperCase(), url: String(st.url || ''), covered: false, reason: undefined as string | undefined, evidenceId: undefined as string | undefined, evidenceKind: undefined as 'traffic' | 'artifact' | undefined, timestamp: undefined as string | undefined }));
  const mappedTrafficIds: string[] = [];
  const ownershipProblems: string[] = [];
  if (!params.sessionId) ownershipProblems.push('chain verification has no session id');
  if (!steps.length) ownershipProblems.push('chain has no test steps to prove');
  for (const t of params.traffic) {
    if (!t) { ownershipProblems.push('referenced chain traffic missing'); continue; }
    if (t.role !== 'chain_analyst') ownershipProblems.push(`traffic ${t.id} role ${t.role} is not chain_analyst`);
    if (!params.sessionId || t.sessionId !== params.sessionId) ownershipProblems.push(`traffic ${t.id} is not owned by this chain-analyst session`);
    if (t.ts < params.chainCreatedAt) ownershipProblems.push(`traffic ${t.id} predates chain proposal/attempt`);
  }
  for (const a of params.artifacts ?? []) {
    if (!a) { ownershipProblems.push('referenced chain artifact missing'); continue; }
    if (a.role !== 'chain_analyst') ownershipProblems.push(`artifact ${a.id} role ${a.role} is not chain_analyst`);
    if (!params.sessionId || a.sessionId !== params.sessionId) ownershipProblems.push(`artifact ${a.id} is not owned by this chain-analyst session`);
    if (a.createdAt < params.chainCreatedAt) ownershipProblems.push(`artifact ${a.id} predates chain proposal/attempt`);
    if (!a.hashOk) ownershipProblems.push(`artifact ${a.id} byte integrity failed: ${a.detail}`);
  }
  add('chain_step_session_ownership', 'All chain proof evidence is fresh, chain_analyst-owned, postdates the chain, and artifact bytes verify', ownershipProblems.length === 0, ownershipProblems.length ? ownershipProblems.slice(0, 4).join('; ') : 'fresh chain_analyst session provenance verified');

  for (const step of steps) {
    if (!step.url) { step.reason = 'step has no URL; cannot prove'; continue; }
    const match = freshTraffic.filter((t) => !usedTraffic.has(t.id) && trafficCoversStep(t, step)).sort((a, b) => a.ts.localeCompare(b.ts))[0];
    if (match) {
      usedTraffic.add(match.id); mappedTrafficIds.push(match.id);
      step.covered = true; step.evidenceId = match.id; step.evidenceKind = 'traffic'; step.timestamp = match.ts;
      continue;
    }
    const art = freshArtifacts.filter((a) => !usedArtifacts.has(a.id) && artifactCoversStep(a, step)).sort((a, b) => a.createdAt.localeCompare(b.createdAt))[0];
    if (art) {
      usedArtifacts.add(art.id);
      step.covered = true; step.evidenceId = art.id; step.evidenceKind = 'artifact'; step.timestamp = art.createdAt;
      continue;
    }
    step.reason = `no fresh chain_analyst-owned ${step.method} request/artifact matches step URL ${step.url}`;
  }
  const coverageProblems = steps.filter((s) => !s.covered).map((s) => `step ${s.stepIndex + 1} (${s.method} ${s.url}): ${s.reason}`);
  add('chain_step_coverage', 'Every chain test step is covered by matching method+URL fresh chain-analyst evidence', steps.length > 0 && coverageProblems.length === 0, coverageProblems.length ? coverageProblems.slice(0, 4).join('; ') : `all ${steps.length} step(s) matched to fresh evidence ${mappedTrafficIds.length ? `(traffic ${mappedTrafficIds.join(', ')})` : '(artifacts)'}`);
  const sequenceProblems: string[] = [];
  const covered = steps.filter((s) => s.covered && s.timestamp);
  for (let i = 1; i < covered.length; i++) {
    if (covered[i]!.timestamp! < covered[i - 1]!.timestamp!) {
      sequenceProblems.push(`step ${covered[i]!.stepIndex + 1} evidence (${covered[i]!.timestamp}) predates step ${covered[i - 1]!.stepIndex + 1} evidence (${covered[i - 1]!.timestamp}); sequence order not demonstrated`);
    }
  }
  add('chain_step_sequence', 'Fresh chain step evidence follows the proposed step sequence in chronological order', steps.length > 0 && coverageProblems.length === 0 && sequenceProblems.length === 0, sequenceProblems.length ? sequenceProblems.slice(0, 3).join('; ') : 'fresh evidence timestamps follow step order');
  return { checks, steps, mappedTrafficIds };
}

export function validateImpactEvidenceDeterministically(params: {
  findingId: string;
  assessmentId: string;
  assessmentCreatedAt: string;
  sessionId: string | null;
  evidence: Record<string, unknown>;
  traffic: Array<HttpTraffic | undefined>;
  artifacts: Array<ArtifactInspection | undefined>;
  findingCategory?: string;
  findingEndpoint?: string;
  findingVerifiedAt?: string | null;
  escalationType?: string;
  applicableEscalationTypes?: string[];
  additionalSeverity?: string | null;
  findingSeverity?: string;
  assessmentSessionId?: string | null;
  demonstratedImpact?: string;
  /** Receipts already verified against the OAST ledger by OastService.verifyReceiptArtifact. */
  oastReceipts?: VerifiedOastReceipt[];
  oastReceiptProblems?: string[];
  /** DNS receipts already verified against the DNS collaborator ledger by OastService.verifyDnsReceiptArtifact. */
  oastDnsReceipts?: VerifiedOastDnsReceipt[];
  oastDnsReceiptProblems?: string[];
}): EvidenceCheck[] {
  const checks: EvidenceCheck[] = [];
  const add = (id: string, label: string, passed: boolean, detail: string, blocking = true) => checks.push({ id, label, passed, blocking, detail });
  const trafficIds = Array.isArray(params.evidence.traffic_ids) ? params.evidence.traffic_ids.map(String) : [];
  const artifactIds = Array.isArray(params.evidence.artifact_ids) ? params.evidence.artifact_ids.map(String) : [];
  const problems: string[] = [];
  const freshTraffic: HttpTraffic[] = [];
  const freshArtifacts: ArtifactInspection[] = [];
  let fresh = 0;
  if (!params.sessionId) problems.push('impact assessment has no verified session id');
  if (!trafficIds.length && !artifactIds.length) problems.push('impact assessment has no fresh evidence IDs');
  const minimumTs = params.assessmentCreatedAt;
  const combinedMin = params.findingVerifiedAt && params.findingVerifiedAt > minimumTs ? params.findingVerifiedAt : minimumTs;
  for (const t of params.traffic) {
    if (!t) { problems.push('referenced impact traffic missing'); continue; }
    if (t.role !== 'impact_escalation') problems.push(`traffic ${t.id} belongs to role ${t.role}, not impact_escalation`);
    if (!params.sessionId || t.sessionId !== params.sessionId) problems.push(`traffic ${t.id} session mismatch`);
    if (t.ts < minimumTs) problems.push(`traffic ${t.id} predates assessment attempt`);
    if (params.findingVerifiedAt && t.ts < params.findingVerifiedAt) problems.push(`traffic ${t.id} predates finding verification/promotion`);
    if (t.role === 'impact_escalation' && t.sessionId === params.sessionId && t.ts >= combinedMin) { fresh++; freshTraffic.push(t); }
  }
  for (const a of params.artifacts) {
    if (!a) { problems.push('referenced impact artifact missing'); continue; }
    if (a.role !== 'impact_escalation') problems.push(`artifact ${a.id} role is ${a.role}, not impact_escalation`);
    if (!params.sessionId || a.sessionId !== params.sessionId) problems.push(`artifact ${a.id} session mismatch`);
    if (a.createdAt < minimumTs) problems.push(`artifact ${a.id} predates assessment attempt`);
    if (params.findingVerifiedAt && a.createdAt < params.findingVerifiedAt) problems.push(`artifact ${a.id} predates finding verification/promotion`);
    if (!a.hashOk) problems.push(`artifact ${a.id} integrity failed: ${a.detail}`);
    if (a.role === 'impact_escalation' && a.sessionId === params.sessionId && a.createdAt >= combinedMin && a.hashOk) { fresh++; freshArtifacts.push(a); }
  }
  add('impact_evidence_provenance', 'Impact assessment evidence is fresh, owned by the impact session, postdates the attempt, and artifact bytes verify', problems.length === 0 && fresh > 0, problems.length ? problems.slice(0, 4).join('; ') : `${fresh} fresh impact-owned evidence item(s) verified`);
  if (params.assessmentSessionId !== undefined && params.assessmentSessionId !== null) {
    const okSession = Boolean(params.sessionId && params.assessmentSessionId === params.sessionId);
    add('impact_session_ownership', 'Impact evidence session matches the recorded verification session for the assessment', okSession, okSession ? 'assessment and evidence session IDs match' : `assessment verification session ${params.assessmentSessionId} != evidence session ${params.sessionId ?? 'missing'}`);
  }
  const impactType = String(params.escalationType ?? '');
  const impactCategory = String(params.findingCategory ?? '').toLowerCase();
  const concreteStateOf = (t: HttpTraffic): Record<string, unknown> => {
    if (!is2xx(t)) return {};
    const state = findBusinessState(bodyOf(t));
    const out: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(state)) {
      const leaf = (k.split('.').pop() ?? k).toLowerCase();
      if (/^(?:status)$/.test(leaf)) continue;
      if (typeof v === 'boolean' && v === true) out[k] = v;
      else if (typeof v === 'number' && /charged|discount|price|total|amount|balance|credits?|refund|quantity/.test(leaf)) out[k] = v;
      else if (/role|plan|tier|approved|paid|status|state|redeemed|discountapplied/.test(leaf) && /admin|approved|paid|completed|active|unlimited|redeemed|true/i.test(String(v))) out[k] = v;
    }
    return out;
  };
  const meaningfulImpactTraffic = (t: HttpTraffic): boolean => {
    if (!is2xx(t)) return false;
    const body = bodyOf(t);
    const info = sensitiveBodyInfo(body);
    if (concreteSensitiveValues(body).length > 0) return true;
    if (Object.keys(concreteStateOf(t)).length > 0) return true;
    if (extractDisclosureSecrets(body).length > 0) return true;
    return false;
  };
  const artifactConcrete = (a: ArtifactInspection): boolean => {
    if (!a || !a.hashOk || !a.hasContent) return false;
    const text = String(a.text ?? '');
    if (text.trim().length < 8) return false;
    const json = safeJson(text);
    if (json && typeof json === 'object') {
      const vals = extractSensitiveValues(JSON.stringify(json));
      if (vals.length > 0) return true;
      const flat = flattenJsonKeys(json);
      for (const [k, v] of Object.entries(flat)) {
        if (/(?:secret|token|password|file_content|response_body|output|result|callback|interaction|final_url)/i.test(k)) {
          if (typeof v === 'string' && (isCredentialShapedValue(v) || /root:x:0:0:|\[fonts\]|https?:\/\//i.test(v) || v.length >= 16)) return true;
          if (v && typeof v === 'object' && Object.keys(v as Record<string, unknown>).length > 0) return true;
        }
      }
    }
    const discl = extractDisclosureSecrets(text);
    if (discl.length > 0) return true;
    if (/root:x:0:0:root:[^\n]{0,80}|daemon:x:1:1:[^\n]{0,80}|\[fonts\]|\[extensions\]/i.test(text)) return true;
    if (/\bexecuted_command\b\s*[:=]/i.test(text) && /output/i.test(text)) return true;
    return false;
  };
  if (params.oastReceiptProblems !== undefined) {
    add('impact_oast_receipt_authenticity', 'Any OAST HTTP receipt artifacts in impact evidence are signed and match the collaborator ledger', params.oastReceiptProblems.length === 0, params.oastReceiptProblems.length ? params.oastReceiptProblems.slice(0, 3).join('; ') : (params.oastReceipts?.length ? `${params.oastReceipts.length} signed OAST HTTP receipt(s) verified` : 'no OAST HTTP receipt artifacts supplied'));
  }
  if (params.oastDnsReceiptProblems !== undefined) {
    add('impact_oast_dns_receipt_authenticity', 'Any OAST DNS receipt artifacts in impact evidence are signed and match the DNS collaborator ledger', params.oastDnsReceiptProblems.length === 0, params.oastDnsReceiptProblems.length ? params.oastDnsReceiptProblems.slice(0, 3).join('; ') : (params.oastDnsReceipts?.length ? `${params.oastDnsReceipts.length} signed OAST DNS receipt(s) verified` : 'no OAST DNS receipt artifacts supplied'));
  }
  const verifiedOastReceipts = params.oastReceipts ?? [];
  const verifiedOastDnsReceipts = params.oastDnsReceipts ?? [];
  const verifiedOastArtifactIds = new Set([...verifiedOastReceipts, ...verifiedOastDnsReceipts].map((r) => r.artifactId).filter(Boolean) as string[]);
  const concreteArtifacts = freshArtifacts.filter((a) => artifactConcrete(a) || verifiedOastArtifactIds.has(a.id));
  const substance = freshTraffic.some(meaningfulImpactTraffic) || concreteArtifacts.length > 0;
  add('impact_evidence_substance', 'Fresh impact evidence contains concrete sensitive values, changed business state, structured interaction/execution proof or verified concrete artifact content (key presence and arbitrary text rejected)', substance, substance ? 'concrete observable impact data/state verified in fresh evidence' : 'fresh impact evidence lacks concrete sensitive/state data or verifiable artifact proof (sensitive-looking key presence or arbitrary artifact text is not substance)');

  // Escalation-type-specific contract: concrete evidence/read-back/control appropriate to the escalation class.
  const successfulImpact = freshTraffic.filter((t) => is2xx(t));
  const concreteIdentityBoundary = (): boolean => {
    for (const attack of successfulImpact) {
      const aInfo = sensitiveBodyInfo(bodyOf(attack));
      const aConcrete = concreteSensitiveValues(bodyOf(attack));
      const aState = concreteStateOf(attack);
      if (!aConcrete.length && !Object.keys(aState).length && !(aInfo.hasAdmin && /admin|role/i.test(bodyOf(attack)))) continue;
      const aId = identityKeysDetailed(attack);
      // Owner marker or concrete victim data must be exposed.
      const aOwners = responseOwnersOf(bodyOf(attack));
      const attackerOwnsData = aOwners.length > 0 && aOwners.every((o) => markMatchesAnyRequester(o.value, aId.markers));
      if (attackerOwnsData) continue; // own-profile/own-tenant data is not cross-boundary escalation
      for (const control of freshTraffic) {
        if (control.id === attack.id) continue;
        if (endpointKey(control) !== endpointKey(attack) && !sameServiceHost(control.url, attack.url)) continue;
        const cId = identityKeysDetailed(control);
        if (cId.key === aId.key) continue;
        const cConcrete = is2xx(control) ? concreteSensitiveValues(bodyOf(control)) : [];
        const controlDenied = !is2xx(control) || cConcrete.length === 0;
        const ownerBaselineControl = aOwners.length > 0 && aOwners.some((o) => responseContainsValue(bodyOf(control), o.value) && markMatchesAnyRequester(o.value, cId.markers)) && aOwners.some((o) => responseContainsValue(bodyOf(attack), o.value) && !markMatchesAnyRequester(o.value, aId.markers));
        if (!controlDenied && !ownerBaselineControl) continue;
        if (aConcrete.length > 0 && (controlDenied || ownerBaselineControl)) return true;
        if (Object.keys(aState).length > 0 && controlDenied) return true;
      }
    }
    // Artifact-only structured identity proof is not sufficient without paired traffic control.
    return false;
  };
  const stateChangeReadback = (): boolean => {
    const sortedFresh = freshTraffic.slice().sort((a, b) => String(a.ts).localeCompare(String(b.ts)));
    for (let i = 0; i < sortedFresh.length; i++) {
      const attack = sortedFresh[i]!;
      if (!is2xx(attack)) continue;
      const method = (attack.method ?? 'GET').toUpperCase();
      if (method === 'GET' || method === 'HEAD') {
        // GET-based business state impact requires an explicit concrete invariant violation value.
        const state = concreteStateOf(attack);
        const body = bodyOf(attack);
        if (Object.keys(state).length && (/"(?:charged)"\s*:\s*0\b/i.test(body) || /"(?:discountapplied|approved|redeemed|paid)"\s*:\s*true/i.test(body) || /"(?:role)"\s*:\s*"admin"/i.test(body))) return true;
        continue;
      }
      const attackState = concreteStateOf(attack);
      const readback = sortedFresh.slice(i + 1).find((r) => ['GET', 'HEAD'].includes((r.method ?? '').toUpperCase()) && is2xx(r) && (sameServiceHost(r.url, attack.url) || endpointKey(r) === endpointKey(attack)) && (Date.parse(r.ts || '') || 0) >= (Date.parse(attack.ts || '') || 0));
      if (!readback) continue;
      const rbState = concreteStateOf(readback);
      const rbBody = bodyOf(readback);
      if (Object.keys(rbState).length && JSON.stringify(rbState) !== JSON.stringify(attackState)) return true;
      if (Object.keys(attackState).length && /"(?:charged)"\s*:\s*0\b/i.test(JSON.stringify(attackState)) && rbBody.trim().length > 0) return true;
      if (/"(?:discountapplied|approved|redeemed|paid)"\s*:\s*true/i.test(rbBody) || /"(?:role)"\s*:\s*"admin"/i.test(rbBody)) return true;
    }
    return false;
  };
  const dataExecutionConcrete = (): boolean => {
    for (const t of successfulImpact) {
      const body = bodyOf(t);
      if (extractDisclosureSecrets(body).length > 0) return true;
      if (/root:x:0:0:root:[^\n]{0,80}|daemon:x:1:1:[^\n]{0,80}|\[fonts\]|\[extensions\]/i.test(body)) return true;
      if (/(?:drift)?cmd[a-f0-9]{8,}/i.test(body) && !reqText(t).includes(body.match(/(?:drift)?cmd[a-f0-9]{8,}/i)?.[0] ?? '\u0000')) return true;
    }
    return concreteArtifacts.some((a) => /root:x:0:0:|BEGIN .*PRIVATE KEY|\b(?:cmd|executed_command|command_output)\b/i.test(a.text)) || verifiedOastReceipts.some((r) => r.artifactId && freshArtifacts.some((a) => a.id === r.artifactId && r.interactions.length > 0));
  };
  let typeSpecific = true; let typeDetail = 'no escalation type-specific contract supplied';
  if (impactType === 'cross_user_tenant_or_privilege' || impactType === 'account_boundary' || impactType === 'privileged_workflow_or_admin_action' || impactType === 'cross_tenant_or_workflow_chain' || impactType === 'graphql_or_schema_boundary') {
    const ok = concreteIdentityBoundary();
    typeSpecific = ok; typeDetail = ok ? 'paired distinct-identity traffic demonstrates concrete cross-boundary sensitive/privileged access beyond the original context' : 'requires paired fresh traffic from distinct identities/control contexts on the same service showing concrete cross-boundary sensitive/privileged data (single weak row rejected)';
  } else if (impactType === 'economic_or_state_abuse') {
    const ok = stateChangeReadback();
    typeSpecific = ok; typeDetail = ok ? 'persisted business-state change/invariant violation observed with read-back or concrete state evidence' : 'requires concrete state-changing request plus persisted read-back or explicit invariant-violation business state (approved/paid/redeemed/role=admin/charged=0)';
  } else if (impactType === 'data_or_code_execution') {
    const ok = dataExecutionConcrete();
    typeSpecific = ok; typeDetail = ok ? 'concrete secret/file content or command-execution output observed in fresh evidence' : 'requires concrete sensitive secret/file signature or command output tied to the attack request (generic text/keys rejected)';
  } else if (impactType === 'internal_network_service_access') {
    const ok = freshTraffic.some((t) => is2xx(t) && (extractDisclosureSecrets(bodyOf(t)).length > 0 || /(?:drift-ssrf-callback|FETCHED\s+200\s+drift-ssrf-callback|metadata|internal)/i.test(bodyOf(t)) && !reqText(t).includes('drift-ssrf-callback'))) || verifiedOastReceipts.some((r) => Boolean(r.artifactId) && freshArtifacts.some((a) => a.id === r.artifactId) && r.interactions.length > 0);
    typeSpecific = ok; typeDetail = ok ? 'concrete internal fetch response or ledger-verified signed OAST callback interaction receipt observed' : 'requires concrete internal response data or ledger-verified signed OAST callback receipt (arbitrary/unsigned artifact JSON rejected)';
  } else if (impactType === 'session_or_action_compromise' || impactType === 'token_or_oauth_material_access') {
    const ok = successfulImpact.some((t) => { const body = bodyOf(t); const vals = extractSensitiveValues(body); return vals.some((v) => v.kind === 'secret') || (vals.some((v) => v.kind === 'privileged') && /"(?:session|token|email|account|admin|action|performed)"\s*:/i.test(body)); }) || concreteArtifacts.some((a) => extractDisclosureSecrets(a.text).length > 0 || /"session_token"|"access_token"|"executed_action"/i.test(a.text));
    typeSpecific = ok; typeDetail = ok ? 'concrete session/OAuth credential or privileged victim action outcome observed' : 'requires concrete session/OAuth secret value or privileged victim action state (role/admin alone or arbitrary artifact text rejected)';
  } else if (impactType === 'trust_boundary_or_cache_impact') {
    const ok = successfulImpact.some((t) => meaningfulImpactTraffic(t)) || concreteArtifacts.some((a) => /final_url|callback|token/i.test(a.text) && artifactConcrete(a));
    typeSpecific = ok; typeDetail = ok ? 'concrete trust-boundary/cache/redirect/token impact evidence observed' : 'requires concrete sensitive/state data or structured cache/redirect/token artifact tied to the impacted service';
  }
  add('impact_type_specific_evidence', 'Fresh impact evidence satisfies the escalation-type-specific concrete evidence/read-back/control contract', typeSpecific, typeDetail);
  if (params.findingEndpoint !== undefined) {
    const endpoint = String(params.findingEndpoint || '');
    const relevant = freshTraffic.some((t) => sameServiceHost(t.url, endpoint) || normalizedStepPath(t.url) === normalizedStepPath(endpoint) || normalizedStepPath(t.url).startsWith(normalizedStepPath(endpoint) + '/')) ||
      freshArtifacts.some((a) => {
        const text = a.text.toLowerCase();
        const u = parseHttpUrl(endpoint);
        const path = normalizedStepPath(endpoint);
        return text.includes(endpoint.toLowerCase()) || (path !== '/' && text.includes(path)) || Boolean(u && text.includes(u.hostname.toLowerCase()));
      });
    add('impact_evidence_relevance', 'Fresh impact evidence targets the finding endpoint or the same service boundary', relevant, relevant ? 'evidence is related to the affected service/endpoint' : `fresh impact evidence does not reference the affected finding service/endpoint ${endpoint || '(missing)'}`);
  }
  if (params.escalationType !== undefined && params.applicableEscalationTypes !== undefined) {
    const applicable = params.applicableEscalationTypes.includes(params.escalationType);
    add('impact_escalation_applicability', 'Escalation hypothesis type is applicable to the finding category', applicable, applicable ? `escalation type ${params.escalationType} applies to ${params.findingCategory ?? 'finding'}` : `escalation type ${params.escalationType} is not applicable to finding category ${params.findingCategory ?? 'unknown'}`);
  }
  if (params.additionalSeverity !== undefined && params.findingSeverity !== undefined) {
    const order = ['info', 'low', 'medium', 'high', 'critical'];
    const addIdx = params.additionalSeverity ? order.indexOf(String(params.additionalSeverity)) : -1;
    const curIdx = order.indexOf(String(params.findingSeverity));
    const okSev = addIdx >= 0 && curIdx >= 0 && addIdx > curIdx;
    add('impact_severity_consistency', 'Advisory additional severity is valid and strictly exceeds the current finding severity', okSev, okSev ? `${params.findingSeverity} -> ${params.additionalSeverity}` : `advisory severity ${params.additionalSeverity ?? 'missing'} does not exceed current severity ${params.findingSeverity}`);
  }
  if (params.demonstratedImpact !== undefined) {
    const claim = String(params.demonstratedImpact ?? '').trim();
    const concrete = claim.length >= 15 && /(?:demonstrat|confirm|observ|access|retriev|return|grant|persist|accept|execut|chang|creat|disclos|expos|bypass)/i.test(claim);
    add('impact_claim_substance', 'Demonstrated impact narrative describes an observed concrete consequence (not a hypothetical claim)', concrete, concrete ? 'concrete demonstrated-impact claim recorded' : 'demonstrated impact claim is missing concrete observed-consequence language');
  }
  return checks;
}

export interface EvidenceCheck { id: string; label: string; passed: boolean; blocking: boolean; detail: string }


/** Validate that a validator triage plan is concrete and class-specific (not a generic sentence). */
export function validateValidationPlan(category: string, planInput: string): { ok: boolean; error?: string } {
  const plan = String(planInput ?? '').trim();
  if (plan.length < 40) return { ok: false, error: 'validation_plan must be a concrete class-specific plan (at least 40 characters)' };
  const lower = plan.toLowerCase();
  if (!/(?:baseline|control|reproduc|compar|before|after|read[- ]?back|persist)/.test(lower)) {
    return { ok: false, error: 'validation_plan must describe concrete baseline/control, before/after or persisted read-back verification steps' };
  }
  const cat = String(category || '').toLowerCase();
  const classTerms: Record<string, RegExp> = {
    xss: /context|encod|raw|execut|browser|csp|reflect|dom|sanitiz|payload|html/,
    sqli: /error|boolean|differential|syntax|condition|operator|time|query|baseline|payload|database/,
    nosqli: /operator|\$ne|\$gt|regex|json|boolean|error|baseline|nosql/,
    ssrf: /callback|listener|loopback|server-side|fetch|interaction|canary|url|oast/,
    idor: /identity|object|owner|tenant|role|cookie|session|header|other user|cross-user|authoriz|access matrix|id\b/,
    bola: /identity|object|owner|tenant|role|cookie|session|header|other user|cross-user|authoriz|access matrix|id\b/,
    bfla: /identity|object|owner|tenant|role|cookie|session|header|other user|cross-user|authoriz|access matrix|admin/,
    authz: /identity|object|owner|tenant|role|cookie|session|header|other user|cross-user|authoriz|access matrix/,
    tenant_isolation: /tenant|org|identity|owner|object|cookie|session|header|cross-tenant/,
    privilege_escalation: /role|admin|priv|identity|owner|tenant|authoriz/,
    mass_assignment: /field|role|admin|propert|body|read[- ]?back|persist|over[- ]?post|mass assignment/,
    business_logic: /workflow|state|invariant|before|after|step|price|discount|order|tamper|balance|read[- ]?back/,
    race_condition: /concurren|parallel|burst|race|single-use|invariant|before|after|state|limit/,
    race: /concurren|parallel|burst|race|single-use|invariant|before|after|state|limit/,
    csrf: /origin|token|state|persist|read[- ]?back|csrf|referer|form|post|request/,
    open_redirect: /redirect|location|external|host|callback|url/,
    cors: /origin|access-control|cors|credential|header/,
    cache_poisoning: /cache|header|key|poison|control|deception/,
    cache_deception: /cache|header|extension|deception|sensitive/,
    host_header: /host|header|forwarded|reflect|reset/,
    hpp: /parameter|duplicate|single|repeat/,
    prototype_pollution: /proto|constructor|pollution|json/,
    jwt: /token|alg|signature|claim|jwt|bearer|expiry/,
    graphql_authz: /query|mutation|field|alias|identity|graphql/,
    oauth: /redirect|state|pkce|callback|client|token|oauth/,
    file_upload: /upload|file|filename|content-type|retriev|read[- ]?back/,
    file_download: /download|file|content-type|attachment|identity|authoriz|secret|control/,
    websocket: /websocket|upgrade|handshake|frame|session|origin|101/,
    session: /session|logout|revok|rotat|fixat|token|cookie|login/,
  };
  const term = classTerms[cat] ?? /(?:fresh|baseline|control|traffic|artifact|identity|state|reproduc)/;
  if (!term.test(lower)) return { ok: false, error: `validation_plan is not specific enough for category "${cat}": include concrete class-specific reproduction/control steps` };
  return { ok: true };
}
