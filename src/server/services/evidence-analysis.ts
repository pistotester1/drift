// Deterministic, evidence-centric analyzers for verification and retest.
// These functions never accept model reasoning text as proof. They inspect the actual captured
// requests/responses, artifact bytes, headers, ordering and relationships between fresh evidence.
import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import type { HttpTraffic } from '../../shared/types.js';
import type { ArtifactRow } from '../repositories/tasks.js';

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
  try {
    const st = fs.statSync(filePath);
    if (!st.isFile()) return { exists: false, sha: '', size: 0, preview: '', error: 'not a regular file' };
    const fd = fs.openSync(filePath, 'r');
    try {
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
    } finally { fs.closeSync(fd); }
  } catch (err) {
    return { exists: false, sha: '', size: 0, preview: '', error: (err as Error).message };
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
      let st: fs.Stats | null = null;
      try { st = fs.statSync(contained.realPath); } catch { st = null; }
      if (!st || !st.isFile()) {
        exists = false;
        detail = 'artifact file missing or not a regular file';
      } else {
        const h = hashFileSync(contained.realPath);
        exists = h.exists; actualSha = h.sha; size = h.size; text = h.preview;
        if (!h.exists) detail = `artifact file missing or unreadable: ${h.error ?? 'not found'}`;
      }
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

function sensitiveBodyInfo(body: string): { hasJson: boolean; keys: string[]; strong: boolean; hasAdmin: boolean } {
  const j = safeJson(body);
  if (j && typeof j === 'object') {
    const keys = new Set<string>(); collectKeys(j, keys);
    const list = [...keys];
    return { hasJson: true, keys: list, strong: list.some((k) => STRONG_SENSITIVE_KEYS.includes(k)), hasAdmin: list.some((k) => ['admin', 'isadmin', 'is_admin', 'role', 'permissions'].includes(k)) };
  }
  const lower = body.toLowerCase();
  const strong = /"(?:email|phone|ssn|balance|token|secret|owner|account|card|iban|salary|private|tenant|password|permissions|sensitive)"\s*:/.test(lower) || /(?:api[_-]?key|secret|password|bearer\s+[a-z0-9._-]{12,}|private key)/i.test(body);
  const hasAdmin = /"(?:admin|isadmin|role)"\s*:\s*(?:true|"admin")/i.test(body);
  return { hasJson: false, keys: [], strong, hasAdmin };
}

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
        if (csp && /(?:script-src|default-src)[^;]*/i.test(csp)) {
          const directive = csp.match(/(?:script-src|default-src)[^;]*/i)![0].toLowerCase();
          const allowsInline = directive.includes("'unsafe-inline'") || directive.includes("'unsafe-eval'");
          if (!allowsInline) { sawInert = `raw executable markup found in ${ctx.context} context, but CSP blocks inline script execution and no browser execution marker artifact was supplied`; continue; }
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
  const attack = traffic.filter((t) => attackRe.test(reqText(t)));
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
  // 2) Boolean differential: true and false condition payloads both present; their responses differ; controls are stable/different from true/false pattern.
  const trueRe = /(?:AND|OR)\s+['"]?1['"]?\s*=\s*['"]?1['"]?|\bAND\s+1\s*=\s*1\b|\bOR\s+1\s*=\s*1\b|['"]\s*=\s*['"]|1\s*==\s*1/i;
  const falseRe = /(?:AND|OR)\s+['"]?1['"]?\s*=\s*['"]?2['"]?|\bAND\s+1\s*=\s*2\b|\bOR\s+1\s*=\s*1\+1\b|['"]\s*=\s*['"][^'"]+['"]|1\s*==\s*2/i;
  const trueReqs = traffic.filter((t) => trueRe.test(reqText(t)));
  const falseReqs = traffic.filter((t) => falseRe.test(reqText(t)));
  if (trueReqs.length && falseReqs.length) {
    for (const tr of trueReqs) for (const fr of falseReqs) {
      const tBody = bodyOf(tr).trim(); const fBody = bodyOf(fr).trim();
      const tStatus = statusOf(tr); const fStatus = statusOf(fr);
      const changed = tStatus !== fStatus || tBody !== fBody;
      if (!changed) continue;
      const significant = tStatus !== fStatus || (Math.abs(tBody.length - fBody.length) > 5) || (safeJson(tBody) !== null && JSON.stringify(safeJson(tBody)) !== JSON.stringify(safeJson(fBody)));
      if (!significant) continue;
      const controlContradicts = control.some((c) => (statusOf(c) === tStatus && bodyOf(c).trim() === tBody) || (statusOf(c) === fStatus && bodyOf(c).trim() === fBody));
      // A control matching both sides is normal; what matters is the matched true/false pair diverging from each other. Require at least one control response differs from both or equal to expected baseline.
      if (tBody === fBody) continue;
      return { passed: true, detail: `matched boolean differential: true-condition response (HTTP ${tStatus}, ${tBody.length} bytes) differs from false-condition response (HTTP ${fStatus}, ${fBody.length} bytes), with ${control.length} fresh baseline control(s) present${controlContradicts ? ' (control matches expected baseline behavior)' : ''}` };
    }
  }
  // 3) NoSQL operator auth/data bypass: operator request gets 2xx with structured data/sensitive fields where control errored/denied or returned no data.
  if (category === 'nosqli') {
    for (const t of attack) {
      const tj = safeJson(bodyOf(t));
      const controlDenied = control.some((c) => statusOf(c) >= 400 || statusOf(c) === 0);
      const controlEmpty = control.every((c) => { const cj = safeJson(bodyOf(c)); return cj === null || (Array.isArray(cj) ? cj.length === 0 : typeof cj === 'object' && Object.keys(cj as Record<string, unknown>).length === 0); });
      if (is2xx(t) && tj !== null && (controlDenied || controlEmpty)) {
        const info = sensitiveBodyInfo(bodyOf(t));
        if (info.strong || info.keys.length > 0) return { passed: true, detail: `NoSQL operator payload changed a denied/empty baseline into HTTP ${statusOf(t)} structured data (${info.keys.slice(0, 5).join(', ') || 'data'})` };
      }
    }
  }
  // 4) SQL time-based: attack request with sleep-style payload and measured latency significantly above control.
  if (category === 'sqli') {
    const timeReqs = traffic.filter((t) => /\b(?:sleep|pg_sleep|waitfor\s+delay|benchmark)\b/i.test(reqText(t)));
    if (timeReqs.length) {
      const baseMax = Math.max(0, ...control.map((c) => Number(c.durationMs ?? 0)));
      for (const tr of timeReqs) {
        const ms = Number(tr.durationMs ?? 0);
        if (ms >= Math.max(1000, baseMax + 800)) return { passed: true, detail: `time-based SQLi signal: attack request duration ${ms}ms versus control maximum ${baseMax}ms` };
      }
    }
  }
  return { passed: false, detail: 'fresh evidence lacks a database error signature absent from controls, a matched true/false differential, or a class-appropriate operator/auth/time proof' };
}

function analyzeSsrf(traffic: HttpTraffic[], artifactTexts: string[]): { passed: boolean; detail: string } {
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
    // External OAST evidence is acceptable only via an actual artifact whose bytes contain the callback token from the request plus a structured interaction receipt.
    const tokenMatch = rt.match(/([a-z0-9]{12,})/i);
    for (const text of artifactTexts) {
      if (tokenMatch && text.includes(tokenMatch[1]!) && /(?:"interactions"\s*:\s*\[[^\]]+\]|callback\s+received|interaction\s+recorded)/i.test(text) && !/reasoning|claim/i.test(text.slice(0, 200))) {
        return { passed: true, detail: 'fresh artifact bytes contain the callback token and a structured interaction receipt (server-side fetch/OAST interaction)' };
      }
    }
  }
  return { passed: false, detail: 'no observable server-side fetch interaction (loopback callback marker or verified interaction receipt artifact) in fresh evidence; reasoning text alone is not accepted' };
}

function analyzeAuthz(category: string, traffic: HttpTraffic[]): { passed: boolean; detail: string } {
  if (traffic.length < 2) return { passed: false, detail: `${category} requires paired fresh evidence from at least two identity/object contexts (got ${traffic.length} request(s))` };
  const ctx = distinctRequestContexts(traffic);
  if (ctx.objects.size < 2 && ctx.identities.size < 2) return { passed: false, detail: 'fresh evidence requests do not differ by object/URL or identity headers (no meaningful identity/object comparison)' };
  const infoByName = traffic.map((t) => ({ t, info: sensitiveBodyInfo(bodyOf(t)) }));
  const successes = infoByName.filter((x) => is2xx(x.t));
  if (!successes.length) return { passed: false, detail: 'no successful 2xx response in fresh authorization evidence' };
  // Find an attack-like response with sensitive data/privileged state that differs from another context's control.
  for (const a of successes) {
    const controlCandidates = traffic.filter((t) => t.id !== a.t.id);
    for (const c of controlCandidates) {
      const diffObject = (() => { try { const ua = new URL(a.t.url); const uc = new URL(c.url); return ua.pathname !== uc.pathname || ua.search !== uc.search; } catch { return a.t.url !== c.url; } })();
      const diffIdentity = (() => {
        const fa = headerVal(a.t.requestHeaders, 'x-drift-request-fingerprint');
        const fc = headerVal(c.requestHeaders, 'x-drift-request-fingerprint');
        if (fa || fc) return fa !== fc;
        const ka = `${headerVal(a.t.requestHeaders, 'authorization')}|${headerVal(a.t.requestHeaders, 'cookie')}|${headerVal(a.t.requestHeaders, 'x-user-id')}`;
        const kc = `${headerVal(c.requestHeaders, 'authorization')}|${headerVal(c.requestHeaders, 'cookie')}|${headerVal(c.requestHeaders, 'x-user-id')}`;
        return ka !== kc;
      })();
      if (!diffObject && !diffIdentity) continue;
      const cInfo = sensitiveBodyInfo(bodyOf(c));
      const sensitive = a.info.strong;
      const adminChanged = a.info.hasAdmin && !cInfo.hasAdmin;
      const bodyDiff = bodyOf(a.t).trim() !== bodyOf(c).trim();
      const cDenied = statusOf(c) >= 400 || statusOf(c) === 0;
      // Require sensitive data/privileged field in the attacker 2xx response, and either control denied or a different object/identity/data context.
      if (sensitive && (cDenied || diffObject || diffIdentity || bodyDiff)) {
        return { passed: true, detail: `paired authorization evidence: 2xx response with sensitive fields (${a.info.keys.filter((k) => STRONG_SENSITIVE_KEYS.includes(k)).slice(0, 4).join(', ') || 'sensitive data'}) accessed across different ${diffObject ? 'object/URL' : 'identity'} context versus control (HTTP ${statusOf(c)})` };
      }
      if (adminChanged && bodyDiff) {
        return { passed: true, detail: `paired authorization evidence: privileged/admin state appears in the attack context 2xx response and differs from the control context` };
      }
      if (cDenied && sensitive) return { passed: true, detail: `control context denied (HTTP ${statusOf(c)}) while attack context received sensitive data` };
    }
  }
  return { passed: false, detail: `${category} evidence lacks a paired identity/object comparison showing unauthorized sensitive data or privileged action (status/body differences alone are insufficient)` };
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
  const tamperRe = /(?:discount|price|total|amount|quantity|qty|credits?|balance|role|coupon|refund|plan|approved|status|tier|limit|trial|invite|owner|tenant)=?[\s"']*(?:-?\d{2,}|0|admin|true|approved|free|unlimited)/i;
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

function analyzeRace(traffic: HttpTraffic[]): { passed: boolean; detail: string } {
  if (traffic.length < 3) return { passed: false, detail: `race-condition verification requires multiple fresh concurrent request/response records (got ${traffic.length}; need at least 3)` };
  const groups = new Map<string, HttpTraffic[]>();
  for (const t of traffic) {
    let key = `${(t.method ?? 'GET').toUpperCase()} ${t.url}`;
    try { const u = new URL(t.url); key = `${(t.method ?? 'GET').toUpperCase()} ${u.origin}${u.pathname}`; } catch { /* keep */ }
    const arr = groups.get(key) ?? []; arr.push(t); groups.set(key, arr);
  }
  for (const [key, group] of groups) {
    if (group.length < 3) continue;
    const successes = group.filter((t) => is2xx(t));
    if (successes.length < 2) continue;
    const successfulBodies = successes.map((t) => ({ id: t.id, body: bodyOf(t), state: findBusinessState(bodyOf(t)) }));
    const distinctState = new Set(successfulBodies.map((x) => JSON.stringify(x.state))).size;
    const distinctBodies = new Set(successfulBodies.map((x) => x.body.trim())).size;
    const ids = successfulBodies.map((x) => x.state.redemptionId ?? x.state.orderId ?? x.state.id ?? x.state.token ?? x.state.redemptionid).filter((v) => v !== undefined && v !== null);
    const hasState = successfulBodies.some((x) => Object.keys(x.state).length > 0);
    const times = group.map((t) => Date.parse(t.ts || '') || 0).filter((x) => x > 0);
    const spread = times.length >= 2 ? Math.max(...times) - Math.min(...times) : 0;
    if (successes.length >= 2 && (distinctBodies > 1 || distinctState > 1 || new Set(ids).size > 1) && (hasState || distinctBodies > 1) && spread <= 5000) {
      return { passed: true, detail: `race-condition proof: ${successes.length}/${group.length} concurrent ${key} requests succeeded with distinct state/bodies (${distinctBodies} distinct bodies, ${new Set(ids).size || distinctState} distinct state identifiers, burst spread ${spread}ms)` };
    }
  }
  return { passed: false, detail: 'fresh concurrent request set does not show multiple successful distinct state transitions beyond a single-use invariant' };
}

function analyzeCsrf(traffic: HttpTraffic[]): { passed: boolean; detail: string } {
  if (traffic.length < 2) return { passed: false, detail: 'CSRF verification requires a fresh state-changing request and follow-up persisted read-back (at least 2 requests)' };
  const mutating = traffic.filter((t) => ['POST', 'PUT', 'PATCH', 'DELETE'].includes((t.method ?? '').toUpperCase()) && is2xx(t));
  for (const m of mutating) {
    if (hasAntiCsrfProtection(m)) continue; // valid anti-CSRF token present; not proven bypass
    const origin = headerVal(m.requestHeaders, 'origin');
    const referer = headerVal(m.requestHeaders, 'referer');
    const targetOrigin = originOfUrl(m.url);
    if (origin && targetOrigin && origin.toLowerCase() === targetOrigin) continue; // same-origin request is not evidence of cross-site CSRF
    const markerValue = (() => {
      const j = safeJson(String(m.requestBody ?? ''));
      if (j && typeof j === 'object') { const flat = flattenJsonKeys(j); const val = Object.values(flat).find((v) => typeof v === 'string' && v.length >= 6); return typeof val === 'string' ? val : ''; }
      const body = String(m.requestBody ?? '');
      const val = body.match(/[A-Za-z0-9_@.-]{6,}/)?.[0]; return val ?? '';
    })();
    if (!markerValue) continue;
    const idxM = traffic.indexOf(m);
    const readback = traffic.slice(idxM + 1).find((t) => ['GET', 'HEAD'].includes((t.method ?? '').toUpperCase()) && bodyOf(t).includes(markerValue));
    const responseEcho = bodyOf(m).includes(markerValue) && /"?(?:created|updated|saved|success|changed)"?\s*:\s*true/i.test(bodyOf(m));
    if (readback || responseEcho) {
      return { passed: true, detail: `CSRF proof: fresh ${m.method} state-changing request had no anti-CSRF token and ${origin ? `cross-origin Origin ${origin}` : 'no same-origin restriction'}, succeeded (HTTP ${statusOf(m)}) and persisted submitted state marker ${markerValue.slice(0, 24)}${readback ? ` in follow-up ${readback.method} read-back` : ' in response state'}` };
    }
  }
  return { passed: false, detail: 'fresh evidence lacks a cross-site/state-changing request without CSRF protection plus persisted state change read-back' };
}

function analyzeOpenRedirect(traffic: HttpTraffic[]): { passed: boolean; detail: string } {
  if (traffic.length < 2) return { passed: false, detail: 'open-redirect verification requires paired fresh control and attack requests' };
  const externalUrlRe = /https?:\/\/([a-z0-9.-]+\.[a-z]{2,}|[a-z0-9-]+\.[a-z]{2,})(?:[:/]|$)/i;
  for (const t of traffic) {
    const rt = reqText(t);
    const m = rt.match(externalUrlRe); if (!m) continue;
    const redirectHost = m[1]!.toLowerCase();
    const targetHost = hostOfUrl(t.url).split(':')[0]!;
    if (redirectHost === targetHost) continue;
    const loc = headerVal(t.responseHeaders, 'location');
    const body = bodyOf(t);
    const locExternal = loc && externalUrlRe.test(loc) && new URL(loc).hostname.toLowerCase().includes(redirectHost);
    const metaOrJs = /(?:location\s*=|location\.href|http-equiv=["']refresh)/i.test(body) && body.includes(m[0]);
    if (locExternal || metaOrJs) {
      const controls = traffic.filter((c) => !externalUrlRe.test(reqText(c)));
      if (!controls.length) return { passed: false, detail: 'external redirect observed but no fresh control request without external URL was captured' };
      return { passed: true, detail: `open redirect proof: fresh attack request redirected to external host ${redirectHost} (${locExternal ? `Location: ${loc.slice(0, 100)}` : 'meta/JS redirect'}), while ${controls.length} fresh control request(s) did not` };
    }
  }
  return { passed: false, detail: 'fresh responses do not show an external redirect to the request-provided untrusted host with a clean control' };
}

function analyzeCors(traffic: HttpTraffic[]): { passed: boolean; detail: string } {
  for (const t of traffic) {
    const origin = headerVal(t.requestHeaders, 'origin');
    if (!origin) continue;
    const targetOrigin = originOfUrl(t.url);
    if (targetOrigin && origin.toLowerCase() === targetOrigin) continue;
    const acao = headerVal(t.responseHeaders, 'access-control-allow-origin');
    const acac = headerVal(t.responseHeaders, 'access-control-allow-credentials').toLowerCase();
    if ((acao === origin && acac === 'true') || (acao === '*' && acac === 'true')) {
      const info = sensitiveBodyInfo(bodyOf(t));
      const authHeader = Boolean(headerVal(t.requestHeaders, 'cookie') || headerVal(t.requestHeaders, 'authorization'));
      if (is2xx(t) && (info.strong || info.keys.length > 0) && authHeader) return { passed: true, detail: `CORS proof: ${origin} reflected in Access-Control-Allow-Origin with credentials=true and 2xx authenticated sensitive response` };
      if (is2xx(t) && info.strong) return { passed: true, detail: `CORS proof: ${origin} reflected with credentials=true and 2xx response containing sensitive fields (${info.keys.slice(0, 4).join(', ')})` };
    }
  }
  return { passed: false, detail: 'fresh response does not reflect the untrusted Origin with credentials and sensitive 2xx data' };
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

function analyzeCachePoisoning(traffic: HttpTraffic[]): { passed: boolean; detail: string } {
  if (traffic.length < 2) return { passed: false, detail: 'cache-poisoning verification requires paired baseline and poisoned-header fresh traffic' };
  const attackHeaders = ['x-forwarded-host', 'x-forwarded-scheme', 'x-original-url', 'x-rewrite-url'];
  for (const attack of traffic) {
    if (statusOf(attack) !== 200) continue;
    for (const ctrl of traffic) {
      if (ctrl.id === attack.id || statusOf(ctrl) !== 200) continue;
      for (const h of attackHeaders) {
        const av = headerVal(attack.requestHeaders, h);
        const cv = headerVal(ctrl.requestHeaders, h);
        if (!av || av === cv) continue;
        const token = av.replace(/^https?:\/\//i, '').split(/[;,/]/)[0]!.replace(/^\/+/, '');
        if (!token || token.length < 4) continue;
        const inAttack = bodyOf(attack).includes(token) || headerVal(attack.responseHeaders, 'location').includes(token);
        const inControl = bodyOf(ctrl).includes(token) || headerVal(ctrl.responseHeaders, 'location').includes(token);
        if (inAttack && !inControl) return { passed: true, detail: `cache-poisoning proof: unkeyed header ${h} token (${token.slice(0, 60)}) reflected in fresh 200 attack response and absent from fresh baseline response` };
      }
    }
  }
  return { passed: false, detail: 'fresh evidence lacks a paired baseline/attack showing an unkeyed header reflected in a 200 response' };
}

function analyzeCacheDeception(traffic: HttpTraffic[]): { passed: boolean; detail: string } {
  for (const t of traffic) {
    if (statusOf(t) !== 200) continue;
    const path = (() => { try { return new URL(t.url).pathname; } catch { return t.url; } })();
    if (!/\.(?:css|js|png|jpg|jpeg|gif|svg|ico|map|woff2?|txt|pdf)$/i.test(path)) continue;
    const ct = contentType(t);
    if (!ct.includes('text/html')) continue;
    const info = sensitiveBodyInfo(bodyOf(t));
    const cache = `${headerVal(t.responseHeaders, 'cache-control')} ${headerVal(t.responseHeaders, 'x-cache')} ${headerVal(t.responseHeaders, 'cf-cache-status')} ${headerVal(t.responseHeaders, 'age')}`.toLowerCase();
    if ((info.strong || info.keys.length > 0) && /(?:public|max-age|s-maxage|hit|miss|age)/.test(cache)) return { passed: true, detail: `cache-deception proof: static-extension path ${path} returned cacheable HTML containing sensitive data fields` };
  }
  return { passed: false, detail: 'fresh evidence lacks cacheable HTML with sensitive content served from a static-extension path' };
}

function analyzeHpp(traffic: HttpTraffic[]): { passed: boolean; detail: string } {
  if (traffic.length < 2) return { passed: false, detail: 'HPP verification requires single-value control and duplicate-parameter attack traffic' };
  const dup = traffic.find((t) => { try { const u = new URL(t.url); const counts = new Map<string, number>(); for (const k of u.searchParams.keys()) counts.set(k, (counts.get(k) ?? 0) + 1); return [...counts.values()].some((n) => n > 1); } catch { return false; } });
  if (!dup) return { passed: false, detail: 'no fresh request with duplicate parameters found' };
  const single = traffic.find((t) => t.id !== dup.id && (() => { try { const u = new URL(t.url); return [...u.searchParams.keys()].every((k, _, a) => a.indexOf(k) === a.lastIndexOf(k)); } catch { return false; } })());
  if (!single) return { passed: false, detail: 'no single-parameter control request found for HPP comparison' };
  if (bodyOf(single) === bodyOf(dup) && statusOf(single) === statusOf(dup)) return { passed: false, detail: 'duplicate-parameter response is identical to single-parameter control' };
  const vals = [...new URL(dup.url).searchParams.values()];
  if (!vals.some((v) => v.length >= 2 && (bodyOf(dup).includes(v) || bodyOf(single) !== bodyOf(dup)))) return { passed: false, detail: 'HPP response difference is not tied to the supplied parameter values' };
  return { passed: true, detail: `HPP proof: duplicate parameter request response differs from single-parameter control (HTTP ${statusOf(single)} vs ${statusOf(dup)}) and reflects parameter handling` };
}

function analyzePrototypePollution(traffic: HttpTraffic[]): { passed: boolean; detail: string } {
  if (traffic.length < 2) return { passed: false, detail: 'prototype-pollution verification requires paired baseline and attack traffic' };
  const attack = traffic.find((t) => /__proto__|constructor(?:\[|\.)prototype|prototype\[/i.test(reqText(t)));
  if (!attack) return { passed: false, detail: 'no fresh request contains a prototype-pollution-shaped key' };
  const baseline = traffic.find((t) => t.id !== attack.id && !/__proto__|constructor(?:\[|\.)prototype|prototype\[/i.test(reqText(t)));
  if (!baseline) return { passed: false, detail: 'no fresh clean baseline request found' };
  const changed = bodyOf(attack) !== bodyOf(baseline) || statusOf(attack) !== statusOf(baseline);
  const pollutedMarker = /"(?:polluted|prototype|__proto__)"\s*:\s*(?:true|\{)|constructor\.prototype|xss/i.test(bodyOf(attack)) || statusOf(attack) >= 500 && statusOf(baseline) < 500;
  if (changed && pollutedMarker) return { passed: true, detail: 'prototype-pollution proof: prototype-shaped input changed response/status relative to baseline with pollution/error signature' };
  return { passed: false, detail: 'prototype-shaped input did not produce an observable pollution/response effect versus baseline' };
}

function analyzeInjectionGeneric(category: string, traffic: HttpTraffic[]): { passed: boolean; detail: string } {
  if (traffic.length < 2) return { passed: false, detail: `${category} verification requires paired baseline and attack traffic` };
  const reqOf = (t: HttpTraffic) => reqText(t);
  const isAttack = (t: HttpTraffic) => {
    const r = reqOf(t);
    if (category === 'ssti') return /\{\{|\$\{|<%=|#\{|%\{(?!})/.test(r);
    if (category === 'command_injection') return /(?:;|\||`|\$\(|&&|%0a)\s*(?:echo|id|whoami|ping|sleep|drift)/i.test(r);
    if (category === 'path_traversal' || category === 'lfi') return /\.\.\/|\.\.\\|%2e%2e|%252e|etc\/passwd|win\.ini|\/etc\/passwd/i.test(r);
    if (category === 'xxe') return /<!DOCTYPE|<!ENTITY|SYSTEM\s+["']file:/i.test(r);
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
        const split = rawReq.includes(marker);
        if (!split && bodies.includes(marker) && !controlBodies.includes(marker)) return { passed: true, detail: `fresh command output marker ${marker} appeared in attack response but was only present quote-split in request (proves execution, not reflection)` };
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
    const sig = bodies.match(/root:x:0:0:|\[fonts\]|<!ENTITY|XXE_MARKER|driftxxe/i)?.[0];
    if (sig && !controlBodies.includes(sig)) return { passed: true, detail: `fresh attack response contains XXE entity/file signature (${sig}) absent from control` };
    return { passed: false, detail: 'fresh attack response lacks an XXE entity/file signature absent from control' };
  }
  return { passed: false, detail: `no deterministic analyzer for ${category}` };
}

function analyzeInfoDisclosure(traffic: HttpTraffic[]): { passed: boolean; detail: string } {
  if (!traffic.length) return { passed: false, detail: 'no fresh traffic for sensitive disclosure verification' };
  const strongSecretRe = /(?:api[_-]?key|secret|password|private key|BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY|bearer\s+[a-z0-9._-]{16,}|AKIA[0-9A-Z]{16}|ghp_[A-Za-z0-9]{20,}|eyJ[a-zA-Z0-9_-]{10,}\.[a-zA-Z0-9_-]{10,}\.[a-zA-Z0-9_-]{10,})/i;
  const sensitiveFileRe = /root:x:0:0:|DB_PASSWORD|DATABASE_URL|STRIPE_SECRET|AWS_SECRET/i;
  for (const t of traffic) {
    if (!is2xx(t)) continue;
    const body = bodyOf(t);
    const match = body.match(strongSecretRe)?.[0] ?? body.match(sensitiveFileRe)?.[0];
    if (match) {
      const controlHas = traffic.some((c) => c.id !== t.id && bodyOf(c).includes(match));
      if (!controlHas) return { passed: true, detail: `fresh 2xx response exposes sensitive secret/credential data (${match.slice(0, 24)}…) with no identical value in control evidence` };
    }
  }
  return { passed: false, detail: 'fresh evidence does not expose verifiable sensitive secret/credential data' };
}

/**
 * Analyze class-specific fresh evidence without trusting reasoning text.
 * Returns passed=true only when observable request/response/artifact bytes demonstrate the claimed class behavior.
 */
export function analyzeVulnerabilityEvidence(input: { category: string; traffic: HttpTraffic[]; artifactTexts?: string[]; artifactIds?: string[]; stage: 'verification' | 'retest' }): { passed: boolean; detail: string } {
  const cat = String(input.category || '').toLowerCase();
  const traffic = input.traffic.slice().sort((a, b) => String(a.ts).localeCompare(String(b.ts)));
  const artifacts = input.artifactTexts ?? [];
  if (cat === 'xss') return analyzeXss(traffic, artifacts);
  if (cat === 'sqli' || cat === 'nosqli') return analyzeSqliNoSqli(cat, traffic);
  if (cat === 'ssrf') return analyzeSsrf(traffic, artifacts);
  if (['idor', 'bola', 'bfla', 'authz', 'tenant_isolation', 'privilege_escalation', 'auth', 'session', 'oauth', 'jwt', 'graphql_authz', 'api'].includes(cat)) return analyzeAuthz(cat, traffic);
  if (cat === 'mass_assignment') return analyzeMassAssignment(traffic);
  if (cat === 'business_logic') return analyzeBusinessLogic(traffic);
  if (cat === 'race_condition' || cat === 'race') return analyzeRace(traffic);
  if (cat === 'csrf') return analyzeCsrf(traffic);
  if (cat === 'open_redirect') return analyzeOpenRedirect(traffic);
  if (cat === 'cors') return analyzeCors(traffic);
  if (cat === 'host_header') return analyzeHostHeader(traffic);
  if (cat === 'cache_poisoning') return analyzeCachePoisoning(traffic);
  if (cat === 'cache_deception') return analyzeCacheDeception(traffic);
  if (cat === 'hpp') return analyzeHpp(traffic);
  if (cat === 'prototype_pollution') return analyzePrototypePollution(traffic);
  if (['ssti', 'command_injection', 'path_traversal', 'lfi', 'xxe'].includes(cat)) return analyzeInjectionGeneric(cat, traffic);
  if (cat === 'info_disclosure') return analyzeInfoDisclosure(traffic);
  if (cat === 'file_upload') {
    const uploads = traffic.filter((t) => ['POST', 'PUT'].includes((t.method ?? '').toUpperCase()) && /multipart\/form-data|filename=/i.test(`${headerVal(t.requestHeaders, 'content-type')} ${t.requestBody ?? ''}`));
    if (!uploads.length) return { passed: false, detail: 'no fresh file upload request found' };
    for (const upload of uploads) {
      const body = String(upload.requestBody ?? '');
      const acceptedDangerous = is2xx(upload) && /\.(?:html?|svg|php|jsp|aspx?|exe|js)\b/i.test(body);
      if (!acceptedDangerous) continue;
      const marker = body.match(/(driftfile[a-z0-9]{6,})/i)?.[1] ?? body.match(/filename="([^"]+)"/i)?.[1]?.split('.')[0] ?? '';
      const readback = marker ? traffic.find((t) => t.id !== upload.id && is2xx(t) && bodyOf(t).includes(marker)) : undefined;
      if (readback) return { passed: true, detail: `file-upload proof: uploaded executable/active content accepted by server and retrievable marker observed in fresh read-back` };
    }
    return { passed: false, detail: 'file upload lacks accepted active/executable file plus retrievable read-back evidence' };
  }
  if (cat === 'file_download') {
    const sensitiveRe = /root:x:0:0:|DB_PASSWORD|DATABASE_URL|STRIPE_SECRET|AWS_SECRET|api[_-]?key|private key|BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY|password\s*[:=]|secret\s*[:=]|bearer\s+[a-z0-9._-]{16,}/i;
    const attack = traffic.find((t) => is2xx(t) && sensitiveRe.test(bodyOf(t)));
    if (!attack) return { passed: false, detail: 'no fresh 2xx file/download response with sensitive file/secret content found' };
    const marker = bodyOf(attack).match(sensitiveRe)?.[0] ?? '';
    const controlDenied = traffic.some((t) => t.id !== attack.id && (statusOf(t) === 401 || statusOf(t) === 403 || (is2xx(t) && !bodyOf(t).includes(marker))));
    if (controlDenied) return { passed: true, detail: `file-download proof: fresh 2xx response exposed sensitive file/secret content (${marker.slice(0, 24)}…) while a control context was denied or lacked the marker` };
    return { passed: false, detail: 'file download lacks a denied/control context comparison' };
  }
  if (cat === 'websocket' || cat === 'websocket_authz') {
    const upgrade = traffic.find((t) => statusOf(t) === 101 || /upgrade/i.test(headerVal(t.requestHeaders, 'connection')) || /upgrade/i.test(headerVal(t.requestHeaders, 'upgrade')));
    if (!upgrade) return { passed: false, detail: 'no fresh WebSocket upgrade handshake evidence found' };
    if (statusOf(upgrade) === 101 && traffic.some((t) => t.id !== upgrade.id && statusOf(t) === 403 || statusOf(t) === 401)) return { passed: true, detail: 'WebSocket handshake accepted (101) for attack context while another fresh context was denied (401/403)' };
    return { passed: false, detail: 'WebSocket authorization requires accepted 101 handshake versus denied unauthorized context' };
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
  const meaningfulImpactBody = (t: HttpTraffic): boolean => {
    if (!is2xx(t)) return false;
    const body = bodyOf(t);
    const info = sensitiveBodyInfo(body);
    if (info.strong || info.hasAdmin) return true;
    const state = findBusinessState(body);
    const keys = Object.keys(state);
    if (keys.some((k) => !/^status$/i.test(k.split('.').pop() ?? ''))) return true;
    return /"(?:status|role|plan|tier)"\s*:\s*"(?:admin|approved|paid|completed|active|unlimited)"/i.test(body) || /"(?:charged|balance|discount|amount|total|credits?|approved|redeemed|refund|quantity|coupon|paid|success)"\s*:\s*(?:true|[1-9]|0\.)/i.test(body);
  };
  const observable = freshTraffic.some(meaningfulImpactBody) || (params.artifacts.some((a) => a && a.hashOk && a.role === 'impact_escalation' && a.sessionId === params.sessionId && a.text.trim().length > 0));
  add('impact_evidence_substance', 'Fresh impact evidence contains observable sensitive/state data or verified artifact content', observable, observable ? 'observable impact data/state verified in fresh evidence' : 'fresh impact evidence lacks observable sensitive/state data or artifact content');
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
