import { SecretBox, newId, nowIso, redactText } from '../crypto.js';
import type { Database } from '../db.js';
import type { TaskIdentity } from '../../shared/types.js';

interface IdentityRow {
  id: string;
  task_id: string;
  name: string;
  kind: string;
  auth_state: string;
  role: string;
  tenant: string;
  object_scope: string;
  safe_headers_json: string;
  secret_encrypted: string | null;
  secret_hint: string;
  refresh_encrypted: string | null;
  last_refresh_at: string | null;
  refresh_status: string;
  refresh_error: string;
  notes: string;
  created_at: string;
  updated_at: string;
  revoked_at: string | null;
}

interface EncryptedCredentials {
  headers: Record<string, string>;
  extra?: Record<string, unknown>;
}
interface RefreshConfig {
  url: string;
  method?: string;
  headers?: Record<string, string>;
  body?: string;
  responseMap: { header: string; path: string; prefix?: string };
}

const SENSITIVE_NAME_RE = /(?:authorization|cookie|token|secret|passwd|password|session|api[_-]?key|credential|jwt|assertion)/i;
const NAME_RE = /^[A-Za-z0-9_.:@-]{1,80}$/;

function safeParse<T>(json: string | null | undefined, fallback: T): T {
  if (!json) return fallback;
  try { return JSON.parse(json) as T; } catch { return fallback; }
}

function splitHeaders(headers: Record<string, unknown>, explicitSafe?: Record<string, unknown>): { safe: Record<string, string>; secret: Record<string, string> } {
  const safe: Record<string, string> = {};
  const secret: Record<string, string> = {};
  for (const [rawK, rawV] of Object.entries(explicitSafe ?? {})) {
    if (rawV === undefined || rawV === null) continue;
    const k = String(rawK);
    if (SENSITIVE_NAME_RE.test(k)) continue; // never allow secrets marked plaintext-safe
    safe[k] = String(rawV);
  }
  for (const [rawK, rawV] of Object.entries(headers ?? {})) {
    if (rawV === undefined || rawV === null) continue;
    const k = String(rawK);
    const v = String(rawV);
    if (k in safe) continue; // explicitly marked safe headers stay plaintext; all other supplied request headers are encrypted
    secret[k] = v;
  }
  return { safe, secret };
}

function inferKind(headers: Record<string, string>, explicit?: string): string {
  if (explicit) return String(explicit).slice(0, 40);
  const names = Object.keys(headers).map((x) => x.toLowerCase());
  if (names.includes('cookie')) return 'cookie_session';
  if (names.includes('authorization')) return 'bearer_or_auth_header';
  if (names.includes('x-api-key') || names.includes('api-key')) return 'api_key';
  return 'custom_headers';
}

function extractPath(value: unknown, path: string): unknown {
  let cur: unknown = value;
  for (const part of String(path ?? '').split('.').filter(Boolean)) {
    if (cur && typeof cur === 'object' && part in (cur as Record<string, unknown>)) cur = (cur as Record<string, unknown>)[part];
    else return undefined;
  }
  return cur;
}

function getHeaderIgnoreCase(headers: Record<string, string>, name: string): string | undefined {
  const target = name.toLowerCase();
  for (const [k, v] of Object.entries(headers)) if (k.toLowerCase() === target) return v;
  if (target === 'cookie') return undefined;
  return undefined;
}
function setHeaderIgnoreCase(headers: Record<string, string>, name: string, value: string): void {
  for (const k of Object.keys(headers)) if (k.toLowerCase() === name.toLowerCase()) delete headers[k];
  headers[name] = value;
}

export class IdentityRepo {
  constructor(private readonly db: Database, private readonly box: SecretBox) {}

  private mapPublic(r: IdentityRow): TaskIdentity {
    return {
      id: r.id, taskId: r.task_id, name: r.name, kind: r.kind, authState: r.auth_state, role: r.role, tenant: r.tenant,
      objectScope: r.object_scope, safeHeaders: safeParse<Record<string, string>>(r.safe_headers_json, {}),
      hasSecret: Boolean(r.secret_encrypted), secretHint: r.secret_hint,
      refreshConfigured: Boolean(r.refresh_encrypted), lastRefreshAt: r.last_refresh_at, refreshStatus: r.refresh_status, refreshError: r.refresh_error,
      notes: r.notes, createdAt: r.created_at, updatedAt: r.updated_at, revokedAt: r.revoked_at,
    };
  }

  private row(id: string): IdentityRow | undefined { return this.db.get<IdentityRow>(`SELECT * FROM task_identities WHERE id = ?`, id); }
  private rowByName(taskId: string, name: string): IdentityRow | undefined { return this.db.get<IdentityRow>(`SELECT * FROM task_identities WHERE task_id = ? AND lower(name) = lower(?) AND revoked_at IS NULL`, taskId, name); }

  list(taskId: string, opts: { includeRevoked?: boolean } = {}): TaskIdentity[] {
    const rows = this.db.all<IdentityRow>(`SELECT * FROM task_identities WHERE task_id = ? ${opts.includeRevoked ? '' : 'AND revoked_at IS NULL'} ORDER BY created_at ASC`, taskId);
    return rows.map((r) => this.mapPublic(r));
  }

  get(idOrPrefix: string, taskId?: string): TaskIdentity | undefined {
    let r = this.row(idOrPrefix);
    if (r && taskId && r.task_id !== taskId) r = undefined;
    if (!r) { const rows = this.db.all<IdentityRow>(`SELECT * FROM task_identities WHERE id LIKE ? ${taskId ? 'AND task_id = ?' : ''} LIMIT 2`, ...(taskId ? [`${idOrPrefix}%`, taskId] : [`${idOrPrefix}%`])); if (rows.length === 1) r = rows[0]; }
    return r ? this.mapPublic(r) : undefined;
  }

  private resolveRow(taskId: string, ref: string): IdentityRow | undefined {
    const key = String(ref ?? '').trim();
    if (!key) return undefined;
    const byId = this.row(key);
    if (byId && byId.task_id === taskId && !byId.revoked_at) return byId;
    return this.rowByName(taskId, key);
  }

  resolve(taskId: string, ref: string): { identity: TaskIdentity; headers: Record<string, string>; sensitiveHeaderNames: string[]; credentials: EncryptedCredentials; refreshConfig: RefreshConfig | null } | undefined {
    const r = this.resolveRow(taskId, ref);
    if (!r) return undefined;
    const creds = r.secret_encrypted ? safeParse<EncryptedCredentials>(this.box.decrypt(r.secret_encrypted), { headers: {} }) : { headers: {} };
    const headers = { ...safeParse<Record<string, string>>(r.safe_headers_json, {}), ...(creds.headers ?? {}) };
    const refreshConfig = r.refresh_encrypted ? safeParse<RefreshConfig>(this.box.decrypt(r.refresh_encrypted), null as unknown as RefreshConfig) : null;
    return { identity: this.mapPublic(r), headers, sensitiveHeaderNames: Object.keys(creds.headers ?? {}), credentials: { headers: creds.headers ?? {}, extra: creds.extra }, refreshConfig };
  }

  upsert(taskId: string, input: {
    name: string; kind?: string; headers?: Record<string, unknown>; safeHeaders?: Record<string, unknown>; credentials?: Record<string, unknown>;
    authState?: string; role?: string; tenant?: string; objectScope?: string; notes?: string;
    refresh?: { url: string; method?: string; headers?: Record<string, string>; body?: string; responseMap?: { header: string; path: string; prefix?: string } };
  }): TaskIdentity {
    const name = String(input.name ?? '').trim();
    if (!NAME_RE.test(name)) throw new Error('identity name must be 1-80 characters using letters, digits, _ . : @ -');
    const existing = this.rowByName(taskId, name);
    if (!existing) {
      // A revoked identity's name may be reused, but only as a brand-new identity row (stale IDs must never resolve to new credentials).
      this.db.run(`DELETE FROM task_identities WHERE task_id = ? AND lower(name) = lower(?) AND revoked_at IS NOT NULL`, taskId, name);
    }
    const existingCreds: EncryptedCredentials = existing?.secret_encrypted ? safeParse<EncryptedCredentials>(this.box.decrypt(existing.secret_encrypted), { headers: {} }) : { headers: {} };
    const { safe, secret } = splitHeaders(input.headers ?? {}, input.safeHeaders ?? {});
    const mergedSafe = { ...(existing ? safeParse<Record<string, string>>(existing.safe_headers_json, {}) : {}), ...safe };
    const mergedSecret = { ...(existingCreds.headers ?? {}), ...secret };
    const extra = { ...(existingCreds.extra ?? {}), ...(input.credentials ?? {}) };
    const secretEncrypted = Object.keys(mergedSecret).length || Object.keys(extra).length ? this.box.encrypt(JSON.stringify({ headers: mergedSecret, extra })) : null;
    const secretHint = Object.keys(mergedSecret).sort().join(', ').slice(0, 80);
    let refreshEncrypted: string | null = existing?.refresh_encrypted ?? null;
    if (input.refresh !== undefined) {
      if (!input.refresh || !input.refresh.url) refreshEncrypted = null;
      else {
        const url = String(input.refresh.url);
        let parsed: URL;
        try { parsed = new URL(url); } catch { throw new Error('refresh.url must be a valid http(s) URL'); }
        if (!/^https?:$/.test(parsed.protocol)) throw new Error('refresh.url must use http or https');
        const map = input.refresh.responseMap;
        if (!map || !map.header || !map.path) throw new Error('refresh.responseMap.header and responseMap.path are required');
        const config: RefreshConfig = { url, method: (input.refresh.method ?? 'GET').toUpperCase(), headers: input.refresh.headers ?? {}, body: input.refresh.body, responseMap: { header: String(map.header), path: String(map.path), prefix: map.prefix ? String(map.prefix) : '' } };
        refreshEncrypted = this.box.encrypt(JSON.stringify(config));
      }
    }
    const hasCreds = Boolean(secretEncrypted);
    const authState = String(input.authState ?? existing?.auth_state ?? (hasCreds ? 'authenticated' : 'anonymous')).slice(0, 60);
    const ts = nowIso();
    if (existing) {
      const nextRefreshStatus = input.refresh !== undefined && input.refresh?.url !== undefined ? 'never' : existing.refresh_status;
      const nextRefreshError = input.refresh !== undefined ? '' : existing.refresh_error;
      this.db.run(`UPDATE task_identities SET kind = ?, auth_state = ?, role = ?, tenant = ?, object_scope = ?, safe_headers_json = ?, secret_encrypted = ?, secret_hint = ?, refresh_encrypted = ?, refresh_status = ?, refresh_error = ?, notes = ?, updated_at = ? WHERE id = ?`,
        inferKind(mergedSecret, input.kind ?? existing.kind), authState, String(input.role ?? existing.role ?? '').slice(0, 80), String(input.tenant ?? existing.tenant ?? '').slice(0, 80), String(input.objectScope ?? existing.object_scope ?? '').slice(0, 200), JSON.stringify(mergedSafe), secretEncrypted, secretHint, refreshEncrypted, nextRefreshStatus, nextRefreshError, String(input.notes ?? existing.notes ?? '').slice(0, 1000), ts, existing.id);
      return this.mapPublic(this.row(existing.id)!);
    }
    const id = newId('idn');
    this.db.run(`INSERT INTO task_identities(id, task_id, name, kind, auth_state, role, tenant, object_scope, safe_headers_json, secret_encrypted, secret_hint, refresh_encrypted, last_refresh_at, refresh_status, refresh_error, notes, created_at, updated_at, revoked_at)
      VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, NULL, 'never', '', ?, ?, ?, NULL)`,
      id, taskId, name, inferKind(mergedSecret, input.kind), authState, String(input.role ?? '').slice(0, 80), String(input.tenant ?? '').slice(0, 80), String(input.objectScope ?? '').slice(0, 200), JSON.stringify(mergedSafe), secretEncrypted, secretHint, refreshEncrypted, String(input.notes ?? '').slice(0, 1000), ts, ts);
    return this.mapPublic(this.row(id)!);
  }

  revoke(taskId: string, ref: string): boolean {
    const r = this.resolveRow(taskId, ref) ?? (() => { const p = this.get(ref, taskId); return p ? this.row(p.id) : undefined; })();
    if (!r || r.revoked_at) return false;
    // Revocation destroys encrypted credential/refresh material so stale secret data is not retained.
    this.db.run(`UPDATE task_identities SET revoked_at = ?, updated_at = ?, secret_encrypted = NULL, refresh_encrypted = NULL, secret_hint = '', refresh_error = '' WHERE id = ?`, nowIso(), nowIso(), r.id);
    return true;
  }

  refreshTarget(taskId: string, ref: string): { url: string; method: string } | undefined {
    const resolved = this.resolve(taskId, ref);
    if (!resolved?.refreshConfig) return undefined;
    return { url: resolved.refreshConfig.url, method: resolved.refreshConfig.method ?? 'GET' };
  }

  async refresh(taskId: string, ref: string, fetchImpl: typeof fetch = fetch): Promise<TaskIdentity> {
    const r = this.resolveRow(taskId, ref);
    if (!r) throw new Error(`identity ${ref} not found for this task`);
    const resolved = this.resolve(taskId, ref);
    if (!resolved?.refreshConfig) throw new Error(`identity ${r.name} has no refresh configuration`);
    const cfg = resolved.refreshConfig;
    let url: URL;
    try { url = new URL(cfg.url); } catch { throw new Error('invalid refresh URL'); }
    if (!/^https?:$/.test(url.protocol)) throw new Error('refresh URL must be http(s)');
    const headers: Record<string, string> = { ...resolved.headers, ...(cfg.headers ?? {}) };
    if (cfg.body && !Object.keys(headers).some((k) => k.toLowerCase() === 'content-type')) headers['content-type'] = 'application/json';
    let value = '';
    let error = '';
    try {
      const controller = new AbortController();
      const timer = setTimeout(() => controller.abort(), 15000);
      try {
        const res = await fetchImpl(cfg.url, { method: cfg.method ?? 'GET', headers, body: cfg.body, signal: controller.signal, redirect: 'error' });
        const text = await res.text();
        if (!res.ok) throw new Error(`refresh endpoint returned HTTP ${res.status}`);
        let parsed: unknown;
        try { parsed = JSON.parse(text); } catch { throw new Error('refresh response is not JSON'); }
        const extracted = extractPath(parsed, cfg.responseMap.path);
        if (typeof extracted !== 'string' && typeof extracted !== 'number') throw new Error(`refresh response path "${cfg.responseMap.path}" not found`);
        value = `${cfg.responseMap.prefix ?? ''}${String(extracted)}`;
        if (!value || value.length < 3) throw new Error('refresh response value too short');
      } finally { clearTimeout(timer); }
    } catch (err) {
      error = redactText((err as Error).message).slice(0, 300);
      this.db.run(`UPDATE task_identities SET refresh_status = 'error', refresh_error = ?, last_refresh_at = ?, updated_at = ? WHERE id = ?`, error, nowIso(), nowIso(), r.id);
      throw new Error(`identity refresh failed: ${error}`);
    }
    const creds = resolved.credentials;
    const nextHeaders = { ...(creds.headers ?? {}) };
    setHeaderIgnoreCase(nextHeaders, cfg.responseMap.header, value);
    const encrypted = this.box.encrypt(JSON.stringify({ headers: nextHeaders, extra: creds.extra ?? {} }));
    const hint = Object.keys(nextHeaders).sort().join(', ').slice(0, 80);
    const ts = nowIso();
    this.db.run(`UPDATE task_identities SET secret_encrypted = ?, secret_hint = ?, refresh_status = 'ok', refresh_error = '', last_refresh_at = ?, updated_at = ? WHERE id = ?`, encrypted, hint, ts, ts, r.id);
    return this.mapPublic(this.row(r.id)!);
  }
}

export { getHeaderIgnoreCase };
