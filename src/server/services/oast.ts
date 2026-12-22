import crypto from 'node:crypto';
import net from 'node:net';
import type { Database } from '../db.js';
import type { SettingsRepo } from '../repositories/settings.js';
import type { TaskRepo, ArtifactRow } from '../repositories/tasks.js';
import type { EventBus } from '../events.js';
import { constantTimeEqual, newId, nowIso, redactHeaders, redactText, sha256 } from '../crypto.js';
import type { OastDnsQuery, OastDnsReceipt, OastDnsReceiptPayload, OastDnsResponderSummary, OastDnsToken, OastInteraction, OastReceipt, OastReceiptPayload, OastSummary, OastToken, TaskReachability } from '../../shared/types.js';
import { DnsResponder, type DnsResponderStatus } from './oast-dns.js';
import { dnsQtypeName, normalizeDnsName, type ParsedDnsQuery } from './dns-wire.js';
import { isLocalTarget } from './tunnel.js';
import type { ReachabilityRepo } from '../repositories/reachability.js';

interface TokenRow {
  id: string;
  task_id: string;
  token: string;
  vuln_class: string;
  endpoint: string;
  method: string;
  parameter: string;
  location: string;
  notes: string;
  created_by_role: string;
  created_by_session: string;
  created_at: string;
  expires_at: string;
  revoked_at: string | null;
}

interface InteractionRow {
  id: string;
  token_id: string;
  task_id: string;
  token: string;
  method: string;
  path: string;
  query: string;
  headers_json: string;
  body_preview: string;
  content_type: string;
  remote_address: string;
  user_agent: string;
  received_at: string;
  row_seq?: number;
}

interface ReceiptRow {
  id: string;
  task_id: string;
  token_id: string;
  token: string;
  interaction_ids_json: string;
  payload_json: string;
  digest: string;
  signature: string;
  artifact_id: string | null;
  created_by_role: string;
  created_by_session: string;
  created_at: string;
}

interface DnsTokenRow {
  id: string;
  task_id: string;
  token: string;
  fqdn: string;
  zone: string;
  resolve_ip: string;
  vuln_class: string;
  endpoint: string;
  method: string;
  parameter: string;
  location: string;
  notes: string;
  created_by_role: string;
  created_by_session: string;
  created_at: string;
  expires_at: string;
  revoked_at: string | null;
}

interface DnsQueryRow {
  id: string;
  dns_token_id: string;
  task_id: string;
  token: string;
  qname: string;
  qtype: string;
  source_ip: string;
  resolved_ip: string;
  rcode: number;
  received_at: string;
  row_seq?: number;
}

interface DnsReceiptRow {
  id: string;
  task_id: string;
  dns_token_id: string;
  token: string;
  query_ids_json: string;
  payload_json: string;
  digest: string;
  signature: string;
  artifact_id: string | null;
  created_by_role: string;
  created_by_session: string;
  created_at: string;
}

export interface VerifiedOastReceipt {
  channel?: 'http';
  receiptId: string;
  artifactId: string | null;
  taskId: string;
  tokenId: string;
  token: string;
  vulnClass: string;
  endpoint: string;
  method: string;
  parameter: string;
  location: string;
  tokenCreatedAt: string;
  tokenExpiresAt: string;
  createdAt: string;
  interactions: OastInteraction[];
}

export interface VerifiedOastDnsReceipt {
  channel: 'dns';
  receiptId: string;
  artifactId: string | null;
  taskId: string;
  dnsTokenId: string;
  token: string;
  fqdn: string;
  zone: string;
  resolveIp: string;
  vulnClass: string;
  endpoint: string;
  method: string;
  parameter: string;
  location: string;
  tokenCreatedAt: string;
  tokenExpiresAt: string;
  createdAt: string;
  queries: OastDnsQuery[];
}

export class OastError extends Error {
  constructor(public readonly status: number, message: string) { super(message); this.name = 'OastError'; }
}

export const OAST_TOKEN_RE = /^oast_[a-f0-9]{24,64}$/;
export const OAST_DNS_TOKEN_RE = /^oastd_[a-f0-9]{24,64}$/;

export function normalizeDnsZone(zone: string): string {
  return String(zone ?? '').trim().toLowerCase().replace(/^\.+|\.+$/g, '');
}

export function isValidDnsZone(zone: string): boolean {
  const z = normalizeDnsZone(zone);
  if (!z || z.length > 240) return false;
  const labels = z.split('.');
  return labels.every((l) => /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(l));
}

const SAFE_INTERACTION_HEADERS = new Set([
  'user-agent', 'content-type', 'content-length', 'host', 'origin', 'referer', 'accept', 'accept-language',
  'x-forwarded-for', 'x-forwarded-host', 'x-request-id', 'x-drift-oast-marker',
]);

function safeParse<T>(json: string | null | undefined, fallback: T): T {
  if (!json) return fallback;
  try { return JSON.parse(json) as T; } catch { return fallback; }
}

function mapTokenRow(r: TokenRow, callbackUrl: string, interactionCount = 0, lastInteractionAt: string | null = null): OastToken {
  return {
    id: r.id, taskId: r.task_id, token: r.token, callbackUrl, vulnClass: r.vuln_class, endpoint: r.endpoint, method: r.method,
    parameter: r.parameter, location: r.location, notes: r.notes, createdByRole: r.created_by_role, createdBySession: r.created_by_session,
    createdAt: r.created_at, expiresAt: r.expires_at, revokedAt: r.revoked_at, interactionCount, lastInteractionAt,
  };
}

function mapInteractionRow(r: InteractionRow): OastInteraction {
  return {
    id: r.id, tokenId: r.token_id, taskId: r.task_id, token: r.token, method: r.method, path: r.path, query: r.query,
    headers: safeParse<Record<string, string>>(r.headers_json, {}), bodyPreview: r.body_preview, contentType: r.content_type,
    remoteAddress: r.remote_address, userAgent: r.user_agent, receivedAt: r.received_at,
  };
}

function mapDnsTokenRow(r: DnsTokenRow, queryCount = 0, lastQueryAt: string | null = null): OastDnsToken {
  return {
    id: r.id, taskId: r.task_id, token: r.token, fqdn: r.fqdn, zone: r.zone, resolveIp: r.resolve_ip, vulnClass: r.vuln_class,
    endpoint: r.endpoint, method: r.method, parameter: r.parameter, location: r.location, notes: r.notes,
    createdByRole: r.created_by_role, createdBySession: r.created_by_session, createdAt: r.created_at, expiresAt: r.expires_at,
    revokedAt: r.revoked_at, queryCount, lastQueryAt,
  };
}

function mapDnsQueryRow(r: DnsQueryRow): OastDnsQuery {
  return {
    id: r.id, dnsTokenId: r.dns_token_id, taskId: r.task_id, token: r.token, qname: r.qname, qtype: r.qtype,
    sourceIp: r.source_ip, resolvedIp: r.resolved_ip, rcode: Number(r.rcode), receivedAt: r.received_at,
  };
}

/**
 * First-class in-process OAST collaborator. Each token is a unique high-entropy path segment under
 * /oast/callback/<token>. Inbound interactions are persisted with bounded/redacted metadata, and
 * receipts are HMAC-signed and bound to the persisted interaction rows so evidence validation never
 * trusts model-written JSON artifacts.
 */
export class OastService {
  private readonly signingKey: Buffer;
  private readonly dnsSigningKey: Buffer;
  private readonly dnsResponder: DnsResponder;
  private dnsResponderWarning = '';

  constructor(
    private readonly db: Database,
    masterKeyHex: string,
    private readonly settings: SettingsRepo,
    private readonly tasks: TaskRepo,
    private readonly bus: EventBus,
    private readonly configBaseUrl: () => string,
    private readonly reachability?: ReachabilityRepo,
  ) {
    const master = Buffer.from(masterKeyHex, 'hex');
    this.signingKey = crypto.createHmac('sha256', master).update('drift-oast-receipt-v1').digest();
    this.dnsSigningKey = crypto.createHmac('sha256', master).update('drift-oast-dns-receipt-v1').digest();
    this.dnsResponder = new DnsResponder((query, sourceIp, sourcePort) => this.handleDnsPacket(query, sourceIp, sourcePort));
  }

  private configuredPublicBase(): string {
    const s = this.settings.get();
    const raw = String(s.oastPublicUrl || process.env.DRIFT_OAST_PUBLIC_URL || '').trim();
    return raw ? raw.replace(/\/+$/, '') : '';
  }

  private callbackBase(taskId?: string): string {
    if (taskId && this.reachability) {
      const reach = this.reachability.get(taskId);
      if (reach && reach.publicUrl && ['ready', 'configured'].includes(reach.status)) return reach.publicUrl.replace(/\/+$/, '');
    }
    const configured = this.configuredPublicBase();
    if (configured) return configured;
    const base = String(this.configBaseUrl() || 'http://127.0.0.1:4310').trim().replace(/\/+$/, '');
    return base;
  }

  publicUrlConfigured(taskId?: string): boolean {
    if (taskId && this.reachability) {
      const reach = this.reachability.get(taskId);
      if (reach && reach.publicUrl && ['ready', 'configured'].includes(reach.status)) return true;
    }
    return Boolean(this.configuredPublicBase());
  }

  private callbackUrl(token: string, taskId?: string): string {
    return `${this.callbackBase(taskId)}/oast/callback/${token}`;
  }

  private taskReachability(taskId: string): TaskReachability | null {
    return this.reachability?.get(taskId) ?? null;
  }

  private tokenRowByRef(taskId: string, ref: string, opts: { includeRevoked?: boolean } = {}): TokenRow | undefined {
    const key = String(ref ?? '').trim();
    if (!key) return undefined;
    const exact = this.db.get<TokenRow>(`SELECT * FROM oast_tokens WHERE task_id = ? AND (id = ? OR token = ?) ${opts.includeRevoked ? '' : 'AND revoked_at IS NULL'}`, taskId, key, key);
    if (exact) return exact;
    const rows = this.db.all<TokenRow>(`SELECT * FROM oast_tokens WHERE task_id = ? AND id LIKE ? ${opts.includeRevoked ? '' : 'AND revoked_at IS NULL'} LIMIT 2`, taskId, `${key}%`);
    return rows.length === 1 ? rows[0] : undefined;
  }

  private tokenRowByToken(token: string): TokenRow | undefined {
    if (!OAST_TOKEN_RE.test(String(token ?? ''))) return undefined;
    return this.db.get<TokenRow>(`SELECT * FROM oast_tokens WHERE token = ?`, token);
  }

  private interactionStats(tokenId: string): { count: number; last: string | null } {
    const row = this.db.get<{ c: number; last: string | null }>(`SELECT COUNT(*) AS c, MAX(received_at) AS last FROM oast_interactions WHERE token_id = ?`, tokenId);
    return { count: Number(row?.c ?? 0), last: row?.last ?? null };
  }

  private mapToken(r: TokenRow): OastToken {
    const st = this.interactionStats(r.id);
    return mapTokenRow(r, this.callbackUrl(r.token, r.task_id), st.count, st.last);
  }

  allocate(taskId: string, input: {
    vulnClass?: string; endpoint?: string; method?: string; parameter?: string; location?: string; notes?: string;
    createdByRole?: string; createdBySession?: string; ttlSeconds?: number;
  } = {}): { token: OastToken; warning?: string } {
    const s = this.settings.get();
    if (s.oastEnabled === false) throw new OastError(400, 'OAST collaborator is disabled by settings (oastEnabled=false).');
    const task = this.tasks.get(taskId);
    if (!task) throw new OastError(404, 'Task not found');
    const maxTokens = Math.max(1, Math.min(1000, Number(s.oastMaxTokensPerTask ?? 100) || 100));
    const count = Number(this.db.get<{ c: number }>(`SELECT COUNT(*) AS c FROM oast_tokens WHERE task_id = ?`, taskId)?.c ?? 0);
    if (count >= maxTokens) throw new OastError(429, `OAST token budget exhausted for this task (${count}/${maxTokens}).`);
    const ttl = input.ttlSeconds !== undefined && Number.isFinite(Number(input.ttlSeconds))
      ? Math.min(604800, Math.max(60, Math.round(Number(input.ttlSeconds))))
      : Math.max(60, Math.min(604800, Number(s.oastTokenTtlSeconds ?? 86400) || 86400));
    const createdAt = nowIso();
    const expiresAt = new Date(Date.parse(createdAt) + ttl * 1000).toISOString();
    const tokenValue = `oast_${crypto.randomBytes(16).toString('hex')}`;
    const id = newId('oastt');
    this.db.run(`INSERT INTO oast_tokens(id, task_id, token, vuln_class, endpoint, method, parameter, location, notes, created_by_role, created_by_session, created_at, expires_at, revoked_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, NULL)`,
      id, taskId, tokenValue, String(input.vulnClass ?? 'ssrf').trim().toLowerCase().slice(0, 60) || 'ssrf',
      String(input.endpoint ?? '').slice(0, 1000), String(input.method ?? 'GET').toUpperCase().slice(0, 12) || 'GET',
      String(input.parameter ?? '').slice(0, 160), String(input.location ?? '').slice(0, 40), String(input.notes ?? '').slice(0, 1000),
      String(input.createdByRole ?? '').slice(0, 40), String(input.createdBySession ?? '').slice(0, 80), createdAt, expiresAt);
    const token = this.mapToken(this.db.get<TokenRow>(`SELECT * FROM oast_tokens WHERE id = ?`, id)!);
    let warning: string | undefined;
    const reach = this.taskReachability(taskId);
    if (reach && reach.status === 'degraded') {
      warning = `OAST public reachability is degraded for this task (${reach.failureReason || 'no public URL available'}). Callback base is ${this.callbackBase(taskId)}; blind-channel classes may remain inconclusive without a public URL. Configure settings.oastPublicUrl (or DRIFT_OAST_PUBLIC_URL) so the target can reach /oast/callback.`;
    } else if (!this.publicUrlConfigured(taskId) && !isLocalTarget(task.target)) {
      warning = 'Callback base is the local DRIFT address and task target appears non-local; configure settings.oastPublicUrl (or DRIFT_OAST_PUBLIC_URL) so the target can reach /oast/callback. Callback payloads will still be injected and interactions recorded if reachable.';
    }
    const ev = this.tasks.addEvent(taskId, { type: 'oast_token_allocated', level: 'info', source: String(input.createdByRole ?? 'system'), message: `OAST token allocated for ${token.vulnClass} on ${token.method} ${token.endpoint || '(unspecified endpoint)'}${token.parameter ? ` parameter=${token.parameter}` : ''}`, data: { tokenId: token.id, vulnClass: token.vulnClass, endpoint: token.endpoint, method: token.method, parameter: token.parameter, location: token.location, expiresAt: token.expiresAt } });
    this.bus.emit('task.event', { taskId, event: ev });
    this.bus.emit('oast.token', { taskId, token });
    return { token, warning };
  }

  listTokens(taskId: string, opts: { includeRevoked?: boolean; limit?: number } = {}): OastToken[] {
    const rows = this.db.all<TokenRow>(`SELECT * FROM oast_tokens WHERE task_id = ? ${opts.includeRevoked ? '' : 'AND revoked_at IS NULL'} ORDER BY created_at DESC LIMIT ?`, taskId, Math.min(Math.max(opts.limit ?? 100, 1), 500));
    return rows.map((r) => this.mapToken(r));
  }

  getToken(taskId: string, ref: string, opts: { includeRevoked?: boolean } = {}): OastToken | undefined {
    const r = this.tokenRowByRef(taskId, ref, opts);
    return r ? this.mapToken(r) : undefined;
  }

  listInteractions(taskId: string, tokenRef?: string, opts: { limit?: number } = {}): OastInteraction[] {
    const limit = Math.min(Math.max(opts.limit ?? 200, 1), 1000);
    if (tokenRef) {
      const token = this.tokenRowByRef(taskId, tokenRef, { includeRevoked: true });
      if (!token) return [];
      return this.db.all<InteractionRow>(`SELECT rowid AS row_seq, * FROM oast_interactions WHERE task_id = ? AND token_id = ? ORDER BY rowid ASC LIMIT ?`, taskId, token.id, limit).map(mapInteractionRow);
    }
    return this.db.all<InteractionRow>(`SELECT rowid AS row_seq, * FROM oast_interactions WHERE task_id = ? ORDER BY rowid ASC LIMIT ?`, taskId, limit).map(mapInteractionRow);
  }

  async waitForInteractions(taskId: string, tokenRef: string, opts: { afterInteractionId?: string; timeoutMs?: number; pollMs?: number } = {}): Promise<{ interactions: OastInteraction[]; waitedMs: number; token: OastToken }> {
    const token = this.tokenRowByRef(taskId, tokenRef, { includeRevoked: true });
    if (!token) throw new OastError(404, `OAST token ${tokenRef} not found for this task`);
    let afterRowId = 0;
    if (opts.afterInteractionId) {
      const row = this.db.get<{ row_seq: number }>(`SELECT rowid AS row_seq FROM oast_interactions WHERE id = ? AND task_id = ? AND token_id = ?`, opts.afterInteractionId, taskId, token.id);
      if (!row) throw new OastError(400, `after_id ${opts.afterInteractionId} is not an interaction for this token`);
      afterRowId = Number(row.row_seq);
    }
    const timeoutMs = Math.max(0, Math.min(10000, Number(opts.timeoutMs ?? 0) || 0));
    const pollMs = Math.max(25, Math.min(500, Number(opts.pollMs ?? 100) || 100));
    const started = Date.now();
    while (true) {
      const rows = this.db.all<InteractionRow>(`SELECT rowid AS row_seq, * FROM oast_interactions WHERE task_id = ? AND token_id = ? AND rowid > ? ORDER BY rowid ASC`, taskId, token.id, afterRowId).map(mapInteractionRow);
      if (rows.length || Date.now() - started >= timeoutMs) {
        return { interactions: rows, waitedMs: Date.now() - started, token: this.mapToken(token) };
      }
      await new Promise((r) => setTimeout(r, pollMs));
    }
  }

  revokeToken(taskId: string, ref: string): OastToken {
    const r = this.tokenRowByRef(taskId, ref);
    if (!r) throw new OastError(404, `OAST token ${ref} not found for this task`);
    this.db.run(`UPDATE oast_tokens SET revoked_at = ? WHERE id = ?`, nowIso(), r.id);
    const updated = this.mapToken(this.db.get<TokenRow>(`SELECT * FROM oast_tokens WHERE id = ?`, r.id)!);
    const ev = this.tasks.addEvent(taskId, { type: 'oast_token_revoked', level: 'info', source: 'system', message: `OAST token ${updated.id} revoked`, data: { tokenId: updated.id } });
    this.bus.emit('task.event', { taskId, event: ev });
    return updated;
  }

  recordInteraction(tokenValue: string, input: {
    method?: string; path: string; query?: string; headers?: Record<string, string | string[] | undefined>; body?: string | null; remoteAddress?: string;
  }): { interaction: OastInteraction; token: OastToken } {
    const row = this.tokenRowByToken(tokenValue);
    if (!row || row.revoked_at) throw new OastError(404, 'Unknown or revoked OAST token');
    if (Date.parse(row.expires_at) <= Date.now()) throw new OastError(404, 'OAST token expired');
    const maxInteractions = Math.max(1, Math.min(500, Number(this.settings.get().oastMaxInteractionsPerToken ?? 50) || 50));
    const existing = this.interactionStats(row.id).count;
    if (existing >= maxInteractions) throw new OastError(429, `OAST interaction limit reached for this token (${existing}/${maxInteractions})`);
    const rawHeaders = input.headers ?? {};
    const lower: Record<string, string | string[] | undefined> = {};
    for (const [k, v] of Object.entries(rawHeaders)) lower[k.toLowerCase()] = v;
    const selected: Record<string, string | string[] | undefined> = {};
    for (const name of SAFE_INTERACTION_HEADERS) if (lower[name] !== undefined) selected[name] = lower[name];
    const redacted = redactHeaders(selected);
    for (const k of Object.keys(redacted)) redacted[k] = redactText(String(redacted[k])).slice(0, 500);
    const body = String(input.body ?? '');
    const bodyPreview = redactText(body.replace(/\0/g, '')).slice(0, 2048);
    const method = String(input.method ?? 'GET').toUpperCase().slice(0, 12) || 'GET';
    const path = String(input.path ?? '/').replace(/\0/g, '').slice(0, 500) || '/';
    const query = String(input.query ?? '').replace(/\0/g, '').slice(0, 1000);
    const contentType = String(lower['content-type'] ?? (Array.isArray(lower['content-type']) ? lower['content-type'][0] : '') ?? '').slice(0, 160);
    const userAgent = String(lower['user-agent'] ?? (Array.isArray(lower['user-agent']) ? lower['user-agent'][0] : '') ?? '').slice(0, 300);
    const remoteAddress = String(input.remoteAddress ?? '').slice(0, 80);
    const receivedAt = nowIso();
    const id = newId('oasti');
    this.db.run(`INSERT INTO oast_interactions(id, token_id, task_id, token, method, path, query, headers_json, body_preview, content_type, remote_address, user_agent, received_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      id, row.id, row.task_id, row.token, method, path, query, JSON.stringify(redacted), bodyPreview, contentType, remoteAddress, userAgent, receivedAt);
    const interaction = mapInteractionRow(this.db.get<InteractionRow>(`SELECT * FROM oast_interactions WHERE id = ?`, id)!);
    const token = this.mapToken(row);
    const ev = this.tasks.addEvent(row.task_id, { type: 'oast_interaction', level: 'info', source: 'oast', message: `OAST callback received on token ${row.id} (${token.vulnClass}): ${method} ${path.slice(0, 120)} from ${remoteAddress || 'unknown'}`, data: { tokenId: row.id, interactionId: id, method, path: path.slice(0, 200), remoteAddress, receivedAt, vulnClass: token.vulnClass } });
    this.bus.emit('task.event', { taskId: row.task_id, event: ev });
    this.bus.emit('oast.interaction', { taskId: row.task_id, tokenId: row.id, interaction });
    return { interaction, token };
  }

  private digestPayload(payload: OastReceiptPayload): string {
    return sha256(JSON.stringify(payload));
  }

  private signDigest(digest: string): string {
    return crypto.createHmac('sha256', this.signingKey).update(digest).digest('hex');
  }

  createReceipt(taskId: string, tokenRef: string, context: { role?: string; sessionId?: string | null; runId?: string | null; agentName?: string; interactionIds?: string[] } = {}): { receipt: OastReceipt; artifactId: string } {
    const row = this.tokenRowByRef(taskId, tokenRef, { includeRevoked: true });
    if (!row) throw new OastError(404, `OAST token ${tokenRef} not found for this task`);
    let interactions = this.listInteractions(taskId, row.id, { limit: 1000 });
    if (context.interactionIds?.length) {
      const wanted = new Set(context.interactionIds);
      interactions = interactions.filter((x) => wanted.has(x.id));
      if (!interactions.length) throw new OastError(400, 'None of the requested interaction IDs belong to this token');
    }
    if (!interactions.length) throw new OastError(400, 'Cannot create a receipt: no interactions recorded for this token.');
    const receiptId = newId('oastr');
    const createdAt = nowIso();
    const payload: OastReceiptPayload = {
      schema: 'drift.oast.receipt/v1',
      id: receiptId,
      taskId,
      tokenId: row.id,
      token: row.token,
      vulnClass: row.vuln_class,
      endpoint: row.endpoint,
      method: row.method,
      parameter: row.parameter,
      location: row.location,
      tokenCreatedAt: row.created_at,
      tokenExpiresAt: row.expires_at,
      createdAt,
      interactions: interactions.map((x) => ({ id: x.id, method: x.method, path: x.path, query: x.query, remoteAddress: x.remoteAddress, userAgent: x.userAgent, contentType: x.contentType, bodyPreview: x.bodyPreview, receivedAt: x.receivedAt })),
      interactionCount: interactions.length,
    };
    const digest = this.digestPayload(payload);
    const signature = this.signDigest(digest);
    const signed: OastReceipt = { ...payload, digest, signature };
    const text = JSON.stringify(signed);
    const artifactId = this.db.transaction(() => {
      const artifact = this.tasks.addArtifact(taskId, {
        kind: 'oast_receipt',
        role: context.role ?? 'assessment',
        title: `OAST interaction receipt ${receiptId} (${interactions.length} interaction(s), ${row.vuln_class})`,
        contentType: 'application/json',
        contentText: text,
        sha256: sha256(text),
        size: Buffer.byteLength(text),
        agentName: context.agentName ?? context.role ?? 'assessment',
        sessionId: context.sessionId ?? null,
        runId: context.runId ?? null,
      });
      this.db.run(`INSERT INTO oast_receipts(id, task_id, token_id, token, interaction_ids_json, payload_json, digest, signature, artifact_id, created_by_role, created_by_session, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
        receiptId, taskId, row.id, row.token, JSON.stringify(interactions.map((x) => x.id)), text, digest, signature, artifact.id, context.role ?? 'assessment', context.sessionId ?? '', createdAt);
      return artifact.id;
    });
    const ev = this.tasks.addEvent(taskId, { type: 'oast_receipt_created', level: 'info', source: context.role ?? 'system', message: `Signed OAST receipt ${receiptId} created with ${interactions.length} verified interaction(s) for token ${row.id}`, data: { receiptId, tokenId: row.id, artifactId, interactionCount: interactions.length, vulnClass: row.vuln_class } });
    this.bus.emit('task.event', { taskId, event: ev });
    this.bus.emit('oast.receipt', { taskId, receiptId, artifactId });
    return { receipt: { ...signed, artifactId }, artifactId };
  }

  verifyReceiptText(taskId: string, text: string, artifactId?: string): { ok: true; verified: VerifiedOastReceipt } | { ok: false; error: string } {
    let parsed: OastReceipt;
    try { parsed = JSON.parse(String(text ?? '')) as OastReceipt; } catch { return { ok: false, error: 'receipt artifact is not valid JSON' }; }
    if (!parsed || parsed.schema !== 'drift.oast.receipt/v1' || typeof parsed.id !== 'string' || typeof parsed.signature !== 'string' || typeof parsed.digest !== 'string') return { ok: false, error: 'not a drift.oast.receipt/v1 signed receipt' };
    if (parsed.taskId !== taskId) return { ok: false, error: 'receipt taskId does not match task' };
    const row = this.db.get<ReceiptRow>(`SELECT * FROM oast_receipts WHERE id = ? AND task_id = ?`, parsed.id, taskId);
    if (!row) return { ok: false, error: 'receipt is not present in the OAST receipt ledger' };
    if (artifactId && row.artifact_id !== artifactId) return { ok: false, error: 'receipt artifact ID does not match the signed ledger row' };
    if (!constantTimeEqual(parsed.signature, row.signature)) return { ok: false, error: 'receipt signature does not match ledger' };
    const { digest: claimedDigest, signature: claimedSignature, artifactId: _ignoredArtifactId, ...payload } = parsed;
    void _ignoredArtifactId;
    const expectedDigest = this.digestPayload(payload as OastReceiptPayload);
    const expectedSignature = this.signDigest(expectedDigest);
    if (!constantTimeEqual(claimedDigest, expectedDigest) || row.digest !== expectedDigest) return { ok: false, error: 'receipt digest mismatch (content modified)' };
    if (!constantTimeEqual(claimedSignature, expectedSignature) || !constantTimeEqual(row.signature, expectedSignature)) return { ok: false, error: 'receipt HMAC signature invalid' };
    const token = this.db.get<TokenRow>(`SELECT * FROM oast_tokens WHERE id = ? AND task_id = ?`, row.token_id, taskId);
    if (!token || token.token !== row.token || token.token !== parsed.token) return { ok: false, error: 'receipt token does not match persisted token record' };
    const interactionIds = safeParse<string[]>(row.interaction_ids_json, []);
    if (!interactionIds.length || interactionIds.length !== parsed.interactionCount || interactionIds.length !== parsed.interactions.length) return { ok: false, error: 'receipt interaction count/IDs are inconsistent with ledger' };
    const verifiedInteractions: OastInteraction[] = [];
    for (const iid of interactionIds) {
      const ir = this.db.get<InteractionRow>(`SELECT * FROM oast_interactions WHERE id = ? AND task_id = ? AND token_id = ?`, iid, taskId, row.token_id);
      if (!ir) return { ok: false, error: `receipt references interaction ${iid} absent from OAST ledger` };
      const expected = mapInteractionRow(ir);
      const claimed = parsed.interactions.find((x) => x.id === iid);
      if (!claimed || claimed.method !== expected.method || claimed.path !== expected.path || claimed.query !== expected.query || claimed.receivedAt !== expected.receivedAt || claimed.remoteAddress !== expected.remoteAddress || claimed.bodyPreview !== expected.bodyPreview || claimed.contentType !== expected.contentType || claimed.userAgent !== expected.userAgent) {
        return { ok: false, error: `receipt interaction ${iid} does not match persisted collaborator interaction` };
      }
      verifiedInteractions.push(expected);
    }
    // Verify stored payload JSON also matches signed receipt exactly.
    try {
      const stored = JSON.parse(row.payload_json) as Record<string, unknown>;
      const { artifactId: _a, ...claimedNoArtifact } = parsed as unknown as Record<string, unknown>;
      void _a;
      if (JSON.stringify(stored) !== JSON.stringify(claimedNoArtifact)) return { ok: false, error: 'receipt artifact content differs from signed ledger payload' };
    } catch { return { ok: false, error: 'stored receipt payload is corrupt' }; }
    const tokenPublic = this.mapToken(token);
    if (parsed.tokenCreatedAt !== token.created_at || parsed.tokenExpiresAt !== token.expires_at || parsed.vulnClass !== token.vuln_class) return { ok: false, error: 'receipt token metadata does not match ledger' };
    const verified: VerifiedOastReceipt = {
      channel: 'http', receiptId: parsed.id, artifactId: row.artifact_id, taskId, tokenId: token.id, token: token.token, vulnClass: token.vuln_class,
      endpoint: token.endpoint, method: token.method, parameter: token.parameter, location: token.location,
      tokenCreatedAt: token.created_at, tokenExpiresAt: token.expires_at, createdAt: parsed.createdAt,
      interactions: verifiedInteractions,
    };
    void tokenPublic;
    return { ok: true, verified };
  }

  verifyReceiptArtifact(taskId: string, row: ArtifactRow): { ok: true; verified: VerifiedOastReceipt } | { ok: false; error: string } {
    if (!row || row.task_id !== taskId) return { ok: false, error: 'receipt artifact does not belong to this task' };
    if (row.kind !== 'oast_receipt') return { ok: false, error: 'artifact is not an OAST receipt' };
    const text = row.content_text ?? '';
    if (!text) return { ok: false, error: 'OAST receipt artifact has no inline signed content' };
    if (sha256(text) !== row.sha256) return { ok: false, error: 'OAST receipt artifact bytes do not match recorded hash' };
    return this.verifyReceiptText(taskId, text, row.id);
  }

  // -------------------------------------------------------------------------
  // DNS collaborator (authoritative UDP responder, tokens, queries, receipts)
  // -------------------------------------------------------------------------

  private dnsConfig(): { zone: string; resolveIp: string; host: string; port: number } {
    const s = this.settings.get();
    const zone = normalizeDnsZone(s.oastDnsZone ?? 'oast.drift.local');
    if (!isValidDnsZone(zone)) throw new OastError(400, 'oastDnsZone is not a valid DNS zone name');
    const resolveIp = String(s.oastDnsResolveIp ?? '127.0.0.1').trim();
    if (!net.isIP(resolveIp)) throw new OastError(400, 'oastDnsResolveIp must be a valid IPv4 or IPv6 address');
    const host = String(s.oastDnsHost ?? '127.0.0.1').trim();
    if (!host || host.length > 253 || !/^[A-Za-z0-9.:-]+$/.test(host)) throw new OastError(400, 'oastDnsHost is invalid');
    const portRaw = Number(s.oastDnsPort ?? 53);
    const port = Number.isFinite(portRaw) ? Math.max(0, Math.min(65535, Math.round(portRaw))) : 53;
    return { zone, resolveIp, host, port };
  }

  private dnsResponderSummary(): OastDnsResponderSummary {
    const s = this.settings.get();
    const zone = normalizeDnsZone(s.oastDnsZone ?? 'oast.drift.local');
    const resolveIp = String(s.oastDnsResolveIp ?? '127.0.0.1');
    const st = this.dnsResponder.getStatus();
    if (st.running) {
      return { running: true, host: st.host, port: st.port, zone, resolveIp, warning: this.dnsResponderWarning || undefined };
    }
    return {
      running: false,
      host: String(s.oastDnsHost ?? '127.0.0.1'),
      port: null,
      zone,
      resolveIp,
      warning: s.oastDnsEnabled === false ? 'OAST DNS collaborator is disabled by settings (oastDnsEnabled=false)' : 'DNS responder is not running; it starts on first DNS token allocation',
    };
  }

  private async ensureDnsResponder(): Promise<OastDnsResponderSummary> {
    const s = this.settings.get();
    if (s.oastEnabled === false) throw new OastError(400, 'OAST collaborator is disabled by settings (oastEnabled=false).');
    if (s.oastDnsEnabled === false) throw new OastError(400, 'OAST DNS collaborator is disabled by settings (oastDnsEnabled=false).');
    const cfg = this.dnsConfig();
    const current = this.dnsResponder.getStatus();
    if (current.running) return this.dnsResponderSummary();
    const candidates: number[] = [];
    if (cfg.port === 0) candidates.push(0);
    else {
      candidates.push(cfg.port);
      if (cfg.port !== 5353) candidates.push(5353);
      candidates.push(0);
    }
    const errors: string[] = [];
    for (const port of candidates) {
      try {
        const bound = await this.dnsResponder.start(cfg.host, port);
        this.dnsResponderWarning = port !== cfg.port
          ? `Requested DNS port ${cfg.port} was unavailable${errors.length ? ` (${errors.join('; ')})` : ''}; listening on alternate UDP port ${bound.port} (${bound.socketFamily}) on ${bound.host}. Public targets must delegate the zone to this reachable host/port.`
          : '';
        return this.dnsResponderSummary();
      } catch (err) {
        errors.push((err as Error).message);
      }
    }
    throw new OastError(503, `DNS responder could not bind ${cfg.host}: ${errors.join('; ')}`);
  }

  private dnsTokenRowByRef(taskId: string, ref: string, opts: { includeRevoked?: boolean } = {}): DnsTokenRow | undefined {
    const key = String(ref ?? '').trim();
    if (!key) return undefined;
    const exact = this.db.get<DnsTokenRow>(`SELECT * FROM oast_dns_tokens WHERE task_id = ? AND (id = ? OR token = ? OR fqdn = ?) ${opts.includeRevoked ? '' : 'AND revoked_at IS NULL'}`, taskId, key, key, normalizeDnsName(key));
    if (exact) return exact;
    const rows = this.db.all<DnsTokenRow>(`SELECT * FROM oast_dns_tokens WHERE task_id = ? AND id LIKE ? ${opts.includeRevoked ? '' : 'AND revoked_at IS NULL'} LIMIT 2`, taskId, `${key}%`);
    return rows.length === 1 ? rows[0] : undefined;
  }

  private dnsQueryStats(tokenId: string): { count: number; last: string | null } {
    const row = this.db.get<{ c: number; last: string | null }>(`SELECT COUNT(*) AS c, MAX(received_at) AS last FROM oast_dns_queries WHERE dns_token_id = ?`, tokenId);
    return { count: Number(row?.c ?? 0), last: row?.last ?? null };
  }

  private mapDnsToken(r: DnsTokenRow): OastDnsToken {
    const st = this.dnsQueryStats(r.id);
    return mapDnsTokenRow(r, st.count, st.last);
  }

  private handleDnsPacket(query: ParsedDnsQuery, sourceIp: string, _sourcePort: number): { rcode: number; ip?: string } {
    const s = this.settings.get();
    if (s.oastEnabled === false || s.oastDnsEnabled === false) return { rcode: 3 };
    const qname = normalizeDnsName(query.qname);
    const zone = normalizeDnsZone(s.oastDnsZone ?? 'oast.drift.local');
    let row = this.db.get<DnsTokenRow>(`SELECT * FROM oast_dns_tokens WHERE fqdn = ?`, qname);
    if (!row) {
      const labels = qname.split('.');
      const zoneLabels = zone.split('.');
      if (zoneLabels.length && qname.endsWith(`.${zone}`) && labels.length > zoneLabels.length + 1) {
        const labelIdx = labels.length - zoneLabels.length - 1;
        const candidate = labels[labelIdx] ?? '';
        if (OAST_DNS_TOKEN_RE.test(candidate)) row = this.db.get<DnsTokenRow>(`SELECT * FROM oast_dns_tokens WHERE token = ? AND zone = ?`, candidate, zone);
      }
    }
    if (!row || row.revoked_at) return { rcode: 3 };
    if (Date.parse(row.expires_at) <= Date.now()) return { rcode: 3 };
    const maxQueries = Math.max(1, Math.min(500, Number(s.oastMaxInteractionsPerToken ?? 50) || 50));
    const existing = this.dnsQueryStats(row.id).count;
    if (existing >= maxQueries) return { rcode: 2 };
    const ipInfo = net.isIP(row.resolve_ip);
    const qtype = query.qtype;
    let resolvedIp = '';
    if ((qtype === 1 || qtype === 255) && ipInfo === 4) resolvedIp = row.resolve_ip;
    else if ((qtype === 28 || qtype === 255) && ipInfo === 6) resolvedIp = row.resolve_ip;
    const receivedAt = nowIso();
    const id = newId('oastdq');
    const qtypeName = dnsQtypeName(qtype);
    this.db.run(`INSERT INTO oast_dns_queries(id, dns_token_id, task_id, token, qname, qtype, source_ip, resolved_ip, rcode, received_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 0, ?)`,
      id, row.id, row.task_id, row.token, qname.slice(0, 253), qtypeName, String(sourceIp ?? '').slice(0, 80), resolvedIp, receivedAt);
    const taskRow = this.tasks.get(row.task_id);
    if (taskRow) {
      const ev = this.tasks.addEvent(row.task_id, { type: 'oast_dns_query', level: 'info', source: 'oast-dns', message: `DNS collaborator received ${qtypeName} query for token ${row.id} (${row.vuln_class}): ${qname.slice(0, 180)} from ${sourceIp || 'unknown'}`, data: { dnsTokenId: row.id, queryId: id, qname, qtype: qtypeName, sourceIp: String(sourceIp ?? '').slice(0, 80), resolvedIp, receivedAt, vulnClass: row.vuln_class } });
      this.bus.emit('task.event', { taskId: row.task_id, event: ev });
    }
    const queryRow = mapDnsQueryRow(this.db.get<DnsQueryRow>(`SELECT * FROM oast_dns_queries WHERE id = ?`, id)!);
    this.bus.emit('oast.dns_query', { taskId: row.task_id, dnsTokenId: row.id, query: queryRow });
    return { rcode: 0, ip: row.resolve_ip };
  }

  async allocateDns(taskId: string, input: {
    vulnClass?: string; endpoint?: string; method?: string; parameter?: string; location?: string; notes?: string;
    createdByRole?: string; createdBySession?: string; ttlSeconds?: number;
  } = {}): Promise<{ token: OastDnsToken; responder: OastDnsResponderSummary; warning?: string }> {
    const s = this.settings.get();
    if (s.oastEnabled === false) throw new OastError(400, 'OAST collaborator is disabled by settings (oastEnabled=false).');
    if (s.oastDnsEnabled === false) throw new OastError(400, 'OAST DNS collaborator is disabled by settings (oastDnsEnabled=false).');
    const task = this.tasks.get(taskId);
    if (!task) throw new OastError(404, 'Task not found');
    const cfg = this.dnsConfig();
    const maxTokens = Math.max(1, Math.min(1000, Number(s.oastMaxTokensPerTask ?? 100) || 100));
    const count = Number(this.db.get<{ c: number }>(`SELECT COUNT(*) AS c FROM oast_dns_tokens WHERE task_id = ?`, taskId)?.c ?? 0);
    if (count >= maxTokens) throw new OastError(429, `OAST DNS token budget exhausted for this task (${count}/${maxTokens}).`);
    const responder = await this.ensureDnsResponder();
    const ttl = input.ttlSeconds !== undefined && Number.isFinite(Number(input.ttlSeconds))
      ? Math.min(604800, Math.max(60, Math.round(Number(input.ttlSeconds))))
      : Math.max(60, Math.min(604800, Number(s.oastTokenTtlSeconds ?? 86400) || 86400));
    const tokenValue = `oastd_${crypto.randomBytes(16).toString('hex')}`;
    const fqdn = `${tokenValue}.${cfg.zone}`;
    if (fqdn.length > 253 || fqdn.split('.').some((l) => l.length > 63 || l.length === 0)) throw new OastError(400, 'Configured DNS zone leaves no room for a valid token FQDN');
    const createdAt = nowIso();
    const expiresAt = new Date(Date.parse(createdAt) + ttl * 1000).toISOString();
    const id = newId('oastdt');
    this.db.run(`INSERT INTO oast_dns_tokens(id, task_id, token, fqdn, zone, resolve_ip, vuln_class, endpoint, method, parameter, location, notes, created_by_role, created_by_session, created_at, expires_at, revoked_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, NULL)`,
      id, taskId, tokenValue, fqdn, cfg.zone, cfg.resolveIp, String(input.vulnClass ?? 'ssrf').trim().toLowerCase().slice(0, 60) || 'ssrf',
      String(input.endpoint ?? '').slice(0, 1000), String(input.method ?? 'GET').toUpperCase().slice(0, 12) || 'GET',
      String(input.parameter ?? '').slice(0, 160), String(input.location ?? '').slice(0, 40), String(input.notes ?? '').slice(0, 1000),
      String(input.createdByRole ?? '').slice(0, 40), String(input.createdBySession ?? '').slice(0, 80), createdAt, expiresAt);
    const token = this.mapDnsToken(this.db.get<DnsTokenRow>(`SELECT * FROM oast_dns_tokens WHERE id = ?`, id)!);
    const warnings: string[] = [];
    if (responder.warning) warnings.push(responder.warning);
    const ev = this.tasks.addEvent(taskId, { type: 'oast_dns_token_allocated', level: 'info', source: String(input.createdByRole ?? 'system'), message: `OAST DNS token allocated for ${token.vulnClass}: ${token.fqdn}`, data: { dnsTokenId: token.id, fqdn: token.fqdn, zone: token.zone, resolveIp: token.resolveIp, vulnClass: token.vulnClass, endpoint: token.endpoint, method: token.method, parameter: token.parameter, location: token.location, expiresAt: token.expiresAt } });
    this.bus.emit('task.event', { taskId, event: ev });
    this.bus.emit('oast.dns_token', { taskId, token });
    return { token, responder, warning: warnings.length ? warnings.join('; ') : undefined };
  }

  listDnsTokens(taskId: string, opts: { includeRevoked?: boolean; limit?: number } = {}): OastDnsToken[] {
    const rows = this.db.all<DnsTokenRow>(`SELECT * FROM oast_dns_tokens WHERE task_id = ? ${opts.includeRevoked ? '' : 'AND revoked_at IS NULL'} ORDER BY created_at DESC LIMIT ?`, taskId, Math.min(Math.max(opts.limit ?? 100, 1), 500));
    return rows.map((r) => this.mapDnsToken(r));
  }

  getDnsToken(taskId: string, ref: string, opts: { includeRevoked?: boolean } = {}): OastDnsToken | undefined {
    const r = this.dnsTokenRowByRef(taskId, ref, opts);
    return r ? this.mapDnsToken(r) : undefined;
  }

  listDnsQueries(taskId: string, tokenRef?: string, opts: { limit?: number } = {}): OastDnsQuery[] {
    const limit = Math.min(Math.max(opts.limit ?? 200, 1), 1000);
    if (tokenRef) {
      const token = this.dnsTokenRowByRef(taskId, tokenRef, { includeRevoked: true });
      if (!token) return [];
      return this.db.all<DnsQueryRow>(`SELECT rowid AS row_seq, * FROM oast_dns_queries WHERE task_id = ? AND dns_token_id = ? ORDER BY rowid ASC LIMIT ?`, taskId, token.id, limit).map(mapDnsQueryRow);
    }
    return this.db.all<DnsQueryRow>(`SELECT rowid AS row_seq, * FROM oast_dns_queries WHERE task_id = ? ORDER BY rowid ASC LIMIT ?`, taskId, limit).map(mapDnsQueryRow);
  }

  async waitForDnsQueries(taskId: string, tokenRef: string, opts: { afterQueryId?: string; timeoutMs?: number; pollMs?: number } = {}): Promise<{ queries: OastDnsQuery[]; waitedMs: number; token: OastDnsToken }> {
    const token = this.dnsTokenRowByRef(taskId, tokenRef, { includeRevoked: true });
    if (!token) throw new OastError(404, `OAST DNS token ${tokenRef} not found for this task`);
    let afterRowId = 0;
    if (opts.afterQueryId) {
      const row = this.db.get<{ row_seq: number }>(`SELECT rowid AS row_seq FROM oast_dns_queries WHERE id = ? AND task_id = ? AND dns_token_id = ?`, opts.afterQueryId, taskId, token.id);
      if (!row) throw new OastError(400, `after_id ${opts.afterQueryId} is not a DNS query for this token`);
      afterRowId = Number(row.row_seq);
    }
    const timeoutMs = Math.max(0, Math.min(10000, Number(opts.timeoutMs ?? 0) || 0));
    const pollMs = Math.max(25, Math.min(500, Number(opts.pollMs ?? 80) || 80));
    const started = Date.now();
    while (true) {
      const rows = this.db.all<DnsQueryRow>(`SELECT rowid AS row_seq, * FROM oast_dns_queries WHERE task_id = ? AND dns_token_id = ? AND rowid > ? ORDER BY rowid ASC`, taskId, token.id, afterRowId).map(mapDnsQueryRow);
      if (rows.length || Date.now() - started >= timeoutMs) return { queries: rows, waitedMs: Date.now() - started, token: this.mapDnsToken(token) };
      await new Promise((r) => setTimeout(r, pollMs));
    }
  }

  revokeDnsToken(taskId: string, ref: string): OastDnsToken {
    const r = this.dnsTokenRowByRef(taskId, ref);
    if (!r) throw new OastError(404, `OAST DNS token ${ref} not found for this task`);
    this.db.run(`UPDATE oast_dns_tokens SET revoked_at = ? WHERE id = ?`, nowIso(), r.id);
    const updated = this.mapDnsToken(this.db.get<DnsTokenRow>(`SELECT * FROM oast_dns_tokens WHERE id = ?`, r.id)!);
    const ev = this.tasks.addEvent(taskId, { type: 'oast_dns_token_revoked', level: 'info', source: 'system', message: `OAST DNS token ${updated.id} revoked (${updated.fqdn})`, data: { dnsTokenId: updated.id, fqdn: updated.fqdn } });
    this.bus.emit('task.event', { taskId, event: ev });
    return updated;
  }

  private dnsDigestPayload(payload: OastDnsReceiptPayload): string { return sha256(JSON.stringify(payload)); }
  private signDnsDigest(digest: string): string { return crypto.createHmac('sha256', this.dnsSigningKey).update(digest).digest('hex'); }

  createDnsReceipt(taskId: string, tokenRef: string, context: { role?: string; sessionId?: string | null; runId?: string | null; agentName?: string; queryIds?: string[] } = {}): { receipt: OastDnsReceipt; artifactId: string } {
    const row = this.dnsTokenRowByRef(taskId, tokenRef, { includeRevoked: true });
    if (!row) throw new OastError(404, `OAST DNS token ${tokenRef} not found for this task`);
    let queries = this.listDnsQueries(taskId, row.id, { limit: 1000 });
    if (context.queryIds?.length) {
      const wanted = new Set(context.queryIds);
      queries = queries.filter((q) => wanted.has(q.id));
      if (!queries.length) throw new OastError(400, 'None of the requested query IDs belong to this DNS token');
    }
    if (!queries.length) throw new OastError(400, 'Cannot create a DNS receipt: no queries recorded for this token.');
    const receiptId = newId('oastdr');
    const createdAt = nowIso();
    const payload: OastDnsReceiptPayload = {
      schema: 'drift.oast.dns_receipt/v1', id: receiptId, taskId, dnsTokenId: row.id, token: row.token, fqdn: row.fqdn,
      zone: row.zone, resolveIp: row.resolve_ip, vulnClass: row.vuln_class, endpoint: row.endpoint, method: row.method,
      parameter: row.parameter, location: row.location, tokenCreatedAt: row.created_at, tokenExpiresAt: row.expires_at,
      createdAt,
      queries: queries.map((q) => ({ id: q.id, qname: q.qname, qtype: q.qtype, sourceIp: q.sourceIp, resolvedIp: q.resolvedIp, rcode: Number(q.rcode), receivedAt: q.receivedAt })),
      queryCount: queries.length,
    };
    const digest = this.dnsDigestPayload(payload);
    const signature = this.signDnsDigest(digest);
    const signed: OastDnsReceipt = { ...payload, digest, signature };
    const text = JSON.stringify(signed);
    const artifactId = this.db.transaction(() => {
      const artifact = this.tasks.addArtifact(taskId, {
        kind: 'oast_dns_receipt', role: context.role ?? 'assessment',
        title: `OAST DNS query receipt ${receiptId} (${queries.length} query(ies), ${row.vuln_class})`,
        contentType: 'application/json', contentText: text, sha256: sha256(text), size: Buffer.byteLength(text),
        agentName: context.agentName ?? context.role ?? 'assessment', sessionId: context.sessionId ?? null, runId: context.runId ?? null,
      });
      this.db.run(`INSERT INTO oast_dns_receipts(id, task_id, dns_token_id, token, query_ids_json, payload_json, digest, signature, artifact_id, created_by_role, created_by_session, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
        receiptId, taskId, row.id, row.token, JSON.stringify(queries.map((q) => q.id)), text, digest, signature, artifact.id, context.role ?? 'assessment', context.sessionId ?? '', createdAt);
      return artifact.id;
    });
    const ev = this.tasks.addEvent(taskId, { type: 'oast_dns_receipt_created', level: 'info', source: context.role ?? 'system', message: `Signed OAST DNS receipt ${receiptId} created with ${queries.length} verified query(ies) for token ${row.id}`, data: { receiptId, dnsTokenId: row.id, artifactId, queryCount: queries.length, vulnClass: row.vuln_class, fqdn: row.fqdn } });
    this.bus.emit('task.event', { taskId, event: ev });
    this.bus.emit('oast.dns_receipt', { taskId, receiptId, artifactId });
    return { receipt: { ...signed, artifactId }, artifactId };
  }

  verifyDnsReceiptText(taskId: string, text: string, artifactId?: string): { ok: true; verified: VerifiedOastDnsReceipt } | { ok: false; error: string } {
    let parsed: OastDnsReceipt;
    try { parsed = JSON.parse(String(text ?? '')) as OastDnsReceipt; } catch { return { ok: false, error: 'receipt artifact is not valid JSON' }; }
    if (!parsed || parsed.schema !== 'drift.oast.dns_receipt/v1' || typeof parsed.id !== 'string' || typeof parsed.signature !== 'string' || typeof parsed.digest !== 'string') return { ok: false, error: 'not a drift.oast.dns_receipt/v1 signed DNS receipt' };
    if (parsed.taskId !== taskId) return { ok: false, error: 'DNS receipt taskId does not match task' };
    const row = this.db.get<DnsReceiptRow>(`SELECT * FROM oast_dns_receipts WHERE id = ? AND task_id = ?`, parsed.id, taskId);
    if (!row) return { ok: false, error: 'DNS receipt is not present in the OAST DNS receipt ledger' };
    if (artifactId && row.artifact_id !== artifactId) return { ok: false, error: 'DNS receipt artifact ID does not match the signed ledger row' };
    if (!constantTimeEqual(parsed.signature, row.signature)) return { ok: false, error: 'DNS receipt signature does not match ledger' };
    const { digest: claimedDigest, signature: claimedSignature, artifactId: _ignoredArtifactId, ...payload } = parsed;
    void _ignoredArtifactId;
    const expectedDigest = this.dnsDigestPayload(payload as OastDnsReceiptPayload);
    const expectedSignature = this.signDnsDigest(expectedDigest);
    if (!constantTimeEqual(claimedDigest, expectedDigest) || row.digest !== expectedDigest) return { ok: false, error: 'DNS receipt digest mismatch (content modified)' };
    if (!constantTimeEqual(claimedSignature, expectedSignature) || !constantTimeEqual(row.signature, expectedSignature)) return { ok: false, error: 'DNS receipt HMAC signature invalid' };
    const token = this.db.get<DnsTokenRow>(`SELECT * FROM oast_dns_tokens WHERE id = ? AND task_id = ?`, row.dns_token_id, taskId);
    if (!token || token.token !== row.token || token.token !== parsed.token) return { ok: false, error: 'DNS receipt token does not match persisted token record' };
    if (token.fqdn !== parsed.fqdn || token.zone !== parsed.zone || token.resolve_ip !== parsed.resolveIp) return { ok: false, error: 'DNS receipt token metadata does not match persisted token record' };
    const queryIds = safeParse<string[]>(row.query_ids_json, []);
    if (!queryIds.length || queryIds.length !== parsed.queryCount || queryIds.length !== parsed.queries.length) return { ok: false, error: 'DNS receipt query count/IDs are inconsistent with ledger' };
    const verifiedQueries: OastDnsQuery[] = [];
    for (const qid of queryIds) {
      const qr = this.db.get<DnsQueryRow>(`SELECT * FROM oast_dns_queries WHERE id = ? AND task_id = ? AND dns_token_id = ?`, qid, taskId, row.dns_token_id);
      if (!qr) return { ok: false, error: `DNS receipt references query ${qid} absent from OAST DNS ledger` };
      const expected = mapDnsQueryRow(qr);
      const claimed = parsed.queries.find((x) => x.id === qid);
      if (!claimed || claimed.qname !== expected.qname || claimed.qtype !== expected.qtype || claimed.sourceIp !== expected.sourceIp || claimed.resolvedIp !== expected.resolvedIp || Number(claimed.rcode) !== Number(expected.rcode) || claimed.receivedAt !== expected.receivedAt) {
        return { ok: false, error: `DNS receipt query ${qid} does not match persisted collaborator query` };
      }
      verifiedQueries.push(expected);
    }
    try {
      const stored = JSON.parse(row.payload_json) as Record<string, unknown>;
      const { artifactId: _a, ...claimedNoArtifact } = parsed as unknown as Record<string, unknown>;
      void _a;
      if (JSON.stringify(stored) !== JSON.stringify(claimedNoArtifact)) return { ok: false, error: 'DNS receipt artifact content differs from signed ledger payload' };
    } catch { return { ok: false, error: 'stored DNS receipt payload is corrupt' }; }
    if (parsed.tokenCreatedAt !== token.created_at || parsed.tokenExpiresAt !== token.expires_at || parsed.vulnClass !== token.vuln_class || parsed.endpoint !== token.endpoint || parsed.method !== token.method || parsed.parameter !== token.parameter || parsed.location !== token.location) return { ok: false, error: 'DNS receipt token metadata does not match ledger' };
    const verified: VerifiedOastDnsReceipt = {
      channel: 'dns', receiptId: parsed.id, artifactId: row.artifact_id, taskId, dnsTokenId: token.id, token: token.token,
      fqdn: token.fqdn, zone: token.zone, resolveIp: token.resolve_ip, vulnClass: token.vuln_class, endpoint: token.endpoint,
      method: token.method, parameter: token.parameter, location: token.location, tokenCreatedAt: token.created_at,
      tokenExpiresAt: token.expires_at, createdAt: parsed.createdAt, queries: verifiedQueries,
    };
    return { ok: true, verified };
  }

  verifyDnsReceiptArtifact(taskId: string, row: ArtifactRow): { ok: true; verified: VerifiedOastDnsReceipt } | { ok: false; error: string } {
    if (!row || row.task_id !== taskId) return { ok: false, error: 'DNS receipt artifact does not belong to this task' };
    if (row.kind !== 'oast_dns_receipt') return { ok: false, error: 'artifact is not an OAST DNS receipt' };
    const text = row.content_text ?? '';
    if (!text) return { ok: false, error: 'OAST DNS receipt artifact has no inline signed content' };
    if (sha256(text) !== row.sha256) return { ok: false, error: 'OAST DNS receipt artifact bytes do not match recorded hash' };
    return this.verifyDnsReceiptText(taskId, text, row.id);
  }

  summary(taskId: string): OastSummary {
    const s = this.settings.get();
    const tokens = Number(this.db.get<{ c: number }>(`SELECT COUNT(*) AS c FROM oast_tokens WHERE task_id = ?`, taskId)?.c ?? 0);
    const activeTokens = Number(this.db.get<{ c: number }>(`SELECT COUNT(*) AS c FROM oast_tokens WHERE task_id = ? AND revoked_at IS NULL AND expires_at > ?`, taskId, nowIso())?.c ?? 0);
    const interactions = Number(this.db.get<{ c: number }>(`SELECT COUNT(*) AS c FROM oast_interactions WHERE task_id = ?`, taskId)?.c ?? 0);
    const receipts = Number(this.db.get<{ c: number }>(`SELECT COUNT(*) AS c FROM oast_receipts WHERE task_id = ?`, taskId)?.c ?? 0);
    const dnsTokens = Number(this.db.get<{ c: number }>(`SELECT COUNT(*) AS c FROM oast_dns_tokens WHERE task_id = ?`, taskId)?.c ?? 0);
    const dnsQueries = Number(this.db.get<{ c: number }>(`SELECT COUNT(*) AS c FROM oast_dns_queries WHERE task_id = ?`, taskId)?.c ?? 0);
    const dnsReceipts = Number(this.db.get<{ c: number }>(`SELECT COUNT(*) AS c FROM oast_dns_receipts WHERE task_id = ?`, taskId)?.c ?? 0);
    const reachability = this.taskReachability(taskId);
    const warning = reachability?.status === 'degraded'
      ? `Public OAST reachability is degraded (${reachability.failureReason || 'no public URL available'}). Blind-channel vulnerability classes may remain inconclusive without a public URL; configure oastPublicUrl / DRIFT_OAST_PUBLIC_URL.`
      : (!this.publicUrlConfigured(taskId) && this.tasks.get(taskId) && !isLocalTarget(this.tasks.get(taskId)!.target)
        ? 'Task target is non-local and no public OAST URL is configured; blind-channel callbacks may be unreachable.'
        : undefined);
    return {
      enabled: s.oastEnabled !== false,
      publicBaseUrl: this.callbackBase(taskId),
      publicUrlConfigured: this.publicUrlConfigured(taskId),
      tokens, activeTokens, interactions, receipts,
      recentTokens: this.listTokens(taskId, { limit: 5 }),
      dnsTokens, dnsQueries, dnsReceipts,
      dnsResponder: this.dnsResponderSummary(),
      reachability,
      warning,
    };
  }

  async close(): Promise<void> {
    await this.dnsResponder.stop();
    this.dnsResponderWarning = '';
  }
}
