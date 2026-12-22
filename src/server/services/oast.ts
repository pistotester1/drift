import crypto from 'node:crypto';
import type { Database } from '../db.js';
import type { SettingsRepo } from '../repositories/settings.js';
import type { TaskRepo, ArtifactRow } from '../repositories/tasks.js';
import type { EventBus } from '../events.js';
import { constantTimeEqual, newId, nowIso, redactHeaders, redactText, sha256 } from '../crypto.js';
import type { OastInteraction, OastReceipt, OastReceiptPayload, OastSummary, OastToken } from '../../shared/types.js';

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

export interface VerifiedOastReceipt {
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

export class OastError extends Error {
  constructor(public readonly status: number, message: string) { super(message); this.name = 'OastError'; }
}

export const OAST_TOKEN_RE = /^oast_[a-f0-9]{24,64}$/;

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

/**
 * First-class in-process OAST collaborator. Each token is a unique high-entropy path segment under
 * /oast/callback/<token>. Inbound interactions are persisted with bounded/redacted metadata, and
 * receipts are HMAC-signed and bound to the persisted interaction rows so evidence validation never
 * trusts model-written JSON artifacts.
 */
export class OastService {
  private readonly signingKey: Buffer;

  constructor(
    private readonly db: Database,
    masterKeyHex: string,
    private readonly settings: SettingsRepo,
    private readonly tasks: TaskRepo,
    private readonly bus: EventBus,
    private readonly configBaseUrl: () => string,
  ) {
    this.signingKey = crypto.createHmac('sha256', Buffer.from(masterKeyHex, 'hex')).update('drift-oast-receipt-v1').digest();
  }

  private configuredPublicBase(): string {
    const s = this.settings.get();
    const raw = String(s.oastPublicUrl || process.env.DRIFT_OAST_PUBLIC_URL || '').trim();
    return raw ? raw.replace(/\/+$/, '') : '';
  }

  private callbackBase(): string {
    const configured = this.configuredPublicBase();
    if (configured) return configured;
    const base = String(this.configBaseUrl() || 'http://127.0.0.1:4310').trim().replace(/\/+$/, '');
    return base;
  }

  publicUrlConfigured(): boolean { return Boolean(this.configuredPublicBase()); }

  private callbackUrl(token: string): string {
    return `${this.callbackBase()}/oast/callback/${token}`;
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
    return mapTokenRow(r, this.callbackUrl(r.token), st.count, st.last);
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
    if (!this.publicUrlConfigured()) {
      let localTarget = false;
      try {
        const targetUrl = new URL(task.target);
        localTarget = ['127.0.0.1', 'localhost', '::1', '[::1]'].includes(targetUrl.hostname.toLowerCase());
      } catch { localTarget = false; }
      if (!localTarget) warning = 'Callback base is the local DRIFT address and task target appears non-local; configure settings.oastPublicUrl (or DRIFT_OAST_PUBLIC_URL) so the target can reach /oast/callback. Callback payloads will still be injected and interactions recorded if reachable.';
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
      receiptId: parsed.id, artifactId: row.artifact_id, taskId, tokenId: token.id, token: token.token, vulnClass: token.vuln_class,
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

  summary(taskId: string): OastSummary {
    const s = this.settings.get();
    const tokens = Number(this.db.get<{ c: number }>(`SELECT COUNT(*) AS c FROM oast_tokens WHERE task_id = ?`, taskId)?.c ?? 0);
    const activeTokens = Number(this.db.get<{ c: number }>(`SELECT COUNT(*) AS c FROM oast_tokens WHERE task_id = ? AND revoked_at IS NULL AND expires_at > ?`, taskId, nowIso())?.c ?? 0);
    const interactions = Number(this.db.get<{ c: number }>(`SELECT COUNT(*) AS c FROM oast_interactions WHERE task_id = ?`, taskId)?.c ?? 0);
    const receipts = Number(this.db.get<{ c: number }>(`SELECT COUNT(*) AS c FROM oast_receipts WHERE task_id = ?`, taskId)?.c ?? 0);
    return {
      enabled: s.oastEnabled !== false,
      publicBaseUrl: this.callbackBase(),
      publicUrlConfigured: this.publicUrlConfigured(),
      tokens, activeTokens, interactions, receipts,
      recentTokens: this.listTokens(taskId, { limit: 5 }),
    };
  }
}
