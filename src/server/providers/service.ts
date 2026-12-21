import type { ApiType, ModelCapabilities, ModelInfo, ProviderHealthSummary, ProviderKind, ProviderPublic, ProviderRuntimeHealth, ProviderTestResult } from '../../shared/types.js';
import { API_TYPES, PROVIDER_KINDS } from '../../shared/types.js';
import { SecretBox, maskKeyHint, nowIso, redactText } from '../crypto.js';
import { EventBus } from '../events.js';
import type { Database } from '../db.js';
import { AuditRepo, SettingsRepo, safeParse } from '../repositories/settings.js';
import { ProviderRepo, providerToPublic, type ProviderRow } from '../repositories/providers.js';
import { TaskRepo } from '../repositories/tasks.js';
import { HttpError } from '../repositories/approvals.js';

export const PROVIDER_DEFAULTS: Record<ProviderKind, { name: string; baseUrl: string; apiType: ApiType }> = {
  tokenrouter: { name: 'TokenRouter', baseUrl: 'https://api.tokenrouter.com/v1', apiType: 'openai-completions' },
  'openai-compatible': { name: 'OpenAI-compatible', baseUrl: '', apiType: 'openai-completions' },
  openai: { name: 'OpenAI', baseUrl: 'https://api.openai.com/v1', apiType: 'openai-completions' },
  anthropic: { name: 'Anthropic', baseUrl: 'https://api.anthropic.com/v1', apiType: 'anthropic-messages' },
  google: { name: 'Google Gemini', baseUrl: 'https://generativelanguage.googleapis.com/v1beta', apiType: 'google-generative-ai' },
  openrouter: { name: 'OpenRouter', baseUrl: 'https://openrouter.ai/api/v1', apiType: 'openai-completions' },
};

/** Seed catalogue shown before the first live refresh. Examples from TokenRouter's public setup docs. */
export const TOKENROUTER_SEED_MODELS: ModelInfo[] = [
  { id: 'anthropic/claude-sonnet-4.6', name: 'Claude Sonnet 4.6', contextWindow: 200000, maxTokens: 16384, reasoning: false, input: ['text', 'image'], source: 'seed' },
  { id: 'anthropic/claude-opus-4.6', name: 'Claude Opus 4.6', contextWindow: 200000, maxTokens: 16384, reasoning: false, input: ['text', 'image'], source: 'seed' },
  { id: 'anthropic/claude-haiku-4.5', name: 'Claude Haiku 4.5', contextWindow: 200000, maxTokens: 8192, reasoning: false, input: ['text', 'image'], source: 'seed' },
  { id: 'openai/gpt-6-sol', name: 'GPT-6 Sol', contextWindow: 200000, maxTokens: 16384, reasoning: false, input: ['text', 'image'], source: 'seed' },
];

export interface ResolvedModel {
  provider: ProviderRow;
  model: string;
  modelInfo: ModelInfo;
  apiKey: string;
  thinking: string;
  piProvider: string;
  role: string;
  /** Set when the preferred provider's circuit was open and a capability-compatible fallback was selected. */
  fallbackFrom?: { providerId: string; providerName: string; model: string; reason: string };
}

interface RuntimeHealthRecord {
  providerId: string;
  state: 'closed' | 'open' | 'half_open';
  consecutiveFailures: number;
  totalFailures: number;
  totalSuccesses: number;
  lastFailureMs: number | null;
  lastSuccessMs: number | null;
  openedAtMs: number | null;
  openUntilMs: number | null;
  lastError: string;
  circuitOpenCount: number;
  failFastCount: number;
  fallbackCount: number;
}

function normalizeBaseUrl(raw: string): string {
  let u: URL;
  try {
    u = new URL(raw.trim());
  } catch {
    throw new HttpError(400, 'Base URL is not a valid URL');
  }
  if (!['http:', 'https:'].includes(u.protocol)) throw new HttpError(400, 'Base URL must use http:// or https://');
  if (u.username || u.password) throw new HttpError(400, 'Base URL must not contain embedded credentials');
  u.hash = '';
  u.search = '';
  let s = u.toString();
  while (s.endsWith('/')) s = s.slice(0, -1);
  return s;
}

export function modelsEndpoint(baseUrl: string): string {
  return baseUrl.replace(/\/+$/, '') + '/models';
}

export function authHeadersFor(kind: ProviderKind, apiKey: string): Record<string, string> {
  switch (kind) {
    case 'anthropic':
      return { 'x-api-key': apiKey, 'anthropic-version': '2023-06-01' };
    case 'google':
      return { 'x-goog-api-key': apiKey };
    default:
      return { authorization: `Bearer ${apiKey}` };
  }
}

export function parseModelsPayload(payload: unknown, kind: ProviderKind): ModelInfo[] {
  const out: ModelInfo[] = [];
  const seen = new Set<string>();
  const push = (m: ModelInfo) => {
    if (!m.id || seen.has(m.id)) return;
    seen.add(m.id);
    out.push(m);
  };
  const obj = payload as Record<string, unknown> | null;
  if (!obj) return out;
  // OpenAI / TokenRouter / Anthropic: { data: [...] } ; Google: { models: [...] } ; some gateways return a bare array.
  const list = Array.isArray(payload)
    ? payload
    : Array.isArray(obj.data)
      ? (obj.data as unknown[])
      : Array.isArray(obj.models)
        ? (obj.models as unknown[])
        : Array.isArray((obj.data as Record<string, unknown> | undefined)?.data)
          ? ((obj.data as Record<string, unknown>).data as unknown[])
          : [];
  for (const raw of list) {
    if (typeof raw === 'string') {
      push({ id: raw, source: 'live' });
      continue;
    }
    if (!raw || typeof raw !== 'object') continue;
    const m = raw as Record<string, unknown>;
    let id = String(m.id ?? m.model ?? m.name ?? '').trim();
    if (kind === 'google') id = id.replace(/^models\//, '');
    if (!id) continue;
    const name = m.display_name ?? m.displayName ?? m.name;
    const ctx = Number(m.context_window ?? m.context_length ?? m.contextWindow ?? m.inputTokenLimit ?? m.input_token_limit ?? 0);
    const maxOut = Number(m.max_output_tokens ?? m.maxTokens ?? m.outputTokenLimit ?? m.output_token_limit ?? 0);
    const idLower = id.toLowerCase();
    const arch = m.architecture as Record<string, unknown> | undefined;
    const modality = String(arch?.modality ?? m.modality ?? '');
    const input: ('text' | 'image')[] = modality ? (modality.includes('image') || modality.includes('->image') ? ['text', 'image'] : ['text']) : ['text'];
    const tagList = Array.isArray(m.tags) ? (m.tags as unknown[]).map(String) : typeof m.tags === 'string' ? m.tags.split(/[,;]+/).map((x) => x.trim()).filter(Boolean) : [];
    const supportedEndpoints = Array.isArray(m.supported_endpoint_types) ? (m.supported_endpoint_types as unknown[]).map(String) : Array.isArray(m.supported_endpoints) ? (m.supported_endpoints as unknown[]).map(String) : undefined;
    const rawPricing = (m.pricing ?? m.price ?? m.cost) as Record<string, unknown> | undefined;
    let pricing: ModelInfo['pricing'] = null;
    if (rawPricing && typeof rawPricing === 'object') {
      const normRate = (v: unknown): number | undefined => {
        const n = Number(v);
        if (!Number.isFinite(n) || n < 0) return undefined;
        // Provider catalogues vary between per-token and per-million-token units; small fractional rates are per-token.
        if (n > 0 && n < 0.001) return n * 1_000_000;
        return n;
      };
      const pin = normRate(rawPricing.prompt ?? rawPricing.input ?? rawPricing.input_cost ?? rawPricing.input_price);
      const pout = normRate(rawPricing.completion ?? rawPricing.output ?? rawPricing.output_cost ?? rawPricing.output_price);
      if (pin !== undefined || pout !== undefined) pricing = { input: pin ?? 0, output: pout ?? 0, cacheRead: normRate(rawPricing.cacheRead ?? rawPricing.cache_read ?? rawPricing.input_cache_read), cacheWrite: normRate(rawPricing.cacheWrite ?? rawPricing.cache_write ?? rawPricing.input_cache_write), source: 'provider' };
    }
    const explicitFree = m.free === true || /(?:^|[-_/])free(?:$|[-_/:])/i.test(idLower) || tagList.some((t) => /^free$/i.test(t));
    if (explicitFree) pricing = { input: 0, output: 0, cacheRead: 0, cacheWrite: 0, source: 'inferred-free' };
    else if (pricing && pricing.input === 0 && pricing.output === 0) pricing = { ...pricing, source: 'inferred-free' };
    const rawCaps = (m.capabilities && typeof m.capabilities === 'object' ? m.capabilities : {}) as Record<string, unknown>;
    const boolOrUndef = (v: unknown): boolean | undefined => (typeof v === 'boolean' ? v : undefined);
    const toolCalling = boolOrUndef(rawCaps.toolCalling ?? rawCaps.tool_calling ?? m.supports_tools ?? m.supportsToolCalling)
      ?? (tagList.some((t) => /^(?:tools?|tool.?calling|function.?calling)$/i.test(t)) || supportedEndpoints?.some((e) => /openai|responses/i.test(e)) ? true : undefined);
    const structuredJson = boolOrUndef(rawCaps.structuredJson ?? rawCaps.structured_json ?? m.supports_json_mode ?? m.structured_output)
      ?? (supportedEndpoints?.some((e) => /responses/i.test(e)) ? true : undefined);
    const streaming = boolOrUndef(rawCaps.streaming ?? m.streaming)
      ?? (supportedEndpoints?.some((e) => /chat|complet|openai|responses/i.test(e)) ? true : undefined);
    const reasoningCap = boolOrUndef(rawCaps.reasoning ?? rawCaps.thinking);
    const capabilities: ModelCapabilities = {};
    if (toolCalling !== undefined) capabilities.toolCalling = toolCalling;
    if (structuredJson !== undefined) capabilities.structuredJson = structuredJson;
    if (streaming !== undefined) capabilities.streaming = streaming;
    if (reasoningCap !== undefined) capabilities.reasoning = reasoningCap;
    push({
      id,
      name: typeof name === 'string' && name !== id ? name : undefined,
      contextWindow: Number.isFinite(ctx) && ctx > 0 ? ctx : undefined,
      maxTokens: Number.isFinite(maxOut) && maxOut > 0 ? maxOut : undefined,
      reasoning: /(^|[-_/])(o1|o3|o4|r1|reasoning|thinking)([-_/]|$)/.test(idLower) || undefined,
      input,
      tags: tagList.length ? tagList : undefined,
      supportedEndpoints,
      capabilities: Object.keys(capabilities).length ? capabilities : undefined,
      pricing: pricing ?? null,
      free: explicitFree || undefined,
      source: 'live',
    });
  }
  return out;
}

export class ProviderService {
  readonly repo: ProviderRepo;
  private readonly box: SecretBox;
  private readonly runtimeHealth = new Map<string, RuntimeHealthRecord>();

  constructor(
    private readonly db: Database,
    masterKeyHex: string,
    private readonly bus: EventBus,
    private readonly settings: SettingsRepo,
    private readonly tasks: TaskRepo,
    private readonly audit: AuditRepo,
  ) {
    this.repo = new ProviderRepo(db);
    this.box = new SecretBox(masterKeyHex);
  }

  seedDefaults(): void {
    if (this.repo.listRows().length > 0) return;
    const d = PROVIDER_DEFAULTS.tokenrouter;
    this.repo.create({
      name: d.name,
      kind: 'tokenrouter',
      baseUrl: d.baseUrl,
      apiType: d.apiType,
      models: TOKENROUTER_SEED_MODELS,
      defaultModel: 'anthropic/claude-sonnet-4.6',
      isDefault: true,
    });
  }

  count(): { total: number; configured: number } {
    return this.repo.count();
  }

  list(): ProviderPublic[] {
    return this.repo.listRows().map(providerToPublic);
  }

  getPublic(idOrPrefix: string): ProviderPublic {
    const row = this.resolveRow(idOrPrefix);
    return providerToPublic(row);
  }

  resolveRow(idOrPrefix: string): ProviderRow {
    const row = this.repo.resolve(idOrPrefix);
    if (!row) throw new HttpError(404, 'Provider not found');
    return row;
  }

  private decryptKey(row: ProviderRow): string {
    if (!row.api_key_encrypted) return '';
    try {
      return this.box.decrypt(row.api_key_encrypted);
    } catch {
      throw new HttpError(500, 'Stored provider key could not be decrypted (master key mismatch?)');
    }
  }

  create(input: { name?: string; kind?: ProviderKind; baseUrl?: string; apiType?: ApiType; apiKey?: string; models?: ModelInfo[]; defaultModel?: string; isDefault?: boolean }, actor = 'operator'): ProviderPublic {
    const kind = (input.kind ?? 'openai-compatible') as ProviderKind;
    if (!PROVIDER_KINDS.includes(kind)) throw new HttpError(400, `Unsupported provider kind: ${kind}`);
    const defaults = PROVIDER_DEFAULTS[kind];
    const baseUrl = normalizeBaseUrl(input.baseUrl || defaults.baseUrl);
    const apiType = (input.apiType || defaults.apiType) as ApiType;
    if (!API_TYPES.includes(apiType)) throw new HttpError(400, `Unsupported API type: ${apiType}`);
    const name = (input.name || defaults.name).trim();
    if (!name) throw new HttpError(400, 'Provider name is required');
    const apiKey = (input.apiKey ?? '').trim();
    const models = (input.models ?? []).map(normalizeModelInfo).filter((m): m is ModelInfo => Boolean(m));
    const row = this.repo.create({
      name,
      kind,
      baseUrl,
      apiType,
      apiKeyEncrypted: apiKey ? this.box.encrypt(apiKey) : null,
      keyHint: apiKey ? maskKeyHint(apiKey) : '',
      models,
      defaultModel: input.defaultModel ?? models[0]?.id ?? '',
      isDefault: input.isDefault,
    });
    this.audit.add(actor, 'provider.created', 'provider', row.id, { name, kind, baseUrl, apiType, hasKey: Boolean(apiKey) });
    this.bus.emit('provider.updated', { providerId: row.id });
    return providerToPublic(row);
  }

  update(idOrPrefix: string, patch: { name?: string; kind?: ProviderKind; baseUrl?: string; apiType?: ApiType; apiKey?: string; clearKey?: boolean; defaultModel?: string; models?: ModelInfo[]; isDefault?: boolean }, actor = 'operator'): ProviderPublic {
    const row = this.resolveRow(idOrPrefix);
    const kind = (patch.kind ?? row.kind) as ProviderKind;
    if (!PROVIDER_KINDS.includes(kind)) throw new HttpError(400, `Unsupported provider kind: ${kind}`);
    const baseUrl = patch.baseUrl !== undefined ? normalizeBaseUrl(patch.baseUrl) : row.base_url;
    if (!baseUrl) throw new HttpError(400, 'Base URL is required');
    const apiType = (patch.apiType ?? row.api_type) as ApiType;
    if (!API_TYPES.includes(apiType)) throw new HttpError(400, `Unsupported API type: ${apiType}`);
    const update: Parameters<ProviderRepo['update']>[1] = {
      name: patch.name !== undefined ? patch.name.trim() : undefined,
      kind,
      baseUrl,
      apiType,
    };
    if (update.name !== undefined && !update.name) throw new HttpError(400, 'Provider name cannot be empty');
    if (patch.clearKey) {
      update.apiKeyEncrypted = null;
      update.keyHint = '';
    } else if (patch.apiKey !== undefined && patch.apiKey !== '') {
      const key = patch.apiKey.trim();
      update.apiKeyEncrypted = this.box.encrypt(key);
      update.keyHint = maskKeyHint(key);
    }
    if (patch.models !== undefined) {
      update.models = patch.models.map(normalizeModelInfo).filter((m): m is ModelInfo => Boolean(m));
    }
    if (patch.defaultModel !== undefined) update.defaultModel = patch.defaultModel;
    if (patch.isDefault !== undefined) update.isDefault = patch.isDefault;
    const updated = this.repo.update(row.id, update);
    if (patch.isDefault) this.repo.setDefault(row.id);
    // Changing endpoint/key invalidates the previous test status.
    if (patch.baseUrl !== undefined || patch.apiKey !== undefined || patch.kind !== undefined || patch.clearKey) {
      this.repo.update(row.id, { lastTestedAt: null, lastTestOk: null, lastTestMessage: '' });
    }
    this.audit.add(actor, 'provider.updated', 'provider', row.id, { fields: Object.keys(patch).filter((k) => k !== 'apiKey'), keyChanged: Boolean(patch.apiKey) || Boolean(patch.clearKey) });
    this.bus.emit('provider.updated', { providerId: row.id });
    return providerToPublic(this.repo.getRow(row.id)!);
  }

  delete(idOrPrefix: string, actor = 'operator'): void {
    const row = this.resolveRow(idOrPrefix);
    const inUse = this.db.get<{ c: number }>(
      `SELECT COUNT(*) AS c FROM tasks WHERE (provider_id = ? OR verifier_provider_id = ?) AND status IN ('queued','running','paused','waiting_approval','stopping')`,
      row.id,
      row.id,
    );
    if (Number(inUse?.c ?? 0) > 0) throw new HttpError(409, 'Provider is used by active tasks. Finish or delete those tasks first.');
    this.repo.delete(row.id);
    const s = this.settings.get();
    let changed = false;
    for (const role of ['assessment', 'verifier', 'retest'] as const) {
      if (s.agentRoles[role].providerId === row.id) {
        s.agentRoles[role].providerId = '';
        s.agentRoles[role].model = '';
        changed = true;
      }
    }
    if (changed) this.settings.save({ agentRoles: s.agentRoles });
    this.audit.add(actor, 'provider.deleted', 'provider', row.id, { name: row.name });
    this.bus.emit('provider.updated', { providerId: row.id, deleted: true });
  }

  setDefault(idOrPrefix: string): ProviderPublic {
    const row = this.resolveRow(idOrPrefix);
    this.repo.setDefault(row.id);
    this.bus.emit('provider.updated', { providerId: row.id });
    return providerToPublic(this.repo.getRow(row.id)!);
  }

  /** Test connectivity and refresh the model catalogue in one request. */
  async test(idOrPrefix: string, opts: { persist?: boolean } = {}): Promise<ProviderTestResult> {
    const row = this.resolveRow(idOrPrefix);
    const result = await this.testConfig({ kind: row.kind, baseUrl: row.base_url, apiKey: this.decryptKey(row) });
    if (opts.persist !== false) {
      const patch: Parameters<ProviderRepo['update']>[1] = {
        lastTestedAt: result.testedAt,
        lastTestOk: result.ok,
        lastTestMessage: result.message,
      };
      if (result.ok && result.models?.length) {
        patch.models = result.models;
        const currentDefault = row.default_model;
        if (!currentDefault || !result.models.some((m) => m.id === currentDefault)) {
          patch.defaultModel = result.models[0].id;
        }
      }
      this.repo.update(row.id, patch);
      this.bus.emit('provider.updated', { providerId: row.id });
      this.audit.add('operator', 'provider.tested', 'provider', row.id, { ok: result.ok, modelCount: result.modelCount ?? 0 });
    }
    return result;
  }

  async testConfig(input: { kind: ProviderKind; baseUrl: string; apiKey: string; apiType?: ApiType }): Promise<ProviderTestResult> {
    const testedAt = nowIso();
    const started = Date.now();
    if (!input.apiKey) return { ok: false, message: 'No API key configured', testedAt };
    let url: string;
    try {
      url = modelsEndpoint(normalizeBaseUrl(input.baseUrl));
    } catch (err) {
      return { ok: false, message: (err as Error).message, testedAt };
    }
    try {
      const res = await fetch(url, {
        method: 'GET',
        headers: { accept: 'application/json', ...authHeadersFor(input.kind, input.apiKey) },
        signal: AbortSignal.timeout(20000),
      });
      const latencyMs = Date.now() - started;
      const text = await res.text();
      if (!res.ok) {
        let detail = '';
        try {
          const j = JSON.parse(text) as Record<string, unknown>;
          const e = (j.error as Record<string, unknown> | string | undefined) ?? j;
          detail = typeof e === 'string' ? e : String((e as Record<string, unknown>).message ?? (e as Record<string, unknown>).detail ?? '');
        } catch {
          detail = text.slice(0, 200);
        }
        detail = redactText(detail, [input.apiKey]).replace(/\s+/g, ' ').trim();
        const hint = res.status === 401 || res.status === 403 ? 'Authentication failed' : res.status === 404 ? 'Models endpoint not found — check the base URL' : `Provider returned HTTP ${res.status}`;
        return { ok: false, message: `${hint}${detail ? `: ${detail}` : ''}`, latencyMs, testedAt };
      }
      let models: ModelInfo[] = [];
      try {
        models = parseModelsPayload(JSON.parse(text), input.kind);
      } catch {
        return { ok: false, message: 'Endpoint responded but did not return valid JSON', latencyMs, testedAt };
      }
      return { ok: true, message: `Connected successfully (${models.length} model${models.length === 1 ? '' : 's'} available)`, modelCount: models.length, latencyMs, models, testedAt };
    } catch (err) {
      const e = err as Error & { cause?: { code?: string; message?: string } };
      const reason = e.name === 'TimeoutError' ? 'Connection timed out after 20s' : e.cause?.code || e.cause?.message || e.message;
      return { ok: false, message: redactText(`Connection failed: ${reason}`, [input.apiKey]), latencyMs: Date.now() - started, testedAt };
    }
  }

  private healthRecord(providerId: string): RuntimeHealthRecord {
    let rec = this.runtimeHealth.get(providerId);
    if (!rec) {
      rec = { providerId, state: 'closed', consecutiveFailures: 0, totalFailures: 0, totalSuccesses: 0, lastFailureMs: null, lastSuccessMs: null, openedAtMs: null, openUntilMs: null, lastError: '', circuitOpenCount: 0, failFastCount: 0, fallbackCount: 0 };
      this.runtimeHealth.set(providerId, rec);
    }
    return rec;
  }

  private healthThreshold(): number {
    const n = Number(this.settings.get().providerFailureThreshold ?? 2);
    return Number.isFinite(n) ? Math.min(20, Math.max(1, Math.round(n))) : 2;
  }

  private healthCooldownMs(): number {
    const n = Number(this.settings.get().providerCooldownSeconds ?? 30);
    return (Number.isFinite(n) ? Math.min(3600, Math.max(1, Math.round(n))) : 30) * 1000;
  }

  private refreshHalfOpen(rec: RuntimeHealthRecord): void {
    if (rec.state === 'open' && rec.openUntilMs !== null && Date.now() >= rec.openUntilMs) {
      rec.state = 'half_open';
    }
  }

  private healthView(providerId: string, providerName?: string): ProviderRuntimeHealth {
    const rec = this.healthRecord(providerId);
    this.refreshHalfOpen(rec);
    const iso = (ms: number | null): string | null => (ms === null ? null : new Date(ms).toISOString());
    return {
      providerId,
      providerName: providerName ?? this.repo.getRow(providerId)?.name ?? providerId,
      state: rec.state,
      consecutiveFailures: rec.consecutiveFailures,
      totalFailures: rec.totalFailures,
      totalSuccesses: rec.totalSuccesses,
      failureThreshold: this.healthThreshold(),
      cooldownSeconds: Math.round(this.healthCooldownMs() / 1000),
      lastFailureAt: iso(rec.lastFailureMs),
      lastSuccessAt: iso(rec.lastSuccessMs),
      openedAt: iso(rec.openedAtMs),
      openUntil: iso(rec.openUntilMs),
      lastError: rec.lastError,
      circuitOpenCount: rec.circuitOpenCount,
      failFastCount: rec.failFastCount,
      fallbackCount: rec.fallbackCount,
    };
  }

  private emitHealth(providerId: string): void {
    try { this.bus.emit('provider.health', { providerId, health: this.healthView(providerId) }); } catch { /* best effort */ }
  }

  healthSummary(): ProviderHealthSummary {
    const rows = this.repo.listRows();
    return {
      generatedAt: nowIso(),
      failureThreshold: this.healthThreshold(),
      cooldownSeconds: Math.round(this.healthCooldownMs() / 1000),
      fallbackEnabled: this.settings.get().providerFallbackEnabled !== false,
      providers: rows.map((r) => this.healthView(r.id, r.name)),
    };
  }

  getProviderHealth(idOrPrefix: string): ProviderRuntimeHealth {
    const row = this.resolveRow(idOrPrefix);
    return this.healthView(row.id, row.name);
  }

  canAttemptProvider(idOrPrefix: string): { allowed: boolean; state: RuntimeHealthRecord['state']; reason?: string } {
    let row: ProviderRow | undefined;
    try { row = this.repo.getRow(idOrPrefix) ?? this.repo.resolve(idOrPrefix); } catch { row = undefined; }
    const id = row?.id ?? idOrPrefix;
    const rec = this.healthRecord(id);
    this.refreshHalfOpen(rec);
    if (rec.state === 'open') {
      const waitMs = Math.max(0, (rec.openUntilMs ?? Date.now()) - Date.now());
      return { allowed: false, state: rec.state, reason: `circuit open for ${Math.ceil(waitMs / 1000)}s (${rec.consecutiveFailures} consecutive failures)` };
    }
    return { allowed: true, state: rec.state };
  }

  recordProviderSuccess(idOrPrefix: string): ProviderRuntimeHealth | null {
    const row = this.repo.getRow(idOrPrefix);
    if (!row) return null;
    const rec = this.healthRecord(row.id);
    rec.state = 'closed';
    rec.consecutiveFailures = 0;
    rec.totalSuccesses++;
    rec.lastSuccessMs = Date.now();
    rec.openedAtMs = null;
    rec.openUntilMs = null;
    rec.lastError = '';
    this.emitHealth(row.id);
    return this.healthView(row.id, row.name);
  }

  recordProviderFailure(idOrPrefix: string, error: string): ProviderRuntimeHealth | null {
    const row = this.repo.getRow(idOrPrefix);
    if (!row) return null;
    const rec = this.healthRecord(row.id);
    const wasHalfOpen = rec.state === 'half_open';
    rec.consecutiveFailures++;
    rec.totalFailures++;
    rec.lastFailureMs = Date.now();
    let errorText = String(error ?? 'provider run failed');
    try { const key = this.decryptKey(row); if (key) errorText = redactText(errorText, [key]); } catch { /* keep */ }
    rec.lastError = redactText(errorText).replace(/\s+/g, ' ').trim().slice(0, 300);
    if (wasHalfOpen || rec.consecutiveFailures >= this.healthThreshold()) {
      rec.state = 'open';
      rec.openedAtMs = Date.now();
      rec.openUntilMs = rec.openedAtMs + this.healthCooldownMs();
      rec.circuitOpenCount++;
    }
    this.emitHealth(row.id);
    return this.healthView(row.id, row.name);
  }

  resetProviderCircuit(idOrPrefix: string): ProviderRuntimeHealth {
    const row = this.resolveRow(idOrPrefix);
    const rec = this.healthRecord(row.id);
    rec.state = 'closed';
    rec.consecutiveFailures = 0;
    rec.openedAtMs = null;
    rec.openUntilMs = null;
    rec.lastError = '';
    this.emitHealth(row.id);
    return this.healthView(row.id, row.name);
  }

  /** Capability compatibility for a role; explicit incompatibility rejects, unknown capabilities are allowed but rank lower. */
  private capabilityFit(model: ModelInfo, role: string): number | null {
    if (Array.isArray(model.input) && model.input.length > 0 && !model.input.includes('text')) return null;
    const caps = model.capabilities ?? {};
    // Every DRIFT agent role operates through gateway tools; an explicitly non-tool model is incompatible.
    if (caps.toolCalling === false) return null;
    const highStakes = ['verifier', 'validator', 'chain_analyst', 'impact_escalation', 'planner'].includes(role);
    if (highStakes && caps.reasoning === false) return null;
    let score = 0;
    if (caps.toolCalling === true) score += 4;
    if (caps.structuredJson === true) score += 2;
    if (caps.reasoning === true || model.reasoning === true) score += 2;
    if (model.free) score += 1;
    return score;
  }

  private findFallbackModel(role: string, excludeIds: Set<string>, excludeBaseUrls: Set<string>, preferredDifferentFrom?: string | null): { row: ProviderRow; modelId: string; modelInfo: ModelInfo } | null {
    const rows = this.repo.listRows().slice().sort((a, b) => {
      const prefA = preferredDifferentFrom && a.id !== preferredDifferentFrom ? 1 : 0;
      const prefB = preferredDifferentFrom && b.id !== preferredDifferentFrom ? 1 : 0;
      return prefB - prefA || Number(b.is_default) - Number(a.is_default) || a.created_at.localeCompare(b.created_at) || a.id.localeCompare(b.id);
    });
    for (const row of rows) {
      if (excludeIds.has(row.id)) continue;
      if (excludeBaseUrls.has(row.base_url.replace(/\/+$/, '').toLowerCase())) continue;
      let apiKey = '';
      try { apiKey = this.decryptKey(row); } catch { apiKey = ''; }
      if (!apiKey) continue;
      if (!this.canAttemptProvider(row.id).allowed) continue;
      const models = safeParse<ModelInfo[]>(row.models_json, []);
      const ids: string[] = [];
      if (row.default_model) ids.push(row.default_model);
      for (const m of models) if (!ids.includes(m.id)) ids.push(m.id);
      if (!ids.length) continue;
      const candidates = ids.map((id) => {
        const modelInfo = models.find((m) => m.id === id) ?? { id, input: ['text'] as ('text' | 'image')[], source: 'fallback' };
        const fit = this.capabilityFit(modelInfo, role);
        return fit === null ? null : { id, modelInfo, fit, isDefault: id === row.default_model };
      }).filter((x): x is NonNullable<typeof x> => Boolean(x))
        .sort((a, b) => b.fit - a.fit || Number(b.isDefault) - Number(a.isDefault) || a.id.localeCompare(b.id));
      if (candidates.length) return { row, modelId: candidates[0]!.id, modelInfo: candidates[0]!.modelInfo };
    }
    return null;
  }

  /** Resolve provider, model, API key and thinking level atomically for a role (provider/model pairs never mix). */
  resolveForRole(role: 'assessment' | 'verifier' | 'retest' | 'planner' | 'validator' | 'chain_analyst' | 'impact_escalation' | 'reporter', task: { providerId: string | null; model: string; verifierProviderId: string | null; verifierModel: string; thinking: string }): ResolvedModel {
    const settings = this.settings.get();
    const roles = settings.agentRoles as Record<string, { providerId?: string; model?: string; thinking?: string }>;
    const roleCfg = roles[role] ?? { providerId: '', model: '', thinking: '' };
    const assessmentCfg = roles.assessment ?? { providerId: '', model: '', thinking: 'medium' };
    const verifierCfg = roles.verifier ?? { providerId: '', model: '', thinking: 'medium' };
    const highStakes = role === 'verifier' || role === 'validator' || role === 'chain_analyst' || role === 'impact_escalation';
    const fallbackCfg = highStakes ? (verifierCfg.providerId || verifierCfg.model ? verifierCfg : assessmentCfg) : assessmentCfg;
    let providerId = '';
    let modelId = '';
    let configThinking: string | undefined = roleCfg.thinking;
    if (role === 'assessment' || role === 'verifier') {
      const explicitProvider = (role === 'verifier' ? task.verifierProviderId : task.providerId) || '';
      const explicitModel = (role === 'verifier' ? task.verifierModel : task.model) || '';
      if (explicitProvider || explicitModel) {
        providerId = explicitProvider;
        modelId = explicitModel;
        configThinking = undefined;
      } else if (roleCfg.providerId || roleCfg.model) {
        providerId = roleCfg.providerId ?? '';
        modelId = roleCfg.model ?? '';
      } else if (fallbackCfg.providerId || fallbackCfg.model) {
        providerId = fallbackCfg.providerId ?? '';
        modelId = fallbackCfg.model ?? '';
      }
    } else if (role === 'retest') {
      if (roleCfg.providerId || roleCfg.model) { providerId = roleCfg.providerId ?? ''; modelId = roleCfg.model ?? ''; }
      else if (fallbackCfg.providerId || fallbackCfg.model) { providerId = fallbackCfg.providerId ?? ''; modelId = fallbackCfg.model ?? ''; }
      else { providerId = task.providerId ?? ''; modelId = task.model ?? ''; }
    } else if (roleCfg.providerId || roleCfg.model) {
      providerId = roleCfg.providerId ?? ''; modelId = roleCfg.model ?? '';
    } else if (fallbackCfg.providerId || fallbackCfg.model) {
      providerId = fallbackCfg.providerId ?? ''; modelId = fallbackCfg.model ?? '';
    } else if (task.providerId || task.model) {
      providerId = task.providerId ?? ''; modelId = task.model ?? '';
    }
    let row: ProviderRow | undefined;
    if (providerId) {
      row = this.repo.resolve(providerId) ?? this.repo.getRow(providerId);
      if (!row) throw new HttpError(400, `Provider ${providerId} not found`);
    } else {
      row = this.repo.listRows().find((p) => p.is_default) ?? this.repo.listRows()[0];
      if (!row) throw new HttpError(400, 'No AI provider configured. Add one under Providers / Settings.');
    }
    if (!modelId) modelId = row.default_model || this.firstModelId(row);
    if (!modelId) throw new HttpError(400, `No model selected for provider ${row.name}. Refresh models or enter a model ID.`);
    const apiKey = this.decryptKey(row);
    if (!apiKey) throw new HttpError(400, `Provider ${row.name} has no API key configured. Add a key under Providers.`);
    const models = safeParse<ModelInfo[]>(row.models_json, []);
    const modelInfo = models.find((m) => m.id === modelId) ?? { id: modelId, contextWindow: 128000, maxTokens: 16384, reasoning: false, input: ['text'] as ('text' | 'image')[], source: 'fallback' };
    const roleThinking = roleCfg.thinking || (highStakes ? (verifierCfg.thinking || assessmentCfg.thinking) : role === 'assessment' ? (task.thinking || assessmentCfg.thinking || 'medium') : (assessmentCfg.thinking || 'medium')) || 'medium';
    const thinking = configThinking || roleThinking;
    const rec = this.healthRecord(row.id);
    const attempt = this.canAttemptProvider(row.id);
    if (!attempt.allowed) {
      rec.failFastCount++;
      this.emitHealth(row.id);
      if (settings.providerFallbackEnabled !== false) {
        const fb = this.findFallbackModel(role, new Set([row.id]), new Set([row.base_url.replace(/\/+$/, '').toLowerCase()]), role === 'assessment' ? null : task.providerId);
        if (fb) {
          const fbKey = this.decryptKey(fb.row);
          const fbRec = this.healthRecord(fb.row.id);
          rec.fallbackCount++;
          fbRec.fallbackCount++;
          const fallbackFrom = { providerId: row.id, providerName: row.name, model: modelId, reason: attempt.reason ?? 'circuit open' };
          const resolved: ResolvedModel = { provider: fb.row, model: fb.modelId, modelInfo: fb.modelInfo, apiKey: fbKey, thinking, piProvider: piProviderId(fb.row.id), role: role as ResolvedModel['role'], fallbackFrom };
          this.emitHealth(fb.row.id);
          try { this.bus.emit('provider.fallback', { taskProviderId: task.providerId, role, from: fallbackFrom, to: { providerId: fb.row.id, providerName: fb.row.name, model: fb.modelId } }); } catch { /* best effort */ }
          return resolved;
        }
      }
      throw new HttpError(503, `Provider ${row.name} circuit is open (${attempt.reason ?? 'temporary failure'}); ${settings.providerFallbackEnabled !== false ? 'no healthy fallback provider with a compatible model is available' : 'fallback is disabled'}.`);
    }
    return { provider: row, model: modelId, modelInfo, apiKey, thinking, piProvider: piProviderId(row.id), role: role as ResolvedModel['role'] };
  }

  private async modelProbeRequest(input: { baseUrl: string; apiKey: string; model: string; body: Record<string, unknown>; timeoutMs?: number; attempts?: number }): Promise<{ ok: boolean; status: number | null; content: string; toolCalls: Array<{ name: string; arguments: string }>; usage: Record<string, unknown> | null; chunks: number; finishReason: string | null; latencyMs: number; attempts: number; error?: string; retryAfterMs?: number }> {
    const started = Date.now();
    const maxAttempts = Math.min(Math.max(input.attempts ?? 2, 1), 4);
    let lastError: string | undefined;
    let lastStatus: number | null = null;
    for (let attempt = 1; attempt <= maxAttempts; attempt++) {
      const url = normalizeBaseUrl(input.baseUrl) + '/chat/completions';
      try {
        const res = await fetch(url, {
          method: 'POST',
          headers: { 'content-type': 'application/json', accept: 'text/event-stream, application/json', authorization: `Bearer ${input.apiKey}` },
          body: JSON.stringify({ ...input.body, stream: true }),
          signal: AbortSignal.timeout(input.timeoutMs ?? 45000),
        });
        lastStatus = res.status;
        if (!res.ok) {
          const text = await res.text().catch(() => '');
          const detail = redactText(text.slice(0, 500), [input.apiKey]);
          lastError = `HTTP ${res.status}: ${detail}`;
          const retryable = res.status === 408 || res.status === 429 || res.status >= 500;
          if (retryable && attempt < maxAttempts) {
            const ra = Number(res.headers.get('retry-after'));
            const waitMs = Number.isFinite(ra) && ra > 0 ? Math.min(3000, ra * 1000) : Math.min(1500, 300 * attempt);
            await new Promise((r) => setTimeout(r, waitMs));
            continue;
          }
          return { ok: false, status: res.status, content: '', toolCalls: [], usage: null, chunks: 0, finishReason: null, latencyMs: Date.now() - started, attempts: attempt, error: lastError };
        }
        const ctype = String(res.headers.get('content-type') ?? '');
        const raw = await res.text();
        let content = '';
        let usage: Record<string, unknown> | null = null;
        let finishReason: string | null = null;
        let chunks = 0;
        const toolMap = new Map<number, { name: string; arguments: string }>();
        if (/text\/event-stream/i.test(ctype) || raw.startsWith('data:')) {
          for (const line of raw.split(/\r?\n/)) {
            if (!line.startsWith('data:')) continue;
            const payload = line.slice(5).trim();
            if (!payload || payload === '[DONE]') continue;
            try {
              const ev = JSON.parse(payload) as Record<string, any>;
              if (ev.usage) usage = ev.usage as Record<string, unknown>;
              const choice = ev.choices?.[0];
              if (!choice) continue;
              chunks++;
              if (choice.finish_reason) finishReason = String(choice.finish_reason);
              const delta = choice.delta ?? choice.message ?? {};
              if (typeof delta.content === 'string') content += delta.content;
              if (Array.isArray(delta.tool_calls)) {
                for (const tc of delta.tool_calls) {
                  const idx = Number(tc.index ?? 0);
                  const cur = toolMap.get(idx) ?? { name: '', arguments: '' };
                  if (tc.function?.name) cur.name += String(tc.function.name);
                  if (tc.function?.arguments) cur.arguments += String(tc.function.arguments);
                  toolMap.set(idx, cur);
                }
              }
            } catch { /* ignore malformed SSE line */ }
          }
        } else {
          const data = JSON.parse(raw) as Record<string, any>;
          if (data.usage) usage = data.usage as Record<string, unknown>;
          const choice = data.choices?.[0];
          if (choice) {
            finishReason = choice.finish_reason ?? null;
            content = String(choice.message?.content ?? '');
            if (Array.isArray(choice.message?.tool_calls)) for (const [i, tc] of choice.message.tool_calls.entries()) toolMap.set(i, { name: String(tc.function?.name ?? ''), arguments: String(tc.function?.arguments ?? '') });
          }
        }
        return { ok: true, status: res.status, content, toolCalls: [...toolMap.values()], usage, chunks, finishReason, latencyMs: Date.now() - started, attempts: attempt };
      } catch (err) {
        const e = err as Error;
        lastError = e.name === 'TimeoutError' ? `Timed out after ${Math.round((input.timeoutMs ?? 45000) / 1000)}s` : redactText(e.message, [input.apiKey]);
        if (attempt < maxAttempts) { await new Promise((r) => setTimeout(r, 300 * attempt)); continue; }
      }
    }
    return { ok: false, status: lastStatus, content: '', toolCalls: [], usage: null, chunks: 0, finishReason: null, latencyMs: Date.now() - started, attempts: maxAttempts, error: lastError ?? 'Probe failed' };
  }

  /** Live model integration probe: chat, streaming, tool calling, structured JSON, reasoning parameter and usage extraction. */
  async probe(idOrPrefix: string, opts: { model?: string; thinking?: string } = {}): Promise<Record<string, unknown>> {
    const row = this.resolveRow(idOrPrefix);
    if (row.api_type !== 'openai-completions') {
      return { ok: false, providerId: row.id, model: opts.model || row.default_model, message: `Live probe currently supports openai-completions-compatible providers; ${row.api_type} is configured through Pi's native wire adapter.`, steps: [] };
    }
    const apiKey = this.decryptKey(row);
    if (!apiKey) return { ok: false, providerId: row.id, model: opts.model || row.default_model, message: 'No API key configured', steps: [] };
    const model = String(opts.model || row.default_model || this.firstModelId(row) || '').trim();
    if (!model) return { ok: false, providerId: row.id, model, message: 'No model selected', steps: [] };
    const steps: Array<Record<string, unknown>> = [];
    const testedAt = nowIso();
    // 1. Chat + streaming basic.
    const chat = await this.modelProbeRequest({ baseUrl: row.base_url, apiKey, model, body: { model, messages: [{ role: 'user', content: 'Reply with exactly: DRIFT_PROBE_OK' }], max_tokens: 512, temperature: 0 } });
    steps.push({ name: 'chat_streaming', ok: chat.ok && chat.content.length > 0, status: chat.status, latencyMs: chat.latencyMs, attempts: chat.attempts, chunks: chat.chunks, contentPreview: redactText(chat.content).slice(0, 160), finishReason: chat.finishReason, usage: chat.usage, error: chat.error ?? null });
    // 2. Tool calling (forced single harmless echo tool).
    const toolRes = await this.modelProbeRequest({ baseUrl: row.base_url, apiKey, model, body: { model, messages: [{ role: 'user', content: 'Call the drift_probe_echo tool with text "hello". Do not answer in prose.' }], max_tokens: 64, temperature: 0, tools: [{ type: 'function', function: { name: 'drift_probe_echo', description: 'Echoes text back', parameters: { type: 'object', properties: { text: { type: 'string' } }, required: ['text'] } } }], tool_choice: { type: 'function', function: { name: 'drift_probe_echo' } } } });
    const echoCall = toolRes.toolCalls.find((t) => t.name === 'drift_probe_echo');
    steps.push({ name: 'tool_calling', ok: toolRes.ok && Boolean(echoCall), status: toolRes.status, latencyMs: toolRes.latencyMs, calls: toolRes.toolCalls, argumentsValidJson: echoCall ? (() => { try { JSON.parse(echoCall.arguments || '{}'); return true; } catch { return false; } })() : false, error: toolRes.error ?? null });
    // 3. Structured JSON response.
    const jsonRes = await this.modelProbeRequest({ baseUrl: row.base_url, apiKey, model, body: { model, messages: [{ role: 'user', content: 'Return JSON only: {"ok":true,"provider":"tokenrouter"}' }], max_tokens: 48, temperature: 0, response_format: { type: 'json_object' } } });
    let structuredOk = false; let parsedJson: unknown = null;
    if (jsonRes.ok) {
      try { parsedJson = JSON.parse(jsonRes.content.trim().replace(/^```json\s*/i, '').replace(/```$/, '').trim()); structuredOk = true; } catch { /* not valid json */ }
    }
    steps.push({ name: 'structured_json', ok: jsonRes.ok && structuredOk, status: jsonRes.status, parsed: parsedJson, error: jsonRes.error ?? (structuredOk ? null : 'Response was not valid JSON') });
    // 4. Reasoning/thinking parameter support (best-effort; unsupported parameter does not fail provider readiness).
    if (opts.thinking && opts.thinking !== 'off') {
      const reasonRes = await this.modelProbeRequest({ baseUrl: row.base_url, apiKey, model, body: { model, messages: [{ role: 'user', content: 'What is 2+2? Reply with the number only.' }], max_tokens: 16, reasoning_effort: opts.thinking } });
      steps.push({ name: 'reasoning_parameter', ok: reasonRes.ok, status: reasonRes.status, contentPreview: redactText(reasonRes.content).slice(0, 80), latencyMs: reasonRes.latencyMs, error: reasonRes.error ?? null });
    }
    const coreOk = chat.ok && chat.content.length > 0;
    const toolOk = toolRes.ok && Boolean(echoCall);
    const result = {
      ok: coreOk,
      providerId: row.id, providerName: row.name, model, apiType: row.api_type, testedAt,
      capabilities: { chat: coreOk, streaming: chat.ok && chat.chunks > 0, toolCalling: toolOk, structuredJson: jsonRes.ok && structuredOk, reasoningParameter: steps.find((s) => s.name === 'reasoning_parameter')?.ok ?? null },
      usage: chat.usage, latencyMs: chat.latencyMs, steps,
      message: coreOk ? `Model ${model} responded${toolOk ? ' with streaming and tool calling supported' : ' but tool calling was not confirmed'}${structuredOk ? '; JSON structured response supported' : ''}.` : `Model probe failed: ${chat.error ?? 'empty response'}`,
    };
    this.audit.add('operator', 'provider.probed', 'provider', row.id, { model, ok: coreOk, capabilities: result.capabilities });
    return result;
  }

  private firstModelId(row: ProviderRow): string {
    const models = safeParse<ModelInfo[]>(row.models_json, []);
    return models[0]?.id ?? '';
  }

  /** Write the models.json content Pi needs for a single run. The key stays in an env var. */
  piModelsConfig(resolved: ResolvedModel): Record<string, unknown> {
    const info = resolved.modelInfo;
    return {
      $schema: 'https://pi.dev/schemas/models.schema.json',
      providers: {
        [resolved.piProvider]: {
          name: resolved.provider.name,
          baseUrl: resolved.provider.base_url,
          api: resolved.provider.api_type,
          apiKey: '$DRIFT_LLM_KEY',
          models: [
            {
              id: resolved.model,
              name: info.name ?? resolved.model,
              reasoning: Boolean(info.reasoning),
              input: info.input?.length ? info.input : ['text'],
              cost: info.free ? { input: 0, output: 0, cacheRead: 0, cacheWrite: 0 } : info.pricing ? { input: info.pricing.input, output: info.pricing.output, cacheRead: info.pricing.cacheRead ?? info.pricing.input, cacheWrite: info.pricing.cacheWrite ?? info.pricing.input } : { input: 0, output: 0, cacheRead: 0, cacheWrite: 0 },
              contextWindow: info.contextWindow ?? 128000,
              maxTokens: info.maxTokens ?? 16384,
            },
          ],
        },
      },
    };
  }
}

export function piProviderId(id: string): string {
  return `drift-${id.replace(/[^a-zA-Z0-9-]/g, '-')}`;
}

export function normalizeModelInfo(input: unknown): ModelInfo | null {
  if (typeof input === 'string') {
    const id = input.trim();
    return id ? { id } : null;
  }
  if (!input || typeof input !== 'object') return null;
  const m = input as Record<string, unknown>;
  const id = String(m.id ?? '').trim();
  if (!id) return null;
  return {
    id,
    name: typeof m.name === 'string' ? m.name : undefined,
    contextWindow: Number.isFinite(Number(m.contextWindow)) && Number(m.contextWindow) > 0 ? Number(m.contextWindow) : undefined,
    maxTokens: Number.isFinite(Number(m.maxTokens)) && Number(m.maxTokens) > 0 ? Number(m.maxTokens) : undefined,
    reasoning: typeof m.reasoning === 'boolean' ? m.reasoning : undefined,
    input: Array.isArray(m.input) ? (m.input.filter((x) => x === 'text' || x === 'image') as ('text' | 'image')[]) : undefined,
    tags: Array.isArray(m.tags) ? m.tags.map(String) : undefined,
    supportedEndpoints: Array.isArray(m.supportedEndpoints) ? m.supportedEndpoints.map(String) : undefined,
    capabilities: m.capabilities && typeof m.capabilities === 'object' ? (() => {
      const raw = m.capabilities as Record<string, unknown>;
      const out: ModelCapabilities = {};
      for (const k of ['toolCalling', 'structuredJson', 'reasoning', 'streaming'] as const) if (typeof raw[k] === 'boolean') out[k] = raw[k] as boolean;
      return Object.keys(out).length ? out : undefined;
    })() : undefined,
    pricing: m.pricing && typeof m.pricing === 'object' ? {
      input: Number((m.pricing as Record<string, unknown>).input ?? 0), output: Number((m.pricing as Record<string, unknown>).output ?? 0),
      cacheRead: (m.pricing as Record<string, unknown>).cacheRead !== undefined ? Number((m.pricing as Record<string, unknown>).cacheRead) : undefined,
      cacheWrite: (m.pricing as Record<string, unknown>).cacheWrite !== undefined ? Number((m.pricing as Record<string, unknown>).cacheWrite) : undefined,
      source: (m.pricing as Record<string, unknown>).source as ModelInfo['pricing'] extends infer P ? P extends { source?: infer S } ? S : never : never,
    } : undefined,
    free: typeof m.free === 'boolean' ? m.free : undefined,
    source: typeof m.source === 'string' ? m.source : undefined,
  };
}
