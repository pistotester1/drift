import type { ApiType, ModelInfo, ProviderKind, ProviderPublic, ProviderTestResult } from '../../shared/types.js';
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
    push({
      id,
      name: typeof name === 'string' && name !== id ? name : undefined,
      contextWindow: Number.isFinite(ctx) && ctx > 0 ? ctx : undefined,
      maxTokens: Number.isFinite(maxOut) && maxOut > 0 ? maxOut : undefined,
      reasoning: /(^|[-_/])(o1|o3|o4|r1|reasoning|thinking)([-_/]|$)/.test(idLower) || undefined,
      input,
      source: 'live',
    });
  }
  return out;
}

export class ProviderService {
  readonly repo: ProviderRepo;
  private readonly box: SecretBox;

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

  /** Resolve provider, model, API key and thinking level for a task role. */
  resolveForRole(role: 'assessment' | 'verifier' | 'retest', task: { providerId: string | null; model: string; verifierProviderId: string | null; verifierModel: string; thinking: string }): ResolvedModel {
    const settings = this.settings.get();
    let providerId: string | null = null;
    let modelId = '';
    let thinking = task.thinking || 'medium';
    const explicitProvider = role === 'verifier' ? task.verifierProviderId : task.providerId;
    const explicitModel = role === 'verifier' ? task.verifierModel : task.model;
    const roleCfg = settings.agentRoles[role];
    const fallbackCfg = role === 'retest' ? settings.agentRoles.assessment : role === 'verifier' ? settings.agentRoles.assessment : null;
    providerId = explicitProvider || roleCfg.providerId || (role === 'retest' ? settings.agentRoles.assessment.providerId : '') || null;
    modelId = explicitModel || '';
    if (!modelId && roleCfg.model && (!roleCfg.providerId || roleCfg.providerId === providerId) && !(explicitProvider && explicitProvider !== roleCfg.providerId)) {
      modelId = roleCfg.model;
      if (!explicitProvider && roleCfg.thinking) thinking = roleCfg.thinking;
    }
    if (!modelId && fallbackCfg?.model && (!fallbackCfg.providerId || fallbackCfg.providerId === providerId)) {
      modelId = fallbackCfg.model;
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
    return { provider: row, model: modelId, modelInfo, apiKey, thinking, piProvider: piProviderId(row.id), role };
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
          apiKey: '$PROOFHOUND_LLM_KEY',
          models: [
            {
              id: resolved.model,
              name: info.name ?? resolved.model,
              reasoning: Boolean(info.reasoning),
              input: info.input?.length ? info.input : ['text'],
              cost: { input: 0, output: 0, cacheRead: 0, cacheWrite: 0 },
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
  return `ph-${id.replace(/[^a-zA-Z0-9-]/g, '-')}`;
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
    source: typeof m.source === 'string' ? m.source : undefined,
  };
}
