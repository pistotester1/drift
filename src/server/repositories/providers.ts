import type { ApiType, ModelInfo, ProviderKind, ProviderPublic } from '../../shared/types.js';
import { Database } from '../db.js';
import { newId, nowIso } from '../crypto.js';
import { safeParse } from './settings.js';

export interface ProviderRow {
  id: string;
  name: string;
  kind: ProviderKind;
  base_url: string;
  api_type: ApiType;
  api_key_encrypted: string | null;
  key_hint: string;
  models_json: string;
  default_model: string;
  is_default: number;
  last_tested_at: string | null;
  last_test_ok: number | null;
  last_test_message: string;
  created_at: string;
  updated_at: string;
}

export interface ProviderUpdate {
  name?: string;
  kind?: ProviderKind;
  baseUrl?: string;
  apiType?: ApiType;
  apiKeyEncrypted?: string | null;
  keyHint?: string;
  models?: ModelInfo[];
  defaultModel?: string;
  isDefault?: boolean;
  lastTestedAt?: string | null;
  lastTestOk?: boolean | null;
  lastTestMessage?: string;
}

export class ProviderRepo {
  constructor(private readonly db: Database) {}

  listRows(): ProviderRow[] {
    return this.db.all<ProviderRow>(`SELECT * FROM providers ORDER BY is_default DESC, name COLLATE NOCASE ASC`);
  }

  getRow(id: string): ProviderRow | undefined {
    return this.db.get<ProviderRow>(`SELECT * FROM providers WHERE id = ?`, id);
  }

  resolve(idOrPrefix: string): ProviderRow | undefined {
    const exact = this.getRow(idOrPrefix);
    if (exact) return exact;
    const rows = this.db.all<ProviderRow>(`SELECT * FROM providers WHERE id LIKE ? LIMIT 2`, `${idOrPrefix}%`);
    return rows.length === 1 ? rows[0] : undefined;
  }

  create(input: { name: string; kind: ProviderKind; baseUrl: string; apiType: ApiType; apiKeyEncrypted?: string | null; keyHint?: string; models?: ModelInfo[]; defaultModel?: string; isDefault?: boolean }): ProviderRow {
    const id = newId('prv');
    const ts = nowIso();
    const existing = this.db.get<{ c: number }>(`SELECT COUNT(*) AS c FROM providers`);
    const isDefault = input.isDefault || !existing || existing.c === 0 ? 1 : 0;
    if (isDefault) this.db.run(`UPDATE providers SET is_default = 0`);
    this.db.run(
      `INSERT INTO providers(id, name, kind, base_url, api_type, api_key_encrypted, key_hint, models_json, default_model, is_default, created_at, updated_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      id,
      input.name,
      input.kind,
      input.baseUrl,
      input.apiType,
      input.apiKeyEncrypted ?? null,
      input.keyHint ?? '',
      JSON.stringify(input.models ?? []),
      input.defaultModel ?? '',
      isDefault,
      ts,
      ts,
    );
    return this.getRow(id)!;
  }

  update(id: string, patch: ProviderUpdate): ProviderRow | undefined {
    const sets: string[] = [];
    const vals: (string | number | null)[] = [];
    const add = (col: string, val: string | number | null) => {
      sets.push(`${col} = ?`);
      vals.push(val);
    };
    if (patch.name !== undefined) add('name', patch.name);
    if (patch.kind !== undefined) add('kind', patch.kind);
    if (patch.baseUrl !== undefined) add('base_url', patch.baseUrl);
    if (patch.apiType !== undefined) add('api_type', patch.apiType);
    if (patch.apiKeyEncrypted !== undefined) add('api_key_encrypted', patch.apiKeyEncrypted);
    if (patch.keyHint !== undefined) add('key_hint', patch.keyHint);
    if (patch.models !== undefined) add('models_json', JSON.stringify(patch.models));
    if (patch.defaultModel !== undefined) add('default_model', patch.defaultModel);
    if (patch.lastTestedAt !== undefined) add('last_tested_at', patch.lastTestedAt);
    if (patch.lastTestOk !== undefined) add('last_test_ok', patch.lastTestOk === null ? null : patch.lastTestOk ? 1 : 0);
    if (patch.lastTestMessage !== undefined) add('last_test_message', patch.lastTestMessage);
    if (patch.isDefault !== undefined) {
      if (patch.isDefault) this.db.run(`UPDATE providers SET is_default = 0`);
      add('is_default', patch.isDefault ? 1 : 0);
    }
    add('updated_at', nowIso());
    vals.push(id);
    this.db.run(`UPDATE providers SET ${sets.join(', ')} WHERE id = ?`, ...vals);
    return this.getRow(id);
  }

  setDefault(id: string): void {
    this.db.transaction(() => {
      this.db.run(`UPDATE providers SET is_default = 0`);
      this.db.run(`UPDATE providers SET is_default = 1, updated_at = ? WHERE id = ?`, nowIso(), id);
    });
  }

  delete(id: string): void {
    const row = this.getRow(id);
    this.db.run(`DELETE FROM providers WHERE id = ?`, id);
    if (row?.is_default) {
      const next = this.db.get<{ id: string }>(`SELECT id FROM providers ORDER BY created_at ASC LIMIT 1`);
      if (next) this.db.run(`UPDATE providers SET is_default = 1 WHERE id = ?`, next.id);
    }
  }

  count(): { total: number; configured: number } {
    const r = this.db.get<{ total: number; configured: number }>(
      `SELECT COUNT(*) AS total, SUM(CASE WHEN api_key_encrypted IS NOT NULL AND api_key_encrypted != '' THEN 1 ELSE 0 END) AS configured FROM providers`,
    );
    return { total: Number(r?.total ?? 0), configured: Number(r?.configured ?? 0) };
  }
}

export function providerToPublic(row: ProviderRow): ProviderPublic {
  return {
    id: row.id,
    name: row.name,
    kind: row.kind,
    baseUrl: row.base_url,
    apiType: row.api_type,
    hasKey: Boolean(row.api_key_encrypted),
    keyHint: row.key_hint || '',
    models: safeParse<ModelInfo[]>(row.models_json, []),
    defaultModel: row.default_model || '',
    isDefault: Boolean(row.is_default),
    lastTestedAt: row.last_tested_at,
    lastTestOk: row.last_test_ok === null ? null : Boolean(row.last_test_ok),
    lastTestMessage: row.last_test_message,
    createdAt: row.created_at,
    updatedAt: row.updated_at,
  };
}
