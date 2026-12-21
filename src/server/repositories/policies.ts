import { Database } from '../db.js';
import { newId, nowIso, sha256 } from '../crypto.js';
import { safeParse } from './settings.js';
import type { PolicyRecord, PolicyRules } from '../../shared/types.js';

export function emptyPolicyRules(): PolicyRules {
  return { includedAssets: [], excludedAssets: [], wildcards: [], ports: [], paths: [], allowedCategories: [], excludedCategories: [], restrictions: [], rateLimits: '', authRequirements: '', reportingRequirements: '', safeHarbor: false, notes: '' };
}
interface Row { id: string; project_id: string | null; target: string; source_type: PolicyRecord['sourceType']; source_url: string; source_title: string; retrieved_at: string; version: string; raw_text: string; rules_json: string; status: PolicyRecord['status']; hash: string; citations_json: string; created_at: string; }
function map(r: Row): PolicyRecord {
  return { id: r.id, projectId: r.project_id, target: r.target, sourceType: r.source_type, sourceUrl: r.source_url, sourceTitle: r.source_title, retrievedAt: r.retrieved_at, version: r.version, rawText: r.raw_text, rules: safeParse<PolicyRules>(r.rules_json, emptyPolicyRules()), status: r.status, hash: r.hash, citations: safeParse<PolicyRecord['citations']>(r.citations_json, []), createdAt: r.created_at };
}
export class PolicyRepo {
  constructor(private readonly db: Database) {}
  create(input: { projectId?: string | null; target: string; sourceType?: PolicyRecord['sourceType']; sourceUrl?: string; sourceTitle?: string; rawText: string; rules: PolicyRules; status?: PolicyRecord['status']; citations?: PolicyRecord['citations']; version?: string }): PolicyRecord {
    const id = newId('pol'); const ts = nowIso();
    this.db.run(`INSERT INTO policies(id, project_id, target, source_type, source_url, source_title, retrieved_at, version, raw_text, rules_json, status, hash, citations_json, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      id, input.projectId ?? null, input.target.slice(0, 300), input.sourceType ?? 'manual', (input.sourceUrl ?? '').slice(0, 1000), (input.sourceTitle ?? '').slice(0, 300), ts, input.version ?? '1', input.rawText.slice(0, 200000), JSON.stringify(input.rules), input.status ?? 'unverified', sha256(input.rawText + JSON.stringify(input.rules)), JSON.stringify(input.citations ?? []), ts);
    return this.get(id)!;
  }
  get(id: string): PolicyRecord | undefined { const r = this.db.get<Row>(`SELECT * FROM policies WHERE id = ?`, id); return r ? map(r) : undefined; }
  resolve(idOrPrefix: string): PolicyRecord | undefined {
    const exact = this.get(idOrPrefix); if (exact) return exact;
    const rows = this.db.all<{ id: string }>(`SELECT id FROM policies WHERE id LIKE ? LIMIT 2`, `${idOrPrefix}%`);
    return rows.length === 1 ? this.get(rows[0].id) : undefined;
  }
  list(filter: { projectId?: string; target?: string; limit?: number } = {}): PolicyRecord[] {
    const where: string[] = []; const params: (string | number)[] = [];
    if (filter.projectId) { where.push('project_id = ?'); params.push(filter.projectId); }
    if (filter.target) { where.push('target LIKE ?'); params.push(`%${filter.target}%`); }
    return this.db.all<Row>(`SELECT * FROM policies ${where.length ? 'WHERE ' + where.join(' AND ') : ''} ORDER BY created_at DESC LIMIT ?`, ...params, Math.min(Math.max(filter.limit ?? 100, 1), 300)).map(map);
  }
  update(id: string, patch: Partial<Pick<PolicyRecord, 'status' | 'rules' | 'rawText' | 'projectId'>>): PolicyRecord | undefined {
    const cur = this.get(id); if (!cur) return undefined;
    const status = patch.status ?? cur.status;
    const rules = patch.rules ?? cur.rules;
    const rawText = patch.rawText ?? cur.rawText;
    const projectId = patch.projectId !== undefined ? patch.projectId : cur.projectId;
    this.db.run(`UPDATE policies SET project_id = ?, raw_text = ?, rules_json = ?, status = ?, hash = ? WHERE id = ?`, projectId ?? null, rawText, JSON.stringify(rules), status, sha256(rawText + JSON.stringify(rules)), id);
    return this.get(id);
  }
  delete(id: string): boolean { return this.db.run(`DELETE FROM policies WHERE id = ?`, id).changes > 0; }
}
