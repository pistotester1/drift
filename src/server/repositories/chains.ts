import { Database } from '../db.js';
import { newId, nowIso } from '../crypto.js';
import { safeParse } from './settings.js';
import type { Chain, ChainComponent, Confidence, Severity } from '../../shared/types.js';

interface Row { id: string; task_id: string; project_id: string; title: string; description: string; hypothesis: string; status: Chain['status']; severity: Severity; confidence: Confidence; combined_impact: string; prerequisites_json: string; sequence_json: string; test_steps_json: string; evidence_json: string; verification_session_id: string | null; reasoning: string; limitations: string; created_at: string; updated_at: string; verified_at: string | null; rank_score?: number; rationale_json?: string; relations_json?: string; }
function map(r: Row, components: string[]): Chain {
  return { id: r.id, taskId: r.task_id, projectId: r.project_id, title: r.title, description: r.description, hypothesis: r.hypothesis, status: r.status, severity: r.severity, confidence: r.confidence, combinedImpact: r.combined_impact, prerequisites: safeParse<string[]>(r.prerequisites_json, []), sequence: safeParse<Array<Record<string, unknown>>>(r.sequence_json, []), testSteps: safeParse<Array<{ method?: string; url: string; note?: string }>>(r.test_steps_json, []), componentFindingIds: components, evidence: safeParse<Record<string, unknown>>(r.evidence_json, {}), verificationSessionId: r.verification_session_id, reasoning: r.reasoning, limitations: r.limitations, createdAt: r.created_at, updatedAt: r.updated_at, verifiedAt: r.verified_at, rankScore: Number(r.rank_score ?? 0), rationale: safeParse<string[]>(r.rationale_json ?? '[]', []), relations: safeParse<Array<Record<string, unknown>>>(r.relations_json ?? '[]', []) };
}
export interface ChainCreate { taskId: string; projectId: string; title: string; description?: string; hypothesis: string; severity?: Severity; confidence?: Confidence; combinedImpact?: string; prerequisites?: string[]; sequence?: Array<Record<string, unknown>>; testSteps?: Array<{ method?: string; url: string; note?: string }>; componentFindingIds: string[]; status?: Chain['status']; rankScore?: number; rationale?: string[]; relations?: Array<Record<string, unknown>>; }
export class ChainRepo {
  constructor(private readonly db: Database) {}
  private components(chainId: string): string[] { return this.db.all<{ finding_id: string }>(`SELECT finding_id FROM chain_components WHERE chain_id = ? ORDER BY sequence_order`, chainId).map((r) => r.finding_id); }
  create(input: ChainCreate): Chain {
    const id = newId('chn'); const ts = nowIso();
    this.db.transaction(() => {
      this.db.run(`INSERT INTO chains(id, task_id, project_id, title, description, hypothesis, status, severity, confidence, combined_impact, prerequisites_json, sequence_json, test_steps_json, created_at, updated_at, rank_score, rationale_json, relations_json) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
        id, input.taskId, input.projectId, input.title.slice(0, 240), (input.description ?? '').slice(0, 4000), input.hypothesis.slice(0, 4000), input.status ?? 'proposed', input.severity ?? 'high', input.confidence ?? 'medium', (input.combinedImpact ?? '').slice(0, 3000), JSON.stringify(input.prerequisites ?? []), JSON.stringify(input.sequence ?? []), JSON.stringify(input.testSteps ?? []), ts, ts, Number(input.rankScore ?? 0), JSON.stringify(input.rationale ?? []), JSON.stringify(input.relations ?? []));
      input.componentFindingIds.forEach((fid, i) => this.db.run(`INSERT OR IGNORE INTO chain_components(chain_id, finding_id, role_in_chain, sequence_order) VALUES (?, ?, 'component', ?)`, id, fid, i));
    });
    return this.get(id)!;
  }
  get(id: string): Chain | undefined { const r = this.db.get<Row>(`SELECT * FROM chains WHERE id = ?`, id); return r ? map(r, this.components(id)) : undefined; }
  resolve(taskIdOrProject: string, idOrPrefix: string): Chain | undefined {
    const exact = this.get(idOrPrefix); if (exact) return exact;
    const rows = this.db.all<{ id: string }>(`SELECT id FROM chains WHERE (task_id = ? OR project_id = ?) AND id LIKE ? LIMIT 2`, taskIdOrProject, taskIdOrProject, `${idOrPrefix}%`);
    return rows.length === 1 ? this.get(rows[0].id) : undefined;
  }
  list(filter: { taskId?: string; projectId?: string; status?: string; limit?: number; offset?: number } = {}): Chain[] {
    const where: string[] = []; const params: (string | number)[] = [];
    if (filter.taskId) { where.push('task_id = ?'); params.push(filter.taskId); }
    if (filter.projectId) { where.push('project_id = ?'); params.push(filter.projectId); }
    if (filter.status) { where.push('status = ?'); params.push(filter.status); }
    const limit = Math.min(Math.max(filter.limit ?? 200, 1), 500);
    const offset = Math.max(filter.offset ?? 0, 0);
    return this.db.all<Row>(`SELECT * FROM chains ${where.length ? 'WHERE ' + where.join(' AND ') : ''} ORDER BY created_at DESC, id DESC LIMIT ? OFFSET ?`, ...params, limit, offset).map((r) => map(r, this.components(r.id)));
  }

  listAll(filter: { taskId?: string; projectId?: string; status?: string } = {}, opts: { batchSize?: number; maxRows?: number } = {}): { items: Chain[]; complete: boolean; totalScanned: number } {
    const batchSize = Math.min(Math.max(opts.batchSize ?? 500, 1), 500);
    const maxRows = Math.max(1, opts.maxRows ?? 10000);
    const items: Chain[] = [];
    let offset = 0;
    while (items.length < maxRows) {
      const batch = this.list({ ...filter, limit: batchSize, offset });
      items.push(...batch.slice(0, maxRows - items.length));
      offset += batch.length;
      if (batch.length < batchSize) return { items, complete: true, totalScanned: items.length };
      if (offset >= maxRows) break;
    }
    return { items, complete: false, totalScanned: items.length };
  }
  componentsDetailed(chainId: string): ChainComponent[] { return this.db.all<ChainComponent>(`SELECT chain_id AS chainId, finding_id AS findingId, role_in_chain AS roleInChain, sequence_order AS sequenceOrder FROM chain_components WHERE chain_id = ? ORDER BY sequence_order`, chainId); }
  update(id: string, patch: Partial<Pick<Chain, 'title' | 'description' | 'hypothesis' | 'status' | 'severity' | 'confidence' | 'combinedImpact' | 'prerequisites' | 'sequence' | 'testSteps' | 'evidence' | 'verificationSessionId' | 'reasoning' | 'limitations' | 'verifiedAt' | 'rankScore' | 'rationale' | 'relations'>>): Chain | undefined {
    const cur = this.get(id); if (!cur) return undefined;
    const n = { ...cur };
    for (const [k, v] of Object.entries(patch)) if (v !== undefined) (n as unknown as Record<string, unknown>)[k] = v;
    this.db.run(`UPDATE chains SET title = ?, description = ?, hypothesis = ?, status = ?, severity = ?, confidence = ?, combined_impact = ?, prerequisites_json = ?, sequence_json = ?, test_steps_json = ?, evidence_json = ?, verification_session_id = ?, reasoning = ?, limitations = ?, verified_at = ?, rank_score = ?, rationale_json = ?, relations_json = ?, updated_at = ? WHERE id = ?`,
      n.title, n.description, n.hypothesis, n.status, n.severity, n.confidence, n.combinedImpact, JSON.stringify(n.prerequisites ?? []), JSON.stringify(n.sequence ?? []), JSON.stringify(n.testSteps ?? []), JSON.stringify(n.evidence ?? {}), n.verificationSessionId ?? null, n.reasoning, n.limitations, n.verifiedAt ?? null, Number(n.rankScore ?? 0), JSON.stringify(n.rationale ?? []), JSON.stringify(n.relations ?? []), nowIso(), id);
    return this.get(id);
  }
}
