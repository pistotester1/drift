import { Database } from '../db.js';
import { newId, nowIso } from '../crypto.js';
import { safeParse } from './settings.js';
import type { ImpactAssessment, Severity } from '../../shared/types.js';

interface Row { id: string; task_id: string; project_id: string; finding_id: string; chain_id: string | null; escalation_type: string; hypothesis: string; suggested_steps_json: string; status: ImpactAssessment['status']; tested_path_json: string | null; demonstrated_impact: string; additional_severity: Severity | null; reasoning: string; limitations: string; evidence_json: string; verification_session_id: string | null; created_at: string; updated_at: string; rank_score?: number; rationale_json?: string; }
function map(r: Row): ImpactAssessment {
  return { id: r.id, taskId: r.task_id, projectId: r.project_id, findingId: r.finding_id, chainId: r.chain_id, escalationType: r.escalation_type, hypothesis: r.hypothesis, suggestedSteps: safeParse<string[]>(r.suggested_steps_json, []), status: r.status, testedPath: safeParse<Record<string, unknown> | null>(r.tested_path_json, null), demonstratedImpact: r.demonstrated_impact, additionalSeverity: r.additional_severity, reasoning: r.reasoning, limitations: r.limitations, evidence: safeParse<Record<string, unknown>>(r.evidence_json, {}), verificationSessionId: r.verification_session_id, createdAt: r.created_at, updatedAt: r.updated_at, rankScore: Number(r.rank_score ?? 0), rationale: safeParse<string[]>(r.rationale_json ?? '[]', []) };
}
export class ImpactRepo {
  constructor(private readonly db: Database) {}
  create(input: { taskId: string; projectId: string; findingId: string; chainId?: string | null; escalationType: string; hypothesis: string; suggestedSteps?: string[]; rankScore?: number; rationale?: string[] }): ImpactAssessment {
    const id = newId('imp'); const ts = nowIso();
    this.db.run(`INSERT INTO impact_assessments(id, task_id, project_id, finding_id, chain_id, escalation_type, hypothesis, suggested_steps_json, status, created_at, updated_at, rank_score, rationale_json) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'proposed', ?, ?, ?, ?)`,
      id, input.taskId, input.projectId, input.findingId, input.chainId ?? null, input.escalationType.slice(0, 80), input.hypothesis.slice(0, 2000), JSON.stringify(input.suggestedSteps ?? []), ts, ts, Number(input.rankScore ?? 0), JSON.stringify(input.rationale ?? []));
    return this.get(id)!;
  }
  get(id: string): ImpactAssessment | undefined { const r = this.db.get<Row>(`SELECT * FROM impact_assessments WHERE id = ?`, id); return r ? map(r) : undefined; }
  resolve(taskId: string, idOrPrefix: string): ImpactAssessment | undefined {
    const exact = this.get(idOrPrefix); if (exact && exact.taskId === taskId) return exact;
    const rows = this.db.all<Row>(`SELECT * FROM impact_assessments WHERE task_id = ? AND id LIKE ? LIMIT 2`, taskId, `${idOrPrefix}%`);
    return rows.length === 1 ? map(rows[0]) : undefined;
  }
  getByTask(taskId: string): ImpactAssessment | undefined { const r = this.db.get<Row>(`SELECT * FROM impact_assessments WHERE task_id = ? ORDER BY created_at DESC LIMIT 1`, taskId); return r ? map(r) : undefined; }
  list(filter: { taskId?: string; findingId?: string; projectId?: string; status?: string; limit?: number; offset?: number } = {}): ImpactAssessment[] {
    const where: string[] = []; const params: (string | number)[] = [];
    if (filter.taskId) { where.push('task_id = ?'); params.push(filter.taskId); }
    if (filter.findingId) { where.push('finding_id = ?'); params.push(filter.findingId); }
    if (filter.projectId) { where.push('project_id = ?'); params.push(filter.projectId); }
    if (filter.status) { where.push('status = ?'); params.push(filter.status); }
    const limit = Math.min(Math.max(filter.limit ?? 200, 1), 500);
    const offset = Math.max(filter.offset ?? 0, 0);
    return this.db.all<Row>(`SELECT * FROM impact_assessments ${where.length ? 'WHERE ' + where.join(' AND ') : ''} ORDER BY created_at DESC, id DESC LIMIT ? OFFSET ?`, ...params, limit, offset).map(map);
  }

  listAll(filter: { taskId?: string; findingId?: string; projectId?: string; status?: string } = {}, opts: { batchSize?: number; maxRows?: number } = {}): { items: ImpactAssessment[]; complete: boolean; totalScanned: number } {
    const batchSize = Math.min(Math.max(opts.batchSize ?? 500, 1), 500);
    const maxRows = Math.max(1, opts.maxRows ?? 10000);
    const items: ImpactAssessment[] = [];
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
  update(id: string, patch: Partial<Pick<ImpactAssessment, 'status' | 'testedPath' | 'demonstratedImpact' | 'additionalSeverity' | 'reasoning' | 'limitations' | 'evidence' | 'verificationSessionId'>>): ImpactAssessment | undefined {
    const cur = this.get(id); if (!cur) return undefined;
    const n = { ...cur, ...patch };
    this.db.run(`UPDATE impact_assessments SET status = ?, tested_path_json = ?, demonstrated_impact = ?, additional_severity = ?, reasoning = ?, limitations = ?, evidence_json = ?, verification_session_id = ?, updated_at = ? WHERE id = ?`,
      n.status, n.testedPath ? JSON.stringify(n.testedPath) : null, n.demonstratedImpact, n.additionalSeverity, n.reasoning, n.limitations, JSON.stringify(n.evidence ?? {}), n.verificationSessionId ?? null, nowIso(), id);
    return this.get(id);
  }
}
