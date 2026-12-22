import { Database } from '../db.js';
import { newId, nowIso } from '../crypto.js';
import { safeParse } from './settings.js';
import type { PromotionRetest, RetestVerdict } from '../../shared/types.js';

interface Row { id: string; finding_id: string; task_id: string; attempt: number; status: PromotionRetest['status']; verdict: RetestVerdict | null; summary: string; reasoning: string; evidence_json: string; comparison_json: string | null; session_id: string | null; run_id: string | null; error: string; created_at: string; completed_at: string | null; }
function map(r: Row): PromotionRetest {
  return { id: r.id, findingId: r.finding_id, taskId: r.task_id, attempt: Number(r.attempt), status: r.status, verdict: r.verdict, summary: r.summary, reasoning: r.reasoning, evidence: safeParse<Record<string, unknown>>(r.evidence_json, {}), comparison: safeParse<Record<string, unknown> | null>(r.comparison_json, null), sessionId: r.session_id, runId: r.run_id ?? null, error: r.error, createdAt: r.created_at, completedAt: r.completed_at };
}
export class PromotionRetestRepo {
  constructor(private readonly db: Database) {}
  create(input: { findingId: string; taskId: string; sessionId?: string | null; runId?: string | null }): PromotionRetest {
    const id = newId('pmr'); const ts = nowIso();
    const prev = this.db.get<{ c: number }>(`SELECT COUNT(*) AS c FROM promotion_retests WHERE finding_id = ?`, input.findingId);
    const attempt = Number(prev?.c ?? 0) + 1;
    this.db.run(`INSERT INTO promotion_retests(id, finding_id, task_id, attempt, status, session_id, run_id, created_at) VALUES (?, ?, ?, ?, 'running', ?, ?, ?)`, id, input.findingId, input.taskId, attempt, input.sessionId ?? null, input.runId ?? null, ts);
    return this.get(id)!;
  }
  get(id: string): PromotionRetest | undefined { const r = this.db.get<Row>(`SELECT * FROM promotion_retests WHERE id = ?`, id); return r ? map(r) : undefined; }
  resolve(taskId: string, idOrPrefix: string): PromotionRetest | undefined {
    const exact = this.get(idOrPrefix); if (exact && exact.taskId === taskId) return exact;
    const rows = this.db.all<Row>(`SELECT * FROM promotion_retests WHERE task_id = ? AND id LIKE ? LIMIT 2`, taskId, `${idOrPrefix}%`);
    return rows.length === 1 ? map(rows[0]) : undefined;
  }
  getByTask(taskId: string): PromotionRetest | undefined { const r = this.db.get<Row>(`SELECT * FROM promotion_retests WHERE task_id = ? ORDER BY created_at DESC LIMIT 1`, taskId); return r ? map(r) : undefined; }
  listForFinding(findingId: string): PromotionRetest[] { return this.db.all<Row>(`SELECT * FROM promotion_retests WHERE finding_id = ? ORDER BY attempt DESC`, findingId).map(map); }
  listForTask(taskId: string): PromotionRetest[] { return this.db.all<Row>(`SELECT * FROM promotion_retests WHERE task_id = ? ORDER BY created_at DESC LIMIT 500`, taskId).map(map); }
  update(id: string, patch: { status?: PromotionRetest['status']; verdict?: RetestVerdict | null; summary?: string; reasoning?: string; evidence?: Record<string, unknown>; comparison?: Record<string, unknown> | null; error?: string; completedAt?: string | null; sessionId?: string | null; runId?: string | null }): PromotionRetest | undefined {
    const cur = this.get(id); if (!cur) return undefined;
    const n = { ...cur };
    for (const [k, v] of Object.entries(patch)) if (v !== undefined) (n as unknown as Record<string, unknown>)[k] = v;
    this.db.run(`UPDATE promotion_retests SET status = ?, verdict = ?, summary = ?, reasoning = ?, evidence_json = ?, comparison_json = ?, error = ?, completed_at = ?, session_id = ?, run_id = ? WHERE id = ?`,
      n.status, n.verdict, n.summary, n.reasoning, JSON.stringify(n.evidence ?? {}), n.comparison ? JSON.stringify(n.comparison) : null, n.error, n.completedAt ?? (n.status === 'running' ? null : nowIso()), n.sessionId ?? null, n.runId ?? null, id);
    return this.get(id);
  }

  /** Mark any in-flight promotion retests interrupted by process shutdown/restart; their old run/session evidence can never be reused. */
  failInterrupted(reason = 'Interrupted by server restart; old promotion retest run cannot be reused'): PromotionRetest[] {
    const running = this.db.all<Row>(`SELECT * FROM promotion_retests WHERE status = 'running' ORDER BY created_at ASC`).map(map);
    for (const p of running) {
      this.update(p.id, { status: 'failed', verdict: 'inconclusive', error: reason.slice(0, 500), summary: 'Promotion retest interrupted before completion', completedAt: nowIso() });
    }
    return running;
  }
}

interface LifecycleRow { id: string; finding_id: string; task_id: string; stage: string; decision: string; details_json: string; actor: string; created_at: string; }
export class LifecycleEventRepo {
  constructor(private readonly db: Database) {}
  add(input: { findingId: string; taskId: string; stage: string; decision: string; details?: Record<string, unknown>; actor?: string }): void {
    this.db.run(`INSERT INTO finding_lifecycle_events(id, finding_id, task_id, stage, decision, details_json, actor, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
      newId('lce'), input.findingId, input.taskId, input.stage, input.decision, JSON.stringify(input.details ?? {}), input.actor ?? 'system', nowIso());
  }
  list(findingId: string, limit = 100): Array<{ id: string; findingId: string; taskId: string; stage: string; decision: string; details: Record<string, unknown>; actor: string; createdAt: string }> {
    return this.db.all<LifecycleRow>(`SELECT * FROM finding_lifecycle_events WHERE finding_id = ? ORDER BY created_at DESC LIMIT ?`, findingId, limit).map((r) => ({ id: r.id, findingId: r.finding_id, taskId: r.task_id, stage: r.stage, decision: r.decision, details: safeParse<Record<string, unknown>>(r.details_json, {}), actor: r.actor, createdAt: r.created_at }));
  }
  listForTask(taskId: string, limit = 300): Array<{ id: string; findingId: string; taskId: string; stage: string; decision: string; details: Record<string, unknown>; actor: string; createdAt: string }> {
    return this.db.all<LifecycleRow>(`SELECT * FROM finding_lifecycle_events WHERE task_id = ? ORDER BY created_at DESC LIMIT ?`, taskId, limit).map((r) => ({ id: r.id, findingId: r.finding_id, taskId: r.task_id, stage: r.stage, decision: r.decision, details: safeParse<Record<string, unknown>>(r.details_json, {}), actor: r.actor, createdAt: r.created_at }));
  }
}
