import { Database } from '../db.js';
import { newId, nowIso } from '../crypto.js';
import { safeParse } from './settings.js';
import type { PlannerCycle } from '../../shared/types.js';

interface CycleRow {
  id: string; task_id: string; trigger: string; round: number; mode: PlannerCycle['mode']; model: string;
  prompt_version_id: string | null; summary: string; decisions_json: string; selected_json: string; scores_json: string;
  tokens_in: number; tokens_out: number; cost: number; duration_ms: number; created_at: string;
}
function map(r: CycleRow): PlannerCycle {
  return {
    id: r.id, taskId: r.task_id, trigger: r.trigger, round: Number(r.round), mode: r.mode, model: r.model,
    promptVersionId: r.prompt_version_id, summary: r.summary,
    decisions: safeParse<Array<Record<string, unknown>>>(r.decisions_json, []),
    selected: safeParse<Array<Record<string, unknown>>>(r.selected_json, []),
    scores: safeParse<Array<Record<string, unknown>>>(r.scores_json, []),
    tokensIn: Number(r.tokens_in), tokensOut: Number(r.tokens_out), cost: Number(r.cost), durationMs: Number(r.duration_ms), createdAt: r.created_at,
  };
}

export class PlannerCycleRepo {
  constructor(private readonly db: Database) {}
  nextRound(taskId: string): number {
    const r = this.db.get<{ m: number | null }>(`SELECT MAX(round) AS m FROM planner_cycles WHERE task_id = ?`, taskId);
    return Number(r?.m ?? 0) + 1;
  }
  create(input: { taskId: string; trigger: string; round?: number; mode?: PlannerCycle['mode']; model?: string; promptVersionId?: string | null; summary?: string; decisions?: Array<Record<string, unknown>>; selected?: Array<Record<string, unknown>>; scores?: Array<Record<string, unknown>>; tokensIn?: number; tokensOut?: number; cost?: number; durationMs?: number }): PlannerCycle {
    const id = newId('plc'); const ts = nowIso();
    const round = input.round ?? this.nextRound(input.taskId);
    this.db.run(
      `INSERT INTO planner_cycles(id, task_id, trigger, round, mode, model, prompt_version_id, summary, decisions_json, selected_json, scores_json, tokens_in, tokens_out, cost, duration_ms, created_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      id, input.taskId, input.trigger, round, input.mode ?? 'deterministic', input.model ?? '', input.promptVersionId ?? null,
      (input.summary ?? '').slice(0, 4000), JSON.stringify(input.decisions ?? []), JSON.stringify(input.selected ?? []), JSON.stringify(input.scores ?? []),
      Math.max(0, Math.round(input.tokensIn ?? 0)), Math.max(0, Math.round(input.tokensOut ?? 0)), Number(input.cost ?? 0), Math.max(0, Math.round(input.durationMs ?? 0)), ts,
    );
    return this.get(id)!;
  }
  get(id: string): PlannerCycle | undefined { const r = this.db.get<CycleRow>(`SELECT * FROM planner_cycles WHERE id = ?`, id); return r ? map(r) : undefined; }
  list(taskId: string, limit = 50): PlannerCycle[] {
    return this.db.all<CycleRow>(`SELECT * FROM planner_cycles WHERE task_id = ? ORDER BY round DESC, created_at DESC LIMIT ?`, taskId, Math.min(Math.max(limit, 1), 300)).map(map);
  }
  count(taskId: string): number { return Number(this.db.get<{ c: number }>(`SELECT COUNT(*) AS c FROM planner_cycles WHERE task_id = ?`, taskId)?.c ?? 0); }
}
