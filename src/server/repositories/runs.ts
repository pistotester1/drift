import { Database } from '../db.js';
import { newId, nowIso } from '../crypto.js';
import { safeParse } from './settings.js';
import type { TaskRun, RunKind, RunStatus } from '../../shared/types.js';

interface RunRow {
  id: string;
  task_id: string;
  role: RunKind;
  agent_name: string;
  specialist_type: string;
  finding_id: string | null;
  provider_id: string | null;
  model: string;
  status: RunStatus;
  started_at: string;
  ended_at: string | null;
  turns: number;
  tokens_in: number;
  tokens_out: number;
  tokens_cache_read: number;
  tokens_cache_write: number;
  cost: number;
  cost_basis: TaskRun['costBasis'];
  error: string;
  metadata_json: string;
  agent_role?: string;
  prompt_version?: string;
}

function map(r: RunRow): TaskRun {
  return {
    id: r.id,
    taskId: r.task_id,
    role: r.role,
    agentName: r.agent_name,
    specialistType: r.specialist_type,
    findingId: r.finding_id,
    providerId: r.provider_id,
    model: r.model,
    status: r.status,
    startedAt: r.started_at,
    endedAt: r.ended_at,
    turns: Number(r.turns ?? 0),
    tokensIn: Number(r.tokens_in ?? 0),
    tokensOut: Number(r.tokens_out ?? 0),
    tokensCacheRead: Number(r.tokens_cache_read ?? 0),
    tokensCacheWrite: Number(r.tokens_cache_write ?? 0),
    cost: Number(r.cost ?? 0),
    costBasis: r.cost_basis ?? 'unknown',
    error: r.error ?? '',
    metadata: safeParse<Record<string, unknown>>(r.metadata_json, {}),
  };
}

export class RunRepo {
  constructor(private readonly db: Database) {}

  create(input: { id?: string; taskId: string; role: RunKind; agentName?: string; specialistType?: string; findingId?: string | null; providerId?: string | null; model?: string; metadata?: Record<string, unknown>; agentRole?: string; promptVersion?: string }): TaskRun {
    const id = input.id ?? newId('run');
    const ts = nowIso();
    this.db.run(
      `INSERT INTO task_runs(id, task_id, role, agent_name, specialist_type, finding_id, provider_id, model, status, started_at, metadata_json, agent_role, prompt_version) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'running', ?, ?, ?, ?)`,
      id, input.taskId, input.role, input.agentName ?? input.role, input.specialistType ?? '', input.findingId ?? null, input.providerId ?? null, input.model ?? '', ts, JSON.stringify(input.metadata ?? {}), input.agentRole ?? '', input.promptVersion ?? '',
    );
    return this.get(id)!;
  }

  get(id: string): TaskRun | undefined {
    const r = this.db.get<RunRow>(`SELECT * FROM task_runs WHERE id = ?`, id);
    return r ? map(r) : undefined;
  }

  list(taskId: string, limit = 100): TaskRun[] {
    return this.db.all<RunRow>(`SELECT * FROM task_runs WHERE task_id = ? ORDER BY started_at DESC, id DESC LIMIT ?`, taskId, Math.min(Math.max(limit, 1), 500)).map(map);
  }

  update(id: string, patch: Partial<Pick<TaskRun, 'turns' | 'tokensIn' | 'tokensOut' | 'tokensCacheRead' | 'tokensCacheWrite' | 'cost' | 'costBasis' | 'status' | 'error' | 'endedAt' | 'metadata'>>): TaskRun | undefined {
    const cur = this.get(id);
    if (!cur) return undefined;
    const merged: TaskRun = { ...cur, ...patch, metadata: patch.metadata ? { ...cur.metadata, ...patch.metadata } : cur.metadata };
    this.db.run(
      `UPDATE task_runs SET status = ?, ended_at = ?, turns = ?, tokens_in = ?, tokens_out = ?, tokens_cache_read = ?, tokens_cache_write = ?, cost = ?, cost_basis = ?, error = ?, metadata_json = ? WHERE id = ?`,
      merged.status, merged.endedAt, merged.turns, merged.tokensIn, merged.tokensOut, merged.tokensCacheRead, merged.tokensCacheWrite, merged.cost, merged.costBasis, merged.error, JSON.stringify(merged.metadata), id,
    );
    return this.get(id);
  }

  finalize(id: string, status: RunStatus, error = ''): TaskRun | undefined {
    return this.update(id, { status, error, endedAt: nowIso() });
  }

  markInterrupted(taskId?: string): number {
    const ts = nowIso();
    const r = taskId
      ? this.db.run(`UPDATE task_runs SET status = 'aborted', ended_at = ?, error = CASE WHEN error = '' THEN 'Interrupted by server restart' ELSE error END WHERE task_id = ? AND status = 'running'`, ts, taskId)
      : this.db.run(`UPDATE task_runs SET status = 'aborted', ended_at = ?, error = CASE WHEN error = '' THEN 'Interrupted by server restart' ELSE error END WHERE status = 'running'`, ts);
    return r.changes;
  }
}
