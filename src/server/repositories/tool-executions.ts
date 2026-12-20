import { Database } from '../db.js';
import { newId, nowIso } from '../crypto.js';
import { safeParse } from './settings.js';
import type { ToolExecution } from '../../shared/types.js';

interface ToolRow {
  id: string;
  task_id: string;
  tool_name: string;
  action: string;
  command_json: string;
  status: ToolExecution['status'];
  exit_code: number | null;
  started_at: string;
  ended_at: string | null;
  duration_ms: number;
  error: string;
  output_json: string | null;
  artifact_id: string | null;
  created_by_role: string;
  agent_name: string;
  run_id: string | null;
}

function map(r: ToolRow): ToolExecution {
  return {
    id: r.id,
    taskId: r.task_id,
    toolName: r.tool_name,
    action: r.action,
    command: safeParse<string[]>(r.command_json, []),
    status: r.status,
    exitCode: r.exit_code === null || r.exit_code === undefined ? null : Number(r.exit_code),
    startedAt: r.started_at,
    endedAt: r.ended_at,
    durationMs: Number(r.duration_ms ?? 0),
    error: r.error ?? '',
    output: r.output_json ? safeParse<Record<string, unknown> | null>(r.output_json, null) : null,
    artifactId: r.artifact_id,
    createdByRole: r.created_by_role,
    agentName: r.agent_name,
    runId: r.run_id,
  };
}

export class ToolExecutionRepo {
  constructor(private readonly db: Database) {}

  create(input: { id?: string; taskId: string; toolName: string; action?: string; command: string[]; createdByRole?: string; agentName?: string; runId?: string | null }): ToolExecution {
    const id = input.id ?? newId('tex');
    const ts = nowIso();
    this.db.run(
      `INSERT INTO tool_executions(id, task_id, tool_name, action, command_json, status, started_at, created_by_role, agent_name, run_id) VALUES (?, ?, ?, ?, ?, 'running', ?, ?, ?, ?)`,
      id, input.taskId, input.toolName, input.action ?? '', JSON.stringify(input.command), ts, input.createdByRole ?? '', input.agentName ?? '', input.runId ?? null,
    );
    return this.get(id)!;
  }

  get(id: string): ToolExecution | undefined {
    const r = this.db.get<ToolRow>(`SELECT * FROM tool_executions WHERE id = ?`, id);
    return r ? map(r) : undefined;
  }

  finish(id: string, patch: { status: ToolExecution['status']; exitCode?: number | null; durationMs?: number; error?: string; output?: Record<string, unknown> | null; artifactId?: string | null }): ToolExecution | undefined {
    this.db.run(
      `UPDATE tool_executions SET status = ?, exit_code = ?, ended_at = ?, duration_ms = ?, error = ?, output_json = ?, artifact_id = ? WHERE id = ?`,
      patch.status, patch.exitCode ?? null, nowIso(), patch.durationMs ?? 0, patch.error ?? '', patch.output ? JSON.stringify(patch.output) : null, patch.artifactId ?? null, id,
    );
    return this.get(id);
  }

  list(taskId: string, limit = 50): ToolExecution[] {
    return this.db.all<ToolRow>(`SELECT * FROM tool_executions WHERE task_id = ? ORDER BY started_at DESC, id DESC LIMIT ?`, taskId, Math.min(Math.max(limit, 1), 200)).map(map);
  }
}
