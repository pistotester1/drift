import { Database } from '../db.js';
import { newId, nowIso } from '../crypto.js';
import { safeParse } from './settings.js';
import type { PromptVersion } from '../../shared/types.js';

interface Row { id: string; task_id: string | null; run_id: string | null; agent_role: string; version: string; hash: string; system_prompt: string; user_prompt: string; context_json: string; created_at: string; }
function map(r: Row): PromptVersion {
  return { id: r.id, taskId: r.task_id, runId: r.run_id, agentRole: r.agent_role, version: r.version, hash: r.hash, systemPrompt: r.system_prompt, userPrompt: r.user_prompt, context: safeParse<Record<string, unknown>>(r.context_json, {}), createdAt: r.created_at };
}
export class PromptRepo {
  constructor(private readonly db: Database) {}
  record(input: { taskId?: string | null; runId?: string | null; agentRole: string; version: string; hash: string; systemPrompt: string; userPrompt?: string; context?: Record<string, unknown> }): PromptVersion {
    const id = newId('prm');
    const ts = nowIso();
    this.db.run(`INSERT INTO prompt_versions(id, task_id, run_id, agent_role, version, hash, system_prompt, user_prompt, context_json, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`, id, input.taskId ?? null, input.runId ?? null, input.agentRole, input.version, input.hash, input.systemPrompt, input.userPrompt ?? '', JSON.stringify(input.context ?? {}), ts);
    return this.get(id)!;
  }
  get(id: string): PromptVersion | undefined {
    const r = this.db.get<Row>(`SELECT * FROM prompt_versions WHERE id = ?`, id);
    return r ? map(r) : undefined;
  }
  resolve(idOrPrefix: string): PromptVersion | undefined {
    const exact = this.get(idOrPrefix); if (exact) return exact;
    const rows = this.db.all<{ id: string }>(`SELECT id FROM prompt_versions WHERE id LIKE ? LIMIT 2`, `${idOrPrefix}%`);
    return rows.length === 1 ? this.get(rows[0].id) : undefined;
  }
  list(filter: { taskId?: string; runId?: string; agentRole?: string; limit?: number } = {}): PromptVersion[] {
    const where: string[] = []; const params: (string | number)[] = [];
    if (filter.taskId) { where.push('task_id = ?'); params.push(filter.taskId); }
    if (filter.runId) { where.push('run_id = ?'); params.push(filter.runId); }
    if (filter.agentRole) { where.push('agent_role = ?'); params.push(filter.agentRole); }
    return this.db.all<Row>(`SELECT * FROM prompt_versions ${where.length ? 'WHERE ' + where.join(' AND ') : ''} ORDER BY created_at DESC LIMIT ?`, ...params, Math.min(Math.max(filter.limit ?? 100, 1), 500)).map(map);
  }
  latestForRole(agentRole: string): PromptVersion | undefined {
    const r = this.db.get<Row>(`SELECT * FROM prompt_versions WHERE agent_role = ? ORDER BY created_at DESC LIMIT 1`, agentRole);
    return r ? map(r) : undefined;
  }
  stats(): Array<{ agentRole: string; count: number; versions: string[]; lastUsedAt: string }> {
    const rows = this.db.all<{ agent_role: string; c: number; last: string; versions: string }>(`SELECT agent_role, COUNT(*) AS c, MAX(created_at) AS last, GROUP_CONCAT(DISTINCT version) AS versions FROM prompt_versions GROUP BY agent_role ORDER BY agent_role`);
    return rows.map((r) => ({ agentRole: r.agent_role, count: Number(r.c), versions: String(r.versions ?? '').split(',').filter(Boolean).slice(-12), lastUsedAt: r.last }));
  }
}
