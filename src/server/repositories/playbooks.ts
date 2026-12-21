import { Database } from '../db.js';
import { newId, nowIso } from '../crypto.js';
import { safeParse } from './settings.js';
import type { PlaybookLoad } from '../../shared/types.js';

interface Row { id: string; task_id: string; session_id: string | null; role: string; skill_name: string; skill_hash: string; bytes: number; props_json: string; created_at: string; }
function map(r: Row): PlaybookLoad {
  return { id: r.id, taskId: r.task_id, sessionId: r.session_id, role: r.role, skillName: r.skill_name, skillHash: r.skill_hash, bytes: Number(r.bytes), props: safeParse<Record<string, unknown>>(r.props_json, {}), createdAt: r.created_at };
}

export class PlaybookLoadRepo {
  constructor(private readonly db: Database) {}
  record(input: { taskId: string; sessionId?: string | null; role: string; skillName: string; skillHash: string; bytes: number; props?: Record<string, unknown> }): PlaybookLoad {
    const id = newId('pbl'); const ts = nowIso();
    this.db.run(`INSERT INTO playbook_loads(id, task_id, session_id, role, skill_name, skill_hash, bytes, props_json, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      id, input.taskId, input.sessionId ?? null, input.role.slice(0, 80), input.skillName.slice(0, 120), input.skillHash, Math.max(0, input.bytes), JSON.stringify(input.props ?? {}).slice(0, 8000), ts);
    return this.get(id)!;
  }
  get(id: string): PlaybookLoad | undefined { const r = this.db.get<Row>(`SELECT * FROM playbook_loads WHERE id = ?`, id); return r ? map(r) : undefined; }
  list(filter: { taskId?: string; sessionId?: string; skillName?: string; role?: string; limit?: number } = {}): PlaybookLoad[] {
    const where: string[] = []; const params: (string | number)[] = [];
    if (filter.taskId) { where.push('task_id = ?'); params.push(filter.taskId); }
    if (filter.sessionId) { where.push('session_id = ?'); params.push(filter.sessionId); }
    if (filter.skillName) { where.push('skill_name = ?'); params.push(filter.skillName); }
    if (filter.role) { where.push('role = ?'); params.push(filter.role); }
    return this.db.all<Row>(`SELECT * FROM playbook_loads ${where.length ? 'WHERE ' + where.join(' AND ') : ''} ORDER BY created_at DESC LIMIT ?`, ...params, Math.min(Math.max(filter.limit ?? 200, 1), 1000)).map(map);
  }
  summary(taskId: string): Array<{ skillName: string; count: number; sessions: number; bytes: number; lastLoadedAt: string }> {
    const rows = this.db.all<{ skill_name: string; c: number; s: number; b: number; last: string }>(`SELECT skill_name, COUNT(*) AS c, COUNT(DISTINCT session_id) AS s, SUM(bytes) AS b, MAX(created_at) AS last FROM playbook_loads WHERE task_id = ? GROUP BY skill_name ORDER BY c DESC`, taskId);
    return rows.map((r) => ({ skillName: r.skill_name, count: Number(r.c), sessions: Number(r.s), bytes: Number(r.b), lastLoadedAt: r.last }));
  }
}
