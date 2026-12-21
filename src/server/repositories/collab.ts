import { Database } from '../db.js';
import { newId, nowIso } from '../crypto.js';
import { safeParse } from './settings.js';
import type { CollabMessage } from '../../shared/types.js';

interface Row { id: string; task_id: string; from_agent: string; to_agent: string; kind: string; content: string; refs_json: string; created_at: string; }
function map(r: Row): CollabMessage { return { id: r.id, taskId: r.task_id, fromAgent: r.from_agent, toAgent: r.to_agent, kind: r.kind, content: r.content, refs: safeParse<Record<string, unknown>>(r.refs_json, {}), createdAt: r.created_at }; }
export class CollabRepo {
  constructor(private readonly db: Database) {}
  add(taskId: string, input: { fromAgent: string; toAgent?: string; kind?: string; content: string; refs?: Record<string, unknown> }): CollabMessage {
    const id = newId('msg'); const ts = nowIso();
    this.db.run(`INSERT INTO collab_messages(id, task_id, from_agent, to_agent, kind, content, refs_json, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)`, id, taskId, input.fromAgent.slice(0, 80), (input.toAgent ?? 'all').slice(0, 80), (input.kind ?? 'observation').slice(0, 40), input.content.slice(0, 8000), JSON.stringify(input.refs ?? {}).slice(0, 4000), ts);
    return this.get(id)!;
  }
  get(id: string): CollabMessage | undefined { const r = this.db.get<Row>(`SELECT * FROM collab_messages WHERE id = ?`, id); return r ? map(r) : undefined; }
  list(taskId: string, opts: { to?: string; kind?: string; limit?: number } = {}): CollabMessage[] {
    const where = ['task_id = ?']; const params: (string | number)[] = [taskId];
    if (opts.to) { where.push('(to_agent = ? OR to_agent = \'all\')'); params.push(opts.to); }
    if (opts.kind) { where.push('kind = ?'); params.push(opts.kind); }
    return this.db.all<Row>(`SELECT * FROM collab_messages WHERE ${where.join(' AND ')} ORDER BY created_at DESC LIMIT ?`, ...params, Math.min(Math.max(opts.limit ?? 40, 1), 500)).map(map).reverse();
  }
  digest(taskId: string, limit = 10): Array<{ from: string; kind: string; content: string }> {
    return this.list(taskId, { limit }).map((m) => ({ from: m.fromAgent, kind: m.kind, content: m.content.slice(0, 500) }));
  }
}
