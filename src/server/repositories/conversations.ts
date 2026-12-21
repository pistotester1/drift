import { Database } from '../db.js';
import { newId, nowIso } from '../crypto.js';
import { safeParse } from './settings.js';
import type { Conversation, ConversationMessage } from '../../shared/types.js';

interface ConvRow { id: string; project_id: string | null; title: string; task_id: string | null; policy_id: string | null; status: string; context_json: string; created_at: string; updated_at: string; last_message_at: string | null; message_count?: number; }
interface MsgRow { id: string; conversation_id: string; role: ConversationMessage['role']; content: string; data_json: string | null; task_id: string | null; created_at: string; }
function mapConv(r: ConvRow): Conversation {
  return { id: r.id, projectId: r.project_id, title: r.title, taskId: r.task_id, policyId: r.policy_id, status: r.status, context: safeParse<Record<string, unknown>>(r.context_json, {}), createdAt: r.created_at, updatedAt: r.updated_at, lastMessageAt: r.last_message_at, messageCount: r.message_count !== undefined ? Number(r.message_count) : undefined };
}
function mapMsg(r: MsgRow): ConversationMessage { return { id: r.id, conversationId: r.conversation_id, role: r.role, content: r.content, data: safeParse<Record<string, unknown> | null>(r.data_json, null), taskId: r.task_id, createdAt: r.created_at }; }

export class ConversationRepo {
  constructor(private readonly db: Database) {}
  create(input: { title?: string; projectId?: string | null; context?: Record<string, unknown> } = {}): Conversation {
    const id = newId('cnv'); const ts = nowIso();
    this.db.run(`INSERT INTO conversations(id, project_id, title, status, context_json, created_at, updated_at) VALUES (?, ?, ?, 'idle', ?, ?, ?)`, id, input.projectId ?? null, (input.title || 'New conversation').slice(0, 200), JSON.stringify(input.context ?? {}), ts, ts);
    return this.get(id)!;
  }
  get(id: string): Conversation | undefined { const r = this.db.get<ConvRow>(`SELECT c.*, (SELECT COUNT(*) FROM conversation_messages m WHERE m.conversation_id = c.id) AS message_count FROM conversations c WHERE c.id = ?`, id); return r ? mapConv(r) : undefined; }
  resolve(idOrPrefix: string): Conversation | undefined {
    const exact = this.get(idOrPrefix); if (exact) return exact;
    const rows = this.db.all<{ id: string }>(`SELECT id FROM conversations WHERE id LIKE ? LIMIT 2`, `${idOrPrefix}%`);
    return rows.length === 1 ? this.get(rows[0].id) : undefined;
  }
  list(limit = 100): Conversation[] {
    return this.db.all<ConvRow>(`SELECT c.*, (SELECT COUNT(*) FROM conversation_messages m WHERE m.conversation_id = c.id) AS message_count FROM conversations c ORDER BY COALESCE(c.last_message_at, c.created_at) DESC LIMIT ?`, Math.min(Math.max(limit, 1), 300)).map(mapConv);
  }
  update(id: string, patch: { title?: string; projectId?: string | null; taskId?: string | null; policyId?: string | null; status?: string; context?: Record<string, unknown>; lastMessageAt?: string | null }): Conversation | undefined {
    const cur = this.get(id); if (!cur) return undefined;
    const n = { ...cur, ...patch, context: patch.context ? { ...cur.context, ...patch.context } : cur.context };
    this.db.run(`UPDATE conversations SET title = ?, project_id = ?, task_id = ?, policy_id = ?, status = ?, context_json = ?, updated_at = ?, last_message_at = COALESCE(?, last_message_at) WHERE id = ?`,
      (n.title || cur.title).slice(0, 200), n.projectId, n.taskId, n.policyId, n.status, JSON.stringify(n.context ?? {}), nowIso(), patch.lastMessageAt ?? null, id);
    return this.get(id);
  }
  addMessage(conversationId: string, input: { role: ConversationMessage['role']; content: string; data?: Record<string, unknown> | null; taskId?: string | null }): ConversationMessage {
    const id = newId('cmsg'); const ts = nowIso();
    this.db.run(`INSERT INTO conversation_messages(id, conversation_id, role, content, data_json, task_id, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)`, id, conversationId, input.role, input.content.slice(0, 30000), input.data ? JSON.stringify(input.data).slice(0, 12000) : null, input.taskId ?? null, ts);
    this.db.run(`UPDATE conversations SET updated_at = ?, last_message_at = ? WHERE id = ?`, ts, ts, conversationId);
    return this.getMessage(id)!;
  }
  getMessage(id: string): ConversationMessage | undefined { const r = this.db.get<MsgRow>(`SELECT * FROM conversation_messages WHERE id = ?`, id); return r ? mapMsg(r) : undefined; }
  messages(conversationId: string, limit = 200): ConversationMessage[] {
    const rows = this.db.all<MsgRow>(`SELECT * FROM (SELECT rowid AS rid, * FROM conversation_messages WHERE conversation_id = ? ORDER BY created_at DESC, rowid DESC LIMIT ?) ORDER BY created_at ASC, rid ASC`, conversationId, Math.min(Math.max(limit, 1), 500));
    return rows.map(mapMsg);
  }
  delete(id: string): boolean { return this.db.run(`DELETE FROM conversations WHERE id = ?`, id).changes > 0; }
}
