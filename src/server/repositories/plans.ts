import { Database } from '../db.js';
import { newId, nowIso } from '../crypto.js';
import type { PlanItem, PlanStatus } from '../../shared/types.js';

interface PlanRow {
  id: string;
  task_id: string;
  phase: string;
  title: string;
  status: PlanStatus;
  priority: number;
  notes: string;
  position: number;
  created_at: string;
  updated_at: string;
}

const STATUSES: PlanStatus[] = ['pending', 'in_progress', 'done', 'skipped'];

function mapRow(r: PlanRow): PlanItem {
  return {
    id: r.id,
    taskId: r.task_id,
    phase: r.phase,
    title: r.title,
    status: r.status,
    priority: Number(r.priority),
    notes: r.notes,
    position: Number(r.position),
    createdAt: r.created_at,
    updatedAt: r.updated_at,
  };
}

export class PlanRepo {
  constructor(private readonly db: Database) {}

  list(taskId: string): PlanItem[] {
    return this.db.all<PlanRow>(`SELECT * FROM task_plan_items WHERE task_id = ? ORDER BY position ASC, created_at ASC`, taskId).map(mapRow);
  }

  get(id: string): PlanItem | undefined {
    const r = this.db.get<PlanRow>(`SELECT * FROM task_plan_items WHERE id = ?`, id);
    return r ? mapRow(r) : undefined;
  }

  resolve(taskId: string, idOrPrefix: string): PlanItem | undefined {
    const exact = this.get(idOrPrefix);
    if (exact && exact.taskId === taskId) return exact;
    const rows = this.db.all<PlanRow>(`SELECT * FROM task_plan_items WHERE task_id = ? AND id LIKE ? LIMIT 2`, taskId, `${idOrPrefix}%`);
    return rows.length === 1 ? mapRow(rows[0]) : undefined;
  }

  add(taskId: string, input: { title: string; phase?: string; priority?: number; notes?: string }): PlanItem {
    const id = newId('pln');
    const ts = nowIso();
    const pos = Number(this.db.get<{ m: number | null }>(`SELECT MAX(position) AS m FROM task_plan_items WHERE task_id = ?`, taskId)?.m ?? -1) + 1;
    this.db.run(
      `INSERT INTO task_plan_items(id, task_id, phase, title, status, priority, notes, position, created_at, updated_at) VALUES (?, ?, ?, ?, 'pending', ?, ?, ?, ?, ?)`,
      id,
      taskId,
      (input.phase ?? 'testing').slice(0, 30),
      input.title.slice(0, 300),
      Math.min(3, Math.max(1, Math.round(Number(input.priority ?? 2) || 2))),
      (input.notes ?? '').slice(0, 4000),
      pos,
      ts,
      ts,
    );
    return this.get(id)!;
  }

  update(taskId: string, idOrPrefix: string, patch: { title?: string; phase?: string; status?: string; priority?: number; notes?: string }): PlanItem | undefined {
    const item = this.resolve(taskId, idOrPrefix);
    if (!item) return undefined;
    const status = patch.status !== undefined ? String(patch.status) : item.status;
    if (!STATUSES.includes(status as PlanStatus)) throw new Error(`Invalid plan status "${status}". Use: ${STATUSES.join(', ')}`);
    this.db.run(
      `UPDATE task_plan_items SET title = ?, phase = ?, status = ?, priority = ?, notes = ?, updated_at = ? WHERE id = ?`,
      patch.title !== undefined ? String(patch.title).slice(0, 300) : item.title,
      patch.phase !== undefined ? String(patch.phase).slice(0, 30) : item.phase,
      status,
      patch.priority !== undefined ? Math.min(3, Math.max(1, Math.round(Number(patch.priority) || 2))) : item.priority,
      patch.notes !== undefined ? String(patch.notes).slice(0, 4000) : item.notes,
      nowIso(),
      item.id,
    );
    return this.get(item.id);
  }

  delete(taskId: string, idOrPrefix: string): boolean {
    const item = this.resolve(taskId, idOrPrefix);
    if (!item) return false;
    return this.db.run(`DELETE FROM task_plan_items WHERE id = ?`, item.id).changes > 0;
  }

  summary(taskId: string): string {
    const items = this.list(taskId);
    if (!items.length) return '';
    const counts = { pending: 0, in_progress: 0, done: 0, skipped: 0 } as Record<string, number>;
    for (const i of items) counts[i.status] = (counts[i.status] ?? 0) + 1;
    return `Plan (${counts.done}/${items.length} done, ${counts.in_progress} in progress, ${counts.pending} pending):\n` + items.slice(0, 30).map((i) => `- [${i.status}${i.priority === 1 ? ' P1' : ''}] (${i.phase}) ${i.title}${i.notes ? ` — ${i.notes.slice(0, 120)}` : ''}`).join('\n');
  }

  counts(taskId: string): { total: number; done: number; inProgress: number; pending: number; skipped: number } {
    const items = this.list(taskId);
    return {
      total: items.length,
      done: items.filter((i) => i.status === 'done').length,
      inProgress: items.filter((i) => i.status === 'in_progress').length,
      pending: items.filter((i) => i.status === 'pending').length,
      skipped: items.filter((i) => i.status === 'skipped').length,
    };
  }
}
