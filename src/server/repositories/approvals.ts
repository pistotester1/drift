import type { Approval, TaskStatus } from '../../shared/types.js';
import { Database } from '../db.js';
import { newId, nowIso, redactText, redactUrl } from '../crypto.js';
import { EventBus } from '../events.js';
import { safeParse, SettingsRepo } from './settings.js';
import { TaskRepo } from './tasks.js';

interface ApprovalRow {
  id: string;
  task_id: string;
  task_title?: string;
  action: string;
  reason: string;
  details_json: string | null;
  status: Approval['status'];
  decision_note: string;
  created_at: string;
  decided_at: string | null;
}

function mapApproval(r: ApprovalRow): Approval {
  return {
    id: r.id,
    taskId: r.task_id,
    taskTitle: r.task_title,
    action: r.action,
    reason: r.reason,
    details: safeParse<Record<string, unknown> | null>(r.details_json, null),
    status: r.status,
    decisionNote: r.decision_note,
    createdAt: r.created_at,
    decidedAt: r.decided_at,
  };
}

export type ApprovalDecision = 'approved' | 'denied' | 'timeout' | 'aborted';

interface Waiter {
  resolve: (decision: ApprovalDecision) => void;
  timer: NodeJS.Timeout;
}

/** Human-in-the-loop approval queue for state-changing actions. */
export class ApprovalService {
  private readonly waiters = new Map<string, Waiter[]>();

  constructor(
    private readonly db: Database,
    private readonly tasks: TaskRepo,
    private readonly bus: EventBus,
    private readonly settings: SettingsRepo,
  ) {}

  list(filter: { status?: string; taskId?: string; limit?: number } = {}): Approval[] {
    const where: string[] = [];
    const params: (string | number)[] = [];
    if (filter.status) {
      where.push('a.status = ?');
      params.push(filter.status);
    }
    if (filter.taskId) {
      where.push('a.task_id = ?');
      params.push(filter.taskId);
    }
    const limit = Math.min(Math.max(filter.limit ?? 200, 1), 1000);
    const rows = this.db.all<ApprovalRow>(
      `SELECT a.*, t.title AS task_title FROM approvals a JOIN tasks t ON t.id = a.task_id ${where.length ? 'WHERE ' + where.join(' AND ') : ''} ORDER BY a.created_at DESC LIMIT ?`,
      ...params,
      limit,
    );
    return rows.map(mapApproval);
  }

  get(id: string): Approval | undefined {
    const r = this.db.get<ApprovalRow>(`SELECT a.*, t.title AS task_title FROM approvals a JOIN tasks t ON t.id = a.task_id WHERE a.id = ?`, id);
    return r ? mapApproval(r) : undefined;
  }

  resolve(idOrPrefix: string): Approval | undefined {
    const exact = this.get(idOrPrefix);
    if (exact) return exact;
    const rows = this.db.all<{ id: string }>(`SELECT id FROM approvals WHERE id LIKE ? LIMIT 2`, `${idOrPrefix}%`);
    return rows.length === 1 ? this.get(rows[0].id) : undefined;
  }

  pendingCount(): number {
    return Number(this.db.get<{ c: number }>(`SELECT COUNT(*) AS c FROM approvals WHERE status = 'pending'`)?.c ?? 0);
  }

  /**
   * Create an approval request for a tool call and wait for a human decision.
   * The calling agent's HTTP request remains open while the task is in
   * waiting_approval; pause/cancel/deny/timeout all resolve the waiter.
   */
  async request(input: { taskId: string; action: string; reason: string; details?: Record<string, unknown>; timeoutMs?: number }): Promise<{ approvalId: string; decision: ApprovalDecision }> {
    const id = newId('apr');
    const ts = nowIso();
    const details = input.details ? redactDetails(input.details) : null;
    this.db.run(
      `INSERT INTO approvals(id, task_id, action, reason, details_json, status, created_at) VALUES (?, ?, ?, ?, ?, 'pending', ?)`,
      id,
      input.taskId,
      input.action,
      input.reason,
      details ? JSON.stringify(details) : null,
      ts,
    );
    const task = this.tasks.get(input.taskId);
    if (task) {
      if (task.status === 'running') {
        this.tasks.setPreviousStatus(input.taskId, task.status);
        this.tasks.update(input.taskId, { status: 'waiting_approval' });
      }
      const ev = this.tasks.addEvent(input.taskId, {
        type: 'approval_requested',
        level: 'warn',
        source: 'approval',
        message: `Approval required: ${input.action}`,
        data: { approvalId: id, action: input.action, reason: input.reason },
      });
      this.bus.emit('task.event', { taskId: input.taskId, event: ev });
      this.emitTask(input.taskId);
    }
    this.bus.emit('approval.created', { approvalId: id, taskId: input.taskId });
    const timeoutMs = input.timeoutMs ?? Math.max(10, this.settings.get().approvalTimeoutSeconds) * 1000;
    const decision = await this.wait(id, timeoutMs);
    return { approvalId: id, decision };
  }

  private wait(id: string, timeoutMs: number): Promise<ApprovalDecision> {
    return new Promise<ApprovalDecision>((resolve) => {
      const timer = setTimeout(() => {
        this.settleTimeout(id);
      }, timeoutMs);
      timer.unref?.();
      const list = this.waiters.get(id) ?? [];
      list.push({ resolve, timer });
      this.waiters.set(id, list);
    });
  }

  private settleWaiters(id: string, decision: ApprovalDecision): void {
    const list = this.waiters.get(id) ?? [];
    this.waiters.delete(id);
    for (const w of list) {
      clearTimeout(w.timer);
      w.resolve(decision);
    }
  }

  private settleTimeout(id: string): void {
    const row = this.get(id);
    if (!row || row.status !== 'pending') return;
    this.db.run(`UPDATE approvals SET status = 'denied', decision_note = ?, decided_at = ? WHERE id = ?`, 'Timed out waiting for operator approval', nowIso(), id);
    const task = this.tasks.get(row.taskId);
    if (task && task.status === 'waiting_approval') {
      this.tasks.update(task.id, { status: 'running' });
      this.tasks.setPreviousStatus(task.id, null);
      const ev = this.tasks.addEvent(task.id, { type: 'approval_timeout', level: 'warn', source: 'approval', message: `Approval timed out: ${row.action}`, data: { approvalId: id } });
      this.bus.emit('task.event', { taskId: task.id, event: ev });
    }
    this.bus.emit('approval.updated', { approvalId: id, taskId: row.taskId, status: 'denied' });
    this.emitTask(row.taskId);
    this.settleWaiters(id, 'timeout');
  }

  decide(idOrPrefix: string, decision: 'approve' | 'deny', note = '', actor = 'operator'): Approval {
    const row = this.resolve(idOrPrefix);
    if (!row) throw new HttpError(404, 'Approval not found');
    if (row.status !== 'pending') throw new HttpError(409, `Approval already ${row.status}`);
    const task = this.tasks.get(row.taskId);
    if (task && task.status !== 'waiting_approval') {
      throw new HttpError(409, `Task is ${task.status}, not waiting for approval`);
    }
    const status: Approval['status'] = decision === 'approve' ? 'approved' : 'denied';
    const ts = nowIso();
    this.db.run(`UPDATE approvals SET status = ?, decision_note = ?, decided_at = ? WHERE id = ? AND status = 'pending'`, status, note, ts, row.id);
    if (task) {
      this.tasks.update(task.id, { status: 'running' });
      this.tasks.setPreviousStatus(task.id, null);
      const ev = this.tasks.addEvent(task.id, {
        type: status === 'approved' ? 'approval_approved' : 'approval_denied',
        level: status === 'approved' ? 'success' : 'warn',
        source: 'operator',
        message: `${status === 'approved' ? 'Approved' : 'Denied'}: ${row.action}${note ? ` — ${note}` : ''}`,
        data: { approvalId: row.id, actor, note },
      });
      this.bus.emit('task.event', { taskId: task.id, event: ev });
    }
    this.bus.emit('approval.updated', { approvalId: row.id, taskId: row.taskId, status });
    this.emitTask(row.taskId);
    this.settleWaiters(row.id, status === 'approved' ? 'approved' : 'denied');
    this.db.run(
      `INSERT INTO audit_log(ts, actor, action, entity_type, entity_id, detail_json) VALUES (?, ?, ?, 'approval', ?, ?)`,
      ts,
      actor,
      `approval.${status}`,
      row.id,
      JSON.stringify({ taskId: row.taskId, action: row.action, note }),
    );
    return this.get(row.id)!;
  }

  /** Deny all pending approvals for a task (pause/cancel/stop/shutdown). */
  cancelPendingForTask(taskId: string, note: string): number {
    const rows = this.db.all<ApprovalRow>(`SELECT a.*, t.title AS task_title FROM approvals a JOIN tasks t ON t.id = a.task_id WHERE a.task_id = ? AND a.status = 'pending'`, taskId);
    const ts = nowIso();
    for (const row of rows) {
      this.db.run(`UPDATE approvals SET status = 'denied', decision_note = ?, decided_at = ? WHERE id = ? AND status = 'pending'`, note, ts, row.id);
      this.settleWaiters(row.id, 'aborted');
      this.bus.emit('approval.updated', { approvalId: row.id, taskId, status: 'denied' });
    }
    if (rows.length) this.emitTask(taskId);
    return rows.length;
  }

  private emitTask(taskId: string): void {
    const t = this.tasks.get(taskId);
    if (t) this.bus.emit('task.updated', { task: t });
  }
}

export class HttpError extends Error {
  constructor(
    public readonly status: number,
    message: string,
    public readonly code = 'error',
    public readonly details?: unknown,
  ) {
    super(message);
  }
}

function redactDetails(details: Record<string, unknown>): Record<string, unknown> {
  const out: Record<string, unknown> = {};
  for (const [k, v] of Object.entries(details)) {
    if (typeof v === 'string') {
      if (k.toLowerCase() === 'url') out[k] = redactUrl(v);
      else out[k] = redactText(v).slice(0, 4000);
    } else if (v && typeof v === 'object' && !Array.isArray(v)) {
      out[k] = redactDetails(v as Record<string, unknown>);
    } else if (Array.isArray(v)) {
      out[k] = v.slice(0, 50);
    } else {
      out[k] = v;
    }
  }
  return out;
}

export type { TaskStatus };
