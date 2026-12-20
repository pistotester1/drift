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
    risk: (() => { const d = safeParse<Record<string, unknown> | null>(r.details_json, null); const risk = d && typeof d.risk === 'object' ? d.risk as Approval['risk'] : undefined; return risk; })(),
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
  async request(input: { taskId: string; action: string; reason: string; details?: Record<string, unknown>; timeoutMs?: number; signal?: AbortSignal }): Promise<{ approvalId: string; decision: ApprovalDecision }> {
    const id = newId('apr');
    const ts = nowIso();
    const baseDetails = input.details ? redactDetails(input.details) : {};
    const details: Record<string, unknown> = { ...baseDetails, risk: baseDetails.risk ?? scoreActionRisk(input.action, baseDetails) };
    this.db.run(
      `INSERT INTO approvals(id, task_id, action, reason, details_json, status, created_at) VALUES (?, ?, ?, ?, ?, 'pending', ?)`,
      id,
      input.taskId,
      input.action,
      input.reason,
      JSON.stringify(details),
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
    const decision = await this.wait(id, timeoutMs, input.signal);
    return { approvalId: id, decision };
  }

  private wait(id: string, timeoutMs: number, signal?: AbortSignal): Promise<ApprovalDecision> {
    return new Promise<ApprovalDecision>((resolve) => {
      if (signal?.aborted) {
        this.abortApproval(id, 'Request aborted before decision');
        resolve('aborted');
        return;
      }
      const onAbort = () => {
        this.abortApproval(id, 'Request aborted');
        this.settleWaiters(id, 'aborted');
      };
      const timer = setTimeout(() => {
        signal?.removeEventListener('abort', onAbort);
        this.settleTimeout(id);
      }, timeoutMs);
      timer.unref?.();
      signal?.addEventListener('abort', onAbort, { once: true });
      const wrappedResolve = (d: ApprovalDecision) => { signal?.removeEventListener('abort', onAbort); clearTimeout(timer); resolve(d); };
      const list = this.waiters.get(id) ?? [];
      list.push({ resolve: wrappedResolve, timer });
      this.waiters.set(id, list);
    });
  }

  private abortApproval(id: string, note: string): void {
    const row = this.get(id);
    if (!row || row.status !== 'pending') return;
    const ts = nowIso();
    const changed = this.db.run(`UPDATE approvals SET status = 'denied', decision_note = ?, decided_at = ? WHERE id = ? AND status = 'pending'`, note, ts, id).changes;
    if (!changed) return;
    const task = this.tasks.get(row.taskId);
    if (task && task.status === 'waiting_approval') {
      this.tasks.update(task.id, { status: 'running' });
      this.tasks.setPreviousStatus(task.id, null);
    }
    this.bus.emit('approval.updated', { approvalId: id, taskId: row.taskId, status: 'denied', reason: 'aborted' });
    this.emitTask(row.taskId);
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
    const changed = this.db.run(`UPDATE approvals SET status = 'denied', decision_note = ?, decided_at = ? WHERE id = ? AND status = 'pending'`, 'Timed out waiting for operator approval', nowIso(), id).changes;
    if (!changed) return;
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
    const changed = this.db.run(`UPDATE approvals SET status = ?, decision_note = ?, decided_at = ? WHERE id = ? AND status = 'pending'`, status, note, ts, row.id).changes;
    if (!changed) throw new HttpError(409, 'Approval was already decided or timed out');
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
      const changed = this.db.run(`UPDATE approvals SET status = 'denied', decision_note = ?, decided_at = ? WHERE id = ? AND status = 'pending'`, note, ts, row.id).changes;
      if (!changed) continue;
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


export interface ActionRisk { score: number; level: 'low' | 'medium' | 'high'; reasons: string[] }

/** Deterministic risk score for a state-changing operator approval request. */
export function scoreActionRisk(action: string, details: Record<string, unknown> = {}): ActionRisk {
  let score = 30;
  const reasons: string[] = [];
  const method = String(details.method ?? '').toUpperCase();
  const text = `${action} ${String(details.url ?? '')} ${JSON.stringify(details)}`.toLowerCase();
  if (method === 'DELETE' || /\bdelete\b|destroy|drop|purge|deactivate/.test(text)) { score += 40; reasons.push('destructive verb/method'); }
  else if (method === 'PUT' || method === 'PATCH' || /update|modify|role|permission|admin|password|transfer|refund|redeem|checkout|workflow|race/.test(text)) { score += 25; reasons.push('mutating or privileged action'); }
  else if (method === 'POST' || /create|submit|invite|send|upload|comment|message/.test(text)) { score += 15; reasons.push('creates or submits data'); }
  if (/admin|internal|debug|config|settings|user|account|billing|payment|auth|token|session|secret/.test(text)) { score += 15; reasons.push('sensitive surface'); }
  if (/delete|remove|role|permission|password|transfer|refund/.test(text)) { score += 15; reasons.push('high-impact keyword'); }
  if (/create|update|send|submit|invite|comment/.test(text)) { score += 5; reasons.push('persistent side effect'); }
  const bounded = Math.min(100, Math.max(0, score));
  return { score: bounded, level: bounded >= 70 ? 'high' : bounded >= 40 ? 'medium' : 'low', reasons: [...new Set(reasons)] };
}
