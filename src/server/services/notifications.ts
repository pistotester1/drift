import { createHmac } from 'node:crypto';
import { SecretBox } from '../crypto.js';
import { EventBus } from '../events.js';
import { ApprovalService } from '../repositories/approvals.js';
import { FindingRepo } from '../repositories/findings.js';
import { TaskRepo } from '../repositories/tasks.js';
import { WebhookRepo, WEBHOOK_EVENTS } from '../repositories/webhooks.js';
import { VERSION } from '../../shared/types.js';

export interface NotificationPayload {
  event: string;
  timestamp: string;
  data: Record<string, unknown>;
}

/** Delivers webhook notifications (generic JSON, Slack/Discord-compatible body) for key platform events. */
export class NotificationService {
  private unsub?: () => void;

  constructor(
    private readonly deps: { webhooks: WebhookRepo; box: SecretBox; bus: EventBus; tasks: TaskRepo; findings: FindingRepo; approvals: ApprovalService },
  ) {}

  attach(): void {
    if (this.unsub) return;
    this.unsub = this.deps.bus.subscribe((ev) => {
      try {
        if (ev.type === 'approval.created') {
          const approvalId = String(ev.data.approvalId ?? '');
          const approval = this.deps.approvals.get(approvalId);
          if (approval) void this.dispatch('approval.requested', { approvalId: approval.id, taskId: approval.taskId, taskTitle: approval.taskTitle, action: approval.action, reason: approval.reason, createdAt: approval.createdAt });
        } else if (ev.type === 'task.completed' || ev.type === 'task.failed' || ev.type === 'task.stopped') {
          const taskId = String(ev.data.taskId ?? '');
          const task = this.deps.tasks.get(taskId);
          if (!task) return;
          const event = ev.type === 'task.completed' ? 'task.completed' : 'task.failed';
          if (ev.type === 'task.stopped') return;
          void this.dispatch(event, { taskId: task.id, title: task.title, projectId: task.projectId, status: task.status, kind: task.kind, findings: task.findingsCount ?? 0, confirmed: task.confirmedCount ?? 0, error: ev.data.error ?? task.error ?? '', completedAt: task.endedAt });
        } else if (ev.type === 'finding.verified') {
          const finding = this.deps.findings.get(String(ev.data.findingId ?? ''));
          if (finding) void this.dispatch('finding.verified', { findingId: finding.id, title: finding.title, severity: finding.severity, verificationStatus: finding.verificationStatus, confidence: finding.confidence, endpoint: finding.endpoint, taskId: finding.taskId, projectId: finding.projectId });
        } else if (ev.type === 'retest.updated') {
          if (ev.data.status === 'completed' && ev.data.verdict) {
            const retest = this.deps.findings.getRetest(String(ev.data.retestId ?? ''));
            if (retest) void this.dispatch('retest.completed', { retestId: retest.id, findingId: retest.findingId, attempt: retest.attempt, verdict: retest.verdict, summary: retest.summary });
          }
        }
      } catch {
        /* notifications must never affect platform flows */
      }
    });
  }

  stop(): void {
    this.unsub?.();
    this.unsub = undefined;
  }

  async dispatch(event: string, data: Record<string, unknown>): Promise<void> {
    const hooks = this.deps.webhooks.list().filter((w) => w.enabled && (w.events.length === 0 || w.events.includes(event)));
    await Promise.allSettled(hooks.map((w) => this.send(w.id, event, data)));
  }

  async send(webhookId: string, event: string, data: Record<string, unknown>): Promise<{ ok: boolean; status: number | null; message: string }> {
    const row = this.deps.webhooks.getRow(webhookId);
    if (!row) return { ok: false, status: null, message: 'Webhook not found' };
    const payload: NotificationPayload = { event, timestamp: new Date().toISOString(), data };
    const headers: Record<string, string> = { 'content-type': 'application/json', 'user-agent': `DRIFT/${VERSION}`, 'x-drift-event': event, 'x-drift-delivery': `${webhookId}-${Date.now()}` };
    if (row.secret_encrypted) {
      try {
        const secret = this.deps.box.decrypt(row.secret_encrypted);
        const sig = createHmac('sha256', secret).update(JSON.stringify(payload)).digest('hex');
        headers['x-drift-signature-256'] = `sha256=${sig}`;
      } catch {
        /* ignore invalid secret */
      }
    }
    try {
      const res = await fetch(row.url, { method: 'POST', headers, body: JSON.stringify(payload), signal: AbortSignal.timeout(8000) });
      const message = res.ok ? `Delivered HTTP ${res.status}` : `Endpoint returned HTTP ${res.status}`;
      this.deps.webhooks.recordResult(webhookId, res.status, message);
      return { ok: res.ok, status: res.status, message };
    } catch (err) {
      const e = err as Error & { cause?: { code?: string; message?: string } };
      const message = `Delivery failed: ${e.cause?.code || e.cause?.message || e.message}`;
      this.deps.webhooks.recordResult(webhookId, null, message);
      return { ok: false, status: null, message };
    }
  }

  static validEvents(events: unknown): string[] {
    if (!Array.isArray(events)) return [];
    const allowed = new Set<string>(WEBHOOK_EVENTS);
    return [...new Set(events.map(String).filter((e) => allowed.has(e)))];
  }
}
