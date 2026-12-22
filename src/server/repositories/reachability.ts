import type { Database } from '../db.js';
import { nowIso } from '../crypto.js';
import type { TaskReachability } from '../../shared/types.js';

interface ReachabilityRow {
  task_id: string;
  method: string;
  status: string;
  public_url: string | null;
  public_url_configured: number;
  failure_reason: string;
  created_at: string;
  updated_at: string;
}

function mapRow(r: ReachabilityRow): TaskReachability {
  return {
    taskId: r.task_id,
    method: r.method,
    status: (['local', 'configured', 'ready', 'degraded', 'provisioning', 'failed'].includes(r.status) ? r.status : 'degraded') as TaskReachability['status'],
    publicUrl: r.public_url || null,
    publicUrlConfigured: Number(r.public_url_configured) === 1,
    failureReason: r.failure_reason || '',
    createdAt: r.created_at,
    updatedAt: r.updated_at,
  };
}

/** Persists per-task OAST reachability provisioning metadata (method, status, public URL, failure reason, timestamps). */
export class ReachabilityRepo {
  constructor(private readonly db: Database) {}

  get(taskId: string): TaskReachability | null {
    const row = this.db.get<ReachabilityRow>(`SELECT * FROM task_reachability WHERE task_id = ?`, taskId);
    return row ? mapRow(row) : null;
  }

  upsert(taskId: string, input: { method: string; status: TaskReachability['status']; publicUrl?: string | null; publicUrlConfigured?: boolean; failureReason?: string }): TaskReachability {
    const existing = this.get(taskId);
    const ts = nowIso();
    const publicUrl = input.publicUrl ? String(input.publicUrl).slice(0, 500) : null;
    const configured = input.publicUrlConfigured ?? Boolean(publicUrl);
    const failureReason = String(input.failureReason ?? '').slice(0, 2000);
    if (existing) {
      this.db.run(`UPDATE task_reachability SET method = ?, status = ?, public_url = ?, public_url_configured = ?, failure_reason = ?, updated_at = ? WHERE task_id = ?`,
        input.method, input.status, publicUrl, configured ? 1 : 0, failureReason, ts, taskId);
    } else {
      this.db.run(`INSERT INTO task_reachability(task_id, method, status, public_url, public_url_configured, failure_reason, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
        taskId, input.method, input.status, publicUrl, configured ? 1 : 0, failureReason, ts, ts);
    }
    return this.get(taskId)!;
  }
}
