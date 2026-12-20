import { Database } from '../db.js';
import { newId, nowIso } from '../crypto.js';
import type { WebhookPublic } from '../../shared/types.js';
import { safeParse } from './settings.js';

interface WebhookRow {
  id: string;
  name: string;
  url: string;
  events_json: string;
  enabled: number;
  secret_encrypted: string | null;
  secret_hint: string;
  last_status: number | null;
  last_message: string;
  last_triggered_at: string | null;
  created_at: string;
  updated_at: string;
}

export const WEBHOOK_EVENTS = ['task.completed', 'task.failed', 'approval.requested', 'finding.verified', 'retest.completed', 'webhook.test'] as const;

function mapPublic(r: WebhookRow): WebhookPublic {
  return {
    id: r.id,
    name: r.name,
    url: r.url,
    events: safeParse<string[]>(r.events_json, []),
    enabled: Boolean(r.enabled),
    hasSecret: Boolean(r.secret_encrypted),
    secretHint: r.secret_hint,
    lastStatus: r.last_status === null ? null : Number(r.last_status),
    lastMessage: r.last_message,
    lastTriggeredAt: r.last_triggered_at,
    createdAt: r.created_at,
    updatedAt: r.updated_at,
  };
}

export class WebhookRepo {
  constructor(private readonly db: Database) {}

  list(): WebhookPublic[] {
    return this.db.all<WebhookRow>(`SELECT * FROM webhooks ORDER BY created_at ASC`).map(mapPublic);
  }

  getRow(id: string): WebhookRow | undefined {
    return this.db.get<WebhookRow>(`SELECT * FROM webhooks WHERE id = ?`, id);
  }

  resolve(idOrPrefix: string): WebhookRow | undefined {
    const exact = this.getRow(idOrPrefix);
    if (exact) return exact;
    const rows = this.db.all<WebhookRow>(`SELECT * FROM webhooks WHERE id LIKE ? LIMIT 2`, `${idOrPrefix}%`);
    return rows.length === 1 ? rows[0] : undefined;
  }

  toPublic(row: WebhookRow): WebhookPublic {
    return mapPublic(row);
  }

  create(input: { name: string; url: string; events: string[]; enabled?: boolean; secretEncrypted?: string | null; secretHint?: string }): WebhookPublic {
    const id = newId('whk');
    const ts = nowIso();
    this.db.run(
      `INSERT INTO webhooks(id, name, url, events_json, enabled, secret_encrypted, secret_hint, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      id,
      input.name,
      input.url,
      JSON.stringify(input.events),
      input.enabled === false ? 0 : 1,
      input.secretEncrypted ?? null,
      input.secretHint ?? '',
      ts,
      ts,
    );
    return mapPublic(this.getRow(id)!);
  }

  update(id: string, patch: { name?: string; url?: string; events?: string[]; enabled?: boolean; secretEncrypted?: string | null; secretHint?: string }): WebhookPublic | undefined {
    const row = this.getRow(id);
    if (!row) return undefined;
    this.db.run(
      `UPDATE webhooks SET name = ?, url = ?, events_json = ?, enabled = ?, secret_encrypted = ?, secret_hint = ?, updated_at = ? WHERE id = ?`,
      patch.name ?? row.name,
      patch.url ?? row.url,
      patch.events ? JSON.stringify(patch.events) : row.events_json,
      patch.enabled !== undefined ? (patch.enabled ? 1 : 0) : row.enabled,
      patch.secretEncrypted !== undefined ? patch.secretEncrypted : row.secret_encrypted,
      patch.secretHint !== undefined ? patch.secretHint : row.secret_hint,
      nowIso(),
      id,
    );
    return mapPublic(this.getRow(id)!);
  }

  recordResult(id: string, status: number | null, message: string): void {
    this.db.run(`UPDATE webhooks SET last_status = ?, last_message = ?, last_triggered_at = ?, updated_at = ? WHERE id = ?`, status, message.slice(0, 500), nowIso(), nowIso(), id);
  }

  delete(id: string): boolean {
    return this.db.run(`DELETE FROM webhooks WHERE id = ?`, id).changes > 0;
  }
}
