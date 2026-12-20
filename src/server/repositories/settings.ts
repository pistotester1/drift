import type { AppSettings, ResourceLimits } from '../../shared/types.js';
import { Database } from '../db.js';
import { nowIso } from '../crypto.js';

export function defaultLimits(): ResourceLimits {
  return {
    maxRequestsPerTask: 1500,
    maxRequestsPerHost: 1000,
    maxConcurrentPerHost: 6,
    requestsPerSecond: 100,
    burstRequests: 50,
    maxResponseBytes: 3_000_000,
    maxDecompressedBytes: 5_000_000,
    maxToolCalls: 500,
    maxExternalToolRuns: 25,
    externalToolTimeoutSeconds: 120,
  };
}

export function defaultSettings(): AppSettings {
  return {
    agentRoles: {
      assessment: { providerId: '', model: '', thinking: 'medium' },
      verifier: { providerId: '', model: '', thinking: 'medium' },
      retest: { providerId: '', model: '', thinking: 'medium' },
    },
    defaultMaxTurns: 50,
    defaultTimeoutSeconds: 3600,
    defaultProfile: 'full',
    autoVerify: true,
    autoReportOnComplete: true,
    requireApprovalForStateChanges: true,
    approvalTimeoutSeconds: 900,
    stopGraceSeconds: 30,
    browserEnabled: true,
    defaultAllowStateChanges: false,
    limits: defaultLimits(),
  };
}

export class SettingsRepo {
  constructor(private readonly db: Database) {}

  get(): AppSettings {
    const defaults = defaultSettings();
    const row = this.db.get<{ value: string }>(`SELECT value FROM settings WHERE key = 'app'`);
    if (!row) return defaults;
    try {
      const stored = JSON.parse(row.value) as Partial<AppSettings>;
      return {
        ...defaults,
        ...stored,
        agentRoles: {
          assessment: { ...defaults.agentRoles.assessment, ...(stored.agentRoles?.assessment ?? {}) },
          verifier: { ...defaults.agentRoles.verifier, ...(stored.agentRoles?.verifier ?? {}) },
          retest: { ...defaults.agentRoles.retest, ...(stored.agentRoles?.retest ?? {}) },
        },
        limits: { ...defaults.limits, ...(stored.limits ?? {}) },
      };
    } catch {
      return defaults;
    }
  }

  save(patch: Partial<AppSettings>): AppSettings {
    const current = this.get();
    const merged: AppSettings = {
      ...current,
      ...patch,
      agentRoles: {
        assessment: { ...current.agentRoles.assessment, ...(patch.agentRoles?.assessment ?? {}) },
        verifier: { ...current.agentRoles.verifier, ...(patch.agentRoles?.verifier ?? {}) },
        retest: { ...current.agentRoles.retest, ...(patch.agentRoles?.retest ?? {}) },
      },
      limits: { ...current.limits, ...(patch.limits ?? {}) },
    };
    this.db.run(
      `INSERT INTO settings(key, value, updated_at) VALUES ('app', ?, ?)
       ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at`,
      JSON.stringify(merged),
      nowIso(),
    );
    return merged;
  }
}

export class AuditRepo {
  constructor(private readonly db: Database) {}

  add(actor: string, action: string, entityType = '', entityId = '', detail: Record<string, unknown> | null = null): void {
    this.db.run(
      `INSERT INTO audit_log(ts, actor, action, entity_type, entity_id, detail_json) VALUES (?, ?, ?, ?, ?, ?)`,
      nowIso(),
      actor,
      action,
      entityType,
      entityId,
      detail ? JSON.stringify(detail) : null,
    );
  }

  list(limit = 200): Array<Record<string, unknown>> {
    const rows = this.db.all<Record<string, unknown>>(`SELECT * FROM audit_log ORDER BY id DESC LIMIT ?`, Math.min(Math.max(limit, 1), 1000));
    return rows.map((r) => ({
      id: Number(r.id),
      ts: String(r.ts),
      actor: String(r.actor),
      action: String(r.action),
      entityType: String(r.entity_type ?? ''),
      entityId: String(r.entity_id ?? ''),
      detail: r.detail_json ? safeParse<Record<string, unknown> | null>(String(r.detail_json), null) : null,
    }));
  }
}

export function safeParse<T = unknown>(text: string | null | undefined, fallback: T): T {
  if (!text) return fallback;
  try {
    return JSON.parse(text) as T;
  } catch {
    return fallback;
  }
}
