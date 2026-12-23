import type { AgentModelConfig, AppSettings, ResourceLimits } from '../../shared/types.js';
import { AGENT_ROLES } from '../../shared/types.js';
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

export function defaultAgentRoles(): Record<string, AgentModelConfig> {
  return Object.fromEntries(AGENT_ROLES.map((role) => [role, { providerId: '', model: '', thinking: role === 'planner' || role === 'chain_analyst' || role === 'impact_escalation' || role === 'verifier' || role === 'validator' ? 'high' : 'medium' }])) as Record<string, AgentModelConfig>;
}

export function defaultSettings(): AppSettings {
  return {
    agentRoles: defaultAgentRoles() as AppSettings['agentRoles'],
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
    autonomousPlanning: true,
    defaultAutonomy: 'guided',
    plannerUseLlm: true,
    plannerMaxCycles: 24,
    maxParallelSpecialists: 2,
    discoveryMaxRequests: 80,
    discoveryMaxDepth: 3,
    maxSpecialistTurns: 8,
    maxSpecialistDepth: 1,
    taskMaxTokens: 1_000_000,
    taskMaxCostUsd: 10,
    oastEnabled: true,
    oastPublicUrl: '',
    oastTokenTtlSeconds: 86400,
    oastMaxTokensPerTask: 100,
    oastMaxInteractionsPerToken: 50,
    oastDnsEnabled: true,
    oastDnsZone: 'oast.drift.local',
    oastDnsPort: 53,
    oastDnsHost: '127.0.0.1',
    oastDnsResolveIp: '127.0.0.1',
    oastAutoTunnel: true,
    promptTokenBudget: 24000,
    validatorMandatory: true,
    orchestrationMode: 'full',
    providerFailureThreshold: 2,
    providerCooldownSeconds: 30,
    providerFallbackEnabled: true,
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
        agentRoles: Object.fromEntries(AGENT_ROLES.map((role) => [role, { ...defaults.agentRoles[role], ...((stored.agentRoles as Record<string, AgentModelConfig> | undefined)?.[role] ?? {}) }])) as AppSettings['agentRoles'],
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
      agentRoles: Object.fromEntries(AGENT_ROLES.map((role) => [role, { ...current.agentRoles[role], ...((patch.agentRoles as Record<string, AgentModelConfig> | undefined)?.[role] ?? {}) }])) as AppSettings['agentRoles'],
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
