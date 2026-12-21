import type {
  FindingCategory,
  ModelInfo,
  ScopeEntry,
  Severity,
  Task,
  TaskArtifact,
  TaskEvent,
  TaskKind,
  TaskPhase,
  TaskProfile,
  TaskStatus,
  ThinkingLevel,
  Confidence,
} from '../../shared/types.js';
import { Database } from '../db.js';
import { newId, nowIso } from '../crypto.js';
import { safeParse } from './settings.js';

export interface TaskRow {
  id: string;
  project_id: string;
  kind: TaskKind;
  restart_of: string | null;
  finding_id: string | null;
  retest_id: string | null;
  title: string;
  goal: string;
  target: string;
  instructions: string;
  profile: TaskProfile;
  scope_json: string;
  authorized: number;
  authorization_note: string;
  allow_destructive: number;
  max_turns: number;
  timeout_seconds: number;
  status: TaskStatus;
  previous_status: string | null;
  phase: TaskPhase;
  progress: number;
  progress_note: string;
  provider_id: string | null;
  model: string;
  verifier_provider_id: string | null;
  verifier_model: string;
  thinking: ThinkingLevel;
  current_agent: string;
  agent_role: string;
  turns: number;
  tokens_in: number;
  tokens_out: number;
  tokens_cache_read: number;
  tokens_cache_write: number;
  cost: number;
  cost_basis: string;
  autonomy: string;
  policy_id: string | null;
  conversation_id: string | null;
  session_file: string | null;
  finish_called: number;
  finish_summary: string;
  error: string;
  pause_reason: string;
  stop_requested: number;
  run_state_json: string;
  created_at: string;
  started_at: string | null;
  updated_at: string;
  paused_at: string | null;
  ended_at: string | null;
  last_heartbeat: string | null;
  project_name?: string;
  findings_count?: number;
  confirmed_count?: number;
  candidates_count?: number;
  pending_approvals?: number;
}

export interface TaskCreate {
  projectId: string;
  kind?: TaskKind;
  restartOf?: string | null;
  findingId?: string | null;
  retestId?: string | null;
  title: string;
  goal?: string;
  target?: string;
  instructions?: string;
  profile?: TaskProfile;
  scope: ScopeEntry[];
  authorized: boolean;
  authorizationNote: string;
  allowDestructive?: boolean;
  maxTurns?: number;
  timeoutSeconds?: number;
  providerId?: string | null;
  model?: string;
  verifierProviderId?: string | null;
  verifierModel?: string;
  thinking?: ThinkingLevel;
  autonomy?: string;
  policyId?: string | null;
  conversationId?: string | null;
}

export interface TaskListFilter {
  projectId?: string;
  status?: string;
  kind?: string;
  findingId?: string;
  restartOf?: string;
  search?: string;
  limit?: number;
  offset?: number;
}

export interface EventInput {
  type: string;
  level?: TaskEvent['level'];
  source?: string;
  message: string;
  data?: Record<string, unknown> | null;
}

export interface ArtifactRow {
  id: string;
  task_id: string;
  kind: string;
  role: string;
  title: string;
  content_type: string;
  file_path: string | null;
  content_text: string | null;
  sha256: string;
  size: number;
  agent_name: string;
  session_id: string | null;
  run_id: string | null;
  created_at: string;
}

export function taskFromRow(r: TaskRow): Task {
  return {
    id: r.id,
    projectId: r.project_id,
    projectName: r.project_name,
    kind: r.kind,
    restartOf: r.restart_of,
    findingId: r.finding_id,
    retestId: r.retest_id,
    title: r.title,
    goal: r.goal,
    target: r.target,
    instructions: r.instructions,
    profile: r.profile,
    scope: safeParse<ScopeEntry[]>(r.scope_json, []),
    authorized: Boolean(r.authorized),
    authorizationNote: r.authorization_note,
    allowDestructive: Boolean(r.allow_destructive),
    maxTurns: Number(r.max_turns),
    timeoutSeconds: Number(r.timeout_seconds),
    status: r.status,
    phase: r.phase,
    progress: Number(r.progress),
    progressNote: r.progress_note,
    providerId: r.provider_id,
    model: r.model,
    verifierProviderId: r.verifier_provider_id,
    verifierModel: r.verifier_model,
    thinking: r.thinking,
    currentAgent: r.current_agent,
    turns: Number(r.turns),
    tokensIn: Number(r.tokens_in),
    tokensOut: Number(r.tokens_out),
    tokensCacheRead: Number(r.tokens_cache_read ?? 0),
    tokensCacheWrite: Number(r.tokens_cache_write ?? 0),
    cost: Number(r.cost),
    costBasis: (r.cost_basis as Task['costBasis']) ?? 'unknown',
    sessionFile: r.session_file,
    agentRole: r.agent_role,
    finishCalled: Boolean(r.finish_called),
    finishSummary: r.finish_summary,
    error: r.error,
    pauseReason: r.pause_reason,
    stopRequested: Boolean(r.stop_requested),
    autonomy: (r.autonomy as Task['autonomy']) ?? 'guided',
    policyId: r.policy_id ?? null,
    conversationId: r.conversation_id ?? null,
    runState: safeParse<Record<string, unknown>>(r.run_state_json, {}),
    findingsCount: Number(r.findings_count ?? 0),
    confirmedCount: Number(r.confirmed_count ?? 0),
    candidatesCount: Number(r.candidates_count ?? 0),
    pendingApprovals: Number(r.pending_approvals ?? 0),
    createdAt: r.created_at,
    startedAt: r.started_at,
    updatedAt: r.updated_at,
    pausedAt: r.paused_at,
    endedAt: r.ended_at,
    lastHeartbeat: r.last_heartbeat,
  };
}

export function artifactFromRow(r: ArtifactRow): TaskArtifact {
  return {
    id: r.id,
    taskId: r.task_id,
    kind: r.kind,
    title: r.title,
    contentType: r.content_type,
    sha256: r.sha256,
    size: Number(r.size),
    role: r.role,
    agentName: r.agent_name || r.role,
    sessionId: r.session_id ?? null,
    runId: r.run_id ?? null,
    createdAt: r.created_at,
  };
}

export type TaskUpdate = Partial<Omit<Task, 'id' | 'createdAt' | 'projectName' | 'findingsCount' | 'confirmedCount' | 'candidatesCount' | 'pendingApprovals' | 'projectId' | 'kind' | 'restartOf' | 'findingId' | 'retestId'>>;

const TASK_UPDATE_COLUMNS: Record<string, { col: string; kind: 'plain' | 'bool' | 'json' }> = {
  title: { col: 'title', kind: 'plain' },
  goal: { col: 'goal', kind: 'plain' },
  target: { col: 'target', kind: 'plain' },
  instructions: { col: 'instructions', kind: 'plain' },
  profile: { col: 'profile', kind: 'plain' },
  scope: { col: 'scope_json', kind: 'json' },
  authorized: { col: 'authorized', kind: 'bool' },
  authorizationNote: { col: 'authorization_note', kind: 'plain' },
  allowDestructive: { col: 'allow_destructive', kind: 'bool' },
  maxTurns: { col: 'max_turns', kind: 'plain' },
  timeoutSeconds: { col: 'timeout_seconds', kind: 'plain' },
  status: { col: 'status', kind: 'plain' },
  phase: { col: 'phase', kind: 'plain' },
  progress: { col: 'progress', kind: 'plain' },
  progressNote: { col: 'progress_note', kind: 'plain' },
  providerId: { col: 'provider_id', kind: 'plain' },
  model: { col: 'model', kind: 'plain' },
  verifierProviderId: { col: 'verifier_provider_id', kind: 'plain' },
  verifierModel: { col: 'verifier_model', kind: 'plain' },
  thinking: { col: 'thinking', kind: 'plain' },
  currentAgent: { col: 'current_agent', kind: 'plain' },
  agentRole: { col: 'agent_role', kind: 'plain' },
  turns: { col: 'turns', kind: 'plain' },
  tokensIn: { col: 'tokens_in', kind: 'plain' },
  tokensOut: { col: 'tokens_out', kind: 'plain' },
  tokensCacheRead: { col: 'tokens_cache_read', kind: 'plain' },
  tokensCacheWrite: { col: 'tokens_cache_write', kind: 'plain' },
  cost: { col: 'cost', kind: 'plain' },
  costBasis: { col: 'cost_basis', kind: 'plain' },
  sessionFile: { col: 'session_file', kind: 'plain' },
  finishCalled: { col: 'finish_called', kind: 'bool' },
  finishSummary: { col: 'finish_summary', kind: 'plain' },
  error: { col: 'error', kind: 'plain' },
  pauseReason: { col: 'pause_reason', kind: 'plain' },
  stopRequested: { col: 'stop_requested', kind: 'bool' },
  autonomy: { col: 'autonomy', kind: 'plain' },
  policyId: { col: 'policy_id', kind: 'plain' },
  conversationId: { col: 'conversation_id', kind: 'plain' },
  runState: { col: 'run_state_json', kind: 'json' },
  startedAt: { col: 'started_at', kind: 'plain' },
  pausedAt: { col: 'paused_at', kind: 'plain' },
  endedAt: { col: 'ended_at', kind: 'plain' },
  lastHeartbeat: { col: 'last_heartbeat', kind: 'plain' },
};

export class TaskRepo {
  constructor(private readonly db: Database) {}

  create(input: TaskCreate): Task {
    const id = newId('tsk');
    const ts = nowIso();
    this.db.run(
      `INSERT INTO tasks(id, project_id, kind, restart_of, finding_id, retest_id, title, goal, target, instructions, profile, scope_json, authorized, authorization_note,
        allow_destructive, max_turns, timeout_seconds, status, phase, progress, provider_id, model, verifier_provider_id, verifier_model, thinking, autonomy, policy_id, conversation_id, created_at, updated_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'queued', 'planning', 0, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      id,
      input.projectId,
      input.kind ?? 'assessment',
      input.restartOf ?? null,
      input.findingId ?? null,
      input.retestId ?? null,
      input.title,
      input.goal ?? '',
      input.target ?? '',
      input.instructions ?? '',
      input.profile ?? 'full',
      JSON.stringify(input.scope),
      input.authorized ? 1 : 0,
      input.authorizationNote,
      input.allowDestructive ? 1 : 0,
      input.maxTurns ?? 50,
      input.timeoutSeconds ?? 3600,
      input.providerId ?? null,
      input.model ?? '',
      input.verifierProviderId ?? null,
      input.verifierModel ?? '',
      input.thinking ?? 'medium',
      input.autonomy ?? 'guided',
      input.policyId ?? null,
      input.conversationId ?? null,
      ts,
      ts,
    );
    return this.get(id)!;
  }

  get(id: string): Task | undefined {
    const row = this.db.get<TaskRow>(`${this.baseSelect()} WHERE t.id = ?`, id);
    return row ? taskFromRow(row) : undefined;
  }

  getRow(id: string): TaskRow | undefined {
    return this.db.get<TaskRow>(`SELECT * FROM tasks WHERE id = ?`, id);
  }

  resolve(idOrPrefix: string): Task | undefined {
    const exact = this.get(idOrPrefix);
    if (exact) return exact;
    const rows = this.db.all<{ id: string }>(`SELECT id FROM tasks WHERE id LIKE ? LIMIT 2`, `${idOrPrefix}%`);
    return rows.length === 1 ? this.get(rows[0].id) : undefined;
  }

  private baseSelect(): string {
    return `SELECT t.*, p.name AS project_name,
      (SELECT COUNT(*) FROM findings f WHERE f.task_id = t.id AND f.lifecycle = 'promoted') AS findings_count,
      (SELECT COUNT(*) FROM findings f WHERE f.task_id = t.id AND f.lifecycle = 'promoted' AND f.verification_status = 'confirmed') AS confirmed_count,
      (SELECT COUNT(*) FROM findings f WHERE f.task_id = t.id AND f.lifecycle != 'promoted') AS candidates_count,
      (SELECT COUNT(*) FROM approvals a WHERE a.task_id = t.id AND a.status = 'pending') AS pending_approvals
      FROM tasks t JOIN projects p ON p.id = t.project_id`;
  }

  list(filter: TaskListFilter = {}): Task[] {
    const where: string[] = [];
    const params: (string | number)[] = [];
    if (filter.projectId) {
      where.push('t.project_id = ?');
      params.push(filter.projectId);
    }
    if (filter.status) {
      const statuses = filter.status.split(',').map((s) => s.trim()).filter(Boolean);
      if (statuses.length) {
        where.push(`t.status IN (${statuses.map(() => '?').join(',')})`);
        params.push(...statuses);
      }
    }
    if (filter.kind) {
      where.push('t.kind = ?');
      params.push(filter.kind);
    }
    if (filter.findingId) {
      where.push('t.finding_id = ?');
      params.push(filter.findingId);
    }
    if (filter.restartOf) {
      where.push('t.restart_of = ?');
      params.push(filter.restartOf);
    }
    if (filter.search) {
      where.push('(t.title LIKE ? OR t.goal LIKE ? OR t.target LIKE ?)');
      const q = `%${filter.search}%`;
      params.push(q, q, q);
    }
    const limit = Math.min(Math.max(filter.limit ?? 100, 1), 500);
    const offset = Math.max(filter.offset ?? 0, 0);
    const sql = `${this.baseSelect()} ${where.length ? 'WHERE ' + where.join(' AND ') : ''} ORDER BY t.created_at DESC LIMIT ? OFFSET ?`;
    return this.db.all<TaskRow>(sql, ...params, limit, offset).map(taskFromRow);
  }

  update(id: string, patch: TaskUpdate): Task | undefined {
    const sets: string[] = [];
    const vals: (string | number | null)[] = [];
    for (const [key, val] of Object.entries(patch)) {
      const def = TASK_UPDATE_COLUMNS[key];
      if (!def || val === undefined) continue;
      sets.push(`${def.col} = ?`);
      if (def.kind === 'json') vals.push(JSON.stringify(val));
      else if (def.kind === 'bool') vals.push(val ? 1 : 0);
      else vals.push(val as string | number | null);
    }
    sets.push('updated_at = ?');
    vals.push(nowIso(), id);
    this.db.run(`UPDATE tasks SET ${sets.join(', ')} WHERE id = ?`, ...vals);
    return this.get(id);
  }

  /** Internal helper for columns not in TaskUpdate. */
  setPreviousStatus(id: string, status: string | null): void {
    this.db.run(`UPDATE tasks SET previous_status = ?, updated_at = ? WHERE id = ?`, status, nowIso(), id);
  }

  getPreviousStatus(id: string): string | null {
    const r = this.db.get<{ previous_status: string | null }>(`SELECT previous_status FROM tasks WHERE id = ?`, id);
    return r?.previous_status ?? null;
  }

  getAgentAuth(id: string): { tokenHash: string; role: string } | undefined {
    const r = this.db.get<{ agent_token_hash: string | null; agent_role: string }>(`SELECT agent_token_hash, agent_role FROM tasks WHERE id = ?`, id);
    if (!r) return undefined;
    return { tokenHash: r.agent_token_hash ?? '', role: r.agent_role ?? '' };
  }

  setAgentAuth(id: string, tokenHash: string | null, role: string, meta: { runId?: string | null; findingId?: string | null; name?: string; purpose?: string; promptVersion?: string } = {}): string | undefined {
    let sessionId: string | undefined;
    this.db.transaction(() => {
      const ts = nowIso();
      this.db.run(`UPDATE agent_sessions SET revoked_at = ? WHERE task_id = ? AND revoked_at IS NULL`, ts, id);
      this.db.run(`UPDATE tasks SET agent_token_hash = ?, agent_role = ?, updated_at = ? WHERE id = ?`, tokenHash, role, ts, id);
      if (tokenHash) {
        sessionId = newId('ags');
        this.db.run(`INSERT INTO agent_sessions(id, task_id, role, name, token_hash, run_id, finding_id, purpose, prompt_version, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`, sessionId, id, role, meta.name ?? role, tokenHash, meta.runId ?? null, meta.findingId ?? null, meta.purpose ?? 'agent', meta.promptVersion ?? '', ts);
      }
    });
    return sessionId;
  }

  /** Add an auxiliary agent token (specialist subagent) without disturbing the primary lead/verifier token. */
  createAgentSession(taskId: string, role: string, tokenHash: string, name = '', meta: { runId?: string | null; findingId?: string | null; purpose?: string; promptVersion?: string } = {}): string {
    const id = newId('ags');
    this.db.run(`INSERT INTO agent_sessions(id, task_id, role, name, token_hash, run_id, finding_id, purpose, prompt_version, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`, id, taskId, role, name, tokenHash, meta.runId ?? null, meta.findingId ?? null, meta.purpose ?? role, meta.promptVersion ?? '', nowIso());
    return id;
  }

  revokeAgentSession(sessionId: string): void {
    this.db.run(`UPDATE agent_sessions SET revoked_at = ? WHERE id = ? AND revoked_at IS NULL`, nowIso(), sessionId);
  }

  getAgentSessionByHash(taskId: string, tokenHash: string): { id: string; taskId: string; role: string; name: string; runId: string | null; findingId: string | null; purpose: string; promptVersion: string } | undefined {
    const r = this.db.get<{ id: string; task_id: string; role: string; name: string; run_id: string | null; finding_id: string | null; purpose: string; prompt_version: string }>(`SELECT id, task_id, role, name, run_id, finding_id, purpose, prompt_version FROM agent_sessions WHERE task_id = ? AND token_hash = ? AND revoked_at IS NULL`, taskId, tokenHash);
    return r ? { id: r.id, taskId: r.task_id, role: r.role, name: r.name, runId: r.run_id ?? null, findingId: r.finding_id ?? null, purpose: r.purpose ?? 'agent', promptVersion: r.prompt_version ?? '' } : undefined;
  }

  /** Verify a session token belongs to this task/run (used for evidence provenance checks). */
  getAgentSessionById(id: string): { id: string; taskId: string; role: string; name: string; runId: string | null; findingId: string | null } | undefined {
    const r = this.db.get<{ id: string; task_id: string; role: string; name: string; run_id: string | null; finding_id: string | null }>(`SELECT id, task_id, role, name, run_id, finding_id FROM agent_sessions WHERE id = ?`, id);
    return r ? { id: r.id, taskId: r.task_id, role: r.role, name: r.name, runId: r.run_id ?? null, findingId: r.finding_id ?? null } : undefined;
  }

  delete(id: string): void {
    this.db.run(`DELETE FROM tasks WHERE id = ?`, id);
  }

  countByStatus(): Record<string, number> {
    const rows = this.db.all<{ status: string; c: number }>(`SELECT status, COUNT(*) AS c FROM tasks GROUP BY status`);
    const out: Record<string, number> = {};
    for (const r of rows) out[r.status] = Number(r.c);
    return out;
  }

  addEvent(taskId: string, event: EventInput): TaskEvent {
    const ts = nowIso();
    const level = event.level ?? 'info';
    const source = event.source ?? 'system';
    const data = event.data ? JSON.stringify(event.data) : null;
    const r = this.db.run(
      `INSERT INTO task_events(task_id, ts, type, level, source, message, data_json) VALUES (?, ?, ?, ?, ?, ?, ?)`,
      taskId,
      ts,
      event.type,
      level,
      source,
      event.message,
      data,
    );
    return {
      id: r.lastInsertRowid,
      taskId,
      ts,
      type: event.type,
      level,
      source,
      message: event.message,
      data: event.data ?? null,
    };
  }

  listEvents(taskId: string, opts: { afterId?: number; limit?: number; order?: 'asc' | 'desc'; types?: string[]; level?: string } = {}): TaskEvent[] {
    const where = ['task_id = ?'];
    const params: (string | number)[] = [taskId];
    if (opts.afterId !== undefined) {
      where.push('id > ?');
      params.push(opts.afterId);
    }
    if (opts.level) {
      where.push('level = ?');
      params.push(opts.level);
    }
    if (opts.types?.length) {
      where.push(`type IN (${opts.types.map(() => '?').join(',')})`);
      params.push(...opts.types);
    }
    const limit = Math.min(Math.max(opts.limit ?? 200, 1), 2000);
    const order = opts.order === 'asc' ? 'ASC' : 'DESC';
    const rows = this.db.all<Record<string, unknown>>(
      `SELECT * FROM task_events WHERE ${where.join(' AND ')} ORDER BY id ${order} LIMIT ?`,
      ...params,
      limit,
    );
    return rows.map(eventFromRow);
  }

  addCheckpoint(taskId: string, kind: string, state: Record<string, unknown>): void {
    this.db.run(`INSERT INTO task_checkpoints(task_id, kind, state_json, created_at) VALUES (?, ?, ?, ?)`, taskId, kind, JSON.stringify(state), nowIso());
  }

  listCheckpoints(taskId: string, limit = 50): Array<{ id: number; kind: string; state: Record<string, unknown>; createdAt: string }> {
    const rows = this.db.all<{ id: number; kind: string; state_json: string; created_at: string }>(`SELECT * FROM task_checkpoints WHERE task_id = ? ORDER BY id DESC LIMIT ?`, taskId, limit);
    return rows.map((r) => ({ id: Number(r.id), kind: r.kind, state: safeParse(r.state_json, {}), createdAt: r.created_at }));
  }

  addArtifact(taskId: string, input: { kind: string; role?: string; title: string; contentType?: string; filePath?: string | null; contentText?: string | null; sha256: string; size: number; agentName?: string; sessionId?: string | null; runId?: string | null }): TaskArtifact {
    const id = newId('art');
    this.db.run(
      `INSERT INTO task_artifacts(id, task_id, kind, role, title, content_type, file_path, content_text, sha256, size, agent_name, session_id, run_id, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      id,
      taskId,
      input.kind,
      input.role ?? 'assessment',
      input.title,
      input.contentType ?? 'text/plain',
      input.filePath ?? null,
      input.contentText ?? null,
      input.sha256,
      input.size,
      input.agentName ?? input.role ?? 'assessment',
      input.sessionId ?? null,
      input.runId ?? null,
      nowIso(),
    );
    return artifactFromRow(this.getArtifactRow(id)!);
  }

  getArtifactRow(id: string): ArtifactRow | undefined {
    return this.db.get<ArtifactRow>(`SELECT * FROM task_artifacts WHERE id = ?`, id);
  }

  listArtifacts(taskId: string): TaskArtifact[] {
    return this.db.all<ArtifactRow>(`SELECT * FROM task_artifacts WHERE task_id = ? ORDER BY created_at DESC`, taskId).map(artifactFromRow);
  }
}

function eventFromRow(r: Record<string, unknown>): TaskEvent {
  return {
    id: Number(r.id),
    taskId: String(r.task_id),
    ts: String(r.ts),
    type: String(r.type),
    level: (r.level as TaskEvent['level']) ?? 'info',
    source: String(r.source ?? 'system'),
    message: String(r.message ?? ''),
    data: r.data_json ? safeParse<Record<string, unknown>>(String(r.data_json), {}) : null,
  };
}

export type { ModelInfo, ScopeEntry, Severity, FindingCategory, Confidence };
