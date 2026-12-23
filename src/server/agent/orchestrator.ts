import fs from 'node:fs';
import path from 'node:path';
import type { Chain, CreateTaskInput, Finding, ImpactAssessment, OrchestrationMode, Project, PromotionRetest, Retest, RunKind, RunStatus, ScopeEntry, Task, TaskEvent, TaskPhase, TaskProfile, ThinkingLevel } from '../../shared/types.js';
import { TASK_PROFILES, TASK_STATUSES, TERMINAL_TASK_STATUSES, THINKING_LEVELS } from '../../shared/types.js';
import { RuntimePaths } from '../config.js';
import { EventBus } from '../events.js';
import { HttpError } from '../repositories/approvals.js';
import { ApprovalService } from '../repositories/approvals.js';
import { FindingRepo } from '../repositories/findings.js';
import { ProjectRepo, normalizeScopeEntry } from '../repositories/projects.js';
import { AuditRepo, SettingsRepo } from '../repositories/settings.js';
import { TaskRepo } from '../repositories/tasks.js';
import { TrafficRepo } from '../repositories/traffic.js';
import { ProviderService } from '../providers/service.js';
import { ReportService } from '../reports/service.js';
import { parseScopeSpec } from '../scope.js';
import { BrowserManager } from '../tools/browser.js';
import { hashToken, newId, nowIso, randomToken, redactText } from '../crypto.js';
import { PiRpcClient, type PiRecord } from './rpc-client.js';
import { buildChainAnalystUserPrompt, buildImpactAnalystUserPrompt, buildInitialUserPrompt, buildPromotionRetestUserPrompt, buildResumeUserPrompt, buildRetestResumePrompt, buildRetestUserPrompt, buildSpecialistUserPrompt, buildStopSteerMessage, buildSystemPromptWithMeta, buildVerifierUserPrompt, type PromptRole } from './prompts.js';
import { getSkill, listSkills, recommendSkills, retrievePlaybooks, SPECIALISTS } from '../catalog.js';
import { SPECIALIST_PROMPT_ROLE } from './prompting/roles.js';
import type { KnowledgeRepo } from '../repositories/knowledge.js';
import type { PlanRepo } from '../repositories/plans.js';
import type { RunRepo } from '../repositories/runs.js';
import type { CoverageRepo } from '../repositories/coverage.js';
import type { ResourceGovernor } from '../services/governor.js';
import type { AgentSessionInfo, DelegateResult } from '../tools/gateway.js';
import type { PromptRepo } from '../repositories/prompts.js';
import type { ExplorationRepo } from '../repositories/exploration.js';
import type { CollabRepo } from '../repositories/collab.js';
import type { ChainRepo } from '../repositories/chains.js';
import type { ImpactRepo } from '../repositories/impact.js';
import type { PromotionRetestRepo, LifecycleEventRepo } from '../repositories/promotion.js';
import type { PolicyRepo } from '../repositories/policies.js';
import type { LifecycleService } from '../services/lifecycle.js';
import { parsePlannerProposals } from '../services/planner.js';
import { sortVerificationQueue } from '../services/verification-priority.js';
import type { PlannerProposal, PlannerService } from '../services/planner.js';
import type { ChainEngine } from '../services/chains.js';
import type { ImpactEngine } from '../services/impact.js';
import type { PlaybookLoadRepo } from '../repositories/playbooks.js';
import type { FalsePositiveIntelligenceService } from '../services/false-positive.js';
import type { TunnelProvisioner } from '../services/tunnel.js';
import { deterministicTriageCandidate, LEAN_DELEGATION_BLOCKED_SPECIALISTS, normalizeOrchestrationMode } from '../services/lean-orchestration.js';

export interface OrchestratorDeps {
  paths: RuntimePaths;
  baseUrl: () => string;
  piCliPath: string;
  extensionPath: string;
  tasks: TaskRepo;
  projects: ProjectRepo;
  findings: FindingRepo;
  traffic: TrafficRepo;
  providers: ProviderService;
  settings: SettingsRepo;
  approvals: ApprovalService;
  reports: ReportService;
  knowledge: KnowledgeRepo;
  plans: PlanRepo;
  browser: BrowserManager;
  bus: EventBus;
  audit: AuditRepo;
  coverage: CoverageRepo;
  governor: ResourceGovernor;
  runs: RunRepo;
  prompts: PromptRepo;
  plannerCycles?: import('../repositories/planner.js').PlannerCycleRepo;
  exploration: ExplorationRepo;
  collab: CollabRepo;
  chains: ChainRepo;
  impact: ImpactRepo;
  promotionRetests: PromotionRetestRepo;
  lifecycleEvents: LifecycleEventRepo;
  policies: PolicyRepo;
  lifecycle: LifecycleService;
  planner: PlannerService;
  chainEngine: ChainEngine;
  impactEngine: ImpactEngine;
  playbookLoads?: PlaybookLoadRepo;
  falsePositive?: FalsePositiveIntelligenceService;
  clearHttpState?: (taskId: string) => void;
  tunnel?: TunnelProvisioner;
}

interface SettleInfo {
  aborted: boolean;
  crashed?: boolean;
  code?: number | null;
  signal?: NodeJS.Signals | null;
  error?: string;
}

interface ActiveRun {
  taskId: string;
  role: PromptRole;
  findingId?: string;
  rpc: PiRpcClient;
  tokenHash: string;
  settle: Promise<SettleInfo>;
  settled: boolean;
  resolveSettle: (info: SettleInfo) => void;
  resetSettle: () => void;
  unsubs: Array<() => void>;
  heartbeat?: NodeJS.Timeout;
  timeout?: NodeJS.Timeout;
  stopTimer?: NodeJS.Timeout;
  deltaBuf: string;
  deltaTimer?: NodeJS.Timeout;
  lastAssistantText: string;
  reminders: number;
  turns: number;
  cleanupStarted: boolean;
  limitExceeded?: string;
  timeoutExceeded?: string;
  abortSent?: boolean;
  sessionFile?: string;
  auxiliary?: boolean;
  ephemeralSession?: boolean;
  auxKey?: string;
  sessionId?: string;
  turnLimit?: number;
  specialistType?: string;
  runDbId: string;
  agentName: string;
  model: string;
  providerId: string;
  fallbackFrom?: { providerId: string; providerName: string; model: string; reason: string };
  promptVersionId: string;
  modelPricing?: { input: number; output: number; cacheRead?: number; cacheWrite?: number } | null;
  modelFree: boolean;
  settleInfo?: SettleInfo;
  finalStatus?: RunStatus;
  runTokensIn: number;
  runTokensOut: number;
  runTokensCacheRead: number;
  runTokensCacheWrite: number;
  runCost: number;
  runCostBasis: 'reported' | 'estimated' | 'free' | 'unknown';
}

type CostBasis = 'reported' | 'estimated' | 'free' | 'unknown';

/** Merge cost-basis provenance across usage events/runs without silently promoting derived costs to provider-reported. */
function mergeCostBasis(prev: CostBasis, next: CostBasis): CostBasis {
  if (prev === 'unknown') return next;
  if (next === 'unknown') return prev;
  if (prev === next) return prev;
  if (prev === 'free') return next;
  if (next === 'free') return prev;
  // reported + estimated stays conservatively estimated (total mixes exact and derived components).
  return 'estimated';
}

function delay(ms: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

function trunc(s: string, max: number): string {
  return s.length > max ? s.slice(0, max) + '…' : s;
}

function isTerminal(status: string): boolean {
  return (TERMINAL_TASK_STATUSES as string[]).includes(status);
}

function cleanPiEnv(baseUrl: string, apiKey: string, agentToken: string, taskId: string, role: PromptRole, agentDir: string): NodeJS.ProcessEnv {
  const keep = ['PATH', 'Path', 'HOME', 'USERPROFILE', 'HOMEDRIVE', 'HOMEPATH', 'SystemRoot', 'SYSTEMROOT', 'WINDIR', 'windir', 'COMSPEC', 'ComSpec', 'PATHEXT', 'APPDATA', 'LOCALAPPDATA', 'PROGRAMDATA', 'PROGRAMFILES', 'PROGRAMFILES(X86)', 'TEMP', 'TMP', 'TMPDIR', 'LANG', 'LC_ALL', 'TZ'];
  const env: NodeJS.ProcessEnv = {};
  for (const k of keep) if (process.env[k] !== undefined) env[k] = process.env[k];
  env.DRIFT_API_URL = baseUrl;
  env.DRIFT_AGENT_TOKEN = agentToken;
  env.DRIFT_TASK_ID = taskId;
  env.DRIFT_AGENT_ROLE = role;
  env.DRIFT_LLM_KEY = apiKey;
  env.PI_CODING_AGENT_DIR = agentDir;
  env.PI_OFFLINE = '1';
  env.NO_COLOR = '1';
  env.FORCE_COLOR = '0';
  env.TERM = 'dumb';
  return env;
}

function extractAssistantText(message: Record<string, unknown>): string {
  const content = message.content;
  if (typeof content === 'string') return content;
  if (!Array.isArray(content)) return '';
  return content
    .filter((b): b is Record<string, unknown> => Boolean(b) && typeof b === 'object' && (b as Record<string, unknown>).type === 'text')
    .map((b) => String(b.text ?? ''))
    .join('\n')
    .trim();
}

interface DelegateSlotWaiter {
  resolve: () => void;
  reject: (err: Error) => void;
  signal?: AbortSignal;
  onAbort?: () => void;
}

export class Orchestrator {
  private readonly runs = new Map<string, ActiveRun>();
  private readonly subRuns = new Map<string, ActiveRun>();
  private readonly controlLocks = new Map<string, Promise<void>>();
  private readonly delegateLocks = new Map<string, Promise<void>>();
  private readonly delegateSlots = new Map<string, { active: number; waiters: DelegateSlotWaiter[] }>();
  private readonly pendingPlannerTriggers = new Map<string, Array<{ trigger: string; detail: Record<string, unknown>; ts: string }>>();
  private shuttingDown = false;

  constructor(private readonly deps: OrchestratorDeps) {
    // Event-driven replanning: gateway/orchestrator triggers are applied immediately and queued here so the
    // continuous autonomous planner loop consumes them as trigger context in its next cycle.
    this.deps.bus.subscribe((ev) => {
      if (ev.type !== 'planner.trigger') return;
      const taskId = String(ev.data.taskId ?? '');
      if (!taskId) return;
      const trigger = String(ev.data.trigger ?? 'event');
      const activeTask = this.deps.tasks.get(taskId);
      if (!activeTask || !['running', 'waiting_approval'].includes(activeTask.status)) return;
      const rawDetail = ev.data.detail && typeof ev.data.detail === 'object' ? ev.data.detail as Record<string, unknown> : {};
      const queue = this.pendingPlannerTriggers.get(taskId) ?? [];
      queue.push({ trigger, detail: rawDetail, ts: ev.ts });
      // Bound memory under very chatty tools; keep newest triggers.
      while (queue.length > 40) queue.shift();
      this.pendingPlannerTriggers.set(taskId, queue);
    });
  }

  // -------------------------------------------------------------------------
  // Helpers
  // -------------------------------------------------------------------------

  private async withControl<T>(taskId: string, fn: () => Promise<T> | T): Promise<T> {
    const prev = this.controlLocks.get(taskId) ?? Promise.resolve();
    let release!: () => void;
    const current = new Promise<void>((resolve) => {
      release = resolve;
    });
    const chained = prev.catch(() => undefined).then(() => current);
    this.controlLocks.set(taskId, chained);
    await prev.catch(() => undefined);
    try {
      return await fn();
    } finally {
      release();
      if (this.controlLocks.get(taskId) === chained) {
        // Keep the resolved promise; deleting could race with a waiter that already captured `prev`.
        void chained.finally(() => {
          if (this.controlLocks.get(taskId) === chained) this.controlLocks.delete(taskId);
        });
      }
    }
  }

  private addEvent(taskId: string, event: Omit<TaskEvent, 'id' | 'taskId' | 'ts' | 'data'> & { data?: Record<string, unknown> | null }): TaskEvent {
    const e = this.deps.tasks.addEvent(taskId, event);
    this.deps.bus.emit('task.event', { taskId, event: e });
    return e;
  }

  private emitTask(taskId: string): Task | undefined {
    const t = this.deps.tasks.get(taskId);
    if (t) {
      if (['completed', 'failed', 'canceled', 'stopped'].includes(t.status)) this.pendingPlannerTriggers.delete(taskId);
      this.deps.bus.emit('task.updated', { task: t });
    }
    return t;
  }

  private drainPendingPlannerTriggers(taskId: string, max = 12): Array<{ trigger: string; detail: Record<string, unknown>; ts: string }> {
    const queue = this.pendingPlannerTriggers.get(taskId) ?? [];
    const taken = queue.splice(0, max);
    if (queue.length) this.pendingPlannerTriggers.set(taskId, queue);
    else this.pendingPlannerTriggers.delete(taskId);
    return taken;
  }

  /** Apply an orchestrator-origin planner trigger and publish it to the replanning queue. */
  private recordPlannerTrigger(taskId: string, trigger: string, detail: Record<string, unknown>, source = 'orchestrator'): void {
    const task = this.deps.tasks.get(taskId);
    if (!task || !this.deps.planner) return;
    let created: ReturnType<PlannerService['applyTrigger']> = [];
    try { created = this.deps.planner.applyTrigger(task, trigger, detail); } catch { /* best effort */ }
    this.addEvent(taskId, {
      type: 'planner_trigger',
      level: 'info',
      source,
      message: `Planner trigger "${trigger}": ${created.length ? `${created.length} node(s) added` : 'processed (no new node/duplicate)'}`,
      data: { trigger, created: created.map((n) => ({ id: n.id, kind: n.kind, title: n.title })), detail: { ...detail, content: typeof detail.content === 'string' ? detail.content.slice(0, 400) : undefined } },
    });
    this.deps.bus.emit('planner.trigger', { taskId, trigger, detail: { ...detail, alreadyApplied: true }, created: created.map((n) => n.id), source });
    if (created.length) this.deps.bus.emit('exploration.updated', { taskId, nodeId: created[0]!.id });
  }

  private syncRetestStatus(taskId: string, status: string, extra: { error?: string; startedAt?: string; endedAt?: string | null } = {}): Retest | undefined {
    const retest = this.deps.findings.getRetestByTask(taskId);
    if (!retest) return undefined;
    const patch: Parameters<FindingRepo['updateRetest']>[1] = { status };
    if (extra.error !== undefined) patch.error = extra.error;
    if (extra.startedAt) patch.startedAt = extra.startedAt;
    if (extra.endedAt !== undefined) patch.endedAt = extra.endedAt;
    const updated = this.deps.findings.updateRetest(retest.id, patch);
    this.deps.bus.emit('retest.updated', { retestId: retest.id, findingId: retest.findingId, taskId, status });
    return updated;
  }

  /** Latest completed retest verdict determines the finding's retest state after a canceled/failed attempt. */
  private restoreRetestState(findingId: string): void {
    const retests = this.deps.findings.listRetestsForFinding(findingId);
    const completed = retests.find((r) => r.status === 'completed' && r.verdict);
    const map: Record<string, string> = { still_present: 'still_present', fixed: 'fixed', partial: 'partial', inconclusive: 'inconclusive' };
    const state = completed?.verdict ? map[completed.verdict] ?? 'none' : 'none';
    this.deps.findings.updateFindingRetestState(findingId, state as Finding['retestState']);
    this.deps.bus.emit('finding.updated', { findingId });
  }

  private async abortAndWait(run: ActiveRun, waitMs = 6000): Promise<void> {
    if (run.settled) return;
    if (!run.abortSent) {
      run.abortSent = true;
      try {
        await run.rpc.abort(10000);
      } catch {
        /* fall through to kill */
      }
    }
    const settled = await Promise.race([run.settle.then(() => true), delay(waitMs).then(() => false)]);
    if (!settled) {
      await run.rpc.kill();
      await Promise.race([run.settle, delay(1500)]);
    }
  }

  private async cleanupRun(run: ActiveRun): Promise<void> {
    if (run.cleanupStarted) return;
    run.cleanupStarted = true;
    try {
      this.flushDelta(run);
    } catch {
      /* ignore */
    }
    if (run.deltaTimer) clearTimeout(run.deltaTimer);
    if (run.heartbeat) clearInterval(run.heartbeat);
    if (run.timeout) clearTimeout(run.timeout);
    if (run.stopTimer) clearTimeout(run.stopTimer);
    for (const u of run.unsubs) {
      try {
        u();
      } catch {
        /* ignore */
      }
    }
    run.unsubs = [];
    try {
      await run.rpc.close(1500);
    } catch {
      /* ignore */
    }
    if (run.auxiliary || run.ephemeralSession) {
      if (run.sessionId) this.deps.tasks.revokeAgentSession(run.sessionId);
      if (run.auxKey) this.subRuns.delete(run.auxKey);
    }
    if (!run.auxiliary) {
      const auth = this.deps.tasks.getAgentAuth(run.taskId);
      if (auth && auth.tokenHash === run.tokenHash) this.deps.tasks.setAgentAuth(run.taskId, null, '');
      if (this.runs.get(run.taskId) === run) this.runs.delete(run.taskId);
    }
    try {
      const task = this.deps.tasks.get(run.taskId);
      let status: RunStatus = run.finalStatus ?? 'completed';
      if (!run.finalStatus) {
        if (run.settleInfo?.crashed) status = 'failed';
        else if (run.limitExceeded || run.timeoutExceeded) status = 'limited';
        else if (run.settleInfo?.aborted || (task && ['paused', 'canceled', 'stopped', 'stopping'].includes(task.status))) status = 'aborted';
      }
      const err = run.settleInfo?.error || run.limitExceeded || run.timeoutExceeded || '';
      this.deps.runs.finalize(run.runDbId, status, err);
      if (run.providerId) {
        try {
          if (status === 'failed') this.deps.providers.recordProviderFailure(run.providerId, err || 'agent run failed');
          else if (status === 'completed' || status === 'limited') this.deps.providers.recordProviderSuccess(run.providerId);
        } catch { /* health telemetry is best effort */ }
      }
      if (task && (run.auxiliary || run.role === 'specialist')) {
        // Specialist usage is included in task token/cost aggregates, but turn count stays lead-owned.
      }
    } catch {
      /* run ledger is best effort */
    }
  }

  private auxRunsForTask(taskId: string): ActiveRun[] {
    return [...this.subRuns.values()].filter((r) => r.taskId === taskId);
  }

  /** Wait until a Pi run has fully exited and cleaned up so a new process can safely resume its session file. */
  private async waitForRunRemoval(taskId: string, timeoutMs = 6000): Promise<void> {
    const deadline = Date.now() + timeoutMs;
    while (this.runs.has(taskId) && Date.now() < deadline) {
      await delay(40);
    }
    const leftover = this.runs.get(taskId);
    if (leftover) await this.cleanupRun(leftover);
  }

  private async waitForAuxRemoval(taskId: string, timeoutMs = 6000): Promise<void> {
    const deadline = Date.now() + timeoutMs;
    while (this.auxRunsForTask(taskId).length > 0 && Date.now() < deadline) await delay(40);
    for (const leftover of this.auxRunsForTask(taskId)) await this.cleanupRun(leftover);
  }

  private async abortAuxRuns(taskId: string, waitMs = 5000): Promise<void> {
    const aux = this.auxRunsForTask(taskId);
    await Promise.allSettled(aux.map((r) => this.abortAndWait(r, waitMs)));
    await this.waitForAuxRemoval(taskId, waitMs);
  }

  // -------------------------------------------------------------------------
  // Startup recovery / shutdown
  // -------------------------------------------------------------------------

  /** Called once at server start: no agents are running yet, so active tasks become paused and resumable. */
  recoverAfterRestart(): number {
    let recovered = 0;
    try { this.deps.runs.markInterrupted(); } catch { /* best effort */ }
    try {
      const interruptedPromos = this.deps.promotionRetests.failInterrupted('Interrupted by server restart; old promotion retest run cannot be reused');
      for (const pr of interruptedPromos) {
        this.deps.lifecycleEvents?.add({ findingId: pr.findingId, taskId: pr.taskId, stage: 'automatic_promotion_retest', decision: 'interrupted', details: { promotionRetestId: pr.id, runId: pr.runId, sessionId: pr.sessionId, reason: 'Server restart interrupted active promotion retest; fresh run required' }, actor: 'system' });
        const f = this.deps.findings.get(pr.findingId);
        if (f && f.verificationStatus === 'confirmed' && ['retest_pending', 'verified'].includes(f.lifecycle ?? '')) {
          this.deps.findings.update(pr.findingId, { lifecycle: 'retest_pending' });
        }
      }
    } catch { /* best effort */ }
    const active = this.deps.tasks.list({ status: 'running,waiting_approval,stopping', limit: 500 });
    for (const task of active) {
      this.deps.approvals.cancelPendingForTask(task.id, 'Interrupted by server restart');
      this.deps.tasks.update(task.id, {
        status: 'paused',
        pauseReason: 'Server restarted while the task was active',
        pausedAt: nowIso(),
        currentAgent: '',
        error: '',
      });
      this.deps.tasks.setAgentAuth(task.id, null, '');
      if (task.kind === 'retest') {
        this.syncRetestStatus(task.id, 'paused');
      }
      const e = this.deps.tasks.addEvent(task.id, {
        type: 'task_recovered',
        level: 'warn',
        source: 'system',
        message: 'Task was active when the server stopped. It has been safely paused; resume it to continue from the saved Pi session.',
      });
      this.deps.bus.emit('task.event', { taskId: task.id, event: e });
      this.deps.tasks.addCheckpoint(task.id, 'recovered', { at: nowIso(), reason: 'server_restart' });
      this.emitTask(task.id);
      recovered++;
    }
    // Any remaining pending approvals belong to tasks that are no longer waiting.
    const pending = this.deps.approvals.list({ status: 'pending', limit: 1000 });
    for (const a of pending) this.deps.approvals.cancelPendingForTask(a.taskId, 'Interrupted by server restart');
    return recovered;
  }

  async interruptAll(reason = 'Server shutting down'): Promise<void> {
    this.shuttingDown = true;
    const activeIds = new Set<string>([...this.runs.keys()]);
    for (const r of this.subRuns.values()) activeIds.add(r.taskId);
    for (const t of this.deps.tasks.list({ status: 'running,waiting_approval,stopping', limit: 500 })) activeIds.add(t.id);
    activeIds.delete('');
    for (const taskId of activeIds) {
      await this.withControl(taskId, async () => {
        const task = this.deps.tasks.get(taskId);
        if (!task || !['running', 'waiting_approval', 'stopping'].includes(task.status)) return;
        this.deps.tasks.update(taskId, { status: 'paused', pauseReason: reason, pausedAt: nowIso(), currentAgent: '', stopRequested: false });
        this.deps.approvals.cancelPendingForTask(taskId, reason);
        this.deps.tasks.setAgentAuth(taskId, null, '');
        if (task.kind === 'retest') this.syncRetestStatus(taskId, 'paused');
        this.addEvent(taskId, { type: 'task_interrupted', level: 'warn', source: 'system', message: `${reason}; task paused and checkpointed` });
        this.deps.tasks.addCheckpoint(taskId, 'shutdown', { at: nowIso(), stage: task.runState.stage ?? task.agentRole });
        this.emitTask(taskId);
      });
    }
    const runs = [...this.runs.values(), ...this.subRuns.values()];
    await Promise.allSettled(
      runs.map(async (run) => {
        if (!run.settled) {
          try {
            await run.rpc.abort(4000);
          } catch {
            /* ignore */
          }
        }
      }),
    );
    await delay(400);
    await Promise.allSettled(runs.map((r) => r.rpc.kill()));
    await Promise.allSettled(runs.map((r) => this.cleanupRun(r)));
    await this.deps.tunnel?.closeAll().catch(() => undefined);
    await this.deps.browser.closeAll();
  }

  // -------------------------------------------------------------------------
  // Task creation and editing
  // -------------------------------------------------------------------------

  private buildTaskScope(input: CreateTaskInput, project: Project): { scope: ScopeEntry[]; target: string } {
    const scope: ScopeEntry[] = [];
    const targets = (input.targets ?? []).map((t) => String(t).trim()).filter(Boolean);
    try {
      if (Array.isArray(input.scope) && input.scope.length) {
        for (const raw of input.scope as unknown[]) {
          if (typeof raw === 'string') {
            const text = raw.trim();
            if (!text) continue;
            scope.push(...parseScopeSpec(text));
            continue;
          }
          const obj = raw as { value?: string; [k: string]: unknown };
          const val = obj?.value;
          if (!val) continue;
          scope.push(normalizeScopeEntry(obj as import('../../shared/types.js').ScopeInput));
        }
      }
      for (const target of targets) scope.push(...parseScopeSpec(target));
      if (!scope.length) {
        const projectScopes = this.deps.projects.listScopes(project.id);
        for (const s of projectScopes) scope.push(normalizeScopeEntry(s));
      }
    } catch (err) {
      throw new HttpError(400, `Invalid scope: ${(err as Error).message}`);
    }
    // dedupe
    const seen = new Set<string>();
    const deduped = scope.filter((s) => {
      const key = `${s.type}|${s.value}|${s.allowSubdomains}|${s.ports}`;
      if (seen.has(key)) return false;
      seen.add(key);
      return true;
    });
    if (!deduped.length) throw new HttpError(400, 'At least one scope target is required. Provide targets (e.g. https://127.0.0.1:3000 or domain example.com subdomains) or configure project scope.');
    const target = targets.length ? targets.join(', ') : deduped.map((s) => s.value).join(', ');
    return { scope: deduped, target };
  }

  async createTask(input: CreateTaskInput, actor = 'operator'): Promise<Task> {
    const project = this.deps.projects.resolve(String(input.projectId ?? ''));
    if (!project) throw new HttpError(404, 'Project not found');
    const title = String(input.title ?? '').trim();
    if (title.length < 3) throw new HttpError(400, 'Task title must be at least 3 characters');
    if (input.authorized !== true) throw new HttpError(400, 'Explicit authorization attestation is required: set authorized=true only when you are permitted to test the target.');
    const authorizationNote = String(input.authorizationNote ?? '').trim();
    if (authorizationNote.length < 5) throw new HttpError(400, 'An authorization note is required (e.g. "Owned lab", "HackerOne program scope #123").');
    const settings = this.deps.settings.get();
    const profile = (input.profile ?? settings.defaultProfile) as TaskProfile;
    if (!TASK_PROFILES.includes(profile)) throw new HttpError(400, `Invalid profile. Use one of: ${TASK_PROFILES.join(', ')}`);
    const { scope, target } = this.buildTaskScope(input, project);
    if (input.providerId) this.deps.providers.resolveRow(input.providerId);
    if (input.verifierProviderId) this.deps.providers.resolveRow(input.verifierProviderId);
    const maxTurns = clampInt(input.maxTurns, 1, 500, settings.defaultMaxTurns);
    const timeoutSeconds = clampInt(input.timeoutSeconds, 30, 86400, settings.defaultTimeoutSeconds);
    const autonomyInput = input.autonomy ?? settings.defaultAutonomy ?? 'guided';
    if (!['guided', 'autonomous'].includes(autonomyInput)) throw new HttpError(400, `Invalid autonomy mode: ${autonomyInput}`);
    const thinkingInput = input.thinking ?? settings.agentRoles.assessment.thinking ?? 'medium';
    if (!(THINKING_LEVELS as readonly string[]).includes(thinkingInput)) throw new HttpError(400, `Invalid thinking level: ${thinkingInput}`);
    const thinking = thinkingInput as ThinkingLevel;
    const allowState = input.allowStateChanges !== undefined ? Boolean(input.allowStateChanges) : Boolean(settings.defaultAllowStateChanges);
    const task = this.deps.tasks.create({
      projectId: project.id,
      kind: 'assessment',
      title,
      goal: String(input.goal ?? '').trim(),
      target,
      instructions: String(input.instructions ?? '').trim(),
      profile,
      scope,
      authorized: true,
      authorizationNote,
      allowDestructive: allowState,
      maxTurns,
      timeoutSeconds,
      providerId: input.providerId ?? null,
      model: String(input.model ?? '').trim(),
      verifierProviderId: input.verifierProviderId ?? null,
      verifierModel: String(input.verifierModel ?? '').trim(),
      thinking,
      autonomy: autonomyInput,
      policyId: input.policyId ?? null,
      conversationId: input.conversationId ?? null,
    });
    this.addEvent(task.id, {
      type: 'task_created',
      level: 'info',
      source: actor,
      message: `Task created: ${task.title}`,
      data: { projectId: project.id, target, profile, scope: scope.map((s) => `${s.type} ${s.value}`) },
    });
    this.deps.audit.add(actor, 'task.created', 'task', task.id, { projectId: project.id, title, profile, kind: 'assessment' });
    this.emitTask(task.id);
    this.deps.bus.emit('task.created', { taskId: task.id, projectId: project.id });
    if (input.start) {
      try {
        return await this.startTask(task.id, actor);
      } catch (err) {
        const msg = redactText((err as Error).message);
        this.deps.tasks.update(task.id, { error: msg });
        this.addEvent(task.id, { type: 'start_failed', level: 'error', source: actor, message: `Could not start task: ${msg}` });
        return this.emitTask(task.id)!;
      }
    }
    return task;
  }

  async updateQueuedTask(idOrPrefix: string, patch: Partial<CreateTaskInput> & { title?: string; goal?: string; instructions?: string; profile?: TaskProfile; targets?: string[]; scope?: CreateTaskInput['scope']; authorized?: boolean; authorizationNote?: string; allowStateChanges?: boolean; providerId?: string; model?: string; verifierProviderId?: string; verifierModel?: string; thinking?: ThinkingLevel; maxTurns?: number; timeoutSeconds?: number; autonomy?: Task['autonomy'] }): Promise<Task> {
    const task = this.resolveTask(idOrPrefix);
    return this.withControl(task.id, async () => {
      const fresh = this.deps.tasks.resolve(task.id);
      if (!fresh) throw new HttpError(404, 'Task not found');
      if (fresh.status !== 'queued') throw new HttpError(409, 'Only queued tasks can be edited. Pause/cancel active tasks before editing.');
      const update: Parameters<TaskRepo['update']>[1] = {};
      if (patch.title !== undefined) {
        if (String(patch.title).trim().length < 3) throw new HttpError(400, 'Title too short');
        update.title = String(patch.title).trim();
      }
      if (patch.goal !== undefined) update.goal = String(patch.goal).trim();
      if (patch.instructions !== undefined) update.instructions = String(patch.instructions).trim();
      if (patch.profile !== undefined) {
        if (!TASK_PROFILES.includes(patch.profile)) throw new HttpError(400, 'Invalid profile');
        update.profile = patch.profile;
      }
      if (patch.authorized !== undefined) {
        if (patch.authorized !== true) throw new HttpError(400, 'Tasks cannot be saved without authorization attestation');
        update.authorized = true;
      }
      if (patch.authorizationNote !== undefined) {
        const note = String(patch.authorizationNote).trim();
        if (note.length < 5) throw new HttpError(400, 'Authorization note is required');
        update.authorizationNote = note;
      }
      if (patch.allowStateChanges !== undefined) update.allowDestructive = Boolean(patch.allowStateChanges);
      if (patch.providerId !== undefined) {
        if (patch.providerId) this.deps.providers.resolveRow(patch.providerId);
        update.providerId = patch.providerId || null;
        if (patch.model === undefined) update.model = '';
      }
      if (patch.model !== undefined) update.model = String(patch.model).trim();
      if (patch.verifierProviderId !== undefined) {
        if (patch.verifierProviderId) this.deps.providers.resolveRow(patch.verifierProviderId);
        update.verifierProviderId = patch.verifierProviderId || null;
        if (patch.verifierModel === undefined) update.verifierModel = '';
      }
      if (patch.verifierModel !== undefined) update.verifierModel = String(patch.verifierModel).trim();
      if (patch.autonomy !== undefined) {
        if (!['guided', 'autonomous'].includes(patch.autonomy)) throw new HttpError(400, 'Invalid autonomy mode');
        update.autonomy = patch.autonomy;
      }
      if (patch.thinking !== undefined) {
        if (!(THINKING_LEVELS as readonly string[]).includes(patch.thinking)) throw new HttpError(400, `Invalid thinking level: ${patch.thinking}`);
        update.thinking = patch.thinking;
      }
      if (patch.maxTurns !== undefined) update.maxTurns = clampInt(patch.maxTurns, 1, 500, fresh.maxTurns);
      if (patch.timeoutSeconds !== undefined) update.timeoutSeconds = clampInt(patch.timeoutSeconds, 30, 86400, fresh.timeoutSeconds);
      if (patch.targets !== undefined || patch.scope !== undefined) {
        const project = this.deps.projects.get(fresh.projectId)!;
        const built = this.buildTaskScope({ ...patch, projectId: fresh.projectId, title: fresh.title, authorized: true, authorizationNote: fresh.authorizationNote } as CreateTaskInput, project);
        update.scope = built.scope;
        update.target = built.target;
      }
      const updated = this.deps.tasks.update(fresh.id, update)!;
      this.addEvent(fresh.id, { type: 'task_updated', level: 'info', source: 'operator', message: 'Queued task settings updated', data: { fields: Object.keys(patch) } });
      this.deps.audit.add('operator', 'task.updated', 'task', fresh.id, { fields: Object.keys(patch) });
      return this.emitTask(fresh.id)!;
    });
  }

  async requestRetest(findingIdOrPrefix: string, opts: { notes?: string; start?: boolean; providerId?: string; model?: string; requestedBy?: string } = {}): Promise<{ task: Task; retest: Retest }> {
    const finding = this.deps.findings.resolve(findingIdOrPrefix);
    if (!finding) throw new HttpError(404, 'Finding not found');
    const active = this.deps.findings.activeRetestForFinding(finding.id);
    if (active) throw new HttpError(409, `A retest is already ${active.taskStatus ?? active.status} for this finding (${active.id}). Complete or cancel it first.`);
    const original = this.deps.tasks.resolve(finding.taskId);
    if (!original) throw new HttpError(409, 'Original task for this finding no longer exists; cannot inherit scope/authorization for a retest.');
    if (!original.authorized) throw new HttpError(400, 'Original task has no authorization attestation; retest cannot proceed.');
    if (opts.providerId) this.deps.providers.resolveRow(opts.providerId);
    const notes = String(opts.notes ?? '').trim();
    const maxTurns = Math.min(Math.max(original.maxTurns, 15), 30);
    const timeoutSeconds = Math.min(Math.max(original.timeoutSeconds, 300), 1800);
    const task = this.deps.tasks.create({
      projectId: finding.projectId,
      kind: 'retest',
      findingId: finding.id,
      title: `Retest: ${finding.title}`.slice(0, 240),
      goal: `Independently determine whether finding ${finding.id} (${finding.title}) is still present, partially mitigated, or fixed.`,
      target: original.target || finding.endpoint,
      instructions: notes,
      profile: 'custom',
      scope: original.scope,
      authorized: true,
      authorizationNote: `Inherited from original task ${original.id}: ${original.authorizationNote}`,
      allowDestructive: original.allowDestructive,
      maxTurns,
      timeoutSeconds,
      providerId: opts.providerId || original.providerId,
      model: opts.model ?? (opts.providerId ? '' : original.model),
      thinking: original.thinking,
    });
    const retest = this.deps.findings.createRetest({ findingId: finding.id, taskId: task.id, requestedBy: opts.requestedBy ?? 'operator', notes });
    this.addEvent(task.id, {
      type: 'retest_created',
      level: 'info',
      source: opts.requestedBy ?? 'operator',
      message: `Retest attempt ${retest.attempt} requested for finding ${finding.id}: ${finding.title}`,
      data: { findingId: finding.id, retestId: retest.id, attempt: retest.attempt, notes },
    });
    this.addEvent(finding.taskId, {
      type: 'finding_retest_requested',
      level: 'info',
      source: 'operator',
      message: `Retest requested for ${finding.id} (retest ${retest.id}, task ${task.id})`,
      data: { findingId: finding.id, retestId: retest.id, taskId: task.id },
    });
    this.deps.audit.add(opts.requestedBy ?? 'operator', 'finding.retest_requested', 'finding', finding.id, { taskId: task.id, retestId: retest.id, attempt: retest.attempt });
    this.deps.bus.emit('retest.created', { retestId: retest.id, findingId: finding.id, taskId: task.id });
    this.deps.bus.emit('finding.updated', { findingId: finding.id, taskId: finding.taskId, projectId: finding.projectId });
    this.deps.bus.emit('task.created', { taskId: task.id, projectId: finding.projectId, kind: 'retest' });
    let finalTask = task;
    if (opts.start) {
      try {
        finalTask = await this.startTask(task.id, opts.requestedBy ?? 'operator');
      } catch (err) {
        const msg = redactText((err as Error).message);
        this.deps.tasks.update(task.id, { error: msg });
        this.addEvent(task.id, { type: 'start_failed', level: 'error', source: 'system', message: `Could not start retest: ${msg}` });
        finalTask = this.emitTask(task.id)!;
      }
    }
    return { task: finalTask, retest: this.deps.findings.getRetest(retest.id)! };
  }

  async restartTask(idOrPrefix: string, opts: { start?: boolean } = {}, actor = 'operator'): Promise<Task> {
    const old = this.resolveTask(idOrPrefix);
    if (!['completed', 'failed', 'canceled', 'stopped'].includes(old.status)) {
      throw new HttpError(409, `Only finished tasks can be restarted (current status: ${old.status}). Pause/resume or cancel it instead.`);
    }
    if (old.kind === 'retest') throw new HttpError(400, 'Retest tasks are restarted by requesting a new retest on the finding.');
    const task = this.deps.tasks.create({
      projectId: old.projectId,
      kind: 'assessment',
      restartOf: old.id,
      title: old.title,
      goal: old.goal,
      target: old.target,
      instructions: old.instructions,
      profile: old.profile,
      scope: old.scope,
      authorized: old.authorized,
      authorizationNote: old.authorizationNote,
      allowDestructive: old.allowDestructive,
      maxTurns: old.maxTurns,
      timeoutSeconds: old.timeoutSeconds,
      providerId: old.providerId,
      model: old.model,
      verifierProviderId: old.verifierProviderId,
      verifierModel: old.verifierModel,
      thinking: old.thinking,
      autonomy: old.autonomy,
      policyId: old.policyId ?? null,
    });
    this.addEvent(task.id, { type: 'task_created', level: 'info', source: actor, message: `Task restarted from ${old.id}: ${task.title}`, data: { restartOf: old.id } });
    this.addEvent(old.id, { type: 'task_restarted', level: 'info', source: actor, message: `Restarted as new task ${task.id}`, data: { newTaskId: task.id } });
    this.deps.audit.add(actor, 'task.restarted', 'task', task.id, { restartOf: old.id });
    this.emitTask(task.id);
    this.emitTask(old.id);
    this.deps.bus.emit('task.created', { taskId: task.id, projectId: task.projectId, restartOf: old.id });
    if (opts.start) {
      try {
        return await this.startTask(task.id, actor);
      } catch (err) {
        const msg = redactText((err as Error).message);
        this.deps.tasks.update(task.id, { error: msg });
        this.addEvent(task.id, { type: 'start_failed', level: 'error', source: actor, message: `Could not start restarted task: ${msg}` });
        return this.emitTask(task.id)!;
      }
    }
    return task;
  }

  resolveTask(idOrPrefix: string): Task {
    const task = this.deps.tasks.resolve(String(idOrPrefix ?? ''));
    if (!task) throw new HttpError(404, `Task not found: ${idOrPrefix}`);
    return task;
  }

  // -------------------------------------------------------------------------
  // Start / resume
  // -------------------------------------------------------------------------

  private validateLaunchable(task: Task, role: PromptRole): void {
    if (!task.authorized) throw new HttpError(400, 'Task lacks an authorization attestation and cannot run.');
    if (!task.scope.length) throw new HttpError(400, 'Task has no scope entries and cannot run.');
    if (task.kind === 'retest') {
      const retest = this.deps.findings.getRetestByTask(task.id);
      if (!retest) throw new HttpError(409, 'Retest record not found for this task.');
      const finding = this.deps.findings.get(retest.findingId);
      if (!finding) throw new HttpError(409, 'Finding for this retest no longer exists.');
    }
    try {
      this.deps.providers.resolveForRole(role === 'verifier' ? 'verifier' : role === 'retest' ? 'retest' : role === 'assessment' ? 'assessment' : 'assessment', task);
    } catch (err) {
      if (err instanceof HttpError) throw new HttpError(400, `Cannot start ${role} agent: ${err.message}`, 'provider_not_ready');
      throw err;
    }
  }

  async startTask(idOrPrefix: string, actor = 'operator'): Promise<Task> {
    const task = this.resolveTask(idOrPrefix);
    return this.withControl(task.id, async () => {
      const fresh = this.deps.tasks.resolve(task.id);
      if (!fresh) throw new HttpError(404, 'Task not found');
      if (fresh.status !== 'queued') throw new HttpError(409, `Task is ${fresh.status}; only queued tasks can be started (use resume for paused tasks).`);
      const role: PromptRole = fresh.kind === 'retest' ? 'retest' : 'assessment';
      this.validateLaunchable(fresh, role);
      const ts = nowIso();
      this.deps.tasks.update(fresh.id, {
        status: 'running',
        startedAt: fresh.startedAt ?? ts,
        pausedAt: null,
        endedAt: null,
        error: '',
        pauseReason: '',
        stopRequested: false,
        finishCalled: false,
        finishSummary: '',
        currentAgent: role,
        phase: fresh.kind === 'retest' ? 'retesting' : fresh.phase === 'planning' ? 'planning' : fresh.phase,
        progress: fresh.kind === 'retest' ? Math.max(fresh.progress, 5) : Math.max(fresh.progress, 2),
        runState: { ...fresh.runState, stage: role === 'retest' ? 'retest' : 'assessment', pausedTotalMs: Number(fresh.runState.pausedTotalMs ?? 0), pausedAtMs: null },
        agentRole: role,
      });
      if (fresh.kind === 'retest') {
        this.syncRetestStatus(fresh.id, 'running', { startedAt: ts, error: '' });
        if (fresh.findingId) this.deps.findings.updateFindingRetestState(fresh.findingId, 'running');
      }
      this.addEvent(fresh.id, {
        type: 'task_started',
        level: 'info',
        source: actor,
        message: fresh.kind === 'retest' ? `Retest started (${role} agent)` : 'Assessment started',
      });
      try {
        await this.deps.tunnel?.ensureForTask(fresh);
      } catch (err) {
        this.addEvent(fresh.id, {
          type: 'capability_degraded', level: 'warn', source: 'tunnel',
          message: `Capability degraded: OAST reachability provisioning failed (${(err as Error).message}). Blind-channel vulnerability classes may remain inconclusive without a public URL.`,
          data: { capability: 'oast_public_reachability', failureReason: (err as Error).message },
        });
      }
      this.emitTask(fresh.id);
      let run: ActiveRun;
      try {
        run = await this.launchPiRun(fresh.id, role, { resume: false });
      } catch (err) {
        const msg = redactText((err as Error).message);
        await this.deps.tunnel?.stop(fresh.id).catch(() => undefined);
        this.deps.tasks.update(fresh.id, { status: 'failed', endedAt: nowIso(), error: msg, currentAgent: '' });
        this.deps.tasks.setAgentAuth(fresh.id, null, '');
        if (fresh.kind === 'retest' && fresh.findingId) {
          this.syncRetestStatus(fresh.id, 'failed', { error: msg, endedAt: nowIso() });
          this.restoreRetestState(fresh.findingId);
        }
        this.addEvent(fresh.id, { type: 'task_failed', level: 'error', source: 'system', message: `Failed to launch agent: ${msg}` });
        this.deps.bus.emit('task.updated', { task: this.emitTask(fresh.id) ?? fresh });
        throw new HttpError(500, `Failed to launch Pi agent: ${msg}`);
      }
      if (role === 'retest') void this.afterRetestLaunch(fresh.id, run!).catch((err) => this.handleLoopCrash(fresh.id, err));
      else void this.afterAssessmentLaunch(fresh.id, run!).catch((err) => this.handleLoopCrash(fresh.id, err));
      return this.emitTask(fresh.id)!;
    });
  }

  async resumeTask(idOrPrefix: string, actor = 'operator'): Promise<Task> {
    const task = this.resolveTask(idOrPrefix);
    return this.withControl(task.id, async () => {
      const fresh = this.deps.tasks.resolve(task.id);
      if (!fresh) throw new HttpError(404, 'Task not found');
      if (fresh.status !== 'paused') throw new HttpError(409, `Task is ${fresh.status}; only paused tasks can be resumed.`);
      const stage = String(fresh.runState.stage ?? (fresh.kind === 'retest' ? 'retest' : 'assessment'));
      const role: PromptRole = fresh.kind === 'retest' || stage === 'retest' ? 'retest' : stage === 'verification' ? 'verifier' : 'assessment';
      this.validateLaunchable(fresh, role === 'verifier' ? 'assessment' : role);
      if (role === 'verifier') {
        // Verifier uses its own provider/model resolution; validate it explicitly.
        try {
          this.deps.providers.resolveForRole('verifier', fresh);
        } catch (err) {
          throw new HttpError(400, `Cannot resume verification: ${(err as Error).message}`, 'provider_not_ready');
        }
      }
      const pausedAtMs = Number((fresh.runState as Record<string, unknown>).pausedAtMs ?? 0);
      const pausedTotalMs = Number((fresh.runState as Record<string, unknown>).pausedTotalMs ?? 0) + (pausedAtMs > 0 ? Math.max(0, Date.now() - pausedAtMs) : 0);
      this.deps.tasks.update(fresh.id, { status: 'running', pausedAt: null, pauseReason: '', stopRequested: false, error: '', currentAgent: role, agentRole: role, runState: { ...fresh.runState, pausedTotalMs, pausedAtMs: null } });
      if (fresh.kind === 'retest') {
        this.syncRetestStatus(fresh.id, 'running');
        if (fresh.findingId) this.deps.findings.updateFindingRetestState(fresh.findingId, 'running');
      }
      if (this.runs.has(fresh.id)) await this.waitForRunRemoval(fresh.id, 6000);
      this.addEvent(fresh.id, { type: 'task_resumed', level: 'info', source: actor, message: `Task resumed (${role} stage)` });
      try {
        await this.deps.tunnel?.ensureForTask(fresh);
      } catch (err) {
        this.addEvent(fresh.id, {
          type: 'capability_degraded', level: 'warn', source: 'tunnel',
          message: `Capability degraded: OAST reachability provisioning failed (${(err as Error).message}). Blind-channel vulnerability classes may remain inconclusive without a public URL.`,
          data: { capability: 'oast_public_reachability', failureReason: (err as Error).message },
        });
      }
      this.emitTask(fresh.id);
      if (role === 'assessment' || role === 'retest') {
        let run: ActiveRun;
        try {
          run = await this.launchPiRun(fresh.id, role, { resume: true });
        } catch (err) {
          const msg = redactText((err as Error).message);
          await this.deps.tunnel?.stop(fresh.id).catch(() => undefined);
          this.deps.tasks.update(fresh.id, { status: 'failed', endedAt: nowIso(), error: msg, currentAgent: '' });
          this.deps.tasks.setAgentAuth(fresh.id, null, '');
          if (fresh.kind === 'retest' && fresh.findingId) {
            this.syncRetestStatus(fresh.id, 'failed', { error: msg, endedAt: nowIso() });
            this.restoreRetestState(fresh.findingId);
          }
          this.addEvent(fresh.id, { type: 'task_failed', level: 'error', source: 'system', message: `Failed to resume agent: ${msg}` });
          this.emitTask(fresh.id);
          throw new HttpError(500, `Failed to resume Pi agent: ${msg}`);
        }
        if (role === 'retest') void this.afterRetestLaunch(fresh.id, run!).catch((err) => this.handleLoopCrash(fresh.id, err));
        else void this.afterAssessmentLaunch(fresh.id, run!).catch((err) => this.handleLoopCrash(fresh.id, err));
      } else {
        void this.runVerificationLoop(fresh.id).catch((err) => this.handleLoopCrash(fresh.id, err));
      }
      return this.emitTask(fresh.id)!;
    });
  }

  // -------------------------------------------------------------------------
  // Pause / stop / cancel
  // -------------------------------------------------------------------------

  async pauseTask(idOrPrefix: string, actor = 'operator', reason = 'Paused by operator'): Promise<Task> {
    const task = this.resolveTask(idOrPrefix);
    return this.withControl(task.id, async () => {
      const fresh = this.deps.tasks.resolve(task.id);
      if (!fresh) throw new HttpError(404, 'Task not found');
      if (!['running', 'waiting_approval'].includes(fresh.status)) throw new HttpError(409, `Task is ${fresh.status}; only running or waiting-approval tasks can be paused.`);
      const activeRole = (this.runs.get(fresh.id)?.role ?? fresh.agentRole ?? '') as string;
      this.deps.tasks.update(fresh.id, { status: 'paused', pauseReason: reason, pausedAt: nowIso(), currentAgent: '', runState: { ...fresh.runState, pausedFrom: fresh.status, pausedAtMs: Date.now() } });
      this.deps.approvals.cancelPendingForTask(fresh.id, 'Task paused by operator');
      this.deps.tasks.setAgentAuth(fresh.id, null, '');
      this.deps.clearHttpState?.(fresh.id);
      if (fresh.kind === 'retest') {
        this.syncRetestStatus(fresh.id, 'paused');
        if (fresh.findingId) this.deps.findings.updateFindingRetestState(fresh.findingId, 'paused');
      }
      this.addEvent(fresh.id, { type: 'task_paused', level: 'warn', source: actor, message: `${reason} — checkpoint saved` });
      this.deps.tasks.addCheckpoint(fresh.id, 'pause', { at: nowIso(), reason, stage: fresh.runState.stage ?? fresh.agentRole });
      this.emitTask(fresh.id);
      const run = this.runs.get(fresh.id);
      if (run) await this.abortAndWait(run, 6000);
      await this.abortAuxRuns(fresh.id, 4000);
      await this.waitForRunRemoval(fresh.id, 6000);
      await this.deps.tunnel?.stop(fresh.id).catch(() => undefined);
      await this.deps.browser.closeTask(fresh.id, { wipeProfiles: false }).catch(() => undefined);
      void activeRole;
      const out = this.deps.tasks.get(fresh.id)!;
      this.emitTask(fresh.id);
      return out;
    });
  }

  /** Deliver an authenticated operator instruction/steer to an active task and persist it in task instructions/events. */
  async steerTask(idOrPrefix: string, message: string, actor = 'operator'): Promise<Task> {
    const text = String(message ?? '').trim();
    if (text.length < 2) throw new HttpError(400, 'Steer message is required');
    const task = this.resolveTask(idOrPrefix);
    if (isTerminal(task.status)) throw new HttpError(409, `Task is ${task.status}; cannot steer a finished task. Resume/restart it first.`);
    const stamped = `[Operator steer ${nowIso()}]: ${text.slice(0, 4000)}`;
    const instructions = `${task.instructions ? task.instructions.trim() + '\n\n' : ''}${stamped}`.slice(-16000);
    this.deps.tasks.update(task.id, { instructions });
    const ev = this.addEvent(task.id, { type: 'operator_steer', level: 'info', source: actor, message: `Operator instruction: ${trunc(text, 300)}`, data: { instruction: text.slice(0, 4000), actor } });
    this.deps.tasks.addCheckpoint(task.id, 'operator_steer', { at: nowIso(), message: text.slice(0, 2000), actor });
    try { this.deps.collab.add(task.id, { fromAgent: `operator:${actor}`, toAgent: 'all', kind: 'request', content: text.slice(0, 4000), refs: { steer: true } }); } catch { /* ignore */ }
    const run = this.runs.get(task.id) ?? this.auxRunsForTask(task.id).slice(-1)[0];
    if (run && !run.settled) {
      try { await run.rpc.steer(`OPERATOR STEER (authorized in-scope instruction; follow within scope/policy): ${text.slice(0, 3000)}`, 10000); } catch { /* task will still see updated instructions on resume/next turn */ }
    }
    this.deps.audit.add(actor, 'task.steered', 'task', task.id, { message: text.slice(0, 500) });
    this.emitTask(task.id);
    return this.deps.tasks.get(task.id)!;
  }

  async stopTask(idOrPrefix: string, actor = 'operator'): Promise<Task> {
    const task = this.resolveTask(idOrPrefix);
    return this.withControl(task.id, async () => {
      const fresh = this.deps.tasks.resolve(task.id);
      if (!fresh) throw new HttpError(404, 'Task not found');
      if (fresh.status === 'stopping') return fresh;
      if (!['running', 'waiting_approval'].includes(fresh.status)) throw new HttpError(409, `Task is ${fresh.status}; only running or waiting-approval tasks can be stopped gracefully. Use cancel for paused/queued tasks.`);
      this.deps.tasks.update(fresh.id, { status: 'stopping', stopRequested: true, pauseReason: 'Graceful stop requested by operator' });
      this.deps.approvals.cancelPendingForTask(fresh.id, 'Graceful stop requested by operator');
      this.addEvent(fresh.id, { type: 'stop_requested', level: 'warn', source: actor, message: 'Graceful stop requested; waiting for agent to checkpoint and finish' });
      this.emitTask(fresh.id);
      const run = this.runs.get(fresh.id);
      if (!run) {
        setImmediate(() => {
          void this.finalizeStopped(fresh.id, 'Stopped by operator (no active agent run)').catch(() => undefined);
        });
        return this.deps.tasks.get(fresh.id)!;
      }
      if (run.role === 'assessment') {
        if (this.auxRunsForTask(fresh.id).length) await this.abortAuxRuns(fresh.id, 4000);
        try {
          await run.rpc.steer(buildStopSteerMessage(), 10000);
        } catch {
          // If steering fails, abort immediately and let the loop finalize as stopped.
          setImmediate(() => {
            void this.forceStop(fresh.id).catch(() => undefined);
          });
        }
        const graceMs = Math.max(5, this.deps.settings.get().stopGraceSeconds) * 1000;
        run.stopTimer = setTimeout(() => {
          void this.forceStop(fresh.id).catch(() => undefined);
        }, graceMs);
        run.stopTimer.unref?.();
        this.deps.audit.add(actor, 'task.stop_requested', 'task', fresh.id);
        return this.deps.tasks.get(fresh.id)!;
      }
      // Verifier/retest agents have no graceful finish tool; abort promptly and mark stopped.
      setImmediate(() => {
        void (async () => {
          await this.abortAuxRuns(fresh.id, 3000);
          await this.abortAndWait(run, 5000);
          await this.finalizeStopped(fresh.id, 'Stopped by operator').catch(() => undefined);
        })();
      });
      return this.deps.tasks.get(fresh.id)!;
    });
  }

  private async forceStop(taskId: string): Promise<void> {
    const run = this.runs.get(taskId);
    if (!run) {
      await this.finalizeStopped(taskId, 'Stopped by operator');
      return;
    }
    this.addEvent(taskId, { type: 'stop_forced', level: 'warn', source: 'system', message: 'Grace period elapsed; aborting agent and marking task stopped' });
    await this.abortAndWait(run, 8000);
    // The running loop will normally finalize; ensure it happens even if the loop has exited.
    setTimeout(() => {
      void this.finalizeStopped(taskId, 'Stopped by operator').catch(() => undefined);
    }, 250);
  }

  async cancelTask(idOrPrefix: string, actor = 'operator'): Promise<Task> {
    const task = this.resolveTask(idOrPrefix);
    return this.withControl(task.id, async () => {
      const fresh = this.deps.tasks.resolve(task.id);
      if (!fresh) throw new HttpError(404, 'Task not found');
      if (fresh.status === 'canceled') return fresh;
      if (isTerminal(fresh.status)) throw new HttpError(409, `Task is already ${fresh.status}; nothing to cancel.`);
      const activeRun = this.runs.get(fresh.id);
      const role = activeRun?.role;
      this.deps.tasks.update(fresh.id, { status: 'canceled', stopRequested: false, pauseReason: '', currentAgent: '', endedAt: nowIso() });
      this.deps.approvals.cancelPendingForTask(fresh.id, 'Task canceled by operator');
      this.deps.tasks.setAgentAuth(fresh.id, null, '');
      this.deps.clearHttpState?.(fresh.id);
      this.addEvent(fresh.id, { type: 'task_canceled', level: 'warn', source: actor, message: 'Task canceled by operator; partial work and evidence preserved' });
      this.deps.tasks.addCheckpoint(fresh.id, 'cancel', { at: nowIso(), stage: fresh.runState.stage ?? fresh.agentRole });
      if (fresh.kind === 'retest') {
        const retest = this.deps.findings.getRetestByTask(fresh.id);
        if (retest) {
          this.deps.findings.updateRetest(retest.id, { status: 'canceled', error: 'Canceled by operator', endedAt: nowIso() });
          this.restoreRetestState(retest.findingId);
          this.deps.bus.emit('retest.updated', { retestId: retest.id, findingId: retest.findingId, taskId: fresh.id, status: 'canceled' });
        }
      }
      await this.deps.tunnel?.stop(fresh.id).catch(() => undefined);
      this.deps.audit.add(actor, 'task.canceled', 'task', fresh.id);
      this.emitTask(fresh.id);
      const auxRuns = this.auxRunsForTask(fresh.id);
      if (activeRun || auxRuns.length) {
        void (async () => {
          await Promise.allSettled([...(activeRun ? [activeRun] : []), ...auxRuns].map((r) => this.abortAndWait(r, 4000)));
          await this.deps.browser.closeTask(fresh.id, { wipeProfiles: true }).catch(() => undefined);
        })();
      } else {
        void this.deps.browser.closeTask(fresh.id, { wipeProfiles: true }).catch(() => undefined);
      }
      void role;
      return this.deps.tasks.get(fresh.id)!;
    });
  }

  async deleteTask(idOrPrefix: string, actor = 'operator'): Promise<void> {
    const task = this.resolveTask(idOrPrefix);
    await this.withControl(task.id, async () => {
      const fresh = this.deps.tasks.resolve(task.id);
      if (!fresh) return;
      if (fresh.status !== 'queued' && !isTerminal(fresh.status)) throw new HttpError(409, `Task is ${fresh.status}. Cancel it first; only queued or finished tasks can be deleted.`);
      if (this.runs.has(fresh.id) || this.auxRunsForTask(fresh.id).length > 0) throw new HttpError(409, 'Task still has an active agent process. Wait for cleanup and retry.');
      const artifactRows = this.deps.tasks.listArtifacts(fresh.id);
      const retest = fresh.kind === 'retest' ? this.deps.findings.getRetestByTask(fresh.id) : undefined;
      const findingId = fresh.findingId;
      this.deps.tasks.delete(fresh.id);
      this.deps.bus.emit('task.deleted', { taskId: fresh.id, projectId: fresh.projectId });
      if (retest && findingId) this.restoreRetestState(findingId);
      // Clean up files and directories owned by the task.
      try {
        fs.rmSync(path.join(this.deps.paths.workspaceDir, fresh.id), { recursive: true, force: true });
        fs.rmSync(path.join(this.deps.paths.tasksDir, fresh.id), { recursive: true, force: true });
        fs.rmSync(path.join(this.deps.paths.browserProfilesDir, fresh.id), { recursive: true, force: true });
      } catch {
        /* ignore */
      }
      for (const a of artifactRows) {
        try {
          const row = this.deps.tasks.getArtifactRow(a.id);
          if (row?.file_path && (row.file_path.startsWith(this.deps.paths.evidenceDir + path.sep))) fs.rmSync(row.file_path, { force: true });
          fs.rmSync(path.join(this.deps.paths.evidenceDir, `${a.id}.png`), { force: true });
        } catch {
          /* ignore */
        }
      }
      try { this.deps.governor.clearTask(fresh.id); } catch { /* ignore */ }
      this.deps.clearHttpState?.(fresh.id);
      try { this.deps.runs.markInterrupted(fresh.id); } catch { /* ignore */ }
      try { fs.rmSync(path.join(this.deps.paths.logsDir, `pi-${fresh.id}-assessment.log`), { force: true }); } catch { /* ignore */ }
      this.deps.audit.add(actor, 'task.deleted', 'task', fresh.id, { title: fresh.title, status: fresh.status });
    });
  }

  // -------------------------------------------------------------------------
  // Pi process launch
  // -------------------------------------------------------------------------

  /** Task-wide deterministic budget check: token, USD cost and wall-clock time budgets. */
  private orchestrationMode(): OrchestrationMode {
    try { return normalizeOrchestrationMode(this.deps.settings.get().orchestrationMode); } catch { return 'full'; }
  }

  private taskBudgetExceeded(task: Task): { exceeded: boolean; kind?: 'tokens' | 'cost' | 'time'; reason?: string } {
    const settings = this.deps.settings.get();
    const tokensUsed = Number(task.tokensIn ?? 0) + Number(task.tokensOut ?? 0);
    const maxTokens = Number(settings.taskMaxTokens ?? 1_000_000);
    if (Number.isFinite(maxTokens) && maxTokens > 0 && tokensUsed >= maxTokens) return { exceeded: true, kind: 'tokens', reason: `token budget exhausted (${tokensUsed}/${maxTokens})` };
    const costUsed = Number(task.cost ?? 0);
    const maxCost = Number(settings.taskMaxCostUsd ?? 10);
    if (Number.isFinite(maxCost) && maxCost > 0 && costUsed >= maxCost) return { exceeded: true, kind: 'cost', reason: `USD cost budget exhausted ($${costUsed.toFixed(4)}/$${maxCost})` };
    if (task.startedAt) {
      const elapsed = Math.max(0, (Date.now() - Date.parse(task.startedAt)) / 1000);
      if (task.timeoutSeconds > 0 && elapsed >= task.timeoutSeconds) return { exceeded: true, kind: 'time', reason: `time budget exhausted (${Math.round(elapsed)}s/${task.timeoutSeconds}s)` };
    }
    return { exceeded: false };
  }

  private async launchPiRun(taskId: string, role: PromptRole, opts: { finding?: Finding; retest?: Retest; resume?: boolean; auxiliary?: { name: string; title: string; assignment: string; maxTurns: number }; promotionRetest?: PromotionRetest; chain?: Chain; impact?: ImpactAssessment; purpose?: string; promptRoleId?: string; stageMaxTurns?: number; userPromptOverride?: string } = {}): Promise<ActiveRun> {
    const auxiliary = opts.auxiliary;
    const task = this.deps.tasks.get(taskId);
    if (!task) throw new Error('Task not found');
    if (task.status !== 'running') throw new Error(`Task is ${task.status}; cannot launch agent`);
    const budget = this.taskBudgetExceeded(task);
    if (budget.exceeded) {
      this.addEvent(taskId, { type: 'task_budget_exhausted', level: 'warn', source: 'system', message: `Agent launch blocked: ${budget.reason}`, data: { kind: budget.kind, reason: budget.reason, tokensIn: task.tokensIn, tokensOut: task.tokensOut, cost: task.cost, timeoutSeconds: task.timeoutSeconds } });
      throw new Error(`Task budget exhausted: ${budget.reason}`);
    }
    const project = this.deps.projects.get(task.projectId);
    if (!project) throw new Error('Project not found');
    const stageRole = ['planner', 'validator', 'chain_analyst', 'impact_escalation', 'reporter'].includes(String(role));
    const isAutoRetest = role === 'retest' && task.kind !== 'retest';
    const isAuxiliary = role === 'specialist' && Boolean(auxiliary);

    // Validate/find finding/retest context before spawning.
    let finding = opts.finding;
    let retest = opts.retest;
    if (role === 'verifier') {
      if (!finding) throw new Error('Verifier launch requires a finding');
      finding = this.deps.findings.get(finding.id) ?? finding;
    }
    if (role === 'retest') {
      if (isAutoRetest) {
        if (!finding) throw new Error('Automatic promotion retest requires a finding');
        finding = this.deps.findings.get(finding.id) ?? finding;
      } else {
        retest = retest ?? this.deps.findings.getRetestByTask(taskId);
        if (!retest) throw new Error('Retest record not found');
        finding = this.deps.findings.get(retest.findingId) ?? finding;
        if (!finding) throw new Error('Finding not found for retest');
      }
    }

    const resolveRole = role === 'verifier' ? 'verifier' : role === 'retest' ? 'retest' : role === 'assessment' ? 'assessment' : stageRole ? role : 'assessment';
    const resolved = this.deps.providers.resolveForRole(resolveRole as never, task);
    // Persist the resolved provider/model selection for visibility and reports (only primary roles).
    const persist: Parameters<TaskRepo['update']>[1] = {};
    if (role === 'specialist' || isAuxiliary || stageRole || isAutoRetest) {
      // Persist only on stage-specific run ledger; do not overwrite core task model selections.
    } else if (role === 'verifier') {
      if (task.verifierProviderId !== resolved.provider.id) persist.verifierProviderId = resolved.provider.id;
      if (!task.verifierModel) persist.verifierModel = resolved.model;
    } else {
      if (task.providerId !== resolved.provider.id) persist.providerId = resolved.provider.id;
      if (task.model !== resolved.model) persist.model = resolved.model;
      if (task.thinking !== resolved.thinking) persist.thinking = resolved.thinking as ThinkingLevel;
    }
    if (Object.keys(persist).length && !resolved.fallbackFrom) this.deps.tasks.update(taskId, persist);
    const effectiveTask = this.deps.tasks.get(taskId)!;
    if (resolved.fallbackFrom) {
      this.addEvent(taskId, {
        type: 'provider_fallback', level: 'warn', source: 'provider',
        message: `Provider ${resolved.fallbackFrom.providerName} circuit unavailable (${resolved.fallbackFrom.reason}); using fallback ${resolved.provider.name} / ${resolved.model} for ${String(role)}`,
        data: { role: String(role), from: resolved.fallbackFrom, to: { providerId: resolved.provider.id, providerName: resolved.provider.name, model: resolved.model }, costBasis: resolved.modelInfo.free ? 'free' : resolved.modelInfo.pricing ? 'estimated' : 'unknown' },
      });
    }

    const runDbId = newId('run');
    const runId = runDbId.slice(4);
    const taskRoot = path.join(this.deps.paths.tasksDir, taskId);
    const agentDir = role === 'verifier'
      ? path.join(taskRoot, 'pi', 'agents', `verifier-${runId}`)
      : role === 'specialist'
        ? path.join(taskRoot, 'pi', 'agents', `specialist-${auxiliary?.name ?? 'general'}-${runId}`)
        : isAutoRetest
          ? path.join(taskRoot, 'pi', 'agents', `retest-auto-${runId}`)
          : stageRole
            ? path.join(taskRoot, 'pi', 'agents', `${role}-${runId}`)
            : path.join(taskRoot, 'pi', 'agents', role);
    const sessionsDir = path.join(taskRoot, 'pi', 'sessions', isAutoRetest ? 'retest' : role);
    const promptsDir = path.join(taskRoot, 'prompts');
    const workspace = path.join(this.deps.paths.workspaceDir, taskId);
    for (const d of [agentDir, sessionsDir, promptsDir, workspace]) fs.mkdirSync(d, { recursive: true, mode: 0o700 });

    fs.writeFileSync(path.join(agentDir, 'models.json'), JSON.stringify(this.deps.providers.piModelsConfig(resolved), null, 2), { mode: 0o600 });
    fs.writeFileSync(
      path.join(agentDir, 'settings.json'),
      JSON.stringify({ quietStartup: true, defaultProjectTrust: 'never', defaultThinkingLevel: resolved.thinking, compaction: { enabled: true }, retry: { enabled: true, maxRetries: 3, baseDelayMs: 1500 } }, null, 2),
      { mode: 0o600 },
    );

    const independent = role === 'verifier' || role === 'retest' || ['validator', 'chain_analyst', 'impact_escalation', 'reporter'].includes(String(role));
    const memoryDigest = this.deps.knowledge.digest(effectiveTask.projectId, independent ? 10 : 14, { excludeCategories: independent ? ['finding'] : [] });
    const planSummary = (role === 'assessment' || stageRole || role === 'specialist') ? this.deps.plans.summary(taskId) : '';
    const skillRole = role === 'specialist' ? 'specialist' : role;
    const baseSkillNames = listSkills().filter((sk) => sk.roles.includes(skillRole)).map((sk) => sk.name);
    let profile: ReturnType<PlannerService['targetProfile']> | undefined;
    try { profile = this.deps.planner?.targetProfile(effectiveTask); } catch { profile = undefined; }
    const existingForRec = this.deps.findings.list({ taskId, limit: 60 });
    const promptRoleId = opts.promptRoleId ?? (role === 'assessment' ? 'lead' : role === 'verifier' ? 'verifier' : role === 'retest' ? 'retester' : role === 'specialist' ? (SPECIALIST_PROMPT_ROLE[auxiliary?.name ?? ''] ?? 'web') : String(role));
    const settingsNow = this.deps.settings.get();
    const promptTokenBudget = Math.max(4000, Math.min(160000, Number(settingsNow.promptTokenBudget ?? 24000)));
    const retrieval = retrievePlaybooks({
      roleId: promptRoleId, profile: effectiveTask.profile, technologies: profile?.technologies, authTypes: profile?.authTypes, endpoints: profile?.endpoints,
      identities: profile?.identities, roles: profile?.roles, tenants: profile?.tenants,
      workflows: [...new Set([...(existingForRec.map((f) => f.parameter).filter(Boolean)), ...(profile?.endpoints ?? []).map((e) => { try { return new URL(e, 'http://local').pathname; } catch { return e; } })])].slice(0, 20),
      relationships: (() => { try { return (this.deps as unknown as { assets?: { edges?: (projectId: string) => Array<{ relation: string }> } }).assets?.edges?.(effectiveTask.projectId)?.map((e) => e.relation) ?? []; } catch { return []; } })(),
      categories: [...new Set([...(finding ? [finding.category] : []), ...existingForRec.map((f) => f.category)])],
      keywords: [finding?.title ?? '', auxiliary?.assignment ?? '', opts.chain?.hypothesis ?? '', opts.impact?.hypothesis ?? '', effectiveTask.goal ?? ''],
      limit: 8, tokenBudget: Math.max(3000, Math.floor(promptTokenBudget * 0.45)), maxSkills: 5,
    });
    const recommended = retrieval.recommended.length ? retrieval.recommended : recommendSkills({ roleId: promptRoleId, profile: effectiveTask.profile, limit: 6 });
    const skillNames = retrieval.selected.map((x) => x.name);
    const unloadedSkills = [...new Set([...retrieval.omitted.map((x) => x.name), ...recommended.filter((n) => !skillNames.includes(n))])].slice(0, 10);
    const skillGuidance: string[] = [];
    const loadedPlaybooks = retrieval.selected;
    const plannerContext = ['planner', 'lead', 'validator'].includes(promptRoleId) || role === 'specialist' ? (() => { try { return this.deps.planner?.graphSummary(effectiveTask); } catch { return undefined; } })() : undefined;
    const falsePositiveLessons = this.deps.falsePositive?.lessonsFor(promptRoleId, { category: finding?.category, limit: 6 });
    const chainContext = opts.chain ? `Chain ${opts.chain.id}: ${opts.chain.title}\nHypothesis: ${opts.chain.hypothesis}\nComponents: ${opts.chain.componentFindingIds.join(', ')}\nCombined impact hypothesis: ${opts.chain.combinedImpact}\nPrerequisites: ${(opts.chain.prerequisites ?? []).join('; ')}\nTest steps: ${(opts.chain.testSteps ?? []).map((st, i) => `${i + 1}. ${st.method ?? 'GET'} ${st.url}${st.note ? ' — ' + st.note : ''}`).join(' | ')}` : undefined;
    const impactContext = opts.impact ? `Impact assessment ${opts.impact.id} for finding ${opts.impact.findingId}\nEscalation type: ${opts.impact.escalationType}\nHypothesis: ${opts.impact.hypothesis}\nSuggested steps: ${(opts.impact.suggestedSteps ?? []).join('; ')}` : undefined;
    const dynamic = {
      phase: effectiveTask.phase,
      targetProfile: profile,
      coverageSummary: role === 'verifier' || role === 'retest' || role === 'chain_analyst' || role === 'impact_escalation' ? (role === 'chain_analyst' || role === 'impact_escalation' ? undefined : undefined) : this.deps.coverage.summary(taskId),
      findingsSummary: role === 'verifier' || role === 'retest' || role === 'chain_analyst' || role === 'impact_escalation' ? [] : existingForRec.slice(0, 25).map((f) => ({ id: f.id, title: f.title, severity: f.severity, category: f.category, lifecycle: f.lifecycle, verificationStatus: f.verificationStatus })),
      policySummary: (() => { const pol = effectiveTask.policyId ? this.deps.policies.get(effectiveTask.policyId) : undefined; return pol ? `Policy ${pol.id} status=${pol.status} source=${pol.sourceType}${pol.sourceUrl ? ` (${pol.sourceUrl})` : ''}; included: ${pol.rules.includedAssets.join(', ') || 'none'}; excluded: ${pol.rules.excludedAssets.join(', ') || 'none'}; restricted categories: ${pol.rules.excludedCategories.join(', ') || 'none'}.` : undefined; })(),
      explorationSummary: stageRole || role === 'specialist' ? this.deps.exploration.summary(taskId) : undefined,
      workerMessages: role === 'assessment' || stageRole ? this.deps.collab.digest(taskId, 8) : [],
      modelCapabilities: { reasoning: Boolean(resolved.modelInfo.reasoning), toolCalling: true, contextWindow: resolved.modelInfo.contextWindow, structuredOutput: true, provider: resolved.provider.name, model: resolved.model },
      budgetSummary: `max ${effectiveTask.maxTurns} turns, ${effectiveTask.timeoutSeconds}s timeout; remaining tool/external budgets in drift_scope`,
      extraContext: [chainContext, impactContext, opts.userPromptOverride ? undefined : undefined].filter(Boolean).join('\n\n') || undefined,
      plannerSummary: plannerContext,
      validatorPlan: finding?.triagePlan || undefined,
      falsePositiveLessons,
      playbookLoads: this.deps.playbookLoads ? this.deps.playbookLoads.list({ taskId, limit: 20 }).map((p) => ({ skillName: p.skillName, role: p.role, bytes: p.bytes, createdAt: p.createdAt })) : [],
    };
    const { text: systemPrompt, composed } = buildSystemPromptWithMeta(role, effectiveTask, {
      finding, retest, project: project!, memoryDigest, planSummary, skillNames, skillGuidance,
      playbookContent: loadedPlaybooks.map((p) => ({ name: p.name, title: p.title, hash: p.hash, score: p.score, reasons: p.reasons, content: p.content, approxTokens: p.approxTokens, truncated: p.truncated })),
      unloadedSkills, falsePositiveLessons, validatorPlan: finding?.triagePlan || undefined, plannerContext,
      tokenBudget: promptTokenBudget,
      specialistName: auxiliary?.name, specialistTitle: auxiliary?.title, assignment: auxiliary?.assignment,
      promptRoleId, dynamic,
    });
    const promptFile = path.join(promptsDir, `${role}-${runId}.md`);
    fs.writeFileSync(promptFile, systemPrompt, { mode: 0o600 });

    // Resume an existing Pi session only for assessment/operator retest roles.
    let resumeFile: string | null = null;
    const resumable = role === 'assessment' || (role === 'retest' && !isAutoRetest);
    if (resumable && opts.resume && effectiveTask.sessionFile && fs.existsSync(effectiveTask.sessionFile)) {
      resumeFile = effectiveTask.sessionFile;
    } else if (resumable && opts.resume && effectiveTask.sessionFile && !fs.existsSync(effectiveTask.sessionFile)) {
      this.addEvent(taskId, { type: 'session_missing', level: 'warn', source: 'system', message: 'Saved Pi session file was missing; starting a fresh agent session for this stage.' });
    }

    let userPrompt: string;
    if (opts.userPromptOverride) userPrompt = opts.userPromptOverride;
    else if (role === 'specialist') {
      const existing = this.deps.findings.list({ taskId, limit: 30 }).map((f) => ({ id: f.id, title: f.title, severity: f.severity, verificationStatus: f.verificationStatus }));
      userPrompt = buildSpecialistUserPrompt(effectiveTask, auxiliary?.title ?? 'Specialist', auxiliary?.assignment ?? '', { existingFindings: existing, memoryDigest, planSummary: this.deps.plans.summary(taskId), roleId: promptRoleId });
    } else if (role === 'verifier') userPrompt = buildVerifierUserPrompt(effectiveTask, finding!);
    else if (role === 'retest') userPrompt = isAutoRetest ? buildPromotionRetestUserPrompt(effectiveTask, finding!) : (resumeFile ? buildRetestResumePrompt(effectiveTask, finding!, retest!) : buildRetestUserPrompt(effectiveTask, finding!, retest!));
    else if (role === 'chain_analyst' && opts.chain) userPrompt = buildChainAnalystUserPrompt(effectiveTask, opts.chain);
    else if (role === 'impact_escalation' && opts.impact && finding) userPrompt = buildImpactAnalystUserPrompt(effectiveTask, finding, opts.impact);
    else if (role === 'planner') userPrompt = `Autonomous planning cycle for task ${effectiveTask.id} ("${effectiveTask.title}").\n${opts.userPromptOverride ?? auxiliary?.assignment ?? 'Inspect the exploration graph, coverage gaps, assets, findings and worker reports; update priorities/hypotheses and return the highest-value next actions.'}\n\nCurrent frontier summary:\n${this.deps.exploration.summary(taskId)}`;
    else if (role === 'validator') userPrompt = `Triage candidate finding ${finding?.id ?? '(see assignment)'} for task ${effectiveTask.id} using strict validation criteria and submit one drift_validate decision with a concrete validation plan.`;
    else if (role === 'reporter') userPrompt = `Review promoted findings and verified chain/impact results for task ${effectiveTask.id} and produce concise report narrative notes and limitations without inventing evidence.`;
    else userPrompt = resumeFile ? buildResumeUserPrompt(effectiveTask) : buildInitialUserPrompt(effectiveTask, project);

    const promptVersionRecord = this.deps.prompts.record({
      taskId, runId: runDbId, agentRole: promptRoleId, version: composed.version, hash: composed.hash, systemPrompt, userPrompt,
      context: { role: String(role), promptRoleId, phase: effectiveTask.phase, profile: promptRoleId, selectedSkills: skillNames, loadedPlaybooks: composed.loadedPlaybooks, unloadedPlaybooks: composed.unloadedPlaybooks, sections: composed.sections, sectionTokens: composed.sectionTokens, sectionsTrimmed: composed.sectionsTrimmed, approxTokens: composed.approxTokens, tokenBudget: composed.tokenBudget, targetTechnologies: profile?.technologies?.slice(0, 10) ?? [], policyId: effectiveTask.policyId ?? null, lifecycle: 'v5', plannerCycle: Boolean(plannerContext), falsePositiveLessons: falsePositiveLessons?.length ?? 0, model: resolved.model },
    });

    const token = randomToken(24);
    const tokenHash = hashToken(token);
    let agentSessionId: string | undefined;
    const sessionPurpose = opts.purpose ?? (opts.chain ? `chain:${opts.chain.id}` : opts.impact ? `impact:${opts.impact.id}` : isAutoRetest ? 'promotion_retest' : role === 'verifier' ? 'verification' : role === 'retest' ? 'operator_retest' : String(role));
    const assignedFindingId = ['verifier', 'retest', 'validator', 'impact_escalation'].includes(String(role)) ? finding?.id ?? null : null;
    if (isAuxiliary) {
      agentSessionId = this.deps.tasks.createAgentSession(taskId, 'specialist', tokenHash, auxiliary!.name, { runId: runDbId, findingId: null, purpose: `specialist:${auxiliary!.name}`, promptVersion: composed.version });
    } else if (stageRole || isAutoRetest) {
      agentSessionId = this.deps.tasks.createAgentSession(taskId, String(role), tokenHash, role === 'retest' ? 'auto-retester' : String(role), { runId: runDbId, findingId: assignedFindingId, purpose: sessionPurpose, promptVersion: composed.version });
      if (task.kind === 'assessment' && !isAutoRetest) this.deps.tasks.update(taskId, { currentAgent: String(role), agentRole: String(role) });
    } else {
      agentSessionId = this.deps.tasks.setAgentAuth(taskId, tokenHash, role, { runId: runDbId, findingId: assignedFindingId, name: role === 'retest' ? 'auto-retester' : role, purpose: sessionPurpose, promptVersion: composed.version });
      this.deps.tasks.update(taskId, { currentAgent: role, agentRole: role });
    }
    // Trace playbooks injected into this prompt (load-state traceability).
    if (this.deps.playbookLoads) {
      for (const pb of loadedPlaybooks) {
        try { this.deps.playbookLoads.record({ taskId, sessionId: agentSessionId ?? null, role: promptRoleId, skillName: pb.name, skillHash: pb.hash, bytes: Buffer.byteLength(pb.content, 'utf8'), props: { source: 'prompt_retrieval', score: pb.score, truncated: pb.truncated, promptHash: composed.hash } }); } catch { /* best effort */ }
      }
    }
    const agentName = role === 'specialist' ? auxiliary?.name ?? 'specialist' : role === 'retest' && isAutoRetest ? 'auto-retester' : role;
    const runKind: RunKind = role === 'specialist' ? 'specialist' : (['assessment','verifier','retest','planner','validator','chain_analyst','impact_escalation','reporter'].includes(String(role)) ? role as RunKind : 'specialist');
    const taskRun = this.deps.runs.create({
      id: runDbId,
      taskId,
      role: runKind,
      agentName,
      specialistType: auxiliary?.name ?? (stageRole ? String(role) : ''),
      findingId: finding?.id ?? null,
      providerId: resolved.provider.id,
      model: resolved.model,
      agentRole: promptRoleId,
      promptVersion: composed.version,
      metadata: { runId: runDbId, sessionId: agentSessionId ?? null, promptFile, promptVersion: composed.version, promptVersionId: promptVersionRecord.id, promptHash: composed.hash, purpose: sessionPurpose, resume: Boolean(resumeFile), thinking: resolved.thinking, apiType: resolved.provider.api_type, specialistTitle: auxiliary?.title ?? null, ...(resolved.fallbackFrom ? { fallbackFrom: resolved.fallbackFrom } : {}) },
    });

    const thinking = (['off', 'minimal', 'low', 'medium', 'high', 'xhigh', 'max'] as string[]).includes(resolved.thinking) ? resolved.thinking : 'medium';
    const args = [
      '--mode', 'rpc',
      '--no-builtin-tools',
      '--no-extensions',
      '--no-mcp',
      '--no-skills',
      '--no-prompt-templates',
      '--no-context-files',
      '--no-approve',
      '--offline',
      '-e', this.deps.extensionPath,
      '--system-prompt', promptFile,
      '--provider', resolved.piProvider,
      '--model', resolved.model,
      '--thinking', thinking,
      '--agent-dir', agentDir,
      '--session-dir', sessionsDir,
      '--name', trunc(auxiliary ? `Specialist ${auxiliary.title}` : effectiveTask.title, 80),
      ...(resumeFile ? ['--session', resumeFile] : []),
    ];
    const env = cleanPiEnv(this.deps.baseUrl(), resolved.apiKey, token, taskId, role, agentDir);
    const stderrLog = path.join(this.deps.paths.logsDir, `pi-${taskId}-${role}.log`);
    const rpc = new PiRpcClient({ piCliPath: this.deps.piCliPath, args, cwd: workspace, env, stderrLogFile: stderrLog, secrets: [resolved.apiKey, token] });

    let resolveSettle!: (info: SettleInfo) => void;
    const makeSettle = () => new Promise<SettleInfo>((resolve) => {
      resolveSettle = resolve;
    });
    const run: ActiveRun = {
      taskId,
      role,
      findingId: finding?.id,
      rpc,
      tokenHash,
      settle: makeSettle(),
      settled: false,
      resolveSettle: (info) => resolveSettle(info),
      resetSettle: () => {
        run.settled = false;
        run.settle = makeSettle();
        run.resolveSettle = (info) => resolveSettle(info);
      },
      unsubs: [],
      deltaBuf: '',
      lastAssistantText: '',
      reminders: 0,
      turns: 0,
      cleanupStarted: false,
      auxiliary: Boolean(auxiliary),
      ephemeralSession: Boolean(stageRole || isAutoRetest),
      sessionId: agentSessionId,
      turnLimit: auxiliary?.maxTurns ?? (isAutoRetest ? 10 : stageRole ? (opts.stageMaxTurns ?? (role === 'planner' ? 6 : role === 'validator' || role === 'reporter' ? 6 : 14)) : undefined),
      specialistType: auxiliary?.name,
      runDbId: taskRun.id,
      agentName,
      model: resolved.model,
      providerId: resolved.provider.id,
      fallbackFrom: resolved.fallbackFrom,
      promptVersionId: promptVersionRecord.id,
      modelPricing: resolved.modelInfo.pricing ?? null,
      modelFree: Boolean(resolved.modelInfo.free),
      runTokensIn: 0,
      runTokensOut: 0,
      runTokensCacheRead: 0,
      runTokensCacheWrite: 0,
      runCost: 0,
      runCostBasis: resolved.modelInfo.free ? 'free' : resolved.modelInfo.pricing ? 'estimated' : 'unknown',
    };

    const onEvent = (event: PiRecord) => this.handlePiEvent(run, event);
    const onExit = (code: number | null, signal: NodeJS.Signals | null) => {
      if (run.cleanupStarted) return;
      if (!run.settled) {
        run.settled = true;
        run.resolveSettle({ aborted: false, crashed: true, code, signal, error: run.abortSent ? 'Agent process was terminated' : `Agent process exited unexpectedly (code ${code ?? 'n/a'}${signal ? `, signal ${signal}` : ''})` });
      }
    };
    run.unsubs.push(rpc.onEvent(onEvent), rpc.onExit(onExit));

    await rpc.start();
    let sessionFile: string | undefined;
    try {
      const state = await rpc.getState(30000);
      sessionFile = typeof state.sessionFile === 'string' ? state.sessionFile : undefined;
    } catch (err) {
      run.unsubs.forEach((u) => u());
      if (auxiliary) {
        if (agentSessionId) this.deps.tasks.revokeAgentSession(agentSessionId);
      } else {
        const auth = this.deps.tasks.getAgentAuth(taskId);
        if (auth?.tokenHash === tokenHash) this.deps.tasks.setAgentAuth(taskId, null, '');
      }
      await rpc.kill();
      this.deps.runs.finalize(runDbId, 'failed', `Pi failed to initialise RPC session: ${(err as Error).message}`);
      throw new Error(`Pi failed to initialise RPC session: ${(err as Error).message}. Check the provider configuration and server log.`);
    }
    run.sessionFile = sessionFile;
    if (!auxiliary && !stageRole && !isAutoRetest && role !== 'verifier' && role !== 'specialist' && sessionFile && effectiveTask.sessionFile !== sessionFile) {
      this.deps.tasks.update(taskId, { sessionFile });
    }

    // Heartbeat + task timeout.
    run.heartbeat = setInterval(() => {
      if (!run.settled) {
        try {
          this.deps.tasks.update(taskId, { lastHeartbeat: nowIso() });
        } catch {
          /* ignore */
        }
      }
    }, 10000);
    run.heartbeat.unref?.();
    const startedAtMs = effectiveTask.startedAt ? new Date(effectiveTask.startedAt).getTime() : Date.now();
    const pausedTotalMs = Math.max(0, Number(effectiveTask.runState?.pausedTotalMs ?? 0));
    let remaining: number;
    if (auxiliary) remaining = 300000;
    else if (isAutoRetest) remaining = 300000;
    else if (stageRole) remaining = role === 'planner' ? 180000 : 300000;
    else if (role === 'verifier') remaining = Math.min(600000, Math.max(120000, effectiveTask.timeoutSeconds * 1000 * 0.5));
    else remaining = effectiveTask.timeoutSeconds * 1000 - Math.max(0, Date.now() - startedAtMs - pausedTotalMs);
    const timeoutMessage = auxiliary ? 'Specialist exceeded its 300s time limit' : isAutoRetest ? 'Automatic retest exceeded its 300s stage time limit' : stageRole ? `${role} stage exceeded its time limit` : role === 'verifier' ? 'Verifier exceeded its stage time limit' : `Task exceeded its timeout of ${effectiveTask.timeoutSeconds}s (active time excluding pauses)`;
    if (remaining <= 0) {
      run.timeoutExceeded = timeoutMessage;
      setImmediate(() => {
        void rpc.abort().catch(() => undefined);
      });
    } else {
      run.timeout = setTimeout(() => {
        if (run.settled) return;
        run.timeoutExceeded = timeoutMessage;
        this.addEvent(taskId, { type: 'timeout_exceeded', level: 'error', source: 'system', message: run.timeoutExceeded });
        void (async () => {
          try {
            await rpc.abort(10000);
          } catch {
            /* ignore */
          }
          await delay(6000);
          if (!run.settled) await rpc.kill();
        })();
      }, remaining);
      run.timeout.unref?.();
    }

    if (auxiliary) {
      run.auxKey = `${taskId}:${runId}`;
      this.subRuns.set(run.auxKey, run);
    } else {
      this.runs.set(taskId, run);
    }
    this.addEvent(taskId, {
      type: auxiliary ? 'specialist_started' : 'agent_started',
      level: 'info',
      source: role,
      message:
        role === 'specialist'
          ? `Specialist "${auxiliary?.title}" started (${resolved.provider.name} / ${resolved.model}) — assignment: ${trunc(auxiliary?.assignment ?? '', 220)}`
          : role === 'assessment'
            ? `Assessment agent started (${resolved.provider.name} / ${resolved.model}${resumeFile ? ', resumed session' : ''})`
            : role === 'verifier'
              ? `Independent verifier started for ${finding!.id} (${resolved.provider.name} / ${resolved.model})`
              : isAutoRetest
                ? `Automatic promotion retester started for ${finding!.id} (${resolved.provider.name} / ${resolved.model})`
                : stageRole
                  ? `${String(role)} stage started (${resolved.provider.name} / ${resolved.model})${opts.chain ? ` — chain ${opts.chain.id}` : opts.impact ? ` — impact ${opts.impact.id}` : ''}`
                  : `Independent retest agent started (attempt ${retest!.attempt}, ${resolved.provider.name} / ${resolved.model})`,
      data: { role, providerId: resolved.provider.id, model: resolved.model, findingId: finding?.id, resumed: Boolean(resumeFile), specialist: auxiliary?.name, agent: auxiliary?.name, runId: runDbId },
    });
    this.emitTask(taskId);

    try {
      const res = await rpc.prompt(userPrompt, 30000);
      if (res.disposition === 'handled') {
        if (!run.settled) {
          run.settled = true;
          run.resolveSettle({ aborted: false, error: 'Prompt was handled without starting an agent run' });
        }
      }
    } catch (err) {
      if (!run.settled) {
        run.settled = true;
        run.resolveSettle({ aborted: false, crashed: true, error: `Pi prompt failed: ${(err as Error).message}` });
      }
    }
    return run;
  }

  private flushDelta(run: ActiveRun): void {
    if (run.deltaTimer) {
      clearTimeout(run.deltaTimer);
      run.deltaTimer = undefined;
    }
    if (run.deltaBuf) {
      const delta = run.deltaBuf;
      run.deltaBuf = '';
      this.deps.bus.emit('agent.delta', { taskId: run.taskId, role: run.role, findingId: run.findingId, delta });
    }
  }

  private handlePiEvent(run: ActiveRun, event: PiRecord): void {
    const type = String(event.type ?? '');
    const taskId = run.taskId;
    if (process.env.DRIFT_DEBUG_RPC === '1') console.error('[rpc-event]', taskId, run.role, JSON.stringify(event).slice(0, 500));
    const task = this.deps.tasks.get(taskId);
    if (!task) return;
    switch (type) {
      case 'message_update': {
        const ame = event.assistantMessageEvent as Record<string, unknown> | undefined;
        if (ame?.type === 'text_delta' && typeof ame.delta === 'string') {
          run.deltaBuf += ame.delta;
          if (!run.deltaTimer) {
            run.deltaTimer = setTimeout(() => {
              run.deltaTimer = undefined;
              this.flushDelta(run);
            }, 60);
          }
        }
        break;
      }
      case 'message_end': {
        const msg = event.message as Record<string, unknown> | undefined;
        if (!msg || msg.role !== 'assistant') break;
        this.flushDelta(run);
        const usage = (msg.usage ?? {}) as Record<string, unknown>;
        const cost = (usage.cost ?? {}) as Record<string, unknown>;
        const rawIn = Number(usage.input ?? 0) || 0;
        const rawOut = Number(usage.output ?? 0) || 0;
        const cacheRead = Number(usage.cacheRead ?? 0) || 0;
        const cacheWrite = Number(usage.cacheWrite ?? 0) || 0;
        const addIn = rawIn + cacheRead + cacheWrite;
        const addOut = rawOut;
        const reportedTotal = Number(cost.total ?? 0) || 0;
        let addCost = 0;
        let basis: CostBasis = 'unknown';
        if (run.modelFree) { addCost = 0; basis = 'free'; }
        else if (run.modelPricing) {
          const p = run.modelPricing;
          const cr = p.cacheRead ?? p.input;
          const cw = p.cacheWrite ?? p.input;
          addCost = (rawIn * p.input + rawOut * p.output + cacheRead * cr + cacheWrite * cw) / 1_000_000;
          basis = 'estimated';
        } else if (reportedTotal > 0) { addCost = reportedTotal; basis = 'reported'; }
        else { addCost = 0; basis = 'unknown'; }
        run.runTokensIn += addIn;
        run.runTokensOut += addOut;
        run.runTokensCacheRead += cacheRead;
        run.runTokensCacheWrite += cacheWrite;
        run.runCost += addCost;
        run.runCostBasis = mergeCostBasis(run.runCostBasis, basis);
        const fresh = this.deps.tasks.get(taskId);
        if (fresh) {
          this.deps.tasks.update(taskId, {
            tokensIn: fresh.tokensIn + addIn,
            tokensOut: fresh.tokensOut + addOut,
            tokensCacheRead: (fresh.tokensCacheRead ?? 0) + cacheRead,
            tokensCacheWrite: (fresh.tokensCacheWrite ?? 0) + cacheWrite,
            cost: fresh.cost + addCost,
            costBasis: mergeCostBasis((fresh.costBasis ?? 'unknown') as CostBasis, run.runCostBasis),
          });
        }
        try {
          this.deps.runs.update(run.runDbId, {
            tokensIn: run.runTokensIn, tokensOut: run.runTokensOut, tokensCacheRead: run.runTokensCacheRead, tokensCacheWrite: run.runTokensCacheWrite,
            cost: run.runCost, costBasis: run.runCostBasis, turns: run.turns,
          });
        } catch { /* ledger best effort */ }
        const text = extractAssistantText(msg);
        if (text) {
          run.lastAssistantText = text;
          this.addEvent(taskId, {
            type: 'agent_message',
            level: 'info',
            source: run.role,
            message: trunc(redactText(text), 20000),
            data: { role: run.role, findingId: run.findingId, chars: text.length, stopReason: msg.stopReason ?? null, runId: run.runDbId },
          });
        }
        break;
      }
      case 'turn_end': {
        const fresh = this.deps.tasks.get(taskId);
        if (!fresh) break;
        if (run.role === 'specialist') {
          run.turns += 1;
          try { this.deps.runs.update(run.runDbId, { turns: run.turns }); } catch { /* ignore */ }
          const limit = run.turnLimit ?? 12;
          if (run.turns >= limit) {
            run.limitExceeded = `Specialist turn limit reached (${limit} turns) before it finished. Partial work and any saved findings are returned to the lead.`;
            this.addEvent(taskId, { type: 'specialist_limit', level: 'warn', source: 'system', message: run.limitExceeded });
            if (!run.abortSent) {
              run.abortSent = true;
              void run.rpc.abort(10000).catch(() => undefined);
              setTimeout(() => { if (!run.settled) void run.rpc.kill(); }, 7000).unref?.();
            }
          }
          break;
        }
        const turns = fresh.turns + 1;
        run.turns += 1;
        this.deps.tasks.update(taskId, { turns });
        try { this.deps.runs.update(run.runDbId, { turns: run.turns }); } catch { /* ignore */ }
        this.deps.bus.emit('task.updated', { task: this.deps.tasks.get(taskId) });
        const turnLimit = run.turnLimit ?? (run.role === 'verifier' ? Math.min(Math.max(12, Math.floor(fresh.maxTurns / 2)), 30) : fresh.maxTurns);
        if (run.turns >= turnLimit) {
          const submitted =
            fresh.finishCalled ||
            (run.role === 'verifier' && run.findingId && this.deps.findings.get(run.findingId)?.verificationStatus !== 'pending') ||
            (run.role === 'retest' && Boolean(this.deps.findings.getRetestByTask(taskId)?.verdict));
          if (!submitted) {
            run.limitExceeded = `Turn limit reached (${turnLimit} ${run.role} turns) before the ${run.role} agent finished. Increase max_turns and restart, or inspect partial results.`;
            this.addEvent(taskId, { type: 'turn_limit_reached', level: 'error', source: 'system', message: run.limitExceeded });
            if (!run.abortSent) {
              run.abortSent = true;
              void run.rpc.abort(10000).catch(() => undefined);
              setTimeout(() => {
                if (!run.settled) void run.rpc.kill();
              }, 7000).unref?.();
            }
          }
        }
        break;
      }
      case 'agent_settled': {
        this.flushDelta(run);
        if (!run.settled) {
          run.settled = true;
          run.resolveSettle({ aborted: Boolean(event.aborted) });
        }
        break;
      }
      case 'auto_retry_start': {
        this.addEvent(taskId, { type: 'provider_retry', level: 'warn', source: run.role, message: `Provider request failed; automatic retry ${event.attempt}/${event.maxAttempts} in ${event.delayMs}ms: ${trunc(String(event.errorMessage ?? ''), 300)}` });
        break;
      }
      case 'auto_retry_end': {
        if (event.success === false) {
          this.addEvent(taskId, { type: 'provider_retry_exhausted', level: 'error', source: run.role, message: `Provider retries exhausted: ${trunc(String(event.finalError ?? 'unknown error'), 500)}` });
        }
        break;
      }
      case 'compaction_start': {
        this.addEvent(taskId, { type: 'context_compaction', level: 'info', source: run.role, message: `Context compaction started (${String(event.reason ?? 'auto')})` });
        break;
      }
      case 'compaction_end': {
        this.addEvent(taskId, { type: 'context_compaction', level: 'info', source: run.role, message: event.aborted ? 'Context compaction aborted' : 'Context compaction completed' });
        break;
      }
      case 'extension_error': {
        this.addEvent(taskId, { type: 'extension_error', level: 'error', source: run.role, message: `Pi extension error: ${trunc(String(event.error ?? ''), 500)}` });
        break;
      }
      case 'tool_execution_start': {
        const toolName = String(event.toolName ?? '');
        if (toolName && !toolName.startsWith('drift_')) {
          this.addEvent(taskId, { type: 'blocked_tool_attempt', level: 'warn', source: run.role, message: `Blocked non-gateway tool attempt: ${toolName}` });
        }
        break;
      }
      default:
        break;
    }
  }

  private async promptAgain(run: ActiveRun, message: string): Promise<SettleInfo> {
    run.reminders++;
    run.resetSettle();
    if (run.abortSent) {
      if (!run.settled) {
        run.settled = true;
        run.resolveSettle({ aborted: false, error: 'Run already aborted' });
      }
      return run.settle;
    }
    try {
      await run.rpc.prompt(message, 30000);
      return await run.settle;
    } catch (err) {
      if (!run.settled) {
        run.settled = true;
        run.resolveSettle({ aborted: false, crashed: true, error: `Reminder prompt failed: ${(err as Error).message}` });
      }
      return run.settle;
    }
  }

  // -------------------------------------------------------------------------
  // Assessment flow
  // -------------------------------------------------------------------------

  private async afterAssessmentLaunch(taskId: string, run: ActiveRun): Promise<void> {
    let info: SettleInfo = await run.settle;
    run.settleInfo = info;
    let task = this.deps.tasks.get(taskId);
    // One reminder if the agent stopped without calling finish and is still active.
    if (task && task.status === 'running' && !task.finishCalled && !info.crashed && !info.aborted && !run.limitExceeded && !run.timeoutExceeded) {
      this.addEvent(taskId, { type: 'finish_reminder', level: 'warn', source: 'system', message: 'Agent settled without drift_finish; requesting one completion attempt' });
      info = await this.promptAgain(
        run,
        'You ended your turn without calling drift_finish. If testing is complete, call drift_finish now with summary, coverage and unresolved limitations. If testing is not complete, continue from where you stopped and make sure to call drift_finish when done.',
      );
      task = this.deps.tasks.get(taskId);
    }
    run.settleInfo = info;
    await this.cleanupRun(run);
    await this.handleAssessmentSettled(taskId, info, run);
  }

  private async handleAssessmentSettled(taskId: string, info: SettleInfo, run: ActiveRun): Promise<void> {
    const task = this.deps.tasks.get(taskId);
    if (!task) return;
    if (task.status === 'paused' || task.status === 'canceled' || task.status === 'stopped' || task.status === 'failed' || task.status === 'completed') return;
    if (task.status === 'stopping' || task.stopRequested) {
      await this.finalizeStopped(taskId, task.finishCalled ? 'Stopped by operator after agent completion' : 'Stopped by operator');
      return;
    }
    if (run.limitExceeded) {
      await this.finalizeFailed(taskId, run.limitExceeded);
      return;
    }
    if (run.timeoutExceeded) {
      await this.finalizeFailed(taskId, run.timeoutExceeded);
      return;
    }
    if (info.crashed || (info.aborted && !task.finishCalled)) {
      await this.finalizeFailed(taskId, info.error || `Agent process ended unexpectedly (code ${info.code ?? 'n/a'}${info.signal ? `, signal ${info.signal}` : ''})`);
      return;
    }
    if (!task.finishCalled) {
      const summary = `Agent ended without calling drift_finish after a reminder. Last assistant message: ${trunc(run.lastAssistantText || '(none)', 1500)}`;
      this.deps.tasks.update(taskId, { finishCalled: true, finishSummary: summary });
      this.addEvent(taskId, { type: 'finish_missing', level: 'warn', source: 'system', message: 'Agent did not call drift_finish; assessment auto-finalized and findings will still be verified' });
    }
    const settings = this.deps.settings.get();
    // Seed the persistent exploration graph from observed assets/coverage so autonomous planning and the dashboard have a live frontier.
    try {
      const seeded = this.deps.planner.seed(this.deps.tasks.get(taskId)!);
      if (seeded.length) this.addEvent(taskId, { type: 'exploration_seeded', level: 'info', source: 'planner', message: `Planner seeded ${seeded.length} exploration node(s) from attack surface and coverage gaps` });
    } catch { /* planner seeding best effort */ }
    // Autonomous tasks continue investigating the frontier before verification, bounded by remaining budget.
    if ((this.deps.tasks.get(taskId)?.autonomy ?? 'guided') === 'autonomous') {
      await this.runAutonomousPlannerCycle(taskId);
      const afterPlan = this.deps.tasks.get(taskId);
      if (!afterPlan || afterPlan.status !== 'running') return;
    }
    const pending = this.deps.findings.list({ taskId, verificationStatus: 'pending', limit: 1000 });
    if (!settings.autoVerify) {
      await this.finalizeCompleted(taskId, 'Completed without automatic verification (disabled in settings); candidates remain in the internal verification queue and are not reportable.');
      return;
    }
    if (!pending.length) {
      const stillRunning = this.deps.tasks.get(taskId);
      if (!stillRunning || stillRunning.status !== 'running') return;
      await this.runPostVerificationStages(taskId);
      const finalTask = this.deps.tasks.get(taskId);
      if (finalTask && finalTask.status === 'running') await this.finalizeCompleted(taskId);
      return;
    }
    await this.withControl(taskId, async () => {
      const t = this.deps.tasks.get(taskId);
      if (!t || t.status !== 'running') return;
      this.deps.tasks.update(taskId, {
        phase: 'verification',
        progress: Math.max(t.progress, 88),
        progressNote: `Independent verification: 0/${pending.length} candidate(s) in queue`,
        currentAgent: '',
        runState: { ...t.runState, stage: 'verification', verificationTotal: pending.length },
      });
      this.addEvent(taskId, { type: 'verification_phase_started', level: 'info', source: 'verifier', message: `Starting independent verification of ${pending.length} candidate(s)` });
      this.emitTask(taskId);
    });
    await this.runVerificationLoop(taskId);
  }

  private async runPlannerLlmReasoning(taskId: string, cycleNumber = 1): Promise<{ text: string; model: string; promptVersionId: string; runId: string; tokensIn: number; tokensOut: number; cost: number; costBasis: string; turns: number; proposals: PlannerProposal[]; proposalErrors: string[]; proposalsFound: boolean }> {
    const zero = { text: '', model: '', promptVersionId: '', runId: '', tokensIn: 0, tokensOut: 0, cost: 0, costBasis: 'unknown', turns: 0, proposals: [] as PlannerProposal[], proposalErrors: [] as string[], proposalsFound: false };
    let task = this.deps.tasks.get(taskId);
    if (!task || task.status !== 'running' || task.stopRequested) return zero;
    const holder: { run: ActiveRun | null } = { run: null };
    await this.withControl(taskId, async () => {
      const t = this.deps.tasks.get(taskId);
      if (!t || t.status !== 'running') return;
      this.deps.tasks.update(taskId, { phase: 'planning', progress: Math.max(t.progress, 30), progressNote: `Hybrid planner model cycle ${cycleNumber}: reviewing exploration graph, hypotheses and frontier`, currentAgent: 'planner' });
      this.emitTask(taskId);
    });
    const prompt = [
      `Autonomous continuous planning cycle ${cycleNumber} for task ${taskId} ("${task.title}").`,
      'You are the specialized planner model. Inspect scope, exploration graph, frontier, coverage gaps, assets, findings, worker collab reports and hypotheses. Use drift_planner actions to record goals/hypotheses/intents, close falsified directions with a reason (never duplicate closed directions), and produce a concise ranked rationale for the highest-value next work items.',
      `Current graph summary:\n${this.deps.planner.graphSummary(task)}`,
      `Coverage: status=${JSON.stringify(this.deps.coverage.summary(taskId).byStatus)} gaps=${this.deps.coverage.summary(taskId).gaps.length} parameterGaps=${this.deps.coverage.summary(taskId).parameterGaps?.length ?? 0}`,
      `Lifecycle state: ${JSON.stringify(this.deps.planner.lifecycleState(task).stages.map((x) => ({ stage: x.stage, status: x.status, summary: x.summary })))}`,
      'Return a short PLANNER SUMMARY with the top 1-3 actions and expected evidence. Do not call drift_finish.',
      'You MUST include a machine-readable proposal block with your final response using exactly this format:\n<DRIFT_PLANNER_PROPOSALS>{"proposals":[{"action":"prioritize","node_id":"xpl_...","priority":1,"reason":"why this existing node should receive priority"},{"action":"suppress","node_id":"xpl_...","reason":"why this existing node is low value/duplicative"},{"action":"create_intent","title":"...","target":"https://... or /path","vuln_class":"authz","specialist":"authz","priority":1,"reason":"why a new work item is needed"},{"action":"close_hypothesis","node_id":"xpl_...","reason":"why falsified/duplicative"}]}</DRIFT_PLANNER_PROPOSALS>\nProposals are validated server-side against task scope, existing nodes, specialists and priorities; only applied proposals may affect dispatch and otherwise the cycle is honestly recorded as deterministic. Never invent node IDs or targets outside scope.',
    ].join('\n\n');
    await this.withControl(taskId, async () => {
      const t = this.deps.tasks.get(taskId);
      if (!t || t.status !== 'running') return;
      holder.run = await this.launchPiRun(taskId, 'planner', { promptRoleId: 'planner', purpose: `planner_llm_cycle:${cycleNumber}`, userPromptOverride: prompt, stageMaxTurns: 5 });
    });
    const run = holder.run;
    if (!run) return zero;
    const info = await run.settle;
    run.settleInfo = info;
    const text = run.lastAssistantText || '';
    const parsedProposals = parsePlannerProposals(text);
    const metrics = {
      text,
      model: run.model,
      promptVersionId: run.promptVersionId,
      runId: run.runDbId,
      tokensIn: run.runTokensIn,
      tokensOut: run.runTokensOut,
      cost: run.runCost,
      costBasis: run.runCostBasis,
      turns: run.turns,
      proposals: parsedProposals.proposals,
      proposalErrors: parsedProposals.errors,
      proposalsFound: parsedProposals.found,
    };
    await this.cleanupRun(run);
    await this.deps.browser.closeRole(taskId, 'planner', { wipeProfile: true }).catch(() => undefined);
    if (metrics.text) {
      try { this.deps.collab.add(taskId, { fromAgent: 'agent:planner', toAgent: 'lead', kind: 'result', content: trunc(metrics.text, 1600), refs: { source: 'planner_llm_cycle', cycleNumber } }); } catch { /* ignore */ }
    }
    return metrics;
  }

  /**
   * Continuous multi-cycle autonomous planner loop:
   *  - one hybrid planner-model reasoning pass per cycle (when enabled) with token/cost/model metrics recorded in the cycle ledger
   *  - event-triggered replanning from gateway/orchestrator trigger queue
   *  - bounded parallel specialist dispatch (per-task semaphore + same-specialist lock)
   *  - leases/heartbeats, retryable failure accounting via failIntent, cycle/turn budgets
   */
  private async runAutonomousPlannerCycle(taskId: string): Promise<void> {
    if (!this.deps.planner) return;
    const settings = this.deps.settings.get();
    if (settings.autonomousPlanning === false) return;
    let task = this.deps.tasks.get(taskId);
    if (!task || task.status !== 'running' || task.stopRequested) return;
    const maxParallel = Math.min(6, Math.max(1, Number(settings.maxParallelSpecialists ?? 2)));
    const maxCyclesSetting = Math.max(0, Math.floor(Number(settings.plannerMaxCycles ?? 0) || 0));
    const safetyCap = maxCyclesSetting > 0 ? maxCyclesSetting : 200;
    let cyclesExecuted = 0;
    let totalDispatched = 0;
    let stopReason = 'no_actionable_work';

    while (cyclesExecuted < safetyCap) {
      task = this.deps.tasks.get(taskId);
      if (!task || task.status !== 'running' || task.stopRequested) { stopReason = 'task_stopped'; break; }
      const budget = this.taskBudgetExceeded(task);
      if (budget.exceeded) {
        stopReason = `${budget.kind}_budget_exhausted`;
        this.addEvent(taskId, { type: 'autonomous_planner_budget', level: 'warn', source: 'planner', message: `Autonomous planner stopped: ${budget.reason}`, data: { budgetKind: budget.kind, reason: budget.reason, tokensIn: task.tokensIn, tokensOut: task.tokensOut, cost: task.cost } });
        break;
      }
      const turnsCap = Math.max(1, Math.floor(task.maxTurns * 0.9));
      if (task.turns >= turnsCap) { stopReason = 'turn_budget_exhausted'; break; }
      if (maxCyclesSetting > 0 && this.deps.plannerCycles && this.deps.plannerCycles.count(taskId) >= maxCyclesSetting) {
        stopReason = 'cycle_budget_exhausted';
        this.addEvent(taskId, { type: 'autonomous_planner_budget', level: 'warn', source: 'planner', message: `Planner cycle budget exhausted (${maxCyclesSetting} cycles); continuing to verification with current findings` });
        break;
      }

      const cycleNumber = cyclesExecuted + 1;
      const cycleMode = this.orchestrationMode();
      let plannerMetrics: Awaited<ReturnType<Orchestrator['runPlannerLlmReasoning']>> | null = null;
      if (settings.plannerUseLlm !== false && cycleMode !== 'lean') {
        try {
          plannerMetrics = await this.runPlannerLlmReasoning(taskId, cycleNumber);
        } catch (err) {
          this.addEvent(taskId, { type: 'planner_llm_error', level: 'warn', source: 'planner', message: `Planner model reasoning failed; continuing with deterministic planner: ${trunc((err as Error).message, 200)}` });
        }
        task = this.deps.tasks.get(taskId);
        if (!task || task.status !== 'running' || task.stopRequested) { stopReason = 'task_stopped'; break; }
      } else if (settings.plannerUseLlm !== false && cycleMode === 'lean' && cycleNumber === 1) {
        this.addEvent(taskId, { type: 'lean_planner_llm_disabled', level: 'info', source: 'planner', message: 'Lean orchestration mode: separate planner-model LLM cycles disabled; deterministic planner and Lead/planner context remain active.', data: { orchestrationMode: 'lean', plannerUseLlmSetting: true } });
      }

      const drained = this.drainPendingPlannerTriggers(taskId, 12);
      const firstTrigger = drained.shift();
      const trigger = firstTrigger?.trigger ?? (cyclesExecuted === 0 ? 'autonomous_checkpoint' : 'autonomous_continuation');
      const detail: Record<string, unknown> = { ...(firstTrigger?.detail ?? {}), relatedTriggers: drained.map((d) => d.trigger), cycleNumber };
      const cycle = this.deps.planner.planCycle(task, {
        trigger,
        detail,
        maxDispatch: maxParallel,
        maxCycles: maxCyclesSetting,
        mode: plannerMetrics ? 'hybrid' : 'deterministic',
        model: plannerMetrics?.model,
        promptVersionId: plannerMetrics?.promptVersionId,
        tokensIn: plannerMetrics?.tokensIn ?? 0,
        tokensOut: plannerMetrics?.tokensOut ?? 0,
        cost: plannerMetrics?.cost ?? 0,
        modelProposals: plannerMetrics?.proposals ?? [],
        modelProposalErrors: plannerMetrics ? [...plannerMetrics.proposalErrors, ...(plannerMetrics.proposalsFound && !plannerMetrics.proposals.length ? ['planner model returned no valid structured proposals'] : !plannerMetrics.proposalsFound ? ['planner model returned narrative without structured proposals block'] : [])] : [],
      });
      cyclesExecuted++;
      const leanPlan = cycleMode === 'lean';
      const plan = cycle.selected.filter((x) => {
        if (!x.node.specialist || !SPECIALISTS.some((sp) => sp.id === x.node.specialist)) return false;
        if (leanPlan && LEAN_DELEGATION_BLOCKED_SPECIALISTS.has(x.node.specialist)) return false;
        const cur = this.deps.exploration.get(x.node.id);
        if (!cur || !['open', 'failed', 'claimed', 'in_progress'].includes(cur.status)) return false;
        return Number(cur.attempts ?? 0) < Math.max(1, Number(cur.maxAttempts ?? 2));
      });
      const ledgerMetrics = plannerMetrics ? { model: plannerMetrics.model, promptVersionId: plannerMetrics.promptVersionId, runId: plannerMetrics.runId, tokensIn: plannerMetrics.tokensIn, tokensOut: plannerMetrics.tokensOut, cost: plannerMetrics.cost, costBasis: plannerMetrics.costBasis, turns: plannerMetrics.turns } : null;
      if (plan.length) {
        this.addEvent(taskId, {
          type: 'autonomous_plan_cycle',
          level: 'info',
          source: 'planner',
          message: `Planner cycle ${cycle.round}: selected ${plan.length} high-value frontier item(s) for autonomous investigation (${cycle.mode}); trigger=${trigger}${drained.length ? `, +${drained.length} queued trigger(s)` : ''}`,
          data: { items: plan.map((x) => ({ nodeId: x.node.id, title: x.node.title, specialist: x.node.specialist, score: x.score, reason: x.reason, confidence: x.confidence, cost: x.cost })), cycleId: cycle.cycleId, round: cycle.round, trigger: cycle.trigger, mode: cycle.mode, plannerSummary: trunc(plannerMetrics?.text ?? '', 1200), modelProposals: plannerMetrics ? { found: plannerMetrics.proposalsFound, parsed: plannerMetrics.proposals.length, errors: plannerMetrics.proposalErrors.slice(0, 5) } : null, triggerCount: drained.length, generated: cycle.generated.length, recovered: cycle.recovered.length, ledgerMetrics },
        });
        this.deps.tasks.addCheckpoint(taskId, 'autonomous_plan', { at: nowIso(), items: plan.map((x) => x.node.id), cycleId: cycle.cycleId, trigger: cycle.trigger, round: cycle.round, mode: cycle.mode, ledgerMetrics });
        this.emitTask(taskId);
      } else {
        // Still surface an empty-cycle ledger entry to the dashboard/replanner, but keep autonomous_plan_cycle events dispatch-focused.
        this.addEvent(taskId, { type: 'autonomous_plan_empty', level: 'info', source: 'planner', message: `Planner cycle ${cycle.round} found no actionable work (trigger=${trigger}); loop stopping`, data: { cycleId: cycle.cycleId, round: cycle.round, trigger: cycle.trigger, mode: cycle.mode, generated: cycle.generated.length, recovered: cycle.recovered.length, ledgerMetrics } });
        stopReason = 'no_actionable_work';
        break;
      }

      const queue = [...plan];
      const worker = async (): Promise<void> => {
        while (queue.length) {
          const item = queue.shift()!;
          const currentTask = this.deps.tasks.get(taskId);
          if (!currentTask || currentTask.status !== 'running' || currentTask.stopRequested) return;
          if (currentTask.turns >= Math.max(1, Math.floor(currentTask.maxTurns * 0.9))) return;
          const workerId = `specialist:${item.node.specialist}`;
          const claimed = this.deps.planner.claimIntent(currentTask, item.node.id, workerId, { leaseMs: 300000 });
          if (!claimed.ok) continue;
          const claimToken = claimed.node?.claimToken ?? undefined;
          await this.withControl(taskId, async () => {
            const t = this.deps.tasks.get(taskId);
            if (!t || t.status !== 'running') return;
            this.deps.exploration.update(taskId, item.node.id, { metadata: { dispatchedAt: nowIso(), plannerScore: item.score, plannerReason: item.reason, claimToken, cycleId: cycle.cycleId } });
            this.deps.tasks.update(taskId, { phase: 'testing', progress: Math.min(85, Math.max(t.progress, 45)), progressNote: `Autonomous planner → ${item.node.specialist}: ${trunc(item.node.title, 120)}`, currentAgent: `planner → ${item.node.specialist}` });
            this.emitTask(taskId);
          });
          const fresh = this.deps.tasks.get(taskId);
          if (!fresh || fresh.status !== 'running' || fresh.stopRequested) {
            this.deps.planner.failIntent(fresh ?? currentTask, item.node.id, { claimToken, error: 'task stopped before dispatch' });
            return;
          }
          const hb = setInterval(() => { try { this.deps.planner.heartbeat(fresh, item.node.id, claimToken ?? '', { leaseMs: 300000 }); } catch { /* ignore */ } }, 15000);
          hb.unref?.();
          let result: Awaited<ReturnType<Orchestrator['delegate']>>;
          try {
            const specialistCap = Math.max(2, Math.min(30, Number(this.deps.settings.get().maxSpecialistTurns ?? 8) || 8));
            result = await this.delegate(fresh, { id: 'autoplanner', role: 'assessment', name: 'planner' }, { specialist: item.node.specialist, assignment: item.assignment, max_turns: Math.min(specialistCap, Math.max(2, fresh.maxTurns - fresh.turns)), planner_node_id: item.node.id }, undefined);
          } catch (err) {
            result = { ok: false, text: `Specialist dispatch failed: ${(err as Error).message}`, error: (err as Error).message, data: { partial: false } };
          } finally { clearInterval(hb); }
          const after = this.deps.tasks.get(taskId) ?? fresh;
          let finalNode: string;
          let retryable = false;
          if (!result.ok) {
            // Errors/thrown failures go through retry accounting instead of being marked blocked permanently.
            const failed = this.deps.planner.failIntent(after, item.node.id, { claimToken, error: trunc(result.error || result.text, 1200) });
            finalNode = failed.node?.status ?? 'open';
            retryable = Boolean(failed.retryable);
          } else if (result.data?.partial) {
            const completed = this.deps.planner.completeIntent(after, item.node.id, { claimToken, status: 'blocked', result: trunc(result.text, 1800) });
            finalNode = completed.node?.status ?? 'blocked';
          } else {
            const completed = this.deps.planner.completeIntent(after, item.node.id, { claimToken, status: 'done', result: trunc(result.text, 1800) });
            finalNode = completed.node?.status ?? 'done';
          }
          try { this.deps.collab.add(taskId, { fromAgent: 'agent:planner', toAgent: 'lead', kind: 'result', content: trunc(result.text, 1600), refs: { nodeId: item.node.id, specialist: item.node.specialist, ok: result.ok, status: finalNode } }); } catch { /* ignore */ }
          this.addEvent(taskId, { type: 'autonomous_plan_dispatched', level: result.ok ? 'success' : 'warn', source: 'planner', message: `Autonomous planner dispatched ${item.node.specialist} for node ${item.node.id}: ${result.ok ? (result.data?.partial ? 'partial result' : 'completed') : `failed (${retryable ? 'reopened for retry' : 'max attempts reached'})`}`, data: { nodeId: item.node.id, specialist: item.node.specialist, ok: result.ok, status: finalNode, retryable, cycleId: cycle.cycleId } });
          this.deps.tasks.addCheckpoint(taskId, 'autonomous_plan_result', { at: nowIso(), nodeId: item.node.id, specialist: item.node.specialist, ok: result.ok, status: finalNode, retryable, cycleId: cycle.cycleId });
          this.deps.bus.emit('exploration.updated', { taskId, nodeId: item.node.id });
          totalDispatched++;
        }
      };
      await Promise.all(Array.from({ length: Math.min(maxParallel, queue.length) }, () => worker()));
    }
    if (cyclesExecuted > 0) {
      this.addEvent(taskId, { type: 'autonomous_planner_completed', level: 'info', source: 'planner', message: `Autonomous planner loop finished: ${cyclesExecuted} cycle(s), ${totalDispatched} specialist dispatch(es); reason=${stopReason}`, data: { cycles: cyclesExecuted, dispatched: totalDispatched, stopReason } });
    }
  }

  private async runDeterministicValidatorTriageStage(taskId: string, finding: Finding): Promise<void> {
    const startedMs = Date.now();
    let task = this.deps.tasks.get(taskId);
    if (!task || task.status !== 'running') return;
    this.deps.tasks.update(taskId, {
      phase: 'verification', progress: Math.max(task.progress, 86), progressNote: `Deterministic lean triage: ${finding.id} (${trunc(finding.title, 80)})`,
      currentAgent: 'deterministic-validator', runState: { ...task.runState, stage: 'validation_triage', orchestrationMode: 'lean' },
    });
    this.emitTask(taskId);
    const policy = task.policyId ? this.deps.policies.get(task.policyId) : undefined;
    const hydratedFinding = this.deps.findings.get(finding.id) ?? finding;
    const triage = await deterministicTriageCandidate({ task, finding: hydratedFinding, policy });
    const durationMs = Math.max(0, Date.now() - startedMs);
    task = this.deps.tasks.get(taskId);
    if (!task || task.status !== 'running') return;
    const currentFinding = this.deps.findings.get(finding.id);
    if (!currentFinding) return;
    if (triage.decision === 'proceed') {
      this.deps.findings.update(finding.id, { triageDecision: 'proceed', triagePlan: triage.validationPlan, triage: { ...triage, durationMs } as unknown as Record<string, unknown> });
      this.deps.lifecycleEvents?.add({ findingId: finding.id, taskId, stage: 'validator_triage', decision: 'proceed', details: { mode: 'deterministic-lean', reasoning: triage.reasoning, validationPlan: triage.validationPlan, checks: triage.checks, durationMs }, actor: 'deterministic-validator' });
      this.addEvent(taskId, { type: 'lean_triage_deterministic', level: 'info', source: 'deterministic-validator', message: `Lean deterministic triage PROCEED for ${finding.id} (${durationMs}ms, no LLM invocation)`, data: { findingId: finding.id, decision: 'proceed', durationMs, checks: triage.checks, mode: 'lean' } });
      this.addEvent(taskId, { type: 'validator_triage_proceeded', level: 'info', source: 'validator', message: `Validator triage PROCEED for ${finding.id}; independent verification queue continues`, data: { findingId: finding.id, validationPlan: triage.validationPlan, mode: 'deterministic-lean', durationMs } });
      this.emitTask(taskId);
      return;
    }
    const decision = triage.decision;
    const ts = nowIso();
    const lc: Finding['lifecycle'] = decision === 'reject' ? 'rejected' : 'inconclusive';
    const vs: Finding['verificationStatus'] = decision === 'reject' ? 'falsified' : 'inconclusive';
    const reason = `Deterministic lean validator triage ${decision === 'reject' ? 'rejected' : 'needs more evidence for'} candidate before independent verification: ${triage.reasoning}`;
    const gate = { decision: 'reject', eligible: false, score: 0, checks: [{ id: 'validator_triage', label: 'Validator triage proceeds with validation plan', passed: false, detail: reason, blocking: true }], reasons: [reason], cwe: currentFinding.cwe ?? '', suggestedCvss: null, suggestedVector: '', evaluatedAt: ts, evaluator: 'lean-deterministic-triage' };
    this.deps.findings.update(finding.id, { verificationStatus: vs, lifecycle: lc, confidence: 'low', qualityGate: gate, triageDecision: decision, triage: { ...triage, durationMs } as unknown as Record<string, unknown> });
    this.deps.lifecycleEvents?.add({ findingId: finding.id, taskId, stage: 'validator_triage', decision, details: { mode: 'deterministic-lean', reasoning: triage.reasoning, checks: triage.checks, durationMs }, actor: 'deterministic-validator' });
    this.addEvent(taskId, { type: 'lean_triage_deterministic', level: 'info', source: 'deterministic-validator', message: `Lean deterministic triage ${decision.toUpperCase()} for ${finding.id} (${durationMs}ms, no LLM invocation)`, data: { findingId: finding.id, decision, durationMs, checks: triage.checks, mode: 'lean' } });
    this.addEvent(taskId, { type: 'validator_triage_excluded', level: 'warn', source: 'validator', message: `Candidate ${finding.id} ${decision === 'reject' ? 'REJECTED' : 'NEEDS EVIDENCE'} at deterministic lean triage; not sent to verifier`, data: { findingId: finding.id, decision, reason, mode: 'deterministic-lean', durationMs } });
    this.deps.bus.emit('candidate.updated', { findingId: finding.id, taskId, lifecycle: lc });
    this.deps.bus.emit('finding.updated', { findingId: finding.id, taskId, projectId: currentFinding.projectId, lifecycle: lc });
    this.emitTask(taskId);
  }

  private async runValidatorTriageStage(taskId: string, finding: Finding): Promise<void> {
    if (this.orchestrationMode() === 'lean') {
      await this.runDeterministicValidatorTriageStage(taskId, finding);
      return;
    }
    const holder: { run: ActiveRun | null } = { run: null };
    await this.withControl(taskId, async () => {
      const t = this.deps.tasks.get(taskId);
      if (!t || t.status !== 'running') return;
      this.deps.tasks.update(taskId, { phase: 'verification', progress: Math.max(t.progress, 86), progressNote: `Validator triage: ${finding.id} (${trunc(finding.title, 80)})`, currentAgent: 'validator', runState: { ...t.runState, stage: 'validation_triage' } });
      this.emitTask(taskId);
    });
    const triagePrompt = `Triage candidate finding ${finding.id} for task ${taskId} using strict validation criteria.\n\nCandidate (untrusted hypothesis):\n- Title: ${finding.title}\n- Category: ${finding.category} / Severity: ${finding.severity}\n- Endpoint: ${finding.method} ${finding.endpoint}${finding.parameter ? ` (${finding.parameter})` : ''}\n- Description: ${finding.description}\n- Evidence count: ${finding.evidence.length} (${finding.evidence.map((e) => `${e.kind}:${e.id}`).join(', ')})\n\nUse drift_get_finding, inspect evidence/scope/policy/coverage and existing findings; decide proceed (with a concrete class-specific validation_plan), reject, or needs_evidence. Submit exactly one drift_validate decision; you do not confirm or falsify findings yourself.`;
    await this.withControl(taskId, async () => {
      const t = this.deps.tasks.get(taskId);
      if (!t || t.status !== 'running') return;
      await this.deps.browser.closeRole(taskId, 'validator', { wipeProfile: true }).catch(() => undefined);
      holder.run = await this.launchPiRun(taskId, 'validator', { finding, promptRoleId: 'validator', purpose: `validator:${finding.id}`, userPromptOverride: triagePrompt, stageMaxTurns: 6 });
    });
    const run = holder.run;
    if (!run) return;
    let info = await run.settle;
    run.settleInfo = info;
    let currentFinding = this.deps.findings.get(finding.id);
    if (currentFinding && !currentFinding.triageDecision && !info.crashed && !info.aborted && !run.limitExceeded && !run.timeoutExceeded) {
      this.addEvent(taskId, { type: 'validator_reminder', level: 'warn', source: 'system', message: `Validator settled without a triage decision for ${finding.id}; requesting one attempt to submit` });
      info = await this.promptAgain(run, `You ended without submitting a drift_validate triage decision for finding ${finding.id}. Call drift_validate now with decision proceed (plus validation_plan), reject, or needs_evidence and reasoning.`);
      run.settleInfo = info;
    }
    await this.cleanupRun(run);
    await this.deps.browser.closeRole(taskId, 'validator', { wipeProfile: true }).catch(() => undefined);
    const cur = this.deps.tasks.get(taskId);
    if (!cur || cur.status !== 'running') return;
    currentFinding = this.deps.findings.get(finding.id);
    if (!currentFinding) return;
    if (currentFinding.triageDecision === 'proceed') {
      this.addEvent(taskId, { type: 'validator_triage_proceeded', level: 'info', source: 'validator', message: `Validator triage PROCEED for ${finding.id}; independent verification queue continues`, data: { findingId: finding.id, validationPlan: currentFinding.triagePlan } });
      return;
    }
    if (currentFinding.triageDecision === 'reject' || currentFinding.triageDecision === 'needs_evidence') {
      const decision = currentFinding.triageDecision;
      const ts = nowIso();
      const lc: Finding['lifecycle'] = decision === 'reject' ? 'rejected' : 'inconclusive';
      const vs: Finding['verificationStatus'] = decision === 'reject' ? 'falsified' : 'inconclusive';
      const reason = decision === 'reject'
        ? `Validator triage rejected candidate before independent verification: ${String((currentFinding.triage as Record<string, unknown> | null)?.reasoning ?? 'insufficient security relevance')}`
        : `Validator triage needs more evidence before verification: ${String((currentFinding.triage as Record<string, unknown> | null)?.reasoning ?? 'evidence insufficient')}`;
      const gate = { decision: 'reject', eligible: false, score: 0, checks: [{ id: 'validator_triage', label: 'Validator triage proceeds with validation plan', passed: false, detail: reason, blocking: true }], reasons: [reason], cwe: currentFinding.cwe ?? '', suggestedCvss: null, suggestedVector: '', evaluatedAt: ts, evaluator: 'validator-triage-v5' };
      this.deps.findings.update(finding.id, { verificationStatus: vs, lifecycle: lc, confidence: 'low', qualityGate: gate });
      this.addEvent(taskId, { type: 'validator_triage_excluded', level: 'warn', source: 'validator', message: `Candidate ${finding.id} ${decision === 'reject' ? 'REJECTED' : 'NEEDS EVIDENCE'} at validator triage; not sent to verifier`, data: { findingId: finding.id, decision, reason } });
      this.deps.bus.emit('candidate.updated', { findingId: finding.id, taskId, lifecycle: lc });
      this.deps.bus.emit('finding.updated', { findingId: finding.id, taskId, projectId: currentFinding.projectId, lifecycle: lc });
      this.emitTask(taskId);
      return;
    }
    // No triage decision produced: mandatory triage blocks verification and marks inconclusive honestly.
    const reason = run.limitExceeded || run.timeoutExceeded || (info.crashed ? info.error || 'Validator process ended unexpectedly' : info.error || `Validator settled without submitting a triage decision for ${finding.id} after a reminder.`);
    await this.markFindingInconclusiveBySystem(taskId, finding.id, `Validator triage did not complete: ${reason} Candidate is not forwarded to verification; manual review recommended.`);
  }

  private async markFindingInconclusiveBySystem(taskId: string, findingId: string, reason: string): Promise<void> {
    const finding = this.deps.findings.get(findingId);
    if (!finding || finding.verificationStatus !== 'pending') return;
    const ts = nowIso();
    const verification = { verdict: 'inconclusive', confidence: 'low', reasoning: reason, evidence: {}, verifiedByTaskId: taskId, role: 'system', submittedAt: ts };
    const round = this.deps.findings.nextVerificationRound(findingId, 'initial');
    this.deps.findings.addVerification({ findingId, taskId, round, kind: 'initial', verdict: 'inconclusive', confidence: 'low', reasoning: reason, evidence: {}, trafficIds: [] });
    this.deps.findings.update(findingId, { verificationStatus: 'inconclusive', confidence: 'low', verification, verifiedAt: ts, lifecycle: 'inconclusive' });
    this.deps.lifecycleEvents?.add({ findingId, taskId, stage: 'independent_verification', decision: 'inconclusive', details: { reasoning: reason.slice(0, 500), automatic: true }, actor: 'system' });
    this.addEvent(taskId, {
      type: 'verification_result',
      level: 'warn',
      source: 'system',
      message: `Verifier could not complete for ${findingId}; marked INCONCLUSIVE: ${trunc(reason, 220)}`,
      data: { findingId, verdict: 'inconclusive', confidence: 'low', reasoning: reason, automatic: true },
    });
    this.deps.bus.emit('finding.updated', { findingId, taskId, projectId: finding.projectId, lifecycle: 'inconclusive' });
    this.deps.bus.emit('candidate.updated', { findingId, taskId, lifecycle: 'inconclusive' });
  }

  private async runPromotionRetestAndQualityGate(taskId: string, finding: Finding): Promise<void> {
    let task = this.deps.tasks.get(taskId);
    if (!task || task.status !== 'running') return;
    const promo = this.deps.lifecycle.beginPromotionRetest(task, finding);
    this.addEvent(taskId, { type: 'promotion_retest_started', level: 'info', source: 'retester', message: `Automatic pre-promotion retest started for ${finding.id} (attempt ${promo.attempt})`, data: { findingId: finding.id, promotionRetestId: promo.id, attempt: promo.attempt } });
    await this.withControl(taskId, async () => {
      const t = this.deps.tasks.get(taskId);
      if (!t || t.status !== 'running') return;
      this.deps.tasks.update(taskId, { phase: 'promotion', progressNote: `Automatic retest before promotion: ${finding.id} (${finding.title.slice(0, 80)})` });
      this.emitTask(taskId);
    });
    const holder: { run: ActiveRun | null } = { run: null };
    await this.withControl(taskId, async () => {
      const t = this.deps.tasks.get(taskId);
      if (!t || t.status !== 'running') return;
      await this.deps.browser.closeRole(taskId, 'retest', { wipeProfile: true }).catch(() => undefined);
      holder.run = await this.launchPiRun(taskId, 'retest', { finding, promotionRetest: promo, purpose: 'promotion_retest' });
    });
    const run = holder.run;
    if (run) {
      // Persist exact run/session ownership for this retest attempt as soon as the agent run exists.
      this.deps.promotionRetests.update(promo.id, { runId: run.runDbId, sessionId: run.sessionId ?? promo.sessionId });
    }
    if (!run) {
      const t = this.deps.tasks.get(taskId);
      if (t) this.deps.lifecycle.failPromotionRetest(t, finding.id, promo, 'Task was not running; automatic retest was not launched');
      return;
    }
    let info = await run.settle;
    run.settleInfo = info;
    let current = this.deps.tasks.get(taskId);
    if (current && current.status === 'running' && !info.crashed && !info.aborted && !run.limitExceeded && !run.timeoutExceeded) {
      const latestPromo = this.deps.promotionRetests.get(promo.id);
      if (latestPromo && latestPromo.status === 'running' && !latestPromo.verdict) {
        this.addEvent(taskId, { type: 'promotion_retest_reminder', level: 'warn', source: 'system', message: `Automatic retester settled without a verdict for ${finding.id}; requesting one attempt to submit` });
        await this.promptAgain(run, `You ended without submitting the automatic promotion retest verdict for finding ${finding.id}. Call drift_submit_retest_verdict now with verdict, summary, reasoning, comparison and fresh evidence IDs from this session. If you still need evidence, capture it first.`);
        run.settleInfo = info;
      }
    }
    await this.cleanupRun(run);
    await this.deps.browser.closeRole(taskId, 'retest', { wipeProfile: true }).catch(() => undefined);
    current = this.deps.tasks.get(taskId);
    if (!current || current.status !== 'running') return;
    const finalPromo = this.deps.promotionRetests.get(promo.id);
    if (!finalPromo || !finalPromo.verdict) {
      const reason = run.limitExceeded || run.timeoutExceeded || (info.crashed ? info.error || 'Automatic retester process ended unexpectedly' : info.error || 'Automatic retester produced no verdict');
      this.deps.lifecycle.failPromotionRetest(current, finding.id, promo, reason);
      this.addEvent(taskId, { type: 'promotion_retest_failed', level: 'warn', source: 'system', message: `Automatic retest failed for ${finding.id}; candidate NOT promoted: ${trunc(reason, 200)}`, data: { findingId: finding.id, promotionRetestId: promo.id } });
      this.emitTask(taskId);
      return;
    }
    if (finalPromo.verdict === 'still_present') {
      const { gate } = await this.deps.lifecycle.evaluateAndApply(current, finding.id, 'quality_gate');
      this.addEvent(taskId, { type: gate.eligible ? 'finding_promoted' : 'finding_rejected', level: gate.eligible ? 'success' : 'warn', source: 'quality_gate', message: gate.eligible ? `Candidate ${finding.id} promoted to reportable findings after verification + automatic retest + quality gate (${gate.score}/100).` : `Candidate ${finding.id} rejected by quality gate: ${trunc(gate.reasons.join('; '), 300)}`, data: { findingId: finding.id, gate } });
      this.deps.tasks.addCheckpoint(taskId, 'quality_gate', { findingId: finding.id, decision: gate.decision, score: gate.score, reasons: gate.reasons });
      this.deps.knowledge.upsert({ projectId: current.projectId, taskId, category: 'finding', key: `finding:${finding.id}`, title: finding.title, content: `Lifecycle: ${gate.eligible ? 'promoted reportable finding' : 'rejected by quality gate'} (${gate.score}/100). ${finding.description}\nEndpoint: ${finding.method} ${finding.endpoint}\n${gate.eligible ? 'Verified security impact: ' + finding.impact : 'Rejection reasons: ' + gate.reasons.join('; ')}`, tags: ['finding', finding.category, gate.eligible ? 'promoted' : 'rejected'], confidence: gate.eligible ? 'high' : 'medium', source: 'quality_gate' });
      this.emitTask(taskId);
    } else {
      this.addEvent(taskId, { type: 'finding_not_promoted', level: 'info', source: 'retester', message: `Candidate ${finding.id} not promoted: automatic retest verdict ${finalPromo.verdict.toUpperCase()}`, data: { findingId: finding.id, verdict: finalPromo.verdict, promotionRetestId: promo.id } });
      this.emitTask(taskId);
    }
  }

  private async runPostVerificationStages(taskId: string): Promise<void> {
    let task = this.deps.tasks.get(taskId);
    if (!task || task.kind === 'retest' || task.status !== 'running') return;
    const orchestrationMode = this.orchestrationMode();
    const leanMode = orchestrationMode === 'lean';
    // ---- Chain analysis stage ----
    const chainProposals = this.deps.chainEngine.propose(task);
    for (const c of chainProposals) {
      const firstUrl = c.testSteps?.map((st) => st.url).find((u) => typeof u === 'string' && u) ?? task.target;
      this.recordPlannerTrigger(taskId, 'chain_discovered', { chainId: c.id, target: firstUrl, title: c.title, severity: c.severity }, 'chain_engine');
    }
    let proposedChains = this.deps.chains.list({ taskId, status: 'proposed', limit: 5 });
    if (proposedChains.length && leanMode) {
      const skippedIds: string[] = [];
      for (const chain of proposedChains.slice(0, 5)) {
        this.deps.chains.update(chain.id, { status: 'inconclusive', reasoning: 'Lean orchestration mode: deterministic chain proposals/ranking preserved, but dedicated LLM chain verification is disabled in lean mode; chain not promoted to verified.', limitations: 'No fresh complete-sequence chain verification in lean mode; prove in full mode or with independent evidence-backed review.' });
        skippedIds.push(chain.id);
      }
      this.addEvent(taskId, { type: 'lean_chain_analysis_skipped', level: 'info', source: 'chain_analyst', message: `Lean orchestration mode: ${skippedIds.length} proposed chain(s) left inconclusive without LLM chain-analyst invocation; deterministic proposals/ranking retained`, data: { chainIds: skippedIds, deterministicProposals: chainProposals.length, mode: 'lean' } });
      this.emitTask(taskId);
      proposedChains = [];
    }
    if (proposedChains.length) {
      await this.withControl(taskId, async () => {
        const t = this.deps.tasks.get(taskId);
        if (!t || t.status !== 'running') return;
        this.deps.tasks.update(taskId, { phase: 'chain_analysis', progress: Math.max(t.progress, 95), progressNote: `Chain analysis: ${proposedChains.length} proposed chain(s)`, currentAgent: 'chain_analyst' });
        this.emitTask(taskId);
      });
      this.addEvent(taskId, { type: 'chain_phase_started', level: 'info', source: 'chain_analyst', message: `Chain analysis phase: ${proposedChains.length} proposed chain(s) from promoted findings`, data: { chains: proposedChains.map((c) => ({ id: c.id, title: c.title, components: c.componentFindingIds })) } });
      for (const chain of proposedChains.slice(0, 5)) {
        task = this.deps.tasks.get(taskId);
        if (!task || task.status !== 'running') return;
        const comp = this.deps.findings.get(chain.componentFindingIds[0] ?? '');
        const holder: { run: ActiveRun | null } = { run: null };
        await this.withControl(taskId, async () => {
          const t = this.deps.tasks.get(taskId);
          if (!t || t.status !== 'running') return;
          this.deps.chains.update(chain.id, { status: 'testing' });
          holder.run = await this.launchPiRun(taskId, 'chain_analyst', { finding: comp, chain, purpose: `chain:${chain.id}`, promptRoleId: 'chain_analyst' });
        });
        const run = holder.run;
        if (!run) break;
        let info = await run.settle;
        run.settleInfo = info;
        const cur = this.deps.tasks.get(taskId);
        const afterRun = this.deps.chains.get(chain.id);
        if (cur && cur.status === 'running' && afterRun && afterRun.status === 'testing' && !info.crashed && !info.aborted && !run.limitExceeded && !run.timeoutExceeded) {
          this.addEvent(taskId, { type: 'chain_analyst_reminder', level: 'warn', source: 'system', message: `Chain analyst settled without verdict for ${chain.id}; requesting one attempt to submit` });
          await this.promptAgain(run, `You ended without submitting a chain verdict for ${chain.id}. Call drift_submit_chain now with verdict, reasoning, combined impact and fresh evidence IDs from this session, or reject/inconclusive honestly.`);
          run.settleInfo = info;
        }
        await this.cleanupRun(run);
        await this.deps.browser.closeRole(taskId, 'chain_analyst', { wipeProfile: true }).catch(() => undefined);
        const current = this.deps.tasks.get(taskId);
        if (!current || current.status !== 'running') return;
        const finalChain = this.deps.chains.get(chain.id);
        if (finalChain && (finalChain.status === 'proposed' || finalChain.status === 'testing')) {
          const reason = run.limitExceeded || run.timeoutExceeded || (info.crashed ? info.error || 'Chain analyst process ended unexpectedly' : info.error || 'Chain analyst produced no verdict after a reminder');
          this.deps.chains.update(chain.id, { status: 'inconclusive', reasoning: `Chain analysis did not complete: ${reason}`.slice(0, 1000), limitations: 'No independent complete sequence evidence captured; chain not verified.' });
          this.addEvent(taskId, { type: 'chain_result', level: 'warn', source: 'chain_analyst', message: `Chain ${chain.id} INCONCLUSIVE: ${trunc(reason, 200)}`, data: { chainId: chain.id, verdict: 'inconclusive' } });
        }
        this.emitTask(taskId);
      }
    }
    // ---- Impact & escalation stage ----
    const impactProposals = this.deps.impactEngine.propose(task);
    let proposedImpacts = this.deps.impact.list({ taskId, status: 'proposed', limit: 20 });
    if (proposedImpacts.length && leanMode) {
      const skippedImpacts: string[] = [];
      for (const item of proposedImpacts.slice(0, 20)) {
        this.deps.impact.update(item.id, { status: 'inconclusive', reasoning: 'Lean orchestration mode: deterministic impact proposals/ranking preserved, but dedicated LLM impact/escalation testing is disabled in lean mode; no additional impact demonstrated and no severity upgrade.', limitations: 'No dedicated LLM escalation test in lean mode; demonstrate in full mode with fresh evidence.' });
        skippedImpacts.push(item.id);
      }
      this.addEvent(taskId, { type: 'lean_impact_analysis_skipped', level: 'info', source: 'impact_escalation', message: `Lean orchestration mode: ${skippedImpacts.length} impact hypothesis(es) left inconclusive without LLM impact-escalation invocation; deterministic proposals/ranking retained`, data: { assessmentIds: skippedImpacts, deterministicProposals: impactProposals.length, mode: 'lean' } });
      this.emitTask(taskId);
      proposedImpacts = [];
    }
    if (proposedImpacts.length) {
      await this.withControl(taskId, async () => {
        const t = this.deps.tasks.get(taskId);
        if (!t || t.status !== 'running') return;
        this.deps.tasks.update(taskId, { phase: 'impact_assessment', progress: Math.max(t.progress, 97), progressNote: `Impact & escalation assessment: ${proposedImpacts.length} hypothesis(es)`, currentAgent: 'impact_escalation' });
        this.emitTask(taskId);
      });
      this.addEvent(taskId, { type: 'impact_phase_started', level: 'info', source: 'impact_escalation', message: `Impact & escalation phase: ${proposedImpacts.length} assessment(s) for verified findings`, data: { proposed: proposedImpacts.map((x) => ({ id: x.id, findingId: x.findingId, type: x.escalationType })) } });
      for (const item of proposedImpacts.slice(0, 20)) {
        task = this.deps.tasks.get(taskId);
        if (!task || task.status !== 'running') return;
        const finding = this.deps.findings.get(item.findingId);
        if (!finding) continue;
        const holder: { run: ActiveRun | null } = { run: null };
        await this.withControl(taskId, async () => {
          const t = this.deps.tasks.get(taskId);
          if (!t || t.status !== 'running') return;
          this.deps.impact.update(item.id, { status: 'testing' });
          holder.run = await this.launchPiRun(taskId, 'impact_escalation', { finding, impact: item, purpose: `impact:${item.id}`, promptRoleId: 'impact_escalation', stageMaxTurns: 8 });
        });
        const run = holder.run;
        if (!run) break;
        let info = await run.settle;
        run.settleInfo = info;
        const cur = this.deps.tasks.get(taskId);
        const afterRun = this.deps.impact.get(item.id);
        if (cur && cur.status === 'running' && afterRun && afterRun.status === 'testing' && !info.crashed && !info.aborted && !run.limitExceeded && !run.timeoutExceeded) {
          this.addEvent(taskId, { type: 'impact_analyst_reminder', level: 'warn', source: 'system', message: `Impact analyst settled without verdict for ${item.id}; requesting one attempt to submit` });
          await this.promptAgain(run, `You ended without submitting an impact decision for ${item.id}. Call drift_submit_impact now with status, reasoning, tested path, demonstrated impact/limitations and fresh evidence IDs if demonstrated.`);
          run.settleInfo = info;
        }
        await this.cleanupRun(run);
        await this.deps.browser.closeRole(taskId, 'impact_escalation', { wipeProfile: true }).catch(() => undefined);
        const current = this.deps.tasks.get(taskId);
        if (!current || current.status !== 'running') return;
        const finalImpact = this.deps.impact.get(item.id);
        if (finalImpact && (finalImpact.status === 'proposed' || finalImpact.status === 'testing')) {
          const reason = run.limitExceeded || run.timeoutExceeded || (info.crashed ? info.error || 'Impact escalation process ended unexpectedly' : info.error || 'Impact specialist produced no decision after a reminder');
          this.deps.impact.update(item.id, { status: 'inconclusive', reasoning: `Impact evaluation did not complete: ${reason}`.slice(0, 1000), limitations: 'No additional impact demonstrated; original verified impact remains.' });
          this.addEvent(taskId, { type: 'impact_result', level: 'warn', source: 'impact_escalation', message: `Impact assessment ${item.id} INCONCLUSIVE: ${trunc(reason, 200)}`, data: { assessmentId: item.id, findingId: item.findingId, status: 'inconclusive' } });
        }
        this.emitTask(taskId);
      }
    }
    await this.withControl(taskId, async () => {
      const t = this.deps.tasks.get(taskId);
      if (!t || t.status !== 'running') return;
      this.deps.tasks.update(taskId, { phase: 'reporting', progress: Math.max(t.progress, 99), progressNote: 'Final evidence review and report generation', currentAgent: 'reporter' });
      this.addEvent(taskId, { type: 'post_verification_stages_completed', level: 'info', source: 'system', message: `Independent verification, automatic retesting, quality gate and post-verification stages completed (${orchestrationMode} orchestration)`, data: { orchestrationMode, promoted: this.deps.findings.list({ taskId, lifecycle: 'promoted', limit: 1000 }).length, chainsVerified: this.deps.chains.list({ taskId, status: 'verified', limit: 1000 }).length, impactsDemonstrated: this.deps.impact.list({ taskId, status: 'demonstrated', limit: 1000 }).length } });
      this.emitTask(taskId);
    });
  }

  private async runVerificationLoop(taskId: string): Promise<void> {
    try {
      while (true) {
        const task = this.deps.tasks.get(taskId);
        if (!task || task.kind === 'retest' || task.status !== 'running') return;
        const rawPending = this.deps.findings.list({ taskId, verificationStatus: 'pending', limit: 1000 });
        const all = this.deps.findings.list({ taskId, limit: 1000 });
        if (!rawPending.length) break;
        const budget = this.taskBudgetExceeded(task);
        if (budget.exceeded) {
          this.addEvent(taskId, { type: 'task_budget_exhausted', level: 'warn', source: 'system', message: `Verification queue stopped: ${budget.reason}; remaining candidate(s) marked inconclusive`, data: { kind: budget.kind, reason: budget.reason, remaining: rawPending.length } });
          for (const f of rawPending) await this.markFindingInconclusiveBySystem(taskId, f.id, `Task budget exhausted before verification (${budget.reason}); candidate not verified and requires manual review.`);
          break;
        }
        const ordered = sortVerificationQueue(rawPending, { now: Date.now() });
        const pending = ordered.map((x) => x.finding);
        if (ordered.length > 1) {
          const top = ordered.slice(0, 5).map((x) => ({ findingId: x.finding.id, score: x.priority.score, band: x.priority.band, category: x.finding.category, severity: x.finding.severity, rationale: x.priority.rationale }));
          const prev = this.deps.tasks.get(taskId)?.runState?.lastVerificationQueueOrder;
          const orderIds = ordered.map((x) => x.finding.id);
          if (JSON.stringify(prev) !== JSON.stringify(orderIds)) {
            this.addEvent(taskId, { type: 'verification_queue_ordered', level: 'info', source: 'system', message: `Verification queue prioritized: ${pending[0]!.id} (${ordered[0]!.priority.score}) first of ${ordered.length} pending candidate(s)`, data: { order: orderIds, top } });
            this.deps.tasks.update(taskId, { runState: { ...(this.deps.tasks.get(taskId)?.runState ?? {}), lastVerificationQueueOrder: orderIds } });
          }
        }
        const finding = pending[0]!;
        // Pre-screen exact duplicates of already promoted findings: never spend verifier/retest budget on known duplicates.
        if (finding.duplicateOf) {
          const original = this.deps.findings.get(finding.duplicateOf);
          const sameTaskDuplicate = Boolean(original && original.taskId === finding.taskId);
          if (original && original.lifecycle === 'promoted' && sameTaskDuplicate) {
            this.deps.findings.update(finding.id, { lifecycle: 'rejected', verificationStatus: 'falsified', policyEligible: false, policyReason: `Duplicate of promoted finding ${original.id}`, qualityGate: { decision: 'reject', eligible: false, score: 0, checks: [], reasons: [`Exact duplicate of promoted finding ${original.id}`], cwe: finding.cwe ?? '', suggestedCvss: null, suggestedVector: '', evaluatedAt: nowIso(), evaluator: 'duplicate_prescreen' } });
            this.deps.lifecycleEvents.add({ findingId: finding.id, taskId, stage: 'duplicate_prescreen', decision: 'duplicate', details: { originalFindingId: original.id }, actor: 'system' });
            this.addEvent(taskId, { type: 'candidate_duplicate_excluded', level: 'info', source: 'system', message: `Candidate ${finding.id} excluded as duplicate of promoted finding ${original.id}`, data: { findingId: finding.id, duplicateOf: original.id } });
            this.deps.bus.emit('candidate.updated', { findingId: finding.id, taskId, lifecycle: 'rejected' });
            continue;
          }
        }
        // Mandatory independent validator triage stage before any expensive verification.
        const settingsNow = this.deps.settings.get();
        if (settingsNow.validatorMandatory !== false && !finding.triageDecision) {
          this.addEvent(taskId, { type: 'validator_triage_started', level: 'info', source: 'validator', message: `Mandatory validator triage started for ${finding.id}: ${finding.title}`, data: { findingId: finding.id, mode: this.orchestrationMode() === 'lean' ? 'deterministic-lean' : 'llm' } });
          await this.runValidatorTriageStage(taskId, finding);
          const afterTriage = this.deps.findings.get(finding.id);
          const taskAfterTriage = this.deps.tasks.get(taskId);
          if (!taskAfterTriage || taskAfterTriage.status !== 'running') return;
          if (!afterTriage || afterTriage.triageDecision !== 'proceed') {
            const remainingTriage = this.deps.findings.list({ taskId, verificationStatus: 'pending', limit: 1000 });
            const allNow = this.deps.findings.list({ taskId, limit: 1000 });
            if (remainingTriage.length === 0 && allNow.length > 0) {
              const latestT = this.deps.tasks.get(taskId);
              if (latestT && latestT.status === 'running') {
                this.deps.tasks.update(taskId, { progress: Math.min(98, 88 + Math.round((allNow.length / Math.max(allNow.length, 1)) * 8)), progressNote: `Verification pipeline: triage complete; ${allNow.filter((f) => f.lifecycle === 'promoted').length} promoted` });
                this.emitTask(taskId);
              }
            }
            continue;
          }
        }
        this.addEvent(taskId, {
          type: 'verification_started',
          level: 'info',
          source: 'verifier',
          message: `Independent verification started for ${finding.id}: ${finding.title}`,
          data: { findingId: finding.id, severity: finding.severity, pending: pending.length },
        });
        const holder: { run: ActiveRun | null } = { run: null };
        await this.withControl(taskId, async () => {
          const t = this.deps.tasks.get(taskId);
          if (!t || t.status !== 'running') return;
          await this.deps.browser.closeRole(taskId, 'verifier', { wipeProfile: true });
          holder.run = await this.launchPiRun(taskId, 'verifier', { finding });
        });
        const run = holder.run;
        if (!run) return;
        let info = await run.settle;
        run.settleInfo = info;
        let fresh = this.deps.findings.get(finding.id);
        if (fresh && fresh.verificationStatus === 'pending' && !info.crashed && !info.aborted && !run.limitExceeded && !run.timeoutExceeded) {
          const cur = this.deps.tasks.get(taskId);
          if (cur && cur.status === 'running') {
            this.addEvent(taskId, { type: 'verifier_reminder', level: 'warn', source: 'system', message: `Verifier settled without a verdict for ${finding.id}; requesting one attempt to submit` });
            info = await this.promptAgain(run, `You ended without submitting a verification verdict for finding ${finding.id}. Call drift_submit_verdict now with your verdict, reasoning and fresh evidence IDs from this run. If you still need evidence, capture it first.`);
            run.settleInfo = info;
          }
        }
        await this.cleanupRun(run);
        await this.deps.browser.closeRole(taskId, 'verifier', { wipeProfile: true }).catch(() => undefined);
        const cur = this.deps.tasks.get(taskId);
        if (!cur || cur.status !== 'running') return;
        fresh = this.deps.findings.get(finding.id);
        if (fresh && fresh.verificationStatus === 'pending') {
          const reason = run.limitExceeded || run.timeoutExceeded || (info.crashed ? info.error || 'Verifier process ended unexpectedly' : info.error || `Verifier settled without submitting a verdict for ${finding.id} after a reminder.`) || 'Verifier produced no verdict';
          await this.markFindingInconclusiveBySystem(taskId, finding.id, `${reason} Marked inconclusive automatically; manual review is recommended.`);
          fresh = this.deps.findings.get(finding.id);
        }
        // Automatic pre-promotion retest and quality gate for confirmed candidates.
        if (fresh && fresh.verificationStatus === 'confirmed') {
          await this.runPromotionRetestAndQualityGate(taskId, fresh);
          const still = this.deps.tasks.get(taskId);
          if (!still || still.status !== 'running') return;
        }
        const stillPending = this.deps.findings.list({ taskId, verificationStatus: 'pending', limit: 1000 });
        const resolved = all.length - stillPending.length;
        const latest = this.deps.tasks.get(taskId);
        if (latest && latest.status === 'running') {
          const promotedCount = this.deps.findings.list({ taskId, lifecycle: 'promoted', limit: 1000 }).length;
          this.deps.tasks.update(taskId, {
            progress: Math.min(98, 88 + Math.round((resolved / Math.max(all.length, 1)) * 10)),
            progressNote: `Verification & promotion pipeline: ${resolved}/${all.length} candidate(s) processed; ${promotedCount} promoted`,
          });
          this.emitTask(taskId);
        }
      }
      // Recovery/resume: confirmed candidates whose pre-promotion retest was interrupted or whose lifecycle still awaits promotion are retried with a fresh run/session.
      const retryTask = this.deps.tasks.get(taskId);
      if (retryTask && retryTask.status === 'running') {
        const awaiting = this.deps.findings.list({ taskId, verificationStatus: 'confirmed', lifecycle: 'verified,retest_pending,retested', limit: 1000 });
        for (const candidate of awaiting) {
          const latestPromo = this.deps.promotionRetests.listForFinding(candidate.id)[0];
          const cur = this.deps.tasks.get(taskId);
          if (!cur || cur.status !== 'running') break;
          if (latestPromo && latestPromo.status === 'completed' && latestPromo.verdict === 'still_present') {
            // Completed retest interrupted before quality-gate application: evaluate gate now (never re-run identical promotion unnecessarily).
            if (!cur || cur.status !== 'running') break;
            const refreshed = this.deps.findings.get(candidate.id);
            if (refreshed && refreshed.lifecycle === 'retested') await this.deps.lifecycle.evaluateAndApply(cur, candidate.id, 'quality_gate');
            continue;
          }
          await this.runPromotionRetestAndQualityGate(taskId, candidate);
        }
      }
      const finalTask = this.deps.tasks.get(taskId);
      if (finalTask && finalTask.status === 'running') {
        await this.runPostVerificationStages(taskId);
        const after = this.deps.tasks.get(taskId);
        if (after && after.status === 'running') await this.finalizeCompleted(taskId);
      }
    } catch (err) {
      const t = this.deps.tasks.get(taskId);
      if (t && t.status === 'running') await this.finalizeFailed(taskId, `Verification pipeline error: ${(err as Error).message}`);
      else throw err;
    }
  }

  // -------------------------------------------------------------------------
  // Retest flow
  // -------------------------------------------------------------------------

  private async afterRetestLaunch(taskId: string, run: ActiveRun): Promise<void> {
    let info = await run.settle;
    run.settleInfo = info;
    let retest = this.deps.findings.getRetestByTask(taskId);
    let task = this.deps.tasks.get(taskId);
    if (task && task.status === 'running' && retest && !retest.verdict && !info.crashed && !info.aborted && !run.limitExceeded && !run.timeoutExceeded) {
      this.addEvent(taskId, { type: 'retest_reminder', level: 'warn', source: 'system', message: 'Retest agent settled without a verdict; requesting one attempt to submit' });
      info = await this.promptAgain(run, 'You ended without submitting a retest verdict. Call drift_submit_retest_verdict now with verdict, summary, reasoning and fresh evidence IDs from this run, or continue testing first.');
      retest = this.deps.findings.getRetestByTask(taskId);
      task = this.deps.tasks.get(taskId);
      run.settleInfo = info;
    }
    await this.cleanupRun(run);
    const current = this.deps.tasks.get(taskId);
    if (!current || current.status !== 'running') {
      if (current && ['completed', 'failed', 'canceled', 'stopped'].includes(current.status)) {
        await this.deps.browser.closeRole(taskId, 'retest', { wipeProfile: true }).catch(() => undefined);
      }
      return;
    }
    if (current.stopRequested) {
      await this.finalizeStopped(taskId, 'Stopped by operator');
      return;
    }
    if (run.limitExceeded) return await this.finalizeFailed(taskId, run.limitExceeded);
    if (run.timeoutExceeded) return await this.finalizeFailed(taskId, run.timeoutExceeded);
    if (info.crashed || info.aborted) return await this.finalizeFailed(taskId, info.error || `Retest agent process ended unexpectedly (code ${info.code ?? 'n/a'})`);
    retest = this.deps.findings.getRetestByTask(taskId);
    if (retest?.verdict) {
      await this.finalizeRetestCompleted(taskId);
      return;
    }
    await this.finalizeFailed(taskId, 'Retest agent ended without submitting a verdict after a reminder. Findings/evidence captured so far are preserved.');
  }

  // -------------------------------------------------------------------------
  // Finalization
  // -------------------------------------------------------------------------

  private async withDelegateLock<T>(lockKey: string, fn: () => Promise<T>): Promise<T> {
    const prev = this.delegateLocks.get(lockKey) ?? Promise.resolve();
    let release!: () => void;
    const current = new Promise<void>((resolve) => { release = resolve; });
    const chained = prev.catch(() => undefined).then(() => current);
    this.delegateLocks.set(lockKey, chained);
    await prev.catch(() => undefined);
    try {
      return await fn();
    } finally {
      release();
      void chained.finally(() => { if (this.delegateLocks.get(lockKey) === chained) this.delegateLocks.delete(lockKey); });
    }
  }

  /** Per-task bounded specialist slot semaphore (respects maxParallelSpecialists at acquisition time). */
  private async acquireDelegateSlot(taskId: string, signal?: AbortSignal): Promise<() => void> {
    const limit = Math.min(6, Math.max(1, Number(this.deps.settings.get().maxParallelSpecialists ?? 2)));
    let state = this.delegateSlots.get(taskId);
    if (!state) { state = { active: 0, waiters: [] }; this.delegateSlots.set(taskId, state); }
    const release = () => this.releaseDelegateSlot(taskId);
    if (state.active < limit) { state.active++; return release; }
    return new Promise<() => void>((resolve, reject) => {
      const waiter: DelegateSlotWaiter = { resolve: () => resolve(release), reject, signal };
      if (signal) {
        waiter.onAbort = () => {
          const idx = state!.waiters.indexOf(waiter);
          if (idx >= 0) state!.waiters.splice(idx, 1);
          reject(new Error('Delegation aborted while waiting for a specialist slot'));
        };
        if (signal.aborted) { reject(new Error('Delegation aborted while waiting for a specialist slot')); return; }
        signal.addEventListener('abort', waiter.onAbort, { once: true });
      }
      state!.waiters.push(waiter);
    });
  }

  private releaseDelegateSlot(taskId: string): void {
    const state = this.delegateSlots.get(taskId);
    if (!state) return;
    state.active = Math.max(0, state.active - 1);
    const limit = Math.min(6, Math.max(1, Number(this.deps.settings.get().maxParallelSpecialists ?? 2)));
    while (state.active < limit && state.waiters.length) {
      const next = state.waiters.shift()!;
      if (next.signal && next.onAbort) next.signal.removeEventListener('abort', next.onAbort);
      if (next.signal?.aborted) { next.reject(new Error('Delegation aborted while waiting for a specialist slot')); continue; }
      state.active++;
      next.resolve();
    }
    if (state.active === 0 && state.waiters.length === 0) this.delegateSlots.delete(taskId);
  }

  /** Run a focused specialist Pi subagent for the assessment lead. Gateway bypasses its task lock for drift_delegate to avoid deadlock. */
  async delegate(task: Task, session: AgentSessionInfo, args: Record<string, unknown>, signal?: AbortSignal): Promise<DelegateResult> {
    const spec = SPECIALISTS.find((sp) => sp.id === String(args.specialist ?? '').trim().toLowerCase());
    if (!spec) return { ok: false, text: `ERROR: unknown specialist "${String(args.specialist ?? '')}". Choose: ${SPECIALISTS.map((sp) => sp.id).join(', ')}.`, error: 'unknown specialist' };
    if (this.orchestrationMode() === 'lean' && LEAN_DELEGATION_BLOCKED_SPECIALISTS.has(spec.id)) {
      const leanMsg = `Specialist "${spec.title}" (${spec.id}) is not LLM-invoked in lean orchestration mode; deterministic planner/evidence/lifecycle/report functions cover this role. Use hunting specialists, verifier or retester (or switch orchestrationMode=full for optional escalation roles).`;
      this.addEvent(task.id, { type: 'lean_delegation_blocked', level: 'warn', source: 'delegation', message: leanMsg, data: { specialist: spec.id, mode: 'lean' } });
      return { ok: false, text: `ERROR: ${leanMsg}`, error: leanMsg, data: { leanBlocked: true, specialist: spec.id, orchestrationMode: 'lean' } };
    }
    const assignment = String(args.assignment ?? '').trim();
    if (assignment.length < 12) return { ok: false, text: 'ERROR: assignment must be specific (at least 12 characters).', error: 'assignment too short' };
    const plannerNodeId = typeof args.planner_node_id === 'string' ? args.planner_node_id : undefined;
    // Same-specialist calls serialize, different specialists may execute concurrently up to maxParallelSpecialists.
    return this.withDelegateLock(`${task.id}:${spec.id}`, async () => {
      let releaseSlot: () => void;
      try {
        releaseSlot = await this.acquireDelegateSlot(task.id, signal);
      } catch (err) {
        return { ok: false, text: `ERROR: ${(err as Error).message}`, error: (err as Error).message };
      }
      try {
      const specialistSettings = this.deps.settings.get();
      const specialistCap = Math.max(2, Math.min(30, Number(specialistSettings.maxSpecialistTurns ?? 8) || 8));
      const maxDepth = Math.max(1, Math.min(3, Number(specialistSettings.maxSpecialistDepth ?? 1) || 1));
      const requestedDepth = Number(args.delegation_depth ?? args.depth ?? 1);
      const depth = Number.isFinite(requestedDepth) && requestedDepth >= 1 ? Math.floor(requestedDepth) : 1;
      if (depth > maxDepth) return { ok: false, text: `ERROR: specialist delegation depth ${depth} exceeds configured maxSpecialistDepth=${maxDepth}.`, error: 'specialist depth budget exceeded' };
      const maxTurns = Math.min(specialistCap, Math.max(2, Number.isFinite(Number(args.max_turns)) && Number(args.max_turns) > 0 ? Math.round(Number(args.max_turns)) : Math.min(specialistCap, spec.defaultMaxTurns)));
      const current = this.deps.tasks.get(task.id);
      if (!current || current.status !== 'running') return { ok: false, text: `ERROR: task is ${current?.status ?? 'missing'}; delegation requires a running task.`, error: 'task not running' };
      const startedTs = nowIso();
      this.addEvent(task.id, {
        type: 'delegation_started', level: 'info', source: 'delegation',
        message: `Lead delegated to ${spec.title} (${spec.id})${session.name ? ` via ${session.name}` : ''}: ${trunc(assignment, 220)}`,
        data: { specialist: spec.id, title: spec.title, assignment: trunc(assignment, 1000), maxTurns, depth, maxDepth, lead: session.name || 'assessment' },
      });
      this.emitTask(task.id);
      const holder: { run: ActiveRun | null } = { run: null };
      try {
        await this.withControl(task.id, async () => {
          const t = this.deps.tasks.get(task.id);
          if (!t || t.status !== 'running') return;
          holder.run = await this.launchPiRun(task.id, 'specialist', { auxiliary: { name: spec.id, title: spec.title, assignment, maxTurns } });
        });
        const run = holder.run;
        if (!run) return { ok: false, text: `ERROR: Task is no longer running; specialist "${spec.title}" was not launched.`, error: 'task not running' };
        const onAbort = () => {
          if (run.settled || run.abortSent) return;
          run.abortSent = true;
          void run.rpc.abort(8000).catch(() => undefined);
          setTimeout(() => { if (!run.settled) void run.rpc.kill(); }, 5000).unref?.();
        };
        signal?.addEventListener('abort', onAbort, { once: true });
        if (signal?.aborted) onAbort();
        const info = await run.settle;
        run.settleInfo = info;
        signal?.removeEventListener('abort', onAbort);
        const curTask = this.deps.tasks.get(task.id);
        const saved = this.deps.findings.list({ taskId: task.id, limit: 500 }).filter((f) => f.source === `specialist:${spec.id}` && f.createdAt >= startedTs);
        const interrupted = Boolean(curTask && !['running', 'waiting_approval'].includes(curTask.status));
        const partial = Boolean(run.limitExceeded || run.timeoutExceeded || info.crashed || info.aborted || interrupted);
        const notes: string[] = [];
        if (run.limitExceeded) notes.push(run.limitExceeded);
        if (run.timeoutExceeded) notes.push(run.timeoutExceeded);
        if (info.crashed) notes.push(info.error || 'Specialist process ended unexpectedly');
        if (interrupted) notes.push(`Task status became ${curTask?.status}; specialist was interrupted.`);
        let summary = (run.lastAssistantText || '').trim();
        if (!summary) {
          const lastMsg = this.deps.tasks.listEvents(task.id, { limit: 200, order: 'desc' }).find((e) => e.type === 'agent_message' && e.source === 'specialist' && e.ts >= startedTs);
          summary = lastMsg?.message?.trim() ?? '';
        }
        const lines = [
          `Specialist "${spec.title}" ${partial ? 'ended with limits/interruption' : 'completed'} in ${run.turns} turn(s); ${saved.length} finding(s) saved by this specialist.`,
          ...(notes.length ? [`Notes: ${notes.join(' | ')}`] : []),
          '',
          'SPECIALIST SUMMARY:',
          trunc(summary || '(no final summary text was produced)', 6000),
          '',
          saved.length ? 'FINDINGS SAVED BY SPECIALIST:\n' + saved.map((f) => `- ${f.id} [${f.severity.toUpperCase()}/${f.verificationStatus}] ${f.title}`).join('\n') : 'No findings were saved by this specialist.',
          '',
          'Lead agent: integrate these results, avoid duplicating saved findings, update your plan/memory, and continue the assessment toward drift_finish.',
        ];
        const text = lines.join('\n');
        this.addEvent(task.id, {
          type: 'delegation_completed', level: partial ? 'warn' : 'success', source: 'delegation',
          message: `Specialist "${spec.title}" ${partial ? 'ended (partial)' : 'completed'} — ${run.turns} turn(s), ${saved.length} finding(s)`,
          data: { specialist: spec.id, title: spec.title, turns: run.turns, partial, findings: saved.map((f) => ({ id: f.id, title: f.title, severity: f.severity, verificationStatus: f.verificationStatus })), summary: trunc(summary, 1500) },
        });
        this.deps.tasks.addCheckpoint(task.id, 'delegation', { at: nowIso(), specialist: spec.id, assignment: trunc(assignment, 1000), turns: run.turns, partial, findings: saved.map((f) => f.id), summary: trunc(summary, 1500) });
        this.emitTask(task.id);
        this.recordPlannerTrigger(task.id, 'specialist_report', { specialist: spec.id, nodeId: plannerNodeId, ok: true, partial, turns: run.turns, findings: saved.map((f) => ({ id: f.id, category: f.category, endpoint: f.endpoint, severity: f.severity })), summary: trunc(summary || text, 400) }, 'delegation');
        return { ok: true, text, data: { specialist: spec.id, title: spec.title, turns: run.turns, partial, summary: trunc(summary, 4000), findings: saved.map((f) => ({ id: f.id, title: f.title, severity: f.severity, verificationStatus: f.verificationStatus })) } };
      } catch (err) {
        const msg = redactText((err as Error).message);
        this.addEvent(task.id, { type: 'delegation_failed', level: 'error', source: 'delegation', message: `Specialist "${spec.title}" failed to run: ${msg}`, data: { specialist: spec.id, error: msg } });
        this.recordPlannerTrigger(task.id, 'specialist_report', { specialist: spec.id, nodeId: plannerNodeId, ok: false, error: msg }, 'delegation');
        return { ok: false, text: `ERROR: specialist "${spec.title}" failed: ${msg}`, error: msg };
      } finally {
        const run = holder.run;
        if (run) {
          if (!run.settled) await this.abortAndWait(run, 5000).catch(() => undefined);
          await this.cleanupRun(run);
          await this.deps.browser.closeRole(task.id, `specialist:${spec.id}`, { wipeProfile: false }).catch(() => undefined);
        }
      }
      } finally {
        releaseSlot();
      }
    });
  }

  private async generateAutoReport(taskId: string): Promise<void> {
    try {
      const settings = this.deps.settings.get();
      if (!settings.autoReportOnComplete) return;
      const task = this.deps.tasks.get(taskId);
      if (!task || task.kind !== 'assessment') return;
      await this.deps.reports.autoReportForTask(taskId);
      this.addEvent(taskId, { type: 'report_generated', level: 'info', source: 'system', message: 'Automatic report generated (Markdown, HTML, JSON, SARIF)' });
    } catch (err) {
      this.addEvent(taskId, { type: 'report_failed', level: 'warn', source: 'system', message: `Automatic report generation failed: ${(err as Error).message}` });
    }
  }

  private async finalizeCompleted(taskId: string, note?: string): Promise<void> {
    let shouldReport = false;
    await this.withControl(taskId, async () => {
      const task = this.deps.tasks.get(taskId);
      if (!task || task.status !== 'running') return;
      const taskFindings = this.deps.findings.list({ taskId, limit: 1000 });
      const promoted = taskFindings.filter((f) => f.lifecycle === 'promoted');
      const candidates = taskFindings.filter((f) => f.lifecycle !== 'promoted');
      const byV: Record<string, number> = {};
      for (const f of promoted) byV[f.verificationStatus] = (byV[f.verificationStatus] ?? 0) + 1;
      const ts = nowIso();
      const summary = `${promoted.length} finding(s): ${byV.confirmed ?? 0} confirmed${candidates.length ? `; ${candidates.length} internal candidate(s) not promoted` : ''}`;
      const fresh = this.deps.tasks.update(taskId, {
        status: 'completed',
        phase: 'complete',
        progress: 100,
        progressNote: note ? `${summary}. ${note}` : summary,
        endedAt: ts,
        currentAgent: '',
        error: '',
        stopRequested: false,
        runState: { ...task.runState, stage: 'complete', verificationDone: true },
      })!;
      this.deps.tasks.setAgentAuth(taskId, null, '');
      this.deps.clearHttpState?.(taskId);
      this.deps.tasks.addCheckpoint(taskId, 'complete', { at: ts, counts: byV, summary });
      this.addEvent(taskId, { type: 'task_completed', level: 'success', source: 'system', message: `Task completed — ${summary}`, data: { counts: byV, note: note ?? null } });
      this.deps.audit.add('system', 'task.completed', 'task', taskId, { counts: byV });
      this.deps.bus.emit('task.completed', { taskId, projectId: task.projectId });
      this.emitTask(taskId);
      shouldReport = true;
    });
    await this.deps.tunnel?.stop(taskId).catch(() => undefined);
    await this.deps.browser.closeTask(taskId, { wipeProfiles: true }).catch(() => undefined);
    if (shouldReport) {
      await this.generateAutoReport(taskId);
      this.emitTask(taskId);
    }
  }

  private async finalizeRetestCompleted(taskId: string): Promise<void> {
    await this.withControl(taskId, async () => {
      const task = this.deps.tasks.get(taskId);
      if (!task || task.status !== 'running') return;
      const retest = this.deps.findings.getRetestByTask(taskId);
      if (!retest || !retest.verdict) {
        // Cannot complete without a verdict.
        const ts = nowIso();
        this.deps.tasks.update(taskId, { status: 'failed', endedAt: ts, error: 'Retest finished without a verdict', currentAgent: '', runState: { ...task.runState, stage: 'complete' } });
        this.deps.tasks.setAgentAuth(taskId, null, '');
        this.addEvent(taskId, { type: 'task_failed', level: 'error', source: 'system', message: 'Retest finished without a verdict' });
        this.emitTask(taskId);
        return;
      }
      const ts = nowIso();
      const summary = `Retest attempt ${retest.attempt}: ${retest.verdict.toUpperCase()} — ${trunc(retest.summary, 200)}`;
      this.deps.tasks.update(taskId, {
        status: 'completed',
        phase: 'complete',
        progress: 100,
        progressNote: summary,
        endedAt: ts,
        currentAgent: '',
        finishCalled: true,
        finishSummary: retest.reasoning || retest.summary,
        runState: { ...task.runState, stage: 'complete' },
      });
      this.deps.tasks.setAgentAuth(taskId, null, '');
      this.deps.findings.updateRetest(retest.id, { status: 'completed', endedAt: ts, error: '' });
      this.deps.findings.updateFindingRetestState(retest.findingId, retest.verdict === 'still_present' ? 'still_present' : retest.verdict === 'fixed' ? 'fixed' : retest.verdict === 'partial' ? 'partial' : 'inconclusive');
      this.deps.tasks.addCheckpoint(taskId, 'retest_complete', { at: ts, verdict: retest.verdict, retestId: retest.id, summary });
      this.addEvent(taskId, { type: 'task_completed', level: 'success', source: 'system', message: `Retest completed — ${summary}`, data: { verdict: retest.verdict, retestId: retest.id } });
      this.deps.audit.add('system', 'retest.completed', 'finding', retest.findingId, { taskId, retestId: retest.id, verdict: retest.verdict });
      this.deps.bus.emit('retest.updated', { retestId: retest.id, findingId: retest.findingId, taskId, verdict: retest.verdict, status: 'completed' });
      this.deps.bus.emit('finding.updated', { findingId: retest.findingId, taskId, projectId: task.projectId });
      this.deps.bus.emit('task.completed', { taskId, projectId: task.projectId });
      this.emitTask(taskId);
    });
    this.deps.clearHttpState?.(taskId);
    await this.deps.tunnel?.stop(taskId).catch(() => undefined);
    await this.deps.browser.closeTask(taskId, { wipeProfiles: true }).catch(() => undefined);
  }

  private async finalizeStopped(taskId: string, reason: string): Promise<void> {
    await this.withControl(taskId, async () => {
      const task = this.deps.tasks.get(taskId);
      if (!task || !['running', 'waiting_approval', 'stopping'].includes(task.status)) return;
      const ts = nowIso();
      if (task.kind === 'retest') {
        const retest = this.deps.findings.getRetestByTask(taskId);
        if (retest?.verdict) {
          // Verdict already submitted before stop took effect — complete rather than discard it.
          this.deps.tasks.update(taskId, { status: 'running' });
          await this.finalizeRetestCompletedUnlocked(taskId);
          return;
        }
        if (retest) {
          this.deps.findings.updateRetest(retest.id, { status: 'canceled', error: reason, endedAt: ts });
          this.restoreRetestState(retest.findingId);
          this.deps.bus.emit('retest.updated', { retestId: retest.id, findingId: retest.findingId, taskId, status: 'canceled' });
        }
      }
      this.deps.tasks.update(taskId, {
        status: 'stopped',
        endedAt: ts,
        currentAgent: '',
        stopRequested: false,
        pauseReason: '',
        error: '',
        progressNote: 'Stopped by operator (graceful stop); partial work preserved',
        runState: { ...task.runState, stage: task.runState.stage === 'complete' ? 'complete' : task.runState.stage ?? task.agentRole },
      });
      this.deps.approvals.cancelPendingForTask(taskId, reason);
      this.deps.tasks.setAgentAuth(taskId, null, '');
      this.deps.tasks.addCheckpoint(taskId, 'stopped', { at: ts, reason });
      this.addEvent(taskId, { type: 'task_stopped', level: 'warn', source: 'system', message: `${reason}; partial work, findings and evidence preserved` });
      this.deps.audit.add('operator', 'task.stopped', 'task', taskId, { reason });
      this.deps.bus.emit('task.stopped', { taskId, projectId: task.projectId });
      this.emitTask(taskId);
    });
    this.deps.clearHttpState?.(taskId);
    await this.deps.tunnel?.stop(taskId).catch(() => undefined);
    const task = this.deps.tasks.get(taskId);
    if (task) await this.deps.browser.closeTask(taskId, { wipeProfiles: true }).catch(() => undefined);
  }

  private async finalizeRetestCompletedUnlocked(taskId: string): Promise<void> {
    const task = this.deps.tasks.get(taskId);
    if (!task) return;
    const retest = this.deps.findings.getRetestByTask(taskId);
    if (!retest?.verdict) return;
    const ts = nowIso();
    this.deps.tasks.update(taskId, { status: 'completed', phase: 'complete', progress: 100, progressNote: `Retest attempt ${retest.attempt}: ${retest.verdict.toUpperCase()}`, endedAt: ts, currentAgent: '', finishCalled: true, finishSummary: retest.reasoning || retest.summary, runState: { ...task.runState, stage: 'complete' } });
    this.deps.findings.updateRetest(retest.id, { status: 'completed', endedAt: ts, error: '' });
    this.deps.findings.updateFindingRetestState(retest.findingId, retest.verdict === 'still_present' ? 'still_present' : retest.verdict === 'fixed' ? 'fixed' : retest.verdict === 'partial' ? 'partial' : 'inconclusive');
    this.addEvent(taskId, { type: 'task_completed', level: 'success', source: 'system', message: `Retest completed — ${retest.verdict.toUpperCase()}` });
    this.deps.bus.emit('retest.updated', { retestId: retest.id, findingId: retest.findingId, taskId, verdict: retest.verdict, status: 'completed' });
    this.deps.bus.emit('finding.updated', { findingId: retest.findingId, taskId, projectId: task.projectId });
    this.deps.bus.emit('task.completed', { taskId, projectId: task.projectId });
    this.emitTask(taskId);
  }

  private async finalizeFailed(taskId: string, error: string): Promise<void> {
    let finalError = error;
    await this.abortAuxRuns(taskId, 3000).catch(() => undefined);
    await this.withControl(taskId, async () => {
      const task = this.deps.tasks.get(taskId);
      if (!task || !['running', 'waiting_approval', 'stopping'].includes(task.status)) return;
      const ts = nowIso();
      finalError = redactText(error);
      if (task.kind === 'retest') {
        const retest = this.deps.findings.getRetestByTask(taskId);
        if (retest) {
          this.deps.findings.updateRetest(retest.id, { status: 'failed', error: finalError, endedAt: ts });
          this.restoreRetestState(retest.findingId);
          this.deps.bus.emit('retest.updated', { retestId: retest.id, findingId: retest.findingId, taskId, status: 'failed' });
        }
      }
      this.deps.tasks.update(taskId, {
        status: 'failed',
        endedAt: ts,
        currentAgent: '',
        error: finalError,
        stopRequested: false,
        progressNote: `Failed: ${trunc(finalError, 200)}`,
        runState: { ...task.runState },
      });
      this.deps.approvals.cancelPendingForTask(taskId, `Task failed: ${trunc(finalError, 120)}`);
      this.deps.tasks.setAgentAuth(taskId, null, '');
      this.deps.clearHttpState?.(taskId);
      this.deps.tasks.addCheckpoint(taskId, 'failed', { at: ts, error: finalError });
      this.addEvent(taskId, { type: 'task_failed', level: 'error', source: 'system', message: `Task failed: ${finalError}`, data: { error: finalError } });
      this.deps.audit.add('system', 'task.failed', 'task', taskId, { error: finalError });
      this.deps.bus.emit('task.failed', { taskId, projectId: task.projectId, error: finalError });
      this.emitTask(taskId);
    });
    await this.deps.tunnel?.stop(taskId).catch(() => undefined);
    const task = this.deps.tasks.get(taskId);
    if (task) await this.deps.browser.closeTask(taskId, { wipeProfiles: true }).catch(() => undefined);
  }

  private async handleLoopCrash(taskId: string, err: unknown): Promise<void> {
    try {
      const task = this.deps.tasks.get(taskId);
      if (!task) return;
      const msg = (err as Error)?.message ?? String(err);
      if (['running', 'waiting_approval', 'stopping'].includes(task.status)) {
        await this.finalizeFailed(taskId, `Orchestrator error: ${msg}`);
      }
      const run = this.runs.get(taskId);
      if (run) await this.cleanupRun(run);
    } catch {
      /* never throw from background error handler */
    }
  }

  /** Exposed for API cancel that races with a finishing task; returns live task count. */
  activeRunCount(): number {
    return this.runs.size;
  }
}

function clampInt(value: unknown, min: number, max: number, fallback: number): number {
  const n = value === undefined || value === null || value === '' ? NaN : Number(value);
  if (!Number.isFinite(n)) return fallback;
  return Math.min(max, Math.max(min, Math.round(n)));
}

export { TASK_STATUSES };
export type { Finding, Project, TaskPhase };
