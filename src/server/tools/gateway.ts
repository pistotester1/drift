import { constantTimeEqual, findingFingerprint, hashToken, newId, nowIso, redactHeaders, redactText, redactUrl, sha256 } from '../crypto.js';
import { EventBus } from '../events.js';
import { HttpError, scoreActionRisk } from '../repositories/approvals.js';
import { ApprovalService } from '../repositories/approvals.js';
import { FindingRepo, formatTrafficEvidence } from '../repositories/findings.js';
import { SettingsRepo } from '../repositories/settings.js';
import { TaskRepo } from '../repositories/tasks.js';
import { TrafficRepo } from '../repositories/traffic.js';
import { AssetRepo } from '../repositories/assets.js';
import { KnowledgeRepo } from '../repositories/knowledge.js';
import { PlanRepo } from '../repositories/plans.js';
import { getSkill, listSkills, recommendSkills, retrievePlaybooks, resolveSkillNames, skillHash, SPECIALISTS } from '../catalog.js';
import { ScopeEngine } from '../scope.js';
import type { Finding } from '../../shared/types.js';
import type { PromptRole } from '../agent/prompts.js';
import { CONFIDENCES, FINDING_CATEGORIES, RETEST_VERDICTS, SEVERITIES, TASK_PHASES, VERDICTS } from '../../shared/types.js';
import type { ExplorationRepo } from '../repositories/exploration.js';
import type { CollabRepo } from '../repositories/collab.js';
import type { ChainRepo } from '../repositories/chains.js';
import type { ImpactRepo } from '../repositories/impact.js';
import type { PromotionRetestRepo, LifecycleEventRepo } from '../repositories/promotion.js';
import type { PolicyRepo } from '../repositories/policies.js';
import type { LifecycleService } from '../services/lifecycle.js';
import type { PlannerService } from '../services/planner.js';
import type { ChainEngine } from '../services/chains.js';
import type { ImpactEngine } from '../services/impact.js';
import type { Chain, Confidence, FindingEvidence, RetestVerdict, Severity, Task, TaskPhase } from '../../shared/types.js';
import { BrowserManager } from './browser.js';
import { executeHttpTool, isStateChangingHttp, type HttpToolContext } from './http.js';
import { reconAction, runPlaybook, ScopeViolation } from './recon.js';
import { runHuntingAction } from '../hunting/engine.js';
import { validateValidationPlan, inspectArtifact, validateChainStepCoverage, validateImpactEvidenceDeterministically } from '../services/evidence-analysis.js';
import { looksLikeOastDnsReceiptArtifact, looksLikeOastReceiptArtifact, verifyOastReceiptArtifacts } from '../services/evidence-validation.js';
import type { ResourceGovernor } from '../services/governor.js';
import { coverageGapHandle, normalizeCoverageLocation, type CoverageRepo } from '../repositories/coverage.js';
import type { IdentityRepo } from '../repositories/identities.js';
import type { TaskIdentity } from '../../shared/types.js';
import type { OastService } from '../services/oast.js';
import { capabilitySummary } from '../services/capabilities.js';
import { ResourceLimitError } from '../services/governor.js';

export type AgentRole = 'assessment' | 'verifier' | 'retest' | 'specialist' | 'planner' | 'validator' | 'chain_analyst' | 'impact_escalation' | 'reporter';

export interface AgentSessionInfo {
  id: string;
  role: AgentRole;
  name: string;
  runId?: string | null;
  findingId?: string | null;
  purpose?: string;
  promptVersion?: string;
}

export interface DelegateResult {
  ok: boolean;
  text: string;
  data?: Record<string, unknown>;
  error?: string;
}

export type DelegateFn = (task: Task, session: AgentSessionInfo, args: Record<string, unknown>, signal?: AbortSignal) => Promise<DelegateResult>;
export type AdapterFn = (task: Task, context: { role: AgentRole; session: AgentSessionInfo }, args: Record<string, unknown>, signal?: AbortSignal) => Promise<DelegateResult>;

export interface ToolResponse {
  ok: boolean;
  text: string;
  data?: unknown;
  error?: string;
}

const READ_REPORT_TOOLS = ['drift_scope', 'drift_traffic', 'drift_list_findings', 'drift_get_finding', 'drift_note', 'drift_memory', 'drift_identity', 'drift_oast', 'drift_plan', 'drift_assets', 'drift_skill', 'drift_coverage', 'drift_planner', 'drift_collab', 'drift_chain', 'drift_impact'];
const ROLE_TOOLS: Record<AgentRole, Set<string>> = {
  assessment: new Set([
    'drift_scope', 'drift_http', 'drift_browser', 'drift_recon', 'drift_traffic', 'drift_list_findings', 'drift_get_finding',
    'drift_save_finding', 'drift_update_finding', 'drift_note', 'drift_finish', 'drift_memory', 'drift_identity', 'drift_oast', 'drift_plan', 'drift_assets', 'drift_skill', 'drift_test', 'drift_coverage', 'drift_tool', 'drift_delegate', 'drift_planner', 'drift_collab', 'drift_chain', 'drift_impact',
  ]),
  specialist: new Set([
    'drift_scope', 'drift_http', 'drift_browser', 'drift_recon', 'drift_traffic', 'drift_list_findings', 'drift_get_finding',
    'drift_save_finding', 'drift_update_finding', 'drift_note', 'drift_memory', 'drift_identity', 'drift_oast', 'drift_plan', 'drift_assets', 'drift_skill', 'drift_test', 'drift_coverage', 'drift_tool', 'drift_planner', 'drift_collab', 'drift_chain', 'drift_impact', 'drift_validate',
  ]),
  verifier: new Set(['drift_scope', 'drift_http', 'drift_browser', 'drift_recon', 'drift_traffic', 'drift_list_findings', 'drift_get_finding', 'drift_note', 'drift_submit_verdict', 'drift_memory', 'drift_identity', 'drift_oast', 'drift_plan', 'drift_assets', 'drift_skill', 'drift_test', 'drift_coverage', 'drift_tool', 'drift_collab']),
  retest: new Set(['drift_scope', 'drift_http', 'drift_browser', 'drift_recon', 'drift_traffic', 'drift_list_findings', 'drift_get_finding', 'drift_note', 'drift_submit_retest_verdict', 'drift_memory', 'drift_identity', 'drift_oast', 'drift_plan', 'drift_assets', 'drift_skill', 'drift_test', 'drift_coverage', 'drift_tool', 'drift_collab']),
  planner: new Set([...READ_REPORT_TOOLS, 'drift_recon']),
  validator: new Set([...READ_REPORT_TOOLS, 'drift_validate']),
  chain_analyst: new Set([...READ_REPORT_TOOLS, 'drift_http', 'drift_browser', 'drift_recon', 'drift_test', 'drift_tool', 'drift_submit_chain']),
  impact_escalation: new Set([...READ_REPORT_TOOLS, 'drift_http', 'drift_browser', 'drift_recon', 'drift_test', 'drift_tool', 'drift_submit_impact']),
  reporter: new Set(READ_REPORT_TOOLS),
};

const AGENT_ROLE_IDS = new Set(['assessment','verifier','retest','specialist','planner','validator','chain_analyst','impact_escalation','reporter','lead','web','api','auth','authz','business_logic','injection','browser','reviewer','reporter','validator']);
const PASSIVE_ON_STOP = new Set(['drift_finish', 'drift_note', 'drift_submit_verdict', 'drift_submit_retest_verdict', 'drift_get_finding', 'drift_list_findings', 'drift_scope', 'drift_memory', 'drift_assets', 'drift_skill', 'drift_plan', 'drift_coverage', 'drift_traffic', 'drift_planner', 'drift_collab', 'drift_chain', 'drift_impact', 'drift_oast']);

function truncate(s: string, max: number): string {
  return s.length > max ? s.slice(0, max) + `\n…[truncated ${s.length - max} chars]` : s;
}

function clipJson(value: unknown, max = 40000): string {
  let text: string;
  try {
    text = typeof value === 'string' ? value : JSON.stringify(value, null, 2);
  } catch {
    text = String(value);
  }
  return truncate(text, max);
}

function safeArgsForLog(args: Record<string, unknown>): Record<string, unknown> {
  const out: Record<string, unknown> = {};
  const secretKey = /(password|passwd|secret|token|authorization|cookie|api_?key|credential)/i;
  const walk = (val: unknown, depth: number): unknown => {
    if (depth > 3) return '[depth]';
    if (typeof val === 'string') return redactText(val).slice(0, 500);
    if (Array.isArray(val)) return val.slice(0, 20).map((v) => walk(v, depth + 1));
    if (val && typeof val === 'object') {
      const obj: Record<string, unknown> = {};
      for (const [k, v] of Object.entries(val as Record<string, unknown>)) {
        if (secretKey.test(k)) obj[k] = '[REDACTED]';
        else if (k.toLowerCase() === 'headers' && v && typeof v === 'object') obj[k] = redactHeaders(v as Record<string, string>);
        else if (k === 'body' && typeof v === 'string') obj[k] = redactText(v).slice(0, 500);
        else if (k === 'script' && typeof v === 'string') obj[k] = v.slice(0, 300);
        else obj[k] = walk(v, depth + 1);
      }
      return obj;
    }
    return val;
  };
  for (const [k, v] of Object.entries(args)) {
    if (secretKey.test(k)) out[k] = '[REDACTED]';
    else if (k === 'headers') out[k] = redactHeaders((v ?? {}) as Record<string, string>);
    else out[k] = walk(v, 1);
  }
  return out;
}

function stringArray(value: unknown): string[] {
  if (Array.isArray(value)) return value.map((v) => String(v).trim()).filter(Boolean);
  if (typeof value === 'string') return value.split(/\r?\n/).map((s) => s.replace(/^\s*(?:\d+[.)]|[-*])\s*/, '').trim()).filter(Boolean);
  return [];
}

interface LockWaiter {
  resolve: (release: () => void) => void;
  reject: (err: Error) => void;
  signal?: AbortSignal;
  onAbort?: () => void;
}

export interface ToolGatewayDeps {
  tasks: TaskRepo;
  findings: FindingRepo;
  traffic: TrafficRepo;
  approvals: ApprovalService;
  settings: SettingsRepo;
  browser: BrowserManager;
  bus: EventBus;
  assets: AssetRepo;
  knowledge: KnowledgeRepo;
  plans: PlanRepo;
  governor?: ResourceGovernor;
  coverage?: CoverageRepo;
  identities?: IdentityRepo;
  oast?: OastService;
  analysisCache?: import('../repositories/analysis-cache.js').AnalysisCacheRepo;
  exploration?: ExplorationRepo;
  collab?: CollabRepo;
  chains?: ChainRepo;
  impact?: ImpactRepo;
  promotionRetests?: PromotionRetestRepo;
  lifecycleEvents?: LifecycleEventRepo;
  policies?: PolicyRepo;
  lifecycle?: LifecycleService;
  planner?: PlannerService;
  chainEngine?: ChainEngine;
  impactEngine?: ImpactEngine;
  promptRepo?: import('../repositories/prompts.js').PromptRepo;
  playbookLoads?: import('../repositories/playbooks.js').PlaybookLoadRepo;
  falsePositive?: import('../services/false-positive.js').FalsePositiveIntelligenceService;
  plannerCycles?: import('../repositories/planner.js').PlannerCycleRepo;
}

export class ToolGateway {
  private readonly scopeCache = new Map<string, ScopeEngine>();
  private readonly cookieJars = new Map<string, Map<string, string>>();
  private readonly lockBusy = new Map<string, boolean>();
  private readonly lockQueues = new Map<string, LockWaiter[]>();
  private delegateFn?: DelegateFn;
  private adapterFn?: AdapterFn;

  setDelegate(fn: DelegateFn): void {
    this.delegateFn = fn;
  }

  constructor(private readonly deps: ToolGatewayDeps) {}

  scopeForTask(task: Task): ScopeEngine {
    return this.scopeFor(task);
  }

  private scopeFor(task: Task): ScopeEngine {
    const key = `${task.id}:${task.policyId ?? ''}`;
    let scope = this.scopeCache.get(key);
    if (!scope) {
      const policy = task.policyId ? this.deps.policies?.get(task.policyId) : undefined;
      scope = new ScopeEngine(task.scope, undefined, { policyRules: policy?.rules });
      this.scopeCache.set(key, scope);
    }
    return scope;
  }

  clearTaskState(taskId: string): void {
    for (const k of [...this.scopeCache.keys()]) if (k === taskId || k.startsWith(`${taskId}:`)) this.scopeCache.delete(k);
    for (const key of [...this.cookieJars.keys()]) if (key.startsWith(`${taskId}:`)) this.cookieJars.delete(key);
  }

  clearTaskCookies(taskId: string): void {
    for (const key of [...this.cookieJars.keys()]) if (key.startsWith(`${taskId}:`)) this.cookieJars.delete(key);
  }

  /** Apply an automatic planner trigger, persist an audit event and publish it for autonomous replanning. */
  private applyPlannerTrigger(task: Task, trigger: string, detail: Record<string, unknown>, source = 'planner'): ToolResponse[] {
    const planner = this.deps.planner;
    if (!planner) return [];
    let created: ReturnType<PlannerService['applyTrigger']> = [];
    try {
      created = planner.applyTrigger(task, trigger, detail);
    } catch { /* trigger processing must never break the calling tool */ }
    const safeDetail = safeArgsForLog(detail);
    try {
      const ev = this.deps.tasks.addEvent(task.id, {
        type: 'planner_trigger',
        level: 'info',
        source,
        message: `Planner trigger "${trigger}": ${created.length ? `${created.length} node(s) added` : 'processed (no new node/duplicate)'}`,
        data: { trigger, created: created.map((n) => ({ id: n.id, kind: n.kind, title: n.title, specialist: n.specialist })), detail: safeDetail },
      });
      this.deps.bus.emit('task.event', { taskId: task.id, event: ev });
    } catch { /* best effort */ }
    this.deps.bus.emit('planner.trigger', { taskId: task.id, trigger, detail: safeDetail, created: created.map((n) => n.id), source });
    if (created.length) this.deps.bus.emit('exploration.updated', { taskId: task.id, nodeId: created[0]!.id });
    return [];
  }

  private async acquireLock(taskId: string, signal?: AbortSignal): Promise<() => void> {
    if (!this.lockBusy.get(taskId)) {
      this.lockBusy.set(taskId, true);
      return () => this.releaseLock(taskId);
    }
    if (signal?.aborted) throw new Error('Request aborted');
    return new Promise<() => void>((resolve, reject) => {
      const queue = this.lockQueues.get(taskId) ?? [];
      const waiter: LockWaiter = { resolve, reject, signal };
      if (signal) {
        waiter.onAbort = () => {
          const idx = queue.indexOf(waiter);
          if (idx >= 0) queue.splice(idx, 1);
          reject(new Error('Request aborted'));
        };
        signal.addEventListener('abort', waiter.onAbort, { once: true });
      }
      queue.push(waiter);
      this.lockQueues.set(taskId, queue);
    });
  }

  private releaseLock(taskId: string): void {
    const queue = this.lockQueues.get(taskId);
    while (queue && queue.length) {
      const next = queue.shift()!;
      if (next.signal && next.onAbort) next.signal.removeEventListener('abort', next.onAbort);
      if (next.signal?.aborted) continue;
      next.resolve(() => this.releaseLock(taskId));
      return;
    }
    this.lockBusy.set(taskId, false);
  }

  private verifyAgent(taskId: string, role: AgentRole, token: string): { task: Task; session: AgentSessionInfo } {
    if (!token) throw new HttpError(401, 'Missing agent token');
    const task = this.deps.tasks.get(taskId);
    if (!task) throw new HttpError(404, 'Task not found');
    const sessionRow = this.deps.tasks.getAgentSessionByHash(taskId, hashToken(token));
    if (!sessionRow) throw new HttpError(401, 'Invalid or expired agent token');
    if (sessionRow.role !== role) throw new HttpError(403, `Agent role mismatch (expected ${sessionRow.role})`);
    return { task, session: { id: sessionRow.id, role: sessionRow.role as AgentRole, name: sessionRow.name || sessionRow.role, runId: sessionRow.runId ?? null, findingId: sessionRow.findingId ?? null, purpose: sessionRow.purpose, promptVersion: sessionRow.promptVersion } };
  }

  private taskBudgetBlock(task: Task): { blocked: boolean; reason?: string; kind?: 'tokens' | 'cost' | 'time' } {
    const settings = this.deps.settings.get();
    const tokens = Number(task.tokensIn ?? 0) + Number(task.tokensOut ?? 0);
    const maxTokens = Number(settings.taskMaxTokens ?? 1_000_000);
    if (Number.isFinite(maxTokens) && maxTokens > 0 && tokens >= maxTokens) return { blocked: true, kind: 'tokens', reason: `token budget exhausted (${tokens}/${maxTokens})` };
    const cost = Number(task.cost ?? 0);
    const maxCost = Number(settings.taskMaxCostUsd ?? 10);
    if (Number.isFinite(maxCost) && maxCost > 0 && cost >= maxCost) return { blocked: true, kind: 'cost', reason: `USD cost budget exhausted ($${cost.toFixed(4)}/$${maxCost})` };
    if (task.startedAt && task.timeoutSeconds > 0) {
      const elapsed = Math.max(0, Math.round((Date.now() - Date.parse(task.startedAt)) / 1000));
      if (elapsed >= task.timeoutSeconds) return { blocked: true, kind: 'time', reason: `time budget exhausted (${elapsed}s/${task.timeoutSeconds}s)` };
    }
    return { blocked: false };
  }

  /** Main entrypoint used by the internal tool API. */
  async executeForAgent(input: { taskId: string; role: AgentRole; token: string; toolName: string; args: Record<string, unknown>; signal?: AbortSignal }): Promise<ToolResponse> {
    const { taskId, role, token, toolName, signal } = input;
    const args = input.args && typeof input.args === 'object' ? input.args : {};
    let task: Task;
    let session: AgentSessionInfo;
    try {
      const verified = this.verifyAgent(taskId, role, token);
      task = verified.task;
      session = verified.session;
    } catch (err) {
      return { ok: false, text: `ERROR: ${(err as Error).message}`, error: (err as Error).message };
    }
    const actorRole: AgentRole = session.role;
    const sourceLabel = actorRole === 'specialist' ? `specialist:${session.name || 'general'}` : actorRole;
    const allowed = ROLE_TOOLS[actorRole];
    if (!allowed) return this.error(task, sourceLabel, toolName, `Unknown agent role: ${actorRole}`);
    if (!allowed.has(toolName)) return this.error(task, sourceLabel, toolName, `Tool ${toolName} is not available to the ${actorRole} agent.`);
    if (!['running', 'waiting_approval', 'stopping'].includes(task.status)) return this.error(task, sourceLabel, toolName, `Task is ${task.status}; tool calls are not accepted.`);
    if (task.status === 'stopping' && !PASSIVE_ON_STOP.has(toolName)) {
      return this.error(task, sourceLabel, toolName, 'Operator requested a graceful stop. Do not start new tests; record your summary and finish.');
    }
    // The lead assessment agent cannot call more tools after drift_finish; independent/specialist workers may still
    // execute their assigned work during post-finish autonomous planning or verification stages.
    if (task.finishCalled && actorRole === 'assessment' && toolName !== 'drift_finish') {
      return this.error(task, sourceLabel, toolName, 'Assessment completion already recorded; no further tool calls are accepted.');
    }
    // Delegation runs a nested specialist Pi process that itself calls this gateway; holding the task lock here would deadlock.
    const bypassLock = toolName === 'drift_delegate';
    let release: (() => void) | undefined;
    try {
      if (!bypassLock) {
        release = await this.acquireLock(taskId, signal);
        if (signal?.aborted) return this.error(task, sourceLabel, toolName, 'Request aborted');
      }
      // Re-check after waiting for the per-task lock.
      task = this.deps.tasks.get(taskId) ?? task;
      if (!['running', 'waiting_approval', 'stopping'].includes(task.status)) return this.error(task, sourceLabel, toolName, `Task is ${task.status}; tool calls are not accepted.`);
      const passiveBudgetTools = new Set(['drift_finish', 'drift_note', 'drift_scope', 'drift_traffic', 'drift_list_findings', 'drift_get_finding', 'drift_status', 'drift_assets', 'drift_skill', 'drift_coverage', 'drift_identity', 'drift_oast', 'drift_planner', 'drift_memory']);
      if (!passiveBudgetTools.has(toolName)) {
        const budget = this.taskBudgetBlock(task);
        if (budget.blocked) {
          const ev = this.deps.tasks.addEvent(taskId, { type: 'task_budget_exhausted', level: 'warn', source: sourceLabel, message: `${toolName} blocked: ${budget.reason}`, data: { tool: toolName, kind: budget.kind, reason: budget.reason, tokensIn: task.tokensIn, tokensOut: task.tokensOut, cost: task.cost, timeoutSeconds: task.timeoutSeconds } });
          this.deps.bus.emit('task.event', { taskId, event: ev });
          return { ok: false, text: `BUDGET LIMIT: ${budget.reason}. Summarize completed work and call drift_finish; do not continue active testing.`, error: budget.reason, data: { budgetExhausted: true, kind: budget.kind } };
        }
      }
      const started = Date.now();
      let decision: { approved: boolean; approvalId?: string; reason?: string };
      try {
        decision = await this.maybeRequireApproval(task, actorRole, toolName, args, signal);
      } catch (err) {
        if (err instanceof ScopeViolation) return await this.scopeError(taskId, sourceLabel, toolName, err.message);
        throw err;
      }
      if (!decision.approved) {
        const reason = decision.reason ?? 'denied';
        const ev = this.deps.tasks.addEvent(taskId, { type: 'tool_denied', level: 'warn', source: sourceLabel, message: `${toolName} not executed: ${reason}`, data: { tool: toolName, approvalId: decision.approvalId, reason } });
        this.deps.bus.emit('task.event', { taskId, event: ev });
        return { ok: false, text: `ACTION NOT EXECUTED: ${reason}. Do not retry this action unless the operator approves it (or the task is configured to allow state-changing requests).`, error: reason, data: { approvalId: decision.approvalId, denied: true } };
      }
      if (this.deps.governor) {
        try {
          this.deps.governor.recordToolCall(taskId);
        } catch (err) {
          if (err instanceof ResourceLimitError) {
            return { ok: false, text: `RESOURCE LIMIT: ${err.message}`, error: err.message, data: { resourceLimit: true } };
          }
          throw err;
        }
      }
      const callEv = this.deps.tasks.addEvent(taskId, { type: 'tool_call', level: 'info', source: sourceLabel, message: `${toolName}`, data: { tool: toolName, args: safeArgsForLog(args), role: actorRole, agent: session.name, sessionId: session.id }, });
      this.deps.bus.emit('task.event', { taskId, event: callEv });
      let response: ToolResponse;
      try {
        response = await this.dispatch(task, actorRole, session, toolName, args, signal);
      } catch (err) {
        if (err instanceof ScopeViolation || (err as { scopeViolation?: boolean }).scopeViolation) {
          response = await this.scopeError(taskId, sourceLabel, toolName, (err as Error).message);
        } else {
          response = { ok: false, text: `ERROR: ${redactText((err as Error).message || 'Tool failed')}`, error: (err as Error).message };
        }
      }
      const duration = Date.now() - started;
      const resultEv = this.deps.tasks.addEvent(taskId, {
        type: 'tool_result',
        level: response.ok ? 'info' : 'warn',
        source: sourceLabel,
        message: `${toolName}: ${response.ok ? 'ok' : 'error'} (${duration}ms) — ${truncate(response.text.split('\n')[0] ?? '', 180)}`,
        data: { tool: toolName, ok: response.ok, durationMs: duration, role: actorRole, agent: session.name, summary: truncate(response.text, 400) },
      });
      this.deps.bus.emit('task.event', { taskId, event: resultEv });
      return response;
    } catch (err) {
      return this.error(task, sourceLabel, toolName, (err as Error).message);
    } finally {
      if (release) release();
    }
  }

  /**
   * Operator-initiated tool execution (CLI/dashboard parity). The authenticated operator is the
   * approver, so per-action approval prompts are bypassed, but scope, resource limits, coverage,
   * evidence provenance and the execution ledger still apply. Destructive/agent-lifecycle tools are
   * excluded so terminal control cannot spoof findings, verdicts, delegation or completion.
   */
  async executeOperatorTool(input: { taskId: string; toolName: string; args: Record<string, unknown>; signal?: AbortSignal }): Promise<ToolResponse> {
    const task = this.deps.tasks.get(input.taskId) ?? this.deps.tasks.resolve(input.taskId);
    if (!task) return { ok: false, text: 'ERROR: Task not found', error: 'not found' };
    const operatorAllowed = new Set(['drift_scope', 'drift_http', 'drift_browser', 'drift_recon', 'drift_traffic', 'drift_test', 'drift_coverage', 'drift_tool', 'drift_list_findings', 'drift_get_finding', 'drift_assets', 'drift_memory', 'drift_identity', 'drift_oast', 'drift_plan', 'drift_skill']);
    if (!operatorAllowed.has(input.toolName)) {
      return { ok: false, text: `ERROR: Operator execution is not allowed for ${input.toolName}. Allowed tools: ${[...operatorAllowed].join(', ')}.`, error: 'tool not allowed for operator' };
    }
    const args = input.args && typeof input.args === 'object' ? input.args : {};
    const session: AgentSessionInfo = { id: newId('ops'), role: 'assessment', name: 'operator', runId: null, findingId: null };
    const started = Date.now();
    if (this.deps.governor) {
      try { this.deps.governor.recordToolCall(task.id); } catch (err) {
        if (err instanceof ResourceLimitError) return { ok: false, text: `RESOURCE LIMIT: ${err.message}`, error: err.message, data: { resourceLimit: true } };
        throw err;
      }
    }
    const callEv = this.deps.tasks.addEvent(task.id, { type: 'tool_call', level: 'info', source: 'operator', message: `${input.toolName} (operator)`, data: { tool: input.toolName, args: safeArgsForLog(args), role: 'operator', agent: 'operator' } });
    this.deps.bus.emit('task.event', { taskId: task.id, event: callEv });
    let response: ToolResponse;
    try {
      response = await this.dispatch(task, 'assessment', session, input.toolName, args, input.signal);
    } catch (err) {
      if (err instanceof ScopeViolation || (err as { scopeViolation?: boolean }).scopeViolation) response = await this.scopeError(task.id, 'operator', input.toolName, (err as Error).message);
      else response = { ok: false, text: `ERROR: ${redactText((err as Error).message || 'Tool failed')}`, error: (err as Error).message };
    }
    const resultEv = this.deps.tasks.addEvent(task.id, { type: 'tool_result', level: response.ok ? 'info' : 'warn', source: 'operator', message: `${input.toolName}: ${response.ok ? 'ok' : 'error'} (${Date.now() - started}ms) — ${truncate(response.text.split('\n')[0] ?? '', 180)}`, data: { tool: input.toolName, ok: response.ok, operator: true } });
    this.deps.bus.emit('task.event', { taskId: task.id, event: resultEv });
    return response;
  }

  private async error(task: Task, role: string, toolName: string, message: string): Promise<ToolResponse> {
    const text = `ERROR: ${redactText(message)}`;
    try {
      const ev = this.deps.tasks.addEvent(task.id, { type: 'tool_result', level: 'warn', source: role, message: `${toolName}: ${truncate(text, 200)}`, data: { tool: toolName, ok: false, role } });
      this.deps.bus.emit('task.event', { taskId: task.id, event: ev });
    } catch {
      /* ignore */
    }
    return { ok: false, text, error: message };
  }

  private async scopeError(taskId: string, role: string, toolName: string, message: string): Promise<ToolResponse> {
    const ev = this.deps.tasks.addEvent(taskId, { type: 'scope_violation', level: 'warn', source: role, message: `Blocked out-of-scope action: ${message}`, data: { tool: toolName, reason: message } });
    this.deps.bus.emit('task.event', { taskId, event: ev });
    return { ok: false, text: `SCOPE VIOLATION — action blocked and logged: ${message}. Only targets explicitly listed in the task scope may be tested.`, error: message, data: { scopeViolation: true } };
  }

  private async maybeRequireApproval(task: Task, role: AgentRole, toolName: string, args: Record<string, unknown>, signal?: AbortSignal): Promise<{ approved: boolean; approvalId?: string; reason?: string }> {
    if (task.allowDestructive) return { approved: true };
    const settings = this.deps.settings.get();
    if (!settings.requireApprovalForStateChanges) return { approved: true };
    let action = '';
    let reason = '';
    let details: Record<string, unknown> = {};
    if (toolName === 'drift_http') {
      const method = String(args.method ?? 'GET').toUpperCase();
      if (!isStateChangingHttp(method)) return { approved: true };
      const url = String(args.url ?? '');
      // Scope is checked first: never ask an operator to approve an out-of-scope request.
      const scope = this.scopeFor(task);
      const check = await scope.checkUrl(url);
      if (!check.allowed) throw new ScopeViolation(check.reason);
      action = `HTTP ${method} ${redactUrl(url)}`;
      reason = `State-changing HTTP request (${method}). Approve to let the agent send it.`;
      details = { method, url: redactUrl(url), headers: redactHeaders((args.headers ?? {}) as Record<string, string>), bodyPreview: truncate(redactText(String(args.body ?? '')), 1000) };
    } else if (toolName === 'drift_browser') {
      const actionName = String(args.action ?? '');
      if (!['click', 'press', 'evaluate_js'].includes(actionName)) return { approved: true };
      if (actionName === 'click' || actionName === 'press') {
        action = `Browser ${actionName} ${String(args.selector ?? '') || String(args.key ?? '')}`.trim();
        reason = 'Browser interaction may trigger a state-changing action on the target. Approve to proceed.';
        details = { action: actionName, selector: args.selector ?? null, key: args.key ?? null };
      } else {
        action = `Browser evaluate_js`;
        reason = 'Executing JavaScript in the page can perform state-changing requests. Approve to proceed.';
        details = { action: actionName, scriptPreview: truncate(String(args.script ?? ''), 600) };
      }
    } else if (toolName === 'drift_test') {
      const actionName = String(args.action ?? '');
      const stateActions = new Set(['race', 'workflow']);
      const method = String(args.method ?? 'GET').toUpperCase();
      let stateChanging = stateActions.has(actionName) || isStateChangingHttp(method);
      if (actionName === 'authz_matrix') {
        const eps = Array.isArray(args.endpoints) ? (args.endpoints as Array<Record<string, unknown>>) : [];
        stateChanging = stateChanging || eps.some((e) => isStateChangingHttp(String(e.method ?? method)));
      }
      if (actionName === 'workflow') {
        const steps = Array.isArray(args.steps) ? (args.steps as Array<Record<string, unknown>>) : [];
        stateChanging = stateChanging || steps.some((st) => isStateChangingHttp(String(st.method ?? 'GET')));
      }
      if (actionName === 'smuggling_probe' || actionName === 'mcp_trust_probe' || actionName === 'csrf_probe') stateChanging = true;
      if (actionName === 'dom_xss_scan') stateChanging = stateChanging || method !== 'GET' || (args.body !== undefined && args.body !== null && String(args.body).length > 0);
      if (actionName === 'xss_scan' || actionName === 'sqli_scan' || actionName === 'nosqli_scan' || actionName === 'ssti_scan' || actionName === 'command_injection' || actionName === 'path_traversal' || actionName === 'open_redirect' || actionName === 'cors' || actionName === 'host_header' || actionName === 'cache_probe' || actionName === 'hpp' || actionName === 'prototype_pollution' || actionName === 'ssrf_probe' || actionName === 'xxe_scan' || actionName === 'deserialization_probe' || actionName === 'diff') {
        stateChanging = stateChanging || method !== 'GET' || (args.body !== undefined && args.body !== null && String(args.body).length > 0);
      }
      if (!stateChanging) return { approved: true };
      action = `Test ${actionName} state-changing request(s)`;
      reason = `drift_test action "${actionName}" sends state-changing HTTP request(s). Approve to let the agent run this controlled test.`;
      details = { action: actionName, url: redactUrl(String(args.url ?? '')), method: method, stateChanging: true };
    } else if (toolName === 'drift_tool') {
      const actionName = String(args.action ?? 'run');
      if (actionName !== 'run') return { approved: true };
      const toolNameArg = String(args.tool ?? '');
      if (!/nuclei|ffuf|zap/i.test(toolNameArg)) return { approved: true };
      action = `External tool scan ${toolNameArg}`;
      reason = `Active external scanner "${toolNameArg}" may send many requests or mutate target state. Approve to execute through the confined adapter.`;
      details = { tool: toolNameArg, action: actionName, args: safeArgsForLog((args.args as Record<string, unknown>) ?? {}) };
    } else {
      return { approved: true };
    }
    const risk = scoreActionRisk(action, details);
    details = { ...details, risk };
    const timeoutMs = Math.max(5, settings.approvalTimeoutSeconds) * 1000;
    const res = await this.deps.approvals.request({ taskId: task.id, action, reason, details, timeoutMs, signal });
    if (res.decision === 'approved') return { approved: true, approvalId: res.approvalId };
    const row = this.deps.approvals.get(res.approvalId);
    const note = row?.decisionNote ? ` (${row.decisionNote})` : '';
    return { approved: false, approvalId: res.approvalId, reason: res.decision === 'timeout' ? 'approval request timed out' : res.decision === 'aborted' ? `task interrupted${note}` : `operator denied the action${note}` };
  }

  private async dispatch(task: Task, role: AgentRole, session: AgentSessionInfo, toolName: string, args: Record<string, unknown>, signal?: AbortSignal): Promise<ToolResponse> {
    switch (toolName) {
      case 'drift_scope':
        return this.toolScope(task);
      case 'drift_http':
        return this.toolHttp(task, role, session, args, signal);
      case 'drift_browser':
        return this.toolBrowser(task, role, session, args);
      case 'drift_recon':
        return this.toolRecon(task, role, session, args, signal);
      case 'drift_traffic':
        return this.toolTraffic(task, args);
      case 'drift_list_findings':
        return this.toolListFindings(task);
      case 'drift_get_finding':
        return this.toolGetFinding(task, args);
      case 'drift_save_finding':
        return this.toolSaveFinding(task, role, args, session.name, session);
      case 'drift_update_finding':
        return this.toolUpdateFinding(task, role, args, session);
      case 'drift_note':
        return this.toolNote(task, role, args);
      case 'drift_finish':
        return this.toolFinish(task, role, args);
      case 'drift_submit_verdict':
        return this.toolSubmitVerdict(task, role, session, args);
      case 'drift_submit_retest_verdict':
        return this.toolSubmitRetestVerdict(task, role, session, args);
      case 'drift_memory':
        return this.toolMemory(task, role, args);
      case 'drift_identity':
        return this.toolIdentity(task, role, args);
      case 'drift_oast':
        return this.toolOast(task, role, session, args);
      case 'drift_plan':
        return this.toolPlan(task, role, args);
      case 'drift_assets':
        return this.toolAssets(task, args);
      case 'drift_skill':
        return this.toolSkill(task, role, session, args);
      case 'drift_test':
        return this.toolTest(task, role, session, args, signal);
      case 'drift_coverage':
        return this.toolCoverage(task, role, session, args);
      case 'drift_tool':
        return this.toolAdapter(task, role, session, args, signal);
      case 'drift_delegate':
        return this.toolDelegate(task, role, session, args, signal);
      case 'drift_planner':
        return this.toolPlanner(task, role, session, args);
      case 'drift_collab':
        return this.toolCollab(task, role, session, args);
      case 'drift_chain':
        return this.toolChain(task, role, args);
      case 'drift_submit_chain':
        return this.toolSubmitChain(task, role, session, args);
      case 'drift_impact':
        return this.toolImpact(task, role, args, session);
      case 'drift_submit_impact':
        return this.toolSubmitImpact(task, role, session, args);
      case 'drift_validate':
        return this.toolValidate(task, role, session, args);
      default:
        return { ok: false, text: `ERROR: Unknown tool ${toolName}` };
    }
  }

  private toolScope(task: Task): ToolResponse {
    const settings = this.deps.settings.get();
    const policy = task.allowDestructive || !settings.requireApprovalForStateChanges
      ? 'State-changing HTTP requests (POST/PUT/PATCH/DELETE) and browser click/press/JS actions are pre-approved for this task. Stay strictly in scope and avoid destructive actions unless required to prove impact.'
      : 'State-changing HTTP requests and browser click/press/JS actions require per-action operator approval. The call will pause until an operator approves or denies it.';
    const data = {
      taskId: task.id,
      kind: task.kind,
      title: task.title,
      status: task.status,
      phase: task.phase,
      scope: task.scope,
      scopeLines: this.scopeFor(task).describe(),
      authorized: task.authorized,
      authorizationNote: task.authorizationNote,
      stateChangingPolicy: policy,
      allowDestructive: task.allowDestructive,
      limits: { maxTurns: task.maxTurns, timeoutSeconds: task.timeoutSeconds, taskMaxTokens: settings.taskMaxTokens ?? 1_000_000, taskMaxCostUsd: settings.taskMaxCostUsd ?? 10, maxSpecialistTurns: settings.maxSpecialistTurns ?? 8, maxSpecialistDepth: settings.maxSpecialistDepth ?? 1 },
      budgetUsage: { tokens: task.tokensIn + task.tokensOut, costUsd: Number(task.cost.toFixed(4)), elapsedSeconds: task.startedAt ? Math.max(0, Math.round((Date.now() - Date.parse(task.startedAt)) / 1000)) : 0 },
      identities: this.deps.identities?.list(task.id).map((x: TaskIdentity) => ({ id: x.id, name: x.name, kind: x.kind, authState: x.authState, role: x.role, tenant: x.tenant })) ?? [],
      oast: this.deps.oast?.summary(task.id) ?? null,
      resource: this.deps.governor?.stats(task.id) ?? null,
      coverage: this.deps.coverage?.summary(task.id) ?? null,
      policy: task.policyId ? (() => { const p = this.deps.policies?.get(task.policyId!); return p ? { id: p.id, status: p.status, sourceType: p.sourceType, sourceUrl: p.sourceUrl, rules: p.rules, retrievedAt: p.retrievedAt, version: p.version } : null; })() : null,
      exploration: this.deps.exploration ? { summary: this.deps.exploration.summary(task.id), open: this.deps.exploration.frontier(task.id).length } : null,
      lifecycle: 'Candidates are internal until independent verification + automatic retest + quality gate promotion.',
    };
    return {
      ok: true,
      text: [
        `TASK ${task.id} — ${task.title}`,
        `Status: ${task.status} | Phase: ${task.phase} | Kind: ${task.kind}`,
        `Authorization: ${task.authorized ? 'ATTESTED' : 'MISSING'} — ${task.authorizationNote}`,
        `Scope (every request is enforced server-side):`,
        ...data.scopeLines.map((l) => `  - ${l}`),
        `State-changing action policy: ${policy}`,
        `Budget: max ${task.maxTurns} turns, ${task.timeoutSeconds}s, tokens ${task.tokensIn + task.tokensOut}/${settings.taskMaxTokens ?? 1_000_000}, cost $${task.cost.toFixed(4)}/$${settings.taskMaxCostUsd ?? 10}.`,
        `Identities: ${(data.identities ?? []).length} configured${(data.identities ?? []).length ? ` (${(data.identities ?? []).map((x: any) => x.name).slice(0, 8).join(', ')})` : ''}.`,
        ...(data.oast ? [`OAST collaborator: ${data.oast.enabled ? 'enabled' : 'disabled'}, ${data.oast.tokens} HTTP token(s)/${data.oast.interactions} interaction(s)/${data.oast.receipts} signed HTTP receipt(s), ${data.oast.dnsTokens ?? 0} DNS token(s)/${data.oast.dnsQueries ?? 0} DNS query(ies)/${data.oast.dnsReceipts ?? 0} signed DNS receipt(s)${data.oast.publicUrlConfigured ? '' : ` (no public URL; callback base ${data.oast.publicBaseUrl}; configure oastPublicUrl for remote targets)`}. Use drift_oast to allocate HTTP/DNS tokens, poll interactions/queries and mint signed receipts.`] : []),
        ...(data.oast?.reachability ? [`OAST reachability: method=${data.oast.reachability.method}, status=${data.oast.reachability.status}, publicUrl=${data.oast.reachability.publicUrl ?? 'none'}${data.oast.reachability.failureReason ? `, reason=${data.oast.reachability.failureReason}` : ''}.`] : []),
        ...(data.oast?.warning ? [`CAPABILITY WARNING: ${data.oast.warning}`] : []),
        ...(this.deps.governor ? (() => { const st = this.deps.governor.stats(task.id); return [`Resource usage: requests ${st.requests}/${st.limits.maxRequestsPerTask}, tool calls ${st.toolCalls}/${st.limits.maxToolCalls}, external tools ${st.externalToolRuns}/${st.limits.maxExternalToolRuns}.`]; })() : []),
        ...(this.deps.coverage ? (() => { const cov = this.deps.coverage.summary(task.id); return [`Coverage so far: ${cov.total} cell(s) across ${cov.byEndpoint.length} endpoint(s); ${cov.gaps.length} endpoint(s) still have gaps. Use drift_test/drift_coverage to record tests and check gaps before drift_finish.`]; })() : []),
        ...(data.policy ? [`Policy ${data.policy.id} status=${data.policy.status} source=${data.policy.sourceType}${data.policy.sourceUrl ? ` (${data.policy.sourceUrl})` : ''}. Policy exclusions override scope and are enforced server-side.`] : ['No verified program policy attached; task scope entries are authoritative and permission must not be inferred from DNS/public accessibility.']),
        ...(data.exploration ? [`Exploration frontier: ${data.exploration.open} open node(s). Use drift_planner to inspect/update hypotheses and avoid duplicate work.`] : []),
        `Finding lifecycle: ${data.lifecycle} Main reportable findings require verification + automatic retest + quality gate.`,
      ].join('\n'),
      data,
    };
  }

  private async toolHttp(task: Task, role: AgentRole, session: AgentSessionInfo, args: Record<string, unknown>, signal?: AbortSignal): Promise<ToolResponse> {
    args = this.applyStoredIdentities(task, args);
    const scope = this.scopeFor(task);
    const ctx: HttpToolContext = {
      taskId: task.id,
      role,
      scope,
      traffic: this.deps.traffic,
      cookieJars: this.cookieJars,
      signal,
      governor: this.deps.governor,
      agentName: session.name || role,
      sessionId: session.id,
      runId: session.runId ?? null,
      toolName: 'drift_http',
      sensitiveHeaders: this.sensitiveHeadersFromArgs(args),
      onScopeViolation: (url, reason) => {
        // Event is emitted below by the not-ok path; avoid duplicate scope_violation records.
        void url; void reason;
      },
    };
    const started = Date.now();
    const res = await executeHttpTool(
      {
        method: args.method ? String(args.method) : 'GET',
        url: String(args.url ?? ''),
        headers: args.headers && typeof args.headers === 'object' ? (args.headers as Record<string, string>) : undefined,
        body: args.body !== undefined && args.body !== null ? String(args.body) : undefined,
        follow_redirects: args.follow_redirects !== false,
        timeout_ms: args.timeout_ms !== undefined ? Number(args.timeout_ms) : undefined,
        insecure_tls: Boolean(args.insecure_tls),
        session: args.session ? String(args.session) : undefined,
      },
      ctx,
    );
    void started;
    if (res.body_truncated && res.decompressed_limit_exceeded) {
      try {
        this.deps.tasks.addEvent(task.id, { type: 'response_limit', level: 'warn', source: role, message: `Decompressed response exceeded configured limit for ${redactUrl(String(args.url ?? ''))}`, data: { tool: 'drift_http', trafficId: res.traffic_id } });
      } catch { /* ignore */ }
    }
    if (!res.ok) {
      const resourceErr = Boolean((res as { resource_limit?: boolean }).resource_limit);
      const scopeErr = Boolean(res.error && /Scope violation|Blocked redirect/.test(res.error));
      if (scopeErr) {
        const ev = this.deps.tasks.addEvent(task.id, { type: 'scope_violation', level: 'warn', source: role, message: `Blocked out-of-scope HTTP action: ${res.error}`, data: { tool: 'drift_http', reason: res.error, trafficIds: res.traffic_ids } });
        this.deps.bus.emit('task.event', { taskId: task.id, event: ev });
      }
      return {
        ok: false,
        text: `${resourceErr ? 'RESOURCE LIMIT — ' : scopeErr ? 'SCOPE VIOLATION — action blocked and logged: ' : 'ERROR: '}${res.error}${res.traffic_id ? `\nTraffic-ID: ${res.traffic_id}` : ''}`,
        data: scopeErr ? { ...res, scopeViolation: true } : res,
        error: res.error,
      };
    }
    try {
      const finalUrl = res.final_url ?? String(args.url ?? '');
      const ingested = this.deps.assets.ingestUrl(task.projectId, task.id, finalUrl, `http:${role}`, { method: String(args.method ?? 'GET').toUpperCase(), status: res.status ?? null });
      const u = new URL(finalUrl);
      this.deps.coverage?.upsert({ taskId: task.id, runId: session.runId ?? null, endpoint: u.pathname, method: String(args.method ?? 'GET').toUpperCase(), vulnClass: 'http', identity: session.name || role, status: 'tested', result: `http-${res.status ?? 'err'}`, notes: `HTTP capture ${res.traffic_id ?? ''}`, evidenceTrafficIds: res.traffic_id ? [res.traffic_id] : [] });
      if (ingested.endpoint && ingested.endpoint.firstSeen === ingested.endpoint.lastSeen) {
        this.applyPlannerTrigger(task, 'new_endpoint', { endpoint: finalUrl, source: `http:${role}` }, role === 'specialist' ? `specialist:${session.name || 'general'}` : role);
      }
    } catch { /* asset/coverage ingestion is best effort */ }
    const headers: Record<string, string> = {};
    for (const [k, v] of Object.entries(res.headers ?? {})) headers[k] = v;
    const body = res.body ?? '';
    const bodyLimit = 60000;
    const bodyText = truncate(body, bodyLimit);
    const req = res.request;
    const text = [
      `HTTP ${res.status} ${res.status_text ?? ''}`.trim(),
      `URL: ${res.final_url ?? args.url}`,
      `Traffic-ID: ${res.traffic_id}`,
      `Duration: ${res.duration_ms}ms | Body bytes: ${res.body_bytes}${res.body_truncated ? ' (stored capture truncated at 512KB)' : ''}`,
      ...(res.redirect_chain?.length ? [`Redirects: ${res.redirect_chain.map((r) => `${r.status} -> ${r.location}`).join(' | ')}`] : []),
      ...(req ? [`Request sent: ${req.method} ${req.url}`, ...(req.body ? [`Request body preview: ${truncate(String(req.body), 1000)}`] : [])] : []),
      'Response headers:',
      ...Object.entries(headers).map(([k, v]) => `${k}: ${v}`),
      '',
      'Response body:',
      bodyText || '(empty)',
      '',
      'Use the Traffic-ID above as evidence when saving findings.',
    ].join('\n');
    return { ok: true, text, data: { ...res, request: req, body: truncate(body, 20000) } };
  }

  private async toolBrowser(task: Task, role: AgentRole, session: AgentSessionInfo, args: Record<string, unknown>): Promise<ToolResponse> {
    const scope = this.scopeFor(task);
    const sourceLabel = role === 'specialist' ? `specialist:${session.name || 'general'}` : role;
    const result = await this.deps.browser.execute(task.id, sourceLabel, scope, args, {
      agentName: session.name || role,
      sessionId: session.id,
      runId: session.runId ?? null,
      onBlocked: (url, reason) => {
        const ev = this.deps.tasks.addEvent(task.id, { type: 'scope_violation', level: 'warn', source: sourceLabel, message: `Browser blocked out-of-scope request: ${redactUrl(url)} — ${reason}`, data: { tool: 'drift_browser', url: redactUrl(url), reason } });
        this.deps.bus.emit('task.event', { taskId: task.id, event: ev });
      },
    });
    if (!result.ok) {
      const scopeErr = /Scope violation|scope/i.test(result.error ?? '');
      return { ok: false, text: `${scopeErr ? 'SCOPE VIOLATION — ' : 'ERROR: '}${result.error}`, data: scopeErr ? { ...(result.data ?? {}), scopeViolation: true } : result.data, error: result.error };
    }
    try {
      const visited = (result.data as Record<string, unknown> | undefined)?.url;
      if (typeof visited === 'string' && visited.startsWith('http')) {
        const ingested = this.deps.assets.ingestUrl(task.projectId, task.id, visited, `browser:${sourceLabel}`);
        if (ingested.endpoint && ingested.endpoint.firstSeen === ingested.endpoint.lastSeen) this.applyPlannerTrigger(task, 'new_asset', { endpoint: visited, source: `browser:${sourceLabel}` }, sourceLabel);
      }
    } catch { /* ignore */ }
    if (result.artifact) {
      const ev = this.deps.tasks.addEvent(task.id, { type: 'artifact_created', level: 'info', source: sourceLabel, message: `Screenshot artifact ${result.artifact.id} (${result.artifact.size} bytes)`, data: { artifactId: result.artifact.id, role: sourceLabel } });
      this.deps.bus.emit('task.event', { taskId: task.id, event: ev });
    }
    const text = `Browser ${result.action} OK\n${clipJson(result.data, 30000)}${result.artifact ? `\nArtifact-ID: ${result.artifact.id} (screenshot)` : ''}`;
    return { ok: true, text, data: result.data };
  }

  private endpointPath(raw: unknown, base?: unknown): string {
    const value = String(raw ?? '').trim();
    if (!value) return '/';
    try { const u = new URL(value, typeof base === 'string' && base ? base : 'http://local.invalid'); return (u.pathname || '/').replace(/%7B/gi, '{').replace(/%7D/gi, '}'); } catch { return value.split('?')[0] ?? value; }
  }

  /** Ingest structured OpenAPI/GraphQL/crawl/JS/API-inventory parameters into the coverage parameter inventory. */
  private ingestReconCoverageParameters(task: Task, action: string, args: Record<string, unknown>, data: Record<string, any>): void {
    if (!this.deps.coverage || !data) return;
    try {
      const ingest = (endpoint: string, method: string, params: Array<string | { name: string; location?: string; required?: boolean; notes?: string; metadata?: Record<string, unknown> }>, source: string) => {
        const cleaned = params.filter((p) => (typeof p === 'string' ? p.trim() : String(p?.name ?? '').trim())).slice(0, 500);
        if (cleaned.length) this.deps.coverage!.ingestParameters(task.id, { endpoint, method, parameters: cleaned, source });
      };
      const mapLocation = (inValue: unknown): string => {
        const v = String(inValue ?? '').toLowerCase();
        if (v === 'query') return 'query';
        if (v === 'path') return 'path';
        if (v === 'header') return 'header';
        if (v === 'cookie') return 'cookie';
        if (v === 'formdata' || v === 'form') return 'form';
        if (v === 'body') return 'json';
        return 'query';
      };
      if (action === 'openapi') {
        const base = data.baseUrl || args.url;
        for (const op of Array.isArray(data.operations) ? data.operations.slice(0, 500) : []) {
          const endpoint = this.endpointPath(op.path, base);
          const method = String(op.method ?? 'GET').toUpperCase();
          const params: Array<{ name: string; location?: string; required?: boolean; metadata?: Record<string, unknown> }> = [];
          for (const raw of Array.isArray(op.parameters) ? op.parameters : []) {
            if (typeof raw === 'string') params.push({ name: raw, location: method === 'GET' ? 'query' : 'json' });
            else if (raw && raw.name) params.push({ name: String(raw.name), location: mapLocation(raw.in), required: Boolean(raw.required), metadata: { source: 'openapi', schema: raw.schema ?? null } });
          }
          const bodyLoc = (Array.isArray(op.requestBodyContentTypes) ? op.requestBodyContentTypes : []).some((ct: unknown) => /form-urlencoded|multipart\/form-data/i.test(String(ct))) ? 'form' : 'json';
          for (const field of Array.isArray(op.requestBodyFields) ? op.requestBodyFields : []) params.push({ name: String(field), location: bodyLoc, metadata: { source: 'openapi', requestBody: true } });
          ingest(endpoint, method, params, 'openapi');
        }
        // Older/alternate endpoint shape without operations: endpoints[].parameters are names without locations.
        if (!Array.isArray(data.operations) || data.operations.length === 0) {
          for (const ep of Array.isArray(data.endpoints) ? data.endpoints.slice(0, 500) : []) {
            const endpoint = this.endpointPath(ep.rawPath ?? ep.path, base);
            for (const method of Array.isArray(ep.methods) ? ep.methods : ['GET']) {
              ingest(endpoint, String(method).toUpperCase(), (Array.isArray(ep.parameters) ? ep.parameters : []).map((x: unknown) => String(x)).map((name: string) => ({ name, location: String(method).toUpperCase() === 'GET' ? 'query' : 'json', metadata: { source: 'openapi' } })), 'openapi');
            }
          }
        }
      } else if (action === 'graphql' && data.found && data.endpoint) {
        const endpoint = this.endpointPath(data.endpoint, args.url);
        const fields = [
          ...(Array.isArray(data.queries) ? data.queries.map((f: any) => ({ ...f, operationType: 'query' })) : []),
          ...(Array.isArray(data.mutations) ? data.mutations.map((f: any) => ({ ...f, operationType: 'mutation' })) : []),
          ...(Array.isArray(data.subscriptions) ? data.subscriptions.map((f: any) => ({ ...f, operationType: 'subscription' })) : []),
        ];
        const params: Array<{ name: string; location?: string; required?: boolean; metadata?: Record<string, unknown> }> = [];
        for (const f of fields.slice(0, 300)) {
          const name = String(f?.name ?? '').trim();
          if (!name) continue;
          params.push({ name, location: 'graphql', metadata: { source: 'graphql', operationType: f.operationType, field: name, returnType: f.returnType ?? null, args: f.args ?? [] } });
          for (const argRaw of Array.isArray(f.args) ? f.args : []) {
            const arg = typeof argRaw === 'string' ? { name: argRaw } : argRaw;
            const argName = String((arg as any)?.name ?? '').trim();
            if (argName) params.push({ name: `${name}.${argName}`, location: 'graphql', metadata: { source: 'graphql', operationType: f.operationType, field: name, argument: argName, argType: (arg as any)?.type ?? (arg as any)?.argType ?? null } });
          }
        }
        ingest(endpoint, 'POST', params, 'graphql');
      } else if (action === 'api_inventory') {
        for (const ep of Array.isArray(data.endpoints) ? data.endpoints.slice(0, 300) : []) {
          const endpoint = this.endpointPath(ep.endpoint, data.url || args.url);
          const methods = Array.isArray(ep.methods) && ep.methods.length ? ep.methods : ['GET'];
          const names = Array.isArray(ep.parameters) ? ep.parameters : [];
          for (const method of methods) ingest(endpoint, String(method).toUpperCase(), names.map((p: any) => typeof p === 'string' ? { name: p, location: String(method).toUpperCase() === 'GET' ? 'query' : 'json', metadata: { source: ep.kind ?? 'api_inventory' } } : p), 'api_inventory');
        }
      } else if (action === 'crawl') {
        for (const form of Array.isArray(data.forms) ? data.forms.slice(0, 100) : []) {
          const endpoint = this.endpointPath(form.action, data.url || args.url);
          const method = String(form.method ?? 'GET').toUpperCase();
          const params = (Array.isArray(form.inputs) ? form.inputs : []).filter((i: any) => i?.name).map((i: any) => ({ name: String(i.name), location: String(i.type ?? '').toLowerCase() === 'hidden' ? (method === 'GET' ? 'query' : 'form') : (method === 'GET' ? 'query' : 'form'), metadata: { source: 'html-form', inputType: i.type ?? null } }));
          ingest(endpoint, method, params, 'html-form');
        }
        for (const p of Array.isArray(data.parameters) ? data.parameters.slice(0, 500) : []) {
          if (!p?.name) continue;
          const endpoint = this.endpointPath(p.endpoint, data.url || args.url);
          const loc = String(p.kind ?? p.source ?? '').toLowerCase();
          const location = /body|form/.test(loc) ? (String(p.kind ?? '').toLowerCase() === 'form' ? 'query' : 'form') : /path/.test(loc) ? 'path' : /header/.test(loc) ? 'header' : 'query';
          ingest(endpoint, /body|form/.test(loc) ? 'POST' : 'GET', [{ name: String(p.name), location, metadata: { source: p.source ?? 'crawl', kind: p.kind ?? null } }], 'crawl');
        }
        for (const link of Array.isArray(data.links) ? data.links.slice(0, 300) : []) {
          try {
            const u = new URL(String(link), data.url || args.url);
            if (!u.search) continue;
            ingest(u.pathname, 'GET', [...u.searchParams.keys()].map((name) => ({ name, location: 'query', metadata: { source: 'crawl-link' } })), 'crawl');
          } catch { /* ignore */ }
        }
      } else if (action === 'js_analysis') {
        const base = data.scriptsScanned?.[0]?.url || args.url;
        for (const ep of Array.isArray(data.endpoints) ? data.endpoints.slice(0, 300) : []) {
          const endpoint = this.endpointPath(ep.endpoint, base);
          const names = Array.isArray(ep.parameterHints) ? ep.parameterHints : [];
          for (const method of Array.isArray(ep.methods) && ep.methods.length ? ep.methods : ['GET']) ingest(endpoint, String(method).toUpperCase(), names.map((p: any) => ({ name: String(p), location: String(method).toUpperCase() === 'GET' ? 'query' : 'json', metadata: { source: 'javascript' } })), 'javascript');
        }
      } else if (action === 'parameters') {
        for (const p of Array.isArray(data.parameters) ? data.parameters.slice(0, 500) : []) {
          if (!p?.name) continue;
          const endpoint = this.endpointPath(p.endpoint, data.url || args.url);
          const loc = String(p.kind ?? p.source ?? '').toLowerCase();
          ingest(endpoint, /form|body/.test(loc) ? 'POST' : 'GET', [{ name: String(p.name), location: /form|body/.test(loc) ? 'form' : /path/.test(loc) ? 'path' : 'query', metadata: { source: p.source ?? 'recon_parameters', kind: p.kind ?? null } }], 'recon_parameters');
        }
      }
    } catch { /* parameter ingestion is best effort and must not fail recon */ }
  }

  private async toolRecon(task: Task, role: AgentRole, session: AgentSessionInfo, args: Record<string, unknown>, signal?: AbortSignal): Promise<ToolResponse> {
    const action = String(args.action ?? '').trim();
    if (!action) return { ok: false, text: 'ERROR: action is required (dns, tls, ports, subdomains, subdomain_takeover, mcp_discover, fingerprint, robots, security_headers, cors, methods, sensitive_paths, crawl, js_analysis, openapi, graphql, jwt_analyze, content_discovery, parameters, auth_surface, api_inventory, playbook).' };
    const appSettings = this.deps.settings.get();
    const discoveryMax = Math.max(1, Math.round(Number(appSettings.discoveryMaxRequests ?? 80) || 80));
    const freshTask = this.deps.tasks.get(task.id) ?? task;
    const discoveryUsed = Math.max(0, Math.floor(Number(freshTask.runState?.discoveryActionsUsed ?? 0) || 0));
    if (discoveryUsed >= discoveryMax) {
      const ev = this.deps.tasks.addEvent(task.id, { type: 'discovery_budget_exhausted', level: 'warn', source: session.name || role, message: `Discovery budget exhausted (${discoveryUsed}/${discoveryMax}) for recon action "${action}"`, data: { action, used: discoveryUsed, max: discoveryMax } });
      this.deps.bus.emit('task.event', { taskId: task.id, event: ev });
      return { ok: false, text: `ERROR: discovery action budget exhausted (${discoveryUsed}/${discoveryMax}). Use existing discovered assets/coverage and focus on targeted testing, or explicitly waive remaining discovery work; do not repeat broad recon.`, data: { discoveryBudget: { used: discoveryUsed, max: discoveryMax, remaining: 0 } } };
    }
    this.deps.tasks.update(task.id, { runState: { ...(freshTask.runState ?? {}), discoveryActionsUsed: discoveryUsed + 1, discoveryBudgetMax: discoveryMax } });
    if (discoveryUsed + 1 === discoveryMax) {
      const ev = this.deps.tasks.addEvent(task.id, { type: 'discovery_budget_warning', level: 'warn', source: session.name || role, message: `Discovery budget reached (${discoveryUsed + 1}/${discoveryMax}); further recon calls will be blocked`, data: { used: discoveryUsed + 1, max: discoveryMax, action } });
      this.deps.bus.emit('task.event', { taskId: task.id, event: ev });
    }
    const effectiveArgs: Record<string, unknown> = { ...args };
    if (action === 'crawl') {
      const maxDepth = Math.min(4, Math.max(1, Number(appSettings.discoveryMaxDepth ?? 3) || 3));
      const requestedDepth = Number(effectiveArgs.depth ?? 2) || 2;
      effectiveArgs.depth = Math.min(requestedDepth, maxDepth);
    }
    const scope = this.scopeFor(task);
    const ctx = {
      taskId: task.id,
      role,
      scope,
      traffic: this.deps.traffic,
      cookieJars: this.cookieJars,
      signal,
      governor: this.deps.governor,
      agentName: session.name || role,
      sessionId: session.id,
      runId: session.runId ?? null,
      toolName: 'drift_recon',
      tasks: this.deps.tasks,
      onScopeViolation: (url: string, reason: string) => {
        void url; void reason;
      },
    };
    let result: Record<string, unknown>;
    if (action === 'playbook') {
      const name = String(args.name ?? '').trim();
      if (!name) return { ok: false, text: 'ERROR: name is required for action "playbook" (web-recon, api-recon, tls-audit).' };
      result = await runPlaybook(name, args, ctx);
    } else {
      result = await reconAction(action, effectiveArgs, ctx);
    }
    if (result && (result as Record<string, unknown>).ok === false && /Scope violation|Blocked redirect|Out of scope/i.test(String((result as Record<string, unknown>).error ?? ''))) {
      return this.scopeError(task.id, role, 'drift_recon', String((result as Record<string, unknown>).error));
    }
    try {
      this.deps.assets.ingestRecon(task.projectId, task.id, action, effectiveArgs, result as Record<string, any>, `recon:${role}`);
      this.ingestReconCoverageParameters(task, action, effectiveArgs, result as Record<string, any>);
      const r = result as Record<string, any>;
      const discovered: string[] = [];
      for (const u of [r.url, r.endpoint, args.url]) if (typeof u === 'string' && /^https?:\/\//i.test(u)) discovered.push(u);
      for (const ep of Array.isArray(r.endpoints) ? r.endpoints.slice(0, 8) : []) {
        const e = typeof ep === 'string' ? ep : ep?.endpoint;
        if (typeof e === 'string' && e) { try { discovered.push(new URL(e, r.url || args.url || task.target).toString()); } catch { /* ignore */ } }
      }
      if (discovered.length) this.applyPlannerTrigger(task, 'new_asset', { endpoint: discovered[0], endpoints: [...new Set(discovered)].slice(0, 8), source: `recon:${action}` }, role === 'specialist' ? `specialist:${session.name || 'general'}` : role);
    } catch { /* ignore */ }
    const text = `Recon action "${action}" completed.\n${clipJson(result, 50000)}`;
    return { ok: true, text, data: result };
  }

  private toolTraffic(task: Task, args: Record<string, unknown>): ToolResponse {
    const action = String(args.action ?? 'list');
    if (action === 'get') {
      const id = String(args.id ?? '');
      const t = this.deps.traffic.get(id);
      if (!t || t.taskId !== task.id) return { ok: false, text: `ERROR: Traffic ${id} not found for this task.` };
      const text = [
        `Traffic ${t.id} — ${t.method} ${t.url} — status ${t.status ?? 'ERR'} (${t.durationMs}ms) — role ${t.role}`,
        ...(t.error ? [`Error: ${t.error}`] : []),
        'Request headers:', ...Object.entries(t.requestHeaders).map(([k, v]) => `  ${k}: ${v}`),
        ...(t.requestBody ? ['Request body:', truncate(t.requestBody, 8000)] : []),
        'Response headers:', ...Object.entries(t.responseHeaders).map(([k, v]) => `  ${k}: ${v}`),
        ...(t.responseBody ? ['Response body:', truncate(t.responseBody, 15000)] : []),
        '(Sensitive header values are redacted in stored traffic. Request bodies are stored as sent.)',
      ].join('\n');
      return { ok: true, text, data: t };
    }
    if (action === 'list') {
      const rows = this.deps.traffic.list(task.id, { limit: Number(args.limit ?? 50), search: args.search ? String(args.search) : undefined, method: args.method ? String(args.method) : undefined, status: args.status !== undefined ? Number(args.status) : undefined });
      const compact = rows.map((t) => ({ id: t.id, method: t.method, url: t.url, status: t.status, durationMs: t.durationMs, role: t.role, ts: t.ts, error: t.error }));
      return { ok: true, text: clipJson(compact, 20000), data: compact };
    }
    return { ok: false, text: 'ERROR: action must be "list" or "get".' };
  }

  private taskFindings(task: Task): Finding[] {
    return this.deps.findings.list({ taskId: task.id, limit: 200 });
  }

  private toolListFindings(task: Task): ToolResponse {
    const findings = this.taskFindings(task).map((f) => ({ id: f.id, title: f.title, category: f.category, severity: f.severity, verificationStatus: f.verificationStatus, duplicateOf: f.duplicateOf, endpoint: f.endpoint, method: f.method }));
    return { ok: true, text: findings.length ? clipJson(findings, 20000) : 'No findings have been recorded for this task yet.', data: findings };
  }

  private toolGetFinding(task: Task, args: Record<string, unknown>): ToolResponse {
    const id = String(args.id ?? '');
    const f = this.resolveTaskFinding(task, id);
    if (!f) return { ok: false, text: `ERROR: Finding ${id} not found for this task.` };
    const data = {
      id: f.id,
      title: f.title,
      category: f.category,
      severity: f.severity,
      confidence: f.confidence,
      verificationStatus: f.verificationStatus,
      status: f.status,
      retestState: f.retestState,
      endpoint: f.endpoint,
      method: f.method,
      parameter: f.parameter,
      description: f.description,
      impact: f.impact,
      remediation: f.remediation,
      cvssVector: f.cvssVector,
      cvssScore: f.cvssScore,
      reproductionSteps: f.reproductionSteps,
      request: f.request,
      response: f.response,
      evidence: f.evidence.map((e) => ({ id: e.id, kind: e.kind, title: e.title, trafficId: e.trafficId, artifactId: e.artifactId, content: e.contentText ? truncate(e.contentText, 12000) : null, traffic: e.traffic ? { id: e.traffic.id, method: e.traffic.method, url: e.traffic.url, status: e.traffic.status, requestHeaders: e.traffic.requestHeaders, requestBody: e.traffic.requestBody ? truncate(e.traffic.requestBody, 4000) : null, responseHeaders: e.traffic.responseHeaders, responseBody: e.traffic.responseBody ? truncate(e.traffic.responseBody, 6000) : null } : null })),
      verifications: f.verifications,
      retests: f.retests,
    };
    return { ok: true, text: clipJson(data, 55000), data };
  }

  private resolveTaskFinding(task: Task, idOrPrefix: string): Finding | undefined {
    let f: Finding | undefined;
    if (idOrPrefix) {
      f = this.deps.findings.resolve(idOrPrefix, true);
    } else if (task.kind === 'retest' && task.findingId) {
      f = this.deps.findings.get(task.findingId);
    } else {
      const list = this.taskFindings(task);
      if (list.length === 1) f = this.deps.findings.get(list[0].id);
    }
    if (!f) return undefined;
    if (task.kind === 'retest') return task.findingId === f.id ? f : undefined;
    return f.taskId === task.id ? f : undefined;
  }

  private toolSaveFinding(task: Task, role: AgentRole, args: Record<string, unknown>, agentName = '', session?: AgentSessionInfo): ToolResponse {
    if (role !== 'assessment' && role !== 'specialist') return { ok: false, text: 'ERROR: only assessment and specialist agents can save findings.' };
    const title = String(args.title ?? '').trim();
    const category = String(args.category ?? 'other').trim().toLowerCase().replace(/[^a-z0-9_]/g, '_').slice(0, 40) || 'other';
    if (!FINDING_CATEGORIES.includes(category as (typeof FINDING_CATEGORIES)[number])) {
      return { ok: false, text: `ERROR: category "${category}" is not recognised. Use one of: ${FINDING_CATEGORIES.join(', ')}.` };
    }
    const severity = String(args.severity ?? '').toLowerCase() as Severity;
    const confidence = (String(args.confidence ?? 'medium').toLowerCase() || 'medium') as Confidence;
    const description = String(args.description ?? '').trim();
    const endpoint = String(args.endpoint ?? '').trim();
    const method = String(args.method ?? 'GET').toUpperCase();
    const parameter = String(args.parameter ?? '').trim();
    if (title.length < 4) return { ok: false, text: 'ERROR: title must be at least 4 characters.' };
    if (!SEVERITIES.includes(severity)) return { ok: false, text: `ERROR: severity must be one of: ${SEVERITIES.join(', ')}.` };
    if (!CONFIDENCES.includes(confidence)) return { ok: false, text: 'ERROR: confidence must be high, medium or low.' };
    if (description.length < 15) return { ok: false, text: 'ERROR: description must explain the issue (at least 15 characters).' };
    if (!endpoint) return { ok: false, text: 'ERROR: endpoint (affected URL/asset) is required.' };
    const steps = stringArray(args.reproduction_steps ?? args.reproductionSteps);
    if (!steps.length) return { ok: false, text: 'ERROR: at least one reproduction step is required.' };
    const rawEvidence = args.evidence;
    if (!Array.isArray(rawEvidence) || rawEvidence.length === 0) return { ok: false, text: 'ERROR: at least one supporting evidence item is required (traffic id, artifact id, or note).' };
    const cvssScoreRaw = args.cvss_score ?? args.cvssScore;
    let cvssScore: number | null = null;
    if (cvssScoreRaw !== undefined && cvssScoreRaw !== null && cvssScoreRaw !== '') {
      cvssScore = Number(cvssScoreRaw);
      if (!Number.isFinite(cvssScore) || cvssScore < 0 || cvssScore > 10) return { ok: false, text: 'ERROR: cvss_score must be between 0 and 10.' };
    }
    try {
      const evidenceRows: FindingEvidence[] = [];
      const pending: Array<{ kind: FindingEvidence['kind']; title: string; contentType: string; trafficId: string | null; artifactId: string | null; contentText: string | null; filePath: string | null; sha256: string; size: number }> = [];
      for (const item of rawEvidence.slice(0, 25)) {
        if (typeof item === 'string') {
          if (item.startsWith('trf_')) {
            const t = this.deps.traffic.get(item);
            if (!t || t.taskId !== task.id) return { ok: false, text: `ERROR: evidence traffic ${item} does not belong to this task.` };
            pending.push({ kind: 'traffic', title: `HTTP ${t.status ?? 'ERR'} ${t.method} ${redactUrl(t.url)}`, contentType: 'text/plain', trafficId: t.id, artifactId: null, contentText: null, filePath: null, sha256: sha256(formatTrafficEvidence(t)), size: formatTrafficEvidence(t).length });
          } else {
            pending.push({ kind: 'note', title: 'Evidence note', contentType: 'text/plain', trafficId: null, artifactId: null, contentText: item, filePath: null, sha256: sha256(item), size: Buffer.byteLength(item) });
          }
          continue;
        }
        if (!item || typeof item !== 'object') continue;
        const e = item as Record<string, unknown>;
        const type = String(e.type ?? (e.traffic_id || e.trafficId ? 'traffic' : e.artifact_id || e.artifactId ? 'artifact' : 'note')).toLowerCase();
        if (type === 'traffic') {
          const tid = String(e.id ?? e.traffic_id ?? e.trafficId ?? '');
          const t = this.deps.traffic.get(tid);
          if (!t || t.taskId !== task.id) return { ok: false, text: `ERROR: evidence traffic ${tid} does not belong to this task. Capture it with drift_http first.` };
          const formatted = formatTrafficEvidence(t);
          pending.push({ kind: 'traffic', title: String(e.title ?? `HTTP ${t.status ?? 'ERR'} ${t.method} ${redactUrl(t.url)}`).slice(0, 200), contentType: 'text/plain', trafficId: t.id, artifactId: null, contentText: null, filePath: null, sha256: sha256(formatted), size: Buffer.byteLength(formatted) });
        } else if (type === 'artifact' || type === 'screenshot') {
          const aid = String(e.id ?? e.artifact_id ?? e.artifactId ?? '');
          const a = this.deps.tasks.getArtifactRow(aid);
          if (!a || a.task_id !== task.id) return { ok: false, text: `ERROR: evidence artifact ${aid} does not belong to this task.` };
          const oastProblem = this.oastReceiptProblemForArtifact(a);
          if (oastProblem) return { ok: false, text: `ERROR: ${oastProblem}` };
          pending.push({ kind: 'screenshot', title: String(e.title ?? a.title).slice(0, 200), contentType: a.content_type, trafficId: null, artifactId: a.id, contentText: null, filePath: a.file_path, sha256: a.sha256, size: Number(a.size) });
        } else if (type === 'note') {
          const content = String(e.content ?? e.text ?? '').trim();
          if (!content) return { ok: false, text: 'ERROR: note evidence requires non-empty content.' };
          pending.push({ kind: 'note', title: String(e.title ?? 'Analyst note').slice(0, 200), contentType: 'text/plain', trafficId: null, artifactId: null, contentText: content, filePath: null, sha256: sha256(content), size: Buffer.byteLength(content) });
        } else {
          return { ok: false, text: `ERROR: unknown evidence type "${type}". Use traffic, artifact or note.` };
        }
      }
      if (!pending.length) return { ok: false, text: 'ERROR: no valid evidence items were provided.' };
      if (!pending.some((p) => p.kind === 'traffic' || p.kind === 'screenshot')) {
        return { ok: false, text: 'ERROR: at least one machine-verifiable evidence item is required (traffic_id from drift_http/drift_test/recon or artifact_id from drift_browser). Free-text notes may supplement but cannot replace captured traffic/artifact evidence.' };
      }
      let request: Record<string, unknown> | null = null;
      let response: Record<string, unknown> | null = null;
      const primary = pending.find((p) => p.kind === 'traffic' && p.trafficId);
      if (primary?.trafficId) {
        const t = this.deps.traffic.get(primary.trafficId)!;
        request = { method: t.method, url: t.url, headers: t.requestHeaders, body: t.requestBody ? truncate(t.requestBody, 20000) : null };
        response = { status: t.status, headers: t.responseHeaders, body: t.responseBody ? truncate(t.responseBody, 30000) : null };
      }
      const finding = this.deps.findings.create({
        taskId: task.id,
        projectId: task.projectId,
        title: title.slice(0, 240),
        category,
        severity,
        confidence,
        description,
        impact: String(args.impact ?? '').trim(),
        remediation: String(args.remediation ?? '').trim(),
        endpoint,
        method,
        parameter,
        cvssVector: String(args.cvss_vector ?? args.cvssVector ?? ''),
        cvssScore,
        reproductionSteps: steps,
        request,
        response,
        source: role === 'specialist' ? `specialist:${agentName || 'general'}` : 'agent',
      });
      const provenance = {
        producerRole: role === 'specialist' ? `specialist:${agentName || 'general'}` : role,
        agentName: agentName || role,
        sessionId: session?.id ?? null,
        runId: session?.runId ?? null,
        toolName: 'drift_save_finding',
        capturedAt: nowIso(),
        source: role === 'specialist' ? `specialist:${agentName || 'general'}` : 'assessment',
      };
      for (const p of pending) {
        const tr = p.trafficId ? this.deps.traffic.get(p.trafficId) : undefined;
        const ar = p.artifactId ? this.deps.tasks.getArtifactRow(p.artifactId) : undefined;
        evidenceRows.push(
          this.deps.findings.addEvidence(finding.id, task.id, {
            kind: p.kind,
            title: p.title,
            contentType: p.contentType,
            trafficId: p.trafficId,
            artifactId: p.artifactId,
            contentText: p.contentText,
            filePath: p.filePath,
            sha256: p.sha256,
            size: p.size,
            provenance: {
              ...provenance,
              capturedAt: tr?.ts ?? ar?.created_at ?? provenance.capturedAt,
              sourceTool: tr?.toolName || (ar ? 'drift_browser' : 'drift_save_finding'),
              sourceSessionId: tr?.sessionId ?? ar?.session_id ?? null,
              sourceRunId: tr?.runId ?? ar?.run_id ?? null,
              sourceAgent: tr?.agentName ?? ar?.agent_name ?? agentName,
            },
          }),
        );
      }
      const row = this.findRow(finding.id);
      const existing = row ? this.deps.findings.findExactDuplicate(row) : undefined;
      let duplicateOf: string | null = null;
      if (existing) {
        duplicateOf = existing.id;
        this.deps.findings.update(finding.id, { duplicateOf });
      }
      const candidates = row ? this.deps.findings.duplicateCandidates(row).map((c) => c.id) : [];
      try {
        this.deps.assets.ingestUrl(task.projectId, task.id, endpoint, `finding:${role}`, { method, category, findingId: finding.id });
        this.deps.knowledge.upsert({ projectId: task.projectId, taskId: task.id, category: 'finding', key: `finding:${finding.id}`, title, content: `${description}\nEndpoint: ${method} ${endpoint}${parameter ? ` (${parameter})` : ''}\nSeverity: ${severity}\nVerification: pending`, tags: ['finding', category, severity], confidence, source: role === 'specialist' ? `specialist:${agentName || 'general'}` : 'assessment' });
        const epPath = (() => { try { return new URL(endpoint).pathname; } catch { return endpoint; } })();
        this.deps.coverage?.upsert({ taskId: task.id, runId: session?.runId ?? null, endpoint: epPath, method, vulnClass: category, identity: role === 'specialist' ? `specialist:${agentName}` : 'assessment', status: 'candidate', result: `finding:${finding.id}`, notes: title.slice(0, 200), evidenceTrafficIds: pending.map((p) => p.trafficId).filter((x): x is string => Boolean(x)) });
      } catch { /* best effort */ }
      const eventSource = role === 'specialist' ? 'specialist' : role;
      const ev = this.deps.tasks.addEvent(task.id, {
        type: 'finding_created',
        level: 'success',
        source: eventSource,
        message: `Candidate saved${role === 'specialist' ? ` by specialist "${agentName || 'general'}"` : ''}: [${severity.toUpperCase()}] ${title} (${finding.id})`,
        data: { findingId: finding.id, severity, verificationStatus: 'pending', duplicateOf, evidenceCount: evidenceRows.length, agent: agentName || role },
      });
      this.deps.bus.emit('task.event', { taskId: task.id, event: ev });
      this.deps.bus.emit('finding.created', { findingId: finding.id, taskId: task.id, projectId: task.projectId, severity });
      const updated = this.deps.findings.get(finding.id)!;
      this.deps.bus.emit('finding.updated', { findingId: finding.id, taskId: task.id, projectId: task.projectId });
      this.applyPlannerTrigger(task, 'candidate_created', { findingId: finding.id, endpoint, category, title, severity, duplicateOf }, eventSource);
      const text = [
        `Finding saved: ${finding.id}`,
        `Severity: ${severity} | Verification: pending independent verification | Evidence items: ${evidenceRows.length}`,
        duplicateOf ? `POSSIBLE DUPLICATE: an existing finding with the same fingerprint already exists (${duplicateOf}). This finding was linked as duplicate_of ${duplicateOf}; verification will still run.` : 'No exact duplicate fingerprint found in this project.',
        candidates.length ? `Similar findings: ${candidates.join(', ')}` : '',
        role === 'specialist' ? 'Finding saved. Continue your focused assignment or finish with your structured summary; the assessment lead integrates your work and the independent verifier decides verdicts.' : 'Continue testing other hypotheses, then call drift_finish. Do not claim the finding is confirmed yourself — the independent verifier decides.',
      ].filter(Boolean).join('\n');
      return { ok: true, text, data: { findingId: finding.id, duplicateOf, possibleDuplicates: candidates, finding: updated } };
    } catch (err) {
      return { ok: false, text: `ERROR: could not save finding: ${(err as Error).message}` };
    }
  }

  private findRow(findingId: string): import('../repositories/findings.js').FindingRow | undefined {
    return this.deps.findings.getRow(findingId);
  }

  private toolUpdateFinding(task: Task, role: AgentRole, args: Record<string, unknown>, _session?: AgentSessionInfo): ToolResponse {
    if (role !== 'assessment' && role !== 'specialist') return { ok: false, text: 'ERROR: only assessment and specialist agents can update findings.' };
    const id = String(args.id ?? args.finding_id ?? '');
    const f = this.resolveTaskFinding(task, id);
    if (!f) return { ok: false, text: `ERROR: finding ${id} not found for this task.` };
    const patch: Parameters<FindingRepo['update']>[1] = {};
    if (args.title !== undefined) patch.title = String(args.title).slice(0, 240);
    if (args.category !== undefined) {
      const cat = String(args.category).trim().toLowerCase().replace(/[^a-z0-9_]/g, '_').slice(0, 40);
      if (!FINDING_CATEGORIES.includes(cat as (typeof FINDING_CATEGORIES)[number])) return { ok: false, text: `ERROR: category must be one of: ${FINDING_CATEGORIES.join(', ')}` };
      patch.category = cat;
    }
    if (args.description !== undefined) patch.description = String(args.description);
    if (args.impact !== undefined) patch.impact = String(args.impact);
    if (args.remediation !== undefined) patch.remediation = String(args.remediation);
    if (args.severity !== undefined) {
      const sev = String(args.severity).toLowerCase() as Severity;
      if (!SEVERITIES.includes(sev)) return { ok: false, text: `ERROR: severity must be one of ${SEVERITIES.join(', ')}` };
      patch.severity = sev;
    }
    if (args.confidence !== undefined) {
      const c = String(args.confidence).toLowerCase() as Confidence;
      if (!CONFIDENCES.includes(c)) return { ok: false, text: 'ERROR: confidence must be high, medium or low' };
      patch.confidence = c;
    }
    if (args.reproduction_steps !== undefined) {
      const steps = stringArray(args.reproduction_steps);
      if (steps.length) patch.reproductionSteps = steps;
    }
    if (args.endpoint !== undefined) patch.endpoint = String(args.endpoint);
    if (args.method !== undefined) patch.method = String(args.method).toUpperCase();
    if (args.parameter !== undefined) patch.parameter = String(args.parameter);
    const updated = this.deps.findings.update(f.id, patch);
    const newRow = this.findRow(f.id);
    if (newRow) {
      const fp = findingFingerprint({ category: newRow.category, method: newRow.method, endpoint: newRow.endpoint, parameter: newRow.parameter });
      const existing = this.deps.findings.findExactDuplicate({ ...newRow, fingerprint: fp });
      this.deps.findings.update(f.id, { fingerprint: fp, ...(existing ? { duplicateOf: existing.id } : {}) });
    }
    this.deps.bus.emit('finding.updated', { findingId: f.id, taskId: task.id, projectId: task.projectId });
    return { ok: true, text: `Finding ${f.id} updated.`, data: updated };
  }

  private toolNote(task: Task, role: AgentRole, args: Record<string, unknown>): ToolResponse {
    const message = String(args.message ?? '').trim();
    if (!message) return { ok: false, text: 'ERROR: message is required.' };
    const patch: Parameters<TaskRepo['update']>[1] = {};
    if (role === 'assessment') {
      const phase = args.phase !== undefined ? String(args.phase).toLowerCase() : undefined;
      if (phase) {
        if (!TASK_PHASES.includes(phase as TaskPhase) || phase === 'complete') return { ok: false, text: `ERROR: phase must be one of ${TASK_PHASES.filter((p) => p !== 'complete').join(', ')} (completion is set automatically).` };
        patch.phase = phase as TaskPhase;
      }
      if (args.progress !== undefined) {
        const n = Number(args.progress);
        if (!Number.isFinite(n)) return { ok: false, text: 'ERROR: progress must be a number 0-100.' };
        patch.progress = Math.min(99, Math.max(0, Math.round(n)));
      }
      patch.progressNote = message.slice(0, 300);
    }
    if (Object.keys(patch).length) {
      this.deps.tasks.update(task.id, patch);
      this.deps.bus.emit('task.updated', { task: this.deps.tasks.get(task.id) });
    }
    const ev = this.deps.tasks.addEvent(task.id, {
      type: 'agent_note',
      level: 'info',
      source: role,
      message: message.slice(0, 1000),
      data: { phase: patch.phase ?? task.phase, progress: patch.progress ?? task.progress, role },
    });
    this.deps.bus.emit('task.event', { taskId: task.id, event: ev });
    if (args.checkpoint) {
      this.deps.tasks.addCheckpoint(task.id, 'agent_note', { role, message, phase: task.phase, progress: patch.progress ?? task.progress, at: nowIso() });
    }
    return { ok: true, text: 'Note recorded.' };
  }

  private toolFinish(task: Task, role: AgentRole, args: Record<string, unknown>): ToolResponse {
    if (role !== 'assessment') return { ok: false, text: 'ERROR: only the assessment agent can complete an assessment.' };
    if (task.finishCalled) return { ok: false, text: 'ERROR: drift_finish was already recorded; no further tools are accepted.' };
    const summary = String(args.summary ?? '').trim();
    if (summary.length < 10) return { ok: false, text: 'ERROR: summary must describe what was tested (at least 10 characters).' };
    const coverage = stringArray(args.coverage ?? args.tests_performed);
    const unresolved = stringArray(args.unresolved ?? args.limitations);
    if (!coverage.length) return { ok: false, text: 'ERROR: coverage is required — list the areas/tests actually performed (or explicitly note skipped areas). Complete work before finishing.' };
    // Explicit blocker-to-waiver finish gate: every open plan item, high-value frontier node and high-priority coverage gap
    // must either be resolved or individually bound to a concrete waiver (via args.waivers or an unresolved entry naming its handle).
    type FinishBlocker = { handle: string; label: string; kind: 'plan' | 'frontier' | 'coverage' };
    const finishBlockers: FinishBlocker[] = [];
    if (this.deps.plans) {
      for (const item of this.deps.plans.list(task.id).filter((i) => ['pending', 'in_progress'].includes(i.status))) {
        finishBlockers.push({ handle: `plan:${item.id}`, label: `plan item [${item.status}] ${item.id}: ${item.title}`, kind: 'plan' });
      }
    }
    if (this.deps.planner && this.deps.exploration) {
      try {
        const blockers = this.deps.planner.finishBlockers(task);
        for (const x of blockers.frontier) finishBlockers.push({ handle: `node:${x.node.id}`, label: `frontier node ${x.node.id} [score ${x.score}] ${x.node.title} -> ${x.node.specialist || 'lead'}: ${x.reason}`, kind: 'frontier' });
        for (const g of blockers.coverageGaps) finishBlockers.push({ handle: coverageGapHandle(g), label: `coverage gap ${coverageGapHandle(g).replace(/^coverage:/, '')}: untested ${g.missingClasses.join(', ')}${g.missingAuthStates?.length ? `; auth states ${g.missingAuthStates.join(', ')}` : ''} (${g.reason})`, kind: 'coverage' });
      } catch { /* best effort planner gate */ }
    }
    if (finishBlockers.length) {
      const waivers: Array<{ handle: string; reason: string }> = [];
      const addWaiver = (handle: string, reason: string) => { if (handle && reason.trim().length >= 8) waivers.push({ handle: handle.trim(), reason: reason.trim().slice(0, 1000) }); };
      const rawWaivers = args.waivers ?? args.blocker_waivers;
      if (Array.isArray(rawWaivers)) {
        for (const w of rawWaivers) {
          if (typeof w === 'string') {
            const m = w.match(/^\s*([^:]+:\S.*?)\s*(?:--|—|-|:)\s*(.+)$/);
            if (m) addWaiver(m[1]!, m[2]!);
          } else if (w && typeof w === 'object') {
            const obj = w as Record<string, unknown>;
            addWaiver(String(obj.blocker ?? obj.handle ?? obj.ref ?? obj.id ?? ''), String(obj.reason ?? obj.waiver ?? obj.justification ?? ''));
          }
        }
      } else if (rawWaivers && typeof rawWaivers === 'object') {
        for (const [k, v] of Object.entries(rawWaivers as Record<string, unknown>)) addWaiver(k, typeof v === 'string' ? v : String((v as Record<string, unknown> | null)?.reason ?? ''));
      }
      // Support unresolved entries that explicitly name a blocker handle followed by a waiver reason.
      for (const entry of unresolved) {
        for (const b of finishBlockers) {
          const idx = entry.toLowerCase().indexOf(b.handle.toLowerCase());
          if (idx < 0) continue;
          const rest = entry.slice(idx + b.handle.length).replace(/^[\s:–—-]+/, '').trim();
          if (rest.length >= 8) addWaiver(b.handle, rest);
        }
      }
      const isWaived = (b: FinishBlocker) => waivers.some((w) => w.handle.toLowerCase() === b.handle.toLowerCase() && w.reason.trim().length >= 8);
      const uncovered = finishBlockers.filter((b) => !isWaived(b));
      if (uncovered.length) {
        const list = uncovered.slice(0, 10).map((b) => `- ${b.handle} — ${b.label}`).join('\n');
        return {
          ok: false,
          text: `ERROR: ${uncovered.length} finish blocker(s) are unresolved and not explicitly waived. Resolve them or bind each blocker handle to a concrete waiver reason using args.waivers=[{blocker,reason}] or unresolved entry "<blocker handle> — <reason>" (narrative limitations alone do not bypass blockers).\nUncovered blocker handles:\n${list}`,
        };
      }
      if (waivers.length) this.deps.tasks.addEvent(task.id, { type: 'finish_waivers', level: 'warn', source: role, message: `Finish accepted with ${waivers.length} explicit blocker waiver(s)`, data: { waivers } });
      this.deps.tasks.addCheckpoint(task.id, 'finish_waivers', { waivers, at: nowIso() });
    }
    this.deps.tasks.update(task.id, { finishCalled: true, finishSummary: summary.slice(0, 8000), phase: 'reporting', progress: 90, progressNote: 'Assessment agent finished; independent verification pending' });
    this.deps.tasks.addCheckpoint(task.id, 'finish', { summary, coverage, unresolved, at: nowIso() });
    const ev = this.deps.tasks.addEvent(task.id, {
      type: 'agent_finished',
      level: 'success',
      source: role,
      message: `Assessment finished by agent: ${truncate(summary, 240)}`,
      data: { summary, coverage, unresolved },
    });
    this.deps.bus.emit('task.event', { taskId: task.id, event: ev });
    this.deps.bus.emit('task.updated', { task: this.deps.tasks.get(task.id) });
    return {
      ok: true,
      text: 'Assessment completion recorded. Do not call more tools. Reply with a brief final summary. The platform will now independently verify every candidate finding.',
    };
  }

  private validateEvidence(task: Task, role: AgentRole, session: AgentSessionInfo, args: Record<string, unknown>, requireFresh: boolean): { ok: true; trafficIds: string[]; artifactIds: string[]; notes: string } | { ok: false; error: string } {
    const ev = args.evidence && typeof args.evidence === 'object' ? (args.evidence as Record<string, unknown>) : {};
    const rawTraffic = ev.traffic_ids ?? ev.trafficIds ?? args.traffic_ids ?? args.trafficIds ?? [];
    const rawArtifacts = ev.artifact_ids ?? ev.artifactIds ?? args.artifact_ids ?? args.artifactId ?? [];
    const trafficIds = [...new Set(stringArray(rawTraffic))];
    const artifactIds = [...new Set(stringArray(rawArtifacts))];
    const notes = String(ev.notes ?? args.notes ?? '').trim();
    let fresh = 0;
    const problems: string[] = [];
    for (const id of trafficIds) {
      const t = this.deps.traffic.get(id);
      if (!t || t.taskId !== task.id) problems.push(`traffic ${id} not found for this task`);
      else if (t.sessionId && t.sessionId === session.id) fresh++;
      else if (!t.sessionId && t.role === role) fresh++;
      else if (t.sessionId && t.sessionId !== session.id) problems.push(`traffic ${id} was captured by a different execution session (${t.role}), not by this independent ${role} run`);
      else problems.push(`traffic ${id} was captured by ${t.role}, not by this independent ${role} run`);
    }
    for (const id of artifactIds) {
      const a = this.deps.tasks.getArtifactRow(id);
      const sa = a?.session_id ?? null;
      if (!a || a.task_id !== task.id) problems.push(`artifact ${id} not found for this task`);
      else if (this.oastReceiptProblemForArtifact(a)) problems.push(this.oastReceiptProblemForArtifact(a)!);
      else if (sa && sa === session.id) fresh++;
      else if (!sa && a.role === role) fresh++;
      else if (sa && sa !== session.id) problems.push(`artifact ${id} was created by a different execution session (${a.role}), not by this independent ${role} run`);
      else problems.push(`artifact ${id} was created by ${a.role}, not by this independent ${role} run`);
    }
    if (problems.length) return { ok: false, error: problems.join('; ') };
    // Every non-inconclusive verdict needs observable evidence captured in this run; notes alone are never enough.
    const needsEvidence = requireFresh || ['confirmed', 'potential', 'falsified', 'fixed', 'still_present', 'partial'].includes(String(args.verdict ?? '').toLowerCase());
    if ((requireFresh || needsEvidence) && fresh === 0) {
      return { ok: false, error: `This verdict requires fresh evidence captured during your own independent ${role} run (at least one traffic_id from a request you made, or an artifact_id you created in this session). Original assessment evidence or earlier-run evidence is not sufficient.` };
    }
    return { ok: true, trafficIds, artifactIds, notes };
  }

  private applyStoredIdentities(task: Task, rawArgs: Record<string, unknown>): Record<string, unknown> {
    const repo = this.deps.identities;
    if (!repo) return rawArgs;
    const args: Record<string, unknown> = { ...rawArgs };
    let changed = false;
    const sensitiveNames = new Set<string>(Array.isArray(args.__drift_sensitive_headers) ? (args.__drift_sensitive_headers as unknown[]).map(String) : []);
    const noteSensitive = (found: { sensitiveHeaderNames: string[] }) => {
      // Mark encrypted stored-identity header names so custom header values never leak into captured traffic.
      for (const name of found.sensitiveHeaderNames) sensitiveNames.add(name);
    };
    const resolveRef = (ref: unknown) => {
      const found = repo.resolve(task.id, String(ref ?? '').trim());
      if (found) noteSensitive(found);
      return found;
    };
    const withLabel = (name: string, headers: Record<string, string>): Record<string, string> => ({ ...headers, 'x-drift-identity-label': headers['x-drift-identity-label'] ?? name });
    const directRef = typeof args.identity === 'string' ? args.identity : typeof args.identity_ref === 'string' ? args.identity_ref : '';
    if (directRef) {
      const found = resolveRef(directRef);
      if (found) {
        args.headers = { ...found.headers, ...((args.headers as Record<string, string>) ?? {}) };
        args.headers = withLabel(found.identity.name, args.headers as Record<string, string>);
        if (!args.auth_state) args.auth_state = found.identity.authState;
        if (!args.role_name && found.identity.role) args.role_name = found.identity.role;
        args.identity_name = found.identity.name;
        changed = true;
      }
    }
    for (const [refKey, headerKey, nameKey] of [['baseline_identity_ref', 'baseline_headers', 'baseline_identity'], ['attack_identity_ref', 'attack_headers', 'attack_identity'], ['baseline_ref', 'baseline_headers', 'baseline_identity'], ['attack_ref', 'attack_headers', 'attack_identity'], ['owner_identity_ref', 'baseline_headers', 'baseline_session'], ['attacker_identity_ref', 'attack_headers', 'attack_session']] as const) {
      const ref = args[refKey];
      if (typeof ref !== 'string' || !ref.trim()) continue;
      const found = resolveRef(ref);
      if (!found) continue;
      const existing = (args[headerKey] as Record<string, string> | undefined) ?? {};
      args[headerKey] = withLabel(found.identity.name, { ...found.headers, ...existing });
      if (!args[nameKey]) args[nameKey] = found.identity.name;
      if (!args[headerKey + '_auth_state']) args[headerKey + '_auth_state'] = found.identity.authState;
      changed = true;
    }
    const resolveIdentityEntry = (entry: unknown): unknown => {
      let ref = '';
      let explicitHeaders: Record<string, string> = {};
      let base: Record<string, unknown> = {};
      if (typeof entry === 'string') ref = entry;
      else if (entry && typeof entry === 'object') {
        base = { ...(entry as Record<string, unknown>) };
        ref = String(base.ref ?? base.identity_ref ?? base.identity ?? base.name ?? '').trim();
        explicitHeaders = (base.headers as Record<string, string> | undefined) ?? {};
        if (explicitHeaders && Object.keys(explicitHeaders).length) {
          // Explicit headers still allow identity_ref for metadata/label merge if a ref is given.
          if (!base.ref && !base.identity_ref) return entry;
        }
      }
      if (!ref) return entry;
      const found = resolveRef(ref);
      if (!found) return entry;
      return { ...base, name: String(base.name ?? found.identity.name), headers: withLabel(found.identity.name, { ...found.headers, ...explicitHeaders }), authState: base.authState ?? found.identity.authState, role: base.role ?? found.identity.role, tenant: base.tenant ?? found.identity.tenant, identityFp: base.identityFp ?? found.identity.id };
    };
    if (Array.isArray(args.identities)) {
      const currentIdentities = args.identities;
      const next = currentIdentities.map(resolveIdentityEntry);
      if (next.some((x, i) => x !== currentIdentities[i])) { args.identities = next; changed = true; }
    }
    const refs = Array.isArray(args.identity_refs) ? (args.identity_refs as unknown[]).map(String).filter(Boolean) : [];
    if (refs.length) {
      const resolved = refs.map((ref) => resolveIdentityEntry(ref)).filter((x) => x && typeof x === 'object') as Array<Record<string, unknown>>;
      if (resolved.length) {
        const action = String(args.action ?? '');
        if (['authz_matrix', 'session_compare', 'tenant_compare'].includes(action)) {
          if (!Array.isArray(args.identities) || !(args.identities as unknown[]).length) args.identities = resolved;
          else args.identities = [...(args.identities as unknown[]), ...resolved];
          if (!args.baseline_identity && resolved[0]?.name) args.baseline_identity = resolved[0].name;
          if (!args.attack_identity && resolved[1]?.name) args.attack_identity = resolved[1].name;
        } else {
          if (resolved[0] && !args.baseline_headers) { args.baseline_headers = resolved[0].headers; if (!args.baseline_identity) args.baseline_identity = resolved[0].name; }
          if (resolved[1] && !args.attack_headers) { args.attack_headers = resolved[1].headers; if (!args.attack_identity) args.attack_identity = resolved[1].name; }
          if (!args.identity && resolved[0]) { args.identity = resolved[0].name; args.headers = { ...(resolved[0].headers as Record<string, string>), ...((args.headers as Record<string, string>) ?? {}) }; }
        }
        changed = true;
      }
    }
    if (sensitiveNames.size) args.__drift_sensitive_headers = [...sensitiveNames];
    return changed ? args : rawArgs;
  }

  private sensitiveHeadersFromArgs(args: Record<string, unknown>): string[] {
    return Array.isArray(args.__drift_sensitive_headers) ? [...new Set((args.__drift_sensitive_headers as unknown[]).map(String).filter(Boolean))] : [];
  }

  /** Any artifact that claims to be an OAST receipt must verify against the signed collaborator ledger. */
  private oastReceiptProblemForArtifact(row: import('../repositories/tasks.js').ArtifactRow): string | undefined {
    if (!looksLikeOastReceiptArtifact(row)) return undefined;
    if (!this.deps.oast) return `artifact ${row.id} claims to be an OAST receipt but the OAST verifier is unavailable`;
    const isDns = looksLikeOastDnsReceiptArtifact(row);
    const res = isDns ? this.deps.oast.verifyDnsReceiptArtifact(row.task_id, row) : this.deps.oast.verifyReceiptArtifact(row.task_id, row);
    return res.ok ? undefined : `artifact ${row.id} OAST ${isDns ? 'DNS ' : ''}receipt failed verification: ${res.error}`;
  }

  private async toolIdentity(task: Task, role: AgentRole, args: Record<string, unknown>): Promise<ToolResponse> {
    const repo = this.deps.identities;
    if (!repo) return { ok: false, text: 'ERROR: identity service unavailable.' };
    const action = String(args.action ?? 'list').toLowerCase();
    if (action === 'list' || action === 'summary') {
      const items = repo.list(task.id);
      return { ok: true, text: items.length ? clipJson(items, 25000) : 'No stored identities configured for this task. Use drift_identity action=upsert with encrypted credentials or operator API.', data: items };
    }
    if (action === 'get') {
      const id = String(args.id ?? args.name ?? '');
      const item = repo.get(id, task.id) ?? (id ? repo.resolve(task.id, id)?.identity : undefined);
      if (!item) return { ok: false, text: `ERROR: identity ${id} not found for this task.` };
      return { ok: true, text: clipJson(item, 12000), data: item };
    }
    if (action === 'upsert' || action === 'add' || action === 'create' || action === 'update') {
      if (!['assessment', 'specialist'].includes(role)) return { ok: false, text: 'ERROR: only assessment or specialist agents can create/update task identities.' };
      const name = String(args.name ?? '').trim();
      if (!name) return { ok: false, text: 'ERROR: identity name is required.' };
      try {
        const item = repo.upsert(task.id, {
          name, kind: args.kind ? String(args.kind) : undefined,
          headers: args.headers && typeof args.headers === 'object' ? args.headers as Record<string, unknown> : undefined,
          safeHeaders: (args.safe_headers ?? args.safeHeaders) && typeof (args.safe_headers ?? args.safeHeaders) === 'object' ? (args.safe_headers ?? args.safeHeaders) as Record<string, unknown> : undefined,
          credentials: args.credentials && typeof args.credentials === 'object' ? args.credentials as Record<string, unknown> : undefined,
          authState: args.auth_state ? String(args.auth_state) : args.authState ? String(args.authState) : undefined,
          role: args.auth_role ? String(args.auth_role) : args.role_name ? String(args.role_name) : undefined,
          tenant: args.tenant ? String(args.tenant) : undefined,
          objectScope: args.object_scope ? String(args.object_scope) : args.objectScope ? String(args.objectScope) : undefined,
          notes: args.notes ? String(args.notes) : undefined,
          refresh: args.refresh && typeof args.refresh === 'object' ? args.refresh as { url: string; method?: string; headers?: Record<string, string>; body?: string; responseMap?: { header: string; path: string; prefix?: string } } : undefined,
        });
        const ev = this.deps.tasks.addEvent(task.id, { type: 'identity_updated', level: 'info', source: role, message: `Stored identity ${item.name} (${item.kind}, ${item.authState})${item.hasSecret ? ' with encrypted credentials' : ''}`, data: { identityId: item.id, name: item.name, kind: item.kind, authState: item.authState, refreshConfigured: item.refreshConfigured } });
        this.deps.bus.emit('task.event', { taskId: task.id, event: ev });
        return { ok: true, text: `Identity ${item.name} stored (${item.id}): kind=${item.kind}, authState=${item.authState}, secretKeys=${item.secretHint || 'none'}, refresh=${item.refreshConfigured ? item.refreshStatus : 'disabled'}. Secrets are encrypted at rest and never returned. Reference it by name in drift_http/drift_test via identity/identity_refs.`, data: item };
      } catch (err) { return { ok: false, text: `ERROR: ${(err as Error).message}` }; }
    }
    if (action === 'refresh') {
      if (!['assessment', 'specialist'].includes(role)) return { ok: false, text: 'ERROR: only assessment or specialist agents can refresh task identities.' };
      const ref = String(args.id ?? args.name ?? args.identity ?? '').trim();
      if (!ref) return { ok: false, text: 'ERROR: identity id or name is required for refresh.' };
      const target = repo.refreshTarget(task.id, ref);
      if (!target) return { ok: false, text: `ERROR: identity ${ref} has no refresh configuration or was not found.` };
      const allowed = await this.scopeFor(task).checkUrl(target.url);
      if (!allowed.allowed) return { ok: false, text: `ERROR: identity refresh URL is outside task scope: ${allowed.reason}` };
      try {
        const item = await repo.refresh(task.id, ref);
        const ev = this.deps.tasks.addEvent(task.id, { type: 'identity_refreshed', level: 'info', source: role, message: `Identity ${item.name} refreshed successfully (encrypted credentials updated)`, data: { identityId: item.id, name: item.name, lastRefreshAt: item.lastRefreshAt } });
        this.deps.bus.emit('task.event', { taskId: task.id, event: ev });
        return { ok: true, text: `Identity ${item.name} refreshed at ${item.lastRefreshAt}; encrypted credentials updated (secret keys: ${item.secretHint}).`, data: item };
      } catch (err) { return { ok: false, text: `ERROR: ${(err as Error).message}` }; }
    }
    if (action === 'remove' || action === 'revoke' || action === 'delete') {
      if (!['assessment', 'specialist'].includes(role)) return { ok: false, text: 'ERROR: only assessment or specialist agents can revoke task identities.' };
      const ref = String(args.id ?? args.name ?? args.identity ?? '').trim();
      if (!ref) return { ok: false, text: 'ERROR: identity id or name is required.' };
      const ok = repo.revoke(task.id, ref);
      if (!ok) return { ok: false, text: `ERROR: identity ${ref} not found for this task.` };
      const ev = this.deps.tasks.addEvent(task.id, { type: 'identity_revoked', level: 'info', source: role, message: `Stored identity ${ref} revoked`, data: { ref } });
      this.deps.bus.emit('task.event', { taskId: task.id, event: ev });
      return { ok: true, text: `Identity ${ref} revoked; encrypted secret material is no longer resolvable.` };
    }
    return { ok: false, text: 'ERROR: action must be list|get|upsert|refresh|remove.' };
  }

  private async toolOast(task: Task, role: AgentRole, session: AgentSessionInfo, args: Record<string, unknown>): Promise<ToolResponse> {
    const repo = this.deps.oast;
    if (!repo) return { ok: false, text: 'ERROR: OAST collaborator service unavailable.' };
    const action = String(args.action ?? 'list').toLowerCase();
    const writeRoles = new Set<AgentRole>(['assessment', 'specialist', 'verifier', 'retest', 'chain_analyst', 'impact_escalation']);
    if (action === 'list' || action === 'summary') {
      const summary = repo.summary(task.id);
      const tokens = repo.listTokens(task.id);
      const dnsTokens = repo.listDnsTokens(task.id);
      return { ok: true, text: clipJson({ summary, tokens, dnsTokens }, 35000), data: { summary, tokens, dnsTokens } };
    }
    if (action === 'get') {
      const ref = String(args.id ?? args.token_id ?? args.token ?? '');
      const token = repo.getToken(task.id, ref, { includeRevoked: true });
      if (!token) return { ok: false, text: `ERROR: OAST token ${ref} not found for this task.` };
      return { ok: true, text: clipJson(token, 12000), data: token };
    }
    if (action === 'allocate' || action === 'create' || action === 'new' || action === 'token') {
      if (!writeRoles.has(role)) return { ok: false, text: 'ERROR: this role cannot allocate OAST tokens.' };
      try {
        const result = repo.allocate(task.id, {
          vulnClass: args.vuln_class ? String(args.vuln_class) : args.vulnClass ? String(args.vulnClass) : undefined,
          endpoint: args.endpoint ? String(args.endpoint) : args.url ? String(args.url) : undefined,
          method: args.method ? String(args.method) : undefined,
          parameter: args.parameter ? String(args.parameter) : undefined,
          location: args.location ? String(args.location) : undefined,
          notes: args.notes ? String(args.notes) : undefined,
          createdByRole: role, createdBySession: session.id,
        });
        return {
          ok: true,
          text: `OAST token allocated: id=${result.token.id}, token=${result.token.token}\nCallback URL: ${result.token.callbackUrl}\nExpires: ${result.token.expiresAt}\nInject the callback URL/token into the tested input with unique payload markers; send a clean baseline control request, then poll with drift_oast action=poll, and mint a signed receipt artifact with drift_oast action=receipt (attach both fresh traffic IDs and the receipt artifact ID to findings/verdicts).${result.warning ? `\nWARNING: ${result.warning}` : ''}`,
          data: result,
        };
      } catch (err) { return { ok: false, text: `ERROR: ${(err as Error).message}` }; }
    }
    if (action === 'list_dns' || action === 'summary_dns') {
      const summary = repo.summary(task.id);
      const dnsTokens = repo.listDnsTokens(task.id);
      return { ok: true, text: clipJson({ summary, dnsTokens, responder: summary.dnsResponder }, 30000), data: { summary, dnsTokens, responder: summary.dnsResponder } };
    }
    if (action === 'get_dns') {
      const ref = String(args.id ?? args.token_id ?? args.token ?? args.fqdn ?? '');
      const token = repo.getDnsToken(task.id, ref, { includeRevoked: true });
      if (!token) return { ok: false, text: `ERROR: OAST DNS token ${ref} not found for this task.` };
      return { ok: true, text: clipJson(token, 12000), data: token };
    }
    if (action === 'allocate_dns' || action === 'create_dns' || action === 'dns_token') {
      if (!writeRoles.has(role)) return { ok: false, text: 'ERROR: this role cannot allocate OAST DNS tokens.' };
      try {
        const result = await repo.allocateDns(task.id, {
          vulnClass: args.vuln_class ? String(args.vuln_class) : args.vulnClass ? String(args.vulnClass) : undefined,
          endpoint: args.endpoint ? String(args.endpoint) : args.url ? String(args.url) : undefined,
          method: args.method ? String(args.method) : undefined,
          parameter: args.parameter ? String(args.parameter) : undefined,
          location: args.location ? String(args.location) : undefined,
          notes: args.notes ? String(args.notes) : undefined,
          ttlSeconds: args.ttl_seconds !== undefined ? Number(args.ttl_seconds) : undefined,
          createdByRole: role, createdBySession: session.id,
        });
        return {
          ok: true,
          text: `OAST DNS token allocated: id=${result.token.id}, token=${result.token.token}\nFQDN: ${result.token.fqdn}\nResolves to (configured fixed IP): ${result.token.resolveIp}\nExpires: ${result.token.expiresAt}\nDNS collaborator: ${result.responder.host}:${result.responder.port ?? 'not-listening'} (zone ${result.responder.zone}, UDP authoritative; no recursion/redirect)${result.warning ? `\nWARNING: ${result.warning}` : ''}\nInject the unique FQDN or token into the tested input (e.g. nslookup/dig target lookup, blind XXE SYSTEM host, SSRF host), poll with drift_oast action=poll_dns, and mint a signed DNS receipt artifact with drift_oast action=receipt_dns. DNS proof is separate from HTTP proof.`,
          data: result,
        };
      } catch (err) { return { ok: false, text: `ERROR: ${(err as Error).message}` }; }
    }
    if (action === 'interactions' || action === 'poll' || action === 'wait') {
      const ref = String(args.token_id ?? args.token ?? args.id ?? '').trim();
      if (!ref) {
        const interactions = repo.listInteractions(task.id, undefined, { limit: Number(args.limit ?? 200) });
        return { ok: true, text: interactions.length ? clipJson(interactions, 30000) : 'No OAST interactions recorded for this task yet.', data: interactions };
      }
      try {
        if (action === 'interactions') {
          const token = repo.getToken(task.id, ref, { includeRevoked: true });
          if (!token) return { ok: false, text: `ERROR: OAST token ${ref} not found for this task.` };
          const interactions = repo.listInteractions(task.id, token.id, { limit: Number(args.limit ?? 200) });
          return { ok: true, text: interactions.length ? clipJson({ token, interactions }, 30000) : `No interactions yet for OAST token ${token.id}.`, data: { token, interactions } };
        }
        const waitMs = Math.max(0, Math.min(10000, Number(args.wait_ms ?? args.waitMs ?? 0) || 0));
        const result = await repo.waitForInteractions(task.id, ref, { afterInteractionId: args.after_id ? String(args.after_id) : undefined, timeoutMs: waitMs });
        const count = result.interactions.length;
        return {
          ok: true,
          text: count
            ? `OAST callback observed: ${count} interaction(s) for token ${result.token.id}${waitMs ? ` (waited ${result.waitedMs}ms)` : ''}. Create a signed evidence artifact with drift_oast action=receipt token=${result.token.token} and attach it together with the fresh attack + baseline traffic IDs.`
            : `No OAST interactions observed for token ${result.token.id}${waitMs ? ` after waiting ${result.waitedMs}ms` : ''}. The token remains active until ${result.token.expiresAt}; poll again or inspect interactions. A missing callback is inconclusive, not automatically negative.`,
          data: { token: result.token, interactions: result.interactions, waitedMs: result.waitedMs },
        };
      } catch (err) { return { ok: false, text: `ERROR: ${(err as Error).message}` }; }
    }
    if (action === 'dns_interactions' || action === 'poll_dns' || action === 'wait_dns') {
      const ref = String(args.token_id ?? args.token ?? args.id ?? args.fqdn ?? '').trim();
      if (!ref) {
        const queries = repo.listDnsQueries(task.id, undefined, { limit: Number(args.limit ?? 200) });
        return { ok: true, text: queries.length ? clipJson(queries, 30000) : 'No OAST DNS queries recorded for this task yet.', data: queries };
      }
      try {
        if (action === 'dns_interactions') {
          const token = repo.getDnsToken(task.id, ref, { includeRevoked: true });
          if (!token) return { ok: false, text: `ERROR: OAST DNS token ${ref} not found for this task.` };
          const queries = repo.listDnsQueries(task.id, token.id, { limit: Number(args.limit ?? 200) });
          return { ok: true, text: queries.length ? clipJson({ token, queries }, 30000) : `No DNS queries yet for OAST DNS token ${token.id} (${token.fqdn}).`, data: { token, queries } };
        }
        const waitMs = Math.max(0, Math.min(10000, Number(args.wait_ms ?? args.waitMs ?? 0) || 0));
        const result = await repo.waitForDnsQueries(task.id, ref, { afterQueryId: args.after_id ? String(args.after_id) : undefined, timeoutMs: waitMs });
        const count = result.queries.length;
        return {
          ok: true,
          text: count
            ? `OAST DNS query observed: ${count} query(ies) for token ${result.token.id} (${result.token.fqdn})${waitMs ? ` (waited ${result.waitedMs}ms)` : ''}. Create a signed DNS evidence artifact with drift_oast action=receipt_dns token=${result.token.token} and attach it together with the fresh attack + baseline traffic IDs.`
            : `No OAST DNS queries observed for token ${result.token.id} (${result.token.fqdn})${waitMs ? ` after waiting ${result.waitedMs}ms` : ''}. The token remains active until ${result.token.expiresAt}; poll again or inspect queries. A missing DNS query is inconclusive, not automatically negative.`,
          data: { token: result.token, queries: result.queries, waitedMs: result.waitedMs },
        };
      } catch (err) { return { ok: false, text: `ERROR: ${(err as Error).message}` }; }
    }
    if (action === 'receipt' || action === 'evidence' || action === 'artifact') {
      if (!writeRoles.has(role)) return { ok: false, text: 'ERROR: this role cannot mint OAST receipt artifacts.' };
      const ref = String(args.token_id ?? args.token ?? args.id ?? '').trim();
      if (!ref) return { ok: false, text: 'ERROR: token id or token value is required for receipt.' };
      try {
        const interactionIds = Array.isArray(args.interaction_ids) ? (args.interaction_ids as unknown[]).map(String) : undefined;
        const made = repo.createReceipt(task.id, ref, { role, sessionId: session.id, runId: session.runId, agentName: session.name || role, interactionIds });
        return {
          ok: true,
          text: `Signed OAST HTTP receipt created: receipt=${made.receipt.id}, artifact_id=${made.artifactId}, interactions=${made.receipt.interactionCount}, token=${made.receipt.tokenId}. Attach artifact_id=${made.artifactId} plus the fresh attack and baseline traffic IDs as evidence; the receipt is verified against the collaborator ledger and cannot be fabricated from note text.`,
          data: { receipt: made.receipt, artifactId: made.artifactId },
        };
      } catch (err) { return { ok: false, text: `ERROR: ${(err as Error).message}` }; }
    }
    if (action === 'receipt_dns' || action === 'dns_receipt' || action === 'dns_artifact') {
      if (!writeRoles.has(role)) return { ok: false, text: 'ERROR: this role cannot mint OAST DNS receipt artifacts.' };
      const ref = String(args.token_id ?? args.token ?? args.id ?? args.fqdn ?? '').trim();
      if (!ref) return { ok: false, text: 'ERROR: DNS token id, token value or FQDN is required for receipt_dns.' };
      try {
        const queryIds = Array.isArray(args.query_ids) ? (args.query_ids as unknown[]).map(String) : Array.isArray(args.interaction_ids) ? (args.interaction_ids as unknown[]).map(String) : undefined;
        const made = repo.createDnsReceipt(task.id, ref, { role, sessionId: session.id, runId: session.runId, agentName: session.name || role, queryIds });
        return {
          ok: true,
          text: `Signed OAST DNS receipt created: receipt=${made.receipt.id}, artifact_id=${made.artifactId}, queries=${made.receipt.queryCount}, dns_token=${made.receipt.dnsTokenId}, fqdn=${made.receipt.fqdn}. Attach artifact_id=${made.artifactId} plus the fresh attack and baseline traffic IDs as evidence; the DNS receipt is verified against the DNS collaborator ledger and is separate from HTTP proof.`,
          data: { receipt: made.receipt, artifactId: made.artifactId },
        };
      } catch (err) { return { ok: false, text: `ERROR: ${(err as Error).message}` }; }
    }
    if (action === 'revoke' || action === 'remove' || action === 'delete') {
      if (!writeRoles.has(role)) return { ok: false, text: 'ERROR: this role cannot revoke OAST tokens.' };
      const ref = String(args.token_id ?? args.token ?? args.id ?? '').trim();
      if (!ref) return { ok: false, text: 'ERROR: token id or token value is required.' };
      try {
        const token = repo.revokeToken(task.id, ref);
        return { ok: true, text: `OAST token ${token.id} revoked; new callbacks for it are rejected. Recorded interactions and prior signed receipts remain in the ledger.`, data: token };
      } catch (err) { return { ok: false, text: `ERROR: ${(err as Error).message}` }; }
    }
    if (action === 'revoke_dns' || action === 'remove_dns' || action === 'delete_dns') {
      if (!writeRoles.has(role)) return { ok: false, text: 'ERROR: this role cannot revoke OAST DNS tokens.' };
      const ref = String(args.token_id ?? args.token ?? args.id ?? args.fqdn ?? '').trim();
      if (!ref) return { ok: false, text: 'ERROR: DNS token id, token value or FQDN is required.' };
      try {
        const token = repo.revokeDnsToken(task.id, ref);
        return { ok: true, text: `OAST DNS token ${token.id} (${token.fqdn}) revoked; new DNS queries for it receive NXDOMAIN. Recorded queries and prior signed receipts remain in the ledger.`, data: token };
      } catch (err) { return { ok: false, text: `ERROR: ${(err as Error).message}` }; }
    }
    return { ok: false, text: 'ERROR: action must be list|summary|get|allocate|interactions|poll|receipt|revoke|list_dns|get_dns|allocate_dns|dns_interactions|poll_dns|receipt_dns|revoke_dns.' };
  }

  private toolMemory(task: Task, role: AgentRole, args: Record<string, unknown>): ToolResponse {
    const action = String(args.action ?? 'search').toLowerCase();
    const category = String(args.category ?? '').toLowerCase().slice(0, 40);
    const allowedCategories = ['finding', 'target', 'technology', 'endpoint', 'behavior', 'dead_end', 'note', 'credential_hint', 'auth', 'role'];
    if (action === 'remember' || action === 'add') {
      if (role === 'verifier' || role === 'retest' || role === 'reporter') return { ok: false, text: 'ERROR: only assessment or specialist agents can write project memory. You may search/list it.' };
      const title = String(args.title ?? '').trim();
      const content = String(args.content ?? '').trim();
      if (title.length < 3) return { ok: false, text: 'ERROR: title must be at least 3 characters.' };
      if (content.length < 5) return { ok: false, text: 'ERROR: content must be at least 5 characters.' };
      if (!allowedCategories.includes(category)) return { ok: false, text: `ERROR: category must be one of: ${allowedCategories.join(', ')}` };
      const tags = Array.isArray(args.tags) ? (args.tags as unknown[]).map(String).slice(0, 10) : [];
      const confidence = ['high', 'medium', 'low'].includes(String(args.confidence)) ? (String(args.confidence) as 'high' | 'medium' | 'low') : 'medium';
      const entry = this.deps.knowledge.upsert({ projectId: task.projectId, taskId: task.id, category, key: args.key ? String(args.key).slice(0, 200) : '', title, content, tags, confidence, source: role });
      this.deps.bus.emit('knowledge.updated', { projectId: task.projectId, knowledgeId: entry.id });
      return { ok: true, text: `Knowledge stored: ${entry.id} [${entry.category}] ${entry.title}`, data: entry };
    }
    if (action === 'get') {
      const entry = this.deps.knowledge.resolve(String(args.id ?? ''));
      if (!entry || entry.projectId !== task.projectId) return { ok: false, text: 'ERROR: knowledge entry not found in this project.' };
      return { ok: true, text: clipJson(entry, 20000), data: entry };
    }
    const entries = this.deps.knowledge.list({ projectId: task.projectId, category: category || undefined, search: args.query ? String(args.query) : args.search ? String(args.search) : undefined, limit: Number(args.limit ?? 25) });
    const compact = entries.map((e) => ({ id: e.id, category: e.category, title: e.title, content: truncate(e.content, 1200), confidence: e.confidence, source: e.source, updatedAt: e.updatedAt }));
    return { ok: true, text: entries.length ? clipJson(compact, 30000) : 'No project knowledge entries match.', data: compact };
  }

  private toolPlan(task: Task, role: AgentRole, args: Record<string, unknown>): ToolResponse {
    const action = String(args.action ?? 'list').toLowerCase();
    if (action === 'add') {
      if (!['assessment', 'specialist', 'planner'].includes(role)) return { ok: false, text: 'ERROR: only assessment, specialist or planner agents can modify the plan.' };
      const title = String(args.title ?? '').trim();
      if (title.length < 3) return { ok: false, text: 'ERROR: title must be at least 3 characters.' };
      const item = this.deps.plans.add(task.id, { title, phase: args.phase ? String(args.phase) : 'testing', priority: args.priority !== undefined ? Number(args.priority) : 2, notes: args.notes ? String(args.notes) : '' });
      const ev = this.deps.tasks.addEvent(task.id, { type: 'plan_updated', level: 'info', source: role === 'specialist' ? 'specialist' : role, message: `Plan item added: ${item.title}`, data: { planItemId: item.id, action: 'add' } });
      this.deps.bus.emit('task.event', { taskId: task.id, event: ev });
      this.deps.bus.emit('plan.updated', { taskId: task.id });
      return { ok: true, text: `Plan item ${item.id} added: [${item.status}] ${item.title}`, data: { item, summary: this.deps.plans.summary(task.id), counts: this.deps.plans.counts(task.id) } };
    }
    if (action === 'update') {
      if (!['assessment', 'specialist', 'planner'].includes(role)) return { ok: false, text: 'ERROR: only assessment, specialist or planner agents can modify the plan.' };
      const id = String(args.id ?? args.item_id ?? '');
      if (!id) return { ok: false, text: 'ERROR: id is required for plan update.' };
      let item;
      try {
        item = this.deps.plans.update(task.id, id, { title: args.title !== undefined ? String(args.title) : undefined, phase: args.phase !== undefined ? String(args.phase) : undefined, status: args.status !== undefined ? String(args.status) : undefined, priority: args.priority !== undefined ? Number(args.priority) : undefined, notes: args.notes !== undefined ? String(args.notes) : undefined });
      } catch (err) {
        return { ok: false, text: `ERROR: ${(err as Error).message}` };
      }
      if (!item) return { ok: false, text: `ERROR: plan item ${id} not found for this task.` };
      const ev = this.deps.tasks.addEvent(task.id, { type: 'plan_updated', level: 'info', source: role === 'specialist' ? 'specialist' : role, message: `Plan item ${item.id} → ${item.status}: ${item.title}`, data: { planItemId: item.id, action: 'update', status: item.status } });
      this.deps.bus.emit('task.event', { taskId: task.id, event: ev });
      this.deps.bus.emit('plan.updated', { taskId: task.id });
      return { ok: true, text: `Plan item ${item.id} updated: [${item.status}] ${item.title}`, data: { item, summary: this.deps.plans.summary(task.id), counts: this.deps.plans.counts(task.id) } };
    }
    const items = this.deps.plans.list(task.id);
    return { ok: true, text: items.length ? clipJson(items, 15000) : 'Plan is empty. Add items with action="add" (title, phase, priority, notes) and update statuses with action="update" (id, status).', data: { items, counts: this.deps.plans.counts(task.id) } };
  }

  private toolAssets(task: Task, args: Record<string, unknown>): ToolResponse {
    const types = args.type ? [String(args.type)] : undefined;
    const all = this.deps.assets.list({ projectId: task.projectId, search: args.search ? String(args.search) : undefined, limit: 800 });
    const filtered = types ? all.filter((a) => types.includes(a.type)) : all;
    const summary = this.deps.assets.summary(task.projectId);
    const compact = filtered.slice(0, Math.min(Number(args.limit ?? 80), 200)).map((a) => ({ id: a.id, type: a.type, value: a.value, name: a.name, source: a.source, lastSeen: a.lastSeen, metadata: a.metadata }));
    return { ok: true, text: `Project assets (${summary.total}): ${Object.entries(summary.byType).map(([k, v]) => `${k}=${v}`).join(', ') || 'none'}
` + (compact.length ? clipJson(compact, 30000) : 'No assets match.'), data: { summary, assets: compact } };
  }

  private toolSkill(task: Task, role: AgentRole, session: AgentSessionInfo, args: Record<string, unknown>): ToolResponse {
    const action = String(args.action ?? 'list').toLowerCase();
    const all = listSkills();
    if (action === 'get' || action === 'load') {
      const names = [...new Set([...(Array.isArray(args.names) ? (args.names as unknown[]).map(String) : []), ...(args.name ? [String(args.name)] : [])].map((x) => x.trim()).filter(Boolean))].slice(0, 6);
      if (!names.length) return { ok: false, text: 'ERROR: name (or names array) is required. Use action="list" or action="recommend" to select playbooks.' };
      const loaded = names.map((n) => getSkill(n)).filter((x): x is NonNullable<typeof x> => Boolean(x));
      if (!loaded.length) return { ok: false, text: `ERROR: skill not found. Available: ${all.map((s) => s.name).join(', ')}` };
      const loads = loaded.map((sk) => {
        const hash = skillHash(sk.content);
        try {
          this.deps.playbookLoads?.record({ taskId: task.id, sessionId: session.id, role: `${role}${session.name && session.name !== role ? ':' + session.name : ''}`, skillName: sk.name, skillHash: hash, bytes: Buffer.byteLength(sk.content, 'utf8'), props: { action, purpose: session.purpose ?? null, runId: session.runId ?? null, approxTokens: Math.ceil(sk.content.length / 4) } });
        } catch { /* load ledger best effort */ }
        return { name: sk.name, title: sk.title, tags: sk.tags, hash, bytes: Buffer.byteLength(sk.content, 'utf8'), approxTokens: Math.ceil(sk.content.length / 4) };
      });
      const text = loaded.map((sk, i) => `# Playbook: ${sk.title} (${sk.name})\nhash=${loads[i]!.hash}\nTags: ${sk.tags.join(', ')}\n\n${sk.content}`).join('\n\n---\n\n');
      return { ok: true, text, data: { loaded: loads } };
    }
    if (action === 'recommend') {
      const profile = this.deps.planner?.targetProfile(task);
      const existingFindings = this.deps.findings.list({ taskId: task.id, limit: 50 });
      const roleId = session.name && AGENT_ROLE_IDS.has(session.name) ? session.name : role === 'assessment' ? 'lead' : role;
      const recInput = {
        roleId, profile: task.profile, technologies: profile?.technologies, authTypes: profile?.authTypes, endpoints: profile?.endpoints,
        categories: [...new Set(existingFindings.map((f) => f.category))], keywords: [String(args.query ?? ''), String(args.focus ?? ''), String(session.name ?? '')], limit: Number(args.limit ?? 6),
      };
      const retrieval = retrievePlaybooks({ ...recInput, tokenBudget: Number(args.token_budget ?? args.tokenBudget ?? this.deps.settings.get().promptTokenBudget ?? 12000), maxSkills: Number(args.limit ?? 5) });
      const recommended = retrieval.recommended;
      const skills = all.filter((s) => recommended.includes(s.name)).map((s) => ({ name: s.name, title: s.title, description: s.description, tags: s.tags, recommendedOrder: recommended.indexOf(s.name) + 1 }));
      if (args.load) {
        for (const pb of retrieval.selected) {
          try { this.deps.playbookLoads?.record({ taskId: task.id, sessionId: session.id, role: `${role}${session.name && session.name !== role ? ':' + session.name : ''}`, skillName: pb.name, skillHash: pb.hash, bytes: Buffer.byteLength(pb.content, 'utf8'), props: { action: 'recommend_load', score: pb.score, truncated: pb.truncated, runId: session.runId ?? null } }); } catch { /* ignore */ }
        }
      }
      const guidance = retrieval.selected.map((pb) => `## ${pb.title} (${pb.name}) hash=${pb.hash} score=${pb.score}${pb.truncated ? ' truncated=true' : ''}\n${pb.content}`).join('\n\n---\n\n');
      return { ok: true, text: `Recommended playbooks for this role/target (role=${roleId}, budget=${retrieval.tokenBudget} tokens, used≈${retrieval.approxTokens}; full content included for selected playbooks under budget; call action=load for any omitted/unloaded playbook):\n${skills.map((s) => `- ${s.name}: ${s.title} — ${s.description}`).join('\n')}\n\nOmitted/not loaded: ${retrieval.omitted.map((o) => `${o.name} (${o.reason})`).join('; ') || 'none'}\n\n${guidance}`, data: { recommended, skills, selected: retrieval.selected.map((x) => ({ name: x.name, hash: x.hash, score: x.score, approxTokens: x.approxTokens, truncated: x.truncated })), omitted: retrieval.omitted, approxTokens: retrieval.approxTokens, tokenBudget: retrieval.tokenBudget } };
    }
    const skills = all.map((s) => ({ name: s.name, title: s.title, description: s.description, tags: s.tags, roles: s.roles }));
    return { ok: true, text: clipJson(skills, 14000), data: skills };
  }

  private async toolTest(task: Task, role: AgentRole, session: AgentSessionInfo, args: Record<string, unknown>, signal?: AbortSignal): Promise<ToolResponse> {
    args = this.applyStoredIdentities(task, args);
    const action = String(args.action ?? '').trim();
    if (!action) return { ok: false, text: 'ERROR: action is required (diff, xss_scan, sqli_scan, nosqli_scan, ssti_scan, command_injection, path_traversal, open_redirect, cors, host_header, cache_probe, hpp, prototype_pollution, ssrf_probe, xxe_scan, smuggling_probe, deserialization_probe, dom_xss_scan, mcp_trust_probe, csrf_probe, authz_matrix, idor_scan, session_compare, tenant_compare, mass_assignment, workflow, race, jwt_trust, oauth_redirect, graphql_authz, file_upload, file_download, websocket_authz, api_methods, session_lifecycle).' };
    const scope = this.scopeFor(task);
    const violations: string[] = [];
    const ctx: HttpToolContext = {
      taskId: task.id,
      role,
      scope,
      traffic: this.deps.traffic,
      cookieJars: this.cookieJars,
      signal,
      governor: this.deps.governor,
      agentName: session.name || role,
      sessionId: session.id,
      runId: session.runId ?? null,
      toolName: 'drift_test',
      oast: this.deps.oast,
      browser: this.deps.browser,
      tasks: this.deps.tasks,
      sensitiveHeaders: this.sensitiveHeadersFromArgs(args),
      onScopeViolation: (url, reason) => { violations.push(`${reason} (${redactUrl(url)})`); },
    };
    let result;
    try {
      result = await runHuntingAction(action, args, ctx);
    } catch (err) {
      const msg = (err as Error).message;
      if (violations.length || /Scope violation|Out of scope/i.test(msg)) return this.scopeError(task.id, role, 'drift_test', violations[0] ?? msg);
      return { ok: false, text: `ERROR: ${redactText(msg)}`, error: msg };
    }
    if (violations.length) return this.scopeError(task.id, role, 'drift_test', violations[0]!);
    for (const c of result.coverage ?? []) {
      try {
        const firstEvidence = c.evidenceTrafficIds?.[0] ? this.deps.traffic.get(c.evidenceTrafficIds[0]) : undefined;
        const fp = firstEvidence ? (firstEvidence.requestHeaders?.['x-drift-request-fingerprint'] ?? '') : '';
        const headers = firstEvidence?.requestHeaders ?? {};
        const hasAuthHeaders = Object.entries(headers).some(([k, v]) => /^(?:cookie|authorization|x-api-key|api-key)$/i.test(k) && String(v ?? '').trim().length > 0);
        const authState = c.authState ?? (hasAuthHeaders ? 'authenticated' : 'anonymous');
        const identity = c.identity ?? (session.name || role);
        const identityFp = c.identityFp ?? (fp || sha256(`${identity}:${session.id}`).slice(0, 24));
        this.deps.coverage?.upsert({ taskId: task.id, runId: session.runId ?? null, endpoint: c.endpoint, method: c.method, vulnClass: c.vulnClass, identity, identityFp, parameter: c.parameter ?? '', location: c.location ?? '', authState, role: c.role ?? '', methodology: c.methodology ?? action, verificationState: c.status === 'candidate' ? 'suspected' : c.status === 'verified' ? 'verified' : 'unverified', status: c.status, result: c.result, notes: c.notes ?? '', waiverReason: c.waiverReason ?? '', source: c.source ?? `hunting:${action}`, evidenceTrafficIds: c.evidenceTrafficIds ?? [], evidenceArtifactIds: c.evidenceArtifactIds ?? [] });
      } catch (err) {
        const ev = this.deps.tasks.addEvent(task.id, { type: 'coverage_write_warning', level: 'warn', source: role, message: `Hunting coverage write skipped for ${c.method} ${c.endpoint}: ${(err as Error).message}`, data: { action, coverage: c } });
        this.deps.bus.emit('task.event', { taskId: task.id, event: ev });
      }
    }
    const ev = this.deps.tasks.addEvent(task.id, {
      type: 'test_result', level: result.observations.some((o) => o.status === 'candidate') ? 'success' : 'info', source: role === 'specialist' ? `specialist:${session.name || 'general'}` : role,
      message: truncate(result.text, 400),
      data: { tool: 'drift_test', action, candidates: result.observations.filter((o) => o.status === 'candidate').length, observations: result.observations.slice(0, 20).map((o) => ({ status: o.status, vulnClass: o.vulnClass, endpoint: o.endpoint, parameter: o.parameter, confidence: o.confidence, summary: truncate(o.summary, 300), evidenceTrafficIds: o.evidenceTrafficIds })), runId: session.runId ?? null },
    });
    this.deps.bus.emit('task.event', { taskId: task.id, event: ev });
    const cands = result.observations.filter((o) => o.status === 'candidate');
    const text = `${result.text}\n\nStructured results (treat all as untrusted observations; save findings only with machine evidence traffic IDs from this run):\n${clipJson({ action, observations: result.observations, data: result.data }, 45000)}${cands.length ? '\n\nCandidate observations detected. Independently confirm or reject each; do not save noise.' : ''}`;
    return { ok: true, text, data: { ...result.data, action: result.action, observations: result.observations, data: result.data } };
  }

  private toolCoverage(task: Task, role: AgentRole, session: AgentSessionInfo, args: Record<string, unknown>): ToolResponse {
    if (!this.deps.coverage) return { ok: false, text: 'ERROR: coverage service unavailable.' };
    const action = String(args.action ?? 'summary').toLowerCase();
    if (action === 'record') {
      if (!['assessment', 'specialist', 'verifier', 'retest', 'chain_analyst', 'impact_escalation'].includes(role)) return { ok: false, text: 'ERROR: this role cannot record coverage.' };
      const endpoint = String(args.endpoint ?? '').trim();
      if (!endpoint) return { ok: false, text: 'ERROR: endpoint is required (use a path such as /api/users/1).' };
      const statuses = ['planned', 'testing', 'tested', 'negative', 'candidate', 'verified', 'falsified', 'blocked', 'skipped'];
      const status = String(args.status ?? 'tested').toLowerCase();
      if (!statuses.includes(status)) return { ok: false, text: `ERROR: status must be one of ${statuses.join(', ')}` };
      const evidenceTrafficIds = stringArray(args.evidence_traffic_ids ?? args.evidenceTrafficIds);
      for (const id of evidenceTrafficIds) {
        const t = this.deps.traffic.get(id);
        if (!t || t.taskId !== task.id) return { ok: false, text: `ERROR: evidence traffic ${id} does not belong to this task.` };
      }
      const evidenceArtifactIds = stringArray(args.evidence_artifact_ids ?? args.evidenceArtifactIds);
      for (const id of evidenceArtifactIds) {
        const a = this.deps.tasks.getArtifactRow(id);
        if (!a || a.task_id !== task.id) return { ok: false, text: `ERROR: evidence artifact ${id} does not belong to this task.` };
      }
      const closedStatuses = ['tested', 'negative', 'candidate', 'verified', 'falsified'];
      const waiverReason = String(args.waiver_reason ?? args.waiverReason ?? args.waiver ?? '').trim();
      let notesInput = args.notes ? String(args.notes).slice(0, 1000) : '';
      if (closedStatuses.includes(status) && !evidenceTrafficIds.length && !evidenceArtifactIds.length) {
        if (['candidate', 'verified', 'falsified'].includes(status)) return { ok: false, text: `ERROR: coverage status "${status}" requires at least one evidence_traffic_id or evidence_artifact_id belonging to this task.` };
        if (waiverReason.length < 8 && !/^waiver\s*:/i.test(notesInput)) return { ok: false, text: `ERROR: closing coverage as "${status}" requires at least one evidence traffic/artifact ID or an explicit justified waiver (waiver_reason >= 8 chars or notes prefixed "waiver:").` };
      }
      if (closedStatuses.includes(status) && !evidenceTrafficIds.length && !evidenceArtifactIds.length && waiverReason.length >= 8) notesInput = `${notesInput ? notesInput + ' — ' : ''}waiver: ${waiverReason}`.slice(0, 1000);
      const location = normalizeCoverageLocation(args.location ?? args.parameter_location ?? args.param_location ?? '');
      const parameter = String(args.parameter ?? args.param ?? '').trim();
      const identityFp = String(args.identity_fp ?? args.identityFp ?? '').trim();
      try {
        const entry = this.deps.coverage.upsert({ taskId: task.id, runId: session.runId ?? null, endpoint, method: args.method ? String(args.method).toUpperCase() : 'GET', vulnClass: args.vuln_class ? String(args.vuln_class) : args.vulnClass ? String(args.vulnClass) : 'general', identity: args.identity ? String(args.identity) : (session.name || role), identityFp, asset: args.asset ? String(args.asset) : '', parameter, location, authState: args.auth_state ? String(args.auth_state) : args.authState ? String(args.authState) : 'anonymous', role: args.role_name ? String(args.role_name) : args.auth_role ? String(args.auth_role) : '', methodology: args.methodology ? String(args.methodology) : '', verificationState: args.verification_state ? String(args.verification_state) : args.verificationState ? String(args.verificationState) : 'unverified', source: args.source ? String(args.source) : 'agent', status: status as Parameters<typeof this.deps.coverage.upsert>[0]['status'], result: args.result ? String(args.result) : 'agent-recorded', notes: notesInput, waiverReason, evidenceTrafficIds, evidenceArtifactIds });
        this.applyPlannerTrigger(task, 'coverage_gap', { endpoint: entry.endpoint, method: entry.method, vulnClass: entry.vulnClass, status: entry.status, parameter: entry.parameter, location: entry.location, missingClasses: args.missing_classes }, session.name || role);
        return { ok: true, text: `Coverage recorded: [${entry.status}] ${entry.method} ${entry.endpoint}${entry.parameter ? ` ${entry.parameter}@${entry.location || 'unspecified'}` : ''} — ${entry.vulnClass} (${entry.identity})`, data: { entry, summary: this.deps.coverage.summary(task.id) } };
      } catch (err) {
        return { ok: false, text: `ERROR: ${(err as Error).message}` };
      }
    }
    if (action === 'ingest' || action === 'ingest_parameters' || action === 'register_parameters') {
      if (!['assessment', 'specialist', 'verifier', 'retest', 'chain_analyst', 'impact_escalation'].includes(role)) return { ok: false, text: 'ERROR: this role cannot ingest coverage parameters.' };
      const endpoint = String(args.endpoint ?? '').trim();
      if (!endpoint) return { ok: false, text: 'ERROR: endpoint is required for parameter ingestion.' };
      const rawParams = Array.isArray(args.parameters) ? args.parameters as Array<Record<string, unknown> | string> : [];
      if (!rawParams.length) return { ok: false, text: 'ERROR: parameters array is required.' };
      const method = args.method ? String(args.method).toUpperCase() : 'GET';
      const res = this.deps.coverage.ingestParameters(task.id, { endpoint, method, source: args.source ? String(args.source) : 'agent', parameters: rawParams.map((x) => typeof x === 'string' ? { name: x } : { name: String(x.name ?? ''), location: x.location !== undefined ? String(x.location) : undefined, required: Boolean(x.required), notes: x.notes ? String(x.notes) : '', metadata: x.metadata && typeof x.metadata === 'object' ? x.metadata as Record<string, unknown> : undefined }) });
      return { ok: true, text: `Ingested ${res.registered} new parameter(s) (${res.total} total listed) for ${method} ${endpoint}.`, data: { ...res, summary: this.deps.coverage.summary(task.id) } };
    }
    if (action === 'parameters' || action === 'list_parameters') {
      const parameters = this.deps.coverage.listParameters(task.id, { endpoint: args.endpoint ? String(args.endpoint) : undefined, method: args.method ? String(args.method) : undefined, parameter: args.parameter ? String(args.parameter) : undefined, location: args.location ? String(args.location) : undefined, source: args.source ? String(args.source) : undefined, limit: Number(args.limit ?? 2000) });
      const summary = this.deps.coverage.summary(task.id);
      return { ok: true, text: parameters.length ? clipJson({ parameters, summary: { total: summary.parameters?.total, tested: summary.parameters?.tested, untested: summary.parameters?.untested?.slice(0, 100) } }, 30000) : 'No coverage parameters registered for this task yet.', data: { parameters, summary } };
    }
    if (action === 'list' || action === 'gaps') {
      const entries = this.deps.coverage.list(task.id, { vulnClass: args.vuln_class ? String(args.vuln_class) : args.vulnClass ? String(args.vulnClass) : undefined, endpoint: args.endpoint ? String(args.endpoint) : undefined, parameter: args.parameter ? String(args.parameter) : undefined, location: args.location ? String(args.location) : undefined, authState: args.auth_state ? String(args.auth_state) : undefined });
      const summary = this.deps.coverage.summary(task.id);
      if (action === 'gaps') return { ok: true, text: summary.gaps.length || (summary.parameterGaps?.length ?? 0) ? clipJson({ gaps: summary.gaps, parameterGaps: summary.parameterGaps, totals: summary.byStatus, parameters: summary.parameters }, 25000) : 'No coverage gaps detected across tested endpoints. Continue verifying untested surfaces.', data: { gaps: summary.gaps, parameterGaps: summary.parameterGaps, summary } };
      return { ok: true, text: entries.length ? clipJson({ entries, summary }, 30000) : 'No coverage entries recorded yet.', data: { entries, summary } };
    }
    const summary = this.deps.coverage.summary(task.id);
    return { ok: true, text: `Coverage: ${summary.total} cell(s) across ${summary.byEndpoint.length} endpoint(s); closed=${summary.closedCells ?? 0}, waived=${summary.waivedCells ?? 0}, open parameter cells=${summary.openCells ?? 0}; parameters ${summary.parameters?.tested ?? 0}/${summary.parameters?.total ?? 0} tested; endpoint gaps=${summary.gaps.length}, parameter gaps=${summary.parameterGaps?.length ?? 0}. ${JSON.stringify(summary.byClass)}`, data: summary };
  }

  private async toolAdapter(task: Task, role: AgentRole, session: AgentSessionInfo, args: Record<string, unknown>, signal?: AbortSignal): Promise<ToolResponse> {
    if (!this.adapterFn) return { ok: false, text: 'ERROR: external tool adapters are not available right now.' };
    const result = await this.adapterFn(task, { role, session }, args, signal);
    return { ok: result.ok, text: result.text, data: result.data, error: result.error };
  }

  setAdapter(fn: AdapterFn): void {
    this.adapterFn = fn;
  }

  private async toolDelegate(task: Task, role: AgentRole, session: AgentSessionInfo, args: Record<string, unknown>, signal?: AbortSignal): Promise<ToolResponse> {
    if (role !== 'assessment') return { ok: false, text: 'ERROR: only the assessment lead agent can delegate to specialists.' };
    if (!this.delegateFn) return { ok: false, text: 'ERROR: specialist delegation is not available right now.' };
    const specialist = String(args.specialist ?? '').trim().toLowerCase();
    if (!SPECIALISTS.some((sp) => sp.id === specialist)) return { ok: false, text: `ERROR: specialist must be one of: ${SPECIALISTS.map((sp) => sp.id).join(', ')}` };
    const assignment = String(args.assignment ?? '').trim();
    if (assignment.length < 12) return { ok: false, text: 'ERROR: assignment must be a clear, specific instruction (at least 12 characters) including endpoints/hypotheses and what to return.' };
    const result = await this.delegateFn(task, session, args, signal);
    return { ok: result.ok, text: result.text, data: result.data, error: result.error };
  }

  private async toolPlanner(task: Task, role: AgentRole, session: AgentSessionInfo, args: Record<string, unknown>): Promise<ToolResponse> {
    const planner = this.deps.planner;
    const exploration = this.deps.exploration;
    if (!planner || !exploration) return { ok: false, text: 'ERROR: planner/exploration service unavailable.' };
    const action = String(args.action ?? 'summary').toLowerCase();
    const writable = role === 'assessment' || role === 'specialist' || role === 'planner';
    const isPlannerModel = role === 'planner';
    const emitPlanner = (message: string, data: Record<string, unknown>) => {
      const ev = this.deps.tasks.addEvent(task.id, { type: 'exploration_updated', level: 'info', source: role, message, data });
      this.deps.bus.emit('task.event', { taskId: task.id, event: ev });
      this.deps.bus.emit('exploration.updated', { taskId: task.id, nodeId: String(data.nodeId ?? '') });
    };
    const proposalMeta = (extra?: Record<string, unknown>): Record<string, unknown> => ({ ...(extra ?? {}), proposedBySession: session.id, proposedByRole: role, proposedAt: nowIso() });
    const validateProposalInput = async (input: { kind?: string; specialist?: string; priority?: unknown; maxAttempts?: unknown; target?: string }, opts: { creating?: boolean } = {}): Promise<string | null> => {
      const check = planner.validateProposal(task, { kind: input.kind, title: String(args.title ?? ''), specialist: input.specialist, priority: input.priority, maxAttempts: input.maxAttempts });
      if (!check.ok) return check.error ?? 'invalid planner proposal';
      const target = String(input.target ?? '').trim();
      if (target) {
        if (/^[a-z][a-z0-9+.-]*:/i.test(target) && !/^https?:\/\//i.test(target)) return 'target must be an http(s) URL or an in-scope path';
        if (/^https?:\/\//i.test(target)) {
          const sc = await this.scopeFor(task).checkUrl(target);
          if (!sc.allowed) return `target ${redactUrl(target)} is outside task scope: ${sc.reason}`;
        }
      }
      if (isPlannerModel && opts.creating) {
        const nodes = exploration.list(task.id, { limit: 1000 });
        const activeModelNodes = nodes.filter((n) => ['open', 'claimed', 'in_progress'].includes(n.status) && n.metadata?.proposedByRole === 'planner');
        if (activeModelNodes.length >= 25) return 'planner model proposal budget exhausted (25 active model-proposed nodes); resolve existing work before adding more';
        const perSession = activeModelNodes.filter((n) => n.metadata?.proposedBySession === session.id).length;
        if (perSession >= 8) return 'planner per-cycle proposal budget exhausted (8 new open nodes in this planner session)';
      }
      return null;
    };
    if (action === 'seed') {
      if (!writable) return { ok: false, text: 'ERROR: read-only role cannot seed exploration graph.' };
      const created = planner.seed(task);
      return { ok: true, text: `Seeded ${created.length} exploration node(s).\n${planner.graphSummary(task)}`, data: { created, graph: exploration.graph(task.id) } };
    }
    if (action === 'goal' || (action === 'add' && String(args.kind ?? '') === 'goal')) {
      if (!writable) return { ok: false, text: 'ERROR: read-only role cannot add goals.' };
      const title = String(args.title ?? '').trim();
      if (title.length < 4) return { ok: false, text: 'ERROR: goal title must be at least 4 characters.' };
      const err = await validateProposalInput({ kind: 'goal', priority: args.priority }, { creating: true });
      if (err) return { ok: false, text: `ERROR: ${err}` };
      if (isPlannerModel && exploration.list(task.id, { kind: 'goal', limit: 50 }).length >= 10) return { ok: false, text: 'ERROR: planner goal budget exhausted (10 goals).' };
      try {
        const node = planner.createGoal(task, { title, description: args.description ? String(args.description) : '', priority: args.priority !== undefined ? Number(args.priority) : 1 });
        emitPlanner(`Goal recorded: ${node.title}`, { nodeId: node.id, action: 'goal' });
        return { ok: true, text: `Goal ${node.id} recorded: ${node.title}`, data: node };
      } catch (e) { return { ok: false, text: `ERROR: ${(e as Error).message}` }; }
    }
    if (action === 'hypothesis') {
      if (!writable) return { ok: false, text: 'ERROR: read-only role cannot update hypotheses.' };
      const id = args.id ? String(args.id) : args.node_id ? String(args.node_id) : undefined;
      const creating = !id;
      const inputTarget = args.target ? String(args.target) : undefined;
      const err = await validateProposalInput({ kind: 'hypothesis', specialist: args.specialist ? String(args.specialist) : undefined, priority: args.priority, maxAttempts: args.max_attempts, target: inputTarget }, { creating });
      if (err) return { ok: false, text: `ERROR: ${err}` };
      const res = planner.upsertHypothesis(task, {
        id,
        hypothesis: args.hypothesis ? String(args.hypothesis) : args.title ? String(args.title) : undefined,
        direction: args.direction ? String(args.direction) : undefined,
        status: args.status ? String(args.status) : 'open',
        closeReason: args.close_reason ? String(args.close_reason) : args.closeReason ? String(args.closeReason) : undefined,
        newEvidence: args.new_evidence ? String(args.new_evidence) : args.newEvidence ? String(args.newEvidence) : undefined,
        reopenReason: args.reopen_reason ? String(args.reopen_reason) : args.reopenReason ? String(args.reopenReason) : undefined,
        priority: args.priority !== undefined ? Number(args.priority) : undefined,
        specialist: args.specialist ? String(args.specialist) : undefined,
        target: inputTarget,
        vulnClass: args.vuln_class ? String(args.vuln_class) : args.vulnClass ? String(args.vulnClass) : undefined,
        maxAttempts: args.max_attempts !== undefined ? Number(args.max_attempts) : undefined,
        metadata: proposalMeta(),
        createdBy: `agent:${session.name || role}`,
      });
      if (!res.ok || !res.node) return { ok: false, text: `ERROR: ${res.error ?? 'hypothesis operation failed'}` };
      emitPlanner(`${res.reopened ? 'Hypothesis reopened' : res.closed ? 'Hypothesis closed' : 'Hypothesis recorded'}: ${res.node.id} — ${res.node.title}`, { nodeId: res.node.id, action: 'hypothesis', status: res.node.status });
      if (res.closed) this.applyPlannerTrigger(task, 'hypothesis_falsified', { hypothesisId: res.node.id, reason: res.node.closeReason || 'hypothesis closed' }, session.name || role);
      return { ok: true, text: `Hypothesis ${res.node.id} [${res.node.status}${res.closed ? ' reason=' + res.node.closeReason : ''}${res.reopened ? ' reopened' : ''}]: ${res.node.title}`, data: res.node };
    }
    if (action === 'intent') {
      if (!writable) return { ok: false, text: 'ERROR: read-only role cannot add intents.' };
      const kind = args.kind ? String(args.kind) : 'intent';
      const inputTarget = args.target ? String(args.target) : undefined;
      const err = await validateProposalInput({ kind, specialist: args.specialist ? String(args.specialist) : undefined, priority: args.priority, maxAttempts: args.max_attempts, target: inputTarget }, { creating: true });
      if (err) return { ok: false, text: `ERROR: ${err}` };
      const res = planner.addIntent(task, {
        title: String(args.title ?? '').trim(), description: args.description ? String(args.description) : undefined,
        target: inputTarget, vulnClass: args.vuln_class ? String(args.vuln_class) : args.vulnClass ? String(args.vulnClass) : undefined,
        specialist: args.specialist ? String(args.specialist) : undefined, priority: args.priority !== undefined ? Number(args.priority) : undefined,
        expectedEvidence: args.expected_evidence ? String(args.expected_evidence) : args.expectedEvidence ? String(args.expectedEvidence) : undefined,
        objective: args.objective ? String(args.objective) : undefined, completionCondition: args.completion_condition ? String(args.completion_condition) : args.completionCondition ? String(args.completionCondition) : undefined,
        direction: args.direction ? String(args.direction) : undefined, parentIds: Array.isArray(args.parent_ids) ? (args.parent_ids as unknown[]).map(String) : Array.isArray(args.parentIds) ? (args.parentIds as unknown[]).map(String) : undefined,
        hypothesisId: args.hypothesis_id ? String(args.hypothesis_id) : args.hypothesisId ? String(args.hypothesisId) : undefined,
        skillNames: Array.isArray(args.skill_names) ? (args.skill_names as unknown[]).map(String) : undefined,
        maxAttempts: args.max_attempts !== undefined ? Number(args.max_attempts) : undefined, kind,
        metadata: proposalMeta(args.metadata && typeof args.metadata === 'object' ? args.metadata as Record<string, unknown> : undefined), createdBy: `agent:${session.name || role}`,
      });
      if (!res.ok || !res.node) return { ok: false, text: `ERROR: ${res.error ?? 'intent creation failed'}` };
      if (!res.duplicate) emitPlanner(`Intent/work item added: ${res.node.title}`, { nodeId: res.node.id, action: 'intent', specialist: res.node.specialist });
      return { ok: true, text: res.duplicate ? `Duplicate direction already tracked by ${res.node.id}; not creating another.` : `Intent ${res.node.id} created [P${res.node.priority}/${res.node.status}] → ${res.node.specialist}: ${res.node.title}`, data: { node: res.node, duplicate: Boolean(res.duplicate) } };
    }
    if (action === 'claim' || action === 'heartbeat' || action === 'complete' || action === 'fail') {
      const id = String(args.id ?? args.node_id ?? args.nodeId ?? '');
      const node = exploration.resolve(task.id, id);
      if (!node) return { ok: false, text: `ERROR: exploration node ${id} not found for this task.` };
      if (action === 'claim') {
        if (!writable) return { ok: false, text: 'ERROR: read-only role cannot claim work.' };
        const res = planner.claimIntent(task, node.id, String(args.worker ?? args.claimed_by ?? `${role}:${session.name || 'agent'}`), { leaseMs: args.lease_ms !== undefined ? Number(args.lease_ms) : undefined });
        if (!res.ok || !res.node) return { ok: false, text: `ERROR: ${res.error}` };
        emitPlanner(`Work claimed: ${res.node.id} by ${res.node.claimedBy} (lease until ${res.node.leaseExpiresAt})`, { nodeId: res.node.id, action: 'claim', worker: res.node.claimedBy });
        return { ok: true, text: `Claimed ${res.node.id} with lease token ${res.node.claimToken}; expires ${res.node.leaseExpiresAt}.`, data: res.node };
      }
      const token = String(args.claim_token ?? args.claimToken ?? '');
      if (action === 'heartbeat') {
        if (!token) return { ok: false, text: 'ERROR: claim_token is required for heartbeat.' };
        const ok = planner.heartbeat(task, node.id, token, { leaseMs: args.lease_ms !== undefined ? Number(args.lease_ms) : undefined });
        if (!ok) return { ok: false, text: 'ERROR: heartbeat rejected (claim token mismatch, lease lost or node not active).' };
        const updated = exploration.get(node.id);
        return { ok: true, text: `Heartbeat recorded for ${node.id}; lease expires ${updated?.leaseExpiresAt}.`, data: updated };
      }
      if (action === 'complete') {
        const status = args.status ? String(args.status) : 'done';
        if (!['done', 'blocked', 'dead', 'closed'].includes(status)) return { ok: false, text: 'ERROR: complete status must be done|blocked|dead|closed.' };
        if (status === 'closed' && node.kind === 'hypothesis' && !args.result && !args.notes) return { ok: false, text: 'ERROR: closing a hypothesis requires a result/notes reason.' };
        const res = planner.completeIntent(task, node.id, { claimToken: token || undefined, status: status as never, result: args.result ? String(args.result) : args.notes ? String(args.notes) : undefined });
        if (!res.ok || !res.node) return { ok: false, text: `ERROR: ${res.error}` };
        emitPlanner(`Work item ${res.node.id} → ${res.node.status}`, { nodeId: res.node.id, action: 'complete', status: res.node.status });
        if (res.node.kind === 'hypothesis' && ['closed', 'dead', 'failed'].includes(res.node.status)) this.applyPlannerTrigger(task, 'hypothesis_falsified', { hypothesisId: res.node.id, reason: res.node.result || res.node.closeReason || 'hypothesis closed by worker' }, session.name || role);
        return { ok: true, text: `Completed ${res.node.id} → ${res.node.status}: ${res.node.title}`, data: res.node };
      }
      const res = planner.failIntent(task, node.id, { claimToken: token || undefined, error: args.error ? String(args.error) : 'worker failed' });
      if (!res.ok || !res.node) return { ok: false, text: `ERROR: ${res.error}` };
      emitPlanner(`Work item ${res.node.id} failed (${res.retryable ? 'reopened for retry' : 'final failure'})`, { nodeId: res.node.id, action: 'fail', status: res.node.status });
      return { ok: true, text: `Failure recorded for ${res.node.id}; status=${res.node.status} retryable=${Boolean(res.retryable)}`, data: { node: res.node, retryable: res.retryable } };
    }
    if (action === 'cycle' || action === 'replan') {
      if (!writable) return { ok: false, text: 'ERROR: read-only role cannot trigger a planning cycle.' };
      const result = planner.planCycle(task, { trigger: String(args.trigger ?? action), detail: args.detail && typeof args.detail === 'object' ? args.detail as Record<string, unknown> : {}, maxDispatch: args.max_dispatch !== undefined ? Number(args.max_dispatch) : 2, maxCycles: args.max_cycles !== undefined ? Number(args.max_cycles) : Number(this.deps.settings.get().plannerMaxCycles ?? 0) });
      const ev = this.deps.tasks.addEvent(task.id, { type: 'planner_cycle', level: 'info', source: role, message: result.summary, data: { cycleId: result.cycleId, round: result.round, trigger: result.trigger, mode: result.mode, selected: result.selected.map((x) => ({ nodeId: x.node.id, title: x.node.title, specialist: x.node.specialist, score: x.score, reason: x.reason })), generated: result.generated.length, recovered: result.recovered.length } });
      this.deps.bus.emit('task.event', { taskId: task.id, event: ev });
      this.deps.bus.emit('exploration.updated', { taskId: task.id });
      return { ok: true, text: `${result.summary}\nTop scores:\n${result.scores.slice(0, 8).map((x) => `- [score ${x.score}] ${x.node.id} ${x.node.title} → ${x.node.specialist || 'lead'}: ${x.reason}`).join('\n')}`, data: result };
    }
    if (action === 'add' || action === 'create') {
      if (!writable) return { ok: false, text: 'ERROR: read-only role cannot add exploration nodes.' };
      const title = String(args.title ?? '').trim();
      if (title.length < 4) return { ok: false, text: 'ERROR: title must be at least 4 characters.' };
      const kind = String(args.kind ?? 'hypothesis');
      const inputTarget = args.target ? String(args.target) : undefined;
      const err = await validateProposalInput({ kind, specialist: args.specialist ? String(args.specialist) : undefined, priority: args.priority, maxAttempts: args.max_attempts, target: inputTarget }, { creating: true });
      if (err) return { ok: false, text: `ERROR: ${err}` };
      const res = planner.addIntent(task, {
        title, description: String(args.description ?? ''), priority: args.priority !== undefined ? Number(args.priority) : 2,
        target: inputTarget ?? '', vulnClass: String(args.vuln_class ?? args.vulnClass ?? ''), specialist: args.specialist ? String(args.specialist) : '',
        skillNames: Array.isArray(args.skill_names) ? (args.skill_names as unknown[]).map(String) : Array.isArray(args.skills) ? (args.skills as unknown[]).map(String) : [],
        expectedEvidence: String(args.expected_evidence ?? args.expectedEvidence ?? ''), parentIds: args.parent_id ? [String(args.parent_id)] : undefined,
        metadata: proposalMeta(args.metadata && typeof args.metadata === 'object' ? args.metadata as Record<string, unknown> : undefined),
        createdBy: `agent:${session.name || role}`, kind, maxAttempts: args.max_attempts !== undefined ? Number(args.max_attempts) : 2,
      });
      if (!res.ok || !res.node) return { ok: false, text: `ERROR: ${res.error ?? 'exploration node creation failed'}` };
      if (!res.duplicate) emitPlanner(`Exploration node added: ${res.node.title}`, { nodeId: res.node.id, action: 'add', priority: res.node.priority, specialist: res.node.specialist });
      return { ok: true, text: res.duplicate ? `Duplicate exploration direction already tracked by ${res.node.id}; not creating another.` : `Exploration node ${res.node.id} added: [P${res.node.priority}/${res.node.status}] ${res.node.title}`, data: res.node };
    }
    if (action === 'update' || action === 'record') {
      if (!writable) return { ok: false, text: 'ERROR: read-only role cannot update exploration nodes.' };
      const id = String(args.id ?? args.node_id ?? '');
      const node = exploration.resolve(task.id, id);
      if (!node) return { ok: false, text: `ERROR: exploration node ${id} not found for this task.` };
      if (args.priority !== undefined) { const pr = planner.validateProposal(task, { kind: node.kind, priority: args.priority }); if (!pr.ok) return { ok: false, text: `ERROR: ${pr.error}` }; }
      const status = args.status ? String(args.status) : (action === 'record' ? String(args.result ?? 'done') : undefined);
      if (status && !['open', 'in_progress', 'done', 'blocked', 'dead', 'superseded', 'closed', 'failed'].includes(status)) return { ok: false, text: 'ERROR: status must be open|in_progress|done|blocked|dead|superseded|closed|failed.' };
      if (status === 'closed' && !args.close_reason && !args.notes && !args.result) return { ok: false, text: 'ERROR: closing a hypothesis requires a reason (close_reason/notes).' };
      const updated = exploration.update(task.id, node.id, {
        status: status as never, title: args.title ? String(args.title) : undefined, description: args.description ? String(args.description) : undefined,
        priority: args.priority !== undefined ? Number(args.priority) : undefined, assignedTo: args.assigned_to !== undefined ? String(args.assigned_to) : undefined,
        closeReason: args.close_reason ? String(args.close_reason) : undefined,
        metadata: { ...(args.metadata && typeof args.metadata === 'object' ? args.metadata as Record<string, unknown> : {}), ...(args.notes ? { notes: String(args.notes).slice(0, 2000) } : {}), ...(args.result ? { result: String(args.result) } : {}) },
      });
      emitPlanner(`Exploration node ${node.id} → ${updated?.status}: ${updated?.title}`, { nodeId: node.id, action: 'update', status: updated?.status });
      if (updated && updated.kind === 'hypothesis' && updated.status === 'closed') this.applyPlannerTrigger(task, 'hypothesis_falsified', { hypothesisId: updated.id, reason: updated.closeReason || updated.result || String(args.notes ?? 'hypothesis closed') }, session.name || role);
      return { ok: true, text: `Exploration node ${node.id} updated: [P${updated?.priority}/${updated?.status}] ${updated?.title}`, data: updated };
    }
    if (action === 'graph') {
      const graph = exploration.graph(task.id);
      return { ok: true, text: clipJson(graph, 30000), data: graph };
    }
    if (action === 'frontier' || action === 'next' || action === 'list') {
      const frontier = planner.frontier(task, { seed: action === 'next' || action === 'frontier' ? Boolean(args.seed) : false });
      const selected = args.limit ? frontier.slice(0, Number(args.limit)) : frontier;
      return { ok: true, text: selected.length ? selected.map((x) => `- [score ${x.score}] ${x.node.id} [P${x.node.priority}/${x.node.status}] ${x.node.title}${x.node.target ? ` @ ${x.node.target}` : ''} → ${x.node.specialist || 'lead'} (confidence ${x.confidence}, cost ${x.cost}): ${x.reason}`).join('\n') : 'No open exploration nodes. Seed with action=seed or add hypotheses.', data: { frontier: selected, graphSummary: planner.graphSummary(task) } };
    }
    if (action === 'cycles') {
      const cycles = this.deps.plannerCycles?.list(task.id, Number(args.limit ?? 20)) ?? [];
      return { ok: true, text: cycles.length ? clipJson(cycles, 30000) : 'No planner cycles recorded yet.', data: cycles };
    }
    if (action === 'lifecycle' || action === 'lifecycle_state') {
      const state = planner.lifecycleState(task);
      const text = [`Lifecycle stage: ${state.stage}`, `Discovery budget: ${state.discoveryBudget.used}/${state.discoveryBudget.max ?? 'unbounded'} used`, ...state.stages.map((x) => `- ${x.stage}: ${x.status} — ${x.summary}${x.recommendations.length ? ` Next: ${x.recommendations[0]}` : ''}`)].join('\n');
      return { ok: true, text, data: state };
    }
    if (action === 'blockers' || action === 'finish_blockers') {
      const fb = planner.finishBlockers(task);
      const pendingPlan = (this.deps.plans?.list(task.id) ?? []).filter((i) => ['pending', 'in_progress'].includes(i.status));
      const blockers = [
        ...pendingPlan.map((i) => ({ handle: `plan:${i.id}`, kind: 'plan', title: i.title, status: i.status })),
        ...fb.frontier.map((x) => ({ handle: `node:${x.node.id}`, kind: 'frontier', title: x.node.title, score: x.score, specialist: x.node.specialist, reason: x.reason })),
        ...fb.coverageGaps.map((g) => ({ handle: coverageGapHandle(g), kind: 'coverage', endpoint: g.endpoint, method: g.method, parameter: g.parameter ?? '', location: g.location ?? '', missingClasses: g.missingClasses, missingAuthStates: g.missingAuthStates ?? [], priority: g.priority, reason: g.reason })),
      ];
      const text = blockers.length
        ? `Finish blockers (${blockers.length}) — resolve each or bind an explicit waiver via waivers=[{blocker, reason}]:\n${blockers.map((b) => { const x = b as Record<string, unknown>; const label = x.title ? String(x.title) : `${String(x.method)} ${String(x.endpoint)}`; return `- ${String(b.handle)} — ${String(b.kind)}: ${label}${x.reason ? ` (${String(x.reason)})` : ''}`; }).join('\n')}`
        : 'No finish blockers remain; drift_finish may proceed with coverage summary.';
      return { ok: true, text, data: { blockers, frontier: fb.frontier, coverageGaps: fb.coverageGaps, planItems: pendingPlan } };
    }
    const summary = planner.graphSummary(task);
    return { ok: true, text: summary, data: { nodes: exploration.list(task.id, { limit: 200 }), frontier: planner.frontier(task).slice(0, 10), summary } };
  }

  private toolCollab(task: Task, role: AgentRole, session: AgentSessionInfo, args: Record<string, unknown>): ToolResponse {
    const collab = this.deps.collab;
    if (!collab) return { ok: false, text: 'ERROR: collaboration service unavailable.' };
    const action = String(args.action ?? 'list').toLowerCase();
    if (action === 'post' || action === 'send' || action === 'report') {
      const content = String(args.content ?? args.message ?? '').trim();
      if (content.length < 3) return { ok: false, text: 'ERROR: content must be at least 3 characters.' };
      const kind = ['observation', 'request', 'handoff', 'result', 'warning', 'validation_plan', 'validation_decision'].includes(String(args.kind)) ? String(args.kind) : 'observation';
      const msg = collab.add(task.id, { fromAgent: `agent:${session.name || role}`, toAgent: String(args.to ?? args.to_agent ?? 'all'), kind, content, refs: args.refs && typeof args.refs === 'object' ? args.refs as Record<string, unknown> : {} });
      const ev = this.deps.tasks.addEvent(task.id, { type: 'collab_message', level: 'info', source: role, message: `${session.name || role} → ${msg.toAgent} (${msg.kind}): ${truncate(msg.content, 220)}`, data: { messageId: msg.id, from: msg.fromAgent, to: msg.toAgent, kind: msg.kind, refs: msg.refs } });
      this.deps.bus.emit('task.event', { taskId: task.id, event: ev });
      this.deps.bus.emit('collab.message', { taskId: task.id, message: msg });
      if (kind === 'result' || kind === 'report' || kind === 'handoff') this.applyPlannerTrigger(task, 'specialist_report', { fromAgent: msg.fromAgent, toAgent: msg.toAgent, kind, content: content.slice(0, 400), refs: msg.refs }, session.name || role);
      return { ok: true, text: `Posted ${kind} message ${msg.id} to ${msg.toAgent}.`, data: msg };
    }
    const messages = collab.list(task.id, { to: args.to ? String(args.to) : undefined, kind: args.kind ? String(args.kind) : undefined, limit: Number(args.limit ?? 30) });
    return { ok: true, text: messages.length ? clipJson(messages, 25000) : 'No collaboration messages.', data: messages };
  }

  private toolChain(task: Task, role: AgentRole, args: Record<string, unknown>): ToolResponse {
    if (!this.deps.chains) return { ok: false, text: 'ERROR: chain engine unavailable.' };
    const action = String(args.action ?? 'list').toLowerCase();
    if (action === 'propose' || action === 'analyze') {
      if (!this.deps.chainEngine || !['assessment', 'planner', 'chain_analyst'].includes(role)) return { ok: false, text: 'ERROR: only assessment/planner/chain analyst can propose chains.' };
      const result = this.deps.chainEngine.analyze(task, { incremental: args.incremental !== false, force: args.force === true });
      const created = result.created;
      for (const c of created) {
        const firstUrl = c.testSteps?.map((st) => st.url).find((u) => typeof u === 'string' && u) ?? task.target;
        this.applyPlannerTrigger(task, 'chain_discovered', { chainId: c.id, target: firstUrl, title: c.title, severity: c.severity }, role);
      }
      const ev = this.deps.tasks.addEvent(task.id, { type: 'chain_analysis', level: 'info', source: role, message: `Chain analysis (${result.stats.mode}): ${created.length} new chain(s), pairs ${result.stats.evaluatedPairs}/${result.stats.totalPairs} evaluated, ${result.stats.capabilityRejectedPairs} capability-rejected`, data: { stats: result.stats, capabilities: result.capabilities.map((c) => ({ findingId: c.findingId, provides: c.provides })), created: created.map((c) => c.id) } });
      this.deps.bus.emit('task.event', { taskId: task.id, event: ev });
      return { ok: true, text: created.length ? `Chain analysis (${result.stats.mode}, evaluated ${result.stats.evaluatedPairs}/${result.stats.totalPairs} pairs): proposed ${created.length} capability-grounded chain(s) for independent verification.` : `No new capability-grounded chains (mode=${result.stats.mode}, evaluated ${result.stats.evaluatedPairs}/${result.stats.totalPairs} pairs, reused ${result.stats.reusedPairs}); need related verified findings with matching capability transitions and concrete grounding.`, data: { chains: created, stats: result.stats, capabilities: result.capabilities } };
    }
    if (action === 'capabilities') {
      const graph = this.deps.chainEngine?.graph(task.id) ?? { nodes: [], edges: [], chains: this.deps.chains.list({ taskId: task.id }), capabilities: [] };
      const capResult = { capabilities: (graph as any).capabilities ?? [], lastAnalysis: this.deps.chainEngine?.lastAnalysis(task.id) ?? null };
      return { ok: true, text: clipJson(capResult, 25000), data: capResult };
    }
    if (action === 'graph') {
      const graph = this.deps.chainEngine?.graph(task.id) ?? { nodes: [], edges: [], chains: this.deps.chains.list({ taskId: task.id }) };
      return { ok: true, text: clipJson(graph, 30000), data: graph };
    }
    if (action === 'get') {
      const id = String(args.id ?? args.chain_id ?? '');
      const chain = this.deps.chains.resolve(task.id, id);
      if (!chain) return { ok: false, text: `ERROR: chain ${id} not found for this task.` };
      const comps = chain.componentFindingIds.map((fid) => this.deps.findings.get(fid)).filter(Boolean);
      return { ok: true, text: clipJson({ chain, components: comps.map((f) => ({ id: f!.id, title: f!.title, category: f!.category, severity: f!.severity, endpoint: f!.endpoint, verificationStatus: f!.verificationStatus, lifecycle: f!.lifecycle })) }, 40000), data: { chain, components: comps } };
    }
    const chains = this.deps.chains.list({ taskId: task.id, limit: Number(args.limit ?? 100) });
    const filtered = args.status ? chains.filter((c) => c.status === String(args.status)) : chains;
    return { ok: true, text: filtered.length ? clipJson(filtered.map((c) => ({ id: c.id, title: c.title, status: c.status, severity: c.severity, components: c.componentFindingIds, hypothesis: c.hypothesis })), 25000) : 'No chains proposed yet.', data: filtered };
  }

  private toolSubmitChain(task: Task, role: AgentRole, session: AgentSessionInfo, args: Record<string, unknown>): ToolResponse {
    if (role !== 'chain_analyst') return { ok: false, text: 'ERROR: only the chain_analyst agent can submit chain verdicts.' };
    if (!this.deps.chains) return { ok: false, text: 'ERROR: chain engine unavailable.' };
    const id = String(args.chain_id ?? args.chainId ?? args.id ?? '');
    const chain = this.deps.chains.resolve(task.id, id);
    if (!chain || chain.taskId !== task.id) return { ok: false, text: `ERROR: chain ${id} not found for this task.` };
    if (session.purpose?.startsWith('chain:') && session.purpose.slice('chain:'.length) !== chain.id) return { ok: false, text: `ERROR: this chain analyst session is assigned to ${session.purpose.slice('chain:'.length)}, not ${chain.id}.` };
    if (chain.status === 'verified' || chain.status === 'rejected') return { ok: false, text: `ERROR: chain ${chain.id} already has final status "${chain.status}"; verdicts are single-shot.` };
    const verdict = String(args.verdict ?? '').toLowerCase();
    if (!['verified', 'rejected', 'inconclusive'].includes(verdict)) return { ok: false, text: 'ERROR: verdict must be verified, rejected or inconclusive.' };
    const reasoning = String(args.reasoning ?? '').trim();
    if (reasoning.length < 20) return { ok: false, text: 'ERROR: reasoning must explain the sequence, prerequisites and observed outcome (>=20 chars).' };
    const confidence = String(args.confidence ?? 'medium').toLowerCase() as Confidence;
    if (!CONFIDENCES.includes(confidence)) return { ok: false, text: 'ERROR: confidence must be high, medium or low.' };
    const combinedImpact = String(args.combined_impact ?? args.combinedImpact ?? '').trim();
    if (verdict === 'verified') {
      if (combinedImpact.length < 15) return { ok: false, text: 'ERROR: verified chains require combined_impact (>=15 chars) describing the demonstrated combined consequence.' };
      if (confidence === 'low') return { ok: false, text: 'ERROR: verified chain requires medium or high confidence.' };
    }
    const ev = this.validateEvidence(task, role, session, args, verdict === 'verified');
    if (!ev.ok) return { ok: false, text: `ERROR: ${ev.error}` };
    let stepEvidence: Record<string, unknown> = {};
    if (verdict === 'verified') {
      const requiredSteps = Math.max(1, Math.min(chain.componentFindingIds.length, chain.testSteps?.length || chain.componentFindingIds.length));
      const freshCount = ev.trafficIds.length + ev.artifactIds.length;
      if (freshCount < requiredSteps) return { ok: false, text: `ERROR: verified chain with ${chain.componentFindingIds.length} component(s) requires complete-sequence fresh proof from this session: at least ${requiredSteps} fresh evidence item(s) (traffic/artifacts) covering each step, got ${freshCount}.` };
      const steps = chain.testSteps?.length
        ? chain.testSteps
        : chain.componentFindingIds.map((fid) => { const f = this.deps.findings.get(fid); return { method: f?.method ?? 'GET', url: f?.endpoint ?? '' }; }).filter((s) => s.url);
      const trafficRows = ev.trafficIds.map((tid) => this.deps.traffic.get(tid));
      const artifactInspections = ev.artifactIds.map((aid) => { const row = this.deps.tasks.getArtifactRow(aid); return row ? inspectArtifact(row) : undefined; });
      const coverage = validateChainStepCoverage({ chainId: chain.id, chainCreatedAt: chain.createdAt, steps, sessionId: session.id, traffic: trafficRows, artifacts: artifactInspections, evidence: { traffic_ids: ev.trafficIds, artifact_ids: ev.artifactIds } });
      const failed = coverage.checks.filter((c) => c.blocking && !c.passed);
      if (failed.length) {
        return { ok: false, text: `ERROR: verified chain requires complete-sequence per-step fresh proof covering every test step (method+URL) in order from this chain-analyst session: ${failed.map((c) => `${c.label}: ${c.detail}`).join('; ').slice(0, 900)}`, data: { stepCoverage: coverage.steps, checks: coverage.checks } };
      }
      stepEvidence = { step_coverage: coverage.steps, step_traffic_ids: coverage.mappedTrafficIds };
    }
    const severity = args.severity && SEVERITIES.includes(String(args.severity) as Severity) ? String(args.severity) as Severity : chain.severity;
    const prerequisites = Array.isArray(args.prerequisites) ? (args.prerequisites as unknown[]).map(String) : chain.prerequisites;
    const updated = this.deps.chains.update(chain.id, {
      status: verdict as Chain['status'], severity, confidence, combinedImpact: combinedImpact || chain.combinedImpact,
      reasoning, limitations: String(args.limitations ?? '').slice(0, 2000), prerequisites,
      evidence: { notes: ev.notes, traffic_ids: ev.trafficIds, artifact_ids: ev.artifactIds, ...stepEvidence, sessionId: session.id, submittedAt: nowIso() },
      verificationSessionId: session.id, verifiedAt: verdict === 'verified' ? nowIso() : null,
    })!;
    // Preserve relationship between chain and component findings.
    if (verdict === 'verified') {
      for (const fid of chain.componentFindingIds) {
        const f = this.deps.findings.get(fid);
        if (f) this.deps.findings.update(fid, { chainIds: [...new Set([...(f.chainIds ?? []), chain.id])] });
      }
    }
    this.deps.lifecycleEvents?.add({ findingId: chain.componentFindingIds[0] ?? '', taskId: task.id, stage: 'chain_analysis', decision: verdict, details: { chainId: chain.id, reasoning: reasoning.slice(0, 500), confidence, combinedImpact }, actor: 'chain_analyst' });
    const event = this.deps.tasks.addEvent(task.id, { type: 'chain_result', level: verdict === 'verified' ? 'success' : 'info', source: 'chain_analyst', message: `Chain ${chain.id} ${verdict.toUpperCase()}: ${chain.title}${verdict === 'verified' ? ` — ${truncate(combinedImpact, 160)}` : ''}`, data: { chainId: chain.id, verdict, severity, confidence, combinedImpact, reasoning, evidence: updated.evidence } });
    this.deps.bus.emit('task.event', { taskId: task.id, event });
    this.deps.bus.emit('chain.updated', { chainId: chain.id, taskId: task.id, status: verdict });
    return { ok: true, text: `Chain verdict recorded for ${chain.id}: ${verdict.toUpperCase()} (${confidence} confidence). Do not call more tools for this chain; reply briefly.`, data: updated };
  }

  private toolImpact(task: Task, role: AgentRole, args: Record<string, unknown>, session: AgentSessionInfo): ToolResponse {
    if (!this.deps.impact) return { ok: false, text: 'ERROR: impact engine unavailable.' };
    const action = String(args.action ?? 'list').toLowerCase();
    if (action === 'propose' || action === 'analyze') {
      if (!this.deps.impactEngine || !['assessment', 'planner', 'impact_escalation'].includes(role)) return { ok: false, text: 'ERROR: role cannot propose impact assessments.' };
      const result = this.deps.impactEngine.analyze(task, { incremental: args.incremental !== false, force: args.force === true });
      const created = result.created;
      const ev = this.deps.tasks.addEvent(task.id, { type: 'impact_analysis', level: 'info', source: role, message: `Impact analysis (${result.stats.mode}): ${created.length} new hypothesis(es), ${result.stats.evaluatedFindings}/${result.stats.totalFindings} finding(s) evaluated`, data: { stats: result.stats, capabilities: result.capabilities.map((c) => ({ findingId: c.findingId, provides: c.provides })), created: created.map((x) => x.id) } });
      this.deps.bus.emit('task.event', { taskId: task.id, event: ev });
      return { ok: true, text: created.length ? `Impact analysis (${result.stats.mode}, evaluated ${result.stats.evaluatedFindings}/${result.stats.totalFindings} findings): proposed ${created.length} capability-aware impact assessment(s).` : `No new impact assessment proposals (mode=${result.stats.mode}, evaluated ${result.stats.evaluatedFindings}/${result.stats.totalFindings}, reused ${result.stats.reusedFindings}).`, data: { assessments: created, stats: result.stats, capabilities: result.capabilities } };
    }
    if (action === 'capabilities') {
      const promoted = this.deps.findings.list({ taskId: task.id, lifecycle: 'promoted', limit: 200 }).map((f) => this.deps.findings.get(f.id) ?? f);
      const capResult = { capabilities: capabilitySummary(promoted), lastAnalysis: this.deps.impactEngine?.lastAnalysis(task.id) ?? null, cacheEntries: this.deps.analysisCache?.list(task.id).filter((c) => c.key.startsWith('impact:')) ?? [] };
      return { ok: true, text: clipJson(capResult, 25000), data: capResult };
    }
    if (action === 'get') {
      const id = String(args.id ?? args.assessment_id ?? '');
      const item = this.deps.impact.resolve(task.id, id);
      if (!item) return { ok: false, text: `ERROR: impact assessment ${id} not found for this task.` };
      const finding = this.deps.findings.get(item.findingId);
      return { ok: true, text: clipJson({ assessment: item, finding: finding ? { id: finding.id, title: finding.title, category: finding.category, severity: finding.severity, endpoint: finding.endpoint, impact: finding.impact } : null }, 30000), data: { assessment: item, finding } };
    }
    if (action === 'apply_upgrade' || action === 'apply_demonstrated_upgrade') {
      if (!['impact_escalation'].includes(role)) return { ok: false, text: 'ERROR: only the independent impact_escalation role can apply demonstrated impact severity upgrades; operators use the REST endpoint.' };
      if (!this.deps.impactEngine) return { ok: false, text: 'ERROR: impact engine unavailable.' };
      const findingId = String(args.finding_id ?? args.findingId ?? '');
      const resolvedF = this.resolveTaskFinding(task, findingId);
      if (!resolvedF) return { ok: false, text: `ERROR: finding ${findingId} not found for this task.` };
      const res = this.deps.impactEngine.applyDemonstratedUpgrade(task, resolvedF.id, args.assessment_id ? String(args.assessment_id) : undefined);
      if (!res.ok || !res.finding) return { ok: false, text: `ERROR: ${res.error}` };
      this.deps.lifecycleEvents?.add({ findingId: resolvedF.id, taskId: task.id, stage: 'impact_severity_upgrade', decision: 'applied', details: { assessmentId: res.assessment?.id, fromSeverity: resolvedF.severity, toSeverity: res.finding.severity, demonstratedImpact: res.assessment?.demonstratedImpact?.slice(0, 1000) }, actor: role });
      const ev = this.deps.tasks.addEvent(task.id, { type: 'impact_severity_upgraded', level: 'success', source: 'impact_escalation', message: `Finding ${resolvedF.id} severity upgraded ${resolvedF.severity.toUpperCase()} → ${res.finding.severity.toUpperCase()} based ONLY on demonstrated impact assessment ${res.assessment?.id}`, data: { findingId: resolvedF.id, assessmentId: res.assessment?.id, from: resolvedF.severity, to: res.finding.severity } });
      this.deps.bus.emit('task.event', { taskId: task.id, event: ev });
      this.deps.bus.emit('finding.updated', { findingId: resolvedF.id, taskId: task.id, projectId: task.projectId, severity: res.finding.severity });
      return { ok: true, text: `Applied demonstrated-only severity upgrade for ${resolvedF.id}: ${resolvedF.severity} → ${res.finding.severity} (assessment ${res.assessment?.id}).`, data: { finding: res.finding, assessment: res.assessment } };
    }
    const list = this.deps.impact.list({ taskId: task.id, limit: Number(args.limit ?? 100) });
    const filtered = args.status ? list.filter((x) => x.status === String(args.status)) : list;
    return { ok: true, text: filtered.length ? clipJson(filtered, 30000) : 'No impact assessments proposed yet.', data: filtered };
  }

  private toolSubmitImpact(task: Task, role: AgentRole, session: AgentSessionInfo, args: Record<string, unknown>): ToolResponse {
    if (role !== 'impact_escalation') return { ok: false, text: 'ERROR: only the impact_escalation agent can submit impact assessments.' };
    if (!this.deps.impact) return { ok: false, text: 'ERROR: impact engine unavailable.' };
    const id = String(args.assessment_id ?? args.id ?? '');
    const item = this.deps.impact.resolve(task.id, id);
    if (!item) return { ok: false, text: `ERROR: impact assessment ${id} not found for this task.` };
    if (session.purpose?.startsWith('impact:') && session.purpose.slice('impact:'.length) !== item.id) return { ok: false, text: `ERROR: this impact session is assigned to ${session.purpose.slice('impact:'.length)}, not ${item.id}.` };
    if (!['proposed', 'testing', 'inconclusive'].includes(item.status)) return { ok: false, text: `ERROR: impact assessment ${item.id} already has final status "${item.status}".` };
    const status = String(args.status ?? '').toLowerCase();
    if (!['demonstrated', 'not_demonstrated', 'inconclusive', 'blocked'].includes(status)) return { ok: false, text: 'ERROR: status must be demonstrated, not_demonstrated, inconclusive or blocked.' };
    const reasoning = String(args.reasoning ?? '').trim();
    if (reasoning.length < 20) return { ok: false, text: 'ERROR: reasoning must explain what you tested and observed (>=20 chars).' };
    const demonstratedImpact = String(args.demonstrated_impact ?? args.demonstratedImpact ?? '').trim();
    if (status === 'demonstrated' && demonstratedImpact.length < 15) return { ok: false, text: 'ERROR: demonstrated impact requires demonstrated_impact (>=15 chars).' };
    const ev = this.validateEvidence(task, role, session, args, status === 'demonstrated');
    if (!ev.ok) return { ok: false, text: `ERROR: ${ev.error}` };
    const findingForImpact = this.deps.findings.get(item.findingId);
    if (status === 'demonstrated' && findingForImpact) {
      const trafficRows = ev.trafficIds.map((id) => this.deps.traffic.get(id));
      const artifactRows = ev.artifactIds.map((aid) => this.deps.tasks.getArtifactRow(aid));
      const artifactInspections = artifactRows.map((row) => row ? inspectArtifact(row) : undefined);
      const oastCheck = verifyOastReceiptArtifacts(task.id, artifactRows, this.deps.oast);
      const determin = validateImpactEvidenceDeterministically({
        findingId: findingForImpact.id, assessmentId: item.id, assessmentCreatedAt: item.createdAt, sessionId: session.id,
        evidence: { traffic_ids: ev.trafficIds, artifact_ids: ev.artifactIds, sessionId: session.id },
        traffic: trafficRows, artifacts: artifactInspections,
        findingCategory: findingForImpact.category, findingEndpoint: findingForImpact.endpoint, findingVerifiedAt: findingForImpact.verifiedAt,
        escalationType: item.escalationType, demonstratedImpact,
        oastReceipts: oastCheck.verified, oastReceiptProblems: oastCheck.httpProblems,
        oastDnsReceipts: oastCheck.verifiedDns, oastDnsReceiptProblems: oastCheck.dnsProblems,
      });
      const failed = determin.filter((c) => c.blocking && !c.passed);
      if (failed.length) return { ok: false, text: `ERROR: demonstrated impact evidence failed deterministic validation: ${failed.map((c) => `${c.label}: ${c.detail}`).join('; ').slice(0, 900)}` };
    }
    const additionalSeverity = args.additional_severity && SEVERITIES.includes(String(args.additional_severity) as Severity) ? String(args.additional_severity) as Severity : null;
    const testedPath = args.tested_path && typeof args.tested_path === 'object' ? args.tested_path as Record<string, unknown> : { summary: String(args.tested_path ?? '').slice(0, 2000) };
    const updated = this.deps.impact.update(item.id, {
      status: status as never, testedPath, demonstratedImpact: demonstratedImpact || (status === 'not_demonstrated' ? 'No additional escalation impact demonstrated beyond the original verified finding.' : ''),
      additionalSeverity: status === 'demonstrated' ? additionalSeverity : null, reasoning, limitations: String(args.limitations ?? '').slice(0, 2000),
      evidence: { notes: ev.notes, traffic_ids: ev.trafficIds, artifact_ids: ev.artifactIds, sessionId: session.id }, verificationSessionId: session.id,
    })!;
    this.deps.lifecycleEvents?.add({ findingId: item.findingId, taskId: task.id, stage: 'impact_escalation', decision: status, details: { assessmentId: item.id, escalationType: item.escalationType, demonstratedImpact, additionalSeverity, reasoning: reasoning.slice(0, 500) }, actor: 'impact_escalation' });
    const event = this.deps.tasks.addEvent(task.id, { type: 'impact_result', level: status === 'demonstrated' ? 'success' : 'info', source: 'impact_escalation', message: `Impact assessment ${item.id} for ${item.findingId}: ${status.toUpperCase()}${status === 'demonstrated' ? ` — ${truncate(demonstratedImpact, 160)}` : ''}`, data: { assessmentId: item.id, findingId: item.findingId, status, escalationType: item.escalationType, demonstratedImpact, additionalSeverity, reasoning, evidence: updated.evidence } });
    this.deps.bus.emit('task.event', { taskId: task.id, event });
    this.deps.bus.emit('impact.updated', { assessmentId: item.id, findingId: item.findingId, taskId: task.id, status });
    return { ok: true, text: `Impact assessment recorded for ${item.findingId}: ${status}${additionalSeverity ? ` (additional severity: ${additionalSeverity})` : ''}. Do not call more tools for this assessment; reply briefly.`, data: updated };
  }

  private toolValidate(task: Task, role: AgentRole, session: AgentSessionInfo, args: Record<string, unknown>): ToolResponse {
    if (role !== 'validator') return { ok: false, text: 'ERROR: only the validator agent can submit validation triage decisions.' };
    const id = String(args.finding_id ?? args.findingId ?? args.id ?? '');
    const finding = this.resolveTaskFinding(task, id);
    if (!finding) return { ok: false, text: `ERROR: finding ${id} not found for this task.` };
    if (session.findingId && session.findingId !== finding.id) return { ok: false, text: `ERROR: this validator session is assigned to finding ${session.findingId}, not ${finding.id}.` };
    if (finding.triageDecision) return { ok: false, text: `ERROR: finding ${finding.id} already has a single-shot validator triage decision "${finding.triageDecision}"; triage decisions cannot be overwritten.` };
    const decision = String(args.decision ?? '').toLowerCase();
    if (!['proceed', 'reject', 'needs_evidence'].includes(decision)) return { ok: false, text: 'ERROR: decision must be proceed, reject or needs_evidence.' };
    const reasoning = String(args.reasoning ?? '').trim();
    if (reasoning.length < 15) return { ok: false, text: 'ERROR: reasoning must explain the triage decision (>=15 chars).' };
    const validationPlan = String(args.validation_plan ?? args.validationPlan ?? '').trim();
    if (decision === 'proceed') {
      const planCheck = validateValidationPlan(finding.category, validationPlan);
      if (!planCheck.ok) return { ok: false, text: `ERROR: ${planCheck.error}` };
    }
    const triage = { decision, reasoning: reasoning.slice(0, 3000), validationPlan: validationPlan.slice(0, 4000), checks: args.checks ?? [], actor: 'validator', sessionId: session.id, at: nowIso() };
    this.deps.findings.update(finding.id, { triageDecision: decision as Finding['triageDecision'], triagePlan: validationPlan.slice(0, 4000), triage });
    this.deps.lifecycleEvents?.add({ findingId: finding.id, taskId: task.id, stage: 'validator_triage', decision, details: { reasoning: reasoning.slice(0, 1000), validationPlan: validationPlan.slice(0, 2000), checks: args.checks ?? [], sessionId: session.id }, actor: 'validator' });
    this.deps.collab?.add(task.id, { fromAgent: 'agent:validator', toAgent: 'verifier', kind: 'validation_decision', content: `Validator triage ${finding.id}: ${decision}. Reasoning: ${reasoning}. Validation plan: ${validationPlan || '(none)'}`, refs: { findingId: finding.id, decision } });
    const ev = this.deps.tasks.addEvent(task.id, { type: 'validator_triage', level: decision === 'reject' ? 'warn' : 'info', source: 'validator', message: `Validator triage for ${finding.id}: ${decision.toUpperCase()} — ${truncate(reasoning, 180)}`, data: { findingId: finding.id, decision, reasoning, validationPlan } });
    this.deps.bus.emit('task.event', { taskId: task.id, event: ev });
    this.deps.bus.emit('candidate.updated', { findingId: finding.id, taskId: task.id, validationDecision: decision });
    this.applyPlannerTrigger(task, 'validator_triage', { findingId: finding.id, endpoint: finding.endpoint, category: finding.category, decision, reasoning: reasoning.slice(0, 300) }, 'validator');
    return { ok: true, text: `Validation triage recorded for ${finding.id}: ${decision}. You do not confirm or falsify findings; the independent verifier runs next.`, data: { findingId: finding.id, decision, reasoning, validationPlan } };
  }

  private toolSubmitVerdict(task: Task, role: AgentRole, session: AgentSessionInfo, args: Record<string, unknown>): ToolResponse {
    if (role !== 'verifier') return { ok: false, text: 'ERROR: only the verifier agent can submit verification verdicts.' };
    const verdict = String(args.verdict ?? '').toLowerCase();
    if (!VERDICTS.includes(verdict as (typeof VERDICTS)[number])) return { ok: false, text: `ERROR: verdict must be one of ${VERDICTS.join(', ')}.` };
    const confidence = String(args.confidence ?? 'medium').toLowerCase() as Confidence;
    if (!CONFIDENCES.includes(confidence)) return { ok: false, text: 'ERROR: confidence must be high, medium or low.' };
    const reasoning = String(args.reasoning ?? '').trim();
    if (reasoning.length < 20) return { ok: false, text: 'ERROR: reasoning must explain what you executed and observed (at least 20 characters).' };
    const requestedId = String(args.finding_id ?? args.findingId ?? '');
    if (session.findingId && requestedId && requestedId !== session.findingId) {
      return { ok: false, text: `ERROR: this verifier run is assigned to finding ${session.findingId}, not ${requestedId}.` };
    }
    const finding = this.resolveTaskFinding(task, session.findingId ?? requestedId);
    if (!finding) return { ok: false, text: 'ERROR: finding not found for this verification task.' };
    if (finding.verificationStatus !== 'pending') return { ok: false, text: `ERROR: finding ${finding.id} already has verification status "${finding.verificationStatus}"; a verifier verdict is single-shot.` };
    const negativeControl = String(args.negative_control ?? args.negativeControl ?? (args.controls as Record<string, unknown> | undefined)?.negative ?? '').trim();
    const impactAssessment = String(args.impact_assessment ?? args.impactAssessment ?? (args.controls as Record<string, unknown> | undefined)?.impact ?? '').trim();
    const securityRelevant = args.security_relevant ?? args.securityRelevant;
    const reproduced = args.reproduced;
    if (verdict === 'confirmed') {
      if (confidence === 'low') return { ok: false, text: 'ERROR: a confirmed verdict requires medium or high confidence; use potential/inconclusive if confidence is low.' };
      if (securityRelevant === false) return { ok: false, text: 'ERROR: cannot submit confirmed when security_relevant=false; submit falsified or potential instead.' };
      if (securityRelevant !== true) return { ok: false, text: 'ERROR: confirmed verdicts require security_relevant=true explicitly assessing real security impact.' };
      if (reproduced === false) return { ok: false, text: 'ERROR: cannot submit confirmed when reproduced=false.' };
      if (negativeControl.length < 10) return { ok: false, text: 'ERROR: confirmed verdicts require a negative_control description (>=10 chars) explaining the baseline/control or why a control is not applicable.' };
      if (impactAssessment.length < 10) return { ok: false, text: 'ERROR: confirmed verdicts require an impact_assessment (>=10 chars) describing realistic security impact.' };
    } else if (verdict === 'potential') {
      if (securityRelevant === false) return { ok: false, text: 'ERROR: potential verdicts require security_relevant to be true or omitted; use falsified when not security-relevant.' };
      if (!impactAssessment && !finding.impact) return { ok: false, text: 'ERROR: potential verdicts require an impact_assessment explaining the plausible security consequence.' };
    }
    const ev = this.validateEvidence(task, role, session, args, verdict === 'confirmed');
    if (!ev.ok) return { ok: false, text: `ERROR: ${ev.error}` };
    const ts = nowIso();
    const evidence = { notes: ev.notes, traffic_ids: ev.trafficIds, artifact_ids: ev.artifactIds, negative_control: negativeControl || undefined, impact_assessment: impactAssessment || undefined, security_relevant: typeof securityRelevant === 'boolean' ? securityRelevant : undefined, reproduced: typeof reproduced === 'boolean' ? reproduced : undefined };
    const verificationEvidence = { ...evidence, sessionId: session.id, runId: session.runId ?? null, submittedAt: ts };
    const verification = { verdict, confidence, reasoning, evidence: verificationEvidence, verifiedByTaskId: task.id, role, sessionId: session.id, runId: session.runId ?? null, submittedAt: ts };
    const round = this.deps.findings.nextVerificationRound(finding.id, 'initial');
    this.deps.findings.addVerification({ findingId: finding.id, taskId: task.id, round, kind: 'initial', verdict, confidence, reasoning, evidence: verificationEvidence, trafficIds: ev.trafficIds });
    const updatedFinding = this.deps.findings.update(finding.id, { verificationStatus: verdict as Finding['verificationStatus'], confidence, verification, verifiedAt: ts })!;
    this.deps.lifecycle?.recordVerification(task, updatedFinding, verdict, { confidence, reasoning: reasoning.slice(0, 500), sessionId: session.id, negativeControl, impactAssessment });
    this.deps.lifecycleEvents?.add({ findingId: finding.id, taskId: task.id, stage: 'independent_verification', decision: verdict, details: { confidence, reasoning: reasoning.slice(0, 500), sessionId: session.id, evidence }, actor: 'verifier' });
    this.deps.tasks.addCheckpoint(task.id, 'verification_verdict', { findingId: finding.id, verdict, confidence, reasoning, evidence, at: ts });
    const evt = this.deps.tasks.addEvent(task.id, {
      type: 'verification_result',
      level: verdict === 'confirmed' ? 'success' : verdict === 'falsified' ? 'warn' : 'info',
      source: role,
      message: `Verifier verdict for ${finding.id}: ${verdict.toUpperCase()} (${confidence} confidence)`,
      data: { findingId: finding.id, verdict, confidence, reasoning, evidence },
    });
    this.deps.bus.emit('task.event', { taskId: task.id, event: evt });
    try {
      const existing = this.deps.knowledge.getByKey(task.projectId, 'finding', `finding:${finding.id}`);
      const baseContent = existing?.content ?? `${finding.description}\nEndpoint: ${finding.method} ${finding.endpoint}${finding.parameter ? ` (${finding.parameter})` : ''}\nSeverity: ${finding.severity}`;
      this.deps.knowledge.upsert({ projectId: task.projectId, taskId: task.id, category: 'finding', key: `finding:${finding.id}`, title: finding.title, content: `${baseContent}\nIndependent verification: ${verdict} (${confidence}) — ${reasoning.slice(0, 600)}`, tags: ['finding', finding.category, 'verified', verdict], confidence: confidence === 'low' ? 'medium' : confidence, source: 'verifier' });
    } catch { /* best effort */ }
    this.deps.coverage?.upsert({ taskId: task.id, runId: session.runId ?? null, endpoint: finding.endpoint, method: finding.method, vulnClass: finding.category, identity: 'verifier', status: verdict === 'confirmed' ? 'verified' : verdict === 'falsified' ? 'falsified' : 'tested', result: verdict, notes: reasoning.slice(0, 500), evidenceTrafficIds: ev.trafficIds });
    this.deps.bus.emit('finding.updated', { findingId: finding.id, taskId: task.id, projectId: task.projectId });
    this.deps.bus.emit('finding.verified', { findingId: finding.id, verdict, taskId: task.id, projectId: task.projectId });
    if (verdict === 'confirmed') this.applyPlannerTrigger(task, 'finding_verified', { findingId: finding.id, endpoint: finding.endpoint, category: finding.category, verdict }, 'verifier');
    this.deps.bus.emit('task.updated', { task: this.deps.tasks.get(task.id) });
    return {
      ok: true,
      text: `Verification verdict recorded for ${finding.id}: ${verdict.toUpperCase()} (${confidence} confidence). Do not call more tools. Reply with a one-line confirmation.`,
      data: { findingId: finding.id, verdict, confidence, evidence },
    };
  }

  private toolSubmitRetestVerdict(task: Task, role: AgentRole, session: AgentSessionInfo, args: Record<string, unknown>): ToolResponse {
    if (role !== 'retest') return { ok: false, text: 'ERROR: only the retest agent can submit retest verdicts.' };
    if (task.kind !== 'retest') {
      // v4 automatic promotion retest inside an assessment task: fresh retest-role session bound to candidate finding.
      if (task.kind !== 'assessment' || !session.findingId) return { ok: false, text: 'ERROR: automatic promotion retest requires a finding-bound retest session.' };
      const finding = this.deps.findings.get(session.findingId);
      if (!finding) return { ok: false, text: 'ERROR: candidate finding no longer exists.' };
      const promo = this.deps.promotionRetests?.getByTask(task.id);
      if (!promo || promo.findingId !== finding.id) return { ok: false, text: 'ERROR: promotion retest record not found for this finding.' };
      if (promo.verdict || promo.status !== 'running') return { ok: false, text: `ERROR: promotion retest already completed with verdict "${promo.verdict ?? promo.status}"; verdicts are single-shot.` };
      const verdict2 = String(args.verdict ?? '').toLowerCase();
      if (!RETEST_VERDICTS.includes(verdict2 as (typeof RETEST_VERDICTS)[number])) return { ok: false, text: `ERROR: verdict must be one of ${RETEST_VERDICTS.join(', ')}.` };
      const summary2 = String(args.summary ?? '').trim();
      const reasoning2 = String(args.reasoning ?? '').trim();
      if (summary2.length < 10) return { ok: false, text: 'ERROR: summary must describe the retest outcome (at least 10 characters).' };
      if (reasoning2.length < 20) return { ok: false, text: 'ERROR: reasoning must explain what you executed and observed (at least 20 characters).' };
      const requested = String(args.finding_id ?? finding.id);
      if (requested && requested !== finding.id) return { ok: false, text: `ERROR: this promotion retest is bound to finding ${finding.id}, not ${requested}.` };
      const comparisonText = String(args.comparison ?? args.comparison_notes ?? args.negative_control ?? '').trim();
      if (verdict2 !== 'inconclusive' && comparisonText.length < 10) return { ok: false, text: 'ERROR: non-inconclusive retest verdicts require comparison notes (>=10 chars) describing original behaviour vs fresh response/control.' };
      const ev2 = this.validateEvidence(task, role, session, args, verdict2 !== 'inconclusive');
      if (!ev2.ok) return { ok: false, text: `ERROR: ${ev2.error}` };
      if (!session.runId || !promo.runId || session.runId !== promo.runId) return { ok: false, text: `ERROR: this automatic promotion retest is bound to run ${promo.runId ?? '(missing)'} but the submitting session run is ${session.runId ?? '(missing)'}; evidence from another run/attempt cannot complete this retest.` };
      if (promo.sessionId && promo.sessionId !== session.id) return { ok: false, text: `ERROR: promotion retest ${promo.id} is bound to session ${promo.sessionId}, not ${session.id}.` };
      const evidence2 = { notes: ev2.notes, traffic_ids: ev2.trafficIds, artifact_ids: ev2.artifactIds, comparison_notes: comparisonText || undefined, sessionId: session.id, runId: session.runId };
      const comparison2 = {
        original: { verificationStatus: finding.verificationStatus, confidence: finding.confidence, severity: finding.severity, description: finding.description, verifiedAt: finding.verifiedAt, originalTaskId: finding.taskId, evidenceSummary: finding.evidence.map((e) => ({ kind: e.kind, title: e.title, trafficId: e.trafficId, artifactId: e.artifactId })) },
        retest: { verdict: verdict2, summary: summary2, reasoning: reasoning2, evidence: evidence2, testedAt: nowIso(), promotionRetestId: promo.id, attempt: promo.attempt },
      };
      this.deps.promotionRetests?.update(promo.id, { sessionId: session.id });
      this.deps.lifecycle?.completePromotionRetest(task, finding.id, promo, verdict2 as RetestVerdict, summary2, reasoning2, evidence2, comparison2);
      this.deps.tasks.addCheckpoint(task.id, 'promotion_retest_verdict', { findingId: finding.id, promotionRetestId: promo.id, verdict: verdict2, summary: summary2, reasoning: reasoning2, evidence: evidence2, at: nowIso() });
      const evt2 = this.deps.tasks.addEvent(task.id, { type: 'promotion_retest_result', level: verdict2 === 'still_present' ? 'success' : verdict2 === 'inconclusive' ? 'warn' : 'error', source: 'retest', message: `Automatic promotion retest for ${finding.id}: ${verdict2.toUpperCase()} — ${truncate(summary2, 200)}`, data: { findingId: finding.id, promotionRetestId: promo.id, verdict: verdict2, summary: summary2, reasoning: reasoning2, evidence: evidence2 } });
      this.deps.bus.emit('task.event', { taskId: task.id, event: evt2 });
      this.deps.bus.emit('promotion_retest.completed', { taskId: task.id, findingId: finding.id, promotionRetestId: promo.id, verdict: verdict2 });
      this.deps.bus.emit('finding.updated', { findingId: finding.id, taskId: task.id, projectId: finding.projectId, lifecycle: this.deps.findings.get(finding.id)?.lifecycle });
      this.deps.bus.emit('task.updated', { task: this.deps.tasks.get(task.id) });
      return { ok: true, text: `Automatic retest verdict recorded for ${finding.id}: ${verdict2.toUpperCase()}. Do not call more tools. Reply briefly.`, data: { findingId: finding.id, promotionRetestId: promo.id, verdict: verdict2, summary: summary2, evidence: evidence2 } };
    }
    if (!task.findingId) return { ok: false, text: 'ERROR: this task is not bound to a finding.' };
    const verdict = String(args.verdict ?? '').toLowerCase();
    if (!RETEST_VERDICTS.includes(verdict as (typeof RETEST_VERDICTS)[number])) return { ok: false, text: `ERROR: verdict must be one of ${RETEST_VERDICTS.join(', ')}.` };
    const summary = String(args.summary ?? '').trim();
    const reasoning = String(args.reasoning ?? '').trim();
    if (summary.length < 10) return { ok: false, text: 'ERROR: summary must describe the retest outcome (at least 10 characters).' };
    if (reasoning.length < 20) return { ok: false, text: 'ERROR: reasoning must explain what you executed and observed (at least 20 characters).' };
    const finding = this.deps.findings.get(task.findingId);
    if (!finding) return { ok: false, text: 'ERROR: finding for this retest no longer exists.' };
    const requestedFinding = String(args.finding_id ?? task.findingId);
    if (requestedFinding !== finding.id) return { ok: false, text: `ERROR: this retest task is bound to finding ${finding.id}, not ${requestedFinding}.` };
    if (verdict !== 'inconclusive') {
      const comparison = String(args.comparison ?? args.comparison_notes ?? args.negative_control ?? '').trim();
      if (comparison.length < 10) return { ok: false, text: 'ERROR: non-inconclusive retest verdicts require comparison notes (>=10 chars) describing original behaviour vs fresh response/control.' };
    }
    const requireFresh = verdict !== 'inconclusive';
    const ev = this.validateEvidence(task, role, session, args, requireFresh);
    if (!ev.ok) return { ok: false, text: `ERROR: ${ev.error}` };
    const retest = this.deps.findings.getRetestByTask(task.id);
    if (!retest) return { ok: false, text: 'ERROR: retest record not found for this task.' };
    if (retest.verdict) return { ok: false, text: `ERROR: retest attempt ${retest.attempt} already has verdict "${retest.verdict}"; verdicts are single-shot.` };
    const ts = nowIso();
    const evidence = { notes: ev.notes, traffic_ids: ev.trafficIds, artifact_ids: ev.artifactIds, comparison_notes: String(args.comparison ?? args.comparison_notes ?? args.negative_control ?? '').trim() || undefined, sessionId: session.id, runId: session.runId ?? null };
    const comparison = {
      original: {
        verificationStatus: finding.verificationStatus,
        confidence: finding.confidence,
        severity: finding.severity,
        description: finding.description,
        verifiedAt: finding.verifiedAt,
        originalTaskId: finding.taskId,
        evidenceSummary: finding.evidence.map((e) => ({ kind: e.kind, title: e.title, trafficId: e.trafficId, artifactId: e.artifactId })),
      },
      retest: { verdict, summary, reasoning, evidence, testedAt: ts, retestTaskId: task.id, attempt: retest.attempt },
    };
    this.deps.findings.updateRetest(retest.id, { verdict: verdict as RetestVerdict, summary, reasoning, evidence, comparison });
    const nextState = verdict === 'still_present' ? 'still_present' : verdict === 'fixed' ? 'fixed' : verdict === 'partial' ? 'partial' : 'inconclusive';
    const findingPatch: Parameters<FindingRepo['update']>[1] = { retestState: nextState };
    this.deps.findings.update(finding.id, findingPatch);
    const round = this.deps.findings.nextVerificationRound(finding.id, 'retest');
    this.deps.findings.addVerification({ findingId: finding.id, taskId: task.id, round, kind: 'retest', verdict, confidence: 'high', reasoning, evidence, trafficIds: ev.trafficIds });
    this.deps.tasks.addCheckpoint(task.id, 'retest_verdict', { findingId: finding.id, retestId: retest.id, verdict, summary, reasoning, evidence, at: ts });
    const evt = this.deps.tasks.addEvent(task.id, {
      type: 'retest_result',
      level: verdict === 'fixed' ? 'success' : verdict === 'still_present' ? 'error' : 'info',
      source: role,
      message: `Retest verdict for ${finding.id} (attempt ${retest.attempt}): ${verdict.toUpperCase()} — ${truncate(summary, 200)}`,
      data: { findingId: finding.id, retestId: retest.id, verdict, summary, reasoning, evidence },
    });
    this.deps.bus.emit('task.event', { taskId: task.id, event: evt });
    try {
      const existing = this.deps.knowledge.getByKey(task.projectId, 'finding', `finding:${finding.id}`);
      const baseContent = existing?.content ?? `${finding.title}\nEndpoint: ${finding.method} ${finding.endpoint}\nSeverity: ${finding.severity}\nOriginal verification: ${finding.verificationStatus}`;
      this.deps.knowledge.upsert({ projectId: task.projectId, taskId: task.id, category: 'finding', key: `finding:${finding.id}`, title: finding.title, content: `${baseContent}\nRetest attempt ${retest.attempt}: ${verdict} — ${summary} (${reasoning.slice(0, 400)})`, tags: ['finding', finding.category, 'retest', verdict], source: 'retest' });
    } catch { /* best effort */ }
    this.deps.bus.emit('finding.updated', { findingId: finding.id, taskId: task.id, projectId: task.projectId });
    this.deps.bus.emit('retest.updated', { retestId: retest.id, findingId: finding.id, taskId: task.id, verdict });
    this.deps.bus.emit('task.updated', { task: this.deps.tasks.get(task.id) });
    return {
      ok: true,
      text: `Retest verdict recorded for ${finding.id}: ${verdict.toUpperCase()}. Do not call more tools. Reply with a brief confirmation.`,
      data: { findingId: finding.id, retestId: retest.id, verdict, summary, evidence },
    };
  }
}

export { FINDING_CATEGORIES };
