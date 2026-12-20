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
import { getSkill, listSkills, resolveSkillNames, SPECIALISTS } from '../catalog.js';
import { ScopeEngine } from '../scope.js';
import type { Confidence, Finding, FindingEvidence, RetestVerdict, Severity, Task, TaskPhase } from '../../shared/types.js';
import type { PromptRole } from '../agent/prompts.js';
import { CONFIDENCES, FINDING_CATEGORIES, RETEST_VERDICTS, SEVERITIES, TASK_PHASES, VERDICTS } from '../../shared/types.js';
import { BrowserManager } from './browser.js';
import { executeHttpTool, isStateChangingHttp, type HttpToolContext } from './http.js';
import { reconAction, runPlaybook, ScopeViolation } from './recon.js';
import { runHuntingAction } from '../hunting/engine.js';
import type { ResourceGovernor } from '../services/governor.js';
import type { CoverageRepo } from '../repositories/coverage.js';
import { ResourceLimitError } from '../services/governor.js';

export type AgentRole = 'assessment' | 'verifier' | 'retest' | 'specialist';

export interface AgentSessionInfo {
  id: string;
  role: AgentRole;
  name: string;
  runId?: string | null;
  findingId?: string | null;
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

const ROLE_TOOLS: Record<AgentRole, Set<string>> = {
  assessment: new Set([
    'drift_scope', 'drift_http', 'drift_browser', 'drift_recon', 'drift_traffic', 'drift_list_findings', 'drift_get_finding',
    'drift_save_finding', 'drift_update_finding', 'drift_note', 'drift_finish', 'drift_memory', 'drift_plan', 'drift_assets', 'drift_skill', 'drift_test', 'drift_coverage', 'drift_tool', 'drift_delegate',
  ]),
  specialist: new Set([
    'drift_scope', 'drift_http', 'drift_browser', 'drift_recon', 'drift_traffic', 'drift_list_findings', 'drift_get_finding',
    'drift_save_finding', 'drift_update_finding', 'drift_note', 'drift_memory', 'drift_plan', 'drift_assets', 'drift_skill', 'drift_test', 'drift_coverage', 'drift_tool',
  ]),
  verifier: new Set(['drift_scope', 'drift_http', 'drift_browser', 'drift_recon', 'drift_traffic', 'drift_list_findings', 'drift_get_finding', 'drift_note', 'drift_submit_verdict', 'drift_memory', 'drift_plan', 'drift_assets', 'drift_skill', 'drift_test', 'drift_coverage', 'drift_tool']),
  retest: new Set(['drift_scope', 'drift_http', 'drift_browser', 'drift_recon', 'drift_traffic', 'drift_list_findings', 'drift_get_finding', 'drift_note', 'drift_submit_retest_verdict', 'drift_memory', 'drift_plan', 'drift_assets', 'drift_skill', 'drift_test', 'drift_coverage', 'drift_tool']),
};

const PASSIVE_ON_STOP = new Set(['drift_finish', 'drift_note', 'drift_submit_verdict', 'drift_submit_retest_verdict', 'drift_get_finding', 'drift_list_findings', 'drift_scope', 'drift_memory', 'drift_assets', 'drift_skill', 'drift_plan', 'drift_coverage', 'drift_traffic']);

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
    let scope = this.scopeCache.get(task.id);
    if (!scope) {
      scope = new ScopeEngine(task.scope);
      this.scopeCache.set(task.id, scope);
    }
    return scope;
  }

  clearTaskState(taskId: string): void {
    this.scopeCache.delete(taskId);
    for (const key of [...this.cookieJars.keys()]) if (key.startsWith(`${taskId}:`)) this.cookieJars.delete(key);
  }

  clearTaskCookies(taskId: string): void {
    for (const key of [...this.cookieJars.keys()]) if (key.startsWith(`${taskId}:`)) this.cookieJars.delete(key);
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
    return { task, session: { id: sessionRow.id, role: sessionRow.role as AgentRole, name: sessionRow.name || sessionRow.role, runId: sessionRow.runId ?? null, findingId: sessionRow.findingId ?? null } };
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
    if (task.finishCalled && (actorRole === 'assessment' || actorRole === 'specialist') && toolName !== 'drift_finish') {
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
    const operatorAllowed = new Set(['drift_scope', 'drift_http', 'drift_browser', 'drift_recon', 'drift_traffic', 'drift_test', 'drift_coverage', 'drift_tool', 'drift_list_findings', 'drift_get_finding', 'drift_assets', 'drift_memory', 'drift_plan', 'drift_skill']);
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
      if (actionName === 'xss_scan' || actionName === 'sqli_scan' || actionName === 'nosqli_scan' || actionName === 'ssti_scan' || actionName === 'command_injection' || actionName === 'path_traversal' || actionName === 'open_redirect' || actionName === 'cors' || actionName === 'host_header' || actionName === 'cache_probe' || actionName === 'hpp' || actionName === 'prototype_pollution' || actionName === 'ssrf_probe' || actionName === 'diff') {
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
      case 'drift_plan':
        return this.toolPlan(task, role, args);
      case 'drift_assets':
        return this.toolAssets(task, args);
      case 'drift_skill':
        return this.toolSkill(args);
      case 'drift_test':
        return this.toolTest(task, role, session, args, signal);
      case 'drift_coverage':
        return this.toolCoverage(task, role, session, args);
      case 'drift_tool':
        return this.toolAdapter(task, role, session, args, signal);
      case 'drift_delegate':
        return this.toolDelegate(task, role, session, args, signal);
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
      scopeLines: new ScopeEngine(task.scope).describe(),
      authorized: task.authorized,
      authorizationNote: task.authorizationNote,
      stateChangingPolicy: policy,
      allowDestructive: task.allowDestructive,
      limits: { maxTurns: task.maxTurns, timeoutSeconds: task.timeoutSeconds },
      resource: this.deps.governor?.stats(task.id) ?? null,
      coverage: this.deps.coverage?.summary(task.id) ?? null,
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
        `Budget: max ${task.maxTurns} turns, ${task.timeoutSeconds}s.`,
        ...(this.deps.governor ? (() => { const st = this.deps.governor.stats(task.id); return [`Resource usage: requests ${st.requests}/${st.limits.maxRequestsPerTask}, tool calls ${st.toolCalls}/${st.limits.maxToolCalls}, external tools ${st.externalToolRuns}/${st.limits.maxExternalToolRuns}.`]; })() : []),
        ...(this.deps.coverage ? (() => { const cov = this.deps.coverage.summary(task.id); return [`Coverage so far: ${cov.total} cell(s) across ${cov.byEndpoint.length} endpoint(s); ${cov.gaps.length} endpoint(s) still have gaps. Use drift_test/drift_coverage to record tests and check gaps before drift_finish.`]; })() : []),
      ].join('\n'),
      data,
    };
  }

  private async toolHttp(task: Task, role: AgentRole, session: AgentSessionInfo, args: Record<string, unknown>, signal?: AbortSignal): Promise<ToolResponse> {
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
      this.deps.assets.ingestUrl(task.projectId, task.id, res.final_url ?? String(args.url ?? ''), `http:${role}`, { method: String(args.method ?? 'GET').toUpperCase(), status: res.status ?? null });
      const u = new URL(res.final_url ?? String(args.url ?? ''));
      this.deps.coverage?.upsert({ taskId: task.id, runId: session.runId ?? null, endpoint: u.pathname, method: String(args.method ?? 'GET').toUpperCase(), vulnClass: 'http', identity: session.name || role, status: 'tested', result: `http-${res.status ?? 'err'}`, notes: `HTTP capture ${res.traffic_id ?? ''}`, evidenceTrafficIds: res.traffic_id ? [res.traffic_id] : [] });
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
      if (typeof visited === 'string' && visited.startsWith('http')) this.deps.assets.ingestUrl(task.projectId, task.id, visited, `browser:${sourceLabel}`);
    } catch { /* ignore */ }
    if (result.artifact) {
      const ev = this.deps.tasks.addEvent(task.id, { type: 'artifact_created', level: 'info', source: sourceLabel, message: `Screenshot artifact ${result.artifact.id} (${result.artifact.size} bytes)`, data: { artifactId: result.artifact.id, role: sourceLabel } });
      this.deps.bus.emit('task.event', { taskId: task.id, event: ev });
    }
    const text = `Browser ${result.action} OK\n${clipJson(result.data, 30000)}${result.artifact ? `\nArtifact-ID: ${result.artifact.id} (screenshot)` : ''}`;
    return { ok: true, text, data: result.data };
  }

  private async toolRecon(task: Task, role: AgentRole, session: AgentSessionInfo, args: Record<string, unknown>, signal?: AbortSignal): Promise<ToolResponse> {
    const action = String(args.action ?? '').trim();
    if (!action) return { ok: false, text: 'ERROR: action is required (dns, tls, ports, subdomains, fingerprint, robots, security_headers, cors, methods, sensitive_paths, crawl, js_analysis, openapi, graphql, jwt_analyze, content_discovery, playbook).' };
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
      result = await reconAction(action, args, ctx);
    }
    if (result && (result as Record<string, unknown>).ok === false && /Scope violation|Blocked redirect|Out of scope/i.test(String((result as Record<string, unknown>).error ?? ''))) {
      return this.scopeError(task.id, role, 'drift_recon', String((result as Record<string, unknown>).error));
    }
    try {
      this.deps.assets.ingestRecon(task.projectId, task.id, action, args, result as Record<string, any>, `recon:${role}`);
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
    if (this.deps.plans) {
      const counts = this.deps.plans.counts(task.id);
      if ((counts.pending ?? 0) + (counts.inProgress ?? 0) > 0 && !unresolved.length) {
        return { ok: false, text: `ERROR: ${counts.pending + counts.inProgress} plan item(s) are still pending/in_progress. Update the plan statuses, or provide unresolved limitations explicitly acknowledging what remains untested before calling drift_finish.` };
      }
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

  private toolMemory(task: Task, role: AgentRole, args: Record<string, unknown>): ToolResponse {
    const action = String(args.action ?? 'search').toLowerCase();
    const category = String(args.category ?? '').toLowerCase().slice(0, 40);
    const allowedCategories = ['finding', 'target', 'technology', 'endpoint', 'behavior', 'dead_end', 'note', 'credential_hint', 'auth', 'role'];
    if (action === 'remember' || action === 'add') {
      if (role !== 'assessment' && role !== 'specialist') return { ok: false, text: 'ERROR: only assessment or specialist agents can write project memory. You may search/list it.' };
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
      if (role !== 'assessment' && role !== 'specialist') return { ok: false, text: 'ERROR: only assessment or specialist agents can modify the plan.' };
      const title = String(args.title ?? '').trim();
      if (title.length < 3) return { ok: false, text: 'ERROR: title must be at least 3 characters.' };
      const item = this.deps.plans.add(task.id, { title, phase: args.phase ? String(args.phase) : 'testing', priority: args.priority !== undefined ? Number(args.priority) : 2, notes: args.notes ? String(args.notes) : '' });
      const ev = this.deps.tasks.addEvent(task.id, { type: 'plan_updated', level: 'info', source: role === 'specialist' ? 'specialist' : role, message: `Plan item added: ${item.title}`, data: { planItemId: item.id, action: 'add' } });
      this.deps.bus.emit('task.event', { taskId: task.id, event: ev });
      this.deps.bus.emit('plan.updated', { taskId: task.id });
      return { ok: true, text: `Plan item ${item.id} added: [${item.status}] ${item.title}`, data: { item, summary: this.deps.plans.summary(task.id), counts: this.deps.plans.counts(task.id) } };
    }
    if (action === 'update') {
      if (role !== 'assessment' && role !== 'specialist') return { ok: false, text: 'ERROR: only assessment or specialist agents can modify the plan.' };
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

  private toolSkill(args: Record<string, unknown>): ToolResponse {
    const action = String(args.action ?? 'list').toLowerCase();
    if (action === 'get' || action === 'load') {
      const name = String(args.name ?? '').trim();
      if (!name) return { ok: false, text: 'ERROR: name is required. Use action="list" to see playbooks.' };
      const skill = getSkill(name);
      if (!skill) return { ok: false, text: `ERROR: skill "${name}" not found. Available: ${listSkills().map((s) => s.name).join(', ')}` };
      return { ok: true, text: `# Playbook: ${skill.title} (${skill.name})\n\n${truncate(skill.content, 14000)}`, data: { name: skill.name, title: skill.title, tags: skill.tags } };
    }
    const skills = listSkills().map((s) => ({ name: s.name, title: s.title, description: s.description, tags: s.tags, roles: s.roles }));
    return { ok: true, text: clipJson(skills, 10000), data: skills };
  }

  private async toolTest(task: Task, role: AgentRole, session: AgentSessionInfo, args: Record<string, unknown>, signal?: AbortSignal): Promise<ToolResponse> {
    const action = String(args.action ?? '').trim();
    if (!action) return { ok: false, text: 'ERROR: action is required (diff, xss_scan, sqli_scan, nosqli_scan, ssti_scan, command_injection, path_traversal, open_redirect, cors, host_header, cache_probe, hpp, prototype_pollution, ssrf_probe, authz_matrix, workflow, race).' };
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
        this.deps.coverage?.upsert({ taskId: task.id, runId: session.runId ?? null, endpoint: c.endpoint, method: c.method, vulnClass: c.vulnClass, identity: c.identity ?? (session.name || role), status: c.status, result: c.result, notes: c.notes ?? '', evidenceTrafficIds: c.evidenceTrafficIds ?? [] });
      } catch { /* best effort */ }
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
      if (role !== 'assessment' && role !== 'specialist') return { ok: false, text: 'ERROR: only assessment or specialist agents can record coverage.' };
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
      const entry = this.deps.coverage.upsert({ taskId: task.id, runId: session.runId ?? null, endpoint, method: args.method ? String(args.method).toUpperCase() : 'GET', vulnClass: args.vuln_class ? String(args.vuln_class) : args.vulnClass ? String(args.vulnClass) : 'general', identity: args.identity ? String(args.identity) : (session.name || role), status: status as Parameters<typeof this.deps.coverage.upsert>[0]['status'], result: args.result ? String(args.result) : 'agent-recorded', notes: args.notes ? String(args.notes).slice(0, 1000) : '', evidenceTrafficIds });
      return { ok: true, text: `Coverage recorded: [${entry.status}] ${entry.method} ${entry.endpoint} — ${entry.vulnClass} (${entry.identity})`, data: { entry, summary: this.deps.coverage.summary(task.id) } };
    }
    if (action === 'list' || action === 'gaps') {
      const entries = this.deps.coverage.list(task.id, { vulnClass: args.vuln_class ? String(args.vuln_class) : args.vulnClass ? String(args.vulnClass) : undefined, endpoint: args.endpoint ? String(args.endpoint) : undefined });
      const summary = this.deps.coverage.summary(task.id);
      if (action === 'gaps') return { ok: true, text: summary.gaps.length ? clipJson({ gaps: summary.gaps, totals: summary.byStatus }, 20000) : 'No coverage gaps detected across tested endpoints. Continue verifying untested surfaces.', data: { gaps: summary.gaps, summary } };
      return { ok: true, text: entries.length ? clipJson({ entries, summary }, 30000) : 'No coverage entries recorded yet.', data: { entries, summary } };
    }
    const summary = this.deps.coverage.summary(task.id);
    return { ok: true, text: `Coverage: ${summary.total} cell(s) across ${summary.byEndpoint.length} endpoint(s); gaps=${summary.gaps.length}. ${JSON.stringify(summary.byClass)}`, data: summary };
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
    const verification = { verdict, confidence, reasoning, evidence, verifiedByTaskId: task.id, role, sessionId: session.id, submittedAt: ts };
    const round = this.deps.findings.nextVerificationRound(finding.id, 'initial');
    this.deps.findings.addVerification({ findingId: finding.id, taskId: task.id, round, kind: 'initial', verdict, confidence, reasoning, evidence, trafficIds: ev.trafficIds });
    this.deps.findings.update(finding.id, { verificationStatus: verdict as Finding['verificationStatus'], confidence, verification, verifiedAt: ts });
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
    this.deps.bus.emit('task.updated', { task: this.deps.tasks.get(task.id) });
    return {
      ok: true,
      text: `Verification verdict recorded for ${finding.id}: ${verdict.toUpperCase()} (${confidence} confidence). Do not call more tools. Reply with a one-line confirmation.`,
      data: { findingId: finding.id, verdict, confidence, evidence },
    };
  }

  private toolSubmitRetestVerdict(task: Task, role: AgentRole, session: AgentSessionInfo, args: Record<string, unknown>): ToolResponse {
    if (role !== 'retest') return { ok: false, text: 'ERROR: only the retest agent can submit retest verdicts.' };
    if (task.kind !== 'retest' || !task.findingId) return { ok: false, text: 'ERROR: this task is not a retest task.' };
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
    const evidence = { notes: ev.notes, traffic_ids: ev.trafficIds, artifact_ids: ev.artifactIds, comparison_notes: String(args.comparison ?? args.comparison_notes ?? args.negative_control ?? '').trim() || undefined, sessionId: session.id };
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
