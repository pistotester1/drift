import type { AppSettings, ResourceLimits, ResourceStats } from '../../shared/types.js';
import type { SettingsRepo } from '../repositories/settings.js';

export class ResourceLimitError extends Error {
  readonly code = 'resource_limit';
  constructor(message: string) {
    super(message);
    this.name = 'ResourceLimitError';
  }
}

interface HostState {
  requests: number;
  active: number;
  queue: Array<{ resolve: () => void; reject: (err: Error) => void; signal?: AbortSignal; onAbort?: () => void }>;
}

interface TaskState {
  requests: number;
  toolCalls: number;
  externalToolRuns: number;
  activeRequests: number;
  tokens: number;
  lastRefill: number;
  hosts: Map<string, HostState>;
}

function sleepAbortable(ms: number, signal?: AbortSignal): Promise<void> {
  if (ms <= 0) return Promise.resolve();
  return new Promise((resolve, reject) => {
    if (signal?.aborted) { reject(new ResourceLimitError('Request aborted while waiting for rate budget')); return; }
    const timer = setTimeout(() => { signal?.removeEventListener('abort', onAbort); resolve(); }, ms);
    const onAbort = () => { clearTimeout(timer); reject(new ResourceLimitError('Request aborted while waiting for rate budget')); };
    signal?.addEventListener('abort', onAbort, { once: true });
  });
}

/**
 * Per-task execution governor: request quotas, per-host concurrency, token-bucket rate limiting,
 * tool-call and external-tool budgets, and global resource telemetry.
 */
export class ResourceGovernor {
  private readonly tasks = new Map<string, TaskState>();
  private processStart = Date.now();

  constructor(private readonly settings: SettingsRepo) {}

  limits(): ResourceLimits {
    return { ...this.settings.get().limits };
  }

  private state(taskId: string): TaskState {
    let s = this.tasks.get(taskId);
    if (!s) {
      s = { requests: 0, toolCalls: 0, externalToolRuns: 0, activeRequests: 0, tokens: this.limits().burstRequests, lastRefill: Date.now(), hosts: new Map() };
      this.tasks.set(taskId, s);
    }
    return s;
  }

  private hostState(state: TaskState, host: string): HostState {
    let h = state.hosts.get(host);
    if (!h) {
      h = { requests: 0, active: 0, queue: [] };
      state.hosts.set(host, h);
    }
    return h;
  }

  private refill(state: TaskState, limits: ResourceLimits): void {
    const now = Date.now();
    const elapsed = Math.max(0, now - state.lastRefill);
    state.lastRefill = now;
    // Refill at requestsPerSecond with burst cap; always keep burst as the ceiling.
    const add = (elapsed / 1000) * limits.requestsPerSecond;
    state.tokens = Math.min(limits.burstRequests, state.tokens + add);
    if (state.tokens <= 0 && elapsed < 50) state.tokens = 0.001;
  }

  private async waitForToken(taskId: string, state: TaskState, limits: ResourceLimits, signal?: AbortSignal): Promise<void> {
    const deadline = Date.now() + 120_000;
    for (let i = 0; i < 2000; i++) {
      if (signal?.aborted) throw new ResourceLimitError('Request aborted while waiting for rate budget');
      this.refill(state, limits);
      if (state.tokens >= 1) {
        state.tokens -= 1;
        return;
      }
      if (Date.now() > deadline) throw new ResourceLimitError(`Request rate budget wait exceeded for task ${taskId}`);
      const need = Math.max(1, 1000 / Math.max(limits.requestsPerSecond, 0.1));
      await sleepAbortable(Math.min(need, 250), signal);
    }
    throw new ResourceLimitError('Request rate limiter could not acquire a slot');
  }

  private async acquireHostSlot(state: TaskState, host: string, limits: ResourceLimits, signal?: AbortSignal): Promise<void> {
    const hs = this.hostState(state, host);
    if (hs.active < limits.maxConcurrentPerHost) {
      hs.active += 1;
      return;
    }
    if (signal?.aborted) throw new ResourceLimitError('Request aborted while waiting for host concurrency');
    await new Promise<void>((resolve, reject) => {
      const waiter: HostState['queue'][number] = {
        resolve: () => { hs.active += 1; resolve(); },
        reject,
        signal,
      };
      if (signal) {
        waiter.onAbort = () => {
          const idx = hs.queue.indexOf(waiter);
          if (idx >= 0) hs.queue.splice(idx, 1);
          reject(new ResourceLimitError('Request aborted while waiting for host concurrency'));
        };
        signal.addEventListener('abort', waiter.onAbort, { once: true });
      }
      hs.queue.push(waiter);
    });
  }

  private releaseHostSlot(state: TaskState, host: string): void {
    const hs = this.hostState(state, host);
    hs.active = Math.max(0, hs.active - 1);
    while (hs.active < this.limits().maxConcurrentPerHost && hs.queue.length) {
      const next = hs.queue.shift()!;
      if (next.signal && next.onAbort) next.signal.removeEventListener('abort', next.onAbort);
      if (next.signal?.aborted) { next.reject(new ResourceLimitError('Request aborted while waiting for host concurrency')); continue; }
      next.resolve();
    }
  }

  /** Reserve a request slot. Returns a release function that MUST be called in a finally block. */
  async acquireRequest(taskId: string, host: string, signal?: AbortSignal): Promise<() => void> {
    const limits = this.limits();
    const state = this.state(taskId);
    if (state.requests >= limits.maxRequestsPerTask) {
      throw new ResourceLimitError(`Request budget exhausted for this task (${state.requests}/${limits.maxRequestsPerTask}). Stop testing and finish with a summary of coverage and unresolved areas.`);
    }
    const hs = this.hostState(state, host);
    if (hs.requests >= limits.maxRequestsPerHost) {
      throw new ResourceLimitError(`Request budget exhausted for host ${host} (${hs.requests}/${limits.maxRequestsPerHost}).`);
    }
    await this.waitForToken(taskId, state, limits, signal);
    await this.acquireHostSlot(state, host, limits, signal);
    // Re-check after waiting (another request may have consumed budget).
    if (state.requests >= limits.maxRequestsPerTask || hs.requests >= limits.maxRequestsPerHost) {
      this.releaseHostSlot(state, host);
      throw new ResourceLimitError(`Request budget exhausted for task ${taskId} or host ${host}.`);
    }
    state.requests += 1;
    state.activeRequests += 1;
    hs.requests += 1;
    let released = false;
    return () => {
      if (released) return;
      released = true;
      state.activeRequests = Math.max(0, state.activeRequests - 1);
      this.releaseHostSlot(state, host);
    };
  }

  /** Register a gateway tool call; throws when the task tool budget is exhausted. */
  recordToolCall(taskId: string): void {
    const limits = this.limits();
    const state = this.state(taskId);
    if (state.toolCalls >= limits.maxToolCalls) {
      throw new ResourceLimitError(`Tool-call budget exhausted for this task (${state.toolCalls}/${limits.maxToolCalls}).`);
    }
    state.toolCalls += 1;
  }

  recordExternalToolRun(taskId: string): void {
    const limits = this.limits();
    const state = this.state(taskId);
    if (state.externalToolRuns >= limits.maxExternalToolRuns) {
      throw new ResourceLimitError(`External-tool execution budget exhausted for this task (${state.externalToolRuns}/${limits.maxExternalToolRuns}).`);
    }
    state.externalToolRuns += 1;
  }

  clearTask(taskId: string): void {
    const state = this.tasks.get(taskId);
    if (state) {
      for (const hs of state.hosts.values()) {
        for (const w of hs.queue) { if (w.signal && w.onAbort) w.signal.removeEventListener('abort', w.onAbort); w.reject(new ResourceLimitError('Task cleared')); }
        hs.queue = [];
      }
    }
    this.tasks.delete(taskId);
  }

  stats(taskId?: string): ResourceStats {
    const limits = this.limits();
    const mem = process.memoryUsage();
    if (taskId) {
      const s = this.tasks.get(taskId);
      const byHost: Record<string, { requests: number; active: number }> = {};
      if (s) for (const [h, hs] of s.hosts) byHost[h] = { requests: hs.requests, active: hs.active };
      return {
        taskId,
        requests: s?.requests ?? 0,
        toolCalls: s?.toolCalls ?? 0,
        externalToolRuns: s?.externalToolRuns ?? 0,
        activeRequests: s?.activeRequests ?? 0,
        byHost,
        limits,
        process: { rssBytes: mem.rss, heapUsedBytes: mem.heapUsed, uptimeSeconds: Math.round((Date.now() - this.processStart) / 1000) },
      };
    }
    const byHost: Record<string, { requests: number; active: number }> = {};
    let requests = 0; let toolCalls = 0; let externalToolRuns = 0; let activeRequests = 0;
    for (const s of this.tasks.values()) {
      requests += s.requests; toolCalls += s.toolCalls; externalToolRuns += s.externalToolRuns; activeRequests += s.activeRequests;
      for (const [h, hs] of s.hosts) {
        const cur = byHost[h] ?? { requests: 0, active: 0 };
        cur.requests += hs.requests; cur.active += hs.active; byHost[h] = cur;
      }
    }
    return { requests, toolCalls, externalToolRuns, activeRequests, byHost, limits, process: { rssBytes: mem.rss, heapUsedBytes: mem.heapUsed, uptimeSeconds: Math.round((Date.now() - this.processStart) / 1000) } };
  }
}

export type { AppSettings };
