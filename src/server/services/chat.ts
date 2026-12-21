import type { Conversation, ConversationMessage, CreateTaskInput, Finding, PolicyRecord, PolicyRules, ScopeEntry, Task } from '../../shared/types.js';
import { ConversationRepo } from '../repositories/conversations.js';
import { PolicyRepo } from '../repositories/policies.js';
import { ProjectRepo } from '../repositories/projects.js';
import { TaskRepo } from '../repositories/tasks.js';
import { FindingRepo } from '../repositories/findings.js';
import { ChainRepo } from '../repositories/chains.js';
import { ChainEngine } from './chains.js';
import { ExplorationRepo } from '../repositories/exploration.js';
import { PlannerService } from './planner.js';
import { PolicyDiscoveryService, policySummary, policyTargetAuthorized, assetMatchesRule } from './policy.js';
import { Orchestrator } from '../agent/orchestrator.js';
import { AuditRepo, SettingsRepo } from '../repositories/settings.js';
import { EventBus } from '../events.js';
import { HttpError } from '../repositories/approvals.js';
import { newId, nowIso, redactText } from '../crypto.js';
import type { PolicyRecord as PolicyT } from '../../shared/types.js';

export interface ChatDeps {
  conversations: ConversationRepo;
  policyRepo: PolicyRepo;
  policyDiscovery: PolicyDiscoveryService;
  projects: ProjectRepo;
  tasks: TaskRepo;
  orchestrator: Orchestrator;
  findings: FindingRepo;
  chains: ChainRepo;
  chainEngine: ChainEngine;
  exploration: ExplorationRepo;
  planner: PlannerService;
  audit: AuditRepo;
  bus: EventBus;
  settings: SettingsRepo;
}

function hostOf(endpoint: string): string {
  try { return new URL(/^https?:\/\//i.test(endpoint) ? endpoint : `http://${endpoint}`).host; } catch { return endpoint; }
}

function extractTarget(text: string): string {
  const explicit = text.match(/(?:start hunting on|hunt on|assess(?:ment of)?|scan(?:ning)?|test(?:ing)?|pentest(?:ing)?|target(?:\s+is)?\s*:|for)\s+`?(https?:\/\/[^\s`'",;)]+|[a-z0-9.-]+\.[a-z]{2,}(?::\d+)?|localhost(?::\d+)?|\b(?:\d{1,3}\.){3}\d{1,3}(?::\d+)?\b)/i);
  if (explicit?.[1]) return explicit[1].replace(/[.,;:)]+$/, '');
  const url = text.match(/https?:\/\/[^\s`'",;)\]]+/i);
  if (url?.[0]) return url[0].replace(/[.,;:)]+$/, '');
  const ip = text.match(/\b(?:\d{1,3}\.){3}\d{1,3}(?::\d+)?\b/);
  if (ip?.[0]) return ip[0];
  const host = text.match(/(?:^|\s)([a-z0-9-]+(?:\.[a-z0-9-]+)+(?::\d+)?)(?=\s|$|[.,;:])/i);
  if (host?.[1] && !/^(?:e\.g|i\.e)\./.test(host[1])) return host[1].replace(/[.,;:]+$/, '');
  return '';
}

function targetScopeEntry(target: string, rules?: PolicyRules): ScopeEntry {
  const raw = target.trim();
  if (/^https?:\/\//i.test(raw)) return { type: 'url', value: raw, allowSubdomains: false, ports: '', notes: 'target from chat' };
  const hostNoPort = raw.replace(/:\d+$/, '');
  if (/^(\d{1,3}\.){3}\d{1,3}$/.test(hostNoPort) || hostNoPort.includes(':')) return { type: 'ip', value: hostNoPort, allowSubdomains: false, ports: '', notes: 'target from chat' };
  if (raw.includes('/') && /^\d/.test(raw)) return { type: 'cidr', value: raw, allowSubdomains: false, ports: '', notes: 'target from chat' };
  const portMatch = raw.match(/:(\d+)$/);
  const ports = portMatch ? portMatch[1]! : rules?.ports?.filter((p) => /^\d+$/.test(p)).slice(0, 4).join(',') ?? '';
  return { type: 'domain', value: hostNoPort, allowSubdomains: false, ports, notes: 'target from chat' };
}

function scopeEntriesForPolicy(rules: PolicyRules, target: string): ScopeEntry[] {
  const out: ScopeEntry[] = [targetScopeEntry(target, rules)];
  const targetHost = hostOf(/^https?:\/\//i.test(target) ? target : `http://${target}`).split(':')[0]!.toLowerCase();
  const assets = [...new Set([...rules.includedAssets, ...rules.wildcards])];
  for (const a of assets) {
    const clean = a.trim();
    if (!clean) continue;
    if (rules.excludedAssets.some((x) => assetMatchesRule(clean, x))) continue;
    // Avoid duplicating an included asset that is just the target host itself.
    let assetHost = clean.toLowerCase();
    if (/^https?:\/\//i.test(assetHost)) { try { assetHost = new URL(assetHost).hostname.toLowerCase(); } catch { /* keep */ } }
    else assetHost = assetHost.replace(/^\*\./, '').split('/')[0]!.split(':')[0]!;
    if (assetHost === targetHost) continue;
    let entry: ScopeEntry | null = null;
    if (/^https?:\/\//i.test(clean)) entry = { type: 'url', value: clean, allowSubdomains: false, ports: '', notes: 'policy included asset' };
    else if (clean.startsWith('*.')) entry = { type: 'domain', value: clean.slice(2), allowSubdomains: true, ports: '', notes: 'policy wildcard' };
    else if (/^(\d{1,3}\.){3}\d{1,3}$/.test(clean) || (clean.includes(':') && /^[0-9a-f:]+$/i.test(clean))) entry = { type: 'ip', value: clean, allowSubdomains: false, ports: '', notes: 'policy included IP' };
    else if (clean.includes('/') && /^\d/.test(clean)) entry = { type: 'cidr', value: clean, allowSubdomains: false, ports: '', notes: 'policy included CIDR' };
    else {
      const [h, p] = clean.split(':');
      entry = { type: 'domain', value: h!, allowSubdomains: true, ports: p && /^\d+$/.test(p) ? p : '', notes: 'policy included host' };
    }
    if (entry && !out.some((x) => x.type === entry!.type && x.value.toLowerCase() === entry!.value.toLowerCase())) out.push(entry);
  }
  return out;
}

function messageRole(text: string): 'user' { return 'user'; }

export class ChatService {
  constructor(private readonly deps: ChatDeps) {}

  create(input: { title?: string; projectId?: string | null; context?: Record<string, unknown> } = {}): Conversation {
    const conv = this.deps.conversations.create({ title: input.title || 'New security research conversation', projectId: input.projectId ?? null, context: input.context });
    this.deps.conversations.addMessage(conv.id, { role: 'assistant', content: 'DRIFT security research console ready. Tell me what to hunt (for example: "Start hunting on https://example.com with scope and policy: ..."). I will resolve scope/authorization, discover official policy when possible, create the engagement and coordinate the agent team. I will not start active testing without reliable authorization/scope.' });
    return this.deps.conversations.get(conv.id)!;
  }

  list(limit = 100): Conversation[] { return this.deps.conversations.list(limit); }

  detail(idOrPrefix: string): Record<string, unknown> {
    const conv = this.requireConversation(idOrPrefix);
    const messages = this.deps.conversations.messages(conv.id, 300);
    const summary = this.engagementSummary(conv);
    return { conversation: this.deps.conversations.get(conv.id)!, messages, context: summary };
  }

  delete(idOrPrefix: string): boolean {
    const conv = this.requireConversation(idOrPrefix);
    return this.deps.conversations.delete(conv.id);
  }

  private requireConversation(idOrPrefix: string): Conversation {
    const conv = this.deps.conversations.resolve(idOrPrefix);
    if (!conv) throw new HttpError(404, 'Conversation not found');
    return conv;
  }

  private engagementSummary(conv: Conversation): Record<string, unknown> {
    const task = conv.taskId ? this.deps.tasks.resolve(conv.taskId) : undefined;
    const policy = conv.policyId ? this.deps.policyRepo.get(conv.policyId) : undefined;
    const findings = task ? this.deps.findings.list({ taskId: task.id, limit: 300 }) : conv.projectId ? this.deps.findings.list({ projectId: conv.projectId, limit: 300 }) : [];
    const promoted = findings.filter((f) => f.lifecycle === 'promoted');
    const candidates = findings.filter((f) => f.lifecycle !== 'promoted');
    const chains = task ? this.deps.chains.list({ taskId: task.id, limit: 50 }) : [];
    const context = conv.context as Record<string, unknown>;
    return {
      conversationId: conv.id,
      target: context.target ?? task?.target ?? '',
      projectId: conv.projectId ?? task?.projectId ?? null,
      task: task ? { id: task.id, title: task.title, status: task.status, phase: task.phase, progress: task.progress, progressNote: task.progressNote, autonomy: task.autonomy, error: task.error, findingCount: promoted.length, candidateCount: candidates.length } : null,
      policy: policy ? { id: policy.id, status: policy.status, sourceType: policy.sourceType, sourceUrl: policy.sourceUrl, retrievedAt: policy.retrievedAt, version: policy.version, rules: policy.rules, citations: policy.citations, summary: policySummary(policy) } : null,
      pendingIntent: context.pendingIntent ?? null,
      findings: promoted.map((f) => ({ id: f.id, title: f.title, category: f.category, severity: f.severity, confidence: f.confidence, verificationStatus: f.verificationStatus, lifecycle: f.lifecycle, endpoint: f.endpoint, impact: f.impact, promotedAt: f.promotedAt })),
      candidates: candidates.slice(0, 30).map((f) => ({ id: f.id, title: f.title, category: f.category, severity: f.severity, lifecycle: f.lifecycle, verificationStatus: f.verificationStatus, policyEligible: f.policyEligible, gateDecision: f.qualityGate?.decision, gateReasons: f.qualityGate?.reasons })),
      chains: chains.map((c) => ({ id: c.id, title: c.title, status: c.status, severity: c.severity, confidence: c.confidence, componentFindingIds: c.componentFindingIds, combinedImpact: c.combinedImpact })),
      exploration: task ? { frontier: this.deps.planner.frontier(task).slice(0, 8).map((x) => ({ nodeId: x.node.id, title: x.node.title, specialist: x.node.specialist, score: x.score })), summary: this.deps.planner.graphSummary(task) } : null,
      preferences: context.preferences ?? {},
      workspace: { target: context.target ?? task?.target ?? '', completed: task?.finishSummary ?? '', limitations: task?.runState?.limitations ?? [] },
    };
  }

  private extractPolicyManual(text: string): boolean {
    return /\b(?:scope\s*:|in[- ]scope|out[- ]of[- ]scope|policy|authorized|authorised|i own|owned|written permission|permission to test|allowed|prohibited|restrictions?|safe harbor|allow state changes?|pre-?approve)\b/i.test(text);
  }

  private async startHunt(conv: Conversation, text: string, target: string, actor: string): Promise<{ reply: string; data: Record<string, unknown> }> {
    const manual = this.extractPolicyManual(text) || Boolean(conv.context.pendingIntent);
    let policy: PolicyRecord;
    if (manual) {
      const manualText = conv.context.pendingIntent && !text.trim().toLowerCase().includes(target.toLowerCase()) ? `${text}\nTarget: ${target}\nScope includes: ${target}` : text;
      policy = this.deps.policyDiscovery.createManual({ projectId: conv.projectId ?? null, target, text: manualText, title: 'Operator-provided chat policy/scope' });
    } else {
      policy = await this.deps.policyDiscovery.discover({ target, projectId: conv.projectId ?? null });
    }
    const auth = policyTargetAuthorized(policy, target);
    if (!auth.ok) {
      // No reliable authorization/scope: do not create an active task or infer permission from DNS/public access.
      this.deps.conversations.update(conv.id, {
        policyId: policy.id, status: 'awaiting_authorization', context: { target, policyId: policy.id, pendingIntent: { target, source: policy.sourceType, attempts: policy.citations, status: policy.status, reason: auth.reason, createdAt: nowIso() } },
      });
      this.deps.audit.add(actor, 'chat.authorization_required', 'conversation', conv.id, { target, policyId: policy.id, policyStatus: policy.status });
      const citations = policy.citations.length ? `Sources checked: ${policy.citations.map((c) => c.url).join(', ')}.` : 'No official program policy/scope was found from the checked authoritative sources.';
      const reply = `I completed passive policy research for target ${hostOf(target)}, but I cannot start active testing yet.\n\nPolicy status: ${policy.status}. ${auth.reason}\n${citations}\n\nPlease provide the allowed scope and authorization, for example:\n"Target ${target}. Scope includes ${target}. This is my authorized lab; out of scope: none. Allow state changes: no."\nI will parse it into structured policy rules, enforce them server-side, and create the engagement.`;
      return { reply, data: { status: 'awaiting_authorization', policyId: policy.id, policyStatus: policy.status, policy, citations: policy.citations, target } };
    }
    const settings = this.deps.settings.get();
    let projectId = conv.projectId ?? policy.projectId ?? null;
    if (!projectId) {
      const project = this.deps.projects.create({ name: `Chat: ${hostOf(target)}`, client: 'Chat engagement', description: `Conversation ${conv.id}; target ${target}; policy ${policy.id} (${policy.sourceType}).` });
      projectId = project.id;
    }
    if (!policy.projectId) this.deps.policyRepo.update(policy.id, { projectId });
    const scopeEntries = scopeEntriesForPolicy(policy.rules, target);
    const allowState = /allow (?:state[- ]changes?|writes?)|pre-?approve(?:d)? (?:state|writes)|allow destructive/i.test(text) || Boolean(settings.defaultAllowStateChanges);
    const lower = text.toLowerCase();
    const profile: Task['profile'] = /\bapi\b|graphql|rest api/.test(lower) ? 'api' : /\brecon(?:naissance)? only\b/.test(lower) ? 'recon' : /\bweb app|web application|xss|csrf/.test(lower) ? 'web' : 'full';
    const autonomy: Task['autonomy'] = /guided mode|autonomy guided/.test(lower) ? 'guided' : 'autonomous';
    const title = `Chat hunt: ${hostOf(target)}` + (/\bdeep|full\b/.test(lower) ? ' (deep assessment)' : '');
    const instructions = `Originated from Chat conversation ${conv.id}. Operator request:\n${text.slice(0, 6000)}\n\nFollow the verified policy ${policy.id}; policy exclusions override scope. Use planner/exploration, specialists, controlled tests, and report only promoted verified findings.`;
    const authNote = policy.sourceType === 'manual'
      ? `Operator-provided scope/policy in conversation ${conv.id}: ${text.replace(/\s+/g, ' ').slice(0, 180)}`
      : `Verified official policy ${policy.id} (${policy.sourceType}${policy.sourceUrl ? ` ${policy.sourceUrl}` : ''}; retrieved ${policy.retrievedAt}; version ${policy.version}) covering ${hostOf(target)}`;
    const input: CreateTaskInput = {
      projectId, title, goal: `Authorized security assessment of ${hostOf(target)} from chat conversation`, targets: [target], scope: scopeEntries, instructions,
      profile, authorized: true, authorizationNote: authNote, allowStateChanges: allowState, autonomy, policyId: policy.id, conversationId: conv.id, maxTurns: settings.defaultMaxTurns, timeoutSeconds: settings.defaultTimeoutSeconds, start: false,
    };
    let task = await this.deps.orchestrator.createTask(input, actor);
    let startError = '';
    try { task = await this.deps.orchestrator.startTask(task.id, actor); } catch (err) { startError = (err as Error).message; task = this.deps.tasks.get(task.id) ?? task; }
    this.deps.conversations.update(conv.id, { projectId, taskId: task.id, policyId: policy.id, title: title.slice(0, 200), status: startError ? 'task_start_failed' : 'task_running', context: { target, policyId: policy.id, projectId, taskId: task.id, autonomy, profile, pendingIntent: null, preferences: { ...(conv.context.preferences as object ?? {}), focus: extractFocus(text) || null } } });
    this.deps.audit.add(actor, 'chat.engagement_started', 'task', task.id, { conversationId: conv.id, target, policyId: policy.id, autonomy, profile });
    this.deps.bus.emit('conversation.updated', { conversationId: conv.id, taskId: task.id });
    const scopeText = scopeEntries.map((s) => `${s.type} ${s.value}${s.allowSubdomains ? ' (subdomains)' : ''}`).join('; ');
    const reply = [
      `Started an ${autonomy} security assessment for ${hostOf(target)}.`,
      `Project: ${projectId} · Task: ${task.id} (${task.status}${startError ? ` — start issue: ${startError}` : ''})`,
      `Scope: ${scopeText}`,
      `Policy: ${policy.id} (${policy.sourceType}, status ${policy.status}, version ${policy.version})${policy.sourceUrl ? ` — ${policy.sourceUrl}` : ''}`,
      policySummary(policy),
      `Profile: ${profile}. Autonomy: ${autonomy}. State-changing actions: ${allowState ? 'pre-approved' : 'require operator approval'}.`,
      `I will coordinate planning, specialists, controlled testing, independent verification, automatic retest before promotion, quality gate, chain analysis and impact assessment. Trusted findings will appear here as they are promoted; failed/duplicate candidates stay in the internal queue.`,
    ].join('\n\n');
    return { reply, data: { status: startError ? 'task_start_failed' : 'task_started', taskId: task.id, task, projectId, policyId: policy.id, policy, scope: scopeEntries, autonomy, profile, startError: startError || undefined } };
  }

  private findingSummaryText(conv: Conversation): string {
    const s = this.engagementSummary(conv) as any;
    if (!s.task) return 'No engagement task is linked to this conversation yet.';
    const lines = [`Engagement ${s.task.id}: ${s.task.status} · ${s.task.phase} · ${s.task.progress}%${s.task.progressNote ? ` — ${s.task.progressNote}` : ''}`];
    if (s.policy) lines.push(`Policy ${s.policy.id} (${s.policy.status})${s.policy.sourceUrl ? ` — ${s.policy.sourceUrl}` : ''}`);
    lines.push(`Verified/reportable findings: ${s.findings.length}`);
    for (const f of s.findings.slice(0, 12)) lines.push(`- ${f.id} [${f.severity.toUpperCase()}/${f.confidence}] ${f.title}`);
    if (s.candidates.length) lines.push(`Internal candidate queue: ${s.candidates.length} item(s) — ${s.candidates.slice(0, 8).map((c: any) => `${c.id}[${c.lifecycle}]`).join(', ')}`);
    if (s.chains.length) lines.push(`Chains: ${s.chains.map((c: any) => `${c.id} [${c.status}] ${c.title}`).join('; ')}`);
    if (s.exploration?.frontier?.length) lines.push(`Open exploration frontier: ${s.exploration.frontier.slice(0, 5).map((x: any) => x.title).join(' · ')}`);
    if (s.task.error) lines.push(`Task error: ${s.task.error}`);
    return lines.join('\n');
  }

  private async handleChainRequest(conv: Conversation, text: string, actor: string): Promise<{ reply: string; data: Record<string, unknown> }> {
    const task = conv.taskId ? this.deps.tasks.resolve(conv.taskId) : undefined;
    if (!task) return { reply: 'No engagement task is linked yet. Start a hunt first.', data: { status: 'no_task' } };
    const ids = [...text.matchAll(/fnd_[a-f0-9]{16}/g)].map((m) => m[0]);
    const promoted = this.deps.findings.list({ taskId: task.id, lifecycle: 'promoted', limit: 100 });
    let components: Finding[] = ids.length >= 2 ? ids.map((id) => this.deps.findings.resolve(id)).filter((f): f is Finding => Boolean(f)) : [];
    if (components.length < 2) components = promoted.slice(0, 2);
    if (components.length < 2) return { reply: `I need at least two verified promoted findings to analyze a chain. Currently promoted: ${promoted.length}. Candidates in the verification queue cannot be chained until they pass verification, automatic retest and quality gate.`, data: { status: 'insufficient_findings', promoted: promoted.length } };
    if (components.some((f) => f.lifecycle !== 'promoted' || f.taskId !== task.id)) return { reply: 'Both component findings must be promoted verified findings of this engagement. Unverified candidates cannot be used to fabricate chains.', data: { status: 'not_promoted' } };
    // Ensure a proposed chain exists for this pair (rule-based or operator-requested hypothesis, still requires independent verification).
    let chain = this.deps.chainEngine.propose(task).find((c) => components.every((f) => c.componentFindingIds.includes(f.id)));
    if (!chain) {
      const existing = this.deps.chains.list({ taskId: task.id, limit: 200 }).find((c) => components.every((f) => c.componentFindingIds.includes(f.id)));
      chain = existing ?? this.deps.chains.create({
        taskId: task.id, projectId: task.projectId, title: `Operator-requested chain check: ${components[0]!.title.slice(0, 60)} → ${components[1]!.title.slice(0, 60)}`,
        description: `Operator asked whether ${components.map((c) => c.id).join(' and ')} can be chained.`,
        hypothesis: `Determine whether finding ${components[0]!.id} (${components[0]!.category}) supplies a real prerequisite or added impact for finding ${components[1]!.id} (${components[1]!.category}).`,
        severity: components[0]!.severity === 'critical' || components[1]!.severity === 'critical' ? 'critical' : 'high', confidence: 'low',
        combinedImpact: 'Unverified hypothesis — combined impact must be demonstrated by independent chain verification or rejected.',
        prerequisites: ['Component findings are verified and promoted', 'A concrete prerequisite/trust-boundary relationship must be demonstrated', 'Complete sequence must be reproducibly tested with fresh evidence'],
        sequence: components.map((f, i) => ({ findingId: f.id, method: f.method, url: f.endpoint, note: `Step ${i + 1}: ${f.title}` })),
        testSteps: components.map((f, i) => ({ method: f.method, url: f.endpoint, note: `Step ${i + 1}: ${f.title}` })),
        componentFindingIds: components.map((f) => f.id), status: 'proposed',
      });
    }
    this.deps.bus.emit('chain.updated', { chainId: chain.id, taskId: task.id, status: chain.status });
    if (task.status !== 'running') {
      return { reply: `I recorded proposed chain ${chain.id} linking ${components.map((c) => c.id).join(' + ')}.\nIt is NOT verified. Chain verification requires an active task/session with fresh evidence. Use "continue where you stopped" or restart the assessment to verify it; until then it remains a hypothesis.`, data: { status: 'chain_proposed_inactive', chain } };
    }
    await this.deps.orchestrator.steerTask(task.id, `Operator requested chain analysis for ${chain.id} (${components.map((c) => c.id).join(', ')}). Prioritize testing this chain independently with fresh evidence.`, actor);
    return { reply: `Created proposed chain ${chain.id} linking ${components.map((c) => c.id).join(' + ')} and instructed the active engagement to verify the complete sequence. Only fresh-evidence chain verification will mark it verified; otherwise it will be rejected/inconclusive.`, data: { status: 'chain_verification_requested', chain, taskId: task.id } };
  }

  async handleMessage(idOrPrefix: string, content: string, actor = 'operator'): Promise<Record<string, unknown>> {
    const conv = this.requireConversation(idOrPrefix);
    const text = String(content ?? '').trim();
    if (!text) throw new HttpError(400, 'Message content is required');
    const userMsg = this.deps.conversations.addMessage(conv.id, { role: messageRole(text), content: text.slice(0, 20000), taskId: conv.taskId });
    const lower = text.toLowerCase();
    let reply = '';
    let data: Record<string, unknown> = {};
    let taskForMsg = conv.taskId;
    try {
      const task = conv.taskId ? this.deps.tasks.resolve(conv.taskId) : undefined;
      const retestMatch = text.match(/\bretest\b(?:\s+finding)?\s*`?(fnd_[a-f0-9]{16})`?/i);
      const chainIntent = /\bchain(?:ed|ing)?\b|\bcombine\b|\btogether\b|\bsequence\b/i.test(lower) && (/\bcheck\b|\bcan\b|\banaly[sz]e\b|\bwhether\b|\btest\b/i.test(lower) || /fnd_/.test(text));
      const stopCancel = /\b(?:cancel|abort)\b/.test(lower) && (!task || /\b(?:task|assessment|hunt|stop|it)\b/.test(lower) || lower.length < 30);
      const stopGrace = /\bstop\b/.test(lower) && !chainIntent;
      const pause = /\bpause\b/.test(lower);
      const resume = /\b(?:resume|continue|keep going|carry on)\b/.test(lower);
      const restart = /\brestart\b/.test(lower);
      const pending = conv.context.pendingIntent as { target?: string } | undefined;
      const authReply = Boolean(!task && pending && /\b(?:authoriz\w*|owned|scope|permission|yes|allow|proceed|lab)\b/i.test(lower));
      const statusIntent = /\b(?:status|progress|what did you find|what have you found|findings?|summary|where are we|report|results?)\b/i.test(lower) && !authReply && !/\bstart\b.*\bhunt\b/.test(lower) && !chainIntent && !retestMatch;
      const startIntent = /\b(?:start|hunt|assess|assessment|scan|pentest|perform.*(?:security|deep)|security review)\b/i.test(lower) || Boolean(extractTarget(text) && !task);
      const target = extractTarget(text) || (pending?.target && !statusIntent && !retestMatch && !chainIntent ? pending.target : '');
      if (retestMatch) {
        if (!task) { reply = 'No engagement is linked to run a retest. Start a hunt first.'; data = { status: 'no_task' }; }
        else {
          const finding = this.deps.findings.resolve(retestMatch[1]!);
          if (!finding || finding.taskId !== task.id) { reply = `Finding ${retestMatch[1]} was not found for this engagement.`; data = { status: 'finding_not_found' }; }
          else if (finding.lifecycle !== 'promoted' && finding.verificationStatus !== 'confirmed') { reply = `Finding ${finding.id} is not a verified/promoted finding yet; operator retests are for confirmed reportable findings. It remains in the internal candidate queue.`; data = { status: 'not_promoted', findingId: finding.id }; }
          else {
            const notes = text.replace(retestMatch[0], '').replace(/^[\s:,-]+/, '').trim();
            const res = await this.deps.orchestrator.requestRetest(finding.id, { notes: notes || `Requested from chat conversation ${conv.id}`, start: true, requestedBy: `chat:${actor}` });
            data = { status: 'retest_started', retestId: res.retest.id, findingId: finding.id, taskId: res.task.id, task: res.task };
            reply = `Retest requested for finding ${finding.id} (${finding.title}): attempt ${res.retest.attempt}, task ${res.task.id} (${res.task.status}). The retester will use fresh evidence and record fixed/still_present/partial/inconclusive.\n\nLink: /tasks/${res.task.id}`;
          }
        }
      } else if (chainIntent) {
        const res = await this.handleChainRequest(conv, text, actor);
        reply = res.reply; data = res.data;
      } else if (task && (stopCancel || stopGrace || pause || resume || restart)) {
        if (stopCancel) {
          const t = await this.deps.orchestrator.cancelTask(task.id, `chat:${actor}`);
          reply = `Canceled task ${t.id}. Partial evidence, events and queued candidates are preserved; unverified candidates will not appear as reportable findings.`; data = { status: 'canceled', task: t };
        } else if (stopGrace) {
          const t = await this.deps.orchestrator.stopTask(task.id, `chat:${actor}`);
          reply = `Graceful stop requested for task ${t.id} (${t.status}). The agent will checkpoint and finish within the grace period; use cancel to abort immediately.`; data = { status: 'stopping', task: t };
        } else if (pause) {
          const t = await this.deps.orchestrator.pauseTask(task.id, `chat:${actor}`, 'Paused from chat conversation');
          reply = `Paused task ${t.id}. Session and evidence are preserved; say "continue where you stopped" to resume.`; data = { status: 'paused', task: t };
        } else if (restart) {
          const t = await this.deps.orchestrator.restartTask(task.id, { start: true }, `chat:${actor}`);
          taskForMsg = t.id; conv.taskId = t.id;
          this.deps.conversations.update(conv.id, { taskId: t.id, context: { target: t.target, taskId: t.id, previousTaskId: task.id } });
          reply = `Created and launched a linked restarted task ${t.id} (${t.status}). The previous engagement remains in history.`; data = { status: 'restarted', task: t, previousTaskId: task.id };
        } else if (resume) {
          if (task.status === 'paused') {
            const t = await this.deps.orchestrator.resumeTask(task.id, `chat:${actor}`);
            reply = `Resumed task ${t.id} (${t.status}) from its saved checkpoint.`; data = { status: 'resumed', task: t };
          } else if (['completed', 'stopped', 'canceled', 'failed'].includes(task.status) && /continue|keep going|carry on/i.test(lower)) {
            const t = await this.deps.orchestrator.restartTask(task.id, { start: true }, `chat:${actor}`);
            taskForMsg = t.id; conv.taskId = t.id;
            this.deps.conversations.update(conv.id, { taskId: t.id, context: { ...conv.context, taskId: t.id, previousTaskId: task.id } });
            reply = `Task ${task.id} was ${task.status}; I created a linked continuation task ${t.id} (${t.status}) preserving scope, authorization, policy and model settings.`; data = { status: 'continued_new_task', task: t, previousTaskId: task.id };
          } else if (task.status === 'waiting_approval') {
            reply = `Task ${task.id} is waiting for operator approval; approve/deny it from the task panel or "drift approvals approve <id>".`; data = { status: 'waiting_approval', task };
          } else { reply = `Task ${task.id} is already ${task.status} (${task.phase}).`; data = { status: 'already_active', task }; }
        }
      } else if (statusIntent) {
        reply = this.findingSummaryText(conv); data = { status: 'summary', ...(this.engagementSummary(conv) as object) };
      } else if (startIntent && target) {
        const res = await this.startHunt(conv, text, target, actor);
        reply = res.reply; data = res.data;
        taskForMsg = (res.data.taskId as string | undefined) ?? conv.taskId;
      } else if (task && /\b(?:focus|investigat|look (?:at|into|deeper)|deeper|prioriti[sz]e|also check|more on|check (?:the )?|test (?:the )?|emphasi[sz]e|steer|try)\b/i.test(lower)) {
        const focus = extractFocus(text) || text.slice(0, 120);
        const t = await this.deps.orchestrator.steerTask(task.id, text, `chat:${actor}`);
        if (this.deps.exploration) {
          try {
            const specialist = /\bapi\b|graphql/i.test(text) ? 'api' : /auth(?:entication)?\s+more|login|session|jwt|oauth/i.test(text) ? 'auth' : /authz|idor|bola|bfla|tenant/i.test(text) ? 'authz' : /business|workflow|payment|checkout|race/i.test(text) ? 'business-logic' : /xss|sqli|injection|ssrf|ssti/i.test(text) ? 'injection' : 'web';
            const node = this.deps.exploration.create({ taskId: task.id, kind: 'operator_focus', title: `Operator focus: ${focus}`.slice(0, 240), description: text.slice(0, 2000), priority: 1, target: t.target, specialist, expectedEvidence: 'Evidence-backed coverage/result aligned with operator focus; false positives documented honestly.', metadata: { fromConversation: conv.id, operatorSteer: true }, createdBy: `operator:${actor}` });
            this.deps.bus.emit('exploration.updated', { taskId: task.id, nodeId: node.id });
          } catch { /* best effort */ }
        }
        data = { status: 'steered', task: t, focus };
        reply = `Instruction delivered to task ${task.id} (${t.status}) and persisted: "${text.slice(0, 300)}". I added a priority exploration focus in the planner graph. Note: state-changing or disruptive escalation steps still follow the approval policy and scope.`;
      } else if (!task && (pending?.target || conv.context.target) && /authoriz|owned|scope|permission|yes|allow|proceed|lab/i.test(lower)) {
        const t = (pending?.target ?? conv.context.target) as string;
        const res = await this.startHunt(conv, `${text}\nTarget: ${t}\nScope includes: ${t}`, t, actor);
        reply = res.reply; data = res.data; taskForMsg = (res.data.taskId as string | undefined) ?? conv.taskId;
      } else if (!task && target) {
        const res = await this.startHunt(conv, text, target, actor);
        reply = res.reply; data = res.data; taskForMsg = (res.data.taskId as string | undefined) ?? conv.taskId;
      } else {
        reply = `I can run an authorized security assessment from this conversation. Try:\n- "Start hunting on <target>" (I will check security.txt/program policy; I will ask for scope if no verified authorization exists)\n- "Start hunting on <target>. Scope includes <target>. This is my authorized lab." (manual policy)\n- When a task is linked: "Focus more on API security", "Check whether findings fnd_1 and fnd_2 can be chained", "Retest finding fnd_x", "Pause", "Continue where you stopped", "Stop this assessment".\nCurrent context: ${task ? `task ${task.id} (${task.status})` : 'no active task'}.`;
        data = { status: 'help' };
      }
    } catch (err) {
      reply = `I could not complete that action: ${redactText((err as Error).message)}`;
      data = { status: 'error', error: (err as Error).message };
    }
    const assistantMsg = this.deps.conversations.addMessage(conv.id, { role: 'assistant', content: reply, data, taskId: taskForMsg });
    this.deps.bus.emit('conversation.message', { conversationId: conv.id, message: assistantMsg });
    this.deps.bus.emit('conversation.updated', { conversationId: conv.id, taskId: conv.taskId });
    const updated = this.deps.conversations.get(conv.id)!;
    return { conversation: updated, userMessage: userMsg, assistantMessage: assistantMsg, messages: this.deps.conversations.messages(conv.id, 300), context: this.engagementSummary(updated), ...data };
  }
}

function extractFocus(text: string): string {
  const patterns = [
    /focus(?:ing)? more on ([^.!?\n]+)/i,
    /investigate ([^.!?\n]+)/i,
    /look (?:deeper|more) (?:into|at) ([^.!?\n]+)/i,
    /prioriti[sz]e ([^.!?\n]+)/i,
    /more on ([^.!?\n]+)/i,
    /emphasi[sz]e ([^.!?\n]+)/i,
  ];
  for (const p of patterns) { const m = text.match(p); if (m?.[1]) return m[1].trim().replace(/\s+/g, ' ').slice(0, 160); }
  return '';
}
