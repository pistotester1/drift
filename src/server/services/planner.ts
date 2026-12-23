import type { Asset, CoverageEntry, CoverageParameterGap, ExplorationNode, Finding, Task } from '../../shared/types.js';
import { ExplorationRepo } from '../repositories/exploration.js';
import { CoverageRepo, coverageClassFamily } from '../repositories/coverage.js';
import { AssetRepo } from '../repositories/assets.js';
import { FindingRepo } from '../repositories/findings.js';
import { KnowledgeRepo } from '../repositories/knowledge.js';
import { CollabRepo } from '../repositories/collab.js';
import { PlannerCycleRepo } from '../repositories/planner.js';
import { recommendSkills, recommendPlaybookBundles, SPECIALISTS } from '../catalog.js';
import { nowIso, newId, randomToken } from '../crypto.js';

export interface PlannerDeps {
  exploration: ExplorationRepo;
  coverage: CoverageRepo;
  assets: AssetRepo;
  findings: FindingRepo;
  knowledge: KnowledgeRepo;
  collab: CollabRepo;
  plannerCycles?: PlannerCycleRepo;
}

export interface PlannerFrontierItem {
  node: ExplorationNode;
  score: number;
  reason: string;
  rationale: string[];
  assignment?: string;
  expectedImpact: number;
  novelty: number;
  confidence: number;
  cost: number;
  dependenciesSatisfied: boolean;
  blockedBy: string[];
}

export interface PlannerCycleResult {
  round: number;
  trigger: string;
  mode: 'deterministic' | 'hybrid' | 'llm';
  summary: string;
  selected: PlannerFrontierItem[];
  scores: PlannerFrontierItem[];
  decisions: Array<Record<string, unknown>>;
  generated: ExplorationNode[];
  recovered: ExplorationNode[];
  cycleId?: string;
}

export interface PlannerProposal {
  action: 'prioritize' | 'suppress' | 'create_intent' | 'close_hypothesis';
  node_id?: string;
  title?: string;
  description?: string;
  target?: string;
  vuln_class?: string;
  specialist?: string;
  priority?: number;
  reason: string;
}

export interface ParsedPlannerProposals {
  found: boolean;
  proposals: PlannerProposal[];
  errors: string[];
}

export interface PlannerLifecycleStage {
  stage: 'discovery' | 'mapping' | 'testing' | 'validation' | 'reporting' | 'complete';
  status: 'complete' | 'active' | 'pending' | 'blocked';
  summary: string;
  evidence: Record<string, unknown>;
  recommendations: string[];
}

export interface PlannerLifecycleState {
  stage: PlannerLifecycleStage['stage'];
  stages: PlannerLifecycleStage[];
  discoveryBudget: { used: number; max: number | null; remaining: number | null };
  updatedAt: string;
}

/** Parse strict structured planner proposals from model output. Narrative alone is never treated as proposals. */
export function parsePlannerProposals(text: string): ParsedPlannerProposals {
  const raw = String(text ?? '');
  const errors: string[] = [];
  const candidates: string[] = [];
  const block = raw.match(/<DRIFT_PLANNER_PROPOSALS>([\s\S]*?)<\/DRIFT_PLANNER_PROPOSALS>/i);
  if (block?.[1]) candidates.push(block[1].trim());
  for (const m of raw.matchAll(/```(?:json)?\s*([\s\S]*?)```/gi)) if (m[1]) candidates.push(m[1].trim());
  const objMatches = [...raw.matchAll(/\{[\s\S]*\}/g)].map((m) => m[0]);
  if (objMatches.length) candidates.push(objMatches[objMatches.length - 1]!);
  if (!candidates.length) return { found: false, proposals: [], errors: ['no structured planner proposal block found'] };
  let parsedObj: Record<string, unknown> | null = null;
  for (const candidate of candidates) {
    try {
      const parsed = JSON.parse(candidate);
      if (Array.isArray(parsed)) { parsedObj = { proposals: parsed }; break; }
      if (parsed && typeof parsed === 'object' && Array.isArray((parsed as Record<string, unknown>).proposals)) { parsedObj = parsed as Record<string, unknown>; break; }
    } catch { /* try next candidate */ }
  }
  if (!parsedObj) return { found: true, proposals: [], errors: ['structured planner proposals block is not valid JSON with a proposals array'] };
  const rawProposals = parsedObj.proposals as unknown[];
  const proposals: PlannerProposal[] = [];
  const allowedActions = new Set(['prioritize', 'suppress', 'create_intent', 'close_hypothesis']);
  for (let i = 0; i < rawProposals.slice(0, 12).length; i++) {
    const item = rawProposals[i];
    if (!item || typeof item !== 'object') { errors.push(`proposal[${i}] is not an object`); continue; }
    const o = item as Record<string, unknown>;
    const action = String(o.action ?? '').trim().toLowerCase() as PlannerProposal['action'];
    if (!allowedActions.has(action)) { errors.push(`proposal[${i}] has unsupported action "${String(o.action ?? '')}"`); continue; }
    const reason = String(o.reason ?? '').trim();
    if (reason.length < 8) { errors.push(`proposal[${i}] ${action} requires reason >= 8 chars`); continue; }
    if (action === 'create_intent') {
      const title = String(o.title ?? '').trim();
      if (title.length < 4) { errors.push(`proposal[${i}] create_intent requires title >= 4 chars`); continue; }
      const priorityRaw = o.priority !== undefined ? Number(o.priority) : 2;
      const priority = Number.isFinite(priorityRaw) ? Math.min(3, Math.max(1, Math.round(priorityRaw))) : 2;
      const target = String(o.target ?? '').trim();
      if (target && /^[a-z][a-z0-9+.-]*:/i.test(target) && !/^https?:\/\//i.test(target)) { errors.push(`proposal[${i}] create_intent target must be http(s) URL or path`); continue; }
      proposals.push({ action, title, description: String(o.description ?? '').slice(0, 1000), target, vuln_class: String(o.vuln_class ?? o.vulnClass ?? '').trim().slice(0, 60), specialist: o.specialist ? String(o.specialist).trim().toLowerCase() : undefined, priority, reason: reason.slice(0, 800) });
    } else {
      const nodeId = String(o.node_id ?? o.nodeId ?? o.id ?? '').trim();
      if (!nodeId) { errors.push(`proposal[${i}] ${action} requires node_id`); continue; }
      proposals.push({ action, node_id: nodeId, reason: reason.slice(0, 800), ...(o.priority !== undefined ? { priority: Math.min(3, Math.max(1, Math.round(Number(o.priority) || 2))) } : {}) });
    }
  }
  if (!rawProposals.length) errors.push('planner proposals array is empty');
  return { found: true, proposals, errors };
}

export interface IntentInput {
  title: string;
  description?: string;
  target?: string;
  vulnClass?: string;
  specialist?: string;
  priority?: number;
  expectedEvidence?: string;
  objective?: string;
  completionCondition?: string;
  direction?: string;
  parentIds?: string[];
  skillNames?: string[];
  maxAttempts?: number;
  kind?: string;
  metadata?: Record<string, unknown>;
  createdBy?: string;
  hypothesisId?: string;
}

function inferSpecialist(vulnClass: string, endpoint: string): string {
  const ep = endpoint.toLowerCase();
  const vc = vulnClass.toLowerCase();
  if (/mcp_|agentic/.test(vc)) return 'api';
  if (/dom_xss|dom_xss_scan/.test(vc)) return 'browser';
  if (/subdomain_takeover|takeover/.test(vc)) return 'recon';
  if (/request_smuggling|smuggling_probe/.test(vc)) return 'web';
  if (/insecure_deserialization|deserialization_probe/.test(vc)) return 'injection';
  if (/authn|auth$|session|jwt|oauth|login|password|mfa|reset/.test(vc) || /login|logout|signin|signup|register|reset|forgot|mfa|otp|oauth|token|session/.test(ep)) return 'auth';
  if (/authz|idor|bola|bfla|tenant|mass_assignment/.test(vc) || /\/api\/.*\/(?:users?|orders?|accounts?|profiles?|projects?|orgs?|tenants?|docs?|items?)\b|\/users?\/\d|\/orders?\/\d/.test(ep)) return 'authz';
  if (/business_logic|race|workflow|checkout|payment|order|cart|coupon|redeem|refund|invite|subscription|transfer|approval/.test(vc) || /checkout|payment|order|cart|coupon|redeem|refund|invite|subscription|transfer|approval|workflow/.test(ep)) return 'business-logic';
  if (/xss|sqli|nosqli|ssti|command|xxe|ssrf|traversal|lfi|injection|upload|file/.test(vc) || /search|query|filter|download|upload|fetch|render|template|preview/.test(ep)) return 'injection';
  if (/graphql/.test(ep)) return 'api';
  if (/\/api\//.test(ep)) return 'api';
  if (/recon|asset/.test(vc)) return 'recon';
  if (/browser|dom|spa|csrf|cors/.test(vc) || /\/#|\/app\/|\/dashboard/.test(ep)) return 'browser';
  return 'web';
}

function inferVulnClass(missing: string): string {
  const m: Record<string, string> = { authn: 'auth', authz: 'authz', injection: 'injection', xss: 'xss', ssrf: 'ssrf', business_logic: 'business_logic' };
  return m[missing] ?? missing;
}

function normalizeDirection(text: string): string {
  return String(text ?? '').toLowerCase().replace(/https?:\/\/[^\s/]+/g, '').replace(/\d+/g, '#').replace(/\s+/g, ' ').trim().slice(0, 240);
}

const VALID_SPECIALIST_IDS = new Set(SPECIALISTS.map((sp) => sp.id));
const STOP_WORDS = new Set(['the', 'and', 'for', 'with', 'from', 'that', 'this', 'into', 'via', 'onto', 'use', 'using', 'test', 'testing', 'check', 'probe', 'investigate', 'investigation', 'assess', 'assessment', 'verify', 'verification', 'validate', 'validation', 'endpoint', 'target', 'auth', 'authorization', 'access']);

/** Canonical endpoint representation for dedupe/scoring (scheme-independent path, numeric ids normalized). */
function canonicalPath(target: string): string {
  let raw = String(target ?? '').trim().toLowerCase();
  if (!raw) return '';
  try {
    if (/^https?:\/\//.test(raw) || raw.startsWith('/')) raw = new URL(raw, 'http://local.invalid').pathname;
  } catch {
    raw = raw.split(/[?#]/)[0] ?? raw;
  }
  raw = raw.split(/[?#]/)[0] ?? raw;
  raw = raw.replace(/\/{2,}/g, '/').replace(/\/$/, '') || '/';
  raw = raw.replace(/\/[0-9a-f]{8,}(?=\/|$)/gi, '/:id').replace(/\/\d+(?=\/|$)/g, '/:id').replace(/\{[^}/]+\}/g, ':id');
  return raw;
}

/** Normalize vuln classes into coarse families only where the evidence/action semantics overlap. */
function classFamily(raw: string): string {
  const c = String(raw ?? '').trim().toLowerCase().replace(/[^a-z0-9_]/g, '_');
  if (!c) return '';
  if (['idor', 'bola', 'bfla', 'authz', 'access_control', 'authorization', 'privilege_escalation', 'tenant_isolation', 'tenant'].includes(c)) return 'authz';
  if (['sqli', 'sql', 'nosqli', 'nosql', 'sqli_scan', 'nosqli_scan'].includes(c)) return 'injection';
  if (['business_logic', 'logic', 'race', 'race_condition', 'race_conditions'].includes(c)) return 'business_logic';
  if (['auth', 'authn', 'authentication', 'session', 'jwt', 'oauth'].includes(c)) return 'authn';
  if (['ssrf', 'ssrf_probe'].includes(c)) return 'ssrf';
  if (['xss', 'xss_scan', 'dom_xss', 'dom_xss_scan'].includes(c)) return 'xss';
  if (['xxe', 'xxe_scan'].includes(c)) return 'injection';
  if (['request_smuggling', 'smuggling_probe', 'insecure_deserialization', 'deserialization_probe'].includes(c)) return 'injection';
  if (['subdomain_takeover', 'takeover'].includes(c)) return 'recon';
  if (c.startsWith('mcp_') || c === 'agentic_trust_boundary') return 'agentic';
  return c;
}

function meaningfulTokens(text: string): Set<string> {
  const out = new Set<string>();
  for (const tok of String(text ?? '').toLowerCase().replace(/[^a-z0-9_]+/g, ' ').split(/\s+/)) {
    if (tok.length < 3 || STOP_WORDS.has(tok) || /^\d+$/.test(tok)) continue;
    out.add(tok.endsWith('s') && tok.length > 4 ? tok.slice(0, -1) : tok);
  }
  return out;
}

function tokenSimilarity(a: string, b: string): number {
  const ta = meaningfulTokens(a);
  const tb = meaningfulTokens(b);
  if (!ta.size || !tb.size) return 0;
  let common = 0;
  for (const t of ta) if (tb.has(t)) common++;
  return common / Math.max(1, Math.min(ta.size, tb.size)); // containment-biased so short paraphrases match longer descriptions
}

interface ScoringContext {
  now?: Date;
  findings: Finding[];
  collabMessages: Array<{ refs?: Record<string, unknown> }>;
  coverageByEndpoint: Map<string, CoverageEntry[]>;
  coverageAll: CoverageEntry[];
  nodesById: Map<string, ExplorationNode>;
  allNodes: ExplorationNode[];
}

function endpointKeys(raw: string): string[] {
  const keys = new Set<string>();
  const s = String(raw ?? '').trim().toLowerCase();
  if (!s) return [];
  keys.add(s);
  try {
    const u = new URL(s, 'http://local.invalid');
    if (!/^https?:\/\//.test(s) && !s.startsWith('/')) return [...keys];
    keys.add(u.pathname.toLowerCase() || '/');
    keys.add(u.pathname.replace(/\/\d+(?=\/|$)/g, '/:id').toLowerCase() || '/');
  } catch {
    const path = s.split(/[?#]/)[0] ?? s;
    keys.add(path || '/');
  }
  return [...keys];
}

const HIGH_VALUE_RE = /\/(?:api\/|graphql|auth|login|logout|oauth|token|session|admin|tenant|org|account|user|profile|order|payment|checkout|billing|invite|role|reset|forgot|mfa|upload|download|export|webhook|graphql|search|fetch|redirect)\b/i;
const MUTATING_METHOD_RE = /^(?:POST|PUT|PATCH|DELETE)$/i;

/** Continuous autonomous research planner: graph coaching, multi-signal scoring, leases, dedupe, closed-hypothesis discipline. */
export class PlannerService {
  constructor(private readonly deps: PlannerDeps) {}

  targetProfile(task: Task): { technologies: string[]; architecture: string[]; authTypes: string[]; identities: string[]; endpoints: string[]; apiTypes: string[]; roles: string[]; tenants: string[] } {
    const assets = this.deps.assets.list({ projectId: task.projectId, limit: 1000 });
    const technologies = [...new Set(assets.filter((a) => a.type === 'technology').map((a) => a.value))].slice(0, 40);
    const endpoints = [...new Set(assets.filter((a) => a.type === 'endpoint').map((a) => a.value))].slice(0, 120);
    const authHints = new Set<string>();
    const roles = new Set<string>();
    const tenants = new Set<string>();
    for (const a of assets) {
      const meta = a.metadata ?? {};
      for (const h of (meta.authHints as string[] | undefined) ?? []) if (h) authHints.add(String(h));
      if (typeof meta.authForm === 'boolean' && meta.authForm) authHints.add('form-login');
      for (const r of (meta.roles as string[] | undefined) ?? []) if (r) roles.add(String(r));
      for (const tn of (meta.tenants as string[] | undefined) ?? []) if (tn) tenants.add(String(tn));
      if (typeof meta.role === 'string' && meta.role) roles.add(meta.role);
    }
    const knowledge = this.deps.knowledge.list({ projectId: task.projectId, limit: 300 });
    for (const k of knowledge) {
      if (k.category === 'auth' || /auth|oauth|jwt|sso|session/i.test(k.title + k.content)) {
        const m = (k.content + ' ' + k.title).match(/oauth2?|oidc|jwt|saml|sso|form[- ]login|basic auth|api key|bearer|cookie session/gi) ?? [];
        for (const x of m) authHints.add(x.toLowerCase());
      }
      if (k.category === 'role') roles.add(k.title.replace(/[^a-z0-9_-]/gi, '').slice(0, 40));
      if (k.category === 'tenant') tenants.add(k.title.replace(/[^a-z0-9_-]/gi, '').slice(0, 40));
    }
    const cov = this.deps.coverage.list(task.id, { limit: 2000 });
    const identities = [...new Set(cov.map((c) => c.identity).filter((x) => x && x !== 'default' && x !== 'verifier' && x !== 'retest' && x !== 'chain_analyst' && x !== 'impact_escalation'))].slice(0, 20);
    for (const c of cov) if (c.role) roles.add(c.role);
    const architecture = new Set<string>();
    if (endpoints.some((e) => /\/api\//.test(e))) architecture.add('REST/HTTP API');
    if (endpoints.some((e) => /\/graphql/.test(e))) architecture.add('GraphQL API');
    if (endpoints.some((e) => /\/oauth|\/login|\/auth/.test(e))) architecture.add('authenticated web/API application');
    if (endpoints.some((e) => /\/(?:admin|tenant|org|workspace)/.test(e))) architecture.add('multi-tenant/role-based web application');
    if (endpoints.some((e) => /\/checkout|\/payment|\/order|\/workflow|\/coupon/.test(e))) architecture.add('business workflow/transaction application');
    if (technologies.some((t) => /graphql/i.test(t))) architecture.add('GraphQL');
    if (technologies.some((t) => /react|vue|angular|next|vite|spa/i.test(t))) architecture.add('SPA frontend');
    if (technologies.some((t) => /express|fastapi|django|flask|rails|spring|next|nuxt|nest/i.test(t))) architecture.add('server-side web framework');
    return { technologies, architecture: [...architecture], authTypes: [...authHints], identities, endpoints, apiTypes: architecture.has('GraphQL API') ? ['GraphQL'] : architecture.has('REST/HTTP API') ? ['REST'] : [], roles: [...roles].slice(0, 30), tenants: [...tenants].slice(0, 30) };
  }

  // ------------------------- Validation, dedupe and scoring context helpers -------------------------

  private normalizePriority(value: unknown, fallback = 2): { ok: true; value: number } | { ok: false; error: string } {
    if (value === undefined || value === null || value === '') return { ok: true, value: fallback };
    const n = Number(value);
    if (!Number.isFinite(n)) return { ok: false, error: 'priority must be a finite number between 1 and 3' };
    return { ok: true, value: Math.min(3, Math.max(1, Math.round(n))) };
  }

  private normalizeMaxAttempts(value: unknown, fallback = 2): { ok: true; value: number } | { ok: false; error: string } {
    if (value === undefined || value === null || value === '') return { ok: true, value: fallback };
    const n = Number(value);
    if (!Number.isFinite(n) || n < 1) return { ok: false, error: 'max_attempts must be a finite number >= 1' };
    return { ok: true, value: Math.min(5, Math.max(1, Math.round(n))) };
  }

  private validateSpecialist(value: unknown): { ok: true; id: string } | { ok: false; error: string } {
    const id = String(value ?? '').trim().toLowerCase();
    if (!id) return { ok: true, id: '' };
    if (!VALID_SPECIALIST_IDS.has(id)) return { ok: false, error: `unknown specialist "${id}"; choose one of: ${[...VALID_SPECIALIST_IDS].join(', ')}` };
    return { ok: true, id };
  }

  private nodesAreNearDuplicate(candidate: { title: string; description?: string; target?: string; vulnClass?: string; specialist?: string; direction?: string; parentIds?: string[]; hypothesisId?: string }, node: ExplorationNode): { match: boolean; reason?: string } {
    if (node.kind === 'goal') return { match: false };
    if (candidate.parentIds?.includes(node.id) || candidate.hypothesisId === node.id) return { match: false };
    const candDir = normalizeDirection(candidate.direction || `${candidate.title} ${candidate.target ?? ''}`);
    const nodeDir = normalizeDirection(node.direction || `${node.title} ${node.target}`);
    if (candDir && candDir === nodeDir) return { match: true, reason: 'exact normalized direction' };
    const candPath = canonicalPath(candidate.target ?? '');
    const nodePath = canonicalPath(node.target);
    const candClass = classFamily(candidate.vulnClass ?? '');
    const nodeClass = classFamily(node.vulnClass);
    const candSpec = String(candidate.specialist ?? '').trim().toLowerCase();
    const candText = `${candidate.title} ${candidate.description ?? ''}`;
    const nodeText = `${node.title} ${node.description}`;
    if (candPath && nodePath && candPath === nodePath) {
      if (candClass && nodeClass && candClass === nodeClass) return { match: true, reason: `same canonical target ${candPath} and vulnerability class family ${candClass}` };
      if ((!candClass || !nodeClass) && candSpec && node.specialist === candSpec && tokenSimilarity(candText, nodeText) >= 0.6) return { match: true, reason: `same target ${candPath}, specialist ${candSpec}, and similar hypothesis wording` };
      if (tokenSimilarity(candText, nodeText) >= 0.8) return { match: true, reason: `same target ${candPath} and near-identical wording` };
    }
    const sim = tokenSimilarity(candText, nodeText);
    if (sim >= 0.85 && (!candClass || !nodeClass || candClass === nodeClass) && (!candSpec || !node.specialist || candSpec === node.specialist)) {
      return { match: true, reason: `near-duplicate wording (similarity ${sim.toFixed(2)})` };
    }
    return { match: false };
  }

  private findDuplicate(task: Task, candidate: { title: string; description?: string; target?: string; vulnClass?: string; specialist?: string; direction?: string; parentIds?: string[]; hypothesisId?: string; excludeId?: string }, nodes?: ExplorationNode[]): { active?: ExplorationNode; closed?: ExplorationNode; terminal?: ExplorationNode; reason?: string } {
    const all = nodes ?? this.deps.exploration.list(task.id, { limit: 1000 });
    const activeStatuses = new Set(['open', 'claimed', 'in_progress']);
    let closed: ExplorationNode | undefined;
    let closedReason = '';
    let terminal: ExplorationNode | undefined;
    let terminalReason = '';
    for (const node of all) {
      if (candidate.excludeId && node.id === candidate.excludeId) continue;
      const near = this.nodesAreNearDuplicate(candidate, node);
      if (!near.match) continue;
      if (activeStatuses.has(node.status)) return { active: node, reason: near.reason };
      if (node.status === 'closed') { closed = closed ?? node; closedReason = closedReason || (near.reason ?? ''); }
      else if (['done', 'blocked', 'dead', 'superseded', 'failed'].includes(node.status)) { terminal = terminal ?? node; terminalReason = terminalReason || (near.reason ?? ''); }
    }
    if (closed) return { closed, reason: closedReason };
    if (terminal) return { terminal, reason: terminalReason };
    return {};
  }

  private buildScoringContext(task: Task, opts: { now?: Date; findings?: Finding[]; collabMessages?: Array<{ refs?: Record<string, unknown> }> } = {}): ScoringContext {
    const findings = opts.findings ?? this.deps.findings.list({ taskId: task.id, limit: 500 });
    const collabMessages = opts.collabMessages ?? this.deps.collab.list(task.id, { limit: 100 });
    const coverageAll = this.deps.coverage.list(task.id, { limit: 2000 });
    const coverageByEndpoint = new Map<string, CoverageEntry[]>();
    for (const entry of coverageAll) {
      for (const key of endpointKeys(entry.endpoint)) {
        const list = coverageByEndpoint.get(key) ?? [];
        list.push(entry);
        coverageByEndpoint.set(key, list);
      }
    }
    const allNodes = this.deps.exploration.list(task.id, { limit: 1000 });
    const nodesById = new Map(allNodes.map((n) => [n.id, n]));
    return { now: opts.now, findings, collabMessages, coverageByEndpoint, coverageAll, nodesById, allNodes };
  }

  private coverageForNode(node: ExplorationNode, ctx: ScoringContext): CoverageEntry[] {
    const out = new Map<string, CoverageEntry>();
    for (const key of endpointKeys(node.target)) {
      for (const entry of ctx.coverageByEndpoint.get(key) ?? []) out.set(entry.id, entry);
    }
    return [...out.values()];
  }

  /** Deterministic planner-input validation used for both API/gateway callers and model-proposed actions. */
  validateProposal(task: Task, input: { kind?: string; title?: string; specialist?: string; priority?: unknown; maxAttempts?: unknown }): { ok: boolean; error?: string } {
    const spec = this.validateSpecialist(input.specialist);
    if (!spec.ok) return spec;
    if (input.priority !== undefined) { const pr = this.normalizePriority(input.priority); if (!pr.ok) return pr; }
    if (input.maxAttempts !== undefined) { const ma = this.normalizeMaxAttempts(input.maxAttempts); if (!ma.ok) return ma; }
    if (input.kind !== undefined && !['goal', 'intent', 'hypothesis', 'coverage_gap', 'asset_investigation', 'operator_focus', 'chain_hypothesis'].includes(input.kind)) return { ok: false, error: `unsupported exploration kind "${input.kind}"` };
    void task;
    return { ok: true };
  }

  /** Lifecycle-wide, re-entrant coverage of discovery → mapping → testing → validation → reporting. */
  lifecycleState(task: Task): PlannerLifecycleState {
    const assets = this.deps.assets.list({ projectId: task.projectId, limit: 2000 });
    const endpoints = assets.filter((a) => a.type === 'endpoint');
    const technologies = assets.filter((a) => a.type === 'technology');
    const params = this.deps.coverage.listParameters(task.id, { limit: 4000 });
    const coverage = this.deps.coverage.summary(task.id);
    const findings = this.deps.findings.list({ taskId: task.id, limit: 1000 });
    const nodes = this.deps.exploration.list(task.id, { limit: 2000 });
    const pendingFindings = findings.filter((f) => f.verificationStatus === 'pending' && f.lifecycle === 'candidate').length;
    const promoted = findings.filter((f) => f.lifecycle === 'promoted').length;
    const used = Number(task.runState?.discoveryActionsUsed ?? 0) || 0;
    const maxRaw = Number(task.runState?.discoveryBudgetMax ?? 0);
    const max = maxRaw > 0 ? maxRaw : null;
    const discoveryDone = endpoints.length > 0 || coverage.total > 0 || technologies.length > 0;
    const mappingDone = params.length > 0 && (coverage.total > 0 || coverage.byEndpoint.length > 0);
    const openCells = coverage.openCells ?? 0;
    const testingOpen = openCells > 0 || (coverage.parameterGaps?.length ?? 0) > 0 || coverage.gaps.length > 0;
    const testingDone = (coverage.closedCells ?? 0) > 0 && !testingOpen;
    const complete = task.status === 'completed' || (task.finishCalled && pendingFindings === 0 && !testingOpen);
    const highValueGaps = (coverage.parameterGaps ?? []).slice(0, 5).map((g) => `${g.method} ${g.endpoint} ${g.parameter}@${g.location || 'unspecified'} → ${g.missingClasses.join(', ')}${g.missingAuthStates.length ? ` (auth: ${g.missingAuthStates.join(', ')})` : ''}`);
    const stages: PlannerLifecycleStage[] = [];
    const addStage = (stage: PlannerLifecycleStage['stage'], completeFlag: boolean, activeFlag: boolean, summary: string, evidence: Record<string, unknown>, recommendations: string[]) => {
      stages.push({ stage, status: completeFlag ? 'complete' : activeFlag ? 'active' : 'pending', summary, evidence, recommendations });
    };
    addStage('discovery', discoveryDone, !discoveryDone,
      discoveryDone ? `Discovery produced ${endpoints.length} endpoint asset(s), ${technologies.length} technology asset(s).` : 'No endpoint/technology discovery assets recorded yet.',
      { endpoints: endpoints.length, technologies: technologies.length, coverageCells: coverage.total, discoveryBudgetUsed: used, discoveryBudgetMax: max, openDiscoveryNodes: nodes.filter((n) => n.metadata?.lifecycleStage === 'discovery' && ['open', 'claimed', 'in_progress'].includes(n.status)).length },
      discoveryDone ? [] : ['Run drift_recon (fingerprint/robots/crawl/openapi/graphql) within the discovery budget before deep testing', 'Record endpoint/parameter assets and initialize coverage inventory']);
    addStage('mapping', mappingDone, discoveryDone && !mappingDone,
      mappingDone ? `Mapped ${params.length} parameter(s) across ${coverage.byEndpoint.length} endpoint/method cell group(s).` : discoveryDone ? 'Discovery assets exist but parameter/endpoint coverage mapping is incomplete.' : 'Waiting for discovery assets.',
      { parameters: params.length, endpointGroups: coverage.byEndpoint.length, locations: params.reduce((acc: Record<string, number>, p) => { const l = p.location || 'unspecified'; acc[l] = (acc[l] ?? 0) + 1; return acc; }, {}) },
      mappingDone ? [] : ['Ingest OpenAPI/GraphQL parameters and map forms/links/JS parameter leads into the coverage inventory', 'Identify authentication, roles, tenants and object identifiers on mapped endpoints']);
    const testingActive = discoveryDone && mappingDone && testingOpen;
    addStage('testing', testingDone, testingActive,
      testingDone ? `Coverage testing complete: ${coverage.closedCells ?? 0} closed/waived cell(s), no open obligations.` : `Coverage testing open: ${openCells} parameter/auth-state obligation(s), ${coverage.parameterGaps?.length ?? 0} parameter gap(s).`,
      { closedCells: coverage.closedCells ?? 0, waivedCells: coverage.waivedCells ?? 0, openCells, parameterGaps: coverage.parameterGaps?.length ?? 0 },
      testingOpen ? ['Close parameter/location/auth-state cells with evidence or justified waivers', ...highValueGaps] : []);
    addStage('validation', pendingFindings === 0 && (task.finishCalled || task.status === 'completed' || testingDone), !complete && !testingOpen && pendingFindings > 0,
      pendingFindings > 0 ? `${pendingFindings} candidate finding(s) await independent validation/verification.` : `No candidates pending independent verification (${promoted} promoted finding(s)).`,
      { pendingCandidates: pendingFindings, totalFindings: findings.length, promoted },
      pendingFindings > 0 ? [`Run independent validator/verifier stages for ${pendingFindings} pending candidate(s)`] : []);
    addStage('reporting', complete, testingDone && pendingFindings === 0 && !complete,
      complete ? 'Assessment finished; findings promoted/reported and limitations recorded.' : testingDone && pendingFindings === 0 ? 'Testing/validation complete; ready for report generation and final review.' : 'Reporting begins after testing and validation obligations are resolved.',
      { finishCalled: task.finishCalled, promoted, status: task.status },
      testingDone && pendingFindings === 0 && !complete ? ['Generate final report and review residual limitations/waivers'] : []);
    const stage: PlannerLifecycleState['stage'] = complete ? 'complete' : !discoveryDone ? 'discovery' : !mappingDone ? 'mapping' : testingOpen ? 'testing' : pendingFindings > 0 ? 'validation' : 'reporting';
    return { stage, stages, discoveryBudget: { used, max, remaining: max === null ? null : Math.max(0, max - used) }, updatedAt: nowIso() };
  }

  /** Seed coverage/asset hypotheses idempotently with preloaded indexes (no per-node N+1 queries). */
  seed(task: Task): ExplorationNode[] {
    const existing = this.deps.exploration.list(task.id, { limit: 1000 });
    const createdNodes: ExplorationNode[] = [];
    let created = 0;
    const trackedClass = new Set<string>();
    const trackedPathSpecialist = new Set<string>();
    const track = (path: string, cls: string, specialist: string, parameter = '', location = '') => {
      const p = canonicalPath(path);
      if (p && cls) trackedClass.add(`${p}::${coverageClassFamily(cls)}::${String(parameter ?? '').toLowerCase()}::${String(location ?? '').toLowerCase()}`);
      if (p && specialist) trackedPathSpecialist.add(`${p}::${specialist}`);
    };
    for (const n of existing) {
      track(n.target, n.vulnClass, n.specialist, String(n.metadata?.parameter ?? ''), String(n.metadata?.location ?? ''));
    }
    const coverageAll = this.deps.coverage.list(task.id, { limit: 2000 });
    const coverageByEndpoint = new Map<string, CoverageEntry[]>();
    const coveredPaths = new Set<string>();
    for (const entry of coverageAll) {
      const path = canonicalPath(entry.endpoint);
      if (path) coveredPaths.add(path);
      for (const key of endpointKeys(entry.endpoint)) {
        const list = coverageByEndpoint.get(key) ?? [];
        list.push(entry);
        coverageByEndpoint.set(key, list);
      }
    }
    // Lifecycle discovery workflow: create one re-entrant, idempotent discovery node per scope target before deep testing.
    const scopeTargets = (() => {
      const out = new Set<string>();
      for (const sc of task.scope ?? []) if (sc.type === 'url' && /^https?:\/\//i.test(sc.value)) out.add(sc.value.replace(/\/+$/, ''));
      if (/^https?:\/\//i.test(task.target || '')) out.add(String(task.target).replace(/\/+$/, ''));
      return [...out].slice(0, 6);
    })();
    for (const target of scopeTargets) {
      if (created >= 6) break;
      const targetPath = canonicalPath(target);
      const already = existing.some((n) => canonicalPath(n.target) === targetPath && (n.metadata?.lifecycleStage === 'discovery' || (n.specialist === 'recon' && ['open', 'claimed', 'in_progress', 'done'].includes(n.status))));
      if (already) continue;
      const title = `Discovery workflow for ${target}: fingerprint, crawl, OpenAPI/GraphQL mapping`;
      const candidate = { title, target, specialist: 'recon', direction: normalizeDirection(`lifecycle discovery ${target}`) };
      if (existing.some((n) => this.nodesAreNearDuplicate(candidate, n).match)) continue;
      const node = this.deps.exploration.create({
        taskId: task.id, kind: 'asset_investigation', title, description: `Lifecycle discovery stage for scope target ${target}. Run bounded fingerprint/robots/crawl/OpenAPI/GraphQL recon within the discovery budget, record assets and ingest parameters before deep testing.`,
        priority: 2, target, vulnClass: 'recon', specialist: 'recon', direction: candidate.direction,
        skillNames: recommendSkills({ roleId: 'recon', endpoints: [target], profile: task.profile, limit: 4 }),
        expectedEvidence: 'Recon traffic/assets and recorded coverage/parameter inventory for this scope target.',
        metadata: { lifecycleStage: 'discovery', discoveryWorkflow: true, budget: this.lifecycleState(task).discoveryBudget }, createdBy: 'planner_lifecycle', maxAttempts: 2,
      });
      existing.push(node); createdNodes.push(node); created++;
    }
    const frontier = this.deps.coverage.intelligenceFrontier(task.id);
    for (const gap of frontier) {
      if (created >= 14) break;
      if (gap.priority > 2) continue;
      const gapPath = canonicalPath(gap.endpoint);
      const gapParam = String(gap.parameter ?? '').toLowerCase();
      const gapLoc = String(gap.location ?? '').toLowerCase();
      const untracked = gap.missingClasses.filter((c) => !trackedClass.has(`${gapPath}::${coverageClassFamily(c)}::${gapParam}::${gapLoc}`));
      const classes = untracked.slice(0, 3);
      if (!classes.length) continue;
      const specialist = gap.parameter ? inferSpecialist(classes[0] ?? '', gap.endpoint) : inferSpecialist('', gap.endpoint);
      // A broad endpoint investigation only covers parameter-specific gaps when no parameter inventory exists.
      if (!gap.parameter && existing.some((n) => ['open', 'claimed', 'in_progress'].includes(n.status) && ['asset_investigation', 'operator_focus'].includes(n.kind) && canonicalPath(n.target) === gapPath && (!n.specialist || n.specialist === specialist))) continue;
      const paramLabel = gap.parameter ? ` [${gap.parameter}@${gap.location || 'unspecified'}]` : '';
      const title = `${gap.method} ${gap.endpoint}${paramLabel}: ${classes.map(inferVulnClass).join(', ')}`;
      const candidate = { title, target: gap.endpoint, vulnClass: classes[0] ?? '', specialist, direction: normalizeDirection(`${gap.method} ${gap.endpoint} ${paramLabel} ${classes.join(',')}`) };
      if (existing.some((n) => this.nodesAreNearDuplicate(candidate, n).match)) continue;
      const bundle = recommendPlaybookBundles({ roleId: specialist, categories: classes, endpoints: [gap.endpoint], query: gap.reason, limit: 1 })[0];
      const skills = [...new Set([...(bundle?.skills ?? []), ...recommendSkills({ roleId: specialist, categories: classes, endpoints: [gap.endpoint], profile: task.profile, limit: 5 })])].slice(0, 7);
      const node = this.deps.exploration.create({
        taskId: task.id, kind: 'coverage_gap', title, description: `${gap.reason}. Test meaningful ${classes.join(', ')} hypotheses${gap.parameter ? ` for parameter ${gap.parameter} (${gap.location || 'unspecified'})` : ''} on this endpoint using baseline/negative controls before claiming coverage${gap.missingAuthStates?.length ? `; required identity/auth states: ${gap.missingAuthStates.join(', ')}` : ''}.`,
        priority: gap.priority, target: gap.endpoint, vulnClass: classes[0] ?? '', specialist, direction: candidate.direction,
        skillNames: skills,
        expectedEvidence: 'Fresh Traffic-ID/Artifact-ID demonstrating a concrete security impact with negative control; otherwise record negative coverage for this exact parameter/location/auth-state cell.',
        metadata: { method: gap.method, parameter: gap.parameter ?? '', location: gap.location ?? '', missingClasses: gap.missingClasses, testedClasses: gap.testedClasses, requiredAuthStates: gap.requiredAuthStates ?? [], missingAuthStates: gap.missingAuthStates ?? [], observedAuthStates: gap.observedAuthStates ?? [], route: 'api_or_web', playbookBundle: bundle?.id ?? null, playbookRationale: bundle?.rationale ?? null }, createdBy: 'planner', maxAttempts: 2,
      });
      existing.push(node); createdNodes.push(node); created++;
      track(gap.endpoint, node.vulnClass, specialist, gap.parameter ?? '', gap.location ?? '');
    }
    const assets = this.deps.assets.list({ projectId: task.projectId, type: 'endpoint', limit: 300 });
    for (const a of assets) {
      if (created >= 22) break;
      const ep = a.value.toLowerCase();
      if (!/\/api\/|graphql|login|oauth|auth|admin|account|invite|checkout|payment|order|user|tenant|webhook|upload|reset|profile/.test(ep)) continue;
      let path = a.value; try { path = new URL(a.value).pathname; } catch { /* keep */ }
      const pathKey = canonicalPath(path);
      if (coveredPaths.has(pathKey)) continue;
      const specialist = inferSpecialist('', path);
      if (trackedPathSpecialist.has(`${pathKey}::${specialist}`)) continue;
      const title = `Map and test ${path} (${specialist})`;
      const candidate = { title, target: a.value, specialist, direction: normalizeDirection(`endpoint ${path} ${specialist}`) };
      if (existing.some((n) => this.nodesAreNearDuplicate(candidate, n).match)) continue;
      const node = this.deps.exploration.create({
        taskId: task.id, kind: 'asset_investigation', title, description: `High-value observed endpoint discovered at ${a.value}. Determine auth/role context, inputs and test plausible ${specialist} weaknesses with controls.`,
        priority: /admin|tenant|billing|payment|invite|role|token|session|reset/.test(ep) ? 1 : 2, target: a.value, specialist, direction: candidate.direction,
        skillNames: recommendSkills({ roleId: specialist, endpoints: [a.value], profile: task.profile, limit: 6 }),
        expectedEvidence: 'Traffic evidence of behavior/hypothesis outcome and coverage cell; candidate only with reproducible impact.', metadata: { assetId: a.id }, createdBy: 'planner', maxAttempts: 2,
      });
      existing.push(node); createdNodes.push(node); created++;
      trackedPathSpecialist.add(`${pathKey}::${specialist}`);
    }
    const findings = this.deps.findings.list({ taskId: task.id, limit: 200 });
    if (findings.filter((f) => f.verificationStatus === 'confirmed').length >= 2) {
      const title = 'Analyze relationships among verified findings';
      if (!existing.some((n) => n.title === title && n.target === task.id)) {
        const node = this.deps.exploration.create({ taskId: task.id, kind: 'chain_hypothesis', title, description: 'Multiple verified findings exist; inspect prerequisites/trust boundaries for possible real attack chain.', priority: 2, target: task.id, specialist: 'chain-analyst', skillNames: ['chain-analysis', 'verification', 'impact-escalation'], expectedEvidence: 'Chain verification with fresh evidence; reject unrelated combinations.', metadata: {}, createdBy: 'planner' });
        createdNodes.push(node); existing.push(node); created++;
      }
    }
    // Infer falsifiable hypotheses from high-value unresolved coverage/asset surfaces so the graph contains reasoning nodes, not only checklist nodes.
    const openNodes = existing.filter((n) => ['open', 'claimed', 'in_progress'].includes(n.status));
    if (openNodes.length && !existing.some((n) => n.kind === 'hypothesis')) {
      const top = this.scoreFrontier(task).slice(0, 3);
      for (const item of top) {
        const hypTitle = `Hypothesis: ${item.node.vulnClass || item.node.specialist || 'security'} weakness on ${item.node.target || item.node.title}`;
        const candidate = { title: hypTitle, target: item.node.target, vulnClass: item.node.vulnClass, specialist: item.node.specialist, direction: item.node.direction || normalizeDirection(hypTitle) };
        if (existing.some((n) => this.nodesAreNearDuplicate(candidate, n).match)) continue;
        const hyp = this.deps.exploration.create({
          taskId: task.id, kind: 'hypothesis', title: hypTitle.slice(0, 280),
          description: `Falsifiable research hypothesis derived from ${item.node.kind} ${item.node.id}: ${item.node.description || item.node.title}. Predict observable behavior that would confirm or falsify the claim, with baseline/negative controls.`,
          priority: item.node.priority, target: item.node.target, vulnClass: item.node.vulnClass, specialist: item.node.specialist, direction: candidate.direction,
          skillNames: item.node.skillNames, expectedEvidence: item.node.expectedEvidence, metadata: { derivedFrom: item.node.id, scoringRationale: item.rationale }, createdBy: 'planner', maxAttempts: 2,
        });
        createdNodes.push(hyp); existing.push(hyp); created++;
      }
    }
    return createdNodes;
  }

  // ------------------------- Graph coaching: goals / hypotheses / intents / leases -------------------------

  createGoal(task: Task, input: { title: string; description?: string; priority?: number }): ExplorationNode {
    const title = input.title.trim().slice(0, 280);
    if (title.length < 4) throw new Error('goal title must be at least 4 characters');
    const pr = this.normalizePriority(input.priority, 1);
    if (!pr.ok) throw new Error(pr.error);
    const existing = this.deps.exploration.list(task.id, { kind: 'goal', limit: 200 });
    const dup = existing.find((g) => normalizeDirection(g.title) === normalizeDirection(title) || this.nodesAreNearDuplicate({ title, description: input.description, target: task.target }, g).match);
    if (dup) return dup;
    return this.deps.exploration.create({ taskId: task.id, kind: 'goal', title, description: input.description ?? '', priority: pr.value, target: task.target, expectedEvidence: 'Explicit deliverables/security outcomes satisfied with evidence or documented waiver.', metadata: { goal: true }, createdBy: 'operator', status: 'open' });
  }

  upsertHypothesis(task: Task, input: { id?: string; hypothesis?: string; direction?: string; status?: string; closeReason?: string; newEvidence?: string; reopenReason?: string; priority?: number; specialist?: string; target?: string; vulnClass?: string; metadata?: Record<string, unknown>; createdBy?: string; maxAttempts?: number }): { ok: boolean; node?: ExplorationNode; error?: string; reopened?: boolean; closed?: boolean } {
    const statusRaw = String(input.status ?? 'open').toLowerCase();
    if (statusRaw !== 'open' && statusRaw !== 'closed') return { ok: false, error: 'status must be open or closed' };
    const status = statusRaw;
    const pr = this.normalizePriority(input.priority, 2);
    if (!pr.ok) return { ok: false, error: pr.error };
    const specCheck = this.validateSpecialist(input.specialist);
    if (!specCheck.ok) return { ok: false, error: specCheck.error };
    const ma = this.normalizeMaxAttempts(input.maxAttempts, 2);
    if (!ma.ok) return { ok: false, error: ma.error };
    if (input.id) {
      const cur = this.deps.exploration.get(input.id);
      if (!cur || cur.taskId !== task.id) return { ok: false, error: `hypothesis ${input.id} not found` };
      const wasClosed = cur.kind === 'hypothesis' && (cur.status === 'closed' || Boolean(cur.closeReason) && cur.metadata?.closed === true);
      if (status === 'closed') {
        if (!input.closeReason?.trim()) return { ok: false, error: 'close_reason is required when closing a hypothesis' };
        const updated = this.deps.exploration.update(task.id, cur.id, { status: 'closed', closeReason: input.closeReason.trim().slice(0, 1000), metadata: { ...cur.metadata, ...(input.metadata ?? {}), closed: true, closedAt: nowIso(), closedBy: 'planner' } });
        return { ok: true, node: updated, closed: true };
      }
      if (wasClosed) {
        if (!input.newEvidence?.trim() || !input.reopenReason?.trim()) return { ok: false, error: 'reopening a closed hypothesis requires both new_evidence and reopen_reason' };
        const updated = this.deps.exploration.update(task.id, cur.id, { status: 'open', attempts: 0, claimToken: null, leaseExpiresAt: null, claimedBy: '', reopenReason: input.reopenReason.trim().slice(0, 1000), metadata: { ...cur.metadata, ...(input.metadata ?? {}), closed: false, reopenedAt: nowIso(), newEvidence: input.newEvidence.trim().slice(0, 1000) } });
        return { ok: true, node: updated, reopened: true };
      }
      const updated = this.deps.exploration.update(task.id, cur.id, { title: input.hypothesis?.trim() || cur.title, status: 'open', direction: input.direction !== undefined ? normalizeDirection(input.direction) : cur.direction, priority: input.priority !== undefined ? pr.value : cur.priority, specialist: specCheck.id || cur.specialist, target: input.target ?? cur.target, vulnClass: input.vulnClass ?? cur.vulnClass, maxAttempts: input.maxAttempts !== undefined ? ma.value : cur.maxAttempts, metadata: { ...cur.metadata, ...(input.metadata ?? {}), closed: false } });
      return { ok: true, node: updated };
    }
    const hypText = String(input.hypothesis ?? '').trim();
    if (hypText.length < 8) return { ok: false, error: 'hypothesis must be at least 8 characters when creating' };
    if (status === 'closed') return { ok: false, error: 'cannot create a closed hypothesis without prior open hypothesis; create open first or supply id' };
    const target = String(input.target ?? task.target).trim();
    const vulnClass = String(input.vulnClass ?? '').trim();
    const specialist = specCheck.id || inferSpecialist(vulnClass, target);
    const dir = normalizeDirection(input.direction || `${hypText} ${target}`);
    const dup = this.findDuplicate(task, { title: hypText, target, vulnClass, specialist, direction: dir });
    if (dup.active) return { ok: true, node: dup.active };
    if (dup.closed) return { ok: false, error: `hypothesis duplicates closed hypothesis ${dup.closed.id} (${dup.closed.closeReason || 'closed'}); provide new evidence and reopen it before re-investigating` };
    if (dup.terminal) return { ok: false, error: `hypothesis duplicates existing ${dup.terminal.status} node ${dup.terminal.id}; update/reopen the existing node instead of creating a near duplicate` };
    const node = this.deps.exploration.create({
      taskId: task.id, kind: 'hypothesis', title: hypText.slice(0, 300), description: `Falsifiable hypothesis (direction=${dir}). State prediction, controls and counterevidence.`,
      direction: dir, priority: pr.value, target, vulnClass, specialist,
      expectedEvidence: 'Fresh reproducible evidence with baseline/negative control supporting or refuting the hypothesis.', metadata: { closed: false, ...(input.metadata ?? {}) }, createdBy: input.createdBy ?? 'planner', maxAttempts: ma.value,
    });
    return { ok: true, node };
  }

  addIntent(task: Task, input: IntentInput): { ok: boolean; node?: ExplorationNode; existing?: ExplorationNode; error?: string; duplicate?: boolean } {
    const title = String(input.title ?? '').trim();
    if (title.length < 4) return { ok: false, error: 'intent title must be at least 4 characters' };
    const kind = String(input.kind ?? 'intent');
    const proposal = this.validateProposal(task, { kind, title, specialist: input.specialist, priority: input.priority, maxAttempts: input.maxAttempts });
    if (!proposal.ok) return { ok: false, error: proposal.error };
    const target = String(input.target ?? '').trim();
    const vulnClass = String(input.vulnClass ?? '').trim();
    const specCheck = this.validateSpecialist(input.specialist);
    if (!specCheck.ok) return { ok: false, error: specCheck.error };
    const specialist = specCheck.id || inferSpecialist(vulnClass, target);
    if (!VALID_SPECIALIST_IDS.has(specialist)) return { ok: false, error: `unknown specialist "${specialist}"` };
    const dir = normalizeDirection(input.direction || `${title} ${target}`);
    const pr = this.normalizePriority(input.priority, 2);
    if (!pr.ok) return { ok: false, error: pr.error };
    const ma = this.normalizeMaxAttempts(input.maxAttempts, 2);
    if (!ma.ok) return { ok: false, error: ma.error };
    const dup = this.findDuplicate(task, { title, description: input.description, target, vulnClass, specialist, direction: dir, parentIds: input.parentIds, hypothesisId: input.hypothesisId });
    if (dup.active) return { ok: true, node: dup.active, existing: dup.active, duplicate: true };
    if (dup.closed) return { ok: false, error: `direction duplicates closed hypothesis ${dup.closed.id} (${dup.closed.closeReason || 'closed'}); provide new evidence and reopen the hypothesis before re-investigating` };
    if (dup.terminal) return { ok: false, error: `direction duplicates existing ${dup.terminal.status} work item ${dup.terminal.id}; update/reopen that node instead of duplicating work` };
    const bundle = recommendPlaybookBundles({ roleId: specialist, categories: vulnClass ? [vulnClass] : [], endpoints: target ? [target] : [], query: `${title} ${input.description ?? ''}`, limit: 1 })[0];
    const skillNames = input.skillNames?.length ? input.skillNames : [...new Set([...(bundle?.skills ?? []), ...recommendSkills({ roleId: specialist, endpoints: target ? [target] : [], categories: vulnClass ? [vulnClass] : [], query: `${title} ${input.description ?? ''}`, profile: task.profile, limit: 5 })])].slice(0, 7);
    const node = this.deps.exploration.create({
      taskId: task.id, kind, title: title.slice(0, 300), description: input.description ?? input.objective ?? title, priority: pr.value,
      target, vulnClass, specialist, direction: dir, skillNames, expectedEvidence: input.expectedEvidence ?? 'Fresh evidence with baseline/negative control supporting or refuting the hypothesis; record negative coverage otherwise.',
      metadata: { objective: input.objective ?? title, completionCondition: input.completionCondition ?? 'Hypothesis confirmed with impact evidence or falsified with negative coverage; update frontier/collab.', playbookBundle: bundle?.id ?? null, playbookRationale: bundle?.rationale ?? null, ...(input.metadata ?? {}) },
      createdBy: input.createdBy ?? 'planner', parentIds: input.parentIds ?? [], maxAttempts: ma.value,
    });
    for (const pid of input.parentIds ?? []) { try { this.deps.exploration.addEdge(task.id, pid, node.id, 'prerequisite'); } catch { /* ignore */ } }
    if (input.hypothesisId) { try { this.deps.exploration.addEdge(task.id, input.hypothesisId, node.id, 'derived_from'); } catch { /* ignore */ } }
    return { ok: true, node };
  }

  claimIntent(task: Task, nodeId: string, worker: string, opts: { leaseMs?: number; now?: Date } = {}): { ok: boolean; node?: ExplorationNode; error?: string } {
    let node = this.deps.exploration.get(nodeId);
    if (!node || node.taskId !== task.id) return { ok: false, error: 'intent not found' };
    const now = opts.now ?? new Date();
    const nowIsoStr = now.toISOString();
    // A claim on an expired lease recovers that single node first; an active lease is never stolen (prevents duplicate dispatch).
    if (['claimed', 'in_progress'].includes(node.status)) {
      const activeLease = node.leaseExpiresAt && node.leaseExpiresAt >= nowIsoStr;
      if (activeLease) return { ok: false, error: `intent ${node.id} has an active lease held by ${node.claimedBy || 'another worker'} until ${node.leaseExpiresAt}; cannot claim` };
      const priorAttempts = Number(node.attempts ?? 0);
      const priorMax = Math.max(1, Number(node.maxAttempts ?? 2));
      const retryable = priorAttempts < priorMax;
      const recovered = this.deps.exploration.update(task.id, node.id, {
        status: retryable ? 'open' : 'failed', claimToken: null, leaseExpiresAt: null, claimedBy: '', assignedTo: '', result: retryable ? '' : 'lease expired after max attempts',
        metadata: { ...node.metadata, recoveredAt: nowIsoStr, lastError: 'worker lease expired (worker crashed/paused/timed out)', recoveredOnClaim: true },
      });
      if (!recovered || recovered.status !== 'open') return { ok: false, error: `intent ${node.id} lease expired after max attempts (${priorAttempts}/${priorMax}); update/reopen or create a new hypothesis with new evidence` };
      node = recovered;
    }
    if (!['open', 'failed'].includes(node.status)) return { ok: false, error: `intent ${node.id} is ${node.status}; cannot claim` };
    const attempts = Number(node.attempts ?? 0);
    const maxAttempts = Math.max(1, Number(node.maxAttempts ?? 2));
    if (attempts >= maxAttempts) return { ok: false, error: `intent ${node.id} exhausted max attempts (${attempts}/${maxAttempts}); update/reopen or create a new hypothesis with new evidence` };
    const leaseMs = Math.max(5000, opts.leaseMs ?? 180000);
    const claimToken = randomToken(12);
    const updated = this.deps.exploration.update(task.id, node.id, {
      status: 'claimed', claimedBy: worker, claimToken, claimedAt: nowIsoStr, lastHeartbeatAt: nowIsoStr, leaseExpiresAt: new Date(now.getTime() + leaseMs).toISOString(), attempts: attempts + 1, assignedTo: worker,
    });
    return { ok: true, node: updated };
  }

  heartbeat(task: Task, nodeId: string, claimToken: string, opts: { leaseMs?: number; now?: Date } = {}): boolean {
    const node = this.deps.exploration.get(nodeId);
    if (!node || node.taskId !== task.id || !claimToken || node.claimToken !== claimToken || !['claimed', 'in_progress'].includes(node.status)) return false;
    const now = opts.now ?? new Date();
    if (node.leaseExpiresAt && node.leaseExpiresAt < now.toISOString()) return false;
    const leaseMs = Math.max(5000, opts.leaseMs ?? 180000);
    this.deps.exploration.update(task.id, nodeId, { lastHeartbeatAt: now.toISOString(), leaseExpiresAt: new Date(now.getTime() + leaseMs).toISOString(), status: 'in_progress' });
    return true;
  }

  completeIntent(task: Task, nodeId: string, opts: { claimToken?: string; status?: 'done' | 'blocked' | 'dead'; result?: string } = {}): { ok: boolean; node?: ExplorationNode; error?: string } {
    const node = this.deps.exploration.get(nodeId);
    if (!node || node.taskId !== task.id) return { ok: false, error: 'intent not found' };
    if (opts.claimToken !== undefined && opts.claimToken !== (node.claimToken ?? '')) return { ok: false, error: 'claim token mismatch (lease lost)' };
    const status = opts.status ?? 'done';
    const updated = this.deps.exploration.update(task.id, nodeId, { status, result: (opts.result ?? node.result ?? '').slice(0, 6000), claimToken: null, leaseExpiresAt: null, metadata: { ...node.metadata, completedAt: nowIso() } });
    return { ok: true, node: updated };
  }

  failIntent(task: Task, nodeId: string, opts: { claimToken?: string; error?: string } = {}): { ok: boolean; node?: ExplorationNode; retryable?: boolean; error?: string } {
    const node = this.deps.exploration.get(nodeId);
    if (!node || node.taskId !== task.id) return { ok: false, error: 'intent not found' };
    if (opts.claimToken !== undefined && opts.claimToken !== (node.claimToken ?? '')) return { ok: false, error: 'claim token mismatch (lease lost)' };
    const attempts = Number(node.attempts ?? 0);
    const maxAttempts = Math.max(1, Number(node.maxAttempts ?? 2));
    const retryable = attempts < maxAttempts;
    const updated = this.deps.exploration.update(task.id, nodeId, {
      status: retryable ? 'open' : 'failed', claimToken: null, leaseExpiresAt: null, claimedBy: '', assignedTo: '', result: `${opts.error ?? 'worker failed'}`.slice(0, 2000),
      metadata: { ...node.metadata, lastError: (opts.error ?? 'worker failed').slice(0, 1000), failedAt: nowIso(), retryable },
    });
    return { ok: true, node: updated, retryable };
  }

  recoverExpiredLeases(task: Task, opts: { now?: Date } = {}): ExplorationNode[] {
    const now = opts.now ?? new Date();
    const nowIsoStr = now.toISOString();
    const recovered: ExplorationNode[] = [];
    for (const node of this.deps.exploration.activeLeases(task.id)) {
      if (!node.leaseExpiresAt || node.leaseExpiresAt >= nowIsoStr) continue;
      const attempts = Number(node.attempts ?? 0);
      const retryable = attempts < Math.max(1, Number(node.maxAttempts ?? 2));
      const updated = this.deps.exploration.update(task.id, node.id, {
        status: retryable ? 'open' : 'failed', claimToken: null, leaseExpiresAt: null, claimedBy: '', result: retryable ? '' : 'lease expired after max attempts',
        metadata: { ...node.metadata, recoveredAt: nowIsoStr, lastError: 'worker lease expired (worker crashed/paused/timed out)' },
      });
      if (updated) recovered.push(updated);
    }
    return recovered;
  }

  /** Event-triggered graph updates for continuous replanning. All triggers are deduped through the same semantic guard. */
  applyTrigger(task: Task, trigger: string, detail: Record<string, unknown> = {}): ExplorationNode[] {
    const created: ExplorationNode[] = [];
    const trig = String(trigger || 'manual');
    const endpoints = (() => {
      const raw = detail.endpoints;
      const list = Array.isArray(raw) ? raw.map(String) : [];
      const one = String(detail.endpoint ?? detail.url ?? detail.target ?? '').trim();
      if (one) list.unshift(one);
      return [...new Set(list.map((s) => s.trim()).filter(Boolean))].slice(0, 10);
    })();
    if (trig === 'new_endpoint' || trig === 'new_asset') {
      for (const endpoint of endpoints) {
        if (!HIGH_VALUE_RE.test(endpoint)) continue;
        const res = this.addIntent(task, { title: `Investigate discovered endpoint ${endpoint}`, target: endpoint, description: `New in-scope endpoint discovered during assessment (${String(detail.source ?? 'runtime')}). Determine auth/role/data behavior and test plausible weaknesses with controls.`, kind: 'asset_investigation', createdBy: 'planner_trigger', priority: 2, metadata: { trigger: trig, source: String(detail.source ?? 'runtime') } });
        if (res.node && !res.duplicate) created.push(res.node);
      }
    } else if (trig === 'coverage_gap') {
      const endpoint = endpoints[0] ?? '';
      const triggerParam = String(detail.parameter ?? '');
      const triggerLoc = String(detail.location ?? '');
      if (endpoint) {
        let missing = Array.isArray(detail.missingClasses) ? (detail.missingClasses as unknown[]).map(String) : [];
        let missingAuth: string[] = [];
        if (!missing.length) {
          const gap = this.deps.coverage.intelligenceFrontier(task.id).find((g) => canonicalPath(g.endpoint) === canonicalPath(endpoint) && (!triggerParam || String(g.parameter ?? '') === triggerParam));
          missing = gap?.missingClasses ?? [];
          missingAuth = gap?.missingAuthStates ?? [];
        }
        if (missing.length) {
          const specialist = inferSpecialist(missing[0] ?? '', endpoint);
          const pLabel = triggerParam ? ` [${triggerParam}@${triggerLoc || 'unspecified'}]` : '';
          const res = this.addIntent(task, { title: `Test ${missing.slice(0, 3).map(inferVulnClass).join(', ')} coverage gap on ${endpoint}${pLabel}`, target: endpoint, vulnClass: missing[0] ?? '', specialist, description: `Coverage trigger detected untested classes (${missing.join(', ')})${triggerParam ? ` for parameter ${triggerParam} (${triggerLoc || 'unspecified'})` : ''}${missingAuth.length ? ` and missing auth states (${missingAuth.join(', ')})` : ''}. Test with baseline/negative controls before claiming coverage.`, kind: 'coverage_gap', createdBy: 'planner_trigger', priority: HIGH_VALUE_RE.test(endpoint) ? 1 : 2, metadata: { trigger: trig, missingClasses: missing, missingAuthStates: missingAuth, method: String(detail.method ?? 'GET'), parameter: triggerParam, location: triggerLoc } });
          if (res.node && !res.duplicate) created.push(res.node);
        }
      }
    } else if (trig === 'finding_verified') {
      const findingId = String(detail.findingId ?? ''); const endpoint = endpoints[0] ?? ''; const category = String(detail.category ?? '');
      if (detail.verdict && String(detail.verdict) !== 'confirmed') return created;
      if (endpoint) {
        const res = this.addIntent(task, { title: `Test related impact/escalation paths around ${category || 'verified'} finding on ${endpoint}`, target: endpoint, vulnClass: category, description: 'Verified finding may have adjacent authorization/impact paths on related objects or workflows. Check related endpoints/identities; avoid duplicating the already-verified issue.', kind: 'hypothesis', createdBy: 'planner_trigger', priority: 2, metadata: { trigger: trig, sourceFindingId: findingId } });
        if (res.node && !res.duplicate) created.push(res.node);
      }
    } else if (trig === 'validator_triage') {
      const decision = String(detail.decision ?? '');
      if (decision === 'reject' || decision === 'needs_evidence') {
        const findingId = String(detail.findingId ?? ''); const endpoint = endpoints[0] ?? ''; const category = String(detail.category ?? '');
        const hypDir = normalizeDirection(`${category} ${endpoint} ${findingId}`);
        const existing = this.deps.exploration.list(task.id, { status: 'open,claimed,in_progress', limit: 500 }).find((n) => {
          if (n.kind !== 'hypothesis' && n.kind !== 'intent') return false;
          const src = String(n.metadata?.sourceFindingId ?? '');
          return (findingId && src === findingId) || (endpoint && category && canonicalPath(n.target) === canonicalPath(endpoint) && classFamily(n.vulnClass) === classFamily(category)) || normalizeDirection(n.direction || n.title) === hypDir;
        });
        if (existing) {
          const hyp = this.upsertHypothesis(task, { id: existing.id, status: 'closed', closeReason: `validator triage: ${decision} (${String(detail.reasoning ?? '').slice(0, 200)})` });
          if (hyp.ok && hyp.node) created.push(hyp.node);
        }
      }
    } else if (trig === 'chain_discovered') {
      if (detail.chainId) {
        const res = this.addIntent(task, { title: `Validate chain hypothesis ${String(detail.chainId)}`, target: String(detail.target ?? task.target), description: 'A chain hypothesis was proposed from promoted findings; independently test full sequence and combined impact.', specialist: 'chain-analyst', kind: 'chain_hypothesis', createdBy: 'planner_trigger', priority: 1, metadata: { trigger: trig, chainId: String(detail.chainId) } });
        if (res.node && !res.duplicate) created.push(res.node);
      }
    } else if (trig === 'hypothesis_falsified') {
      const hid = String(detail.hypothesisId ?? detail.nodeId ?? '');
      if (hid) {
        const cur = this.deps.exploration.get(hid);
        if (cur && cur.taskId === task.id && cur.status !== 'closed') {
          const hyp = this.upsertHypothesis(task, { id: hid, status: 'closed', closeReason: String(detail.reason ?? 'falsified by test result').slice(0, 900) });
          if (hyp.ok && hyp.node) created.push(hyp.node);
        }
      }
    }
    // candidate_created and specialist_report are recorded by gateway/orchestrator and consumed as replanning
    // triggers; they do not blindly create extra work items (avoid self-reinforcing dispatch loops).
    return created;
  }

  // ------------------------------- Scoring / frontier / cycles -------------------------------

  private scoreNode(task: Task, node: ExplorationNode, profile: ReturnType<PlannerService['targetProfile']>, ctx: ScoringContext): PlannerFrontierItem {
    const tech = profile.technologies.join(' ').toLowerCase();
    const rationale: string[] = [];
    let score = (4 - node.priority) * 10;
    rationale.push(`base priority P${node.priority} => ${(4 - node.priority) * 10}`);
    const plannerBoost = Math.max(-30, Math.min(30, Number(node.metadata?.plannerBoost ?? 0) || 0));
    if (plannerBoost !== 0) { score += plannerBoost; rationale.push(`planner structured proposal adjustment ${plannerBoost > 0 ? '+' : ''}${plannerBoost}`); }
    if (node.status === 'in_progress' || node.status === 'claimed') { score += 3; rationale.push('work/lease in progress +3'); }
    if (HIGH_VALUE_RE.test(node.target.toLowerCase())) { score += 9; rationale.push('high-value auth/API/tenant/business endpoint +9'); }
    if (node.kind === 'chain_hypothesis') { score += 10; rationale.push('verified findings may compose into higher impact +10'); }
    if (node.kind === 'hypothesis') { score += 4; rationale.push('explicit falsifiable hypothesis +4'); }
    if (node.kind === 'operator_focus') { score += 12; rationale.push('operator-priority focus +12'); }
    if (node.vulnClass && tech) {
      const vuln = node.vulnClass.toLowerCase();
      if ((vuln === 'xss' && /react|vue|angular|spa/.test(tech)) || (vuln === 'sqli' && /sql|mysql|postgres|prisma|sequelize/.test(tech)) || (vuln === 'graphql_authz' && /graphql/.test(tech)) || (vuln === 'auth' && /oauth|oidc|jwt|session/.test(tech))) { score += 5; rationale.push(`matches observed technology for ${vuln} +5`); }
    }
    if (node.priority === 1) rationale.push('planner priority 1');
    if (ctx.collabMessages.some((m) => m.refs?.nodeId === node.id)) { score += 3; rationale.push('worker discussed in collab +3'); }
    const attempts = Number(node.attempts ?? 0);
    if (attempts > 0) { score -= Math.min(8, attempts * 2); rationale.push(`attempt penalty -${Math.min(8, attempts * 2)} (attempts=${attempts})`); }
    // Dependency readiness from the preloaded graph snapshot.
    const blockedBy: string[] = [];
    for (const pid of node.parentIds ?? []) {
      const p = ctx.nodesById.get(pid);
      if (p && !['done', 'closed'].includes(p.status)) blockedBy.push(pid);
    }
    if (blockedBy.length) { score -= 12; rationale.push(`blocked by prerequisite(s): ${blockedBy.join(', ')} -12`); }
    else if ((node.parentIds ?? []).length) rationale.push('prerequisites satisfied +0');
    // Findings and coverage context from preloaded snapshots (no per-node repository queries).
    const nodePath = canonicalPath(node.target);
    const matchingFindings = nodePath ? ctx.findings.filter((f) => {
      if (!f.endpoint || canonicalPath(f.endpoint) !== nodePath) return false;
      return !node.vulnClass || classFamily(f.category) === classFamily(node.vulnClass) || classFamily(f.category) === '';
    }) : [];
    const confirmedNearby = matchingFindings.filter((f) => f.verificationStatus === 'confirmed' || f.lifecycle === 'promoted').length;
    if (matchingFindings.some((f) => f.lifecycle !== 'promoted')) { score -= 4; rationale.push('near existing candidate (avoid duplicate) -4'); }
    if (confirmedNearby) { score += Math.min(6, confirmedNearby * 2); rationale.push(`related verified finding context +${Math.min(6, confirmedNearby * 2)}`); }
    const cov = this.coverageForNode(node, ctx);
    const nodeClass = node.vulnClass ? inferVulnClass(node.vulnClass) : '';
    const classCov = nodeClass ? cov.filter((c) => classFamily(c.vulnClass) === classFamily(nodeClass)) : [];
    const testedClass = classCov.length > 0;
    if (nodeClass && classCov.some((c) => ['tested', 'negative', 'falsified', 'verified'].includes(c.status))) { score -= 8; rationale.push(`class ${nodeClass} already recorded on endpoint -8`); }
    if (task.maxTurns && task.turns >= Math.max(1, Math.floor(task.maxTurns * 0.9))) { score -= 15; rationale.push('task near turn budget -15'); }

    // Expected impact: context-aware (surface value, class risk, nearby verified findings, known identities/tenants).
    let expectedImpact = 50;
    if (HIGH_VALUE_RE.test(node.target.toLowerCase())) expectedImpact += 18;
    if (/xss|dom_xss|sql|ssrf|command|ssti|xxe|smuggl|deserial|authz|idor|bola|tenant|auth|jwt|oauth|business_logic|race|mass_assignment|file_upload|path_traversal|takeover|mcp_|agentic/i.test(node.vulnClass)) expectedImpact += 12;
    if (confirmedNearby) expectedImpact += Math.min(10, confirmedNearby * 3);
    if (node.kind === 'chain_hypothesis') expectedImpact += 15;
    if (node.kind === 'operator_focus') expectedImpact += 8;
    if (/tenant|admin|role|billing|payment|account/i.test(node.target) && (profile.tenants.length > 0 || profile.roles.length > 0)) expectedImpact += 5;
    expectedImpact = Math.min(100, Math.max(0, expectedImpact));

    // Novelty: attempts, class coverage and semantic similarity to other open/known graph nodes/findings.
    let novelty = 100 - Math.min(50, attempts * 25) - (testedClass ? 20 : 0);
    const nodeText = `${node.title} ${node.description} ${node.vulnClass}`;
    for (const other of ctx.allNodes) {
      if (other.id === node.id) continue;
      if (other.kind === 'goal') continue;
      const otherText = `${other.title} ${other.description} ${other.vulnClass}`;
      const sim = tokenSimilarity(nodeText, otherText);
      const samePathClass = canonicalPath(other.target) === nodePath && nodePath && classFamily(other.vulnClass) === classFamily(node.vulnClass) && classFamily(node.vulnClass);
      if (samePathClass) novelty -= 30;
      else if (sim >= 0.6) novelty -= Math.min(20, Math.round(sim * 20));
      if (novelty <= 0) break;
    }
    if (novelty > 0) {
      for (const f of matchingFindings) {
        const sim = tokenSimilarity(nodeText, `${f.title} ${f.category}`);
        if (sim >= 0.55) novelty -= Math.min(15, Math.round(sim * 15));
        if (novelty <= 0) break;
      }
    }
    novelty = Math.min(100, Math.max(0, Math.round(novelty)));

    // Confidence is derived from evidence/uncertainty signals rather than a static kind constant.
    let confidence = node.kind === 'hypothesis' ? 55 : node.kind === 'coverage_gap' ? 50 : node.kind === 'chain_hypothesis' ? 55 : node.kind === 'operator_focus' ? 68 : node.kind === 'intent' ? 55 : 45;
    if ((node.expectedEvidence ?? '').length > 20) confidence += 5;
    const metaConf = node.metadata?.confidence;
    if (typeof metaConf === 'number' && Number.isFinite(metaConf)) confidence = Math.round(metaConf <= 1 ? metaConf * 100 : metaConf);
    else if (typeof metaConf === 'string') confidence += /^high$/i.test(metaConf) ? 10 : /^medium$/i.test(metaConf) ? 5 : /^low$/i.test(metaConf) ? -10 : 0;
    if (testedClass) confidence += 4;
    if (confirmedNearby) confidence += 8;
    if ((node.parentIds ?? []).length && blockedBy.length === 0) confidence += 5;
    if (attempts > 0) confidence -= Math.min(25, attempts * 10);
    confidence = Math.min(95, Math.max(5, Math.round(confidence)));

    // Cost estimate (effort units): specialist scope, mutating risk, multi-identity checks, declared request budget.
    const specCost: Record<string, number> = { recon: 8, web: 10, api: 11, auth: 13, authz: 15, 'business-logic': 18, injection: 13, browser: 18, 'chain-analyst': 20, review: 8, reporter: 6, planner: 5, validator: 6 };
    let cost = specCost[node.specialist] ?? 12;
    if (MUTATING_METHOD_RE.test(String(node.metadata?.method ?? ''))) { cost += 12; rationale.push('mutating method risk cost +12'); }
    if (/authz|idor|bola|tenant|business_logic|race/i.test(node.vulnClass)) cost += 6;
    if (node.kind === 'chain_hypothesis') cost += 15;
    const declaredReqs = Number(node.metadata?.estimatedRequests ?? node.metadata?.estimated_requests ?? NaN);
    if (Number.isFinite(declaredReqs) && declaredReqs > 0) cost += Math.min(25, Math.round(declaredReqs / 2));
    if (node.metadata?.requiresMultiIdentity === true) cost += 6;
    cost = Math.min(100, Math.max(5, Math.round(cost)));
    const costPenalty = Math.min(8, Math.floor(cost / 15));
    if (costPenalty > 0) { score -= costPenalty; rationale.push(`effort/risk cost penalty -${costPenalty} (cost=${cost})`); }

    const dependenciesSatisfied = blockedBy.length === 0;
    if (dependenciesSatisfied && node.target) {
      if (/login|session|oauth|token|admin|tenant|role|profile|user|order|account/i.test(node.target) && profile.identities.length > 0) { score += 3; rationale.push(`known test identities available (${profile.identities.length}) +3`); }
    }
    const assignment = `Investigate exploration node ${node.id}: ${node.title}. Target: ${node.target || 'see scope'}. Objective: ${String(node.metadata?.objective ?? node.description ?? node.title).slice(0, 400)}. Completion condition: ${String(node.metadata?.completionCondition ?? 'reproducible security impact with baseline/control or negative coverage')}. Load playbooks: ${node.skillNames.join(', ') || 'relevant'}. Expected evidence: ${node.expectedEvidence || 'reproducible impact with control'}.`;
    return { node, score, reason: rationale.join('; '), rationale, assignment, expectedImpact, novelty, confidence, cost, dependenciesSatisfied, blockedBy };
  }

  scoreFrontier(task: Task, opts: { now?: Date; ctx?: ScoringContext } = {}): PlannerFrontierItem[] {
    const nodes = this.deps.exploration.frontier(task.id, 60).filter((n) => ['open', 'claimed', 'in_progress'].includes(n.status));
    const profile = this.targetProfile(task);
    const ctx = opts.ctx ?? this.buildScoringContext(task, { now: opts.now });
    return nodes.map((n) => this.scoreNode(task, n, profile, ctx)).sort((a, b) => b.score - a.score || a.node.priority - b.node.priority || b.node.updatedAt.localeCompare(a.node.updatedAt));
  }

  frontier(task: Task, opts: { seed?: boolean; now?: Date } = {}): PlannerFrontierItem[] {
    if (opts.seed) this.seed(task);
    return this.scoreFrontier(task, { now: opts.now });
  }

  graphSummary(task: Task): string {
    const graph = this.deps.exploration.graph(task.id);
    const open = graph.nodes.filter((n) => ['open', 'claimed', 'in_progress'].includes(n.status));
    const done = graph.nodes.filter((n) => n.status === 'done').length;
    const dead = graph.nodes.filter((n) => ['dead', 'blocked', 'failed', 'closed'].includes(n.status)).length;
    const goals = graph.nodes.filter((n) => n.kind === 'goal').length;
    const hypotheses = graph.nodes.filter((n) => n.kind === 'hypothesis');
    const activeLeases = graph.nodes.filter((n) => n.status === 'claimed' || n.status === 'in_progress');
    const top = this.scoreFrontier(task).slice(0, 8);
    return [
      `Exploration graph: ${graph.nodes.length} nodes (${goals} goals, ${hypotheses.length} hypotheses [${hypotheses.filter((h) => h.status === 'closed').length} closed], ${open.length} open/active, ${done} done, ${dead} dead/blocked/closed), ${graph.edges.length} edges, ${activeLeases.length} active lease(s).`,
      ...top.map((x) => `- [score ${x.score}] ${x.node.id} [P${x.node.priority}/${x.node.status}/${x.node.kind}] ${x.node.title}${x.node.target ? ` @ ${x.node.target}` : ''} → ${x.node.specialist || 'lead'} (impact ${x.expectedImpact}, novelty ${x.novelty}, confidence ${x.confidence}, cost ${x.cost}): ${x.reason}`),
    ].join('\n');
  }

  /** High-value actionable frontier + unprocessed parameter/identity-aware coverage gaps used by the drift_finish gate. */
  finishBlockers(task: Task, opts: { minScore?: number } = {}): { frontier: PlannerFrontierItem[]; coverageGaps: CoverageParameterGap[] } {
    const minScore = opts.minScore ?? 16;
    const scored = this.scoreFrontier(task);
    const frontier = scored.filter((x) => ['open', 'failed'].includes(x.node.status) && Number(x.node.attempts ?? 0) < Math.max(1, Number(x.node.maxAttempts ?? 2)) && x.dependenciesSatisfied && x.score >= minScore && ['coverage_gap', 'asset_investigation', 'hypothesis', 'chain_hypothesis', 'intent', 'operator_focus'].includes(x.node.kind));
    const allNodes = this.deps.exploration.list(task.id, { limit: 1000 });
    const handled = (gap: CoverageParameterGap) => {
      const gp = canonicalPath(gap.endpoint);
      if (!gp) return false;
      const gapClasses = new Set(gap.missingClasses.map(coverageClassFamily));
      const gapParam = String(gap.parameter ?? '').toLowerCase();
      const gapLoc = String(gap.location ?? '').toLowerCase();
      for (const n of allNodes) {
        if (canonicalPath(n.target) !== gp) continue;
        const nParam = String(n.metadata?.parameter ?? '').toLowerCase();
        const nLoc = String(n.metadata?.location ?? '').toLowerCase();
        if (gapParam && nParam !== gapParam) continue;
        if (gapParam && gapLoc && nLoc && nLoc !== gapLoc) continue;
        const covers = gapClasses.has(coverageClassFamily(n.vulnClass)) || (Array.isArray(n.metadata?.missingClasses) && (n.metadata!.missingClasses as unknown[]).some((c) => gapClasses.has(coverageClassFamily(String(c)))));
        if (!covers) continue;
        if (['done', 'blocked', 'dead', 'closed', 'superseded'].includes(n.status)) return true;
        if (frontier.some((f) => f.node.id === n.id)) return true;
      }
      return false;
    };
    const coverageGaps = this.deps.coverage.intelligenceFrontier(task.id).filter((g) => g.priority <= 2 && !handled(g));
    return { frontier, coverageGaps };
  }

  autoDispatchPlan(task: Task, max = 2, opts: { now?: Date; preScored?: PlannerFrontierItem[]; seed?: boolean } = {}): PlannerFrontierItem[] {
    const cap = Math.min(Math.max(max, 1), 6);
    const items = opts.preScored ?? this.frontier(task, { seed: opts.seed !== false, now: opts.now });
    const selected: PlannerFrontierItem[] = [];
    const usedSpecialists = new Set<string>();
    for (const x of items) {
      if (selected.length >= cap) break;
      if (!['open', 'failed'].includes(x.node.status)) continue;
      if (Number(x.node.attempts ?? 0) >= Math.max(1, Number(x.node.maxAttempts ?? 2))) continue;
      if (x.node.kind === 'chain_hypothesis' || x.node.kind === 'goal') continue;
      const sp = x.node.specialist;
      if (!sp || !VALID_SPECIALIST_IDS.has(sp) || ['planner', 'validator', 'reporter'].includes(sp)) continue;
      if (usedSpecialists.has(sp)) continue; // maximize useful parallelism and avoid same-specialist contention
      if (!x.dependenciesSatisfied || x.score < 12) continue;
      selected.push(x);
      usedSpecialists.add(sp);
    }
    return selected;
  }

  private proposalTargetAllowed(task: Task, target: string): boolean {
    const t = String(target ?? '').trim();
    if (!t) return true;
    if (t.startsWith('/')) return true;
    let u: URL;
    try { u = new URL(t); } catch { return false; }
    if (!/^https?:$/.test(u.protocol)) return false;
    const host = u.hostname.toLowerCase();
    for (const sc of task.scope ?? []) {
      const value = String(sc.value ?? '').trim();
      if (!value) continue;
      try {
        const su = new URL(value.includes('://') ? value : `http://${value}`);
        if (su.hostname.toLowerCase() === host || (sc.allowSubdomains && host.endsWith('.' + su.hostname.toLowerCase()))) return true;
      } catch { /* ignore invalid scope entry */ }
    }
    return false;
  }

  applyModelProposals(task: Task, proposals: PlannerProposal[]): { applied: Array<Record<string, unknown>>; rejected: Array<Record<string, unknown>>; decisions: Array<Record<string, unknown>>; created: ExplorationNode[] } {
    const applied: Array<Record<string, unknown>> = [];
    const rejected: Array<Record<string, unknown>> = [];
    const decisions: Array<Record<string, unknown>> = [];
    const created: ExplorationNode[] = [];
    for (const p of proposals.slice(0, 12)) {
      try {
        if (p.action === 'create_intent') {
          const title = String(p.title ?? '').trim();
          const target = String(p.target ?? '').trim();
          if (title.length < 4 || p.reason.trim().length < 8) throw new Error('invalid create_intent title/reason');
          if (!this.proposalTargetAllowed(task, target)) throw new Error(`target "${target}" is outside task scope`);
          const spec = this.validateSpecialist(p.specialist ?? '');
          if (!spec.ok) throw new Error(spec.error);
          const pr = this.normalizePriority(p.priority ?? 2);
          if (!pr.ok) throw new Error(pr.error);
          const specialist = spec.id || inferSpecialist(p.vuln_class ?? '', target);
          const res = this.addIntent(task, { title, description: String(p.description ?? p.reason).slice(0, 1000), target, vulnClass: p.vuln_class ?? '', specialist, priority: pr.value, kind: 'intent', createdBy: 'planner_model', metadata: { plannerProposalReason: p.reason, plannerProposalAt: nowIso(), plannerBoost: 5 } });
          if (!res.ok || !res.node || res.duplicate) { rejected.push({ proposal: p, reason: res.error ?? 'duplicate direction' }); decisions.push({ action: 'reject_proposal', proposalAction: p.action, reason: res.error ?? 'duplicate direction' }); continue; }
          if (res.node) created.push(res.node);
          applied.push({ action: p.action, nodeId: res.node.id, title });
          decisions.push({ action: 'apply_proposal_create_intent', nodeId: res.node.id, title, specialist, priority: pr.value, reason: p.reason });
          continue;
        }
        const nodeId = String(p.node_id ?? '');
        const node = this.deps.exploration.resolve(task.id, nodeId);
        if (!node || node.taskId !== task.id) throw new Error(`node ${nodeId} not found for this task`);
        if (p.action === 'prioritize' || p.action === 'suppress') {
          if (!['open', 'failed', 'claimed', 'in_progress'].includes(node.status)) throw new Error(`node ${node.id} is not active (${node.status})`);
          const delta = p.action === 'prioritize' ? Math.min(20, Math.max(5, Number(p.priority ?? 2) === 1 ? 20 : 12)) : -25;
          const baseBoost = Number(node.metadata?.plannerBoost ?? 0) || 0;
          const plannerBoost = Math.max(-30, Math.min(30, baseBoost + delta));
          const updated = this.deps.exploration.update(task.id, node.id, { metadata: { ...(node.metadata ?? {}), plannerBoost, plannerProposalReason: p.reason, plannerProposalAction: p.action, plannerProposedAt: nowIso(), ...(p.priority ? { plannerProposedPriority: p.priority } : {}) } });
          applied.push({ action: p.action, nodeId: node.id, plannerBoost, reason: p.reason });
          decisions.push({ action: `apply_proposal_${p.action}`, nodeId: node.id, plannerBoost, reason: p.reason, title: updated?.title });
          continue;
        }
        if (p.action === 'close_hypothesis') {
          if (node.kind !== 'hypothesis') throw new Error(`node ${node.id} is not a hypothesis`);
          if (node.status === 'closed') throw new Error('hypothesis already closed');
          const res = this.upsertHypothesis(task, { id: node.id, status: 'closed', closeReason: `planner model: ${p.reason}`.slice(0, 900) });
          if (!res.ok || !res.node) throw new Error(res.error ?? 'hypothesis close failed');
          applied.push({ action: p.action, nodeId: node.id, reason: p.reason });
          decisions.push({ action: 'apply_proposal_close_hypothesis', nodeId: node.id, reason: p.reason });
          continue;
        }
        throw new Error('unsupported proposal');
      } catch (err) {
        const reason = (err as Error).message;
        rejected.push({ proposal: p, reason });
        decisions.push({ action: 'reject_proposal', proposalAction: p.action, nodeId: p.node_id ?? null, reason });
      }
    }
    return { applied, rejected, decisions, created };
  }

  /** One deterministic planning round with trigger handling, recovery, graph seeding, scoring and cycle ledger. */
  planCycle(task: Task, opts: { trigger?: string; detail?: Record<string, unknown>; maxDispatch?: number; mode?: 'deterministic' | 'hybrid' | 'llm'; model?: string; promptVersionId?: string; tokensIn?: number; tokensOut?: number; cost?: number; now?: Date; maxCycles?: number; modelProposals?: PlannerProposal[]; modelProposalErrors?: string[] } = {}): PlannerCycleResult {
    const started = Date.now();
    const trigger = opts.trigger ?? 'manual';
    const recovered = this.recoverExpiredLeases(task, { now: opts.now });
    const generated = this.applyTrigger(task, trigger, opts.detail ?? {});
    const seeded = this.seed(task); generated.push(...seeded);
    const decisions: Array<Record<string, unknown>> = [];
    for (const r of recovered) decisions.push({ action: 'recover_lease', nodeId: r.id, status: r.status, reason: r.metadata?.lastError ?? 'lease expired' });
    for (const g of generated) decisions.push({ action: 'create_node', nodeId: g.id, kind: g.kind, title: g.title, specialist: g.specialist, trigger });
    let proposalResult: ReturnType<PlannerService['applyModelProposals']> | null = null;
    if (opts.modelProposals?.length) {
      proposalResult = this.applyModelProposals(task, opts.modelProposals);
      generated.push(...proposalResult.created);
      decisions.push(...proposalResult.decisions);
    }
    if (opts.modelProposalErrors?.length) {
      for (const e of opts.modelProposalErrors.slice(0, 5)) decisions.push({ action: 'model_proposal_validation_error', reason: e });
    }
    if (trigger === 'hypothesis_falsified' && opts.detail?.hypothesisId) {
      const existing = this.deps.exploration.get(String(opts.detail.hypothesisId));
      if (existing && existing.taskId === task.id && existing.status !== 'closed') {
        const res = this.upsertHypothesis(task, { id: existing.id, status: 'closed', closeReason: String(opts.detail.reason ?? 'falsified by test result') });
        if (res.ok && res.node) decisions.push({ action: 'close_hypothesis', nodeId: res.node.id, reason: res.node.closeReason });
      }
    }
    const cycleCount = this.deps.plannerCycles?.count(task.id) ?? 0;
    const allScored = this.scoreFrontier(task, { now: opts.now });
    const maxPriorCycles = opts.maxCycles ?? 0;
    const budgetBlocked = maxPriorCycles > 0 && cycleCount >= maxPriorCycles;
    // Reuse the already-scored frontier: avoids a second seed()/score pass and fixes the previous N+1 query loop.
    const selected = budgetBlocked ? [] : this.autoDispatchPlan(task, opts.maxDispatch ?? 2, { now: opts.now, preScored: allScored });
    if (budgetBlocked) decisions.push({ action: 'cycle_budget_exhausted', maxCycles: maxPriorCycles });
    const scores = allScored.slice(0, 25).map((x) => ({ nodeId: x.node.id, title: x.node.title, score: x.score, reason: x.reason, rationale: x.rationale, specialist: x.node.specialist, status: x.node.status, expectedImpact: x.expectedImpact, novelty: x.novelty, confidence: x.confidence, cost: x.cost, dependenciesSatisfied: x.dependenciesSatisfied, blockedBy: x.blockedBy }));
    for (const s of selected) decisions.push({ action: 'select_dispatch', nodeId: s.node.id, specialist: s.node.specialist, score: s.score, rationale: s.rationale });
    const requestedMode = opts.mode ?? 'deterministic';
    const appliedProposals = proposalResult?.applied.length ?? 0;
    const mode: PlannerCycleResult['mode'] = (requestedMode === 'hybrid' || requestedMode === 'llm') && appliedProposals === 0 ? 'deterministic' : requestedMode;
    if ((requestedMode === 'hybrid' || requestedMode === 'llm') && appliedProposals === 0) decisions.push({ action: 'hybrid_output_labeled_deterministic', reason: 'no validated structured planner proposal affected selection' });
    if (appliedProposals > 0) decisions.push({ action: 'model_proposals_applied', count: appliedProposals, requestedMode });
    if (appliedProposals > 0) decisions.push({ action: 'model_proposals_selection_effect', appliedCount: appliedProposals, selectedNodeIds: selected.map((x) => x.node.id) });
    const summary = `[${trigger}] round ${cycleCount + 1}: ${allScored.length} open candidate(s), ${recovered.length} lease(s) recovered, ${generated.length} node(s) generated, ${selected.length} selected for dispatch${appliedProposals ? `, ${appliedProposals} model proposal(s) applied` : ''}${budgetBlocked ? ' (cycle budget exhausted)' : ''}${mode !== requestedMode ? ' (hybrid model output had no validated effect; deterministic mode)' : ''}.` + (allScored[0] ? ` Top: ${allScored[0].node.title} (score ${allScored[0].score}).` : '');
    let cycleId: string | undefined;
    try {
      const cycle = this.deps.plannerCycles?.create({ taskId: task.id, trigger, mode, model: opts.model ?? '', promptVersionId: opts.promptVersionId ?? null, summary, decisions, selected: selected.map((s) => ({ nodeId: s.node.id, title: s.node.title, specialist: s.node.specialist, score: s.score, rationale: s.rationale })), scores, tokensIn: opts.tokensIn ?? 0, tokensOut: opts.tokensOut ?? 0, cost: opts.cost ?? 0, durationMs: Date.now() - started });
      cycleId = cycle?.id;
    } catch { /* cycle ledger best effort */ }
    return { round: cycleCount + 1, trigger, mode, summary, selected, scores: allScored.slice(0, 25), decisions, generated, recovered, cycleId };
  }
}
