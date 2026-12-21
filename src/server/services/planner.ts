import type { Asset, ExplorationNode, Finding, Task } from '../../shared/types.js';
import { ExplorationRepo } from '../repositories/exploration.js';
import { CoverageRepo } from '../repositories/coverage.js';
import { AssetRepo } from '../repositories/assets.js';
import { FindingRepo } from '../repositories/findings.js';
import { KnowledgeRepo } from '../repositories/knowledge.js';
import { CollabRepo } from '../repositories/collab.js';
import { PlannerCycleRepo } from '../repositories/planner.js';
import { recommendSkills, recommendPlaybookBundles } from '../catalog.js';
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

  /** Seed coverage/asset hypotheses idempotently. */
  seed(task: Task): ExplorationNode[] {
    const existing = this.deps.exploration.list(task.id, { limit: 1000 });
    const has = (title: string, target: string) => existing.some((n) => n.title === title && n.target === target);
    const createdNodes: ExplorationNode[] = [];
    let created = 0;
    const frontier = this.deps.coverage.intelligenceFrontier(task.id);
    for (const gap of frontier) {
      if (created >= 14) break;
      if (gap.priority > 2) continue;
      const classes = gap.missingClasses.slice(0, 3);
      const specialist = inferSpecialist('', gap.endpoint);
      const title = `${gap.method} ${gap.endpoint}: ${classes.map(inferVulnClass).join(', ')}`;
      if (has(title, gap.endpoint)) continue;
      const bundle = recommendPlaybookBundles({ roleId: specialist, categories: classes, endpoints: [gap.endpoint], query: gap.reason, limit: 1 })[0];
      const skills = [...new Set([...(bundle?.skills ?? []), ...recommendSkills({ roleId: specialist, categories: classes, endpoints: [gap.endpoint], profile: task.profile, limit: 5 })])].slice(0, 7);
      const node = this.deps.exploration.create({
        taskId: task.id, kind: 'coverage_gap', title, description: `${gap.reason}. Test meaningful ${classes.join(', ')} hypotheses on this endpoint using baseline/negative controls before claiming coverage.`,
        priority: gap.priority, target: gap.endpoint, vulnClass: classes[0] ?? '', specialist, direction: normalizeDirection(`${gap.method} ${gap.endpoint} ${classes.join(',')}`),
        skillNames: skills,
        expectedEvidence: 'Fresh Traffic-ID/Artifact-ID demonstrating a concrete security impact with negative control; otherwise record negative coverage.',
        metadata: { method: gap.method, missingClasses: gap.missingClasses, testedClasses: gap.testedClasses, route: 'api_or_web', playbookBundle: bundle?.id ?? null, playbookRationale: bundle?.rationale ?? null }, createdBy: 'planner', maxAttempts: 2,
      });
      existing.push(node); createdNodes.push(node); created++;
    }
    const assets = this.deps.assets.list({ projectId: task.projectId, type: 'endpoint', limit: 300 });
    for (const a of assets) {
      if (created >= 22) break;
      const ep = a.value.toLowerCase();
      if (!/\/api\/|graphql|login|oauth|auth|admin|account|invite|checkout|payment|order|user|tenant|webhook|upload|reset|profile/.test(ep)) continue;
      let path = a.value; try { path = new URL(a.value).pathname; } catch { /* keep */ }
      const hasCoverage = this.deps.coverage.list(task.id, { endpoint: path, limit: 1 }).length > 0;
      if (hasCoverage) continue;
      const specialist = inferSpecialist('', path);
      const title = `Map and test ${path} (${specialist})`;
      if (has(title, a.value)) continue;
      const node = this.deps.exploration.create({
        taskId: task.id, kind: 'asset_investigation', title, description: `High-value observed endpoint discovered at ${a.value}. Determine auth/role context, inputs and test plausible ${specialist} weaknesses with controls.`,
        priority: /admin|tenant|billing|payment|invite|role|token|session|reset/.test(ep) ? 1 : 2, target: a.value, specialist, direction: normalizeDirection(`endpoint ${path} ${specialist}`),
        skillNames: recommendSkills({ roleId: specialist, endpoints: [a.value], profile: task.profile, limit: 6 }),
        expectedEvidence: 'Traffic evidence of behavior/hypothesis outcome and coverage cell; candidate only with reproducible impact.', metadata: { assetId: a.id }, createdBy: 'planner', maxAttempts: 2,
      });
      existing.push(node); createdNodes.push(node); created++;
    }
    const findings = this.deps.findings.list({ taskId: task.id, limit: 200 });
    if (findings.filter((f) => f.verificationStatus === 'confirmed').length >= 2) {
      const title = 'Analyze relationships among verified findings';
      if (!has(title, task.id)) {
        createdNodes.push(this.deps.exploration.create({ taskId: task.id, kind: 'chain_hypothesis', title, description: 'Multiple verified findings exist; inspect prerequisites/trust boundaries for possible real attack chain.', priority: 2, target: task.id, specialist: 'chain-analyst', skillNames: ['chain-analysis', 'verification', 'impact-escalation'], expectedEvidence: 'Chain verification with fresh evidence; reject unrelated combinations.', metadata: {}, createdBy: 'planner' }));
        created++;
      }
    }
    // Infer hypotheses from high-value unresolved coverage/asset surfaces so the graph contains reasoning nodes, not only checklist nodes.
    const openNodes = this.deps.exploration.list(task.id, { status: 'open,claimed,in_progress', limit: 200 });
    if (openNodes.length && !openNodes.some((n) => n.kind === 'hypothesis') && !existing.some((n) => n.kind === 'hypothesis')) {
      const top = this.scoreFrontier(task).slice(0, 3);
      for (const item of top) {
        const hypTitle = `Hypothesis: ${item.node.vulnClass || item.node.specialist || 'security'} weakness on ${item.node.target || item.node.title}`;
        if (existing.some((n) => n.kind === 'hypothesis' && n.title === hypTitle)) continue;
        const hyp = this.deps.exploration.create({
          taskId: task.id, kind: 'hypothesis', title: hypTitle.slice(0, 280),
          description: `Falsifiable research hypothesis derived from ${item.node.kind} ${item.node.id}: ${item.node.description || item.node.title}. Predict observable behavior that would confirm or falsify the claim, with baseline/negative controls.`,
          priority: item.node.priority, target: item.node.target, vulnClass: item.node.vulnClass, specialist: item.node.specialist, direction: item.node.direction || normalizeDirection(item.node.title),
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
    const existing = this.deps.exploration.list(task.id, { kind: 'goal', limit: 200 });
    const dup = existing.find((g) => normalizeDirection(g.title) === normalizeDirection(title));
    if (dup) return dup;
    return this.deps.exploration.create({ taskId: task.id, kind: 'goal', title, description: input.description ?? '', priority: input.priority ?? 1, target: task.target, expectedEvidence: 'Explicit deliverables/security outcomes satisfied with evidence or documented waiver.', metadata: { goal: true }, createdBy: 'operator', status: 'open' });
  }

  upsertHypothesis(task: Task, input: { id?: string; hypothesis?: string; direction?: string; status?: string; closeReason?: string; newEvidence?: string; reopenReason?: string; priority?: number; specialist?: string; target?: string; vulnClass?: string }): { ok: boolean; node?: ExplorationNode; error?: string; reopened?: boolean; closed?: boolean } {
    const statusRaw = String(input.status ?? 'open').toLowerCase();
    const status = statusRaw === 'closed' ? 'closed' : 'open';
    if (status !== 'open' && status !== 'closed') return { ok: false, error: 'status must be open or closed' };
    if (input.id) {
      const cur = this.deps.exploration.get(input.id);
      if (!cur || cur.taskId !== task.id) return { ok: false, error: `hypothesis ${input.id} not found` };
      const wasClosed = cur.kind === 'hypothesis' && (cur.status === 'closed' || Boolean(cur.closeReason) && cur.metadata?.closed === true);
      if (status === 'closed') {
        if (!input.closeReason?.trim()) return { ok: false, error: 'close_reason is required when closing a hypothesis' };
        const updated = this.deps.exploration.update(task.id, cur.id, { status: 'closed', closeReason: input.closeReason.trim().slice(0, 1000), metadata: { ...cur.metadata, closed: true, closedAt: nowIso(), closedBy: 'planner' } });
        return { ok: true, node: updated, closed: true };
      }
      if (wasClosed) {
        if (!input.newEvidence?.trim() || !input.reopenReason?.trim()) return { ok: false, error: 'reopening a closed hypothesis requires both new_evidence and reopen_reason' };
        const updated = this.deps.exploration.update(task.id, cur.id, { status: 'open', reopenReason: input.reopenReason.trim().slice(0, 1000), metadata: { ...cur.metadata, closed: false, reopenedAt: nowIso(), newEvidence: input.newEvidence.trim().slice(0, 1000) } });
        return { ok: true, node: updated, reopened: true };
      }
      const updated = this.deps.exploration.update(task.id, cur.id, { title: input.hypothesis?.trim() || cur.title, status: 'open', direction: input.direction ?? cur.direction, priority: input.priority ?? cur.priority, specialist: input.specialist ?? cur.specialist, target: input.target ?? cur.target, vulnClass: input.vulnClass ?? cur.vulnClass, metadata: { ...cur.metadata, closed: false } });
      return { ok: true, node: updated };
    }
    const hypText = String(input.hypothesis ?? '').trim();
    if (hypText.length < 8) return { ok: false, error: 'hypothesis must be at least 8 characters when creating' };
    if (status === 'closed') return { ok: false, error: 'cannot create a closed hypothesis without prior open hypothesis; create open first or supply id' };
    const existing = this.deps.exploration.list(task.id, { kind: 'hypothesis', limit: 500 });
    const dir = normalizeDirection(input.direction || hypText);
    const dup = existing.find((n) => normalizeDirection(n.direction || n.title) === dir);
    if (dup) return { ok: true, node: dup };
    const node = this.deps.exploration.create({
      taskId: task.id, kind: 'hypothesis', title: hypText.slice(0, 300), description: `Falsifiable hypothesis (direction=${dir}). State prediction, controls and counterevidence.`,
      direction: dir, priority: input.priority ?? 2, target: input.target ?? task.target, vulnClass: input.vulnClass ?? '', specialist: input.specialist ?? inferSpecialist(input.vulnClass ?? '', input.target ?? ''),
      expectedEvidence: 'Fresh reproducible evidence with baseline/negative control supporting or refuting the hypothesis.', metadata: { closed: false }, createdBy: 'planner', maxAttempts: 2,
    });
    return { ok: true, node };
  }

  addIntent(task: Task, input: IntentInput): { ok: boolean; node?: ExplorationNode; existing?: ExplorationNode; error?: string; duplicate?: boolean } {
    const title = String(input.title ?? '').trim();
    if (title.length < 4) return { ok: false, error: 'intent title must be at least 4 characters' };
    const target = String(input.target ?? '').trim();
    const dir = normalizeDirection(input.direction || `${title} ${target}`);
    if (dir) {
      const existing = this.deps.exploration.list(task.id, { status: 'open,claimed,in_progress', limit: 1000 }).find((n) => (n.kind === 'intent' || n.kind === 'coverage_gap' || n.kind === 'asset_investigation' || n.kind === 'operator_focus') && normalizeDirection(n.direction || `${n.title} ${n.target}`) === dir);
      if (existing) return { ok: true, node: existing, existing, duplicate: true };
      const closedHyp = this.deps.exploration.list(task.id, { kind: 'hypothesis', status: 'closed', limit: 500 }).find((h) => normalizeDirection(h.direction || h.title) === dir || (input.hypothesisId && h.id === input.hypothesisId));
      if (closedHyp && input.metadata?.reopenReason) {
        // Explicit reopen requires new evidence; otherwise block duplicate of closed direction.
      } else if (closedHyp) {
        const hypMatches = normalizeDirection(closedHyp.direction || closedHyp.title) === dir || input.hypothesisId === closedHyp.id;
        if (hypMatches) return { ok: false, error: `direction duplicates closed hypothesis ${closedHyp.id} (${closedHyp.closeReason || 'closed'}); provide new evidence and reopen the hypothesis before re-investigating` };
      }
    }
    const specialist = input.specialist || inferSpecialist(input.vulnClass ?? '', target);
    const bundle = recommendPlaybookBundles({ roleId: specialist, categories: input.vulnClass ? [input.vulnClass] : [], endpoints: target ? [target] : [], query: `${title} ${input.description ?? ''}`, limit: 1 })[0];
    const skillNames = input.skillNames?.length ? input.skillNames : [...new Set([...(bundle?.skills ?? []), ...recommendSkills({ roleId: specialist, endpoints: target ? [target] : [], categories: input.vulnClass ? [input.vulnClass] : [], query: `${title} ${input.description ?? ''}`, profile: task.profile, limit: 5 })])].slice(0, 7);
    const node = this.deps.exploration.create({
      taskId: task.id, kind: input.kind || 'intent', title: title.slice(0, 300), description: input.description ?? input.objective ?? title, priority: input.priority ?? 2,
      target, vulnClass: input.vulnClass ?? '', specialist, direction: dir, skillNames, expectedEvidence: input.expectedEvidence ?? 'Fresh evidence with baseline/negative control supporting or refuting the hypothesis; record negative coverage otherwise.',
      metadata: { objective: input.objective ?? title, completionCondition: input.completionCondition ?? 'Hypothesis confirmed with impact evidence or falsified with negative coverage; update frontier/collab.', playbookBundle: bundle?.id ?? null, playbookRationale: bundle?.rationale ?? null, ...(input.metadata ?? {}) },
      createdBy: input.createdBy ?? 'planner', parentIds: input.parentIds ?? [], maxAttempts: input.maxAttempts ?? 2,
    });
    for (const pid of input.parentIds ?? []) { try { this.deps.exploration.addEdge(task.id, pid, node.id, 'prerequisite'); } catch { /* ignore */ } }
    if (input.hypothesisId) { try { this.deps.exploration.addEdge(task.id, input.hypothesisId, node.id, 'derived_from'); } catch { /* ignore */ } }
    return { ok: true, node };
  }

  claimIntent(task: Task, nodeId: string, worker: string, opts: { leaseMs?: number; now?: Date } = {}): { ok: boolean; node?: ExplorationNode; error?: string } {
    const node = this.deps.exploration.get(nodeId);
    if (!node || node.taskId !== task.id) return { ok: false, error: 'intent not found' };
    if (!['open', 'failed'].includes(node.status)) return { ok: false, error: `intent ${node.id} is ${node.status}; cannot claim` };
    const now = opts.now ?? new Date();
    const leaseMs = Math.max(5000, opts.leaseMs ?? 180000);
    const claimToken = randomToken(12);
    const updated = this.deps.exploration.update(task.id, node.id, {
      status: 'claimed', claimedBy: worker, claimToken, claimedAt: now.toISOString(), lastHeartbeatAt: now.toISOString(), leaseExpiresAt: new Date(now.getTime() + leaseMs).toISOString(), attempts: Number(node.attempts ?? 0) + 1, assignedTo: worker,
    });
    return { ok: true, node: updated };
  }

  heartbeat(task: Task, nodeId: string, claimToken: string, opts: { leaseMs?: number; now?: Date } = {}): boolean {
    const node = this.deps.exploration.get(nodeId);
    if (!node || node.taskId !== task.id || node.claimToken !== claimToken || !['claimed', 'in_progress'].includes(node.status)) return false;
    const now = opts.now ?? new Date();
    const leaseMs = Math.max(5000, opts.leaseMs ?? 180000);
    this.deps.exploration.update(task.id, nodeId, { lastHeartbeatAt: now.toISOString(), leaseExpiresAt: new Date(now.getTime() + leaseMs).toISOString(), status: 'in_progress' });
    return true;
  }

  completeIntent(task: Task, nodeId: string, opts: { claimToken?: string; status?: 'done' | 'blocked' | 'dead'; result?: string } = {}): { ok: boolean; node?: ExplorationNode; error?: string } {
    const node = this.deps.exploration.get(nodeId);
    if (!node || node.taskId !== task.id) return { ok: false, error: 'intent not found' };
    if (opts.claimToken && node.claimToken && opts.claimToken !== node.claimToken) return { ok: false, error: 'claim token mismatch (lease lost)' };
    const status = opts.status ?? 'done';
    const updated = this.deps.exploration.update(task.id, nodeId, { status, result: (opts.result ?? node.result ?? '').slice(0, 6000), claimToken: null, leaseExpiresAt: null, metadata: { ...node.metadata, completedAt: nowIso() } });
    return { ok: true, node: updated };
  }

  failIntent(task: Task, nodeId: string, opts: { claimToken?: string; error?: string } = {}): { ok: boolean; node?: ExplorationNode; retryable?: boolean; error?: string } {
    const node = this.deps.exploration.get(nodeId);
    if (!node || node.taskId !== task.id) return { ok: false, error: 'intent not found' };
    if (opts.claimToken && node.claimToken && opts.claimToken !== node.claimToken) return { ok: false, error: 'claim token mismatch (lease lost)' };
    const attempts = Number(node.attempts ?? 0);
    const maxAttempts = Number(node.maxAttempts ?? 2);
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
      const retryable = attempts < Number(node.maxAttempts ?? 2);
      const updated = this.deps.exploration.update(task.id, node.id, {
        status: retryable ? 'open' : 'failed', claimToken: null, leaseExpiresAt: null, claimedBy: '', result: retryable ? '' : 'lease expired after max attempts',
        metadata: { ...node.metadata, recoveredAt: nowIsoStr, lastError: 'worker lease expired (worker crashed/paused/timed out)' },
      });
      if (updated) recovered.push(updated);
    }
    return recovered;
  }

  /** Event-triggered graph updates for continuous replanning. */
  applyTrigger(task: Task, trigger: string, detail: Record<string, unknown> = {}): ExplorationNode[] {
    const created: ExplorationNode[] = [];
    const trig = String(trigger || 'manual');
    if (trig === 'new_endpoint' || trig === 'new_asset') {
      const endpoint = String(detail.endpoint ?? detail.url ?? detail.target ?? '').trim();
      if (endpoint && HIGH_VALUE_RE.test(endpoint)) {
        const res = this.addIntent(task, { title: `Investigate discovered endpoint ${endpoint}`, target: endpoint, description: `New in-scope endpoint discovered during assessment (${String(detail.source ?? 'runtime')}). Determine auth/role/data behavior and test plausible weaknesses with controls.`, kind: 'asset_investigation', createdBy: 'planner_trigger', priority: 2, metadata: { trigger: trig } });
        if (res.node && !res.duplicate) created.push(res.node);
      }
    } else if (trig === 'candidate_created' || trig === 'validator_triage' || trig === 'finding_verified' || trig === 'specialist_report' || trig === 'chain_discovered' || trig === 'hypothesis_falsified' || trig === 'coverage_gap') {
      const findingId = String(detail.findingId ?? ''); const endpoint = String(detail.endpoint ?? ''); const category = String(detail.category ?? '');
      if (trig === 'finding_verified' && endpoint) {
        const res = this.addIntent(task, { title: `Test related impact/escalation paths around ${category || 'verified'} finding on ${endpoint}`, target: endpoint, vulnClass: category, description: 'Verified finding may have adjacent authorization/impact paths on related objects or workflows. Check related endpoints/identities; avoid duplicating the already-verified issue.', kind: 'hypothesis', createdBy: 'planner_trigger', priority: 2, metadata: { trigger: trig, sourceFindingId: findingId } });
        if (res.node && !res.duplicate) created.push(res.node);
      }
      if (trig === 'candidate_created' || trig === 'validator_triage') {
        const decision = String(detail.decision ?? '');
        if (decision === 'reject' || decision === 'needs_evidence') {
          const hyp = this.upsertHypothesis(task, { hypothesis: `Closed candidate hypothesis for ${findingId || endpoint || category}`, direction: normalizeDirection(`${category} ${endpoint} ${findingId}`), status: 'closed', closeReason: `validator triage: ${decision} (${String(detail.reasoning ?? '').slice(0, 200)})` });
          if (hyp.node) created.push(hyp.node);
        }
      }
      if (trig === 'chain_discovered' && detail.chainId) {
        const res = this.addIntent(task, { title: `Validate chain hypothesis ${String(detail.chainId)}`, target: String(detail.target ?? task.target), description: 'A chain hypothesis was proposed from promoted findings; independently test full sequence and combined impact.', specialist: 'chain-analyst', kind: 'chain_hypothesis', createdBy: 'planner_trigger', priority: 1, metadata: { trigger: trig, chainId: String(detail.chainId) } });
        if (res.node && !res.duplicate) created.push(res.node);
      }
    }
    return created;
  }

  // ------------------------------- Scoring / frontier / cycles -------------------------------

  private scoreNode(task: Task, node: ExplorationNode, profile: ReturnType<PlannerService['targetProfile']>, opts: { now?: Date; findings?: Finding[]; collabMessages?: Array<{ refs?: Record<string, unknown> }> } = {}): PlannerFrontierItem {
    const tech = profile.technologies.join(' ').toLowerCase();
    const rationale: string[] = [];
    let score = (4 - node.priority) * 10;
    rationale.push(`base priority P${node.priority} => ${(4 - node.priority) * 10}`);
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
    const collab = opts.collabMessages ?? [];
    if (collab.some((m) => m.refs?.nodeId === node.id)) { score += 3; rationale.push('worker discussed in collab +3'); }
    // Novelty / repeated failure penalty.
    const attempts = Number(node.attempts ?? 0);
    if (attempts > 0) { score -= Math.min(8, attempts * 2); rationale.push(`attempt penalty -${Math.min(8, attempts * 2)} (attempts=${attempts})`); }
    // Dependency readiness.
    const parentIds = node.parentIds ?? [];
    const blockedBy: string[] = [];
    if (parentIds.length) {
      for (const pid of parentIds) {
        const p = this.deps.exploration.get(pid);
        if (p && !['done', 'closed'].includes(p.status)) blockedBy.push(pid);
      }
      if (blockedBy.length) { score -= 12; rationale.push(`blocked by prerequisite(s): ${blockedBy.join(', ')} -12`); }
      else { rationale.push('prerequisites satisfied +0'); }
    }
    // Findings/coverage context.
    const findings = opts.findings ?? [];
    if (node.target && findings.some((f) => f.endpoint && node.target.includes(f.endpoint.replace(/^https?:\/\/[^/]+/, '')) && f.lifecycle !== 'promoted')) { score -= 4; rationale.push('near existing candidate (avoid duplicate) -4'); }
    const cov = this.deps.coverage.list(task.id, { endpoint: node.target, limit: 20 });
    const nodeClass = node.vulnClass ? inferVulnClass(node.vulnClass) : '';
    if (nodeClass && cov.some((c) => c.vulnClass === nodeClass && ['tested', 'negative', 'falsified', 'verified'].includes(c.status))) { score -= 8; rationale.push(`class ${nodeClass} already recorded on endpoint -8`); }
    // Budget awareness.
    if (task.maxTurns && task.turns >= Math.max(1, Math.floor(task.maxTurns * 0.9))) { score -= 15; rationale.push('task near turn budget -15'); }
    let expectedImpact = 55;
    if (HIGH_VALUE_RE.test(node.target.toLowerCase())) expectedImpact += 20;
    if (/xss|sql|ssrf|command|ssti|authz|idor|bola|tenant|auth|jwt|oauth|business_logic|race|mass_assignment|file_upload|path_traversal/i.test(node.vulnClass)) expectedImpact += 10;
    if (node.kind === 'chain_hypothesis') expectedImpact += 15;
    expectedImpact = Math.min(100, expectedImpact);
    const novelty = Math.max(0, 100 - attempts * 25 - (nodeClass && cov.some((c) => c.vulnClass === nodeClass) ? 25 : 0));
    const confidence = node.kind === 'hypothesis' ? 60 : node.kind === 'coverage_gap' ? 50 : node.kind === 'chain_hypothesis' ? 55 : 45;
    const cost = MUTATING_METHOD_RE.test(String(node.metadata?.method ?? '')) ? 30 : 12;
    const dependenciesSatisfied = blockedBy.length === 0;
    if (dependenciesSatisfied && node.target) {
      // Auth-aware boost when identities exist for auth-related targets.
      if (/login|session|oauth|token|admin|tenant|role|profile|user|order|account/i.test(node.target) && profile.identities.length > 0) { score += 3; rationale.push(`known test identities available (${profile.identities.length}) +3`); }
    }
    const assignment = `Investigate exploration node ${node.id}: ${node.title}. Target: ${node.target || 'see scope'}. Objective: ${String(node.metadata?.objective ?? node.description ?? node.title).slice(0, 400)}. Completion condition: ${String(node.metadata?.completionCondition ?? 'reproducible security impact with baseline/control or negative coverage')}. Load playbooks: ${node.skillNames.join(', ') || 'relevant'}. Expected evidence: ${node.expectedEvidence || 'reproducible impact with control'}.`;
    return { node, score, reason: rationale.join('; '), rationale, assignment, expectedImpact, novelty, confidence, cost, dependenciesSatisfied, blockedBy };
  }

  scoreFrontier(task: Task, opts: { now?: Date } = {}): PlannerFrontierItem[] {
    const nodes = this.deps.exploration.frontier(task.id, 60).filter((n) => ['open', 'claimed', 'in_progress'].includes(n.status));
    const profile = this.targetProfile(task);
    const findings = this.deps.findings.list({ taskId: task.id, limit: 300 });
    const collab = this.deps.collab.list(task.id, { limit: 100 });
    return nodes.map((n) => this.scoreNode(task, n, profile, { now: opts.now, findings, collabMessages: collab })).sort((a, b) => b.score - a.score || a.node.priority - b.node.priority || b.node.updatedAt.localeCompare(a.node.updatedAt));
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
      ...top.map((x) => `- [score ${x.score}] ${x.node.id} [P${x.node.priority}/${x.node.status}/${x.node.kind}] ${x.node.title}${x.node.target ? ` @ ${x.node.target}` : ''} → ${x.node.specialist || 'lead'} (impact ${x.expectedImpact}, novelty ${x.novelty}, cost ${x.cost}): ${x.reason}`),
    ].join('\n');
  }

  autoDispatchPlan(task: Task, max = 2, opts: { now?: Date } = {}): PlannerFrontierItem[] {
    const cap = Math.min(Math.max(max, 1), 6);
    return this.frontier(task, { seed: true, now: opts.now })
      .filter((x) => ['open', 'failed'].includes(x.node.status))
      .filter((x) => x.node.kind !== 'chain_hypothesis' && x.node.kind !== 'goal')
      .filter((x) => Boolean(x.node.specialist) && x.node.specialist !== 'planner' && x.node.specialist !== 'validator' && x.node.specialist !== 'reporter')
      .filter((x) => x.dependenciesSatisfied)
      .filter((x) => x.score >= 12)
      .slice(0, cap);
  }

  /** One deterministic planning round with trigger handling, recovery, graph seeding, scoring and cycle ledger. */
  planCycle(task: Task, opts: { trigger?: string; detail?: Record<string, unknown>; maxDispatch?: number; mode?: 'deterministic' | 'hybrid' | 'llm'; model?: string; promptVersionId?: string; tokensIn?: number; tokensOut?: number; cost?: number; now?: Date; maxCycles?: number } = {}): PlannerCycleResult {
    const started = Date.now();
    const trigger = opts.trigger ?? 'manual';
    const recovered = this.recoverExpiredLeases(task, { now: opts.now });
    const generated = this.applyTrigger(task, trigger, opts.detail ?? {});
    const seeded = this.seed(task); generated.push(...seeded);
    const decisions: Array<Record<string, unknown>> = [];
    for (const r of recovered) decisions.push({ action: 'recover_lease', nodeId: r.id, status: r.status, reason: r.metadata?.lastError ?? 'lease expired' });
    for (const g of generated) decisions.push({ action: 'create_node', nodeId: g.id, kind: g.kind, title: g.title, specialist: g.specialist, trigger });
    // Optional trigger-specific hypothesis closure on falsified negative hard results.
    if (trigger === 'hypothesis_falsified' && opts.detail?.hypothesisId) {
      const res = this.upsertHypothesis(task, { id: String(opts.detail.hypothesisId), status: 'closed', closeReason: String(opts.detail.reason ?? 'falsified by test result') });
      if (res.ok && res.node) decisions.push({ action: 'close_hypothesis', nodeId: res.node.id, reason: res.node.closeReason });
    }
    // Resolve expired/stale open goals? record goal coverage summary in decisions.
    const allScored = this.scoreFrontier(task, { now: opts.now });
    const maxPriorCycles = opts.maxCycles ?? 0;
    const cycleCount = this.deps.plannerCycles?.count(task.id) ?? 0;
    const budgetBlocked = maxPriorCycles > 0 && cycleCount >= maxPriorCycles;
    const selected = budgetBlocked ? [] : this.autoDispatchPlan(task, opts.maxDispatch ?? 2, { now: opts.now });
    if (budgetBlocked) decisions.push({ action: 'cycle_budget_exhausted', maxCycles: maxPriorCycles });
    const scores = allScored.slice(0, 25).map((x) => ({ nodeId: x.node.id, title: x.node.title, score: x.score, reason: x.reason, rationale: x.rationale, specialist: x.node.specialist, status: x.node.status, expectedImpact: x.expectedImpact, novelty: x.novelty, cost: x.cost, dependenciesSatisfied: x.dependenciesSatisfied, blockedBy: x.blockedBy }));
    for (const s of selected) decisions.push({ action: 'select_dispatch', nodeId: s.node.id, specialist: s.node.specialist, score: s.score, rationale: s.rationale });
    const summary = `[${trigger}] round ${cycleCount + 1}: ${allScored.length} open candidate(s), ${recovered.length} lease(s) recovered, ${generated.length} node(s) generated, ${selected.length} selected for dispatch${budgetBlocked ? ' (cycle budget exhausted)' : ''}.` + (allScored[0] ? ` Top: ${allScored[0].node.title} (score ${allScored[0].score}).` : '');
    const mode = opts.mode ?? 'deterministic';
    let cycleId: string | undefined;
    try {
      const cycle = this.deps.plannerCycles?.create({ taskId: task.id, trigger, mode, model: opts.model ?? '', promptVersionId: opts.promptVersionId ?? null, summary, decisions, selected: selected.map((s) => ({ nodeId: s.node.id, title: s.node.title, specialist: s.node.specialist, score: s.score, rationale: s.rationale })), scores, tokensIn: opts.tokensIn ?? 0, tokensOut: opts.tokensOut ?? 0, cost: opts.cost ?? 0, durationMs: Date.now() - started });
      cycleId = cycle?.id;
    } catch { /* cycle ledger best effort */ }
    return { round: cycleCount + 1, trigger, mode, summary, selected, scores: allScored.slice(0, 25), decisions, generated, recovered, cycleId };
  }
}
