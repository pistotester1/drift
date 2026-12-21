import type { Asset, ExplorationNode, Finding, Task } from '../../shared/types.js';
import { ExplorationRepo } from '../repositories/exploration.js';
import { CoverageRepo } from '../repositories/coverage.js';
import { AssetRepo } from '../repositories/assets.js';
import { FindingRepo } from '../repositories/findings.js';
import { KnowledgeRepo } from '../repositories/knowledge.js';
import { CollabRepo } from '../repositories/collab.js';
import { recommendSkills } from '../catalog.js';

export interface PlannerDeps {
  exploration: ExplorationRepo;
  coverage: CoverageRepo;
  assets: AssetRepo;
  findings: FindingRepo;
  knowledge: KnowledgeRepo;
  collab: CollabRepo;
}

export interface PlannerFrontierItem {
  node: ExplorationNode;
  score: number;
  reason: string;
  assignment?: string;
}

function inferSpecialist(vulnClass: string, endpoint: string): string {
  const ep = endpoint.toLowerCase();
  const vc = vulnClass.toLowerCase();
  if (/authn|auth$|session|jwt|oauth/.test(vc) || /login|logout|signin|signup|register|reset|forgot|mfa|otp|oauth|token|session/.test(ep)) return 'auth';
  if (/authz|idor|bola|bfla|tenant/.test(vc) || /\/api\/.*\/(?:users?|orders?|accounts?|profiles?|projects?|orgs?|tenants?|docs?|items?)\b|\/users?\/\d|\/orders?\/\d/.test(ep)) return 'authz';
  if (/business_logic|race/.test(vc) || /checkout|payment|order|cart|coupon|redeem|refund|invite|subscription|transfer|approval|workflow/.test(ep)) return 'business-logic';
  if (/xss|sqli|nosqli|ssti|command|xxe|ssrf|traversal|lfi|injection/.test(vc) || /search|query|filter|download|upload|fetch|render|template|preview/.test(ep)) return 'injection';
  if (/graphql/.test(ep)) return 'api';
  if (/\/api\//.test(ep)) return 'api';
  if (/recon|asset/.test(vc)) return 'recon';
  return 'web';
}

function inferVulnClass(missing: string): string {
  const m: Record<string, string> = { authn: 'authn', authz: 'authz', injection: 'injection', xss: 'xss', ssrf: 'ssrf', business_logic: 'business_logic' };
  return m[missing] ?? missing;
}

/** Persistent exploration graph + coverage frontier planner. Deterministic, budget-aware and context-driven. */
export class PlannerService {
  constructor(private readonly deps: PlannerDeps) {}

  targetProfile(task: Task): { technologies: string[]; architecture: string[]; authTypes: string[]; identities: string[]; endpoints: string[]; apiTypes: string[] } {
    const assets = this.deps.assets.list({ projectId: task.projectId, limit: 1000 });
    const technologies = [...new Set(assets.filter((a) => a.type === 'technology').map((a) => a.value))].slice(0, 40);
    const endpoints = [...new Set(assets.filter((a) => a.type === 'endpoint').map((a) => a.value))].slice(0, 80);
    const authHints = new Set<string>();
    for (const a of assets) {
      const meta = a.metadata ?? {};
      for (const h of (meta.authHints as string[] | undefined) ?? []) if (h) authHints.add(String(h));
      if (typeof meta.authForm === 'boolean' && meta.authForm) authHints.add('form-login');
    }
    const knowledge = this.deps.knowledge.list({ projectId: task.projectId, limit: 200 });
    for (const k of knowledge) {
      if (k.category === 'auth' || /auth|oauth|jwt|sso|session/i.test(k.title + k.content)) {
        const m = (k.content + ' ' + k.title).match(/oauth2?|oidc|jwt|saml|sso|form[- ]login|basic auth|api key|bearer|cookie session/gi) ?? [];
        for (const x of m) authHints.add(x.toLowerCase());
      }
    }
    const cov = this.deps.coverage.list(task.id, { limit: 1000 });
    const identities = [...new Set(cov.map((c) => c.identity).filter((x) => x && x !== 'default' && x !== 'verifier'))].slice(0, 12);
    const architecture = new Set<string>();
    if (endpoints.some((e) => /\/api\//.test(e))) architecture.add('REST/HTTP API');
    if (endpoints.some((e) => /\/graphql/.test(e))) architecture.add('GraphQL API');
    if (endpoints.some((e) => /\/oauth|\/login|\/auth/.test(e))) architecture.add('authenticated web/API application');
    if (technologies.some((t) => /graphql/i.test(t))) architecture.add('GraphQL');
    if (technologies.some((t) => /react|vue|angular|next|vite|spa/i.test(t))) architecture.add('SPA frontend');
    return { technologies, architecture: [...architecture], authTypes: [...authHints], identities, endpoints, apiTypes: architecture.has('GraphQL API') ? ['GraphQL'] : architecture.has('REST/HTTP API') ? ['REST'] : [] };
  }

  seed(task: Task): ExplorationNode[] {
    const existing = this.deps.exploration.list(task.id, { limit: 1000 });
    const has = (title: string, target: string) => existing.some((n) => n.title === title && n.target === target);
    for (const lc of existing) if (lc.status === 'open' && lc.kind === 'coverage_gap') { /* keep */ }
    const createdNodes: ExplorationNode[] = [];
    let created = 0;
    // High-value coverage frontiers from actual mapped endpoints.
    const frontier = this.deps.coverage.intelligenceFrontier(task.id);
    for (const gap of frontier) {
      if (created >= 12) break;
      if (gap.priority > 2) continue;
      const classes = gap.missingClasses.slice(0, 3);
      const specialist = inferSpecialist('', gap.endpoint);
      const title = `${gap.method} ${gap.endpoint}: ${classes.map(inferVulnClass).join(', ')}`;
      if (has(title, gap.endpoint)) continue;
      const node = this.deps.exploration.create({
        taskId: task.id, kind: 'coverage_gap', title, description: `${gap.reason}. Test meaningful ${classes.join(', ')} hypotheses on this endpoint using baseline/negative controls before claiming coverage.`,
        priority: gap.priority, target: gap.endpoint, vulnClass: classes[0] ?? '', specialist,
        skillNames: recommendSkills({ roleId: specialist, categories: classes, endpoints: [gap.endpoint], profile: task.profile, limit: 5 }),
        expectedEvidence: 'Fresh Traffic-ID/Artifact-ID demonstrating a concrete security impact with negative control; otherwise record negative coverage.',
        metadata: { method: gap.method, missingClasses: gap.missingClasses, testedClasses: gap.testedClasses, route: 'api_or_web' }, createdBy: 'planner',
      });
      existing.push(node); createdNodes.push(node); created++;
    }
    // High-value auth/API surface assets not yet in coverage.
    const assets = this.deps.assets.list({ projectId: task.projectId, type: 'endpoint', limit: 300 });
    for (const a of assets) {
      if (created >= 18) break;
      const ep = a.value.toLowerCase();
      if (!/\/api\/|graphql|login|oauth|auth|admin|account|invite|checkout|payment|order|user|tenant/.test(ep)) continue;
      let path = a.value; try { path = new URL(a.value).pathname; } catch { /* keep */ }
      const hasCoverage = this.deps.coverage.list(task.id, { endpoint: path, limit: 1 }).length > 0;
      if (hasCoverage) continue;
      const specialist = inferSpecialist('', path);
      const title = `Map and test ${path} (${specialist})`;
      if (has(title, a.value)) continue;
      const node = this.deps.exploration.create({
        taskId: task.id, kind: 'asset_investigation', title, description: `High-value observed endpoint discovered at ${a.value}. Determine auth/role context, inputs and test plausible ${specialist} weaknesses with controls.`,
        priority: /admin|tenant|billing|payment|invite|role/.test(ep) ? 1 : 2, target: a.value, specialist,
        skillNames: recommendSkills({ roleId: specialist, endpoints: [a.value], profile: task.profile, limit: 5 }),
        expectedEvidence: 'Traffic evidence of behavior/hypothesis outcome and coverage cell; candidate only with reproducible impact.', metadata: { assetId: a.id }, createdBy: 'planner',
      });
      existing.push(node); createdNodes.push(node); created++;
    }
    // Open findings? Add review hypothesis for chains if multiple confirmed findings exist.
    const findings = this.deps.findings.list({ taskId: task.id, limit: 200 });
    if (findings.filter((f) => f.verificationStatus === 'confirmed').length >= 2) {
      const title = 'Analyze relationships among verified findings';
      if (!has(title, task.id)) {
        createdNodes.push(this.deps.exploration.create({ taskId: task.id, kind: 'chain_hypothesis', title, description: 'Multiple verified findings exist; inspect prerequisites/trust boundaries for possible real attack chain.', priority: 2, target: task.id, specialist: 'chain-analyst', skillNames: ['chain-analysis', 'verification'], expectedEvidence: 'Chain verification with fresh evidence; reject unrelated combinations.', metadata: {}, createdBy: 'planner' }));
        created++;
      }
    }
    return createdNodes;
  }

  frontier(task: Task, opts: { seed?: boolean } = {}): PlannerFrontierItem[] {
    if (opts.seed) this.seed(task);
    const nodes = this.deps.exploration.frontier(task.id, 30);
    const profile = this.targetProfile(task);
    const tech = profile.technologies.join(' ').toLowerCase();
    return nodes.map((node) => {
      let score = (4 - node.priority) * 10;
      const reasons: string[] = [];
      if (node.status === 'in_progress') { score += 2; reasons.push('in progress'); }
      if (/\/api\/|graphql|auth|login|oauth|token|session|admin|tenant|payment|checkout|invite|role/.test(node.target.toLowerCase())) { score += 8; reasons.push('high-value auth/API/business surface'); }
      if (node.kind === 'chain_hypothesis') { score += 8; reasons.push('verified findings may compose into higher impact'); }
      if (node.vulnClass && tech && ((node.vulnClass === 'xss' && /react|vue|angular|spa/.test(tech)) || (node.vulnClass === 'sqli' && /sql|mysql|postgres|prisma|sequelize/.test(tech)))) { score += 5; reasons.push('matches observed technology'); }
      if (node.priority === 1) reasons.push('planner priority 1');
      if (this.deps.collab.list(task.id, { limit: 30 }).some((m) => m.refs?.nodeId === node.id)) { score += 3; reasons.push('worker discussed'); }
      return { node, score, reason: reasons.join('; ') || 'open hypothesis', assignment: `Investigate exploration node ${node.id}: ${node.title}. Target: ${node.target || 'see scope'}${node.description ? `. ${node.description}` : ''}. Load playbooks: ${node.skillNames.join(', ') || 'relevant'}. Expected evidence: ${node.expectedEvidence || 'reproducible impact with control'}. Save only evidence-backed candidates and record coverage/collab.` };
    }).sort((a, b) => b.score - a.score || a.node.priority - b.node.priority || b.node.updatedAt.localeCompare(a.node.updatedAt));
  }

  graphSummary(task: Task): string {
    const graph = this.deps.exploration.graph(task.id);
    const open = graph.nodes.filter((n) => n.status === 'open' || n.status === 'in_progress');
    const done = graph.nodes.filter((n) => n.status === 'done').length;
    const dead = graph.nodes.filter((n) => n.status === 'dead' || n.status === 'blocked').length;
    const top = this.frontier(task).slice(0, 8);
    return [`Exploration graph: ${graph.nodes.length} nodes (${open.length} open, ${done} done, ${dead} dead/blocked), ${graph.edges.length} edges.`, ...top.map((x) => `- [score ${x.score}] ${x.node.id} [P${x.node.priority}/${x.node.status}] ${x.node.title}${x.node.target ? ` @ ${x.node.target}` : ''} (${x.node.specialist || 'lead'}): ${x.reason}`)].join('\n');
  }

  autoDispatchPlan(task: Task, max = 2): PlannerFrontierItem[] {
    return this.frontier(task, { seed: true }).filter((x) => x.node.kind !== 'chain_hypothesis' && x.node.specialist && x.node.specialist !== 'planner' && x.score >= 12).slice(0, max);
  }
}
