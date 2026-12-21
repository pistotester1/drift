import type { Chain, Finding, Severity, Task } from '../../shared/types.js';
import { ChainRepo } from '../repositories/chains.js';
import { FindingRepo } from '../repositories/findings.js';

function hostOf(endpoint: string): string {
  try { return new URL(endpoint).host; } catch { try { return new URL(endpoint, 'http://local').host; } catch { return endpoint.split('/')[0] ?? ''; } }
}
function pathOf(endpoint: string): string {
  try { return new URL(endpoint, 'http://local').pathname.replace(/\/\d+(?=\/|$)/g, '/:id').replace(/\/[a-f0-9-]{8,}(?=\/|$)/gi, '/:id'); } catch { return endpoint.split('?')[0] ?? endpoint; }
}
function basePath(path: string): string {
  const parts = path.split('/').filter(Boolean);
  return '/' + parts.slice(0, Math.min(parts.length, 2)).join('/');
}

interface ChainRelation {
  id: string;
  title: string;
  from: RegExp;
  to: RegExp;
  relation: string;
  relationClass: 'trust' | 'flow' | 'identity' | 'asset' | 'application';
  weight: number;
  combinedImpact: string;
  severity: Severity;
  hypothesis: (a: Finding, b: Finding) => string;
  prerequisites: (a: Finding, b: Finding) => string[];
}

/** Directed application/trust/asset/identity/flow relations between vulnerability classes. */
const CHAIN_RELATIONS: ChainRelation[] = [
  { id: 'leak-to-takeover', title: 'Disclosed secret/token enables identity or object takeover', from: /info_disclosure|ssrf|open_redirect|oauth|session/, to: /auth|session|jwt|oauth|idor|bola|privilege_escalation|account/, relation: 'discloses-prerequisite', relationClass: 'identity', weight: 14, combinedImpact: 'Disclosed credential/token/session material may enable unauthorized account or object access beyond the individual disclosure.', severity: 'critical',
    hypothesis: (a, b) => `Finding ${a.id} (${a.category}) may expose a token, credential or redirectable secret that satisfies a prerequisite for finding ${b.id} (${b.category}) to cross an identity/authorization boundary.`,
    prerequisites: (a, b) => [`Finding ${a.id} must expose a usable secret/session/token or redirect primitive`, `Finding ${b.id} consumes that secret/session or trusts the redirected context`, 'Attacker can reach both endpoints with the same target/tenant context'] },
  { id: 'ssrf-to-internal', title: 'SSRF reaches internal authorized API and combines with internal access flaw', from: /ssrf/, to: /info_disclosure|auth|authz|idor|bola|api|business_logic/, relation: 'enables-internal-request', relationClass: 'trust', weight: 15, combinedImpact: 'Server-side request forgery provides network position to reach an internal endpoint whose own weakness yields sensitive access.', severity: 'critical',
    hypothesis: (a, b) => `Finding ${a.id} (SSRF) may provide internal request capability to reach the resource affected by finding ${b.id} (${b.category}), producing internal data/action access not reachable externally.`,
    prerequisites: (a, b) => [`Finding ${a.id} can reach the internal host/path relevant to ${b.id} within scope`, `Finding ${b.id} is reachable from the SSRF context and yields additional sensitive impact`, 'Combined sequence tested without scanning unrelated internal systems'] },
  { id: 'xss-to-session-action', title: 'Script execution enables session or state-changing abuse', from: /xss/, to: /csrf|session|auth|business_logic|privilege_escalation|oauth/, relation: 'executes-in-victim-context', relationClass: 'trust', weight: 10, combinedImpact: 'Script execution in the victim origin can perform authenticated actions or access session-bound data relevant to the second finding.', severity: 'high',
    hypothesis: (a, b) => `Finding ${a.id} (XSS) executes in the application origin and may satisfy the victim-context prerequisite for finding ${b.id} (${b.category}), turning a client-side execution into unauthorized state/data impact.`,
    prerequisites: (a, b) => [`Finding ${a.id} proves executable XSS in the origin used by ${b.id}`, `A victim/test user with relevant session/role can be induced to load it`, 'Second action/data impact is unauthorized beyond self-XSS'] },
  { id: 'csrf-to-state-change', title: 'CSRF enables high-impact workflow/authorization change', from: /csrf/, to: /business_logic|authz|privilege_escalation|tenant_isolation|bola|mass_assignment/, relation: 'triggers-state-change', relationClass: 'flow', weight: 9, combinedImpact: 'Cross-site request forgery can trigger an otherwise authorized state change with security impact identified by the second finding.', severity: 'high',
    hypothesis: (a, b) => `Finding ${a.id} (CSRF) may trigger the sensitive state transition described by finding ${b.id} (${b.category}) using the victim's session.`,
    prerequisites: (a, b) => [`Finding ${a.id} proves the state-changing request lacks effective CSRF protection`, `Finding ${b.id} describes a sensitive transition reachable by that request`, 'Victim session/role has the privilege targeted'] },
  { id: 'redirect-to-token-theft', title: 'Open redirect leaks OAuth/auth token', from: /open_redirect/, to: /oauth|auth|session|jwt/, relation: 'redirects-token', relationClass: 'trust', weight: 10, combinedImpact: 'Open redirect may deliver authorization codes/tokens to attacker-controlled destination, enabling account takeover.', severity: 'high',
    hypothesis: (a, b) => `Finding ${a.id} (open redirect) may redirect an OAuth/auth flow from finding ${b.id} (${b.category}) to an attacker destination and leak codes/tokens.`,
    prerequisites: (a, b) => [`Finding ${a.id} allows external redirect from the auth/OAuth callback path`, `Finding ${b.id} uses redirect/callback flow with token/code in URL or weak redirect_uri binding`, 'No PKCE/state binding prevents code redemption by attacker'] },
  { id: 'object-to-privilege', title: 'Object-level access combines with privilege/business logic change', from: /idor|bola|tenant_isolation/, to: /privilege_escalation|business_logic|bfla|authz|mass_assignment/, relation: 'crosses-object-boundary', relationClass: 'flow', weight: 11, combinedImpact: 'Object-level access plus privileged/business-logic weakness may escalate to cross-tenant control or high-impact state change.', severity: 'critical',
    hypothesis: (a, b) => `Finding ${a.id} (${a.category}) exposes another object/tenant context that may enable the privilege or business-state change in finding ${b.id} (${b.category}).`,
    prerequisites: (a, b) => [`Finding ${a.id} exposes a sensitive object/identifier/tenant context`, `Finding ${b.id} accepts that object/identity and yields privilege/state change`, 'Combined state effect demonstrated with test accounts'] },
  { id: 'info-to-authz-context', title: 'Information exposure reveals authorization context for protected action', from: /info_disclosure|api|security_misconfiguration/, to: /idor|bola|bfla|authz|tenant_isolation|privilege_escalation/, relation: 'reveals-authz-context', relationClass: 'application', weight: 7, combinedImpact: 'Exposed internal identifiers/roles/schema may supply the object or role context required to exercise the authorization flaw.', severity: 'high',
    hypothesis: (a, b) => `Finding ${a.id} (${a.category}) may leak identifiers, schema or role metadata that enables exploitation of the authorization boundary in finding ${b.id} (${b.category}).`,
    prerequisites: (a, b) => [`Finding ${a.id} discloses concrete internal identifiers/roles or object mapping`, `Finding ${b.id} requires that object/role context to cross an authorization boundary`, 'Combined impact demonstrated with dedicated test objects'] },
  { id: 'upload-to-execution-path', title: 'File handling weakness enables stored/executed content or sensitive file access', from: /file_upload|path_traversal|lfi|insecure_deserialization/, to: /xss|ssrf|command_injection|ssti|auth|session|info_disclosure/, relation: 'stores-or-reaches-content', relationClass: 'asset', weight: 8, combinedImpact: 'File/content handling weakness can place executable or sensitive content into a context used by the second weakness.', severity: 'high',
    hypothesis: (a, b) => `Finding ${a.id} (${a.category}) may provide file/content placement or retrieval capability that combines with finding ${b.id} (${b.category}) for greater execution or data impact.`,
    prerequisites: (a, b) => [`Finding ${a.id} allows controlled file/content placement or traversal`, `Finding ${b.id} consumes/reaches that content in a privileged context`, 'Combined path verified with harmless marker files/test data'] },
  { id: 'xss-to-oauth-session', title: 'Browser script execution exposes OAuth/session token', from: /xss/, to: /oauth|jwt|session/, relation: 'reads-origin-token', relationClass: 'identity', weight: 12, combinedImpact: 'Script execution can read/use session or OAuth material exposed in origin context and cross an identity boundary.', severity: 'critical',
    hypothesis: (a, b) => `Finding ${a.id} (XSS) may access token/session material relevant to finding ${b.id} (${b.category}) and enable identity compromise.`,
    prerequisites: (a, b) => [`Finding ${a.id} is executable in the origin holding the token/session used by ${b.id}`, `Token/session material is reachable or usable (non-HttpOnly, callback code, postMessage, etc.)`, 'Identity boundary crossing demonstrated with a dedicated test account'] },
];

const SEV_BASE: Record<Severity, number> = { critical: 82, high: 68, medium: 50, low: 32, info: 10 };

export interface FindingRelationEdge { from: string; to: string; relation: string; relationClass: string; rationale: string; weight: number; }

/** Build application/trust/asset/identity/flow relation edges among promoted findings. */
export function findingRelationshipGraph(findings: Finding[]): FindingRelationEdge[] {
  const edges: FindingRelationEdge[] = [];
  const seen = new Set<string>();
  const push = (from: string, to: string, relation: string, relationClass: string, rationale: string, weight: number) => {
    const key = `${from}|${to}|${relation}`;
    if (seen.has(key)) return; seen.add(key);
    edges.push({ from, to, relation, relationClass, rationale, weight });
  };
  for (const a of findings) {
    for (const b of findings) {
      if (a.id === b.id) continue;
      if (hostOf(a.endpoint) && hostOf(a.endpoint) === hostOf(b.endpoint)) {
        push(a.id, b.id, 'shared-origin', 'asset', `same origin ${hostOf(a.endpoint)}`, 4);
        const pa = pathOf(a.endpoint); const pb = pathOf(b.endpoint);
        if (pa === pb) push(a.id, b.id, 'shared-endpoint', 'asset', `same normalized endpoint path ${pa}`, 6);
        else if (basePath(pa) === basePath(pb)) push(a.id, b.id, 'related-endpoint', 'asset', `related application area ${basePath(pa)}`, 3);
      }
      if (a.parameter && b.parameter && a.parameter === b.parameter) push(a.id, b.id, 'shared-parameter', 'flow', `same parameter ${a.parameter}`, 4);
      for (const rel of CHAIN_RELATIONS) {
        if (rel.from.test(a.category) && rel.to.test(b.category)) {
          push(a.id, b.id, rel.relation, rel.relationClass, `${rel.title} (${rel.id})`, rel.weight);
        }
      }
    }
  }
  return edges;
}

interface PathCandidate { findings: Finding[]; relations: ChainRelation[]; edgeRationale: string[]; }

function scorePath(path: PathCandidate): { score: number; rationale: string[] } {
  const rationale: string[] = [];
  const maxSev = path.findings.reduce<number>((m, f) => Math.max(m, SEV_BASE[f.severity] ?? 40), 0);
  let score = maxSev;
  rationale.push(`max component severity ${path.findings.reduce((m, f) => (SEV_BASE[f.severity] > SEV_BASE[m.severity] ? f : m), path.findings[0]).severity} => base ${maxSev}`);
  for (const rel of path.relations) {
    score += Math.round(rel.weight * 0.7);
    rationale.push(`relation ${rel.relation} (${rel.relationClass}, ${rel.id}) +${Math.round(rel.weight * 0.7)}`);
  }
  const hosts = new Set(path.findings.map((f) => hostOf(f.endpoint)).filter(Boolean));
  const paths = new Set(path.findings.map((f) => basePath(pathOf(f.endpoint))));
  if (hosts.size === 1) { score += 8; rationale.push('components share one origin/asset +8'); }
  if (paths.size === 1) { score += 6; rationale.push('components share application area/flow +6'); }
  const params = new Set(path.findings.map((f) => f.parameter).filter(Boolean));
  if (params.size > 0 && params.size < path.findings.length) { score += 3; rationale.push('shared parameter flow +3'); }
  const evCount = path.findings.reduce((s, f) => s + f.evidence.length, 0);
  score += Math.min(8, evCount);
  rationale.push(`evidence items across components ${evCount} +${Math.min(8, evCount)}`);
  if (path.findings.length >= 3) { score += 7; rationale.push(`${path.findings.length}-step composed sequence +7`); }
  const confidences = path.findings.map((f) => f.confidence);
  if (confidences.every((c) => c === 'high')) { score += 4; rationale.push('all components high-confidence +4'); }
  return { score: Math.max(0, Math.min(100, score)), rationale };
}

/** Graph-based multi-step chain proposal engine. Proposals are never findings; only independent fresh-evidence verification sets status=verified. */
export class ChainEngine {
  constructor(private readonly deps: { chains: ChainRepo; findings: FindingRepo }) {}

  private existingKeys(taskId: string): Set<string> {
    const existing = this.deps.chains.list({ taskId, limit: 500 });
    const seen = new Set<string>();
    for (const c of existing) {
      const comps = c.componentFindingIds.slice().sort().join('|');
      const titleKey = c.title.split(':')[0] ?? c.title;
      seen.add(comps + '|' + titleKey);
      seen.add(comps + '|' + c.id);
      seen.add(comps + '|rules:' + (c.relations ?? []).map((r) => String(r.rule ?? '')).join('>'));
    }
    return seen;
  }

  propose(task: Task): Chain[] {
    const promoted = this.deps.findings.list({ taskId: task.id, lifecycle: 'promoted', limit: 200 }).map((f) => this.deps.findings.get(f.id) ?? f).filter((f) => f.evidence.length > 0);
    if (promoted.length < 2) return [];
    const seen = this.existingKeys(task.id);
    const created: Chain[] = [];
    const candidates: Array<{ path: PathCandidate; title: string; severity: Severity; combinedImpact: string }> = [];

    const addCandidate = (path: PathCandidate) => {
      const [first, ...rest] = path.findings;
      const last = rest[rest.length - 1];
      if (!first || !last) return;
      const key = path.findings.map((f) => f.id).sort().join('|') + '|rules:' + path.relations.map((r) => r.id).join('>');
      if (seen.has(key)) return;
      seen.add(key);
      const sevOrder: Severity[] = ['info', 'low', 'medium', 'high', 'critical'];
      const severity = path.relations.reduce<Severity>((max, r) => sevOrder.indexOf(r.severity) > sevOrder.indexOf(max) ? r.severity : max, 'medium');
      const combinedImpact = path.relations.length === 1
        ? path.relations[0].combinedImpact
        : `${path.relations.map((r) => r.combinedImpact.replace(/\.$/, '')).join('; then ')} (${path.findings.length}-step composed sequence).`;
      const title = (path.relations.length === 1 ? `${path.relations[0].title}: ${first.title} → ${last.title}` : `Multi-step chain (${path.relations.map((r) => r.id).join(' → ')}): ${path.findings.map((f) => f.category).join(' → ')}`).slice(0, 240);
      candidates.push({ path, title, severity, combinedImpact });
    };

    // Two-step directed relations.
    for (const a of promoted) {
      for (const b of promoted) {
        if (a.id === b.id) continue;
        // Require shared host when both have resolvable hosts (avoid unrelated target combination).
        const ha = hostOf(a.endpoint); const hb = hostOf(b.endpoint);
        if (ha && hb && ha !== hb) continue;
        for (const rel of CHAIN_RELATIONS) {
          if (!rel.from.test(a.category) || !rel.to.test(b.category)) continue;
          addCandidate({ findings: [a, b], relations: [rel], edgeRationale: [`${rel.title} (${rel.id}, ${rel.relationClass})`] });
        }
      }
    }
    // Multi-step composition (3-4 nodes) through compatible relations, bounded to avoid combinatorial explosion.
    const outgoing = (f: Finding) => CHAIN_RELATIONS.filter((r) => r.from.test(f.category));
    const visit = (path: Finding[], rels: ChainRelation[], depth: number, maxDepth: number) => {
      if (depth >= 3 || depth >= maxDepth) return;
      const last = path[path.length - 1];
      for (const next of promoted) {
        if (path.some((p) => p.id === next.id)) continue;
        if (hostOf(last.endpoint) && hostOf(next.endpoint) && hostOf(last.endpoint) !== hostOf(next.endpoint)) continue;
        for (const rel of CHAIN_RELATIONS) {
          if (!rel.from.test(last.category) || !rel.to.test(next.category)) continue;
          // Require distinct category transitions for multi-step depth to avoid noisy repeated-class loops.
          if (path.some((p) => p.category === next.category)) continue;
          const nextPath = [...path, next]; const nextRels = [...rels, rel];
          addCandidate({ findings: nextPath, relations: nextRels, edgeRationale: nextRels.map((r) => r.title) });
          visit(nextPath, nextRels, depth + 1, maxDepth);
        }
      }
    };
    if (promoted.length >= 3) {
      for (const a of promoted) visit([a], [], 0, 3);
    }
    // Rank candidates; keep highest-value unique chains (cap 24 per cycle).
    const ranked = candidates.map((c) => ({ c, ...scorePath(c.path) })).sort((x, y) => y.score - x.score || y.c.path.findings.length - x.c.path.findings.length).slice(0, 24);
    for (const { c, score, rationale } of ranked) {
      const fids = c.path.findings.map((f) => f.id);
      const relations = c.path.relations.map((r, i) => ({
        fromFindingId: fids[i], toFindingId: fids[i + 1], relation: r.relation, relationClass: r.relationClass, rule: r.id, weight: r.weight,
        rationale: r.hypothesis(c.path.findings[i]!, c.path.findings[i + 1]!),
      }));
      const prerequisites = c.path.relations.flatMap((r, i) => r.prerequisites(c.path.findings[i]!, c.path.findings[i + 1]!).map((p) => `[${r.id}] ${p}`));
      const steps = c.path.findings.map((f, i) => ({ findingId: f.id, method: f.method, url: f.endpoint, note: `Step ${i + 1} (${f.category}): ${i === 0 ? 'establish component capability' : `use prerequisite from ${c.path.findings[i - 1]!.id} to advance combined impact`}` }));
      const chain = this.deps.chains.create({
        taskId: task.id, projectId: task.projectId, title: c.title, description: `Component findings (ranked sequence): ${c.path.findings.map((f) => `${f.id} (${f.category})`).join(' → ')}. Relations: ${c.path.relations.map((r) => `${r.relation}[${r.relationClass}]`).join(', ')}.`,
        hypothesis: c.path.relations.map((r, i) => r.hypothesis(c.path.findings[i]!, c.path.findings[i + 1]!)).join(' Then '),
        severity: c.severity, confidence: 'low', combinedImpact: c.combinedImpact,
        prerequisites, sequence: steps, testSteps: steps.map((s) => ({ method: s.method, url: s.url, note: s.note })),
        componentFindingIds: fids, status: 'proposed', rankScore: score, rationale, relations,
      });
      created.push(chain);
    }
    return created;
  }

  graph(taskId: string): { nodes: Array<{ findingId: string; title: string; category: string; severity: string; endpoint: string; parameter: string; evidenceCount: number }>; edges: Array<{ from: string; to: string; relation: string; relationClass?: string; rationale?: string; weight?: number }>; chains: Chain[] } {
    const findings = this.deps.findings.list({ taskId, lifecycle: 'promoted', limit: 200 });
    const chains = this.deps.chains.list({ taskId, limit: 200 });
    const edges: Array<{ from: string; to: string; relation: string; relationClass?: string; rationale?: string; weight?: number }> = [];
    for (const e of findingRelationshipGraph(findings)) edges.push({ from: e.from, to: e.to, relation: e.relation, relationClass: e.relationClass, rationale: e.rationale, weight: e.weight });
    for (const c of chains) {
      for (const fid of c.componentFindingIds) edges.push({ from: c.id, to: fid, relation: c.status === 'verified' ? 'verified-chain-component' : 'proposed-chain-component' });
      for (const r of c.relations ?? []) edges.push({ from: c.id, to: String(r.fromFindingId ?? ''), relation: `chain-relation:${String(r.relation ?? '')}`, relationClass: String(r.relationClass ?? '') });
    }
    return { nodes: findings.map((f) => ({ findingId: f.id, title: f.title, category: f.category, severity: f.severity, endpoint: f.endpoint, parameter: f.parameter ?? '', evidenceCount: f.evidence.length })), edges, chains };
  }
}
