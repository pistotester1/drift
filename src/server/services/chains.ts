import type { Chain, Finding, Task } from '../../shared/types.js';
import { ChainRepo } from '../repositories/chains.js';
import { FindingRepo } from '../repositories/findings.js';
import { nowIso } from '../crypto.js';

function hostOf(endpoint: string): string {
  try { return new URL(endpoint).host; } catch { try { return new URL(endpoint, 'http://local').host; } catch { return endpoint.split('/')[0] ?? ''; } }
}

interface ChainRule { id: string; title: string; from: RegExp; to: RegExp; relation: string; combinedImpact: string; severity: 'critical' | 'high' | 'medium'; hypothesis: (a: Finding, b: Finding) => string; prerequisites: (a: Finding, b: Finding) => string[]; }

const CHAIN_RULES: ChainRule[] = [
  { id: 'leak-to-takeover', title: 'Disclosed secret/token enables identity or object takeover', from: /info_disclosure|ssrf|open_redirect|oauth|session/, to: /auth|session|jwt|oauth|idor|bola|privilege_escalation|account/, relation: 'discloses-prerequisite', combinedImpact: 'Disclosed credential/token/session material may enable unauthorized account or object access beyond the individual disclosure.', severity: 'critical',
    hypothesis: (a, b) => `Finding ${a.id} (${a.category}) may expose a token, credential or redirectable secret that satisfies a prerequisite for finding ${b.id} (${b.category}) to cross an identity/authorization boundary.`,
    prerequisites: (a, b) => [`Finding ${a.id} must expose a usable secret/session/token or redirect primitive`, `Finding ${b.id} consumes that secret/session or trusts the redirected context`, 'Attacker can reach both endpoints with the same target/tenant context'] },
  { id: 'ssrf-to-internal', title: 'SSRF reaches internal authorized API and combines with internal access flaw', from: /ssrf/, to: /info_disclosure|auth|authz|idor|bola|api|business_logic/, relation: 'enables-internal-request', combinedImpact: 'Server-side request forgery provides network position to reach an internal endpoint whose own weakness yields sensitive access.', severity: 'critical',
    hypothesis: (a, b) => `Finding ${a.id} (SSRF) may provide internal request capability to reach the resource affected by finding ${b.id} (${b.category}), producing internal data/action access not reachable externally.`,
    prerequisites: (a, b) => [`Finding ${a.id} can reach the internal host/path relevant to ${b.id} within scope`, `Finding ${b.id} is reachable from the SSRF context and yields additional sensitive impact`, 'Combined sequence tested without scanning unrelated internal systems'] },
  { id: 'xss-to-session-action', title: 'Script execution enables session or state-changing abuse', from: /xss/, to: /csrf|session|auth|business_logic|privilege_escalation/, relation: 'executes-in-victim-context', combinedImpact: 'Script execution in the victim origin can perform authenticated actions or access session-bound data relevant to the second finding.', severity: 'high',
    hypothesis: (a, b) => `Finding ${a.id} (XSS) executes in the application origin and may satisfy the victim-context prerequisite for finding ${b.id} (${b.category}), turning a client-side execution into unauthorized state/data impact.`,
    prerequisites: (a, b) => [`Finding ${a.id} proves executable XSS in the origin used by ${b.id}`, `A victim/test user with relevant session/role can be induced to load it`, 'Second action/data impact is unauthorized beyond self-XSS'] },
  { id: 'csrf-to-state-change', title: 'CSRF enables high-impact workflow/authorization change', from: /csrf/, to: /business_logic|authz|privilege_escalation|tenant_isolation|bola/, relation: 'triggers-state-change', combinedImpact: 'Cross-site request forgery can trigger an otherwise authorized state change with security impact identified by the second finding.', severity: 'high',
    hypothesis: (a, b) => `Finding ${a.id} (CSRF) may trigger the sensitive state transition described by finding ${b.id} (${b.category}) using the victim's session.`,
    prerequisites: (a, b) => [`Finding ${a.id} proves the state-changing request lacks effective CSRF protection`, `Finding ${b.id} describes a sensitive transition reachable by that request`, 'Victim session/role has the privilege targeted'] },
  { id: 'redirect-to-token-theft', title: 'Open redirect leaks OAuth/auth token', from: /open_redirect/, to: /oauth|auth|session|jwt/, relation: 'redirects-token', combinedImpact: 'Open redirect may deliver authorization codes/tokens to attacker-controlled destination, enabling account takeover.', severity: 'high',
    hypothesis: (a, b) => `Finding ${a.id} (open redirect) may redirect an OAuth/auth flow from finding ${b.id} (${b.category}) to an attacker destination and leak codes/tokens.`,
    prerequisites: (a, b) => [`Finding ${a.id} allows external redirect from the auth/OAuth callback path`, `Finding ${b.id} uses redirect/callback flow with token/code in URL or weak redirect_uri binding`, 'No PKCE/state binding prevents code redemption by attacker'] },
  { id: 'object-to-privilege', title: 'Object-level access combines with privilege/business logic change', from: /idor|bola|tenant_isolation/, to: /privilege_escalation|business_logic|bfla|authz/, relation: 'crosses-object-boundary', combinedImpact: 'Object-level access plus privileged/business-logic weakness may escalate to cross-tenant control or high-impact state change.', severity: 'critical',
    hypothesis: (a, b) => `Finding ${a.id} (${a.category}) exposes another object/tenant context that may enable the privilege or business-state change in finding ${b.id} (${b.category}).`,
    prerequisites: (a, b) => [`Finding ${a.id} exposes a sensitive object/identifier/tenant context`, `Finding ${b.id} accepts that object/identity and yields privilege/state change`, 'Combined state effect demonstrated with test accounts'] },
];

/** Heuristic chain proposal engine. Proposals are never findings; only independent fresh-evidence chain verification can set status=verified. */
export class ChainEngine {
  constructor(private readonly deps: { chains: ChainRepo; findings: FindingRepo }) {}

  propose(task: Task): Chain[] {
    const promoted = this.deps.findings.list({ taskId: task.id, lifecycle: 'promoted', limit: 200 }).map((f) => this.deps.findings.get(f.id) ?? f);
    if (promoted.length < 2) return [];
    const existing = this.deps.chains.list({ taskId: task.id, limit: 200 });
    const created: Chain[] = [];
    const seen = new Set<string>();
    for (const c of existing) {
      const comps = c.componentFindingIds.slice().sort().join('|');
      for (const rule of CHAIN_RULES) if (c.title.startsWith(rule.title + ':') || c.title === rule.title) seen.add(comps + '|' + rule.id);
    }
    for (const rule of CHAIN_RULES) {
      for (const a of promoted) {
        if (!rule.from.test(a.category)) continue;
        for (const b of promoted) {
          if (a.id === b.id || !rule.to.test(b.category)) continue;
          // Require shared host or same task target context; avoid combining findings on unrelated hosts.
          const ha = hostOf(a.endpoint); const hb = hostOf(b.endpoint);
          if (ha && hb && ha !== hb) continue;
          // Require both findings have strong evidence and scope/policy; avoid chains from weak info-only without concrete disclosure.
          if (!a.evidence.length || !b.evidence.length) continue;
          const seq = [a.id, b.id].sort().join('|');
          const key = seq + '|' + rule.id;
          if (seen.has(key)) continue;
          seen.add(key);
          const steps = [
            { findingId: a.id, method: a.method, url: a.endpoint, note: `Step 1 (${a.category}): establish component capability` },
            { findingId: b.id, method: b.method, url: b.endpoint, note: `Step 2 (${b.category}): use prerequisite from ${a.id} to demonstrate combined impact` },
          ];
          const chain = this.deps.chains.create({
            taskId: task.id, projectId: task.projectId, title: `${rule.title}: ${a.title} → ${b.title}`.slice(0, 240), description: `Component findings: ${a.id} (${a.category}), ${b.id} (${b.category}).`,
            hypothesis: rule.hypothesis(a, b), severity: rule.severity, confidence: 'low', combinedImpact: rule.combinedImpact,
            prerequisites: rule.prerequisites(a, b), sequence: steps, testSteps: steps.map((s) => ({ method: s.method, url: s.url, note: s.note })), componentFindingIds: [a.id, b.id], status: 'proposed',
          });
          created.push(chain);
          break;
        }
      }
    }
    return created;
  }

  graph(taskId: string): { nodes: Array<{ findingId: string; title: string; category: string; severity: string; endpoint: string }>; edges: Array<{ from: string; to: string; relation: string }>; chains: Chain[] } {
    const findings = this.deps.findings.list({ taskId, lifecycle: 'promoted', limit: 200 });
    const chains = this.deps.chains.list({ taskId, limit: 200 });
    const edges: Array<{ from: string; to: string; relation: string }> = [];
    for (const c of chains) {
      for (const fid of c.componentFindingIds) {
        edges.push({ from: c.id, to: fid, relation: c.status === 'verified' ? 'verified-chain-component' : 'proposed-chain-component' });
      }
    }
    for (const a of findings) for (const b of findings) {
      if (a.id >= b.id) continue;
      if (hostOf(a.endpoint) && hostOf(a.endpoint) === hostOf(b.endpoint)) edges.push({ from: a.id, to: b.id, relation: 'shared-origin' });
    }
    return { nodes: findings.map((f) => ({ findingId: f.id, title: f.title, category: f.category, severity: f.severity, endpoint: f.endpoint })), edges, chains };
  }
}
