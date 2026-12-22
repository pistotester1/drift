import type { Chain, Finding, Severity, Task } from '../../shared/types.js';
import { ChainRepo } from '../repositories/chains.js';
import { FindingRepo } from '../repositories/findings.js';
import type { AssetRepo } from '../repositories/assets.js';
import type { CoverageRepo } from '../repositories/coverage.js';
import type { KnowledgeRepo } from '../repositories/knowledge.js';
import type { AnalysisCacheRepo } from '../repositories/analysis-cache.js';
import { sha256 } from '../crypto.js';
import { buildCompleteness, capabilityPairCompatible, capabilitySummary, type AnalysisCompleteness, type FindingCapabilityProfile } from './capabilities.js';

function hostOf(endpoint: string): string {
  try { return new URL(endpoint).host; } catch { try { return new URL(endpoint, 'http://local').host; } catch { return endpoint.split('/')[0] ?? ''; } }
}
function hostnameOf(endpoint: string): string {
  try { return new URL(endpoint, 'http://local').hostname.toLowerCase(); } catch { return hostOf(endpoint).split(':')[0]!.toLowerCase(); }
}
function originOf(endpoint: string): string {
  try { return new URL(endpoint, 'http://local').origin.toLowerCase(); } catch { return ''; }
}
function pathOf(endpoint: string): string {
  try { return new URL(endpoint, 'http://local').pathname.replace(/\/+$/, '').replace(/\/\d+(?=\/|$)/g, '/:id').replace(/\/[a-f0-9-]{8,}(?=\/|$)/gi, '/:id') || '/'; } catch { return endpoint.split('?')[0] ?? endpoint; }
}
function rawPathOf(endpoint: string): string {
  try { return new URL(endpoint, 'http://local').pathname.replace(/\/+$/, '') || '/'; } catch { return endpoint.split('?')[0]?.replace(/\/+$/, '') || '/'; }
}
function basePath(path: string): string {
  const parts = path.split('/').filter(Boolean);
  return '/' + parts.slice(0, Math.min(parts.length, 2)).join('/');
}
function registrableDomain(hostname: string): string {
  const h = hostname.toLowerCase().replace(/^www\./, '');
  if (!h || h === 'localhost' || /^\d{1,3}(\.\d{1,3}){3}$/.test(h) || h.includes(':')) return h;
  const parts = h.split('.');
  if (parts.length <= 2) return h;
  const multi = new Set(['co.uk', 'org.uk', 'ac.uk', 'gov.uk', 'com.au', 'net.au', 'org.au', 'co.jp', 'ne.jp', 'com.br', 'com.cn', 'co.in']);
  const last2 = parts.slice(-2).join('.');
  return multi.has(last2) ? parts.slice(-3).join('.') : last2;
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

export interface ChainGrounding {
  kind: string;
  label: string;
  weight: number;
  concrete: boolean;
  detail: string;
}

export interface FindingRelationEdge {
  from: string;
  to: string;
  relation: string;
  relationClass: string;
  rationale: string;
  weight: number;
  grounds?: ChainGrounding[];
}

export interface RelationshipContext {
  assets?: ReturnType<AssetRepo['list']>;
  assetEdges?: ReturnType<AssetRepo['edges']>;
  coverage?: ReturnType<CoverageRepo['list']>;
  knowledge?: ReturnType<KnowledgeRepo['list']>;
}

interface FindingProfile {
  finding: Finding;
  host: string;
  hostname: string;
  origin: string;
  path: string;
  rawPath: string;
  base: string;
  param: string;
  text: string;
  lower: string;
  objectTypes: Set<string>;
  workflowTerms: Set<string>;
  identityTerms: Set<string>;
  sensitivityTerms: Set<string>;
  tenantRoleTokens: Set<string>;
  referencedUrls: string[];
  referencedHosts: Set<string>;
  referencedHostnames: Set<string>;
  referencedOrigins: Set<string>;
  credentialSignals: boolean;
  controlSignals: string[];
  evidenceTraffic: number;
  evidenceArtifact: number;
  evidenceNote: number;
}

const OBJECT_NOUNS = new Map<string, string>();
for (const singular of ['user', 'account', 'order', 'note', 'profile', 'project', 'item', 'tenant', 'org', 'organization', 'invoice', 'payment', 'cart', 'role', 'file', 'document', 'message', 'ticket', 'booking', 'customer', 'record', 'transaction', 'transfer', 'coupon', 'product', 'post', 'comment', 'workspace', 'team', 'member', 'session', 'token']) {
  OBJECT_NOUNS.set(singular, singular);
  OBJECT_NOUNS.set(singular + 's', singular);
  if (singular === 'organization') OBJECT_NOUNS.set('orgs', 'org');
  if (singular === 'org') OBJECT_NOUNS.set('organizations', 'org');
}

const WORKFLOW_WORDS = ['checkout', 'payment', 'order', 'coupon', 'refund', 'transfer', 'invite', 'subscription', 'approval', 'workflow', 'cart', 'redeem', 'role', 'billing', 'reset', 'login', 'oauth', 'callback', 'profile', 'update', 'signup', 'register', 'delete', 'admin'];
const IDENTITY_WORDS = ['token', 'secret', 'credential', 'password', 'session', 'cookie', 'authorization', 'jwt', 'oauth', 'admin', 'tenant', 'org', 'owner', 'role', 'account', 'victim', 'impersonate', 'privilege', 'idor', 'bola', 'bfla', 'user'];
const SENSITIVITY_WORDS = ['email', 'password', 'secret', 'token', 'ssn', 'credit', 'card', 'phone', 'address', 'private', 'sensitive', 'pii', 'balance', 'billing', 'payment', 'tenant', 'admin', 'role', 'internal', 'record', 'invoice'];

function safeJsonText(value: unknown, max = 24000): string {
  if (value === null || value === undefined) return '';
  if (typeof value === 'string') return value.slice(0, max);
  try { return JSON.stringify(value).slice(0, max); } catch { return ''; }
}

function extractFindingText(f: Finding): string {
  const parts: string[] = [f.title, f.description, f.impact, f.remediation, f.endpoint, f.parameter, f.category, ...(f.reproductionSteps ?? [])];
  if (f.request) parts.push(safeJsonText(f.request, 12000));
  if (f.response) parts.push(safeJsonText(f.response, 16000));
  for (const e of (f.evidence ?? []).slice(0, 20)) {
    if (e.contentText) parts.push(String(e.contentText).slice(0, 8000));
    if (e.title) parts.push(e.title);
  }
  if (f.verification) parts.push(safeJsonText(f.verification, 8000));
  return parts.filter(Boolean).join('\n').slice(0, 48000);
}

function findTerms(textLower: string, terms: string[]): Set<string> {
  const out = new Set<string>();
  for (const term of terms) {
    if (new RegExp(`(?:^|[^a-z0-9_])${term.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}(?:$|[^a-z0-9_])`, 'i').test(textLower)) out.add(term);
  }
  return out;
}

function profileForFinding(f: Finding): FindingProfile {
  const text = extractFindingText(f);
  const lower = text.toLowerCase();
  const path = pathOf(f.endpoint);
  const rawPath = rawPathOf(f.endpoint);
  const objectTypes = new Set<string>();
  for (const seg of rawPath.split('/').filter(Boolean)) {
    const clean = seg.toLowerCase().replace(/[^a-z0-9_-]/g, '');
    if (!clean) continue;
    const mapped = OBJECT_NOUNS.get(clean) ?? OBJECT_NOUNS.get(clean.replace(/s$/, ''));
    if (mapped) objectTypes.add(mapped);
  }
  const paramClean = String(f.parameter ?? '').toLowerCase().replace(/[^a-z0-9_-]/g, '');
  if (paramClean && OBJECT_NOUNS.has(paramClean)) objectTypes.add(OBJECT_NOUNS.get(paramClean)!);
  if (paramClean && /(?:^|_)(order|user|account|tenant|org|role|item|document|file|invoice|payment|record|coupon)(?:_|$)/.test(paramClean)) {
    for (const m of paramClean.matchAll(/(order|user|account|tenant|org|role|item|document|file|invoice|payment|record|coupon)/g)) objectTypes.add(m[1]!);
  }
  const referencedUrls = [...new Set((text.match(/https?:\/\/[^\s"'<>)\]},]+/gi) ?? []).map((u) => u.replace(/[.;]+$/, '')))].slice(0, 80);
  const referencedHosts = new Set<string>(); const referencedHostnames = new Set<string>(); const referencedOrigins = new Set<string>();
  for (const url of referencedUrls) {
    try {
      const u = new URL(url);
      referencedHosts.add(u.host.toLowerCase());
      referencedHostnames.add(u.hostname.toLowerCase());
      referencedOrigins.add(u.origin.toLowerCase());
    } catch { /* ignore */ }
  }
  const tenantRoleTokens = new Set<string>();
  const trRegex = /(?:tenant|organization|org|workspace|team|role|group)[-_ ]?(?:id|name)?["'`\s:=]+([a-z0-9][a-z0-9_-]{1,40})/gi;
  for (const m of text.matchAll(trRegex)) if (m[1] && !['and', 'the', 'for', 'with', 'admin', 'user'].includes(m[1].toLowerCase())) tenantRoleTokens.add(m[1].toLowerCase());
  for (const w of ['admin', 'owner', 'member', 'billing', 'support', 'superadmin', 'root', 'guest', 'manager', 'editor', 'viewer']) if (new RegExp(`(?:^|[^a-z])${w}(?:$|[^a-z])`, 'i').test(lower)) tenantRoleTokens.add(w);
  const controlSignals: string[] = [];
  for (const [label, re] of [['HttpOnly', /httponly/i], ['SameSite', /samesite/i], ['Secure cookie', /secure\s+cookie/i], ['CSP', /content-security-policy|\bcsp\b/i], ['CSRF token', /csrf[- ]?token|anti-csrf/i], ['Origin check', /origin check|same-origin|samesite/i], ['Rate limit', /rate[- ]?limit/i], ['MFA', /\bmfa\b|multi[- ]factor/i], ['RBAC', /\brbac\b|role[- ]based/i], ['Signed token', /signed token|hmac|signature valid/i], ['Encryption', /encrypted|aes[- ]?256|tls/i]] as Array<[string, RegExp]>) {
    if (re.test(lower)) controlSignals.push(label);
  }
  let evidenceTraffic = 0; let evidenceArtifact = 0; let evidenceNote = 0;
  for (const e of f.evidence ?? []) {
    if (e.kind === 'traffic') evidenceTraffic++;
    else if (e.kind === 'screenshot' || e.kind === 'artifact') evidenceArtifact++;
    else evidenceNote++;
  }
  return {
    finding: f, host: hostOf(f.endpoint), hostname: hostnameOf(f.endpoint), origin: originOf(f.endpoint), path, rawPath,
    base: basePath(path), param: f.parameter ?? '', text, lower,
    objectTypes,
    workflowTerms: findTerms(lower, WORKFLOW_WORDS),
    identityTerms: findTerms(lower, IDENTITY_WORDS),
    sensitivityTerms: findTerms(lower, SENSITIVITY_WORDS),
    tenantRoleTokens,
    referencedUrls, referencedHosts, referencedHostnames, referencedOrigins,
    credentialSignals: /(?:token|secret|password|cookie|session|jwt|bearer|authorization|reset[-_ ]?link|api[-_ ]?key|oauth[-_ ]?code)/i.test(text) && /(?:leak|expos|disclos|return|reflect|read|steal|access|intercept|redirect|callback)/i.test(text),
    controlSignals, evidenceTraffic, evidenceArtifact, evidenceNote,
  };
}

function groundClass(kind: string): 'trust' | 'flow' | 'identity' | 'asset' | 'application' {
  if (kind === 'explicit-reference' || kind === 'credential-context' || kind === 'shared-identity-context' || kind === 'shared-role-tenant') return 'identity';
  if (kind === 'asset-edge' || kind === 'shared-origin' || kind === 'shared-endpoint' || kind === 'related-endpoint' || kind === 'shared-domain' || kind === 'service-port-boundary') return 'asset';
  if (kind === 'shared-parameter' || kind === 'shared-workflow' || kind === 'shared-object') return 'flow';
  return 'application';
}

function addGround(list: ChainGrounding[], kind: string, label: string, weight: number, concrete: boolean, detail: string): void {
  if (list.some((g) => g.kind === kind && g.detail === detail)) return;
  list.push({ kind, label, weight, concrete, detail });
}

function hasRequiredRelationshipGround(a: Finding, b: Finding, grounds: ChainGrounding[]): boolean {
  const ha = hostOf(a.endpoint); const hb = hostOf(b.endpoint);
  if (ha && hb && ha === hb) return grounds.some((g) => g.kind === 'shared-origin' || g.kind === 'shared-endpoint' || g.kind === 'shared-parameter' || g.kind === 'asset-edge' || g.kind === 'explicit-reference');
  if (ha && hb && hostnameOf(a.endpoint) === hostnameOf(b.endpoint)) return grounds.some((g) => g.kind === 'service-port-boundary' || g.kind === 'asset-edge' || g.kind === 'explicit-reference');
  if (ha && hb) return grounds.some((g) => g.kind === 'asset-edge' || g.kind === 'explicit-reference' || g.kind === 'shared-domain');
  return grounds.some((g) => g.kind === 'shared-origin' || g.kind === 'shared-endpoint' || g.kind === 'shared-parameter' || g.kind === 'explicit-reference' || g.kind === 'asset-edge');
}

interface RelationshipIndex {
  profiles: Map<string, FindingProfile>;
  pairGrounds: Map<string, ChainGrounding[]>;
  knownRoles: string[];
  knownTenants: string[];
  knownIdentities: string[];
}

function buildRelationshipIndex(findings: Finding[], ctx: RelationshipContext = {}, onlyPairsTouching?: Set<string>, pairPredicate?: (aId: string, bId: string) => boolean): RelationshipIndex {
  const profiles = new Map(findings.map((f) => [f.id, profileForFinding(f)]));
  const knownRoles = new Set<string>(); const knownTenants = new Set<string>(); const knownIdentities = new Set<string>();
  for (const c of ctx.coverage ?? []) {
    if (c.role) knownRoles.add(c.role.toLowerCase());
    if (c.identity && !['default', 'assessment', 'verifier', 'retest', 'chain_analyst', 'impact_escalation'].includes(c.identity.toLowerCase())) knownIdentities.add(c.identity.toLowerCase());
  }
  for (const a of ctx.assets ?? []) {
    const meta = a.metadata ?? {};
    for (const r of (meta.roles as string[] | undefined) ?? []) if (r) knownRoles.add(String(r).toLowerCase());
    for (const t of (meta.tenants as string[] | undefined) ?? []) if (t) knownTenants.add(String(t).toLowerCase());
  }
  for (const k of ctx.knowledge ?? []) {
    const val = k.title.replace(/[^a-z0-9_-]/gi, '').toLowerCase();
    if (val.length >= 2) {
      if (k.category === 'role') knownRoles.add(val);
      if (k.category === 'tenant') knownTenants.add(val);
    }
  }
  const assets = ctx.assets ?? [];
  const endpointAsset = new Map<string, string>();
  const hostAsset = new Map<string, string>();
  for (const a of assets) {
    if (a.type === 'endpoint') {
      try { const u = new URL(a.value); endpointAsset.set(`${u.origin.toLowerCase()}${u.pathname.replace(/\/+$/, '') || '/'}`.toLowerCase(), a.id); } catch { /* ignore */ }
    } else if (a.type === 'domain' || a.type === 'ip') hostAsset.set(a.normalized.toLowerCase(), a.id);
  }
  const assetIdsByFinding = new Map<string, Set<string>>();
  for (const [fid, p] of profiles) {
    const ids = new Set<string>();
    const epId = endpointAsset.get(`${p.origin}${p.rawPath}`.toLowerCase());
    if (epId) ids.add(epId);
    const hostId = hostAsset.get(p.hostname.toLowerCase());
    if (hostId) ids.add(hostId);
    assetIdsByFinding.set(fid, ids);
  }
  const adjacency = new Map<string, Array<{ edge: NonNullable<RelationshipContext['assetEdges']>[number]; otherId: string }>>();
  for (const e of ctx.assetEdges ?? []) {
    const a = adjacency.get(e.fromAssetId) ?? []; a.push({ edge: e, otherId: e.toAssetId }); adjacency.set(e.fromAssetId, a);
    const b = adjacency.get(e.toAssetId) ?? []; b.push({ edge: e, otherId: e.fromAssetId }); adjacency.set(e.toAssetId, b);
  }
  const assetPathGround = (a: FindingProfile, b: FindingProfile): ChainGrounding | null => {
    const idsA = assetIdsByFinding.get(a.finding.id) ?? new Set<string>();
    const idsB = assetIdsByFinding.get(b.finding.id) ?? new Set<string>();
    if (!idsA.size || !idsB.size) return null;
    let frontier: Array<{ id: string; path: Array<{ relation: string; from: string; to: string; weight: number }> }> = [...idsA].map((id) => ({ id, path: [] }));
    const visited = new Set(idsA);
    for (let depth = 0; depth < 2; depth++) {
      const next: typeof frontier = [];
      for (const cur of frontier) {
        for (const nb of adjacency.get(cur.id) ?? []) {
          const relation = nb.edge.relation;
          const edgeWeight = /trust|auth|oauth|session|delegat|issuer|redirect|reference|form-submits|exposes/i.test(relation) ? 10 : 7;
          const path = [...cur.path, { relation, from: nb.edge.fromValue, to: nb.edge.toValue, weight: edgeWeight }];
          if (idsB.has(nb.otherId)) {
            const weight = Math.max(...path.map((p) => p.weight));
            const detail = `asset graph path: ${path.map((p) => `${p.from} -[${p.relation}]-> ${p.to}`).join(' ; ')}`;
            return { kind: 'asset-edge', label: 'attack-surface asset relationship', weight, concrete: true, detail };
          }
          if (!visited.has(nb.otherId)) { visited.add(nb.otherId); next.push({ id: nb.otherId, path }); }
        }
      }
      frontier = next;
      if (!frontier.length) break;
    }
    return null;
  };
  const pairGrounds = new Map<string, ChainGrounding[]>();
  const list = [...profiles.values()];
  for (const a of list) {
    for (const b of list) {
      if (a.finding.id === b.finding.id) continue;
      // Incremental mode only recomputes grounding for pairs involving a new/changed finding.
      if (onlyPairsTouching && !onlyPairsTouching.has(a.finding.id) && !onlyPairsTouching.has(b.finding.id)) continue;
      if (pairPredicate && !pairPredicate(a.finding.id, b.finding.id)) continue;
      const f = a.finding; const g = b.finding;
      const grounds: ChainGrounding[] = [];
      const sameHost = Boolean(a.host && a.host === b.host);
      if (sameHost) {
        addGround(grounds, 'shared-origin', 'shared origin/host', 4, true, `same origin host ${a.host}`);
        if (a.path === b.path) addGround(grounds, 'shared-endpoint', 'shared normalized endpoint', 6, true, `same normalized endpoint path ${a.path}`);
        else if (a.base === b.base) addGround(grounds, 'related-endpoint', 'related application area', 3, true, `related application area ${a.base}`);
      } else if (a.host && b.host && a.hostname && a.hostname === b.hostname) {
        addGround(grounds, 'service-port-boundary', 'co-located service/port boundary', 5, true, `same hostname ${a.hostname} exposed on different services (${a.host} vs ${b.host})`);
      }
      if (a.param && b.param && a.param === b.param) addGround(grounds, 'shared-parameter', 'shared parameter flow', 4, true, `same parameter ${a.param}`);
      const assetGround = assetPathGround(a, b);
      if (assetGround) addGround(grounds, assetGround.kind, assetGround.label, assetGround.weight, assetGround.concrete, assetGround.detail);
      const references = (p: FindingProfile, target: FindingProfile): string | null => {
        if (p.referencedHosts.has(target.host) || p.referencedHostnames.has(target.hostname) || p.referencedOrigins.has(target.origin)) {
          const hit = p.referencedUrls.find((u) => { try { const x = new URL(u); return x.host.toLowerCase() === target.host || x.hostname.toLowerCase() === target.hostname || x.origin.toLowerCase() === target.origin; } catch { return false; } });
          return `${p.finding.id} explicitly references ${target.finding.id}'s service${hit ? ` (${hit.slice(0, 160)})` : ''}`;
        }
        return null;
      };
      const refAB = references(a, b); const refBA = references(b, a);
      if (refAB) addGround(grounds, 'explicit-reference', 'explicit cross-reference', 10, true, refAB);
      else if (refBA) addGround(grounds, 'explicit-reference', 'explicit cross-reference', 9, true, refBA);
      if (a.host && b.host && a.hostname !== b.hostname && registrableDomain(a.hostname) && registrableDomain(a.hostname) === registrableDomain(b.hostname)) {
        const dom = registrableDomain(a.hostname);
        if (!/^\d+\.\d+$/.test(dom)) addGround(grounds, 'shared-domain', 'shared registrable domain / trust boundary', 5, true, `hosts ${a.hostname} and ${b.hostname} have shared registrable domain ${dom} across services`);
      }
      const sharedObjects = [...a.objectTypes].filter((x) => b.objectTypes.has(x));
      if (sharedObjects.length) addGround(grounds, 'shared-object', 'shared object ownership/type', 4, true, `shared object type(s): ${sharedObjects.join(', ')}`);
      const sharedWorkflow = [...a.workflowTerms].filter((x) => b.workflowTerms.has(x) && !['update', 'login', 'oauth', 'billing', 'admin'].includes(x));
      if (sharedWorkflow.length) addGround(grounds, 'shared-workflow', 'shared application workflow', 5, true, `shared workflow term(s): ${sharedWorkflow.join(', ')}`);
      const sharedTenantRole = [...a.tenantRoleTokens].filter((x) => b.tenantRoleTokens.has(x));
      if (sharedTenantRole.length) addGround(grounds, 'shared-role-tenant', 'shared role/tenant context', 7, true, `shared role/tenant context: ${sharedTenantRole.slice(0, 5).join(', ')}`);
      const sharedKnownRoles = [...knownRoles].filter((r) => r.length >= 2 && a.lower.includes(r) && b.lower.includes(r));
      const sharedKnownTenants = [...knownTenants].filter((r) => r.length >= 2 && a.lower.includes(r) && b.lower.includes(r));
      if (sharedKnownRoles.length || sharedKnownTenants.length) addGround(grounds, 'shared-identity-context', 'known role/tenant context', 6, true, `both findings reference ${[...sharedKnownRoles.slice(0, 3), ...sharedKnownTenants.slice(0, 3)].join(', ')}`);
      const sharedIdentityTerms = [...a.identityTerms].filter((x) => b.identityTerms.has(x) && ['session', 'token', 'cookie', 'jwt', 'oauth', 'admin', 'tenant', 'role', 'owner', 'account', 'privilege', 'idor', 'bola', 'bfla'].includes(x));
      if (sharedIdentityTerms.length >= 2 && (a.credentialSignals || b.credentialSignals)) addGround(grounds, 'credential-context', 'credential/session context relationship', 6, true, `identity/credential context shared: ${sharedIdentityTerms.slice(0, 5).join(', ')}`);
      else if (a.credentialSignals && /auth|session|jwt|oauth|idor|bola|bfla|authz|account|privilege/i.test(g.category)) addGround(grounds, 'credential-context', 'disclosed credential/session context consumed by second finding', 6, true, `${a.finding.id} carries credential/token disclosure context relevant to ${g.category} in ${b.finding.id}`);
      if (grounds.length) pairGrounds.set(`${a.finding.id}->${b.finding.id}`, grounds);
    }
  }
  return { profiles, pairGrounds, knownRoles: [...knownRoles], knownTenants: [...knownTenants], knownIdentities: [...knownIdentities] };
}

/** Build application/trust/asset/identity/flow relation edges among promoted findings using real relationship grounds. */
export function findingRelationshipGraph(findings: Finding[], ctx: RelationshipContext = {}): FindingRelationEdge[] {
  const idx = buildRelationshipIndex(findings, ctx);
  const edges: FindingRelationEdge[] = [];
  const seen = new Set<string>();
  const push = (from: string, to: string, relation: string, relationClass: string, rationale: string, weight: number, grounds?: ChainGrounding[]) => {
    const key = `${from}|${to}|${relation}`;
    if (seen.has(key)) return; seen.add(key);
    edges.push({ from, to, relation, relationClass, rationale, weight, ...(grounds?.length ? { grounds } : {}) });
  };
  for (const a of findings) {
    for (const b of findings) {
      if (a.id === b.id) continue;
      const grounds = idx.pairGrounds.get(`${a.id}->${b.id}`) ?? [];
      for (const gr of grounds) {
        push(a.id, b.id, gr.kind, groundClass(gr.kind), gr.detail, gr.weight, [gr]);
      }
      if (!hasRequiredRelationshipGround(a, b, grounds)) continue;
      for (const rel of CHAIN_RELATIONS) {
        if (rel.from.test(a.category) && rel.to.test(b.category)) {
          push(a.id, b.id, rel.relation, rel.relationClass, `${rel.title} (${rel.id}); grounding: ${grounds.map((gr) => gr.detail).join('; ')}`, rel.weight, grounds);
        }
      }
    }
  }
  return edges;
}

interface GroundedPath {
  findings: Finding[];
  relations: ChainRelation[];
  edgeGrounds: ChainGrounding[][];
  edgeRationale: string[];
  counterevidence: string[];
}

function scorePath(path: GroundedPath): { score: number; rationale: string[]; groundWeight: number } {
  const rationale: string[] = [];
  const maxSevFinding = path.findings.reduce((m, f) => (SEV_BASE[f.severity] > SEV_BASE[m.severity] ? f : m), path.findings[0]!);
  const maxSev = SEV_BASE[maxSevFinding.severity] ?? 40;
  let score = maxSev;
  rationale.push(`max component severity ${maxSevFinding.severity} => base ${maxSev}`);
  for (const rel of path.relations) {
    score += Math.round(rel.weight * 0.7);
    rationale.push(`relation ${rel.relation} (${rel.relationClass}, ${rel.id}) +${Math.round(rel.weight * 0.7)}`);
  }
  const allGrounds = path.edgeGrounds.flat();
  const uniqueGrounds = new Map<string, ChainGrounding>();
  for (const g of allGrounds) if (!uniqueGrounds.has(g.kind)) uniqueGrounds.set(g.kind, g);
  const groundWeight = [...uniqueGrounds.values()].reduce((s, g) => s + g.weight, 0);
  const groundBonus = Math.min(24, Math.round(groundWeight * 0.65));
  if (groundBonus > 0) { score += groundBonus; rationale.push(`relationship grounding (${[...uniqueGrounds.keys()].join(', ')}) +${groundBonus}`); }
  const hosts = new Set(path.findings.map((f) => hostOf(f.endpoint)).filter(Boolean));
  const domains = new Set(path.findings.map((f) => registrableDomain(hostnameOf(f.endpoint))).filter(Boolean));
  const crossService = hosts.size > 1 || uniqueGrounds.has('asset-edge') || uniqueGrounds.has('explicit-reference') || uniqueGrounds.has('service-port-boundary') || uniqueGrounds.has('shared-domain');
  if (hosts.size === 1) { score += 8; rationale.push('components share one origin/asset +8'); }
  else if (crossService && domains.size <= 2) { score += 5; rationale.push('cross-service/trust-boundary relationship is grounded by asset/domain/reference evidence +5'); }
  const paths = new Set(path.findings.map((f) => basePath(pathOf(f.endpoint))));
  if (paths.size === 1) { score += 6; rationale.push('components share application area/flow +6'); }
  if (uniqueGrounds.has('shared-identity-context') || uniqueGrounds.has('shared-role-tenant') || uniqueGrounds.has('credential-context')) {
    score += 5; rationale.push('identity/role/tenant/credential relationship context +5');
  }
  if (uniqueGrounds.has('shared-object')) { score += 3; rationale.push('shared object ownership/type context +3'); }
  if (uniqueGrounds.has('shared-workflow')) { score += 3; rationale.push('shared workflow context +3'); }
  const trustIdentities = path.relations.filter((r) => r.relationClass === 'trust' || r.relationClass === 'identity').length;
  if (trustIdentities) { score += Math.min(9, trustIdentities * 3); rationale.push(`trust/identity boundary relation(s) +${Math.min(9, trustIdentities * 3)}`); }
  const params = new Set(path.findings.map((f) => f.parameter).filter(Boolean));
  if (params.size > 0 && params.size < path.findings.length) { score += 3; rationale.push('shared parameter flow +3'); }
  const weightedEv = path.findings.reduce((s, f) => s + (f.evidence ?? []).reduce((es, e) => es + (e.kind === 'traffic' || e.kind === 'screenshot' || e.kind === 'artifact' ? 2 : 1), 0), 0);
  const evBonus = Math.min(10, weightedEv);
  score += evBonus;
  rationale.push(`verified component evidence quality ${weightedEv} +${evBonus}`);
  if (path.findings.length >= 3) { score += 7; rationale.push(`${path.findings.length}-step composed sequence +7`); }
  const confidences = path.findings.map((f) => f.confidence);
  if (confidences.every((c) => c === 'high')) { score += 4; rationale.push('all components high-confidence +4'); }
  if (path.counterevidence.length) {
    const penalty = Math.min(30, path.counterevidence.length * 14);
    score -= penalty;
    rationale.push(`counterevidence from prior failed/rejected path(s) -${penalty}: ${path.counterevidence.slice(0, 3).join('; ')}`);
  }
  return { score: Math.max(0, Math.min(100, Math.round(score))), rationale, groundWeight };
}

/** Graph-based multi-step chain proposal engine. Proposals are never findings; only independent fresh-evidence verification sets status=verified. */
export interface ChainAnalysisStats {
  mode: 'full' | 'incremental' | 'cached';
  cacheHit: boolean;
  totalFindings: number;
  changedFindingIds: string[];
  evaluatedPairs: number;
  reusedPairs: number;
  totalPairs: number;
  capabilityRejectedPairs: number;
  created: number;
  durationMs: number;
  completeness: AnalysisCompleteness;
}

export interface ChainAnalysisResult {
  created: Chain[];
  stats: ChainAnalysisStats;
  capabilities: FindingCapabilityProfile[];
}

const CHAIN_ANALYSIS_BOUNDS = { maxFindings: 256, maxAssets: 5000, maxCoverage: 4000, maxKnowledge: 1000, maxChains: 2000, maxPairGroundsSnapshot: 5000 };

/** Graph-based multi-step chain proposal engine with capability transitions and persistent incremental analysis. */
export class ChainEngine {
  constructor(private readonly deps: { chains: ChainRepo; findings: FindingRepo; assets?: AssetRepo; coverage?: CoverageRepo; knowledge?: KnowledgeRepo; cache?: AnalysisCacheRepo }) {}

  private buildContextAudited(task: Task): { ctx: RelationshipContext; truncatedInputs: string[] } {
    const ctx: RelationshipContext = {};
    const truncatedInputs: string[] = [];
    try {
      if (this.deps.assets) {
        const assets = this.deps.assets.listAll({ projectId: task.projectId }, { maxRows: CHAIN_ANALYSIS_BOUNDS.maxAssets });
        ctx.assets = assets.items;
        if (!assets.complete) truncatedInputs.push(`assets exceeded ${CHAIN_ANALYSIS_BOUNDS.maxAssets} rows`);
      }
      ctx.assetEdges = this.deps.assets?.edges(task.projectId, undefined, CHAIN_ANALYSIS_BOUNDS.maxAssets);
      if ((ctx.assetEdges?.length ?? 0) >= CHAIN_ANALYSIS_BOUNDS.maxAssets) truncatedInputs.push(`asset edges reached ${CHAIN_ANALYSIS_BOUNDS.maxAssets} row bound`);
    } catch { /* optional */ }
    try {
      if (this.deps.coverage) {
        const coverage = this.deps.coverage.listAll(task.id, {}, { maxRows: CHAIN_ANALYSIS_BOUNDS.maxCoverage });
        ctx.coverage = coverage.items;
        if (!coverage.complete) truncatedInputs.push(`coverage exceeded ${CHAIN_ANALYSIS_BOUNDS.maxCoverage} rows`);
      }
    } catch { /* optional */ }
    try {
      if (this.deps.knowledge) {
        const knowledge = this.deps.knowledge.listAll({ projectId: task.projectId }, { maxRows: CHAIN_ANALYSIS_BOUNDS.maxKnowledge });
        ctx.knowledge = knowledge.items;
        if (!knowledge.complete) truncatedInputs.push(`knowledge exceeded ${CHAIN_ANALYSIS_BOUNDS.maxKnowledge} rows`);
      }
    } catch { /* optional */ }
    return { ctx, truncatedInputs };
  }

  private buildContext(task: Task): RelationshipContext {
    return this.buildContextAudited(task).ctx;
  }

  private contextHashOf(ctx: RelationshipContext): string {
    const material = {
      assets: (ctx.assets ?? []).map((a) => [a.id, a.type, a.normalized, a.value, a.lastSeen]).sort((x, y) => String(x[0]).localeCompare(String(y[0]))),
      assetEdges: (ctx.assetEdges ?? []).map((e) => [e.id, e.fromAssetId, e.toAssetId, e.relation]).sort((x, y) => String(x[0]).localeCompare(String(y[0]))),
      coverage: (ctx.coverage ?? []).map((c) => [c.id, c.status, c.updatedAt, c.parameter, c.location, c.authState, c.role, c.vulnClass, c.identityFp]).sort((x, y) => String(x[0]).localeCompare(String(y[0]))),
      knowledge: (ctx.knowledge ?? []).map((k) => [k.id, k.category, k.title, k.updatedAt]).sort((x, y) => String(x[0]).localeCompare(String(y[0]))),
    };
    return sha256(JSON.stringify(material)).slice(0, 32);
  }

  private chainStateHash(prior: Chain[]): string {
    const material = prior.map((c) => ({ id: c.id, status: c.status, components: c.componentFindingIds, rules: (c.relations ?? []).map((r) => String((r as Record<string, unknown>).rule ?? '')).sort() })).sort((a, b) => a.id.localeCompare(b.id));
    return sha256(JSON.stringify(material)).slice(0, 32);
  }

  private existingKeys(taskId: string, prior: Chain[]): Set<string> {
    const seen = new Set<string>();
    for (const c of prior) {
      const comps = c.componentFindingIds.slice().sort().join('|');
      const titleKey = c.title.split(':')[0] ?? c.title;
      seen.add(comps + '|' + titleKey);
      seen.add(comps + '|' + c.id);
      seen.add(comps + '|rules:' + (c.relations ?? []).map((r) => String((r as Record<string, unknown>).rule ?? '')).join('>'));
    }
    return seen;
  }

  lastAnalysis(taskId: string): ChainAnalysisStats | null {
    const row = this.deps.cache?.get(taskId, 'chains:last_stats');
    return row ? (row.result as unknown as ChainAnalysisStats) : null;
  }

  analyze(task: Task, opts: { incremental?: boolean; force?: boolean } = {}): ChainAnalysisResult {
    const started = Date.now();
    const truncatedInputs: string[] = [];
    const promotedScan = this.deps.findings.listAll({ taskId: task.id, lifecycle: 'promoted' }, { batchSize: 1000, maxRows: 20000 });
    if (!promotedScan.complete) truncatedInputs.push('promoted findings scan exceeded 20000 rows (paginated scan bounded)');
    const eligible = promotedScan.items.map((f) => this.deps.findings.get(f.id) ?? f).filter((f) => f.evidence.length > 0 && f.retestState !== 'fixed');
    const totalPromotedAvailable = eligible.length;
    const promoted = eligible.slice(0, CHAIN_ANALYSIS_BOUNDS.maxFindings);
    const capabilities = capabilitySummary(promoted);
    const capById = new Map(capabilities.map((c) => [c.findingId, c]));
    const totalPairs = promoted.length * (promoted.length - 1);
    let completeness = buildCompleteness({ analyzedFindings: promoted.length, totalPromotedFindings: totalPromotedAvailable, bounds: CHAIN_ANALYSIS_BOUNDS, truncatedInputs });
    if (promoted.length < 2) {
      const stats: ChainAnalysisStats = { mode: 'full', cacheHit: false, totalFindings: promoted.length, changedFindingIds: promoted.map((f) => f.id), evaluatedPairs: 0, reusedPairs: 0, totalPairs, capabilityRejectedPairs: 0, created: 0, durationMs: Date.now() - started, completeness };
      return { created: [], stats, capabilities };
    }
    const priorScan = this.deps.chains.listAll({ taskId: task.id }, { batchSize: 500, maxRows: CHAIN_ANALYSIS_BOUNDS.maxChains });
    if (!priorScan.complete) { truncatedInputs.push(`chains exceeded ${CHAIN_ANALYSIS_BOUNDS.maxChains} rows`); completeness = buildCompleteness({ analyzedFindings: promoted.length, totalPromotedFindings: totalPromotedAvailable, bounds: CHAIN_ANALYSIS_BOUNDS, truncatedInputs }); }
    const prior = priorScan.items;
    const contextAudit = this.buildContextAudited(task);
    truncatedInputs.push(...contextAudit.truncatedInputs);
    completeness = buildCompleteness({ analyzedFindings: promoted.length, totalPromotedFindings: totalPromotedAvailable, bounds: CHAIN_ANALYSIS_BOUNDS, truncatedInputs });
    const contextHash = this.contextHashOf(contextAudit.ctx);
    const currentChainStateHash = this.chainStateHash(prior);
    const findingHashes: Record<string, string> = Object.fromEntries(capabilities.map((c) => [c.findingId, c.hash]));
    const inputHash = sha256(JSON.stringify({ findingHashes, contextHash, chainStateHash: currentChainStateHash })).slice(0, 32);
    const prev = this.deps.cache?.get(task.id, 'chains:snapshot');
    const prevData = prev?.result as {
      inputHash?: string; contextHash?: string; chainStateHash?: string; findingHashes?: Record<string, string>;
      pairGrounds?: Array<[string, ChainGrounding[]]>;
    } | undefined;

    if (!opts.force && prevData && prevData.inputHash === inputHash) {
      const stats: ChainAnalysisStats = { mode: 'cached', cacheHit: true, totalFindings: promoted.length, changedFindingIds: [], evaluatedPairs: 0, reusedPairs: totalPairs, totalPairs, capabilityRejectedPairs: 0, created: 0, durationMs: Date.now() - started, completeness };
      return { created: [], stats, capabilities };
    }

    let mode: 'full' | 'incremental' = 'full';
    let changedIds = promoted.map((f) => f.id);
    const basePairGrounds = new Map<string, ChainGrounding[]>();
    if (!opts.force && opts.incremental !== false && prevData && prevData.contextHash === contextHash && prevData.chainStateHash === currentChainStateHash && prevData.findingHashes) {
      const currentIds = new Set(promoted.map((f) => f.id));
      const missingFromCurrent = Object.keys(prevData.findingHashes).some((id) => !currentIds.has(id));
      if (!missingFromCurrent) {
        const changed = capabilities.filter((c) => prevData.findingHashes![c.findingId] !== c.hash).map((c) => c.findingId);
        if (changed.length) {
          mode = 'incremental';
          changedIds = changed;
          for (const [k, v] of Array.isArray(prevData.pairGrounds) ? prevData.pairGrounds : []) basePairGrounds.set(String(k), v as ChainGrounding[]);
        }
      }
    }
    const changedSet = new Set(changedIds);
    const totalPairsWithChange = mode === 'incremental'
      ? totalPairs - (promoted.length - changedSet.size) * (promoted.length - changedSet.size - 1)
      : totalPairs;
    const evaluatedPairs = totalPairsWithChange;
    const reusedPairs = Math.max(0, totalPairs - evaluatedPairs);

    // Pre-compute which directed finding pairs could form a category+capability-compatible chain edge.
    // Relationship grounding is then computed only for those pairs (bounded memory/time) and capability-incompatible pairs are counted explicitly.
    const relevantPairs = new Set<string>();
    let capabilityRejectedPairs = 0;
    for (const a of promoted) {
      for (const b of promoted) {
        if (a.id === b.id) continue;
        if (mode === 'incremental' && !changedSet.has(a.id) && !changedSet.has(b.id)) continue;
        const categoryRelations = CHAIN_RELATIONS.filter((rel) => rel.from.test(a.category) && rel.to.test(b.category));
        if (!categoryRelations.length) continue;
        const pa = capById.get(a.id); const pb = capById.get(b.id);
        const compatible = Boolean(pa && pb && categoryRelations.some((rel) => capabilityPairCompatible(rel.id, pa, pb).compatible));
        if (compatible) relevantPairs.add(`${a.id}->${b.id}`);
        else capabilityRejectedPairs++;
      }
    }
    const seen = this.existingKeys(task.id, prior);
    const rejectedExact = new Set(prior.filter((c) => c.status === 'rejected').map((c) => c.componentFindingIds.join('>')));
    const pairCounterevidence = new Map<string, string[]>();
    for (const c of prior) {
      if (c.status !== 'rejected' && c.status !== 'inconclusive') continue;
      const pairs: Array<[string, string]> = [];
      for (const r of c.relations ?? []) {
        const from = String((r as Record<string, unknown>).fromFindingId ?? '');
        const to = String((r as Record<string, unknown>).toFindingId ?? '');
        if (from && to) pairs.push([from, to]);
      }
      if (!pairs.length) for (let i = 0; i + 1 < c.componentFindingIds.length; i++) pairs.push([c.componentFindingIds[i]!, c.componentFindingIds[i + 1]!]);
      for (const [from, to] of pairs) {
        const key = `${from}->${to}`;
        const arr = pairCounterevidence.get(key) ?? [];
        arr.push(`prior chain ${c.id} ${c.status}: ${(c.reasoning || 'relationship not demonstrated').slice(0, 140)}`);
        pairCounterevidence.set(key, arr);
      }
    }
    const context = contextAudit.ctx;
    const idx = buildRelationshipIndex(promoted, context, mode === 'incremental' ? changedSet : undefined, (aId, bId) => relevantPairs.has(`${aId}->${bId}`));
    if (mode === 'incremental') {
      const merged = new Map(basePairGrounds);
      for (const [k, v] of idx.pairGrounds) merged.set(k, v);
      idx.pairGrounds = merged;
    }
    const created: Chain[] = [];
    let candidateEnumerationCapped = false;
    let candidateAdditions = 0;
    let pathExpansionChecks = 0;
    const candidates: Array<{ path: GroundedPath; title: string; severity: Severity; combinedImpact: string; score: number; rationale: string[]; capabilityMatches: Array<{ rule: string; providerId: string; consumerId: string; providerCapability: string; consumerCapability: string; reason: string }> }> = [];

    const candidateAnswerLimitHit = (): boolean => {
      if (candidateEnumerationCapped) return true;
      candidateAdditions += 1;
      if (candidateAdditions > 3000) { candidateEnumerationCapped = true; return true; }
      return false;
    };
    const addCandidate = (findingsPath: Finding[], relations: ChainRelation[], edgeGrounds: ChainGrounding[][]) => {
      const first = findingsPath[0]; const last = findingsPath[findingsPath.length - 1];
      if (!first || !last) return;
      if (candidateAnswerLimitHit()) return;
      if (candidateAnswerLimitHit()) return;
      if (mode === 'incremental' && !findingsPath.some((f) => changedSet.has(f.id))) return;
      if (findingsPath.map((f) => f.id).join('>') && rejectedExact.has(findingsPath.map((f) => f.id).join('>'))) return;
      const key = findingsPath.map((f) => f.id).sort().join('|') + '|rules:' + relations.map((r) => r.id).join('>');
      if (seen.has(key)) return;
      seen.add(key);
      const capabilityMatches: Array<{ rule: string; providerId: string; consumerId: string; providerCapability: string; consumerCapability: string; reason: string }> = [];
      for (let i = 0; i < relations.length; i++) {
        const rel = relations[i]!;
        const provider = capById.get(findingsPath[i]!.id);
        const consumer = capById.get(findingsPath[i + 1]!.id);
        if (!provider || !consumer) { return; }
        const compat = capabilityPairCompatible(rel.id, provider, consumer);
        if (!compat.compatible) { return; }
        capabilityMatches.push({ rule: rel.id, providerId: provider.findingId, consumerId: consumer.findingId, providerCapability: compat.matchedProvider ?? '', consumerCapability: compat.matchedConsumer ?? '', reason: compat.reason });
      }
      const counterevidence: string[] = [];
      for (let i = 0; i + 1 < findingsPath.length; i++) {
        const arr = pairCounterevidence.get(`${findingsPath[i]!.id}->${findingsPath[i + 1]!.id}`);
        if (arr) counterevidence.push(...arr);
      }
      const groundedPath: GroundedPath = {
        findings: findingsPath, relations, edgeGrounds,
        edgeRationale: relations.map((r, i) => `${r.title} (${r.id}, ${r.relationClass}); capability: ${capabilityMatches[i]?.reason ?? 'n/a'}; grounding: ${(edgeGrounds[i] ?? []).map((g) => g.detail).join('; ')}`),
        counterevidence: [...new Set(counterevidence)],
      };
      const { score, rationale } = scorePath(groundedPath);
      if (score < 15) return;
      const sevOrder: Severity[] = ['info', 'low', 'medium', 'high', 'critical'];
      const severity = relations.reduce<Severity>((max, r) => sevOrder.indexOf(r.severity) > sevOrder.indexOf(max) ? r.severity : max, 'medium');
      const combinedImpact = relations.length === 1
        ? relations[0]!.combinedImpact
        : `${relations.map((r) => r.combinedImpact.replace(/\.$/, '')).join('; then ')} (${findingsPath.length}-step composed sequence).`;
      const title = (relations.length === 1 ? `${relations[0]!.title}: ${first.title} → ${last.title}` : `Multi-step chain (${relations.map((r) => r.id).join(' → ')}): ${findingsPath.map((f) => f.category).join(' → ')}`).slice(0, 240);
      const capRationale = capabilityMatches.map((m) => `capability transition ${m.rule}: ${m.providerId} provides ${m.providerCapability} -> ${m.consumerId} consumes ${m.consumerCapability}`);
      candidates.push({ path: groundedPath, title, severity, combinedImpact, score, rationale: [...rationale, ...capRationale], capabilityMatches });
    };

    for (const a of promoted) {
      for (const b of promoted) {
        if (a.id === b.id) continue;
        if (mode === 'incremental' && !changedSet.has(a.id) && !changedSet.has(b.id)) continue;
        const grounds = idx.pairGrounds.get(`${a.id}->${b.id}`) ?? [];
        if (!hasRequiredRelationshipGround(a, b, grounds)) continue;
        for (const rel of CHAIN_RELATIONS) {
          if (!rel.from.test(a.category) || !rel.to.test(b.category)) continue;
          addCandidate([a, b], [rel], [grounds]);
        }
      }
    }
    const visit = (path: Finding[], rels: ChainRelation[], grounds: ChainGrounding[][], depth: number, maxDepth: number) => {
      if (candidateEnumerationCapped || depth >= 3 || depth >= maxDepth) return;
      const last = path[path.length - 1]!;
      for (const next of promoted) {
        pathExpansionChecks += 1;
        if (pathExpansionChecks > 150000) { candidateEnumerationCapped = true; return; }
        if (path.some((p) => p.id === next.id)) continue;
        if (path.some((p) => p.category === next.category)) continue;
        const pairGrounds = idx.pairGrounds.get(`${last.id}->${next.id}`) ?? [];
        if (!hasRequiredRelationshipGround(last, next, pairGrounds)) continue;
        for (const rel of CHAIN_RELATIONS) {
          if (!rel.from.test(last.category) || !rel.to.test(next.category)) continue;
          const nextPath = [...path, next]; const nextRels = [...rels, rel]; const nextGrounds = [...grounds, pairGrounds];
          if (mode === 'incremental' && !nextPath.some((f) => changedSet.has(f.id))) continue;
          addCandidate(nextPath, nextRels, nextGrounds);
          visit(nextPath, nextRels, nextGrounds, depth + 1, maxDepth);
        }
      }
    };
    if (promoted.length >= 3) {
      for (const a of promoted) visit([a], [], [], 0, 3);
    }
    const ranked = candidates.sort((x, y) => y.score - x.score || y.path.findings.length - x.path.findings.length).slice(0, 24);
    for (const { path: p, title, severity, combinedImpact, score, rationale, capabilityMatches } of ranked) {
      const fids = p.findings.map((f) => f.id);
      const relations = p.relations.map((r, i) => {
        const from = p.findings[i]!; const to = p.findings[i + 1]!;
        const gs = p.edgeGrounds[i] ?? [];
        return {
          fromFindingId: from.id, toFindingId: to.id, relation: r.relation, relationClass: r.relationClass, rule: r.id, weight: r.weight,
          grounds: gs,
          groundWeight: gs.reduce((s, g) => s + g.weight, 0),
          crossService: hostOf(from.endpoint) !== hostOf(to.endpoint),
          capabilityMatch: capabilityMatches[i],
          rationale: `${r.hypothesis(from, to)} Capability match: ${capabilityMatches[i]?.reason ?? 'n/a'}.${gs.length ? ` Grounding evidence: ${gs.map((g) => g.detail).join('; ')}.` : ''}`,
        };
      });
      const prerequisites = p.relations.flatMap((r, i) => {
        const from = p.findings[i]!; const to = p.findings[i + 1]!;
        const gs = p.edgeGrounds[i] ?? [];
        return [
          ...r.prerequisites(from, to).map((pr) => `[${r.id}] ${pr}`),
          ...(capabilityMatches[i] ? [`[capability:${r.id}] ${capabilityMatches[i]!.reason}`] : []),
          ...(gs.length ? [`[grounding:${r.id}] Relationship basis: ${gs.map((g) => g.detail).join('; ')}`] : []),
        ];
      });
      const steps = p.findings.map((f, i) => ({
        findingId: f.id, method: f.method, url: f.endpoint,
        note: `Step ${i + 1} (${f.category}): ${i === 0 ? 'establish component capability' : `use prerequisite from ${p.findings[i - 1]!.id} to advance combined impact`}${p.edgeGrounds[i]?.length ? ` [grounding: ${p.edgeGrounds[i]!.map((g) => g.kind).join(', ')}]` : ''}`,
      }));
      const chain = this.deps.chains.create({
        taskId: task.id, projectId: task.projectId, title,
        description: `Component findings (ranked sequence): ${p.findings.map((f) => `${f.id} (${f.category}: ${(capById.get(f.id)?.provides ?? []).join(', ')})`).join(' → ')}. Relations: ${p.relations.map((r, i) => `${r.relation}[${r.relationClass}] capability ${capabilityMatches[i]?.providerCapability ?? '?'}→${capabilityMatches[i]?.consumerCapability ?? '?'} grounded by ${(p.edgeGrounds[i] ?? []).map((g) => g.kind).join('+') || 'relationship'}`).join(', ')}.`,
        hypothesis: p.relations.map((r, i) => r.hypothesis(p.findings[i]!, p.findings[i + 1]!)).join(' Then '),
        severity, confidence: 'low', combinedImpact,
        prerequisites, sequence: steps, testSteps: steps.map((s) => ({ method: s.method, url: s.url, note: s.note })),
        componentFindingIds: fids, status: 'proposed', rankScore: score, rationale, relations,
      });
      created.push(chain);
    }
    if (candidateEnumerationCapped) truncatedInputs.push('chain candidate/path enumeration capped for memory-bounded analysis (top-ranked proposals only)');
    const pairGroundsStored = Math.min(idx.pairGrounds.size, CHAIN_ANALYSIS_BOUNDS.maxPairGroundsSnapshot);
    if (idx.pairGrounds.size > CHAIN_ANALYSIS_BOUNDS.maxPairGroundsSnapshot) truncatedInputs.push(`pair-ground snapshot capped at ${CHAIN_ANALYSIS_BOUNDS.maxPairGroundsSnapshot} of ${idx.pairGrounds.size} grounded pairs (current analysis still evaluated all analyzed findings)`);
    completeness = buildCompleteness({ analyzedFindings: promoted.length, totalPromotedFindings: totalPromotedAvailable, bounds: CHAIN_ANALYSIS_BOUNDS, truncatedInputs });
    const stats: ChainAnalysisStats = { mode, cacheHit: false, totalFindings: promoted.length, changedFindingIds: changedIds, evaluatedPairs, reusedPairs, totalPairs, capabilityRejectedPairs, created: created.length, durationMs: Date.now() - started, completeness };
    if (this.deps.cache) {
      const afterScan = this.deps.chains.listAll({ taskId: task.id }, { batchSize: 500, maxRows: CHAIN_ANALYSIS_BOUNDS.maxChains });
      const afterHash = this.chainStateHash(afterScan.items);
      const snapshotInputHash = sha256(JSON.stringify({ findingHashes, contextHash, chainStateHash: afterHash })).slice(0, 32);
      this.deps.cache.set(task.id, 'chains:snapshot', snapshotInputHash, {
        inputHash: snapshotInputHash, contextHash, chainStateHash: afterHash, findingHashes,
        pairGrounds: [...idx.pairGrounds.entries()].slice(0, CHAIN_ANALYSIS_BOUNDS.maxPairGroundsSnapshot), completeness, updatedAt: new Date().toISOString(),
      });
      this.deps.cache.set(task.id, 'chains:last_stats', snapshotInputHash, stats as unknown as Record<string, unknown>);
    }
    return { created, stats, capabilities };
  }

  propose(task: Task): Chain[] {
    return this.analyze(task).created;
  }

  graph(taskId: string): { nodes: Array<{ findingId: string; title: string; category: string; severity: string; endpoint: string; parameter: string; evidenceCount: number }>; edges: Array<{ from: string; to: string; relation: string; relationClass?: string; rationale?: string; weight?: number; grounds?: ChainGrounding[] }>; chains: Chain[]; capabilities: FindingCapabilityProfile[] } {
    const fScan = this.deps.findings.listAll({ taskId, lifecycle: 'promoted' }, { maxRows: 1000 });
    const findings = fScan.items.slice(0, 500).map((f) => this.deps.findings.get(f.id) ?? f);
    const cScan = this.deps.chains.listAll({ taskId }, { maxRows: 1000 });
    const chains = cScan.items.slice(0, 500);
    const graphTruncated: string[] = [];
    if (fScan.items.length > findings.length || !fScan.complete) graphTruncated.push(`graph promoted findings capped at 500 of ${fScan.items.length}`);
    if (cScan.items.length > chains.length || !cScan.complete) graphTruncated.push(`graph chains capped at 500 of ${cScan.items.length}`);
    const projectId = findings[0]?.projectId ?? chains[0]?.projectId;
    const ctx: RelationshipContext = {};
    try { if (projectId) { ctx.assets = this.deps.assets?.list({ projectId, limit: 2000 }); ctx.assetEdges = this.deps.assets?.edges(projectId, undefined, 2000); } } catch { /* optional */ }
    try { ctx.coverage = this.deps.coverage?.list(taskId, { limit: 2000 }); } catch { /* optional */ }
    try { if (projectId) ctx.knowledge = this.deps.knowledge?.list({ projectId, limit: 500 }); } catch { /* optional */ }
    const edges: Array<{ from: string; to: string; relation: string; relationClass?: string; rationale?: string; weight?: number; grounds?: ChainGrounding[] }> = [];
    for (const e of findingRelationshipGraph(findings, ctx)) edges.push({ from: e.from, to: e.to, relation: e.relation, relationClass: e.relationClass, rationale: e.rationale, weight: e.weight, ...(e.grounds ? { grounds: e.grounds } : {}) });
    for (const c of chains) {
      for (const fid of c.componentFindingIds) edges.push({ from: c.id, to: fid, relation: c.status === 'verified' ? 'verified-chain-component' : 'proposed-chain-component' });
      for (const r of c.relations ?? []) edges.push({ from: c.id, to: String(r.fromFindingId ?? ''), relation: `chain-relation:${String(r.relation ?? '')}`, relationClass: String(r.relationClass ?? ''), rationale: String(r.rationale ?? ''), grounds: Array.isArray(r.grounds) ? r.grounds as ChainGrounding[] : undefined });
    }
    return { nodes: findings.map((f) => ({ findingId: f.id, title: f.title, category: f.category, severity: f.severity, endpoint: f.endpoint, parameter: f.parameter ?? '', evidenceCount: f.evidence.length })), edges, chains, capabilities: capabilitySummary(findings), completeness: buildCompleteness({ analyzedFindings: findings.length, totalPromotedFindings: fScan.items.length, bounds: { maxGraphFindings: 500, maxGraphChains: 500 }, truncatedInputs: graphTruncated }) } as ReturnType<ChainEngine['graph']> & { capabilities: FindingCapabilityProfile[]; completeness: AnalysisCompleteness };
  }
}
