import type { Finding, ImpactAssessment, Severity, Task } from '../../shared/types.js';
import { ImpactRepo } from '../repositories/impact.js';
import { FindingRepo } from '../repositories/findings.js';
import { nowIso, sha256 } from '../crypto.js';
import type { TrafficRepo } from '../repositories/traffic.js';
import type { TaskRepo } from '../repositories/tasks.js';
import type { CoverageRepo } from '../repositories/coverage.js';
import type { AssetRepo } from '../repositories/assets.js';
import type { KnowledgeRepo } from '../repositories/knowledge.js';
import type { ChainRepo } from '../repositories/chains.js';
import { inspectArtifact, validateImpactEvidenceDeterministically } from './evidence-analysis.js';
import { verifyOastReceiptArtifacts } from './evidence-validation.js';
import type { OastService } from './oast.js';
import type { AnalysisCacheRepo } from '../repositories/analysis-cache.js';
import { buildCompleteness, deriveCapabilityProfile, type AnalysisCompleteness, type FindingCapabilityProfile } from './capabilities.js';

interface ImpactRule {
  match: RegExp; type: string; weight: number;
  hypothesis: (f: Finding) => string;
  steps: (f: Finding) => string[];
}

const IMPACT_RULES: ImpactRule[] = [
  { match: /xss/, type: 'session_or_action_compromise', weight: 12, hypothesis: (f) => `Can the script execution on ${f.endpoint} be escalated to session/token access or privileged state-changing actions as an authorized test victim in the allowed scope?`, steps: (f) => [`Confirm script execution context and accessible origin cookies/storage at ${f.endpoint}`, 'Use an authorized test account to observe whether session-bound actions/data can be accessed or triggered as victim', 'Do not exfiltrate real user data or persist access'] },
  { match: /xss/, type: 'token_or_oauth_material_access', weight: 9, hypothesis: (f) => `Does the client-side execution at ${f.endpoint} allow reading non-HttpOnly session/OAuth tokens, postMessage secrets or storage used by privileged flows?`, steps: (f) => ['Use a dedicated test account and browser context to inspect reachable storage/cookies/DOM secrets', 'Demonstrate access only to the test account token/action context', 'Stop before touching real-user sessions'] },
  { match: /idor|bola|bfla|tenant_isolation|authz|privilege_escalation|mass_assignment/, type: 'cross_user_tenant_or_privilege', weight: 12, hypothesis: (f) => `Can the authorization boundary failure on ${f.endpoint} reach cross-user, cross-tenant or higher-privilege sensitive data/actions beyond the single observed object?`, steps: (f) => [`Identify test objects/identities/resources available for ${f.endpoint}`, 'Verify sensitive data/action accessed by another authorized test identity or role with baseline control', 'Check whether write/delete/role/billing/tenant operations are similarly affected without destructive effects'] },
  { match: /idor|bola|bfla|tenant_isolation|authz|mass_assignment/, type: 'privileged_workflow_or_admin_action', weight: 8, hypothesis: (f) => `Can the object/role boundary weakness at ${f.endpoint} invoke administrative or approval workflow actions that should be restricted to a higher role?`, steps: (f) => ['Map readable/writable fields and available workflow actions for a lower-privileged test identity', 'Attempt only controlled non-destructive privileged transitions on test objects', 'Verify persisted state/read-back and cleanup'] },
  { match: /auth$|session|jwt|oauth/, type: 'account_boundary', weight: 11, hypothesis: (f) => `Does the authentication/session weakness at ${f.endpoint} allow taking over or bypassing an authorized test account or crossing an identity boundary?`, steps: (f) => [`Capture valid baseline for a dedicated test account at ${f.endpoint}`, 'Attempt controlled token/session/flow manipulation to access that test account or protected action', 'Stop before real-user impact; record limitations'] },
  { match: /ssrf/, type: 'internal_network_service_access', weight: 11, hypothesis: (f) => `Can the SSRF at ${f.endpoint} reach an authorized in-scope internal service or sensitive metadata/resource with concrete impact beyond a single callback?`, steps: (f) => [`Reconfirm callback/response behavior at ${f.endpoint} with fresh control`, 'Request only authorized in-scope internal/known endpoints to demonstrate sensitive access; avoid scanning', 'Record exact resource/response impact'] },
  { match: /ssrf|command_injection|ssti|sqli|nosqli|xxe|path_traversal|lfi|file_upload/, type: 'data_or_code_execution', weight: 10, hypothesis: (f) => `Can the injection/file weakness at ${f.endpoint} be escalated to sensitive data access or controlled code/command execution within authorized scope without destructive effects?`, steps: (f) => [`Establish minimal proof for ${f.category} at ${f.endpoint}`, 'Determine least harmful proof of sensitive data/file/command capability within test constraints', 'Do not dump bulk data or modify files/critical state'] },
  { match: /business_logic|race_condition|csrf|race/, type: 'economic_or_state_abuse', weight: 9, hypothesis: (f) => `Can the business-logic/state flaw at ${f.endpoint} be escalated to unauthorized economic value, ownership/role change or multi-step workflow abuse with authorized test data?`, steps: (f) => [`Normal baseline workflow at ${f.endpoint}`, 'Use dedicated test objects/accounts to demonstrate the invariant violation or unauthorized state transition', 'Verify resulting persistent state with a read; avoid real payments/destructive actions'] },
  { match: /business_logic|race_condition|csrf|authz|idor|bola/, type: 'cross_tenant_or_workflow_chain', weight: 7, hypothesis: (f) => `Can the weakness at ${f.endpoint} be combined with another trust boundary or workflow transition to reach cross-tenant or privileged state?`, steps: (f) => ['Identify related objects/identities/workflows sharing the same trust boundary', 'Test the minimal combined path with fresh evidence and controls', 'Record combined impact only if actually demonstrated'] },
  { match: /open_redirect|oauth|cache_poisoning|cache_deception|host_header|request_smuggling|hpp/, type: 'trust_boundary_or_cache_impact', weight: 8, hypothesis: (f) => `Can the protocol/redirect/cache flaw at ${f.endpoint} be escalated to token theft, response poisoning or cross-user content/action impact?`, steps: (f) => ['Establish baseline behavior with a control request', 'Test a controlled token/cache/redirect scenario with dedicated test data', 'Record only demonstrated impact; avoid poisoning shared production caches'] },
  { match: /graphql_authz|api/, type: 'graphql_or_schema_boundary', weight: 7, hypothesis: (f) => `Can the API/GraphQL weakness at ${f.endpoint} expose nested objects, mutations or schema fields beyond the observed operation?`, steps: (f) => ['Compare owner vs other test identity on nested fields/mutations with bounded queries', 'Verify sensitive field/action access with fresh evidence', 'Avoid high-complexity or DoS queries'] },
];

const FALLBACK_RULE: ImpactRule = {
  match: /./, type: 'account_or_data_impact', weight: 5,
  hypothesis: (x) => `Determine the concrete maximum authorized impact of ${x.category} at ${x.endpoint} with controlled test data.`,
  steps: (x) => [`Review verified impact of ${x.endpoint}`, 'Test only controlled escalation paths with dedicated test accounts within scope/policy', 'Record demonstrated impact or limitation honestly'],
};

const SEV_BASE: Record<Severity, number> = { critical: 88, high: 72, medium: 52, low: 32, info: 10 };
const SEV_ORDER: Severity[] = ['info', 'low', 'medium', 'high', 'critical'];
const WORKFLOW_TERMS = ['checkout', 'payment', 'order', 'coupon', 'refund', 'transfer', 'invite', 'subscription', 'approval', 'workflow', 'cart', 'redeem', 'role', 'billing', 'reset', 'login', 'oauth', 'callback', 'profile', 'signup', 'register'];
const SENSITIVE_TERMS = ['email', 'password', 'secret', 'token', 'ssn', 'credit', 'card', 'phone', 'address', 'private', 'sensitive', 'pii', 'balance', 'billing', 'payment', 'tenant', 'admin', 'role', 'internal', 'invoice', 'session', 'cookie'];
const OBJECT_TERMS = ['user', 'account', 'order', 'note', 'profile', 'project', 'item', 'tenant', 'org', 'invoice', 'payment', 'role', 'file', 'document', 'message', 'record', 'transaction', 'coupon', 'workspace', 'team', 'member'];

interface ImpactContext {
  identities: string[];
  roles: string[];
  tenants: string[];
  technologies: string[];
  objectTypes: string[];
  workflowHints: string[];
  sensitivityTerms: string[];
  controlSignals: string[];
  credentialHints: string[];
  authRequired: boolean;
  stateChanging: boolean;
  approvalConstrained: boolean;
  evidenceTraffic: number;
  evidenceArtifact: number;
  evidenceNote: number;
  qualityGateScore: number | null;
  relatedVerifiedFindings: number;
  verifiedChainCount: number;
  capabilities: string[];
  capabilityBasis: string;
}

function findingText(f: Finding): string {
  const parts = [f.title, f.description, f.impact, f.remediation, f.endpoint, f.parameter, f.category, ...(f.reproductionSteps ?? [])];
  if (f.request) { try { parts.push(JSON.stringify(f.request).slice(0, 10000)); } catch { /* ignore */ } }
  if (f.response) { try { parts.push(JSON.stringify(f.response).slice(0, 14000)); } catch { /* ignore */ } }
  for (const e of (f.evidence ?? []).slice(0, 12)) if (e.contentText) parts.push(String(e.contentText).slice(0, 6000));
  return parts.filter(Boolean).join('\n').slice(0, 36000);
}

function termsIn(lower: string, terms: string[]): string[] {
  return terms.filter((t) => new RegExp(`(?:^|[^a-z0-9_])${t.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}(?:$|[^a-z0-9_])`, 'i').test(lower));
}

function buildImpactContext(task: Task, finding: Finding, deps: { findings: FindingRepo; coverage?: CoverageRepo; assets?: AssetRepo; knowledge?: KnowledgeRepo; chains?: ChainRepo }): ImpactContext {
  const identities = new Set<string>(); const roles = new Set<string>(); const tenants = new Set<string>(); const technologies = new Set<string>();
  try {
    for (const c of deps.coverage?.list(task.id, { limit: 2000 }) ?? []) {
      const id = String(c.identity ?? '').trim();
      if (id && !['default', 'assessment', 'verifier', 'retest', 'chain_analyst', 'impact_escalation', 'specialist'].includes(id.toLowerCase()) && !id.startsWith('specialist:')) identities.add(id);
      if (c.role) roles.add(c.role);
    }
  } catch { /* optional */ }
  try {
    for (const a of deps.assets?.list({ projectId: task.projectId, limit: 1500 }) ?? []) {
      if (a.type === 'technology' && a.value) technologies.add(a.value);
      const meta = a.metadata ?? {};
      for (const r of (meta.roles as string[] | undefined) ?? []) if (r) roles.add(String(r));
      for (const t of (meta.tenants as string[] | undefined) ?? []) if (t) tenants.add(String(t));
    }
  } catch { /* optional */ }
  try {
    for (const k of deps.knowledge?.list({ projectId: task.projectId, limit: 500 }) ?? []) {
      const val = k.title.replace(/[^a-z0-9_-]/gi, '').slice(0, 40);
      if (val.length >= 2) {
        if (k.category === 'role') roles.add(val);
        if (k.category === 'tenant') tenants.add(val);
      }
    }
  } catch { /* optional */ }
  const text = findingText(finding);
  const lower = text.toLowerCase();
  let requestText = ''; try { requestText = JSON.stringify(finding.request ?? ''); } catch { /* ignore */ }
  const endpointLower = String(finding.endpoint ?? '').toLowerCase();
  const authRequired = !/unauthenticated|without auth|no auth|public(?:ly)? accessible|anonymous access/i.test(lower) && (/auth|login|session|account|profile|admin|tenant|user|order/i.test(endpointLower) || /cookie|authorization|bearer/i.test(requestText));
  const stateChanging = ['POST', 'PUT', 'PATCH', 'DELETE'].includes(String(finding.method ?? '').toUpperCase()) || /business_logic|race|csrf|mass_assignment/i.test(finding.category) || termsIn(lower, ['checkout', 'payment', 'transfer', 'refund', 'coupon', 'role']).length > 0;
  const controlSignals: string[] = [];
  for (const [label, re] of [['HttpOnly', /httponly/i], ['SameSite', /samesite/i], ['CSP', /content-security-policy|\bcsp\b/i], ['CSRF token', /csrf[- ]?token|anti-csrf/i], ['Origin check', /origin check|same-origin/i], ['Rate limit', /rate[- ]?limit/i], ['MFA', /\bmfa\b|multi[- ]factor/i], ['RBAC', /\brbac\b|role[- ]based/i], ['Signed token', /signed token|signature valid|hmac/i], ['Encryption', /encrypted|aes[- ]?256/i]] as Array<[string, RegExp]>) {
    if (re.test(lower)) controlSignals.push(label);
  }
  let evidenceTraffic = 0; let evidenceArtifact = 0; let evidenceNote = 0;
  for (const e of finding.evidence ?? []) {
    if (e.kind === 'traffic') evidenceTraffic++;
    else if (e.kind === 'screenshot' || e.kind === 'artifact') evidenceArtifact++;
    else evidenceNote++;
  }
  let related = 0; let verifiedChains = 0;
  try {
    const others = deps.findings.listAll({ taskId: task.id, lifecycle: 'promoted' }, { maxRows: 1000 }).items.filter((x) => x.id !== finding.id);
    const host = (() => { try { return new URL(finding.endpoint, 'http://local').host; } catch { return ''; } })();
    related = others.filter((x) => {
      const xh = (() => { try { return new URL(x.endpoint, 'http://local').host; } catch { return ''; } })();
      return (host && xh === host) || x.projectId === finding.projectId && (x.category === finding.category || (finding.parameter && x.parameter === finding.parameter));
    }).length;
  } catch { /* optional */ }
  try { verifiedChains = deps.chains?.list({ taskId: task.id, status: 'verified', limit: 100 }).filter((c) => c.componentFindingIds.includes(finding.id)).length ?? 0; } catch { /* optional */ }
  const credentialHints = termsIn(lower, ['token', 'secret', 'password', 'cookie', 'session', 'oauth', 'jwt', 'api_key', 'authorization', 'reset']);
  const capProfile = deriveCapabilityProfile(finding);
  return {
    identities: [...identities].slice(0, 10), roles: [...roles].slice(0, 15), tenants: [...tenants].slice(0, 15), technologies: [...technologies].slice(0, 15),
    objectTypes: termsIn(lower, OBJECT_TERMS).concat((finding.parameter ?? '').toLowerCase().split(/[^a-z0-9]+/).filter((x) => OBJECT_TERMS.includes(x))).filter((x, i, arr) => arr.indexOf(x) === i).slice(0, 10),
    workflowHints: termsIn(lower, WORKFLOW_TERMS).slice(0, 10),
    sensitivityTerms: termsIn(lower, SENSITIVE_TERMS).slice(0, 12),
    controlSignals, credentialHints: credentialHints.slice(0, 8),
    authRequired, stateChanging, approvalConstrained: stateChanging && !task.allowDestructive,
    evidenceTraffic, evidenceArtifact, evidenceNote,
    qualityGateScore: finding.qualityGate?.score ?? null,
    relatedVerifiedFindings: related, verifiedChainCount: verifiedChains,
    capabilities: capProfile.provides,
    capabilityBasis: capProfile.provides.length ? capProfile.provides.join(', ') : 'none derived',
  };
}

function endpointValue(endpoint: string): { score: number; why: string } {
  const e = endpoint.toLowerCase();
  if (/admin|billing|payment|role|tenant|org|oauth|token|session|account|invite|refund|transfer/.test(e)) return { score: 12, why: 'sensitive auth/admin/business endpoint' };
  if (/\/api\/|graphql|user|order|profile|upload|webhook|checkout/.test(e)) return { score: 7, why: 'high-value API/object/business endpoint' };
  return { score: 0, why: 'standard endpoint' };
}

const IDENTITY_RULES = new Set(['cross_user_tenant_or_privilege', 'privileged_workflow_or_admin_action', 'account_boundary', 'cross_tenant_or_workflow_chain', 'graphql_or_schema_boundary']);
const TENANT_RULES = new Set(['cross_user_tenant_or_privilege', 'privileged_workflow_or_admin_action', 'cross_tenant_or_workflow_chain']);
const STATE_RULES = new Set(['economic_or_state_abuse', 'cross_tenant_or_workflow_chain', 'privileged_workflow_or_admin_action', 'trust_boundary_or_cache_impact']);
const DATA_RULES = new Set(['data_or_code_execution', 'internal_network_service_access', 'cross_user_tenant_or_privilege', 'account_boundary', 'token_or_oauth_material_access']);

const IMPACT_CAPABILITY_RELEVANCE: Record<string, string[]> = {
  cross_user_tenant_or_privilege: ['object_boundary_access', 'auth_boundary_weakness', 'credential_or_secret', 'schema_api_surface'],
  privileged_workflow_or_admin_action: ['privilege_boundary_access', 'state_change_trigger', 'auth_boundary_weakness'],
  account_boundary: ['auth_boundary_weakness', 'credential_or_secret', 'auth_flow_weakness'],
  internal_network_service_access: ['server_side_request', 'internal_network_position'],
  data_or_code_execution: ['command_or_code_execution', 'file_content_control', 'server_side_request', 'sensitive_data_access'],
  economic_or_state_abuse: ['state_change_trigger', 'workflow_state_manipulation', 'economy_state_impact', 'cross_site_request'],
  cross_tenant_or_workflow_chain: ['object_boundary_access', 'state_change_trigger', 'workflow_state_manipulation', 'privilege_boundary_access'],
  session_or_action_compromise: ['client_script_execution', 'victim_browser_context', 'state_change_trigger', 'credential_or_secret'],
  token_or_oauth_material_access: ['credential_or_secret', 'client_script_execution', 'auth_flow_weakness'],
  trust_boundary_or_cache_impact: ['redirect_control', 'trust_boundary_manipulation', 'cache_or_trust_boundary'],
  graphql_or_schema_boundary: ['schema_api_surface', 'auth_boundary_weakness', 'object_boundary_access'],
  account_or_data_impact: ['sensitive_data_access', 'object_boundary_access', 'auth_boundary_weakness'],
};

export interface ImpactAnalysisStats {
  mode: 'full' | 'incremental' | 'cached';
  cacheHit: boolean;
  totalFindings: number;
  changedFindingIds: string[];
  evaluatedFindings: number;
  reusedFindings: number;
  created: number;
  durationMs: number;
  completeness: AnalysisCompleteness;
}

export interface ImpactAnalysisResult {
  created: ImpactAssessment[];
  stats: ImpactAnalysisStats;
  capabilities: FindingCapabilityProfile[];
}

/** Proposes multiple ranked, controlled, authorized escalation hypotheses per promoted finding using available target/identity/control context. Verified only by fresh evidence via Impact Specialist. */
export class ImpactEngine {
  constructor(private readonly deps: { impact: ImpactRepo; findings: FindingRepo; traffic?: TrafficRepo; tasks?: TaskRepo; coverage?: CoverageRepo; assets?: AssetRepo; knowledge?: KnowledgeRepo; chains?: ChainRepo; oast?: OastService; cache?: AnalysisCacheRepo }) {}

  private impactContextAudit(task: Task): { hash: string; truncatedInputs: string[] } {
    const truncatedInputs: string[] = [];
    let coverageRows: unknown[] = [];
    let assetRows: unknown[] = [];
    let knowledgeRows: unknown[] = [];
    let chainRows: unknown[] = [];
    try {
      const cov = this.deps.coverage?.listAll(task.id, {}, { maxRows: 4000 });
      if (cov) { coverageRows = cov.items.map((c) => [c.id, c.status, c.updatedAt, c.parameter, c.location, c.authState, c.role, c.identityFp]).sort((a, b) => String(a[0]).localeCompare(String(b[0]))); if (!cov.complete) truncatedInputs.push('impact coverage exceeded 4000 rows'); }
    } catch { /* optional */ }
    try {
      const assets = this.deps.assets?.listAll({ projectId: task.projectId }, { maxRows: 3000 });
      if (assets) { assetRows = assets.items.map((a) => [a.id, a.type, a.value, a.lastSeen]).sort((a, b) => String(a[0]).localeCompare(String(b[0]))); if (!assets.complete) truncatedInputs.push('impact assets exceeded 3000 rows'); }
    } catch { /* optional */ }
    try {
      const knowledge = this.deps.knowledge?.listAll({ projectId: task.projectId }, { maxRows: 1000 });
      if (knowledge) { knowledgeRows = knowledge.items.map((k) => [k.id, k.category, k.title, k.updatedAt]).sort((a, b) => String(a[0]).localeCompare(String(b[0]))); if (!knowledge.complete) truncatedInputs.push('impact knowledge exceeded 1000 rows'); }
    } catch { /* optional */ }
    try {
      const chains = this.deps.chains?.listAll({ taskId: task.id, status: 'verified' }, { maxRows: 1000 });
      if (chains) { chainRows = chains.items.map((c) => [c.id, c.status, c.componentFindingIds, c.combinedImpact]).sort((a, b) => String(a[0]).localeCompare(String(b[0]))); if (!chains.complete) truncatedInputs.push('impact verified chains exceeded 1000 rows'); }
    } catch { /* optional */ }
    const material = { coverage: coverageRows, assets: assetRows, knowledge: knowledgeRows, chains: chainRows };
    return { hash: sha256(JSON.stringify(material)).slice(0, 32), truncatedInputs };
  }

  private impactContextHash(task: Task): string { return this.impactContextAudit(task).hash; }

  private impactStateHash(items: ImpactAssessment[]): string {
    const material = items.map((x) => ({ id: x.id, findingId: x.findingId, type: x.escalationType, status: x.status, score: x.rankScore ?? 0 })).sort((a, b) => a.id.localeCompare(b.id));
    return sha256(JSON.stringify(material)).slice(0, 32);
  }

  lastAnalysis(taskId: string): ImpactAnalysisStats | null {
    const row = this.deps.cache?.get(taskId, 'impact:last_stats');
    return row ? (row.result as unknown as ImpactAnalysisStats) : null;
  }

  private rank(f: Finding, rule: ImpactRule, index: number, ctx: ImpactContext): { score: number; rationale: string[] } {
    const rationale: string[] = [];
    let score = SEV_BASE[f.severity] ?? 40;
    rationale.push(`finding severity ${f.severity} => base ${score}`);
    const relevantCaps = (IMPACT_CAPABILITY_RELEVANCE[rule.type] ?? IMPACT_CAPABILITY_RELEVANCE.account_or_data_impact!).filter((c) => ctx.capabilities.includes(c));
    if (relevantCaps.length) {
      score += 2;
      rationale.push(`capability basis (${relevantCaps.join(', ')}) directly supports ${rule.type} +2`);
    } else if (ctx.capabilities.length) {
      rationale.push(`finding capabilities (${ctx.capabilities.slice(0, 6).join(', ')}) are indirect for ${rule.type}`);
    }
    score += rule.weight;
    rationale.push(`escalation hypothesis fit (${rule.type}) +${rule.weight}`);
    const ev = endpointValue(f.endpoint);
    score += ev.score;
    if (ev.score) rationale.push(`${ev.why} +${ev.score}`);
    if (f.parameter) { score += 2; rationale.push(`identified input/object parameter ${f.parameter} +2`); }
    const weightedEv = Math.min(10, ctx.evidenceTraffic * 2 + ctx.evidenceArtifact * 2 + ctx.evidenceNote);
    score += weightedEv;
    rationale.push(`verified evidence backing (${ctx.evidenceTraffic} traffic, ${ctx.evidenceArtifact} artifact, ${ctx.evidenceNote} note) +${weightedEv}`);
    if (ctx.qualityGateScore !== null && ctx.qualityGateScore >= 80) { score += 2; rationale.push(`quality gate score ${ctx.qualityGateScore} +2`); }
    if (f.confidence === 'high') { score += 4; rationale.push('high-confidence verified finding +4'); }
    if (f.impact && /cross[- ]tenant|admin|account takeover|sensitive|privilege|code execution/i.test(f.impact)) { score += 4; rationale.push('impact statement indicates high-value target +4'); }
    if (ctx.sensitivityTerms.length && DATA_RULES.has(rule.type)) {
      const add = Math.min(4, ctx.sensitivityTerms.length);
      score += add; rationale.push(`sensitive data context (${ctx.sensitivityTerms.slice(0, 5).join(', ')}) +${add}`);
    }
    if (IDENTITY_RULES.has(rule.type)) {
      if (ctx.identities.length >= 2) { score += 6; rationale.push(`known distinct test identities available (${ctx.identities.length}: ${ctx.identities.slice(0, 4).join(', ')}) +6`); }
      else if (ctx.identities.length === 1) { score += 1; rationale.push(`one named test identity recorded (${ctx.identities[0]}); a second controlled identity/role is still required +1`); }
      else { score -= 4; rationale.push('no named test identities recorded in coverage; requires dedicated authorized test identities -4'); }
      if (ctx.authRequired && !ctx.identities.length) { score -= 2; rationale.push('endpoint appears authenticated but no identities are recorded -2'); }
    }
    if (TENANT_RULES.has(rule.type) && ctx.tenants.length) {
      score += 5; rationale.push(`known tenant context(s): ${ctx.tenants.slice(0, 4).join(', ')} +5`);
    }
    if (rule.type === 'privileged_workflow_or_admin_action' && ctx.roles.length) {
      score += 4; rationale.push(`known role context(s): ${ctx.roles.slice(0, 4).join(', ')} +4`);
    }
    if ((rule.type === 'token_or_oauth_material_access' || rule.type === 'session_or_action_compromise')) {
      if (ctx.credentialHints.length) { score += 3; rationale.push(`credential/session context in finding evidence (${ctx.credentialHints.slice(0, 4).join(', ')}) +3`); }
      for (const ctrl of ctx.controlSignals) {
        if ((rule.type === 'token_or_oauth_material_access' && (ctrl === 'HttpOnly' || ctrl === 'SameSite')) || (rule.type === 'session_or_action_compromise' && ctrl === 'CSP')) {
          score -= 5; rationale.push(`observed control signal ${ctrl} limits this hypothesis -5`);
        }
      }
    }
    if (STATE_RULES.has(rule.type)) {
      if (ctx.workflowHints.length) { const add = Math.min(4, ctx.workflowHints.length); score += add; rationale.push(`business workflow context (${ctx.workflowHints.slice(0, 5).join(', ')}) +${add}`); }
      if (ctx.stateChanging) { score += 2; rationale.push('state-changing workflow/surface increases potential consequence +2'); }
      if (ctx.objectTypes.length) { score += 2; rationale.push(`object ownership context (${ctx.objectTypes.slice(0, 4).join(', ')}) +2`); }
    }
    if (DATA_RULES.has(rule.type) && ctx.authRequired && ctx.identities.length) { score += 2; rationale.push('authenticated context with available test identity +2'); }
    if (rule.type === 'trust_boundary_or_cache_impact' && (ctx.authRequired || ctx.workflowHints.length)) { score += 2; rationale.push('trust/business context relevant to redirect/token/cache impact +2'); }
    if (ctx.relatedVerifiedFindings > 0) { const add = Math.min(5, ctx.relatedVerifiedFindings * 2); score += add; rationale.push(`${ctx.relatedVerifiedFindings} related verified finding(s) in same service/context +${add}`); }
    if (ctx.verifiedChainCount > 0) { score += 4; rationale.push(`finding participates in ${ctx.verifiedChainCount} verified chain(s) +4`); }
    if (ctx.approvalConstrained && ctx.stateChanging) rationale.push('task approval policy applies to state-changing escalation steps (prerequisite constraint, not a scoring bonus)');
    if (ctx.controlSignals.length) rationale.push(`observed controls to account for: ${ctx.controlSignals.join(', ')}`);
    score -= index * 4;
    if (index > 0) rationale.push(`secondary hypothesis ordering -${index * 4}`);
    return { score: Math.max(0, Math.min(100, Math.round(score))), rationale };
  }

  private contextHypothesisAddon(f: Finding, rule: ImpactRule, ctx: ImpactContext): string {
    const bits: string[] = [];
    if (IDENTITY_RULES.has(rule.type)) {
      if (ctx.identities.length >= 2) bits.push(`Known test context: ${ctx.identities.length} identities (${ctx.identities.slice(0, 4).join(', ')})${ctx.roles.length ? `, roles ${ctx.roles.slice(0, 4).join(', ')}` : ''}${ctx.tenants.length ? `, tenants ${ctx.tenants.slice(0, 4).join(', ')}` : ''} are available for controlled cross-boundary comparison.`);
      else bits.push(`Only ${ctx.identities.length} named test identity context(s) are recorded; dedicated second authorized identity/tenant${ctx.tenants.length ? ` (known tenant context: ${ctx.tenants.slice(0, 3).join(', ')})` : ''} must be provisioned before claiming cross-boundary impact.`);
    }
    if (STATE_RULES.has(rule.type) && ctx.workflowHints.length) bits.push(`Observed workflow/object context: ${ctx.workflowHints.slice(0, 5).join(', ')}${ctx.objectTypes.length ? `; objects ${ctx.objectTypes.slice(0, 4).join(', ')}` : ''}.`);
    if (rule.type === 'token_or_oauth_material_access' && ctx.controlSignals.length) bits.push(`Finding evidence mentions controls (${ctx.controlSignals.join(', ')}); focus on token/storage material not protected by those controls.`);
    if (ctx.approvalConstrained && ctx.stateChanging) bits.push('This is a state-changing path under the task approval policy; obtain operator approval where required and use only controlled lab/test data.');
    if (ctx.relatedVerifiedFindings || ctx.verifiedChainCount) bits.push(`Context includes ${ctx.relatedVerifiedFindings} related verified finding(s) and ${ctx.verifiedChainCount} verified chain(s).`);
    if (ctx.capabilities.length) bits.push(`Derived capability basis: ${ctx.capabilityBasis}.`);
    void f;
    return bits.filter(Boolean).join(' ');
  }

  private contextSteps(f: Finding, rule: ImpactRule, ctx: ImpactContext): string[] {
    const steps: string[] = [];
    if (IDENTITY_RULES.has(rule.type)) {
      if (ctx.identities.length >= 2) steps.push(`Use authorized test identities (${ctx.identities.slice(0, 4).join(', ')}) with a baseline owner request first; compare object/tenant/role-bound data or actions.`);
      else steps.push('Provision/record a second dedicated authorized test identity or tenant; capture owner vs second-identity baseline and attack evidence.');
    }
    if (STATE_RULES.has(rule.type) && ctx.workflowHints.length) steps.push(`Exercise the observed workflow context (${ctx.workflowHints.slice(0, 4).join(', ')}) with dedicated test objects and read back persisted state.`);
    if (rule.type === 'token_or_oauth_material_access' && ctx.controlSignals.length) steps.push(`Account for observed control signal(s) (${ctx.controlSignals.join(', ')}); test only reachable token/storage paths not blocked by them.`);
    if (ctx.approvalConstrained && ctx.stateChanging) steps.push('Follow the task approval policy before any state-changing request; keep the test within controlled test data.');
    if (ctx.sensitivityTerms.length && DATA_RULES.has(rule.type)) steps.push(`Limit collection to a minimal marker/test record demonstrating the sensitive field(s) context (${ctx.sensitivityTerms.slice(0, 4).join(', ')}) without bulk extraction.`);
    if (ctx.capabilities.length) steps.push(`Demonstrate the capability transition from (${ctx.capabilities.slice(0, 5).join(', ')}) to a concrete escalation effect with fresh evidence and baseline control.`);
    void f;
    return steps;
  }

  analyze(task: Task, opts: { incremental?: boolean; force?: boolean } = {}): ImpactAnalysisResult {
    const started = Date.now();
    const bounds = { maxFindings: 400, maxExistingImpacts: 5000, maxCoverage: 4000, maxAssets: 3000, maxKnowledge: 1000, maxChains: 1000 };
    const promotedScan = this.deps.findings.listAll({ taskId: task.id, lifecycle: 'promoted' }, { batchSize: 1000, maxRows: 20000 });
    const promotedEligible = promotedScan.items.map((f) => this.deps.findings.get(f.id) ?? f);
    const totalPromotedAvailable = promotedEligible.length;
    const promoted = promotedEligible.slice(0, bounds.maxFindings);
    const truncatedInputs: string[] = [];
    if (!promotedScan.complete) truncatedInputs.push('impact promoted findings scan exceeded 20000 rows');
    const capabilities = promoted.map(deriveCapabilityProfile);
    const capById = new Map(capabilities.map((c) => [c.findingId, c]));
    const existingScan = this.deps.impact.listAll({ taskId: task.id }, { batchSize: 500, maxRows: bounds.maxExistingImpacts });
    if (!existingScan.complete) truncatedInputs.push(`existing impact assessments exceeded ${bounds.maxExistingImpacts} rows`);
    const existing = existingScan.items;
    const totalFindings = promoted.length;
    let completeness = buildCompleteness({ analyzedFindings: promoted.length, totalPromotedFindings: totalPromotedAvailable, bounds, truncatedInputs });
    if (!promoted.length) {
      const stats: ImpactAnalysisStats = { mode: 'full', cacheHit: false, totalFindings: 0, changedFindingIds: [], evaluatedFindings: 0, reusedFindings: 0, created: 0, durationMs: Date.now() - started, completeness };
      return { created: [], stats, capabilities };
    }
    const findingHashes: Record<string, string> = Object.fromEntries(capabilities.map((c) => [c.findingId, c.hash]));
    const contextAudit = this.impactContextAudit(task);
    truncatedInputs.push(...contextAudit.truncatedInputs);
    completeness = buildCompleteness({ analyzedFindings: promoted.length, totalPromotedFindings: totalPromotedAvailable, bounds, truncatedInputs });
    const contextHash = contextAudit.hash;
    const currentStateHash = this.impactStateHash(existing);
    const inputHash = sha256(JSON.stringify({ findingHashes, contextHash, impactStateHash: currentStateHash })).slice(0, 32);
    const prev = this.deps.cache?.get(task.id, 'impact:snapshot');
    const prevData = prev?.result as { inputHash?: string; contextHash?: string; impactStateHash?: string; findingHashes?: Record<string, string> } | undefined;
    if (!opts.force && prevData && prevData.inputHash === inputHash) {
      return { created: [], stats: { mode: 'cached', cacheHit: true, totalFindings, changedFindingIds: [], evaluatedFindings: 0, reusedFindings: totalFindings, created: 0, durationMs: Date.now() - started, completeness }, capabilities };
    }
    let mode: 'full' | 'incremental' = 'full';
    let changedIds = promoted.map((f) => f.id);
    if (!opts.force && opts.incremental !== false && prevData && prevData.contextHash === contextHash && prevData.impactStateHash === currentStateHash && prevData.findingHashes) {
      const currentIds = new Set(promoted.map((f) => f.id));
      const missing = Object.keys(prevData.findingHashes).some((id) => !currentIds.has(id));
      if (!missing) {
        const changed = capabilities.filter((c) => prevData.findingHashes![c.findingId] !== c.hash).map((c) => c.findingId);
        if (changed.length) { mode = 'incremental'; changedIds = changed; }
      }
    }
    const targetSet = new Set(changedIds);
    const target = mode === 'incremental' ? promoted.filter((f) => targetSet.has(f.id)) : promoted;
    const created: ImpactAssessment[] = [];
    for (const f of target) {
      const cap = capById.get(f.id);
      let matched = IMPACT_RULES.filter((r) => r.match.test(f.category));
      if (!matched.length) matched = [FALLBACK_RULE];
      const ctx = buildImpactContext(task, f, this.deps);
      if (cap) { ctx.capabilities = cap.provides; ctx.capabilityBasis = cap.provides.length ? cap.provides.join(', ') : ctx.capabilityBasis; }
      const scored = matched.map((rule, idx) => {
        const { score, rationale } = this.rank(f, rule, idx, ctx);
        return { rule, score, rationale };
      }).sort((a, b) => b.score - a.score);
      for (const { rule, score, rationale } of scored) {
        if (existing.some((x) => x.findingId === f.id && x.escalationType === rule.type) || created.some((x) => x.findingId === f.id && x.escalationType === rule.type)) continue;
        const baseHyp = rule.hypothesis(f);
        const addon = this.contextHypothesisAddon(f, rule, ctx);
        const hypothesis = `${baseHyp}${addon ? ` ${addon}` : ''}`.slice(0, 2000);
        const suggestedSteps = [...rule.steps(f), ...this.contextSteps(f, rule, ctx)].slice(0, 12);
        created.push(this.deps.impact.create({ taskId: task.id, projectId: task.projectId, findingId: f.id, escalationType: rule.type, hypothesis, suggestedSteps, rankScore: score, rationale }));
      }
    }
    const stats: ImpactAnalysisStats = { mode, cacheHit: false, totalFindings, changedFindingIds: changedIds, evaluatedFindings: target.length, reusedFindings: Math.max(0, totalFindings - target.length), created: created.length, durationMs: Date.now() - started, completeness };
    if (this.deps.cache) {
      const afterScan = this.deps.impact.listAll({ taskId: task.id }, { batchSize: 500, maxRows: bounds.maxExistingImpacts });
      const afterStateHash = this.impactStateHash(afterScan.items);
      const snapshotInputHash = sha256(JSON.stringify({ findingHashes, contextHash, impactStateHash: afterStateHash })).slice(0, 32);
      this.deps.cache.set(task.id, 'impact:snapshot', snapshotInputHash, { inputHash: snapshotInputHash, contextHash, impactStateHash: afterStateHash, findingHashes, completeness, updatedAt: nowIso() });
      this.deps.cache.set(task.id, 'impact:last_stats', snapshotInputHash, stats as unknown as Record<string, unknown>);
    }
    return { created, stats, capabilities };
  }

  propose(task: Task): ImpactAssessment[] {
    return this.analyze(task).created;
  }

  /**
   * Demonstrated-only severity upgrade. Requires a completed `demonstrated` impact assessment with
   * fresh relevant evidence, assessment/session ownership, applicable escalation type, observed
   * concrete impact narrative and a higher advisory severity. Hypothetical or not_demonstrated
   * assessments can never change a finding's severity.
   */
  applyDemonstratedUpgrade(task: Task, findingId: string, assessmentId?: string): { ok: boolean; error?: string; finding?: Finding; assessment?: ImpactAssessment } {
    const finding = this.deps.findings.get(findingId);
    if (!finding || finding.taskId !== task.id) return { ok: false, error: 'finding not found for this task' };
    const assessments = this.deps.impact.list({ taskId: task.id, findingId, limit: 100 });
    const candidates = assessmentId ? assessments.filter((a) => a.id === assessmentId || a.id.startsWith(assessmentId)) : assessments.filter((a) => a.status === 'demonstrated');
    const demo = candidates.find((a) => a.taskId === task.id && a.findingId === finding.id && a.status === 'demonstrated' && a.additionalSeverity && a.demonstratedImpact.trim().length >= 15 && Object.keys(a.evidence ?? {}).length > 0);
    if (!demo) return { ok: false, error: 'no completed demonstrated impact assessment with fresh evidence, demonstrated impact and advisory additional_severity exists for this finding; hypothetical impact cannot upgrade severity' };
    if (demo.reasoning.trim().length < 20) return { ok: false, error: 'demonstrated impact assessment requires reasoning explaining what was tested and observed (>=20 chars)' };
    const order = SEV_ORDER;
    if (order.indexOf(demo.additionalSeverity as Severity) <= order.indexOf(finding.severity)) return { ok: false, error: `advisory severity ${demo.additionalSeverity} does not exceed current finding severity ${finding.severity}` };
    const evidence = demo.evidence as Record<string, unknown>;
    const trafficIds = Array.isArray(evidence.traffic_ids) ? evidence.traffic_ids.map(String) : [];
    const artifactIds = Array.isArray(evidence.artifact_ids) ? evidence.artifact_ids.map(String) : [];
    if (!trafficIds.length && !artifactIds.length) return { ok: false, error: 'demonstrated assessment lacks machine-verifiable fresh evidence IDs' };
    const evidenceSessionId = typeof evidence.sessionId === 'string' && evidence.sessionId ? evidence.sessionId : null;
    if (!demo.verificationSessionId) return { ok: false, error: 'demonstrated assessment lacks a recorded independent impact verification session' };
    if (evidenceSessionId && evidenceSessionId !== demo.verificationSessionId) return { ok: false, error: 'demonstrated assessment evidence session does not match the recorded impact verification session' };
    const sessionId = demo.verificationSessionId;
    const matchedRules = IMPACT_RULES.filter((r) => r.match.test(finding.category));
    const applicableEscalationTypes = (matchedRules.length ? matchedRules : [FALLBACK_RULE]).map((r) => r.type);
    if (this.deps.traffic && this.deps.tasks) {
      const trafficRows = trafficIds.map((id) => this.deps.traffic!.get(id));
      const artifactRows = artifactIds.map((id) => this.deps.tasks!.getArtifactRow(id));
      const inspected = artifactRows.map((row) => row ? inspectArtifact(row) : undefined);
      const oastCheck = verifyOastReceiptArtifacts(task.id, artifactRows, this.deps.oast);
      const checks = validateImpactEvidenceDeterministically({
        findingId: finding.id, assessmentId: demo.id, assessmentCreatedAt: demo.createdAt, sessionId, evidence, traffic: trafficRows, artifacts: inspected,
        findingCategory: finding.category, findingEndpoint: finding.endpoint, findingVerifiedAt: finding.verifiedAt,
        escalationType: demo.escalationType, applicableEscalationTypes,
        additionalSeverity: demo.additionalSeverity, findingSeverity: finding.severity,
        assessmentSessionId: demo.verificationSessionId, demonstratedImpact: demo.demonstratedImpact,
        oastReceipts: oastCheck.verified, oastReceiptProblems: oastCheck.httpProblems,
        oastDnsReceipts: oastCheck.verifiedDns, oastDnsReceiptProblems: oastCheck.dnsProblems,
      });
      const failed = checks.filter((c) => c.blocking && !c.passed);
      if (failed.length) return { ok: false, error: `demonstrated impact evidence failed deterministic validation: ${failed.map((c) => `${c.label}: ${c.detail}`).join('; ').slice(0, 900)}` };
    } else if (!sessionId && trafficIds.length) {
      return { ok: false, error: 'demonstrated assessment lacks verified impact session ownership' };
    }
    const updated = this.deps.findings.update(finding.id, { severity: demo.additionalSeverity as Severity, impact: `${finding.impact}\n\nDemonstrated escalation (${demo.id}, ${demo.escalationType}): ${demo.demonstratedImpact}`.slice(0, 4000) });
    return { ok: true, finding: updated, assessment: demo };
  }
}
