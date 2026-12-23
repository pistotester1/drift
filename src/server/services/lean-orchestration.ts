import type { Finding, OrchestrationMode, PolicyRecord, Task } from '../../shared/types.js';
import { FINDING_CATEGORIES } from '../../shared/types.js';
import { ScopeEngine } from '../scope.js';
import { assetMatchesRule } from './policy.js';

export interface DeterministicTriageCheck { id: string; passed: boolean; detail: string }
export interface DeterministicTriageResult {
  decision: 'proceed' | 'reject' | 'needs_evidence';
  reasoning: string;
  validationPlan: string;
  checks: DeterministicTriageCheck[];
  mode: 'deterministic-lean';
  evaluatedAt: string;
}

const VALIDATION_PLANS: Record<string, string> = {
  xss: 'Fresh verifier must capture a benign baseline and the XSS payload, confirm raw executable markup in active HTML context with no blocking CSP, and attach fresh traffic/artifact evidence for both.',
  dom_xss: 'Fresh verifier must run a fresh DOM XSS browser scan with a new unique marker, clean baseline and browser-captured execution artifact containing the marker.',
  csrf: 'Fresh verifier must send a cross-origin state-changing request without anti-CSRF token then a follow-up read-back showing persisted state compared with clean baseline.',
  sqli: 'Fresh verifier must capture matched baseline, true/false boolean and quote/error requests and confirm normalized differential/database error absent from baseline with fresh traffic.',
  nosqli: 'Fresh verifier must capture matched baseline and NoSQL operator payload in JSON confirming denied/empty baseline becomes structured data or error differential with fresh traffic.',
  ssti: 'Fresh verifier must capture baseline and template-expression payload responses showing evaluated template result absent from baseline and negative control.',
  command_injection: 'Fresh verifier must capture baseline and benign timing/OAST sentinel proof for command injection with clean control and ledger-verified callback/receipt if blind.',
  xxe: 'Fresh verifier must capture well-formed baseline XML and external-entity attack traffic showing in-band known-file signature absent from control or ledger-verified HTTP/DNS OAST receipt; parser errors alone are insufficient.',
  ssrf: 'Fresh verifier must capture a clean baseline control and callback injection request, confirming a persisted HTTP/DNS OAST interaction/receipt absent from baseline.',
  insecure_deserialization: 'Fresh verifier must confirm serialized-object indicator exists and reproduce repeatable timing separation or ledger-verified HTTP/DNS OAST sentinel callback; stack traces alone are insufficient.',
  request_smuggling: 'Fresh verifier must reproduce an unsolicited second canary response with clean control or a repeatable >=3-sample timing differential on bounded fresh connections.',
  idor: 'Fresh verifier must request the object with owner baseline identity and attacker identity, comparing response data to prove unauthorized sensitive access with fresh traffic.',
  bola: 'Fresh verifier must request the object with owner baseline identity and attacker identity, comparing response data to prove unauthorized sensitive access with fresh traffic.',
  bfla: 'Fresh verifier must request the privileged function with baseline role and attacker role identities, confirming unauthorized action or sensitive response with fresh traffic.',
  authz: 'Fresh verifier must request the endpoint with baseline authorized identity and attacker identity, comparing body/state for unauthorized sensitive data or action with fresh traffic.',
  tenant_isolation: 'Fresh verifier must request the tenant resource with tenant A baseline and tenant B identity, confirming cross-tenant sensitive data access with fresh traffic.',
  mass_assignment: 'Fresh verifier must send baseline profile update and read-back, then over-posted privileged field update and follow-up read-back confirming persisted change versus baseline.',
  business_logic: 'Fresh verifier must execute workflow baseline precursor and tampered step with before/after read-back confirming accepted changed business state and invariant violation.',
  race_condition: 'Fresh verifier must send a bounded concurrent burst and capture all responses, confirming multiple successful distinct state outcomes beyond the single-use invariant.',
  subdomain_takeover: 'Fresh verifier must verify live provider CNAME plus fresh scoped provider-specific unclaimed signature response and proof artifact; CNAME-only/generic 404 is insufficient.',
};

export function validationPlanForCategory(category: string): string {
  return VALIDATION_PLANS[String(category ?? '').toLowerCase()] || 'Fresh verifier must capture baseline/control and attack evidence in an independent session, compare identity/state/context behavior, and confirm class-specific security impact with fresh traffic/artifact evidence.';
}

function resolveEndpointUrl(task: Task, finding: Finding): string {
  let endpointUrl = finding.endpoint || '';
  if (endpointUrl && !/^https?:\/\//i.test(endpointUrl)) {
    try {
      const base = /^https?:\/\//i.test(task.target) ? task.target : `http://${task.target}`;
      endpointUrl = new URL(endpointUrl, base.endsWith('/') ? base : base + '/').toString();
    } catch { /* keep raw */ }
  }
  return endpointUrl;
}

/**
 * Deterministic replacement for the validator-triage LLM role in lean mode. Reuses the
 * same underlying scope/policy/evidence/category contracts that the verifier/quality gate
 * enforce; it cannot confirm or falsify a finding, only proceed/reject/request evidence.
 */
export async function deterministicTriageCandidate(input: { task: Task; finding: Finding; policy?: PolicyRecord | null }): Promise<DeterministicTriageResult> {
  const { task, finding, policy } = input;
  const checks: DeterministicTriageCheck[] = [];
  const machineEvidence = finding.evidence.filter((e) => e.kind === 'traffic' ? Boolean(e.trafficId) : e.kind === 'artifact' || e.kind === 'screenshot' ? Boolean(e.artifactId) : false);
  const hashed = finding.evidence.length > 0 && finding.evidence.every((e) => Boolean(e.sha256));
  const categoryOk = (FINDING_CATEGORIES as readonly string[]).includes(finding.category);
  const endpointUrl = resolveEndpointUrl(task, finding);
  let scopeOk = false; let scopeDetail = 'Finding lacks endpoint';
  if (endpointUrl) {
    const scope = new ScopeEngine(task.scope, undefined, { policyRules: policy?.rules });
    const res = await scope.checkUrl(endpointUrl);
    scopeOk = res.allowed;
    scopeDetail = res.allowed ? 'Endpoint is inside task scope' : res.reason;
  }
  let policyOk = true; let policyDetail = 'No policy record attached; scope entries govern.';
  if (policy) {
    if (policy.status !== 'verified') { policyOk = false; policyDetail = `Policy status is ${policy.status}`; }
    else if (policy.rules.excludedAssets.some((a) => endpointUrl && assetMatchesRule(endpointUrl, a))) { policyOk = false; policyDetail = 'Endpoint matches policy excluded asset'; }
    else if (policy.rules.includedAssets.length > 0 && ![...policy.rules.includedAssets, ...policy.rules.wildcards].some((a) => endpointUrl && assetMatchesRule(endpointUrl, a))) { policyOk = false; policyDetail = 'Endpoint is not covered by policy included assets'; }
    else if (policy.rules.excludedCategories.includes(finding.category)) { policyOk = false; policyDetail = `Category ${finding.category} is excluded by policy`; }
    else if (policy.rules.allowedCategories.length > 0 && !policy.rules.allowedCategories.includes(finding.category) && !policy.rules.allowedCategories.includes('other')) { policyOk = false; policyDetail = `Category ${finding.category} is not in policy allowed categories`; }
    else policyDetail = `Compliant with policy ${policy.id} (${policy.sourceType})`;
  }
  const descriptionOk = finding.description.trim().length >= 30;
  const impactOk = finding.impact.trim().length >= 20;
  const stepsOk = finding.reproductionSteps.filter((s) => String(s).trim().length >= 5).length >= 2;
  checks.push(
    { id: 'category_valid', passed: categoryOk, detail: categoryOk ? `category=${finding.category}` : `Unrecognized category ${finding.category}` },
    { id: 'scope_eligibility', passed: scopeOk, detail: scopeDetail },
    { id: 'policy_eligibility', passed: policyOk, detail: policyDetail },
    { id: 'machine_evidence', passed: machineEvidence.length > 0, detail: `${machineEvidence.length} machine-verifiable evidence item(s)` },
    { id: 'evidence_hashes', passed: hashed, detail: hashed ? 'All evidence items hashed' : 'Evidence item(s) missing hash' },
    { id: 'report_completeness', passed: descriptionOk && impactOk && stepsOk, detail: `description=${descriptionOk} impact=${impactOk} steps>=2=${stepsOk}` },
  );
  const rejectFailures = checks.filter((c) => !c.passed && ['category_valid', 'scope_eligibility', 'policy_eligibility'].includes(c.id));
  const evidenceFailures = checks.filter((c) => !c.passed && ['machine_evidence', 'evidence_hashes', 'report_completeness'].includes(c.id));
  const evaluatedAt = new Date().toISOString();
  if (rejectFailures.length) {
    return { decision: 'reject', reasoning: `Deterministic lean triage rejected candidate: ${rejectFailures.map((c) => `${c.id}: ${c.detail}`).join('; ')}`, validationPlan: '', checks, mode: 'deterministic-lean', evaluatedAt };
  }
  if (evidenceFailures.length) {
    return { decision: 'needs_evidence', reasoning: `Deterministic lean triage requires more evidence before verification: ${evidenceFailures.map((c) => `${c.id}: ${c.detail}`).join('; ')}`, validationPlan: '', checks, mode: 'deterministic-lean', evaluatedAt };
  }
  return { decision: 'proceed', reasoning: `Deterministic lean triage passed existing evidence/hash/scope/policy/category/report checks (${checks.filter((c) => c.passed).length}/${checks.length}); independent verifier must reproduce with fresh class-specific evidence.`, validationPlan: validationPlanForCategory(finding.category), checks, mode: 'deterministic-lean', evaluatedAt };
}

export function normalizeOrchestrationMode(value: unknown): OrchestrationMode {
  return String(value ?? 'full').trim().toLowerCase() === 'lean' ? 'lean' : 'full';
}

export const LEAN_DELEGATION_BLOCKED_SPECIALISTS = new Set(['planner', 'validator', 'chain-analyst', 'impact-escalation', 'review', 'reporter']);
