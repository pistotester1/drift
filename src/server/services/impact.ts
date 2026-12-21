import type { Finding, ImpactAssessment, Severity, Task } from '../../shared/types.js';
import { ImpactRepo } from '../repositories/impact.js';
import { FindingRepo } from '../repositories/findings.js';
import { nowIso } from '../crypto.js';
import type { TrafficRepo } from '../repositories/traffic.js';
import type { TaskRepo } from '../repositories/tasks.js';
import { inspectArtifact, validateImpactEvidenceDeterministically } from './evidence-analysis.js';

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

const SEV_BASE: Record<Severity, number> = { critical: 88, high: 72, medium: 52, low: 32, info: 10 };

function endpointValue(endpoint: string): { score: number; why: string } {
  const e = endpoint.toLowerCase();
  if (/admin|billing|payment|role|tenant|org|oauth|token|session|account|invite|refund|transfer/.test(e)) return { score: 12, why: 'sensitive auth/admin/business endpoint' };
  if (/\/api\/|graphql|user|order|profile|upload|webhook|checkout/.test(e)) return { score: 7, why: 'high-value API/object/business endpoint' };
  return { score: 0, why: 'standard endpoint' };
}

/** Proposes multiple ranked, controlled, authorized escalation hypotheses per promoted finding. Verified only by fresh evidence via Impact Specialist. */
export class ImpactEngine {
  constructor(private readonly deps: { impact: ImpactRepo; findings: FindingRepo; traffic?: TrafficRepo; tasks?: TaskRepo }) {}

  private rank(f: Finding, rule: ImpactRule, index: number): { score: number; rationale: string[] } {
    const rationale: string[] = [];
    let score = SEV_BASE[f.severity] ?? 40;
    rationale.push(`finding severity ${f.severity} => base ${score}`);
    score += rule.weight;
    rationale.push(`escalation hypothesis fit (${rule.type}) +${rule.weight}`);
    const ev = endpointValue(f.endpoint);
    score += ev.score;
    if (ev.score) rationale.push(`${ev.why} +${ev.score}`);
    if (f.parameter) { score += 2; rationale.push(`identified input/object parameter ${f.parameter} +2`); }
    const ec = Math.min(8, f.evidence.length * 2);
    score += ec; rationale.push(`evidence backing ${f.evidence.length} item(s) +${ec}`);
    if (f.confidence === 'high') { score += 4; rationale.push('high-confidence verified finding +4'); }
    if (f.impact && /cross[- ]tenant|admin|account takeover|sensitive|privilege|code execution/i.test(f.impact)) { score += 4; rationale.push('impact statement indicates high-value target +4'); }
    score -= index * 4;
    if (index > 0) rationale.push(`secondary hypothesis ordering -${index * 4}`);
    return { score: Math.max(0, Math.min(100, score)), rationale };
  }

  propose(task: Task): ImpactAssessment[] {
    const promoted = this.deps.findings.list({ taskId: task.id, lifecycle: 'promoted', limit: 200 }).map((f) => this.deps.findings.get(f.id) ?? f);
    const existing = this.deps.impact.list({ taskId: task.id, limit: 1000 });
    const created: ImpactAssessment[] = [];
    for (const f of promoted) {
      let matched = IMPACT_RULES.filter((r) => r.match.test(f.category));
      if (!matched.length) matched = [{ match: /./, type: 'account_or_data_impact', weight: 5, hypothesis: (x: Finding) => `Determine the concrete maximum authorized impact of ${x.category} at ${x.endpoint} with controlled test data.`, steps: (x: Finding) => [`Review verified impact of ${x.endpoint}`, 'Test only controlled escalation paths with dedicated test accounts within scope/policy', 'Record demonstrated impact or limitation honestly'] }];
      matched.forEach((rule, idx) => {
        if (existing.some((x) => x.findingId === f.id && x.escalationType === rule.type) || created.some((x) => x.findingId === f.id && x.escalationType === rule.type)) return;
        const { score, rationale } = this.rank(f, rule, idx);
        created.push(this.deps.impact.create({ taskId: task.id, projectId: task.projectId, findingId: f.id, escalationType: rule.type, hypothesis: rule.hypothesis(f), suggestedSteps: rule.steps(f), rankScore: score, rationale }));
      });
    }
    return created;
  }

  /**
   * Demonstrated-only severity upgrade. Requires a completed `demonstrated` impact assessment with
   * fresh evidence, reasoning, demonstrated impact and a higher advisory severity. Hypothetical or
   * not_demonstrated assessments can never change a finding's severity.
   */
  applyDemonstratedUpgrade(task: Task, findingId: string, assessmentId?: string): { ok: boolean; error?: string; finding?: Finding; assessment?: ImpactAssessment } {
    const finding = this.deps.findings.get(findingId);
    if (!finding || finding.taskId !== task.id) return { ok: false, error: 'finding not found for this task' };
    const assessments = this.deps.impact.list({ taskId: task.id, findingId, limit: 100 });
    const candidates = assessmentId ? assessments.filter((a) => a.id === assessmentId || a.id.startsWith(assessmentId)) : assessments.filter((a) => a.status === 'demonstrated');
    const demo = candidates.find((a) => a.status === 'demonstrated' && a.additionalSeverity && a.demonstratedImpact.trim().length >= 15 && Object.keys(a.evidence ?? {}).length > 0);
    if (!demo) return { ok: false, error: 'no completed demonstrated impact assessment with fresh evidence, demonstrated impact and advisory additional_severity exists for this finding; hypothetical impact cannot upgrade severity' };
    const order: Severity[] = ['info', 'low', 'medium', 'high', 'critical'];
    if (order.indexOf(demo.additionalSeverity as Severity) <= order.indexOf(finding.severity)) return { ok: false, error: `advisory severity ${demo.additionalSeverity} does not exceed current finding severity ${finding.severity}` };
    const evidence = demo.evidence as Record<string, unknown>;
    const trafficIds = Array.isArray(evidence.traffic_ids) ? evidence.traffic_ids.map(String) : [];
    const artifactIds = Array.isArray(evidence.artifact_ids) ? evidence.artifact_ids.map(String) : [];
    if (!trafficIds.length && !artifactIds.length) return { ok: false, error: 'demonstrated assessment lacks machine-verifiable fresh evidence IDs' };
    const sessionId = (typeof evidence.sessionId === 'string' && evidence.sessionId) ? evidence.sessionId : demo.verificationSessionId;
    if (this.deps.traffic && this.deps.tasks) {
      const trafficRows = trafficIds.map((id) => this.deps.traffic!.get(id));
      const artifactRows = artifactIds.map((id) => this.deps.tasks!.getArtifactRow(id));
      const inspected = artifactRows.map((row) => row ? inspectArtifact(row) : undefined);
      const checks = validateImpactEvidenceDeterministically({ findingId: finding.id, assessmentId: demo.id, assessmentCreatedAt: demo.createdAt, sessionId, evidence, traffic: trafficRows, artifacts: inspected });
      const failed = checks.filter((c) => c.blocking && !c.passed);
      if (failed.length) return { ok: false, error: `demonstrated impact evidence failed deterministic validation: ${failed.map((c) => `${c.label}: ${c.detail}`).join('; ').slice(0, 700)}` };
    } else if (!sessionId && trafficIds.length) {
      return { ok: false, error: 'demonstrated assessment lacks verified impact session ownership' };
    }
    const updated = this.deps.findings.update(finding.id, { severity: demo.additionalSeverity as Severity, impact: `${finding.impact}\n\nDemonstrated escalation (${demo.id}, ${demo.escalationType}): ${demo.demonstratedImpact}`.slice(0, 4000) });
    return { ok: true, finding: updated, assessment: demo };
  }
}
