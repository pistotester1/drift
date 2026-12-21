import type { Finding, ImpactAssessment, Task } from '../../shared/types.js';
import { ImpactRepo } from '../repositories/impact.js';
import { FindingRepo } from '../repositories/findings.js';

const IMPACT_RULES: Array<{ test: RegExp; type: string; hypothesis: (f: Finding) => string; steps: (f: Finding) => string[] }> = [
  { test: /xss/, type: 'session_or_action_compromise', hypothesis: (f) => `Can the script execution on ${f.endpoint} be escalated to session/token access or privileged state-changing actions as an authorized test victim in the allowed scope?`, steps: (f) => [`Confirm script execution context and accessible origin cookies/storage at ${f.endpoint}`, 'Use an authorized test account to observe whether session-bound actions/data can be accessed or triggered as victim', 'Do not exfiltrate real user data or persist access'] },
  { test: /idor|bola|bfla|tenant_isolation|authz|privilege_escalation/, type: 'cross_user_tenant_or_privilege', hypothesis: (f) => `Can the authorization boundary failure on ${f.endpoint} reach cross-user, cross-tenant or higher-privilege sensitive data/actions beyond the single observed object?`, steps: (f) => [`Identify test objects/identities/resources available for ${f.endpoint}`, 'Verify sensitive data/action accessed by another authorized test identity or role with baseline control', 'Check whether write/delete/role/billing/tenant operations are similarly affected without destructive effects'] },
  { test: /auth$|session|jwt|oauth/, type: 'account_boundary', hypothesis: (f) => `Does the authentication/session weakness at ${f.endpoint} allow taking over or bypassing an authorized test account or crossing an identity boundary?`, steps: (f) => [`Capture valid baseline for a dedicated test account at ${f.endpoint}`, 'Attempt controlled token/session/flow manipulation to access that test account or protected action', 'Stop before real-user impact; record limitations'] },
  { test: /ssrf/, type: 'internal_network_service_access', hypothesis: (f) => `Can the SSRF at ${f.endpoint} reach an authorized in-scope internal service or sensitive metadata/resource with concrete impact beyond a single callback?`, steps: (f) => [`Reconfirm callback/response behavior at ${f.endpoint} with fresh control`, 'Request only authorized in-scope internal/known endpoints to demonstrate sensitive access; avoid scanning', 'Record exact resource/response impact'] },
  { test: /ssrf|command_injection|ssti|sqli|nosqli|xxe|path_traversal|lfi|file_upload/, type: 'data_or_code_execution', hypothesis: (f) => `Can the injection/file weakness at ${f.endpoint} be escalated to sensitive data access or controlled code/command execution within authorized scope without destructive effects?`, steps: (f) => [`Establish minimal proof for ${f.category} at ${f.endpoint}`, 'Determine least harmful proof of sensitive data/file/command capability within test constraints', 'Do not dump bulk data or modify files/critical state'] },
  { test: /business_logic|race_condition|csrf/, type: 'economic_or_state_abuse', hypothesis: (f) => `Can the business-logic/state flaw at ${f.endpoint} be escalated to unauthorized economic value, ownership/role change or multi-step workflow abuse with authorized test data?`, steps: (f) => [`Normal baseline workflow at ${f.endpoint}`, 'Use dedicated test objects/accounts to demonstrate the invariant violation or unauthorized state transition', 'Verify resulting persistent state with a read; avoid real payments/destructive actions'] },
];

/** Proposes controlled, authorized escalation hypotheses from promoted findings. Verified only by fresh evidence via Impact Specialist. */
export class ImpactEngine {
  constructor(private readonly deps: { impact: ImpactRepo; findings: FindingRepo }) {}

  propose(task: Task): ImpactAssessment[] {
    const promoted = this.deps.findings.list({ taskId: task.id, lifecycle: 'promoted', limit: 200 });
    const existing = this.deps.impact.list({ taskId: task.id, limit: 500 });
    const created: ImpactAssessment[] = [];
    for (const f of promoted) {
      const rule = IMPACT_RULES.find((r) => r.test.test(f.category)) ?? { test: /./, type: 'account_or_data_impact', hypothesis: (x: Finding) => `Determine the concrete maximum authorized impact of ${x.category} at ${x.endpoint} with controlled test data.`, steps: (x: Finding) => [`Review verified impact of ${x.endpoint}`, 'Test only controlled escalation paths with dedicated test accounts within scope/policy', 'Record demonstrated impact or limitation honestly'] };
      if (existing.some((x) => x.findingId === f.id && x.escalationType === rule.type) || created.some((x) => x.findingId === f.id && x.escalationType === rule.type)) continue;
      created.push(this.deps.impact.create({ taskId: task.id, projectId: task.projectId, findingId: f.id, escalationType: rule.type, hypothesis: rule.hypothesis(f), suggestedSteps: rule.steps(f) }));
    }
    return created;
  }
}
