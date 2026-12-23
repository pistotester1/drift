import type { CandidateQueueSummary, Confidence, Finding, FindingLifecycle, PromotionRetest, QualityGateCheck, QualityGateResult, RetestVerdict, Severity, Task } from '../../shared/types.js';
import { FINDING_CATEGORIES } from '../../shared/types.js';
import { FindingRepo } from '../repositories/findings.js';
import { PromotionRetestRepo, LifecycleEventRepo } from '../repositories/promotion.js';
import { PolicyRepo } from '../repositories/policies.js';
import { TrafficRepo } from '../repositories/traffic.js';
import { TaskRepo } from '../repositories/tasks.js';
import { AuditRepo } from '../repositories/settings.js';
import { EventBus } from '../events.js';
import { ScopeEngine } from '../scope.js';
import { assetMatchesRule } from './policy.js';
import { nowIso } from '../crypto.js';
import { validateVerificationEvidenceDeterministically, validateRetestEvidenceDeterministically } from './evidence-validation.js';
import type { OastService } from './oast.js';

export const CATEGORY_CWE: Record<string, string> = {
  xss: 'CWE-79', dom_xss: 'CWE-79', mcp_manifest_tampering: 'CWE-494', mcp_confused_deputy: 'CWE-441', mcp_prompt_injection: 'CWE-74', mcp_cross_session_injection: 'CWE-74', mcp_trust_boundary: 'CWE-441', sqli: 'CWE-89', nosqli: 'CWE-943', command_injection: 'CWE-78', ssti: 'CWE-1336', xxe: 'CWE-611', ssrf: 'CWE-918',
  idor: 'CWE-639', bola: 'CWE-639', bfla: 'CWE-285', privilege_escalation: 'CWE-269', auth: 'CWE-287', session: 'CWE-384', oauth: 'CWE-601',
  business_logic: 'CWE-840', csrf: 'CWE-352', open_redirect: 'CWE-601', file_upload: 'CWE-434', path_traversal: 'CWE-22', lfi: 'CWE-98',
  info_disclosure: 'CWE-200', cors: 'CWE-942', security_misconfiguration: 'CWE-16', tls: 'CWE-295', subdomain_takeover: 'CWE-350',
  api: 'CWE-284', cache_poisoning: 'CWE-349', cache_deception: 'CWE-525', request_smuggling: 'CWE-444', host_header: 'CWE-644', hpp: 'CWE-235',
  prototype_pollution: 'CWE-1321', insecure_deserialization: 'CWE-502', race_condition: 'CWE-362', rate_limit: 'CWE-770', tenant_isolation: 'CWE-639',
  mass_assignment: 'CWE-915', jwt: 'CWE-347', graphql_authz: 'CWE-285', webhook: 'CWE-345', other: 'CWE-20',
};

export const SEVERITY_BASE_CVSS: Record<Severity, { score: number; vector: string; range: [number, number] }> = {
  critical: { score: 9.1, vector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N', range: [9.0, 10.0] },
  high: { score: 7.5, vector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N', range: [7.0, 8.9] },
  medium: { score: 5.4, vector: 'CVSS:3.1/AV:N/AC:L/PR:L/UI:R/S:U/C:L/I:L/A:N', range: [4.0, 6.9] },
  low: { score: 3.1, vector: 'CVSS:3.1/AV:N/AC:H/PR:L/UI:N/S:U/C:L/I:N/A:N', range: [0.1, 3.9] },
  info: { score: 0, vector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N', range: [0, 0] },
};

export function cweForCategory(category: string): string {
  return CATEGORY_CWE[category.toLowerCase()] ?? 'CWE-20';
}

export function cvssForFinding(finding: Pick<Finding, 'category' | 'severity' | 'impact' | 'description'>): { score: number; vector: string } {
  const base = SEVERITY_BASE_CVSS[finding.severity] ?? SEVERITY_BASE_CVSS.medium;
  let level: Severity = finding.severity;
  const text = `${finding.impact} ${finding.description}`.toLowerCase();
  if (finding.severity === 'info') return { score: 0, vector: base.vector };
  if (level === 'low' && /account takeover|privilege escalation|cross[- ]tenant|admin|code execution|all users|sensitive data/i.test(text)) level = 'high';
  if (level === 'medium' && /account takeover|privilege escalation|cross[- ]tenant|admin|code execution/i.test(text)) level = 'high';
  if (level === 'high' && /unauthenticated.*(?:admin|rce|code execution|all users)|mass (?:data|account)/i.test(text)) level = 'critical';
  return { score: SEVERITY_BASE_CVSS[level].score, vector: SEVERITY_BASE_CVSS[level].vector };
}

export interface QualityGateResultWithChecks extends QualityGateResult {}

export interface LifecycleDeps {
  findings: FindingRepo;
  promotionRetests: PromotionRetestRepo;
  lifecycleEvents: LifecycleEventRepo;
  policies: PolicyRepo;
  tasks: TaskRepo;
  traffic: TrafficRepo;
  audit?: AuditRepo;
  bus?: EventBus;
  oast?: OastService;
}

/** Deterministic reportability gate: promotion requires confirmation, fresh evidence, automatic retest, scope/policy, duplicate and report-quality checks. */
export class QualityGateService {
  constructor(private readonly deps: LifecycleDeps) {}

  async evaluate(task: Task, finding: Finding): Promise<QualityGateResult> {
    const checks: QualityGateCheck[] = [];
    const add = (id: string, label: string, passed: boolean, detail: string, blocking = true) => checks.push({ id, label, passed, detail, blocking });
    // 1. Verification integrity + deterministic evidence/provenance checks.
    const ver = finding.verification as Record<string, unknown> | null;
    const verifyEv = (ver?.evidence ?? {}) as Record<string, unknown>;
    add('verification_status', 'Independent verification confirmed', finding.verificationStatus === 'confirmed', `verificationStatus=${finding.verificationStatus}`, true);
    add('validator_triage', 'Mandatory validator triage proceeded with a validation plan', finding.triageDecision === 'proceed', finding.triageDecision ? `triageDecision=${finding.triageDecision}${finding.triagePlan ? ' plan=' + String(finding.triagePlan).slice(0, 140) : ''}` : 'No validation triage decision recorded');
    // 2. Evidence quality
    const machineEvidence = finding.evidence.filter((e) => (e.kind === 'traffic' || e.kind === 'artifact' || e.kind === 'screenshot') && (e.trafficId || e.artifactId || e.kind === 'screenshot'));
    add('machine_evidence', 'Machine-verifiable evidence attached', machineEvidence.length > 0, `${machineEvidence.length} machine evidence item(s)`);
    const hashed = finding.evidence.length > 0 && finding.evidence.every((e) => Boolean(e.sha256));
    add('evidence_hashes', 'Evidence items hashed', hashed, `${finding.evidence.length} evidence item(s)`);
    for (const c of validateVerificationEvidenceDeterministically(task, finding, this.deps.traffic, this.deps.tasks, this.deps.oast)) add(c.id, c.label, c.passed, c.detail, c.blocking);
    // 3. Automatic retest (pre-promotion) + deterministic retest evidence validation.
    const retests = this.deps.promotionRetests.listForFinding(finding.id);
    const latest = retests[0];
    const retestOk = Boolean(latest && latest.status === 'completed' && latest.verdict === 'still_present');
    add('automatic_retest', 'Automatic pre-promotion retest reproduced the vulnerability', retestOk, latest ? `latest verdict=${latest.verdict ?? 'none'} status=${latest.status}` : 'No promotion retest recorded');
    for (const c of validateRetestEvidenceDeterministically(task, finding, latest ?? null, this.deps.traffic, this.deps.tasks, this.deps.oast)) add(c.id, c.label, c.passed, c.detail, c.blocking);
    // 4. Scope eligibility
    let scopeOk = false; let scopeDetail = 'No endpoint to validate';
    if (finding.endpoint) {
      let endpointUrl = finding.endpoint;
      if (!/^https?:\/\//i.test(endpointUrl)) {
        try { const base = /^https?:\/\//i.test(task.target) ? task.target : `http://${task.target}`; endpointUrl = new URL(endpointUrl, base.endsWith('/') ? base : base + '/').toString(); } catch { /* keep */ }
      }
      const policyForScope = task.policyId ? this.deps.policies.get(task.policyId) : undefined;
      const scope = new ScopeEngine(task.scope, undefined, { policyRules: policyForScope?.rules });
      const res = await scope.checkUrl(endpointUrl);
      scopeOk = res.allowed; scopeDetail = res.allowed ? `Endpoint in scope` : res.reason;
    } else { scopeOk = false; scopeDetail = 'Finding lacks endpoint'; }
    add('scope_eligibility', 'Endpoint is inside task scope', scopeOk, scopeDetail);
    // 5. Policy eligibility
    let policyOk = true; let policyReason = 'No policy record attached; scope entries govern.';
    const policy = task.policyId ? this.deps.policies.get(task.policyId) : undefined;
    if (policy) {
      if (policy.status !== 'verified') { policyOk = false; policyReason = `Policy status is ${policy.status}`; }
      else if (policy.rules.excludedAssets.some((a) => finding.endpoint && assetMatchesRule(finding.endpoint, a))) { policyOk = false; policyReason = 'Endpoint matches policy excluded asset'; }
      else if (policy.rules.includedAssets.length > 0 && ![...policy.rules.includedAssets, ...policy.rules.wildcards].some((a) => finding.endpoint && assetMatchesRule(finding.endpoint, a))) { policyOk = false; policyReason = 'Endpoint is not covered by policy included assets'; }
      else if (policy.rules.excludedCategories.includes(finding.category)) { policyOk = false; policyReason = `Category ${finding.category} is excluded by policy`; }
      else if (policy.rules.allowedCategories.length > 0 && !policy.rules.allowedCategories.includes(finding.category) && !policy.rules.allowedCategories.includes('other')) { policyOk = false; policyReason = `Category ${finding.category} is not in policy allowed categories`; }
      else policyReason = `Compliant with policy ${policy.id} (${policy.sourceType})`;
    }
    add('policy_eligibility', 'Policy/program eligibility', policyOk, policyReason);
    // 6. Technical / report quality
    const titleOk = finding.title.trim().length >= 8;
    const descOk = finding.description.trim().length >= 30;
    const impactOk = finding.impact.trim().length >= 20;
    const stepsOk = finding.reproductionSteps.filter((s) => s.trim().length >= 5).length >= 2;
    add('report_completeness', 'Title/description/impact/reproduction steps complete', titleOk && descOk && impactOk && stepsOk, `title=${titleOk} description=${descOk} impact=${impactOk} steps>=2=${stepsOk}`);
    const weakText = `${finding.title} ${finding.description} ${finding.impact}`.toLowerCase();
    const weakPattern = /missing (?:security )?header|strict-transport-security|x-frame-options|x-content-type-options|banner (?:disclosure|leak)|version disclosure|best practice|informational only/.test(weakText);
    const concreteImpact = /account takeover|session hijack|sensitive data|unauthorized|code execution|command execution|privilege|tenant|cross[- ](?:user|site|tenant)|data exposure|offer|redemption|sql|template|file/.test(finding.impact.toLowerCase());
    add('demonstrated_impact', 'Concrete security impact (not hygiene/theoretical)', finding.severity !== 'info' && (!weakPattern || concreteImpact), weakPattern && !concreteImpact ? 'Hygiene/best-practice without concrete impact' : `impact text present (${finding.impact.trim().length} chars)`);
    add('category_valid', 'Recognized vulnerability category', (FINDING_CATEGORIES as readonly string[]).includes(finding.category), finding.category);
    add('confidence_calibrated', 'Confidence supports confirmation', finding.confidence === 'medium' || finding.confidence === 'high', `confidence=${finding.confidence}`);
    // 7. Duplicate (blocking only for duplicates within the same task; cross-task project links are recorded but do not suppress a task's own verified finding)
    let duplicate = false;
    let duplicateDetail = 'No duplicate linkage';
    if (finding.duplicateOf) {
      const orig = this.deps.findings.get(finding.duplicateOf);
      if (orig && orig.taskId === finding.taskId) {
        duplicate = true;
        duplicateDetail = `Linked duplicate of ${orig.id} in the same task`;
      } else if (orig && task.restartOf && orig.taskId === task.restartOf) {
        duplicateDetail = `Linked to original finding ${orig.id} from restarted task ${task.restartOf} (continuation)`;
      } else if (orig) {
        duplicateDetail = `Project-level duplicate link to ${orig.id} from another task (non-blocking)`;
      } else {
        duplicateDetail = `Linked duplicate of ${finding.duplicateOf}`;
      }
    }
    if (!duplicate) {
      const others = this.deps.findings.list({ taskId: finding.taskId, limit: 1000 }).filter((f) => f.id !== finding.id && f.lifecycle === 'promoted');
      const match = others.find((f) => f.fingerprint === finding.fingerprint);
      if (match) { duplicate = true; duplicateDetail = `Same fingerprint already promoted: ${match.id}`; }
    }
    add('duplicate_free', 'No duplicate of an existing promoted finding', !duplicate, duplicateDetail);
    // 8. CWE/CVSS consistency
    const cwe = finding.cwe || cweForCategory(finding.category);
    const suggested = cvssForFinding(finding);
    const range = SEVERITY_BASE_CVSS[finding.severity]?.range ?? [4, 6.9];
    const cvssOk = finding.cvssScore === null || finding.cvssScore === undefined || (finding.cvssScore >= range[0] && finding.cvssScore <= range[1]);
    add('cwe_cvss_consistency', 'CWE mapped and CVSS consistent with severity', Boolean(cwe) && cvssOk, `cwe=${cwe} severity=${finding.severity} cvss=${finding.cvssScore ?? 'unset'} suggested=${suggested.score}`);
    const blockingFailures = checks.filter((c) => c.blocking && !c.passed);
    const eligible = blockingFailures.length === 0;
    const score = Math.round((checks.filter((c) => c.passed).length / Math.max(checks.length, 1)) * 100);
    return {
      decision: eligible ? 'promote' : 'reject', eligible, score, checks,
      reasons: blockingFailures.map((c) => `${c.label}: ${c.detail}`),
      cwe, suggestedCvss: suggested.score, suggestedVector: suggested.vector, evaluatedAt: nowIso(), evaluator: 'quality-gate-v5', policyVersion: policy?.version,
    };
  }
}

export class LifecycleService {
  private readonly qualityGate: QualityGateService;
  constructor(private readonly deps: LifecycleDeps) { this.qualityGate = new QualityGateService(deps); }

  recordEvent(findingId: string, taskId: string, stage: string, decision: string, details: Record<string, unknown> = {}, actor = 'system'): void {
    this.deps.lifecycleEvents.add({ findingId, taskId, stage, decision, details, actor });
  }

  recordVerification(task: Task, finding: Finding, verdict: string, details: Record<string, unknown> = {}): Finding | undefined {
    let lifecycle: FindingLifecycle;
    if (verdict === 'confirmed') lifecycle = 'verified';
    else if (verdict === 'potential') lifecycle = 'potential';
    else if (verdict === 'inconclusive') lifecycle = 'inconclusive';
    else lifecycle = 'falsified';
    const updated = this.deps.findings.update(finding.id, { lifecycle });
    this.recordEvent(finding.id, task.id, 'independent_verification', verdict, details, 'verifier');
    return updated;
  }

  beginPromotionRetest(task: Task, finding: Finding, sessionId?: string | null, runId?: string | null): PromotionRetest {
    const pr = this.deps.promotionRetests.create({ findingId: finding.id, taskId: task.id, sessionId: sessionId ?? null, runId: runId ?? null });
    this.deps.findings.update(finding.id, { lifecycle: 'retest_pending' });
    this.recordEvent(finding.id, task.id, 'automatic_promotion_retest', 'started', { promotionRetestId: pr.id, attempt: pr.attempt }, 'system');
    this.deps.bus?.emit('candidate.updated', { findingId: finding.id, taskId: task.id, lifecycle: 'retest_pending' });
    return pr;
  }

  completePromotionRetest(task: Task, findingId: string, promo: PromotionRetest, verdict: RetestVerdict, summary: string, reasoning: string, evidence: Record<string, unknown>, comparison: Record<string, unknown>): void {
    const sid = typeof evidence.sessionId === 'string' && evidence.sessionId ? evidence.sessionId : promo.sessionId;
    this.deps.promotionRetests.update(promo.id, { status: 'completed', verdict, summary, reasoning, evidence, comparison, completedAt: nowIso(), sessionId: sid, runId: typeof evidence.runId === 'string' && evidence.runId ? evidence.runId : promo.runId });
    // 'still_present' means fresh retest reproduced the vulnerability; all other verdicts stop promotion.
    const lifecycle: FindingLifecycle = verdict === 'still_present' ? 'retested' : verdict === 'inconclusive' ? 'inconclusive' : 'rejected';
    this.deps.findings.update(findingId, { lifecycle });
    this.recordEvent(findingId, task.id, 'automatic_promotion_retest', verdict, { promotionRetestId: promo.id, verdict, summary: summary.slice(0, 500) }, 'retester');
    this.deps.bus?.emit('candidate.updated', { findingId, taskId: task.id, lifecycle, promotionRetestId: promo.id });
  }

  failPromotionRetest(task: Task, findingId: string, promo: PromotionRetest, reason: string): void {
    this.deps.promotionRetests.update(promo.id, { status: 'failed', verdict: 'inconclusive', error: reason, summary: 'Automatic retest did not complete', completedAt: nowIso() });
    this.deps.findings.update(findingId, { lifecycle: 'inconclusive' });
    this.recordEvent(findingId, task.id, 'automatic_promotion_retest', 'failed', { promotionRetestId: promo.id, reason: reason.slice(0, 500) }, 'system');
    this.deps.bus?.emit('candidate.updated', { findingId, taskId: task.id, lifecycle: 'inconclusive', promotionRetestId: promo.id });
  }

  async evaluateAndApply(task: Task, findingId: string, actor = 'quality_gate'): Promise<{ finding: Finding | undefined; gate: QualityGateResult }> {
    const finding = this.deps.findings.get(findingId);
    if (!finding) throw new Error(`Finding ${findingId} not found`);
    const gate = await this.qualityGate.evaluate(task, finding);
    const updated = this.deps.findings.update(finding.id, {
      lifecycle: gate.eligible ? 'promoted' : 'rejected',
      cwe: gate.cwe,
      qualityGate: gate,
      policyEligible: gate.checks.find((c) => c.id === 'policy_eligibility')?.passed ?? true,
      policyReason: gate.checks.find((c) => c.id === 'policy_eligibility')?.detail ?? '',
      promotedAt: gate.eligible ? nowIso() : null,
      cvssScore: finding.cvssScore ?? gate.suggestedCvss,
      cvssVector: finding.cvssVector || gate.suggestedVector,
    });
    this.recordEvent(finding.id, task.id, 'quality_gate', gate.decision, { eligible: gate.eligible, score: gate.score, reasons: gate.reasons, checks: gate.checks.map((c) => ({ id: c.id, passed: c.passed, detail: c.detail })) }, actor);
    this.deps.audit?.add(actor, gate.eligible ? 'finding.promoted' : 'finding.rejected', 'finding', finding.id, { taskId: task.id, score: gate.score, reasons: gate.reasons });
    this.deps.bus?.emit(gate.eligible ? 'finding.promoted' : 'finding.rejected', { findingId: finding.id, taskId: task.id, projectId: finding.projectId, gate });
    this.deps.bus?.emit('finding.updated', { findingId: finding.id, taskId: task.id, projectId: finding.projectId, lifecycle: updated?.lifecycle });
    return { finding: updated, gate };
  }

  candidateQueue(filter: { taskId?: string; projectId?: string; limit?: number } = {}): CandidateQueueSummary {
    const all = this.deps.findings.list({ ...filter, limit: filter.limit ?? 1000 });
    const candidates = all.filter((f) => f.lifecycle !== 'promoted');
    const byLifecycle: Record<string, number> = {}; const byStage: Record<string, number> = {};
    for (const f of candidates) {
      const lc = f.lifecycle ?? 'candidate';
      byLifecycle[lc] = (byLifecycle[lc] ?? 0) + 1;
      const stage = ['candidate'].includes(lc) ? 'verification_queue' : ['verified', 'retest_pending', 'retested'].includes(lc) ? 'promotion_pipeline' : ['potential', 'inconclusive'].includes(lc) ? 'needs_investigation' : ['rejected', 'falsified', 'duplicate'].includes(lc) ? 'excluded' : 'other';
      byStage[stage] = (byStage[stage] ?? 0) + 1;
    }
    return {
      total: candidates.length, byLifecycle, byStage,
      floors: {
        verification: candidates.filter((f) => (f.lifecycle ?? 'candidate') === 'candidate').length,
        promotionRetest: candidates.filter((f) => ['verified', 'retest_pending', 'retested'].includes(f.lifecycle ?? '')).length,
        qualityGate: candidates.filter((f) => f.qualityGate && f.lifecycle === 'rejected').length,
        rejected: candidates.filter((f) => ['rejected', 'falsified'].includes(f.lifecycle ?? '')).length,
      },
      items: candidates,
    };
  }
}
