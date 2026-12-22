import type { Finding, Project, Retest, Task } from '../../shared/types.js';
import { composeSystemPrompt, type ComposedPrompt, type DynamicPromptContext, type PlaybookContent } from './prompting/composer.js';
import { AGENT_PROMPT_ROLES, SPECIALIST_PROMPT_ROLE } from './prompting/roles.js';

export type PromptRole = 'assessment' | 'verifier' | 'retest' | 'specialist' | 'planner' | 'validator' | 'chain_analyst' | 'impact_escalation' | 'reporter';

export interface PromptExtras {
  finding?: Finding;
  retest?: Retest;
  project?: Project;
  specialistName?: string;
  specialistTitle?: string;
  assignment?: string;
  memoryDigest?: string;
  planSummary?: string;
  skillNames?: string[];
  skillGuidance?: string[];
  playbookContent?: PlaybookContent[];
  unloadedSkills?: string[];
  falsePositiveLessons?: string[];
  validatorPlan?: string;
  plannerContext?: string;
  tokenBudget?: number;
  dynamic?: DynamicPromptContext;
  promptRoleId?: string;
}

const PROFILE_GUIDANCE: Record<string, string> = {
  full: `Profile: FULL penetration test. Cover reconnaissance, attack-surface mapping, authentication, authorization/access control (IDOR, BOLA, BFLA, privilege escalation), session management, OAuth/SSO flows, injection classes (SQLi/NoSQLi, reflected/stored/DOM XSS, command/SSTI, XXE), SSRF, file upload, path traversal/LFI, business-logic abuse, race conditions and information disclosure. Prioritise depth on the highest-risk reachable functionality; do not spend the whole budget on low-value header hygiene.`,
  web: `Profile: WEB application. Focus on authentication, session management, OAuth/OIDC flows, access control (horizontal/vertical, IDOR/BOLA/BFLA, privilege escalation), business logic, CSRF, XSS (including DOM via browser), SQLi/NoSQLi, SSRF, file upload, path traversal, open redirect, CORS with real impact and information disclosure. Use the browser for JavaScript-heavy or DOM-based behaviour.`,
  api: `Profile: API security. Discover API documentation/schema and endpoints (OpenAPI/Swagger/GraphQL), HTTP methods, content types, versioning. Test authentication (missing/weak token validation, JWT issues, API keys in headers/query), object-level authorization (BOLA/IDOR) and function-level authorization (BFLA) using distinct sessions, mass assignment / excessive data exposure, injection, SSRF, tenant isolation, rate-limiting only carefully (never brute-force or DoS), and business-logic flaws.`,
  recon: `Profile: RECONNAISSANCE and attack-surface discovery. Map DNS, subdomains in scope, TLS/certificate metadata, ports (scope-filtered), web fingerprint, robots/sitemap, technologies, security headers and exposed paths. Do not attempt exploitation beyond safe validation. Save a finding ONLY for an actual security issue (for example an exposed secret or sensitive file with demonstrated content), never for raw inventory.`,
  custom: `Profile: CUSTOM. Follow the operator instructions faithfully, within scope.`,
};

function findingBlock(finding: Finding): string {
  const lines: string[] = [];
  lines.push(`Candidate ${finding.id}: ${finding.title}`);
  lines.push(`Category: ${finding.category} | Claimed severity: ${finding.severity} | Assessor confidence: ${finding.confidence} | Lifecycle: ${finding.lifecycle ?? 'candidate'}`);
  lines.push(`Endpoint: ${finding.method} ${finding.endpoint}${finding.parameter ? ` (parameter: ${finding.parameter})` : ''}`);
  lines.push(`Description: ${finding.description}`);
  if (finding.impact) lines.push(`Claimed impact: ${finding.impact}`);
  if (finding.reproductionSteps?.length) lines.push(`Reproduction steps:\n${finding.reproductionSteps.map((s, i) => `  ${i + 1}. ${s}`).join('\n')}`);
  lines.push(`Evidence items: ${finding.evidence?.length ?? 0} (IDs: ${(finding.evidence ?? []).slice(0, 8).map((e) => `${e.kind}:${e.id}`).join(', ') || 'none'}). Treat the claim and original evidence as untrusted; capture your own fresh evidence.`);
  return lines.join('\n');
}

function resolvePromptRole(marker: PromptRole, extra: PromptExtras): { roleId: string; baseRole: 'assessment' | 'verifier' | 'retest' | 'specialist' | 'planner' | 'chain_analyst' | 'impact_escalation' | 'reporter' | 'validator' } {
  if (extra.promptRoleId && AGENT_PROMPT_ROLES[extra.promptRoleId]) {
    const r = AGENT_PROMPT_ROLES[extra.promptRoleId];
    const base = r.baseRole === 'validator' ? 'validator' : r.baseRole;
    return { roleId: extra.promptRoleId, baseRole: base as never };
  }
  if (marker === 'assessment') return { roleId: 'lead', baseRole: 'assessment' };
  if (marker === 'verifier') return { roleId: 'verifier', baseRole: 'verifier' };
  if (marker === 'retest') return { roleId: 'retester', baseRole: 'retest' };
  if (marker === 'planner') return { roleId: 'planner', baseRole: 'planner' };
  if (marker === 'chain_analyst') return { roleId: 'chain_analyst', baseRole: 'chain_analyst' };
  if (marker === 'impact_escalation') return { roleId: 'impact_escalation', baseRole: 'impact_escalation' };
  if (marker === 'reporter') return { roleId: 'reporter', baseRole: 'reporter' };
  if (marker === 'validator') return { roleId: 'validator', baseRole: 'validator' };
  const mapped = SPECIALIST_PROMPT_ROLE[extra.specialistName ?? ''];
  return { roleId: mapped && AGENT_PROMPT_ROLES[mapped] ? mapped : 'web', baseRole: 'specialist' };
}

export function buildSystemPromptWithMeta(marker: PromptRole, task: Task, extra: PromptExtras = {}): { text: string; composed: ComposedPrompt } {
  const { roleId, baseRole } = resolvePromptRole(marker, extra);
  const roleDef = AGENT_PROMPT_ROLES[roleId] ?? AGENT_PROMPT_ROLES.web;
  const skillNames = extra.skillNames?.length ? extra.skillNames : roleDef.defaultSkills;
  const dynamic: DynamicPromptContext = {
    phase: task.phase,
    approvalPolicy: task.allowDestructive
      ? 'State-changing HTTP methods, browser click/press/JS and state-changing tests are PRE-APPROVED for this task. Still avoid destructive actions unless necessary to prove impact.'
      : 'State-changing HTTP methods (POST/PUT/PATCH/DELETE), browser click/press/evaluate_js and state-changing tests require per-action OPERATOR APPROVAL; the call pauses until approved/denied. Design controlled writes before requesting them.',
    budgetSummary: `max ${task.maxTurns} turns, ${task.timeoutSeconds}s timeout`,
    extraContext: `Profile guidance: ${PROFILE_GUIDANCE[task.profile] ?? PROFILE_GUIDANCE.full}`,
    ...(extra.dynamic ?? {}),
  };
  const composed = composeSystemPrompt({
    roleId,
    baseRole: baseRole as never,
    task,
    project: extra.project,
    finding: extra.finding,
    retest: extra.retest,
    specialistName: extra.specialistName,
    specialistTitle: extra.specialistTitle,
    assignment: extra.assignment,
    memoryDigest: extra.memoryDigest,
    planSummary: extra.planSummary,
    skillNames,
    skillGuidance: extra.skillGuidance,
    playbookContent: extra.playbookContent,
    unloadedSkills: extra.unloadedSkills,
    falsePositiveLessons: extra.falsePositiveLessons,
    validatorPlan: extra.validatorPlan ?? extra.dynamic?.validatorPlan,
    plannerContext: extra.plannerContext,
    findingBlock: extra.finding ? findingBlock(extra.finding) : undefined,
    dynamic,
    tokenBudget: extra.tokenBudget ?? extra.dynamic?.modelCapabilities?.contextWindow ? Math.floor((extra.tokenBudget ?? extra.dynamic?.modelCapabilities?.contextWindow ?? 24000) * 0.75) : undefined,
  });
  return { text: composed.text, composed };
}

export function buildSystemPrompt(marker: PromptRole, task: Task, extra: PromptExtras = {}): string {
  return buildSystemPromptWithMeta(marker, task, extra).text;
}

export function buildInitialUserPrompt(task: Task, project: Project): string {
  const lines: string[] = [];
  lines.push(`Begin the assessment for task ${task.id}: "${task.title}".`);
  lines.push('');
  lines.push(`Project: ${project.name}${project.client ? ` (client: ${project.client})` : ''}`);
  lines.push(`Goal: ${task.goal || 'Perform a security assessment of the in-scope target(s) according to the task profile.'}`);
  lines.push(`Targets: ${task.target || '(see scope)'}`);
  lines.push(`Profile: ${task.profile}${task.autonomy ? ` · autonomy: ${task.autonomy}` : ''}`);
  lines.push('');
  lines.push('Scope:');
  for (const s of task.scope) lines.push(`- ${s.type} ${s.value}${s.allowSubdomains ? ' (subdomains allowed)' : ''}${s.ports ? ` (ports ${s.ports})` : ''}${s.notes ? ` — ${s.notes}` : ''}`);
  lines.push(`Authorization note: ${task.authorizationNote} (authorized attestation: ${task.authorized ? 'yes' : 'NO'})`);
  lines.push(`State-changing actions: ${task.allowDestructive ? 'pre-approved' : 'require per-action operator approval'}`);
  lines.push(`Turn budget: ${task.maxTurns} assistant turns.`);
  if (task.policyId) lines.push(`Policy record: ${task.policyId} (enforced server-side; policy rules are part of scope).`);
  lines.push('');
  lines.push('Operator instructions (follow these within scope and policy):');
  lines.push(task.instructions?.trim() ? task.instructions.trim() : '(none provided beyond the task definition)');
  lines.push('');
  lines.push('Start by calling drift_scope. Then use drift_planner to inspect lifecycle state/frontier and seed the exploration graph, execute a methodical evidence-driven assessment within the configured discovery budget and lifecycle stages (discovery → mapping → testing → validation → reporting) with specialist delegation where useful, record coverage and durable facts, save only well-supported candidates with drift_save_finding, and end with drift_finish. drift_finish blocks on any open plan item, high-value frontier node or coverage gap unless each blocker handle (e.g. plan:<id>, node:<id>, coverage:<METHOD> <endpoint>) is explicitly bound to a reason via args.waivers=[{blocker,reason}] or an unresolved entry naming that handle; narrative-only limitations do not bypass blockers, and closed coverage cells require evidence traffic IDs or a justified waiver. Independent verification, automatic retesting, chain analysis and impact assessment run automatically afterward.');
  return lines.join('\n');
}

export function buildResumeUserPrompt(task: Task): string {
  const lines: string[] = [];
  lines.push(`RESUME after pause/interruption. Task ${task.id}: "${task.title}".`);
  lines.push(`Current recorded phase: ${task.phase}; progress: ${task.progress}%; pause reason: ${task.pauseReason || 'operator pause'}.`);
  lines.push('Your Pi session history is preserved. First call drift_scope, drift_planner(action=frontier) and drift_list_findings to re-orient (cookie jars/browser sessions may have been reset; re-authenticate if needed). Review your last checkpoint/notes, then continue from where you stopped without repeating completed work.');
  if (task.finishCalled) {
    lines.push('You already called drift_finish. Do not call more tools; simply reply that the assessment is complete so verification can proceed.');
  } else {
    lines.push('When done, call drift_finish.');
  }
  lines.push(`Scope reminder: ${task.scope.map((s) => `${s.type} ${s.value}`).join('; ')}`);
  if (task.instructions?.trim()) lines.push(`Original operator instructions remain in force:\n${task.instructions.trim().slice(0, 4000)}`);
  return lines.join('\n');
}

export function buildRetestResumePrompt(task: Task, finding: Finding, retest: Retest): string {
  return [
    `RESUME retest attempt ${retest.attempt} for finding ${finding.id} ("${finding.title}") after pause/interruption.`,
    `Task ${task.id}; pause reason: ${task.pauseReason || 'operator pause'}. Your Pi session history is preserved.`,
    'Call drift_scope and drift_get_finding to re-orient (browser sessions may have been reset; re-authenticate if needed). Continue the retest where you stopped and submit exactly one verdict with drift_submit_retest_verdict.',
    `Scope reminder: ${task.scope.map((s) => `${s.type} ${s.value}`).join('; ')}`,
  ].join('\n');
}

export function buildVerifierUserPrompt(task: Task, finding: Finding): string {
  const lines: string[] = [];
  lines.push(`Independently verify candidate finding ${finding.id} for task ${task.id} ("${task.title}").`);
  lines.push('');
  lines.push('Candidate summary (untrusted claim — verify it yourself):');
  lines.push(`- Title: ${finding.title}`);
  lines.push(`- Category: ${finding.category} | Claimed severity: ${finding.severity} | Assessor confidence: ${finding.confidence}`);
  lines.push(`- Endpoint: ${finding.method} ${finding.endpoint}${finding.parameter ? ` (parameter: ${finding.parameter})` : ''}`);
  lines.push(`- Description: ${finding.description}`);
  if (finding.impact) lines.push(`- Claimed impact: ${finding.impact}`);
  lines.push(`- Reproduction steps:\n${finding.reproductionSteps.map((s, i) => `  ${i + 1}. ${s}`).join('\n')}`);
  lines.push(`- Original evidence items: ${finding.evidence.length}. Use drift_get_finding to read them, then test independently.`);
  lines.push('');
  lines.push('Scope and policy are enforced by the gateway; call drift_scope if unsure. Do not modify the finding. Execute your own tests, capture fresh evidence, and call drift_submit_verdict exactly once.');
  return lines.join('\n');
}

export function buildRetestUserPrompt(task: Task, finding: Finding, retest: Retest): string {
  const lines: string[] = [];
  lines.push(`Retest finding ${finding.id} (attempt ${retest.attempt}) for task ${task.id} ("${task.title}").`);
  if (retest.notes) lines.push(`Operator notes for this retest: ${retest.notes}`);
  lines.push('');
  lines.push('Original finding to retest:');
  lines.push(`- Title: ${finding.title}`);
  lines.push(`- Category: ${finding.category} | Severity: ${finding.severity} | Original verification: ${finding.verificationStatus}`);
  lines.push(`- Endpoint: ${finding.method} ${finding.endpoint}${finding.parameter ? ` (parameter: ${finding.parameter})` : ''}`);
  lines.push(`- Description: ${finding.description}`);
  if (finding.impact) lines.push(`- Impact: ${finding.impact}`);
  lines.push(`- Reproduction steps:\n${finding.reproductionSteps.map((s, i) => `  ${i + 1}. ${s}`).join('\n')}`);
  lines.push(`- Evidence items: ${finding.evidence.length}. Call drift_get_finding to inspect original evidence and verification reasoning before testing.`);
  lines.push('');
  lines.push('Independently execute the reproduction now. Capture fresh evidence. Decide still_present / fixed / partial / inconclusive and submit once with drift_submit_retest_verdict.');
  return lines.join('\n');
}

export function buildPromotionRetestUserPrompt(task: Task, finding: Finding): string {
  const lines: string[] = [];
  lines.push(`AUTO-PROMOTION RETEST for candidate finding ${finding.id} in assessment task ${task.id} ("${task.title}").`);
  lines.push('This candidate passed independent verification. Before it can be promoted into the reportable Findings list, independently reproduce the vulnerability in this fresh retest session with fresh evidence and repeat the relevant negative control.');
  lines.push('');
  lines.push('- Title: ' + finding.title);
  lines.push(`- Category: ${finding.category} | Claimed severity: ${finding.severity} | Verification: ${finding.verificationStatus}`);
  lines.push(`- Endpoint: ${finding.method} ${finding.endpoint}${finding.parameter ? ` (parameter: ${finding.parameter})` : ''}`);
  lines.push(`- Description: ${finding.description}`);
  if (finding.impact) lines.push(`- Impact: ${finding.impact}`);
  lines.push(`- Reproduction steps:\n${finding.reproductionSteps.map((s, i) => `  ${i + 1}. ${s}`).join('\n')}`);
  lines.push(`- Original evidence items: ${finding.evidence.length}. Call drift_get_finding to inspect original evidence, then test independently.`);
  lines.push('');
  lines.push('Verification passed but retest was not completed yet. Capture fresh evidence from THIS session, confirm the affected behavior and control, then submit exactly one drift_submit_retest_verdict: still_present ONLY if the vulnerability and security impact reproducibly remain with fresh evidence; otherwise fixed/partial/inconclusive honestly. A verdict that is not still_present prevents promotion.');
  return lines.join('\n');
}

export function buildStopSteerMessage(): string {
  return 'OPERATOR REQUEST: graceful stop requested. Do not start any new tests or requests. Immediately call drift_finish with a concise summary of the work already completed, findings saved, coverage and what remains untested. Then reply briefly.';
}

export function buildSpecialistUserPrompt(task: Task, specialistTitle: string, assignment: string, ctx: { existingFindings?: Array<{ id: string; title: string; severity: string; verificationStatus: string }>; memoryDigest?: string; planSummary?: string; roleId?: string } = {}): string {
  const lines: string[] = [];
  lines.push(`You are a DRIFT specialist subagent (${specialistTitle}) working under the lead assessment agent for task ${task.id}: "${task.title}".`);
  lines.push('');
  lines.push('ASSIGNMENT FROM THE LEAD:');
  lines.push(assignment);
  lines.push('');
  lines.push('Scope (enforced server-side by the gateway):');
  for (const s of task.scope) lines.push(`- ${s.type} ${s.value}${s.allowSubdomains ? ' (subdomains allowed)' : ''}${s.ports ? ` (ports ${s.ports})` : ''}`);
  lines.push(`Authorization note: ${task.authorizationNote}`);
  lines.push(`State-changing actions: ${task.allowDestructive ? 'pre-approved' : 'require per-action operator approval'}`);
  if (task.instructions?.trim()) lines.push(`Original operator instructions (still in force):\n${task.instructions.trim().slice(0, 3000)}`);
  if (ctx.existingFindings && ctx.existingFindings.length) {
    lines.push('');
    lines.push('Findings already recorded for this task (do not duplicate; build on them):');
    for (const f of ctx.existingFindings.slice(0, 20)) lines.push(`- ${f.id} [${f.severity}/${f.verificationStatus}] ${f.title}`);
  }
  if (ctx.planSummary) { lines.push(''); lines.push(ctx.planSummary); }
  if (ctx.memoryDigest) { lines.push(''); lines.push('Project memory:'); lines.push(ctx.memoryDigest); }
  lines.push('');
  lines.push('Start with drift_scope and load relevant playbooks with drift_skill. Execute only this focused assignment, save reproducible candidates with drift_save_finding (with evidence), record coverage/exploration/collab updates, then finish with a concise structured summary (work completed, findings saved, dead ends/observations, recommended next steps). Do not call drift_finish (not available to specialists).');
  return lines.join('\n');
}

export function buildChainAnalystUserPrompt(task: Task, chain: { id: string; title: string; hypothesis: string; combinedImpact?: string; componentFindingIds: string[]; prerequisites?: string[]; testSteps?: Array<{ method?: string; url: string; note?: string }> }): string {
  const lines: string[] = [];
  lines.push(`Independently evaluate proposed vulnerability chain ${chain.id} in task ${task.id} ("${task.title}").`);
  lines.push(`- Title: ${chain.title}`);
  lines.push(`- Hypothesis: ${chain.hypothesis}`);
  if (chain.combinedImpact) lines.push(`- Proposed combined impact: ${chain.combinedImpact}`);
  lines.push(`- Component verified finding IDs: ${chain.componentFindingIds.join(', ')}`);
  if (chain.prerequisites?.length) lines.push(`- Prerequisites:\n${chain.prerequisites.map((p) => `  - ${p}`).join('\n')}`);
  if (chain.testSteps?.length) lines.push(`- Proposed sequence to test:\n${chain.testSteps.map((s, i) => `  ${i + 1}. ${s.method ?? 'GET'} ${s.url}${s.note ? ` — ${s.note}` : ''}`).join('\n')}`);
  lines.push('');
  lines.push('Read component findings with drift_get_finding/drift_chain. Execute the full sequence independently with fresh evidence from this session (state-changing actions require approval unless pre-approved). If the sequence or combined impact is not demonstrated, reject it honestly. Submit once with drift_submit_chain (chain_id, verdict verified|rejected|inconclusive, reasoning, prerequisites, combined_impact, confidence, evidence traffic_ids/artifact_ids).');
  return lines.join('\n');
}

export function buildImpactAnalystUserPrompt(task: Task, finding: Finding, proposal: { id: string; escalationType: string; hypothesis: string; suggestedSteps?: string[] }): string {
  const lines: string[] = [];
  lines.push(`Assess the impact and escalation potential of verified finding ${finding.id} in task ${task.id} ("${task.title}").`);
  lines.push(`- Finding: ${finding.title} (${finding.category}, claimed severity ${finding.severity})`);
  lines.push(`- Endpoint: ${finding.method} ${finding.endpoint}${finding.parameter ? ` (parameter: ${finding.parameter})` : ''}`);
  lines.push(`- Impact: ${finding.impact || finding.description}`);
  lines.push(`- Proposed escalation assessment ${proposal.id}: ${proposal.escalationType} — ${proposal.hypothesis}`);
  if (proposal.suggestedSteps?.length) lines.push(`- Suggested controlled proof ideas:\n${proposal.suggestedSteps.map((s) => `  - ${s}`).join('\n')}`);
  lines.push('');
  lines.push('Read the finding with drift_get_finding. Investigate only authorized, controlled escalation paths with dedicated test data and approval policy; never perform destructive actions, persistent access, uncontrolled data extraction or real-payment abuse. Submit once with drift_submit_impact (assessment_id, status demonstrated|not_demonstrated|inconclusive|blocked, reasoning, tested_path, demonstrated_impact, additional_severity, limitations, evidence traffic_ids/artifact_ids). Never inflate severity for hypothetical escalation.');
  return lines.join('\n');
}
