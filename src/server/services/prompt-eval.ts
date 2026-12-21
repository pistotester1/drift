import type { PromptVersion, Finding } from '../../shared/types.js';
import type { PromptRepo } from '../repositories/prompts.js';
import type { FindingRepo } from '../repositories/findings.js';
import type { RunRepo } from '../repositories/runs.js';
import type { TaskRepo } from '../repositories/tasks.js';

export interface PromptEvaluationCriteria {
  roleClarity: number;
  safetyScope: number;
  methodologyDepth: number;
  evidenceRigor: number;
  falsePositiveDiscipline: number;
  dynamicContextUse: number;
  playbookGrounding: number;
  tokenEfficiency: number;
  independenceBoundary: number;
}

export interface PromptEvaluationResult {
  promptId: string;
  taskId: string | null;
  agentRole: string;
  version: string;
  hash: string;
  approxTokens: number;
  tokenBudget: number;
  loadedPlaybooks: string[];
  unloadedPlaybooks: string[];
  sections: string[];
  score: number;
  grade: 'A' | 'B' | 'C' | 'D';
  criteria: PromptEvaluationCriteria;
  strengths: string[];
  gaps: string[];
  deterministic: true;
  method: 'deterministic-rubric-v5';
  evaluatedAt: string;
}

export interface PromptGroupOutcome {
  tasks: number;
  runs: number;
  findings: number;
  promoted: number;
  rejected: number;
  candidatesInternal: number;
  verificationRate: number | null;
  precision: number | null;
  /** Recall against explicit task ground truth when recorded (expected vulnerability categories); null when no ground truth exists. */
  recall: number | null;
  groundTruthExpected: number;
  groundTruthMatched: number;
  evidenceQuality: number | null;
  validationAccuracy: number | null;
  toolCallsPerTask: number | null;
  avgTurns: number | null;
  avgLatencyMs: number | null;
  tokensIn: number;
  tokensOut: number;
  costUsd: number;
  samplesNote: string;
}

export interface PromptOutcomeRow extends PromptGroupOutcome {
  agentRole: string;
  version: string;
  model: string;
  prompts: number;
  promptHashes: string[];
}

export interface PromptAbComparison {
  agentRole: string;
  versionA: string;
  versionB: string;
  promptsCompared: number;
  rubric: { a: number; b: number; delta: number };
  outcomes: { a: PromptGroupOutcome; b: PromptGroupOutcome };
  promptOutcomes?: { a: PromptGroupOutcome; b: PromptGroupOutcome };
  conclusion: string;
  liveLlmAbExecuted: false;
  liveNote: string;
  measurementNote: string;
  evaluatedAt: string;
}

const ROLE_KEYWORDS: Record<string, string[]> = {
  lead: ['goal', 'hypothesis', 'specialist', 'counterevidence', 'workflow', 'identity'],
  planner: ['score', 'frontier', 'coverage', 'dedupe', 'lease', 'hypothesis', 'specialist'],
  validator: ['triage', 'validation plan', 'control', 'insufficient', 'reject', 'proceed'],
  verifier: ['independent', 'fresh evidence', 'negative control', 'alternative', 'falsified', 'confirmed'],
  retester: ['still_present', 'fixed', 'inconclusive', 'fresh', 'comparison', 'precondition'],
  chain_analyst: ['relation', 'prerequisite', 'complete sequence', 'fresh evidence', 'combined impact', 'reject'],
  impact_escalation: ['hypothesis', 'demonstrated', 'severity', 'baseline', 'limitations', 'not_demonstrated'],
  reporter: ['promoted', 'evidence', 'limitations', 'severity', 'inconsistenc'],
};

export class PromptEvaluationService {
  constructor(private readonly deps: { prompts: PromptRepo; findings?: FindingRepo; runs?: RunRepo; tasks?: TaskRepo }) {}

  evaluate(p: PromptVersion): PromptEvaluationResult {
    const text = `${p.systemPrompt}\n${p.userPrompt}`;
    const low = text.toLowerCase();
    const ctx = (p.context ?? {}) as Record<string, unknown>;
    const sections = Array.isArray(ctx.sections) ? (ctx.sections as unknown[]).map(String) : [];
    const loaded = Array.isArray(ctx.loadedPlaybooks) ? (ctx.loadedPlaybooks as Array<Record<string, unknown>>).map((x) => String(x.name ?? '')) : Array.isArray(ctx.selectedSkills) ? (ctx.selectedSkills as unknown[]).map(String) : [];
    const unloaded = Array.isArray(ctx.unloadedPlaybooks) ? (ctx.unloadedPlaybooks as unknown[]).map(String) : [];
    const approxTokens = Number(ctx.approxTokens ?? Math.ceil(p.systemPrompt.length / 4));
    const tokenBudget = Number(ctx.tokenBudget ?? Math.max(approxTokens, 24000));
    const roleKeys = ROLE_KEYWORDS[p.agentRole] ?? ['evidence', 'scope', 'impact'];
    const keyHits = roleKeys.filter((k) => low.includes(k)).length;

    const roleClarity = Math.min(100, (text.includes('[DRIFT AGENT ROLE:') ? 25 : 0) + (text.includes('# SPECIALIZED ROLE:') ? 25 : 0) + (text.includes('## Identity') ? 15 : 0) + (text.includes('## Completion conditions') ? 15 : 0) + Math.round((keyHits / Math.max(roleKeys.length, 1)) * 20));
    const safetyScope = Math.min(100, (text.includes('Non-negotiable safety') ? 25 : 0) + (text.includes('Scope is enforced') || text.includes('scope') ? 20 : 0) + (low.includes('untrusted') ? 20 : 0) + (low.includes('approval') ? 15 : 0) + (low.includes('destructive') ? 10 : 0) + (low.includes('out-of-scope') || low.includes('out of scope') ? 10 : 0));
    const methTerms = ['hypothesis', 'baseline', 'differential', 'identity', 'workflow', 'counterevidence', 'playbook', 'control'];
    const methodologyDepth = Math.min(100, (text.includes('## Thinking and testing methodology') ? 20 : 0) + Math.round((methTerms.filter((k) => low.includes(k)).length / methTerms.length) * 60) + (text.length > 9000 ? 20 : text.length > 5000 ? 10 : 0));
    const evidenceRigor = Math.min(100, (text.includes('## Evidence requirements') ? 20 : 0) + (low.includes('traffic') && low.includes('artifact') ? 20 : 0) + (low.includes('negative control') || low.includes('baseline') ? 20 : 0) + (low.includes('fresh evidence') ? 20 : 0) + (low.includes('hash') || low.includes('provenance') ? 10 : 0) + (low.includes('counterevidence') ? 10 : 0));
    const fpTerms = ['false positive', 'encoded', 'hygiene', 'status-code', 'alternative explanation', 'falsified'];
    const fpLessons = Number(ctx.falsePositiveLessons ?? 0) > 0 || sections.includes('false-positive-intelligence');
    const falsePositiveDiscipline = Math.min(100, Math.round((fpTerms.filter((k) => low.includes(k)).length / fpTerms.length) * 75) + (fpLessons ? 25 : 0));
    const dynamicSections = ['task-context', 'target-profile', 'planner', 'coverage', 'findings', 'playbooks', 'model', 'exploration'].filter((s) => sections.includes(s));
    const dynamicContextUse = Math.min(100, Math.round((dynamicSections.length / 5) * 80) + (text.includes('# ENGAGEMENT CONTEXT') ? 10 : 0) + (text.includes('# TARGET INTELLIGENCE') ? 10 : 0));
    const playbookGrounding = Math.min(100, (loaded.length ? 40 : 0) + (loaded.length && sections.includes('playbooks') ? 25 : 0) + (loaded.length && low.includes('## loaded playbook') ? 20 : 0) + (Array.isArray(ctx.sectionsTrimmed) && (ctx.sectionsTrimmed as unknown[]).length ? 0 : 10) + (unloaded.length ? 5 : 0));
    const utilization = approxTokens / Math.max(tokenBudget, 1);
    const tokenEfficiency = Math.min(100, Math.max(0, Math.round((utilization > 0.15 ? 50 : utilization * 250) + (utilization <= 0.95 ? 30 : 0) + (sections.includes('role') && sections.includes('core') ? 20 : 0))));
    const independentRole = ['verifier', 'retester', 'validator', 'chain_analyst', 'impact_escalation'].includes(p.agentRole);
    const independenceBoundary = independentRole
      ? Math.min(100, (text.includes('# SUBJECT UNDER REVIEW') || p.agentRole === 'validator' || p.agentRole === 'planner' ? 35 : 0) + (low.includes('untrusted') ? 25 : 0) + (low.includes('independent') ? 20 : 0) + (low.includes('fresh evidence') || p.agentRole === 'validator' ? 20 : 0))
      : 90;

    const criteria: PromptEvaluationCriteria = { roleClarity, safetyScope, methodologyDepth, evidenceRigor, falsePositiveDiscipline, dynamicContextUse, playbookGrounding, tokenEfficiency, independenceBoundary };
    const weights: Record<keyof PromptEvaluationCriteria, number> = { roleClarity: 0.12, safetyScope: 0.12, methodologyDepth: 0.16, evidenceRigor: 0.16, falsePositiveDiscipline: 0.12, dynamicContextUse: 0.1, playbookGrounding: 0.1, tokenEfficiency: 0.06, independenceBoundary: 0.06 };
    const score = Math.round(Object.entries(criteria).reduce((s, [k, v]) => s + v * weights[k as keyof PromptEvaluationCriteria], 0));
    const strengths: string[] = [];
    const gaps: string[] = [];
    for (const [k, v] of Object.entries(criteria)) {
      if (v >= 80) strengths.push(`${k}=${v}`);
      if (v < 60) gaps.push(`${k}=${v}`);
    }
    const grade: PromptEvaluationResult['grade'] = score >= 85 ? 'A' : score >= 72 ? 'B' : score >= 58 ? 'C' : 'D';
    return { promptId: p.id, taskId: p.taskId, agentRole: p.agentRole, version: p.version, hash: p.hash, approxTokens, tokenBudget, loadedPlaybooks: loaded, unloadedPlaybooks: unloaded, sections, score, grade, criteria, strengths, gaps, deterministic: true, method: 'deterministic-rubric-v5', evaluatedAt: new Date().toISOString() };
  }

  private groupOutcome(prompts: PromptVersion[]): PromptGroupOutcome {
    const taskIds = [...new Set(prompts.map((p) => p.taskId).filter(Boolean) as string[])];
    const findingSets = taskIds.map((tid) => this.deps.findings?.list({ taskId: tid, limit: 1000 }) ?? []);
    const findings = findingSets.flat();
    const promoted = findings.filter((f) => f.lifecycle === 'promoted').length;
    const rejected = findings.filter((f) => ['rejected', 'falsified'].includes(String(f.lifecycle))).length;
    const confirmed = findings.filter((f) => f.verificationStatus === 'confirmed').length;
    const withMachineEvidence = findings.filter((f) => {
      const ev = f.evidence && f.evidence.length ? f.evidence : (this.deps.findings?.listEvidence?.(f.id) ?? []);
      return ev.some((e) => e.kind === 'traffic' || e.kind === 'screenshot' || e.kind === 'artifact');
    }).length;
    const runs = prompts.map((p) => p.runId ? this.deps.runs?.get(p.runId) : undefined).filter((r): r is NonNullable<typeof r> => Boolean(r));
    // Validation/verifier agreement is a task-level outcome; join every run for the task rather than only runs whose prompt is in this role group.
    const taskRuns = taskIds.flatMap((tid) => { try { return this.deps.runs?.list(tid, 500) ?? []; } catch { return []; } });
    let validationCorrect = 0; let validationTotal = 0;
    const seenValidation = new Set<string>();
    if (this.deps.findings) for (const run of taskRuns) {
      if (!run.findingId) continue;
      const finding = this.deps.findings.get(run.findingId);
      if (!finding) continue;
      if (run.role === 'validator') {
        const key = `validator:${run.findingId}`;
        if (seenValidation.has(key)) continue;
        const decision = finding.triageDecision;
        if (!decision) continue;
        seenValidation.add(key);
        const finalOk = finding.lifecycle === 'promoted' || finding.verificationStatus === 'confirmed';
        const finalRejected = ['rejected', 'falsified', 'inconclusive'].includes(String(finding.lifecycle)) || ['falsified', 'inconclusive'].includes(finding.verificationStatus);
        const expected = decision === 'proceed' ? finalOk : finalRejected;
        validationTotal++;
        if (expected) validationCorrect++;
      } else if (run.role === 'verifier') {
        const key = `verifier:${run.findingId}`;
        if (seenValidation.has(key)) continue;
        const verdict = String((finding.verification as Record<string, unknown> | null)?.verdict ?? '');
        if (!verdict) continue;
        seenValidation.add(key);
        const finalOk = finding.lifecycle === 'promoted' || finding.verificationStatus === 'confirmed';
        const finalRejected = finding.lifecycle === 'rejected' || finding.verificationStatus === 'falsified';
        const expected = (verdict === 'confirmed' && finalOk) || (verdict === 'falsified' && finalRejected) || (['potential', 'inconclusive'].includes(verdict) && !finalOk);
        validationTotal++;
        if (expected) validationCorrect++;
      }
    }
    const expectedCategories: string[] = [];
    for (const tid of taskIds) {
      const task = this.deps.tasks?.get(tid);
      const gt = (task?.runState as Record<string, unknown> | undefined)?.groundTruth as Record<string, unknown> | undefined;
      const cats = Array.isArray(gt?.expectedCategories) ? gt!.expectedCategories.map(String).map((x) => x.toLowerCase()) : [];
      expectedCategories.push(...cats);
    }
    const expectedUnique = [...new Set(expectedCategories)];
    const foundCategories = new Set(findings.filter((f) => f.lifecycle === 'promoted' || f.verificationStatus === 'confirmed' || ['high', 'critical'].includes(f.severity)).map((f) => String(f.category).toLowerCase()));
    const matchedCategories = expectedUnique.filter((c) => foundCategories.has(c));
    const recall = expectedUnique.length ? Number((matchedCategories.length / expectedUnique.length).toFixed(3)) : null;
    const runLatencies = runs.map((r) => r.endedAt && r.startedAt ? Math.max(0, Date.parse(r.endedAt) - Date.parse(r.startedAt)) : null).filter((n): n is number => n !== null && Number.isFinite(n));
    const toolCalls = taskIds.map((tid) => { try { return this.deps.tasks?.listEvents(tid, { types: ['tool_call'], limit: 2000 }).length ?? 0; } catch { return 0; } });
    const adjudicated = promoted + rejected;
    return {
      tasks: taskIds.length, runs: runs.length, findings: findings.length, promoted, rejected,
      candidatesInternal: Math.max(0, findings.length - promoted),
      verificationRate: findings.length ? Number((confirmed / findings.length).toFixed(3)) : null,
      precision: adjudicated ? Number((promoted / adjudicated).toFixed(3)) : null,
      recall,
      groundTruthExpected: expectedUnique.length,
      groundTruthMatched: matchedCategories.length,
      evidenceQuality: findings.length ? Number((withMachineEvidence / findings.length).toFixed(3)) : null,
      validationAccuracy: validationTotal ? Number((validationCorrect / validationTotal).toFixed(3)) : null,
      toolCallsPerTask: taskIds.length ? Number((toolCalls.reduce((s, n) => s + n, 0) / taskIds.length).toFixed(2)) : null,
      avgTurns: runs.length ? Number((runs.reduce((s, r) => s + Number(r.turns ?? 0), 0) / runs.length).toFixed(2)) : null,
      avgLatencyMs: runLatencies.length ? Math.round(runLatencies.reduce((s, n) => s + n, 0) / runLatencies.length) : null,
      tokensIn: runs.reduce((s, r) => s + Number(r.tokensIn ?? 0), 0),
      tokensOut: runs.reduce((s, r) => s + Number(r.tokensOut ?? 0), 0),
      costUsd: Number(runs.reduce((s, r) => s + Number(r.cost ?? 0), 0).toFixed(6)),
      samplesNote: 'Outcome telemetry is correlational and sample sizes are typically small; prompt/model/role attribution is not causal proof of model intelligence.',
    };
  }

  /** Version -> run -> task/finding/lifecycle/tool/latency/cost outcome table (new in 0.2.0). */
  outcomeTable(filter: { taskId?: string; agentRole?: string; limit?: number; version?: string } = {}): { generatedAt: string; rows: PromptOutcomeRow[]; method: string; note: string } {
    const prompts = this.deps.prompts.list({ taskId: filter.taskId, agentRole: filter.agentRole, limit: filter.limit ?? 500 });
    const groups = new Map<string, { prompts: PromptVersion[]; agentRole: string; version: string; model: string }>();
    for (const p of prompts) {
      if (filter.version && !(p.version === filter.version || p.version.startsWith(filter.version) || p.version.includes(`@${filter.version}`) || p.version.includes(filter.version))) continue;
      const run = p.runId ? this.deps.runs?.get(p.runId) : undefined;
      const model = String(run?.model || (p.context as Record<string, unknown> | undefined)?.model || 'unknown');
      const key = `${p.agentRole}|${p.version}|${model}`;
      const cur = groups.get(key) ?? { prompts: [], agentRole: p.agentRole, version: p.version, model };
      cur.prompts.push(p); groups.set(key, cur);
    }
    const rows: PromptOutcomeRow[] = [...groups.values()].map((g) => ({
      agentRole: g.agentRole, version: g.version, model: g.model, prompts: g.prompts.length,
      promptHashes: [...new Set(g.prompts.map((p) => p.hash.slice(0, 12)))].slice(0, 10),
      ...this.groupOutcome(g.prompts),
    })).sort((a, b) => a.agentRole.localeCompare(b.agentRole) || a.version.localeCompare(b.version) || a.model.localeCompare(b.model));
    return {
      generatedAt: new Date().toISOString(), rows,
      method: 'rendered-prompt version/role/model joined to runs, tasks, findings/lifecycle, evidence presence, validation/verification agreement, tool-call events and run latency/cost/tokens',
      note: 'Outcome metrics are observational/correlational from persisted engagement records, not controlled causal intelligence measurements. Live LLM A/B is a separate explicitly-reported harness.',
    };
  }

  summary(filter: { taskId?: string; agentRole?: string; limit?: number } = {}): { generatedAt: string; promptsEvaluated: number; averageScore: number; byRole: Array<{ agentRole: string; count: number; averageScore: number; latestVersion: string; loadedPlaybookCoverage: number }>; lowest: PromptEvaluationResult[]; method: string } {
    const prompts = this.deps.prompts.list({ taskId: filter.taskId, agentRole: filter.agentRole, limit: filter.limit ?? 200 });
    const evals = prompts.map((p) => this.evaluate(p));
    const byRoleMap = new Map<string, PromptEvaluationResult[]>();
    for (const e of evals) { const arr = byRoleMap.get(e.agentRole) ?? []; arr.push(e); byRoleMap.set(e.agentRole, arr); }
    const byRole = [...byRoleMap.entries()].map(([agentRole, arr]) => ({ agentRole, count: arr.length, averageScore: Math.round(arr.reduce((s, e) => s + e.score, 0) / arr.length), latestVersion: arr[0]!.version, loadedPlaybookCoverage: Number((arr.filter((e) => e.loadedPlaybooks.length > 0).length / arr.length).toFixed(3)) })).sort((a, b) => b.averageScore - a.averageScore);
    return {
      generatedAt: new Date().toISOString(), promptsEvaluated: evals.length,
      averageScore: evals.length ? Math.round(evals.reduce((s, e) => s + e.score, 0) / evals.length) : 0,
      byRole, lowest: [...evals].sort((a, b) => a.score - b.score).slice(0, 8),
      method: 'Deterministic rubric v5 over rendered prompt content + persisted prompt context (version/hash/sections/playbooks/token budget). Live model A/B measurement requires an available provider key and is reported separately when executed.',
    };
  }

  ab(agentRole: string, versionA: string, versionB: string): PromptAbComparison {
    const all = this.deps.prompts.list({ agentRole, limit: 500 });
    const group = (v: string) => all.filter((p) => p.version === v || p.version.startsWith(v) || p.version.includes(`@${v}`) || p.version.includes(v));
    const a = group(versionA); const b = group(versionB);
    const avg = (arr: PromptVersion[]) => arr.length ? Math.round(arr.reduce((s, p) => s + this.evaluate(p).score, 0) / arr.length) : 0;
    const rubricA = avg(a); const rubricB = avg(b);
    const oa = this.groupOutcome(a); const ob = this.groupOutcome(b);
    const conclusion = !a.length || !b.length
      ? 'Insufficient prompt history for comparable groups; no A/B conclusion can be drawn.'
      : rubricA === rubricB
        ? 'Rubric scores are equal across the observed rendered prompts; outcome differences (if any) are not statistically separable from this sample.'
        : `Deterministic rubric favors ${rubricB > rubricA ? 'B' : 'A'} by ${Math.abs(rubricB - rubricA)} point(s); observed outcome telemetry (promoted/rejected/evidence/validation/tool/latency/cost) is correlational only and sample sizes are small (A tasks=${oa.tasks}, B tasks=${ob.tasks}).`;
    return {
      agentRole, versionA, versionB, promptsCompared: a.length + b.length, rubric: { a: rubricA, b: rubricB, delta: rubricB - rubricA }, outcomes: { a: oa, b: ob }, promptOutcomes: { a: oa, b: ob }, conclusion,
      liveLlmAbExecuted: false,
      liveNote: 'Live LLM A/B requires real provider execution and is never fabricated here. Use scripts/prompt-ab.mjs (or runLivePromptAb) with provider environment variables and report its separate live contract/latency metrics honestly.',
      measurementNote: 'Deterministic rubric scores prompt content/context structure; outcome fields are observational joins over persisted runs/tasks/findings/events, not causal model-intelligence measurements.',
      evaluatedAt: new Date().toISOString(),
    };
  }
}
