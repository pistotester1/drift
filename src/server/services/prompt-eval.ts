import type { PromptVersion } from '../../shared/types.js';
import type { PromptRepo } from '../repositories/prompts.js';
import type { FindingRepo } from '../repositories/findings.js';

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

export interface PromptAbComparison {
  agentRole: string;
  versionA: string;
  versionB: string;
  promptsCompared: number;
  rubric: { a: number; b: number; delta: number };
  outcomes: {
    a: { tasks: number; promoted: number; rejected: number; verificationRate: number | null };
    b: { tasks: number; promoted: number; rejected: number; verificationRate: number | null };
  };
  conclusion: string;
  liveLlmAbExecuted: false;
  liveNote: string;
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
  constructor(private readonly deps: { prompts: PromptRepo; findings?: FindingRepo }) {}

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
    const outcome = (arr: PromptVersion[]) => {
      const taskIds = [...new Set(arr.map((p) => p.taskId).filter(Boolean) as string[])];
      let promoted = 0; let rejected = 0; let confirmed = 0; let candidates = 0;
      if (this.deps.findings) {
        for (const tid of taskIds) {
          const fs = this.deps.findings.list({ taskId: tid, limit: 1000 });
          candidates += fs.length;
          promoted += fs.filter((f) => f.lifecycle === 'promoted').length;
          rejected += fs.filter((f) => ['rejected', 'falsified'].includes(String(f.lifecycle))).length;
          confirmed += fs.filter((f) => f.verificationStatus === 'confirmed').length;
        }
      }
      return { tasks: taskIds.length, promoted, rejected, verificationRate: candidates ? Number((confirmed / candidates).toFixed(3)) : null };
    };
    const rubricA = avg(a); const rubricB = avg(b);
    const oa = outcome(a); const ob = outcome(b);
    const conclusion = !a.length || !b.length
      ? 'Insufficient prompt history for comparable groups; no A/B conclusion can be drawn.'
      : rubricA === rubricB
        ? 'Rubric scores are equal across the observed rendered prompts; outcome differences (if any) are not statistically separable from this sample.'
        : `Deterministic rubric favors ${rubricB > rubricA ? 'B' : 'A'} by ${Math.abs(rubricB - rubricA)} point(s); observed outcome telemetry is correlational only and sample sizes are small (A tasks=${oa.tasks}, B tasks=${ob.tasks}).`;
    return {
      agentRole, versionA, versionB, promptsCompared: a.length + b.length, rubric: { a: rubricA, b: rubricB, delta: rubricB - rubricA }, outcomes: { a: oa, b: ob }, conclusion,
      liveLlmAbExecuted: false,
      liveNote: 'Live LLM A/B requires two provider configurations and API keys; it is not fabricated here. Use scripts/prompt-ab.mjs with provider environment variables when available.',
      evaluatedAt: new Date().toISOString(),
    };
  }
}
