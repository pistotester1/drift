import type { Finding } from '../../shared/types.js';
import type { FindingRepo } from '../repositories/findings.js';
import type { LifecycleEventRepo } from '../repositories/promotion.js';
import type { FpDiscoveredPattern, FpPatternRepo } from '../repositories/fp-patterns.js';
import { normalizeDynamicForCompare, tokenizeForMining, jaccardSimilarity } from './noise-normalization.js';

export interface FalsePositivePattern {
  id: string;
  label: string;
  category: string;
  lesson: string;
  advice: string;
  test: RegExp;
}

/** Curated, traceable false-positive/weak-finding patterns. Derived from internal lifecycle outcomes only (never target content). */
export const CURATED_FP_PATTERNS: FalsePositivePattern[] = [
  { id: 'encoded-reflection', label: 'Encoded or non-executable reflection', category: 'xss', lesson: 'HTML-encoded or inert payload reflection is not XSS; require raw executable markup in a real context or browser execution proof.', advice: 'Verifier must inspect encoding/context and capture raw executable syntax or DOM execution artifact; verifier should never confirm encoded reflection.', test: /encoded|non-executable|inert reflection|html-encoded|not executable|&lt;/i },
  { id: 'status-only-authz', label: 'Status-code-only authorization difference', category: 'authz', lesson: 'A different HTTP status alone does not prove authorization bypass; require sensitive data or unauthorized state change across identities/objects.', advice: 'Compare response content/fields/state across authorized baseline and attacker identity; reject 403-vs-200 or empty-data noise.', test: /status[- ]code|status-only|only status|403.*200|404/i },
  { id: 'hygiene-only', label: 'Hygiene / best-practice finding without exploit impact', category: 'other', lesson: 'Missing headers, version banners and best-practice hygiene are not reportable vulnerabilities without concrete security impact.', advice: 'Reject hygiene-only claims unless an exploitable consequence is demonstrated; never inflate severity from config issues alone.', test: /hygiene|best practice|missing (?:security )?header|x-frame-options|strict-transport-security|banner (?:disclosure|leak)|version disclosure|informational only/i },
  { id: 'missing-controls', label: 'Missing negative control / security relevance / impact', category: 'verification', lesson: 'Confirmed candidates require meaningful baseline/negative control, security relevance, reproduction and concrete impact assessment.', advice: 'Always execute a baseline/alternative-explanation control and document concrete impact before confirming.', test: /negative control|impact assessment|security relevance|security_relevant|reproduced|missing control/i },
  { id: 'evidence-provenance', label: 'Missing/fabricated/stale/foreign evidence IDs', category: 'verification', lesson: 'Fresh evidence IDs must exist, belong to the task and verifier/retester session, be created after the finding, and not reuse assessment/verification evidence.', advice: 'Capture fresh traffic/artifacts in your own session; never cite IDs you did not create or old evidence.', test: /fresh evidence|evidence ids|missing fresh|traffic .*not found|artifact .*not found|foreign|stale|provenance|session/i },
  { id: 'retest-fixed', label: 'Vulnerability did not reproduce on fresh retest', category: 'retest', lesson: 'A fresh independent retest that observes fixed/mitigated behavior must block promotion; only still_present with fresh reproduction promotes.', advice: 'Re-run the exact preconditions and payload/identity; if mitigated return fixed with comparison, never guess still_present.', test: /automatic pre-promotion retest|verdict=fixed|verdict=inconclusive|verdict=partial|not reproduced|mitigat/i },
  { id: 'duplicate-root-cause', label: 'Duplicate finding / same root cause', category: 'duplicate', lesson: 'Multiple payloads/endpoints hitting the same root cause are one finding; duplicates are excluded from promotion.', advice: 'Search existing findings/candidates and consolidate by root cause/fingerprint before saving another candidate.', test: /duplicate|same fingerprint|already promoted/i },
  { id: 'policy-scope', label: 'Out-of-scope or policy-ineligible finding', category: 'policy', lesson: 'Findings outside verified scope/policy included assets or in excluded categories cannot be promoted or rewarded.', advice: 'Check policy status, included/excluded assets and category restrictions before investing verification budget.', test: /policy|out of scope|excluded asset|allowed categories|scope eligibility|not covered/i },
  { id: 'weak-impact', label: 'Unproven / generic / overclaimed impact or severity', category: 'impact', lesson: 'Severity/impact claims must match demonstrated behavior; do not inflate for hypothetical escalation or payload names.', advice: 'Tie impact and severity strictly to observed evidence; record limitations honestly and never upgrade without demonstrated impact.', test: /impact.*support|severity|overclaim|hypothetical|not demonstrated|weak impact|demonstrated_impact/i },
  { id: 'triage-rejected', label: 'Validator triage rejected/needed more evidence', category: 'validation', lesson: 'Candidates rejected at independent triage lacked a testable security hypothesis or required evidence; validity requires a rigorous validation plan.', advice: 'Validator should challenge the claim and request specific controls/evidence; do not rubber-stamp researcher conclusions.', test: /validator|triage|needs_evidence|triage decision/i },
];

export interface FPInsight {
  id: string;
  label: string;
  category: string;
  count: number;
  share: number;
  lesson: string;
  advice: string;
  examples: Array<{ findingId: string; taskId: string; title: string; category: string; lifecycle: string; reason: string }>;
}

export interface RejectionReasonMember {
  memberId: string;
  findingId: string;
  taskId: string;
  category: string;
  lifecycle: string;
  reason: string;
  timestamp: string;
}

export interface FPSummary {
  generatedAt: string;
  analyzedFindings: number;
  excludedFindings: number;
  curatedPatterns: number;
  discoveredPatterns?: { pending: number; confirmed: number; dismissed: number; total: number };
  topPatterns: FPInsight[];
  byCategory: Record<string, number>;
  byLifecycle: Record<string, number>;
  lessons: string[];
  sourceNote: string;
}

/**
 * False-positive intelligence derived only from curated rules + internal lifecycle outcomes
 * (candidate lifecycle, quality gate checks, validation triage, retest/falsification events).
 * Never ingests untrusted target content as training/lesson text.
 */
export class FalsePositiveIntelligenceService {
  constructor(private readonly deps: { findings: FindingRepo; lifecycleEvents?: LifecycleEventRepo; patterns?: FpPatternRepo }) {}

  private reasonsFor(f: Finding): string[] {
    const reasons: string[] = [];
    if (f.qualityGate?.reasons?.length) reasons.push(...f.qualityGate.reasons);
    if (f.qualityGate?.checks?.length) for (const c of f.qualityGate.checks) if (!c.passed) reasons.push(`${c.label}: ${c.detail}`);
    if (f.policyReason) reasons.push(f.policyReason);
    if (f.verification && typeof f.verification === 'object') {
      const v = f.verification as Record<string, unknown>;
      const verdict = String(v.verdict ?? '');
      if (verdict === 'falsified') reasons.push(`verification verdict falsified: ${String(v.reasoning ?? '').slice(0, 300)}`);
      if (verdict === 'inconclusive') reasons.push(`verification inconclusive: ${String(v.reasoning ?? '').slice(0, 300)}`);
      if (verdict === 'potential') reasons.push(`verification potential (impact not proven): ${String(v.reasoning ?? '').slice(0, 300)}`);
    }
    for (const r of f.retests ?? []) if (r.verdict && r.verdict !== 'still_present') reasons.push(`retest verdict ${r.verdict}: ${r.summary} ${r.reasoning}`);
    if (this.deps.lifecycleEvents) {
      for (const e of this.deps.lifecycleEvents.list(f.id, 40)) {
        if (['rejected', 'falsified', 'needs_evidence', 'reject', 'failed', 'fixed', 'inconclusive', 'potential'].includes(e.decision) || ['validator_triage', 'quality_gate', 'automatic_promotion_retest'].includes(e.stage)) {
          const d = e.details as Record<string, unknown>;
          const detail = [e.stage, e.decision, d.reasoning, d.reason, Array.isArray(d.reasons) ? d.reasons.join('; ') : '', d.validationPlan ? `needs_evidence validation_plan: ${d.validationPlan}` : '', d.triageDecision ? `triage ${d.triageDecision}` : ''].filter(Boolean).join(' ');
          if (detail) reasons.push(detail);
        }
      }
    }
    return reasons;
  }

  /**
   * Global rejection-reason corpus shared by false-positive summary/mining. Scans findings across all
   * tasks/engagements (no taskId filter) via the paginated repository scan and deduplicates identical
   * normalized reasons within a single finding.
   */
  rejectionCorpus(limit = 5000): { members: RejectionReasonMember[]; scannedFindings: number; complete: boolean } {
    const scan = this.deps.findings.listAll({}, { batchSize: 1000, maxRows: Math.min(Math.max(limit, 1), 20000) });
    const excluded = scan.items.filter((f) => f.lifecycle !== 'promoted' && f.lifecycle !== 'candidate' && f.lifecycle !== 'verified' && f.lifecycle !== 'retest_pending' && f.lifecycle !== 'retested');
    const members: RejectionReasonMember[] = [];
    for (const f of excluded) {
      const reasons = this.reasonsFor(f);
      const seenNorm = new Set<string>();
      let idx = 0;
      for (const raw of reasons) {
        const reason = String(raw ?? '').replace(/\s+/g, ' ').trim().slice(0, 600);
        if (reason.length < 12) continue;
        const norm = normalizeDynamicForCompare(reason).toLowerCase();
        if (!norm || seenNorm.has(norm)) continue;
        seenNorm.add(norm);
        members.push({ memberId: `${f.id}#${idx++}`, findingId: f.id, taskId: f.taskId, category: f.category, lifecycle: f.lifecycle ?? 'unknown', reason, timestamp: f.updatedAt ?? f.createdAt });
      }
    }
    return { members, scannedFindings: scan.totalScanned, complete: scan.complete };
  }

  summary(limit = 5000): FPSummary {
    const scan = this.deps.findings.listAll({}, { batchSize: 1000, maxRows: Math.min(Math.max(limit, 1), 5000) });
    const findings = scan.items;
    const excluded = findings.filter((f) => f.lifecycle !== 'promoted' && f.lifecycle !== 'candidate' && f.lifecycle !== 'verified' && f.lifecycle !== 'retest_pending' && f.lifecycle !== 'retested');
    const buckets = new Map<string, FPInsight>();
    for (const p of CURATED_FP_PATTERNS) buckets.set(p.id, { id: p.id, label: p.label, category: p.category, count: 0, share: 0, lesson: p.lesson, advice: p.advice, examples: [] });
    const byCategory: Record<string, number> = {}; const byLifecycle: Record<string, number> = {};
    for (const f of excluded) {
      byLifecycle[f.lifecycle ?? 'unknown'] = (byLifecycle[f.lifecycle ?? 'unknown'] ?? 0) + 1;
      const reasons = this.reasonsFor(f);
      const text = reasons.join('\n');
      const matched = new Set<string>();
      for (const p of CURATED_FP_PATTERNS) if (p.test.test(text)) matched.add(p.id);
      if (f.lifecycle === 'rejected' && matched.size === 0) matched.add('weak-impact');
      if (f.lifecycle === 'falsified' && matched.size === 0) matched.add('missing-controls');
      for (const id of matched) {
        const b = buckets.get(id)!;
        b.count++;
        if (b.examples.length < 3) b.examples.push({ findingId: f.id, taskId: f.taskId, title: f.title, category: f.category, lifecycle: f.lifecycle ?? 'unknown', reason: (reasons[0] ?? 'lifecycle rejection').slice(0, 240) });
        byCategory[f.category] = (byCategory[f.category] ?? 0) + 1;
      }
    }
    const topPatterns = [...buckets.values()].map((b) => ({ ...b, share: excluded.length ? Number((b.count / excluded.length).toFixed(4)) : 0 })).sort((a, b) => b.count - a.count || a.id.localeCompare(b.id));
    const confirmedDiscovered = this.deps.patterns ? this.deps.patterns.list({ status: 'confirmed', limit: 50 }) : [];
    const lessons = [
      ...confirmedDiscovered.map((p) => `[discovered] ${p.representativeText} (${p.memberCount} members / ${p.distinctTasks} tasks)`),
      ...topPatterns.filter((p) => p.count > 0).slice(0, 6).map((p) => `[curated] ${p.label}: ${p.lesson}`),
      ...CURATED_FP_PATTERNS.slice(0, 3).map((p) => `[curated] ${p.label}: ${p.advice}`),
    ].filter((v, i, a) => a.indexOf(v) === i);
    return {
      generatedAt: new Date().toISOString(), analyzedFindings: findings.length, excludedFindings: excluded.length, curatedPatterns: CURATED_FP_PATTERNS.length,
      discoveredPatterns: this.deps.patterns ? this.deps.patterns.counts() : { pending: 0, confirmed: 0, dismissed: 0, total: 0 },
      topPatterns, byCategory, byLifecycle, lessons,
      sourceNote: 'Derived exclusively from curated internal patterns, internal lifecycle outcomes (quality gate checks, verification verdicts, retests, validator triage) measured within DRIFT, and human-confirmed discovered clusters. Pending/dismissed discovered patterns never influence lessons; untrusted target content is never used as lesson text.',
    };
  }

  /**
   * Offline lesson-impact evaluation: checks whether confirmed/curated lessons match rejected corpus
   * without matching promoted findings (potential overreach) and confirms deterministic detector
   * recall is unaffected because lessons are prompt-only knowledge, never analyzer predicates.
   */
  evaluateLessonImpact(): Record<string, unknown> {
    const corpus = this.rejectionCorpus(20000);
    const promotedScan = this.deps.findings.listAll({ lifecycle: 'promoted' }, { batchSize: 1000, maxRows: 5000 });
    const promoted = promotedScan.items;
    const confirmed = this.deps.patterns ? this.deps.patterns.list({ status: 'confirmed', limit: 100 }) : [];
    const discovered = confirmed.map((p) => {
      const patTokens = tokenizeForMining(p.representativeText).ngrams;
      const memberSet = new Set(p.memberIds);
      const rejectedMatches = corpus.members.filter((m) => memberSet.has(m.memberId) || jaccardSimilarity(patTokens, tokenizeForMining(m.reason).ngrams) >= 0.55).length;
      const promotedMatches = promoted.filter((f) => jaccardSimilarity(patTokens, tokenizeForMining(`${f.title} ${f.description} ${f.impact}`).ngrams) >= 0.55);
      return {
        id: p.id, kind: 'discovered' as const, category: p.category, representativeText: p.representativeText,
        memberCount: p.memberCount, distinctTasks: p.distinctTasks,
        matchedRejectedMembers: rejectedMatches, matchedRejectedRate: corpus.members.length ? Number((rejectedMatches / corpus.members.length).toFixed(4)) : 0,
        promotedFindingsMatched: promotedMatches.length, possibleOverreach: promotedMatches.length > 0,
        potentialOverreachFindingIds: promotedMatches.slice(0, 10).map((f) => f.id),
        status: p.status, reviewedAt: p.reviewedAt, reviewedBy: p.reviewedBy,
      };
    });
    const curated = CURATED_FP_PATTERNS.map((p) => {
      const rejectedMatches = corpus.members.filter((m) => p.test.test(m.reason)).length;
      const promotedMatches = promoted.filter((f) => p.test.test(`${f.title} ${f.description} ${f.impact}`)).length;
      return { id: p.id, kind: 'curated' as const, category: p.category, label: p.label, matchedRejectedMembers: rejectedMatches, promotedFindingsMatched: promotedMatches, possibleOverreach: promotedMatches > 0 };
    });
    return {
      generatedAt: new Date().toISOString(),
      analyzedRejectedMembers: corpus.members.length,
      analyzedPromotedFindings: promoted.length,
      discoveredLessons: discovered,
      curatedPatterns: curated,
      confirmedDiscoveredCount: confirmed.length,
      confirmedPatternsMatchedRejected: discovered.filter((d) => d.matchedRejectedMembers > 0).length,
      confirmedPatternsWithPotentialOverreach: discovered.filter((d) => d.promotedFindingsMatched > 0).length,
      deterministicDetectorAffected: false,
      recallNote: 'Confirmed lessons are injected only into prompt text (lessonsFor); deterministic analyzers/evidence gates are unchanged, so synthetic positive fixture recall is unaffected by construction. Actual live-model false-positive reduction/recall impact requires a controlled live A/B run and is not fabricated here.',
      humanConfirmationMandatory: true,
    };
  }

  lessonsFor(roleId: string, opts: { category?: string; limit?: number } = {}): string[] {
    const summary = this.summary();
    const rolePatternIds = new Set<string>();
    if (roleId === 'verifier' || roleId === 'retester' || roleId === 'validator') {
      for (const id of ['encoded-reflection', 'status-only-authz', 'missing-controls', 'evidence-provenance', 'retest-fixed', 'weak-impact', 'triage-rejected']) rolePatternIds.add(id);
    } else if (roleId === 'planner' || roleId === 'lead') {
      for (const id of ['policy-scope', 'duplicate-root-cause', 'hygiene-only', 'weak-impact', 'evidence-provenance']) rolePatternIds.add(id);
    } else {
      for (const id of ['encoded-reflection', 'status-only-authz', 'hygiene-only', 'evidence-provenance', 'policy-scope']) rolePatternIds.add(id);
    }
    const observed = summary.topPatterns.filter((p) => rolePatternIds.has(p.id) && p.count > 0);
    const curated = CURATED_FP_PATTERNS.filter((p) => rolePatternIds.has(p.id) && !observed.some((o) => o.id === p.id));
    const confirmedDiscovered: FpDiscoveredPattern[] = this.deps.patterns ? this.deps.patterns.list({ status: 'confirmed', limit: 50 }) : [];
    // Human-confirmed discovered patterns are included for all roles and tagged [discovered]; only
    // confirmed status is consulted, so pending/dismissed patterns never influence prompts.
    const discoveredLessons = confirmedDiscovered
      .slice()
      .sort((a, b) => (opts.category && a.category === opts.category ? -1 : 0) - (opts.category && b.category === opts.category ? -1 : 0) || b.memberCount - a.memberCount)
      .map((p) => `[discovered] ${p.representativeText} (${p.memberCount} members across ${p.distinctTasks} tasks${p.category ? `; category ${p.category}` : ''})`);
    const curatedLessons = [
      ...observed.map((p) => `[curated] ${p.label} [observed ${p.count}x]: ${p.lesson}`),
      ...curated.map((p) => `[curated] ${p.label}: ${p.lesson}`),
    ];
    return [...discoveredLessons, ...curatedLessons].slice(0, Math.max(1, Math.min(opts.limit ?? 6, 10)));
  }
}
