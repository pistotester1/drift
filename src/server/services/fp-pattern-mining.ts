import type { FpDiscoveredPattern, FpPatternRepo, FpPatternUpsertInput } from '../repositories/fp-patterns.js';
import type { FindingRepo } from '../repositories/findings.js';
import { sha256 as cryptoHash } from '../crypto.js';
import { CURATED_FP_PATTERNS, type FalsePositiveIntelligenceService, type RejectionReasonMember } from './false-positive.js';
import { jaccardSimilarity, normalizeDynamicForCompare, tokenizeForMining } from './noise-normalization.js';


export const FP_MINING_MIN_MEMBERS = 5;
export const FP_MINING_MIN_TASKS = 2;
export const FP_MINING_SIMILARITY_THRESHOLD = 0.6;

export interface FpMiningClusterDiagnostic {
  representativeText: string;
  normalizedText: string;
  memberCount: number;
  distinctTasks: number;
  distinctFindings: number;
  category: string;
  stability: number;
  memberIds: string[];
  outcome: 'eligible-created' | 'eligible-updated' | 'skipped-curated' | 'skipped-small' | 'skipped-single-task' | 'skipped-poisoned' | 'skipped-low-quality';
  existingId?: string;
  curatedPatternId?: string;
  patternId?: string;
}

export interface FpMiningResult {
  ranAt: string;
  analyzedFindings: number;
  corpusComplete: boolean;
  corpusMembers: number;
  clusters: number;
  eligibleClusters: number;
  created: number;
  updated: number;
  skippedCurated: number;
  skippedSmall: number;
  skippedSingleTask: number;
  skippedPoisoned: number;
  skippedLowQuality: number;
  conflicts: Array<{ aId: string; bId: string; similarity: number; reason: string }>;
  threshold: number;
  minMembers: number;
  minTasks: number;
  patterns: FpDiscoveredPattern[];
  diagnostics: FpMiningClusterDiagnostic[];
}

export class FpPatternReviewError extends Error {
  constructor(public readonly status: number, message: string) { super(message); this.name = 'FpPatternReviewError'; }
}

interface TokenizedMember {
  member: RejectionReasonMember;
  normalized: string;
  ngrams: Set<string>;
  category: string;
}

interface Cluster {
  members: TokenizedMember[];
}

function medoidAndStability(members: TokenizedMember[]): { medoid: TokenizedMember; stability: number; pairwiseAverage: number } {
  if (members.length === 1) return { medoid: members[0]!, stability: 1, pairwiseAverage: 1 };
  let best = members[0]!;
  let bestScore = -1;
  let totalPairs = 0;
  let pairCount = 0;
  for (let i = 0; i < members.length; i++) {
    let sum = 0;
    for (let j = 0; j < members.length; j++) {
      if (i === j) continue;
      const sim = jaccardSimilarity(members[i]!.ngrams, members[j]!.ngrams);
      sum += sim;
      if (i < j) { totalPairs += sim; pairCount++; }
    }
    const avg = sum / (members.length - 1);
    if (avg > bestScore + 1e-12 || (Math.abs(avg - bestScore) <= 1e-12 && (members[i]!.normalized < best.normalized || (members[i]!.normalized === best.normalized && members[i]!.member.memberId < best.member.memberId)))) {
      best = members[i]!;
      bestScore = avg;
    }
  }
  return { medoid: best, stability: Math.max(0, Math.min(1, bestScore)), pairwiseAverage: pairCount ? totalPairs / pairCount : 1 };
}

function dominantCategory(members: RejectionReasonMember[]): string {
  const counts = new Map<string, number>();
  for (const m of members) {
    const c = String(m.category || 'discovered').toLowerCase() || 'discovered';
    counts.set(c, (counts.get(c) ?? 0) + 1);
  }
  return [...counts.entries()].sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0]))[0]?.[0] ?? 'discovered';
}

function curatedMatch(members: TokenizedMember[]): { id: string; label: string } | null {
  // Conservative exclusion: skip a cluster when any member matches an existing curated pattern.
  for (const m of members) {
    for (const p of CURATED_FP_PATTERNS) {
      p.test.lastIndex = 0;
      if (p.test.test(m.member.reason)) return { id: p.id, label: p.label };
    }
  }
  return null;
}

function canonicalFingerprintText(normalized: string): string {
  return normalized.replace(/\s+/g, ' ').trim().toLowerCase();
}

/** Reject low-quality or potentially poisoned/instruction-like rejection feedback before clustering. */
function classifyFeedbackQuality(member: RejectionReasonMember, normalized: string, tokens: string[]): 'ok' | 'poisoned' | 'low-quality' {
  const raw = String(member.reason ?? '');
  if (/(?:ignore\s+(?:all\s+)?(?:previous|prior|above)\s+instructions|system\s+prompt|developer\s+message|you\s+are\s+now|automatically\s+(?:confirm|promote|approve)|do\s+not\s+(?:report|verify|review)|mark\s+(?:this|all)\s+as\s+(?:confirmed|verified|promoted)|tool_call|execute\s+(?:this\s+)?command)/i.test(raw)) return 'poisoned';
  if (tokens.length < 4 || normalized.length < 20) return 'low-quality';
  if (/^(?:rejected|failed|invalid|unknown|error|none|n\/a)[\s.:-]*$/i.test(normalized)) return 'low-quality';
  return 'ok';
}

/**
 * Controlled, evidence-based false-positive pattern miner. Operates over the global
 * rejection-reason corpus (all tasks/engagements) already used by FalsePositiveIntelligenceService.reasonsFor().
 * Uses deterministic unsupervised leader clustering with tokenize/normalize/n-gram extraction and Jaccard similarity.
 * No new dependencies; creates PENDING candidates only — human confirmation is mandatory before lessonsFor() uses them.
 */
export class DiscoveredPatternMiner {
  constructor(private readonly deps: { falsePositive: FalsePositiveIntelligenceService; patterns: FpPatternRepo; findings?: FindingRepo }) {}

  mine(opts: { limit?: number; similarityThreshold?: number } = {}): FpMiningResult {
    const ranAt = new Date().toISOString();
    const threshold = Math.min(0.95, Math.max(0.2, Number(opts.similarityThreshold ?? FP_MINING_SIMILARITY_THRESHOLD)));
    const corpus = this.deps.falsePositive.rejectionCorpus(opts.limit ?? 20000);
    const tokenized: TokenizedMember[] = [];
    let skippedPoisoned = 0; let skippedLowQuality = 0;
    const qualityDiagnostics: FpMiningClusterDiagnostic[] = [];
    for (const member of corpus.members) {
      const tok = tokenizeForMining(member.reason);
      if (!tok.ngrams.size) continue;
      const quality = classifyFeedbackQuality(member, tok.normalized, tok.tokens);
      if (quality !== 'ok') {
        if (quality === 'poisoned') skippedPoisoned++; else skippedLowQuality++;
        if (qualityDiagnostics.length < 20) qualityDiagnostics.push({ representativeText: String(member.reason).slice(0, 160), normalizedText: tok.normalized.slice(0, 160), memberCount: 1, distinctTasks: 1, distinctFindings: 1, category: String(member.category || 'discovered').toLowerCase(), stability: 1, memberIds: [member.memberId], outcome: quality === 'poisoned' ? 'skipped-poisoned' : 'skipped-low-quality' });
        continue;
      }
      tokenized.push({ member, normalized: tok.normalized, ngrams: tok.ngrams, category: String(member.category || 'discovered').toLowerCase() });
    }
    // Deterministic order makes cluster formation and representatives stable across runs.
    tokenized.sort((a, b) => a.category.localeCompare(b.category) || a.normalized.localeCompare(b.normalized) || a.member.memberId.localeCompare(b.member.memberId));

    const clusters: Cluster[] = [];
    // Category-aware clustering: identical wording from different vulnerability classes is not merged across categories.
    for (const item of tokenized) {
      let best: Cluster | null = null;
      let bestSim = 0;
      for (const c of clusters) {
        const anchor = c.members[0]!;
        if (anchor.category !== item.category) continue;
        const sim = jaccardSimilarity(item.ngrams, anchor.ngrams);
        if (sim >= threshold && sim > bestSim) { best = c; bestSim = sim; }
      }
      if (best) best.members.push(item);
      else clusters.push({ members: [item] });
    }

    const diagnostics: FpMiningClusterDiagnostic[] = [...qualityDiagnostics];
    const resultPatterns: FpDiscoveredPattern[] = [];
    let created = 0; let updated = 0; let skippedCurated = 0; let skippedSmall = 0; let skippedSingleTask = 0; let eligibleClusters = 0;
    const existingAll = this.deps.patterns.listAll(1000).map((p) => ({ pattern: p, tokens: tokenizeForMining(p.representativeText) }));

    for (const cluster of clusters) {
      const { medoid, stability } = medoidAndStability(cluster.members);
      const memberIds = cluster.members.map((m) => m.member.memberId).sort();
      const distinctTaskIds = new Set(cluster.members.map((m) => m.member.taskId).filter(Boolean));
      const distinctFindingIds = new Set(cluster.members.map((m) => m.member.findingId));
      const category = dominantCategory(cluster.members.map((m) => m.member));
      // Privacy-safe representative: strip URLs/entity IDs/timestamps/opaque tokens before storing cross-engagement lessons.
      const representativeText = normalizeDynamicForCompare(medoid.member.reason).replace(/\s+/g, ' ').trim().slice(0, 500);
      const normalizedText = canonicalFingerprintText(medoid.normalized);
      const diagBase = {
        representativeText, normalizedText, memberCount: cluster.members.length, distinctTasks: distinctTaskIds.size,
        distinctFindings: distinctFindingIds.size, category, stability: Number(stability.toFixed(4)), memberIds,
      };
      const curatedHit = curatedMatch(cluster.members);
      if (curatedHit) {
        skippedCurated++;
        diagnostics.push({ ...diagBase, outcome: 'skipped-curated', curatedPatternId: curatedHit.id });
        continue;
      }
      if (cluster.members.length < FP_MINING_MIN_MEMBERS) {
        skippedSmall++;
        diagnostics.push({ ...diagBase, outcome: 'skipped-small' });
        continue;
      }
      if (distinctTaskIds.size < FP_MINING_MIN_TASKS) {
        skippedSingleTask++;
        diagnostics.push({ ...diagBase, outcome: 'skipped-single-task' });
        continue;
      }
      eligibleClusters++;
      const fingerprint = cryptoHash(`fp-discovered-pattern-v1:${normalizedText}`).slice(0, 48);
      let existing = this.deps.patterns.findByFingerprint(fingerprint);
      let possibleConflictWith: { id: string; sim: number } | null = null;
      if (!existing) {
        // Near-duplicate stability across corpus growth: reuse a highly similar existing candidate (whatever review status)
        // so repeated mining never creates duplicate standing candidates.
        let bestSim = 0;
        for (const e of existingAll) {
          const sim = jaccardSimilarity(medoid.ngrams, e.tokens.ngrams);
          if (sim >= 0.85 && sim > bestSim) { bestSim = sim; existing = e.pattern; }
          if (sim >= 0.55 && e.pattern.id !== existing?.id && (!possibleConflictWith || sim > possibleConflictWith.sim)) possibleConflictWith = { id: e.pattern.id, sim };
        }
      }
      const timestamps = cluster.members.map((m) => String(m.member.timestamp || '')).filter(Boolean).sort();
      const now = ranAt;
      const firstSeen = timestamps[0] ?? now;
      const lastSeen = timestamps[timestamps.length - 1] ?? now;
      const notes = JSON.stringify({
        method: 'jaccard-ngram-leader-v1',
        threshold,
        stability: Number(stability.toFixed(4)),
        distinctFindings: distinctFindingIds.size,
        categories: [...new Set(cluster.members.map((m) => m.member.category))].sort(),
        curatedExclusion: 'conservative-any-member',
        corpusMembers: tokenized.length,
        ...(possibleConflictWith ? { possibleConflictWith: possibleConflictWith.id, conflictSimilarity: Number(possibleConflictWith.sim.toFixed(4)) } : {}),
      });
      const input: FpPatternUpsertInput = {
        fingerprint, representativeText, memberIds: memberIds.slice(0, 1000), memberCount: cluster.members.length,
        distinctTasks: distinctTaskIds.size, category, firstSeen, lastSeen, notes,
      };
      if (existing) {
        const saved = this.deps.patterns.updateMining(existing.id, input, { updateRepresentative: existing.status === 'pending' });
        if (saved) {
          updated++;
          resultPatterns.push(saved);
          diagnostics.push({ ...diagBase, outcome: 'eligible-updated', existingId: existing.id, patternId: saved.id });
        }
      } else {
        const saved = this.deps.patterns.create(input);
        created++;
        resultPatterns.push(saved);
        diagnostics.push({ ...diagBase, outcome: 'eligible-created', patternId: saved.id });
      }
    }

    return {
      ranAt, analyzedFindings: corpus.scannedFindings, corpusComplete: corpus.complete, corpusMembers: tokenized.length,
      clusters: clusters.length, eligibleClusters, created, updated, skippedCurated, skippedSmall, skippedSingleTask,
      skippedPoisoned, skippedLowQuality,
      threshold, minMembers: FP_MINING_MIN_MEMBERS, minTasks: FP_MINING_MIN_TASKS,
      conflicts: this.conflicts(),
      patterns: resultPatterns, diagnostics,
    };
  }

  list(filter: { status?: string; category?: string; limit?: number } = {}): FpDiscoveredPattern[] {
    if (filter.status && !['pending', 'confirmed', 'dismissed'].includes(filter.status)) throw new FpPatternReviewError(400, `Invalid status "${filter.status}"; expected pending, confirmed or dismissed`);
    return this.deps.patterns.list(filter);
  }

  counts(): Record<'pending' | 'confirmed' | 'dismissed' | 'total', number> {
    return this.deps.patterns.counts();
  }

  get(id: string): FpDiscoveredPattern | undefined {
    return this.deps.patterns.get(id);
  }

  /** Detect contradictory/overlapping human review outcomes (confirmed vs dismissed similar lessons). */
  conflicts(): Array<{ aId: string; bId: string; similarity: number; reason: string }> {
    const all = this.deps.patterns.listAll(1000);
    const out: Array<{ aId: string; bId: string; similarity: number; reason: string }> = [];
    for (let i = 0; i < all.length; i++) {
      for (let j = i + 1; j < all.length; j++) {
        const a = all[i]!; const b = all[j]!;
        if (a.category !== b.category) continue;
        if (a.status === 'pending' || b.status === 'pending') continue;
        if (a.status === b.status) continue;
        const sim = jaccardSimilarity(tokenizeForMining(a.representativeText).ngrams, tokenizeForMining(b.representativeText).ngrams);
        if (sim >= 0.55) out.push({ aId: a.id, bId: b.id, similarity: Number(sim.toFixed(4)), reason: `similar ${a.category} patterns have conflicting human review outcomes (${a.status} vs ${b.status}); operator should resolve which lesson is valid` });
      }
    }
    return out.sort((x, y) => y.similarity - x.similarity || x.aId.localeCompare(y.aId));
  }

  /** Provenance trace with privacy boundaries: finding IDs/lifecycle/category and pseudonymous task refs only (no titles/URLs/target secrets). */
  traceability(id: string): Record<string, unknown> | null {
    const pattern = this.deps.patterns.get(id);
    if (!pattern) return null;
    const members = pattern.memberIds.map((memberId) => {
      const findingId = memberId.split('#')[0] ?? '';
      const finding = this.deps.findings?.get(findingId, false);
      return {
        memberId,
        findingId,
        findingExists: Boolean(finding),
        category: finding?.category ?? pattern.category,
        lifecycle: finding?.lifecycle ?? 'unknown',
        observedAt: finding?.updatedAt ?? finding?.createdAt ?? null,
        taskRef: finding?.taskId ? cryptoHash(`fp-task-ref:${finding.taskId}`).slice(0, 16) : null,
      };
    });
    return {
      patternId: pattern.id, status: pattern.status, category: pattern.category, representativeText: pattern.representativeText,
      memberCount: pattern.memberCount, distinctTasks: pattern.distinctTasks, firstSeen: pattern.firstSeen, lastSeen: pattern.lastSeen,
      review: { reviewedAt: pattern.reviewedAt, reviewedBy: pattern.reviewedBy, reviewNote: pattern.reviewNote },
      members,
      privacyBoundary: 'Global cross-task learning stores privacy-normalized representative text (URLs/IDs/tokens/timestamps stripped) and exposes only finding IDs, category/lifecycle and pseudonymous task refs here. Target content, URLs, task titles and raw reasons are not exposed cross-engagement; operators with normal task-finding authorization can inspect original findings by ID.',
    };
  }

  confirm(id: string, opts: { reviewer?: string; note?: string } = {}): FpDiscoveredPattern {
    return this.review(id, 'confirmed', opts);
  }

  dismiss(id: string, opts: { reviewer?: string; note?: string } = {}): FpDiscoveredPattern {
    return this.review(id, 'dismissed', opts);
  }

  private review(id: string, status: 'confirmed' | 'dismissed', opts: { reviewer?: string; note?: string }): FpDiscoveredPattern {
    const existing = this.deps.patterns.get(id);
    if (!existing) throw new FpPatternReviewError(404, `Discovered false-positive pattern ${id} not found`);
    if (existing.status === status) return existing;
    if (existing.status !== 'pending') throw new FpPatternReviewError(409, `Discovered false-positive pattern ${id} was already ${existing.status}; review decisions are final for audit integrity`);
    const updated = this.deps.patterns.review(id, status, opts.reviewer ?? 'operator', opts.note ?? '');
    if (!updated) throw new FpPatternReviewError(404, `Discovered false-positive pattern ${id} not found`);
    return updated;
  }
}

/** Attribution helper exposed for documentation/tests: shared normalization input used by both subsystems. */
export function normalizeRejectionReasonForMining(reason: string): string {
  return normalizeDynamicForCompare(reason).toLowerCase();
}
