# DRIFT 0.8.0 — False-Positive Pattern Mining & Human-Confirmed Learning Loop

Date: 2026-12-22 · Product version **0.8.0** (controlled pre-1.0) · Database schema **v10** (additive migration activating the reserved `fp_discovered_patterns` table; released v9 history unchanged)

## 1. What changed

- **Shared noise normalization** (`src/server/services/noise-normalization.ts`): the dynamic-noise stripping previously local to `evidence-analysis.ts` was factored into one shared implementation imported by both `evidence-analysis.ts` and the mining service (no duplicated normalization).
  - Removes payload echoes (raw/decoded/URL-encoded variants), URLs, prefixed DRIFT entity/evidence IDs (`trf_*`, `fnd_*`, `tsk_*`, `art_*`, etc.), UUIDs, ISO timestamps, epoch 10–13 digit timestamps, long hex values, dynamic JSON fields (`request_id`, `trace_id`, `timestamp`, `session_id`, etc.), high-entropy opaque tokens (>= 28 chars) and standalone numeric IDs/years >= 4 digits.
  - Preserves meaningful technical distinctions: 3-digit HTTP statuses (e.g. 403), vulnerability class names, control/evidence terminology, short technical words, symbols and sentence structure. Shared `tokenizeForMining()` lowercases, removes punctuation/stopwords and extracts unigram + bigram n-grams; `jaccardSimilarity()` is used for clustering.
- **`DiscoveredPatternMiner`** (`src/server/services/fp-pattern-mining.ts`) and repository `FpPatternRepo` (`src/server/repositories/fp-patterns.ts`):
  - Operates over the **global** rejection-reason corpus used by `FalsePositiveIntelligenceService.reasonsFor()` (`rejectionCorpus()`): findings across all tasks/engagements are scanned via `FindingRepo.listAll({})` without any `taskId` filter (paginated, complete flag recorded). Per finding, non-promoted/rejected lifecycle reasons from quality-gate checks/reasons, policy reasons, verification verdicts, retests and lifecycle events are extracted; identical normalized reasons within one finding are deduplicated.
  - Tokenization, shared normalization, n-gram extraction, Jaccard similarity and deterministic leader clustering (members sorted by normalized text/member id; join best cluster when Jaccard >= 0.6). Representative text is the medoid member (highest average Jaccard to other members, deterministic ties); cluster stability is computed as average similarity to the medoid and stored in provenance notes with threshold/categories/distinct-finding count.
  - Eligibility: at least **5 members**, members span at least **2 distinct tasks**, non-empty normalized content, and **not represented by curated patterns** — before creating/updating, every existing `CURATED_FP_PATTERNS` regex is tested against cluster members; any match conservatively skips the cluster and records `skipped-curated` with the curated pattern id.
  - Stable fingerprint derived from normalized medoid text plus high-similarity (>= 0.85) matching against existing discovered rows for corpus growth; repeated mining updates member count/distinct tasks/first/last seen/member ids/notes in place and **never creates duplicate candidates**. Pending candidates only: the miner never sets `confirmed`.
  - Cross-task flukes are suppressed (`skipped-single-task`); small clusters are skipped (`skipped-small`); diagnostics expose outcomes without silently discarding reasons.
- **Schema v10 additive migration** (`src/server/db.ts`): the `fp_discovered_patterns` table was reserved in the released v9 migration (0.7.0). Per migration policy, v9 history was not rewritten; a new additive/idempotent **v10** migration ensures the full `fp_discovered_patterns` table/columns/indexes exist for fresh installs and upgrades from v3–v9 and sets schema version 10. Table columns include `id`, unique `fingerprint`, `representative_text`, `member_ids_json`, `member_count`, `distinct_tasks`, `category`, `status` (`pending|confirmed|dismissed`), `first_seen`, `last_seen`, `notes`, review provenance (`reviewed_at`, `reviewed_by`, `review_note`) and timestamps.
- **Human confirmation mandatory:** pending/dismissed discovered patterns never influence prompts. Confirmed patterns are included by `FalsePositiveIntelligenceService.lessonsFor()` and tagged **`[discovered]`**; curated patterns remain tagged **`[curated]`**. Provenance (member/task counts, category, representative text, notes, reviewer/note/time) is preserved in API/DB. Dismissed patterns remain auditable/listable but never influence lessons. Review decisions are final for audit integrity (pending -> confirmed/dismissed; conflicting re-review returns 409; repeat same decision is idempotent).
- **API** (`src/server/api/server.ts`):
  - `GET /api/fp/discovered?status=&category=&limit=` — list pending/confirmed/dismissed patterns with counts and provenance.
  - `GET /api/fp/discovered/:id` — inspect one pattern.
  - `POST /api/fp/mine` — run global mining (audited); returns created/updated/skipped/eligible counts, diagnostics, patterns and counts.
  - `POST /api/fp/discovered/:id/confirm` `{ note? }` and `POST /api/fp/discovered/:id/dismiss` `{ note? }` — operator review recorded with actor and audit/event entries.
  - `GET /api/false-positive-intelligence` summary now also exposes `discoveredPatterns` counts and includes confirmed discovered lessons.
- **CLI** (`src/cli/commands/fp.ts`, registered in `src/cli/index.ts`):
  - `drift fp mine`
  - `drift fp discovered [--status pending|confirmed|dismissed] [--category ...] [--limit N]`
  - `drift fp confirm <id> [--note ...]`
  - `drift fp dismiss <id> [--note ...]`
  All support global `--json` and mirror the REST contracts.

## 2. Proof / eligibility contract summary

A cluster becomes a pending candidate **only if all** hold:

1. At least 5 rejection-reason members after shared normalization/deduplication.
2. At least 2 distinct task ids (across engagers/projects; global corpus, not current-task scoped).
3. No member is already represented by any `CURATED_FP_PATTERNS` regex.
4. Stable representative text/fingerprint and non-empty tokens.

Only an operator `confirm` action changes status to `confirmed` and allows the pattern into `lessonsFor()` (tagged `[discovered]`). `dismiss` keeps the row for audit with no lesson effect. No automatic promotion or autonomous learning loop exists.

## 3. Test coverage (`tests/fp-pattern-mining-0_8_0.test.ts`)

- Shared normalization unit checks: URL/prefixed ID/UUID/timestamp/opaque token stripping while preserving status code/technical words; echo normalization; tokenization + bigram extraction; mining normalization equality across dynamic variants.
- Global corpus with two synthetic projects and two tasks: 6-member recurring reason across 2 tasks surfaces as `pending` with member count 6 and distinct tasks 2; 5-member cluster across 2 tasks surfaces; single-task 6-member fluke is skipped (`skipped-single-task`) and never becomes a pattern; encoded-reflection curated cluster across 2 tasks is excluded (`skipped-curated`, curated id recorded); no other patterns created.
- Human confirmation flow: pending not in `lessonsFor()`; CLI `fp mine` creates pending only; CLI `fp confirm`/`fp dismiss` update status/reviewer/note; API list/filter/counts/detail; review finality 409/404 and idempotent confirm; dismissed remains auditable and never appears in lessons; confirmed appears in `lessonsFor()` for roles tagged `[discovered]`; curated lessons tagged `[curated]`; summary exposes discovered counts/lessons.
- Repeated mining: `created=0`, updates existing rows, no duplicate rows, confirmed/dismissed statuses and review provenance preserved; schema v10 active and `fp_discovered_patterns` columns present; CLI discovered list parity.

## 4. Honest limitations

- **Clustering quality depends on corpus size and text quality.** Rejection reasons are human/agent-generated internal text; sparse, short or highly varied reasons may not cluster.
- **Small historical datasets may produce no discoveries.** Fewer than 5 members, single-task patterns and curated matches are intentionally skipped; this is expected behavior, not a failure.
- **Similarity thresholds affect precision and recall.** The 0.6 Jaccard threshold and 5-member/2-task eligibility rules trade recall for conservatism; near-duplicates can be under-merged and loosely related reasons may cluster if wording overlaps. Threshold changes require review and evaluation on a representative corpus.
- **Human review remains necessary.** A recurring rejection reason can encode a real defect in DRIFT's own verification/retest logic or a target-specific artifact. Pending candidates never affect prompts; operators must inspect cluster provenance and confirm or dismiss. Review decisions are final per row for auditability; a mistakenly confirmed pattern requires a new corrected pattern/version (audit rows preserved).
- **Conservative curated exclusion:** any cluster member matching a curated regex excludes the whole cluster, which can cause false negatives for novel recurring patterns whose wording overlaps a curated pattern.
- **No unrestricted autonomous learning.** The system does not automatically learn from a handful of runs, does not tune itself or change thresholds/models automatically, does not generate new curated regexes, and does not ingest untrusted target content as lesson text beyond internal rejection-reason strings (which still require human confirmation). No claim of measured real-world false-positive reduction is made; local synthetic tests validate the mechanics only.
