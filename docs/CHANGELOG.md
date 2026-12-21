# DRIFT Changelog

## 0.1.1 — Milestone B: continuous multi-cycle planner, event-driven replanning, recovery & bounded parallel specialists

### Planner / orchestration
- Fixed P-01/P-02: `claimIntent()` and `autoDispatchPlan()` enforce `attempts < maxAttempts` for open/retryable work; exhausted failed work can no longer be claimed or dispatched. Autonomous worker failures/throws now go through `failIntent()` with retry accounting and only become terminal after max attempts instead of being marked `blocked`/`done`.
- Fixed P-03: removed the task-wide delegation serialization. Different specialists now run in real bounded parallel Pi sessions bounded by a per-task semaphore (`maxParallelSpecialists`, 1–6), while concurrent invocations for the same specialist serialize on a per-task+specialist lock. Same-specialist browser profiles are cleaned up individually (`specialist:<id>`). Planner dispatch batches select at most one item per specialist.
- Fixed P-04: `runAutonomousPlannerCycle()` is now a continuous loop bounded by `plannerMaxCycles` (or a safety cap when unlimited), task turn/time budget and actionable-work availability. Each cycle records planner-model reasoning metrics (`model`, `promptVersionId`, `tokensIn`, `tokensOut`, `cost`, `costBasis`, `runId`, `turns`) in the planner-cycle ledger instead of zeroed counters.
- Fixed P-05: normal gateway/orchestrator paths automatically invoke and publish planner triggers for `new_endpoint`, `new_asset`, `candidate_created`, `validator_triage`, `finding_verified`, `specialist_report`, `chain_discovered`, `hypothesis_falsified` and `coverage_gap`. Triggers are applied idempotently, persisted as `planner_trigger` events and queued for the next autonomous planning cycle. Fixed post-finish autonomous specialist tool calls so dispatched specialists can save findings/evidence after the lead called `drift_finish`.
- Fixed P-06: semantic dedupe now covers open/closed/terminal collisions and paraphrases using canonical endpoint paths (numeric/UUID id normalization), vulnerability-class families (IDOR/BOLA/BFLA/tenant/authz, SQL/NoSQL, business-logic/race, etc.) and token-overlap similarity. The gateway `drift_planner action=add/hypothesis/intent` paths share the same guard; explicit parent-child links remain allowed.
- Fixed P-07/P-09: scoring/seed/planning preload coverage, findings, collab, graph nodes and assets into indexed context maps rather than per-node repository queries; `planCycle` reuses one scored frontier instead of re-seeding/scoring. Confidence, novelty and cost are derived from evidence/uncertainty, coverage, semantic similarity, mutating risk, specialist scope, multi-identity checks and declared request budgets with explicit rationale.
- Fixed P-08: `PlannerService.finishBlockers()` and `drift_finish` now block premature completion when high-value coverage gaps remain even if `planner.seed()` has never run, unless explicitly acknowledged via unresolved limitations or marked handled/blocked/closed/done.
- Planner model-proposal validation: unknown specialists, malformed priorities/max attempts, out-of-scope URL targets and exhausted proposal budgets (25 active model-proposed nodes/task, 8 active per planner session) are rejected; proposals are tagged with session provenance.

### UI / docs / versioning
- Settings page exposes hybrid planner-model reasoning toggle, max planner cycles and bounded parallel specialist limit with updated continuous-planner copy; CLI/API already supported these fields.
- Product version `0.1.1`; database schema remains **5** (no migration/downgrade). Historical v5.0.0 artifacts remain untouched.

### Verification
- Added `tests/planner-0_1_1.test.ts` (3 tests): proposal validation/dedupe/max-attempts/context scoring/coverage-gap finish gate; worker failure `failIntent` retry/terminal accounting; real parallel specialist overlap, same-specialist serialization, cycle-cap enforcement, post-finish specialist tool use and automatic trigger recording.
- Updated existing autonomous planner, lifecycle and version assertions honestly to the multi-cycle behavior; `npm run typecheck` PASS.
- Full-suite result: **102 tests · 100 passed · 0 failed · 2 skipped** (`npm test` after final code changes; skips: env-gated `windows-wine` and key-gated `tokenrouter-live`). `npm run typecheck` PASS (server + web). Windows win32 Node v22.23.3 under Wine re-run separately: **1 passed, 0 failed** (~74.3s). See `docs/TEST_REPORT.md`.

## 0.1.0 — Milestone A: evidence/lifecycle hardening & pre-1.0 transition

### Versioning
- Normalized the next development cycle to controlled pre-1.0 versioning: product version **0.1.0** (historical v5.0.0 remains in git/docs as history). Database schema remains **v5**; no schema downgrade. See `docs/VERSIONING.md`.

### Audit
- Added `docs/AUDIT_0_1.md` with verified strengths, confirmed defects (evidence/lifecycle, planner/recovery, chains/impact, hunting, adapters, prompts/eval, Chat/model routing, security/performance), potential defects, missing capabilities and prioritized milestones.

### Evidence & verification
- Added `src/server/services/evidence-analysis.ts` with class-specific deterministic analyzers that never accept model reasoning as proof:
  - XSS: active HTML content-type, clean paired control, raw executable markup in active context, inert-context/comment/attribute/raw-text/script-data rejection, CSP inline-block check, explicit execution-marker artifact support, arbitrary artifact/screenshot rejection.
  - SQLi/NoSQLi: paired baseline/attack requirement, DB error signature absent from controls, matched true/false differential, NoSQL operator data/denial differential, SQL time-based latency delta; arbitrary response differences/reflection rejected.
  - SSRF: requires observable loopback callback marker in fresh attack response absent from request/control, or artifact bytes containing callback token + structured interaction receipt; reasoning-only/callback-word/reflected-URL rejected.
  - IDOR/BOLA/BFLA/authz/tenant/JWT/GraphQL: paired identity/object comparison required, sensitive data/privileged state in 2xx response, redacted request identity fingerprint enabled without storing secrets, status-only/public-data/single-request rejected.
  - Mass assignment: privileged over-posted field in mutating request plus persisted follow-up read-back differing from baseline; response echo alone rejected.
  - Business logic/race/CSRF: state/invariant/before-after proof, multiple distinct concurrent successes, cross-origin no-token state change + persisted read-back; 2xx-only/reasoning-only rejected.
  - Added class-specific checks for open redirect, CORS (fixed over-redaction of `Access-Control-Allow-Credentials`), host header, cache poisoning/deception, HPP, prototype pollution, SSTI, command injection, traversal/LFI/XXE, info disclosure, file upload, WebSocket; unknown classes fail closed.
- Artifact integrity now hashes actual artifact bytes from disk/inline content (not stored metadata); `inspectArtifact` verifies existence, size, sha256, role/session/run ownership.
- Verification/retest provenance now requires session/run binding, task ownership, postdating finding/attempt, non-reuse of assessment/verifier evidence, fresh count integrity; retest artifact freshness fixed.
- Validator triage is single-shot; `proceed` requires concrete class-specific validation plan validated deterministically; session is finding-bound.
- Impact severity upgrade requires `impact_escalation` role via gateway (REST operator endpoint remains), and demonstrated-only upgrade deterministically verifies fresh impact session ownership/timestamps/evidence substance/artifact bytes.
- Hunting engine fixes: XSS scan context/CSP-aware candidate classification; `mass_assignment` always performs baseline + attack + persisted GET read-back and reports inconclusive when only response echo is observed; open redirect/host header/CORS/SSRF/race/workflow capture paired control/all-step evidence.

### Small correctness fixes
- Request identity fingerprint for redacted headers (correlation without storing secrets); `Access-Control-Allow-Credentials` no longer redacted.
- Labs updated honestly for persisted read-back/state and CSRF read-back; mock LLM validator/verifier/retester updated to produce paired fresh evidence and persisted read-back.
- Added `tests/evidence-hardening.test.ts` (7 negative/positive evidence tests) and updated lifecycle/benchmark/prompt fixtures to satisfy strengthened evidence contracts.

### Verification
- Full Linux suite: **99 tests · 97 passed · 0 failed · 2 skipped**; `npm run typecheck` PASS. See `docs/TEST_REPORT.md` for details.
- Historical v5.0.0 benchmark artifacts are kept unchanged; new pre-1.0 benchmark artifacts will carry the 0.1.x product version when produced.
