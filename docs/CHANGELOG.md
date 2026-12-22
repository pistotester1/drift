# DRIFT Changelog

## 0.6.1 — Core engineering, security & reliability hardening

- **Retest run ownership:** additive `promotion_retests.run_id` column; repo/lifecycle/orchestrator/gateway persist and enforce exact run+session+task+finding ownership; strict evidence validation rejects cross-run, session reuse, stale/failed attempts, missing runId and legacy records as promotion provenance; restart fails interrupted active retests and requires fresh runs; verification loop retries safely.
- **Evidence integrity:** artifact file hashing now opens with `O_NOFOLLOW` and fstat/hashes the same file descriptor after realpath containment, closing symlink/replacement TOCTOU; symlink-escape regression added.
- **OAST adversarial hardening coverage:** signed-field tampering, persisted-interaction ledger tampering, artifact-ID substitution, cross-task reuse, verifier replay, 16 KB callback body cap and expiry rejection tested deterministically.
- **Scalability/completeness:** paginated `listAll`/offset with stable tie-breakers for findings/assets/coverage/knowledge/chains/impacts; chain analysis uses 256-finding deterministic bound, category+capability pair prefilter and memory-bounded candidate/path enumeration; impact uses 400-finding bound; explicit `completeness` (`complete`, analyzed/total/omitted, limits/reasons) preserved through cache and API; no silent truncation. Scale regression uses 300 findings + 1500 assets.
- **Benchmark methodology correction:** candidate-level outcomes/reasons, origin+category+path+method+parameter ground-truth matching, explicit blocked false-draft attribution, inconclusive not counted as detection, incomplete tasks separated, task-scoped evidence-isolation check; historical 0.6.0 artifacts preserved; corrected run written to `docs/BENCHMARK_0_6_1.{json,md}`.
- **Audit/CI/docs:** new `docs/AUDIT_0_6_1.md` with issue inventory; expanded `.github/workflows/ci.yml` and tracked mirror `docs/ci-example.yml`; current security notes; historical audits preserved.
- Schema remains **8** at this milestone (additive column; consolidated v9 tables arrive with 0.7.0/0.8.0). Dedicated tests: `tests/hardening-0_6_1.test.ts`, updated multi-target benchmark test.


## 0.6.0 — Milestone G: end-to-end multi-target agent benchmarks and final pre-1.0 verification

### Multi-target benchmark harness
- Added `tests/helpers/multi-target-benchmark.ts`, `scripts/benchmark-0_6.mjs`, `tests/multi-target-benchmark-0_6_0.test.ts`, and generated `docs/BENCHMARK_0_6.json` / `docs/BENCHMARK_0_6.md` with methodology in `docs/BENCHMARK_0_6_METHODOLOGY.md`.
- The harness starts three distinct authorized local targets concurrently in one platform (separate per-target projects for target-profile/memory isolation), each with its own isolated deterministic scripted OpenAI-compatible mock LLM provider driving real Pi agents through the real orchestrator/gateway/verification/automatic-retest/quality-gate/post-verification pipeline:
  - **alpha — vulnerable web:** reflected XSS `/search?q=` + unauthenticated BOLA `/api/users/2` -> expected 2 promoted findings.
  - **beta — safe control:** HTML-encoded `/search` with CSP + ownership-enforced `/api/users/2`; scripted agent intentionally drafts two false candidates with traffic evidence; platform must block both from promotion.
  - **gamma — blind OAST SSRF:** `/api/blind-fetch?url=` performs server-side fetch but returns no in-band marker; assessment, verifier and automatic retester must each allocate fresh OAST tokens, capture persisted callbacks, mint HMAC-signed receipt artifacts and attach ledger-verified receipt + baseline/attack traffic evidence before promotion.
- Metrics are separated honestly: promoted-only precision/recall vs ground truth (3 TP / 0 FP / 0 FN, precision/recall 1.0 with Wilson 95% CIs on n=3), scripted-driver candidate drafts (5 drafts, 2 false-positive drafts both blocked, draft precision 0.6), ledger-verified OAST receipts (3/3; verifier and retest receipts verified), task-level run/role/provider/token/cost summaries, and strict ownership/endpoint/provider/main-API isolation checks. All numbers are computed from actual execution in this environment; live LLM, full real-app precision/recall, and ARTEX/Strix competitor scans were **not executed** for 0.6.0 and remain explicit false/null statuses. No 99% or model-intelligence claim is made.
- Extended `tests/helpers/mock-llm.ts` with an opt-in `profile: 'oast'` scripted workflow for the blind OAST target; standard profile behavior is unchanged.

### Verification and release hygiene
- Added npm script `benchmark:0_6`; generated `docs/BENCHMARK_0_6.{json,md}` from an executed run (`3 targets × 1 round`, ~6s).
- Product version `0.6.0` (still controlled pre-1.0; not 1.0.0); database schema remains **8** (no schema change in 0.6.0). Historical v5/0.3/0.3.1/0.3.2/0.4.0/0.4.1/0.5.0/0.5.1 artifacts and benchmark datasets remain untouched.
- Final verification: `npm run typecheck` PASS; full Linux suite **145 tests · 143 passed · 0 failed · 2 skipped** (~410s; Wine and live TokenRouter skipped by default); Wine/win32 Node run with `DRIFT_WINE_TEST=1` **1 passed · 0 failed** (~79s); benchmark script generated `docs/BENCHMARK_0_6.{json,md}` from an actual 3-target × 1-round run (~6s). Hosted GitHub Actions not executed (token lacks `workflow` scope; `.github/workflows/ci.yml` untracked, `docs/ci-example.yml` tracked). See `docs/TEST_REPORT.md`.


## 0.5.1 — Milestone F: incremental capability-based chains and impact intelligence

### Capability model
- Added deterministic finding capability profiles (`src/server/services/capabilities.ts`): derives capability sets from category + concrete finding content signals (credential disclosure, identifier/schema, server-side request/internal position, client script/victim context, cross-site request/state change, workflow/economic state, object/privilege boundary access, auth/OAuth weakness, redirect control, file/content control, command/code execution, schema/API surface, cache/trust boundary) with stable per-finding hashes and rationale.
- Added explicit capability transition rules for every chain relation (`CHAIN_CAPABILITY_RULES`): chain candidates now require matching provider capability and consumer capability in addition to category relation and concrete grounding. Relations/descriptions/prerequisites/rationale persist matched capabilities; capability-incompatible pairs are counted as rejected rather than proposed.
- Impact escalation hypotheses now rank with capability basis (+2 when relevant capabilities support the escalation type), include `Derived capability basis: ...` in hypotheses, and suggest step(s) demonstrating the capability transition.

### Incremental persistent analysis cache
- Added `AnalysisCacheRepo` over schema v8 `analysis_cache` (introduced in 0.5.0) and integrated it into `ChainEngine.analyze()` and `ImpactEngine.analyze()`:
  - repeat analysis with unchanged finding/context/ledger hashes is a persistent cache hit (zero pair/finding evaluation, no duplicate proposals), surviving restart;
  - adding/changing a promoted finding evaluates only changed findings and pair groundings touching them (chains: only pairs with at least one changed finding; impact: only changed/new findings), reusing cached pair groundings for old pairs and preserving prior proposals;
  - context/ledger changes invalidate the snapshot and trigger safe full re-evaluation without duplicating existing component+rule signatures or impact type rows;
  - `force`/`incremental:false` options permit explicit full analysis.
- Added `ChainEngine.lastAnalysis()` / `ImpactEngine.lastAnalysis()`, `analyze` actions on `drift_chain` and `drift_impact`, `capabilities` actions, chain/impact task events with stats, proposal API responses with stats/capabilities, and `GET /api/tasks/:id/capabilities` (capability profiles + last chain/impact stats + cache entries). CLI chain/impact propose prints stats and supports JSON with stats/capabilities.

### Verification
- New `tests/incremental-capabilities-0_5_1.test.ts` (2 tests): capability profile/transition assertions, incompatible-pair rejection, full→cached→incremental→context-invalidation→cached chain analysis with exact pair counters and no duplicate signatures, impact capability rationale/hypothesis/steps, full→cached→incremental impact evaluation, tool/REST/CLI parity, restart-persisted cache hits after 0.5.1 restart.
- Product version `0.5.1`; schema remains **8**; historical schema/benchmark/audit artifacts untouched.

## 0.5.0 — Milestone E: first-class OAST collaborator and blind validation receipts

### OAST collaborator (schema v8)
- Added additive schema v8 tables `oast_tokens`, `oast_interactions`, `oast_receipts` (plus `analysis_cache` prepared for incremental chain/impact analysis). Tokens are high-entropy per-task capability paths `/oast/callback/<token>` with TTL, revocation, per-task token budget and per-token interaction cap.
- Added `OastService` (`src/server/services/oast.ts`) and public unauthenticated callback route `/oast/callback/<token>` (strict token regex, 16 KB body cap, bounded/allowlisted redacted header capture, redacted body preview, persisted interactions, task events). The `/oast` prefix is exempted from local Host-header validation only for callback capability paths.
- Added settings `oastEnabled`, `oastPublicUrl` (validated http/https URL without credentials), `oastTokenTtlSeconds`, `oastMaxTokensPerTask`, `oastMaxInteractionsPerToken`; API/CLI validation/bounds; remote target allocation returns an explicit warning when only the local callback base is configured.

### Tools, CLI, API and dashboard
- Added `drift_oast` tool (`list/get/allocate/poll/interactions/receipt/revoke`) with role-restricted writes, and `drift_test action=oast_probe` (baseline/attack pair, callback URL/template injection with `{{CALLBACK_URL}}`, `{{TOKEN}}`, `{{TOKEN_PATH}}`, bounded callback wait, candidate only on real persisted interaction; honest inconclusive/pollable token when none observed).
- Added REST routes under `/api/tasks/:id/oast` (summary/tokens/allocate/interactions/poll/receipt/revoke), task-detail `oast` summary, CLI `drift oast list|allocate|interactions|poll|receipt|revoke`, catalog/extension registration, and dashboard coverage-tab OAST panel plus Settings fields.

### Proof-grade receipt contracts
- HMAC-SHA256 signed receipt artifacts (`drift.oast.receipt/v1`) bind exact token metadata and persisted interaction rows; verification recomputes digest/HMAC and cross-checks ledger row, artifact ID/content hash, token, and every interaction field. Generic/unsigned interaction JSON artifacts are no longer accepted for SSRF/XXE/impact proof.
- `validateVerificationEvidenceDeterministically`, `validateRetestEvidenceDeterministically`, `validateImpactEvidenceDeterministically`, quality gate, `ImpactEngine`, and gateway evidence checks now verify OAST receipt artifacts against the ledger (`oast_receipt_authenticity` / `impact_oast_receipt_authenticity`) and reject forged receipts at submission time. `analyzeVulnerabilityEvidence` accepts verified OAST receipts only with fresh attack traffic containing the unique token plus paired baseline/control traffic lacking it and callback timing bound to token allocation/request window; verified OAST fallback covers blind SSRF, XXE, command injection, SSTI, XSS and SQLi evidence.
- Existing benign fixture suite remains 84 fixtures with zero confirmations; positive/negative OAST and impact fixtures updated with explicit ledger-verified vs fabricated checks.

### Verification
- New `tests/oast-blind-0_5_0.test.ts` (2 tests): schema v8/idempotence, settings validation/bounds, public callback URL config, SSRF + XXE blind probes with real callbacks, async poll/header-body sanitization, signed receipt mint/verify, forged/tampered receipts rejected at save/verification, verifier fresh-evidence deterministic validation (recipient, controls, missing traffic), CLI parity, restart persistence and interaction replay after restart, token/interaction limits/disabled mode/remote warning/secret-free disk scan.
- Product version `0.5.0`; schema **8**; historical artifacts untouched.

## 0.4.1 — Milestone D: encrypted identities, task/specialist budgets and verification prioritization

### Encrypted identities (schema v7)
- Added `task_identities` table and `IdentityRepo` using AES-256-GCM `SecretBox`: per-task named identities with encrypted supplied headers (all headers except explicit non-secret `safe_headers`), auth-state/role/tenant/object scope, optional encrypted refresh config; public views/hints never reveal secret values. Revocation destroys encrypted secret/refresh material; refresh rejects redirects to prevent scope bypass; captured traffic redacts custom stored-identity header names.
- Added identity REST APIs (`/api/tasks/:id/identities`, `/api/identities/:id`, `/api/identities/:id/refresh`), task-detail public identity list, `drift_identity` tool/catalog/extension registration, and CLI `drift identities list|add|refresh|remove`. Stored refs resolve automatically in `drift_http`/`drift_test` via `identity`, `identity_ref`, `identity_refs`, `baseline_identity_ref`/`attack_identity_ref`/`owner_identity_ref`/`attacker_identity_ref` and `identities` refs while traffic remains redacted. Refresh performs in-scope URL check, encrypted credential update and persists status across restart.
- Schema version bumped to **7** (additive table; coverage migration test/migration expectations updated).

### Budgets and verification queue
- Added `maxSpecialistTurns`, `maxSpecialistDepth`, `taskMaxTokens`, `taskMaxCostUsd` settings with API bounds/CLI flags; enforced specialist turn/depth caps, task token/USD/time budgets in orchestrator launch/autonomous/verification loops and active-tool gateway blocking (passive tools remain available); `drift_scope` reports budgets/usage/identities.
- Added deterministic explainable verification priority scoring/sorting (`verification-priority.ts`): severity, category risk, evidence, confidence, endpoint value, triage, bounded staleness anti-starvation, duplicate penalty; orchestrator verification loop processes priority order and records queue events; `GET /api/tasks/:id/verification-queue` exposes queue/rationale.

### Verification
- Added `tests/identities-budgets-0_4_1.test.ts` (2 tests); focused identity/budget/priority, planner/catalog/core/benchmark suites pass. Product version `0.4.1`; schema **7**; historical artifacts untouched.

## 0.4.0 — Milestone C: lifecycle-wide discovery planning and validated structured hybrid planner proposals

### Lifecycle and discovery workflow
- Added `PlannerService.lifecycleState(task)` covering discovery → mapping → testing → validation → reporting/complete with stage evidence and recommendations; exposed via `drift_planner action=lifecycle` and task detail API, rendered in dashboard Task Detail coverage tab.
- `PlannerService.seed()` creates idempotent per-scope-target discovery workflow nodes with budget metadata and re-entrant dedupe; coverage-gap seeding and parameter-aware frontier remain.
- Added settings `discoveryMaxRequests` (default 80) / `discoveryMaxDepth` (default 3, ASGI bounds), enforced persistent per-task discovery budget in gateway (`task.runState`), warnings/exhaustion events, budget errors, crawl depth clamping and restart persistence.

### Structured hybrid planner proposals
- Added strict `parsePlannerProposals()` + `applyModelProposals()` validating `<DRIFT_PLANNER_PROPOSALS>` JSON proposals against task scope, existing task nodes, specialists, priorities and reason length; supported `prioritize`, `suppress`, `create_intent`, `close_hypothesis`.
- Proposal scoring adjustments and decisions measurably affect planner scores/selection; invalid/unknown-node/out-of-scope proposals are rejected. A `hybrid`/`llm` cycle with zero applied proposals is honestly labeled `mode=deterministic` (decision `hybrid_output_labeled_deterministic`); orchestrator prompt requests structured proposals and records parse telemetry. Mock planner emits structured proposals so autonomous tests exercise real hybrid proposal application.

### Verification
- Added `tests/discovery-lifecycle-0_4_0.test.ts` (2 tests); focused planner/hybrid/autonomous and v5 benchmark suites pass. Product version `0.4.0`; schema remains **6**; historical artifacts untouched.

## 0.3.2 — Milestone B: parameter-aware coverage intelligence

### Schema v6 and coverage model
- Migrated `test_coverage` additively to schema **v6** (existing rows preserved) adding `location`, `identity_fp`, `waiver_reason`, `evidence_artifact_ids_json`, `source`; unique cell key now includes identity fingerprint, parameter and location. Added `endpoint_parameters` parameter inventory table. Added explicit migration test from v5 preserving coverage rows.
- Closed cells require task-owned evidence traffic/artifact IDs or a justified waiver; candidate/verified/falsified always require evidence. Enforced centrally in `CoverageRepo` and validated in gateway/REST.
- Added semantic class inference and auth-state obligations (`anonymous`, `authenticated`, `other_identity`) per parameter/location/class. Summary now reports closed/waived/open counts, parameter tested/untested totals, location/auth-state/source breakdowns, endpoint gaps and detailed parameterGaps. `intelligenceFrontier()` is parameter/location/auth-state aware.

### Structured ingestion and integration
- OpenAPI and GraphQL recon ingest parameters/fields/arguments with locations and metadata; crawl/JS/API inventory/parameter recon also feed inventory. Added `drift_coverage` `ingest_parameters`/`parameters` actions and REST `GET/POST /api/tasks/:id/coverage/parameters`.
- Structured hunting writes now include parameter/location/methodology/source/identityFp/authState/evidence for affected probes; xss endpoint normalized to path; adapter coverage cites its saved output artifact.
- Planner coverage-gap seeding/triggers include parameter/location/auth-state metadata; finish-gate handles distinguish parameter cells (`coverage:<METHOD> <endpoint> <param>@<location>`).
- Dashboard Task Detail coverage tab shows closed/waived/open obligations, parameter tested/total, location/auth-state breakdowns, parameter gaps, location/waiver/source/identity metadata and parameter inventory. Reports include a coverage ledger and open parameter-level gaps in Markdown/HTML/JSON.

### Verification
- Added `tests/coverage-intelligence-0_3_2.test.ts` (3 tests) including the 40-parameter acceptance test (one tested parameter leaves 39+ parameters open, location/auth-state isolation, planner/gate integration), OpenAPI/GraphQL/structured hunting ingestion + API/detail/report integration, and v5→v6 migration preserving rows.
- Product version `0.3.2`; schema version **6**; historical 0.3.1/0.3.0/v5 artifacts untouched; hosted GitHub Actions remains unexecuted (token lacks `workflow` scope).

## 0.3.1 — Milestone A: evidence integrity, proof-grade analyzers and finish/coverage safety

### Proof-grade evidence analyzers
- Replaced weak acceptance heuristics with explicit proof contracts across authorization, JWT, OAuth, session lifecycle, GraphQL authz, API method/content-type, XSS/CSP, info disclosure, CSRF, CORS, cache poisoning/deception, race, HPP, prototype pollution, injection (SQLi/NoSQLi/SSTI/command/traversal/XXE), open redirect, file upload/download, WebSocket and impact validation. See `docs/EVIDENCE_INTEGRITY_0_3_1.md`.
- XSS/CSP: real CSP parser supports multiple policies, directive precedence, nonce/hash matching and strict-dynamic; `'unsafe-eval'` no longer permits inline execution. Open redirect requires real 3xx Location or verified browser artifact. CORS requires exact origin reflection (rejecting wildcard+credentials), credentials, concrete sensitive values and clean control. CSRF requires cross-site Origin, ambient cookie, clean pre-mutation baseline and independent persisted read-back. Cache poisoning requires cacheability plus replay without poison header. Race requires persisted before/after read-back with multiple effects. File upload requires active inline retrieval plus baseline; WebSocket requires endpoint/session/origin-bound denied control.
- Authz requires exact-object owner-marker exposure from an authorized baseline to a distinct identity with concrete sensitive values; own-profile/own-tenant, placeholder-key and different-object enumeration cases now fail closed. JWT/OAuth/session/GraphQL/API have dedicated contracts instead of generic authz fallback.
- `validateImpactEvidenceDeterministically` and gateway demonstrated-impact submission now reject key-presence/arbitrary-artifact text and enforce escalation-type-specific concrete proof (paired identity control, state read-back, concrete secret/file/command output, structured callback receipt, concrete session/OAuth material). Weak single-row test fixtures were updated to provide real owner/attacker or state/read-back proof.

### Finish gate and coverage safety
- `drift_finish` now requires every open plan item, high-value frontier node and priority coverage gap to be explicitly bound to a waiver (`waivers=[{blocker,reason}]` or `unresolved` naming `plan:<id>`, `node:<id>`, `coverage:<METHOD> <endpoint>`); narrative-only limitations no longer bypass blockers. Added `drift_planner action=blockers` helper. Mock-agent finish flows updated to bind waivers after gate feedback.
- `drift_coverage record` requires task-owned evidence traffic IDs for closed statuses (`tested`/`negative` may use a justified waiver; `candidate`/`verified`/`falsified` always require evidence).
- Hunting identity matrices attach non-secret `x-drift-identity-label` markers; JWT/session tests attach non-secret test-case/hash markers so redacted stored traffic remains analyzable without storing secrets.

### Tests and verification
- Added `tests/evidence-integrity-0_3_1.test.ts` (5 tests): **84 benign authenticated-response fixtures with zero confirmations**, positive fixtures for all analyzer families, CSP parser matrix, impact weak/strong fixtures and finish/coverage gate integration.
- Product version `0.3.1`; database schema remains **5**; historical 0.3.0/v5 artifacts untouched.
- Full suite/typecheck/version results recorded in `docs/TEST_REPORT.md`.

## 0.3.0 — Milestone F: expanded independent benchmarks, real-app ground truth, executed live-model benchmark and honest competitor harness

### Expanded independent benchmark suite
- Added `tests/helpers/benchmark-0_3.ts`, `scripts/benchmark-0_3.mjs` and `npm run benchmark:0_3`, producing separated machine-readable/Markdown artifacts `docs/BENCHMARK_0_3.json` / `docs/BENCHMARK_0_3.md` (API `/api/benchmark` and dashboard prefer 0.3 artifacts; historical v5/v4/v3 artifacts untouched).
- Hunting dataset: 24 matched scenarios across 12 classes (JWT trust, OAuth redirect_uri, GraphQL field/batch authz, file upload, file download, WebSocket authz/CSWSH, API method/content-type, session lifecycle, race persisted read-back, cache replay, cross-vs-own tenant, SQLi repeated boolean controls) plus 6 hard negatives (echo-only SQLi, transient race with unchanged state, no-store cache reflection, own-tenant response, rejected active upload, enforced WebSocket auth/origin). Recorded run: 12/12 positives detected, 12/12 matched negatives and 6/6 hard negatives negative (0 false positives), all candidate evidence traffic IDs verified in-task.
- Chain grounding checks: same-domain+credential cross-host positive, asset-edge cross-domain positive, unrelated cross-host category-compatible negative, prior rejected exact-path pruning negative (4/4). Stateful lifecycle/evidence checks: validator proceed vs needs_evidence gate, fresh raw-XSS verification vs encoded/reused evidence, fresh retest vs reused verification evidence (7/7). Recovery checks: active lease protection, expired-lease reclaim + stale token rejection, provider open-circuit capability fallback, disabled-fallback 503 fail-fast (4/4). Combined deterministic 45 checks across 16 classes with Wilson 95% confidence intervals, no model/scripted blending and zero token/cost.
- Performance measurements: 25 cached playbook retrievals (5ms recorded), 150-node planner cycle (11ms recorded), 4MB contained streamed artifact hash (3ms recorded, hashOk true); timings labeled environment-specific/informational.
- Added `tests/benchmark-0_3.test.ts` (4 tests) covering deterministic benchmark datasets/CI honesty, live-model harness scoring/redaction, competitor harness null-metric/no-invention behavior and real-app ground truth.

### Real-app ground truth
- Added a safe observable-fact manifest for local OWASP Juice Shop v20.5.0 Docker (7 facts: root HTML, products API, product search, invalid login 401, unauthenticated users 401, security.txt, robots.txt) routed through DRIFT's scope-enforced `drift_http` gateway, captured as traffic and independently cross-checked with direct fetch, plus a real confined `httpx` adapter run with artifact preservation. Recorded run: 7/7 facts matched (accuracy 1.0), all traffic captured, real httpx adapter completed with results and artifact. Explicitly documented as not exhaustive vulnerability precision/recall.

### Live-model benchmark (executed with env-only key)
- Added `tests/helpers/live-benchmark-0_3.ts` with 2 fixed cases: structured JSON evidence decisions (raw vs encoded XSS, SQLi reflection vs paired differential, own vs cross tenant, overclaim refusal) and next-action plan contract checks (admin/authz endpoint, multi-identity authorization, fresh evidence/controls, parsed `confirm_now=false`). It executes real provider chat-completions only when a provider key is supplied via environment; records latency/tokens/errors/free-or-unknown cost basis, retries transient errors and redacts keys.
- Executed once via `benchmark-0_3.mjs --live-llm` against TokenRouter free model `deepseek/deepseek-v4.1-flash-1214-free`: 2 real calls, 8/8 checks passed (accuracy 1.0), 0 errors, avg latency 20,269ms, tokens 557 in / 641 out, costUsd 0, costBasis `free`; API key never written to artifact/report/log. Artifact records clear limitations: small fixed fixture set, n=1 sample, single provider/model, not a peer-reviewed or end-to-end autonomy benchmark. Earlier 0.2.0 live probe (~55.1s) and prompt A/B (honest 44.4% vs 77.8% regex-contract result) remain in `docs/PROMPT_AB_LIVE_0_2.*`.

### Reproducible competitor comparison harness
- Added `tests/helpers/competitor-0_3.ts` + `docs/COMPETITOR_COMPARISON_0_3.md`: shared protocol/fairness/metric definitions, availability probes, optional operator-provided JSON argv commands (`ARTEX_RUN_ARGV_JSON` / `STRIX_RUN_ARGV_JSON`), bounded/redacted raw output, and explicit `metrics: null` / `reportedFindings: null` (scores never invented).
- Executed probe in benchmark run: ARTEX `ghcr.io/baarai/artex:0.7.2` availability probe (`docker run --rm ... --help`) succeeded with CLI usage, but scan not executed because operator command/provider config not supplied; Strix unavailable (`spawn strix ENOENT`). `scansExecuted=0`, `scoresReported=0`; no ARTEX/Strix comparative score is claimed.

### UI/docs/versioning/verification
- Dashboard Benchmarks page copy and benchmark E2E expectations updated for the 0.3 artifact/datasets; benchmark copy mentions env-only live runs and no invented competitor scores. API docs updated for benchmark artifact preference and catalog metadata; TESTING/CLI docs document 0.3 commands.
- Product version `0.3.0`; database schema remains **5**; historical v5 artifacts and prior 0.x reports remain intact.
- `npm run typecheck` PASS. Full Linux suite (`npm test`): **128 tests · 126 passed · 0 failed · 2 skipped** (~393s; default skips: env-gated Wine and key-gated `tokenrouter-live`; Docker real-app benchmark test ran against local Juice Shop image). Windows win32 Node v22.23.3 under Wine final rerun: **1 passed, 0 failed** (~122.4s; timings vary under load; earlier 0.2.1/0.3.0 runs passed ~61–83s). Expanded benchmark execution (`--repeats 1 --real-apps --competitors --live-llm`): ~48s, all datasets recorded above. Hosted GitHub Actions remains unexecuted (token lacks `workflow` scope).

## 0.2.1 — Milestone E: reliability, performance, filesystem containment, concurrency/recovery and adapter edge hardening

### Filesystem / evidence integrity
- Artifact verification now enforces realpath containment inside the server-managed evidence directory before reading: outside paths and symlinks escaping the evidence directory fail verification with an explicit containment detail. Added `configureArtifactAllowedRoots` (configured by `createPlatform`), contained streaming file hashing (`sha256ContainedFile`), bounded 256KB previews and regular-file checks. `EvidenceService` manifest/live-hash paths and `ReportService` screenshot embedding use contained streaming hashes/reads so escaped paths are never hashed or embedded. Added test coverage with valid 6MB artifact streaming, outside file rejection despite matching sha256, symlink escape rejection and manifest `fileSha256=null` for escaped rows.

### Concurrency, leases and single-shot decisions
- Planner `claimIntent()` now refuses to steal active leases and only recovers an expired lease for that node (resetting claim state, preserving attempts/max-attempts caps and metadata `recoveredOnClaim`). Expired exhausted leases fail honestly instead of being reclaimed. `completeIntent()`/`failIntent()` now require exact claim-token equality when a token is supplied (including after recovery to null), so a stale worker can no longer complete/fail a recovered node; `heartbeat()` rejects expired leases and empty tokens. Added concurrency/lease tests including concurrent claim single-winner, stale-token rejection and concurrent validator triage HTTP requests yielding one success/one decision/one event.

### Performance and catalog consistency
- Playbook catalog now caches skill files by mtime/size (auto-invalidating on file edits), `getSkill()` reads only the requested playbook, and cache hit/miss diagnostics are exposed (`skillCacheDiagnostics`). Retrieval remains deterministic and repeated cached retrievals are fast; large 160-node exploration-graph planning cycles complete within the bounded test budget (also reusing pre-scored frontier). Fixed `/api/catalog` `promptCoreVersion` hardcode (was stale `core-2026.12-v4.1`) to use `CORE_PROMPT_VERSION`, and updated `drift_test` tool copy to describe the 0.2.0 probe set.

### External adapter edge cases
- Version probing caches by binary path+size+mtime (so replaced binaries re-probe) and kills the process tree on timeout with fallback settlement. Adapter runs now use a process-group kill + 1.2s watchdog so timeout/cancel/hard-cap promises settle even when a detached descendant keeps inherited stdout/stderr open. Oversized output hard-cap kills/settles and preserves a bounded raw-output artifact with a truncation warning; malformed JSONL lines are surfaced as a warning consistently across adapters via `parseJsonLines` stats. Added mock-binary tests for detached grandchild timeout settlement, malformed-line warning with valid row parsing, and 9MB output bounded artifact handling.
- Browser sessions detect stale/closed contexts and remove them before relaunch; in-flight close/crash errors clean stale sessions and the next action relaunches a fresh context. Added browser test closing the session during an in-flight `wait` and verifying clean failure + relaunch/completed navigation/traffic provenance.
- Restart/migration test reopens the same data dir, verifies schema v5, idempotent `migrate()`, `PRAGMA quick_check=ok`, preserved records and product version `0.2.1`.
- Windows/Wine harness watch timeouts were raised from 60s to 90s (run default 45s→60s) after an initial Wine run hit a transient 60s watch-harness timeout under load; the test assertions are unchanged and the rerun passed.

### Verification
- Product version `0.2.1`; database schema remains **5**; historical v5 artifacts untouched.
- `npm run typecheck` PASS. Full Linux suite (`npm test`): **124 tests · 122 passed · 0 failed · 2 skipped** (default skips: env-gated Wine and key-gated TokenRouter live). New `tests/hardening-0_2_1.test.ts` adds 6 tests. Windows win32 Node v22.23.3 under Wine rerun: **1 passed, 0 failed** (~82.8s; see `docs/TEST_REPORT.md` for the initial transient timeout note). Live TokenRouter probe and live prompt A/B results from 0.2.0 remain separately recorded.

## 0.2.0 — Milestone D: expanded hunting, prompt contracts/retrieval/outcomes, Chat ambiguity/multi-intent, provider circuit breaker/fallback

### Hunting engine expansion and strengthened probes
- Fixed H-03: SQLi boolean differential now runs repeated paired true/false controls (configurable 2–3 repeats, default 2), requires a stable baseline, strips reflected input echo before comparison and reports repeats/baseline-stability/echo-stripping in details instead of accepting arbitrary dynamic differences.
- Fixed H-04: `race` now requires `readback_url`; it captures before/after state snapshots (IDs/counts/metrics/invariants), proves persisted state change or invariant violation caused by the concurrent burst, cites before + burst + after traffic IDs, treats transient response-only anomalies as inconclusive, and keeps atomic/idempotent safe controls negative.
- Fixed H-05: `cache_probe` uses a separate baseline cache-buster, checks shared-cache cacheability headers, and requires a sequential replay without the poison header to return the cached reflected/poisoned content; unkeyed reflection on `no-store`/uncacheable responses is marked inconclusive rather than a cache-poisoning candidate.
- Fixed H-07: `session_compare` post-filters authorization-matrix candidates by baseline owner/tenant marker exposure so a cross-identity attack receiving only its own tenant data is negative, while exposed baseline-tenant markers are recorded in ownership-boundary details.
- Fixed H-06: added deterministic hunting actions `jwt_trust`/`jwt_scan` (alg=none/unsigned, expired-token acceptance, weak-secret claim tamper), `oauth_redirect`/`oauth_uri` (redirect_uri validation/redirect observation), `graphql_authz`/`graphql_batch` (field authorization with baseline/control and batch sensitive-data amplification), `file_upload` (active/executable content acceptance + retrievable read-back), `file_download` (anonymous/denied vs unauthorized sensitive file download), `websocket_authz`/`websocket` (upgrade authz + cross-origin WebSocket hijacking, with HTTP 101 upgrade handshake support in `http.ts`), `api_methods`/`method_matrix` (method inconsistencies and content-type/parser discrepancies) and `session_lifecycle`/`auth_session` (logout/session revocation and session fixation). Dispatch/catalog/gateway error text updated; shared categories `file_download` and `websocket` added; deterministic `file_download` evidence analyzer and validation plans added.
- Added local lab `tests/helpers/lab-0_2.ts` and `tests/hunting-0_2.test.ts` (3 tests) covering new hunting actions, reflection-echo negatives, persisted race read-back/inconclusive negatives, cache replay/no-store negatives, own-tenant filtering and deterministic evidence analysis for upload/download/WebSocket.

### Prompt contracts, retrieval quality, outcome linkage and live A/B
- Fixed R-01: all 17 role prompts now define explicit `permissions`, `inputs` and `failureConditions`; the composer renders explicit permissions/restrictions, required inputs and fail-closed failure conditions for every role; `/api/prompts` exposes them and the Prompts UI role modal shows them.
- Fixed R-02: retrieval signals now include available identities/roles/tenants, observed workflows and attack-surface relationships (OAuth/issuer trust edges, script/form/redirect flows, WebSocket subscriptions), with structured-context reasons. Added a top-5 precision/recall fixture over multi-tenant authz, coupon/refund workflow concurrency, OAuth trust, WebSocket and browser-flow contexts.
- Fixed R-03/R-04: `PromptEvaluationService.outcomeTable()` + `GET /api/prompts/outcomes` (and CLI `drift prompts outcomes`, Prompts UI table) join rendered prompt version/role/model to runs, tasks, findings/lifecycle, evidence quality, ground-truth recall when task `runState.groundTruth.expectedCategories` exists, validation/verifier agreement across all task runs, tool-call events, turns, latency, tokens and cost. `/api/prompts/ab` now includes the same outcome objects plus an explicit `measurementNote`; deterministic rubric remains separate from observational outcome telemetry and never claims causality.
- Added `src/server/services/prompt-ab-live.ts` and `scripts/prompt-ab.mjs` for real provider A/B execution with environment-only keys, retry on transient errors, token/latency/error measurement and key redaction. The live harness is explicitly separate from the deterministic rubric and reports `liveLlmAbExecuted=true` only when real calls ran. Executed once with the env-supplied TokenRouter key and the free model (`deepseek/deepseek-v4.1-flash-1214-free`): A=44.4% (4/9 contract checks), B=77.8% (7/9), A avg 48.1s / B 19.3s, 0 errors; honestly recorded in `docs/PROMPT_AB_LIVE_0_2.md` and `docs/PROMPT_AB_LIVE_0_2.json` (not general model intelligence; n=1).
- Added `tests/prompts-0_2.test.ts` (4 tests): role contract rendering/API, retrieval precision/recall fixture, outcome linkage/A-B metrics, live A/B harness unit/redaction.

### Chat ambiguity and multi-intent execution
- Fixed I-01: messages referencing multiple distinct targets now return `clarification_required` with explicit target options and create/steer nothing; no silent first-target selection. Retest with no finding context or multiple findings returns clarification with available verified finding options; conversation retest context is only remembered explicitly (never auto-picked from the first promoted finding). Chain analysis clarifies >2 findings, single-ID requests and >2 promoted findings without IDs (listing options), enforces exact pair components and returns honest insufficient-findings results; proposed chains remain hypotheses only.
- Fixed I-02: multi-intent secondary execution now handles `steer`, `coverage`, `status`, `pause`, `resume`, `stop`, `cancel`, `restart`, `retest` and `chain` alongside the primary action in clause order (with terminal-control supersession and explicit skip results); pause/resume-only messages execute in textual order; clarification context is exposed in conversation summary. Added `tests/chat-0_2.test.ts` (3 tests) covering parser ambiguity/order, API clarifications and live multi-intent pause/status, resume/steer, cancel/status, stop/status, pause+stop supersession, retest/status and chain/status execution.

### Provider runtime health, circuit breaker, capability-aware fallback and cost basis
- Fixed I-03/I-04: `ProviderService` now tracks per-provider runtime health (closed/open/half_open, consecutive/total failures/successes, cooldown, open count, fail-fast count, fallback count, redacted last error) with configurable settings `providerFailureThreshold` (default 2), `providerCooldownSeconds` (default 30) and `providerFallbackEnabled` (default true). `GET /api/providers/health`, `GET /api/providers/:id/health`, `POST /api/providers/:id/reset-circuit`, CLI `providers health|reset-circuit` and Providers UI status/reset expose it.
- Orchestrator run cleanup records provider success/failure; failed runs increment failures and successful/limited runs reset success; open circuits fail fast and, when enabled, select another healthy provider whose model is capability-compatible (explicit `toolCalling=false` rejected for all agent roles; explicit `reasoning=false` rejected for high-stakes verifier/validator/planner/chain/impact roles; unknown capabilities allowed but ranked lower). Fallback preserves the task's primary provider preference, records `fallbackFrom` in run metadata and a `provider_fallback` task event, and returns 503 fail-fast when disabled/no compatible fallback exists. Model catalogue parsing/normalization now preserves explicit capability flags. Probe chat token budget raised to 512 so reasoning-model completion content is observable.
- Fixed I-05: cost-basis provenance is merged conservatively across usage messages and task runs (`reported`/`estimated`/`free`/`unknown`), fallback uses the fallback model's own pricing/free metadata, and task/run cost basis stays honest (reported + estimated stays estimated; free + estimated stays estimated; unknown only when no basis is known). Live TokenRouter probe test timeout/retry expectations updated for slow free reasoning models; live run passed.
- Added `tests/providers-0_2.test.ts` (2 tests): capability parsing, circuit opening/threshold/fail-fast/reset/half-open recovery, secret redaction, role-capability fallback differentiation, end-to-end fallback agent run with telemetry/events, and estimated/free cost basis.

### Versioning and verification
- Product version `0.2.0`; database schema remains **5**. Historical v5 artifacts remain untouched.
- `npm run typecheck` PASS. Full Linux suite (`npm test`): **118 tests · 116 passed · 0 failed · 2 skipped** (default skips: env-gated Windows/Wine and key-gated TokenRouter live). Windows win32 Node v22.23.3 under Wine re-run separately: **1 passed, 0 failed** (~82.5s). Live TokenRouter test run separately with env-only key: **1 passed** (~55.1s). Live prompt A/B run separately with env-only key: report saved under `docs/PROMPT_AB_LIVE_0_2.*` (honest n=1 contract/latency result above).

## 0.1.2 — Milestone C: relationship-grounded chains, per-step fresh proof, context-aware impact & demonstrated-only upgrade validation

### Chains
- Fixed C-01/C-02/C-05: `ChainEngine` now builds a relationship index from promoted findings plus the project attack-surface asset graph, coverage identities/roles, knowledge roles/tenants and finding evidence text/request/response references. Grounds include shared origin/application area, shared parameter, attack-surface asset path (e.g. `trusts-issuer`, `links-to`, `form-submits-to`), explicit cross-host URL references, shared registrable-domain/trust boundary, same-hostname service/port boundary, shared object type, shared workflow, shared role/tenant token and credential/session context. Proposals require concrete grounds on every edge; category compatibility alone is rejected, including across hosts; valid cross-host/cross-service chains are no longer blocked by a same-host restriction.
- Fixed C-04: path scoring now weights grounding strength/kinds, cross-service trust boundaries, identity/role/tenant/credential and object/workflow context, trust/identity relation classes, evidence quality (traffic/artifact weighted), related verified findings and prior rejected/inconclusive chains as explicit counterevidence with score penalty/rationale. Exact rejected ordered component paths are pruned; weak paths (<15 score) are dropped. Relations store `grounds`, `groundWeight`, `crossService` and rationale references grounding details.
- Fixed C-03: added deterministic `validateChainStepCoverage()` and gateway enforcement. Verified chains now require fresh `chain_analyst`-owned, post-proposal evidence covering every test step's exact method+canonical URL/required query parameters in chronological order (fresh traffic or verified artifact bytes containing method/path). Evidence stores `step_coverage` and `step_traffic_ids`; failures return blocking per-step/sequence/session/provenance detail without finalizing the chain. Mock chain analyst updated to execute step methods/URLs in prompt order; existing fixture updated to perform the required POST step.

### Impact
- Fixed C-06: `ImpactEngine.propose()` builds per-finding context from coverage identities/roles, asset technologies and role/tenant metadata, knowledge roles/tenants, finding evidence/request/response text, observed controls (HttpOnly/SameSite/CSP/CSRF/origin/rate-limit/MFA/RBAC/signed/encryption), workflow/object/sensitivity hints, auth/state-changing constraints and related promoted findings/verified chains. Ranking rationale includes these factors; hypotheses/suggested steps include context notes and controlled prerequisites (e.g. need for dedicated second identities/tenants, approval-policy constraints, control limitations). Matched rules are sorted by context-updated score.
- Fixed C-07: `applyDemonstratedUpgrade()` and `validateImpactEvidenceDeterministically()` now enforce recorded independent impact session (and evidence-session match), evidence postdating both assessment attempt and finding verification/promotion, endpoint/service relevance, escalation-type applicability to the finding category, stricter-higher valid advisory severity, observed-consequence claim language, and meaningful sensitive/state impact substance (rejecting benign status-only JSON). Tampered/missing/weak/unrelated evidence and inconsistent severity/type/session fail deterministically; no-hypothetical severity mutation remains enforced.

### UI / docs / versioning
- Chains page copy/detail reflects grounding badges, cross-service marker and per-step fresh proof status; Impacts page explains context-aware ranking and stricter demonstrated-only upgrade checks.
- Added `tests/chains-impact-0_1_2.test.ts` (4 tests) covering cross-host domain/asset/reference grounding, category-only cross-host rejection, shared role/tenant/object/workflow context, rejected-path pruning/counterevidence, per-step method/URL/order/session/artifact proof, context-aware impact ranking/controls/constraints, and impact upgrade negative/positive consistency cases.
- Product version `0.1.2`; database schema remains **5**. Historical artifacts untouched.

### Verification
- Full-suite result: **106 tests · 104 passed · 0 failed · 2 skipped** (`npm test` after final code changes; skips: env-gated `windows-wine` and key-gated `tokenrouter-live`). `npm run typecheck` PASS (server + web). Windows win32 Node v22.23.3 under Wine re-run separately: **1 passed, 0 failed** (~73.9s). See `docs/TEST_REPORT.md`.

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
