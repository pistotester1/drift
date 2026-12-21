# DRIFT Engineering Audit — pre-1.0 baseline (Repository audit)

Date: 2026-12-21. Baseline inspected: `main` @ `30a9e87` (workspace branch `pre-1.0`). Product release at audit start: **5.0.0**. Database schema at audit start: **schema_version 5** (kept unchanged by the product versioning transition). Historical v5 artifacts (`docs/BENCHMARK_V5.*`, `docs/AUDIT_V5.md`, etc.) are preserved as historical records. The new development line starts at **0.1.0** under a controlled pre-1.0 versioning policy (see `docs/VERSIONING.md`); this is a versioning-normalization milestone, not a schema downgrade or feature reset.

This audit was produced by reading and executing the actual implementation (not only README/architecture docs). Findings below are classified as **Confirmed** (reproduced from code/execution or deterministic static trace), **Potential** (needs targeted reproduction/experimentation), or **Missing** (capability absent or not wired into production path).

## 1. Verified strengths (kept and built upon)

- **Security boundary foundation:** server-side ScopeEngine (domain/url/ip/cidr, DNS pinning, private/reserved IPv4+IPv6 blocking, cross-origin redirect credential stripping), Host guard/CSRF/auth for operator API, agent-token scoping, AES-256-GCM provider keys, redaction, evidence manifests, approval gates, resource governor, confined fixed-argv adapters with egress proxy and scope pre/post filtering. Tests exercise real adversarial inputs.
- **Real Pi agent runtime:** E2E tests spawn production Pi RPC children with gateway-only tool allowlists, role-scoped session tokens, fresh verifier/retester sessions, pause/restart/resume/cancel/stop, retests, and multi-agent delegation.
- **Lifecycle skeleton:** candidate → validator → verifier → automatic retest → quality gate → promoted is wired and persisted; promoted-only main findings API/reports separation works; stale/foreign/reused evidence is rejected at the gateway; mandatory retest with fresh session works; quality gate validates scope/policy/report/CWE/CVSS/duplicates.
- **Planner substrate:** exploration graph, goals/hypotheses/intents, leases/heartbeats, cycle ledger, scoring rationale, finish gate, bounded dispatch and deadline/stop controls exist and are persisted.
- **Prompts/playbooks:** shared core + 17 role prompts, 38 structured playbooks, full-content token-budgeted retrieval with truncated/omitted trace, load ledger, evidence-focused role guidance, independence boundaries for verifier/retester/chain/impact, cross-playbook bundles.
- **Chat/API/CLI/dashboard:** Chat-to-Hunt policy-first flow, conversation isolation, candidates/chains/impacts/policies/prompts/benchmarks pages, task diagnostics, CLI parity, Carbon & Signal identity, 92-test suite, Windows/Wine run, real external binary adapters verified.
- **Honest benchmark foundation:** separated deterministic/blind/mock/live/real-app datasets, Wilson CIs, no fabricated live-LLM or competitor results; v5 audit documented 18 defects that are now largely addressed.

## 2. Confirmed defects (reproduced in code/execution)

### 2.1 Evidence, validation and lifecycle

| ID | Severity | Confirmed defect | Evidence / impact |
| --- | --- | --- | --- |
| E-01 | Critical | Deterministic SSRF validation accepts reasoning text containing words like `callback`, `oast`, `interaction`, `fetched`, or `internal`, and accepts any artifact, without an observable server-side interaction in traffic/artifact content. | `vulnerabilitySpecificEvidence()` `SSRF_PROOF_RE` + reasoning regex. A verifier can confirm fabricated SSRF by writing “callback observed”. |
| E-02 | Critical | SQLi/NoSQLi deterministic gate accepts *any* distinct response plus reasoning word (`differential`, `boolean`, `time`, etc.) or a retest reasoning-only path. Arbitrary dynamic/reflected differences pass. | `vulnerabilitySpecificEvidence()` `distinctResponses > 1 && reasoningOk` and `stage === 'retest' && reasoningOk`. |
| E-03 | High | XSS gate treats any regex match (`<script`, `on...`, `<svg on...>`, `<iframe`, `javascript:`) in concatenated bodies as executable proof; it ignores content-type, inert contexts (`textarea`/`title`/comments/JSON), CSP, and accepts any artifact (including screenshots) as sufficient. Encoded-only is rejected, but inert raw markup can pass. | `vulnerabilitySpecificEvidence()` XSS branch. |
| E-04 | Critical | IDOR/BOLA/BFLA/tenant deterministic gate accepts a single 2xx response with sensitive-looking field names, or distinct responses plus generic reasoning, without requiring paired owner/attacker identity/object evidence or proving unauthorized data/action. Status/public-data false positives remain possible. | `vulnerabilitySpecificEvidence()` authz branch. |
| E-05 | Critical | Mass assignment deterministic gate accepts response/reflection of submitted field; persisted read-back/privilege effect is not required. | `vulnerabilitySpecificEvidence()` csrf/business/race/mass_assignment branch only checks `traffic.length >= 1 && reasoningOk`. |
| E-06 | High | Business logic/CSRF/race deterministic gate accepts any traffic + reasoning words (`state`, `order`, `role`, etc.); does not verify before/after state, invariant violation, concurrent duplicate successes or actual state transition. | Same branch; no request/response sequence/state analysis. |
| E-07 | High | Artifact hash integrity checks trust stored `task_artifacts.sha256` metadata instead of reading and hashing the actual artifact file; a tampered/missing artifact file with unchanged metadata passes `evidence_hash_integrity` / `recomputeFindingEvidenceIntegrity`. | `validateVerificationEvidenceDeterministically()`, `recomputeFindingEvidenceIntegrity()`. |
| E-08 | High | Verification/retest provenance treats missing sessionId as acceptable (`!sessionId || ...`), and artifacts are not checked for timestamp postdating finding/retest or run ownership. Artifact fresh count increments without freshness check. | `validateVerificationEvidenceDeterministically()` / `validateRetestEvidenceDeterministically()`. |
| E-09 | High | Validator triage decision is not single-shot; any validator session can overwrite a prior `proceed`/`reject`/`needs_evidence` decision. Validation plan requirement is only length ≥15 and accepts generic non-class-specific plans. | `ToolGateway.toolValidate()`. |
| E-10 | Medium | Retest fresh count uses `tr.ts >= finding.createdAt` rather than retest attempt start for one increment path; retest artifact timestamp/role/session freshness is incomplete. | `validateRetestEvidenceDeterministically()`. |
| E-11 | High | Synthetic benchmark/mocks were updated to pass earlier gate logic, meaning fixture strength can hide weak validation (e.g. reasoning-based SSRF/JWT etc.). | `tests/helpers/benchmark-v4.ts`, `mock-llm.ts`. Need negative tests proving gate rejects reasoning-only/inert/status-only evidence. |
| E-12 | High | Quality gate accepts `triageDecision=proceed` with generic plan and uses the same permissive vulnerability-specific function, so all E-01..E-06 flaws propagate into promotion. | `QualityGateService.evaluate()` → `validateVerificationEvidenceDeterministically()`. |
| E-13 | Medium | Gateway `toolImpact action=apply_upgrade` allows `assessment` role (the same role that authored candidates) to mutate finding severity, even though demonstrated impact must come from an independent impact assessment. Operator REST endpoint is okay. | `ToolGateway.toolImpact()`. |

### 2.2 Planner, orchestration and recovery

| ID | Severity | Confirmed defect | Evidence / impact |
| --- | --- | --- | --- |
| P-01 | High | `claimIntent()` accepts status `failed`, and `autoDispatchPlan()` includes failed nodes, without checking `attempts >= maxAttempts`. Failed work can be re-dispatched indefinitely. | `PlannerService.claimIntent()` / `autoDispatchPlan()`. |
| P-02 | High | Autonomous worker marks thrown/error delegate results as `blocked` via `completeIntent()` instead of `failIntent()`, bypassing retry accounting and crash/failure classification. | `Orchestrator.runAutonomousPlannerCycle()` worker. |
| P-03 | High | "Bounded parallel specialist dispatch" is serialized by `withDelegateLock(taskId, ...)`, so multiple workers never execute delegates concurrently. | `Orchestrator.delegate()` wraps entire specialist session; worker pool calls delegate. |
| P-04 | High | Planner model is called only once per `runAutonomousPlannerCycle`; no multi-cycle continuous loop. `plannerMaxCycles` is not enforced as loop bound; planner cycle ledger records 0 tokens/cost even when planner LLM ran (`tokensIn/tokensOut/cost/model/promptVersionId` not passed from run). | `Orchestrator.runPlannerLlmReasoning()` / `runAutonomousPlannerCycle()`, `PlannerService.planCycle()`. |
| P-05 | High | Event triggers (`new_endpoint`, `new_asset`, `candidate_created`, `validator_triage`, `finding_verified`, `specialist_report`, `chain_discovered`, `hypothesis_falsified`, `coverage_gap`) exist in `applyTrigger`, but normal gateway/orchestrator paths do not invoke them automatically. Replanning is not event-driven in production. | Gateway tool handlers / orchestrator do not call `planner.applyTrigger` or publish planner triggers. |
| P-06 | Medium | Deduping only checks exact normalized direction against active intents/coverage/asset/operator_focus nodes; open/closed hypothesis collisions and near-duplicates (same target/class paraphrases) are not consistently blocked. | `PlannerService.addIntent()` / `upsertHypothesis()`. |
| P-07 | Medium | Planner scoring does N+1 repository queries (`coverage.list` per node, `exploration.get` per parent, findings/collab loaded once) and `seed()` runs every cycle over full assets/coverage; potential slow planning with large graphs. | `PlannerService.scoreNode()`, `seed()`. |
| P-08 | Medium | Finish gate uses planner scoring only; it does not account for unprocessed high-value coverage gaps that are not yet seeded or explicitly blocked/out-of-scope/acknowledged, and depends on seed timing. | `ToolGateway.toolFinish()`. |
| P-09 | Low | Scoring "confidence" is a static kind-based value (45/50/60), not evidence/uncertainty-derived; "novelty" ignores similarity/duplicates beyond same class; cost doesn't consider expected request/token budget or mutating risk beyond method. | `PlannerService.scoreNode()`. |

### 2.3 Chains, impact, attack surface

| ID | Severity | Confirmed defect | Evidence / impact |
| --- | --- | --- | --- |
| C-01 | High | Chain relationships are derived almost entirely from vulnerability category regexes plus same-host/endpoint/parameter heuristics; no real asset/identity/tenant/role/workflow/token/object ownership relationships from the attack-surface graph or findings are used. | `ChainEngine.propose()` / `findingRelationshipGraph()`. |
| C-02 | High | Same-host restriction (`if (ha && hb && ha !== hb) continue`) blocks valid cross-host/cross-service chains (e.g. IdP/API/CDN/asset trust relationships). | `ChainEngine.propose()` loops. |
| C-03 | High | Verified chain proof only counts fresh evidence items ≥ min(component count, testSteps count); it does not verify that fresh traffic/artifacts cover each specific step URL/method or that each step came from a fresh chain session (gateway validates session ownership, but step coverage/sequence is not enforced). | `ToolGateway.toolSubmitChain()`. |
| C-04 | Medium | Chain scoring lacks explicit counterevidence/failed-path tracking and asset/identity/trust-boundary evidence weighting; rank rationale is mostly severity + relation weights + host/path match. | `scorePath()`. |
| C-05 | Medium | Path enumeration can combine categories that are merely category-compatible without evidence of a real trust/application relationship; same-host requirement partially masks this while also blocking valid cross-host paths. | `CHAIN_RELATIONS` composition. |
| C-06 | Medium | Impact hypotheses are static category templates with limited context (severity, endpoint keyword, evidence count). They do not use available identities/roles/tenants, data sensitivity, existing controls, reachability, prerequisites or attacker capability constraints in a modeled way. | `ImpactEngine.propose()` / `rank()`. |
| C-07 | Medium | Impact demonstrated-only upgrade checks evidence IDs present, but does not deterministically verify fresh impact-session evidence content/ownership/timestamp/class/severity consistency; relies on stored assessment fields. | `ImpactEngine.applyDemonstratedUpgrade()`. |

### 2.4 Hunting engine and external adapters

| ID | Severity | Confirmed defect / weakness | Evidence / impact |
| --- | --- | --- | --- |
| H-01 | High | `mass_assignment` action only marks candidate when response reflects field/value; readback is skipped when `readback_url` equals URL (`readbackUrl !== url` guard), and persisted state/privilege effect is not verified. | `src/server/hunting/engine.ts` `massAssignment()`. |
| H-02 | High | `xss_scan` raw payload check ignores inert contexts (textarea/title/comment/JSON), response content-type, and CSP; raw inert strings can be reported as high-confidence candidates. | `xssScan()`. |
| H-03 | Medium | `sqli_scan` boolean differential requires true response hash equals baseline hash, which can miss valid injection where both baseline and true branch differ slightly, while arbitrary q reflection false positives are partially avoided; no explicit negative-control variants/statistical repeats. | `injectionScan()`. |
| H-04 | Medium | `race` action is response-level only; no before/after state read-back/invariant proof and limited variants; `expected_success` default 1 can misclassify expected idempotency. | `raceTest()`. |
| H-05 | Medium | `cache_probe` does not verify actual cacheability/shared-cache headers or sequential second-request replay; single unkeyed reflection can be marked candidate (reasoned low confidence). | `genericScan()` cache branch. |
| H-06 | High | Missing deterministic actions for JWT trust abuse, OAuth/OIDC redirect URI flaws, GraphQL field/mutation authorization/batching, file upload/download behavior, WebSocket/realtime authorization, API method/content-type inconsistencies, and authentication/session lifecycle checks. | `runHuntingAction()` dispatch; only 19 actions exist. |
| H-07 | Medium | `session_compare` reuses `authzMatrix` with `expect_denied_for` default attack identity; legitimate per-tenant responses can be flagged if attacker gets their own sensitive data rather than cross-tenant data; no explicit object ownership/tenant boundary validation. | `sessionCompare()` / `authzMatrix()`. |
| H-08 | Medium | External tool catalog `detectExternalTools()` ignores `DRIFT_TOOLS_DIR` / `DRIFT_TOOL_*_PATH`, omits katana/semgrep/naabu/dnsx, and caches 60s; UI/catalog can report real adapters unavailable despite working adapter config. | `src/server/catalog.ts` `detectExternalTools()` vs `resolveAdapterBinary()`. |
| H-09 | Medium | `TOOL_CATALOG` has stale/misleading capability text (e.g. `drift_skill` says 26 playbooks; `drift_test` omits newer actions; `drift_planner` roles include non-existent `review`). | `src/server/catalog.ts`. |
| H-10 | Medium | Adapter parsing for real nuclei/httpx/ffuf/katana/semgrep is tested for happy paths, but timeout/crash/partial JSON/oversized output/out-of-scope streaming/cancellation/recovery edge cases need broader tests; semgrep external process license/env handling requires system install note. | `tests/v5-resilience-tools.test.ts`, adapter tests. |

### 2.5 Prompts, retrieval, evaluation

| ID | Severity | Confirmed defect / weakness | Evidence / impact |
| --- | --- | --- | --- |
| R-01 | Medium | Role prompt schema lacks explicit `permissions`, `inputs`, and `failure conditions` fields; composer renders tools/workflow/evidence/quality/completion but not explicit permission/restriction and failure-condition sections for every role. | `AgentPromptRole` (`roles.ts`), `composeSystemPrompt()`. |
| R-02 | Medium | Retrieval signal model uses technologies/authTypes/endpoints/categories/keywords/profile but not available identities/roles/tenants/workflows/application relationships; retrieval quality has no precision/recall test fixture. | `scoreSkills()`/`retrievePlaybooks()`. |
| R-03 | High | Prompt evaluation is a deterministic rubric; A/B outcome telemetry only counts tasks/promoted/rejected/verification rate, not prompt-linked discovery/precision/recall/evidence-quality/validation-accuracy/tool efficiency/cost/latency per model/role. No live A/B harness supports real provider execution without claiming deterministic rubric as model intelligence. | `PromptEvaluationService.ab()`, `GET /api/prompts/ab`. |
| R-04 | Low | Prompt version record stores model/prompt hash but outcome linkage requires joins across runs/tasks/findings; no API table joining version → outcomes. | No prompt-outcome repository/view. |

### 2.6 Chat, model routing, reliability

| ID | Severity | Confirmed defect / weakness | Evidence / impact |
| --- | --- | --- | --- |
| I-01 | High | Chat silently selects the first target when multiple distinct targets/incongruent scope appears; `retest` without finding context falls through to generic help instead of a clarification question; chain with insufficient findings returns contextual text but ambiguity handling is ad hoc. | `ChatIntentEngine.extractTargetsFromText()` / `ChatService.handleMessage()`. |
| I-02 | Medium | Multi-intent secondary execution only supports `steer`/`coverage`/`status`; combinations involving pause/resume/stop/cancel/retest/chain with status/steer are not executed coherently. | `ChatService.handleMessage()` secondary loop. |
| I-03 | High | Provider resolution has static role/assessment fallback config only; no runtime health/circuit breaker, no fallback on provider outage, no role-capability validation of fallback. Provider outage in test ends in repeated retries/turn-limit failure rather than controlled fallback/fail-fast. | `ProviderService.resolveForRole()`; orchestrator auto_retry handling. |
| I-04 | Medium | Provider model `modelInfo` fallback silently assumes 128k context/reasoning false if model catalog lacks entry; capability constraints for fallback/model selection not enforced. | `resolveForRole()`. |
| I-05 | Medium | Cost accounting depends on provider pricing catalog; live TokenRouter free model showed costBasis unknown/free? Need explicit costBasis distinction verified for fallback/reported/estimated/unknown across runs; fallback runs must preserve cost basis. | `orchestrator.handlePiEvent()`. |
| I-06 | High | `/api/benchmark` only reads `BENCHMARK_V4.json`/`BENCHMARK_V3.json`; v5 benchmark artifact is invisible to dashboard/CLI despite existing. Benchmarks UI copy/instructions stale (“v4”). | `src/server/api/server.ts`, `web/src/pages/BenchmarksPage.tsx`. |

### 2.7 Security/engineering/performance

| ID | Severity | Confirmed defect / weakness | Evidence / impact |
| --- | --- | --- | --- |
| S-01 | Medium | Tool catalog role list/capability metadata out of sync with gateway role allowlist (e.g. `drift_planner` shows `review`; `drift_chain` roles etc.); UI diagnostics can mislead.
| S-02 | Medium | Planner/tool paths use per-node DB queries (performance); playbook files read every retrieval/list; artifact hashing needs real file reads (security) with bounds.
| S-03 | Medium | `PlannerService` worker errors/retries and provider failures can leave tasks running/retrying to turn limit without explicit failure classification; need circuit breaker/fallback and clearer events.
| S-04 | Low | Versioning/history: product version 5.0.0 and DB schema version 5 can be conflated; no VERSIONING doc; backtracking to pre-1.0 policy must be explicit and not downgrade schema/features.
| S-05 | Low | Local `.github/workflows/ci.yml` remains untracked because GitHub token lacks `workflow` scope; hosted CI unavailable; tracked `docs/ci-example.yml` exists. Documented honestly.

## 3. Potential defects requiring reproduction

- Race/TOCTOU on finding decision endpoints under concurrent HTTP requests (validator single-shot / verifier / retest / chain) — need concurrent tests beyond existing approvals tests.
- Planner lease expiry while worker still executing and duplicate dispatch window between expiry and heartbeat; need multi-worker stress test.
- Browser crash/restart while tool in flight; resource cleanup of proxies/processes under repeated crashes.
- Large graph/coverage planning performance and SQLite lock contention under concurrent tool + planner writes.
- Adapter process tree cancellation under real binaries (nuclei/katana child processes) and output limit behavior.
- Evidence/artifact path symlink/traversal at read time (verify artifact file read containment).
- Prompt-injection via tool adapter output or target content reaching planner model context/memory; verify no scope/evidence escalation.
- Provider catalog changes after refresh removing selected model from task config; fallback behavior.

## 4. Missing capabilities (prioritized)

1. Class-specific deterministic evidence analyzers with real request/response pairing, context/state/artifact-file validation, and rigorous negative-control enforcement (Milestone 0.1.0).
2. Continuous multi-cycle hybrid planner with automatic event triggers, durable work lease/retry semantics, model-proposal validation, real bounded parallel specialist execution, and adaptive budget handling (0.1.1).
3. Relationship-grounded cross-service chain engine and context-aware ranked impact engine with per-step chain proof and demonstrated-only upgrade evidence validation (0.1.2).
4. Expanded hunting actions (JWT, OAuth redirect, GraphQL authz, file upload, WebSocket handshake, API method matrix, session/auth probes; improved xss/cache/race/mass-assignment) and corresponding multi-identity/multi-tenant labs (0.2.0).
5. Explicit role permissions/inputs/outputs/failure conditions and enriched retrieval signals; prompt outcomes (discovery/precision/evidence/tool/cost/latency) joined to rendered prompt versions; live A/B harness (0.2.0).
6. Chat ambiguity handling, contextual follow-ups and multi-intent action sequencing (0.2.0).
7. Provider health/circuit breaker/fallback respecting role capabilities and preserving cost accounting; live TokenRouter model-role evaluation (0.2.0).
8. Performance/caching/query batching, concurrency stress, recovery/browser-crash/real-tool cancellation tests, migration/versioning docs and Windows validation (0.2.1).
9. Expanded independent benchmarks (new classes/scenarios/blind sets/chain labs/long-running recovery/performance), pre-registered real-app ground truth, live model end-to-end runs and reproducible ARTEX/Strix comparison harness where executable (0.3.0).

## 5. Prioritized implementation plan and acceptance criteria

- **0.1.0 — Audit, versioning transition, evidence/lifecycle hardening:** implement `evidence-analysis.ts`; strong class-specific gates (XSS, SQLi/NoSQLi, SSRF, authz, mass assignment, business logic/race, injection/file/OAuth/JWT/GraphQL hooks as added); real artifact file hashing; mandatory session/run/timestamp ownership; validator single-shot + class-specific plan validation; restrict impact upgrade role; fix evidence regressions by updating labs/mocks honestly and adding false-positive tests. Acceptance: all negative evidence fixtures rejected; all positive fixtures require real observations; full test suite green; version docs updated.
- **0.1.1 — Continuous planner:** fix P-01..P-09; event triggers from gateway/orchestrator; multi-cycle hybrid loop with ledger tokens/cost/model/prompt; deterministic validation of planner model tool actions (scope/specialist/capability/budget/dedupe); real bounded parallel specialist execution; multi-cycle tests, recovery, duplicate-work, finish-gate tests.
- **0.1.2 — Attack-surface/chains/impact:** relationship-grounded chain graph, cross-host with evidence, pruning/scoring/counterevidence, per-step fresh chain proof, context-aware impact ranking and evidence-checked demonstrated-only upgrade; tests.
- **0.2.0 — Hunting/prompts/chat/routing:** new hunting actions + tests/labs, prompt contract fields, enhanced retrieval + quality fixture, outcome-linked prompt eval + live A/B script, Chat ambiguity/multi-intent, provider circuit breaker/fallback + tests + live TokenRouter evaluation.
- **0.2.1 — Engineering hardening:** performance, concurrency/recovery/cancellation/browser-crash tests, benchmark/UI/API consistency, docs/Wine revalidation.
- **0.3.0 — Benchmarks and comparison:** expanded classes/scenarios/blind/long-running/perf/recovery; real app ground truth; live model benchmark and prompt A/B executed with env key; competitor harness (honest unavailable if not executable); final audit/limitations.

Each milestone will have independent tests, measured results, changelog, version bump, commit and remote push (excluding workflow file if GitHub scope still blocks it).


## 6. Remediation status after controlled pre-1.0 milestones

### 0.1.0 (Milestone A) — E-01..E-13, H-01..H-02, H-08..H-09, I-06, S-01/S-04/S-05 addressed
- Deterministic class-specific evidence analyzers, real artifact byte integrity, session/run/freshness/non-reuse provenance, class-specific validator plans/single-shot triage, impact demonstrated-only validation/role restriction, hunting context/CSP/persisted read-back/paired controls, tool detection/catalog/UI benchmark fixes, versioning docs/audit. Verified by `tests/evidence-hardening.test.ts` and full suite.

### 0.1.1 (Milestone B) — P-01..P-09 addressed
- **P-01:** `claimIntent`/`autoDispatchPlan` reject exhausted attempts; tests cover claim rejection and exclusion.
- **P-02:** autonomous worker failure uses `failIntent` retry/terminal accounting; test covers two attempts then terminal failed.
- **P-03:** task-wide delegate lock replaced with per-task semaphore + per-task/specialist lock; real parallel overlap and same-specialist non-overlap tested; browser role cleanup fixed per specialist.
- **P-04:** continuous multi-cycle loop bounded by `plannerMaxCycles`/turn budget with ledger `model`, `promptVersionId`, `tokensIn/Out`, `cost/costBasis`, `runId`, `turns`; tested hybrid ledger fields and cycle cap.
- **P-05:** automatic gateway/orchestrator triggers with idempotent graph application, `planner_trigger` events and queued replan context; tested `new_endpoint`, `new_asset`, `candidate_created`, `validator_triage`, `finding_verified`, `specialist_report`, `chain_discovered`, `hypothesis_falsified`, `coverage_gap`.
- **P-06:** canonical path + class-family + token-similarity dedupe across active/open/closed/terminal nodes; tested paraphrase/open/closed collisions and duplicate `action=add`.
- **P-07:** preloaded indexed scoring/seed context, single scored frontier per cycle; no per-node repository coverage/parent queries in scoring.
- **P-08:** `finishBlockers` includes unseeded high-value coverage gaps; tested no-seed gap blocking and explicit unresolved acknowledgement.
- **P-09:** derived confidence/novelty/cost signals with rationale; tested differing confidence/cost for mutating multi-request multi-identity work.

### Remaining for later milestones
- C-01..C-07 → addressed in 0.1.2 (below). H-03..H-07, R-01..R-04, I-01..I-05 → addressed in 0.2.0 (below); H-10 adapter edge cases and S-02/S-03 hardening → addressed in 0.2.1 (below); expanded benchmarks/real-app/live-model/competitor harness → 0.3.0.


### 0.1.2 (Milestone C) — C-01..C-07 addressed
- **C-01/C-02/C-05:** relationship index grounds each chain edge from asset-graph paths, shared origin/area/parameter, explicit cross-host references, shared registrable domain/trust boundary, same-hostname service boundary, shared object/workflow/role-tenant/credential context; cross-host proposals allowed only with required concrete ground; category-only compatible pairs rejected; tests cover cross-host domain, asset edge, explicit reference, context grounds and rejection of unrelated cross-host pair.
- **C-03:** `validateChainStepCoverage()` requires fresh chain-analyst session-owned traffic/artifact bytes covering every step's method+URL in chronological order; gateway returns blocking details and persists `step_coverage`/`step_traffic_ids`; tests cover partial, wrong method/URL, reverse order, valid order and artifact-byte coverage.
- **C-04:** scoring includes grounding weight/kinds, cross-service/trust/identity boundaries, evidence quality and prior rejected/inconclusive counterevidence penalty/rationale; exact rejected ordered paths pruned; tests cover rejected-path pruning and overlapping counterevidence.
- **C-06:** context-aware impact ranking uses identities/roles/tenants, technologies, controls, workflow/object/sensitivity context, state-changing/approval constraints and related findings/verified chains, with context notes in hypotheses/steps; tests cover identities, tenants, HttpOnly/CSP controls, workflow/state approval constraints, sensitive data and related finding rationale.
- **C-07:** demonstrated-only upgrade validates applicable escalation type, verification-session ownership/evidence match, freshness after assessment+verification, endpoint/service relevance, meaningful sensitive/state substance, concrete demonstrated-impact narrative and strictly higher advisory severity; tests reject type/session/role/relevance/substance/severity/claim/reasoning/pre-verification failures and accept a consistent demonstrated assessment.


### 0.2.0 (Milestone D) — H-03..H-07, R-01..R-04, I-01..I-05 addressed
- **H-03:** SQLi boolean differential uses repeated paired true/false controls, stable baseline, reflected-echo stripping and explicit repeat/stability details; echo-only reflections rejected (`tests/hunting-0_2.test.ts`).
- **H-04:** `race` requires `readback_url`, proves persisted before/after state/IDs/counts/invariants and cites before+burst+after traffic; transient response-only anomalies are inconclusive; atomic safe controls negative.
- **H-05:** `cache_probe` checks cacheability headers and requires sequential replay without the poison header; uncacheable/no-store reflections are inconclusive; cached replay positive verified.
- **H-06:** new actions `jwt_trust`/`jwt_scan`, `oauth_redirect`/`oauth_uri`, `graphql_authz`/`graphql_batch`, `file_upload`, `file_download`, `websocket_authz`/`websocket` (HTTP 101 upgrade support), `api_methods`/`method_matrix`, `session_lifecycle`/`auth_session`; labs/vulnerable+safe controls and deterministic evidence validator `file_download` analyzer verified.
- **H-07:** `session_compare` filters own-tenant responses by baseline owner/tenant markers; cross-tenant marker exposure positive, own-tenant negative.
- **R-01:** explicit `permissions`, `inputs`, `failureConditions` on all 17 roles, rendered by composer and exposed via API/UI.
- **R-02:** retrieval signals for identities/roles/tenants/workflows/relationships plus top-5 precision/recall fixture.
- **R-03/R-04:** outcome-linked prompt evaluation table joining version/role/model to tasks/runs/findings/lifecycle/evidence/validation agreement/ground-truth recall/tools/turns/latency/tokens/cost via API/CLI/UI; A/B includes outcomes; live provider contract/latency harness executed honestly (n=1 result reported including where minimal baseline outscored the long DRIFT prompt on crude regex checks).
- **I-01/I-02:** Chat clarifications for multiple distinct targets, missing/multiple retest findings and insufficient/ambiguous chain context (no silent selection/fabricated chains); multi-intent secondary execution for steer/coverage/status/pause/resume/stop/cancel/restart/retest/chain in clause order with terminal supersession and verified state outcomes.
- **I-03/I-04/I-05:** runtime provider health/circuit breaker (closed/open/half-open, threshold/cooldown/fail-fast/reset), capability-aware fallback (tools/reasoning constraints), fallback telemetry/provider preference preservation, honest cost-basis merging across usage/runs and fallback pricing preservation; live TokenRouter probe passed with env-only key.


### 0.2.1 (Milestone E) — H-10, S-02/S-03 and potential reliability defects addressed
- **H-10:** Adapter version probe cache includes binary stamp; timeout/abort/hardcap kills process group with watchdog fallback settlement even when detached descendants hold stdio; malformed JSONL lines generate warnings across adapters; oversized output hard-cap preserves bounded raw artifact; mock-binary tests cover detached-grandchild timeout, malformed lines with valid row and 9MB cap.
- **S-02:** Artifact reads verify realpath containment inside the evidence directory with streaming hashes/bounded previews (manifest/report/evidence verification); skill files cached by mtime/size with direct lookup; large 160-node graph planning cycle bounded and tested; catalog stale core prompt version/tool copy fixed.
- **S-03 / concurrency / recovery:** Planner active leases cannot be stolen; expired leases recovered only on claim with attempt caps; stale claim tokens rejected; expired heartbeats rejected; concurrent validator triage single-shot verified over concurrent HTTP requests; browser stale-context cleanup + in-flight close/crash recovery; restart/migration idempotence and DB quick_check verified; Windows Wine watch timeouts hardened after one transient harness timeout, rerun passed.


### 0.3.0 (Milestone F) — expanded independent benchmarks, real-app ground truth, live-model evaluation and competitor harness
- Expanded benchmark harness (`tests/helpers/benchmark-0_3.ts`, `scripts/benchmark-0_3.mjs`, `npm run benchmark:0_3`) generates `docs/BENCHMARK_0_3.json/.md` with separated datasets: 45 deterministic checks/16 classes (12 hunting classes with 24 matched pos/neg + 6 hard negatives, chain grounding, stateful lifecycle/evidence, recovery), performance timings, real-app ground truth, live-model benchmark and competitor harness. Measured run: all deterministic checks pass, 0 hard-negative FP, real Juice Shop 7/7 facts + real httpx adapter, live model 8/8 fixed-fixture checks (2 calls, 557/641 tokens, avg 20.3s, 0 errors, cost free), competitor scansExecuted 0/scoresReported 0.
- Real-app ground truth manifest limited honestly to safe observable Juice Shop facts with independent fetch cross-check; not claimed as full vulnerability precision/recall.
- Live-model benchmark executed with env-only TokenRouter key (never written); small fixed fixture/n=1/single free model limitations explicit; earlier live prompt A/B honest result retained. No multi-model/end-to-end autonomy overclaim.
- Competitor harness records ARTEX availability probe success and Strix unavailability; no ARTEX/Strix scores invented (`metrics`/`reportedFindings` null); optional operator JSON argv commands collect bounded/redacted raw output without auto-metrics; protocol/fairness documented in `docs/COMPETITOR_COMPARISON_0_3.md`.
- Verification: 128 tests / 126 passed / 0 failed / 2 skipped; typecheck pass; Wine final 1 passed (~122.4s); historical v5 artifacts unchanged; schema remains v5; product 0.3.0.
