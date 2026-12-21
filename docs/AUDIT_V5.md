# DRIFT v5 — Deep Audit Before Development

Date: 2026-12-21. Baseline: `main` @ `bc73631` (DRIFT 4.0.0). Scope: source-level inspection of the complete DRIFT codebase plus reference architecture review of ARTEX (`/var/tmp/research/ARTEX`) and Strix (`/var/tmp/research/strix`). This audit is an engineering self-assessment, not a third-party penetration test.

## 1. Method

Reviewed actual implementations (not only documentation) across orchestrator, prompt composer/roles, catalog/playbooks, hunting engine, recon, gateway, adapters, scope/policy, planner/exploration, lifecycle/quality gate, verification/retest, chains/impact, ChatService, providers, evidence, DB/migrations, API/CLI/dashboard and tests/benchmarks. Re-ran the v4 suite baseline (**83 tests, 81 pass, 0 fail, 2 skipped**; skipped live TokenRouter and Wine). Reference implementations were read for architectural ideas only; no code copied.

## 2. Confirmed defects (reproduced against current code)

### D1 — Validator is NOT a mandatory lifecycle stage (HIGH, verified)
- **Evidence:** `orchestrator.ts` verification loop launches verifier directly (`runVerificationLoop`); validator only exists as a specialist preset and `drift_validate` tool. `tests/v4-planner-chains-impact.test.ts` invokes `drift_validate` manually. Default pipeline never runs validator.
- **Impact:** candidates proceed to expensive verification without independent triage; no validation plan routing; acceptance criterion 6 unmet.

### D2 — Quality gate does not verify referenced evidence existence/ownership/freshness (HIGH, verified)
- **Evidence:** `QualityGateService.evaluate` (`services/lifecycle.ts`) checks only that `verifyEv.traffic_ids`/`artifact_ids` arrays are non-empty and that evidence rows have truthy `sha256`. It never fetches those traffic/artifact IDs, verifies task ownership, session/run ownership, creation time, or that retest evidence does not reuse verification/assessment evidence. `retest_fresh_evidence` checks presence only. `evidence_hashes` checks Boolean(sha256), not recomputed hashes.
- **Impact:** fabricated/stale/foreign IDs could pass quality gate; violates acceptance criterion 9 and precision target.

### D3 — Verification evidence validation is generic (HIGH, verified)
- **Evidence:** gateway `validateEvidence` checks fresh session/role ownership but not vulnerability-specific semantics; QualityGate has a generic weak-hygiene regex only. XSS confirmed on an HTML-encoded reflection with fresh verifier traffic would pass the gate if the verifier asserts confirmed; status/differential nuance is not deterministically checked.
- **Impact:** false-positive risk; verifier reasoning is not challenged by deterministic evidence checks.

### D4 — Prompts only inject 2 truncated guidance snippets, not full recommended playbooks (HIGH, verified)
- **Evidence:** `orchestrator.ts` computes up to 6 recommended skills, then `skillGuidance = skillNames.slice(0, 2).map(... trunc(sk.content, 1800))`; `composer.ts` renders only `skillNames` list plus guidance for first 2. Remaining recommended playbooks are names only, never content. `drift_skill` returns truncated content (12,000 chars) and load actions are not recorded/verified.
- **Impact:** agents frequently act without reading recommended methodology; Strix-style full skill loading absent; acceptance criteria 4/5 unmet.

### D5 — Planner is one-shot, deterministic, rule-scored, and not event-driven (HIGH, verified)
- **Evidence:** `PlannerService` is 162 lines: `seed()` creates up to 18 coverage/asset nodes at lead completion; `frontier()` adds fixed additive bonuses; `autoDispatchPlan()` slices top 2. Orchestrator calls `runAutonomousPlannerCycle` only once immediately after lead finish (`handleAssessmentSettled`), sequentially (for-loop), with no replan on new asset/candidate/hypothesis/verification/chain/specialist report; no worker leases, heartbeats, retries, duplicate-in-flight/closed-hypothesis guards, goal objects, or planner LLM reasoning. `exploration_nodes` has no lease/hypothesis/reopen fields.
- **Impact:** acceptance criteria 1–3 unmet; poor adaptivity, duplicated/wasted work, no recovery for crashed workers, no continuous research engine.

### D6 — Chain engine is fixed-rule, two-finding, category-only (HIGH, verified)
- **Evidence:** `services/chains.ts` has 6 regex rules, two components only, requires same host (`ha !== hb` rejection), and never inspects asset graph, identities, ownership, auth flow, parameter relationships, multi-step paths, or chain ranking. Proposals are made regardless of endpoint/flow relationship beyond host/category.
- **Impact:** misses cross-endpoint/multi-step chains; false negative risk; acceptance criterion 10 unmet.

### D7 — Impact engine yields at most one hypothesis per finding (MEDIUM, verified)
- **Evidence:** `ImpactEngine.propose` uses `IMPACT_RULES.find(...)` (first matching rule only) and dedupes by finding+type. No multiple hypotheses, ranking, architecture/context reasoning, or evidence/asset awareness.
- **Impact:** stops at first escalation path; acceptance criterion 11 unmet.

### D8 — Chat intent handling is ad-hoc regex branching (MEDIUM, verified)
- **Evidence:** `ChatService.handleMessage` uses sequential regex conditions (`retestMatch`, `chainIntent`, `stopCancel`, `pause`, `statusIntent`, `startIntent`, focus regex) and single `extractTarget`. No structured intent/entity/plan representation; no batch/multi-intent; no "explain what remains untested"; no conversation-aware pronoun resolution beyond `pendingIntent`; no specialist assignment parsing; no confidence/ambiguity handling.
- **Impact:** misinterpretations as already seen in v4 fixes (state/status collision); acceptance criteria 10/14 unmet.

### D9 — `drift_finish` does not gate on actionable planner frontier (HIGH, verified)
- **Evidence:** `toolFinish` validates summary/coverage/plan pending-unresolved only. Open exploration/hypothesis nodes with investigation value and remaining budget do not block completion.
- **Impact:** agents can declare completion with valuable actionable testing remaining; acceptance criterion "do not let agents declare complete while valuable opportunities remain" unmet.

### D10 — Prompt evaluation / A/B measurement absent (MEDIUM, verified)
- **Evidence:** no evaluation service/API/CLI/report; `prompt_versions` and `task_runs` store trace data but nothing joins outcomes by prompt version/hash; no prompt variant benchmark.
- **Impact:** cannot measure whether prompt changes improve discovery/precision; acceptance criterion 4 partially unmet.

### D11 — Playbook library gaps & retrieval not graph/bundle-aware (MEDIUM, verified)
- **Evidence:** 26 playbooks exist and pass structural tests; recommendation is role defaults + keyword regex. No multi-playbook methodology bundles for cross-domain hypotheses, no retrieval scoring/ranking explanations, no OAuth/OIDC deep, GraphQL advanced, multi-tenant deep, workflow modeling, modern architecture/cloud/mobile/WebSocket/LLM-app playbooks. `derive` tests don't measure retrieval quality.
- **Impact:** missing deep methodology areas; cross-playbook intelligence limited.

### D12 — Hunting engine gaps & FP/FN risks (MEDIUM, verified)
- **Evidence:** `hunting/engine.ts`: duplicate `if (err)` in sqli check; duplicated test? `XSS_CANARY_PAYLOADS` map is no-op; XSS context heuristic weak (attribute context/JS string not parsed); `sqli_scan` boolean differential requires true response body hash equal baseline, may miss normal response variance/encoded payload; `nosqli` payloads limited; no dedicated mass-assignment, IDOR scanner, stateful auth/session comparison, object-relationship/tenant matrix beyond authz_matrix; `cache_probe` only single-request header reflection; `graphql`/OAuth/JWT testing thin; workflow/race detection based on status expectations only; SSRF loopback only local targets (documented). Adapters are mock-tested only; binaries not installed in this environment at v4 time.
- **Impact:** false-negative risk on complex real apps; acceptance criterion 6/12 need work.

### D13 — External adapters not actually installed/verified (MEDIUM, verified)
- **Evidence:** `which nuclei httpx subfinder ffuf semgrep katana naabu dnsx zap` all empty; `tests/v3-adapters.test.ts` uses mock shell scripts. Only `drift/docker` etc. installed.
- **Impact:** acceptance criterion 6/14 real tool integration unproven.

### D14 — Benchmarks synthetic, small, non-blind, no real apps/competitor runs (HIGH for evaluation credibility)
- **Evidence:** v4 benchmark 36 lab scenarios (18 classes), no held-out dataset, no real vulnerable apps (Juice Shop/crAPI/WebGoat/OWASP Benchmark), no multi-step chain/impact lab beyond small checks, no ARTEX/Strix comparison. Live LLM not run (no key/recorded honestly). Confidence intervals small-n only.
- **Impact:** acceptance criteria 13/16/17 unmet; 99% precision cannot be claimed on this evidence.

### D15 — DB migrations/upgrade coverage not tested from v3/v4 fixtures (MEDIUM, verified)
- **Evidence:** `Database.migrate` runs schema v4; no test loads a real v3/v4 SQLite fixture and asserts data preservation/migration from older settings/agentRoles/findings; tests create fresh databases only.
- **Impact:** upgrade safety unverified; acceptance criterion 20.

### D16 — Windows/Wine & CI status incomplete (MEDIUM, verified)
- **Evidence:** `wine64` exists at `/usr/lib/wine/wine64` and win32 Node is at `/var/tmp/win/node-v22.23.3-win-x64/node.exe` (available; v4 report wrongly said absent because `which wine` missed `/usr/lib/wine/wine64`). GitHub token scopes remain `gist, read:org, repo` (no `workflow`), remote has no `.github/workflows` (404), so `ci.yml` untracked local and no hosted workflow run exists.
- **Impact:** acceptance criteria 18/19 unverified (Wine can be run; GitHub workflow blocked by token scope unless scope changes).

### D17 — Provider outage/browser crash/large-data/recovery/long-run coverage partial (MEDIUM)
- **Evidence:** v3 tests cover provider probe retry, interrupted-run recovery, pause/restart/resume; no tests for role-stage fallback on provider outage mid-task, browser crash recovery, expired worker lease recovery, 100+ evidence collection/report bounds, long autonomous bounded loop termination. Model routing config exists; no failure fallback provider chain (only fallback role config, no retry/circuit breaker across providers).
- **Impact:** reliability risks for long autonomous runs.

### D18 — Model capability evaluation limited (MEDIUM)
- **Evidence:** `resolveForRole` maps roles/fallbacks; provider probe measures chat/stream/tools/JSON/usage; no per-role model scorecards (discovery/verification/structured reliability/latency/cost) or runtime fallback when a model repeatedly fails.
- **Impact:** acceptance criterion 12 partially unmet.

## 3. Additional architectural / integration findings

- **A1. Skill load not tracked:** `drift_skill` get/load returns content but no event/ledger records which playbook hash was actually loaded; prompts cannot distinguish recommended vs read. (Medium)
- **A2. Validation plan not propagated:** `drift_validate` stores validation_plan in event/collab but verifier prompt has no structured validation plan field; `findings` has no triage columns. (High)
- **A3. Prompt version trace not linked to outcomes:** `task_runs` has promptVersion/agentRole, findings/quality gate events have taskId; no join service/UI. (Medium)
- **A4. False-positive intelligence absent:** falsified/rejected reasons exist in lifecycle events/qualityGate JSON but are not aggregated into curated lessons for prompts/verifiers/playbooks or exposed to operators. (Medium)
- **A5. Planner UI/API read-only:** dashboard shows nodes but cannot inspect hypotheses/leases/score rationale/replan history; API lacks planner history/lease endpoints. (Low/Medium)
- **A6. Chain/impact schema lacks ranking/rationale/relation evidence fields; UI shows limited context.** (Low)
- **A7. Quality gate evidence hashes not recomputed against live traffic/artifact/note records; separate integrity endpoint exists but gate does not call it.** (High)
- **A8. Chat policy discovery only passive security.txt/program pages; no authoritative-source citation vetting beyond domain-family sanitization; conversation context lacks structured scope/policy summaries.** (Medium; keep conservative)
- **A9. Tests assert counts/versions brittlely (e.g., exact 4.0.0; exact impact count 3); need update for v5 while preserving regression value.** (Low)
- **A10. `defaultAutonomy` guided; Chat autonomous; autonomous tasks currently can only dispatch 2 nodes once, so deep assessments underperform.** (High; covered D5)

## 4. Prioritized remediation plan (mapped to acceptance criteria)

1. **P0 Validation & evidence integrity (D2, D3, A2, A4, A7):** mandatory validator stage; structured validation plan; deterministic evidence existence/ownership/time/retest freshness/hash recomputation; vulnerability-specific evidence validators; false-positive intelligence service/lessons; severity upgrade only via demonstrated impact.
2. **P0 Continuous planner & hybrid reasoning (D5, D1, D9, A1, A5):** graph goals/hypotheses/intents/facts; leases/heartbeats/retries/dedupe/closed-hypothesis reopen; multi-signal expected-value scoring with rationale; hybrid planner LLM round fused with deterministic signals; event-driven replanning across lifecycle; bounded parallel specialist dispatch; finish gate; planner API/UI/CLI trace.
3. **P0 Prompts/playbooks retrieval (D4, D10, D11):** v5 role prompts all 17; full playbook content retrieval with token budget and loaded-state traceability; skill load ledger; 12 new meaningful playbooks (38 total) and cross-playbook bundles; prompt evaluation aggregation + evaluation harness.
4. **P0 Hunting & external tools (D12, D13):** strengthen XSS/SQLi/NoSQL/SSRF/stateful tests; add mass_assignment, idor_scan, tenant/session comparison; install real nuclei/httpx/subfinder/katana/ffuf (and semgrep if feasible) and verify actual execution against lab with scope enforcement.
5. **P0 Chains & impact (D6, D7):** graph-based relation engine with asset/auth/flow/parameter signals, multi-step paths, ranking/rationale, complete-sequence evidence verification; multiple ranked impact hypotheses; demonstrated-only severity upgrade action.
6. **P1 Chat intelligence (D8):** structured intent/entity/planning engine with multi-intent, conversation context resolution, missing-coverage query, specialist/bundle routing, policy/scope authoritative handling.
7. **P1 Benchmarks & comparisons (D14):** expanded ~24-class deterministic lab, blind held-out evaluation dataset, negative controls/decoys/prompt injection/multi-step chain/impact labs, automated real-app benchmark runner using Docker for Juice Shop/crAPI/WebGoat/OWASP Benchmark where feasible, confidence intervals, separate datasets, honest ARTEX/Strix comparison protocol/results (no fabricated scores).
8. **P1 Engineering/release (D15–D18):** schema v5 migration + v3/v4 fixture upgrade test, planner lease recovery test, provider outage/browser crash/large evidence tests, model evaluation/fallback, Windows/Wine test using available wine64/win Node, GitHub CI attempt/honest status, release check.
9. **P2 UI & docs (preserve Carbon & Signal):** planner rationale/leases/replan history, validator triage/FP intelligence, chain ranking, prompt evaluation/playbook loads, Chat central; update docs/devlog/benchmarks/audit.

## 5. Explicit non-claims

- No live TokenRouter/LLM provider key is present in the environment at audit time; real-LLM performance will not be claimed unless actually executed.
- GitHub OAuth token lacks `workflow` scope at audit time; hosted CI cannot be claimed unless a workflow is actually uploaded and executed.
- Deterministic synthetic lab rates are not real-model discovery rates.
