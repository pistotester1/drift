> **Historical note:** this document records the v5 development iteration whose product label was 5.0.0 at the time. The subsequent controlled pre-1.0 line starts at 0.1.0 with the same database schema v5; see `docs/VERSIONING.md` and `docs/CHANGELOG.md`.

# DRIFT v5 — Unified Autonomous Security Research Platform — Dev Log & Completion Checklist

Branch: `v5-unified-intelligence` (based on v4 `main` @ `bc73631`). This is the persistent engineering log and acceptance checklist for the v5 upgrade. Every checked item was implemented and exercised in this workspace; unverified or environment-blocked items are marked explicitly and never claimed as complete.

## 1. Deep audit before development

- [x] Reproduced and reviewed `docs/AUDIT_V4.md` limitations against the v4 codebase.
- [x] Inspected real defects across planner, hunting engine, validation lifecycle, prompts/playbooks, chains/impact, Chat-to-Hunt, adapters, UI and tests.
- [x] Wrote `docs/AUDIT_V5.md` with confirmed defects, architectural findings and prioritized remediation mapped to the v5 requirements.
- [x] Studied ARTEX and Strix reference architectures in `/var/tmp/research/{ARTEX,strix}` for planning/exploration graph, worker leases, dedupe/closed-hypothesis discipline, coverage frontier, root/child agent graph, full skill loading, counterevidence and reporting architecture. No ARTEX/Strix code or proprietary prompts were copied.

## 2. Continuous intelligent planner

- [x] Persistent graph primitives: goals, hypotheses, intents/work items, facts via memory/exploration; dependency edges.
- [x] Event-driven `PlannerService.planCycle` with trigger handling (`new_endpoint`, `new_asset`, `candidate_created`, `validator_triage`, `finding_verified`, `specialist_report`, `chain_discovered`, `hypothesis_falsified`, `coverage_gap`, manual/replan).
- [x] Multi-signal expected-value scoring with explicit rationale (priority, high-value surface, hypothesis kind, technology match, collab signal, attempt penalty, duplicate/near-candidate penalty, prereq blockers, turn-budget awareness, identity availability, expected impact, novelty, confidence, cost).
- [x] Deduplication of open directions; closed hypotheses require a close reason and cannot be re-added without new evidence + reopen reason.
- [x] Worker leases (`claim`/`heartbeat`/`complete`/`fail`) with random claim tokens, lease expiry, bounded retries (`attempts`/`max_attempts`) and stale-lease recovery.
- [x] Hybrid reasoning: deterministic planner for all tasks; specialized planner-model cycle (`plannerUseLlm`) updates goals/hypotheses/frontier before deterministic selection on autonomous tasks.
- [x] Bounded parallel specialist dispatch (`maxParallelSpecialists`, default 2, hard cap 4 via dispatch and API 1–6), claim/heartbeat/completion/failure handling.
- [x] Replanning across lifecycle; planner cycle ledger (`planner_cycles`) with mode/model/prompt/tokens/cost/duration/decisions/selected/scores; API + CLI + UI rationale/lease/cycle history.
- [x] `drift_finish` gate blocks premature completion when a high-value actionable frontier remains unless the agent explicitly acknowledges unresolved work.
- [x] Settings defaults/API/CLI: `plannerUseLlm`, `plannerMaxCycles`, `maxParallelSpecialists`, `promptTokenBudget`, `validatorMandatory`.

## 3. Prompts and playbooks

- [x] Kept dual prompt architecture: shared global core + 17 versioned role prompts; core upgraded to `core-2026.12-v5.1`; every role enhanced with v5 methodology/knowledge/evidence/quality/completion/default-skill guidance (`src/server/agent/prompting/enhancements.ts`).
- [x] Rewritten composer: type-safe composition with full playbook content, hash/score/reasons, token accounting per section, token-budget trimming with explicit `sectionsTrimmed`, loaded vs recommended-but-NOT-loaded playbook lists, planner context, validator plan (untrusted suggestion for verifier/retester), false-positive intelligence lessons and dynamic model/engagement context.
- [x] Expanded playbook library from 26 to **38** structured playbooks; all retain required methodology sections and resolved related links.
- [x] Catalog metadata/scoring upgraded; cross-methodology playbook bundles (`recommendPlaybookBundles`); token-budget-aware `retrievePlaybooks` returning actual full/truncated content under budget and explicit omitted reasons.
- [x] Prompt traceability persisted with `loadedPlaybooks`, `unloadedPlaybooks`, sections/tokens/trimming, planner/FP context and model; playbook load ledger `playbook_loads` records both prompt-injected retrieved playbooks and explicit `drift_skill` loads with hash/bytes/role/session.
- [x] `PromptEvaluationService`: deterministic rubric v5 over rendered prompt content/context, per-role summaries, lowest prompts, rubric A/B + observed outcome telemetry; API (`/api/prompts/evaluation`, `/api/prompts/ab`, `/api/playbooks`, `/api/playbook-loads`), CLI (`drift prompts eval|ab`, `drift playbooks`) and UI integration.
- [x] Live prompt A/B and live model quality measurement not fabricated: harness + honest `liveLlmAbExecuted=false` status; blocked by missing provider API key.

## 4. Hunting, auth/authz/business logic/stateful/race/browser validation

- [x] Fixed hunting engine defects: SQLi error signature must be absent from all baselines; removed duplicate/dead SQLi check path and unsafe time-based payload; NoSQL operator JSON structured payload support; SQLITE_ERROR detection; XSS raw executable context requirement with encoded reflection rejection.
- [x] Added deterministic actions `mass_assignment` (privileged over-posting with response/read-back validation and negative control), `idor_scan` (owner baseline vs alternate objects, sensitive content comparison, not status-only), and `session_compare` / `tenant_compare` (session/tenant identity comparison over endpoints).
- [x] Extension tool schemas/descriptions updated (`drift_test`, `drift_planner`, `drift_chain`, `drift_impact`, `drift_validate`, `drift_skill`, role allowlists).
- [x] Installed and verified real external binaries in environment: ProjectDiscovery **nuclei v3.11.1**, **httpx v1.13.1**, **subfinder v2.17.0**, **katana v1.9.0**, **ffuf v2.3.0** and **semgrep 1.190.0**; nuclei-templates downloaded locally for operator-configured use.
- [x] Fixed real-binary incompatibilities discovered during verification: httpx concurrency flag `-t` (replacing removed `-c`), Python `httpx` CLI name collision guard, semgrep system-install so sanitized HOME env can import module.
- [x] Verified real scoped execution through confined adapters: httpx, nuclei (local benign template), ffuf, katana, semgrep on local labs / OWASP Juice Shop; raw artifact/ledger/scope filtering asserted in `tests/v5-resilience-tools.test.ts` and v5 benchmark.
- [x] Browser scope/proxy/role isolation retained; recovery after browser context close/relaunch tested.

## 5. Validation, evidence, triage and false-positive intelligence

- [x] Mandatory validator triage stage wired into default assessment lifecycle before verifier; validator prompt recorded, single decision, `proceed` requires concrete validation plan, `reject`/`needs_evidence` exclude candidates before verifier; missing decision marks candidate inconclusive honestly.
- [x] Triage decision/plan persisted on finding and lifecycle events; validation plan passed as untrusted guidance to verifier/retester prompts and collaboration.
- [x] `QualityGateService` requires `triageDecision=proceed`; deterministic verification evidence validator checks: evidence IDs exist, belong to task, captured by verifier role **and** this session, postdate finding, do not reuse assessment evidence; recomputed hashes; meaningful negative control/impact/security relevance/reproduction; vulnerability-specific evidence rules (XSS raw executable vs encoded, SQLi/NoSQLi differential/error, SSRF callback, injection/file signatures, authz sensitive/action comparison, CSRF/business/race state reasoning).
- [x] Deterministic retest evidence validator: fresh retest-owned session/task evidence, postdates finding and retest attempt, no reuse of assessment/verifier evidence, class-specific consistency; automatic promotion retest remains mandatory.
- [x] Evidence integrity recomputation API/validation helpers.
- [x] `FalsePositiveIntelligenceService`: 10 curated traceable internal patterns (encoded reflection, status-only authz, hygiene-only, missing controls, provenance, retest-fixed, duplicate root cause, policy/scope, weak impact, validator triage) + lifecycle outcomes; API `/api/false-positive-intelligence`; role/category lessons injected into prompts; benchmark/docs verify count and lesson quality.
- [x] Demonstrated-impact-only severity upgrade: `ImpactEngine.applyDemonstratedUpgrade` requires completed `demonstrated` assessment with fresh evidence, demonstrated impact and advisory severity higher than current; hypothetical/not_demonstrated never upgrades; gateway tool action and REST endpoint `POST /api/impact-assessments/:id/apply-upgrade`; UI action.

## 6. Advanced chains and impact

- [x] Replaced fixed two-finding rules with application/trust/asset/identity/flow relation graph (`findingRelationshipGraph`: shared origin/endpoint/related application area/parameter + 9 directional vulnerability-class relations).
- [x] Multi-step path composition (up to 3 components, distinct category transitions, same-host constraint), ranked candidates with score/rationale/relations, deterministic dedupe, graph edges with relation class/rationale/weight.
- [x] Verified chain requires complete-sequence fresh proof: fresh session traffic/artifacts covering each step (component/step count), fresh role/session ownership, combined impact, medium/high confidence, reasoning/prereq; single-shot verdict; rejected/inconclusive honest outcomes.
- [x] Multiple ranked impact hypotheses per promoted finding with rationale/rank score; dedupe; tested path/demonstrated impact/limitations/evidence; demonstrated-only severity upgrade separate from advisory record.

## 7. Chat as primary entry point

- [x] `ChatIntentEngine`: structured multi-intent classification (start/authorize/status/coverage/retest/chain/pause/resume/stop/cancel/restart/steer/help), sentence/clause segmentation, confidence/reason, entity extraction (URLs/hosts/IPs, finding/chain/task IDs, specialist, skill bundle, autonomy/profile/state-change flags, scope includes/excludes, focus phrase).
- [x] Context resolution: linked task/target/findings, “that finding”/last finding, “there”/previous target, pending authorization target, multi-turn pending flow.
- [x] Conversation/target isolation: mismatch refuses retargeting existing engagement, no cross-conversation memory/policy/task leakage, requires explicit new conversation for different origin.
- [x] Task plan generation beyond regex; specialist assignment + playbook bundles; multi-intent execution (e.g. start + focus, focus + remaining coverage); remaining-coverage explanations using coverage ledger, gaps, actionable frontier, graph state and limitations.
- [x] Safe authoritative policy/scope parsing and discovery preserved (401 tests); manual policy requires explicit authorization text; chat responses report honest policy/citation state; no active task without reliable authorization.

## 8. Benchmarks, comparison and test coverage

- [x] v4 36-scenario/18-class benchmark retained and re-run under v5 code; v5 adds 12 development scenarios (new actions + difficult negatives) and 24 blind held-out scenarios/12 classes with unseen paths/parameter names and matched negatives; combined deterministic coverage 72 scenarios / 19 classes across reports.
- [x] Separate datasets: baselineV4, deterministicV5, blindHeldout, v5Assurance, v5AutonomousPipeline, scriptedMockLlm, liveLlm (honest status), realApps (OWASP Juice Shop Docker + real httpx/nuclei adapters), competitorComparison (protocol/static only, no fabricated scores); Wilson 95% CIs throughout; no 99% claim.
- [x] Real OWASP Juice Shop v20.5.0 container executed safely: recon, safe hunting probes, sqli candidate lead, real httpx/nuclei adapter runs; documented honestly as execution reliability/evidence capture, not full real-app ground truth.
- [x] `docs/COMPARISON_V5.md`: honest ARTEX/Strix comparison protocol + static architecture comparison; zero invented competitor measurements; explicitly notes no live competitor benchmark executed.
- [x] v5 tests added/updated for planner, mandatory validator, evidence gate, FP intelligence, chains/impacts, prompts/playbooks/eval, chat NLU/integration, DB migration v3/v4→v5, real external binaries, provider outage, browser recovery, large evidence, CLI parity, benchmark, UI.
- [x] Windows/Wine runtime validation: executed `tests/windows-wine.test.js` under `/usr/lib/wine/wine64` + Windows Node `/var/tmp/win/node-v22.23.3-win-x64/node.exe` with prefix `/var/tmp/win/prefix` (see TEST_REPORT.md for result).
- [ ] Live TokenRouter/real-model benchmark and live prompt A/B — **blocked**: no `TOKENROUTER_API_KEY`/provider key in environment; optional test skips cleanly, no live metrics claimed.
- [ ] Hosted GitHub Actions execution — **blocked**: token scopes lack `workflow`; workflow file present locally/docs, push/API attempt and actual status documented honestly.

## 9. Engineering, migration, UI, docs and release

- [x] Clean build/typecheck; package version 5.0.0.
- [x] Schema v5 migration is idempotent from both simulated v3 and v4 fixtures; preserves existing data and creates v5 tables/columns.
- [x] Carbon & Signal identity preserved; UI additions: planner cycles/rationale/leases + close/retry info in task Exploration, playbook load ledger in Prompts tab, prompt evaluation/playbook trace in Prompt system, chain rank/rationale/relationship path, impact rank/rationale + demonstrated-only apply-upgrade button, 38 playbooks link.
- [x] README, ARCHITECTURE, API, CLI, USER_GUIDE, SECURITY, FEATURE_MATRIX, TESTING, TEST_REPORT, THIRD_PARTY_NOTICES, CI example, DEVLOG, BENCHMARK_V5, COMPARISON_V5, V5_RESEARCH_MATRIX updated.
- [x] Commit(s) on `v5-unified-intelligence` and push/verify remote; merge/update `main` (depending on branch strategy) and report exact commit/remote status honestly.


## 10. Final delivery verification (2026-12-21)

- **Typecheck/build:** `npm run typecheck` passed (server + web); `npm run build` passed.
- **Full Linux test suite:** `npm test` → **92 tests · 90 passed · 0 failed · 2 skipped** (default skips: `tokenrouter-live` missing provider key, `windows-wine` env-gated).
- **Windows/Wine validation:** separately executed `tests/windows-wine.test.js` with real win32 Node v22.23.3 + `/usr/lib/wine/wine64` + prefix `/var/tmp/win/prefix` → **PASS** (1 test, ~150.5s, 0 failed).
- **Dashboard E2E:** 3 flows passed with zero console/page/HTTP errors; 33 screenshots refreshed in `docs/screenshots/`.
- **Benchmark:** `node scripts/benchmark-v5.mjs --repeats 1 --real-apps --out docs/BENCHMARK_V5.json` → combined 72 scenarios / 19 classes (v4 36/18 + v5 dev 12 + blind held-out 24/12); dev 6 TP/0 FP/6 TN/0 FN; blind 12 TP/0 FP/12 TN/0 FN; v5 assurance all true; autonomous mock pipeline completed (planner hybrid, 2 dispatches, 2 validator triages, prompt eval 98, 75 playbook loads/10 unique); real OWASP Juice Shop v20.5.0 11/11 safe tools + httpx/nuclei adapters (36 traffic, 2 leads); live LLM **not executed**; competitor comparison **not executed**.
- **External binaries:** nuclei v3.11.1, httpx v1.13.1, subfinder v2.17.0, katana v1.9.0, ffuf v2.3.0, semgrep 1.190.0 installed and exercised through confined adapters (real scoped execution test passed).
- **GitHub delivery:** commit `9d24cc0` pushed to `main` and `v5-unified-intelligence` at https://github.com/pistotester1/drift (remote refs verified via `git ls-remote`). Local `.github/workflows/ci.yml` and tracked `docs/ci-example.yml` updated for v5; hosted workflow push was rejected by GitHub (`refusing to allow an OAuth App to create or update workflow .github/workflows/ci.yml without workflow scope`) and no hosted Actions run occurred. The workflow file remains locally present/untracked; hosted CI is honestly reported as not executed.
- **Environment-blocked:** live TokenRouter/live-model benchmark and live prompt A/B (no provider key); hosted Actions (token missing `workflow` scope); competitor live benchmark (no runtime/API-key protocol execution). No fabricated metrics or competitor scores were recorded.
