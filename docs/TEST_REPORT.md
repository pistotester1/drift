# DRIFT Test Report — current pre-1.0 line (0.1.2 Milestone C) with historical records

Date: 2026-12-21. Host: Linux sandbox (x64), Node.js v22.23.3, system Chromium via Playwright, Docker daemon, optional external binaries installed.

> **Versioning note:** product version is **0.1.2** under the controlled pre-1.0 policy (`docs/VERSIONING.md`); database schema remains **5**. The v5.0.0 section below is retained as historical baseline test evidence; Milestones A (0.1.0), B (0.1.1) and C (0.1.2) results are recorded below and in `docs/CHANGELOG.md`. Tests run against local ephemeral authorized labs, deterministic scripted mock LLM endpoints (pipeline plumbing only), and local Docker OWASP Juice Shop when requested; no external target is contacted and no provider key is stored in the repository.

## 0.1.2 Milestone C — relationship-grounded chains, per-step proof, context-aware impact & upgrade validation

- Typecheck + build: PASS (`npm run typecheck`, `npm run build`).
- Full Linux suite (`npm test`, final code): **106 tests · 104 passed · 0 failed · 2 skipped** (skips: env-gated Wine and key-gated TokenRouter live test). No assertions weakened/skipped to hide failures.
- New `tests/chains-impact-0_1_2.test.ts` (4 tests):
  1. Relationship-grounded chain proposals: cross-host IdP/API grounded by shared registrable domain + credential context; cross-domain asset-graph edge (`trusts-issuer`) grounding; explicit cross-host URL reference grounding; shared object/workflow/role-tenant context grounding; rejection of category-compatible unrelated cross-host pairing; exact rejected-path pruning and counterevidence penalty on overlapping longer path.
  2. Per-step fresh chain proof: partial coverage, duplicate same-step evidence (wrong second step), wrong method, reverse chronological order all rejected; valid GET→POST fresh chain-analyst traffic accepted and persisted with `step_coverage`/`step_traffic_ids`; verified artifact bytes matching method/URL also accepted by deterministic validator.
  3. Context-aware impact ranking: coverage identities, asset/knowledge roles/tenants, HttpOnly/CSP control penalties, workflow/state approval constraints, sensitive-data context, related verified findings rationale and descending ranking/idempotency.
  4. Demonstrated-only upgrade consistency: inapplicable escalation type, session mismatch, missing verification session, wrong evidence role, unrelated endpoint, weak status-only body, non-higher severity, hypothetical claim, short reasoning and pre-verification evidence rejected; fully consistent demonstrated assessment accepted and updates finding severity.
- Updated existing fixtures honestly for stricter per-step chain method requirements (v4 chain test POST step; mock chain analyst executes prompt step methods/URLs in order). Existing Milestone A/B and benchmark suites remain green.
- Windows/Wine re-run separately with real win32 Node v22.23.3 under Wine: **1 test passed, 0 failed, 0 skipped** (~73.9s). Hosted CI not rerun (token lacks workflow scope). Live TokenRouter tests not run (key-gated; no live metrics claimed for 0.1.2).

## 0.1.1 Milestone B — continuous planner, event triggers, recovery & parallel specialists

- Typecheck + build: PASS (`npm run typecheck`, `npm run build`).
- Full Linux suite (`npm test`, final code): **102 tests · 100 passed · 0 failed · 2 skipped** (skips: env-gated Wine and key-gated TokenRouter live test; no assertions weakened/skipped to hide failures). Full run duration recorded in tool log; dashboard E2E (3 browser flows) passed.
- New `tests/planner-0_1_1.test.ts` (3 tests):
  1. Planner proposal validation (unknown specialist, out-of-scope URL target, malformed priority/max_attempts), canonical-path/class-family semantic near-duplicate prevention (IDOR/BOLA paraphrase, `action=add`, closed-hypothesis paraphrase), max-attempt claim/dispatch rejection, per-session model proposal budget, derived confidence/novelty/cost scoring, unique-specialist batch selection, unseeded coverage-gap finish gate.
  2. Autonomous worker failure uses `failIntent` retry accounting: 2 attempts then terminal `failed`; events/status/retryable assertions; exhausted node not redispatched/claimable.
  3. Real bounded parallel specialist Pi sessions overlap in time, same-specialist concurrent delegates serialize, `plannerMaxCycles=1` caps loop/ledger, post-finish specialists can call tools/save findings, automatic triggers (`new_endpoint`, `candidate_created`, `specialist_report`) recorded.
- Updated existing tests to the new multi-cycle contract: autonomous dispatch test now asserts per-cycle bound, dispatch finalization, hybrid ledger `model`/`promptVersionId`/`tokensIn`/`tokensOut`, completion event; automatic chain test asserts automatic planner triggers; version assertions updated to 0.1.1.
- `tests/evidence-hardening.test.ts` and all Milestone A tests remain green.
- Windows/Wine re-run separately with real win32 Node v22.23.3 under Wine: **1 test passed, 0 failed, 0 skipped** (~74.3s). Hosted CI not rerun (token lacks workflow scope). Live TokenRouter tests not run (key-gated; no live metrics claimed for 0.1.1).

## 0.1.0 Milestone A — evidence/lifecycle hardening

- Typecheck + build: PASS.
- Added `tests/evidence-hardening.test.ts` (7 tests) proving rejection of reasoning-only SSRF/SQLi/authz/business-logic/CSRF/mass-assignment claims, encoded/inert/CSP-blocked XSS, response-echo-only mass assignment, status-only/single-request authorization, and requirement for actual artifact file byte hashing, provenance session/run ownership, freshness, non-reuse, class-specific validator plans and demonstrated-impact evidence.
- Updated mock validators/verifiers/retesters to capture paired fresh baseline/attack evidence (and persisted CSRF read-back); updated benchmark/lifecycle fixtures to satisfy strengthened deterministic gates honestly.
- Full Linux suite (`npm test` after `npm run typecheck`): **99 tests · 97 passed · 0 failed · 2 skipped** (default skips: `tokenrouter-live` missing API key at that moment, `windows-wine` env-gated). Typecheck PASS. No test assertions were weakened or skipped to hide failures; dashboard E2E 3 flows passed in the suite.

## Historical v5.0.0 summary (as delivered at commit 30a9e87)

## Summary

| Check | Result |
| --- | --- |
| TypeScript typecheck (`npm run typecheck`, server + web) | **PASS** |
| Clean build (`npm run build`: tsc + vite) | **PASS** |
| Full Linux suite (`npm test`: build + `node --test --test-concurrency=1 dist/tests/*.test.js`) | **PASS — 92 tests · 90 passed · 0 failed · 2 skipped** |
| Skipped in default suite | `tokenrouter-live` (requires `TOKENROUTER_API_KEY`; absent — live LLM not executed, no live metrics claimed), `windows-wine` (env-gated; **run separately and passed** below) |
| Windows/Wine runtime validation | **PASS** — real win32 Node v22.23.3 under `/usr/lib/wine/wine64`, prefix `/var/tmp/win/prefix`: 1 test passed (~150.5s), 0 failed |
| Dashboard E2E (Playwright, real dashboard/server/Pi/mock LLM) | **PASS** — 3 multi-stage flows, zero console/page/HTTP errors; 33 screenshots refreshed in `docs/screenshots/` (01–32 + 05b) |
| Reproducible v5 benchmark (`node scripts/benchmark-v5.mjs --repeats 1 --real-apps --out docs/BENCHMARK_V5.json`) | **PASS** — combined 72 scenarios / 19 classes; v5 dev 12: 6 TP/0 FP/6 TN/0 FN; blind held-out 24/12 classes: 12 TP/0 FP/12 TN/0 FN; v5 assurance all true; autonomous mock pipeline status completed (planner hybrid, 2 specialist dispatches, 2 mandatory validator triages, prompt eval avg 98, 75 playbook loads/10 unique); real Juice Shop 11/11 safe tools + httpx/nuclei adapters; live LLM **not executed**; competitor comparison **not executed** — see [BENCHMARK_V5.md](BENCHMARK_V5.md) |
| Real external binaries | **PASS** — nuclei v3.11.1, httpx v1.13.1, subfinder v2.17.0, katana v1.9.0, ffuf v2.3.0, semgrep 1.190.0 installed and verified; real scoped execution of httpx/nuclei/ffuf/katana/semgrep through confined adapters tested (artifacts + ledger + scope filtering) |
| Live TokenRouter | **Not executed** — `TOKENROUTER_API_KEY` absent; no live metrics claimed |
| Hosted GitHub Actions | **Not executed** — workflow file updated locally/docs; GitHub token lacks `workflow` scope (push/API attempt status recorded in DEVLOG/TEST_REPORT release notes) |

## v5 test suites (new/updated)

- **`tests/v5-core.test.ts`** (5 tests): continuous planner (goals/hypotheses/intents, dedupe, closed-hypothesis reopen rules, claim/heartbeat/lease recovery/retry/fail, trigger-driven replanning/cycles, finish gate); mandatory validator tool rules + quality gate requirement + deterministic verification/retest evidence validation + hash tamper detection + orchestrator reject path; advanced chains (relation graph, ranked multi-step paths, complete-sequence fresh proof gate), multiple ranked impacts and demonstrated-only severity upgrade API/tool; 38 playbooks/token-budget retrieval/omitted/trimming/bundles/v5 role enhancements/FP lessons/load ledger/prompt evaluation & A-B API; Chat NLU unit + multi-intent/steer/coverage/target-isolation integration.
- **`tests/v5-resilience-tools.test.ts`** (3 tests): real external binaries available + real confined execution (httpx/nuclei/ffuf/katana/semgrep) with artifacts/ledger; v3→v5 and v4→v5 DB fixture migration preserving data/creating tables+columns; provider outage failure preserving state, browser session close/relaunch recovery, bounded large-evidence capture with hashes.
- **`tests/v5-benchmark.test.ts`** (1 test, ~25–37s): v5 development 12, blind held-out 24/12 classes, v5 assurance, autonomous mock pipeline telemetry, explicit real-app executed-or-unavailable status, honest live LLM and competitor comparison status, limitations and confidence intervals.
- **Updated existing suites:** `v4-cli` adds `prompts eval`, `prompts ab`, `playbooks`, v5 settings; `v4-prompts` updated to 38 playbooks/core v5; `v4-lifecycle` helper records validator triage and v5 evidence timing; `v4-benchmark`/`helpers/benchmark-v4` updated to mandatory validator triage + v5 evidence checks and real deterministic class evidence; `v4-planner-chains-impact` accepts multiple impact hypotheses; `v3-adapters` mock binaries compatible with real binary guards; `v2-capabilities`/`cli`/`v3-api`/`v3-cli`/`v4-platform`/`dashboard` updated for version 5.0.0, 38 playbooks and v5 UI.

## Full test file coverage (92 tests)

Existing v1–v4 suites remain: `unit-core`, `unit-platform`, `api`, `gateway`, `browser-tools`, `v2-capabilities`, `v3-security`, `v3-hunting`, `v3-api`, `v3-browser`, `v3-adapters`, `v3-cli`, `v3-benchmark`, `v4-prompts`, `v4-lifecycle`, `v4-chat-policy`, `v4-planner-chains-impact`, `v4-platform`, `v4-cli`, `v4-benchmark`, `e2e-agents`, `e2e-lifecycle`, `cli`, `dashboard`, `windows-wine` (env-gated), `tokenrouter-live` (key-gated) plus new v5 suites above.

## Benchmark truthfulness notes

- Deterministic labs are synthetic and finite; Wilson 95% intervals are reported and no 99% claim is made.
- The blind held-out lab uses unseen paths/parameter names but remains synthetic, not a third-party benchmark.
- Scripted mock LLM results validate orchestration/planner/validator/prompt/playbook/cost plumbing — NOT model intelligence.
- Live LLM end-to-end and live prompt A/B were not executed because no provider API key was present; no live metrics are claimed.
- Real-app Juice Shop execution measures safe probe completion, traffic/evidence capture and real external adapters; it is not full app precision/recall.
- Competitor comparison (ARTEX/Strix) is protocol + static architecture comparison only; no scores invented.
- Windows/Wine validation is a compatibility-layer run, not native Windows hardware/hosted CI.
- Hosted GitHub Actions execution is blocked by GitHub token scope (`workflow` missing); workflow file is present locally and in `docs/ci-example.yml` and not claimed as executed.

## Evidence artifacts

- `docs/BENCHMARK_V5.json` (machine-readable datasets/CIs/scenarios/errors/limitations), `docs/BENCHMARK_V5.md`.
- `docs/COMPARISON_V5.md` (honest ARTEX/Strix protocol/static comparison), `docs/V5_RESEARCH_MATRIX.md`, `docs/V5_DEVLOG.md`, `docs/AUDIT_V5.md`.
- `docs/screenshots/` (33 real dashboard captures from updated v5 dashboard E2E).
