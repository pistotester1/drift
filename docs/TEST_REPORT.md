# DRIFT Test Report — current pre-1.0 line (0.9.2) with historical records

Date: 2026-12-22. Host: Linux sandbox (x64), Node.js v22.23.3, system Chromium via Playwright, Docker daemon, optional external binaries installed.

> **Versioning note:** product version is **0.9.2** under the controlled pre-1.0 policy (`docs/VERSIONING.md`); database schema is **11** (v5 through 0.3.1; v6 parameter-aware coverage in 0.3.2; v7 encrypted identities in 0.4.1; v8 HTTP OAST ledger + analysis cache in 0.5.0; unchanged through 0.6.0 with additive retest run ownership column in 0.6.1; consolidated additive v9 in 0.7.0 adds `oast_dns_tokens`/`oast_dns_queries`/`oast_dns_receipts`/`task_reachability` plus reserved `fp_discovered_patterns` for 0.8.0; unchanged in 0.7.1; additive v10 in 0.8.0 ensures/activates `fp_discovered_patterns` table/columns/indexes without rewriting released v9 history; unchanged in 0.8.1/0.9.0/0.9.1; additive/idempotent v11 in 0.9.2 adds targeted performance indexes only without rewriting released v9/v10 history). This remains a pre-1.0 release; no 1.0.0 stability claim is made. The v5.0.0 section below is retained as historical baseline test evidence; Milestones A (0.1.0), B (0.1.1), C (0.1.2), D (0.2.0), E (0.2.1), F (0.3.0) and later sections are recorded below and in `docs/CHANGELOG.md`. Tests run against local ephemeral authorized labs, deterministic scripted mock LLM endpoints (pipeline plumbing only), and local Docker OWASP Juice Shop when requested; no external target is contacted and no provider key is stored in the repository.

## 0.9.2 Real-world detection intelligence, agentic expansion & benchmark reliability (schema v11 additive)

- Audit/fixes: see `docs/AUDIT_0_9_2.md` (MCP session-binding redaction bug, repeatable blind-SQLi timing proof, SQLi auth-bypass + JSON baseline classification bug, inline-script/link discovery extraction bug, JSON business-logic tamper parsing bug, schema v11 indexes, CSRF coverage, MCP/SSE/stdio/cross-session/config-risk scenarios, FP privacy/poisoning/conflicts/impact/traceability, multi-app benchmark + live harness).
- Typecheck/build: PASS (`npm run typecheck`; `npm run build` server + Vite dashboard).
- New focused 0.9.2 regression suites (`benchmark-0_9_2`, `robustness-0_9_2` ×2, `live-benchmark-0_9_2`, `mcp-expanded-0_9_2` ×3, plus existing `mcp-trust-probe-0_9_1`, `fp-pattern-mining-0_8_0`): **9 tests · 9 passed · 0 failed** (~19.7s). Fixed the full-suite v3 migration fixture so it removes newer additive v11 indexes before simulating a pre-v11 database downgrade.
- Final full Linux suite at 0.9.2: **168 tests · 166 passed · 0 failed · 2 skipped** (Wine/Windows skipped by default; live TokenRouter skipped without env key), ~492s (`npm test`, includes server+web build). Earlier intermediate rerun had one transient scripted-mock `lean-orchestration` task-completion timeout; the final complete rerun passed all 168 tests cleanly (and focused rerun passed).
- Wine/win32 Node compatibility re-run at 0.9.2: **1 passed · 0 failed** (~124s).
- Benchmarks/live-model: deterministic 0.9.2 multi-app benchmark 2 rounds (TP=64/FP=0/TN=64/FN=0; held-out 4 TP/4 TN; verification agreement 128/128; stability 72/72; separate scripted orchestration layer promotion accuracy 1, false drafts blocked 2/2, OAST 3/3 verified); live-model DVWA replica (TP=2/FP=0/TN=7/FN=5, precision 1.0 CI 0.3424–1.0, recall 0.2857 CI 0.0822–0.6411; 8 calls, 26,372 tokens); live-model real Juice Shop Docker (TP=1/FP=0/TN=4/FN=3, precision 1.0 CI 0.2065–1.0, recall 0.25 CI 0.0456–0.6994; 6 calls, 19,159 tokens); actual billed cost null, free-tier estimate $0; 0 provider failures/scope violations. See `docs/BENCHMARK_0_9_2.md`.
- NOT EXECUTED / environment-limited: hosted GitHub Actions execution — workflow `.github/workflows/ci.yml` updated and synced with `docs/ci-example.yml`, but pushing the workflow file was rejected (`refusing to allow an OAuth App to create or update workflow .github/workflows/ci.yml without workflow scope`); `.github/` left untracked, workflow commit rolled back; real third-party MCP/agentic systems; MCP WebSocket transport; live multi-model comparison (only one free provider model available); third-party competitor scans.
- Executed benchmark artifacts: `docs/benchmarks/0_9_2/deterministic-benchmark.{json,md}` (deterministic 2 rounds: 64 TP/64 TN/0 FP/0 FN; held-out 4 TP/4 TN; verification agreement 128/128; stability 72/72; separate scripted orchestration promotion accuracy 1, 2/2 false drafts blocked, OAST 3/3 verified) and live-model artifacts `docs/benchmarks/0_9_2/live-model-dvwa.{json,md}` (TP=2/FP=0/TN=7/FN=5, precision 1, recall 0.2857, 8 model calls, 26,372 tokens) and `docs/benchmarks/0_9_2/live-model-juice-shop.{json,md}` (TP=1/FP=0/TN=4/FN=3, precision 1, recall 0.25, 6 model calls, 19,159 tokens) using the single available free TokenRouter model via protocol-guided JSON actions with real targets/evidence; actual billed cost null, free-tier estimate 0. See `docs/BENCHMARK_0_9_2.md` for configs/limitations.

## 0.9.1 MCP / agentic trust-boundary testing (schema v10 unchanged)

- Typecheck: PASS (`npm run typecheck`); server/dashboard build PASS (`npm run build` / `npm run build:web`).
- New `tests/mcp-trust-probe-0_9_1.test.ts` (1 test, local HTTP synthetic MCP/agentic labs vulnerable/hardened/harmless): recon `mcp_discover` detects `/mcp` + `.well-known/mcp` manifest/tools via bounded GET-only requests; non-MCP endpoint refusal sends zero requests; manifest rug-pull positive JSON-RPC/HTTP + analyzer/category pass + same server/session/run binding + time interval, hardened stable negative, harmless version/docs-only negative, single/no-interval/cross-run/cross-session rejected; confused-deputy chain vulnerable low-priv positive with actual unauthorized marker/chaining link/control clean, hardened tenant enforcement negative, authorized admin chain rejected (control marker), single-call/missing-control/reflection/cross-run rejected, missing config inconclusive; prompt-injection-via-tool-output vulnerable positive actual unexpected `export_secret(marker)` follow-up + analyzer/category pass + lab exported marker recorded, hardened negative with zero forbidden exports, benign control no follow-up, malicious-text-only/failed-follow-up/authorized-follow-up/missing-control/cross-session rejected, missing config inconclusive; broad dispatcher delegates dedicated analyzers; stale assessment manifest traffic fails deterministic verifier provenance+vulnerability-specific checks and fresh verifier probe passes deterministic validation.
- Docs: new `docs/MCP_TRUST_BOUNDARY_0_9_1.md` limitations-first (manifest change ≠ exploitability, authorization ≠ confused-deputy impact, controlled injection ≠ universal detection, synthetic lab ≠ real-world coverage, observable tool calls ≠ hidden reasoning), supported protocols, evidence contracts and test coverage; updated README/changelog/versioning/API/CLI/feature matrix/security/architecture/CI mirror.
- Final full Linux suite at 0.9.1: **161 tests · 159 passed · 0 failed · 2 skipped** (Wine/Windows skipped by default; live TokenRouter skipped without env key), ~449s (`npm test`, includes server+web build).
- Wine/win32 Node compatibility re-run at 0.9.1: **1 passed · 0 failed** (~205s).
- NOT EXECUTED / environment-limited: real third-party MCP servers/agentic targets, SSE/stdio/WebSocket transports, universal prompt-injection detection/hidden reasoning, live LLM benchmark (provider credentials unavailable), hosted GitHub Actions (token lacks `workflow` scope).


## 0.9.0 Live-LLM end-to-end benchmark setup/harness and frozen ground truth (schema v10 unchanged)

- Typecheck: PASS (`npm run typecheck`); server/dashboard build PASS (`npm run build` / `npm run build:web`).
- New `tests/live-benchmark-0_9_0.test.ts` (1 test, no credentials/Docker/network required): frozen `docs/JUICE_SHOP_GROUND_TRUTH_0_9_0.json` schema/hash (605ed8fe…)/included=4/excluded>=10/negative-controls=4/protocol/fairness/tamper+unfrozen+underspecified rejection; env-only config/key-source/timeout clamp; deterministic cost-conscious model selection (free/tool-compatible/price/context) and mocked `/models` resolution/explicit/no-key/error paths; scoring origin+method+path+category matching with one-to-one GT dedupe, duplicate/excluded/negative-control FPs, origin/method rejection, Wilson 95% CIs, empty-prediction null precision; missing-credential NOT EXECUTED with zero network/Docker calls and null metrics/tokens/cost/latency; `--live-model` omitted NOT EXECUTED; key-present container-unavailable path; secret redaction.
- Executed `node scripts/benchmark-0_9.mjs --live-model --out docs/BENCHMARK_0_9_0.json` in this environment: **NOT EXECUTED — provider credentials unavailable** (no `TOKENROUTER_API_KEY`/`DRIFT_LLM_KEY` present); `docs/BENCHMARK_0_9_0.{json,md}` record null metrics/tokens/cost/latency and zero fabricated values. No local Docker Juice Shop live run or external provider calls were made.
- Final full Linux suite at 0.9.0: **160 tests · 158 passed · 0 failed · 2 skipped** (Wine/Windows skipped by default; live TokenRouter skipped without env key), ~442s (`npm test`, includes server+web build).
- Wine/win32 Node compatibility re-run at 0.9.0: **1 passed · 0 failed** (~102s).
- NOT EXECUTED / environment-limited: live LLM end-to-end Juice Shop benchmark and all live-model precision/recall/FPR/FNR/cost/latency/token claims (provider credentials unavailable); actual Docker Juice Shop live run (image not required for missing-credential path); hosted GitHub Actions (token lacks `workflow` scope); scripted-mock benchmarks remain separate artifacts and are not live-model results.


## 0.8.1 Role audit, telemetry and opt-in lean orchestration (schema v10 unchanged)

- Typecheck: PASS (`npm run typecheck`); server/dashboard build PASS (`npm run build` / `npm run build:web`).
- New `tests/lean-orchestration-0_8_1.test.ts` (1 test): 17-role audit invariants/lean slots<=4/base token estimates; settings default full/validation/API+CLI opt-in; `/api/roles/telemetry` measured ledger aggregation + 404 + CLI; `/api/roles/audit`; deterministic triage direct checks (needs_evidence without machine evidence, proceed with valid traffic/control plan, reject out-of-scope); full default benchmark parity (3 targets, 3 TP/0 FP/0 FN, 2/2 false drafts blocked, full invokes validator LLM); lean benchmark parity (same fixed scenario, precision/recall equal 1/1, 3 TP/0 FP/0 FN, 2/2 false drafts blocked, OAST 3/3 verified, isolation PASS, no validator/planner/chain/impact LLM roles, fewer calls/runs/input/output tokens).
- Executed `scripts/benchmark-0_8_1.mjs` generated `docs/BENCHMARK_0_8_1.{json,md}`: scripted-mock accounting full 123 calls/25 runs/27,300 in/3,075 out/5,345 ms vs lean 80 calls/13 runs/19,140 in/2,000 out/2,526 ms, deterministic residual 231 ms vs 118 ms; explicitly not live-model cost/intelligence.
- Final full Linux suite at 0.8.1: **159 tests · 157 passed · 0 failed · 2 skipped** (Wine/Windows skipped by default; live TokenRouter skipped without env key), ~467s (`npm test`, includes server+web build).
- Wine/win32 Node compatibility re-run at 0.8.1: **1 passed · 0 failed** (~88s).
- NOT EXECUTED / limitations: live-model full-vs-lean cost/token measurement (scripted-mock accounting only; no live cost reduction claimed); specialist delegation cost not exercised in fixed benchmark scenario; small n=3 local labs; hosted GitHub Actions remains unexecuted (token lacks `workflow` scope).


## 0.8.0 False-positive pattern mining and human-confirmed learning loop (schema v10)

- Typecheck: PASS (`npm run typecheck`); server/dashboard build PASS (`npm run build` / `npm run build:web`).
- New `tests/fp-pattern-mining-0_8_0.test.ts` (1 test): shared noise normalization/tokenization/ngram/Jaccard checks; schema v10 additive migration table/column verification; two-project/two-task synthetic corpus with two eligible recurring clusters (6 members/2 tasks and 5 members/2 tasks), single-task 6-member fluke suppressed, curated encoded-reflection cluster excluded with diagnostics; pending candidates not in lessons; CLI `fp mine|confirm|dismiss|discovered` and API `GET /api/fp/mine|discovered|confirm|dismiss` parity; final review conflict 409/unknown 404/idempotence; confirmed lesson tagged `[discovered]`, curated tagged `[curated]`, dismissed auditable/excluded; repeated mining `created=0`, statuses/provenance preserved, no duplicate rows.
- Shared normalization regression: SQLi/evidence suites, `v5-core`, CLI/API existing suites re-run (final full suite below).
- Final full Linux suite at 0.8.0: **158 tests · 156 passed · 0 failed · 2 skipped** (Wine/Windows skipped by default; live TokenRouter skipped without env key), ~432s (`npm test`, includes server+web build).
- Wine/win32 Node compatibility re-run at 0.8.0: **1 passed · 0 failed** (~90s).
- NOT EXECUTED / limitations: real-world corpus for measured FP reduction (synthetic lab corpus only; clustering quality depends on corpus size and wording; small historical datasets may yield no discoveries by design; thresholds affect precision/recall; human review remains mandatory); live LLM/full real-app/competitor benchmarks and hosted GitHub Actions remain not executed (token lacks `workflow` scope).


## 0.7.1 Five deterministic vulnerability classes (schema v9 unchanged)

- Typecheck: PASS (`npm run typecheck`); server/dashboard build PASS (`npm run build` / `npm run build:web`).
- Five new dedicated test files (1 top-level test each, real local labs):
  - `tests/xxe-0_7_1.test.ts`: local XML lab positive (in-band `/etc/passwd`/`win.ini`, HTTP OAST callback, DNS OAST query, clean baseline controls, signed channel-separated receipts), hardened parser/DOCTYPE-error negative, ambiguous/incomplete/cross-channel/reflection/unsigned-receipt/parser-only edges, stale assessment evidence rejection and fresh verifier deterministic validation.
  - `tests/smuggling-0_7_1.test.ts`: real raw-socket CL.TE/TE.CL local labs — unsolicited second canary response positive (`doubleResponseProof`, 9 fresh connections), timing-only positive (>=3 repeats), hardened single-400 negative, raw persistent-connection parser sanity, single-anomaly/<3-repeat/canary-reflection/control-contamination/missing-header edges, stale assessment rejection and fresh verifier proof.
  - `tests/deserialization-0_7_1.test.ts`: detection-first zero-request test asserted via lab request counter/traffic rows, local PHP-serialized lab positive timing + real HTTP callback + UDP DNS query + channel-separated signed receipts, timing-only positive, hardened stack-trace-only negative, format detection/threshold/single-anomaly edges, stale assessment rejection and fresh verifier deterministic validation.
  - `tests/dom-xss-0_7_1.test.ts`: real Playwright Chromium local lab across query/fragment/postMessage/localStorage/referrer positive pages, hardened textContent page negative across all sources, real network callback traffic with unique marker, browser artifact kind/schema/baseline/execution checks, static/reflection/fabricated/dirty-baseline/network-without-traffic edges, stale assessment artifact rejection and fresh verifier artifact validation (new marker, verifier-owned artifact).
  - `tests/subdomain-takeover-0_7_1.test.ts`: static fingerprint table/suffix/dot-boundary/regex/provider-signature matching, helper no-CNAME/no-provider no-fetch behavior, positive local HTTP lab GitHub Pages and distinct Heroku proofs with fresh no-cache GET and proof artifacts, generic-404/403/wrong-provider/claimed/empty negatives, scope-violation block before fetch, ambiguous analyzer cases, stale assessment proof rejection and fresh verifier recon deterministic validation.
- Shared regression fix: `v5-core.test.ts` prompt token-budget test adjusted role playbook text compactness to respect tight budget (no test weakening); `evidence-validation.ts` now excludes stale/non-fresh role artifacts from class-specific analyzer content while still verifying hash/OAST/provenance. Focused regressions passed: new 5 files, `xxe-0_7_1`, `evidence-integrity-0_3_1`, `evidence-hardening`, `oast-dns-0_7_0`, `hardening-0_6_1`, `v5-core`, `v3-hunting`, `oast-blind-0_5_0`.
- Final full Linux suite at 0.7.1: **157 tests · 155 passed · 0 failed · 2 skipped** (Wine/Windows skipped by default; live TokenRouter skipped without env key), ~430s (`npm test`, includes server+web build). Final focused rerun after regex assertion update: `tests/benchmark-0_3.test.ts` + `tests/multi-target-benchmark-0_6_0.test.ts` 5/5 passed.
- Wine/win32 Node compatibility re-run at 0.7.1: **1 passed · 0 failed** (~66s).
- NOT EXECUTED / environment-limited: real external provider endpoints/CNAME DNS resolution, shared proxy/load-balancer infrastructure, real external OAST tunnels/public DNS delegation, real production Java/.NET/PHP endpoints, external callback receivers, live LLM/full real-app/competitor benchmarks, hosted GitHub Actions (token lacks `workflow` scope; `.github/` untracked and `docs/ci-example.yml` kept in sync).


## 0.7.0 OAST reachability automation, DNS collaborator & channel-separated receipts (schema v9)

- Typecheck: PASS (`npm run typecheck`); server/dashboard build PASS (`npm run build` / `npm run build:web`).
- New `tests/oast-dns-0_7_0.test.ts` (4 tests, ~8s):
  1. DNS collaborator & proof contracts: fresh schema v9 tables/idempotent migrate, v8->v9 upgrade/recreation preserving HTTP OAST data; settings validation/normalization; DNS token/FQDN/TTL/responder allocation via tool/API/CLI; real UDP A fixed-IP answer + AAAA/TXT qtype/sourceIp/resolvedIp/rcode logging; malformed/oversized/response-flag resilience; unknown/revoked/expired NXDOMAIN with no log; signed DNS receipt create/verify parity; tamper/signed-field/artifact-substitution/ledger-query/token-metadata/forged/cross-channel/cross-task/replay rejection; channel-separated deterministic validation + analyzer rejection both directions; separate authenticity checks; API/CLI parity and settings flags.
  2. `drift_test oast_probe` channels `http`/`dns`/`both`: baseline/attack controls, DNS channel with `{{DNS_FQDN}}`, `nslookup`/`dig` `{{DNS_LOOKUP}}` primitives, honest inconclusive negative controls, default HTTP backward compatibility, both-channel HTTP+DNS hit and separate receipts, invalid channel/DNS placeholder without DNS channel rejection.
  3. Tunnel provisioner fallback/cleanup/report: cloudflared present fixed argv + trycloudflare URL + callback base + stop kills child; failing cloudflared -> ngrok with `NGROK_AUTHTOKEN` env-only/no secret leak + cleanup; absent + manual `oastPublicUrl` configured fallback; `oastAutoTunnel=false` no-spawn; ngrok token with missing binary honest reason; cloudflared timeout kills child and falls back with explicit reason; neither available/manual -> `capability_degraded` task+bus event, persisted degraded metadata, task/OAST summary/status warnings, Markdown/HTML/JSON task report methodology and project report table; local target local/no warning; orchestrator task start provisioning + launch-failure cleanup; platform shutdown kills live child.
  4. DNS responder alternate-port fallback: occupied requested UDP port -> alternate port, explicit warning in allocation/summary, real UDP query answered/logged.
- Focused regressions passing at 0.7.0: `tests/oast-blind-0_5_0.test.ts` (schema assertion updated to v9), `tests/hardening-0_6_1.test.ts`, `tests/evidence-hardening.test.ts`, `tests/coverage-intelligence-0_3_2.test.ts`, `tests/v4-lifecycle.test.ts`, `tests/v5-core.test.ts`, `tests/cli.test.ts`, `tests/v3-api.test.ts`, `tests/v2-capabilities.test.ts`, `tests/hardening-0_2_1.test.ts`.
- NOT EXECUTED / environment-limited: real external cloudflared/ngrok tunnels (binaries/network/credentials absent; confined scripted child fixtures validate argv/URL parsing/fallback/token secrecy/cleanup); public DNS delegation/external resolution and privileged UDP port 53 bind (operator zone/network/privilege required; local real UDP responder + alternate-port fallback tested); live LLM/full real-app/ARTEX/Strix benchmarks (unchanged from earlier milestones); hosted GitHub Actions (token lacks `workflow` scope).
- Final full Linux suite at 0.7.0: **152 tests · 150 passed · 0 failed · 2 skipped** (Wine/Windows skipped by default; live TokenRouter skipped without env key), ~402s (`npm test`, includes server+web build).
- Wine/win32 Node compatibility re-run at 0.7.0: **1 passed · 0 failed** (~100s).


## 0.6.1 Core engineering, security & reliability hardening (schema v8)

- Typecheck: PASS (`npm run typecheck`); server/dashboard build PASS (`npm run build`).
- New `tests/hardening-0_6_1.test.ts` (3 tests):
  1. Retest run ownership: schema `promotion_retests.run_id` column, exact run/session binding pass, cross-run/session/stale failed attempt/task-finding mismatch/missing runId/legacy row rejection, restart persistence and interrupted-attempt failure/no-reuse.
  2. Evidence/OAST integrity: symlink outside evidence directory rejected; OAST signed-field tamper, ledger interaction tamper, artifact-ID substitution, cross-task reuse, verifier replay, 16 KB callback limit (413) and expiry (404) tested.
  3. Scale/completeness: 300 promoted findings + 1500 assets, chain bound 256 with explicit `complete:false`/omitted 44/reasons/bounds, cached repeat preserves completeness, impact 300 findings explicit complete, API lastAnalysis exposes completeness; runtime/memory diagnostics recorded in test output.
- Updated `tests/multi-target-benchmark-0_6_0.test.ts` for corrected candidate-level methodology (2 false drafts individually identified with explicit blocking reasons, method/parameter/origin matching, incomplete-task status, task-scoped evidence isolation). Corrected benchmark artifacts generated at `docs/BENCHMARK_0_6_1.{json,md}`; historical 0.6.0 artifacts preserved.
- Added current-version engineering audit `docs/AUDIT_0_6_1.md`; updated `docs/SECURITY.md`; expanded `.github/workflows/ci.yml` + tracked `docs/ci-example.yml`.
- Focused verification: `tests/hardening-0_6_1.test.js`, `tests/multi-target-benchmark-0_6_0.test.js`, `tests/hardening-0_2_1.test.js`, `tests/incremental-capabilities-0_5_1.test.js`, `tests/oast-blind-0_5_0.test.js`, `tests/v4-lifecycle.test.js`, `tests/evidence-hardening.test.js`, `tests/v5-core.test.js`, `tests/v5-resilience-tools.test.js`, `tests/coverage-intelligence-0_3_2.test.js` all pass.
- Final full Linux suite at 0.6.1: **148 tests · 146 passed · 0 failed · 2 skipped** (Wine/Windows skipped by default; live TokenRouter skipped without env key), ~420s (`npm test`, includes server+web build).
- Wine/win32 Node compatibility re-run at 0.6.1: **1 passed · 0 failed** (~123s).

## 0.6.0 Milestone G — end-to-end multi-target agent benchmarks and final pre-1.0 verification (schema v8 unchanged)

- Typecheck: PASS (`npm run typecheck`).
- Web/server build: PASS (`npm run build` via full test).
- New end-to-end multi-target benchmark (`tests/multi-target-benchmark-0_6_0.test.ts`, `tests/helpers/multi-target-benchmark.ts`; generated `docs/BENCHMARK_0_6.json` / `docs/BENCHMARK_0_6.md` via `node scripts/benchmark-0_6.mjs --rounds 1 --out docs/BENCHMARK_0_6.json`, ~6s):
  - 3 concurrent targets × 1 round = 3 real agent task pipelines (assessment → verifier → automatic promotion retest → quality gate → post-verification stages) driven by deterministic scripted mock LLM providers (one isolated provider per target), **not model intelligence**.
  - Tasks completed 3/3; promoted reportable findings **3 TP / 0 FP / 0 FN** vs ground truth (expected 3; promoted precision 1.0, recall 1.0 with Wilson 95% CIs in JSON).
  - Scripted driver candidate drafts 5 total: 2 false-positive drafts on safe control (encoded XSS + ownership-enforced BOLA), both blocked from promotion (draft precision 0.6 reported separately); 2 true-positive drafts on vulnerable web target promoted; 0 promoted false positives.
  - Blind OAST SSRF target: assessment, verifier and automatic retester each captured a persisted collaborator callback, minted HMAC-signed receipt artifacts and attached them with fresh baseline/attack traffic; **3/3 OAST receipts ledger-verified**, verifier and retest receipt proofs verified, 1/1 promoted SSRF finding.
  - Multi-target isolation checks PASS for all targets (findings/traffic/artifacts/OAST tokens task-owned, finding origins match target labs, providers isolated, main findings API promoted-only, no cross-target prompt context in mock providers).
  - Honest external statuses: live LLM **not executed**, full real-app benchmark **not executed**, competitor comparison **not executed** / reportedFindings null; limitations explicitly recorded.
- New/updated regression tests: `tests/multi-target-benchmark-0_6_0.test.ts`, `tests/helpers/mock-llm.ts` opt-in `oast` profile scripted test; version assertions updated to 0.6.0.
- Final full Linux suite at 0.6.0: **145 tests · 143 passed · 0 failed · 2 skipped** (Wine/Windows skipped by default; TokenRouter live skipped without env key), ~410s.
- Final Wine/win32 Node compatibility run: `DRIFT_WINE_TEST=1 DRIFT_WINE_PREFIX=/var/tmp/win/prefix DRIFT_WIN_NODE=/var/tmp/win/node-v22.23.3-win-x64/node.exe node --test --test-concurrency=1 dist/tests/windows-wine.test.js` → **1 passed · 0 failed** (~79s).
- Hosted GitHub Actions remains not executed because the GitHub token lacks `workflow` scope; `.github/workflows/ci.yml` remains untracked and tracked `docs/ci-example.yml` is retained.
- Historical v5/0.3/0.3.1/0.3.2/0.4.0/0.4.1/0.5.0/0.5.1 artifacts and benchmark datasets remain unchanged. Version remains **0.6.0** (not 1.0.0); schema remains **8**.

## 0.5.1 Milestone F — incremental capability-based chains and impact intelligence (schema v8 unchanged)

- Typecheck: PASS (`npm run typecheck`); web build PASS (`npm run build:web`).
- New `tests/incremental-capabilities-0_5_1.test.ts` (2 tests):
  1. Chains: capability profile provides, credential→object-boundary transition matching, capability-incompatible category pair rejection/count, full analysis (6/6 pairs) → cached hit (0/6) → add one finding incremental (6/12 pairs evaluated, only new chains involving new finding) → context change full re-evaluation with unique signatures/preserved prior chains → cached; tool/REST/CLI stats/capabilities; restart-persisted cache hit.
  2. Impacts: capability basis in scores/hypotheses/steps, full (2 findings) → cached (0 evaluated) → add one finding incremental (1/3 evaluated, new proposals only for new finding) → cached; tool/REST capabilities/cache entries; forced full re-analysis no duplicates; restart-persisted cache hit.
- Focused regressions at 0.5.1: `chains-impact-0_1_2`, `v4-planner-chains-impact`, `v5-core`, OAST, identities-budgets, evidence-integrity, evidence-hardening, coverage-intelligence, `incremental-capabilities-0_5_1` passed.
- Full Linux suite at 0.5.1: **144 tests · 142 passed · 0 failed · 2 skipped** (Wine/Windows skipped by default; TokenRouter live skipped without env key), ~387s.

## 0.5.0 Milestone E — first-class OAST collaborator and blind validation receipts (schema v8)

- Typecheck: PASS (`npm run typecheck`); web build PASS (`npm run build:web`).
- New `tests/oast-blind-0_5_0.test.ts` (2 tests):
  1. Schema v8 tables/idempotent migrate; settings validation/bounds (`oastPublicUrl`, TTL, token/interaction limits) and public callback base override; real blind SSRF and blind XXE probes with clean baseline controls, persisted callbacks, signed receipt artifact verification, forged/tampered receipt rejection at `drift_save_finding` and deterministic verification validation, verifier fresh token/callback deterministic pass, unsigned JSON/missing-control/no-traffic rejection, CLI `oast` list/allocate/receipt parity, revocation/unknown token 404, task-detail OAST summary, DB disk scan verifying callback Authorization header not stored, restart persistence and post-restart receipt verify/callback/poll/operator receipt.
  2. Per-task token budget, per-token interaction cap (429), OAST disabled mode, remote-target warning without public URL, secret-free allocated output.
- Updated `tests/evidence-integrity-0_3_1.test.ts` impact OAST fixture to distinguish fabricated inline interaction JSON (rejected) from ledger-verified receipt input (accepted) plus tampered-receipt failure check; 84 benign fixtures remain zero confirmations.
- Focused regressions: evidence integrity/evidence hardening/coverage migration (schema v5→v8)/v5 core/identities-budgets/OAST tests 24/24 passed.
- Full Linux suite at 0.5.0: **142 tests · 140 passed · 0 failed · 2 skipped** (Wine/Windows skipped by default; TokenRouter live skipped without env key), ~389s.

## 0.4.1 Milestone D — encrypted identities, budgets and verification priority (schema v7)

- Typecheck: PASS (`npm run typecheck`).
- Full Linux suite at 0.4.1: **140 tests · 138 passed · 0 failed · 2 skipped** (Wine/Windows skipped by default; TokenRouter live skipped without env key), ~389s.
- New `tests/identities-budgets-0_4_1.test.ts` (2 tests):
  1. Encrypted identities: API/tool responses never expose secrets, DB row ciphertext (`v1:`), secret-free DB/disk scan, stored `identity_refs` in `authz_matrix` and `identity` in `drift_http` against local lab with redacted traffic, refresh success updates encrypted Authorization and persists across restart, out-of-scope refresh rejected, `drift_identity` list/refresh tool, task-detail public identities.
  2. Budgets/priority: settings defaults/bounds, `drift_scope` budget+limit visibility, token/cost/time active-tool budget blocks with passive tools allowed/events logged, deterministic verification priority rationale/sort, `/api/tasks/:id/verification-queue` ordering and duplicate penalty.
- Focused regressions green: coverage intelligence (schema migration v5→v7), v2 capabilities/catalog, v4 prompts/catalog, v5 core/planner/chat, v4 benchmark. Schema version **7**; historical artifacts untouched.

## 0.4.0 Milestone C — lifecycle/discovery planning and structured hybrid planner

- Typecheck: PASS (`npm run typecheck`).
- New `tests/discovery-lifecycle-0_4_0.test.ts` (2 tests):
  1. Hybrid proposals: strict parse/validation errors, prioritize+suppress measurably changes scores and selected node, create_intent accepted for in-scope target and rejected out-of-scope, unknown node rejected, hybrid with zero applied proposals/rejected-only/narrative honestly recorded deterministic in ledger/decisions.
  2. Lifecycle/discovery: settings bounds/clamp, stage progression discovery→mapping/testing, idempotent discovery workflow seed, discovery budget warning at limit and blocked third recon action, lifecycle tool/API exposure, persisted budget across restart with re-auth.
- Focused regression suites run green: `discovery-lifecycle-0_4_0`, `v4-planner-chains-impact` (hybrid autonomous cycle ledger with structured mock planner proposal), `planner-0_1_1`, `v5-benchmark` (autonomous mock pipeline). Full suite final result recorded at later milestone rollup; schema remains **6**; historical artifacts untouched.

## 0.3.2 Milestone B — parameter-aware coverage intelligence (schema v6)

- Typecheck + build: PASS (`npm run typecheck`, `npm test` build).
- Full Linux suite (`npm test`, final code): **136 tests · 134 passed · 0 failed · 2 skipped** (~381s; default skips: env-gated Windows/Wine and key-gated `tokenrouter-live`).
- New `tests/coverage-intelligence-0_3_2.test.ts` (3 tests):
  1. 40-parameter endpoint acceptance: OpenAPI-like 40 query parameters yield 40 parameter gaps; recording one `status_1@query` evidence-backed cell leaves 39+ parameters open (never closes endpoint); closure evidence/waiver rules; location isolation (header vs query); `tenant_id` authz requires `authenticated` + `other_identity`; planner seeds parameter-specific nodes and finish blockers produce distinct parameter handles.
  2. OpenAPI (`/api/orders/{id}` path id) and GraphQL (`deleteOrder.id`, `user.id` graphql fields) recon ingestion into `endpoint_parameters`; structured `xss_scan` coverage writes q/query/hunting methodology/identityFp/evidence; manual parameter ingestion API; coverage/detail API output; report Markdown/JSON coverage ledger with parameter gaps.
  3. Explicit v5 `test_coverage` table fixture migrates to schema v6 preserving rows and adding location/identity_fp/evidence_artifact_ids/waiver_reason/endpoint_parameters, then reopens idempotently.
- Updated migration/version expectations to schema v6 and product 0.3.2; direct synthetic coverage fixtures in older tests now provide explicit justified waivers (no silent evidence-free closures). Existing hunting/planner/report/dashboard suites verified.
- Schema version **6**; historical 0.3.1/0.3.0/v5 artifacts untouched. Hosted GitHub Actions remains unexecuted (token lacks `workflow` scope).

## 0.3.1 Milestone A — evidence integrity, proof-grade analyzers and finish/coverage safety

- Typecheck + build: PASS (`npm run typecheck`, `npm test` build).
- Full Linux suite (`npm test`, final code after version bump): **133 tests · 131 passed · 0 failed · 2 skipped** (~374s; default skips: env-gated Windows/Wine and key-gated `tokenrouter-live`). No assertions weakened or skipped to hide failures.
- New `tests/evidence-integrity-0_3_1.test.ts` (5 tests):
  1. **84 benign authenticated-response fixtures** across authz/JWT/OAuth/session/GraphQL/API/XSS-CSP/info disclosure/CSRF/CORS/cache/HPP/prototype/race/injection/redirect/upload/download/WebSocket produce **0 confirmations**.
  2. CSP parser unit matrix: multiple policies, nonce match/mismatch, SHA-256 hash match, unsafe-eval never allowing inline, strict-dynamic, script-src-elem/attr precedence.
  3. Positive fixtures pass across every important analyzer family, including 3xx open redirect, browser-navigation artifact, cache replay, WebSocket CSWSH/unauth upgrade and cross-identity exact-object authz.
  4. Impact validation rejects weak key-only rows and arbitrary artifact text, requires paired distinct-identity traffic for identity escalation, persisted state read-back for economic abuse, and structured callback receipt for internal access.
  5. Platform integration: finish gate rejects narrative-only or partial waivers, accepts explicit per-blocker waivers and records `finish_waivers` checkpoint; coverage record rejects closed status without evidence/waiver, rejects waiving candidate without evidence, accepts evidence or justified waiver.
- Updated existing fixtures honestly for stricter contracts: mock verifier/retester now runs owner-baseline + attacker same-object identity requests, CSRF baseline/cross-site/read-back with ambient cookie; impact upgrade/demo fixtures supply owner+attacker traffic or concrete state/interaction evidence; finish-gate tests bind explicit blocker handles; benchmark labs HPP return structured effective-value selection and CORS scenarios carry credential headers.
- Product version `0.3.1`; database schema remains **5**; historical 0.3.0/v5 artifacts untouched. Hosted GitHub Actions remains unexecuted (token lacks `workflow` scope).

## 0.3.0 Milestone F — expanded benchmarks, real-app ground truth, live-model benchmark and competitor harness

- Typecheck + build: PASS (`npm run typecheck`, `npm test` build).
- Full Linux suite (`npm test`, final code): **128 tests · 126 passed · 0 failed · 2 skipped** (~393s; default skips: env-gated Windows/Wine and key-gated `tokenrouter-live`). No assertions weakened/skipped; dashboard Playwright E2E flows passed including updated Benchmarks page for `BENCHMARK_0_3.json`.
- New `tests/benchmark-0_3.test.ts` (4 tests):
  1. Expanded deterministic benchmark: 45 checks/16 classes accuracy/precision/recall 1, FPR 0; hunting 24 matched scenarios (12 pos/12 neg) + 6 hard negatives 0 FP; chain 4/4; stateful 7/7; recovery 4/4; performance thresholds pass/cache hits recorded; separated real-app/live datasets not executed unless requested; competitor metrics null/scores 0; markdown report assertions; no key patterns.
  2. Live-model harness with injected fetch: 8/8 checks, tokens/latency/accuracy/costBasis free/unknown, partial-answer score, 401 error redaction, missing-key rejection.
  3. Competitor harness: ARTEX availability probe success without scan (`metrics`/`reportedFindings` null, reason mentions `ARTEX_RUN_ARGV_JSON`); Strix unavailable; operator JSON argv execution records raw redacted output/duration but still no invented metrics; protocol/fairness metadata.
  4. Real-app ground truth (runs when local Docker image is available; skipped only if image unavailable): Juice Shop 7/7 safe observable facts matched through DRIFT scope gateway + independent fetch cross-check, traffic captured, real httpx adapter completed with artifact.
- Expanded benchmark execution (`node scripts/benchmark-0_3.mjs --repeats 1 --real-apps --competitors --live-llm --model ... --out docs/BENCHMARK_0_3.json`): ~48s. Artifacts `docs/BENCHMARK_0_3.json` and `.md`:
  - Deterministic: 45 checks/16 classes, accuracy 1, Wilson 95% CIs in JSON; hunting 24 scenarios precision/recall 1 FPR 0; hard negatives 6/6 negative (0 FP); chain/stateful/recovery accuracy 1; performance cached retrieval x25 5ms, 150-node planner 11ms, 4MB artifact hash 3ms.
  - Real app: OWASP Juice Shop Docker, 7/7 ground-truth facts matched (accuracy 1), traffic captured, real httpx adapter completed/results 1. Scope limited to safe observable public facts, not full vulnerability precision/recall.
  - Live model (env-only key, never stored): TokenRouter `deepseek/deepseek-v4.1-flash-1214-free`; 2 real calls, 8/8 checks (4 structured decisions + 4 next-action contract checks), 0 errors, avg latency 20,269ms, tokens 557 in / 641 out, costUsd 0, costBasis free. Explicitly small fixed fixture set/n=1/single model — not general model intelligence or end-to-end autonomy benchmark.
  - Competitor harness: ARTEX image availability probe succeeded; scan not executed (no `ARTEX_RUN_ARGV_JSON`/provider config), Strix unavailable (`strix ENOENT`); scansExecuted 0, scoresReported 0, metrics/reportedFindings null (no fabricated scores). Details in `docs/COMPETITOR_COMPARISON_0_3.md`.
- Windows/Wine final rerun on 0.3.0 with real win32 Node v22.23.3 under Wine: **1 passed, 0 failed, 0 skipped** (~122.4s; timing varies under host load, earlier 0.2.1/0.3.0 runs passed ~61–83s). Watch harness timeout hardening from 0.2.1 retained.
- Hosted GitHub Actions not run (token lacks `workflow` scope; local `.github/` untracked, tracked `docs/ci-example.yml`). Historical v5/0.1/0.2 artifacts untouched.

## 0.2.1 Milestone E — reliability, performance, containment, concurrency/recovery and adapter edge hardening

- Typecheck + build: PASS (`npm run typecheck`, `npm test` build).
- Full Linux suite (`npm test`, final code): **124 tests · 122 passed · 0 failed · 2 skipped** (~405s; skips: env-gated Windows/Wine and key-gated TokenRouter live). No assertions weakened/skipped; Dashboard Playwright E2E flows passed.
- New `tests/hardening-0_2_1.test.ts` (6 tests):
  1. Artifact containment: 6MB in-evidence artifact streams/hashes with bounded preview; outside path with matching sha rejected; symlink inside evidenceDir escaping outside rejected; manifest hashes only contained artifacts (`outside/link fileSha256=null`).
  2. Lease/concurrency recovery: active lease cannot be stolen; expired lease heartbeat rejected; expired claim recovers node (`recoveredOnClaim`) and increments attempt; stale claim token cannot complete/fail; exhausted lease not reclaimed; concurrent claims have one winner; two concurrent validator triage HTTP calls yield one success, one stored decision and one event.
  3. Performance: skill cache hits recorded; 25 cached retrievals deterministic and fast; 160-node exploration graph + 80 coverage records plan within bounded time with cycle ledger and selected <= maxDispatch.
  4. Adapter edges: detached grandchild holding inherited stdio after parent group kill; timeout promise still settles via watchdog near 5s timeout + 1.2s fallback; malformed JSONL emits warning and valid row still parses; 9MB output hard-capped with truncation warning and bounded artifact <6MB.
  5. Browser recovery: closing session during in-flight wait fails cleanly, next navigate relaunches and captures traffic; idempotent closeRole/closeTask cleanup.
  6. Restart/migration: reopen same data dir preserves project/task, schema v5, idempotent migrate, `PRAGMA quick_check=ok`, `/api/health` version `0.2.1`.
- Windows/Wine: first run after code changes hit a transient 60s CLI `tasks watch --json` harness timeout under load; Wine watch harness timeouts were raised to 90s without changing assertions, and the rerun with real win32 Node v22.23.3 under Wine passed: **1 passed, 0 failed, 0 skipped** (~82.8s). Earlier 0.2.0 Wine run passed ~82.5s.
- 0.2.0 live TokenRouter and live prompt A/B reports remain in `docs/PROMPT_AB_LIVE_0_2.*`; hosted GitHub Actions remains unexecuted (token lacks `workflow` scope).

## 0.2.0 Milestone D — expanded hunting, prompt contracts/retrieval/outcomes, Chat ambiguity/multi-intent, provider circuit breaker/fallback

- Typecheck + build: PASS (`npm run typecheck`, `npm run build` via `npm test`).
- Full Linux suite (`npm test`, final code): **118 tests · 116 passed · 0 failed · 2 skipped** (~365s). Default skips: env-gated Windows/Wine and key-gated `tokenrouter-live`; no assertions weakened or skipped to hide failures. Dashboard Playwright E2E flows passed (including Providers health UI and Prompts outcome table).
- New deterministic/API suites (12 new tests total):
  - `tests/hunting-0_2.test.ts` (3 tests): repeated SQLi boolean controls reject echo-only reflection; race mandatory before/after persisted read-back positive/atomic negative/transient inconclusive/no-readback rejected; cache poison cacheable sequential replay positive/no-store inconclusive/safe negative; `session_compare` own-tenant filtering vs cross-tenant exposure; JWT trust (alg=none/expired/weak-secret claim tamper) and safe control; OAuth redirect_uri; GraphQL field authz + batch; API method/content-type discrepancies; session logout revocation/fixation; file upload active content+read-back and deterministic analyzer; file download sensitive proof + analyzer; WebSocket unauth/cross-origin/CSWSH with HTTP 101 upgrade and deterministic analyzer; coverage recorded.
  - `tests/prompts-0_2.test.ts` (4 tests): 17 role contracts permissions/inputs/failureConditions render/API; retrieval precision/recall fixture across identities/roles/tenants/workflows/relationships; outcome table linkage for version/role/model including precision/recall against declared ground truth/evidence quality/validation agreement/tools/latency/tokens/cost and A/B outcome metrics; live A/B harness unit with injected fetch, contract/latency/token measurement, error redaction and missing-key rejection.
  - `tests/chat-0_2.test.ts` (3 tests): parser ambiguity/textual pause-resume ordering/multi-intent; clarification for multiple targets/retest missing or multiple findings/chain ambiguity & insufficient findings without creating tasks/chains; live mock-LLM multi-intent execution verifying pause+status, resume+steer node/instruction, cancel+status, stop+status, pause+stop supersession, retest+status real retest task completion and chain+status proposal-only behavior.
  - `tests/providers-0_2.test.ts` (2 tests): capability parsing/normalization; circuit threshold/open/half-open/reset/fail-fast/secret redaction; role-aware fallback skipping non-tool and high-stakes non-reasoning models; fallback disabled/incompatible controlled errors; end-to-end fallback agent run with task provider preference preserved, fallback event/run metadata, health success/fallback counters and estimated cost basis; free-model cost basis free; fallback pricing preservation.
- Updated existing fixtures honestly for new race read-back and cache replay contracts (`tests/helpers/benchmark-lab.ts`, `benchmark-v4-lab.ts`, `benchmark-v5-lab.ts`, `benchmark-runner.ts`, `v3-hunting.test.ts`); all prior milestone and benchmark suites remained green.
- Windows/Wine re-run separately with real win32 Node v22.23.3 under Wine: **1 test passed, 0 failed, 0 skipped** (~82.5s) at product version 0.2.0.
- Live TokenRouter test executed separately with key supplied only via process environment (never written to repo/logs/docs): **1 test passed**, ~55.1s. Only model returned by the live catalogue: `deepseek/deepseek-v4.1-flash-1214-free`; `/models`, streaming chat completion, tool calling, structured JSON, reasoning parameter and usage passed. Probe chat `max_tokens` was raised from 24 to 512 after observing reasoning tokens consumed the entire 24-token budget and produced empty visible content; timeout handling for slow free-model responses was made explicit. No key leakage observed in test output.
- Live prompt A/B executed separately via `scripts/prompt-ab.mjs` with environment-only key (1 sample/case, max_tokens 700, 4 real requests): model `deepseek/deepseek-v4.1-flash-1214-free`; Variant A (current long DRIFT composed lead prompt) 4/9 checks (44.4%), avg 48073ms, tokens 7037 in / 1134 out, 0 errors; Variant B (minimal baseline) 7/9 (77.8%), avg 19320ms, tokens 143 in / 1230 out, 0 errors. Honest report stored at `docs/PROMPT_AB_LIVE_0_2.json` and analyzed in `docs/PROMPT_AB_LIVE_0_2.md`; this is a crude regex contract check at n=1 (not model intelligence or end-to-end security benchmark) and is not cherry-picked.
- Hosted GitHub Actions not rerun (token lacks `workflow` scope; local `.github/` remains untracked, tracked `docs/ci-example.yml`). End-to-end live multi-model benchmark and competitor comparison remain for 0.3.0.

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
