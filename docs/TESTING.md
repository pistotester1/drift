# DRIFT v5 — Testing Guide

## Commands

```bash
npm run build            # tsc server/CLI/tests + vite dashboard build
npm run typecheck        # server + web TS checks (no emit)
npm test                 # build + full Linux suite; requires Chromium/Chrome/Edge for browser & dashboard tests
npm run test:unit        # unit tests only (no browser/LLM)
npm run test:core        # API, gateway, browser, agent E2E, lifecycle, CLI, v2 capabilities
node scripts/benchmark-v4.mjs --repeats 3 --out docs/BENCHMARK_V4.json  # reproducible v4 benchmark (deterministic/lifecycle/mock/live separated)
node scripts/benchmark-v3.mjs --repeats 3 --out docs/BENCHMARK_V3.json  # historical v3 benchmark
# full v3 targeted suites (after npm run build):
node --test --test-concurrency=1 dist/tests/v3-*.test.js dist/tests/v4-*.test.js
npm run test:dashboard   # Playwright dashboard E2E (v1 flows + v2 pages/command palette/responsive)
npm run test:wine        # real win32 Node under Wine (env required)
npm run test:v5          # v5 core/resilience/tools/benchmark/dashboard suites
node scripts/benchmark-v5.mjs --repeats 1 --real-apps --out docs/BENCHMARK_V5.json  # historical v5 benchmark
npm run benchmark:0_3   # expanded 0.3 benchmark: deterministic + real-app ground truth + competitors (add -- --live-llm --model <id> with env-only key)
node scripts/benchmark-0_3.mjs --repeats 1 --real-apps --competitors --out docs/BENCHMARK_0_3.json  # direct invocation (live key via env only)
```

Environment hints:

- `INSTABOX_HEADLESS=1` keeps Playwright from opening a window on a shared desktop.
- `DRIFT_SCREENSHOT_DIR=docs/screenshots` saves all dashboard screenshots during dashboard E2E.
- `TOKENROUTER_API_KEY=sk-…` enables the optional live TokenRouter test (models + full probe) and 0.3 live-model benchmark via `--live-llm --model <id>`; otherwise skipped/recorded not executed. Pass via environment only; never commit/write the key. Live prompt A/B: `TOKENROUTER_API_KEY=… node scripts/prompt-ab.mjs --model <model-id> --samples 1 --max-tokens 700 --out docs/PROMPT_AB_LIVE_0_2.json` (report is key-redacted; honest single-run result documented in `docs/PROMPT_AB_LIVE_0_2.md`).
- `DRIFT_WINE_TEST=1 DRIFT_WINE_PREFIX=… DRIFT_WIN_NODE='Z:\…\node.exe' npm run test:wine` runs the Windows runtime test; optional `DRIFT_WINE_BIN` (default `/usr/lib/wine/wine64`), `DRIFT_WIN_NODE_VERSION`, `DRIFT_WINE_KEEP=1`.
- Tests use ephemeral ports, isolated temp data dirs, a local vulnerable lab (`tests/helpers/lab.ts`) and a deterministic OpenAI-compatible mock LLM (`tests/helpers/mock-llm.ts`). No external targets are contacted. Real Pi child processes are exercised end-to-end; only the LLM HTTP endpoint is mocked.

## Test inventory

| File | Kind | What it proves |
| --- | --- | --- |
| `tests/unit-core.test.ts` | Unit | AES-GCM encryption/tamper, redaction, fingerprints, scope engine (domain/URL/IP/CIDR/DNS/ports/IPv6/parsing attacks), provider defaults/payload parsing (`drift-` Pi provider IDs), report rendering/escaping/redaction/evidence/retest sections |
| `tests/unit-platform.test.ts` | Unit | Data directory resolution on win32/darwin/linux, loopback detection, browser discovery for Windows/macOS/Linux, harness/extension layout |
| `tests/api.test.ts` | Integration | Bearer/cookie (`drift_session`) auth, CSRF + Origin enforcement, Host-header DNS-rebinding guard, CSP/security headers, provider encryption-at-rest & no secret leakage across API/DB/audit, connection test/model refresh/failure modes, settings validation, project/scope/task validation, queued edit, invalid transitions, cancel/restart/delete integrity, internal endpoint auth, traversal, report CSP/dispositions (4 formats) |
| `tests/gateway.test.ts` | Integration | Scope enforcement on HTTP/redirect/DNS/ports (outside server receives zero requests), redacted stored traffic, cookie jars, approvals deny/approve/timeout, out-of-scope no-approval, pre-approved tasks, paused/stopping tool restrictions, role allowlists, evidence ownership, duplicate fingerprints, confirmed/potential/falsified verdict rules and fresh-evidence enforcement, manual triage override |
| `tests/browser-tools.test.ts` | Integration (Chromium) | Real navigation/snapshot/fill/screenshot artifact, scope-filtered subresource blocked at route layer, approval-gated click/evaluate_js, out-of-scope navigation blocked, browser disable setting, browser events |
| `tests/v2-capabilities.test.ts` | Integration | Catalog identity/tools/specialists/skills/external detection; recon v2 crawl/JS/OpenAPI/GraphQL/JWT/content discovery + asset auto-ingestion; knowledge/plan CRUD & agent tools, verifier read-only, specialist cannot delegate/finish, operator APIs; evidence integrity (traffic + note tamper restore, digest); SARIF 2.1.0 validation/falsified exclusion; signed webhook delivery/disabled behavior/listener mapping/secret non-leak; system health checks/counts/errors; audit coverage |
| `tests/e2e-agents.test.ts` | E2E (real Pi) | Full v1 workflow (task → lead assessment → independent verifier → 2 confirmed findings with fresh verifier traffic → 4 report formats, redaction/CSP → retest fixed, still_present, fixed attempt 2 → report history) **plus** multi-agent delegation: lead launches web specialist Pi session → specialist saves finding, memory, plan item → lead receives structured summary → verifier confirms specialist finding → attribution `specialist:web`, auto memory/asset ingestion, plan items from both agents, session tokens revoked, zero active runs |
| `tests/e2e-lifecycle.test.ts` | E2E (real Pi) | Pause → full server/platform restart → persisted events/session/provider key → resume completion; immediate cancel; graceful stop with steer/finish; retest pause/resume & concurrent-retest conflict; restart linked task; active delete guard; max-turn safe failure |
| `tests/cli.test.ts` | Integration | Daemon lifecycle/doctor/providers/projects/scope/settings; task create/start/pause/resume/watch JSON/logs; findings show/list/download; approvals/retest from terminal; audit/REPL/auto-start; **v2**: agents/tools/skills show; assets summary/list/remove; knowledge add/list/update/delete upsert; plan add/show/update/delete; webhook add/list/test delivery/disable/enable/update/remove with HMAC secret non-leak; findings integrity; SARIF report create/show/download; system health JSON/text |
| `tests/dashboard.test.ts` | E2E (Playwright) | Workflow 1: project+scope, add/test provider + Probe model button, create/launch task, pause/resume, completion/live log, v3 Coverage and Runs & tools tabs, evidence manifest create + verify live, findings/reports tabs (4 reports), finding evidence/verification, retest launch/pause/resume/fixed, triage, reports modal (4 generated), approvals sync with API-created task, settings save/restore incl. resource limits, audit, findings filter. Workflow 2 (v2): command palette, system health, attack surface, knowledge CRUD, agents, tools/playbooks/binary probe, webhook UI, Plan tab, evidence integrity, SARIF, mobile viewport. Asserts zero console/page/HTTP errors and captures screenshots when `DRIFT_SCREENSHOT_DIR` set |
| `tests/tokenrouter-live.test.ts` | Optional live | Store key, test against live TokenRouter `/v1/models`, refresh models, full model probe (streaming/tools/JSON/reasoning/usage) (skipped without `TOKENROUTER_API_KEY`) |

| `tests/v3-security.test.ts` | Unit/Integration | IPv4/IPv6 private/reserved classification (incl. mapped/NAT64), scope DNS private blocking/rebinding/TTL/pinning, explicit IP/CIDR lab policy, HTTP decompression bomb/wire cap/slow-drip deadline/GET no-body, cross-origin redirect credential stripping/state-change block, resource governor quotas/concurrency/abort/rate/tool/external budgets, signed evidence manifest chain/tamper/live verification, provider pricing parsing + streaming/tool/JSON probe + retry + `piModelsConfig` costs |
| `tests/v3-hunting.test.ts` | Integration | HTML parser crawl/parameters/auth_surface/api_inventory/asset ingestion, acorn JS AST endpoints/source maps, deterministic engine positive+negative controls for all 12 classes, diff/workflow/race/SSRF/authz matrix, coverage ledger, gateway category/note-only rejection, strict verifier fields/fresh session evidence/assignment/single-shot, coverage+plan finish gate |
| `tests/v3-api.test.ts` | Integration | Approval risk scoring, concurrent decide race 200/409, timeout/abort/cancel waiters, settings limits bounds, health governor/adapters/counts, operator tool/test endpoints, coverage validation/ownership, assets edges from crawl/API inventory |
| `tests/v3-adapters.test.ts` | Integration (mock executables) | Adapter catalogue/version probe; httpx/nuclei mock binaries; scope pre/post-filtering of observations/assets/results; raw artifact preservation; execution ledger/events/coverage/assets; template path + input key validation; pre-spawn scope block; timeout (~5 s), abort cancellation, no-shell metacharacter safety |
| `tests/v3-browser.test.ts` | Integration (Chromium + proxy) | Per-role localStorage/profile isolation, service-worker registration blocked, browser traffic provenance, egress proxy HTTP allow/deny, CONNECT/WebSocket upgrade 403, blocked traffic audit rows |
| `tests/v3-cli.test.ts` | Integration | `providers probe`, settings limits flags, `tasks test/coverage/traffic/tool/runs/tools/artifacts`, asset edges, operator tool denial, evidence create/list/show/verify live, `adapters list`, system health v3 fields |
| `tests/v3-benchmark.test.ts` | Benchmark harness | 24 scenarios × 3 repeats: precision/recall/FPR/FNR, fresh verifier confirmations, decoy falsification, duplicate detection, evidence completeness, coverage, time/requests, stability, recovery reconciliation, scripted mock-model tokens/cost cross-check |

| `tests/windows-wine.test.ts` | E2E (real win32 Node under Wine) | daemon start/restart/stop, provider add/test, Pi assessment + independent verification + 4 reports, retest fixed, **v2 CLI parity**, **v3 checks** (8 specialists, settings limits, runs/traffic/coverage, evidence manifest create/list/verify live, adapters list, v3 health), pause/resume, persistence (skipped unless env set) |

## Test design notes

- **Real Pi, mock LLM:** E2E tests spawn actual Pi RPC subprocesses with production flags/extension/gateway. The mock LLM speaks OpenAI chat-completions SSE + tool calls deterministically for assessment, specialist, verifier and retest roles. It is not a fake of DRIFT internals.
- **Local lab:** intentionally vulnerable only for tested classes (reflected XSS `/search`, unauthenticated BOLA `/api/users/:id`, open redirect, exposed `.env`), plus v2 fixtures (`/about`, `/static/app.js` endpoints/secrets/source map, `/openapi.json`, `/graphql`, `/admin`). A `fixed` switch drives retest verdicts.
- **Dashboard E2E:** launches system Chromium via `findBrowserExecutable()`; no browser download. Listeners fail the test on console errors, page errors or HTTP responses ≥ 400. Screenshots are real UI captures from the E2E run.
- **Temporary artifacts:** v2 dashboard/webhook test starts a local HTTP receiver on an ephemeral port for real signed delivery; test dirs are cleaned after run. Dashboard screenshots go to `docs/screenshots/` only when requested.
- **CLI hidden prompt:** exercised via `--key-stdin` and piped REPL; raw TTY hidden prompt is not automated.


## v5 test suites

| File | Type | Coverage |
| --- | --- | --- |
| `tests/benchmark-0_3.test.ts` | Benchmark/Unit/E2E | Milestone 0.3.0: expanded deterministic benchmark datasets (45 checks/16 classes, hard negatives, chains, stateful, recovery, performance), live-model harness scoring/redaction unit, competitor harness availability/optional command with no invented metrics, real OWASP Juice Shop ground-truth Docker probes + real httpx adapter (skips only if image unavailable) |
| `tests/hardening-0_2_1.test.ts` | Integration/Unit/E2E | Milestone 0.2.1 hardening: artifact realpath containment/symlink escape rejection/streaming hash/manifest safety, planner lease expiry/stale-token/concurrent-claim/validator single-shot concurrency, skill cache + large-graph planning bound, adapter detached-grandchild timeout watchdog/malformed JSON warnings/oversized output cap, browser in-flight close recovery/relaunch, restart idempotent schema v5 integrity |
| `tests/hunting-0_2.test.ts` | Integration | Milestone 0.2.0 hunting: repeated SQLi boolean control echo rejection, race mandatory persisted before/after read-back (positive/atomic negative/transient inconclusive), cache poison cacheable sequential replay (positive/no-store negative), own-tenant session comparison filter, JWT/OAuth/GraphQL/API methods/session lifecycle/file upload/file download/WebSocket actions with safe negatives and deterministic evidence analyzers |
| `tests/prompts-0_2.test.ts` | Unit/Integration/Harness | Milestone 0.2.0 prompts: 17 role permission/input/failure-condition contracts render/API, identity/role/tenant/workflow/relationship retrieval precision/recall fixture, version/role/model outcome linkage (precision/recall/evidence/validation/tools/latency/cost) + A/B outcome API, live A/B harness unit/redaction |
| `tests/chat-0_2.test.ts` | Unit/Integration/E2E (mock LLM) | Milestone 0.2.0 Chat: multi-target/retest/chain ambiguity clarifications without silent selection or fabricated chains; textual pause/resume order; multi-intent execution pause+status, resume+steer, cancel+status, stop+status, pause+stop supersession, retest+status real task and chain+status proposal |
| `tests/providers-0_2.test.ts` | Unit/Integration/E2E (mock LLM) | Milestone 0.2.0 providers: capability parsing, circuit threshold/open/half-open/reset/fail-fast/redaction, role-capability-aware fallback, disabled/incompatible controlled failure, end-to-end fallback telemetry/preference preservation, estimated/free cost basis |
| `tests/chains-impact-0_1_2.test.ts` | Integration | Milestone 0.1.2: relationship-grounded cross-host chains (domain/asset-edge/explicit-reference/context, category-only cross-host rejection, rejected-path pruning + counterevidence), per-step fresh chain proof (method/URL/order/session/artifact bytes), context-aware impact ranking (identities/roles/tenants/controls/workflow/approval/sensitivity/related findings), demonstrated-only impact upgrade consistency negatives/positive |
| `tests/planner-0_1_1.test.ts` | Integration/E2E (mock LLM) | Milestone 0.1.1 planner: model-proposal specialist/scope/priority/budget validation, canonical near-duplicate & closed-hypothesis dedupe, attempts cap, derived confidence/novelty/cost scoring, unseeded coverage-gap finish gate, worker failure failIntent retry accounting, real parallel specialist overlap, same-specialist serialization, cycle-cap ledger and automatic trigger recording |
| `tests/v5-core.test.ts` | Unit/Integration/E2E | Persistent goals/hypotheses/intents, dedupe/closed-hypothesis reopen rules, claim/heartbeat/lease recovery/retry/fail, trigger replanning/cycles, finish gate; validator tool rules, mandatory triage quality-gate requirement, deterministic verification/retest evidence validation, hash tamper detection, orchestrator reject path; relation graph/multi-step ranked chains, complete-sequence fresh proof gate, multiple ranked impacts, demonstrated-only severity upgrade endpoint; 38-playbook validation, token-budget full retrieval/omitted/trimming, bundles, v5 role enhancements, FP lessons, load ledger, prompt evaluation/A-B APIs; Chat NLU unit + ChatService multi-intent/steer/coverage/target-isolation/retest integration |
| `tests/v5-resilience-tools.test.ts` | Integration | Real nuclei/httpx/subfinder/katana/ffuf/semgrep availability + real scoped execution of httpx/nuclei/ffuf/katana/semgrep through confined adapters with artifacts/ledger; simulated v3→v5 and v4→v5 DB migration preserving data/creating tables+columns; provider outage failure with state preservation; browser session close/relaunch recovery; bounded large-evidence capture and hashes |
| `tests/v5-benchmark.test.ts` | Benchmark | v5 development 12 scenarios, blind held-out 24/12 classes, v5 assurance (validator/evidence/FP/playbook/upgrade), autonomous mock pipeline (planner cycles, bounded dispatch, validator prompts, prompt eval/playbook loads), honest live/competitor status and real-app execution-or-explicit-unavailable |
| `tests/multi-target-benchmark-0_6_0.test.ts` | Benchmark | 0.6.0 concurrent 3-target real-agent pipeline (vulnerable web, safe control, blind OAST SSRF) with isolated scripted mock providers; promoted-only precision/recall vs ground truth, false-draft blocking, ledger-verified OAST receipts, isolation checks, honest external statuses |
| `tests/v4-cli.test.ts` (extended) | CLI E2E | Adds `prompts eval`, `prompts ab`, `playbooks`, v5 settings display |
| `tests/dashboard.test.ts` (updated) | Browser E2E | v5 version/38 playbooks plus updated task/prompt/chain/impact UI; existing v1–v4 flows remain green |
| `tests/windows-wine.test.ts` | E2E (Wine win32 Node) | v5 version/38 playbooks/prompt validator CLI parity under real Windows Node runtime |

v5 test suites are deterministic and local; optional live TokenRouter test remains skip-gated without `TOKENROUTER_API_KEY`. Real external binary tests use operator-installed binaries; adapter mock tests remain in `tests/v3-adapters.test.ts`.

## 0.9.2 test suites

| File | Type | Coverage |
| --- | --- | --- |
| `tests/benchmark-0_9_2.test.ts` | Unit/Benchmark | Frozen 14-environment/72-scenario manifests/hashes/tamper rejection, held-out controls, repeated deterministic runner subset metrics, separated layers, Wilson CIs/evidence/verification/stability |
| `tests/robustness-0_9_2.test.ts` | Integration/Unit | Blind SQLi timing repeatability (single anomaly rejected), SQLi auth-bypass + JSON baseline handling, CSRF probe positive/negative + analyzer, discovery extraction, FP poisoning/conflicts/privacy/traceability/lesson-impact, schema v11 indexes/query plan/idempotent restart |
| `tests/live-benchmark-0_9_2.test.ts` | Unit | Env-only config/multi-model selection, action JSON parsing, retry/timeout/failure classification, budgets, missing-credential/not-requested/target-unavailable NOT EXECUTED honesty, secret redaction |
| `tests/mcp-expanded-0_9_2.test.ts` | Integration | Streamable HTTP/SSE parsing, single-turn + cross-session persisted injection, confined stdio client scrub/timeout/cleanup, suspicious configuration/excessive permissions/missing confirmation classification, agent identity confusion/cross-tenant permission bypass hardened control |

Benchmark/live scripts: `scripts/benchmark-0_9_2.mjs` (deterministic + optional scripted orchestration layer) and `scripts/benchmark-0_9_2-live.mjs` (env-key opt-in live evaluation, multi-model support). See `docs/BENCHMARK_0_9_2.md` and `docs/benchmarks/0_9_2/`.

## Recent test evidence

See [TEST_REPORT.md](TEST_REPORT.md) for the final counts and logs from the completed run, and [WINDOWS_TESTING.md](WINDOWS_TESTING.md) for Windows/Wine details.


## v4 test suites

| File | Type | Coverage |
| --- | --- | --- |
| `tests/v4-prompts.test.ts` | Unit | 17 distinct/versioned role prompts, core+dynamic composition sections/hashes, verifier/retester/chain/impact independence boundaries, 26 structured playbooks (17 required sections) + related links, role/signal-aware recommendation, 14 specialists, v4 tool catalog roles |
| `tests/v4-lifecycle.test.ts` | Unit/API | Happy-path verify→auto-retest→quality gate→promotion; 15+ rejection cases (unverified, missing/fixed/inconclusive/failed auto-retest, controls, weak hygiene, scope, policy excluded host/category/partial/narrow, duplicate, completeness, CVSS, evidence hashes); main findings/candidates/counts/task/report separation |
| `tests/v4-chat-policy.test.ts` | Unit/E2E | Policy parser/authorization/exclusion override/private fetch refusal/injected discovery sanitization/ScopeEngine; Chat no-auth ask→manual authorization→task completion→prompts/impact/retest/chain/status/steer/pause/resume/isolation; policies API + gateway enforcement |
| `tests/v4-planner-chains-impact.test.ts` | Integration/E2E | Planner tool/graph/frontier/collab/validator/role restrictions/multi-load; autonomous dispatch bounded; chain engine + fresh chain verification/rejection; impact demonstrated/not demonstrated no severity inflation; automatic post-promotion chain stage via mock Pi pipeline |
| `tests/v4-platform.test.ts` | Integration | 8 role routing/fallbacks, per-role model ledger/cost, settings validation, system health v4 counts, prompt usage |
| `tests/v4-cli.test.ts` | CLI E2E | chat, policies, findings promoted-only, candidates, prompts, exploration, chains, impacts, steer/cancel, benchmark |
| `tests/v4-benchmark.test.ts` | Benchmark | 36 scenarios/18 classes deterministic engine + lifecycle assurance + chain/impact/policy/prompt-injection + scripted mock pipeline + honest live status + confidence intervals |
| `tests/dashboard.test.ts` (flow 3) | Browser E2E | Chat workspace, Candidates, Chains, Impacts, Policies, Prompts, Benchmarks, promoted-only Findings, task v4 tabs/Coverage dims, steer active task; zero console/page/HTTP errors; screenshots 24–32 |

To regenerate screenshots: `npm run build && DRIFT_SCREENSHOT_DIR=docs/screenshots node --test --test-concurrency=1 dist/tests/dashboard.test.js`.

Windows/Wine test is updated for v4 (version 4.0.0, 14 specialists) but requires `DRIFT_WINE_TEST=1`, `DRIFT_WINE_PREFIX`, `DRIFT_WIN_NODE`; it skips cleanly when unavailable. Live TokenRouter test skips unless `TOKENROUTER_API_KEY` is set (never commit keys).
