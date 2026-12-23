# DRIFT Development Log

## 0.9.2 delivery checklist (2026-12-23)

- [x] Audited 0.9.1 implementation first; fixed confirmed high-impact issues recorded in `docs/AUDIT_0_9_2.md` (MCP header redaction/session binding, weak single-sample SQLi timing, SQLi auth-bypass + JSON baseline classification, inline script/link discovery extraction, business-logic JSON tamper parsing).
- [x] Expanded vulnerability coverage: approval-gated `csrf_probe` action/analyzer integration; blind time-based SQLi probes with repeatable >=3-sample separation; SQLi authentication-bypass proof.
- [x] Expanded MCP/agentic testing: JSON + SSE/Streamable HTTP parsing, confined newline-JSON stdio client, cross-session persisted prompt injection, static `suspicious_configuration` risk classification (distinct from demonstrated violation), excessive permission/missing confirmation/agent identity confusion/cross-tenant tests; honest WebSocket transport limitation documented.
- [x] Expanded discovery: WebSocket endpoints, SPA routes, API-version endpoints, hidden inputs propagated from HTML/JS; parser fixes.
- [x] Expanded FP intelligence: category-aware clustering, poisoned/low-quality filters, conflicts, privacy-normalized representatives, pseudonymous traceability, lesson-impact API/CLI; human confirmation still mandatory.
- [x] Additive schema v11 performance indexes with route-plan/restart regression tests; released migrations untouched.
- [x] Frozen 14-environment/72-scenario benchmark manifests + reproducible deterministic runner + scripted orchestration layer; executed repeated-run artifact with separated metrics.
- [x] Live-model harness with env-only redaction, model discovery/compatibility, explicit multi-model support, retries/timeouts/token/cost/wall budgets, failure classification, real gateway tool execution, independent evidence verification and frozen GT scoring; executed honest live runs for real Juice Shop Docker and controlled DVWA environments using provided key via env only.
- [x] Version bump to 0.9.2 across package/shared/tests; CI/workflow updated and `docs/ci-example.yml` synced; docs/reports updated; no new dependencies (license/notice audit unchanged).
- [x] Final verification at 0.9.2: typecheck/build PASS; focused new suites 9/9 PASS; final full Linux suite **168 tests · 166 passed · 0 failed · 2 skipped** (~492s); Wine/win32 **1 passed · 0 failed** (~124s). Live-model artifacts executed with env-only TokenRouter key (no secret in repo/artifacts).
- [ ] Hosted GitHub Actions execution: workflow prepared locally at `.github/workflows/ci.yml` and synced with `docs/ci-example.yml`; commit/push of `.github/workflows/ci.yml` was attempted after the 0.9.2 release push and rejected by GitHub (`refusing to allow an OAuth App to create or update workflow .github/workflows/ci.yml without workflow scope`). The workflow commit was rolled back locally; `.github/` remains untracked and hosted CI was not executed. Run `gh auth refresh -h github.com -s workflow` then commit/push `.github/` to enable hosted CI.

Persistent record and delivery checklist for DRIFT v2. Dates/times UTC, 2026-12-20.

## Final status (v2.0.0)

- **Product:** complete v2 upgrade in `/data/workspace/drift`; published to the existing GitHub repository with history preserved (see repository remote/commit log).
- **Identity:** DRIFT everywhere — terminal, dashboard, docs, config, package (`drift-security@2.0.0`, binary `drift`), env vars (`DRIFT_*`), session cookie (`drift_session`), Pi provider prefix (`drift-*`), reports, research comparisons. No old product references remain in source/tests/docs.
- **Full Linux suite (latest):** **40 passed, 0 failed, 2 skipped** (optional live TokenRouter and optional Wine, run separately) — 42 tests total, 90.9 s, build + Playwright included. See [TEST_REPORT.md](TEST_REPORT.md).
- **Windows runtime (win32 Node v22.23.3 under Wine 10.0):** **1 passed, 0 failed, 0 skipped** (33.4 s) — full daemon/provider/Pi/verification/retest/v2 CLI parity/SARIF/pause-resume/reports workflow.
- **TypeScript typecheck:** `npm run typecheck` passes (server + web).
- **Dashboard E2E:** 2 multi-stage flows, 23 screenshots regenerated, zero console/page/HTTP errors.
- **Open blockers:** none in tested core workflows.
- **Known unverified items:** live TokenRouter chat with a real key; native Windows OS + Windows browser runtime; hosted CI workflow execution; long approval-timeout/load-soak testing; external security audit. See TEST_REPORT.md / WINDOWS_TESTING.md / SECURITY.md.

## v2 delivery checklist

- [x] Rebrand all product surfaces and internal identifiers (`drift_*` tools/env/data, cookie, Pi provider IDs, package name/version, binary, reports, UI, docs, screenshots).
- [x] Schema v2: `agent_sessions`, `knowledge_entries`, `assets`, `task_plan_items`, `webhooks`.
- [x] Repositories/services: knowledge, assets, plans, webhooks, notification webhook dispatcher with HMAC signing.
- [x] Multi-agent delegation: `drift_delegate`, 6 specialist presets, shared task scope, separate specialist Pi sessions/agent dirs, hashed session tokens + revocation, serialized delegation, abort propagation, turn/time budgets, structured summaries/finding attribution, lead/specialist prompts and event/checkpoint stream.
- [x] Agent memory: `drift_memory` read/write, project knowledge API/CLI/UI CRUD, prompt digests, verifier finding-claim exclusion, automatic finding/verdict memory upserts.
- [x] Attack-surface graph: auto-ingestion from targets/HTTP/findings/recon v2, `drift_assets`, assets API/UI/CLI, deletion.
- [x] Engagement plan: `drift_plan`, plan APIs, Task detail Plan tab, CLI `plan`, prompt summary, counts/progress.
- [x] Skills/playbooks: 8 markdown playbooks, catalog metadata, `drift_skill`, full-playbook API/CLI/UI reader.
- [x] Recon v2: crawl, JS analysis, OpenAPI JSON/YAML, GraphQL introspection, JWT analysis, content discovery; `yaml` dependency; asset ingestion.
- [x] Evidence integrity: SHA-256 verification for traffic/artifacts/notes via API/CLI/UI, audited, tamper-tested.
- [x] Reports: SARIF 2.1.0 (falsified excluded, rules/fingerprints/properties) + DRIFT editorial HTML/Markdown/JSON updates + 4-format auto-report; CLI/UI/API format support.
- [x] Integrations: webhooks CRUD/test/enable/disable, encrypted secrets, HMAC-SHA256 delivery, event mapping, UI + CLI + API.
- [x] System health: detailed diagnostics API, CLI `system health`, dashboard System health page with storage/memory/errors.
- [x] Dashboard redesign: Carbon & Signal design system, bundled Space Grotesk + JetBrains Mono (OFL notices), new radar logo/favicon, grouped navigation, command palette (`⌘K`/`Ctrl+K` with keyboard navigation), new pages (Attack surface, Memory & knowledge, Agents, Tools & skills, Integrations, System health), Plan tab, evidence integrity UI, SARIF reporting UI, skip link/aria/focus/responsive/mobile sidebar, regenerated 23 real E2E screenshots.
- [x] CLI parity: new commands (`assets`, `knowledge`, `plan`, `agents`, `tools`, `skills`, `integrations`, `system health`, `findings integrity`), `--endpoint` webhook URLs (global `--url` conflict resolved), JSON output.
- [x] Tests: v2 capability suite, real-Pi multi-agent delegation E2E, evidence tamper tests, SARIF validation, webhook receiver/HMAC tests, CLI v2 tests, dashboard v2 E2E (incl. responsive), Wine v2 CLI parity; full Linux suite + Wine pass.
- [x] Docs: README, FEATURE_MATRIX, ARCHITECTURE, API, CLI, USER_GUIDE, SECURITY, TESTING, TEST_REPORT, WINDOWS_TESTING, DEVLOG, RESEARCH_SUMMARY, THIRD_PARTY_NOTICES + OFL-1.1, CI example, screenshots.
- [x] Package metadata: `drift-security@2.0.0`, files include `skills`, keywords/repository/homepage, lockfile synced.
- [x] Secret scan and old-name scan clean; no tokens/PATs committed.

## v2 timeline

### 1. Rebrand & schema baseline
- Moved working repo into `/data/workspace/drift` and preserved git history.
- Global replacement of old product identifiers across 64 files; package renamed `drift-security@2.0.0`; binary `bin/drift.js`; `VERSION='2.0.0'`.
- Renamed residual internal identifiers discovered during audit: session cookie `drift_session`, Pi provider prefix `drift-`, RPC debug env/IDs, Wine test env `DRIFT_WINE_*`; removed old lab strings.
- Added shared types and SQLite schema v2 tables + repositories (`knowledge`, `assets`, `plans`, `webhooks`), `agent_sessions` methods on TaskRepo, notification service, catalog + `skills/`.

### 2. Backend multi-agent & gateway
- Implemented `ToolGateway` methods `toolMemory`, `toolPlan`, `toolAssets`, `toolSkill`, `toolDelegate`; role tool matrices; specialist token verification via `agent_sessions`; auto asset ingestion in HTTP/browser/recon/finding flows; auto memory upsert on finding save and verdict/retest updates + `finding.verified` event.
- Implemented `Orchestrator.delegate` with delegation lock, auxiliary Pi runs (`subRuns`), specialist-specific launch prompts/agent dirs/session tokens, token revocation cleanup, turn/time limits, abort propagation, pause/stop/cancel/shutdown handling for aux runs, structured summary/finding attribution, delegation events/checkpoints. Verified real-Pi delegation E2E with `source=specialist:web`, auto memory/asset/plan, verifier confirmation and session revocation.
- Implemented recon v2 actions and `yaml` dependency.
- Extended `prompts.ts` for memory digest/plan/skills/assignment injection and specialist role.
- Fixed bugs found: knowledge PATCH was creating instead of updating (added repo `update` and API use); verifier/retest were missing `drift_plan` in role allowlist; test discovery of specialist role denial message; system health storage fail correctly reflected near-full disk.
- Reports: added SARIF renderer/format integration and DRIFT editorial HTML/Markdown styling.

### 3. API & CLI v2
- Added API routes: catalog, skills/:name, system/health, assets summary/list/delete, knowledge CRUD/list, webhooks CRUD/test, task plan CRUD, finding evidence-integrity, report SARIF content types, enriched dashboard fields; expanded detail plan fields; SSE new event types registered client-side.
- Added CLI commands/views in `src/cli/commands/ops.ts` and findings integrity; wired Commander groups; added knowledge update, assets remove, plan delete, integrations update; resolved `--url` global conflict by using `--endpoint` for webhook URLs; fixed skill show to fetch full playbook API.
- Extended CLI tests for full v2 surface and SARIF; all pass.

### 4. Dashboard redesign (Carbon & Signal)
- Bundled local variable fonts Space Grotesk + JetBrains Mono (OFL 1.1; 62 KB total) with `@font-face`, local offline loading.
- Rebuilt logo/favicon (radar sweep + signal lime), icon set additions, login page, layout/sidebar/topbar, command palette (keyboard navigation, dynamic project/task/finding search, global Escape), skip link and ARIA enhancements.
- Rewrote `web/src/styles.css` (~1400 lines) as a coherent graphite/signal design system covering all existing + v2 components, responsive breakpoints (1220/980/660), focus states, reduced motion.
- Added pages: Attack surface, Memory & knowledge (CRUD modal), Agents (flow/role/specialists), Tools & skills (tools/playbooks/environment tabs, reader, binary refresh), Integrations (signed webhook CRUD/toggle/test), System health (checks/storage/memory/errors); added routes.
- Enhanced Overview (v2 signal strip/new live events), Task detail (Plan tab with add/check/status/delete counts/progress; updated report formats; new event icons), Finding detail (**Verify integrity** panel/digest/items), Reports (SARIF default format + copy).
- Verified dashboard visually from regenerated E2E screenshots; fixed label case transform that broke provider "Default" text, added global Escape handling for palette, removed duplicate New task button.

### 5. Tests & iterative fixes
- Added `tests/v2-capabilities.test.ts` (4 tests): catalog; recon v2 + assets; knowledge/plan + verifier read-only + specialist delegation/finish denial; integrity tamper (traffic + note) + SARIF + webhooks HMAC/events/disabled/secret non-leak + health/audit.
- Extended `tests/e2e-agents.test.ts` with real-Pi multi-agent delegation E2E; mock LLM supports specialist role + `[DELEGATE_TEST]` lead path.
- Extended `tests/dashboard.test.ts` with v2 workflow: command palette, health, assets, knowledge CRUD, agents, tools/playbooks/binaries, signed webhook real delivery/toggle/delete, task plan CRUD, finding integrity, SARIF row, mobile viewport; 23 screenshots.
- Extended `tests/cli.test.ts` with v2 CLI suite; `tests/windows-wine.test.ts` with v2 CLI parity on win32.
- Fixed during iteration: knowledge PATCH update-by-id; verifier missing plan tool; specialist denial message/strict role allowlist; provider "Default" text-transform assertion; command palette Escape focus edge; plan test title; CLI `--url` conflict; system health disk fail expected in assertions; old-name test fixture remnants.
- Full suite: **42 tests, 40 pass, 0 fail, 2 skipped**; Wine: **1 pass**.

### 6. Docs, notices, screenshots, packaging
- Rewrote README for v2 with capability matrix, architecture, screenshots, parity table, testing/security summaries.
- Added `docs/FEATURE_MATRIX.md`; rewrote ARCHITECTURE, API, CLI, USER_GUIDE, SECURITY, TESTING, WINDOWS_TESTING, TEST_REPORT; refreshed DEVLOG, NOTICES (+ OFL-1.1 text); CI example remains `docs/ci-example.yml` (token lacks workflow scope).
- Regenerated 23 screenshots (01–14 updated, 15–23 new) via `DRIFT_SCREENSHOT_DIR=docs/screenshots npm test`.
- Package metadata/files updated; no secrets committed; old-name/secret scans clean.

## v1 baseline (condensed history)

DRIFT v1 established the foundation: original TypeScript server + built-in SQLite, Pi RPC integration with no-built-in-tools + gateway extension, scope engine, HTTP/browser/recon tools, task orchestrator with pause/resume/restart/cancel/stop/recovery, independent verifier with fresh evidence rules, retest tasks, approvals, provider management with TokenRouter first-class + encrypted keys, reports (MD/HTML/JSON), Commander CLI/REPL with daemon auto-start, React dashboard, Playwright E2E, CLI/API/gateway/browser/lifecycle test suites, Wine win32 runtime validation, research/license audit, docs and screenshots. v1 final: 33 pass / 0 fail / 2 skipped; Wine 1 pass.

### v1 lessons preserved
- Windows Wine pipes occasionally yield `EBADF` on stderr; Wine test redirects stdio to files (product code unaffected).
- Resuming Pi immediately after aborting the old process races cleanup; orchestrator now fully cleans up old run/process before pause returns/resume launches (regression tested).
- Retests are tasks sharing the same DB/events/controls rather than a separate cache.
- No Docker/Python scanners; native Node gateway tools preserve footprint, cross-platform and allowed-tools control.

## Failed/discarded ideas in v2
- Considered storing scopes/session state in a separate store for specialists; rejected — reusing task scope/plan/knowledge with a scoped session token keeps one source of truth and revocation simple.
- Considered rendering playbooks client-side from imported markdown; rejected — serving playbook content from `/api/skills/:name` keeps UI and CLI consistent with agent `drift_skill` output and avoids duplicating docs in the bundle.
- Considered `--url` for webhook CLI option; commander conflict with global `--url` made it unreliable, so `--endpoint` is explicit and documented.
- Considered remote font CDN imports; rejected for local-first/privacy/CSP — bundled OFL woff2 files locally.

## Future improvements (not blockers)
- Native Windows CI run + Windows Chrome/Edge browser-tool/dashboard execution.
- Live TokenRouter smoke with user key.
- Rate governor/request budget controls; longer soak/performance benchmarks; external security review.
- Additional specialist presets/playbooks (cloud, mobile, GraphQL-specific) and optional CI integrations.


---

# v3 Deep Security Engine Transformation (v3.0.0)

Branch: `v3-deep-engine` (from v2 `3f85ffb`). Date: 2026-12-20.

## v3 delivery checklist

- [x] Security core: `security/network.ts` private/reserved IPv4/IPv6 classification (mapped/NAT64), DNS TTL cache + pinned connections, explicit IP/CIDR local policy; scope rewritten externally and tested.
- [x] HTTP hardening: response/decompression caps, total wall-clock deadline, GET no-body, origin-scoped cookies, cross-origin redirect stripping + state-change redirect block.
- [x] Browser egress proxy (HTTP/CONNECT/upgrade, pinned IP, governor, provenance, service-worker deny), per-role profiles, TLS verify default, sandbox-first launch, ServiceWorker register block in depth.
- [x] Resource governor (per-task requests/host/concurrency/rate/burst/size/tool/external runs/timeouts) wired into HTTP/proxy/browser/adapters + settings API/CLI/UI.
- [x] Provider/cost: pricing/free/tags/endpoints parsing, real `piModelsConfig` costs, atomic role resolution, corrected thinking defaults/fallback, live probe endpoint/CLI/UI (streaming/tools/JSON/reasoning/usage/retries/timeout/redaction), token/cache/cost ledger & costBasis; mock probe tests pass. Live TokenRouter probe awaiting key in env.
- [x] Evidence & verification: category/machine-evidence gate, strict verdict fields, fresh session/run-bound evidence, finding assignment, single-shot verdicts, retest comparison/no auto-confirm, coverage+plan finish gate, provenance across traffic/artifacts/evidence, signed hash-chained manifests with live verify (API/CLI/UI/tests), deep report redaction + content security headers.
- [x] Hunting engine: 17 controlled test actions with negative controls/evidence/coverage; benchmark 24 scenarios (12 classes × pos/neg) precision/recall 1/1 FPR/FNR 0/0 on local lab.
- [x] Recon depth: HTML parser crawl, acorn AST JS analysis, source maps, pinned TLS chain/hostname, DNS SPF/DMARC/classification, takeover leads, OpenAPI/GraphQL/JWT improvements, parameters/auth_surface/api_inventory/playbook precheck + asset ingestion/edges.
- [x] External adapters: 9 tools (`nuclei`, `httpx`, `subfinder`, `katana`, `naabu`, `dnsx`, `ffuf`, `semgrep`, `zap`) with fixed argv/no shell, input allowlists, scope pre/post-filtering (observations/assets/result rows), workspace/env isolation, timeout/abort process-tree kill, raw artifact, ledger, coverage/events, operator API/CLI; mock executable tests.
- [x] Approvals: atomic decide race, timeout/abort/cancel waiter settlement, heuristic risk score/reasons; UI/API risk badges; tests.
- [x] Asset graph edges table/ingestion/API/CLI; recovery run ledger interruption; task delete cleanup.
- [x] API/CLI/UI parity: v3 routes, CLI commands, REPL findings fix; dashboard additions preserve Carbon & Signal (Settings limits, Providers probe/free labels, Task Coverage/Runs & tools/manifests, approval risk).
- [x] Benchmark harness `tests/helpers/benchmark-runner.ts`, `scripts/benchmark-v3.mjs`, JSON/Markdown results `docs/BENCHMARK_V3.{json,md}`, test `v3-benchmark.test.ts`.
- [x] Docs: AUDIT_V3, V3_RESEARCH_MATRIX, BENCHMARK_V3, README, FEATURE_MATRIX, ARCHITECTURE, API, CLI, USER_GUIDE, SECURITY, TESTING, TEST_REPORT, WINDOWS_TESTING, THIRD_PARTY_NOTICES (new MIT deps + adapter upstream licenses), DEVLOG, CI workflow.
- [x] Full Linux suite + Wine v3 validation; screenshots regenerated; package version 3.0.0; no secrets committed.
- [ ] Live TokenRouter full probe/assessment: blocked in this session because `TOKENROUTER_API_KEY` is not present in the environment. Earlier live `/v1/models` validation was done with the user-supplied key; `tests/tokenrouter-live.test.ts` is ready and skipped until the env var is set. Do not commit the key.
- [ ] `.github/workflows/ci.yml` upload to GitHub: workflow authored (also at `docs/ci-example.yml`) but push rejected because current OAuth token lacks `workflow` scope (`gist, read:org, repo`). Local untracked copy remains at `.github/workflows/ci.yml`; run `gh auth refresh -h github.com -s workflow` and commit/push it to enable hosted CI. Hosted execution not run here.

---

# v4 Next Generation of Autonomous Security Research (v4.0.0)

Branch: `v4-autonomous-intelligence` (from pushed v3 `main` `e4804a6`). Date: 2026-12-21.

## v4 delivery checklist

- [x] Shared v4 types (`VERSION='4.0.0'`, phases, roles, autonomy, lifecycle, chain/impact/policy/chat/prompt/exploration types) and schema v4 tables/columns (prompt_versions, exploration_nodes/edges, collab_messages, promotion_retests, finding_lifecycle_events, chains/chain_components, impact_assessments, conversations/messages, policies; enriched findings/tasks/sessions/runs/coverage).
- [x] Repositories/services: prompts, exploration, collab, promotion retests/lifecycle events, chains, impact, conversations, policies, quality-gate/lifecycle service, planner/exploration frontier, chain engine, impact engine, policy parser/discovery/enforcement, ChatService.
- [x] Dual prompt ecosystem: global core + 17 versioned role prompts, dynamic composer with target/phase/coverage/exploration/findings/plan/memory/policy/playbooks/model/capabilities context, independence exclusions, prompt render version/hash persisted per run and exposed via API/CLI/UI.
- [x] 26 structured playbooks with all 17 required sections, related-playbook links, role/recon-aware recommendation and multi-load (`drift_skill`); 14 specialist presets; catalog/tool additions (`drift_planner`, `drift_collab`, `drift_chain`, `drift_submit_chain`, `drift_impact`, `drift_submit_impact`, `drift_validate`).
- [x] Strict promoted-findings lifecycle: candidate → independent fresh-evidence verifier → mandatory automatic pre-promotion retest (fresh retester session) → deterministic quality gate → promoted; main findings/counts/reports filtered promoted-only; candidate verification queue internal with lifecycle detail/events/quality-gate checks/auto-retests.
- [x] Pipeline orchestration: planner seed, autonomous dispatch only for autonomous tasks (≤2 high-value specialist nodes), verification loop, auto-retest + quality gate per confirmed candidate, duplicate prescreen, chain analysis stage (fresh chain-analyst) for proposed chains, impact/escalation stage (fresh impact_escalation) for promoted findings, finalize/report; steering support; pause/cancel cleanup of stage/ephemeral sessions.
- [x] Chat-to-Hunt workspace + API/CLI/UI: persistent conversations/messages/context, no-auth ask, manual operator policy/authorization creation, safe official policy discovery (public-only), project/task creation with policy/scope/approval/autonomy, steering focus, pause/resume/continue/stop/cancel/restart, retest, chain check, status summary, conversation isolation/deletion.
- [x] Policy/scope intelligence: conservative structured parsing, manual authority, target-content scope-expansion prevention, excluded-asset override in ScopeEngine, policy eligibility in quality gate, policy API/CLI/UI, audit trail.
- [x] Chain & impact engines + gateway/API/CLI/UI: rule-based proposals only from promoted findings, fresh chain-analyst verification, combined impact requirement, unrelated rejection, single-shot verdicts; controlled impact hypotheses with demonstrated/not_demonstrated/inconclusive/blocked, advisory severity only, never inflates finding severity.
- [x] Model routing/reliability: 8 role configs with verifier/assessment fallbacks, settings API/CLI/UI (incl. defaultAutonomy/autonomousPlanning), per-role runs ledger/cost verification; v4 system health counts; benchmark endpoint `/api/benchmark`.
- [x] Dashboard v4 preserving Carbon & Signal: Chat workspace, Candidate verification queue, Chains, Impacts, Policies & scope, Prompts, Benchmarks; Findings promoted-only + candidates link; Task tabs Candidates/Exploration/Chains/Impacts/Prompts + richer Coverage dimensions + steer input; Settings 8 roles/autonomy; Agents 14 specialists/17 prompt roles; Tools & skills 26 playbooks with related links; layout/command palette updates.
- [x] CLI v4 parity: chat (alias conversations), candidates, chains, impacts, policies, prompts, exploration/planner, benchmark; tasks steer + create autonomy/policy/conversation + coverage rich dims; findings --lifecycle/--include-candidates; settings stage-role/default-autonomy/autonomous-planning flags; `benchmark` view.
- [x] Tests v4: prompts/playbooks/catalog, lifecycle/quality gate unit+API, policy/chat E2E, planner/chain/impact/autonomous dispatch/automatic chain stage, model routing/cost/health, CLI parity, dashboard v4 flow; updated existing v3 expectations for version/counts/promoted lifecycle. Full Linux suite **83 tests · 81 passed · 0 failed · 2 skipped** (tokenrouter-live, windows-wine).
- [x] Expanded v4 benchmark: 36 scenarios/18 classes ×3 repeats deterministic engine, lifecycle assurance (18 verified/promoted, auto-retest 18/18 + fixed blocked, 0 unpromoted visible in main API, internal queue 20), chain/impact/policy/prompt-injection checks, scripted mock-LLM pipeline tokens 7530/850 cost $0.0504, live LLM honesty section, Wilson CIs/limitations; `docs/BENCHMARK_V4.{json,md}`, `scripts/benchmark-v4.mjs`, npm script.
- [x] Docs: AUDIT_V4, V4_RESEARCH_MATRIX, BENCHMARK_V4, README, FEATURE_MATRIX, ARCHITECTURE, API, CLI, USER_GUIDE, SECURITY, TESTING, TEST_REPORT, DEVLOG, CI example/workflow; package version 4.0.0 synced.
- [x] Screenshots regenerated for v4 pages (01–32) by real Playwright E2E.
- [ ] Live TokenRouter/LLM end-to-end benchmark: not executed because `TOKENROUTER_API_KEY` is absent in the environment; no key was written to files/logs/commits. Optional `tests/tokenrouter-live.test.ts` ready/skipped.
- [ ] Wine/win32 validation in v4: Wine/win32 Node not installed in this environment; Windows test updated for v4 and skip-gated. Historical v3 Wine run remains prior evidence.
- [ ] Hosted CI workflow push/execution: `.github/workflows/ci.yml` updated locally (and `docs/ci-example.yml` tracked), but GitHub token lacks `workflow` scope; hosted CI was not executed.

## v4 iterative fixes captured during delivery

- Fixed duplicate rule scope for restarted/multi-task project findings; fixed auto-retest single-shot record handling.
- Fixed policy parser negative lookbehind (`Not accepted...` no longer allowed), out-of-scope override, injected unrelated asset scope expansion, host:port scope duplication, platform lookup skip for IP targets.
- Fixed planner seed return/idempotency and coverage-gap specialist inference; fixed finding list hydration in chain engine and chain proposal dedupe.
- Fixed policy/exploration repository patch merge undefined overwrites; fixed conversation message `rowid` subquery.
- Fixed chat status/authorization intent collision and empty-state composer; fixed status summary without linked task.
- Fixed quality-gate policy-aware scope/included-asset validation; fixed gateway role allowlist for `drift_impact` and extension schemas.
- Fixed dashboard base tests for v4 counts/version and case-sensitive text assertions.


---

# v5 — Unified Autonomous Security Research Platform (v5.0.0)

Branch: `v5-unified-intelligence`. Date: 2026-12-21. Full persistent checklist: [V5_DEVLOG.md](V5_DEVLOG.md). Audit: [AUDIT_V5.md](AUDIT_V5.md). Benchmark: [BENCHMARK_V5.md](BENCHMARK_V5.md). Comparison protocol: [COMPARISON_V5.md](COMPARISON_V5.md).

Summary of delivered work:
- Continuous hybrid planner (goals/hypotheses/intents, expected-value scoring rationale, dedupe/closed reopen rules, worker leases/heartbeats/recovery/retries, triggered replanning, optional planner model, cycle ledger, finish gate, bounded parallel specialist dispatch).
- 38 structured playbooks, core/17 role prompts upgraded to v5, token-budgeted full playbook retrieval + hashes/unloaded list/section trimming, cross-playbook bundles, playbook load ledger, deterministic prompt evaluation rubric + A/B API/CLI/UI, curated false-positive lessons injected into prompts.
- Mandatory validator triage with validation plan, deterministic verification/retest evidence validator (provenance/freshness/reuse/hash/controls/class-specific), quality gate triage requirement, demonstrated-only severity upgrade endpoint/tool.
- Graph-based multi-step ranked chain proposals with relation classes/rationale and complete-sequence fresh proof gate; multiple ranked impact hypotheses.
- Structured Chat intent engine (multi-intent, entities, context resolution, specialist/playbook assignment, plans, remaining-coverage explanation, target isolation) integrated with ChatService/policy safety.
- Hunting engine fixes (SQLi baselines/errors, structured NoSQL JSON, encoded XSS rejection) + `mass_assignment`, `idor_scan`, `session_compare`/`tenant_compare`.
- Real external binaries installed/verified through confined adapters: nuclei, httpx, subfinder, katana, ffuf, semgrep; adapter compatibility fixes.
- v5 benchmark: 72 combined deterministic scenarios (v4 36/18-class + v5 dev 12 + blind held-out 24/12-class), v5 assurance, autonomous mock pipeline telemetry, real OWASP Juice Shop + real adapters, honest live/competitor status, Wilson CIs.
- Schema v5 migration tested from simulated v3/v4 DBs; resilience tests for provider outage, browser recovery, large evidence; real Windows Node validation under Wine.
- Carbon & Signal UI additions (planner cycles/leases, prompt evaluation/playbook ledger, chain/impact rank/rationale/relations, demonstrated-only upgrade action); docs/README/package version/CI example updated.

Environment-blocked/honest status:
- Live LLM benchmark and live prompt A/B **not executed** — no provider API key (env only; no key written).
- Hosted GitHub Actions **not executed** — token lacks `workflow` scope; workflow file updated locally; remote attempt status recorded in TEST_REPORT.md.
- Competitor live benchmarks (ARTEX/Strix) **not executed** — no invented measurements; protocol/static comparison only.
