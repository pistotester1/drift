# DRIFT Development Log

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
