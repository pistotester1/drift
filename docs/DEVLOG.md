# Development Log

Persistent record of work performed for ProofHound. All times UTC, 2026-12-20.

## Final status

- **Product:** complete. Server + CLI + REPL + dashboard + Pi integration + provider management + verification + retests + reports + research/docs/tests delivered in `/data/workspace/proofhound`.
- **Latest full Linux suite:** 33 passed, 0 failed, 2 skipped (optional TokenRouter live, Wine gated) — see TEST_REPORT.md.
- **Latest Windows runtime (win32 Node under Wine):** 1 passed, 0 failed (full daemon/provider/Pi/verification/retest/pause-resume/restart/report workflow).
- **Open blockers:** none in tested core workflows.
- **Known unverified items:** live TokenRouter chat with real key; native Windows OS and Windows browser runtime; long timeout/approval-timeout waiting; external audit/soak. See TEST_REPORT.md.

## Timeline / checkpoints

### 1. Environment audit & research
- Audited machine: Node 22.23.3, npm 10.9.9, Chromium `/usr/bin/chromium`, no Docker daemon, no gh auth, no wine initially, `/data` nearly full (must keep project compact).
- Cloned and studied Strix, Shannon, PentAGI, CAI, ARTEX, Pi (read-only research copies under `/var/tmp/research`).
- Wrote source-grounded analyses (`docs/research/01-strix-shannon.md`, `02-pentagi-cai-artex.md`, `03-pi-architecture.md`; subagent research pass failed once then retried successfully).
- License audit: ARTEX AGPL + MIT web ambiguity; Shannon AGPL; CAI MIT + proprietary research-only; PentAGI MIT core/EULA; Strix Apache-2.0; Pi MIT → only Pi used as runtime dependency; no reference code copied.
- Confirmed TokenRouter official base URL via docs (`https://api.tokenrouter.com/v1`) and probed live `/v1/models` (401 without/with fake key, reachable).
- Chose architecture: Node/TypeScript ESM, built-in `node:sqlite`, Pi RPC subprocess + original gateway extension, React/Vite dashboard served by the API server, Commander CLI sharing the API.

### 2. Backend core (verified by compile + dev E2E)
- Implemented config/paths, AES-256-GCM secret box, redaction, SQLite schema, repositories (providers/projects/tasks/traffic/findings/retests/approvals/reports/audit/settings), scope engine (domain/URL/IP/CIDR/ports/DNS), provider service (TokenRouter seed/models/tests/Pi models.json), Pi RPC client, prompts, orchestrator, tool gateway, HTTP tool, browser manager, recon/probes, reports, API server, Pi extension.
- Verified first real Pi assessment + verification + retest through dev server with a mock OpenAI-compatible LLM and a local vulnerable lab.
- Bugs fixed: missing `agent_token_hash` column; retest launched assessment loop; scope validation errors; etc.

### 3. Dashboard
- Built React 19 + Vite SPA (14 pages/flows), custom CSS design system, SSE live provider, toasts, modals, responsive layout.
- Fixed SSR/no: missing global `/api/events` endpoint; `.menu-btn` display overridden; bar tracks inline spans invisible; method badges wrapping; verification panel showing retest verdict. Regenerated screenshots into `docs/screenshots/`.

### 4. Terminal interface
- Implemented Commander CLI: daemon lifecycle, auto-start, providers, projects/scope, tasks (create/watch/logs/pause/resume/stop/cancel/restart/delete), findings, retests, approvals, reports, settings, audit, REPL.
- Verified CLI workflows via integration tests and manual dev runs; added `settings` commands for configuration parity.
- Fixed hidden-prompt / auto-start notice behavior (notice on stderr even in JSON mode so stdout remains valid JSON).

### 5. Automated test suite & bugs fixed
- Added unit tests (crypto/scope/providers/reports/platform), API/security tests, gateway integration tests, real Chromium browser tests, real Pi E2E tests, lifecycle tests (restart/pause/resume/cancel/stop/retest/restart task/turn limit), CLI tests, Playwright dashboard E2E, optional TokenRouter live test, win32-under-Wine E2E test.
- Fixed during test iterations:
  - report unit: HTML/Markdown `fixed` case, retest evidence IDs missing, JSON task finishSummary secret leak;
  - API: provider validation status 400 vs 404, scope normalization 500→400, static traversal fallback;
  - gateway: toolHttp scope violation text/flag consistency, cookie header redaction test fixture;
  - lifecycle: **Pi session resume race after immediate pause/resume** (old Pi process still exiting; fixed by cleanup ordering/awaiting run removal before resume; verified in retest pause/resume test);
  - CLI: auto-start notice, watch initial paused event assumption;
  - Dashboard test locators and UI scope type selection; test passes with zero browser errors.
- Final suite run: 33 pass / 0 fail / 2 skipped; Wine test 1 pass.

### 6. Windows validation
- Installed `wine64` 10.0 and downloaded official Windows Node v22.23.3 x64 zip (in `/var/tmp/win`, outside project).
- Manual Windows runs: `doctor`, daemon `start`/`status`/`stop`, providers, project, full Pi assessment/verification/reports, retest fixed, pause/resume, report download, dashboard loaded via browser against Windows Node server, zero errors.
- Automated as `tests/windows-wine.test.ts`; passes on final build.
- Documented Wine vs native Windows limits in `docs/WINDOWS_TESTING.md`; added example GitHub Actions workflow at `docs/ci-example.yml` for native windows-latest/ubuntu-latest (not executed here; cannot be uploaded under `.github/workflows` with the initial gh OAuth token because it lacks `workflow` scope).

### 7. Documentation & packaging
- README, Architecture, CLI reference, User guide, Security, API, Testing, Test report, Windows testing, Research summary, Third-party notices, Dev log, Apache-2.0 LICENSE, `.gitignore`, package metadata, screenshots.
- Git repository initialised with commits; no `node_modules`, `dist` or `web/dist` checked in.

## Failed approaches / discarded ideas
- Developing with Windows pipes directly via Wine caused Node `EBADF` on stderr; worked around in the optional Wine test by redirecting stdout/stderr to files. Not an issue in the product code; Linux pipes/CLI work normally.
- Initial attempt to resume Pi session immediately after aborting the old process made the new Pi process abort the first request with no mock call; fixed robustly in orchestrator cleanup order (not worked around).
- Considered separate task DB/cache for retests/verification; rejected — retests are tasks sharing the same DB/events/controls.
- Considered using Docker/Python scanners; rejected for footprint/cross-platform/allowed-tools control. Node-native gateway tools chosen.

## Pending / future improvements (not blockers)
- Native Windows CI run and Windows Chrome/Edge browser runtime verification.
- Live TokenRouter smoke with user-provided key.
- Optional SARIF export, rate governor, more playbooks/check modules, packaging installers.
- Longer timeout/approval-timeout E2E and load/soak testing.
