# Testing Guide

## Commands

```bash
npm run build            # tsc server/CLI/tests + vite dashboard
npm test                 # build + full suite; requires Chromium/Chrome/Edge for browser & dashboard tests
npm run test:unit        # unit tests only (no browser/LLM)
npm run test:core        # API, gateway, browser, agent E2E, lifecycle, CLI
npm run test:dashboard   # Playwright dashboard E2E
npm run test:wine        # optional real win32 Node under Wine (requires env, see below)
npm run typecheck        # server + web TypeScript checks
```

Environment hints:

- `INSTABOX_HEADLESS=1` prevents Playwright from opening windows on a shared desktop.
- `PROOFHOUND_SCREENSHOT_DIR=docs/screenshots` saves dashboard screenshots from the E2E test.
- `TOKENROUTER_API_KEY=sk-…` enables the live TokenRouter test (otherwise skipped).
- `PH_WINE_TEST=1 PH_WINE_PREFIX=… PH_WIN_NODE='Z:\…\node.exe' npm run test:wine` runs the Windows runtime test.
- Tests use ephemeral ports, isolated temp data directories, a local vulnerable lab (`tests/helpers/lab.ts`) and a deterministic OpenAI-compatible mock LLM (`tests/helpers/mock-llm.ts`). No external targets are contacted.

## Test inventory

| File | Kind | What it proves |
| --- | --- | --- |
| `tests/unit-core.test.ts` | Unit | AES-GCM encryption/tamper, redaction, fingerprints, scope engine (domain/URL/IP/CIDR/DNS/ports/IPv6/parsing attacks), provider defaults/payload parsing, report rendering/escaping/redaction/evidence/retest sections |
| `tests/unit-platform.test.ts` | Unit | Data directory resolution on win32/darwin/linux, loopback detection, browser discovery for Windows/macOS/Linux, harness/extension paths |
| `tests/api.test.ts` | Integration | Bearer/cookie auth, CSRF + Origin enforcement, Host-header DNS-rebinding guard, CSP/security headers, provider encryption-at-rest & no secret leakage across API/DB/audit, connection test/model refresh/failure modes, settings validation, project/scope/task validation, queued edit, invalid transitions, cancel/restart/delete referential integrity, internal endpoint auth, traversal, report CSP/dispositions |
| `tests/gateway.test.ts` | Integration | Scope enforcement on HTTP/redirect/DNS/ports (outside server receives zero requests), redacted stored traffic, cookie jars, approvals deny/approve/timeout mechanics, out-of-scope no-approval, pre-approved tasks, paused/stopping tool restrictions, role allowlists, evidence ownership, duplicate fingerprinting, confirmed/potential/falsified verdict rules and fresh evidence enforcement, manual triage override |
| `tests/browser-tools.test.ts` | Integration (Chromium) | Real navigation/snapshot/fill/screenshot artifact, scope-filtered subresource blocked at route layer, approval-gated click and evaluate_js, out-of-scope navigation blocked, browser disable setting, browser events |
| `tests/e2e-agents.test.ts` | E2E (real Pi) | Task → real Pi assessment via gateway → independent verifier sessions → 2 confirmed findings with verifier-owned fresh traffic → auto Markdown/HTML/JSON reports with no key leakage → retest fixed, still_present, then fixed on attempt 2 → comparison/history/report refresh |
| `tests/e2e-lifecycle.test.ts` | E2E (real Pi) | Pause → full server/platform restart → persisted events/session/provider key → resume completion; immediate cancel; graceful stop with steer/finish; retest pause/resume & concurrent-retest conflict; restart linked task; active delete guard; max-turn safe failure |
| `tests/cli.test.ts` | Integration | Daemon start/status/doctor/stop, providers/projects/scope/settings commands, task create/start/pause/resume/watch JSON/logs, findings show/list, reports download, approvals from terminal, retest from terminal, audit, REPL piped session, auto-start on fresh data dir |
| `tests/dashboard.test.ts` | E2E (Playwright) | Complete dashboard workflow with zero console/page/HTTP errors: project + scope, add/test provider, create & launch task, pause/resume, completion & live logs, findings tab/reports tab, finding evidence/verification, retest launch/pause/resume/fixed, triage, reports modal, approvals with API-created task synchronization, settings save, audit, findings filters |
| `tests/tokenrouter-live.test.ts` | Optional live | Store key, test against live TokenRouter `/v1/models`, refresh models, minimal live chat completion (skipped without key) |
| `tests/windows-wine.test.ts` | E2E (real win32 Node under Wine) | daemon start/stop/restart, provider add/test, Pi assessment + independent verification + reports, retest fixed, pause/resume, persistence (skipped unless enabled) |

## Notes on test design

- Real Pi processes are used in E2E tests; only the LLM endpoint is mocked. Pi runs with the same flags/extension as production and calls the real ProofHound HTTP API.
- The mock LLM only speaks the OpenAI chat-completions streaming protocol with tool calls; it is not a fake of ProofHound internals.
- The lab web app is intentionally vulnerable only for the tested classes (reflected XSS on `/search`, unauthenticated BOLA on `/api/users/:id`, open redirect, exposed `.env`) and has a `fixed` switch used for retest tests.
- Dashboard tests use the system Chromium discovered by `findBrowserExecutable()` (no browser download).
- Hidden-prompt CLI interaction is exercised via `--key-stdin` and non-TTY piped REPL; the raw-TTY hidden prompt is not automatically tested.

## Manual/ad-hoc validation performed

- Live HTTP probe of TokenRouter: unauthenticated/fake key `GET https://api.tokenrouter.com/v1/models` returns HTTP 401 JSON `Unauthorized`, confirming endpoint reachability and error shape; successful live chat was not possible without a valid key.
- Windows/Wine manual runs before automating: CLI help/version, doctor, daemon start, provider add/test, project create, full assessment/watch/findings/reports, retest/watch/download, pause/resume, daemon stop, doctor offline, dashboard/SSE loaded in a separate browser against the Windows Node server.
- Screenshots inspected for layout issues (found and fixed wrapping method badges, missing SSE endpoint, invisible bar fills, desktop menu button, verification panel showing retest verdict instead of initial verdict).
