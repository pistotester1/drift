# DRIFT v2 — Testing Guide

## Commands

```bash
npm run build            # tsc server/CLI/tests + vite dashboard build
npm run typecheck        # server + web TS checks (no emit)
npm test                 # build + full Linux suite; requires Chromium/Chrome/Edge for browser & dashboard tests
npm run test:unit        # unit tests only (no browser/LLM)
npm run test:core        # API, gateway, browser, agent E2E, lifecycle, CLI, v2 capabilities
npm run test:dashboard   # Playwright dashboard E2E (v1 flows + v2 pages/command palette/responsive)
npm run test:wine        # optional real win32 Node under Wine (env required)
```

Environment hints:

- `INSTABOX_HEADLESS=1` keeps Playwright from opening a window on a shared desktop.
- `DRIFT_SCREENSHOT_DIR=docs/screenshots` saves all dashboard screenshots during dashboard E2E.
- `TOKENROUTER_API_KEY=sk-…` enables the optional live TokenRouter test; otherwise skipped.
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
| `tests/dashboard.test.ts` | E2E (Playwright) | Workflow 1: project+scope, add/test provider, create/launch task, pause/resume, completion/live log, findings/reports tabs (4 reports), finding evidence/verification, retest launch/pause/resume/fixed, triage, reports modal (4 generated), approvals sync with API-created task, settings save/restore, audit, findings filter. Workflow 2 (v2): command palette keyboard navigate & Escape; system health; attack surface filters; knowledge create/edit/delete; agent fleet counts; tools/playbook reader/binary probe; signed webhook UI add/test delivery/toggle/delete; task Plan tab add/done/delete; finding evidence integrity UI; SARIF report row; mobile viewport menu/sidebar. Asserts zero console/page/HTTP errors and captures 23 screenshots when `DRIFT_SCREENSHOT_DIR` set |
| `tests/tokenrouter-live.test.ts` | Optional live | Store key, test against live TokenRouter `/v1/models`, refresh models, minimal live chat completion (skipped without `TOKENROUTER_API_KEY`) |
| `tests/windows-wine.test.ts` | E2E (real win32 Node under Wine) | daemon start/restart/stop, provider add/test, Pi assessment + independent verification + 4 reports, retest fixed, **v2 CLI parity on win32** (agents/tools/skills show, assets, knowledge update/delete, plan add/update/delete, findings integrity, SARIF create/show/download), pause/resume, persistence (skipped unless env set) |

## Test design notes

- **Real Pi, mock LLM:** E2E tests spawn actual Pi RPC subprocesses with production flags/extension/gateway. The mock LLM speaks OpenAI chat-completions SSE + tool calls deterministically for assessment, specialist, verifier and retest roles. It is not a fake of DRIFT internals.
- **Local lab:** intentionally vulnerable only for tested classes (reflected XSS `/search`, unauthenticated BOLA `/api/users/:id`, open redirect, exposed `.env`), plus v2 fixtures (`/about`, `/static/app.js` endpoints/secrets/source map, `/openapi.json`, `/graphql`, `/admin`). A `fixed` switch drives retest verdicts.
- **Dashboard E2E:** launches system Chromium via `findBrowserExecutable()`; no browser download. Listeners fail the test on console errors, page errors or HTTP responses ≥ 400. Screenshots are real UI captures from the E2E run.
- **Temporary artifacts:** v2 dashboard/webhook test starts a local HTTP receiver on an ephemeral port for real signed delivery; test dirs are cleaned after run. Dashboard screenshots go to `docs/screenshots/` only when requested.
- **CLI hidden prompt:** exercised via `--key-stdin` and piped REPL; raw TTY hidden prompt is not automated.

## Recent test evidence

See [TEST_REPORT.md](TEST_REPORT.md) for the final counts and logs from the completed run, and [WINDOWS_TESTING.md](WINDOWS_TESTING.md) for Windows/Wine details.
