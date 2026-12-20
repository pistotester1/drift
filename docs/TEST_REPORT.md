# Test Report — 2026-12-20

## Summary

| Suite | Command | Result |
| --- | --- | --- |
| Complete Linux suite (build + 35 tests) | `INSTABOX_HEADLESS=1 PROOFHOUND_SCREENSHOT_DIR=docs/screenshots npm test` | **33 passed, 0 failed, 2 skipped** (65.6 s) — skipped: optional live TokenRouter (no key), optional Wine (run separately) |
| Windows runtime test (win32 Node v22.23.3 under Wine 10.0) | `PH_WINE_TEST=1 PH_WINE_PREFIX=… PH_WIN_NODE='Z:\…\node.exe' npm run test:wine` | **1 passed, 0 failed** |
| Total executed | | **34 passed, 0 failed** (2 optional tests skipped) |
| TypeScript typecheck (server + web) | `npm run typecheck` | passed (no errors) |
| Dashboard browser errors during E2E | Playwright console/pageerror/response listeners | **0 errors** |
| Final test log | `/var/tmp/pitest/full-test.log` (ephemeral) | full output reviewed |

Build output: `web/dist/index.html`, CSS ~37 KB (gzip 8.5 KB), JS ~398 KB (gzip 113 KB). Node v22.23.3, Pi 1.10.0, Chromium `/usr/bin/chromium`, Linux x64.

## Tests executed (latest run)

```
ok 1  auth: health public, API requires bearer/cookie, host header guard blocks DNS rebinding
ok 2  auth: cookie session works with CSRF + Origin checks; login endpoint rejects bad tokens
ok 3  providers: TokenRouter default, encrypted keys, no secret leakage, test + model refresh, deletion rules
ok 4  settings: validation and persistence
ok 5  projects, scopes, task lifecycle validation, queued edit, cancel/restart/delete and referential integrity
ok 6  security: internal gateway auth, traversal, unknown IDs, dashboard shape, report content CSP
ok 7  browser: real Chromium navigate/snapshot/fill/screenshot, scope-filtered subresources, approved click, out-of-scope block
ok 8  CLI: background daemon lifecycle, doctor, provider management, project + scope creation
ok 9  CLI: task create/start/watch/logs, pause/resume, findings list/show, report download
ok 10 CLI: approvals approve from terminal, retest from findings command, audit and REPL
ok 11 CLI: auto-starts a background server on first data command (fresh data dir) and stops cleanly
ok 12 dashboard E2E: project -> provider -> task launch/pause/resume -> findings -> retest with pause/resume -> triage -> reports -> approvals -> settings -> audit
ok 13 E2E: task -> real Pi assessment -> independent verification -> confirmed findings -> reports; API key stays secret
ok 14 pause -> app restart -> data & session persist -> resume to completion
ok 15 cancel aborts immediately, preserves state and is not overwritten by the agent loop
ok 16 graceful stop asks the agent to finish and checkpoints partial work
ok 17 retest can be paused, resumed and blocks concurrent retests for the same finding
ok 18 restart creates a linked new task; active tasks cannot be deleted; max-turn budget fails safely
ok 19 gateway: scope enforcement blocks out-of-scope HTTP, redirects, recon; captures redacted traffic and cookie jars
ok 20 gateway: state-changing HTTP requires approval; deny blocks and approve executes; out-of-scope never asks
ok 21 gateway: role permissions, evidence validation, duplicate detection, verdicts require fresh evidence
ok 22 TokenRouter live test SKIPPED (TOKENROUTER_API_KEY not set)
ok 23-25 crypto unit tests
ok 26-29 scope unit tests
ok 30 providers unit test
ok 31 reports unit test (Markdown/HTML/JSON, escaping, redaction, verification/retest sections)
ok 32-34 platform unit tests (win32/darwin/linux data dirs, browser discovery, harness paths)
ok 35 Windows (win32 Node under Wine) SKIPPED in default suite (passed separately: see below)
```

Windows run (separate, final build):

```
ok 1 - Windows (win32 Node under Wine): daemon, providers, project, Pi task, verification, retest, pause/resume, reports, stop
# tests 1 # pass 1 # fail 0
```

## Bugs found during development and fixed (verified by regression tests)

1. **Missing `agent_token_hash` column** caused task start 500 — added column; fresh schema; start/E2E tests pass.
2. **Retest started with assessment lifecycle loop** (startTask always called assessment loop), causing auto-finish/duplicate completion logs and zero-finding summary — branched on task kind; retest completion test passes.
3. **Global SSE endpoint missing** (`GET /api/events` 404) — added authenticated global SSE; dashboard live indicator and E2E pass.
4. **Cumulative turn limit aborted verifier** after assessment turns — changed to per-run turns with verifier-specific cap.
5. **Retest resume immediately aborted (Pi session race)** when resumed right after pause while old Pi process was still closing — cleanup now closes/exits old process and removes active run before pause returns/resume launches; regression covered in retest pause/resume lifecycle test.
6. **Verification panel displayed retest verdict as independent verification** — panel/report now prefer initial/manual verification and show retest verdicts in retest history.
7. **Validation errors returned 500 instead of 400** (scope normalization, unknown settings provider) — wrapped as `HttpError(400)`; API tests pass.
8. **Static traversal-style paths fell through to SPA fallback 200** — removed SPA fallback; outside-web-dist paths 404; traversal test passes.
9. **Report JSON leaked finish summary containing secret-like text, retest evidence IDs missing** — sanitized task fields in report model; added fresh evidence IDs to Markdown/HTML retest history; report unit tests pass.
10. **Tool gateway out-of-scope HTTP response wording/flag inconsistent** — unified `SCOPE VIOLATION` text + `scopeViolation` data; gateway tests pass.
11. **Windows settings CLI compile errors** caught by typecheck before test — fixed type casts.

Earlier discovery fixes: cookie-jar header merge, traffic redaction of Set-Cookie preserving flags, dashboard CSS method badge wrapping/bar display/menu button, scope type selection in UI test.

## Verified completion criteria

| Requirement | Status | Evidence |
| --- | --- | --- |
| Application installs/runs | Passed | `npm install`, `npm run build`, daemon start/stop on Linux and win32 Node |
| Terminal interface works | Passed | CLI integration tests, REPL session, live watch, approvals/retests/reports |
| Web dashboard works | Passed | Playwright end-to-end, 0 browser errors, screenshots |
| Both interfaces equivalent/synchronized | Passed | API-created task visible in dashboard list/approvals badge; dashboard actions visible to API/CLI; shared SSE/DB |
| Pi integration | Passed | Real Pi RPC subprocesses for assessment, verifier, retest; only gateway tools; sessions resume |
| TokenRouter integration | Implemented; partially live-verified | Official endpoint configured, connection failure path confirmed live (401), provider pipeline verified with local OpenAI-compatible mock; live success requires user key (`TOKENROUTER_API_KEY` test) |
| Tasks execute successfully | Passed | E2E real Pi on Linux and win32 Node under Wine |
| Pause/resume/stop/cancel | Passed | Lifecycle tests + dashboard + CLI + Windows/Wine |
| Findings stored/accessible | Passed | Finding APIs/CLI/UI; evidence with traffic/notes/screenshots |
| Retesting works | Passed | Fixed/still_present/attempt 2/conflict/pause/resume; fresh-evidence validation; comparison in UI/API/CLI/reports |
| Evidence preserved | Passed | Traffic/artifacts/notes, hashes, files, report embedding, restart persistence |
| Data persists across restarts | Passed | Lifecycle test closes server/platform, reopens same data dir; Windows test restarts daemon |
| Main workflows E2E | Passed | Tests 12–18 (Linux) + Wine test |
| Windows and Linux support tested | Linux fully; win32 Node under Wine tested; native Windows OS & Windows browser not executed | [WINDOWS_TESTING.md](WINDOWS_TESTING.md) |
| Documentation complete | Passed | README, architecture, CLI, user guide, security, API, testing, Windows, research, third-party notices, dev log |
| No critical known blockers | None observed in tested workflows | See limitations below |

## Known gaps / not verified

- **Live TokenRouter chat/model refresh with a valid key**: not executed (no key available). Connection errors (401) verified against the real endpoint; provider pipeline verified via local mock. Run `TOKENROUTER_API_KEY=sk-… npm run build:server && TOKENROUTER_API_KEY=sk-… node --test dist/tests/tokenrouter-live.test.js`.
- **Native Windows OS** (not Wine) and Windows browser tools/dashboard E2E were not executed. A CI workflow example is provided at `docs/ci-example.yml` (not uploaded as a GitHub workflow due to OAuth `workflow` scope limits) but was not run here. Under Wine, browser tools correctly reported unavailable (no Windows Chromium), so browser discovery code for win32 is unit-tested but not runtime-tested with a real Chrome/Edge on Windows.
- **Timeout failure path** (`timeoutSeconds`) was not exercised end-to-end because minimum timeout is 30 s; turn-limit safe failure and cancellation cover abort delivery. Code path reviewed.
- **Approval timeout** (default 900 s) validated by service logic/abort mechanics; E2E tests cover approve, deny, pause/cancel cancellation of approvals, but not waiting 900 s for automatic timeout. (Unit-level settings clamp exists.)
- **Interactive TTY hidden-prompt** not automated (non-TTY `--key-stdin` tested); REPL piped session tested, interactive tab-completion not implemented (not claimed).
- **Performance/load tests** are limited to repeated E2E runs, SSE streams, concurrent tool/approval requests and large-ish event histories; no formal soak test with many concurrent tasks was performed.
- **External security audit** not performed; internal security-focused tests passed.
