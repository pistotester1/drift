# DRIFT v2 — Test Report (2026-12-20)

## Summary

| Suite / Check | Command | Result |
| --- | --- | --- |
| Build (server/CLI/tests + dashboard) | included in `npm test` | **passed** — CSS 60.51 kB (gzip 11.97 kB), JS 469.98 kB (gzip 129.70 kB) |
| TypeScript typecheck (server + web) | `npm run typecheck` | **passed** (exit 0, no errors) |
| Full Linux suite (42 tests incl. build) | `INSTABOX_HEADLESS=1 npm test` | **40 passed, 0 failed, 2 skipped** (80.7 s) — skipped: optional live TokenRouter (no `TOKENROUTER_API_KEY`), optional Wine (run separately) |
| Windows runtime test (win32 Node v22.23.3 under Wine 10.0) | `DRIFT_WINE_TEST=1 DRIFT_WINE_PREFIX=… DRIFT_WIN_NODE='Z:\…\node.exe' npm run test:wine` | **1 passed, 0 failed, 0 skipped** (33.4 s) — includes v2 CLI parity + SARIF |
| Total executed | | **41 passed, 0 failed** (2 optional tests skipped in default Linux run; Wine passed separately) |
| Dashboard browser errors during both E2E flows | Playwright console/pageerror/response ≥400 listeners | **0 errors** |
| Dashboard screenshots regenerated | `DRIFT_SCREENSHOT_DIR=docs/screenshots` during dashboard run | **23 PNG files** (01–14 refreshed, 15–23 new) |
| Secret/old-name scan | grep over source/tests/docs excluding node_modules/dist/.git | no API keys, PATs or old product references (documented history uses neutral wording) |

Environment: Node v22.23.3, npm 10.9.9, Pi 1.10.0, Chromium `/usr/bin/chromium`, Linux x64, `/data` disk near capacity (which makes the System health storage check report fail/warn as designed). Full logs were written to `/var/tmp/pitest/full-v2-final.log`, `/var/tmp/pitest/wine-v2b.log`, `/var/tmp/pitest/typecheck-final.log`.

## Tests executed (final full Linux run)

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
ok 12 CLI v2: catalog, assets, knowledge CRUD, plan management, integrations, system health, evidence integrity and SARIF
ok 13 dashboard E2E: project -> provider -> task launch/pause/resume -> findings -> retest with pause/resume -> triage -> reports -> approvals -> settings -> audit
ok 14 dashboard v2: attack surface, knowledge CRUD, agent fleet, tools & playbooks, webhooks delivery, system health, task plan, evidence integrity, SARIF and command palette
ok 15 E2E: task -> real Pi assessment -> independent verification -> confirmed findings -> reports; API key stays secret
ok 16 E2E multi-agent: lead delegates to a web specialist Pi session, specialist saves finding + memory, lead integrates, verifier confirms, sessions are revoked
ok 17 pause -> app restart -> data & session persist -> resume to completion
ok 18 cancel aborts immediately, preserves state and is not overwritten by the agent loop
ok 19 graceful stop asks the agent to finish and checkpoints partial work
ok 20 retest can be paused, resumed and blocks concurrent retests for the same finding
ok 21 restart creates a linked new task; active tasks cannot be deleted; max-turn budget fails safely
ok 22 gateway: scope enforcement blocks out-of-scope HTTP, redirects, recon; captures redacted traffic and cookie jars
ok 23 gateway: state-changing HTTP requires approval; deny blocks and approve executes; out-of-scope never asks
ok 24 gateway: role permissions, evidence validation, duplicate detection, verdicts require fresh evidence
ok 25 TokenRouter live: store key, test connection, refresh models and run a minimal chat completion  # SKIP TOKENROUTER_API_KEY is not set
ok 26 crypto: SecretBox round-trip and tamper detection
ok 27 crypto: tokens, constant time comparison, fingerprints
ok 28 crypto: header, URL and free-text redaction
ok 29 scope: domain matching, subdomains, ports, suffix attacks
ok 30 scope: URL scope path/port/scheme boundaries
ok 31 scope: IP, CIDR (v4/v6), DNS-resolved IP scopes and port scans
ok 32 scope: parsing human-friendly lines and rejecting invalid entries
ok 33 providers: TokenRouter defaults and model payload parsing
ok 34 reports: markdown/html/json generation, HTML escaping, redaction, verification/retest sections
ok 35 platform: data directory resolution for Windows, macOS and Linux environments
ok 36 platform: loopback detection and browser discovery on Linux, Windows and macOS
ok 37 platform: package layout paths exist for the Pi harness and gateway extension (no shell assumptions)
ok 38 v2 catalog: identity, tools, specialists, skills and optional external tools are exposed
ok 39 v2 recon engine: crawl, JS analysis, OpenAPI, GraphQL, JWT and content discovery feed the attack-surface graph
ok 40 v2 knowledge/memory + engagement plan: agents read/write, verifier is read-only, operator API manages
ok 41 v2 evidence integrity, SARIF export, webhooks notifications and system health work end-to-end
ok 42 Windows (win32 Node under Wine): daemon, providers, project, Pi task, verification, retest, v2 CLI parity, pause/resume, reports, stop  # SKIP Set DRIFT_WINE_TEST=1, DRIFT_WINE_PREFIX and DRIFT_WIN_NODE to run
# tests 42 / pass 40 / fail 0 / skipped 2 / duration_ms 80718
```

### Windows run (separate, final build)

```
ok 1 - Windows (win32 Node under Wine): daemon, providers, project, Pi task, verification, retest, v2 CLI parity, pause/resume, reports, stop
# tests 1 / pass 1 / fail 0 / duration_ms 33399
```

Covered: daemon start/restart/stop, provider encryption/refresh, real Pi assessment + independent verification + 4 auto reports, retest fixed, v2 CLI parity (`agents`, `tools`, `skills show`, `assets`, `knowledge update/delete`, `plan`, `findings integrity`, SARIF create/show/download), pause/resume, persistence across daemon restart, and clean shutdown.

## v2 verification coverage highlights

- **Multi-agent delegation (real Pi):** lead launches specialist web session; specialist uses `drift_plan`, `drift_http`, `drift_save_finding`, `drift_memory`; lead receives structured summary; verifier confirms specialist finding; finding `source=specialist:web`; plan has lead+specialist items; memory entry + `finding:<id>` knowledge + endpoint asset created; all agent sessions revoked and active runs 0. Gateway tests confirm specialists can read/write memory/plan but cannot delegate, finish or submit verdicts.
- **Recon v2:** crawl discovers `/about`/`/static/app.js`/form; JS analysis extracts endpoints/source map/redacted credential candidate; OpenAPI (JSON) discovers orders endpoints/params/auth scheme; GraphQL introspection discovers query/mutation/args; JWT analysis flags `alg:none` + privileged claims; content discovery finds `/admin` from baseline calibration; all ingest assets.
- **Evidence integrity:** initial traffic/note hashes verify with 64-hex digest; tampering traffic `response_body` flags the traffic item with hash mismatch; tampering note text flags note item; restoring both returns ok=true; UI **Verify integrity**, CLI `findings integrity` and audit entry verified.
- **SARIF:** POST report format `sarif` returns `application/sarif+json`; version 2.1.0; driver `DRIFT`; rules contain category; finding result contains fingerprint/verification props; falsified candidate excluded; CLI show/download parses valid SARIF on Linux and Windows.
- **Webhooks:** local HTTP receivers verify `X-DRIFT-Event`, `X-DRIFT-Delivery`, HMAC-SHA256 `X-DRIFT-Signature-256` against raw body; test delivery recorded HTTP 200; bus events `task.completed`/`finding.verified` map correct payloads; disabled webhook receives no automatic events; secrets absent from API/DOM/CLI JSON; invalid URL rejected 400; UI add/test/toggle/delete works end-to-end.
- **Dashboard v2:** command palette keyboard open/search/Enter navigate/Escape close; mobile 390px menu/sidebar navigation; new page controls operate against real API; zero console/page/HTTP errors across both flows.
- **Evidence/approval/lifecycle:** existing v1 security/lifecycle coverage continues to pass after rebrand/v2 changes (scope, approvals, pause/restart/resume, cancel, stop, retest concurrency, restart, turn limit, secret isolation).

## Bugs found and fixed during v2 development (with regression coverage)

1. **`PATCH /api/knowledge/:id` created new rows when key was empty** — upsert only matched by key; added explicit `KnowledgeRepo.update(id, patch)` and switched the API route; knowledge CRUD tests pass.
2. **Verifier/retest missing `drift_plan` in role allowlist** — tool catalog listed all roles but gateway denied it; added `drift_plan` to both role sets; v2 capabilities test asserts verifier can list plan/read memory and cannot write.
3. **Specialist delegation security assertion** — gateway role matrix denies `drift_delegate` before handler text; tests assert the stricter message (`not available to the specialist agent`) and that recursive delegation/finish are blocked.
4. **Dashboard badge `text-transform: uppercase` broke rendered labels** (e.g. provider `Default` assertion) — removed uppercase transform on generic badges so labels remain readable/consistent with tests and semantics.
5. **Command palette Escape did not close when focus had not yet moved into the dialog** — added global window keydown Escape handler while open; UI test passes.
6. **CLI webhook `--url` conflicted with global `--url` server option** — Commander treated it as global option and reported `--url` missing for the subcommand; renamed webhook URL option to `--endpoint` for add/update, documented clearly and tested add/update/test/enable/disable/remove.
7. **Skill reader API lacked full content** — catalog only exposed metadata; added `GET /api/skills/:name` and wired CLI `skills show` + dashboard Playbook modal to fetch full markdown; tested both.
8. **Evidence integrity traffic tamper path** — verified re-hashing rendered traffic evidence catches response body changes; restored state test passes.
9. **Test plan exact-title assertion** included extra path text; fixed test assertion; CLI/UI plan operations verified through API and UI state.
10. **System health storage check fails on near-full sandbox `/data` (99% used)** — correct product behavior (fail check, ok=false); tests assert overall consistency and primary checks instead of assuming `ok=true`; health page surfaces the warning to the operator.

## Known untested / limitations

- Live TokenRouter `/v1/models` + chat completion requires a real key (`TOKENROUTER_API_KEY`); test is implemented and skipped here.
- Windows validation uses win32 Node under Wine, not a native Windows OS/browser; see [WINDOWS_TESTING.md](WINDOWS_TESTING.md).
- GitHub Actions workflow example ([docs/ci-example.yml](ci-example.yml)) was not executed in this environment (no hosted runner; publishing token lacks `workflow` scope to add `.github/workflows`).
- No long-duration soak/load, approval-timeout timing E2E, or external security audit was performed; see SECURITY.md known limitations.
