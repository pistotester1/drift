# ProofHound

**AI-powered penetration testing & bug hunting — with proof, not noise.**

ProofHound is a self-hosted, terminal-first security testing platform built around the [Pi](https://github.com/badlogic/pi-mono) agent harness. It combines scope-enforced AI assessment agents, **independent fresh-context verification**, first-class TokenRouter support, evidence-bound findings, controllable retests, and a full operational web dashboard backed by the same database and event stream as the terminal.

![ProofHound overview](docs/screenshots/05-task-completed.png)

> Use ProofHound only on systems you own or are explicitly authorized to test. Every task requires an explicit authorization attestation; scope is enforced server-side on every request, state-changing actions require operator approval unless pre-approved, and nothing is ever submitted to external bug bounty platforms.

---

## Why ProofHound

Most AI security tools produce impressive-looking finding lists. ProofHound is built around a different principle:

1. **Assessment agent** explores the in-scope attack surface through a controlled tool gateway and saves *candidate* findings with captured HTTP traffic / notes / screenshots.
2. **Independent verifier** is a separate Pi session with fresh context and its own browser profile. It must reproduce the issue itself and attach **fresh evidence** created in its own run. Confirmed verdicts are rejected without fresh verifier evidence.
3. **Retest agent** independently re-tests a finding after remediation and records `fixed`, `still_present`, `partial` or `inconclusive` with fresh evidence and a side-by-side comparison.
4. **Falsified candidates stay visible** in a separate appendix, and duplicate fingerprints/similarity are detected automatically.

Verdicts are explicit: **Confirmed · Potential · Inconclusive · Falsified** (plus *Pending verification* while queued). Triage status (`new`, `triaged`, `accepted`, `fixed`, …) and retest state are tracked separately.

### What is included

- **Terminal interface (primary):** a complete CLI (`proofhound`) with daemon lifecycle, provider/project/settings management, task control and live watching, findings inspection/triage, retest requests and control, approvals, reports, audit log, JSON output for scripting and an interactive REPL (`proofhound repl`).
- **Web dashboard:** modern dark security-operations UI with live SSE updates, full task control (start/pause/resume/stop/cancel/restart/delete), inline approval decisions, findings management, evidence viewer, retest launcher + retest controls, report generator/viewer/downloader, provider/key management, settings, projects/scope library and audit log.
- **Pi integration:** one Pi RPC subprocess per agent role, with built-in tools disabled and all network actions routed through ProofHound's gateway extension. Sessions persist on disk, so pause/restart → resume continues from saved context.
- **TokenRouter first-class provider:** preconfigured `https://api.tokenrouter.com/v1`, key validation, live model catalogue refresh, encrypted key storage; plus OpenAI-compatible, OpenAI, Anthropic, Google Gemini and OpenRouter providers, and per-role/per-task model selection.
- **Testing toolkit:** scope-enforced HTTP gateway with traffic capture and cookie jars, real Chromium browser tools (navigate/snapshot/fill/click/JS/screenshots/storage), DNS/TLS/ports/subdomains/fingerprint/robots/CORS/headers/sensitive-path reconnaissance, and playbooks. Extensible tool registry.
- **Reports:** focused task or project-wide reports in Markdown, standalone printable HTML (with embedded screenshots and strict CSP) and structured JSON. No external submission.
- **Cross-platform runtime:** Node.js ≥ 22.19 (Linux, Windows, macOS), built-in `node:sqlite`, no native compilation, cross-platform daemon start/stop, browser discovery for Chrome/Edge/Chromium.

---

## Quick start

Requirements: **Node.js 22.19+** (22.23 recommended) and npm. Chromium, Chrome or Edge enables browser tools (optional). No database server or Docker is required.

### Linux / macOS

```bash
cd proofhound
npm install
npm run build
node bin/proofhound.js start
# or run the global command:
npm link            # optional: makes `proofhound` available everywhere
proofhound status
```

Open **http://127.0.0.1:4310** for the dashboard. On loopback the dashboard signs in automatically; the CLI reads the generated API token from the data directory.

### Windows (PowerShell / cmd)

```powershell
cd proofhound
npm install
npm run build
node bin\proofhound.js start
node bin\proofhound.js status
# optional global command:
npm link
proofhound status
```

Open `http://127.0.0.1:4310`. Chrome or Edge is auto-detected for browser tools; otherwise set `PROOFHOUND_BROWSER_PATH` to a Chromium executable. Background execution uses `detached` + `windowsHide` and is stopped via the authenticated HTTP shutdown endpoint (no Unix signals required).

### Configure TokenRouter

```bash
proofhound providers list
proofhound providers set-key <tokenrouter-provider-id>   # hidden prompt; or --key-stdin
proofhound providers test <tokenrouter-provider-id>      # validates key, prints status, refreshes live models
proofhound providers models <tokenrouter-provider-id>
```

Or in the dashboard: **Providers → Edit / key → Test & refresh models**. Keys are encrypted at rest with AES-256-GCM and never returned by the API, written to logs, shown in the dashboard, or embedded in reports.

### First assessment

```bash
proofhound projects create "Acme Lab" --client "Acme"
proofhound tasks create \
  --project <prj_id> \
  --title "Web & API assessment" \
  --target https://staging.example.com \
  --authorized --authorization-note "Signed SOW #2026-14" \
  --profile full \
  --start
proofhound tasks watch <tsk_id>       # live tool calls, notes, verification verdicts, reports
proofhound findings list --task <tsk_id>
proofhound findings show <fnd_id>
proofhound findings retest <fnd_id> --notes "Fix deployed in build 2.4.1"
proofhound reports create --task <tsk_id> --format all
```

The same actions are available in the dashboard at every step, and both interfaces stay synchronized in real time.

---

## How it works

```
Terminal (CLI / REPL) ─┐                    ┌─ SSE ───────────────► Dashboard (React)
                       ├─► REST API ──► SQLite (node:sqlite) ◄──┤
Web dashboard ─────────┘        │                                  └─ SSE
                                ▼
                        Task Orchestrator (durable state + checkpoints)
                          │             │                    │
                   Assessment      Verifier (fresh)     Retest (fresh)
                          │             │                    │
                          └──── Pi RPC subprocesses (one per role/run) ────┐
                                --no-builtin-tools --no-extensions ...       │
                                -e proofhound gateway extension              │
                                          │ HTTP (agent token)             │
                                          ▼                                 │
                                ProofHound Tool Gateway  ◄─────────────────┘
                                scope engine · approval queue · traffic capture
                                browser manager · recon probes · findings & verdicts
```

- **One source of truth:** SQLite database (`proofhound.db` WAL) + append-only task events + captured traffic + evidence files. The terminal and web interfaces are API clients of the same server; there are no separate task stores.
- **Scope enforcement is server-side:** the Pi extension contains no security logic. Every HTTP request, browser navigation/subresource, DNS/TLS lookup and TCP port probe is checked against the task's scope snapshot. Redirects are scope-checked at each hop; out-of-scope requests never leave the machine.
- **No shell for agents:** Pi is launched with `--no-builtin-tools --no-extensions --no-mcp --no-skills --no-prompt-templates --no-context-files --offline -e <gateway extension>`. The agent can only call `proofhound_*` tools. The extension also blocks any non-gateway tool as a backstop.
- **State-changing action approvals:** POST/PUT/PATCH/DELETE and browser click/press/JS actions pause the task in `waiting_approval` until an operator approves or denies each action — unless the task explicitly pre-approved state changes at creation (and Settings permits it). Out-of-scope actions never generate approval prompts.
- **Durable control:** pause aborts and closes the Pi process after a checkpoint; resume relaunches Pi with the saved session file (the old process is fully reaped first). Stop asks the agent to finish and checkpoint within a grace period; cancel aborts immediately. Server restart marks active tasks paused so they can be resumed; queued/finished history, events, traffic, reports and settings survive restarts.
- **Independent verification:** candidates saved by assessment are verified sequentially in fresh Pi sessions with a different role prompt and an isolated browser profile. Gateway-enforced roles prevent verifiers from saving findings and require fresh verifier/retest-owned traffic or artifacts for confirmed/fixed/still-present/partial verdicts.
- **No unsupported claims:** verified verdicts, reasoning and fresh evidence IDs are stored separately from the original candidate. Manual operator overrides are recorded as `kind=manual` in verification history and audit logs.

More detail: [Architecture](docs/ARCHITECTURE.md) · [CLI reference](docs/CLI.md) · [User guide](docs/USER_GUIDE.md) · [Security](docs/SECURITY.md) · [API](docs/API.md).

---

## Terminal interface

```bash
proofhound --help
proofhound repl          # interactive console with task/finding shortcuts and live watch
```

Highlights (full reference in [docs/CLI.md](docs/CLI.md)):

| Area | Commands |
| --- | --- |
| Server | `start`, `stop`, `restart`, `serve`, `status`, `doctor`, `logs [-f]` |
| Providers | `providers list/add/show/update/set-key/test/refresh/models/default/delete` |
| Projects & scope | `projects list/create/show/update/delete`, `projects scope list/add/remove` |
| Tasks | `tasks list/create/show/start/pause/resume/stop/cancel/restart/delete/logs/watch` |
| Findings | `findings list/show/retest/update/delete/evidence` |
| Retests | `retests list/show/pause/resume/stop/cancel` |
| Approvals | `approvals list/approve/deny` |
| Reports | `reports list/create/download/show/delete` |
| Settings | `settings show/set` (role models, auto-verify, approvals, defaults, browser) |
| Audit | `audit --limit N --project <id>` |

- Global options `--url`, `--data-dir`, `--port`, `--host`, `--json` work before or after the subcommand.
- Most data commands auto-start a background daemon if the server is not running, then use the local API token automatically.
- `tasks watch <id>` and `tasks watch <id> --json` stream live events over SSE and exit when the task reaches a terminal state; the task keeps running if you stop watching.
- `--json` provides stable machine-readable output for scripting and tests.

Dashboard screenshots are in [docs/screenshots](docs/screenshots).

---

## Security testing capabilities

| Area | What ProofHound provides |
| --- | --- |
| Recon | DNS records, TLS certificate/protocol inspection, scope-filtered TCP port scan, DNS subdomain enumeration, fingerprinting (headers/HTML/forms/scripts/tech), robots.txt/sitemap, CORS probe, HTTP methods, sensitive-path checks, `web-recon` / `api-recon` / `tls-audit` playbooks |
| HTTP | Native Node HTTP/S gateway with per-request TLS override, manual scope-checked redirect handling, gzip/br decompression, 512 KB capture cap, named cookie-jar sessions for multi-user flows, redacted stored headers, full Traffic-IDs |
| Browser | Headless Chromium via `playwright-core`: navigate, DOM snapshot, fill, click, key press, JS evaluation, screenshots (stored as artifacts, embeddable in reports), cookies, storage, extra headers (e.g. bug bounty research header), scope-filtered requests at the browser route layer |
| Web/API testing | Agents are guided by profiles (full/web/api/recon/custom) and a methodology covering authn/authz, IDOR/BOLA/BFLA, privilege escalation, sessions, OAuth/SSO, business logic, injection classes, XSS, SSRF, uploads, traversal, CORS, CSRF, info disclosure and API discovery |
| Verification | Independent verifier agent per candidate; evidence ownership checks; falsification checks; duplicate fingerprinting; fresh evidence requirements |
| Retesting | Independent retest agent, per-attempt records, comparison snapshots, pause/resume/stop/cancel, conflict prevention, history restore on failure/cancel |
| Evidence | HTTP traffic records, artifacts, notes, SHA-256 hashes, screenshot files, evidence browser in dashboard/CLI, report embedding |
| Reporting | Task or project reports in Markdown/HTML/JSON; CSP-locked HTML; verification and retest history; falsified appendix; redaction |

The test-suite uses a local authorized vulnerable lab (`tests/helpers/lab.ts`) and a deterministic OpenAI-compatible mock LLM (`tests/helpers/mock-llm.ts`) to exercise real Pi processes, tools, approvals, browser automation, pause/resume, retests and restarts without needing external targets.

---

## Configuration & data

Default data directory:

- Linux: `~/.local/share/proofhound` (or `$XDG_DATA_HOME/proofhound`)
- macOS: `~/Library/Application Support/ProofHound`
- Windows: `%LOCALAPPDATA%\ProofHound`
- Override with `PROOFHOUND_HOME` or `--data-dir`.

Contents: `proofhound.db` (+ WAL), `master.key` (0600), `api-token` (0600), `evidence/`, `reports/`, `tasks/<id>/` (Pi agent dirs, sessions, prompts), `workspaces/<id>/`, `browser-profiles/<id>/`, `logs/`, `server.pid`, `server.json`.

Environment variables: `PROOFHOUND_HOME`, `PROOFHOUND_URL`, `PROOFHOUND_API_TOKEN`, `PROOFHOUND_PORT`, `PROOFHOUND_BROWSER_PATH`, `PROOFHOUND_BROWSER_HEADED=1`, `PROOFHOUND_SCREENSHOT_DIR` (tests), `PH_WINE_*` (optional Windows runtime test).

Default bind: `127.0.0.1:4310`. Binding to another interface (`--host 0.0.0.0`) is possible but **requires authentication** (token login page for browser; bearer token for CLI/API); prefer SSH port-forwarding or a trusted network. See [docs/SECURITY.md](docs/SECURITY.md).

---

## Testing

```bash
npm test                 # builds server + dashboard, runs the complete suite (Linux)
npm run test:unit        # fast unit tests
npm run test:core        # API, gateway, browser, agent E2E, lifecycle, CLI
npm run test:dashboard   # Playwright dashboard E2E (needs Chromium/Chrome/Edge)
npm run typecheck
```

Test coverage includes:

- unit tests for crypto/redaction/scope/fingerprints/providers/reports/platform paths
- API/auth/CSRF/Host-header/traversal/encryption-at-rest/secret-leak tests
- tool gateway tests: scope bypass attempts, redirects, approvals (approve/deny/timeout path), role restrictions, fresh-evidence verdict validation, duplicate detection
- real Chromium browser tests with scope-filtered subresources and approved clicks
- real Pi agent end-to-end tests: assessment → independent verification → confirmed findings → reports → retests (`fixed`, `still_present`, attempt 2) 
- lifecycle tests: pause → server restart → resume, cancel, graceful stop, retest pause/resume/conflict, restart/delete, turn budget
- CLI daemon + commands + REPL tests
- dashboard Playwright E2E through project/provider/task/pause/resume/finding/retest approve/triage/reports/approvals/settings/audit with zero browser errors
- real `win32` Node.js runtime under Wine: daemon, providers, Pi task, verification, retest, pause/resume, restart persistence, reports, stop

See [docs/TEST_REPORT.md](docs/TEST_REPORT.md) for current results and [docs/WINDOWS_TESTING.md](docs/WINDOWS_TESTING.md) for the Windows validation details and limitations. A live TokenRouter test (`tests/tokenrouter-live.test.ts`) runs only when `TOKENROUTER_API_KEY` is provided.

---

## Research and licensing

The design was informed by a source-level review of ARTEX, Strix, Shannon, PentAGI, CAI and Pi. Reports: [docs/research](docs/research) and [docs/RESEARCH_SUMMARY.md](docs/RESEARCH_SUMMARY.md).

- ProofHound's own code is original and licensed **Apache-2.0**.
- **No code was copied** from ARTEX (AGPL-3.0), Shannon (AGPL-3.0), CAI (MIT + proprietary research-only additions) or the other reference projects. Only architectural lessons were used.
- Pi (`@earendil-works/pi-coding-agent` 1.10.0 and its workspace packages) is used as an **MIT-licensed npm dependency**. See [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).

---

## Known limitations (honest scope)

- **Native Windows OS** could not be booted in the Linux sandbox. Windows support was implemented and validated with real Windows Node.js v22.23.3 running under Wine (win32 process, daemon spawn, filesystem paths, Pi child processes, SQLite, CLI, HTTP server, pause/resume/retest). Windows GUI browser tests were not run under Windows itself (headless Chromium tested on Linux only). CI workflow for native Windows is provided but was not executed here.
- **TokenRouter** integration is implemented against the documented official endpoint (`https://api.tokenrouter.com/v1`, OpenAI-compatible chat completions/models). No valid TokenRouter API key was available in this environment, so live chat completion through TokenRouter was not executed; connection failures (HTTP 401) and the complete provider/agent pipeline were verified with a local OpenAI-compatible mock. The optional live test runs with `TOKENROUTER_API_KEY`.
- **Browser testing** requires an installed Chromium/Chrome/Edge; it is optional and reported by `proofhound doctor`.
- **No shell tool / CLI scanners:** agents intentionally use only the built-in Node-native gateway tools (HTTP, browser, recon, HTTP capture, findings/verdict tools). External tools like nmap/metasploit are not wrapped.
- **HTTP response bodies are stored as received** for evidence (headers are redacted; report export applies best-effort body redaction). Do not test with data you are not permitted to store locally.
- **Pi harness notes:** Pi has no built-in permission system; ProofHound constrains it via flags, a custom gateway extension, scrubbed environment, per-task agent dirs and no built-in tools. Pi session files contain target/agent context (no provider keys) under the private data directory.
- **Docker/remote workers:** single-host local deployment only. Remote/multi-user auth, RBAC and TLS termination are out of scope; use SSH tunneling and OS accounts.
- **Report redaction is best-effort** on free-text fields; review reports before sharing.
- `node:sqlite` emits a Node ExperimentalWarning; the launcher filters it for CLI output.

---

## License

Apache-2.0. See [LICENSE](LICENSE) and [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).
