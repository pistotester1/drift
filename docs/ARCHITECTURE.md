# ProofHound Architecture

## 1. Overview

ProofHound is a single-node TypeScript application composed of one HTTP server process, a built-in SQLite database, a React dashboard bundle served by that server, and a terminal CLI that talks to the same HTTP API (auto-starting the server daemon when needed).

```
┌─────────────────────┐        REST + SSE         ┌──────────────────────────────────────────┐
│ proofhound CLI/REPL │ ────────────────────────► │  HTTP Server (src/server/api/server.ts)  │
└─────────────────────┘                            │  /api/* authenticated + CSRF + Host check│
┌─────────────────────┐        REST + SSE         │  /internal/agent/* agent-token gateway   │
│ React dashboard     │ ────────────────────────► │  static web/dist (CSP)                   │
└─────────────────────┘                            └───────────────┬──────────────────────────┘
                                                                   │
                        ┌──────────────────────────────────────────┼───────────────────────────┐
                        ▼                                          ▼                           ▼
             Repositories (SQLite)                       Orchestrator                  ProviderService / Reports
      providers, projects, tasks, events,        task lifecycle, Pi RPC runs,       encrypted keys, connection tests,
      traffic, findings, evidence, retests,      approvals, verification loop,      models.json generation, report
      approvals, reports, audit                  retest flow, recovery, shutdown    rendering & storage
                                                                   │
                                                ┌──────────────────┴──────────────────┐
                                                ▼                                     ▼
                                   Pi RPC child process (per role)          ToolGateway (internal)
                                   node pi/dist/bundle/cli.js --mode rpc    scope engine, approvals, HTTP,
                                   -e src/agent/extension.mjs               recon, browser, findings, verdicts
```

Key source paths:

| Path | Responsibility |
| --- | --- |
| `src/server/platform.ts` | Composition root; opens DB, creates services, seeds TokenRouter, wires orchestrator |
| `src/server/db.ts` | SQLite schema/migrations via `node:sqlite` (`DatabaseSync`), WAL, foreign keys |
| `src/server/config.ts` | Platform data dirs, package/Pi/extension paths, runtime path map |
| `src/server/crypto.ts` | AES-256-GCM `SecretBox`, SHA-256, tokens, ID generation, header/URL/text redaction, endpoint fingerprinting |
| `src/server/scope.ts` | Scope parsing and matching (domain/URL/IP/CIDR, subdomains, ports, DNS resolution, CIDR v4/v6) |
| `src/server/repositories/*` | Typed data access; row ↔ API mapping (never exposes `api_key_encrypted`) |
| `src/server/providers/service.ts` | Provider CRUD, key encryption, `/models` connectivity test, model refresh, per-role model resolution, Pi `models.json` generation |
| `src/server/agent/rpc-client.ts` | Strict LF-framed JSONL RPC client for Pi with command correlation, stderr logging, abort/close/kill |
| `src/server/agent/prompts.ts` | Role markers, system prompts (assessment/verifier/retest), user/resume prompts, methodology guidance |
| `src/server/agent/orchestrator.ts` | Task lifecycle, Pi launch/resume, pause/stop/cancel, verification/retest loops, finalization, crash recovery |
| `src/server/tools/http.ts` | Native `http`/`https` request engine with redirect control, TLS override, cookie jars, redacted traffic capture |
| `src/server/tools/browser.ts` | Playwright-core persistent contexts per task/role, route-level scope filtering, snapshots, screenshots/artifacts |
| `src/server/tools/recon.ts` | DNS, TLS, scope-filtered TCP scan, subdomain enum, fingerprint, robots/sitemap, CORS, methods, sensitive paths, playbooks |
| `src/server/tools/gateway.ts` | Role permissions, per-task lock, approval gating, scope violations, finding validation/dedupe, verdict submission |
| `src/server/reports/service.ts` | Report model building, secret redaction, HTML escaping, Markdown/HTML/JSON rendering, file storage |
| `src/server/api/server.ts` | HTTP routing, auth/CSRF/Host checks, SSE, internal agent endpoint, static dashboard, report/evidence download |
| `src/agent/extension.mjs` | Pi extension registering `proofhound_*` tools that proxy to the internal gateway; blocks non-`proofhound_*` tools |
| `src/cli/*` | Commander CLI, API client + auto-start daemon, renderers, REPL, commands |
| `web/src/*` | React 19 dashboard (hash router, SSE live provider, pages for all operational functions) |
| `src/shared/types.ts` | Shared domain constants/types used by server, CLI and dashboard |

## 2. Persistence model

SQLite tables (schema in `src/server/db.ts`):

- `providers` — endpoint, API type, AES-256-GCM encrypted key, key hint (last 4), cached models, default model, default flag, last test result.
- `projects`, `scopes` — project metadata and reusable scope library entries.
- `tasks` — assessment and retest tasks. Stores scope snapshot (JSON), authorization attestation/note, action policy, provider/model selections, status/phase/progress, run state (`run_state_json` stage/reminder flags), Pi session file, agent role/token hash (internal, never mapped to API), counters (turns/tokens/cost), pause/stop flags, timestamps.
- `task_events` — append-only per-task event log (`tool_call`, `tool_result`, `agent_message`, `agent_note`, `finding_created`, `verification_result`, `approval_*`, lifecycle, warnings/errors) with structured `data_json`.
- `task_checkpoints` — pause/resume/finish/verdict/complete/lifecycle snapshots.
- `task_artifacts` — screenshots with owning task and role (`assessment`/`verifier`/`retest`), file path under `evidence/`, SHA-256 and size.
- `http_traffic` — every gateway HTTP hop with redacted stored headers, bodies (≤512 KB), status, duration, error, role.
- `findings` — candidate/vulnerability details, severity/confidence, `verification_status`, triage `status`, `retest_state`, reproduction steps, request/response snapshot, verification summary, fingerprint, `duplicate_of`.
- `finding_evidence` — references traffic/artifacts/notes for a finding with hashes/sizes; traffic evidence is rendered from its traffic record.
- `finding_verifications` — each verdict round (`initial`, `retest`, `manual`) with reasoning, evidence JSON and traffic IDs.
- `retests` — attempts per finding, linked task ID, status, verdict, summary, reasoning, evidence, comparison JSON.
- `approvals` — pending/decided approval requests with redacted detail JSON and decision notes.
- `reports` — generated report metadata/file path/hash/format.
- `audit_log` — operator/system actions without secret values.

Files under the data directory: `proofhound.db(-wal,-shm)`, `master.key`, `api-token`, `evidence/<artifact>.png`, `reports/<timestamp>_<slug>_<rand>.<ext>`, `tasks/<taskId>/pi/{agents,sessions}/`, `tasks/<taskId>/prompts/`, `workspaces/<taskId>/`, `browser-profiles/<taskId>/<role>/`, `logs/{server.log,pi-<taskId>-<role>.log}`.

Foreign keys enforce cascade for task-owned events/traffic/artifacts/findings/evidence/approvals; `reports.task_id` uses `ON DELETE SET NULL` so deleting a task keeps generated report files/metadata; project deletion is blocked while tasks exist; active retests block finding deletion.

## 3. Task state machine

```
            start                  pause                 resume
 queued ───────────► running ───────────► paused ─────────────► running
   │                  │  ▲                    │                    │
   │ cancel           │  │ approve/deny/timeout                   │ settle + finish
   ▼                  ▼  │                    │ cancel             ▼
 canceled      waiting_approval ── cancel ──► canceled      verification (phase) ──► completed
   │                  │                                            │
   │                  │ stop                                       ├─ verifier errors → finding inconclusive
   │                  ▼                                            └─ pause during verification → paused
   │               stopping ── agent settles / grace timeout ──► stopped
   │
   └─ restart (new linked task with restart_of) / delete (queued or terminal)
```

Allowed transitions are enforced inside per-task control locks (`Orchestrator.withControl`). Terminal statuses: `completed`, `failed`, `canceled`, `stopped`.

- **Phase:** `planning → recon → enumeration → testing → verification → reporting → complete` (agent updates via `proofhound_note`; orchestrator controls verification/reporting).
- **Pause:** status → `paused`, pending approvals denied (“Task paused by operator”), agent token cleared, Pi `abort` sent, settle awaited (hard kill fallback), run cleanup awaited (Pi process fully exited/closed), browser context closed (profile retained for assessment/retest, wiped for verifier), checkpoint + event written. 
- **Resume:** requires paused; validates provider/key; waits for any leftover run cleanup; clears pause flags; launches a new Pi process with `--session <saved session>` for assessment/retest (fresh session for verification stage). If the session file is missing, starts fresh and logs a warning.
- **Stop (graceful):** only running/waiting-approval. Pending approvals denied, status `stopping`, Pi `steer` message instructs the assessment agent to stop testing and call `proofhound_finish` immediately; a grace timer (`stopGraceSeconds`, default 30) aborts if the agent does not finish. Verifier/retest roles have no finish tool, so they are aborted promptly. Result is `stopped`; no verification/report is forced.
- **Cancel:** any non-terminal status. Status becomes `canceled` immediately, approvals denied, token cleared, Pi abort/kill in background; active retest recorded canceled and finding `retest_state` restored to the latest completed retest; loops never overwrite canceled.
- **Restart:** finished assessment tasks clone scope/instructions/authorization/models into a new queued task linked via `restart_of`, optionally started immediately. Retest tasks are re-requested on the finding instead.
- **Delete:** queued or terminal tasks only, blocked while a live run exists; removes DB rows (cascade) plus workspaces/Pi dirs/browser profiles/artifact files.
- **Turn budget:** per-run turns tracked; assessment/retest limited by `maxTurns`; verifier limited to `min(max(12, floor(maxTurns/2)), 30)`. Exceeding aborts and fails safely. **Timeout:** wall-clock timeout timer aborts the agent and fails the task; stale runs are killed.
- **Crash/restart recovery:** at startup `recoverAfterRestart()` marks `running/waiting_approval/stopping` tasks paused with reason, denies pending approvals, clears agent tokens, syncs retest record status, logs `task_recovered`, and lets the user resume. Graceful shutdown pauses active tasks similarly.

## 4. Pi integration

### Launch

For each agent run (`launchPiRun` in orchestrator):

1. Resolve provider/model/key/thinking for the role: task override → Settings role → default provider/model; fail with a clear provider error before starting/while queued.
2. Create per-task directories: `tasks/<id>/pi/agents/<role|verifier-rand>/`, `.../sessions/<role>/`, `prompts/`, and `workspaces/<id>/`.
3. Write `models.json` with one custom provider (`ph-<providerId>`) using `$PROOFHOUND_LLM_KEY` env interpolation (no key on disk) and the selected model metadata. Write `settings.json` (quiet startup, project trust never, thinking level, compaction/retry).
4. Write the role system prompt file (includes `[PROOFHOUND ROLE: …]`, policy, tool guide, scope, profile methodology, or verification/retest rubric).
5. Generate a random 48-hex agent token; store only its SHA-256 hash plus the active role in the task row. Add `--session <file>` when resuming assessment/retest.
6. Spawn `process.execPath [piCliPath, '--mode','rpc','--no-builtin-tools','--no-extensions','--no-mcp','--no-skills','--no-prompt-templates','--no-context-files','--no-approve','--offline','-e',extensionPath,'--system-prompt',promptFile,'--provider',phProvider,'--model',model,'--thinking',level,'--agent-dir',agentDir,'--session-dir',sessionsDir,'--name',title]` in the task workspace with a **scrubbed environment** (only PATH/HOME/temp/OS essentials plus ProofHound variables and `PROOFHOUND_LLM_KEY`; unrelated host secrets are not inherited). `windowsHide: true`, stderr logs redact key/token.
7. RPC handshake via `get_state` to capture the session file, start heartbeat and timeout timers, persist, send `prompt`, and wait for `agent_settled`.

### RPC event handling

- Strict LF-only JSONL parsing with `StringDecoder` (does not split on U+2028/U+2029). Command responses correlated by ID with timeouts. Stderr is logged separately, never parsed as protocol.
- Events handled: `agent_settled` (run settled/final), `turn_end` (turns + budget), `message_update/text_delta` (ephemeral SSE `agent.delta`), `message_end` (token/cost accumulation, `agent_message` DB event), `auto_retry_*`, `compaction_*`, `extension_error`, `tool_execution_start` (blocked non-gateway tool logging).
- A settled run without `proofhound_finish` gets one reminder prompt; if still missing, assessment auto-finalizes with a warning and findings are still verified. Verifier/retest without a verdict get one reminder; after that findings become `inconclusive` (system verification record) or retest fails and restores previous retest state.
- After settle: unsubscribe, close Pi stdin/process, clear timers, delete active run **after** process exit, clear agent auth if token hash matches, then continue lifecycle.
- Pause/resume race protection: cleanup finishes (process closed, active run removed) before pause returns or resume launches the next process, because resuming a session while the old Pi process was still exiting caused the new process to abort immediately during development (covered by regression test).

### Extension and system prompts

`src/agent/extension.mjs` imports `Type` from `typebox`, registers the 13 `proofhound_*` tools with JSON schemas and descriptions, and forwards `execute()` to `POST /internal/agent/tools/<name>` with `x-agent-token` and task/role headers. Abort signals propagate to `fetch`. A `tool_call` hook blocks any tool not named `proofhound_*`. It contains no scope/approval/secret logic.

Role prompts (`prompts.ts`) contain strong operational rules: scope compliance, no shell/env disclosure, untrusted target content (prompt injection), evidence over claims, approval awareness, budget/notes/finish workflow. Verifier prompts explicitly state the candidate is an untrusted claim and define confirmed/potential/inconclusive/falsified, requiring fresh evidence for confirmed. Retest prompts define still_present/fixed/partial/inconclusive and require fresh evidence for non-inconclusive verdicts.

### Tool gateway contract

`ToolGateway.executeForAgent({taskId, role, token, toolName, args, signal})`:

1. Verify agent token hash and active role; reject missing/mismatched tokens. Task must be `running`, `waiting_approval`, or `stopping`; during `stopping` only passive completion/inspection tools are allowed.
2. Enforce per-role allowlists: assessment (scope/http/browser/recon/traffic/list/get/save/update/note/finish); verifier (scope/http/browser/recon/traffic/list/get/note/submit_verdict); retest (same + submit_retest_verdict; no save/update/finish/get-list restrictions).
3. Per-task async lock serializes tool calls so concurrent model tool calls cannot race approvals or DB invariants; abort signals are honored while queued.
4. Risk check before execution: out-of-scope HTTP fails immediately (no approval); state-changing HTTP methods or browser click/press/evaluate_js create an approval unless task `allow_destructive` or global `requireApprovalForStateChanges` is false. Waiting sets task `waiting_approval`; decision resolves the waiter and logs events/audit.
5. Dispatch and log `tool_call` / `tool_result` events with redacted arguments and truncated summaries. Errors return model-visible text; scope violations are logged specifically.
6. On completion, gateway returns `{ok, text, data}`; the extension returns text content plus details to Pi.

### HTTP tool

`executeHttpTool` uses `node:http`/`node:https` directly: header sanitization, `accept-encoding` + decompression, 512 KB cap, binary omission marker, `insecure_tls` per request, 1–120 s timeout. Redirects (301/302/303/307/308) are handled manually up to 5 hops; each hop is scope-checked before following; 303/POST 301/302 switch to GET. Out-of-scope redirects return an error with the captured redirect response. Optional named `session` cookie jars persist per task in memory across requests (merge explicit Cookie; Store Set-Cookie; not persisted across pause). Traffic rows always store redacted sensitive headers (authorization, cookie, set-cookie values, API keys, tokens, secrets); live tool output returns real response headers/body needed for testing.

### Browser tool

`BrowserManager` uses one persistent Chromium context per task+role under `browser-profiles/<taskId>/<role>` (assessment/retest keep profile across pause for session continuity; verifier ephemeral profile is wiped before/after every finding for independence). Executable discovery: `PROOFHOUND_BROWSER_PATH`, Playwright cache, platform-specific Chrome/Edge/Chromium paths. Context route handler checks every HTTP(S) subresource/request URL against the task scope and aborts/logs out-of-scope requests (`scope_violation` event). Actions: navigate (pre-checked + post-redirect check), snapshot (DOM summary with CSS selectors), click/fill/press, evaluate_js, screenshot (artifact), cookies (metadata only, no values), storage, set_headers, clear_cookies, back, reload, wait, close. `click`, `press`, `evaluate_js` are state-changing and approval-gated.

### Recon tools

DNS records, TLS certificate metadata/protocol, scope-filtered concurrent TCP port probes (ports restricted per scope entry), DNS subdomain enumeration (scope-checked per candidate), HTTP fingerprint/technology guess/cookie flags/security header analysis, robots/sitemap URL discovery, CORS probe, OPTIONS methods, sensitive path checks with soft-404 baseline, and `web-recon`/`api-recon`/`tls-audit` playbooks. All HTTP actions go through the HTTP tool so they are captured.

## 5. Findings and verification

- `proofhound_save_finding` validates title/category/severity/description/endpoint/reproduction steps/evidence. Evidence entries can reference task traffic IDs, task artifact IDs, or notes; ownership is enforced. First traffic evidence auto-populates finding request/response snapshot. Fingerprint = SHA-256 of normalized category|method|endpoint(host:port/path with numeric/uuid/hash segments normalized)|parameter. Exact existing fingerprint (non-falsified, same project) sets `duplicate_of` and returns a warning; similar candidates are reported by `duplicateCandidates` (same category/endpoint/token overlap).
- Verdict submissions: `proofhound_submit_verdict` (verifier only) validates verdict/confidence/reasoning ≥20 chars, finding belongs to task, and fresh evidence ownership (traffic/artifact role must equal verifier for confirmed; any cited IDs must belong to the task). `proofhound_submit_retest_verdict` (retest only) requires fresh evidence for non-inconclusive verdicts, updates retest record (verdict/summary/reasoning/evidence/comparison), finding retest state, creates a `retest` verification record, and emits events.
- Verifier flow in orchestrator: after assessment finish (or resume with stage verification), update phase/progress, then loop pending findings. Each finding launches a fresh verifier Pi run (fresh agent dir + browser profile), waits settle, optionally one reminder, cleans up. If verdict submitted, continue; otherwise mark inconclusive with a `system` verification record and explanation. Progress is 90 + 8 × resolved/total (max 98), completion sets 100.
- Retest flow: `requestRetest` checks no active retest for the finding, creates a retest task inheriting original scope/authorization/policy (noted as inherited) and retest attempt record (`retests`), emits events, optionally starts. Retest tasks run `afterRetestLaunch` using a fresh retest agent/session/browser; completion records comparison and updates `retest_state`; stop/cancel/failure restores previous retest state.
- Manual operator override via `PATCH /api/findings/:id` with `verificationStatus` adds a `manual` verification record with note and audit entry; normal triage status is independent.

## 6. Reports

`ReportService` builds a `ReportModel` from project, optional task, findings (full hydrated), tasks, checkpoints; redacts free text (`redactText`: keys, bearer/basic tokens, cookies, password/token fields) and task fields; sanitizes endpoints; embeds screenshot evidence as data URIs for HTML if ≤1.5 MB. Markdown/HTML/JSON share the model. HTML escapes all dynamic content and uses a strict CSP when served; Markdown/HTML separate falsified candidates into an appendix; detailed findings include verification (preferring initial/manual over retest), fresh evidence IDs, and retest history with evidence IDs and comparisons. Auto-report runs after successful assessment completion (`autoReportOnComplete`) in all three formats; retests do not auto-generate separate reports but findings/reports reflect retest history when regenerated. Reports are never submitted anywhere.

## 7. API server and authentication

- Default bind `127.0.0.1`; Host header must be `127.0.0.1`, `localhost`, `[::1]` or configured loopback host (DNS-rebinding defense).
- Auth: API token (32 random bytes) stored at `<dataDir>/api-token` (0600). CLI uses `Authorization: Bearer`. Dashboard: GET `/` from loopback sets an HttpOnly SameSite=Strict HMAC-derived session cookie; non-loopback binding serves a token login page (`POST /api/auth/login`). All `/api/*` except `/api/health` and `/api/auth/login` require auth.
- CSRF: cookie-authenticated unsafe methods require `X-Requested-With: ProofHound` (dashboard adds it) and same-origin `Origin` when present. No CORS headers are emitted.
- Internal agent endpoint uses `x-agent-token`, validates via gateway role/token, propagates client abort to target requests, and is not accessible with the dashboard/API token.
- SSE: `/api/events` (global) and `/api/tasks/:id/stream` (task-filtered) stream named events with heartbeat comments every 15 s; CLI watch uses bearer auth, dashboard uses cookie. Server requestTimeout disabled for long approval waits.
- Static serving resolves under `web/dist` only; path traversal returns 404; unknown paths return 404 (dashboard uses hash routing).
- Evidence endpoints serve DB-backed evidence/artifact content with path containment checks under the evidence/data dirs; report content sets CSP for HTML (`default-src 'none'; style-src 'unsafe-inline'; img-src data:`) and attachment/inline disposition.

## 8. Dashboard

React 19 SPA built with Vite, plain CSS design system (`web/src/styles.css`), no external fonts/assets. Custom hash router (`web/src/router.tsx`), API wrapper (`web/src/api.ts`), live provider (`web/src/live.tsx`) managing one EventSource, toasts, and page-level debounce/refetch plus focused SSE updates. Pages: Overview, Projects + Project detail (scope library), Tasks + Task create + Task detail (live log, filters, approvals, findings, traffic drawer, artifacts, checkpoints, reports, retests), Findings + Finding detail (evidence HTTP viewer, verification panel, retest controls, triage, duplicates, manual override), Reports (generator modal, list, view/download/delete), Approvals, Providers (add/edit/test/refresh/default/delete), Settings, Audit, Login, NotFound. Responsive breakpoints at 1180/900/620 px with mobile sidebar.

## 9. CLI and daemon

`bin/proofhound.js` suppresses Node's SQLite ExperimentalWarning, dynamically imports `dist/src/cli/index.js`. Commander builds all commands; global options accepted before/after subcommands. `ApiClient` talks to `resolveUrl` (`--url`, env, `data/server.json`, default `http://127.0.0.1:4310`), token from `PROOFHOUND_API_TOKEN` or data dir. `getClient()` pings health; if offline and local, `startDaemon()` spawns `bin/proofhound.js serve --host --port --data-dir --quiet` detached with stdout/stderr to `logs/server.log`, `windowsHide`, env `PROOFHOUND_HOME`, then waits for readiness. `stop` calls `POST /api/system/shutdown` (works on Windows), polling offline. `serve` handles SIGINT/SIGTERM by interrupting/pausing tasks, closing browsers/server/DB. CLI `requests` use timeouts; SSE streaming splits events itself. REPL expands shortcuts (`use task`, `show`, `watch`, `logs`, `pause`, `resume`, `stop`, `cancel`, `restart`, `findings`, `finding`, `retest`, `report`, `approve/deny`) and otherwise executes any CLI command.

## 10. Extending ProofHound

- **New tool:** add method to `ToolGateway` + role allowlist + extension tool registration with Pi schema; optionally add to prompts.
- **New provider/wire API:** extend `PROVIDER_KINDS`/`API_TYPES` defaults and `authHeadersFor`/`parseModelsPayload`; Pi `models.json` uses the configured `api` field.
- **New report format:** extend `ReportService.generate` and API content-type mapping.
- **New workflow profile:** extend `TASK_PROFILES`, profile guidance in `prompts.ts`, and UI/profile choices.
- **External scanners:** implement as gateway tools enforcing scope and approval rather than giving agents a shell.
