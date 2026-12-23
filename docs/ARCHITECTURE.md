# DRIFT v5 — Architecture

## 1. Overview

DRIFT is a single-node TypeScript application (Node ≥ 22.19, ESM). One HTTP server process combines the REST/SSE API, the internal agent gateway, static hosting for the React dashboard, the task orchestrator, and a built-in SQLite database (`node:sqlite`). The CLI/REPL is a separate thin client that talks to the same API and auto-starts the daemon locally.

```
┌──────────────────────┐   REST + SSE   ┌────────────────────────────────────────────┐
│ drift CLI / REPL     │───────────────►│ HTTP Server (src/server/api/server.ts)     │
└──────────────────────┘                │  /api/*  operator auth + CSRF + Host check │
┌──────────────────────┐   REST + SSE   │  /internal/agent/tools/* agent-token only  │
│ React dashboard      │───────────────►│  / (web/dist, CSP, local fonts)            │
└──────────────────────┘                └───────────────┬────────────────────────────┘
                                                        │
        ┌───────────────────────┬───────────────────────┼───────────────────────┐
        ▼                       ▼                       ▼                       ▼
  Repositories           Orchestrator           ProviderService         ReportService
  SQLite CRUD            task lifecycle         encrypted keys          model/redaction
  knowledge/assets       lead + specialists     model refresh           MD / HTML / JSON
  plans/webhooks         + verifier + retest    per-role resolution     / SARIF 2.1.0
        │                       │
        │                       ▼
        │            Pi RPC child process per run (lead / specialist-<id>-<run> / verifier-<run> / retest)
        │            --no-builtin-tools --no-extensions ... -e src/agent/extension.mjs
        │                       │  HTTP + x-agent-token
        │                       ▼
        └──────────► ToolGateway ◄── scope engine · approval queue · per-task lock
                     HTTP · browser · recon/v2 · memory · plan · assets · skills · delegate
                     findings · verdicts · traffic capture · asset ingestion
```


## v5 unified research architecture (additions)

- **Schema v5 (`src/server/db.ts`)**: adds `planner_cycles` and `playbook_loads` tables; exploration lease/hypothesis columns (`direction`, `claimed_by`, `claim_token`, `claimed_at`, `last_heartbeat_at`, `lease_expires_at`, `attempts`, `max_attempts`, `result`, `close_reason`, `reopen_reason`, `parent_ids_json`); finding triage fields (`triage_decision`, `triage_plan_json`, `triage_json`); chain rank/rationale/relations; impact rank/rationale. All schema changes are additive/idempotent, tested from simulated v3 and v4 databases.
- **Continuous planner (`src/server/services/planner.ts`, `repositories/planner.ts`)**: persistent goal → hypothesis → intent graph, dependencies, context-aware multi-signal scoring (confidence/novelty/cost/impact) with rationale, canonical-path/class-family semantic dedupe and closed-hypothesis reopen discipline, attempts-capped leases/heartbeats/stale recovery/retries, automatic gateway/orchestrator event triggers and a multi-cycle planner ledger recording model/prompt/tokens/cost. Autonomous tasks loop cycles (bounded by `plannerMaxCycles` and turn budget), running optional validated planner-model reasoning (`plannerUseLlm`) per cycle and dispatching specialists with a per-task semaphore (`maxParallelSpecialists`) plus same-specialist locks; deterministic planner always runs for all tasks.
- **Prompts/playbooks (`src/server/agent/prompting/{core,roles,enhancements,composer}.ts`, `catalog.ts`, `repositories/playbooks.ts`)**: 17 enhanced v5 role definitions + shared core v5; `retrievePlaybooks` loads actual content under token budget with hashes/scores/truncation and explicit omitted list; composer accounts per-section tokens and trims optional context with `sectionsTrimmed`; `playbook_loads` ledger records prompt-injected and explicit `drift_skill` loads; `PromptEvaluationService` provides deterministic rubric evaluation and A/B rubric+telemetry.
- **MCP/agentic trust-boundary testing (`tools/recon.ts` `mcp_discover`, `hunting/engine.ts` `mcp_trust_probe`, dedicated analyzers in `services/evidence-analysis.ts`)**: bounded MCP-specific detection, time-separated manifest rug-pull diff, controlled confused-deputy tool chaining with actual unauthorized side-effect proof, and tool-output prompt-injection observable-follow-up proof with server/endpoint/session/run/tool/marker evidence binding and scope-safe refusal. See `docs/MCP_TRUST_BOUNDARY_0_9_1.md`.
- **Live-LLM benchmark (`tests/helpers/live-benchmark-0_9_0.ts`, `scripts/benchmark-0_9.mjs`)**: env-only provider credentials, deterministic cost-conscious model selection from `/models`, frozen pre-registered Juice Shop subset/hash (`docs/JUICE_SHOP_GROUND_TRUTH_0_9_0.json`), local disposable container execution, promoted-finding scoring with Wilson CIs, and separated platform/model/evidence/deterministic metrics; missing credentials produce explicit NOT EXECUTED artifacts with null metrics and zero network/Docker calls. See `docs/LIVE_BENCHMARK_SETUP_0_9_0.md`.
- **Role audit & lean orchestration (`services/role-audit.ts`, `services/lean-orchestration.ts`, settings `orchestrationMode`, `RunRepo.roleTelemetry`)**: 17-role audit registry classifies LLM-justified vs deterministic roles; opt-in `lean` mode caps LLM role categories at 4 (lead/planner, specialist/hunter, verifier, retester), folds validator triage into deterministic code reusing scope/policy/evidence/category contracts, disables planner LLM cycles and optional chain/impact/review/reporter LLM stages while retaining deterministic proposals and all evidence/lifecycle/quality-gate/OAST proof requirements. Per-role measured token telemetry is exposed through `/api/roles/telemetry` and CLI `drift roles telemetry`. See `docs/ROLE_AUDIT_0_8_1.md` and `docs/BENCHMARK_0_8_1.md`.
- **Validation/evidence (`services/evidence-validation.ts`, `services/lifecycle.ts`, `services/false-positive.ts`, `services/fp-pattern-mining.ts`, `services/noise-normalization.ts`, orchestrator mandatory validator stage)**: validator triage before verifier; deterministic provenance/hash/class-specific validation for verifier and automatic retest evidence; quality gate requires triage proceed; false-positive intelligence combines curated internal lifecycle patterns with human-confirmed discovered clusters (global cross-task mining via shared noise normalization + Jaccard/ngram clustering, pending/dismissed never influence lessons).
- **Chains/impact (`services/chains.ts`, `services/impact.ts`)**: relation graph (asset/identity/flow/trust/application), multi-step ranked proposals with rationale/relations; complete-sequence fresh proof count enforcement on verified chains; multiple ranked impact hypotheses; `applyDemonstratedUpgrade` enabled only from completed demonstrated assessments with fresh evidence and higher advisory severity, exposed via gateway and API.
- **Chat (`services/chat-intents.ts`, `services/chat.ts`)**: structured multi-intent parser/entities/context resolution/task plans/specialist+playbook assignment, remaining-coverage explanations, multi-intent secondary actions, origin-level target isolation, preserving policy discovery/manual authorization safety.
- **Hunting (`hunting/engine.ts`)**: baseline-aware SQLi errors, structured NoSQL JSON operators, new `mass_assignment`, `idor_scan`, `session_compare`/`tenant_compare` actions; encoded reflection rejected. 0.7.1 adds first-class `xxe_scan`, `smuggling_probe` (confined raw pinned-IP adapter), detection-first `deserialization_probe`, and Chromium-backed `dom_xss_scan` with dedicated analyzers/artifacts; recon adds static-fingerprinted `subdomain_takeover` verification.
- **Adapters (`tools/adapters/*`)**: fixed argv/proxy/scope pipeline verified with real httpx/nuclei/ffuf/katana/semgrep binaries; httpx concurrency flag corrected to `-t`, Python httpx CLI shadowing guarded, semgrep system-installed for sanitized HOME env.
- **UI**: existing Carbon & Signal pages preserved; task Exploration shows planner cycles/leases/attempts/close reasons; task Prompts shows playbook load ledger; Prompts page shows evaluation summary/playbook trace; Chains show rank/rationale/relationship path; Impacts show rank/rationale and demonstrated-only upgrade action.

Detailed delivery record: [V5_DEVLOG.md](V5_DEVLOG.md); decisions: [V5_RESEARCH_MATRIX.md](V5_RESEARCH_MATRIX.md).

### Composition root and key source paths

| Path | Responsibility |
| --- | --- |
| `src/server/platform.ts` | Opens DB/paths/config, constructs services/repos, seeds TokenRouter, wires gateway delegate hook, notifications attach/stop and orchestrator |
| `src/server/db.ts` | SQLite schema v2 via `DatabaseSync`, WAL, foreign keys, additive schema migrations |
| `src/server/config.ts` | Runtime paths, package/Pi/extension/web/skills paths, defaults, env handling |
| `src/server/crypto.ts` | AES-256-GCM secret box, SHA-256, random tokens/IDs, header/URL/text redaction, fingerprinting |
| `src/server/scope.ts` | Scope parsing/matching for domain/url/ip/cidr, ports, DNS resolution, subdomains, path boundaries |
| `src/server/catalog.ts` | Tool catalog (label/category/risk/roles), specialist presets, skill metadata and markdown loader, external binary detection with cache |
| `src/server/repositories/*` | `tasks`, `findings`, `traffic`, `approvals`, `projects`, `providers`, `settings`, `reports`, `audit`, `knowledge`, `assets`, `plans`, `webhooks` |
| `src/server/services/notifications.ts` | Event bus → webhook delivery mapper, HMAC signing, 8 s timeout, delivery recording |
| `src/server/agent/rpc-client.ts` | Strict LF-only JSONL RPC client for Pi (`get_state`, `prompt`, `abort`, `steer`, close/kill) |
| `src/server/agent/prompts.ts` | Role markers and prompts for assessment, specialist, verifier, retest; memory/plan/skills/assignment injection |
| `src/server/agent/orchestrator.ts` | Task lifecycle, Pi launch/resume, delegation (`delegate`), specialist aux runs, verification/retest loops, control locks, recovery, reports |
| `src/server/tools/http.ts` | Native HTTP(S) engine: redirects, decompression, cookie jars, 512 KB cap, redacted stored traffic |
| `src/server/tools/browser.ts` | Playwright-core contexts per task+role, route-level scope filtering, actions, screenshots/artifacts |
| `src/server/tools/recon.ts` | DNS/TLS/ports/subdomains/subdomain_takeover (static provider fingerprints + fresh provider-signature verification)/fingerprint/robots/CORS/methods/sensitive_paths + v2 crawl/js_analysis/openapi/graphql/jwt_analyze/content_discovery |
| `src/server/tools/adapters/raw-http-adapter.ts` | Confined raw HTTP/1.x persistent pinned-IP transport and multi-response parser used by `smuggling_probe` |
| `src/server/tools/subdomain-fingerprints.ts` | Static in-repo can-i-take-over-xyz-derived provider CNAME/signature table (never fetched at runtime) |
| `src/server/tools/gateway.ts` | Role tool allowlists, session-token verification, per-task lock, approvals, scope errors, asset ingestion, memory/plan/assets/skills/delegate dispatch, findings/verdicts |
| `src/server/reports/service.ts` | Report model assembly, redaction, Markdown/HTML/JSON/SARIF rendering, storage, auto-report |
| `src/server/services/oast.ts` + `oast-dns.ts` + `dns-wire.ts` | HTTP + authoritative UDP DNS OAST collaborators, token/query/interaction ledgers, HMAC-signed channel-specific receipts, freshness/verification parity |
| `src/server/services/tunnel.ts` + `repositories/reachability.ts` | Confined cloudflared/ngrok/manual OAST reachability provisioning, per-task `task_reachability` metadata, explicit capability degradation and child cleanup |
| `src/server/api/server.ts` | Routing, authentication/CSRF/Host guard, SSE, internal agent endpoint, static hosting, reports/evidence |
| `src/agent/extension.mjs` | Original Pi extension registering `drift_*` tools; proxies to internal gateway; blocks non-`drift_*` tools |
| `src/cli/*` | Commander CLI, API client + daemon auto-start, renderers, REPL, commands (`ops.ts` for v2) |
| `web/src/*` | React 19 + Vite SPA, hash router, SSE live provider, Carbon & Signal CSS, 19 routes |
| `skills/*.md` | Eight original built-in security playbooks |
| `tests/*` | Unit, integration, E2E, browser, dashboard, CLI, v2, optional live/Wine tests |

## 2. Persistence model (schema v2)

All data lives under the private data directory (`%LOCALAPPDATA%\DRIFT` on Windows, XDG data dir on Linux, `~/Library/Application Support/DRIFT` on macOS; override with `DRIFT_HOME`/`--data-dir`).

### Core tables (v1 baseline)
- `providers` — endpoint/kind/API type, AES-256-GCM encrypted key, key hint, cached models, default model, default flag, last test.
- `projects`, `scopes` — engagement metadata and reusable scope library.
- `tasks` — assessment/retest tasks; scope snapshot, authorization attestation **stored internally** (`authorized`, `authorization_note`), policy (`allow_destructive`), provider/model selections, status/phase/progress, run state, session file, active agent auth hash+role, counters, timestamps, retest linkage.
- `task_events` — append-only task event log with levels, source labels (`assessment`, `specialist:<name>`, `verifier`, `retest`, `delegation`, `operator`, `system`) and structured data.
- `task_checkpoints` — pause/finish/verdict/lifecycle/delegation snapshots.
- `task_artifacts` — browser screenshots with owning task and role, file path, SHA-256, size.
- `http_traffic` — every gateway HTTP hop; redacted stored headers, bounded bodies, status, duration, error, role (`assessment`, `specialist:*`, `verifier`, `retest`).
- `findings` — vulnerability details, severity/confidence, `verification_status`, triage `status`, `retest_state`, steps, request/response snapshot, fingerprint, `duplicate_of`, `source` (`assessment` or `specialist:<name>`).
- `finding_evidence` — traffic/artifact/note references with SHA-256/size; traffic evidence rendered from its traffic record.
- `finding_verifications` — verdict rounds (`initial`, `retest`, `manual`) with reasoning/evidence/traffic IDs.
- `retests` — attempts per finding linked to retest tasks, verdict, summary, reasoning, evidence, comparison.
- `approvals` — pending/decided state-changing action requests and notes.
- `reports` — metadata, format, SHA-256, file path.
- `audit_log` — operator/system actions (no secrets).

### v2 tables
- **`agent_sessions`** — `id`, `task_id`, `role` (`specialist` or other), `name`, hashed `token_hash`, `created_at`, `revoked_at`. Created for specialist runs and tests; the lead/verifier/retest active auth remains on the task row. `verifyAgent` checks the session hash and role; cleanup revokes sessions. Primary task-level `setAgentAuth` is cleared when hashes match.
- **`knowledge_entries`** — `id`, `project_id`, `task_id`, `category`, `key`, `title`, `content`, `tags_json`, `confidence`, `source`, timestamps. Upsert by `(project_id, category, key)` when key is non-empty; explicit `update` by ID for operator edits. Categories: finding, target, technology, endpoint, behavior, dead_end, note, credential_hint, auth, role.
- **`assets`** — `id`, `project_id`, `type` (`domain|ip|endpoint|parameter|service|technology|certificate`), `value`, `normalized`, `name`, `source`, `metadata_json`, `first_seen`, `last_seen`. Unique `(project_id, type, normalized)` upsert; auto-ingested from task creation targets, HTTP/browser responses, findings and recon actions.
- **`task_plan_items`** — `id`, `task_id`, `phase`, `title`, `status` (`pending|in_progress|done|skipped`), `priority` (1–3), `notes`, `position`, timestamps.
- **`webhooks`** — `id`, `name`, `url`, `events_json` (empty = all), `enabled`, encrypted `secret_encrypted`, `secret_hint`, `last_status`, `last_message`, `last_triggered_at`, timestamps.

Files: `drift.db(-wal,-shm)`, `master.key`, `api-token`, `evidence/`, `reports/`, `tasks/<taskId>/pi/{agents,sessions}/`, `tasks/<taskId>/prompts/`, `workspaces/<taskId>/`, `browser-profiles/<taskId>/<role>/`, `logs/`.

## 3. Task orchestration & multi-agent delegation

### State machine
`queued → running ⇄ paused`, `running → waiting_approval → running`, `running → stopping → stopped`, any non-terminal → `canceled`, assessment finish → verification phase → `completed`/`failed`. All transitions run inside per-task `withControl` locks.

- **Pause:** denies pending approvals, clears task agent auth, aborts/settles the active Pi run, aborts all specialist aux runs, waits for cleanup, closes browser roles (specialist/assessment/retest profiles preserved; verifier wiped), writes checkpoint/event. Resume relaunches Pi with the saved session for assessment/retest, fresh for verification.
- **Stop:** aborts specialists, denials pending approvals, status `stopping`; assessment receives a `steer` message instructing `drift_finish`; grace timer then aborts. Verifier/retest are aborted promptly.
- **Cancel:** immediate status cancel; background abort of primary + specialist runs; retest state restored; loops never overwrite canceled.
- **Restart:** finished assessment creates a linked queued task with the same scope/config (`restart_of`), optionally auto-started.
- **Delete:** queued/terminal only; blocked if any primary or specialist run is active.

### Multi-agent flow
1. **Lead launch** (`role=assessment`): resolves assessment provider/model/thinking, builds system prompt with role rules, task scope, profile guidance, project memory digest, plan summary and available playbook names; injects engagement context. Creates task agent token (`setAgentAuth`) and updates `currentAgent/agentRole`.
2. **Delegation**: lead calls `drift_delegate { specialist, assignment, max_turns? }`. The gateway bypasses its per-task tool lock specifically for this call to avoid deadlock, validates lead role/specialist/assignment length, and calls `orchestrator.delegate(task, session, args, signal)`.
3. **Serialization**: `delegateLocks` within one task serializes delegations; one specialist aux run runs at a time. `delegate` launches a specialist Pi run with `auxiliary: { name, title, assignment, maxTurns }`.
4. **Specialist run**: separate agent dir `pi/agents/specialist-<name>-<runId>`, session dir `pi/sessions/specialist`, fresh prompt with `[DRIFT ROLE: SPECIALIST]`, specialist identity/focus, assignment, memory digest, plan, existing finding summary. A new `agent_sessions` token is created with role `specialist`, name = specialist id. `subRuns` map tracks aux runs separately from primary `runs`. Wall-clock timeout is 300 s; turn limit from preset/args (3–25). Turn events do not increment task turns/metrics (specialist tokens/cost still counted on settle; task turns stay lead-owned).
5. **Specialist tools**: scope, http, browser, recon, traffic, list/get findings, save/update candidate, note, memory, plan, assets, skill. No delegate, finish, verdict or retest verdict. Specialist saves set `source = specialist:<name>`.
6. **Completion**: abort signal propagation from lead tool call cancels specialist; await settle; cleanup revokes session and removes aux run; computes findings saved during the run by `source` and timestamp; returns structured text + data (specialist, title, turns, partial/limits, findings list, summary) to the lead. Delegation start/completion events + checkpoint recorded; `delegation_failed` on errors.
7. **Lead integration**: lead receives summary text, avoids duplicate findings, updates plan/memory, then calls `drift_finish`. Verification then processes all pending findings from any source.

### Verification and retest
- **Verifier loop**: after lead finish, pending findings each launch a fresh verifier Pi run (`verifier-<runId>` agent dir, fresh browser profile). Verifier prompt marks candidate claims untrusted and injects memory excluding `finding` category. Confirmed verdicts require fresh verifier-role traffic or artifacts owned by that task/run; gateway validates ownership and reasoning. Timeout/turn exception marks finding inconclusive with system record. Progress 90–98 then complete 100.
- **Retest loop**: retest tasks run fresh retest role; inherit original scope/authorization/policy and record inheritance; fresh evidence required for non-inconclusive verdicts; comparison built; original verification verdict preserved while retest state updates. One active retest per finding.
- **Crash/restart recovery**: startup marks stale running/waiting/stopping tasks paused, denies approvals, clears task auth and revokes agent sessions, records recovery events. Graceful shutdown does the same.

## 4. Pi integration and prompts

- Launch flags: `node pi/bundle/cli.js --mode rpc --no-builtin-tools --no-extensions --no-mcp --no-skills --no-prompt-templates --no-context-files --no-approve --offline -e src/agent/extension.mjs --system-prompt <file> --provider <ph-id> --model <model> --thinking <level> --agent-dir <dir> --session-dir <dir> --name <title>`; resume adds `--session <file>` for assessment/retest.
- `models.json` uses `$DRIFT_LLM_KEY` interpolation; environment scrubbed to OS essentials + DRIFT variables and the key for the child lifetime. Stderr logs redact secrets.
- RPC events: `agent_settled`, `turn_end`, text deltas (`agent.delta` SSE), `message_end` (tokens/cost + `agent_message`), retries/compaction/extension errors. Run cleanup happens strictly before pause returns/resume launches to avoid session races.
- Prompts (`prompts.ts`): `PromptRole` = assessment | specialist | verifier | retest. `PromptExtras` injects `memoryDigest`, `planSummary`, `skillNames`, specialist name/title/assignment. Specialist user prompt includes scope, objective, assignment, existing findings, memory and plan. Verifier/retest memory digests exclude finding claims. All prompts emphasize scope, untrusted target output, evidence over claims, approval awareness and budget usage.

## 5. Extension, catalog and tool gateway

- `src/agent/extension.mjs` registers 18 `drift_*` tools via TypeBox: scope, http, browser, recon, traffic, list_findings, get_finding, save_finding, update_finding, note, finish, submit_verdict, submit_retest_verdict, delegate, memory, plan, assets, skill. It forwards to `/internal/agent/tools/:toolName` with `x-agent-token`; a `tool_call` hook blocks non-`drift_*` names.
- `verifyAgent(taskId, role, token)` checks `agent_sessions` by SHA-256 hash, validates role match, and returns `{task, session: {id, role, name}}`. Tool calls are accepted only in running/waiting_approval/stopping (stopping allows only passive tools).
- `ROLE_TOOLS` enforces server-side role allowlists: assessment has delegate, finish, save/update; specialist has memory/plan/assets/skill/save/update but not delegate/finish; verifier has submit_verdict + read/inspection + memory read/plan read; retest has submit_retest_verdict. Per-task async lock serializes calls except delegation; lock honors abort signals.
- Gateway methods: `toolScope`, `toolHttp`, `toolBrowser`, `toolRecon`, `toolTraffic`, `toolListFindings`, `toolGetFinding`, `toolSaveFinding`, `toolUpdateFinding`, `toolNote`, `toolFinish`, `toolSubmitVerdict`, `toolSubmitRetestVerdict`, `toolMemory`, `toolPlan`, `toolAssets`, `toolSkill`, `toolDelegate`.
- **Approval**: `maybeRequireApproval` checks state-changing methods/browser actions unless pre-approved; pending task status `waiting_approval`, approval record + events/audit, timeout denial. Out-of-scope HTTP fails immediately without approval.
- **Asset ingestion**: target creation, HTTP requests/responses, findings and recon v2 actions call `assets.ingestFromUrl`/action-specific ingestion to populate domains/IPs/endpoints/parameters/services/technologies/certificates.
- **Memory/plan permissions**: assessment/specialist can write memory/plan; verifier/retest can read but writes return errors. Gateway saving findings auto-upserts knowledge `finding:<id>` with candidate description and endpoint; verification/retest updates that memory entry and emits `finding.verified`.

## 6. Recon toolkit v2

- Baseline: DNS records, TLS metadata/protocol, scope-filtered concurrent TCP probes, subdomain enumeration, technology fingerprint, robots/sitemap, security headers, CORS, methods, sensitive paths with soft-404 baseline, playbooks.
- v2 actions:
  - `crawl` — same-origin scoped link/form/script discovery with page/depth limits; returns pages, forms/inputs, scripts.
  - `js_analysis` — fetch/scan in-scope JS (URL or discovered scripts), regex endpoint extraction, source map references, redacted hardcoded credential candidates.
  - `openapi` — probe common spec URLs; parse JSON or YAML (`yaml` dependency) OpenAPI/Swagger 2/3; returns title, servers, endpoints/methods/parameters/security schemes.
  - `graphql` — probe endpoint/introspection query; returns queries/mutations/args/types; falls back to a benign `__typename` probe.
  - `jwt_analyze` — decode JWT header/payload locally, detect `alg:none`/missing signature, expired/long-lived tokens, privileged role claims; never sends the token to a third party.
  - `content_discovery` — baseline 404/soft-404 calibration then concurrent wordlist probes with classifications (`found`, `interesting`, `not_found`).
- All network actions pass through the scope engine; observations are leads, not confirmed findings.

## 7. Findings, evidence integrity and reports

- Finding save validates evidence ownership (traffic/artifacts in same task), computes fingerprint over normalized category/method/endpoint/parameter, links exact duplicates, returns similar candidates. Evidence items receive SHA-256 hash at creation: traffic hashes rendered traffic evidence; artifacts hash file/inline content; notes hash text.
- `GET /api/findings/:id/evidence-integrity` re-hashes traffic via `formatTrafficEvidence`, artifact files/inline content, and note text; returns per-item ok/detail/expected/actual, overall ok, noEvidence flag and digest; audits `finding.evidence_integrity_checked`.
- Reports: shared model includes project, task, findings, verification, evidence, retests, tasks, checkpoints and platform metadata. Redaction applies to free text and task fields; HTML escapes all dynamic content, embeds screenshots ≤ 1.5 MB as data URIs, strict CSP when served. Markdown/HTML place falsified candidates in an appendix; JSON keeps structured detail; **SARIF 2.1.0** maps findings to `runs[0].results` with rules per category, `level` from severity, logical/physical locations, fingerprint partialFingerprints, verification/retest/CVSS props, and properties documenting excluded falsified candidates.
- Auto-report on assessment completion generates all four formats (when enabled). Retests do not auto-generate separate reports but history appears on regeneration.

## 8. Notifications

`NotificationService.attach()` subscribes to the event bus:
- `approval.created` → `approval.requested`
- `task.completed` / `task.failed` (stopped ignored) → same names with task counts/status
- `finding.verified` → finding verdict payload
- `retest.updated` (completed + verdict) → `retest.completed`
- `webhooks.list().filter(enabled && (events empty || includes event))` → outbound POST JSON `{event, timestamp, data}` with `X-DRIFT-Event`, `X-DRIFT-Delivery`, optional `X-DRIFT-Signature-256: sha256=HMAC-SHA256(secret, rawBody)`, 8 s timeout; delivery result recorded; failures never affect orchestration. Explicit test endpoint sends even if disabled.

## 9. API server, SSE and auth

- Loopback bind default `127.0.0.1`; Host header must be loopback/configured host; security headers (`nosniff`, `no-referrer`, `DENY`); dashboard CSP allows self + local font files + data/blob images, no inline scripts.
- Operator auth: bearer API token from data dir or loopback session cookie (`SameSite=Strict`, HttpOnly); cookie-auth mutations require `X-Requested-With: DRIFT`; Origin must match host. No CORS. Agent endpoint uses separate `x-agent-token` and rejects operator tokens.
- SSE: `/api/events` global and `/api/tasks/:id/stream` filtered; events include v2 `knowledge.updated`, `asset.updated`, `plan.updated`, `integration.updated`, `finding.verified` plus task/agent/finding/approval/retest/report/provider/project/settings events. Client `LiveProvider` registers all listeners.
- New v2 endpoints documented in [API.md](API.md); report content-type includes `application/sarif+json`; HTML report CSP strict.

## 10. Dashboard (Carbon & Signal)

- React 19 + Vite, no component framework bloat. Local fonts: Space Grotesk (UI) and JetBrains Mono (technical labels/numerics) served from `web/dist/fonts`.
- Design tokens: graphite layers, signal-lime accent, low-radius squared geometry, tabular numerics, uppercase mono micro-labels, restrained motion and focus-visible outlines.
- Routes: Overview, Projects/Project, Tasks/New/Task detail, Findings/Finding detail, Reports, Approvals, Attack surface, Memory & knowledge, Agents, Tools & skills, Integrations, Providers, System health, Settings, Audit, NotFound, Login.
- Layout: grouped sidebar with live approval badge, topbar breadcrumb, command palette trigger, live SSE pill, New task action. Command palette (`⌘K`/`Ctrl+K`) searches static actions + fetched projects/tasks/findings with keyboard navigation and Escape/click-outside close.
- Real-time hooks: pages subscribe to relevant SSE events with debounced refetch; Task detail also streams `agent.delta`; no fake data or inert controls.
- Accessibility/responsiveness: semantic buttons, focus states, aria labels/roles for dialogs/switches/command listbox, skip navigation, mobile slide-over sidebar at ≤ 980 px, single-column layouts at ≤ 660 px, reduced-motion support.

## 11. CLI and daemon

- `bin/drift.js` suppresses SQLite experimental warning and imports `dist/src/cli/index.js`. Commander command groups: server lifecycle, providers, projects/scope, tasks, findings, retests, approvals, reports, assets, knowledge, plan, agents, tools, skills, integrations, system, settings, audit, repl.
- `ApiClient` resolves URL from `--url`/`DRIFT_URL`/`data/server.json`/default; token from `DRIFT_API_TOKEN` or data dir. `getClient()` auto-starts detached daemon when offline and not disabled (`DRIFT_NO_AUTOSTART`), preserving clean JSON stdout.
- Note: because `--url` is a global server-URL option, webhook URL options use `--endpoint <url>` (`integrations add/update`).
- REPL supports context shortcuts plus any command; watch streams JSONL; CLI exit code 1 on errors/failed checks (`system health` when a primary check fails).

## 12. Cross-platform & extension points

- All paths use `node:path`; Windows daemon stop uses HTTP shutdown, detached child uses `windowsHide`; browser discovery checks Windows Chrome/Edge paths; path containment checks work across separators. Warm env (Wine/win32 Node) test covers daemon/providers/tasks/verification/retest/pause-resume/reports; see [WINDOWS_TESTING.md](WINDOWS_TESTING.md).
- **Add a gateway tool:** implement in `ToolGateway`, add to `ROLE_TOOLS`, register in extension with TypeBox schema, add to `TOOL_CATALOG` and prompts if appropriate.
- **Add a skill:** create `skills/<name>.md`, add metadata/roles in `catalog.ts` `SKILL_META`; exposed automatically in catalog/UI/CLI/prompt skill lists.
- **Add a specialist:** add entry to `SPECIALISTS` in `catalog.ts` (id, title, focus, default turns, skills); prompts and delegation pick it up.
- **Add a report format:** extend `ReportService.generate`, format union in shared types/API parser/content type/CLI/UI.
- **Add a notification event:** emit via bus; map in `NotificationService.attach`; add to `WEBHOOK_EVENTS`; UI event list auto-reads catalog.


---

# v3 architecture additions

## Composition & new modules

- `src/server/security/network.ts` — IPv4/IPv6 private/reserved classification (mapped/NAT64 included), CIDR helpers, `pinnedLookup` used by every outbound connection.
- `src/server/scope.ts` — TTL-cached DNS resolution via injectable resolver, private-address blocking, explicit IP/CIDR reachability policy, `pinnedAddress` returned by `checkUrl`/`checkHostPort`.
- `src/server/services/governor.ts` — per-task request quotas, per-host concurrency queues with abort, token-bucket rate limiter, tool-call/external-run budgets, stats.
- `src/server/services/evidence.ts` — signed hash-chained evidence manifests derived from master key; live verification recomputes evidence/traffic/artifact digests and chain.
- `src/server/hunting/engine.ts` — controlled differential test engine (including 0.7.1 `xxe_scan`, `smuggling_probe`, `deserialization_probe`, `dom_xss_scan`) returning observations, negative controls, evidence traffic IDs and coverage cells.
- `src/server/tools/recon-intel.ts` — `node-html-parser` DOM parsing, `acorn`/`acorn-walk` AST analysis, source-map analyzer, secret extraction/redaction.
- `src/server/tools/browser-proxy.ts` — per-browser-context local HTTP/CONNECT/upgrade egress proxy enforcing scope/pinning/governor with provenance traffic and service-worker script blocking.
- `src/server/tools/adapters/{types,registry,service}.ts` — 9 confined external tool adapters with fixed argv, no shell, input allowlists, scope pre/post-filtering, workspace/env isolation, timeout/cancel process-tree kill, raw artifact, ledger, asset/coverage ingestion.
- Repositories: `runs.ts` (`task_runs`), `coverage.ts` (`test_coverage`), `tool-executions.ts` (`tool_executions`), plus `asset_edges` in `assets.ts`/DB, provenance columns on traffic/artifacts/evidence, token/cost columns on tasks, schema version 3.
- Provider service: pricing/free/endpoint parsing, `piModelsConfig` real costs, atomic role resolution, `providers probe` live capability probe (streaming/tool/JSON/reasoning/usage/retry/timeout) with secret redaction.
- Gateway/orchestrator: `drift_test`, `drift_coverage`, `drift_tool`, operator execution method, strict verifier/retest evidence/session/assignment/single-shot rules, coverage finish gate, risk-scored atomic approvals with abort, run ledger finalization/interruption, paused-time exclusion, agent-message redaction.
- API/CLI/UI: v3 routes/commands (see API.md/CLI.md), task Coverage and Runs & tools tabs, provider Probe model, settings resource limits card, approval risk badges, asset edges CLI/API.

## Schema v3 additions

- `task_runs` — per-role execution ledger (`role`, `agent_name`, `specialist_type`, `finding_id`, provider/model, status, timestamps, turns, tokens in/out/cache, cost, cost_basis, error, metadata).
- `test_coverage` — unique `(task_id, endpoint, method, vuln_class, identity)` with status/result/notes/evidence traffic IDs.
- `tool_executions` — external adapter runs (`tool_name`, `action`, `command_json`, status, exit_code, duration_ms, error, `output_json`, artifact, role/agent/run).
- `evidence_manifests` — task/project, seq, digest, previous_digest, algorithm, signature, created_by/at, payload_json.
- `asset_edges` — project-scoped directed asset relationships with relation/metadata/task.
- Provenance columns: `http_traffic`/`task_artifacts` (`agent_name`, `session_id`, `run_id`, `tool_name` where applicable), `finding_evidence.provenance_json`, `agent_sessions.run_id`/`finding_id`, task token/cache/cost/cost_basis fields.

## Request path (v3)

```
Pi/CLI/dashboard
  → ToolGateway (role allowlist, lock, strict evidence/verdict checks, approvals with risk/abort)
  → governor.acquireRequest → ScopeEngine.checkUrl/checkHostPort (DNS cache + pinned IP)
  → HTTP client (pinned lookup, size/decompression cap, wall-clock deadline, origin-scoped cookies, redirect policy)
  → traffic (redacted, provenance) · coverage · assets/edges · evidence hashes
Browser → BrowserManager (per-role profile) → BrowserEgressProxy (scope/pin/CONNECT/WS/SW deny) → target
External tool → AdapterService (argv allowlist, no shell, workspace/env, pre/post scope filter, artifact/ledger)
Volumes: task_runs/cost · test_coverage · evidence_manifests · SSE events
```


## v4 architecture additions

```
Chat workspace ──► ChatService ──► PolicyDiscoveryService (public-only safe fetch) / PolicyRepo
   │                    │
   │                    ├─► ProjectRepo + Orchestrator.createTask(policyId, conversationId, autonomy)
   │                    └─► steer/pause/resume/stop/cancel/restart/retest/chain controls
   ▼
ToolGateway (Pi extension tools, role+session+purpose enforcement)
   ├─ drift_planner / drift_collab ──► ExplorationRepo + PlannerService (frontier, seed, bounded dispatch)
   ├─ drift_save_finding ──► FindingRepo (lifecycle candidate) + evidence hashes + coverage
   ├─ drift_submit_verdict ──► independent verifier evidence gate ──► LifecycleService verification
   ├─ drift_submit_retest_verdict (auto-retest) ──► PromotionRetestRepo
   ├─ drift_submit_chain ──► ChainRepo (fresh chain-analyst evidence + combined impact)
   ├─ drift_submit_impact ──► ImpactRepo (fresh evidence; advisory severity)
   └─ drift_validate ──► LifecycleEventRepo + CollabRepo (pre-verification triage)
   ▼
Orchestrator pipeline
  lead assessment (dynamic prompt) → planner.seed → [autonomous: continuous bounded cycles of ≤maxParallelSpecialists specialist dispatches]
  → verification loop (fresh verifier session per candidate)
  → auto-retest + deterministic QualityGateService (promote or internal reject)
  → duplicate prescreen → chain analysis stage (fresh chain_analyst sessions)
  → impact/escalation stage (fresh impact_escalation sessions)
  → finalize + promoted-only reports
   ▼
SQLite v4 schema: prompt_versions, exploration_nodes/edges, collab_messages,
  promotion_retests, finding_lifecycle_events, chains/chain_components,
  impact_assessments, conversations/conversation_messages, policies + v4 columns
   ▼
REST API v4 + CLI v4 + Dashboard v4 (Chat, Candidates, Chains, Impacts, Policies,
  Prompts, Benchmarks, task v4 tabs, coverage dimensions, 14 specialists/17 prompt roles/26 playbooks)
```

### Prompt composition

`src/server/agent/prompting/core.ts` holds the global core prompt (scope/policy, evidence, honesty, content trust boundary). `roles.ts` holds 17 versioned role definitions (`lead`, `planner`, `recon`, `web`, `api`, `auth`, `authz`, `business_logic`, `injection`, `browser`, `validator`, `verifier`, `retester`, `chain_analyst`, `impact_escalation`, `reviewer`, `reporter`). `composer.ts` composes core + role + dynamic engagement context (target profile, coverage gaps, exploration frontier, findings/plan/memory/policy/playbook/model blocks) with independence gating for verifier/retester/chain/impact. Each render is hashed/versioned and persisted via `PromptRepo` (`prompt_versions`) with run/task/role/skill/context metadata.

### Data & lifecycle

- New repositories: `prompts`, `exploration`, `collab`, `promotion`, `chains`, `impact`, `conversations`, `policies`.
- New services: `lifecycle` (QualityGateService + LifecycleService/candidate queue), `planner`, `chains` (ChainEngine), `impact` (ImpactEngine), `policy` (parser/discovery/enforcement), `chat`.
- Existing repositories extended: findings lifecycle/CWE/qualityGate/policy/chainIds/promotedAt, tasks autonomy/policyId/conversationId/candidatesCount, agent_sessions purpose/promptVersion, runs promptVersion/agentRole, coverage multi-dimensional fields.
- DB schema version 4 migration includes lifecycle backfill for existing findings.


## 0.9.2 architecture additions (schema v11 additive)

- **Hunting/evidence:** approval-gated `csrf_probe` action with 3-request baseline/cross-site/read-back flow; `sqli_scan` blind time probes (>=3 attack/control samples with median separation) and authentication-bypass proof; JSON-value-aware SQL payload classification; JSON-aware business-logic evidence regex.
- **MCP/agentic:** JSON/SSE transport payload parser; `analyzeMcpManifestRisk` static configuration-risk classification (`suspicious_configuration`, never demonstrated impact); `analyzeMcpCrossSessionInjection` requiring same-agent-session plant/trigger plus isolated control session; confined `StdioMcpClient` for bounded newline-JSON stdio processes (scrubbed env, no shell, not agent-exposed); evidence headers renamed `x-drift-mcp-sess` / `x-drift-mcp-agent-sess` to survive redaction.
- **Discovery:** HTML parser restores inline script text (`blockTextElements` fix) and same-origin link endpoints; crawl/JS results propagate WebSocket endpoints, SPA routes, API-version endpoints and hidden inputs.
- **False-positive intelligence:** category-aware clustering with poisoned/low-quality feedback rejection; conflict ledger; privacy-normalized representatives; pseudonymous traceability; lesson-impact evaluation; unchanged human-confirmation gate.
- **Persistence:** additive schema v11 creates 11 composite indexes for findings, finding evidence, lifecycle events, task runs, traffic, promotion retests, coverage and artifacts; released v9/v10 migration history untouched.
- **Benchmark harness:** `tests/helpers/benchmark-0_9_2.ts` + `scripts/benchmark-0_9_2.mjs` execute frozen local environment replicas through the real gateway/actions and emit separated layers; `tests/helpers/live-benchmark-0_9_2.ts` + `scripts/benchmark-0_9_2-live.mjs` run real provider models through protocol-guided JSON actions against real local targets with independent evidence verification and frozen-GT scoring; `tests/helpers/multi-app-envs-0_9_2.ts` provides isolated ephemeral application replicas.
