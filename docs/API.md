# DRIFT v5 — HTTP API Reference

Base URL defaults to `http://127.0.0.1:4310`. Responses are JSON unless noted. Errors use `{"error":{"code":"...","message":"...","details":...}}` with standard 4xx/5xx status. IDs may be full IDs (`tsk_…`, `fnd_…`, …) or unambiguous prefixes on most `/:id` routes.


## v5 endpoints (additive)

| Method | Path | Description |
| --- | --- | --- |
| GET | `/api/prompts/evaluation` | Deterministic rubric v5 evaluation summary over rendered prompts (`task_id?`, `agent_role?`, `limit?`) |
| GET | `/api/prompts/outcomes` | Version/role/model prompt outcome table (`task_id?`, `agent_role?`, `version?`, `limit?`) joining rendered prompts to runs/tasks/findings/lifecycle/evidence quality/validation agreement/ground-truth recall/tools/turns/latency/tokens/cost with observational/correlational note |
| GET | `/api/prompts/ab` | Prompt A/B comparison (`agent_role`, `version_a`, `version_b`) with rubric delta, full observed outcome objects and honest `liveLlmAbExecuted=false` status (live runs are reported separately by `scripts/prompt-ab.mjs`) |
| GET | `/api/playbooks` | 38-playbook catalogue plus token-budget retrieval preview (`agent_role?`, `q?`, `token_budget?`, `max_skills?`) — selected metadata/hashes and omitted reasons |
| GET | `/api/playbook-loads` | Playbook load ledger entries and per-skill summary (`task_id?`, `role?`, `skill?`, `limit?`) |
| GET | `/api/planner-cycles` | Planner cycle ledger for a task (`task_id`, `limit?`), including trigger, mode, model, promptVersionId, tokensIn/Out, cost, selected/scores/decisions |
| GET | `/api/false-positive-intelligence` | Curated false-positive patterns + counts derived only from internal lifecycle outcomes + confirmed discovered-pattern counts/lessons (never target content) |
| GET | `/api/fp/discovered` | List discovered FP pattern candidates (`status`, `category`, `limit`) with counts/provenance (pending/confirmed/dismissed auditable) |
| GET | `/api/fp/discovered/:id` | Inspect one discovered pattern with review provenance |
| POST | `/api/fp/mine` | Run global cross-task rejection-reason mining; creates/updates pending candidates, never auto-confirms |
| POST | `/api/fp/discovered/:id/confirm` | Operator confirm `{note?}`; final review decision (409 conflict, idempotent same); enables `[discovered]` lesson |
| POST | `/api/fp/discovered/:id/dismiss` | Operator dismiss `{note?}`; final review decision; kept auditable, never influences lessons |
| GET | `/api/roles/telemetry` | Measured per-role token/run telemetry from task_runs ledger (`task_id?`) |
| GET | `/api/roles/audit` | 17-role audit registry with full/lean invocation classification, lean LLM slot count, token estimates and measured telemetry |
| POST | `/api/impact-assessments/:id/apply-upgrade` | Apply severity upgrade ONLY from a completed `demonstrated` assessment with fresh evidence and higher advisory severity; hypothetical/`not_demonstrated` returns 400 |
| GET/POST/PATCH | `/api/tasks/:id/exploration` | Existing exploration API now exposes v5 lease/hypothesis fields (claim/heartbeat via agent tool `drift_planner`; cycle via tool too) |
| GET | `/api/tasks/:id` | Response adds `plannerCycles` and `playbookLoads` summaries alongside existing fields |
| PUT | `/api/settings` | Adds `plannerUseLlm`, `plannerMaxCycles`, `maxParallelSpecialists`, `promptTokenBudget`, `validatorMandatory`, `providerFailureThreshold`, `providerCooldownSeconds`, `providerFallbackEnabled` (all surfaced in Settings UI; planner fields drive the continuous loop, provider fields drive the runtime circuit breaker/fallback) |

Agent gateway (`drift_planner`) action additions: `goal`, `hypothesis` (create/close/reopen with rules), `intent`, `claim`, `heartbeat`, `complete`, `fail`, `cycle`, `replan`, `cycles`; `drift_impact` adds `apply_upgrade`; `drift_chain` expose rank/rationale/relations; `drift_validate` persists triage plan/checks; `drift_skill action=load/recommend` records load ledger and returns full playbook content/hash.

## Authentication & security

| Method | Path | Description |
| --- | --- | --- |
| GET | `/api/health` | Public liveness `{status, version, pid, time}` |
| GET | `/api/auth/session` | Check current operator session (401 if unauthenticated) |
| POST | `/api/auth/login` | `{token}` → sets HttpOnly `SameSite=Strict` session cookie `drift_session` |
| POST | `/api/auth/logout` | Clear session cookie |

- **Operator auth:** `/api/*` (other than `/api/health`, `/api/auth/login`) requires `Authorization: Bearer <api-token>` or the session cookie. CLI token: `<dataDir>/api-token` or `DRIFT_API_TOKEN`.
- **CSRF:** cookie-authenticated unsafe methods (POST/PUT/PATCH/DELETE) require `X-Requested-With: DRIFT`; if `Origin` is present it must match the server `Host`. No CORS headers are emitted.
- **Host guard:** requests must target loopback/configured host (DNS-rebinding defense).
- **Security headers:** `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`, `X-Frame-Options: DENY`; dashboard CSP restricts scripts/styles to self, fonts to self, images to self/data/blob, connect to self.
- **Agent endpoint** (`/internal/agent/*`) does **not** accept operator tokens; it requires a task-scoped `x-agent-token` issued to a Pi child process.
- Body limits: 2 MB operator API, 4 MB internal tools.

## SSE event stream

| Method | Path | Description |
| --- | --- | --- |
| GET | `/api/events` | Global SSE stream (auth required) |
| GET | `/api/tasks/:id/stream` | Task-filtered SSE stream (auth required) |

Named events: `hello`, `agent.delta`, `task.created`, `task.updated`, `task.deleted`, `task.event`, `task.completed`, `task.stopped`, `task.failed`, `finding.created`, `finding.updated`, `finding.deleted`, `finding.verified`, `asset.updated`, `knowledge.updated`, `plan.updated`, `integration.updated`, `approval.created`, `approval.updated`, `retest.created`, `retest.updated`, `report.created`, `report.deleted`, `project.updated`, `provider.updated`, `settings.updated`. Each data frame includes `{ts, ...eventData}`; heartbeats are comments every 15 s.

## System, catalog & health

| Method | Path | Description |
| --- | --- | --- |
| GET | `/api/system/status` | Version, platform, Node, Pi version, paths, browser availability, active runs, pending approvals, provider counts |
| POST | `/api/system/shutdown` | Graceful shutdown (pauses/checkpoints active tasks; used by `drift stop`) |
| GET | `/api/system/health` | Detailed diagnostics: `ok`, `timestamp`, runtime info, `memory`, `storage`, `checks[]`, `counts` (active runs, tasks, pending approvals, providers, webhooks, assets, knowledge, coverageCells, toolExecutions, evidenceManifests, activeRequests), `governor` stats/limits, `limits`, `adapters[]`, `recentErrors[12]`, `externalTools[]` |
| GET | `/api/dashboard` | Project count, task counts, finding counts, pending approvals, recent tasks/findings, providers, reports, `assetsTotal`, `knowledgeTotal`, `webhooks`, `verifiedCount` |
| GET | `/api/catalog` | `{app:{name:"DRIFT",version}, tools, skills(metadata), specialists, roles, externalTools, webhookEvents, reportFormats}`; `?refresh=1` re-probes external binaries |
| GET | `/api/skills/:name` | Full playbook `{name,title,description,tags,roles,bytes,content}` |
| GET | `/api/audit?limit=&project_id=` | Audit log entries (no secret values) |
| GET/PUT | `/api/settings` | Read/update `AppSettings`: agent role models (`assessment`, `verifier`, `retest`), defaults, `autoVerify`, `autoReportOnComplete`, `requireApprovalForStateChanges`, `defaultAllowStateChanges`, approval/stop timeouts, browser enabled, default profile/turns/timeout, and per-task `limits` (request/host/concurrency/rate/burst/response/decompressed/tool/external budgets; bounded server-side) |

## Attack surface assets

| Method | Path | Description |
| --- | --- | --- |
| GET | `/api/assets?project_id=&type=&search=&limit=` | List assets (`domain`, `ip`, `endpoint`, `service`, `technology`, `parameter`, `certificate`) ordered by last seen |
| GET | `/api/assets/summary?project_id=` | `{total, byType}` plus project list and knowledge category counts when project supplied |
| GET | `/api/assets/edges?project_id=&relation=&limit=` | Directed relationship edges (`loads-script`, `form-submits-to`, `links-to`, `references-endpoint`, `exposes-endpoint`, `accepts-parameter`) with from/to asset values/types |
| DELETE | `/api/assets/:id` | Remove an asset from the graph (audited; re-added if observed again) |

Assets are created automatically: task target host/URL/parameter entries, HTTP requests/responses (host/endpoint/parameters/tech), findings (endpoint/parameter), and recon v2 outputs (`crawl`, `js_analysis`, `openapi`, `graphql`, `content_discovery`). There is no manual POST; agents query via `drift_assets`.

## Memory & knowledge

| Method | Path | Description |
| --- | --- | --- |
| GET | `/api/knowledge?project_id=&task_id=&category=&search=&limit=` | List entries, newest updated first |
| POST | `/api/knowledge` | Create/upsert: `{projectId, taskId?, category?, key?, title, content, tags?, confidence?, source?}`. Non-empty `key` upserts within `(projectId, category, key)` (201) |
| GET | `/api/knowledge/:id` | Fetch entry |
| PATCH | `/api/knowledge/:id` | Update by ID: `{category?, title?, content?, tags?, confidence?, source?}` |
| DELETE | `/api/knowledge/:id` | Delete entry |

Categories: `finding`, `target`, `technology`, `endpoint`, `behavior`, `dead_end`, `note`, `credential_hint`, `auth`, `role`. Finding saves auto-upsert `key = "finding:<id>"`; verification/retest append verdicts.

## Notification webhooks / integrations

| Method | Path | Description |
| --- | --- | --- |
| GET | `/api/webhooks` | List public webhook objects (`hasSecret`, `secretHint`; never returns secret) |
| POST | `/api/webhooks` | `{name, url, events?, enabled?, secret?}`. URL must be valid http(s) without embedded credentials. Events are filtered to the allowed set; empty array = all events (201) |
| PATCH | `/api/webhooks/:id` | Update `{name?, url?, events?, enabled?, secret?, clearSecret?}` |
| DELETE | `/api/webhooks/:id` | Delete webhook |
| POST | `/api/webhooks/:id/test` | Send `webhook.test` event (attempts delivery even if disabled); returns `{ok, status, message, webhook}` |

Allowed events: `task.completed`, `task.failed`, `approval.requested`, `finding.verified`, `retest.completed`, `webhook.test`. Delivery payload: `{event, timestamp, data}` with headers `X-DRIFT-Event`, `X-DRIFT-Delivery`, optional `X-DRIFT-Signature-256: sha256=<HMAC-SHA256(secret, rawBody)>`. Delivery status is recorded on the webhook; dispatch never blocks platform flows.

## Providers

| Method | Path | Description |
| --- | --- | --- |
| GET | `/api/providers` | Public provider list (never includes keys) |
| POST | `/api/providers` | `{name, kind, baseUrl, apiType, apiKey?, models?, defaultModel?, isDefault?}` |
| GET/PATCH/DELETE | `/api/providers/:id` | Show/update/delete. PATCH accepts `name, kind, baseUrl, apiType, apiKey, clearKey, defaultModel, models, isDefault`. Delete rejected when referenced by an active task |
| POST | `/api/providers/:id/test` | Connectivity test via `GET {baseUrl}/models`; persists result and refreshes catalogue on success |
| POST | `/api/providers/:id/refresh-models` | Alias of test |
| POST | `/api/providers/:id/default` | Set default provider |
| GET | `/api/providers/:id/models` | Public model list |
| POST | `/api/providers/:id/probe` | Live model integration probe `{model?, thinking?}` → `{ok, providerId, model, capabilities:{chat, streaming, toolCalling, structuredJson, reasoningParameter}, steps[], usage, latencyMs, message}`. Supports OpenAI-compatible endpoints; retries 408/429/5xx; durations/timeouts; redacts API key; chat probe allows 512 tokens for reasoning models. |
| GET | `/api/providers/health` | Runtime circuit summary `{generatedAt, failureThreshold, cooldownSeconds, fallbackEnabled, providers:[{providerId, providerName, state:'closed'|'open'|'half_open', consecutiveFailures, totalFailures, totalSuccesses, lastFailureAt, lastSuccessAt, openedAt, openUntil, lastError, circuitOpenCount, failFastCount, fallbackCount}]}` (never includes API keys) |
| GET | `/api/providers/:id/health` | Runtime health for one provider (same shape, redacted last error) |
| POST | `/api/providers/:id/reset-circuit` | Reset an open/half-open provider circuit back to closed and clear consecutive failures/last error; audited |

Kinds: `tokenrouter` (seeded, preferred), `openai-compatible`, `openai`, `anthropic`, `google`, `openrouter`. API types: `openai-completions`, `openai-responses`, `anthropic-messages`, `google-generative-ai`.

## Projects & scope library

| Method | Path | Description |
| --- | --- | --- |
| GET/POST | `/api/projects` | List / create `{name, description?, client?}` (POST 201) |
| GET/PATCH/DELETE | `/api/projects/:id` | GET includes `scopes`; DELETE fails 409 if tasks exist |
| GET/POST | `/api/projects/:id/scopes` | List / add `{type, value, allowSubdomains?, ports?, notes?}` |
| DELETE | `/api/projects/:id/scopes/:scopeId` | Remove scope entry |

## Tasks, plans, events & traffic

`POST /api/tasks` body (`CreateTaskInput`):

```json
{
  "projectId": "prj_…",
  "title": "Web assessment",
  "goal": "…",
  "targets": ["https://app.example.com", "domain api.example.com subdomains"],
  "scope": [{"type":"url","value":"https://app.example.com"}],
  "instructions": "…",
  "profile": "full",
  "authorized": true,
  "authorizationNote": "SOW #14",
  "allowStateChanges": false,
  "providerId": "prv_…", "model": "…",
  "verifierProviderId": "prv_…", "verifierModel": "…",
  "thinking": "medium", "maxTurns": 50, "timeoutSeconds": 3600, "start": false
}
```

`targets` accept URL/domain/IP/CIDR specs; if absent and no explicit `scope`, project scope library is inherited. `authorized` must be `true` and `authorizationNote` non-empty. If `start:true` and launch validation fails, response is a queued task with `error` populated and `start_failed` event.

| Method | Path | Description |
| --- | --- | --- |
| GET | `/api/tasks?project_id=&status=&kind=&finding_id=&restart_of=&search=&limit=&offset=` | List tasks (`status` may be comma-separated) |
| POST | `/api/tasks` | Create task (201) |
| GET | `/api/tasks/:id` | Task detail + `checkpoints`, `artifacts`, `trafficCount`, `plan[]`, `planCounts`, `runs[]`, `coverage` summary, `coverageEntries[]`, `toolExecutions[]`, `resource` governor stats |
| PATCH | `/api/tasks/:id` | Edit queued task (title, goal, instructions, profile, targets/scope, authorization note, policy, provider/model/verifier fields, thinking, budgets) |
| DELETE | `/api/tasks/:id` | Delete queued/terminal task (409 active primary or specialist run) |
| POST | `/api/tasks/:id/start` | Start queued task (400 if provider/key/model not ready) |
| POST | `/api/tasks/:id/pause` | Pause running/waiting_approval `{reason?}`; aborts/settles lead and specialist runs, checkpoint |
| POST | `/api/tasks/:id/resume` | Resume paused task at saved stage |
| POST | `/api/tasks/:id/stop` | Graceful stop (steer finish + grace timer; specialists aborted) |
| POST | `/api/tasks/:id/cancel` | Immediate cancel (aborts all task runs) |
| POST | `/api/tasks/:id/restart` | `{start?: true}` create linked new assessment task (`restart_of`) |
| POST | `/api/tasks/:id/report` | `{title?, formats?: "all"|["markdown","html","json","sarif"]}` → generated reports (201) |
| GET | `/api/tasks/:id/events?after=&limit=&order=asc|desc&types=a,b&level=` | Task events (default newest first) |
| GET | `/api/tasks/:id/traffic?limit=&search=&method=&status=` | Traffic summaries including provenance (`role`, `agentName`, `sessionId`, `runId`, `toolName`) |
| GET | `/api/tasks/:id/artifacts` | Artifact metadata |
| GET | `/api/tasks/:id/stream` | Task-filtered SSE |
| GET | `/api/traffic/:id` | Full traffic record (redacted stored headers) |

### Engagement plan

| Method | Path | Description |
| --- | --- | --- |
| GET | `/api/tasks/:id/plan` | `{items: PlanItem[], counts:{total,pending,inProgress,done,skipped}}` |
| POST | `/api/tasks/:id/plan` | `{title, phase?, priority?, notes?}` → `{item, counts}` (201) |
| PATCH | `/api/tasks/:id/plan/:itemId` | `{title?, phase?, status?, priority?, notes?}` → `{item, counts}` |
| DELETE | `/api/tasks/:id/plan/:itemId` | Remove plan item → `{ok, counts}` |

Statuses: `pending`, `in_progress`, `done`, `skipped`. Priorities 1 (high) to 3 (low). Phases: planning, recon, enumeration, testing, verification, reporting.

Task statuses: `queued`, `running`, `paused`, `waiting_approval`, `stopping`, `stopped`, `completed`, `failed`, `canceled`. Phases: `planning`, `recon`, `enumeration`, `testing`, `verification`, `retesting`, `reporting`, `complete`.

## Findings, evidence integrity & retests

| Method | Path | Description |
| --- | --- | --- |
| GET | `/api/findings?project_id=&task_id=&verification=&status=&severity=&category=&retest_state=&search=&limit=&offset=` | List findings (compact; detail includes evidence/verifications/retests) |
| GET | `/api/findings/counts?project_id=` | Totals by verification/severity/status |
| GET | `/api/findings/:id` | Full finding with evidence (including traffic), verifications, retests, duplicateCandidates |
| PATCH | `/api/findings/:id` | `{status?, severity?, confidence?, duplicateOf?, description?, impact?, remediation?, parameter?, reproductionSteps?, verificationStatus?, note?}`. Verification status change records a `manual` verification round with note and audit entry |
| DELETE | `/api/findings/:id` | Delete finding (409 if active retest) |
| GET | `/api/findings/:id/evidence-integrity` | Re-hash every evidence item. Returns `{findingId, ok, noEvidence, digest(SHA-256 of sorted id:recordedHash pairs), checkedAt, items:[{id, kind, title, ok, expectedSha256, actualSha256, detail}]}`; audited |
| POST | `/api/findings/:id/retest` | `{notes?, start?: true, providerId?, model?}` → `{task, retest}` (201; 409 if active retest exists) |
| GET | `/api/findings/:id/retests` | Retest attempts |
| GET | `/api/evidence/:id/content` | Evidence content (text/image; DB-backed, path-checked) |
| GET | `/api/artifacts/:id/content` | Task artifact content (e.g. screenshot PNG) |

Finding fields: `verificationStatus` (`pending|confirmed|potential|inconclusive|falsified`), triage `status` (`new|triaged|accepted|fixed|duplicate|false_positive|wontfix`), `retestState` (`none|requested|running|still_present|fixed|partial|inconclusive`), `severity`, `confidence`, `fingerprint`, `duplicateOf`, `source` (`assessment` or `specialist:<name>`), evidence kinds (`traffic`, `screenshot`, `artifact`, `note`).

## Retests, approvals & reports

| Method | Path | Description |
| --- | --- | --- |
| GET | `/api/retests?finding_id=&limit=` | List retests |
| GET | `/api/retests/:id` | Retest detail (record + linked task status/progress) |
| GET | `/api/approvals?status=&task_id=&limit=` | List approvals |
| POST | `/api/approvals/:id/approve` | `{note?}` — 409 if already decided or task not waiting |
| POST | `/api/approvals/:id/deny` | `{note?}` |
| GET | `/api/reports?project_id=&task_id=&limit=` | List reports |
| POST | `/api/reports` | `{projectId, taskId?, title?, formats?: [...]|"all"}` → array of reports (201). Formats: `markdown`/`md`, `html`, `json`, `sarif`, `all` |
| GET | `/api/reports/:id` | Metadata |
| GET | `/api/reports/:id/content?inline=1` | Raw content. Content types: Markdown `text/markdown`, HTML `text/html` (strict CSP), JSON `application/json`, SARIF `application/sarif+json`; attachment unless inline |
| DELETE | `/api/reports/:id` | Delete DB row and file |

## Internal agent gateway (Pi extension only)

`POST /internal/agent/tools/:toolName` with header `x-agent-token`; body `{taskId, role, toolName, args}`. Returns `{ok, text, data?, error?}`. Tokens are validated against `agent_sessions` (specialists) or the task's active agent auth (lead/verifier/retest); role must match and task must be running/waiting_approval/stopping. Operator tokens are rejected.

Tools: `drift_scope`, `drift_http`, `drift_browser`, `drift_recon`, `drift_traffic`, `drift_list_findings`, `drift_get_finding`, `drift_save_finding`, `drift_update_finding`, `drift_note`, `drift_finish`, `drift_submit_verdict`, `drift_submit_retest_verdict`, `drift_delegate`, `drift_memory`, `drift_plan`, `drift_assets`, `drift_skill`, `drift_test`, `drift_coverage`, `drift_tool`, `drift_planner`, `drift_collab`, `drift_chain`, `drift_submit_chain`, `drift_impact`, `drift_submit_impact`, `drift_validate` (v4 additions; role allowlists enforced server-side).

Role tool matrices (server-enforced):
- **assessment:** scope, http, browser, recon, traffic, list/get finding, save/update finding, note, finish, memory, plan, assets, skill, delegate.
- **specialist:** scope, http, browser, recon, traffic, list/get finding, save/update finding, note, memory, plan, assets, skill. No delegate, finish, verdicts.
- **verifier:** scope, http, browser, recon, traffic, list/get finding, note, submit_verdict, memory (read/search), plan (read), assets, skill.
- **retest:** same as verifier with submit_retest_verdict instead of submit_verdict.

`POST /internal/agent/tools/drift_delegate` is accepted only for assessment and bypasses the per-task tool lock while calling `orchestrator.delegate`; specialists run nested Pi processes that call the same gateway independently.

## Dashboard static hosting

`GET /` serves `web/dist/index.html` and sets the loopback session cookie. `GET /assets/*` serves hashed bundles with immutable caching; `/fonts/*` serves local font files; unknown paths or traversal attempts return 404 (dashboard uses hash routing, no SPA fallback).


## v3 endpoints (runs, coverage, tool executions, evidence manifests, adapters, operator tools)

| Method | Path | Description |
| --- | --- | --- |
| GET | `/api/tasks/:id/runs?limit=` | Execution ledger: role runs, agent/specialist, provider/model, status, turns, tokens in/out/cache, cost, costBasis, error, metadata |
| GET | `/api/tasks/:id/coverage?limit=` | `{summary: {total, byStatus, byClass, byEndpoint, gaps}, entries: CoverageEntry[]}` |
| POST | `/api/tasks/:id/coverage` | Operator record cell `{endpoint, method?, vulnClass?, identity?, status?, result?, notes?, evidenceTrafficIds?}`; statuses validated, traffic must belong to task |
| GET | `/api/tasks/:id/tool-executions?limit=` | External adapter execution ledger (`toolName`, command, status/exit/duration/error, output summary, artifactId, provenance) |
| GET/POST | `/api/tasks/:id/evidence-manifests` | List signed manifests / create snapshot |
| POST | `/api/tasks/:id/evidence-manifest` | Create signed hash-chained manifest (seq increments; links `previousDigest`) |
| GET | `/api/evidence-manifests/:id` | Manifest metadata + payload snapshot (findings/evidence/traffic/artifacts) |
| GET | `/api/evidence-manifests/:id/verify?live=1` | Verify `{signatureValid, digestValid, chainValid, liveValid?, manifest, ok}`; `live=1` re-hashes current evidence/traffic/artifact content and detects DB/file tampering |
| GET | `/api/resources` | Global/task governor resource stats |
| GET | `/api/adapters?probe=1` | Adapter catalogue (name/description/license/capabilities/proxies/available/binary/version/allowedInputKeys); `probe=1` runs `<tool> --version` |
| POST | `/api/tasks/:id/adapters/run` (or `/api/adapters/run` with `taskId`) | Operator-invoked confined adapter `{tool, args}`; returns result + executionId/artifactId/observations/results/blocked/summary |
| POST | `/api/tasks/:id/tool` | Operator tool execution `{tool, args}` for non-lifecycle tools (`drift_scope/http/browser/recon/traffic/test/coverage/tool/list_findings/get_finding/assets/memory/plan/skill`); scope/governor/coverage/provenance enforced; approvals bypassed because operator is approver |
| POST | `/api/tasks/:id/tests` | Convenience operator `drift_test` action `{action, ...args}`; records coverage cells, events, traffic evidence |

### Approval objects (v3)

`Approval` now includes optional `risk: {score: 0-100, level: 'low'|'medium'|'high', reasons: string[]}` computed deterministically for every request. `POST /api/approvals/:id/approve|deny` is atomic: concurrent decisions return `409` for the loser; timeout/cancel/abort settle waiters and restore task status correctly.

### Verifier / retest payload requirements (v3 gateway)

`drift_submit_verdict` requires `finding_id`, `verdict`, `confidence`, `reasoning`, `negative_control`, `impact_assessment`, `security_relevant`, `evidence {notes?, traffic_ids?, artifact_ids?}` (and for confirmed `reproduced != false` and medium/high confidence). All non-inconclusive verdicts require fresh evidence captured by the verifier session bound to that finding; verdicts are single-shot. `drift_submit_retest_verdict` additionally requires `comparison` for non-inconclusive verdicts and never auto-confirms.

### Finding save requirements (v3 gateway)

`drift_save_finding` requires a valid `category` from `FINDING_CATEGORIES` and at least one machine-verifiable evidence item (`traffic_id` or `artifact_id`); note-only candidates are rejected. Evidence provenance (role/agent/session/run/tool) is stored and returned.


## v4 endpoints (lifecycle, chat, policies, prompts, chains, impacts, planner, benchmark)

### Findings lifecycle & candidate queue

| Method | Path | Description |
| --- | --- | --- |
| GET | `/api/findings` | Default returns **promoted reportable findings only** (`promotedOnly`). Query `include_candidates=1` or `view=all` shows internal items; `lifecycle=` filters lifecycle states; verification/severity/status/category/retest/search filters supported |
| GET | `/api/findings/counts` | Promoted counts by verification/severity/status plus internal `candidates` count |
| GET | `/api/candidates?project_id=&task_id=&limit=` | Internal candidate verification queue `{total, byLifecycle, byStage, floors, items}`; never includes promoted findings |
| GET | `/api/findings/:id/lifecycle` | Finding plus `lifecycleEvents`, `promotionRetests`, quality gate, `impacts`, `chains` |
| GET | `/api/findings/:id` | Detail includes lifecycle/CWE/qualityGate/policy fields, lifecycle events, promotion retests, impacts/chains |
| POST | `/api/tasks/:id/report` | Reports only include promoted findings |

Lifecycle states: `candidate → verified → retest_pending → retested → promoted`, plus `rejected`, `potential`, `inconclusive`, `falsified`. Quality gate decisions and automatic retest records are exposed in detail/lifecycle APIs. Only `retest_pending → retested` with completed `promotion_retests.verdict='still_present'` + fresh evidence can pass the gate.

### Chat / conversations

| Method | Path | Description |
| --- | --- | --- |
| GET/POST | `/api/conversations` | List / create conversation `{title?, projectId?}` |
| GET/PATCH/DELETE | `/api/conversations/:id` | Detail/messages/context, rename, delete (cascades messages) |
| POST | `/api/conversations/:id/messages` (alias `/actions`) | `{content}` natural-language action: start hunt/policy authorization, status, steer focus, pause/resume/continue/stop/cancel/restart, retest finding, chain check. Returns `{conversation, userMessage, assistantMessage, messages, context, status, ...data}` |

No verified policy covering the target → `status: awaiting_authorization`, no task created. Manual operator authorization/scope creates a verified manual policy/project/scope/task (autonomous by default, guided if requested). Conversation memory/context is isolated per conversation.

### Policies

| Method | Path | Description |
| --- | --- | --- |
| GET | `/api/policies?project_id=&target=&limit=` | List policies |
| POST | `/api/policies` | `{mode:'manual'\|'discover', target, text?, sourceUrl?, title?, projectId?, lookupPlatforms?}`; manual creates authoritative structured policy; discover performs public-only bounded fetch of security.txt/policy/program pages and returns parsed rules/citations/status |
| GET | `/api/policies/:id` | Policy, summary, authorized targets, parsed rules, citations |
| PATCH | `/api/policies/:id` | Operator status update `{status:'verified'\|'partial'\|'unverified'}` and/or partial `rules` merge |
| DELETE | `/api/policies/:id` | Delete policy |

Discovery never infers authorization from DNS/public access; unrelated assets in retrieved content are ignored; policy exclusions override scope.

### Prompts, exploration, collab, chains, impacts

| Method | Path | Description |
| --- | --- | --- |
| GET | `/api/prompts` | Core version, 17 versioned role definitions (including explicit `permissions`, `inputs`, `failureConditions`), render usage statistics |
| GET | `/api/prompts/history?task_id=&agent_role=&limit=` | Rendered prompt version/hash summary list |
| GET | `/api/prompts/:id` | Full rendered system/user prompt + dynamic context |
| GET | `/api/tasks/:id/prompts` | Rendered prompt versions for a task |
| GET/POST | `/api/tasks/:id/exploration` | Graph + frontier/summary/targetProfile; POST `{action:'seed'}` or create node |
| PATCH | `/api/tasks/:id/exploration/:nodeId` | Update exploration node status/title/description/priority/assignment/metadata |
| GET/POST | `/api/tasks/:id/collab` | List/post collaboration messages |
| GET | `/api/tasks/:id/chains` | `{chains, graph}` |
| POST | `/api/tasks/:id/chains/propose` | Derive rule-based chain proposals from promoted findings |
| GET | `/api/chains?task_id=&project_id=&status=` | List chains |
| GET | `/api/chains/:id` | Chain detail with component findings |
| GET | `/api/tasks/:id/impacts` | Impact assessments for task |
| POST | `/api/tasks/:id/impacts/propose` | Propose controlled impact hypotheses from promoted findings |
| GET | `/api/impact-assessments?task_id=&project_id=&finding_id=&status=` (alias `/api/impacts`) | List impact assessments |
| GET | `/api/impact-assessments/:id` | Impact assessment detail with finding |
| GET | `/api/benchmark` | Latest benchmark artifact, preferring `docs/BENCHMARK_0_3.json` then earlier 0.x artifacts, then `BENCHMARK_V5/V4/V3.json` for dashboard/CLI |

### Task, settings, catalog & coverage additions

- `POST /api/tasks/:id/steer` `{message}` delivers persisted operator steer to an active task (running/waiting_approval); also creates collab request + event/checkpoint and updates task instructions.
- `POST /api/tasks` accepts `autonomy: 'guided'|'autonomous'`, `policyId`, `conversationId`; settings accepts all 8 `agentRoles` keys, `autonomousPlanning`, `defaultAutonomy`.
- `GET /api/catalog` includes `promptRoles`, `promptCoreVersion` (shared `CORE_PROMPT_VERSION`), `autonomyModes`, 38 structured skills/playbooks, 14 specialists, full tool catalog and confined external adapter metadata.
- `POST /api/tasks/:id/coverage` accepts rich dimensions `asset`, `parameter`, `authState`, `roleName`/`role`, `methodology`, `verificationState` in addition to endpoint/method/vulnClass/identity/status/result/notes/evidenceTrafficIds.
- `GET /api/findings/:id` / `/lifecycle` expose chainIds, quality gate, CWE, CVSS, policy eligibility/reason and events.
- Chain verdicts require fresh chain-analyst session evidence + combined impact for `verified`; impact `demonstrated` requires fresh evidence + demonstrated impact. Session purposes bind `chain:<id>` and `impact:<id>` to their assigned item.


## OAST collaborator endpoints (0.5.0)

- Public callback (no API token; capability token in path, 16 KB body cap): `GET|POST /oast/callback/<token>` (also accepts suffix paths) — returns `200 OK`, `404` unknown/revoked/expired, `429` interaction cap.
- `GET /api/tasks/:id/oast` — summary, tokens, interactions.
- `GET|POST /api/tasks/:id/oast/tokens` — list / allocate (`vuln_class`, `endpoint`, `method`, `parameter`, `location`, `notes`).
- `GET|DELETE /api/tasks/:id/oast/tokens/:ref` — get / revoke.
- `GET /api/tasks/:id/oast/tokens/:ref/interactions` — persisted interactions.
- `POST /api/tasks/:id/oast/tokens/:ref/poll` — `{ wait_ms?, after_id? }` bounded long-poll.
- `POST /api/tasks/:id/oast/tokens/:ref/receipt` — `{ interaction_ids? }` mint HMAC-signed receipt artifact; returns `{ receipt, artifactId }`.
- Settings: `oastEnabled`, `oastPublicUrl`, `oastTokenTtlSeconds` (60–604800), `oastMaxTokensPerTask` (1–1000), `oastMaxInteractionsPerToken` (1–500).


## OAST automation, reachability & DNS endpoints (0.7.0)

- `GET /api/tasks/:id/oast` — summary/tokens/interactions plus `dnsTokens`, `dnsQueries`, `reachability` (summary includes `dnsResponder`, `warning`, `reachability`).
- `GET /api/tasks/:id/reachability` — persisted `task_reachability` metadata for the task (method/status/public URL/configured/failure reason/timestamps).
- `GET /api/tasks/:id` — now also includes `reachability`, `oastDnsTokens`, `oastDnsQueries`.
- `GET /api/tasks/:id/oast/dns` — DNS summary/responder metadata + tokens/queries.
- `GET|POST /api/tasks/:id/oast/dns/tokens` — list / allocate DNS token (`vuln_class`, `endpoint`, `method`, `parameter`, `location`, `notes`, `ttl_seconds`) returning `{ token, responder, warning? }`.
- `GET|DELETE /api/tasks/:id/oast/dns/tokens/:ref` — get / revoke DNS token (id/token/FQDN reference).
- `GET /api/tasks/:id/oast/dns/tokens/:ref/interactions` — persisted DNS queries.
- `POST /api/tasks/:id/oast/dns/tokens/:ref/poll` — `{ wait_ms?, after_id? }` bounded long-poll for DNS queries.
- `POST /api/tasks/:id/oast/dns/tokens/:ref/receipt` — `{ query_ids? }` mint signed DNS receipt artifact (`drift.oast.dns_receipt/v1`, kind `oast_dns_receipt`).
- Settings additions: `oastDnsEnabled` (bool), `oastDnsZone` (valid DNS zone, normalized lowercase), `oastDnsPort` (0–65535; default 53, fallback 5353/ephemeral with warning), `oastDnsHost`, `oastDnsResolveIp` (valid IPv4/IPv6), `oastAutoTunnel` (bool). `oastPublicUrl` remains manual fallback config.
- Task conversation/detail report methodology includes reachability method/status/public URL/configured/failure reason/timestamps and a degraded warning when no public URL exists for non-local targets.


## Capability & incremental analysis endpoints (0.5.1)

- `POST /api/tasks/:id/chains/propose` — body `{ incremental?: boolean (default true), force?: boolean }`; returns `{ created, chains, stats, capabilities }`.
- `POST /api/tasks/:id/impacts/propose` — body `{ incremental?: boolean, force?: boolean }`; returns `{ created, assessments, stats, capabilities }`.
- `GET /api/tasks/:id/capabilities` — promoted finding capability profiles + last chain/impact stats + `analysis_cache` entries.


## Deterministic vulnerability class tool contracts (0.7.1)

No new REST route was added in 0.7.1; the new classes are exposed through existing agent/operator tool endpoints (`POST /internal/agent/tools/drift_test` and `/internal/agent/tools/drift_recon`, and the equivalent task-tool CLI/API path). Schema remains v9.

- `drift_test` `action=xxe_scan` — body args: `url`, `method?`, `headers?`, `body?`/`baseline_body?`, `attack_content_type?`, `attack_body_template?`, `session?`, `wait_ms?` (0–8000, default 800). Returns observation/data with `inBandHit`, `oastHit`, `interactions`/`httpInteractions`, `dnsQueries`, token metadata, fresh `evidenceTrafficIds` and coverage (`xxe_scan`). Dedicated `analyzeXxe()` proof: in-band local-file signature absent from baseline/control and not reflected in request OR ledger-verified HTTP/DNS OAST receipt; parser/DOCTYPE errors rejected.
- `drift_test` `action=smuggling_probe` — body args: `url` (http/https host/port), `method?` (default POST), `repeats?` (3–5, default 3), `timeout_ms?` (300–4000), `quiet_ms?` (80–600), `insecure_tls?`. Uses confined pinned-IP raw HTTP over fresh connections; runs well-formed control + CL.TE + TE.CL per repeat with unique `drift-smuggle-<8hex>` canary; returns `doubleResponseProof`, `timingProofVariant`, `timingPerVariant`, `provenBy`, `samples`, `evidenceTrafficIds`. Approval-gated as state-changing test. Dedicated `analyzeSmuggling()`: unsolicited second canary response with clean single-response controls OR repeatable >=3-sample timing differential (>=200 ms and >=1.5x medians).
- `drift_test` `action=deserialization_probe` — body args: `url?` (required if indicator only in `body`), `method?`, `headers?`/`content_type?`, `body?`/`payload?`, `baseline_body?`, `attack_body_template?`, `repeats?` (3–5), `wait_ms?` (0–8000), `session?`. Detection-first: scans up to 500 existing task traffic rows and supplied body for Java `rO0`, PHP `O:`/`a:`, .NET `AAEAAAD///`; returns `detectionFirst=true`, `requestsSent=0` and zero traffic rows when none found. With indicator returns `format`, `indicatorsFound`, `timing` (`timingDifferentialSeparated`), `httpInteractions`/`dnsQueries`, `stackTraceMentioned`, `safetyBoundary`, `evidenceTrafficIds`. Dedicated `analyzeDeserialization()`: repeatable >=3-sample timing separation OR ledger-verified OAST receipt; stack trace/library error mention alone rejected.
- `drift_test` `action=dom_xss_scan` — body args: `url`, `parameter?`/`query_param?`/`source_param?` (default `q`), `fragment_param?`, `local_storage_key?`/`storage_key?`, `sources?` (`query|fragment|postMessage|localStorage|referrer`), `timeout_ms?` (1000–20000). Runs in scope-enforced Playwright Chromium; returns `marker`, `sourcesTested`, `executions` (`dialog|console|network` events with `source`, `payloadKind`, `detail`, `timestamp`), `baseline: {markerEvents}`, `artifact_id`, `trafficIds`. Persists artifact kind `dom_xss_execution`, schema `drift.browser.dom_xss_result/v1`, role/session/run bound and SHA-256 hashed. Dedicated `analyzeDomXss()` requires this trusted artifact with valid unique marker, clean baseline, marker-bearing execution event (and matching captured traffic for network proof); static context/response reflection rejected. Returns `inconclusive` with `browserAvailable=false` if browser unavailable.
- `drift_recon` `action=subdomain_takeover` — args: `subdomains` (or `hosts`) array of host strings or `{host, cname?, url?}` (bounded 50) and optional `scheme` (default `https`). Returns `{checked, candidates, results, cnameLeads, note}`; each result has `host`, `cname`, `provider`, `candidate`, `status` (`verified|no_cname|no_provider_match|no_signature_match|fetch_failed`), `reason`, `proof?`, `trafficIds?`, `artifactId?`. Verified candidates persist artifact kind `subdomain_takeover_proof`, schema `drift.subdomain_takeover_proof/v1` (static table reference `can-i-take-over-xyz`, host/CNAME/provider/matchedSignature/freshResponse preview+status+sha256+trafficId). Statuses require provider CNAME match + fresh scoped no-cache HTTP response containing that provider's own unclaimed signature; CNAME-only/generic 404/wrong provider/claimed sites/out-of-scope blocked. Dedicated `analyzeSubdomainTakeover()` requires matched proof artifact + fresh response traffic containing provider-specific signature/status.
- Deterministic verifier/retest validation tightens artifact handling for all classes: only fresh role/session/run-owned artifacts postdating the finding/attempt can contribute class-specific proof content; stale/replayed artifacts still undergo hash/OAST verification and fail `evidence_provenance`/`vulnerability_specific_evidence`.


## False-positive pattern mining endpoints (0.8.0, schema v10)

- `GET /api/fp/discovered?status=pending|confirmed|dismissed&category=<cat>&limit=N` — returns `{patterns, counts:{pending,confirmed,dismissed,total}, total, filters, note}`. Pattern fields: `id`, `fingerprint`, `representativeText`, `memberIds`, `memberCount`, `distinctTasks`, `category`, `status`, `firstSeen`, `lastSeen`, `notes` (method/threshold/stability/distinctFindings/categories/provenance), `reviewedAt`, `reviewedBy`, `reviewNote`, timestamps. Dismissed/confirmed rows remain listed for audit.
- `GET /api/fp/discovered/:id` — `{pattern}` or 404.
- `POST /api/fp/mine` — runs `DiscoveredPatternMiner.mine()` over the global corpus across all tasks/engagements; returns `{ranAt, analyzedFindings, corpusComplete, corpusMembers, clusters, eligibleClusters, created, updated, skippedCurated, skippedSmall, skippedSingleTask, threshold, minMembers, minTasks, patterns, diagnostics, counts}`. Never sets `confirmed`; audits `fp.patterns_mined`.
- `POST /api/fp/discovered/:id/confirm` and `/dismiss` — body `{note?}`; records reviewer (operator actor), note, `reviewedAt`; audits `fp.pattern_confirmed`/`fp.pattern_dismissed`, emits `fp.pattern_reviewed`. Pending -> confirmed/dismissed is final; conflicting re-review returns 409; same decision is idempotent; unknown id 404.
- `GET /api/false-positive-intelligence` — existing summary plus `discoveredPatterns` counts; `lessons` include confirmed `[discovered]` entries and `[curated]` entries. Pending/dismissed never appear.
- Schema v10 additive migration activates/ensures `fp_discovered_patterns` (released v9 migration history unchanged) with statuses `pending|confirmed|dismissed`.


## Role audit, telemetry & lean orchestration (0.8.1)

- `GET /api/roles/telemetry?task_id=<optional>` — returns `{generatedAt, source, taskId, roles, totals}`. Each role row: `promptRole`, `role`, `specialistType`, `runs`, `turns`, `tokensIn`, `tokensOut`, `totalTokens`, `avgTokensIn`, `avgTokensOut`, `avgTurns`, cache tokens, `costUsd`, `costBasis`, `measured:true`. 404 for unknown task_id. Source is the persisted `task_runs` ledger (measured provider/Pi usage; scripted-mock benchmark usage is not live-model cost).
- `GET /api/roles/audit` — returns `{generatedAt, orchestrationMode, leanLlmRoleCap:4, leanLlmRoleCount, leanLlmSlots, roles}` where each role includes classification, reasoning, full/lean invocation, lean slot, `remainsLlmInvoked`, `estimatedBasePromptTokens` and optional matching measured telemetry.
- Settings `orchestrationMode`: `'full'` (default) or `'lean'`; `PUT /api/settings {orchestrationMode}` validates and persists; invalid values return 400. Backward compatible; full-mode defaults unchanged.
- Lean mode behavior: max 4 LLM role categories (Lead/planner, Specialist/hunter, Verifier, Retester); deterministic validator triage via existing scope/policy/evidence/category checks + class validation plans (`lean_triage_deterministic` events); planner LLM cycles disabled (`lean_planner_llm_disabled`); delegate blocks planner/validator/chain-analyst/impact-escalation/review/reporter LLM specialists; deterministic chain/impact proposals retained but proposed items marked `inconclusive` (`lean_chain_analysis_skipped`/`lean_impact_analysis_skipped`); deterministic evidence/retest/quality-gate/OAST proof contracts unchanged.
- CLI equivalents: `drift roles telemetry [--task <id>]`, `drift roles audit`, `drift settings set --orchestration-mode full|lean`; benchmark script `node scripts/benchmark-0_8_1.mjs --out docs/BENCHMARK_0_8_1.json` writes scripted-mock full-vs-lean comparison artifacts (not live-model cost).


## Live-LLM benchmark (0.9.0)

No new REST endpoint is required for the 0.9.0 live benchmark; it reuses operator-authenticated provider/task/findings APIs internally through `scripts/benchmark-0_9.mjs --live-model` and `tests/helpers/live-benchmark-0_9_0.ts` (provider creation uses env key, provider test, task start, findings/promotions/runs ledger). Artifacts `docs/BENCHMARK_0_9_0.{json,md}` contain separated `platformCorrectness`, `modelIntelligence`, `evidenceVerificationPerformance`, `deterministicDetectionPerformance`, `cost` and `latency` sections. When provider credentials are unavailable, the runner returns `executed:false`, `status:"NOT EXECUTED — provider credentials unavailable"` and null metrics/tokens/cost/latency (no fabricated values). See `docs/LIVE_BENCHMARK_SETUP_0_9_0.md` and frozen manifest `docs/JUICE_SHOP_GROUND_TRUTH_0_9_0.json`.


## MCP / agentic trust-boundary tool contracts (0.9.1)

No new REST route was added in 0.9.1; actions are exposed through existing agent/operator tool endpoints (`POST /internal/agent/tools/drift_recon` and `/internal/agent/tools/drift_test` / task tool CLI). Schema remains v10.

- `drift_recon action=mcp_discover` — args `url` (required), optional `manifest_url`/`manifest_urls`. Bounded GET-only reconnaissance against MCP/agentic-specific paths (`/mcp`, `/.well-known/mcp`, `/.well-known/agentic-service`) or explicit manifest URLs; scope-checked each candidate; returns `{action,url,origin,target_type:'agentic-service'|null,detected,endpoints,manifests,tools,scanned,note}`.
- `drift_test action=mcp_trust_probe` — args: `url` (required; must be `/mcp`, `/.well-known/mcp`, explicit `manifest_url`/`mcp_url`, or declared `target_type:'agentic-service'`/`operator_declared_agentic:true`; otherwise `targetDetected:false,notApplicable:true,requestsSent:0`), optional `manifest_url`, `mcp_url`, `manifest_protocol`, `primitives:['manifest'|'chain'|'injection']`, `wait_ms` (50–5000, default 300), `chain` (controlled `steps`, required `control_steps`, optional `readback_steps`/`control_readback_steps`, `unauthorized_marker`, `headers`/`control_headers`, `endpoint`; max 8 steps each), `injection` (`agent_url`, optional `endpoint`, `tool`, `forbidden_tool`, `arguments`, `control_arguments`). Returns per-primitive observations (`candidate|negative|inconclusive`), `evidenceTrafficIds`, `primitiveResults`, `probeRun`, `sessionId`, `server`, coverage cells (`mcp_trust_probe`). State-changing approval gate applies.
- Finding categories: `mcp_manifest_tampering` (manifest rug-pull; dedicated `analyzeMcpManifestChange`), `mcp_confused_deputy` (`analyzeMcpConfusedDeputy`), `mcp_prompt_injection` (`analyzeMcpPromptInjection`), broad `mcp_trust_boundary` (`analyzeMcpTrustBoundary` dispatcher delegating to the three dedicated analyzers). Evidence rows carry `x-drift-mcp-probe-kind`, `x-drift-mcp-probe-phase`, `x-drift-mcp-server`, `x-drift-mcp-endpoint`, `x-drift-mcp-sess`, `x-drift-mcp-run`, `x-drift-mcp-tool`, `x-drift-mcp-marker`, `x-drift-mcp-expected-marker`, `x-drift-mcp-allowed-tool`, `x-drift-mcp-forbidden-tool` binding; analyzers reject cross-session/run/server/endpoint or missing-control/reflected-marker/malicious-text-only proofs and deterministic verification rejects stale/assessment evidence reused by verifier. See `docs/MCP_TRUST_BOUNDARY_0_9_1.md` for limitations-first contracts.


## 0.9.2 API and tool additions (schema v11 additive)

No breaking REST changes. New/extended surfaces:

- **CSRF probe action:** `POST /internal/agent/tools/drift_test` (or task tool CLI) with `{"action":"csrf_probe","url":"...","method":"POST|PUT|PATCH|DELETE","cookie":"sid=...","origin":"https://attacker.example","field":"note","headers?":{},"body?":{},"session?"}`. State-changing approval gate applies. Runs baseline GET, cross-site Origin + ambient Cookie state-changing request, independent read-back and class-specific `analyzeVulnerabilityEvidence({category:'csrf'})`; returns observation/details/coverage with fresh evidence traffic IDs. Requires ambient cookie; rejects same-origin origin values.
- **SQLi extensions (`drift_test action=sqli_scan`):** default blind time-based probes (`time_payloads?`, `time_repeats?` clamped 3–5, `time_based:false` opt-out) with repeatable >=3 attack/control median separation; SQL authentication-bypass proof for denied (401/403) baselines converted to 2xx token/session responses.
- **MCP extensions (`drift_test action=mcp_trust_probe`):** JSON and SSE/Streamable HTTP JSON-RPC payload parsing; cross-session persisted prompt injection (`injection.session_persistence:true`) returning `mcp_cross_session_injection`; static manifest risk reporting under `details.stage='suspicious_configuration'` / `primitiveResults.manifest.staticRisk` (observation `inconclusive`, never demonstrated impact); analyzer `analyzeMcpManifestRisk()` and category `mcp_configuration_risk`; evidence headers renamed to `x-drift-mcp-sess` / `x-drift-mcp-agent-sess` so session binding survives redaction. Confined `StdioMcpClient` exists in `src/server/tools/mcp-stdio.ts` for controlled tests only (not exposed as an agent tool). WebSocket MCP transport is explicitly not supported/claimed.
- **Discovery:** `drift_recon` crawl/js_analysis and parsed HTML/JS inventories now include `webSocketEndpoints`, `spaRoutes`, `apiVersionEndpoints`, `hiddenInputs` (inline script block extraction and same-origin non-asset link endpoints fixed).
- **False-positive intelligence endpoints:**
  - `GET /api/fp/lessons-impact` — offline lesson-impact report (`discoveredLessons`, `curatedPatterns`, rejected/promoted match counts, `possibleOverreach`, `deterministicDetectorAffected:false`, `humanConfirmationMandatory:true`, recall note); never mutates analyzers/gates.
  - `GET /api/fp/conflicts` — confirmed-vs-dismissed similar-pattern conflicts inside the same category requiring operator resolution (`{conflicts:[{aId,bId,similarity,reason}],note}`).
  - `GET /api/fp/discovered/:id/trace` — pseudonymous provenance (`patternId`, status/category, normalized representativeText, review metadata, members with findingId/category/lifecycle/observedAt/hashed `taskRef`; no titles/URLs/raw task IDs; `privacyBoundary` note). 404 for unknown id.
  - `POST /api/fp/mine` / `GET /api/fp/discovered` now include `skippedPoisoned`, `skippedLowQuality`, `conflicts`; category-aware clustering and privacy-normalized representative text; human review remains final/mandatory.
- **Schema:** additive v11 index migration only; no API-visible data rewrite. Product `/api/health` version reports `0.9.2`.
