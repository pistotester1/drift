# DRIFT v3 — HTTP API Reference

Base URL defaults to `http://127.0.0.1:4310`. Responses are JSON unless noted. Errors use `{"error":{"code":"...","message":"...","details":...}}` with standard 4xx/5xx status. IDs may be full IDs (`tsk_…`, `fnd_…`, …) or unambiguous prefixes on most `/:id` routes.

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
| POST | `/api/providers/:id/probe` | Live model integration probe `{model?, thinking?}` → `{ok, providerId, model, capabilities:{chat, streaming, toolCalling, structuredJson, reasoningParameter}, steps[], usage, latencyMs, message}`. Supports OpenAI-compatible endpoints; retries 408/429/5xx; durations/timeouts; redacts API key. |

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

Tools (18): `drift_scope`, `drift_http`, `drift_browser`, `drift_recon`, `drift_traffic`, `drift_list_findings`, `drift_get_finding`, `drift_save_finding`, `drift_update_finding`, `drift_note`, `drift_finish`, `drift_submit_verdict`, `drift_submit_retest_verdict`, `drift_delegate`, `drift_memory`, `drift_plan`, `drift_assets`, `drift_skill`.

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
