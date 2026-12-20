# ProofHound HTTP API

Base URL defaults to `http://127.0.0.1:4310`. All responses are JSON unless noted. Errors use `{"error":{"code":"...","message":"...","details":...}}` with appropriate 4xx/5xx status.

## Authentication

- `GET /api/health` — public liveness `{status,version,pid,time}`.
- `POST /api/auth/login` `{token}` — validate API token and set `ph_session` HttpOnly cookie.
- `POST /api/auth/logout` — clear cookie.
- All other `/api/*` require either `Authorization: Bearer <api-token>` or the session cookie. For cookie-auth unsafe methods (POST/PUT/PATCH/DELETE), also send `X-Requested-With: ProofHound`; if an `Origin` header is present it must match the server host. No CORS.
- CLI: token at `<dataDir>/api-token` or `PROOFHOUND_API_TOKEN`.
- `GET /api/events` — Server-Sent Events stream for all events (auth required).
- `GET /api/tasks/:id/stream` — SSE filtered to a task (auth required; prefix IDs resolved).
- SSE events: `hello`, `agent.delta`, `task.created`, `task.updated`, `task.deleted`, `task.event`, `task.completed`, `task.stopped`, `task.failed`, `finding.created`, `finding.updated`, `finding.deleted`, `approval.created`, `approval.updated`, `retest.created`, `retest.updated`, `report.created`, `report.deleted`, `project.updated`, `provider.updated`, `settings.updated`.

IDs may be supplied as full IDs (`tsk_…`) or unambiguous prefixes to most `/:id` routes.

## System and dashboard

| Method | Path | Description |
| --- | --- | --- |
| GET | `/api/system/status` | Version, platform, Node, Pi version, paths, browser availability, active runs, task counts, provider counts, pending approvals |
| POST | `/api/system/shutdown` | Graceful shutdown; active tasks paused/checkpointed (used by `proofhound stop`) |
| GET | `/api/dashboard` | Counts by task status, findings by verification/severity/status, pending approvals, recent tasks/findings, providers, reports |
| GET | `/api/audit?limit=&project_id=` | Audit log entries |
| GET | `/api/settings` / PUT `/api/settings` | Get/update `AppSettings` (`agentRoles`, defaults, `autoVerify`, `autoReportOnComplete`, approval flags, timeouts, browser) |

## Providers

| Method | Path | Description |
| --- | --- | --- |
| GET | `/api/providers` | List public provider objects (never includes keys) |
| POST | `/api/providers` | `{name, kind, baseUrl, apiType, apiKey?, models?, defaultModel?, isDefault?}` |
| GET/PATCH/DELETE | `/api/providers/:id` | Show/update/delete. PATCH accepts `name, kind, baseUrl, apiType, apiKey, clearKey, defaultModel, models, isDefault` |
| POST | `/api/providers/:id/test` | Test connectivity via `GET {baseUrl}/models`, persist last result and refresh catalogue when OK |
| POST | `/api/providers/:id/refresh-models` | Same as test |
| POST | `/api/providers/:id/default` | Set default provider |
| GET | `/api/providers/:id/models` | Public model list |

Provider kinds: `tokenrouter`, `openai-compatible`, `openai`, `anthropic`, `google`, `openrouter`. API types: `openai-completions`, `openai-responses`, `anthropic-messages`, `google-generative-ai`.

## Projects

| Method | Path | Description |
| --- | --- | --- |
| GET/POST | `/api/projects` | List / create `{name, description?, client?}` |
| GET/PATCH/DELETE | `/api/projects/:id` | GET includes `scopes`; DELETE fails 409 if tasks exist |
| POST | `/api/projects/:id/scopes` | `{type, value, allowSubdomains?, ports?, notes?}` |
| DELETE | `/api/projects/:id/scopes/:scopeId` | Remove scope |

## Tasks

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

`targets` are parsed scope specs (URLs, domains, `domain x subdomains`, `*.x`, IP, CIDR); if absent and no `scope`, project scope library is inherited. `authorized` must be `true` and `authorizationNote` non-empty. If `start` is true and launch validation fails, the task is returned queued with `error` populated and a `start_failed` event.

| Method | Path | Description |
| --- | --- | --- |
| GET | `/api/tasks?project_id=&status=&kind=&finding_id=&restart_of=&search=&limit=&offset=` | List tasks (`status` may be comma-separated) |
| POST | `/api/tasks` | Create task (201) |
| GET | `/api/tasks/:id` | Task details + `checkpoints`, `artifacts`, `trafficCount` |
| PATCH | `/api/tasks/:id` | Edit queued task (title, goal, instructions, profile, targets/scope, authorizationNote, allowStateChanges, provider/model/verifier fields, thinking, maxTurns, timeoutSeconds) |
| DELETE | `/api/tasks/:id` | Delete queued/terminal task (409 active) |
| POST | `/api/tasks/:id/start` | Start queued task (400 if provider/key/model not ready) |
| POST | `/api/tasks/:id/pause` | Pause running/waiting_approval `{reason?}` |
| POST | `/api/tasks/:id/resume` | Resume paused task at saved stage |
| POST | `/api/tasks/:id/stop` | Graceful stop (steer finish + grace timer) |
| POST | `/api/tasks/:id/cancel` | Immediate cancel |
| POST | `/api/tasks/:id/restart` | `{start?: true}` creates linked new assessment task |
| POST | `/api/tasks/:id/report` | `{title?, formats?: "all"|["markdown","html","json"]}` returns generated reports (201) |
| GET | `/api/tasks/:id/events?after=&limit=&order=asc|desc&types=a,b&level=` | Task events (default newest first) |
| GET | `/api/tasks/:id/traffic?limit=&search=&method=&status=` | Traffic summaries |
| GET | `/api/tasks/:id/artifacts` | Artifact metadata |
| GET | `/api/tasks/:id/stream` | Task-filtered SSE |
| GET | `/api/traffic/:id` | Full traffic record (redacted stored headers) |

Task statuses: `queued`, `running`, `paused`, `waiting_approval`, `stopping`, `stopped`, `completed`, `failed`, `canceled`. Phases: `planning`, `recon`, `enumeration`, `testing`, `verification`, `retesting`, `reporting`, `complete`.

## Findings

| Method | Path | Description |
| --- | --- | --- |
| GET | `/api/findings?project_id=&task_id=&verification=&status=&severity=&category=&retest_state=&search=&limit=&offset=` | List findings (compact; detail fetch includes evidence/verifications/retests) |
| GET | `/api/findings/counts?project_id=` | Totals by verification/severity/status |
| GET | `/api/findings/:id` | Full finding with evidence (including traffic), verifications, retests, duplicateCandidates |
| PATCH | `/api/findings/:id` | `{status?, severity?, confidence?, duplicateOf?, description?, impact?, remediation?, parameter?, reproductionSteps?, verificationStatus?, verification_status?, note?}`. Changing verification status records a `manual` verification round using `note` as reasoning. |
| DELETE | `/api/findings/:id` | Delete finding (409 if active retest) |
| POST | `/api/findings/:id/retest` | `{notes?, start?: true, providerId?, model?}` → `{task, retest}` (201; 409 if active retest exists) |
| GET | `/api/findings/:id/retests` | Retest attempts |
| GET | `/api/evidence/:id/content` | Evidence content: text or image (DB-backed, path-checked) |
| GET | `/api/artifacts/:id/content` | Task artifact content (e.g. screenshot PNG) |

Finding fields: `verificationStatus` (`pending|confirmed|potential|inconclusive|falsified`), `status` (`new|triaged|accepted|fixed|duplicate|false_positive|wontfix`), `retestState` (`none|requested|running|still_present|fixed|partial|inconclusive`), `severity`, `confidence`, `fingerprint`, `duplicateOf`, evidence types (`traffic`, `screenshot`, `artifact`, `note`).

## Retests, approvals, reports

| Method | Path | Description |
| --- | --- | --- |
| GET | `/api/retests?finding_id=&limit=` | List retests |
| GET | `/api/retests/:id` | Retest detail (record + linked task status/progress) |
| GET | `/api/approvals?status=&task_id=&limit=` | List approvals |
| POST | `/api/approvals/:id/approve` | `{note?}` — 409 if already decided or task not waiting |
| POST | `/api/approvals/:id/deny` | `{note?}` |
| GET | `/api/reports?project_id=&task_id=&limit=` | List reports |
| POST | `/api/reports` | `{projectId, taskId?, title?, formats?: [...]|"all"}` → array of reports (201) |
| GET | `/api/reports/:id` | Metadata |
| GET | `/api/reports/:id/content?inline=1` | Raw content (markdown/html/json); HTML served with strict CSP; attachment unless inline |
| DELETE | `/api/reports/:id` | Delete DB row and file |

## Internal agent gateway (not for operator use)

`POST /internal/agent/tools/:toolName` with header `x-agent-token`, body `{taskId, role, toolName, args}`. Only Pi extension processes use it. Returns `{ok, text, data?, error?}`. Token hash + role are validated against the task; calls outside running states are rejected. Operator API tokens are not accepted. Tools: `proofhound_scope`, `proofhound_http`, `proofhound_browser`, `proofhound_recon`, `proofhound_traffic`, `proofhound_list_findings`, `proofhound_get_finding`, `proofhound_save_finding`, `proofhound_update_finding`, `proofhound_note`, `proofhound_finish`, `proofhound_submit_verdict`, `proofhound_submit_retest_verdict`.

## Dashboard static hosting

`GET /` serves `web/dist/index.html` and sets the session cookie on loopback. `GET /assets/*` serves hashed assets with immutable caching. Unknown paths return 404; traversal attempts never escape `web/dist`.
