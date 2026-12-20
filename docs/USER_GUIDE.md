# DRIFT v2 — User Guide

This guide walks through a complete engagement from install to verified, signed-off report, using the terminal and the dashboard interchangeably.

## 1. Install and start

1. Install **Node.js 22.19+** (22.23 recommended) and npm.
2. From the DRIFT directory: `npm install && npm run build` (optionally `npm link` for a global `drift` command).
3. Start with `drift start` (background daemon) or `drift serve` (foreground). Open **http://127.0.0.1:4310**. On loopback the dashboard signs in automatically with an HttpOnly session cookie.
4. Run `drift doctor` — checks Node, writable data dir, Pi bundle, gateway extension, dashboard build, optional browser, server and API token. `drift system health` (or **System health** in the dashboard) gives deeper diagnostics: SQLite integrity, storage, memory, webhook failures and recent errors.

First run creates the data directory, `master.key`, `api-token`, SQLite DB, and seeds **TokenRouter** at `https://api.tokenrouter.com/v1` with example model IDs. Seed models are examples; **Test & refresh models** loads your live catalogue.

## 2. Configure an AI provider

### TokenRouter (preferred)

1. Create an API key at https://www.tokenrouter.com.
2. CLI: `drift providers set-key <tokenrouter-id>` (hidden prompt) or `printf '%s' "$KEY" | drift providers set-key <id> --key-stdin`.
   Dashboard: **Providers → TokenRouter → Edit / key** → paste key → Save.
3. CLI: `drift providers test <id>`. Dashboard: **Test & refresh models**. This calls `GET {baseUrl}/models` with `Authorization: Bearer <key>`; success shows model count and refreshes the catalogue. 401/403 = auth failure; 404 = check base URL (`/v1` required).
4. Pick a default model and optionally assign different models/thinking levels per role under **Settings → Default agent models** or `drift settings set`:
   ```bash
   drift settings set --assessment-provider <prv> --assessment-model <model> \
     --verifier-provider <prv2> --verifier-model <strong-model> --verifier-thinking high \
     --retest-provider <prv> --retest-model <model>
   ```
5. Per-task overrides exist in the task creation form (`providerId`, `model`, `verifierProviderId`, `verifierModel`).

Keys are encrypted with AES-256-GCM using `master.key`, shown only as last-4 hint, passed to Pi only via a per-run environment variable (`DRIFT_LLM_KEY`), and never exposed to the dashboard DOM, API, logs or reports.

### Other providers

Add any OpenAI-compatible endpoint (including local gateways exposing `/models`), OpenAI, Anthropic, Google Gemini or OpenRouter:

```bash
drift providers add --kind openai-compatible --name "Local lab gateway" \
  --base-url http://127.0.0.1:8000/v1 --key-stdin --default-model my-model
drift providers test <id>
```

## 3. Create a project and authorized scope

**Projects → New project**, or:

```bash
drift projects create "Acme Customer Portal" --client "Acme" --description "Q1 web/API assessment"
drift projects scope add prj_… --type url --value https://portal.acme.example
drift projects scope add prj_… --type domain --value acme.example --subdomains --ports 443
```

Projects group tasks, findings, reports, assets and knowledge. Project scope entries can be inherited by tasks without explicit targets. **Authorization is mandatory** — a task cannot be created without `authorized: true` and a non-empty authorization note. Only test systems you own or have written permission to test.

## 4. Launch a task

Dashboard **New task** or:

```bash
drift tasks create \
  --project prj_… --title "Customer portal — web & API" \
  --target https://portal.acme.example \
  --target "domain api.acme.example subdomains ports 443" \
  --authorized --authorization-note "SOW #2026-14, signed 2026-11-02" \
  --profile full \
  --goal "Prioritise access control, auth flows and injection flaws in portal and API" \
  --instructions "Test accounts: user-a@example.test / ..., user-b@example.test / ... . Do not test billing providers." \
  --max-turns 60 --timeout 3600 --start
```

Key fields:

- **Targets / scope:** URLs, domains (`*.example.com` or `domain x subdomains`), optional port restrictions, IPs, CIDRs — one per line/flag. Scope is snapshotted on the task and checked on every agent action.
- **Profile:** `full` (default), `web`, `api`, `recon`, `custom`.
- **State-changing actions:** unchecked by default → POST/PUT/PATCH/DELETE and browser click/press/evaluate_js pause for approval. Checking **Pre-approve state-changing actions** (`--allow-state-changes`) skips per-action prompts; use only where writes are explicitly permitted.
- **Operator instructions:** methodology focus, test accounts, bug-bounty headers, out-of-bounds areas, rate limits. Never include unrelated secrets.

## 5. Multi-agent execution: lead, specialists, plan and memory

### How the lead delegates

The **Assessment Lead** is a Pi RPC session. It can call `drift_delegate` to run a focused specialist Pi subprocess in the same task scope. Specialists are listed on the **Agents** page: Recon, Web Application, API, Access Control (IDOR/BOLA/BFLA), Injection and Business Logic. Delegation calls are serialized per task. Each specialist:

- gets its own agent directory, session token (hashed in `agent_sessions`), prompt with `[DRIFT ROLE: SPECIALIST]`, focus, assignment, memory digest, plan and existing findings;
- has a 300 s wall-clock limit and preset/assigned turn budget (3–25 turns);
- can use scope/http/browser/recon/memory/plan/assets/skill tools and save candidate findings tagged `specialist:<name>`;
- **cannot** delegate further, call `drift_finish`, or submit any verification/retest verdict (gateway-enforced even if prompted);
- returns a structured summary + list of findings to the lead; its session token is revoked on exit.

Delegation events (`delegation_started`, `delegation_completed`, `specialist_started`) appear in the live Activity feed. Pause/stop/cancel also abort specialist runs. Test the behavior in the E2E suite (`tests/e2e-agents.test.ts`).

### Engagement plan

The lead/specialists maintain a checklist with `drift_plan` (`add`, `update`, `list`): phases planning/recon/enumeration/testing/verification/reporting, priority 1–3, statuses pending/in_progress/done/skipped. Operators curate the same plan in **Task → Plan tab** or:

```bash
drift plan show <task>
drift plan add <task> "Verify IDOR on /api/orders/:id" --phase testing --priority 1
drift plan update <task> <itemId> --status done
drift plan delete <task> <itemId>
```

### Project memory & knowledge

Agents share durable facts across tasks with `drift_memory` (`search`, `list`, `get`, `remember`). Categories include technology, endpoint, auth, behavior, dead_end and note; a non-empty `key` upserts in place. Assessment/specialists can write; verifier/retest can read but not write. Verifier/retest prompt digests exclude finding claims to avoid anchoring. Operators curate memory on **Memory & knowledge** or:

```bash
drift knowledge list --project <prj>
drift knowledge add --project <prj> --category auth --title "Admin API uses bearer tokens" --content "..." --confidence high --tags auth,admin
drift knowledge update <knw_id> --content "Updated observation" --confidence high
drift knowledge delete <knw_id>
```

Saving a finding auto-upserts memory `key="finding:<id>"`; verification/retest append their verdict and reasoning. Verified findings stay searchable for later tasks.

### Attack-surface assets

**Attack surface** (or `drift assets summary/list`) shows the graph built automatically from targets, HTTP requests, recon v2, findings and parameters. Filter by project/type/search, inspect source/metadata, or remove stale entries. Agents query it with `drift_assets`.

### Playbooks / skills

Eight original playbooks (recon, web, API, authz, injection, business logic, browser, verification) live in `skills/`. Agents load them with `drift_skill`; operators read them on **Tools & skills → Playbooks**, `drift skills show authz-testing`, or by viewing the file. The same page lists all 18 gateway tools with roles/risk classes and probes optional host binaries (detected only — never invoked by agents).

## 6. Control and monitor a task

| Action | Dashboard | CLI |
| --- | --- | --- |
| Start queued | Task → Start | `drift tasks start <id>` |
| Pause (checkpoint) | Task → Pause | `drift tasks pause <id>` |
| Resume | Task → Resume | `drift tasks resume <id>` |
| Graceful stop | Task → Stop | `drift tasks stop <id>` |
| Cancel immediately | Task → Cancel | `drift tasks cancel <id>` |
| Restart as linked new task | Task → Restart (terminal assessment) | `drift tasks restart <id>` |
| Delete (queued/finished) | Task → Delete | `drift tasks delete <id> --yes` |
| Live monitor | Activity tab + SSE | `drift tasks watch <id>` |
| Logs | Activity filters (all/agent/tools/verification/warnings) | `drift tasks logs <id> [-f]` |
| Plan | Plan tab: add/check/status/delete | `drift plan ...` |
| Approvals | Task cards + Approvals page | `drift approvals list/approve/deny` |

**Pause** denies pending approvals, aborts/settles the lead Pi process and any specialist runs, closes browser roles (preserving assessment/specialist profiles, wiping verifier), writes a checkpoint/session file. **Resume** relaunches Pi with the saved session for assessment/retest (fresh for verification); cookie jars reset. **Stop** aborts specialists and steers the lead to call `drift_finish`; after `stopGraceSeconds` it aborts. **Cancel** stops immediately and preserves partial events/traffic/findings. Server restart/crash recovery marks stale running tasks paused so you can resume them.

### Approvals

State-changing requests without pre-approval set the task to `waiting_approval`. Approve or deny with an optional note from the task page, **Approvals** page (sidebar badge), or CLI. Unanswered requests are denied after `approvalTimeoutSeconds` (default 900 s). Out-of-scope requests fail immediately and never ask for approval.

## 7. Findings, evidence integrity and independent verification

The assessment lead/specialists save **candidate** findings with `drift_save_finding`: title, category, severity, confidence, description, impact/remediation, endpoint/method/parameter, reproduction steps, and evidence (traffic IDs / artifact IDs / notes). Evidence ownership is validated; the first traffic item snapshots request/response; fingerprints link exact duplicates and surface similar candidates. Findings start **Pending verification**.

After `drift_finish` (or one auto-reminder and auto-finalize), DRIFT verifies every pending finding:

1. A fresh verifier Pi process is launched with a fresh agent dir and wiped browser profile.
2. It receives the candidate claim as untrusted input (memory digest excludes finding claims) and must reproduce the issue through the same scope-enforced gateway.
3. `drift_submit_verdict` accepts `confirmed`, `potential`, `inconclusive` or `falsified`. **Confirmed requires fresh verifier-owned evidence** (traffic or artifact captured by the verifier role); citing original assessment evidence or cross-task IDs is rejected by the gateway.
4. Missing verdict/turn exhaustion yields `inconclusive` with a system record.

Verdicts and triage are separate. Operators can triage (`new → triaged → accepted → fixed/duplicate/false_positive/wontfix`), link/unlink duplicates, or record a **manual verification override** (`kind=manual`, note required in audit/verification history). Falsified candidates remain visible in the finding list and report appendix.

### Evidence integrity

On **Finding detail → Evidence**, click **Verify integrity** (or `drift findings integrity <id>`, or `GET /api/findings/:id/evidence-integrity`). DRIFT re-hashes each traffic capture, artifact/screenshot file or inline content, and note text against the recorded SHA-256 and shows per-item match/mismatch, expected/actual hashes, overall digest and timestamp. Any mismatch flags the finding; the check is audited. This detects database/file tampering or corruption.

### Retests

Click **Retest finding** (or `drift findings retest <id> --notes "..."`). A retest task inherits original scope/authorization/policy (recorded as inherited), launches a **fresh** retest Pi session/profile, and must submit fresh retest-role evidence for `fixed`, `still_present` or `partial` (or an explanation for `inconclusive`). Only one active retest per finding. Control it from the finding page or task commands; results update `retestState`, add a retest verification record, preserve the original verification verdict, and show original-vs-retest comparison, evidence IDs and attempt history. The dashboard shows retest comparison; reports include retest history when regenerated.

## 8. Reports

Generate from the task Reports tab, the **Reports** page modal, or:

```bash
drift reports create --task <tsk_id> --format all
# formats: markdown (md), html, json, sarif, or comma-separated subset
drift reports download <reportId> --out report.sarif
drift reports show <reportId> --json
```

- **Markdown** — readable engagement report with verification reasoning, evidence IDs and retest history.
- **HTML** — standalone editorial DRIFT report (light, print-friendly) with embedded screenshots ≤ 1.5 MB, escaped content, strict CSP and print CSS.
- **JSON** — structured model for tooling/integration.
- **SARIF 2.1.0** — one result per non-falsified finding with category rule, severity level, URI/logical location, fingerprint, verification/retest/CVSS properties; falsified candidates are documented as excluded in top-level properties.

Reports redact sensitive headers and best-effort free text, are stored locally, and are never submitted externally. Auto-report on completion can be toggled in Settings.

## 9. Integrations (webhooks)

**Integrations** page or CLI:

```bash
drift integrations add --name "SOC alerts" --endpoint https://hooks.example.com/x \
  --events task.completed,finding.verified --secret "$SIGNING_SECRET"
drift integrations test <whk_id>
drift integrations disable <whk_id>
drift integrations update <whk_id> --name "Renamed" --events webhook.test
drift integrations remove <whk_id>
```

Events: `task.completed`, `task.failed`, `approval.requested`, `finding.verified`, `retest.completed`, `webhook.test`. Empty events = all. Payload is `{event, timestamp, data}` JSON; when a secret is configured, `X-DRIFT-Signature-256: sha256=<HMAC-SHA256(secret, rawBody)>` is sent. Secrets are AES-256-GCM encrypted at rest, never returned by APIs or displayed in the DOM. Each card shows enabled state, subscribed events, last delivery status/message/time; **Send test event** attempts delivery even when disabled. Delivery uses an 8 s timeout and never blocks tasks.

## 10. Dashboard navigation & command palette

- **Sidebar groups:** Operations (Overview, Projects, Tasks, Findings, Reports, Approvals), Intelligence (Attack surface, Memory & knowledge, Agents), Platform (Tools & skills, Integrations, Providers, System health, Settings, Audit log).
- **Command palette:** press `⌘K` (`Ctrl+K` on Linux/Windows) or click **Search or jump to…** / **Jump anywhere**. Type to search pages, actions, projects, tasks and findings; navigate with ↑/↓, open with Enter, close with Esc or backdrop click. Results show IDs/status hints.
- **Live indicator:** green **LIVE** pill means SSE is connected; pages refresh as tasks, findings, plans, assets, memory, integrations and approvals change. Offline shows red **Offline** while reconnecting.
- **Task detail:** Activity, Plan, Findings, Traffic, Artifacts, Details & checkpoints, Reports (and Retest result for retests). Traffic rows open a request/response drawer. Artifacts open a preview modal.
- **Finding detail:** evidence cards with HTTP viewer/screenshots, integrity verification, independent verification verdict box/history, retest controls/timeline, affected asset, triage, duplicate linking, manual override, terminal shortcuts.
- **System health:** overall status, 7 diagnostics checks (database/harness/extension/providers/browser/webhooks/storage), runtime counts, storage meter, process memory, detected optional binaries, recent error events with links, **Run checks**.
- **Responsive:** at ≤ 980 px the sidebar becomes a slide-over via the menu button; cards/tables reflow into single columns at ≤ 660 px. Keyboard focus outlines are visible; reduced-motion is respected.

## 11. Recovery & maintenance

- Server restart/shutdown pauses active tasks with checkpoints; resume from dashboard/CLI. Startup revokes stale agent sessions and denies stale approvals.
- Back up the data directory including `master.key` (without it provider keys cannot be decrypted) and `drift.db`. Reports/evidence are stored there too.
- Run `drift doctor` and **System health** after upgrades. Disk usage warning/fail checks alert when evidence/report storage is running low.
- Common issues:
  - **Provider start failure** — key missing/invalid, model not selected, or base URL missing `/v1`. Test provider and refresh models.
  - **`drift: command not found`** — use `node bin/drift.js ...` or run `npm link`.
  - **Browser tools unavailable** — install Chromium/Chrome/Edge or set `DRIFT_BROWSER_PATH`; browser can be disabled in Settings.
  - **Webhook test fails** — endpoint must be reachable HTTP(S) without embedded credentials; check `lastMessage`; use **Send test event** and inspect receiver logs.
  - **Evidence integrity mismatch** — investigate DB/file modification or corruption; expected/actual hash and item details are shown and audited.
  - **Disk full** — System health flags storage ≥95% as fail; free space or move data directory before launching large assessments.
