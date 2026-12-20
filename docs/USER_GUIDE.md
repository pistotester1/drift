# ProofHound User Guide

This guide walks through a complete engagement from an empty install to a verified report, using both the terminal and the dashboard.

## 1. Install and start

1. Install Node.js 22.19+ (22.23 recommended) and npm.
2. From the ProofHound directory run `npm install && npm run build` (optionally `npm link` to get `proofhound` on PATH).
3. Start: `proofhound start` (background) or `proofhound serve` (foreground). Open `http://127.0.0.1:4310`. On loopback the dashboard authenticates automatically via an HttpOnly cookie set when `/` loads.
4. Verify with `proofhound doctor`. Core checks: Node version, writable data directory, Pi bundle, gateway extension, dashboard build. Optional: Chromium/Chrome/Edge, server reachable, API token.

First run creates the data directory, `master.key`, `api-token`, SQLite DB and seeds a **TokenRouter** provider at `https://api.tokenrouter.com/v1` with four example model IDs. Those seed IDs come from TokenRouter's public setup docs; click **Test & refresh models** with your key to load your live catalogue.

## 2. Configure an AI provider

### TokenRouter

1. Create an API key at https://www.tokenrouter.com (API Keys page).
2. Terminal: `proofhound providers set-key <tokenrouter-id>` (hidden prompt), or `printf '%s' "$KEY" | proofhound providers set-key <id> --key-stdin`.
   Dashboard: **Providers → TokenRouter → Edit / key** → paste key → Save.
3. Terminal: `proofhound providers test <id>` or Dashboard **Test & refresh models**.
   This calls `GET https://api.tokenrouter.com/v1/models` with `Authorization: Bearer <key>`. Success shows the model count and replaces the cached catalogue with the live list. 401/403 means authentication failed; 404 means check the base URL (`/v1` is required).
4. Select a default model (`proofhound providers update <id> --default-model anthropic/claude-sonnet-4.6`) and optionally assign different models per agent role under **Settings** or `proofhound settings set`.

The key is encrypted with AES-256-GCM using `master.key`, shown only as `••••last4`, and passed to Pi only via a per-run environment variable (`PROOFHOUND_LLM_KEY`).

### Local / other providers

Add any OpenAI-compatible endpoint (including local vLLM/Ollama gateways that expose `/models`), OpenAI, Anthropic, Google Gemini or OpenRouter:

```bash
proofhound providers add --kind openai-compatible --name "Local lab gateway" \
  --base-url http://127.0.0.1:8000/v1 --key-stdin --default-model my-model
proofhound providers test <id>
```

### Per-role models (independence)

Settings → Default agent models, or:

```bash
proofhound settings set --assessment-provider <prv> --assessment-model <model> \
  --verifier-provider <prv2> --verifier-model <strong-model> --verifier-thinking high \
  --retest-provider <prv> --retest-model <model>
```

The verifier always runs in a fresh session regardless of model; using a different model/provider further improves independence. Per-task overrides are available in the task creation form (API fields `providerId`, `model`, `verifierProviderId`, `verifierModel`).

## 3. Create a project and authorized scope

Dashboard **Projects → New project**, or:

```bash
proofhound projects create "Acme Customer Portal" --client "Acme" --description "Q1 web/API assessment"
```

Optionally add reusable scope entries (Project detail → Authorized scope library, or `proofhound projects scope add`). Tasks without explicit targets inherit this library. Individual tasks can always define their own targets.

**Authorization is mandatory.** A task cannot be created without `authorized: true` and a non-empty authorization note. Only test assets you own or have written permission to test.

## 4. Launch a task

Dashboard **New task** or CLI:

```bash
proofhound tasks create \
  --project prj_… --title "Customer portal — web & API" \
  --target https://portal.acme.example \
  --target "domain api.acme.example subdomains ports 443" \
  --authorized --authorization-note "SOW #2026-14, signed 2026-11-02" \
  --profile full \
  --goal "Prioritise access control, authentication flows and injection flaws in the portal and API" \
  --instructions "Test accounts: user-a@example.test / ..., user-b@example.test / ... . Do not test billing providers." \
  --max-turns 60 --timeout 3600 --start
```

Key fields:

- **Targets / scope:** one per line or `--target`. Formats: `https://host[:port][/path]`, `domain example.com`, `*.example.com` or `domain example.com subdomains`, `domain example.com ports 80,443`, IP, CIDR. Scope is snapshotted on the task; every network action is checked against it.
- **Profile:** `full` (default), `web`, `api`, `recon`, `custom`.
- **State-changing actions:** unchecked by default → POST/PUT/PATCH/DELETE and browser click/press/JS pause the task and request approval. Checking **Pre-approve state-changing actions** (CLI `--allow-state-changes`) lets the agent perform them without per-action prompts. Recommended: leave unchecked for production-like targets.
- **Operator instructions:** methodology focus, test accounts, bug bounty required headers (also configurable with `browser set_headers` inside instructions), out-of-bounds areas, rate limits. Never include unrelated third-party secrets.

The task launches a Pi assessment agent. Expected token spend/cost is not estimated upfront; use turn budget and timeout.

## 5. Control and monitor a task

From either interface:

| Action | Dashboard | CLI |
| --- | --- | --- |
| Start queued | Task → Start | `proofhound tasks start <id>` |
| Pause (checkpoint) | Task → Pause | `proofhound tasks pause <id>` |
| Resume | Task → Resume | `proofhound tasks resume <id>` |
| Graceful stop | Task → Stop → confirm | `proofhound tasks stop <id>` |
| Cancel immediately | Task → Cancel → confirm | `proofhound tasks cancel <id>` |
| Restart as new linked task | Task → Restart (finished task) | `proofhound tasks restart <id>` |
| Delete (queued/finished) | Task → Delete | `proofhound tasks delete <id> --yes` |
| Live monitor | Task Activity tab | `proofhound tasks watch <id>` |
| Logs | Task Activity tab | `proofhound tasks logs <id> [-f]` |
| Approvals | banner/cards + Approvals page | `proofhound approvals list/approve/deny` |

Pause aborts the current agent turn, closes the Pi process and stores a checkpoint/session file; approvals pending at pause are denied. Resume relaunches Pi with the saved session (cookie jars reset; assessment browser profile persists). Stop sends a steer message asking the agent to call `proofhound_finish`; if it does not finish within `stopGraceSeconds` (default 30) it is aborted and marked stopped. Cancel marks the task canceled immediately and kills the agent; partial events, traffic and saved findings remain.

### Approvals

When an agent tries a state-changing action without pre-approval:

1. Task status becomes `waiting_approval`; the agent's tool call waits.
2. Dashboard shows a purple approval card in the task page and in **Approvals** (sidebar badge). CLI: `proofhound approvals list`.
3. Approve or deny with an optional note, from either interface. Approve executes the single action and the task resumes; deny returns “ACTION NOT EXECUTED” to the model. Unanswered requests are denied after `approvalTimeoutSeconds` (default 900). Out-of-scope requests never ask for approval.

## 6. Findings and independent verification

When the assessment agent saves a candidate (`proofhound_save_finding`), it must cite captured evidence (Traffic-IDs/Artifact-IDs/notes), endpoint, reproduction steps, severity and confidence. Findings start as **Pending verification**.

After the agent calls `proofhound_finish` (or is auto-finalized after one reminder), ProofHound automatically verifies every pending finding:

1. A fresh verifier Pi process receives the candidate claim and original evidence only as untrusted input.
2. It independently requests/tests the target through the same scope-enforced gateway (its traffic is tagged `verifier`).
3. It submits exactly one verdict:
   - **Confirmed** — reproduced with fresh verifier-owned evidence (required).
   - **Potential** — plausible but impact not fully proven.
   - **Inconclusive** — could not meaningfully test (missing auth/state/unreachable).
   - **Falsified** — tested and not reproducible / expected behaviour / no security impact.
4. If the verifier ends without a verdict, ProofHound reminds it once; otherwise the finding is marked **Inconclusive** by the system with an explanation.

When all findings are processed the task completes, progress reaches 100%, and Markdown + HTML + JSON reports are auto-generated (if enabled).

In **Findings** (dashboard) or `proofhound findings list/show`:

- Filter/search by project, verification, triage status, severity, retest state.
- Open a finding to inspect description, impact, remediation, reproduction steps, original HTTP request/response evidence, screenshots, verifier reasoning and fresh evidence IDs, retest history, and potential duplicates.
- **Triage:** update workflow status (`new`, `triaged`, `accepted`, `fixed`, `duplicate`, `false_positive`, `wontfix`); link/unlink duplicates. Triage never overwrites verifier evidence.
- **Manual verification override:** operators can change verification verdict/confidence with a required reason; it is recorded as `kind=manual` in verification history + audit log. Prefer automatic verification; use overrides for genuine triage decisions.
- **Falsified** findings remain accessible for transparency and are listed in a separate report appendix.

Duplicate detection: a canonical fingerprint (category + method + normalized endpoint + parameter) auto-links new candidates as `duplicate_of` an existing finding in the project; similar candidates are shown in the finding side panel for manual linking.

## 7. Retesting a finding

1. Open the finding → **Retest finding** (dashboard) or `proofhound findings retest <id> --notes "What changed"`.
2. Optionally add notes, choose a specific retest provider/model, and decide whether to start immediately (default yes).
3. A retest task is created (`kind: retest`, visible in Tasks), inheriting the original task's scope, authorization and action policy. A retest record attempt is created; the finding shows `Retest running`.
4. A separate retest agent with fresh session/browser **and the original retest role** independently re-executes the reproduction and may try minimal equivalent variants. It must submit one verdict with fresh evidence:
   - `still_present` — reproduces; finding retest state becomes **still_present** (verification status upgraded to confirmed if it was not).
   - `fixed` — original exploit no longer reproduces and mitigation is demonstrated; retest state **fixed**.
   - `partial` — some residual/bypass remains.
   - `inconclusive` — could not test; never treated as fixed.
5. The finding page shows the retest progress with Pause / Resume / Stop / Cancel controls and links to the retest task; the same controls exist in CLI (`retests pause|resume|stop|cancel <retestId>` or `tasks … <taskId>`). Only one active retest per finding is allowed. Canceling/failing a retest restores the previous retest state from history.
6. Each retest stores verdict, summary, reasoning, fresh evidence IDs/notes, and a comparison snapshot (original verification/severity/task vs retest verdict/summary/attempt). Reports include full retest history.

## 8. Reports

- Auto-generated at assessment completion (Settings → Auto-generate reports on completion, default on): Markdown, standalone HTML, JSON.
- On demand: task page **Reports** tab → *Generate report*, Reports page → *Generate report* (project-wide or specific task, choose formats, optional title), or:

```bash
proofhound reports create --task tsk_… --format all --title "Acme portal — verified findings"
proofhound reports download <rpt_id> --out ./acme-report.html
```

Reports include executive summary counts, scope/authorization, methodology/coverage/limitations, findings table, detailed findings with evidence (HTML embeds screenshots), independent verification and retest history, and a falsified-candidates appendix. Sensitive headers are already redacted in stored captures; free-text fields are passed through best-effort secret redaction; HTML escapes all content. Reports are stored locally and never submitted to any external platform. Review before sharing because redaction of free-text target output is best-effort.

## 9. Restart, recovery and backup

- Graceful stop (`proofhound stop` or Ctrl+C on `serve`) pauses active tasks, checkpoints them, closes browsers and stops the server. On next start tasks are paused; **Resume** continues with the saved Pi session (session missing → warning + fresh session for that stage; verification stage simply re-checks pending findings).
- Hard crash/kill: on next start `recoverAfterRestart` marks active tasks paused with reason “Server restarted while the task was active”.
- Everything lives under the data directory; back it up while the server is stopped (DB + WAL files, master.key, api-token, evidence, reports, tasks). Losing `master.key` makes stored provider keys undecryptable (re-enter them).

## 10. Troubleshooting

| Symptom | Fix |
| --- | --- |
| Task fails immediately with provider error | Provider key missing/invalid or model unknown. `proofhound providers test <id>`, refresh models, check Settings role provider/model. |
| `Cannot start: Provider … has no API key configured` | Set key (Providers / `set-key`). The queued task stays queued; start it again after fixing. |
| Task waits in `waiting_approval` | Approve/deny in dashboard or `proofhound approvals list`; it times out after 900s by default. |
| Resume fails / provider error | Provider was deleted or key cleared while paused; fix provider settings (role resolution) and resume. |
| Browser tools error “No Chromium/Chrome/Edge browser found” | Install one or set `PROOFHOUND_BROWSER_PATH`; `proofhound doctor` shows detection. |
| Scope violation blocking expected target | Add exact URL/domain/port to targets; URL scopes include scheme/port/path prefix; `domain … subdomains` needed for subdomains. |
| Dashboard shows login page | Server bound to non-loopback or cookies blocked. Enter API token from `<dataDir>/api-token`. |
| Port 4310 already in use | `--port <other>` with `start`/`serve` and all commands (or `PROOFHOUND_PORT`). |
| TokenRouter test 401 | Wrong/expired key; regenerate on tokenrouter.com and set-key again. 404 → base URL must end with `/v1`. |
