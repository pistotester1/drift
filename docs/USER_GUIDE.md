# DRIFT v3 — CLI Reference

The terminal is a primary control center. DRIFT's CLI (`drift`) and interactive REPL share the same REST API, SQLite database and live event stream as the dashboard.

Global options may be placed before or after subcommands:

| Option | Description |
| --- | --- |
| `--url <url>` | Server URL (default `DRIFT_URL`, `data/server.json`, then `http://127.0.0.1:4310`) — **global option; webhook URLs use `--endpoint`; `tasks test` target uses `--target-url`** |
| `--data-dir <dir>` | Data directory (default platform dir or `DRIFT_HOME`) |
| `--port <port>` | Server port for daemon/URL resolution (default 4310 or `DRIFT_PORT`) |
| `--host <host>` | Bind address for `serve`/`start` (default `127.0.0.1`) |
| `--json` | Machine-readable JSON output where supported |
| `-v, --version`, `-h, --help` | Version/help |

Data commands auto-start a detached background server if none is running locally (notice on stderr; stdout remains clean JSON). Disable with `DRIFT_NO_AUTOSTART=1`. For a remote/custom server use `--url` plus `--data-dir` (for token) or `DRIFT_API_TOKEN`.

## Server lifecycle

```bash
drift serve [--quiet]          # foreground server + dashboard
drift start                    # detached background daemon; logs under <dataDir>/logs/server.log
drift stop                     # graceful authenticated shutdown; active tasks paused/checkpointed
drift restart
drift status [--json]          # server, providers, tasks, findings, approvals, reports
drift doctor [--json]          # Node, data dir, Pi bundle, extension, dashboard, browser, server, token
drift logs [-n 80] [-f]        # background server log
drift system health [--json]   # detailed DB/harness/browser/provider/storage/error diagnostics
```

Exit codes: `0` success; `1` command/API error or failed required check (`doctor`, failed provider test, `system health` when a primary check fails).

## Providers

```bash
drift providers list
drift providers add --kind tokenrouter [--name "TokenRouter"] [--base-url URL] [--api-type TYPE] \
    [--key-stdin | --key KEY] [--default-model MODEL] [--model ID ...] [--default]
drift providers show <id>
drift providers update <id> [--name ...] [--base-url ...] [--api-type ...] [--kind ...] \
    [--key-stdin|--key] [--default-model ...] [--default]
drift providers set-key <id> [--key-stdin | --key KEY]     # hidden prompt if TTY and no flag
drift providers test <id>       # GET {baseUrl}/models with stored key; refreshes catalogue
drift providers probe <id> [--model ID] [--thinking LEVEL]   # live chat/stream/tools/JSON/reasoning/usage probe
drift providers refresh <id>    # alias of test
drift providers models <id>
drift providers default <id>
drift providers delete <id>     # rejected if used by an active task
```

Kinds: `tokenrouter`, `openai-compatible`, `openai`, `anthropic`, `google`, `openrouter`. API types: `openai-completions`, `openai-responses`, `anthropic-messages`, `google-generative-ai`.

Prefer `--key-stdin` (e.g. `printf '%s' "$KEY" | drift providers set-key prv_… --key-stdin`) or the hidden prompt; `--key` can leak into shell history. Keys are never printed.

## Projects & scope library

```bash
drift projects list
drift projects create "Name" [--client "..."] [--description "..."]
drift projects show <id>
drift projects update <id> [--name ...] [--client ...] [--description ...]
drift projects delete <id> [--yes]             # only when no tasks exist
drift projects scope list <project>
drift projects scope add <project> --type domain|url|ip|cidr --value <value> [--subdomains] [--ports 80,443] [--notes ...]
drift projects scope remove <project> <scopeId>
```

## Tasks

```bash
drift tasks list [--project ID] [--status STATUS[,STATUS]] [--kind assessment|retest] [--search TEXT] [--limit N]
drift tasks create --project ID --title "…" --target "…" [--target "…" ...] \
    --authorized --authorization-note "…" [--allow-state-changes] \
    [--goal "…"] [--instructions "…" | --instructions-file FILE] [--profile full|web|api|recon|custom] \
    [--provider ID] [--model MODEL] [--verifier-provider ID] [--verifier-model MODEL] \
    [--thinking off|minimal|low|medium|high|xhigh|max] [--max-turns N] [--timeout SECONDS] [--start]
drift tasks show <id>
drift tasks start <id>
drift tasks pause <id> [--reason "…"]
drift tasks resume <id>
drift tasks stop <id>          # graceful: agents wrap up/checkpoint within stopGraceSeconds
drift tasks cancel <id>        # immediate abort (lead + specialists); preserves partial work
drift tasks restart <id> [--no-start]
drift tasks delete <id> [--yes]
drift tasks logs <id> [--limit N] [--level warn|error|success|info] [--types a,b] [-f]
drift tasks watch <id> [--json]
drift tasks runs <id> [--limit N]              # execution ledger: role, model, turns, tokens, cost/basis, errors
drift tasks tools <id> [--limit N]             # external adapter execution ledger
drift tasks coverage <id>                      # coverage summary, entries, gaps
drift tasks coverage <id> --record --endpoint /path --method GET --vuln-class xss --status candidate --notes "..." [--traffic trf_...]
drift tasks traffic <id> [--limit N] [--search Q] [--method M] [--status CODE]
drift tasks artifacts <id>                     # artifact provenance table
drift tasks tool <id> <tool> [--args '<json>'] # operator tool: drift_scope/http/recon/test/coverage/tool/...
drift tasks test <id> --action <action> [--target-url URL] [--parameter NAME] [--method M] [--args '<json>']
```

`tasks test` runs a controlled engine action (`xss_scan`, `sqli_scan`, `nosqli_scan`, `ssti_scan`, `command_injection`, `path_traversal`, `open_redirect`, `cors`, `host_header`, `cache_probe`, `hpp`, `prototype_pollution`, `ssrf_probe`, `authz_matrix`, `workflow`, `race`, `diff`) and records observations/coverage/provenance. `--target-url` is used instead of `--url` because `--url` is the global server URL option. Operator execution is audited and excludes agent-lifecycle/finding/verdict spoofing tools.

- Targets accept URLs, domains (`*.example.com` enables subdomains), `domain example.com subdomains [ports 80,443]`, IPs and CIDRs. Without targets, project scope entries are inherited; otherwise creation fails.
- Without TTY flags, `tasks create` prompts interactively and requires explicit authorization confirmation. Scripts must pass `--authorized --authorization-note "..."`.
- `--allow-state-changes` pre-approves state-changing HTTP methods and browser click/press/evaluate_js for that task; otherwise each pauses for `approvals approve/deny`.
- `tasks watch` prints live status, messages, tool calls, specialist delegation events, verdicts and approval prompts, exiting when terminal. `--json` emits JSONL objects `{kind:"task"|"event"|"approval.created", …}`.
- `tasks logs -f` follows task events until terminal status.

## Engagement plan

```bash
drift plan show <task> [--json]
drift plan add <task> "Title" [--phase planning|recon|enumeration|testing|verification|reporting] \
    [--priority 1|2|3] [--notes "…"]
drift plan update <task> <itemId> [--status pending|in_progress|done|skipped] \
    [--title "…"] [--priority N] [--notes "…"]
drift plan delete <task> <itemId>
```

The lead and specialists also maintain the plan through `drift_plan`; operators can curate it from the task Plan tab or CLI. Changes emit `plan.updated` and task events.

## Findings

```bash
drift findings list [--project ID] [--task ID] [--verification pending|confirmed|potential|inconclusive|falsified] \
    [--status new|triaged|accepted|fixed|duplicate|false_positive|wontfix] [--severity …] [--category …] \
    [--retest none|requested|running|still_present|fixed|partial|inconclusive] [--search TEXT] [--limit N]
drift findings show <id> [--full]
drift findings integrity <id>                  # re-hash all evidence items; exits 1 on mismatch
drift findings retest <id> [--notes "…"] [--no-start] [--provider ID] [--model MODEL]
drift findings update <id> [--status STATUS] [--verification VERDICT --confidence high|medium|low --note "reason"] \
    [--severity …] [--duplicate-of FND_ID|none] [--description …] [--impact …] [--remediation …]
drift findings delete <id> [--yes]             # rejected with active retest
drift findings evidence <id> [evidenceId] [--out FILE]
```

- `findings integrity` prints per-item expected/actual SHA-256 details, overall digest and exits non-zero on mismatch/tamper. Same endpoint backs the dashboard **Verify integrity** button.
- `--verification` on `findings update` is a manual operator override recorded as `kind=manual` with note in verification history and audit log.
- `findings retest` creates a retest task inheriting original scope/authorization; prints retest id/task id. Only one active retest per finding.
- `findings evidence <id> <evd_…> --out shot.png` saves screenshot or text evidence.

## Retests, approvals & reports

```bash
drift retests list [--finding ID] [--limit N]
drift retests show <retestId>
drift retests pause|resume|stop|cancel <retestId>

drift approvals list [--status pending|approved|denied] [--task ID] [--all]
drift approvals approve <id> [--note "…"]
drift approvals deny <id> [--note "…"]

drift reports list [--project ID] [--task ID]
drift reports create --project ID [--task ID] [--title "…"] [--format markdown,html,json,sarif|all]
drift reports download <id> [--out FILE]
drift reports show <id>
drift reports delete <id> [--yes]
```

Reports support Markdown (`.md`), standalone HTML, JSON and SARIF 2.1.0 (`.sarif`, served as `application/sarif+json`). Falsified candidates are excluded from SARIF and placed in HTML/Markdown appendices.

## Attack surface & knowledge (v2)

```bash
drift assets summary [--project ID]
drift assets list [--project ID] [--type domain|ip|endpoint|service|technology|parameter|certificate] \
    [--search TEXT] [--limit N]
drift assets remove <assetId>

drift knowledge list [--project ID] [--task ID] [--category finding|target|technology|endpoint|behavior|dead_end|note|credential_hint|auth|role] \
    [--search TEXT] [--limit N]
drift knowledge add --project ID --title "…" --content "…" [--category note] [--key KEY] \
    [--confidence high|medium|low] [--tags a,b]
drift knowledge update <id> [--category …] [--title "…"] [--content "…"] [--tags a,b] [--confidence …]
drift knowledge delete <id>
```

Knowledge entries with the same non-empty `key` within a project/category update in place (upsert). Agents use `drift_memory` for search/list/get/remember.

## Agents, tools, skills, integrations & health (v2)

```bash
drift agents [--json]                  # lead/verifier/retest models from settings + 6 specialists
drift tools [--json]                   # 18 gateway tools, role access, risk class, optional binaries
drift skills [--json]                  # 8 playbook summaries
drift skills show <name> [--json]      # full playbook markdown/JSON (e.g. authz-testing)

drift integrations list
drift integrations add --name "SOC alerts" --endpoint https://hooks.example.com/x \
    [--events task.completed,finding.verified] [--secret "…"] [--disabled]
drift integrations update <id> [--name …] [--endpoint URL] [--events a,b] [--secret …] [--clear-secret]
drift integrations test <id>           # sends webhook.test; exits 1 on non-2xx/network failure
drift integrations enable <id>
drift integrations disable <id>
drift integrations remove <id>

drift system health [--json]           # DB integrity, harness, extension, providers, browser, webhooks, storage, errors
```

Webhook events: `task.completed`, `task.failed`, `approval.requested`, `finding.verified`, `retest.completed`, `webhook.test`. Leaving events empty subscribes to all. Secrets are encrypted at rest and never printed. **Use `--endpoint` for the webhook URL** because `--url` is the global DRIFT server address.

## Settings & audit

```bash
drift settings show
drift settings set [--max-turns N] [--timeout SECONDS] [--default-profile PROFILE] \
    [--auto-verify on|off] [--auto-report on|off] [--require-approval on|off] \
    [--default-allow-state-changes on|off] [--browser on|off] \
    [--approval-timeout SECONDS] [--stop-grace SECONDS] \
    [--assessment-provider ID|default] [--assessment-model MODEL|default] \
    [--verifier-provider ID|default] [--verifier-model MODEL|default] \
    [--retest-provider ID|default] [--retest-model MODEL|default] \
    [--thinking LEVEL] [--verifier-thinking LEVEL] [--retest-thinking LEVEL]

drift audit [--limit N] [--project ID]
```

## Interactive REPL

```bash
drift repl
```

Prompts with `drift> `. Context shortcuts: `use task <id>`, `use finding <id>`, `use clear`, `context`. With a task selected: `show`, `watch`, `logs [-f]`, `pause`, `resume`, `stop`, `cancel`, `restart`, `findings [filters]`, `report [--format all]`. With a finding selected: `finding [<id>]`, `retest [<id>] [--notes "…"]`. `approve <id>` / `deny <id> [--note "…"]`. Any other CLI command can be typed without the `drift` prefix (e.g. `plan show tsk_…`, `knowledge list`). `help` shows built-in summary; `exit`/`quit` leaves.

## Environment variables

| Variable | Purpose |
| --- | --- |
| `DRIFT_HOME` | Data directory |
| `DRIFT_URL` | Server URL |
| `DRIFT_API_TOKEN` | Bearer token override (otherwise read from data dir) |
| `DRIFT_PORT` | Default port |
| `DRIFT_NO_AUTOSTART=1` | Never auto-start a daemon |
| `DRIFT_BROWSER_PATH` | Chromium/Chrome/Edge executable |
| `DRIFT_BROWSER_HEADED=1` | Launch browser headed (default headless) |
| `DRIFT_DEBUG_RPC=1` | Log raw Pi RPC events to stderr for debugging (never logs API keys) |
| `TOKENROUTER_API_KEY` | Optional live TokenRouter test only (not used by the app at runtime) |


## v3 command groups

### Evidence manifests

```bash
drift evidence list <task>
drift evidence create <task>                 # signed hash-chained snapshot
drift evidence show <manifest>               # metadata + payload summary
drift evidence verify <manifest> [--live]    # signature/digest/chain (+ live evidence re-hash); exits 1 on failure
```

### Adapters

```bash
drift adapters list [--probe]                # 9 adapters, availability, versions, proxy routing
drift adapters run <task> <tool> [--args '<json>']   # operator-initiated confined external tool run
```

### Assets edges & settings limits

```bash
drift assets edges [--project ID] [--relation loads-script] [--limit N]

drift settings set   --max-requests-per-task 1500 --max-requests-per-host 1000   --max-concurrent-per-host 6 --requests-per-second 100 --burst-requests 50   --max-response-bytes 3145728 --max-decompressed-bytes 5242880   --max-tool-calls 500 --max-external-tool-runs 25   --external-tool-timeout-seconds 120
```

`drift settings show` displays resource limits. `tasks runs` and `tasks tools` show token/cost/tool execution provenance. The REPL `findings` shortcut now preserves explicit subcommands (`findings list`, `findings show <id>`, `findings retest <id>`, ...) while still scoping bare `findings [filters]` to the selected task.


---

# v3 Deep Security Engine — operator walkthrough

## 1. Connect and probe a provider

1. Add TokenRouter or an OpenAI-compatible provider under **Providers** (or `drift providers add`).
2. Click **Test & refresh models** (`drift providers test <id>`) to validate `/models` and load live pricing/free metadata.
3. Click **Probe model** (`drift providers probe <id> [--model ID] [--thinking low]`) to run live chat/streaming, tool-calling, structured JSON and reasoning-parameter checks with usage/latency diagnostics. Failures and retries are shown per step; the key is redacted.
4. Use `settings set --assessment-provider ... --verifier-provider ...` to keep verifier/retest models independent where available.

## 2. Configure resource limits & approvals

Settings → **Resource limits & blast-radius controls** (or `drift settings set --max-requests-per-task ...`) configure per-task request/host/concurrency/rate/burst, raw/decompressed response bytes, tool calls, external adapter runs and timeout. State-changing actions still pause for approval with a deterministic risk badge; approve/deny from the task view, Approvals page, or `drift approvals approve|deny <id>`.

## 3. Run a v3 assessment

- The lead and specialists can call `drift_test` (controlled baseline/attack tests), `drift_recon` (parser crawl, AST JS/source maps, parameters, auth surface, API inventory) and `drift_tool` (confined external adapters) alongside HTTP/browser tools.
- Controlled test observations and findings populate **Coverage** (endpoint/method/class/identity/status/evidence + gaps). `drift_finish` requires non-empty coverage; open plan items need explicit unresolved notes.
- Operators can also run controlled tests/adapters from the terminal:
  `drift tasks test <task> --action xss_scan --target-url http://127.0.0.1:3000/search --parameter q`
  `drift adapters run <task> httpx --args '{"url":"http://127.0.0.1:3000/"}'`
- External tool availability is configured with `DRIFT_TOOL_<NAME>_PATH` or `DRIFT_TOOLS_DIR`; `drift adapters list --probe` shows installed versions. Scanner matches are leads and must be validated by the independent verifier.

## 4. Evidence, verification & manifests

- Save findings only with validated categories and at least one machine-verifiable evidence item (traffic or artifact); note-only candidates are rejected.
- The verifier is bound to one finding, runs in a fresh session/browser profile, re-tests independently, and must record a negative control/impact/reproduction fields for `confirmed`. Non-inconclusive verdicts require fresh evidence from its own session; verdicts are single-shot.
- Inspect provenance (role/agent/session/run/tool) on Traffic and Artifacts; task detail has **Coverage** and **Runs & tools** tabs showing run ledger (models/tokens/cost), adapter executions and signed evidence manifests.
- Create a manifest from the task tab, `POST /api/tasks/:id/evidence-manifest` or `drift evidence create <task>`. Verify chain/signature and live evidence hashes with `drift evidence verify <manifest> --live`. Print/publish the digest externally if you need tamper-evidence beyond this host.

## 5. Retests and reports

Retests use fresh evidence and require comparison notes; they never auto-confirm. Reports (Markdown/HTML/JSON/SARIF) now include deeper redaction and v3 provenance; SARIF still excludes falsified findings.

## 6. Reproducible benchmark

Build and run the local benchmark lab suite:

```bash
npm run build:server
node scripts/benchmark-v3.mjs --repeats 3 --out docs/BENCHMARK_V3.json
```

See [BENCHMARK_V3.md](BENCHMARK_V3.md) for measured discovery/verification/duplicate/evidence/coverage/time/stability/recovery metrics and methodology, and [AUDIT_V3.md](AUDIT_V3.md) / [V3_RESEARCH_MATRIX.md](V3_RESEARCH_MATRIX.md) for security changes and research provenance.
