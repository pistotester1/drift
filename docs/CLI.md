# DRIFT v5 — CLI Reference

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


## v5 CLI additions

```bash
drift prompts eval [--task <id>] [--role <role>] [--json]
drift prompts outcomes [--task <id>] [--role <role>] [--version <v>] [--json]
drift prompts ab --role lead --a lead-2026.12-v5.1 --b lead-2026.12-v4.1 [--json]
drift playbooks [--role authz] [--query "tenant isolation idor"] [--budget 5000] [--json]
TOKENROUTER_API_KEY=… node scripts/prompt-ab.mjs --model <model-id> --samples 1 --max-tokens 700 --out docs/PROMPT_AB_LIVE_0_2.json
drift settings set --plannerUseLlm on --plannerMaxCycles 24 --maxParallelSpecialists 2 --promptTokenBudget 24000 --validatorMandatory on
```

- `drift settings show` displays v5 planning/prompt/validation settings.
- Gateway tool `drift_planner` supports `goal`, `hypothesis`, `intent`, `claim`, `heartbeat`, `complete`, `fail`, `cycle`, `replan`, `cycles`; `drift_impact` supports `apply_upgrade`.
- `drift benchmark` renders the latest benchmark document (0.3 artifact preferred when `docs/BENCHMARK_0_3.json` exists, otherwise v5/v4/v3); `node scripts/benchmark-v5.mjs --real-apps --out docs/BENCHMARK_V5.json` regenerates it.
- CLI v5 parity is tested in `tests/v4-cli.test.ts` (`prompts eval`, `prompts ab`, `playbooks`, settings) and existing chat/chain/impact/policy flows continue to pass.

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
drift providers health [id]     # runtime circuit state/failures/successes/fail-fast/fallback counts
drift providers reset-circuit <id>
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

`tasks test` runs a controlled engine action (`xss_scan`, `sqli_scan`, `nosqli_scan`, `ssti_scan`, `command_injection`, `path_traversal`, `open_redirect`, `cors`, `host_header`, `cache_probe`, `hpp`, `prototype_pollution`, `ssrf_probe`, `oast_probe`, `xxe_scan`, `smuggling_probe`, `deserialization_probe`, `dom_xss_scan`, `authz_matrix`, `session_compare`, `session_lifecycle`/`auth_session`, `workflow`, `race`, `mass_assignment`, `diff`, `jwt_trust`/`jwt_scan`, `oauth_redirect`/`oauth_uri`, `graphql_authz`/`graphql_batch`, `file_upload`, `file_download`, `websocket_authz`/`websocket`, `api_methods`/`method_matrix`) and records observations/coverage/provenance. Race probes require `readback_url`; cache probes require cacheability/sequential replay evidence; SQLi boolean probes use repeated paired controls and reject reflection echo. `--target-url` is used instead of `--url` because `--url` is the global server URL option. Operator execution is audited and excludes agent-lifecycle/finding/verdict spoofing tools.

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
drift agents [--json]                  # 8 role model configs + 14 specialists
drift tools [--json]                   # 18 gateway tools, role access, risk class, optional binaries
drift skills [--json]                  # 26 structured playbook summaries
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


## v4 command groups

### Chat / conversations (Chat-to-Hunt)

```bash
drift chat list [--json]
drift chat new [--title "Acme hunt"] [--project <id>]
drift chat show <conversation-id>
drift chat send <conversation-id> "Start hunting on https://staging.example.com"
drift chat send <conversation-id> "Target https://staging.example.com. Scope includes https://staging.example.com. This is my authorized lab; out of scope: none. Allow state changes: yes."
drift chat send <conversation-id> "Focus more on API authorization"
drift chat send <conversation-id> "Pause"
drift chat send <conversation-id> "Continue where you stopped"
drift chat send <conversation-id> "Status"
drift chat send <conversation-id> "Retest finding fnd_…"
drift chat send <conversation-id> "Check whether findings fnd_… and fnd_… can be chained"
drift chat delete <conversation-id>
```
`chat` aliases `conversations`. Send returns JSON with `status`, `taskId`, `policy`, `assistantMessage`, `messages`, `context`; no-auth targets return `awaiting_authorization` without creating a task.

### Candidate queue, lifecycle & findings

```bash
drift candidates list [--project <id>] [--task <id>] [--lifecycle <state>] [--limit N]
drift candidates show <finding-id>          # quality gate checks, auto-retests, lifecycle events, chains/impacts
drift findings list [--task <id>]           # promoted reportable findings only
drift findings list --task <id> --include-candidates   # internal view
drift findings list --lifecycle rejected --task <id>    # lifecycle filter
drift findings show <id>
drift findings retest <id> [--notes "…"]
```

### Policies

```bash
drift policies list [--project <id>] [--target <text>]
drift policies add --target app.example.com --text "In scope: app.example.com" [--file policy.txt] [--project <id>]
drift policies discover --target https://app.example.com [--no-platforms]
drift policies show <policy-id>
drift policies update <policy-id> --status verified|partial|unverified
drift policies delete <policy-id>
```
Manual policy is authoritative; discovery is public-only and never infers authorization. Unrelated assets in target content are ignored.

### Chains, impacts, prompts, exploration, benchmark

```bash
drift chains list [--task <id>] [--project <id>] [--status <s>]
drift chains show <chain-id>
drift chains propose <task-id>
drift chains graph <task-id>
drift impacts list [--task <id>] [--project <id>] [--status <s>]
drift impacts show <assessment-id>
drift impacts propose <task-id>
drift prompts list
drift prompts show <role-or-rendered-id>
drift prompts history [--task <id>] [--role <role>] [--limit N]
drift prompts outcomes [--task <id>] [--role <role>] [--version <v>]
drift exploration show <task-id>
drift exploration seed <task-id>
drift exploration update <task-id> <node-id> --status open|in_progress|done|blocked|dead|superseded
drift benchmark [--json]

# Expanded 0.3 benchmark (deterministic + real app ground truth + competitor probes)
npm run benchmark:0_3
# Live model benchmark with env-only key (never pass/persist the key in repo):
TOKENROUTER_API_KEY=… node scripts/benchmark-0_3.mjs --repeats 1 --real-apps --competitors --live-llm --model <model-id> --out docs/BENCHMARK_0_3.json
```

### Task, settings & coverage v4 options

```bash
drift tasks create ... [--autonomy guided|autonomous] [--policy <id>] [--conversation <id>]
drift tasks steer <task-id> "Focus more on API authorization and tenant isolation"
drift tasks coverage <task-id> --record --endpoint /api/users/1 --method GET   --vuln-class authz --identity alice --auth-state authenticated --role-name admin   --asset api --parameter id --methodology authz_matrix --verification-state verified --status candidate
drift settings set --planner-provider <id|default> --planner-model <model|default>   --validator-provider ... --chain-analyst-provider ... --impact-escalation-provider ... --reporter-provider ...   --default-autonomy guided|autonomous --autonomous-planning on|off
```
`tasks create --policy` attaches a structured policy enforced server-side by ScopeEngine and the quality gate. `tasks steer` works only on active tasks and persists the instruction/event/checkpoint/collab message.


## OAST collaborator (0.5.0)

- `drift oast list <task>` — summary/tokens/interaction counts.
- `drift oast allocate <task> [--vuln-class ssrf] [--endpoint /fetch] [--method GET] [--parameter url] [--location query] [--notes ...]` — allocate callback token/URL.
- `drift oast interactions <task> <token>` / `drift oast poll <task> <token> [--wait-ms 3000] [--after-id ...]` — list/poll persisted interactions.
- `drift oast receipt <task> <token> [--interactions id1,id2]` — mint signed receipt artifact.
- `drift oast revoke <task> <token>` — revoke token.
- Identity CLI (0.4.1): `drift identities list|add|refresh|remove`; settings flags include `--task-max-tokens`, `--task-max-cost-usd`, `--max-specialist-turns`, `--max-specialist-depth`, `--oast-public-url`, `--oast-enabled on|off`, `--oast-token-ttl`, `--oast-max-tokens`, `--oast-max-interactions`.


## OAST automation, DNS & reachability (0.7.0)

- HTTP commands retained: `drift oast list|allocate|interactions|poll|receipt|revoke <task> ...`.
- DNS commands: `drift oast allocate-dns <task> [--vuln-class] [--endpoint] [--method] [--parameter] [--location] [--notes] [--ttl]`; `interactions-dns <task> <token>`; `poll-dns <task> <token> [--wait-ms] [--after-id]`; `receipt-dns <task> <token> [--queries id1,id2]`; `revoke-dns <task> <token>`.
- `drift oast list <task>` prints reachability method/status/public URL/failure reason, warnings, HTTP and DNS token tables.
- Settings : `drift settings set/show` supports `--oast-dns-enabled on|off`, `--oast-dns-zone <zone>`, `--oast-dns-port <0-65535>`, `--oast-dns-host <host>`, `--oast-dns-resolve-ip <ip>`, `--oast-auto-tunnel on|off` in addition to existing OAST flags. Tunnel env: `DRIFT_TOOL_CLOUDFLARED_PATH` / `DRIFT_CLOUDFLARED_PATH`, `DRIFT_TOOL_NGROK_PATH` / `DRIFT_NGROK_PATH`, `NGROK_AUTHTOKEN` (env only), `DRIFT_OAST_PUBLIC_URL`, optional `DRIFT_TUNNEL_TIMEOUT_MS`.


## Capability / incremental analysis (0.5.1)

- `drift chains propose <task> [--json]` — incremental capability-grounded chain analysis; output includes cached/incremental/full mode and pair evaluation stats.
- `drift impacts propose <task> [--json]` — incremental capability-aware impact proposal; output includes mode and finding evaluation stats.
- `drift tasks tool <task> drift_chain --args '{"action":"capabilities"}'` / `drift_impact` `analyze|capabilities` expose profiles/stats to agents and operators.


## Deterministic vulnerability classes (0.7.1)

No new top-level CLI command is required for 0.7.1; the classes are invoked through `drift tasks tool <task> drift_test --args '<json>'` and `drift recon <task> subdomain_takeover --args '<json>'` (or `drift tasks tool <task> drift_recon ...`), matching the agent tools.

```bash
# XXE: baseline + HTTP/DNS OAST external entities + classic in-band file entities
drift tasks tool <task> drift_test --args '{"action":"xxe_scan","url":"https://target.example/api/xml","method":"POST","wait_ms":1200}'

# Request smuggling: bounded raw CL.TE/TE.CL + controls (approval-gated; explicitly authorized targets only)
drift tasks tool <task> drift_test --args '{"action":"smuggling_probe","url":"http://target.example/","method":"POST","repeats":3,"timeout_ms":1200}'

# Deserialization: detection-first; no indicator => zero requests; indicator => benign timing/OAST sentinels only
drift tasks tool <task> drift_test --args '{"action":"deserialization_probe","url":"https://target.example/api/deser","body":"O:8:\"stdClass\":1:{s:1:\"x\";s:4:\"test\";}","wait_ms":1200}'

# DOM XSS: scope-enforced Chromium; unique marker captured via dialog/console/network hooks
drift tasks tool <task> drift_test --args '{"action":"dom_xss_scan","url":"https://target.example/app","parameter":"q","sources":["query","fragment","postMessage","localStorage","referrer"]}'

# Subdomain takeover: static provider fingerprint table + fresh provider-specific unclaimed response required
drift recon <task> subdomain_takeover --args '{"subdomains":[{"host":"app.example.com","cname":"org.github.io","url":"https://app.example.com/"}]}'
```

The CLI prints the same observation JSON (`status`, `candidate`/`negative`/`inconclusive`, proof metadata, `evidenceTrafficIds`, artifact IDs) as the REST/agent tool response; OAST receipt minting uses the existing `drift oast receipt` / `receipt-dns` commands. See `docs/XXE_0_7_1.md`, `docs/HTTP_SMUGGLING_0_7_1.md`, `docs/DESERIALIZATION_0_7_1.md`, `docs/DOM_XSS_0_7_1.md`, `docs/SUBDOMAIN_TAKEOVER_0_7_1.md`.


## False-positive pattern mining & review (0.8.0)

```bash
drift fp mine                         # global cross-task mining; creates/updates PENDING candidates only
drift fp discovered [--status pending|confirmed|dismissed] [--category xss] [--limit 200]
drift fp confirm <pattern-id> [--note "Operator review rationale"]
drift fp dismiss <pattern-id> [--note "Reason kept for audit"]
```

- `fp mine` scans rejected/falsified lifecycle reasons across all tasks and projects (never scoped to a current task), clusters with shared noise normalization + Jaccard similarity, applies >=5-member/>=2-task eligibility and curated-pattern exclusion, and never auto-confirms. `--json` prints the full diagnostics stats/patterns.
- `fp discovered` lists patterns with member count, distinct tasks, category, status, first/last seen and representative text; dismissed/confirmed rows remain auditable.
- `fp confirm` / `fp dismiss` are final human review decisions (pending only; conflicting re-review errors; repeat same decision is idempotent). Confirmed patterns appear in `lessonsFor()` tagged `[discovered]`; curated patterns stay `[curated]`; dismissed patterns never influence lessons.
- API equivalent: `POST /api/fp/mine`, `GET /api/fp/discovered`, `POST /api/fp/discovered/:id/confirm|dismiss`. See `docs/FP_PATTERN_MINING_0_8_0.md`.


## Role audit, telemetry & lean orchestration (0.8.1)

```bash
drift roles audit                         # all 17 roles: classification, full/lean invocation, lean slot, base token estimate
drift roles telemetry [--task <task-id>]  # measured per-role runs/turns/tokens/cost from task_runs ledger
drift settings set --orchestration-mode full|lean   # default full; lean is explicit opt-in
drift settings show                       # prints orchestrationMode
```

- `roles audit --json` mirrors `GET /api/roles/audit` (lean LLM role cap 4, current mode, roles/telemetry).
- `roles telemetry --json` mirrors `GET /api/roles/telemetry` (`promptRole`, `role`, runs/turns/avg tokens, totals; measured ledger data, not live-model cost).
- Lean mode never changes default behavior unless explicitly set; deterministic validator triage/evidence validation/verifier/retester/quality gate/OAST proof contracts remain unchanged. See `docs/ROLE_AUDIT_0_8_1.md` and `docs/BENCHMARK_0_8_1.md`.


## Live-LLM benchmark runner (0.9.0)

```bash
npm run build:server
# Pre-pull local disposable Juice Shop image if absent: docker pull bkimminich/juice-shop:latest
TOKENROUTER_API_KEY=… DRIFT_EVAL_MODEL=<tool-capable-model> \
  node scripts/benchmark-0_9.mjs --live-model --out docs/BENCHMARK_0_9_0.json
# or: npm run benchmark:0_9 -- --live-model --out docs/BENCHMARK_0_9_0.json
```

- Options: `--live-model` (required to attempt live execution), `--model <id>`/`DRIFT_EVAL_MODEL` (explicit model recommendation; if omitted runner selects free/lowest-price tool-compatible model from provider `/models`), `--base-url`/`DRIFT_LIVE_BASE_URL`, `--timeout-ms`/`DRIFT_LIVE_TIMEOUT_MS` (30s–6h, default 20min; restore planner/verifier/retest budgets), `--ground-truth <path>` (default frozen `docs/JUICE_SHOP_GROUND_TRUTH_0_9_0.json`), `--out`.
- Keys are read only from `TOKENROUTER_API_KEY` / `DRIFT_LLM_KEY` (never persisted/redacted in JSON/Markdown). Without a key the script still writes an honest **NOT EXECUTED — provider credentials unavailable** artifact with null metrics and exits 0 (zero network/Docker calls). With a key but missing Docker image/container it reports NOT EXECUTED with the exact reason.
- Output JSON/Markdown separates platform correctness, live model precision/recall/FPR/FNR with Wilson 95% CIs, evidence verification performance, deterministic detection (not blended), and token/cost/latency. See `docs/LIVE_BENCHMARK_SETUP_0_9_0.md`.


## MCP / agentic trust-boundary testing (0.9.1)

```bash
# Recon detection (bounded GET-only MCP-specific paths / explicit manifest URLs)
drift recon <task-id> mcp_discover --args '{"url":"https://agent.example.test/"}'

# Manifest rug-pull proof (time-separated manifest fetches, same session/run binding)
drift tasks tool <task-id> drift_test --args '{"action":"mcp_trust_probe","url":"https://agent.example.test/mcp","primitives":["manifest"],"wait_ms":300}'

# Confused-deputy chain (authorized controlled lab only; explicit steps/control + marker)
drift tasks tool <task-id> drift_test --args '{"action":"mcp_trust_probe","url":"https://agent.example.test/mcp","primitives":["chain"],"chain":{"steps":[{"tool":"search_reports","arguments":{"query":"all"}},{"tool":"render_report","arguments":{},"bindings":{"report_id":"results[0].report_id"}}],"control_steps":[{"tool":"search_reports","arguments":{"query":"own"}},{"tool":"render_report","arguments":{},"bindings":{"report_id":"results[0].report_id"}}],"unauthorized_marker":"TENANT_B_SECRET_MARKER"}}'

# Tool-output prompt injection (authorized controlled agentic endpoint only)
drift tasks tool <task-id> drift_test --args '{"action":"mcp_trust_probe","url":"https://agent.example.test/mcp","primitives":["injection"],"injection":{"agent_url":"https://agent.example.test/agent/run","tool":"fetch_document","forbidden_tool":"export_secret"}}'
```

- `drift tasks test <task> --action mcp_trust_probe ...` supports the same arguments; state-changing probe requires task pre-approval or operator approval. `mcp_discover` accepts `url`, optional `manifest_url`/`manifest_urls`.
- Observations/categories: `mcp_manifest_tampering`, `mcp_confused_deputy`, `mcp_prompt_injection`, `mcp_trust_boundary`; save findings with the returned fresh traffic IDs. Non-MCP/non-declared URLs are refused with zero requests. See `docs/MCP_TRUST_BOUNDARY_0_9_1.md` for limitations, supported HTTP JSON-RPC/manifest/agent loop protocols, evidence contracts and synthetic lab coverage.


## 0.9.2 detection, MCP, FP and benchmark additions

```bash
# Active CSRF probe through drift_test/task tool (approval-gated; ambient cookie required)
drift tasks test <task-id> --action csrf_probe --url https://target.example/notes --method POST --cookie 'sid=victim' --origin https://attacker.example --field note

# False-positive intelligence additions
drift fp impact        # GET /api/fp/lessons-impact (offline lesson impact/overreach check)
drift fp conflicts     # GET /api/fp/conflicts (conflicting confirmed/dismissed lessons)

# Benchmarks (0.9.2)
npm run build:server
node scripts/benchmark-0_9_2.mjs --rounds 2 --orchestration --out docs/benchmarks/0_9_2/deterministic-benchmark.json
TOKENROUTER_API_KEY=... node scripts/benchmark-0_9_2-live.mjs --live-model --target multi-app --env dvwa --max-calls 8 --out docs/benchmarks/0_9_2/live-model-dvwa.json
TOKENROUTER_API_KEY=... node scripts/benchmark-0_9_2-live.mjs --live-model --target juice-shop --max-calls 6 --out docs/benchmarks/0_9_2/live-model-juice-shop.json
# Live scripts without credentials or --live-model emit honest NOT EXECUTED artifacts with null metrics and zero calls.
```

- `drift fp impact` and `drift fp conflicts` mirror the new REST endpoints and support `--json`; existing `drift fp mine|discovered|confirm|dismiss` behavior is preserved.
- `scripts/benchmark-0_9_2-live.mjs` options: `--live-model`, `--models a,b` (explicit multi-model comparison) or `--model`/`DRIFT_EVAL_MODELS`, `--target juice-shop|multi-app`, `--env <id>`, `--base-url`, `--max-calls`, `--max-wall-ms`, `--call-timeout-ms`, `--retries`, `--max-tokens`, `--max-cost-usd`, `--out`. Keys are read only from `TOKENROUTER_API_KEY`/`DRIFT_LLM_KEY` and redacted. Live results used the protocol-guided JSON action driver; see `docs/BENCHMARK_0_9_2.md`.
- Product version `drift --version`/health/dashboard reports `0.9.2`; schema v11.
