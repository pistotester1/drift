# ProofHound CLI Reference

The terminal is a primary control center. Everything the dashboard can do is available from `proofhound` (or `proofhound repl`).

Global options can be placed before or after the subcommand:

| Option | Description |
| --- | --- |
| `--url <url>` | Server URL (default from `PROOFHOUND_URL`, `data/server.json`, then `http://127.0.0.1:4310`) |
| `--data-dir <dir>` | Data directory (default platform dir, or `PROOFHOUND_HOME`) |
| `--port <port>` | Server port for daemon/URL resolution (default 4310 or `PROOFHOUND_PORT`) |
| `--host <host>` | Bind address for `serve`/`start` (default 127.0.0.1) |
| `--json` | Machine-readable JSON output where supported |
| `-v, --version`, `-h, --help` | Version/help |

Data commands auto-start a detached background server if it is not running locally (notice on stderr; stdout stays clean JSON). Set `PROOFHOUND_NO_AUTOSTART=1` to disable. For a server in a custom location use `--url` plus `--data-dir` (to read its token) or `PROOFHOUND_API_TOKEN`.

## Server lifecycle

```bash
proofhound serve [--quiet]          # foreground server + dashboard
proofhound start                    # detached background daemon; writes logs/server.log
proofhound stop                     # graceful authenticated shutdown; active tasks paused/checkpointed
proofhound restart
proofhound status [--json]          # server, providers, tasks, findings, approvals, reports
proofhound doctor [--json]          # Node, data dir, Pi bundle, extension, dashboard, browser, server, token
proofhound logs [-n 80] [-f]        # background server log
```

Exit codes: `0` success, `1` failed command/doctor required checks/api error. `providers test` sets exit code 1 on failed connection.

## Providers

```bash
proofhound providers list
proofhound providers add --kind tokenrouter [--name "TokenRouter"] [--base-url URL] [--api-type TYPE] \
    [--key-stdin | --key KEY] [--default-model MODEL] [--model ID ...] [--default]
proofhound providers show <id>
proofhound providers update <id> [--name ...] [--base-url ...] [--api-type ...] [--kind ...] [--key-stdin|--key] [--default-model ...] [--default]
proofhound providers set-key <id> [--key-stdin | --key KEY]     # hidden prompt if TTY and no flag
proofhound providers test <id>       # GET {baseUrl}/models with stored key; refreshes catalogue
proofhound providers refresh <id>    # alias of test
proofhound providers models <id>
proofhound providers default <id>
proofhound providers delete <id>     # rejected if used by an active task
```

Kinds: `tokenrouter`, `openai-compatible`, `openai`, `anthropic`, `google`, `openrouter`. API types: `openai-completions`, `openai-responses`, `anthropic-messages`, `google-generative-ai`.

Prefer `--key-stdin` (e.g. `printf '%s' "$KEY" | proofhound providers set-key prv_… --key-stdin`) or the hidden prompt; `--key` can leak into shell history. API keys are never printed by any command.

## Projects and scope library

```bash
proofhound projects list
proofhound projects create "Name" [--client "..."] [--description "..."]
proofhound projects show <id>
proofhound projects update <id> [--name ...] [--client ...] [--description ...]
proofhound projects delete <id> [--yes]             # only when no tasks exist
proofhound projects scope list <project>
proofhound projects scope add <project> --type domain|url|ip|cidr --value <value> [--subdomains] [--ports 80,443] [--notes ...]
proofhound projects scope remove <project> <scopeId>
```

## Tasks

```bash
proofhound tasks list [--project ID] [--status STATUS[,STATUS]] [--kind assessment|retest] [--search TEXT] [--limit N]
proofhound tasks create --project ID --title "…" --target "…" [--target "…" ...] \
    --authorized --authorization-note "…" [--allow-state-changes] \
    [--goal "…"] [--instructions "…" | --instructions-file FILE] [--profile full|web|api|recon|custom] \
    [--provider ID] [--model MODEL] [--verifier-provider ID] [--verifier-model MODEL] \
    [--thinking off|minimal|low|medium|high|xhigh|max] [--max-turns N] [--timeout SECONDS] [--start]
proofhound tasks show <id>
proofhound tasks start <id>
proofhound tasks pause <id> [--reason "…"]
proofhound tasks resume <id>
proofhound tasks stop <id>          # graceful: agent finishes/checkpoints within stopGraceSeconds
proofhound tasks cancel <id>        # immediate abort; preserves partial work
proofhound tasks restart <id> [--no-start]
proofhound tasks delete <id> [--yes]
proofhound tasks logs <id> [--limit N] [--level warn|error|success|info] [--types a,b] [-f]
proofhound tasks watch <id> [--json]
```

- Targets accept URLs, domains (`*.example.com` enables subdomains), `domain example.com subdomains [ports 80,443]`, IPs, CIDRs, one per `--target` or one per line in interactive mode. If no targets are passed, project scope entries are inherited; otherwise creation fails.
- Without TTY flags, `tasks create` prompts for project/title/targets/authorization note and asks for explicit authorization confirmation. In scripts, `--authorized --authorization-note "..."` is required. Tasks are refused without explicit attestation.
- `--allow-state-changes` pre-approves POST/PUT/PATCH/DELETE and browser click/press/evaluate_js for that task; without it each state-changing action pauses the task for `approvals approve/deny`.
- `tasks watch` prints live status, agent messages, tool calls, verification/retest verdicts and approval prompts, exiting on terminal status (the task keeps running if you Ctrl+C). `--json` emits JSONL objects `{kind:"task"|"event"|"approval.created", …}`.
- `tasks logs -f` prints task events (and status transitions if not JSON) until terminal.

## Findings

```bash
proofhound findings list [--project ID] [--task ID] [--verification pending|confirmed|potential|inconclusive|falsified] \
    [--status new|triaged|accepted|fixed|duplicate|false_positive|wontfix] [--severity …] [--category …] \
    [--retest none|requested|running|still_present|fixed|partial|inconclusive] [--search TEXT] [--limit N]
proofhound findings show <id> [--full]
proofhound findings retest <id> [--notes "…"] [--no-start] [--provider ID] [--model MODEL]
proofhound findings update <id> [--status STATUS] [--verification VERDICT --confidence high|medium|low --note "reason"] \
    [--severity …] [--duplicate-of FND_ID|none] [--description …] [--impact …] [--remediation …]
proofhound findings delete <id> [--yes]             # rejected with active retest
proofhound findings evidence <id> [evidenceId] [--out FILE]
```

- `--verification` on `findings update` is a manual operator override, recorded as `kind=manual` with the note in verification history and audit log. Automatic verdicts come from the independent verifier.
- `findings retest` creates a retest task inheriting the original scope/authorization, optionally starts it, and prints the retest id/task id. Monitor with `tasks watch`, control with `tasks pause|resume|stop|cancel` or `retests pause|resume|stop|cancel`. Only one active retest per finding is allowed.
- `findings evidence <id> <evd_…> --out shot.png` saves a screenshot or evidence text to disk.

## Retests, approvals, reports, settings, audit

```bash
proofhound retests list [--finding ID] [--limit N]
proofhound retests show <retestId>
proofhound retests pause|resume|stop|cancel <retestId>

proofhound approvals list [--status pending|approved|denied] [--task ID] [--all]
proofhound approvals approve <id> [--note "…"]
proofhound approvals deny <id> [--note "…"]

proofhound reports list [--project ID] [--task ID]
proofhound reports create --project ID [--task ID] [--title "…"] [--format markdown,html,json|all]
proofhound reports download <id> [--out FILE]
proofhound reports show <id>
proofhound reports delete <id> [--yes]

proofhound settings show
proofhound settings set [--max-turns N] [--timeout SECONDS] [--default-profile PROFILE] \
    [--auto-verify on|off] [--auto-report on|off] [--require-approval on|off] \
    [--default-allow-state-changes on|off] [--browser on|off] \
    [--approval-timeout SECONDS] [--stop-grace SECONDS] \
    [--assessment-provider ID|default] [--assessment-model MODEL|default] \
    [--verifier-provider ID|default] [--verifier-model MODEL|default] \
    [--retest-provider ID|default] [--retest-model MODEL|default] \
    [--thinking LEVEL] [--verifier-thinking LEVEL] [--retest-thinking LEVEL]

proofhound audit [--limit N] [--project ID]
```

## Interactive REPL

```bash
proofhound repl
```

Prompts with `proofhound> `. Context shortcuts: `use task <id>`, `use finding <id>`, `use clear`, `context`. With a task selected: `show`, `watch`, `logs [-f]`, `pause`, `resume`, `stop`, `cancel`, `restart`, `findings [filters]`, `report [--format all]`. With a finding selected or supplied: `finding [<id>]`, `retest [<id>] [--notes "…"]`. `approve <id>` / `deny <id> [--note "…"]`. Any other CLI command can be typed without the `proofhound` prefix (e.g. `providers list`, `tasks create …`). `help` shows the built-in summary; `exit`/`quit` leaves. Commands that block (watch/follow) should be interrupted with Ctrl+C or run outside the REPL.

## Environment variables

| Variable | Purpose |
| --- | --- |
| `PROOFHOUND_HOME` | Data directory |
| `PROOFHOUND_URL` | Server URL |
| `PROOFHOUND_API_TOKEN` | Bearer token override (otherwise read from data dir) |
| `PROOFHOUND_PORT` | Default port |
| `PROOFHOUND_NO_AUTOSTART=1` | Never auto-start a daemon |
| `PROOFHOUND_BROWSER_PATH` | Chromium/Chrome/Edge executable |
| `PROOFHOUND_BROWSER_HEADED=1` | Launch browser headed (default headless) |
| `TOKENROUTER_API_KEY` | Optional live TokenRouter test only (not used by the app at runtime) |
