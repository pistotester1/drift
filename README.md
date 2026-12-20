# DRIFT

**Proof over noise.** DRIFT is a unified, local-first AI penetration testing and bug-hunting platform: a multi-agent assessment team on the [Pi](https://github.com/badlogic/pi-mono) harness, independent fresh-context verification, an automatically built attack-surface graph, durable project memory, evidence integrity checks, retests, professional reports, and a complete terminal + web control plane.

**Version 2.0.0** · Apache-2.0 · Node.js ≥ 22.19 · Linux / Windows / macOS · built-in SQLite · no Docker, Temporal or external database required.

![DRIFT operations overview](docs/screenshots/01-overview-empty.png)

> **Authorization first.** Use DRIFT only on systems you own or have explicit written permission to test. Every task requires an authorization attestation; scope is enforced server-side on every agent action; state-changing actions pause for operator approval unless pre-approved; nothing is ever submitted to external bug-bounty platforms.

---

## Why DRIFT

Most AI security tools optimize for finding volume. DRIFT is built around a different standard: **a finding is only confirmed when a separate, fresh-context verifier reproduces it with new evidence.**

1. **Assessment lead** scopes the work, maintains a plan and project memory, and delegates focused workstreams to specialist Pi sessions (`drift_delegate`).
2. **Specialists** (recon, web, API, access control, injection, business logic) run as isolated Pi subprocesses in the same task scope. They share memory, plan and assets, save evidence-backed candidates tagged `specialist:<name>`, and return a structured summary to the lead.
3. **Independent verifier** is a fresh Pi session with a fresh browser profile. It receives candidate claims as untrusted input and must capture **fresh verifier-owned evidence** — original assessment traffic cannot be cited as proof.
4. **Retest agent** re-tests findings after remediation in a fresh session and records `fixed`, `still_present`, `partial` or `inconclusive` with fresh evidence and a side-by-side comparison.
5. **Falsified candidates stay visible** in the report appendix. Duplicate fingerprints and similar findings are linked automatically but never silently dropped.
6. **Evidence integrity** can be verified on demand: SHA-256 hashes for traffic captures, artifacts, screenshots and notes are checked against recorded hashes, exposing tampering or corruption.

---

## What is in DRIFT v2

### Multi-agent assessment & intelligence
- **Lead → specialist delegation** via `drift_delegate`, with six specialist presets: recon, web, API, access control (IDOR/BOLA/BFLA), injection, business logic. Specialists cannot delegate recursively, submit verdicts or finish assessments. Session tokens are random, stored only as SHA-256 hashes, role-scoped and revoked when the process exits.
- **Durable project memory** (`knowledge_entries`, agent tool `drift_memory`): technologies, targets, endpoints, auth behavior, dead ends and verified findings are shared across tasks in a project. Verifier and retest prompts exclude candidate finding claims from injected memory to reduce anchoring.
- **Automatic attack-surface graph** (`assets`): domains, IPs, services, endpoints, parameters, technologies and certificates are ingested from targets, HTTP requests, recon actions and findings. Agents query it via `drift_assets`.
- **Engagement plan / coverage checklist** (`task_plan_items`, `drift_plan`): the lead and specialists add and complete workstreams; operators can curate the plan in the dashboard Plan tab or with `drift plan`.
- **Security playbooks** (8 built-in skills: recon, web, API, authz, injection, business logic, browser, verification) loaded on demand with `drift_skill`, with metadata exposed in the UI and CLI.
- **Advanced recon toolkit**: HTTP gateway with traffic capture and cookie jars, real Chromium browser tools, DNS/TLS/scope-filtered port probes/subdomains/fingerprinting/robots/CORS/headers/methods/sensitive paths, plus v2 crawl, JavaScript analysis, OpenAPI/Swagger (JSON/YAML), GraphQL introspection, JWT analysis and baseline content discovery.
- **No shell, ever.** Pi launches with all built-in tools disabled (`--no-builtin-tools --no-extensions ... -e src/agent/extension.mjs`); only `drift_*` gateway tools are exposed, with per-role allowlists and server-side scope checks.

### Verification, retests & reporting
- **Four explicit verdicts**: `confirmed`, `potential`, `inconclusive`, `falsified` (plus pending while queued). Triage status is independent.
- **Gateway-enforced evidence ownership**: confirmed verdicts require fresh verifier-role traffic or artifacts; retests require fresh retest-role evidence.
- **Retests** are tasks sharing the same lifecycle, approval queue and event stream; attempts are numbered and compared to the original verification; only one active retest per finding.
- **Evidence integrity verification** via API, CLI (`drift findings integrity <id>`) and finding UI.
- **Reports** in Markdown, standalone printable HTML (with embedded screenshots, strict CSP and print styling), structured JSON, and **SARIF 2.1.0** (fingerprints, rules, verification properties; falsified candidates excluded). Reports are redacted and never submitted anywhere.
- **Duplicate detection** using normalized endpoint fingerprints and similar-finding candidates.

### Operations, integrations & UI
- **Carbon & Signal design system**: graphite surfaces, signal-lime accent, squared low-radius geometry, local Space Grotesk + JetBrains Mono fonts, dense tabular data, no fake controls, light/dark-safe print reports.
- **Command palette** (`⌘K` / `Ctrl+K`, or the sidebar trigger): search pages, projects, tasks and findings and jump immediately; keyboard navigable.
- **Live SSE synchronization**: tasks, findings, assets, knowledge, plans, integrations, approvals and reports update in real time from the same backend/database as the CLI.
- **New v2 workspace pages**: Attack surface, Memory & knowledge (full CRUD), Agents, Tools & skills (catalog, playbook reader, external binary detection), Integrations (signed webhook CRUD + test delivery), System health (DB integrity, harness, browser, providers, storage, memory, errors). Task detail adds a Plan tab; finding detail adds evidence integrity verification; reports include SARIF.
- **Notification webhooks**: JSON payloads for `task.completed`, `task.failed`, `approval.requested`, `finding.verified`, `retest.completed` and `webhook.test`, with optional HMAC-SHA256 signing (`X-DRIFT-Signature-256`), encrypted signing secrets, last-delivery status and zero impact on task execution.
- **System health** diagnostics: SQLite `PRAGMA quick_check`, Pi bundle/extension presence, provider configuration, browser availability, webhook failures, disk usage, memory and recent error events.
- **Terminal parity**: full Commander CLI + REPL for daemon, providers, projects/scope, tasks, findings (including integrity), retests, approvals, reports, settings, audit, assets, knowledge, plan, catalog, integrations, system health and JSON output.

### Platform
- **Pi first-class foundation**: one Pi RPC subprocess per agent run; persisted sessions support pause/restart → resume; verifier/retest always start fresh.
- **TokenRouter preferred provider**: preconfigured `https://api.tokenrouter.com/v1` with key validation, live model refresh, encrypted key storage and first-class dashboard setup. Also supports OpenAI-compatible, OpenAI, Anthropic, Google Gemini and OpenRouter, with per-role and per-task model selections.
- **Single-process architecture**: Node/TypeScript ESM + built-in `node:sqlite` + React/Vite dashboard served by the same HTTP server. Cross-platform daemon lifecycle works on Windows without Unix signals.

---

## Capability comparison matrix

A concise view of how DRIFT combines and improves on capabilities studied in ARTEX, Strix, Shannon, PentAGI, CAI and Pi. Reference projects were studied for architecture and ideas only — **no source code was copied**; Pi is the only reference project used as a runtime dependency (MIT). See [docs/FEATURE_MATRIX.md](docs/FEATURE_MATRIX.md) for the full matrix, licensing notes and clean-room mapping.

| Capability | DRIFT v2 | ARTEX | Strix | Shannon | PentAGI | CAI | Pi |
| --- | --- | --- | --- | --- | --- | --- | --- |
| Multi-agent orchestration | Lead + 6 on-demand specialists + verifier + retest | Specialized roles | Multi-agent graph | Fixed 5-phase pipeline | Broad agent teams | Configurable agents | Harness primitives only |
| Persistent memory / knowledge | Project-scoped knowledge with agent read/write + prompt digests | Partial | Partial | Limited | Knowledge graph | Agent memory patterns | Session files |
| Attack-surface asset graph | Auto-ingested domains/IPs/services/endpoints/params/tech | Evidence-focused | Coverage/output storage | Partial | Research/memory | Tool taxonomy | — |
| Engagement plan / coverage | Task checklist written by lead/specialists, curated by operator | Goals/proof gates | Coverage ledger | Phase pipeline | Task flows | Goal patterns | — |
| Hard server-side scope enforcement | Every HTTP/browser/recon action | Egress/scope gates | Sandbox-oriented | Scope config | Limited | Guardrails optional | None |
| Independent fresh-evidence verification | Mandatory verifier with evidence ownership rules | Proof-gated/model-attested | Agent-attested | Exploit-or-no-report, workflow context | Model-attested | Agent-attested | — |
| Retests with fresh evidence + comparison | Yes, first-class retest tasks | Retest ideas | Partial | No primary loop | No primary loop | No | — |
| Evidence integrity hashing | SHA-256 verification on demand | Strong hashed evidence | Output storage | Report artifacts | Partial | Partial | — |
| Browser automation | Real Chromium with scope-filtered routes + approvals | External/browser tooling | Container tools | — | Docker browser tools | Tool integrations | Optional tools |
| Recon v2 (crawl, JS, OpenAPI, GraphQL, JWT, content discovery) | Built-in, scope-enforced | Recon tools | Recon toolset | Source/recon pipeline | 20+ pentest tools | Broad tool taxonomy | — |
| Skills / playbooks | 8 built-in playbooks, on-demand loader | Prompt/goal library | Skills library | Methodology prompts | Prompt templates | Agent configs | User skills (disabled for safety) |
| SARIF 2.1.0 reporting | Yes, plus HTML/MD/JSON | Reports | Report/SARIF | Deterministic reports | Reporting | Reports | — |
| Webhook / integrations | HMAC-signed outbound webhooks + UI/CLI | Notifications | Notifications | Delivery UX | Integrations | API integrations | — |
| Local-first single process | Node + built-in SQLite, no Docker/DB server | Go+PG+Next+Docker | Docker/Python ecosystem | TS+Temporal+Docker | Go+PG+Docker | Python host tools | Node library |
| Terminal + web control parity | Full CLI/REPL + dashboard over one API/DB/SSE | Web-centric | TUI/web | CLI/CI launcher | Web/GraphQL | TUI/REPL/API | RPC/SDK |
| Built-in no-shell gateway | Yes (`drift_*` extension only) | No shell? container tools | Shell/sandbox tools | Sandbox tools | Docker tools | Host shell tooling | Provides bash command |
| Provider freedom | TokenRouter first-class + 5 other kinds | Multi-provider | LiteLLM-style | Claude-centric | Multi-provider | Multi-provider | Multi-provider |
| Command palette + premium dashboard | Yes | Web UI | Web UI/offline viewer | Launcher UX | Web UI | TUI | — |
| Native Windows support | Validated with win32 Node; cross-platform daemon | Linux/Docker | Docker/Linux | Docker | Docker | Linux | Cross-platform Node |

Full matrix and caveats: [docs/FEATURE_MATRIX.md](docs/FEATURE_MATRIX.md).

---

## Architecture at a glance

```
CLI / REPL ─┐                                   ┌─ SSE ─► Dashboard (React, Carbon & Signal)
            ├─► REST API ─► SQLite (node:sqlite) ┤
Dashboard ──┘        │                          └─ SSE
                     ▼
             Task Orchestrator
             lead · specialists · verifier · retest
                     │
         ┌───────────┴────────────┐
         ▼                        ▼
  Pi RPC child processes   Tool Gateway (internal)
  (one per run, scrubbed   scope engine · approvals · traffic capture
   env, no built-ins)      HTTP · browser · recon v2 · memory · plan
         │                 assets · skills · findings · verdicts
         └─── drift_* extension (HTTP + agent token) ───┘
                     │
        Knowledge · Assets · Plans · Webhooks · Reports (MD/HTML/JSON/SARIF)
```

Details: [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) · API: [docs/API.md](docs/API.md) · Security: [docs/SECURITY.md](docs/SECURITY.md).

---

## Quick start

**Requirements:** Node.js **22.19+** (22.23 recommended) and npm. Chromium, Chrome or Edge enables browser tools (optional). No database server, Docker or native compilation.

### Linux / macOS

```bash
npm install
npm run build
node bin/drift.js start        # background daemon + dashboard on http://127.0.0.1:4310
node bin/drift.js status
node bin/drift.js doctor
# optional global command:
npm link                       # then: drift status
```

### Windows (PowerShell / cmd)

```powershell
npm install
npm run build
node bin\drift.js start
node bin\drift.js status
# optional: npm link  ->  drift status
```

Open **http://127.0.0.1:4310**. Loopback dashboard sessions sign in automatically; the CLI reads `<dataDir>/api-token`. On Windows, background start uses `detached` + `windowsHide` and stop uses the authenticated shutdown endpoint.

### Configure TokenRouter

```bash
drift providers list
drift providers set-key <tokenrouter-provider-id>   # hidden prompt, or --key-stdin
drift providers test <tokenrouter-provider-id>      # validate key + refresh live models
drift settings set --assessment-model <model> --verifier-model <another-model> --verifier-thinking high
```

Or in the dashboard: **Providers → Edit / key → Test & refresh models**. Keys are encrypted at rest with AES-256-GCM and never returned by the API, written to logs, shown in the dashboard, or embedded in reports.

### First assessment

```bash
drift projects create "Acme Lab" --client "Acme"
drift tasks create \
  --project <prj_id> \
  --title "Web & API assessment" \
  --target https://staging.example.com \
  --target "domain api.example.com subdomains" \
  --authorized --authorization-note "Signed SOW #2026-14" \
  --profile full --start
drift tasks watch <tsk_id>
drift plan show <tsk_id>
drift assets summary --project <prj_id>
drift knowledge list --project <prj_id>
drift findings list --task <tsk_id>
drift findings integrity <fnd_id>
drift reports create --task <tsk_id> --format all
```

The same actions — and everything else — are available in the dashboard, synchronized immediately.

---

## Dashboard tour

| Overview & live activity | Task control, plan & live stream |
| --- | --- |
| ![Overview](docs/screenshots/01-overview-empty.png) | ![Task detail](docs/screenshots/05-task-completed.png) |
| **Findings & independent verification** | **Evidence, retests & integrity** |
| ![Findings](docs/screenshots/14-findings.png) | ![Finding detail](docs/screenshots/22-finding-integrity.png) |
| **Attack surface graph** | **Memory & knowledge** |
| ![Attack surface](docs/screenshots/15-attack-surface.png) | ![Knowledge](docs/screenshots/16-memory-knowledge.png) |
| **Agents & specialists** | **Tools, playbooks & binaries** |
| ![Agents](docs/screenshots/17-agents.png) | ![Tools & skills](docs/screenshots/18-tools-skills.png) |
| **Integrations & signed webhooks** | **System health** |
| ![Integrations](docs/screenshots/19-integrations.png) | ![System health](docs/screenshots/20-system-health.png) |

More screenshots (projects, providers, reports, approvals, settings, audit, task plan, command palette) are in [docs/screenshots/](docs/screenshots). All screenshots are captured by the Playwright E2E suite against the real dashboard, real server, real Pi agent processes and a local authorized test lab (with a deterministic mock LLM endpoint).

---

## Terminal ↔ dashboard parity

Both interfaces are first-class clients of the same REST API, SQLite database and SSE event stream. There is no offline dashboard cache and no terminal-only state.

| Area | Terminal | Dashboard |
| --- | --- | --- |
| Tasks | `tasks create/start/pause/resume/stop/cancel/restart/delete/watch/logs` | Task creation form, task hero controls, live Activity stream, traffic drawer, artifacts |
| Plans | `plan show/add/update/delete` | Task → Plan tab: add, check off, change status, delete, counts/progress |
| Findings | `findings list/show/update/delete/evidence/retest` | Findings list + detail, triage, duplicates, manual override, retest controls |
| Evidence integrity | `findings integrity <id>` | Finding → Evidence → **Verify integrity** |
| Retests | `retests list/show/pause/resume/stop/cancel`, `findings retest` | Finding detail retest launch, pause/resume/stop/cancel, comparisons |
| Reports | `reports create/download/show/delete` (incl. `--format sarif`) | Reports page generator (4 formats), view/download/delete |
| Projects & scope | `projects …`, `projects scope …` | Projects list/detail, scope library editor |
| Providers | `providers list/add/update/test/set-key/models/default/delete` | Providers page add/edit/test/refresh/default/delete |
| Agents/config | `agents`, `settings show/set` | Agents page, Settings page |
| Assets / memory | `assets summary/list/remove`, `knowledge list/add/update/delete` | Attack surface page, Memory & knowledge page |
| Tools & skills | `tools`, `skills`, `skills show <name>` | Tools & skills page with playbook reader and binary probe |
| Integrations | `integrations list/add/update/remove/test/enable/disable` | Integrations page CRUD, toggle, test delivery |
| Health / audit | `system health`, `doctor`, `audit` | System health page, Audit log page |
| Approvals | `approvals list/approve/deny` | Approvals page + inline task approval cards with sidebar badge |

Complete CLI reference: [docs/CLI.md](docs/CLI.md) · User guide: [docs/USER_GUIDE.md](docs/USER_GUIDE.md).

---

## Security posture

- **Explicit authorization attestation** is mandatory on every task; retests inherit it with a documented note.
- **Scope engine** validates URL/domain/IP/CIDR and ports on every HTTP hop, browser request/subresource/redirect, DNS/port probe and recon action. Out-of-scope redirects are never followed.
- **Approval gate** pauses state-changing HTTP methods and browser click/press/evaluate_js unless the task pre-approves them; pending approvals are denied on pause/cancel/restart/timeout.
- **Agent isolation**: scrubbed environment, no shell, only `drift_*` extension tools; session tokens hashed and role-bound; per-task locks serialize tool calls.
- **Verification independence**: fresh Pi process/session/browser profile for each verifier and retest run; candidate claims are untrusted; fresh evidence ownership enforced server-side.
- **Secrets**: provider keys and webhook signing secrets encrypted with AES-256-GCM; never returned by public APIs; redacted from traffic headers, logs, events and reports.
- **Evidence integrity**: SHA-256 recorded for every evidence item; `findings integrity` / UI verification detects tampering.
- **Local by default**: binds `127.0.0.1`, validates Host and Origin, CSRF header for cookie-auth mutations, strict CSP, path-contained static/evidence/report serving, no telemetry, no external report submission.

Full threat model, limitations and operational guidance: [docs/SECURITY.md](docs/SECURITY.md).

---

## Testing

```bash
npm run typecheck
npm run test:unit
npm run test:core       # API, gateway, browser, real Pi E2E, lifecycle, CLI, v2 capabilities
npm run test:dashboard  # Playwright E2E (incl. v2 pages, command palette, responsive)
npm test                # build + full Linux suite
npm run test:wine       # optional Windows Node under Wine (env required)
```

The suite covers unit, integration, security, API, real-Pi agent E2E (normal + multi-agent delegation), lifecycle (pause/restart/resume/cancel/stop/retest/max-turn), browser tools, CLI/REPL, v2 capabilities (catalog, recon v2, assets, knowledge/plan, evidence integrity, SARIF, webhooks, health), dashboard E2E with zero browser errors, and an optional live TokenRouter check. See [docs/TESTING.md](docs/TESTING.md) and the latest [docs/TEST_REPORT.md](docs/TEST_REPORT.md), plus [docs/WINDOWS_TESTING.md](docs/WINDOWS_TESTING.md).

---

## Repository docs

- [Architecture](docs/ARCHITECTURE.md) — components, schema, orchestration, gateway, UI, CLI
- [Feature comparison matrix](docs/FEATURE_MATRIX.md) — capability-by-capability comparison and clean-room mapping
- [CLI reference](docs/CLI.md) — every command, flag, REPL shortcut and environment variable
- [User guide](docs/USER_GUIDE.md) — end-to-end engagement walkthrough
- [Security model](docs/SECURITY.md) — controls, isolation, limitations
- [API reference](docs/API.md) — REST, SSE and internal agent gateway
- [Testing guide](docs/TESTING.md) · [Test report](docs/TEST_REPORT.md) · [Windows testing](docs/WINDOWS_TESTING.md)
- [Development log](docs/DEVLOG.md) · [Research summary](docs/RESEARCH_SUMMARY.md) · [Third-party notices](THIRD_PARTY_NOTICES.md)
- [CI example](docs/ci-example.yml) — GitHub Actions for Ubuntu + Windows (moved from `.github/workflows` because the publishing token lacked `workflow` scope; copy it to `.github/workflows/ci.yml` to enable)

---

## License & notices

DRIFT source code is licensed under **Apache-2.0** (see [LICENSE](LICENSE)). Runtime dependency Pi is MIT; other dependencies are MIT/ISC/Apache-2.0. Local dashboard fonts Space Grotesk and JetBrains Mono are licensed under the SIL Open Font License 1.1. Reference projects were studied for ideas only; no code was copied. See [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).
