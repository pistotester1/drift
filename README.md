# DRIFT

**Proof over noise.** DRIFT is a unified, local-first AI penetration testing and bug-hunting platform: a multi-agent assessment team on the [Pi](https://github.com/badlogic/pi-mono) harness, deterministic controlled vulnerability tests, advanced parser-based recon, confined external tool adapters, independent fresh-evidence verification, mandatory automatic pre-promotion retesting, a deterministic quality gate, dual versioned prompt system, persistent exploration graph, conversational Chat-to-Hunt with structured program-policy discovery/enforcement, independent chain and impact/escalation analysis, signed hash-chained evidence manifests, an automatically built attack-surface graph, durable project memory, retests, professional reports, and a complete terminal + web control plane.

**Version 4.0.0** · Apache-2.0 · Node.js ≥ 22.19 · Linux / Windows / macOS · built-in SQLite · no Docker, Temporal or external database required.

![DRIFT operations overview](docs/screenshots/01-overview-empty.png)

> **Authorization first.** Use DRIFT only on systems you own or have explicit written permission to test. Every task requires an authorization attestation; scope is enforced server-side on every agent action; state-changing actions pause for operator approval unless pre-approved; nothing is ever submitted to external bug-bounty platforms.

---

## Why DRIFT

Most AI security tools optimize for finding volume. DRIFT is built around a different standard: **a finding is only confirmed when a separate, fresh-context verifier reproduces it with new evidence.**

1. **Assessment lead** scopes the work, maintains a plan and project memory, and delegates focused workstreams to specialist Pi sessions (`drift_delegate`).
2. **Specialists** (recon, web, API, auth, access control, injection, business logic, review) run as isolated Pi subprocesses in the same task scope with separate browser profiles. They share memory, plan and assets, save evidence-backed candidates tagged `specialist:<name>`, and return a structured summary to the lead.
3. **Independent verifier** is a fresh Pi session with a fresh browser profile, bound to the assigned finding. It receives candidate claims as untrusted input, must capture **fresh verifier-owned evidence from its own session/run**, and for `confirmed` must record a negative control, realistic impact assessment, `security_relevant=true` and `reproduced!=false`. Verdicts are single-shot.
4. **Retest agent** re-tests findings after remediation in a fresh session and records `fixed`, `still_present`, `partial` or `inconclusive` with fresh evidence and a side-by-side comparison.
5. **Falsified candidates stay visible** in the report appendix. Duplicate fingerprints and similar findings are linked automatically but never silently dropped.
6. **Evidence integrity** can be verified on demand: SHA-256 hashes for traffic captures, artifacts, screenshots and notes expose tampering, and signed hash-chained evidence manifests snapshot a task's findings/evidence/traffic/artifacts for later live verification and external anchoring.

---


## What is new in DRIFT v4

- **Dual prompt system + traceability:** a shared global core prompt composed dynamically with **17 versioned specialist role prompts** (`lead`, `planner`, `recon`, `web`, `api`, `auth`, `authz`, `business_logic`, `injection`, `browser`, `validator`, `verifier`, `retester`, `chain_analyst`, `impact_escalation`, `reviewer`, `reporter`) plus live engagement context (target profile, phase, coverage gaps, exploration frontier, existing findings, plan, memory, policy, selected playbooks, model capabilities). Every rendered prompt is versioned, hashed and persisted per run (`prompt_versions`) and inspectable in the dashboard/API/CLI. Verifier/retester prompts exclude prior candidate claims; chain/impact subject specialists operate only on promoted findings.
- **Strict promoted-findings lifecycle:** candidate → independent fresh-session/fresh-evidence verifier → mandatory fresh-session **automatic pre-promotion retest** → deterministic **quality gate** (verification fields, negative control, impact, machine evidence + hashes, scope, policy eligibility, duplicate freedom, report completeness, weak/hygiene rejection, CWE/CVSS consistency) → **promoted**. Only promoted findings appear in the main Findings list, counts, reports and impact/chain inputs. Candidates, potential/inconclusive/falsified, duplicates and policy-ineligible items stay in the internal **Candidate verification queue** (`/candidates`, `drift candidates`, `/api/candidates`).
- **Specialized agent fleet (14 presets):** planner, recon, web, api, auth, authz, business-logic, injection, browser, validator, chain-analyst, impact-escalation, review, reporter. **26 structured methodology playbooks** (every playbook documents purpose, when-to-use, knowledge, recon, preconditions, methodology, test cases, positive/negative controls, evidence, false positives, impact, validation, retesting, tools, related playbooks and completion criteria) with dynamic role/recon/signal-aware recommendations and multi-playbook loading.
- **Persistent exploration graph & autonomous planning:** `drift_planner` + `exploration_nodes`/`edges` + collaboration messages (`drift_collab`). The planner seeds hypotheses from coverage gaps/high-value assets, prioritizes a frontier, and autonomous tasks dispatch up to two bounded specialist hypotheses before verification. Guided mode remains the default for manual task creation; Chat hunts default to autonomous.
- **Chat-to-Hunt conversational workspace:** persistent conversation history/memory, natural-language policy-aware hunt creation, official policy discovery (public-only safe fetch of `security.txt`, linked policy pages and bounded platform pages; never infers authorization from DNS/public accessibility), explicit authorization/scope requests when no verified policy exists, structured policy parsing and server-side enforcement, project/task creation, steering focus, pause/resume/continue/stop/cancel/restart, finding retests, chain checks and status summaries. CLI parity: `drift chat ...`.
- **Policy & scope intelligence:** manual operator policies are authoritative; discovered policies are parsed conservatively into included/excluded assets, categories, ports, paths, restrictions, rate/auth/reporting requirements and safe-harbor flags. Unrelated assets injected by target content are ignored so target content cannot expand scope; policy exclusions override task scope in `ScopeEngine`; policy eligibility gates promotion.
- **Chain analysis & impact/escalation engines:** independently verified multi-step chains (`drift_chain`/`drift_submit_chain`, fresh chain-analyst sessions, combined-impact requirement, honest rejection/inconclusive, never fabricated) and controlled impact/escalation assessments for promoted findings (`drift_impact`/`drift_submit_impact`; demonstrated vs not_demonstrated/inconclusive/blocked, advisory severity only, never inflates finding severity for hypothetical escalation).
- **Validator triage, artifact/chain/impact transparency & v4 dashboard:** Chat workspace, Candidate verification queue, Chains, Impact assessments, Policies & scope, Prompt system, Benchmarks pages; task tabs for Candidates/Exploration/Chains/Impacts/Prompts/Coverage dimensions; expanded Settings for all 8 model-routed roles, autonomy, and new CLI/API surfaces.
- **Expanded, honest v4 benchmarks:** **18 classes / 36 scenarios** (v3 12 classes + tenant isolation, mass assignment, JWT trust, cache poisoning, HPP, prototype pollution, each with matched negative control) plus full lifecycle assurance (verification, automatic retest, fixed-vuln blocking, quality gate, candidate queue separation, chain/impact/policy/prompt-injection resistance), separate deterministic vs scripted mock-LLM vs optional live-LLM status, Wilson confidence intervals and limitations. See [docs/BENCHMARK_V4.md](docs/BENCHMARK_V4.md). Live LLM end-to-end is not claimed when no provider key is present.

## What is in DRIFT (v3 foundation + v4 additions)

### Hunting engine, recon & external adapters (v3)
- **Controlled differential test engine** (`drift_test`): `diff`, `xss_scan`, `sqli_scan`, `nosqli_scan`, `ssti_scan`, `command_injection`, `path_traversal`, `open_redirect`, `cors`, `host_header`, `cache_probe`, `hpp`, `prototype_pollution`, `ssrf_probe` (harmless loopback callback or authorized callback URL), `authz_matrix` (identity comparison using status/body/JSON/sensitive-field signals), `workflow` and `race`. Returns candidate/negative observations with baseline controls, evidence traffic IDs and coverage cells. State-changing actions require approval unless pre-approved.
- **Advanced recon**: HTML parser-based crawling (forms, inputs, links, scripts, source maps), acorn AST JavaScript analysis (endpoints, methods, parameters, GraphQL ops, secrets redacted, source-map analysis), pinned TLS chain/hostname checks, DNS SPF/DMARC + classified answers, subdomain wildcard/CNAME takeover leads, richer OpenAPI/GraphQL/JWT, expanded content discovery with soft-404 control, plus `parameters`, `auth_surface`, `api_inventory` and playbook precheck actions.
- **Confined external tool adapters** (`drift_tool`, operator API/CLI): `nuclei`, `httpx`, `subfinder`, `katana`, `naabu`, `dnsx`, `ffuf`, `semgrep`, `zap`. Fixed argv/no shell, input key allowlists, explicit binary paths, per-run workspace, run-scoped env, process-tree timeout/cancellation, bounded stdout/stderr, raw output artifact, execution ledger, scope pre/post-filtering of observations/assets/result rows, coverage cells and events. External matches are leads only. See [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md) for upstream licenses.
- **Coverage ledger** (`drift_coverage` + API/CLI/UI): cells keyed by endpoint/method/vuln class/identity/status/result/evidence; summary, per-class counts and gap detection; finish gate requires non-empty coverage and explicit unresolved notes for open plan items.
- **Resource governor**: per-task request quota, per-host quota, concurrency queue with abort, token-bucket rate limit, response/decompression size caps, tool-call and external-tool-run budgets, configurable in Settings/CLI/API; stats exposed in health.
- **Network security**: DNS resolution with TTL cache and IP pinning (no re-resolution after scope check), private/loopback/link-local/metadata/reserved IPv4+IPv6 blocking (mapped/NAT64 included), explicit IP/CIDR scope required for local labs, pinned TLS verification by default, decompression/wall-clock bounds, cookie origin isolation and cross-origin redirect credential stripping / state-changing redirect block.
- **Browser egress proxy**: every Chromium context routes through a local HTTP/CONNECT/upgrade proxy enforcing scope against pinned IPs, blocking service-worker script requests, recording provenance traffic and capping tunnel bytes; per-full-role isolated browser profiles; sandbox-first launch with recorded fallback flag.
- **Signed evidence manifests**: HMAC-SHA256 + SHA-256 hash chain over finding/evidence/traffic/artifact snapshots, with chain/signature/digest/live verification via API, CLI (`drift evidence ...`) and dashboard.
- **Execution ledger, coverage, tool ledger & cost accounting**: `task_runs`, `test_coverage`, `tool_executions`, `evidence_manifests` tables; per-run tokens/cache/cost/costBasis (`reported`/`estimated`/`free`/`unknown`), interrupted-run recovery, agent message redaction, provider pricing/free/endpoint parsing and a live model probe (`providers probe` / Providers UI) for streaming, tool calling, structured JSON, reasoning parameter, retries/timeout and usage extraction.

### Multi-agent assessment & intelligence
- **Lead → specialist delegation** via `drift_delegate`, with 14 specialist presets (v4: planner, recon, web, API, auth, authz, business logic, injection, browser, validator, chain-analyst, impact-escalation, review, reporter). Specialists cannot delegate recursively, submit verdicts or finish assessments. Session tokens are random, stored only as SHA-256 hashes, role-scoped and revoked when the process exits.
- **Durable project memory** (`knowledge_entries`, agent tool `drift_memory`): technologies, targets, endpoints, auth behavior, dead ends and verified findings are shared across tasks in a project. Verifier and retest prompts exclude candidate finding claims from injected memory to reduce anchoring.
- **Automatic attack-surface graph** (`assets` + `asset_edges`): domains, IPs, services, endpoints, parameters, technologies and certificates are ingested from targets, HTTP requests, recon actions, findings and adapters; relationships (`loads-script`, `form-submits-to`, `links-to`, `references-endpoint`, `exposes-endpoint`, `accepts-parameter`) are recorded and exposed via API/CLI. Agents query it via `drift_assets`.
- **Engagement plan / coverage checklist** (`task_plan_items`, `drift_plan`): the lead and specialists add and complete workstreams; operators can curate the plan in the dashboard Plan tab or with `drift plan`.
- **Security playbooks** (26 built-in structured playbooks covering web/API/auth/authz/business logic/injection/browser/chains/impact/reporting/technology stacks) loaded on demand or recommended by `drift_skill`, with metadata exposed in the UI and CLI.
- **Advanced recon toolkit**: HTTP gateway with traffic capture and cookie jars, real Chromium browser tools, DNS/TLS/scope-filtered port probes/subdomains/fingerprinting/robots/CORS/headers/methods/sensitive paths, plus v2 crawl, JavaScript analysis, OpenAPI/Swagger (JSON/YAML), GraphQL introspection, JWT analysis and baseline content discovery.
- **No shell, ever.** Pi launches with all built-in tools disabled (`--no-builtin-tools --no-extensions ... -e src/agent/extension.mjs`); only `drift_*` gateway tools are exposed, with per-role allowlists and server-side scope checks.

### Verification, retests & reporting
- **Four explicit verdicts**: `confirmed`, `potential`, `inconclusive`, `falsified` (plus pending while queued). Triage status is independent. Non-inconclusive verdicts require fresh evidence from the bound verifier session/run; `confirmed` additionally requires negative control, impact assessment, security relevance, reproduction and medium/high confidence.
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
- **Terminal parity**: full Commander CLI + REPL for daemon, providers (including `probe`), projects/scope, tasks (including `runs`, `tools`, `coverage`, `traffic`, `artifacts`, `tool`, `test`), findings (including integrity), retests, approvals, reports, evidence manifests, adapters, settings (including resource limits), audit, assets (including `edges`), knowledge, plan, catalog, integrations, system health and JSON output.

### Platform
- **Pi first-class foundation**: one Pi RPC subprocess per agent run; persisted sessions support pause/restart → resume; verifier/retest always start fresh.
- **TokenRouter preferred provider**: preconfigured `https://api.tokenrouter.com/v1` with key validation, live model refresh, encrypted key storage and first-class dashboard setup. Also supports OpenAI-compatible, OpenAI, Anthropic, Google Gemini and OpenRouter, with per-role and per-task model selections.
- **Single-process architecture**: Node/TypeScript ESM + built-in `node:sqlite` + React/Vite dashboard served by the same HTTP server. Cross-platform daemon lifecycle works on Windows without Unix signals.

---

## Capability comparison matrix

A concise view of how DRIFT combines and improves on capabilities studied in ARTEX, Strix, Shannon, PentAGI, CAI and Pi. Reference projects were studied for architecture and ideas only — **no source code was copied**; Pi is the only reference project used as a runtime dependency (MIT). See [docs/FEATURE_MATRIX.md](docs/FEATURE_MATRIX.md) for the full matrix, licensing notes and clean-room mapping.

| Capability | DRIFT v2 | ARTEX | Strix | Shannon | PentAGI | CAI | Pi |
| --- | --- | --- | --- | --- | --- | --- | --- |
| Multi-agent orchestration | Lead + 14 on-demand specialists + verifier + retester/auto-retester + planner/validator/chain/impact/reporter stages (17 versioned prompt roles) | Specialized roles | Multi-agent graph | Fixed 5-phase pipeline | Broad agent teams | Configurable agents | Harness primitives only |
| Persistent memory / knowledge | Project-scoped knowledge with agent read/write + prompt digests | Partial | Partial | Limited | Knowledge graph | Agent memory patterns | Session files |
| Attack-surface asset graph | Auto-ingested domains/IPs/services/endpoints/params/tech | Evidence-focused | Coverage/output storage | Partial | Research/memory | Tool taxonomy | — |
| Engagement plan / coverage | Task checklist written by lead/specialists, curated by operator | Goals/proof gates | Coverage ledger | Phase pipeline | Task flows | Goal patterns | — |
| Hard server-side scope enforcement | Every HTTP/browser/recon/adapter action, DNS-pinned, private-address blocking | Egress/scope gates | Sandbox-oriented | Scope config | Limited | Guardrails optional | None |
| Independent fresh-evidence verification | Mandatory verifier, session-bound fresh evidence, negative controls, single-shot | Proof-gated/model-attested | Agent-attested | Exploit-or-no-report, workflow context | Model-attested | Agent-attested | — |
| Retests with fresh evidence + comparison | Yes, first-class retest tasks | Retest ideas | Partial | No primary loop | No primary loop | No | — |
| Evidence integrity hashing | SHA-256 per item + signed hash-chained manifests + live verification | Strong hashed evidence | Output storage | Report artifacts | Partial | Partial | — |
| Browser automation | Real Chromium + scope-enforcing HTTP/CONNECT/WS proxy + per-role profiles + approvals | External/browser tooling | Container tools | — | Docker browser tools | Tool integrations | Optional tools |
| Recon depth | HTML parser crawl + acorn AST JS/source maps, OpenAPI, GraphQL, JWT, auth surface, API inventory, parameters, content discovery | Recon tools | Recon toolset | Source/recon pipeline | 20+ pentest tools | Broad tool taxonomy | — |
| Skills / playbooks | 26 structured playbooks, dynamic recommendation, multi-load | Prompt/goal library | Skills library | Methodology prompts | Prompt templates | Agent configs | User skills (disabled for safety) |
| SARIF 2.1.0 reporting | Yes, plus HTML/MD/JSON | Reports | Report/SARIF | Deterministic reports | Reporting | Reports | — |
| Webhook / integrations | HMAC-signed outbound webhooks + UI/CLI | Notifications | Notifications | Delivery UX | Integrations | API integrations | — |
| Local-first single process | Node + built-in SQLite, no Docker/DB server | Go+PG+Next+Docker | Docker/Python ecosystem | TS+Temporal+Docker | Go+PG+Docker | Python host tools | Node library |
| Terminal + web control parity | Full CLI/REPL + dashboard over one API/DB/SSE incl. coverage/runs/manifests/limits/probe | Web-centric | TUI/web | CLI/CI launcher | Web/GraphQL | TUI/REPL/API | RPC/SDK |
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
drift providers probe <tokenrouter-provider-id>     # live chat/stream/tools/JSON/reasoning/usage probe
drift settings set --assessment-model <model> --verifier-model <another-model> --verifier-thinking high
```

Or in the dashboard: **Providers → Edit / key → Test & refresh models → Probe model**. Keys are encrypted at rest with AES-256-GCM and never returned by the API, written to logs, shown in the dashboard, or embedded in reports.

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
drift findings list --task <tsk_id>          # promoted reportable findings only
drift candidates list --task <tsk_id>       # internal verification queue
drift findings integrity <fnd_id>
drift chains list && drift impacts list
drift chat new --title "Acme hunt" && drift chat send <cnv_id> "Start hunting on https://staging.example.com"
drift policies add --target staging.example.com --text "In scope: staging.example.com"
drift tasks coverage <tsk_id>
drift evidence create <tsk_id> && drift evidence verify <manifest_id> --live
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

| **Chat workspace (Chat-to-Hunt)** | **Candidate verification queue** |
| ![Chat](docs/screenshots/25-chat-engaged.png) | ![Candidates](docs/screenshots/26-candidates-queue.png) |
| **Chains & independent verification** | **Impact & escalation assessments** |
| ![Chains](docs/screenshots/27-chains.png) | ![Impacts](docs/screenshots/28-impacts.png) |
| **Policy & scope intelligence** | **Prompt system & traceability** |
| ![Policies](docs/screenshots/29-policies.png) | ![Prompts](docs/screenshots/30-prompts.png) |
| **Honest v4 benchmarks** | **Task v4 tabs (candidates/exploration/chains/impacts/prompts/coverage)** |
| ![Benchmarks](docs/screenshots/31-benchmarks.png) | ![Task v4](docs/screenshots/32-task-v4-tabs.png) |

More screenshots (projects, providers, reports, approvals, settings, audit, task plan, command palette) are in [docs/screenshots/](docs/screenshots). All screenshots are captured by the Playwright E2E suite against the real dashboard, real server, real Pi agent processes and a local authorized test lab (with a deterministic mock LLM endpoint).

---

## Terminal ↔ dashboard parity

Both interfaces are first-class clients of the same REST API, SQLite database and SSE event stream. There is no offline dashboard cache and no terminal-only state.

| Area | Terminal | Dashboard |
| --- | --- | --- |
| Tasks | `tasks create/start/pause/resume/stop/cancel/restart/delete/watch/logs/runs/tools/coverage/traffic/artifacts/tool/test` | Task creation form, hero controls, live Activity stream, Coverage and Runs & tools tabs, traffic drawer, artifacts, manifests |
| Plans | `plan show/add/update/delete` | Task → Plan tab: add, check off, change status, delete, counts/progress |
| Findings | `findings list/show/update/delete/evidence/retest` | Findings list + detail, triage, duplicates, manual override, retest controls |
| Evidence integrity | `findings integrity <id>`, `evidence list/create/show/verify` | Finding → Evidence → **Verify integrity**; Task → Runs & tools → manifests |
| Resource limits | `settings set --max-requests-per-task …` etc. | Settings → Resource limits card |
| External adapters | `adapters list/run`, `tools` | Tools & skills catalog; `drift_tool` by agents |
| Retests | `retests list/show/pause/resume/stop/cancel`, `findings retest` | Finding detail retest launch, pause/resume/stop/cancel, comparisons |
| Reports | `reports create/download/show/delete` (incl. `--format sarif`) | Reports page generator (4 formats), view/download/delete |
| Projects & scope | `projects …`, `projects scope …` | Projects list/detail, scope library editor |
| Providers | `providers list/add/update/test/probe/set-key/models/default/delete` | Providers page add/edit/test/refresh/probe/default/delete |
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
- **Scope engine** validates URL/domain/IP/CIDR and ports on every HTTP hop, browser request/subresource/redirect/service-worker/WebSocket, DNS/port probe, recon action and external adapter, resolves DNS with TTL caching and pins connections to validated public IPs; private/reserved ranges are blocked unless explicitly scoped. Out-of-scope redirects are never followed and credentials never cross origins.
- **Approval gate** pauses state-changing HTTP methods, browser click/press/evaluate_js and state-changing test/adapters unless the task pre-approves them; approvals are atomically decided (single winner), abortable, risk-scored, and pending requests are denied on pause/cancel/restart/timeout.
- **Agent isolation**: scrubbed environment, no shell, only `drift_*` extension tools; session tokens hashed and role-bound; per-task locks serialize tool calls.
- **Verification independence**: fresh Pi process/session/browser profile for each verifier and retest run; candidate claims are untrusted; fresh evidence ownership enforced server-side.
- **Secrets**: provider keys and webhook signing secrets encrypted with AES-256-GCM; never returned by public APIs; redacted from traffic headers, logs, events and reports.
- **Evidence integrity**: SHA-256 recorded for every evidence item; `findings integrity` verifies live content; signed hash-chained manifests (`drift evidence`) detect DB/file tampering; findings require machine-verifiable evidence; verifier verdicts require fresh session-bound evidence and explicit negative controls/impact.
- **Resource governor**: per-task request/host/rate/concurrency/tool/external budgets plus raw/decompressed size and wall-clock caps; settings validated server-side.
- **Local by default**: binds `127.0.0.1`, validates Host and Origin, CSRF header for cookie-auth mutations, strict CSP, path-contained static/evidence/report serving, no telemetry, no external report submission.

Full threat model, limitations and operational guidance: [docs/SECURITY.md](docs/SECURITY.md).

---

## Testing

```bash
npm run typecheck
npm run test:unit
npm run test:core       # API, gateway, browser, real Pi E2E, lifecycle, CLI, v2/v3 capabilities
npm run typecheck       # server + web TypeScript
npm run test:dashboard  # Playwright E2E (v1/v2/v3/v4 flows incl. Chat, candidates, chains, impacts, policies, prompts, benchmarks)
node scripts/benchmark-v4.mjs --repeats 3 --out docs/BENCHMARK_V4.json  # measurable v4 benchmark (deterministic/mock/live separated)
npm test                # build + full Linux suite
npm run test:wine       # optional Windows Node under Wine (env required)
```

The suite covers unit, integration, security, API, real-Pi agent E2E (normal + multi-agent delegation), lifecycle (pause/restart/resume/cancel/stop/retest/max-turn), browser tools, CLI/REPL, v2 capabilities, dashboard E2E with zero browser errors, v3 security/engine/adapters/browser/API/CLI/benchmark suites, **v4 prompt/playbook, lifecycle/quality-gate, policy/chat, planner/chain/impact, model-routing, CLI, dashboard and benchmark suites**, and an optional live TokenRouter probe check (`TOKENROUTER_API_KEY`). See [docs/TESTING.md](docs/TESTING.md), [docs/TEST_REPORT.md](docs/TEST_REPORT.md) and [docs/WINDOWS_TESTING.md](docs/WINDOWS_TESTING.md).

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
- [CI workflow example](docs/ci-example.yml) — GitHub Actions for Ubuntu + Windows (typecheck, tests, benchmark, doctor). The ready workflow file is also at `.github/workflows/ci.yml` locally, but uploading `.github/workflows/*` is blocked by the current GitHub OAuth token lacking the `workflow` scope; see TEST_REPORT/Windows notes
- [v4 benchmark results](docs/BENCHMARK_V4.md) · [v4 audit](docs/AUDIT_V4.md) · [v4 research matrix](docs/V4_RESEARCH_MATRIX.md) · [v3 benchmark](docs/BENCHMARK_V3.md) · [v3 audit](docs/AUDIT_V3.md)

---

## License & notices

DRIFT source code is licensed under **Apache-2.0** (see [LICENSE](LICENSE)). Runtime dependency Pi is MIT; other dependencies are MIT/ISC/Apache-2.0. Local dashboard fonts Space Grotesk and JetBrains Mono are licensed under the SIL Open Font License 1.1. Reference projects were studied for ideas only; no code was copied. See [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).
