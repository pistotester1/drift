# DRIFT v4 — Feature Comparison & Capability Map

This document records how DRIFT v4 combines genuine capabilities identified during source-level study of ARTEX, Strix, Shannon, PentAGI, CAI and Pi, and where it deliberately improves on them. It is a product-capability comparison, not a benchmark. Status assessments reflect the public repositories as studied on 2026-12-20; see [docs/research/](research/) and [RESEARCH_SUMMARY.md](RESEARCH_SUMMARY.md) for file-cited analysis.

**Clean-room statement:** DRIFT is an original TypeScript implementation. No source code from ARTEX, Strix, Shannon, PentAGI or CAI was copied, adapted or vendored. Pi (`@earendil-works/pi-coding-agent`, MIT) is used unmodified as a runtime dependency; DRIFT's gateway extension, prompts, orchestrator, tools, data model, API, CLI and dashboard are original.


## v5 unified capability update

DRIFT v5 keeps the clean-room original TypeScript implementation and adds capabilities that close the v4 audit gaps without copying ARTEX/Strix code or prompts:

| Capability | v5 status |
|---|---|
| Continuous planning | Persistent goals/hypotheses/intents, expected-value scores + rationale, leases/heartbeats/stale recovery/retries, dedupe + closed-hypothesis reopen discipline, optional hybrid planner model, autonomous bounded parallel specialist dispatch, planner cycle ledger |
| Prompt/playbook system | Shared core v5 + 17 enhanced v5 role prompts; 38 structured playbooks; full-content token-budgeted retrieval with hashes/scores, unloaded lists, section trimming trace; cross-playbook bundles; load ledger; deterministic prompt evaluation rubric + A/B telemetry UI/API/CLI |
| Validation | Mandatory validator triage with concrete validation plan before verifier; deterministic evidence provenance/ownership/freshness/non-reuse/hash/controls/class-specific gate; mandatory auto-retest with deterministic validation; curated FP intelligence + human-confirmed discovered patterns mined across all tasks (pending/dismissed never influence prompts) |
| Chains/impact | Application/trust/asset/identity/flow relation graph; ranked multi-step paths up to 3 components with rationale/relations; complete-sequence fresh proof per step; multiple ranked impact hypotheses; demonstrated-only severity upgrade endpoint/tool |
| Chat-to-Hunt | Structured intent engine, multi-intent, entities, context resolution, task plans, specialist/playbook assignment, remaining-coverage explanation, conversation/target isolation, safe policy discovery/authorization preserved |
| Hunting | Fixed SQLi baseline/error/duplicate issues, structured NoSQL JSON, encoded XSS rejection, `mass_assignment`, `idor_scan`, `session_compare`/`tenant_compare` |
| External tools | Real nuclei/httpx/subfinder/katana/ffuf/semgrep installed and verified through confined adapters with scope proxy, artifacts and ledger |
| Benchmarks | 72 combined deterministic scenario cases (v4 36/18-class + v5 12 dev + 24 blind held-out/12 classes), v5 assurance, autonomous mock pipeline telemetry, real Juice Shop + real adapters, honest live/competitor status, Wilson CIs |
| Windows/migration/UI | Real Wine Windows Node runtime validation; v3/v4→v5 migration tests; Carbon & Signal UI additions for planner cycles/leases, prompt eval/loads, chain/impact ranking and demonstrated-only upgrade |

Honest comparison protocol/static matrix: [COMPARISON_V5.md](COMPARISON_V5.md). No invented ARTEX/Strix measurements.

## 1. Capability matrix

Legend: **●** first-class / strong; **◐** partial or adjacent; **○** not a primary capability; **—** not applicable.

| Dimension | DRIFT v2 | ARTEX | Strix | Shannon | PentAGI | CAI | Pi |
| --- | --- | --- | --- | --- | --- | --- | --- |
| Primary identity | Multi-agent pentest & bug-hunting platform with independent verification | Evidence-centric pentest platform | Autonomous AI hacker / multi-agent graph | Autonomous pentest workflow for web apps/APIs | Autonomous pentest AI system | Cybersecurity AI framework | Minimal agent harness / coding agent |
| Orchestration model | Lead + on-demand specialists + mandatory verifier + retest sessions | Role/specialist agents with proof gates | Multi-agent graph | Fixed 5-phase temporal workflow | Agent teams / flow tasks | Configurable single/multi agents | Single agent + RPC/session primitives |
| Specialist delegation | Lead calls `drift_delegate`; 6 scoped presets; serialized per task; cannot recurse | ◐ Role agents | ● Agent graph | ○ Fixed pipeline roles | ● Specialist/team agents | ◐ Agent configs | ○ No built-in orchestration |
| Lead engagement plan | ● Task plan table + `drift_plan` + dashboard Plan tab + CLI `plan` | ◐ Goals/proof gating | ◐ Coverage ledger | ◐ Phase pipeline | ◐ Task flows | ○ | ○ |
| Durable project memory | ● Cross-task knowledge per project, upsert keys, prompt digest, verifier excludes finding claims | ◐ Evidence/context store | ◐ Coverage/output storage | ◐ Artifacts between phases | ● Knowledge graph / memory | ◐ Agent memory patterns | ◐ Session JSONL persistence |
| Attack-surface graph | ● Auto-ingested 7 asset types (domain, IP, endpoint, parameter, service, technology, certificate) from traffic/recon/findings | ◐ Evidence records | ◐ Output/coverage store | ◐ Recon outputs | ○ Research/memory | ◐ Tool outputs | ○ |
| Scope enforcement | ● Server-side engine on HTTP/redirect, browser proxy (HTTP/CONNECT/WS/SW), DNS-pinned, private-address blocking, ports, recon and adapters | ● Egress proxy / scope gates | ◐ Sandbox/tool restrictions | ◐ Scope config | ◐ Limited documented scope controls | ◐ Optional guardrails | ○ Harness has none |
| Authorization attestation | ● Mandatory server-side on task creation; retests record inheritance | ◐ Policy gates | ○ | ◐ Engagement config | ○ | ○ | — |
| State-changing action approvals | ● Per-action pause + dashboard/CLI/API approve or deny; pre-approve option; timeout denial | ● Approval gates | ◐ Budget/approval controls | ○ | ○ | ◐ Guardrails optional | ○ |
| No-shell agent sandbox | ● Pi built-in tools disabled; only `drift_*` extension tools; scrubbed env | ◐ Container isolation | ◐ Container/sandbox tooling | ◐ Sandboxed tools | ◐ Docker tool sandbox | ○ Host shell tooling | ○ RPC exposes bash command |
| Independent verification | ● Fresh Pi session/profile bound to finding, fresh session/run evidence, negative control/impact/reproduction fields, single-shot verdicts | ◐ Proof-gated goals; model-attested | ◐ Agent-attested findings | ◐ "No exploit, no report" within workflow context | ◐ Model/agent-attested | ◐ Agent-attested | — |
| Verdict semantics | ● Confirmed / potential / inconclusive / falsified; falsified kept in appendix | ◐ Proof goals | ◐ Validation stages | ◐ Exploit gate | ○ | ○ | — |
| Retest loop | ● Retest tasks inherit scope; fresh evidence; numbered attempts; comparison; history in reports | ◐ Retest ideas | ◐ Partial | ○ | ○ | ○ | — |
| Evidence integrity | ● SHA-256 per item + signed hash-chained manifests with chain/signature/live verification | ● Strong hashed/immutable evidence snapshots | ◐ Artifact storage | ◐ Report artifacts | ◐ Partial | ◐ Partial | — |
| Duplicate detection | ● Normalized fingerprint + similar candidates; link/unlink; never auto-falsifies | ○ | ● Report dedupe | ◐ Partial | ○ | ○ | — |
| HTTP capture & traffic viewer | ● Redacted stored traffic, live tool output, cookie jars, replayable evidence, traffic drawer | ● Evidence captures | ◐ Tool output | ◐ Partial | ◐ Tool logs | ◐ Partial | ○ |
| Browser automation | ● Playwright-core per-role profiles, route + HTTP/CONNECT/WS egress proxy with pinned IPs, service-worker block, snapshots/forms/screenshots, approval-gated click/JS | ◐ External browser tools | ● Container browser tools | ○ | ● Docker browser tools | ◐ Tool integrations | ◐ Optional tools |
| Recon toolkit | ● Built-in DNS/TLS(pinned)/ports/subdomains/fingerprint/robots/CORS/headers/methods/sensitive paths + parser crawl, acorn AST JS/source maps, OpenAPI/GraphQL/JWT, parameters/auth_surface/api_inventory/content discovery | ● Broad recon | ● Broad recon tools | ◐ Recon pipeline | ● 20+ pentest tools | ● Broad taxonomy | ○ |
| Skills / playbooks | ● 8 built-in playbooks, `drift_skill` loader, role tags, UI reader, CLI `skills show` | ◐ Prompt/goal library | ● Skills library | ◐ Methodology prompts | ◐ Prompt templates | ◐ Agent configs | ◐ User skills (disabled in DRIFT) |
| Prompt-injection posture | ● Target output treated as untrusted in all prompts; scope/approval enforced outside model | ◐ Hardening | ◐ Partial | ◐ Partial | ◐ Partial | ◐ Guardrail tests | ○ |
| Provider breadth | ● TokenRouter first-class + OpenAI-compatible / OpenAI / Anthropic / Gemini / OpenRouter; per-role/per-task model selection | ● Multi-provider | ● LiteLLM-style | ◐ Claude-centric | ● Multi-provider | ● Multi-provider | ● Multiple APIs |
| TokenRouter support | ● Seeded provider, official base URL, key test, live model refresh, admin UI/CLI | ○ | ○ | ○ | ○ | ○ | ○ (generic) |
| Credential protection | ● AES-256-GCM at rest, key last-4 hint, env-only to child process, redaction across logs/traffic/reports | ◐ Secrets handling | ◐ Env/config | ◐ Env/config | ◐ Env/config | ◐ Env/config | ◐ Provider auth store |
| Reports | ● Markdown, printable HTML with strict CSP, JSON, SARIF 2.1.0; task or project rollup; redaction | ● Reports | ● Report + SARIF | ● Deterministic reports | ● Reports | ◐ Reports | ○ |
| Webhooks / notifications | ● HMAC-SHA256 signed outbound webhooks, encrypted secret, delivery status, UI/CLI CRUD | ○ | ◐ Notifications | ◐ Delivery UX | ◐ Integrations | ◐ API integrations | ○ |
| System health diagnostics | ● DB integrity, harness/extension, browser, providers, webhooks, storage, memory, recent errors | ◐ Health/ops | ○ | ○ | ◐ Monitoring | ○ | ○ |
| Terminal interface | ● Full CLI covering every operation + JSON + interactive REPL + watch/streaming | ◐ CLI | ◐ CLI/TUI | ● CLI/launcher | ◐ CLI | ● TUI/REPL/API | ● CLI/TUI |
| Dashboard / GUI | ● Carbon & Signal premium dark UI, 19 routes, command palette, SSE live updates, responsive, keyboard accessible | ● Next.js web UI | ● Web UI + offline viewer | ● Launcher/report UX | ● Web UI/GraphQL | ◐ TUI | ● Terminal TUI |
| Terminal ↔ GUI parity | ● One REST API/SQLite/SSE stream; all controls available in both | ◐ Web-centric | ◐ Different surfaces | ◐ CLI-first | ◐ Web-centric | ◐ Interface-dependent | — |
| Workflow durability | ● SQLite checkpoints + persisted Pi session + pause/resume + restart recovery | ● Postgres durable | ◐ Run storage | ● Temporal durable workflow | ● DB-backed | ◐ Partial | ◐ Session files |
| Deployment footprint | ● Single Node process + built-in SQLite; no Docker/DB server | ○ Go + Postgres + Next.js + Docker | ○ Python + containers | ○ TS + Temporal + Docker | ○ Go + Postgres + Docker | ○ Python + host tools | ● Node package |
| Cross-platform | ● Linux + Windows (win32 Node validation) + macOS paths | ◐ Docker/Linux | ◐ Docker/Linux | ◐ Docker | ◐ Docker | ◐ Linux | ● Node/POSIX/Windows |
| License | Apache-2.0 | AGPL-3.0 root (+ conflicting web MIT) | Apache-2.0 | AGPL-3.0-only | MIT core + EULA/AGPL exceptions | Split MIT + research-only | MIT |

## 2. What DRIFT adopted from each line of work

### ARTEX — evidence, gates and proof discipline
- **Adopted ideas:** evidence-bound findings, immutable/hashed evidence references, explicit scope and approval gates, budget controls, retest loops, audit trails, operator-facing task/settings parity.
- **DRIFT v2 implementation:** every evidence item stores a SHA-256 hash; `drift_save_finding` rejects missing/foreign evidence; `findings integrity`, UI **Verify integrity** and CLI re-hash traffic/artifacts/notes; approval queue + audit log + turn/time budgets; budget/stop/pause checkpoints; webhook notifications.
- **Improvement:** single Node process + SQLite instead of a multi-service stack; verification is an independent execution rather than a model-attested proof gate; falsified candidates are exposed rather than hidden.

### Strix — multi-agent graph, skills, dedupe and SARIF
- **Adopted ideas:** role-based multi-agent workstreams, skills/playbook library, coverage ledger, output storage, dedupe, structured/SARIF reporting, live activity streaming, turn budgets and tests.
- **DRIFT v2 implementation:** lead → specialist delegation with six presets and role-scoped tool allowlists; engagement plan (`task_plan_items`) with operator curation; 8 built-in playbooks loaded through `drift_skill`; fingerprint dedupe + similar candidates; SARIF 2.1.0 report; live SSE activity; Playwright dashboard E2E and extensive regression tests.
- **Improvement:** agents never get a shell; every specialist shares the same hard scope/approval gateway; independent verification is mandatory and fresh-evidence-bound; terminal and dashboard share one control plane.

### Shannon — deterministic reporting and "no exploit, no report"
- **Adopted ideas:** strict verdict semantics requiring reproduction, deterministic report finalization from persisted state, clear CLI/launcher UX, source-aware reporting.
- **DRIFT v2 implementation:** confirmed verdicts require fresh verifier-owned traffic/artifacts; falsified excluded from SARIF and separated in report appendices; deterministic report generation from stored state; reports include verification reasoning, evidence IDs and retest comparisons.
- **Improvement:** no Temporal/Docker dependency; durable state via SQLite + persisted Pi sessions + checkpoints + crash recovery; independent verifier rather than same-workflow attestation; arbitrary web/API vulnerability categories.

### PentAGI — specialist teams, tool breadth, memory
- **Adopted ideas:** specialized agent teams, broad tool taxonomy, long-term memory/knowledge, task phases, monitoring, provider breadth and prompt engineering.
- **DRIFT v2 implementation:** six specialist presets with focused playbooks; recon v2 (crawl, JS analysis, OpenAPI, GraphQL, JWT, content discovery) alongside HTTP/browser/DNS/TLS/port/fingerprint tools; project knowledge memory; phases and plan; live monitoring; TokenRouter first-class + multi-provider support; per-role prompts.
- **Improvement:** authorization-first scope engine, per-action approvals, encrypted keys passed only via scrubbed child env, no inbound tool server surface for agents beyond the authenticated gateway, fresh-evidence verification, zero external services.

### CAI — modular tools and security test discipline
- **Adopted ideas:** modular tool/agent configuration, tool allowlists, guardrail/refusal thinking, SSRF-aware fetching patterns, TUI/REPL/API ergonomics.
- **DRIFT v2 implementation:** explicit role tool matrices in gateway + catalog, scope-filtered HTTP/browser/recon, approval gates for state changes, redaction, security-focused API/gateway tests (auth, CSRF, host guard, traversal, scope bypass, secret leakage).
- **Improvement:** no default host shell; default-deny scope; fresh-evidence verifier; commercially clean Apache-2.0 implementation.

### Pi — first-class agent harness
- **Adopted as runtime dependency:** Pi's RPC protocol, persistent JSONL session/resume, model catalog integration, custom `models.json`, extension system with TypeBox tools, and `--no-builtin-tools` launch controls.
- **DRIFT v2 usage:** one Pi RPC subprocess per lead/specialist/verifier/retest run; sessions resumed after pause/restart for assessment/retest; verifier and retest always fresh; only `drift_*` extension tools exposed; environment scrubbed; system prompts injected per role with scope, memory digest, plan summary and playbook names; orchestrator sends only `get_state`, `prompt`, `abort`, `steer`; all network actions go through the gateway extension.
- **Hardening beyond Pi defaults:** built-in tools disabled, non-`drift_*` tool hook blocks escape attempts, no agent access to RPC commands, per-role session tokens stored hashed, per-task tool lock, scope/approval enforced server-side, key only via `$DRIFT_LLM_KEY` interpolation.

## 3. Genuine v2 capability additions beyond the v1 baseline

| Area | Added in v2 |
| --- | --- |
| Multi-agent | Specialist delegation (`drift_delegate`), `agent_sessions` hashed session tokens, lead/specialist prompts, delegation events/checkpoints/turn budgets, abort-on-specialist cancellation, structured specialist result summaries |
| Memory | `knowledge_entries` repo/service, `drift_memory` read/write tool, project memory API/CLI/UI CRUD, memory digest injection into prompts (finding claims excluded for verifier/retest), auto-upsert of verified findings and retests |
| Attack surface | `assets` table/repo/API/UI/CLI, automatic ingestion from targets, HTTP traffic, findings and recon v2 actions, summary counts, `drift_assets` tool |
| Planning | `task_plan_items` table/repo/API/CLI/UI tab, `drift_plan` tool, plan summary in prompts, operator CRUD and progress counts |
| Recon v2 | `crawl`, `js_analysis`, `openapi` (JSON/YAML), `graphql`, `jwt_analyze`, `content_discovery` with asset ingestion and redacted secret findings |
| Playbooks & catalog | `skills/` markdown library, role/tool/specialist catalog API, CLI `agents/tools/skills`, dashboard Tools & skills page with reader and external binary detection |
| Evidence integrity | SHA-256 verification endpoint (`GET /api/findings/:id/evidence-integrity`), CLI command, dashboard control |
| Reporting | SARIF 2.1.0 renderer, format support through API/CLI/UI, automatic four-format report generation, DRIFT editorial HTML report styling |
| Integrations | Webhook table/repo, encrypted signing secrets, HMAC-SHA256 delivery, event mapping, delivery status, test endpoint, API/CLI/UI management |
| Health | Detailed `/api/system/health` diagnostics, CLI `system health`, dashboard System health page |
| UX | Full Carbon & Signal redesign, local Space Grotesk + JetBrains Mono fonts, command palette (`⌘K`), responsive navigation, new pages/tabs, accessible focus/keyboard interactions, regenerated screenshots |
| Testing | v2 capability suite, multi-agent delegation E2E, evidence tamper detection, SARIF validation, webhook receiver/HMAC test, CLI v2 coverage, dashboard v2 E2E |

## 4. Deliberate non-goals / trade-offs

- **No host shell or arbitrary binaries for agents.** Agents can only call built-in gateway tools and nine confined adapters (`nuclei`, `httpx`, `subfinder`, `katana`, `naabu`, `dnsx`, `ffuf`, `semgrep`, `zap`) with fixed argv, scope checks, allowlisted inputs, workspace/env confinement and timeouts; no shell and no arbitrary commands.
- **No multi-user RBAC/SSO.** DRIFT is a single-operator local-first tool; anyone with access to the OS account and data directory has control.
- **Per-task resource governor, not global/cgroup limiter.** Request/host/rate/concurrency/size/tool/external budgets bound each task; operators must monitor concurrent engagements.
- **No external report submission.** Reports and webhooks are local/operator-configured; DRIFT never contacts bug-bounty platforms.
- **No native Windows GUI validation in this environment.** Windows runtime was validated via win32 Node under Wine including v3 CLI checks; a GitHub Actions workflow example is provided at `docs/ci-example.yml` (identical local copy at `.github/workflows/ci.yml`); uploading/enabling it depends on repository token `workflow` scope and hosted CI availability.
- **Reference statuses are comparative, not certification.** Other projects evolve quickly; verify current upstream capabilities before making procurement decisions.


## 5. v3 capability additions (Deep Security Engine Transformation)

| Area | Added in v3 | Evidence |
| --- | --- | --- |
| Controlled hunting engine | `drift_test` actions: diff, xss_scan, sqli_scan, nosqli_scan, ssti_scan, command_injection, path_traversal, open_redirect, cors, host_header, cache_probe, hpp, prototype_pollution, ssrf_probe, xxe_scan, smuggling_probe, deserialization_probe, dom_xss_scan, authz_matrix, workflow, race | `src/server/hunting/engine.ts`, `tests/v3-hunting.test.ts`, [BENCHMARK_V3.md](BENCHMARK_V3.md) |
| Recon depth | HTML parser crawl, acorn AST JS analysis, source maps, TLS pinned chain/hostname, SPF/DMARC DNS classification, takeover leads, richer OpenAPI/GraphQL/JWT, parameters/auth_surface/api_inventory | `src/server/tools/recon-intel.ts`, `recon.ts`, tests |
| External adapters | 9 confined adapters with no-shell argv, input allowlists, scope pre/post-filtering, workspace/env isolation, timeout/cancel, raw artifact, ledger, assets/coverage | `src/server/tools/adapters/*`, `tests/v3-adapters.test.ts` |
| Network security | DNS TTL cache + pinned IP connections, private/reserved IPv4/IPv6 blocking, explicit IP scope policy, zlib/decompression bombs, wall-clock deadline, origin-scoped cookies, redirect policy | `security/network.ts`, `scope.ts`, `tools/http.ts`, `tests/v3-security.test.ts` |
| Browser egress | HTTP/CONNECT/upgrade proxy with scope/pin/provenance, service-worker script block, per-full-role profiles, sandbox-first launch, TLS verify default | `tools/browser-proxy.ts`, `browser.ts`, `tests/v3-browser.test.ts` |
| Resource governor | Per-task request/host/concurrency/rate/burst/size/tool/external budgets + settings/API/CLI/UI | `services/governor.ts`, tests |
| Evidence & verification | Machine-evidence gate, strict verdict fields/fresh session/run evidence/assignment/single-shot, retest comparisons, signed hash-chained manifests + live verify, provenance everywhere, report deep redaction | `gateway.ts`, `services/evidence.ts`, `reports/service.ts`, tests |
| Cost & providers | Pricing/free/model metadata parsing, real `piModelsConfig` costs, atomic role resolution, run/task ledger tokens/cache/cost basis, live model probe (stream/tool/JSON/thinking/usage/retry) | `providers/service.ts`, orchestrator, API/CLI/UI |
| Approvals | Atomic single-decision + timeout/abort races, cancel pending waiters, heuristic risk score/reasons | `repositories/approvals.ts`, UI, tests |
| Coverage, runs, tools, manifests | DB/API/CLI/UI ledgers, gap summary, finish gate, task tabs | repos/services/API/UI/CLI/tests |
| Asset graph | Relationship edges from crawl/JS/API inventory + API/CLI | `assets.ts`, DB, tests |
| Benchmarks & CI/docs | Reproducible 24-scenario benchmark with precision/recall/FPR/FNR/verification/dupes/evidence/coverage/time/stability/recovery/mock cost, audit, research matrix, CI workflow | `scripts/benchmark-v3.mjs`, `docs/BENCHMARK_V3.*`, `.github/workflows/ci.yml`, `docs/AUDIT_V3.md`, `docs/V3_RESEARCH_MATRIX.md` |


## 6. v4 capability additions (Autonomous Intelligence & Strict Lifecycle)

| Area | Added in v4 | Evidence |
| --- | --- | --- |
| Dual prompt system | Global core + 17 versioned role prompts, dynamic context composer, independence exclusions for verifier/retester/chain/impact, hash/version trace per render (`prompt_versions`), Prompt dashboard/API/CLI | `src/server/agent/prompting/*`, `components/pages/PromptsPage.tsx`, `tests/v4-prompts.test.ts`, `tests/v4-chat-policy.test.ts` |
| Specialist fleet & playbooks | 14 specialist presets; 26 structured playbooks with 17 required sections, related links, dynamic role/recon recommendation, multi-load | `src/server/catalog.ts`, `skills/*.md`, `tests/v4-prompts.test.ts`, Tools & skills UI |
| Promoted-findings lifecycle | Candidate → independent verification → mandatory automatic fresh retest → deterministic quality gate → promoted; promoted-only main findings/counts/reports; internal Candidate queue with lifecycle detail; duplicate/policy/scope/hygiene/CWE/CVSS gates | `services/lifecycle.ts`, `repositories/promotion.ts`, `tests/v4-lifecycle.test.ts`, `tests/v4-benchmark.test.ts`, Candidates page/CLI |
| Persistent exploration & autonomous planning | Exploration nodes/edges, coverage-gap frontier scoring, specialist inference, collab messages, planner tool, bounded autonomous dispatch (≤2), guided default for manual tasks | `services/planner.ts`, `repositories/exploration.ts`, `drift_planner`, `drift_collab`, `tests/v4-planner-chains-impact.test.ts` |
| Chat-to-Hunt & policy enforcement | Conversation memory/history, natural-language hunt creation, safe official policy discovery (public-only security.txt/policy/program pages), authorization asks, structured manual/discovered policy rules, target-content scope expansion prevention, server-side exclusions, chat controls (steer/pause/resume/stop/cancel/restart/retest/chain/status) | `services/chat.ts`, `services/policy.ts`, `/api/conversations`, `/api/policies`, `drift chat`, Chat/Policies UI, `tests/v4-chat-policy.test.ts`, dashboard v4 flow |
| Chains & impact/escalation | Rule-based chain proposals from promoted findings; fresh chain-analyst verification with fresh evidence + combined impact; unrelated rejection; controlled impact hypotheses demonstrated/not_demonstrated/inconclusive/blocked; advisory severity only; never inflates finding severity | `services/chains.ts`, `services/impact.ts`, `drift_chain/submit_chain/impact/submit_impact`, Chains/Impacts UI, `tests/v4-planner-chains-impact.test.ts` |
| Model routing & reliability | 8 role model configs (assessment/verifier/retest/planner/validator/chain_analyst/impact_escalation/reporter), verifier→assessment fallbacks, thinking defaults, per-role cost ledger verified, settings API/CLI/UI autonomy controls, system health v4 queues | `providers/service.ts`, `repositories/settings.ts`, `tests/v4-platform.test.ts` |
| Validator/browser/reporter roles | Validator pre-verification triage tool + collab handoff (`drift_validate`), browser specialist, reporter prompt/catalog; 25+ gateway tool schemas incl. v4 tools | `src/agent/extension.mjs`, gateway role allowlists, `tests/v4-planner-chains-impact.test.ts` |
| Expanded honest benchmarks | 36 scenarios/18 classes × 3 repeats deterministic engine + full lifecycle assurance (18 verified/promoted, auto-retest/fixed blocking, 0 unpromoted visible, chain/impact/policy/prompt-injection checks) + scripted mock-LLM pipeline + honest live-not-executed status + Wilson CIs/limitations | `tests/helpers/benchmark-v4*.ts`, `scripts/benchmark-v4.mjs`, `docs/BENCHMARK_V4.{json,md}`, `tests/v4-benchmark.test.ts` |
| Dashboard & CLI parity | v4 pages (Chat, Candidates, Chains, Impacts, Policies, Prompts, Benchmarks), task v4 tabs, rich coverage dims, steer input, 8-role Settings, 14 specialists/17 prompt roles/26 playbooks; CLI chat/candidates/chains/impacts/policies/prompts/exploration/benchmark/steer/settings/coverage/findings options | `web/src/pages/*`, `src/cli/**`, `tests/v4-cli.test.ts`, `tests/dashboard.test.ts` |
| Docs/audit | AUDIT_V4, V4_RESEARCH_MATRIX, BENCHMARK_V4, updated README/API/CLI/ARCHITECTURE/SECURITY/TESTING/TEST_REPORT/DEVLOG/USER_GUIDE, CI example/workflow | docs/*, `.github/workflows/ci.yml` |

Limitations: live TokenRouter/LLM validation and Wine/win32 validation were not run in this environment (no key / no Wine); hosted CI not executed and workflow upload depends on GitHub `workflow` scope; synthetic benchmarks do not establish real-world model performance.


## 7. 0.2.0 milestone additions (controlled pre-1.0, schema v5 unchanged)

| Area | Added in 0.2.0 | Evidence |
| --- | --- | --- |
| Hunting engine | New actions `jwt_trust`/`jwt_scan`, `oauth_redirect`/`oauth_uri`, `graphql_authz`/`graphql_batch`, `file_upload`, `file_download`, `websocket_authz`/`websocket`, `api_methods`/`method_matrix`, `session_lifecycle`/`auth_session`; repeated SQLi boolean controls with echo stripping; race persisted read-back; cache cacheability+sequential replay; own-tenant session_compare filtering | `src/server/hunting/engine.ts`, `src/server/services/evidence-analysis.ts`, `tests/helpers/lab-0_2.ts`, `tests/hunting-0_2.test.ts` |
| Prompt contracts/retrieval/evaluation | Explicit permissions/inputs/failureConditions on 17 roles; identities/roles/tenants/workflows/relationships retrieval signals + precision/recall fixture; prompt outcome linkage API/CLI/UI (precision/recall/evidence/validation/tools/latency/cost); live A/B harness with env-only key and honest n=1 execution report | `src/server/agent/prompting/*`, `src/server/services/prompt-eval.ts`, `src/server/services/prompt-ab-live.ts`, `scripts/prompt-ab.mjs`, `docs/PROMPT_AB_LIVE_0_2.*`, `tests/prompts-0_2.test.ts` |
| Chat intelligence | Clarification for multiple targets/retest finding context/chain components; ordered multi-intent secondary execution incl. controls/retest/chain with status/steer/coverage; explicit terminal supersession | `src/server/services/chat-intents.ts`, `src/server/services/chat.ts`, `tests/chat-0_2.test.ts` |
| Provider resilience/cost | Runtime circuit breaker closed/open/half-open, failure threshold/cooldown, fail-fast/fallback counters, capability-aware fallback (tools/reasoning constraints), fallback telemetry/preference preservation, conservative cost-basis merging, health/reset API/CLI/UI | `src/server/providers/service.ts`, `src/server/agent/orchestrator.ts`, Providers/Settings UI, `tests/providers-0_2.test.ts` |
| Live verification | Env-key live TokenRouter model probe passed (~55.1s); live prompt A/B executed once (~4 real requests) and reported honestly including baseline-outperforms-long-prompt result on crude regex checks; Wine/win32 Node 0.2.0 passed (~82.5s); full Linux suite 118 tests / 116 passed / 2 skipped | `docs/TEST_REPORT.md`, `docs/PROMPT_AB_LIVE_0_2.md`, `docs/TESTING.md` |


## 8. 0.2.1 milestone hardening additions (controlled pre-1.0, schema v5 unchanged)

| Area | Added in 0.2.1 | Evidence |
| --- | --- | --- |
| Evidence filesystem containment | Realpath containment in evidence directory for artifact verification/manifests/report embedding; streaming contained hashes; symlink/outside rejection | `src/server/services/evidence-analysis.ts`, `evidence.ts`, `reports/service.ts`, `tests/hardening-0_2_1.test.ts` |
| Planner concurrency/leases | Active lease protection, expired-lease claim recovery with attempt caps, exact claim-token completion/failure, expired heartbeat rejection, concurrent validator triage single-shot | `src/server/services/planner.ts`, gateway/HTTP tests, `tests/hardening-0_2_1.test.ts` |
| Performance/caching | Playbook per-file mtime/size cache + direct `getSkill`, cache diagnostics, bounded large-graph planning test, catalog core prompt version fix | `src/server/catalog.ts`, `tests/hardening-0_2_1.test.ts` |
| Adapter/browser/recovery edges | Version cache stamp, process-tree watchdog settlement, malformed JSON warnings, oversized output cap/bounded artifact, browser stale-session cleanup + in-flight close recovery, idempotent restart/migration quick_check | `src/server/tools/adapters/service.ts`, `src/server/tools/browser.ts`, `tests/hardening-0_2_1.test.ts` |
| Verification | Full suite 124 tests / 122 passed / 2 skipped; Wine initial watch timeout rerun passed (~82.8s) after timeout hardening; 0.2.0 live TokenRouter/prompt A/B reports retained | `docs/TEST_REPORT.md`, `docs/CHANGELOG.md` |


## 9. 0.3.0 milestone additions (controlled pre-1.0, schema v5 unchanged)

| Area | Added in 0.3.0 | Evidence |
| --- | --- | --- |
| Expanded benchmark | 45 deterministic checks/16 classes: 12 hunting classes (24 matched pos/neg) + 6 hard negatives + 4 chain + 7 stateful + 4 recovery + performance timings + Wilson CIs + separated datasets | `tests/helpers/benchmark-0_3.ts`, `scripts/benchmark-0_3.mjs`, `docs/BENCHMARK_0_3.*`, `tests/benchmark-0_3.test.ts` |
| Real-app ground truth | Local OWASP Juice Shop Docker safe observable-fact manifest (7 facts) through scope gateway + independent cross-check + real httpx adapter; executed 7/7 | `runRealAppGroundTruth()`, `docs/BENCHMARK_0_3.md` |
| Live-model benchmark | Env-key live provider decision/contract harness; executed 8/8 checks on free model (2 calls, latency/tokens/error/free basis recorded; key never stored); explicit small-fixture limitations | `tests/helpers/live-benchmark-0_3.ts`, `docs/BENCHMARK_0_3.*` |
| Competitor harness | ARTEX/Strix availability probes + optional operator JSON argv commands + bounded/redacted output + explicit null metrics/reportedFindings; ARTEX probe available/no scan, Strix unavailable, 0 scores reported | `tests/helpers/competitor-0_3.ts`, `docs/COMPETITOR_COMPARISON_0_3.md` |
| Verification | Full suite 128 tests/126 pass/2 skip; Wine final pass (~122.4s); benchmark run ~48s; UI/API/docs updated to 0.3 artifact | `docs/TEST_REPORT.md`, `docs/CHANGELOG.md` |


## 10. 0.3.1 milestone additions (Milestone A — evidence integrity and safety)

| Area | Added in 0.3.1 | Evidence |
| --- | --- | --- |
| Proof-grade analyzers | Explicit proof contracts for authz/JWT/OAuth/session/GraphQL/API, XSS/CSP parser, info disclosure, CSRF, CORS, cache poisoning/deception, race, HPP, prototype pollution, injection/XXE, open redirect, upload/download, WebSocket, and escalation-specific impact validation | `src/server/services/evidence-analysis.ts`, `docs/EVIDENCE_INTEGRITY_0_3_1.md` |
| Zero-FP benign fixtures | **84** benign authenticated-response fixtures produce zero confirmations plus positive fixtures across analyzer families | `tests/evidence-integrity-0_3_1.test.ts` |
| Finish gate integrity | Explicit per-blocker waiver binding via `waivers`/handles for open plan items, frontier nodes and coverage gaps; `drift_planner action=blockers` | `src/server/tools/gateway.ts`, `src/server/services/planner.ts` |
| Coverage closure | Closed statuses require task-owned evidence traffic IDs or justified waivers; candidate/verified/falsified require evidence | `src/server/tools/gateway.ts`, regression tests |
| Redaction-safe markers | Non-secret identity/test-case/hash markers let analyzers distinguish contexts without persisting credentials | `src/server/hunting/engine.ts`, redaction tests |


## 11. 0.3.2 milestone additions (Milestone B — parameter-aware coverage intelligence, schema v6)

| Area | Added in 0.3.2 | Evidence |
| --- | --- | --- |
| Coverage schema v6 | `test_coverage` location/identity_fp/waiver_reason/evidence_artifact_ids/source columns, expanded unique key, `endpoint_parameters` inventory table, additive migration preserving v5 rows | `src/server/db.ts`, `src/server/repositories/coverage.ts`, migration test |
| Closure integrity | candidate/verified/falsified require evidence IDs; tested/negative require evidence IDs or justified waiver; task ownership validation in gateway/API | `src/server/repositories/coverage.ts`, `src/server/tools/gateway.ts`, `src/server/api/server.ts` |
| Parameter/location/identity/auth-state intelligence | `inferCoverageClasses`, `requiredAuthStatesFor`, `parameterGaps`, `intelligenceFrontier`, closed/waived/open counts and location/auth-state/source breakdowns; 40-parameter acceptance test | `tests/coverage-intelligence-0_3_2.test.ts` |
| Ingestion | OpenAPI/GraphQL/crawl/JS/API inventory/parameter recon feed inventory; `drift_coverage ingest_parameters/parameters`; REST `/api/tasks/:id/coverage/parameters` | `src/server/tools/gateway.ts`, `tests/coverage-intelligence-0_3_2.test.ts` |
| Planner/dashboard/report integration | parameter-aware seed metadata, distinct blocker handles, task detail inventory, coverage tab breakdowns/gaps/inventory, report coverage ledger | `src/server/services/planner.ts`, `web/src/pages/TaskDetailPage.tsx`, `src/server/reports/service.ts` |


## 12. 0.4.0 milestone additions (Milestone C — lifecycle/discovery planning and structured hybrid planner)

| Area | Added in 0.4.0 | Evidence |
| --- | --- | --- |
| Lifecycle planning | `lifecycleState()` stages discovery/mapping/testing/validation/reporting with evidence/recommendations; `drift_planner action=lifecycle`; task detail API + dashboard banner | `src/server/services/planner.ts`, `src/server/tools/gateway.ts`, `web/src/pages/TaskDetailPage.tsx` |
| Discovery workflow + budget | Idempotent discovery nodes per scope target, persistent `discoveryActionsUsed/Max`, warning/exhausted events and blocked recon after budget, crawl depth clamp, settings `discoveryMaxRequests`/`discoveryMaxDepth` | `tests/discovery-lifecycle-0_4_0.test.ts` |
| Structured hybrid planner proposals | Strict parse/validation of `<DRIFT_PLANNER_PROPOSALS>` JSON; prioritize/suppress/create_intent/close_hypothesis; scope/node/specialist validation; measurable scoring/selection effect; honest deterministic labeling when no proposal applied | `parsePlannerProposals`, `applyModelProposals`, tests |


## 13. 0.4.1 milestone additions (Milestone D — encrypted identities, budgets, verification priority, schema v7)

| Area | Added in 0.4.1 | Evidence |
| --- | --- | --- |
| Encrypted identities | `task_identities` schema v7, AES-256-GCM `IdentityRepo`, public-only API/tool/CLI views, stored refs in HTTP/hunting with redacted custom headers, revoke secret destruction, in-scope redirect-safe refresh and restart persistence | `src/server/repositories/identities.ts`, `src/cli/commands/identities.ts`, API/gateway/CLI tests |
| Budgets | `maxSpecialistTurns`, `maxSpecialistDepth`, `taskMaxTokens`, `taskMaxCostUsd`, discovery budget settings; specialist turn/depth caps, orchestrator launch/loop enforcement, gateway active-tool blocking, scope visibility | `src/server/agent/orchestrator.ts`, `src/server/tools/gateway.ts`, tests |
| Verification priority | Explainable deterministic scorer/sorter (severity/category/evidence/confidence/endpoint/triage/staleness/duplicate), orchestrator queue ordering event and `/api/tasks/:id/verification-queue` API | `src/server/services/verification-priority.ts`, tests |


## 14. 0.5.0 milestone additions (Milestone E — first-class OAST collaborator and blind validation receipts, schema v8)

| Area | Added in 0.5.0 | Evidence |
| --- | --- | --- |
| OAST schema/service | `oast_tokens`/`oast_interactions`/`oast_receipts` schema v8, persistent collaborator with TTL/budgets/caps, redacted interaction capture, callback route `/oast/callback/<token>` | `src/server/db.ts`, `src/server/services/oast.ts`, `src/server/api/server.ts` |
| Blind probe workflow | `drift_test action=oast_probe` baseline/attack callback injection + templates, bounded wait, honest inconclusive/pollable token; `drift_oast` allocate/poll/receipt/revoke; CLI `drift oast ...`; REST `/api/tasks/:id/oast*`; dashboard OAST panel/settings | `src/server/hunting/engine.ts`, gateway/CLI/API/web, `tests/oast-blind-0_5_0.test.ts` |
| Signed receipts & proof contracts | HMAC ledger-bound receipt artifacts verified against persisted rows; fabricated/tampered JSON rejected at save/verification/impact; analyzer accepts verified receipts only with fresh token-bearing attack traffic + baseline control and timing window | `src/server/services/oast.ts`, `evidence-validation.ts`, `evidence-analysis.ts`, gateway/impact tests |


## 15. 0.5.1 milestone additions (Milestone F — incremental capability-based chains/impact, schema v8 unchanged)

| Area | Added in 0.5.1 | Evidence |
| --- | --- | --- |
| Capability model | Deterministic finding capability profiles + explicit provider→consumer capability transitions for all chain relations; capability incompatibility rejects category-only pairs; chain relations/description/prerequisites expose matched capabilities; impact ranking/hypotheses/steps include capability basis | `src/server/services/capabilities.ts`, `src/server/services/chains.ts`, `src/server/services/impact.ts`, `tests/incremental-capabilities-0_5_1.test.ts` |
| Incremental analysis cache | Persistent `analysis_cache` snapshots for chains/impacts: cached repeat, changed-finding/pair evaluation, cached pair-ground reuse, context/ledger invalidation without duplicate proposals, restart persistence, force full mode | `src/server/repositories/analysis-cache.ts`, `src/server/services/chains.ts`, `impact.ts`, test |
| Visibility/parity | `drift_chain`/`drift_impact` `analyze`/`capabilities` actions, chain/impact events with stats, API propose responses with stats/capabilities, `GET /api/tasks/:id/capabilities`, CLI stats output | gateway/API/CLI changes, test |


## 16. 0.6.0 milestone additions (Milestone G — end-to-end multi-target agent benchmarks, schema v8 unchanged)

| Area | Added in 0.6.0 | Evidence |
| --- | --- | --- |
| Multi-target E2E harness | Concurrent 3-target real-agent pipeline in one platform with per-target projects and isolated scripted mock LLM providers; vulnerable web, safe control and blind OAST SSRF labs; real Pi agents through orchestrator/gateway/verification/auto-retest/quality-gate/OAST/chain-impact | `tests/helpers/multi-target-benchmark.ts`, `scripts/benchmark-0_6.mjs`, `tests/multi-target-benchmark-0_6_0.test.ts` |
| Honest benchmark metrics | Promoted-only ground-truth TP/FP/FN + Wilson CIs, scripted-driver draft precision and false-draft blocking, ledger-verified OAST receipt binding, role/provider/task isolation checks, explicit not-executed live/real-app/competitor statuses | `docs/BENCHMARK_0_6.json`, `docs/BENCHMARK_0_6.md`, `docs/BENCHMARK_0_6_METHODOLOGY.md` |
| Final pre-1.0 verification | Full Linux suite, typecheck/web build, benchmark run, Wine/win32 Node compatibility run; schema stays v8 and no 1.0.0 claim | `docs/TEST_REPORT.md`, final test run logs |


## 17. 0.7.0 milestone additions (OAST reachability automation, DNS collaborator, channel-separated proof, schema v9)

| Capability | Implementation | Tests |
| --- | --- | --- |
| Automatic public reachability | `TunnelProvisioner` cloudflared Quick Tunnel -> ngrok agent (env-only `NGROK_AUTHTOKEN`) -> manual `oastPublicUrl` fallback; confined fixed argv/no shell/timeout/scrubbed env/process-group cleanup; local targets record local | `src/server/services/tunnel.ts`, `src/server/agent/orchestrator.ts`, `tests/oast-dns-0_7_0.test.ts` tunnel test |
| Provisioning metadata & degradation honesty | `task_reachability` schema v9 persistence; `capability_degraded` task+bus events; warnings in task detail/OAST summary/tool/dashboard; Markdown/HTML/JSON report methodology + project report table; no silent inconclusive blind channels | `src/server/repositories/reachability.ts`, `src/server/reports/service.ts`, `tests/oast-dns-0_7_0.test.ts` |
| Authoritative DNS collaborator | `oast_dns_tokens`/`oast_dns_queries`/`oast_dns_receipts` schema v9; `DnsResponder`/DNS wire codec (`node:dgram`) default UDP 53 with 5353/ephemeral fallback and warning; fixed configured IP answer A/AAAA/ANY; strict validation/4096-byte query cap/512-byte response cap; malformed resilience; qtype/sourceIp/rcode logging; NXDOMAIN revoked/expired/unknown; no recursion/forwarding | `src/server/services/oast-dns.ts`, `src/server/services/dns-wire.ts`, `src/server/services/oast.ts`, `tests/oast-dns-0_7_0.test.ts` |
| Signed DNS receipts & channel separation | `drift.oast.dns_receipt/v1` HMAC/digest/ledger/artifact/task/token/query binding; separate analyzer/evidence checks (`oast_dns_receipt_authenticity` etc); DNS proof explicitly DNS resolution not HTTP fetch; HTTP/DNS cross-verification rejected; replay/tamper/ledger/substitution/cross-task rejection | `src/server/services/oast.ts`, `evidence-validation.ts`, `evidence-analysis.ts`, gateway/impact, `tests/oast-dns-0_7_0.test.ts` |
| Tool/API/CLI/settings/dashboard parity | `drift_oast` DNS actions; `drift_test oast_probe channel=http|dns|both` + `{{DNS_FQDN}}`/`{{DNS_TOKEN}}`/`{{DNS_LOOKUP}}` with nslookup/dig + baseline/control + honest inconclusive; REST DNS/reachability routes; CLI DNS/settings commands; Settings UI; task detail reachability/DNS tables | `src/server/hunting/engine.ts`, `gateway.ts`, `api/server.ts`, `cli/`, `web/src/pages/`, `tests/oast-dns-0_7_0.test.ts` |
| Consolidated migration | Additive schema v9 creates DNS/reachability tables plus reserved `fp_discovered_patterns` (0.8.0) without rewriting v8; v8 HTTP data preserved; idempotent migration | `src/server/db.ts`, `tests/oast-dns-0_7_0.test.ts`, updated schema assertions in existing migration suites |


## 18. 0.7.1 milestone additions (five deterministic vulnerability classes, schema v9 unchanged)

| Capability | Implementation | Tests |
| --- | --- | --- |
| XXE deterministic action/analyzer | `drift_test xxe_scan`: baseline XML + HTTP/DNS OAST external entities + in-band `/etc/passwd`/`win.ini` file entities; every baseline/attack logged with bounded OAST waits. `analyzeXxe()` requires in-band known-file signature absent from baseline/control and not reflected OR ledger-verified channel-specific HTTP/DNS OAST receipt; parser/DOCTYPE errors rejected | `src/server/hunting/engine.ts`, `src/server/services/evidence-analysis.ts`, `tests/xxe-0_7_1.test.ts`, `docs/XXE_0_7_1.md` |
| HTTP request smuggling deterministic action/analyzer | Confined raw pinned-IP HTTP adapter (`raw-http-adapter.ts`) with multi-response parsing; `drift_test smuggling_probe` bounded fresh-connection CL.TE/TE.CL + well-formed controls (3 repeats default, unique canary, phase/variant headers, governor, approval gate). `analyzeSmuggling()` requires unsolicited second canary response with clean control OR repeatable >=3-sample timing differential; single anomalies/reflection/control contamination rejected | `src/server/tools/adapters/raw-http-adapter.ts`, `src/server/hunting/engine.ts`, `src/server/services/evidence-analysis.ts`, `tests/smuggling-0_7_1.test.ts`, `docs/HTTP_SMUGGLING_0_7_1.md` |
| Deserialization deterministic action/analyzer | Detection-first `deserialization_probe` scans traffic/body for Java `rO0`, PHP `O:`/`a:`, .NET `AAEAAAD///`; zero requests without indicator. With indicator sends only benign timing/OAST sentinel envelopes (no reverse shells/file-write/destructive gadgets). `analyzeDeserialization()` requires repeatable >=3-sample timing differential OR ledger-verified OAST receipt; stack traces rejected | `src/server/services/evidence-analysis.ts`, `src/server/hunting/engine.ts`, `tests/deserialization-0_7_1.test.ts`, `docs/DESERIALIZATION_0_7_1.md` |
| Automated DOM XSS deterministic action/analyzer | `drift_test dom_xss_scan` via `BrowserManager.domXssProbe`: unique per-run marker, clean baseline, injection through query/fragment/postMessage/localStorage/referrer, real dialog/console/network marker capture, hash-bound `dom_xss_execution` artifact (`drift.browser.dom_xss_result/v1`). `analyzeDomXss()` requires trusted artifact + clean baseline + marker execution event(s) (and matching traffic for network proof); static/reflection rejected; honest inconclusive without browser | `src/server/tools/browser.ts`, `src/server/hunting/engine.ts`, `src/server/services/evidence-analysis.ts`, `tests/dom-xss-0_7_1.test.ts`, `docs/DOM_XSS_0_7_1.md` |
| Subdomain takeover reconnaissance proof | `drift_recon subdomain_takeover` + `subdomains` verification; static in-repo can-i-take-over-xyz fingerprint table (14 providers) never fetched at runtime; live/acceptance CNAME provider match + scoped fresh no-cache GET requiring provider-specific unclaimed signature; hash-bound `subdomain_takeover_proof/v1` artifact; `analyzeSubdomainTakeover()` rejects CNAME-only/generic 404/wrong provider/claimed/missing traffic; non-destructive only, scope enforced | `src/server/tools/subdomain-fingerprints.ts`, `src/server/tools/recon.ts`, `src/server/services/evidence-analysis.ts`, `tests/subdomain-takeover-0_7_1.test.ts`, `docs/SUBDOMAIN_TAKEOVER_0_7_1.md` |
| Shared integration & proof hygiene | New classes in planner inference/class families/specialist routing, capability/lifecycle/CWE/coverage maps, gateway action catalogs/approvals/context, 0.7.1 specialist playbook sections; only fresh role/session-owned artifacts contribute class-specific evidence; shared median timing helper (`timingDifferentialSeparated`) reused by smuggling/deserialization | `evidence-analysis.ts`, `evidence-validation.ts`, `planner.ts`, `capabilities.ts`, `lifecycle.ts`, `coverage.ts`, `roles.ts`, `gateway.ts`, `extension.mjs` |


## 19. 0.8.0 milestone additions (false-positive pattern mining and human-confirmed learning loop, schema v10)

| Capability | Implementation | Tests |
| --- | --- | --- |
| Shared noise normalization | `src/server/services/noise-normalization.ts` imported by `evidence-analysis.ts` and mining; strips echoes/URLs/prefixed IDs/UUIDs/timestamps/long hex/dynamic JSON fields/opaque tokens/numeric IDs preserving 3-digit statuses/technical terms; shared tokenization + unigram/bigram extraction + Jaccard similarity | `tests/fp-pattern-mining-0_8_0.test.ts`, existing evidence/SQLi regressions |
| Global discovered-pattern miner | `DiscoveredPatternMiner` over `FalsePositiveIntelligenceService.rejectionCorpus()` across all tasks/engagements (`findings.listAll` without taskId); deterministic leader clustering, medoid representative, stability, cross-task counting, conservative curated-regex exclusion, >=5 members & >=2 tasks, stable fingerprint/near-duplicate matching, pending-only candidates | `src/server/services/fp-pattern-mining.ts`, `src/server/repositories/fp-patterns.ts`, `tests/fp-pattern-mining-0_8_0.test.ts` |
| Schema v10 additive migration | Released v9 history unchanged; new idempotent additive v10 ensures `fp_discovered_patterns` table/columns/indexes exist and sets schema version 10; upgrade/fresh paths tested | `src/server/db.ts`, migration assertions updated across existing suites, `tests/fp-pattern-mining-0_8_0.test.ts` |
| Human confirmation API/CLI | `GET /api/fp/discovered`, `GET /api/fp/discovered/:id`, `POST /api/fp/mine`, confirm/dismiss endpoints with audit/event and final review decisions; CLI `drift fp mine|discovered|confirm|dismiss`; pending/dismissed never influence lessons; confirmed lessons tagged `[discovered]`, curated `[curated]`, dismissed auditable | `src/server/api/server.ts`, `src/cli/commands/fp.ts`, `src/cli/index.ts`, `tests/fp-pattern-mining-0_8_0.test.ts`, `docs/FP_PATTERN_MINING_0_8_0.md` |


## 20. 0.8.1 milestone additions (role audit, telemetry and opt-in lean orchestration, schema v10 unchanged)

| Capability | Implementation | Tests |
| --- | --- | --- |
| 17-role audit & registry | `ROLE_AUDIT`, `LEAN_LLM_SLOTS`, `leanLlmRoleCount()`, base prompt token estimates; classification/reasoning/full/lean invocation for every role; `docs/ROLE_AUDIT_0_8_1.md` | `src/server/services/role-audit.ts`, `tests/lean-orchestration-0_8_1.test.ts` |
| Per-role token telemetry | `RunRepo.roleTelemetry()` from `task_runs` ledger; `GET /api/roles/telemetry`, `GET /api/roles/audit`; CLI `drift roles telemetry|audit` | `src/server/repositories/runs.ts`, `api/server.ts`, `cli/commands/roles.ts`, tests |
| Opt-in orchestration mode | `settings.orchestrationMode: 'full'|'lean'` default full; API/CLI validation; lean disables planner LLM cycles, blocks optional specialist LLM delegation, deterministic validator triage (`deterministicTriageCandidate` reuses ScopeEngine/policy/evidence/category contracts), skips LLM chain/impact stages (deterministic proposals retained, marked inconclusive), preserves verifier/retester/quality-gate/OAST/evidence contracts | `lean-orchestration.ts`, `orchestrator.ts`, settings/API/CLI, tests |
| Full vs lean scripted benchmark | Extended multi-target benchmark accounting (mock LLM calls/runs, tokens, execution time, deterministic residual, role telemetry); `scripts/benchmark-0_8_1.mjs`; `docs/BENCHMARK_0_8_1.{json,md}` with equal P/R and FP rejection, measured token/call reductions explicitly scripted-mock not live cost | `tests/helpers/multi-target-benchmark.ts`, `tests/lean-orchestration-0_8_1.test.ts`, benchmark artifacts |


## 21. 0.9.0 milestone additions (live-LLM end-to-end benchmark setup/harness, schema v10 unchanged)

| Capability | Implementation | Tests |
| --- | --- | --- |
| Frozen Juice Shop ground truth | `docs/JUICE_SHOP_GROUND_TRUTH_0_9_0.json`: frozen 4 included challenges, 4 negative controls, 12 excluded challenge groups, fixed prompt/protocol/fairness/scoring, canonical SHA-256 manifest hash verified pre-run | `tests/live-benchmark-0_9_0.test.ts` |
| Live benchmark harness & runner | `tests/helpers/live-benchmark-0_9_0.ts`, `scripts/benchmark-0_9.mjs --live-model`: env-only key/redaction, `/models` cost-conscious selection, provider/circuit-breaker config, Juice Shop Docker lifecycle, task execution, promoted-finding matching/scoring with Wilson CIs, cost basis/null rules, separated platform/model/evidence/deterministic metrics | helper/script + tests |
| Honest missing-credential handling | No key in environment -> **NOT EXECUTED — provider credentials unavailable**, null metrics/tokens/cost/latency, zero network/Docker calls; `docs/BENCHMARK_0_9_0.{json,md}` generated from actual run | `tests/live-benchmark-0_9_0.test.ts`, `docs/BENCHMARK_0_9_0.md` |
| Operator setup & reproducibility docs | Env vars, auth/provider config, model identifier/cheap-free selection, circuit breaker/budgets, expected time/token planning estimates, spend only with actual pricing+usage, run/reproduce, separation/limitations, current NOT EXECUTED status | `docs/LIVE_BENCHMARK_SETUP_0_9_0.md` |


## 22. 0.9.1 milestone additions (MCP / agentic trust-boundary testing, schema v10 unchanged)

| Capability | Implementation | Tests |
| --- | --- | --- |
| MCP/agentic recon detection | `drift_recon action=mcp_discover`: bounded GET-only MCP-specific paths (`/mcp`, `/.well-known/mcp`, `/.well-known/agentic-service`) or explicit manifest URLs; detects JSON tool manifests/MCP endpoints; no unrelated endpoint scanning | `src/server/tools/recon.ts`, `tests/mcp-trust-probe-0_9_1.test.ts` |
| MCP trust-boundary hunting action | `drift_test action=mcp_trust_probe` (approval-gated/scope-safe refusal): manifest rug-pull (two time-separated fetches, HTTP manifest or JSON-RPC `tools/list`, same session/run), confused-deputy chain (explicit controlled steps/control/readback/bindings + unauthorized marker), prompt-injection-via-tool-output (planted marker, configured agent endpoint, operator prohibition, observable follow-up trace, benign control) | `src/server/hunting/engine.ts`, tests |
| Dedicated analyzers & integration | `analyzeMcpManifestChange`, `analyzeMcpConfusedDeputy`, `analyzeMcpPromptInjection`, `analyzeMcpTrustBoundary`; categories `mcp_manifest_tampering`/`mcp_confused_deputy`/`mcp_prompt_injection`/`mcp_trust_boundary`; CWE/capability/planner/coverage/role-playbook/catalog/extension/CLI/gateway approval integration | `evidence-analysis.ts`, lifecycle/capabilities/planner/coverage/roles/catalog/extension/gateway, tests |
| Synthetic lab & docs | Local HTTP MCP/agentic lab vulnerable/hardened/harmless modes; positive/negative all primitives; ambiguous/cross-session/stale rejection; `docs/MCP_TRUST_BOUNDARY_0_9_1.md` limitations-first documentation | `tests/mcp-trust-probe-0_9_1.test.ts`, `docs/MCP_TRUST_BOUNDARY_0_9_1.md` |


## 23. 0.9.2 milestone additions (real-world detection intelligence, agentic expansion & benchmark reliability, schema v11 additive)

| Capability | Implementation | Tests |
| --- | --- | --- |
| Audit fixes | MCP session-binding headers survive redaction; repeatable blind-SQLi timing proof; SQLi auth-bypass proof + JSON-aware payload classification; inline-script/link discovery fix; JSON business-logic tamper parsing | `docs/AUDIT_0_9_2.md`, `tests/robustness-0_9_2.test.ts`, `tests/mcp-expanded-0_9_2.test.ts` |
| CSRF probe | Approval-gated `drift_test action=csrf_probe` with baseline/cross-site ambient-cookie/read-back flow and class-specific analyzer; gateway/catalog/extension/CLI/benchmark integration | `src/server/hunting/engine.ts`, `tests/robustness-0_9_2.test.ts` |
| Blind SQLi & auth bypass | Default time-based probes (`time_payloads`, `time_repeats` 3–5, `time_based:false` opt-out); >=3-sample median separation; login auth-bypass token proof | engine + evidence-analysis + tests |
| MCP expansion | JSON/SSE/Streamable HTTP parsing; confined stdio newline-JSON client; cross-session persisted prompt injection; suspicious-configuration risk analyzer/category (distinct from demonstrated impact); excessive permissions/missing confirmation/identity confusion/cross-tenant tests; WebSocket transport explicitly unsupported/not claimed | `tests/mcp-expanded-0_9_2.test.ts`, `src/server/tools/mcp-stdio.ts` |
| Discovery expansion | WebSocket endpoints, SPA routes, API-version endpoints, hidden inputs extracted from HTML/JS and propagated; parser fixes | `tests/robustness-0_9_2.test.ts` |
| FP intelligence | Category-aware clustering; poisoning/low-quality filters; conflicts API; privacy-normalized representatives; pseudonymous traceability; lesson-impact API/CLI; mandatory human confirmation | `tests/robustness-0_9_2.test.ts`, `scripts/benchmark-0_9_2.mjs` (FP tests) |
| Schema v11 | 11 additive/idempotent performance indexes; released v9/v10 migration blocks untouched | `src/server/db.ts`, `tests/robustness-0_9_2.test.ts` |
| Multi-app benchmark | 14 frozen manifests (72 scenarios: 36 vulnerable/36 safe/4 held-out), reproducible repeated-run runner, per-class/Wilson/evidence/verification/coverage/telemetry separated layers | `tests/benchmark-0_9_2.test.ts`, `docs/benchmarks/0_9_2/`, `docs/BENCHMARK_0_9_2.md` |
| Live-model evaluation | Env-only multi-model harness with discovery/compatibility, explicit selection/multi-model comparison support, retries/timeouts/token/cost/wall budgets, failure classification, redaction, real gateway tool execution, independent evidence verification, frozen GT scoring, honest NOT EXECUTED handling | `tests/live-benchmark-0_9_2.test.ts`, `scripts/benchmark-0_9_2-live.mjs`, `docs/benchmarks/0_9_2/live-model-*` |
| CI & docs | Synced `.github/workflows/ci.yml` + `docs/ci-example.yml` adding new migration/security/benchmark smoke/CLI/package-integrity checks; updated README/changelog/architecture/security/API/CLI/versioning/testing/test report/audit/benchmark report | repository docs, `docs/TEST_REPORT.md` |
