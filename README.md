# DRIFT — Unified Autonomous Security Research Platform

**Version 0.3.0** (controlled pre-1.0 development line; historical v5.0.0 artifacts preserved) · Apache-2.0 · Node.js ≥ 22.19 · Linux / Windows / macOS · built-in SQLite · local-first · no external database required.

DRIFT is a local-first, authorization-gated security research platform that combines continuous intelligent planning, specialized agents, evidence-first independent verification, mandatory validator triage, automatic pre-promotion retesting, graph-based attack chains/impact analysis, and an intelligent Chat-to-Hunt workspace. It preserves the Carbon & Signal dashboard identity from v2–v4 while substantially deepening the research engine.

> **Authorization first.** Test only systems you own or are explicitly authorized to test. Scope, structured policy rules and approvals are enforced server-side; state-changing actions require approval unless pre-approved; reports are generated locally and never submitted anywhere automatically.

## Versioning transition (important)

Historical development used labels v2–v5.0.0. Starting with this repository state, product releases follow a controlled pre-1.0 sequence starting at **0.1.0**, now at **0.3.0**; the database schema remains **v5** and no features/data were downgraded. See [docs/VERSIONING.md](docs/VERSIONING.md) and [docs/CHANGELOG.md](docs/CHANGELOG.md). The capabilities below were introduced across the v5 architecture and are carried forward in the 0.1.x line with further hardening.

## Architecture capabilities carried into 0.3.0 (v5 foundation)

- **Continuous hybrid planner (0.1.1 hardening):** persistent goals, hypotheses, intents/work items, facts, dependencies; context-aware expected-value scoring (derived confidence/novelty/cost) with explicit rationale; canonical-path/class-family semantic dedupe and closed-hypothesis reopen discipline (close reason required; reopen requires new evidence + reason); attempts-capped worker leases (`claim`/`heartbeat`/`complete`/`fail`), claim tokens, lease-expiry recovery and retry accounting; automatic gateway/orchestrator event triggers (new endpoint/asset, candidate, validator triage, verified finding, specialist report, chain discovery, falsified hypothesis, coverage gap); continuous multi-cycle bounded loop with validated hybrid planner-model proposals per cycle and ledger recording `model`/`promptVersionId`/`tokensIn`/`tokensOut`/`cost` (`planner_cycles`); real bounded parallel specialist sessions (`maxParallelSpecialists`) with same-specialist serialization; finish gate blocks premature `drift_finish` while high-value actionable frontier or unseeded high-value coverage gaps remain unless explicitly acknowledged unresolved.
- **Stronger prompts and playbooks:** shared core prompt v5 + 17 enhanced versioned role prompts; token-budget-aware composer injects actual full playbook content with hashes/scores and explicitly lists recommended-but-not-loaded playbooks; **38** structured playbooks (added OAuth/OIDC deep, GraphQL advanced, multi-tenant deep, business workflow modeling, race advanced, file handling deep, password reset/account recovery, session management deep, modern microservice architecture, cloud-native storage/CI-CD, LLM/AI application security, WebSocket/realtime); cross-playbook bundles; load-state ledger (`playbook_loads`); deterministic prompt evaluation rubric + A/B telemetry API/CLI/UI; curated false-positive lessons injected from traceable internal outcomes.
- **Mandatory validator triage + deterministic evidence verification:** a dedicated validator stage triages every candidate before the verifier, requiring a class-specific validation plan to proceed; reject/needs_evidence exclude before spending verifier budget. Deterministic verification evidence validation checks ID existence, task/session ownership, freshness/postdating, non-reuse, recomputed hashes, meaningful controls/impact/security relevance and vulnerability-specific evidence (raw executable XSS vs encoded reflection, SQLi differential/error, SSRF callback, authz sensitive/action comparison, state/workflow reasoning). Mandatory automatic pre-promotion retest has matching deterministic provenance/class-specific validation.
- **Relationship-grounded chains & context-aware impact (0.1.2 hardening):** proposals require concrete grounding from the attack-surface asset graph, shared origin/application area, explicit cross-service references, shared registrable-domain/trust boundaries, or shared object/workflow/identity/role/tenant context — category compatibility alone never proposes a chain, while valid cross-host/cross-service chains are supported. Path scoring weights grounding strength, trust/identity boundaries, evidence quality and prior rejected/inconclusive counterevidence; rejected exact ordered paths are pruned. Verified chains require fresh chain-analyst-owned evidence covering every test step's method+URL in chronological sequence (traffic or matching verified artifact bytes). Multiple ranked impact hypotheses per finding are shaped by available identities/roles/tenants, observed controls (e.g. HttpOnly/CSP), workflow/state constraints, sensitive-data context and related verified findings/chains; demonstrated-only severity upgrades (`POST /api/impact-assessments/:id/apply-upgrade`) deterministically validate applicable escalation type, session ownership, freshness, endpoint relevance, substance, concrete claim narrative, and strictly higher advisory severity — hypothetical/`not_demonstrated`/inconsistent assessments never mutate severity.
- **Intelligent Chat-to-Hunt (0.2.0 hardening):** structured `ChatIntentEngine` with multi-intent detection, entity extraction, context resolution (linked target/task/findings/pronouns), specialist and playbook assignment, generated task plans, remaining-coverage explanations, ambiguity clarification (multiple distinct targets, missing/multiple retest finding context, insufficient/ambiguous chain components — never silent selection or fabricated chains), ordered multi-intent execution across steer/coverage/status/pause/resume/stop/cancel/restart/retest/chain with explicit terminal supersession, steering, and conversation/target isolation that refuses silent retargeting.
- **Expanded hunting engine (0.2.0):** new deterministic actions `jwt_trust`/`jwt_scan`, `oauth_redirect`/`oauth_uri`, `graphql_authz`/`graphql_batch`, `file_upload`, `file_download`, `websocket_authz`/`websocket`, `api_methods`/`method_matrix`, `session_lifecycle`/`auth_session`; strengthened SQLi boolean repeated paired controls with echo stripping/baseline stability, `race` mandatory before/after persisted read-back (transient-only anomalies inconclusive), `cache_probe` cacheability + sequential replay without poison header (no-store reflection inconclusive), and `session_compare` own-tenant false-positive filtering. Local lab `tests/helpers/lab-0_2.ts` exercises vulnerable and safe controls for each class.
- **Code-grounded prompt contracts, retrieval and outcome evaluation (0.2.0):** all 17 role prompts define explicit `permissions`, required `inputs` and fail-closed `failureConditions` rendered by the composer and exposed in API/UI; playbook retrieval adds identities/roles/tenants, workflows and attack-surface relationship signals with a top-5 precision/recall fixture; prompt outcome linkage (API/CLI/UI) joins version/role/model to tasks/runs/findings/lifecycle/evidence quality/validation agreement/ground-truth recall/tools/latency/tokens/cost; live provider A/B harness (`scripts/prompt-ab.mjs`) executes real calls with env-only keys and honest contract/latency reporting.
- **Expanded independent benchmark, real-app ground truth, live-model evaluation and competitor harness (0.3.0):** new `scripts/benchmark-0_3.mjs` writes `docs/BENCHMARK_0_3.json/.md` with separated datasets: 45 deterministic checks across 16 classes (12 new hunting classes with matched positives/negatives, 6 hard negatives, grounded-chain checks, stateful lifecycle/evidence checks, planner/provider recovery checks), performance timings, real OWASP Juice Shop Docker ground truth, live provider decision/contract evaluation, and an honest ARTEX/Strix comparison harness. Recorded run: hunting 24/24 + hard negatives 6/6 (0 FP), chain/stateful/recovery all checks pass, cached retrieval x25 5ms / 150-node planner 11ms, real-app ground truth 7/7 public facts cross-checked independently + real httpx adapter completed, live free-model benchmark 8/8 fixed-fixture checks (2 real calls, 557 in / 641 out tokens, avg 20.3s, 0 errors, costBasis free), ARTEX availability probe succeeded but scan not executed (scores held null/not fabricated), Strix unavailable. `tests/benchmark-0_3.test.ts` adds 4 tests.
- **Reliability, performance and filesystem hardening (0.2.1):** artifact evidence files are verified through realpath containment inside the evidence directory (rejecting outside paths and symlink escapes) with streaming hashes and bounded previews; evidence manifests and report image embedding never read escaped paths. Playbook files are cached per-file by mtime/size with direct lookup, and large exploration graphs plan within bounded time in tests. Planner leases now reject stale claim tokens after expiry recovery, never steal active leases, recover only expired leases with attempt caps and reject expired heartbeats; concurrent validator triage is verified single-shot. External adapters kill process trees with a bounded watchdog when inherited stdio stays open, warn on malformed JSON lines consistently, and hard-cap oversized output into bounded artifacts. Browser sessions detect/clean stale contexts and recover after in-flight close/crash; DB reopen/migration remains idempotent schema v5. The `/api/catalog` core prompt version was corrected to the shared `CORE_PROMPT_VERSION` and stale tool copy updated.
- **Provider runtime health, circuit breaker and capability-aware fallback (0.2.0):** provider health tracks closed/open/half-open circuits, failure thresholds/cooldowns, fail-fast/fallback counts and redacted errors; failed agent runs trip the circuit, fallback skips capability-incompatible models (tools required; reasoning required for high-stakes roles) and preserves task provider preference, `fallbackFrom` run metadata/events and cost-basis provenance (`reported`/`estimated`/`free`/`unknown`); API/CLI/UI expose health and reset; settings control threshold/cooldown/fallback.
- **Strengthened hunting + real external tools:** fixed SQLi error baseline logic/duplicate check; structured NoSQL operators; encoded-XSS rejection; new deterministic actions `mass_assignment`, `idor_scan`, `session_compare`/`tenant_compare`. Real **nuclei, httpx, subfinder, katana, ffuf, semgrep** execution through confined adapters with fixed argv, egress proxy/scope filtering, raw artifacts, structured parsing and ledger (verified in tests and benchmark).
- **Expanded honest benchmarks:** 72 combined deterministic scenario cases across v4 baseline (36/18 classes), 12 v5 new-action/hard-negative scenarios, and 24 blind held-out scenarios across 12 classes with unseen paths/parameter names; separate v5 assurance, autonomous mock pipeline, real OWASP Juice Shop execution with real adapters, live-LLM honest status, and competitor comparison protocol/static analysis. Wilson 95% confidence intervals; no 99% claim; no fabricated live-model or ARTEX/Strix measurements. See [docs/BENCHMARK_V5.md](docs/BENCHMARK_V5.md) and [docs/COMPARISON_V5.md](docs/COMPARISON_V5.md).
- **Engineering and migration:** idempotent schema v5 migration tested from simulated v3 and v4 databases; v5 resilience tests (provider outage, browser session recovery, bounded large evidence, cancel/restart/pause/resume coverage retained); real Windows Node validation under Wine; updated CLI/API/UI/docs.

## Quick start

```bash
npm ci --no-audit --no-fund
npm run build
npm test                 # full Linux suite (deterministic labs/mock LLM; optional live tests skip without keys)
node bin/drift.js start  # dashboard at http://127.0.0.1:4310 (loopback auto-auth)
node bin/drift.js doctor --json
```

Configure a provider in the dashboard or CLI (`drift providers add ...`), create a project/task with explicit authorization and scope, or open the **Chat workspace** and describe an authorized target. Without a verified official policy or explicit operator-provided authorization/scope, Chat will not start active testing.

External security binaries are optional and only run through the confined `drift_tool` adapters. DRIFT resolves them from `PATH`, `DRIFT_TOOLS_DIR`, or `DRIFT_TOOL_<NAME>_PATH`; nuclei requires a local operator-configured template directory (`templates` argument, `DRIFT_NUCLEI_TEMPLATES_DIR`, or `<dataDir>/nuclei-templates`). Binaries verified in this environment: nuclei v3.11.1, httpx v1.13.1, subfinder v2.17.0, katana v1.9.0, ffuf v2.3.0, semgrep 1.190.0.

## Architecture (summary)

```
Chat / CLI / Dashboard  ──REST + SSE──►  HTTP server (operator auth/CSRF/Host guard)
                                             │
                                       Orchestrator + Platform
             ┌───────────────┬───────────────┬────────────────┐
      Continuous Planner   Agents (Pi RPC)   Validation/Lifecycle  Chains/Impact
      goals/hypotheses     lead + 14          mandatory validator   relation graph
      intents/leases       specialists        independent verifier  multi-step ranked
      cycle ledger         verifier/retester  auto-retest + gate    complete-sequence proof
      hybrid optional      chain/impact/rep   FP intelligence       demonstrated-only upgrade
             └───────────────┴───────┬───────┴────────────────┘
                                     ▼
              ToolGateway (scope · approvals · governance · provenance)
              HTTP · browser/proxy · recon · drift_test · memory/plan/assets
              playbooks · collab · chains/impact · planner · confined adapters
                                     ▼
              SQLite (schema v5) · evidence manifests · reports MD/HTML/JSON/SARIF
```

Full details: [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md). Independently versioned prompts/roles, verification lifecycle, planner, validation rules and chains are traced in [docs/V5_DEVLOG.md](docs/V5_DEVLOG.md) and [docs/V5_RESEARCH_MATRIX.md](docs/V5_RESEARCH_MATRIX.md).

## Finding lifecycle in v5

1. **Candidate** saved by lead/specialist with structured fields and at least one machine-verifiable evidence item (traffic/artifact ID; hashed content).
2. **Mandatory validator triage** (fresh validator stage): `proceed` requires a concrete vulnerability-specific validation plan; `reject` / `needs_evidence` exclude the candidate before the verifier and record lifecycle events/collaboration.
3. **Independent verification** (fresh verifier session and role): reproduces with fresh traffic/artifact evidence, baseline/negative control, alternative-explanation checks, class-specific evidence verification and impact/security relevance. Confirmed requires medium/high confidence and all required fields; potential/inconclusive/falsified recorded honestly.
4. **Mandatory automatic pre-promotion retest** (fresh retester session): fresh retest-owned evidence, comparison/control, no reuse of assessment/verifier evidence. Only `still_present` advances; fixed/partial/inconclusive/failure blocks promotion.
5. **Deterministic quality gate** (v5): validator proceed + verification integrity + deterministic fresh-evidence provenance/hash/specificity + automatic retest provenance/specificity + scope + policy eligibility + report completeness + concrete impact (hygiene rejected) + duplicate freedom + CWE/CVSS consistency.
6. **Promoted** findings feed the main Findings API/counts/reports and impact/chain stages. Rejected/falsified/duplicate/etc. remain in the internal Candidate verification queue with full lifecycle events. False-positive patterns are learned from curated traceable internal outcomes only (never target content).

## Dashboard (Carbon & Signal preserved)

Existing v1–v4 workspaces remain: Overview, Projects, Tasks, Findings, Reports, Approvals, Assets, Knowledge, Agents, Tools & skills, Integrations, Providers, System health, Settings, Audit, Chat workspace, Candidates, Chains, Impacts, Policies & scope, Prompts, Benchmarks. v5 additions:

- **Chat workspace** remains the primary entry point with structured intent/entity/plan handling, specialist assignment, coverage explanations and target isolation.
- **Task → Exploration:** planner cycle history (round/trigger/mode/summary/selected), node leases/claims/attempts/close reasons; **Task → Prompts:** playbook load ledger in addition to rendered prompt versions.
- **Prompts page:** deterministic prompt evaluation score by role, lowest-scoring prompts and playbook-load trace.
- **Chains:** rank score/rationale and relationship path (relation/relation-class/from→to) alongside hypotheses, test sequence and verification reasoning.
- **Impacts:** rank score/rationale and an Apply demonstrated-only severity upgrade button for completed `demonstrated` assessments with fresh evidence.
- **Tools & playbooks:** 38 structured playbooks and real external adapter status/versions.

## CLI and API highlights

The CLI (`drift`) mirrors the API and includes v4/v5 flows plus 0.2.0/0.3.0 additions (and `npm run benchmark:0_3` for the expanded benchmark): `drift prompts eval`, `drift prompts ab --role <role> --a <version> --b <version>`, `drift prompts outcomes [--task --role --version]`, `drift providers health [id]`, `drift providers reset-circuit <id>`, `drift playbooks [--role --query --budget]`, planner goal/hypothesis/intent/claim/cycle actions via gateway tools, settings flags `--plannerUseLlm`, `--plannerMaxCycles`, `--maxParallelSpecialists`, `--promptTokenBudget`, `--validatorMandatory` and provider resilience settings (`providerFailureThreshold`, `providerCooldownSeconds`, `providerFallbackEnabled`). API endpoints include `/api/prompts/evaluation`, `/api/prompts/outcomes`, `/api/prompts/ab`, `/api/providers/health`, `/api/providers/:id/health`, `POST /api/providers/:id/reset-circuit`, `/api/playbooks`, `/api/playbook-loads`, `/api/planner-cycles`, `/api/false-positive-intelligence`, `POST /api/impact-assessments/:id/apply-upgrade`. See [docs/CLI.md](docs/CLI.md) and [docs/API.md](docs/API.md).

## Benchmarks and honesty

- `npm run benchmark:v5 -- --repeats 1 --real-apps --out docs/BENCHMARK_V5.json` (or `node scripts/benchmark-v5.mjs ...`) produces separated datasets with Wilson confidence intervals, scenario tables and limitations. Current measured results are in [docs/BENCHMARK_V5.md](docs/BENCHMARK_V5.md).
- **Expanded 0.3.0 benchmark (`docs/BENCHMARK_0_3.*`):** execute `npm run benchmark:0_3` (add `-- --live-llm --model <id>` with an env-only key). Current recorded run: 45 deterministic checks/16 classes accuracy 1 (Wilson CIs in artifact; synthetic local labs), 6 hard negatives 0 FP, real OWASP Juice Shop Docker ground truth 7/7 safe observable facts + independent cross-check + real httpx adapter, live-model benchmark 8/8 checks on the free `deepseek/deepseek-v4.1-flash-1214-free` model at n=1/sample (explicitly small fixed fixtures, not general model intelligence), and competitor comparison harness with ARTEX availability probe succeeded but scan not executed / Strix unavailable and all competitor metrics/reported findings explicitly `null` (no invented scores). See [docs/BENCHMARK_0_3.md](docs/BENCHMARK_0_3.md) and [docs/COMPETITOR_COMPARISON_0_3.md](docs/COMPETITOR_COMPARISON_0_3.md).
- **Historical 0.2.0 live runs:** with a key supplied only via environment, the live TokenRouter model probe test passed (`tests/tokenrouter-live.test.ts`, ~55.1s; the free model above; chat/streaming/tool-calling/structured-JSON/reasoning/usage verified). The live prompt A/B harness was also executed (1 sample/case, 4 real requests): A (long DRIFT prompt) scored 44.4% (4/9) vs B (minimal baseline) 77.8% (7/9) on deterministic regex contract checks; latencies 48.1s vs 19.3s; 0 errors. Reported honestly in `docs/PROMPT_AB_LIVE_0_2.md` / `.json`; not a general model-quality or accuracy benchmark.
- **OWASP Juice Shop** real-app execution (v20.5.0 local Docker) ran safe recon/hunting probes and real httpx/nuclei adapters; reported as execution reliability/evidence capture on a real app, not full app precision/recall.
- **ARTEX/Strix comparison** is protocol + static architecture comparison only; no competitor scores were invented. See [docs/COMPARISON_V5.md](docs/COMPARISON_V5.md).
- **Hosted GitHub Actions** workflow file is present locally and in `docs/ci-example.yml`; token lacked `workflow` scope, so hosted CI execution status is reported honestly in [docs/TEST_REPORT.md](docs/TEST_REPORT.md).

## Tests and Windows validation

Test suites run locally against ephemeral authorized labs, scripted mock LLM (plumbing only, not model intelligence), and optional real external binaries. See [docs/TESTING.md](docs/TESTING.md) and [docs/TEST_REPORT.md](docs/TEST_REPORT.md) for the full test inventory, results and Wine/Windows validation. Run:

```bash
npm run typecheck
npm run build
npm test
npm run test:dashboard
DRIFT_WINE_TEST=1 DRIFT_WINE_PREFIX=/var/tmp/win/prefix DRIFT_WIN_NODE=/var/tmp/win/node-v22.23.3-win-x64/node.exe DRIFT_WINE_BIN=/usr/lib/wine/wine64 node --test --test-concurrency=1 dist/tests/windows-wine.test.js
```

## Documentation map

- [docs/VERSIONING.md](docs/VERSIONING.md) · [docs/CHANGELOG.md](docs/CHANGELOG.md) — pre-1.0 versioning policy and milestone changelog.
- [docs/AUDIT_0_1.md](docs/AUDIT_0_1.md) · [docs/AUDIT_V5.md](docs/AUDIT_V5.md) · [docs/AUDIT_V4.md](docs/AUDIT_V4.md) — current audit and historical audit findings/remediation.
- [docs/V5_DEVLOG.md](docs/V5_DEVLOG.md) — v5 delivery checklist/dev log; [docs/DEVLOG.md](docs/DEVLOG.md) — engineering history.
- [docs/BENCHMARK_V5.md](docs/BENCHMARK_V5.md) · [docs/BENCHMARK_V4.md](docs/BENCHMARK_V4.md) · [docs/COMPARISON_V5.md](docs/COMPARISON_V5.md) · [docs/V5_RESEARCH_MATRIX.md](docs/V5_RESEARCH_MATRIX.md) · [docs/PROMPT_AB_LIVE_0_2.md](docs/PROMPT_AB_LIVE_0_2.md) · [docs/BENCHMARK_0_3.md](docs/BENCHMARK_0_3.md) · [docs/COMPETITOR_COMPARISON_0_3.md](docs/COMPETITOR_COMPARISON_0_3.md)
- [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) · [docs/API.md](docs/API.md) · [docs/CLI.md](docs/CLI.md) · [docs/FEATURE_MATRIX.md](docs/FEATURE_MATRIX.md) · [docs/SECURITY.md](docs/SECURITY.md) · [docs/USER_GUIDE.md](docs/USER_GUIDE.md) · [docs/TESTING.md](docs/TESTING.md) · [docs/TEST_REPORT.md](docs/TEST_REPORT.md) · [docs/WINDOWS_TESTING.md](docs/WINDOWS_TESTING.md)
- [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md) · [LICENSE](LICENSE)
