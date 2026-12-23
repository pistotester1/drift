# DRIFT Versioning Policy

DRIFT uses two independent version axes:

1. **Product release version** (`package.json`, `VERSION` in `src/shared/types.ts`, CLI `--version`, `/api/health`, dashboard footer, release notes, benchmark metadata).
2. **Database schema version** (`schema_meta.schema_version`, currently **10**; schema v5 was used through 0.3.1, 0.3.2 introduced additive schema v6 for parameter-aware coverage, 0.4.1 introduced additive schema v7 for encrypted task identities, 0.5.0 introduced additive schema v8 for the OAST HTTP collaborator ledger and incremental analysis cache, 0.6.1 added the additive retest `run_id` column while keeping v8, 0.7.0 introduced consolidated additive schema v9 for the DNS collaborator/receipt/task-reachability tables plus the reserved 0.8.0 FP pattern table, 0.7.1 kept v9, 0.8.0 added additive schema v10 ensuring/activating the reserved `fp_discovered_patterns` table and indexes without rewriting released v9 history, and 0.8.1 keeps v10 unchanged). The schema version is a storage/migration contract and is **not** derived from the product release version.

## Historical transition (honest record)

- DRIFT v2, v3, v4 and v5.0.0 were historical development labels. The v5.0.0 codebase (schema v5, 38 playbooks, 17 prompts, v5 audit/benchmark artifacts) is preserved in git history and historical docs (`docs/AUDIT_V5.md`, `docs/BENCHMARK_V5.*`, `docs/V5_DEVLOG.md`, etc.).
- Starting with the next development cycle, product releases adopt a **controlled pre-1.0 strategy** instead of incrementing a marketing major version every iteration. The first controlled development milestone is **0.1.0**.
- This transition is a versioning normalization, **not** a downgrade of features and **not** a schema change: database schema remains **5**, migrations remain additive/idempotent from v3/v4/v5 data, and all existing capabilities/data are preserved.
- Historical artifacts that mention 5.0.0 remain accurate for the date they were produced. New artifacts use the pre-1.0 version sequence.

## Intended progression

| Version | Meaning |
| --- | --- |
| `0.1.0` | Delivered: audit, versioning transition, evidence/lifecycle hardening |
| `0.1.1` | Delivered: continuous multi-cycle planner, event-driven replanning, recovery/retries, duplicate prevention, bounded parallel specialist dispatch |
| `0.1.2` | Delivered: relationship-grounded cross-service chains, counterevidence/pruning, per-step fresh chain proof, context-aware impact ranking and evidence-checked demonstrated-only upgrade |
| `0.2.0` | Delivered: expanded hunting actions/labs, explicit role prompt contracts/retrieval signals/outcome-linked evaluation + live A/B harness, Chat ambiguity + multi-intent execution, provider circuit breaker/capability-aware fallback/cost basis |
| `0.2.1` | Delivered: reliability/performance/filesystem/concurrency/recovery hardening — artifact realpath containment + streaming hashes, playbook cache, planner lease/token/single-shot hardening, adapter process-tree/watchdog/output/JSON edge cases, browser in-flight recovery, restart/migration integrity, Wine timeout robustness |
| `0.3.0` | Delivered: expanded independent 0.3 benchmark (new classes/hard negatives/chains/stateful/recovery/performance), real-app ground truth, executed live-model decision/contract benchmark, reproducible competitor comparison harness with explicit null metrics |
| `0.3.1` | Delivered: proof-grade evidence analyzers and contracts (authz/JWT/OAuth/session/GraphQL/API/XSS-CSP/info/CSRF/CORS/cache/race/HPP/proto/injection/redirect/upload/WebSocket/impact), 84 benign fixtures zero confirmations, explicit blocker waiver finish gate, coverage evidence/waiver enforcement |
| `0.3.2` | Delivered: parameter/location/identity/auth-state-aware coverage model (schema v6), semantic class inference, OpenAPI/GraphQL/parameter ingestion, structured hunting writes, parameter-aware planner/finish gate/dashboard/report integration, 40-parameter acceptance test |
| `0.4.0` | Delivered: lifecycle-wide discovery/mapping/testing/validation/reporting planning, idempotent discovery workflow seeding, persistent discovery budget/depth limits, validated structured hybrid planner proposals that measurably affect selection or are honestly labeled deterministic |
| `0.4.1` | Delivered: first-class encrypted identities (schema v7) with stored refs/refresh/restart persistence, task token/USD/time and specialist turn budgets, and deterministic explainable verification priority queue |
| `0.5.0` | Delivered: first-class OAST collaborator (schema v8) with persistent tokens/interactions, blind `oast_probe` baseline/attack flow, HMAC-signed ledger-bound receipt artifacts, gateway/deterministic proof contracts rejecting forged/stale callbacks, REST/CLI/tool/dashboard parity and remote callback base configuration |
| `0.5.1` | Delivered: deterministic capability profiles and provider→consumer capability transition checks for chains/impact, persistent incremental analysis cache (cached repeat, changed-finding/pair evaluation, context invalidation, restart persistence), capability rationale in impact hypotheses, and tool/API/CLI analysis+cache visibility |
| `0.6.0` | Delivered: reproducible end-to-end multi-target agent benchmark (concurrent vulnerable web, safe control and blind OAST SSRF targets with isolated scripted mock LLM providers) measuring promoted-only precision/recall, false-draft blocking, ledger-verified OAST proof, task/provider/target isolation, honest not-executed live/real-app/competitor statuses; final typecheck/full-suite/Wine verification recorded; still pre-1.0 (not 1.0.0) |
| `0.6.1` | Delivered: strict retest run/session ownership (additive `promotion_retests.run_id`, crash recovery), artifact O_NOFOLLOW/fstat TOCTOU hardening, OAST adversarial receipt/ledger/substitution/replay tests, paginated bounded chain/impact analysis with explicit completeness, corrected candidate-level multi-target benchmark methodology, current-version audit and expanded CI workflow; schema v8 |
| `0.7.1` | Delivered: five deterministic vulnerability classes with dedicated actions/analyzers/proof contracts — XXE (HTTP/DNS OAST + in-band file signatures), HTTP request smuggling/desync (confined raw adapter, CL.TE/TE.CL bounded fresh connections, unique canary), detection-first deserialization (benign timing/OAST sentinels only, no destructive gadgets), automated DOM XSS (scope-enforced Chromium browser-captured marker execution artifacts), and subdomain takeover (static can-i-take-over-xyz table, live CNAME + fresh provider unclaimed signature); role/planner/coverage integration and five dedicated lab test suites; schema v9 unchanged |
| `0.7.0` | Delivered: automatic OAST reachability provisioning (confined cloudflared/ngrok/manual fallback, persisted task metadata, capability_degraded events/report methodology, child cleanup), authoritative UDP DNS collaborator and signed DNS receipts with channel-separated HTTP/DNS proof contracts, `oast_probe channel=http|dns|both` + nslookup/dig primitives, API/CLI/dashboard/settings parity; consolidated schema v9 migration |
| `0.8.0` | Delivered: shared dynamic-noise normalization utility, global cross-task rejection-reason mining (`DiscoveredPatternMiner`, Jaccard/ngram clustering, medoid representative, stability, curated exclusion, >=5 members/>=2 tasks eligibility, duplicate-free repeated mining), schema v10 additive migration activating `fp_discovered_patterns`, human confirmation/dismissal API+CLI with audit provenance, `[discovered]` vs `[curated]` lessonsFor tags, and honest limitations documentation |
| `0.8.1` | Delivered: audit of all 17 prompt roles (`ROLE_AUDIT`/`docs/ROLE_AUDIT_0_8_1.md`), measured per-role token telemetry, opt-in `orchestrationMode: full|lean` default-full feature flag, deterministic validator triage folding reusing existing scope/policy/evidence/category contracts, lean cap of 4 LLM role categories (lead/planner, specialist/hunter, verifier, retester), skipped optional LLM chain/impact/review/reporter stages with deterministic proposals preserved/inconclusive, scripted-mock full-vs-lean benchmark accounting with parity and honest not-live-cost limitations; schema v10 unchanged |
| `0.3.x+` / `1.0.0` | Further hardening/independent reproduction when warranted; **1.0.0 only when genuine release criteria are met** (stable API/schema, sustained reliability, broad benchmarks, documented limitations, independent reproducibility) |
| `0.3.0` | Expanded independent benchmarks, real-app ground truth, reproducible competitor comparison where executable |
| … | Continue incrementally; **1.0.0 only when genuine release criteria are met** (stable API/schema, sustained reliability, broad benchmarks, documented limitations, independent reproducibility) |

## Rules

- Do not bump the product major version for file-count or iteration volume.
- Do not rename/downgrade database schema when product version changes.
- Keep `package.json`, shared `VERSION`, CLI/health output, dashboard display, documentation, benchmark metadata and release notes consistent.
- Every release must document exact commit, tests actually run, benchmark results, unresolved limitations and environment-blocked items honestly.
- No fake releases, no premature stability claims, no fabricated live-model/competitor results.
