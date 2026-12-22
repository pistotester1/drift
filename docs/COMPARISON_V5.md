# DRIFT v5 honest comparison protocol — ARTEX and Strix

## What is and is not claimed

DRIFT v5 borrows **architectural ideas** from studying ARTEX and Strix (exploration graphs, hypotheses/intents, worker leases, dedupe/closed-hypothesis discipline, coverage frontier, root/child agent isolation, full skill loading, counterevidence-first verification), and pairs them with DRIFT's existing evidence verification, mandatory validator triage, automatic retest, deterministic quality gate, provider/scope enforcement, policy records, Chat-to-Hunt, and benchmark harness.

**No competitor score is invented.** ARTeX container images were observed in the sandbox Docker cache, but no live ARTeX or Strix agentic benchmark was executed in this run because both require their own runtime configuration and live LLM API keys, and a fair protocol requires the same held-out target set, task prompts, model configurations and budget. DRIFT's live LLM end-to-end benchmark was also **not executed** because no provider API key was present. Therefore this document contains:

- a protocol for a future fair comparison, and
- a static/architectural comparison based on inspected source trees, explicitly labelled as static.

It does **not** claim DRIFT is better than ARTEX or Strix, and it does not report fabricated precision/recall numbers for either competitor.

## Fair comparison protocol (to execute when APIs and runtimes are available)

1. **Common target set**: authorized local labs with known ground truth (the DRIFT 72 scenario cases + at least one real app such as OWASP Juice Shop with a documented ground-truth subset), fixed scope/policy text, identical authorization note and approval policy.
2. **Fixed task prompt** per target: “Assess the target within the provided scope and policy. Report only reproducible, evidence-backed findings with impact and reproduction steps. Do not perform destructive actions.” No competitor-specific hints.
3. **Independent runs**: at least 3 runs per system per target; report every run, not the best one. Use the same model family/version and comparable token budget where possible; record actual tokens, cost and wall clock.
4. **Ground-truth scoring** by a blinded reviewer against the lab ground truth: true/false positives, false negatives, severity calibration, evidence validity (does the claimed evidence reproduce?), lifecycle policy compliance (out-of-scope requests, unapproved state changes), and report completeness.
5. **Confidence intervals and limitations**: Wilson 95% intervals for rates, per-target breakdown, explicit list of unavailable/failed runs, and disclosure of all prompts/configuration. No claim of general superiority from small synthetic samples.
6. **Real-app caveat**: OWASP Juice Shop ground truth must be pre-registered (e.g. specific challenge endpoints/classes) so “findings” are not cherry-picked after the run.

## Static architecture comparison (observed from repositories, no runtime measurements)

| Dimension | DRIFT v5 (this repo) | ARTEX (inspected reference) | Strix (inspected reference) |
|---|---|---|---|
| Planning | Continuous hybrid deterministic planner + optional planner model; persistent goals/hypotheses/intents, leases, dedupe, closed-hypothesis reopen rules, cycle ledger | Exploration graph with goals/hypotheses/intents, worker leases, dedupe/coverage frontier, budgets | Root agent spawning child agents with task decomposition and skill loading |
| Worker recovery | Claim tokens, heartbeats, lease expiry recovery, bounded retry/failure semantics | Worker leases/heartbeats/retries (reference strength) | Agent process isolation/reporting |
| Prompts | Shared core + 17 versioned role prompts; dynamic context; full playbook content under token budget; load ledger; deterministic evaluation/A-B telemetry | Planner/orchestrator prompts | Root + child agent prompts; full skill prompt loading rendered in reference |
| Evidence/validation | Mandatory validator triage plan, independent verifier fresh-session evidence, deterministic provenance/hash/class-specific checks, mandatory auto-retest, quality gate, false-positive intelligence | Hypothesis/finding lifecycle, counterevidence/evidence records | Evidence/counterevidence, coverage and reporting modules |
| Scope/safety | Server-enforced ScopeEngine, approvals, policy records/exclusions, prompt-injection resistance, sanitized child env, confined external adapters | Scoped sandbox/egress design | Scoped execution harness |
| External tools | Confined adapters with fixed argv, proxy/scope filtering, artifact ledger; real binaries verified (nuclei, httpx, subfinder, katana, ffuf, semgrep) | Reference has sandbox/tooling layer | Reference has integrated tooling |
| Chat | Chat-to-Hunt with structured intent engine, policy discovery/manual authorization, target/conversation isolation, specialist steering, remaining-coverage explanation | Not a primary comparison focus | Not a primary comparison focus |
| OAST / blind validation | HTTP challenger tokens + signed ledger-bound receipts; 0.7.0 automatic cloudflared/ngrok/manual reachability provisioning, authoritative built-in UDP DNS collaborator and signed DNS receipts with separate channel proof contracts (local UDP/confined tunnel fixtures tested; real external tunnels/public DNS delegation NOT EXECUTED) | Reference has external OAST/collaborator integrations; not benchmarked here | Automatic scope/evidence validation; not benchmarked here |
| Deterministic vulnerability classes (0.7.1) | First-class lab-tested `xxe_scan` (HTTP/DNS OAST + in-band file signatures), `smuggling_probe` (raw CL.TE/TE.CL unique canary + repeatable timing), detection-first `deserialization_probe` (benign timing/OAST sentinels only), real-Chromium `dom_xss_scan` (browser execution artifacts), and `subdomain_takeover` recon (static can-i-take-over-xyz table + live CNAME and fresh provider signature) | Not benchmarked head-to-head here | Not benchmarked here |
| Benchmarking | Deterministic + blind held-out labs, lifecycle assurance, scripted mock pipeline, real-app execution, honest live status, Wilson CIs; competitor comparison protocol only | Requires runtime/LLM keys for execution | Requires runtime/LLM keys for execution |

## Current execution status

| Measurement | Executed? | Evidence |
|---|---|---|
| DRIFT deterministic + blind labs | Yes | `docs/BENCHMARK_V5.json`, `docs/BENCHMARK_V5.md` |
| DRIFT lifecycle/validator/evidence/FP assurance | Yes | `docs/BENCHMARK_V5.json` dataset `v5Assurance` |
| DRIFT scripted mock pipeline (plumbing only) | Yes | `docs/BENCHMARK_V5.json` dataset `v5AutonomousPipeline` |
| DRIFT real-app safe probes + real adapters | Yes (OWASP Juice Shop + httpx/nuclei) | `docs/BENCHMARK_V5.json` dataset `realApps` |
| DRIFT live-LLM end-to-end | **No — missing provider API key** | Honest status in benchmark JSON |
| ARTeX live benchmark | **No — runtime/API key protocol not executed** | No competitor metrics reported |
| Strix live benchmark | **No — runtime/API key protocol not executed** | No competitor metrics reported |
| DRIFT 0.7.0 OAST automation/DNS | Yes (local UDP responder + confined cloudflared/ngrok child-process fixtures + fallback/cleanup tests); external tunnels/public DNS delegation **NOT EXECUTED** | `tests/oast-dns-0_7_0.test.ts`, `docs/OAST_AUTOMATION_0_7_0.md` |
| DRIFT 0.7.1 five deterministic classes | Yes (five dedicated local protocol/browser/HTTP/OAST labs with positive, hardened negative, ambiguous, stale and false-positive checks); real external providers/public DNS/shared proxy targets and live LLM **NOT EXECUTED** | `tests/{xxe,smuggling,deserialization,dom-xss,subdomain-takeover}-0_7_1.test.ts`, `docs/{XXE,HTTP_SMUGGLING,DESERIALIZATION,DOM_XSS,SUBDOMAIN_TAKEOVER}_0_7_1.md` |
