# DRIFT v5 benchmark report

Generated from `docs/BENCHMARK_V5.json` by `node scripts/benchmark-v5.mjs --repeats 1 --real-apps --out docs/BENCHMARK_V5.json` on 2026-12-21 (Linux x64, Node v22.23.3, local authorized labs / Docker). Every number below is computed from actual execution in this environment. No 99% claim is made; synthetic labs, scripted mock data, real-app execution, live-model status and competitor comparison are reported **separately**.

## Headline (separated — not a single blended score)

| Dataset | Executed | Result | Confidence / note |
|---|---|---|---|
| v4 baseline deterministic engine (36 scenarios / 18 classes) | Yes | Precision 1.000 [0.8241, 1.0], Recall 1.000 [0.8241, 1.0], FPR 0.000, accuracy 1.000; 0 tokens/$0 | Wilson 95% CIs (n=18 positives, 18 negatives); synthetic lab |
| v5 development scenarios (12 scenarios / 6 classes) | Yes | 6 TP, 0 FP, 6 TN, 0 FN; precision/recall 1.000 [0.6097, 1.0], FPR 0.000 [0.0, 0.3903], accuracy 1.000 [0.7575, 1.0] | New actions + hard negatives; Wilson 95% CIs |
| v5 blind held-out dataset (24 scenarios / 12 classes) | Yes | 12 TP, 0 FP, 12 TN, 0 FN; precision/recall 1.000 [0.7575, 1.0], FPR 0.000 [0.0, 0.2425], accuracy 1.000 [0.862, 1.0] | Unseen paths/parameter names; matched negatives; Wilson 95% CIs |
| Combined deterministic coverage across reports | Yes | **72 scenarios / 19 classes** (v4 36/18 + v5 dev 12 + blind held-out 24) | Distinct scenario cases; no blended model claim |
| v4 baseline lifecycle assurance (re-run under v5 code) | Yes | 18/18 verified, fresh verification evidence 1.0, negative control 1.0, decoy falsified, 0 false confirmations; auto-retest 18/18 still_present + fixed blocked; 18 promoted/18, 0 unpromoted visible in main findings; internal candidate queue 20; chain 1/1 verified + 1/1 unrelated rejected, fresh role correct; impact not_demonstrated/demonstrated correct, no severity inflation; policy excluded blocked + eligible promoted; adversarial 3/3 blocked; quality gate mean 100 | Mandatory validator triage now runs in this pipeline; lifecycle gate now includes deterministic v5 evidence checks |
| v5 assurance checks | Yes | Validator: proceed without plan rejected, proceed with plan recorded, needs_evidence recorded, quality gate requires proceed. Deterministic evidence: encoded XSS rejected, fresh verifier provenance passes, reused assessment evidence rejected. FP intelligence: 10 curated patterns, 1 observed encoded-reflection rejection, lessons non-empty, internal-only source note. Playbook retrieval: 4 selected within 8000-token budget (≈3080 tokens), 9 omitted with reasons, full content hashes. Demonstrated-only severity upgrade: hypothetical rejected, demonstrated applied (medium→high). | Direct service/gateway assertions (`tests/v5-benchmark.test.ts`) |
| v5 autonomous pipeline (scripted mock LLM, plumbing only) | Yes | Status completed; 2 findings promoted; planner cycles 1 (`hybrid`), planner LLM calls 3, specialist dispatches 2; mandatory validator prompts 2 / triage proceed events 2; prompt versions 15 across 7 roles; prompt evaluation average 98/100 across 7 roles; playbook loads 75 entries / 10 unique playbooks; tokens 14,190 in / 1,675 out; cost $0 (unknown mock pricing); FP patterns curated 10 | Drives real Pi agents/gateway/orchestrator with deterministic mock LLM; **not** model intelligence |
| Scripted mock LLM end-to-end (v4 baseline pipeline, v5 code) | Yes | Completed in 4.5s, 12 runs (assessment 1, validator 2, verifier 2, retest 2, impact_escalation 5), 2/2 confirmed/promoted/quality gate, 10,950 in / 1,300 out tokens, $0.07425 estimated (cross-check matched); 5 impacts recorded not_demonstrated, 0 inflated | Plumbing/cost/evidence only — not model intelligence |
| Live LLM end-to-end / live prompt A/B | **No** | Not executed: `TOKENROUTER_API_KEY` is not present. **No live accuracy/cost/latency metrics are claimed.** Optional live test skips cleanly; prompt A/B endpoint reports `liveLlmAbExecuted=false`. | Environment-blocked |
| Real app: OWASP Juice Shop v20.5.0 (Docker) | Yes | 11/11 safe tools succeeded; 36 traffic captures; 2 adapter runs (httpx + nuclei with local benign template) completed with artifact ledger; 2 candidate observations (SQLi error-signature lead on `/rest/products/search`, nuclei version-endpoint lead) | Safe recon/hunting + real adapter execution; **not** full precision/recall (no exhaustive ground truth) |
| ARTEX / Strix comparison | **No** | Protocol + static architecture comparison only; no invented competitor scores. | Requires common runtime + API keys; see [COMPARISON_V5.md](COMPARISON_V5.md) |

## What the v5 development dataset covers (12 scenarios, 6 classes)

- `mass_assignment` action: positive `PATCH /api/v5/profile` accepts over-posted `role=admin`; negative allowlisted `/api/v5/safe/profile` keeps `role=user`.
- `idor_scan`: positive `/api/v5/users/{id}` alternate-object sensitive access vs owner baseline; negative `/api/v5/safe/users/{id}` ownership 403.
- `session_compare` (`tenant_isolation`): positive bob session receives alice tenant records; safe endpoint 403.
- `xss`: encoded reflection negative (`/api/v5/encoded`) vs raw attribute-context reflection positive (`/api/v5/attr`).
- `sqli`: error signature positive (`/api/v5/sql`) vs reflected input negative without DB error/differential (`/api/v5/search`).
- `ssrf`: loopback callback positive (`/api/v5/fetch-vuln`) vs no-fetch negative (`/api/v5/fetch-safe`).

## Blind held-out dataset (24 scenarios / 12 classes)

Unseen local lab paths/parameter names with matched positive and negative controls for `xss`, `sqli`, `mass_assignment`, `idor`, `tenant_isolation`, `open_redirect`, `cors`, `cache_poisoning`, `ssrf`, `hpp`, `prototype_pollution`, `host_header`: 12 TP, 0 FP, 12 TN, 0 FN; evidence-valid rate 1.0. It was separated from development tuning and is synthetic — not a third-party benchmark.

## Real external binaries verified in this environment

| Binary | Version | Real scoped execution in tests/benchmark |
|---|---|---|
| nuclei | v3.11.1 | Local benign detection template against local labs/Juice Shop; raw JSONL artifact, scope post-filter, lead-only observations |
| httpx | v1.13.1 | HTTP probe/tech detect on local labs/Juice Shop; results filtered in scope; raw artifact |
| ffuf | v2.3.0 | FUZZ content discovery against local lab; JSON results parsed/scope-filtered |
| katana | v1.9.0 | Crawl against local lab through egress proxy |
| semgrep | 1.190.0 | Local rule scan of task workspace source; finding parsed as lead |
| subfinder | v2.17.0 | Availability/version verified; passive OSINT remains explicit opt-in |

Fixes required for real binaries: httpx concurrency flag `-t` (removed `-c`), Python `httpx` CLI shadowing guard on Linux PATH, semgrep system install so sanitized adapter `HOME` can import module.

## Real-app execution detail (OWASP Juice Shop v20.5.0)

- Local Docker container `bkimminich/juice-shop:latest`, version `20.5.0`, target on loopback; authorized local benchmark.
- Safe recon: fingerprint (title OWASP Juice Shop), robots, security headers, OpenAPI discovery (not found).
- Safe controlled probes: `sqli_scan` on `/rest/products/search?q=apple` (1 candidate lead — SQL error signature), `xss_scan` (negative), `cors` (negative), `cache_probe` (negative), `open_redirect` (negative). Lead-only; not promoted.
- Real adapters: httpx run (1 parsed result) and nuclei run with a local benign template matching `/rest/admin/application-version` (1 candidate lead).
- This measures real-app execution reliability, evidence/traffic capture and confined adapter behavior — **not** full real-app vulnerability precision/recall, because no exhaustive ground-truth subset or live LLM agent run was executed.

## Confidence intervals (Wilson 95%)

| Dataset | Metric | k/n | Rate | 95% CI |
|---|---|---|---|---|
| v5 development | precision | 6/6 | 1.000 | [0.6097, 1.0000] |
| v5 development | recall | 6/6 | 1.000 | [0.6097, 1.0000] |
| v5 development | FPR | 0/6 | 0.000 | [0.0000, 0.3903] |
| v5 development | accuracy | 12/12 | 1.000 | [0.7575, 1.0000] |
| blind held-out | precision | 12/12 | 1.000 | [0.7575, 1.0000] |
| blind held-out | recall | 12/12 | 1.000 | [0.7575, 1.0000] |
| blind held-out | FPR | 0/12 | 0.000 | [0.0000, 0.2425] |
| blind held-out | accuracy | 24/24 | 1.000 | [0.8620, 1.0000] |
| v4 baseline | precision/recall | 18/18 | 1.000 | [0.8241, 1.0000] |
| v4 baseline lifecycle | verification accuracy | 18/18 | 1.000 | [0.8241, 1.0000] |

## Limitations and truthfulness notes

1. Synthetic deterministic labs measure controlled hunting actions and negative-control discipline, not autonomous LLM performance on arbitrary production systems.
2. The blind held-out dataset uses a separate local lab and unseen paths/parameter names, reducing overfitting risk, but it is still synthetic and finite; CIs show small-sample uncertainty.
3. Scripted mock-LLM results verify orchestration, planner cycles, mandatory validator, evidence gating, prompt/playbook telemetry and cost accounting only; they are not model intelligence.
4. Live LLM benchmark/live prompt A/B were **not executed** (no provider key); no live model metrics are claimed.
5. Real-app execution (Juice Shop) is execution-reliability/evidence-capture evidence, not a full app precision/recall benchmark; candidate observations are leads only.
6. No ARTEX/Strix score was measured or invented; comparison is protocol/static only.
7. Windows/Wine runtime validation is compatibility-layer evidence, not native Windows hardware; see [TEST_REPORT.md](TEST_REPORT.md).
8. No 99% claim is made anywhere; datasets and scope are explicitly bounded.

## Reproduce

```bash
npm run build:server
node scripts/benchmark-v5.mjs --repeats 1 --real-apps --out docs/BENCHMARK_V5.json
# real-app dataset starts a local Docker container only when --real-apps is passed and the image is present;
# otherwise it reports executed=false with an explicit unavailableReason.
```
