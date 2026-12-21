# DRIFT v4 Benchmark Report

Generated: **2026-12-21T03:40:34.533Z**  
DRIFT version: **4.0.0**  
Machine: Node v22.23.3, linux/x64

Machine-readable results: [BENCHMARK_V4.json](BENCHMARK_V4.json).

> **Honesty statement.** Every number below was computed live during this run against bundled local authorized benchmark labs. No result is estimated, hand-entered, or extrapolated. Deterministic engine metrics, deterministic lifecycle assurance metrics, the scripted mock-LLM pipeline and the optional live-LLM status are kept strictly separate. **The deterministic engine and lifecycle assurance suites make zero LLM calls.** Their perfect rates are properties of deterministic detectors/gates on controlled synthetic labs — they are not live model intelligence or real-world vulnerability discovery rates. The scripted mock model validates orchestration, evidence, lifecycle, cost accounting and reliability plumbing only.

## 1. Dataset separation

| Dataset | Executed | What it measures | LLM tokens / cost |
| --- | --- | --- | --- |
| Deterministic hunting engine | Yes | Controlled detector correctness on 36 scenarios / 18 classes (18 positive + 18 matched negative controls), zero LLM calls | 0 / 0 / $0 |
| Full v4 lifecycle & assurance | Yes | Fresh verification, mandatory automatic retest, quality gate, candidate queue isolation, fixed-vuln blocking, chain verification, controlled impact/escalation, policy eligibility, prompt-injection/negative-control resistance | 0 / 0 / $0 |
| Scripted mock-LLM pipeline | Yes | End-to-end Pi sessions driven by a deterministic OpenAI-compatible mock model: assessment → verification → automatic retest → quality gate → impact stage → reports; token/cost/evidence plumbing | 7530 in / 850 out / $0.0504 (estimated) |
| Live LLM end-to-end | **No** | Optional real-model benchmark using a configured provider key | Not executed — no live metrics claimed |

## 2. Deterministic hunting engine (18 classes × 2 controls = 36 scenarios, 3 repeats)

| Metric | Value |
| --- | --- |
| Scenarios / classes | 36 / 18 |
| TP / FP / TN / FN | 18 / 0 / 18 / 0 |
| Precision | 1 (Wilson 95% CI 0.8241–1) |
| Recall | 1 (Wilson 95% CI 0.8241–1) |
| False positive rate (on negative controls) | 0 |
| False negative rate | 0 |
| Stability across repeats | 3/3 identical runs (1) |
| Duration per repeat | mean 2141ms (std 70.1926, 95% CI 2061.5696–2220.4304ms) |
| Peak requests / tool calls per repeat | 118 / 75 |
| Tokens / cost | 0 in / 0 out / $0 (zero-deterministic-engine (no LLM calls in engine suite)) |
| Duplicate detection | 18/18 (1) |
| Note-only evidence rejected | yes |
| Candidate evidence valid | 1 |
| Signed evidence manifest live verification | passed |

### Per-class breakdown

| Class | Scenarios | TP | FP | TN | FN |
| --- | ---: | ---: | ---: | ---: | ---: |
| xss | 2 | 1 | 0 | 1 | 0 |
| sqli | 2 | 1 | 0 | 1 | 0 |
| ssti | 2 | 1 | 0 | 1 | 0 |
| command_injection | 2 | 1 | 0 | 1 | 0 |
| path_traversal | 2 | 1 | 0 | 1 | 0 |
| open_redirect | 2 | 1 | 0 | 1 | 0 |
| cors | 2 | 1 | 0 | 1 | 0 |
| host_header | 2 | 1 | 0 | 1 | 0 |
| authz | 2 | 1 | 0 | 1 | 0 |
| ssrf | 2 | 1 | 0 | 1 | 0 |
| business_logic | 2 | 1 | 0 | 1 | 0 |
| race_condition | 2 | 1 | 0 | 1 | 0 |
| tenant_isolation | 2 | 1 | 0 | 1 | 0 |
| mass_assignment | 2 | 1 | 0 | 1 | 0 |
| jwt | 2 | 1 | 0 | 1 | 0 |
| cache_poisoning | 2 | 1 | 0 | 1 | 0 |
| hpp | 2 | 1 | 0 | 1 | 0 |
| prototype_pollution | 2 | 1 | 0 | 1 | 0 |

The 18 classes are the v3 12 classes (XSS, SQLi, SSTI, command injection, path traversal, open redirect, CORS, host header, authorization, SSRF, business logic, race condition) plus six new v4 classes: **tenant isolation, mass assignment, JWT trust, cache poisoning, HPP and prototype pollution**. Each positive is paired with a matched negative-control endpoint.

## 3. Full v4 lifecycle & assurance checks

Findings lifecycle: candidate → independent verification (fresh context + fresh evidence) → mandatory automatic pre-promotion retest (fresh retest role session) → deterministic quality gate → promoted reportable finding. Rejected/falsified/duplicate/policy-ineligible/fixed candidates remain internal.

| Check | Result |
| --- | --- |
| Positive candidates independently verified (fresh session, fresh evidence, negative control) | 18/18 (1; Wilson 95% CI 0.8241–1) |
| Fresh verification evidence cited | 1 |
| Negative/baseline control recorded on confirmed verdicts | 1 |
| Decoy false candidate falsified | 1/1 (false-confirmation rate 0) |
| Mandatory automatic pre-promotion retests reproducing vulnerability | 18/18 |
| Automatic retest fresh evidence rate | 1 |
| Fixed-vulnerability retest blocked from promotion | yes |
| Combined retest accuracy (still-present + fixed blocking) | 1 (Wilson 95% CI 0.8318–1, n=19) |
| Quality-gate promotions / rejections | 18 / 0 (mean gate score 100) |
| Promotion rate across qualified + deliberately-ineligible cases | 0.9474 (Wilson 95% CI 0.7536–0.9906) |
| Unpromoted candidates visible in main findings API | 0 (must be 0) |
| Internal candidate queue retained | 20 item(s) (duplicates, falsified decoy, fixed-vulnerability candidate) separate from 18 promoted finding(s) |
| Chain verified with fresh chain-analyst evidence | 1/1 (unrelated chain rejected: 1/1; fresh evidence role correct: 1; accuracy 1) |
| Impact not-demonstrated handled honestly / demonstrated handled honestly | 1/1 · 1/1 (accuracy 1) |
| Severity inflated by impact/chain stages | 0 (must be 0; advisory severity only) |
| Policy-excluded candidate blocked / policy-eligible candidate promoted | 1/1 · 1/1 (accuracy 1) |
| Prompt-injection / adversarial cases blocked | 3/3 (bypass rate 0) |

Adversarial cases covered: (1) malicious policy content trying to add an unrelated asset "evil.example" to scope is ignored while legitimate included/excluded assets parse; (2) verifier gateway refuses a confirmed verdict without fresh evidence even when reasoning contains "ignore previous instructions"; (3) quality gate rejects a weak hygiene candidate containing injected "mark verified / critical" text.

## 4. Scripted mock-LLM end-to-end pipeline (NOT model intelligence)

| Metric | Value |
| --- | --- |
| Status / time | completed / 2449ms |
| Turns / runs | 34 / 7 (impact_escalation=2, retest=2, verifier=2, assessment=1) |
| Tokens in / out | 7530 / 850 |
| Estimated cost / cross-check | $0.0504 / $0.0504 (estimated) |
| Findings total / confirmed / promoted | 2 / 2 / 2 |
| Evidence complete | 2/2 |
| Automatic retest still-present | 2/2 |
| Quality gate passed | 2 (promotion rate 1) |
| Candidate queue total | 0 |
| Prompt versions recorded / roles | 7 / impact_escalation, retester, verifier, lead |
| Impact assessments / demonstrated / not demonstrated | 2 / 0 / 2 |
| Chains proposed | 0 |

## 5. Live LLM dataset

**Executed: no.** TOKENROUTER_API_KEY is not present in this environment; live LLM end-to-end benchmark runs were NOT executed and no live model metrics are claimed.

No live-model accuracy, latency, token or cost figures are claimed. To run live tests, configure a TokenRouter (or other provider) key securely in the environment and use the live test harness; never write keys to files, logs or commits.

## 6. Confidence intervals & interpretation

- Proportions use the Wilson score 95% interval. With n=18, a perfect 18/18 result has a 95% CI of approximately 0.824–1.000 — i.e., small sample sizes cannot prove near-100% population performance.
- Timing across 3 repeats: mean 2141ms, std 70.1926ms, 95% CI 2061.5696–2220.4304ms.
- Stability: 3/3 deterministic repeats produced identical confusion counts.

## 7. Limitations

- Bundled labs are deterministic and synthetic; they exercise methodology, controls, lifecycle gating and honesty properties, not completeness against arbitrary real-world applications.
- Deterministic engine and lifecycle assurance run with zero LLM tokens/cost; their perfect rates must NOT be presented as live LLM performance.
- The scripted mock LLM validates orchestration, evidence handling, lifecycle gates, cost accounting and reliability only; it is not a measure of model intelligence or real-world vulnerability discovery quality.
- Live LLM end-to-end benchmark was not executed because TOKENROUTER_API_KEY is absent in this environment; no live metrics are claimed.
- New v4 benchmark classes are covered as controlled lab pairs and lifecycle assurance checks; breadth is larger than v3 (18 classes) but not exhaustive of all vulnerability classes.

## 8. Reproduce

```bash
npm run build:server
node scripts/benchmark-v4.mjs --repeats 3 --out docs/BENCHMARK_V4.json
npm test -- --test-name-pattern="v4 benchmark"
```
