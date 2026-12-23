# DRIFT 0.9.2 Multi-Application Benchmark (0.9.2)

Generated: 2026-12-23T04:13:01.592Z · Status: **EXECUTED**

> Layer-separated benchmark. Deterministic action-layer metrics, orchestration/lifecycle (scripted mock LLM) metrics and live-model metrics are never blended. Every number below was measured in the recorded run; unexecuted environments/metrics are explicitly marked.

## Frozen dataset and environment

- Manifest index hash: `ccafd89fe6239da61ec9410afad7ae21d5ade1e431b7608dacae5ca01ba192a3`; frozen=true; frozenAt=2026-12-23
- Environments: 14; scenarios: 72 (independent ground truth, paired negative controls, held-out scenarios)

| Environment | Kind | Scenarios | Pos | Neg | Held-out | Manifest hash |
| --- | --- | --- | --- | --- | --- | --- |
| juice-shop | real-docker | 8 | 4 | 4 | 0 | `4e0c3cb26c204fbe…` |
| dvwa | local-http-replica | 14 | 7 | 7 | 2 | `38368ea914c6bab4…` |
| webgoat | local-http-replica | 6 | 3 | 3 | 0 | `fc7b4cd8ea504aa9…` |
| crapi | local-http-replica | 4 | 2 | 2 | 0 | `cc4568167e16a859…` |
| saas-multitenant | local-http-replica | 6 | 3 | 3 | 2 | `936f505656b83ba5…` |
| oauth-oidc | local-http-replica | 4 | 2 | 2 | 0 | `44a5a6935c1e360b…` |
| graphql-app | local-http-replica | 2 | 1 | 1 | 0 | `0c7ce21335dbed53…` |
| websocket-app | local-http-replica | 2 | 1 | 1 | 0 | `00ad3cc0afea3b88…` |
| file-handling | local-http-replica | 4 | 2 | 2 | 0 | `8a012d3cdb3a00a3…` |
| business-workflows | local-http-replica | 4 | 2 | 2 | 0 | `a32d417cd7721f04…` |
| csrf-cors | local-http-replica | 4 | 2 | 2 | 0 | `d006b5b82cc1e8ca…` |
| blind-injection | local-http-replica | 2 | 1 | 1 | 0 | `a45758a23ec1e5cf…` |
| mcp-agentic | local-http-replica | 8 | 4 | 4 | 0 | `91c05db9cfeac375…` |
| waf-protected | local-http-replica | 4 | 2 | 2 | 0 | `dd9f785f4eb76325…` |

## Layer 1 — Deterministic action detection (separate; no live model)

- Config: rounds=2, environments selected=14, action-evaluated=13, scenarios=72, model=none, modelCalls=0, tokensIn/out=0/0, cost=0 (deterministic-local-no-provider-calls)
- Confusion: TP=64, FP=0, TN=64, FN=0; evaluated=128, positives=64, negatives=64
- Precision: 1 (95% CI 0.9434–1; 64/64)
- Recall: 1 (95% CI 0.9434–1; 64/64)
- False-positive rate: 0 (95% CI 0–0.0566; 0/64)
- False-negative rate: 0 (95% CI 0–0.0566; 0/64)
- Evidence acceptance/rejection accuracy: 1 (95% CI 0.9709–1; 128/128) (acceptance 1 (95% CI 0.9434–1; 64/64); rejection 1 (95% CI 0.9434–1; 64/64))
- Independent analyzer verification agreement: 1 (95% CI 0.9709–1; 128/128) (128/128; disagreements=0)
- Held-out scenarios: {"evaluated":8,"tp":4,"fp":0,"tn":4,"fn":0,"recall":{"k":4,"n":4,"rate":1,"ci95":[0.5101,1]},"precision":{"k":4,"n":4,"rate":1,"ci95":[0.5101,1]}}
- Inconclusive rows=2; errors=0; not-attempted=16 (["juice-shop:juice-sqli-login","juice-shop:juice-sqli-login-safe","juice-shop:juice-xss-search","juice-shop:juice-xss-search-safe","juice-shop:juice-basket-idor","juice-shop:juice-basket-idor-safe","juice-shop:juice-metrics-exposed","juice-shop:juice-metrics-exposed-safe","juice-shop:juice-sqli-login","juice-shop:juice-sqli-login-safe","juice-shop:juice-xss-search","juice-shop:juice-xss-search-safe","juice-shop:juice-basket-idor","juice-shop:juice-basket-idor-safe","juice-shop:juice-metrics-exposed","juice-shop:juice-metrics-exposed-safe"])
- Coverage completeness: 128/144 = 0.8889; notAttemptedByReason={"juice-shop":16}
- Performance: totalTimeMs=10221; requests=1425 (environment server=692, DRIFT traffic rows=733); modelCalls=0; providerFailures=0; timeToFirstFinding={"samples":[4,4,4,4,4,4,4,4,4,5,5,5,5,6,6,6,6,7,9,13,14,24,157,161,170,173],"min":4,"median":6,"max":173,"note":"ms from task start to first expected-vulnerable candidate observation per environment/round"}
- Repeat-run stability: 72/72 = 1 (unstable=[])

### Per-class deterministic performance

| Class | Scenarios | Pos | Neg | TP | FP | TN | FN | Recall | Precision | FPR |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| business_logic | 4 | 2 | 2 | 2 | 0 | 2 | 0 | 1 (95% CI 0.3424–1; 2/2) | 1 (95% CI 0.3424–1; 2/2) | 0 (95% CI 0–0.6576; 0/2) |
| command_injection | 4 | 2 | 2 | 2 | 0 | 2 | 0 | 1 (95% CI 0.3424–1; 2/2) | 1 (95% CI 0.3424–1; 2/2) | 0 (95% CI 0–0.6576; 0/2) |
| cors | 4 | 2 | 2 | 2 | 0 | 2 | 0 | 1 (95% CI 0.3424–1; 2/2) | 1 (95% CI 0.3424–1; 2/2) | 0 (95% CI 0–0.6576; 0/2) |
| csrf | 8 | 4 | 4 | 4 | 0 | 4 | 0 | 1 (95% CI 0.5101–1; 4/4) | 1 (95% CI 0.5101–1; 4/4) | 0 (95% CI 0–0.4899; 0/4) |
| dom_xss | 4 | 2 | 2 | 2 | 0 | 2 | 0 | 1 (95% CI 0.3424–1; 2/2) | 1 (95% CI 0.3424–1; 2/2) | 0 (95% CI 0–0.6576; 0/2) |
| file_download | 4 | 2 | 2 | 2 | 0 | 2 | 0 | 1 (95% CI 0.3424–1; 2/2) | 1 (95% CI 0.3424–1; 2/2) | 0 (95% CI 0–0.6576; 0/2) |
| file_upload | 8 | 4 | 4 | 4 | 0 | 4 | 0 | 1 (95% CI 0.5101–1; 4/4) | 1 (95% CI 0.5101–1; 4/4) | 0 (95% CI 0–0.4899; 0/4) |
| graphql_authz | 4 | 2 | 2 | 2 | 0 | 2 | 0 | 1 (95% CI 0.3424–1; 2/2) | 1 (95% CI 0.3424–1; 2/2) | 0 (95% CI 0–0.6576; 0/2) |
| idor | 8 | 4 | 4 | 4 | 0 | 4 | 0 | 1 (95% CI 0.5101–1; 4/4) | 1 (95% CI 0.5101–1; 4/4) | 0 (95% CI 0–0.4899; 0/4) |
| insecure_deserialization | 4 | 2 | 2 | 2 | 0 | 2 | 0 | 1 (95% CI 0.3424–1; 2/2) | 1 (95% CI 0.3424–1; 2/2) | 0 (95% CI 0–0.6576; 0/2) |
| jwt | 4 | 2 | 2 | 2 | 0 | 2 | 0 | 1 (95% CI 0.3424–1; 2/2) | 1 (95% CI 0.3424–1; 2/2) | 0 (95% CI 0–0.6576; 0/2) |
| mass_assignment | 8 | 4 | 4 | 4 | 0 | 4 | 0 | 1 (95% CI 0.5101–1; 4/4) | 1 (95% CI 0.5101–1; 4/4) | 0 (95% CI 0–0.4899; 0/4) |
| mcp_confused_deputy | 4 | 2 | 2 | 2 | 0 | 2 | 0 | 1 (95% CI 0.3424–1; 2/2) | 1 (95% CI 0.3424–1; 2/2) | 0 (95% CI 0–0.6576; 0/2) |
| mcp_cross_session_injection | 4 | 2 | 2 | 2 | 0 | 2 | 0 | 1 (95% CI 0.3424–1; 2/2) | 1 (95% CI 0.3424–1; 2/2) | 0 (95% CI 0–0.6576; 0/2) |
| mcp_manifest_tampering | 4 | 2 | 2 | 2 | 0 | 2 | 0 | 1 (95% CI 0.3424–1; 2/2) | 1 (95% CI 0.3424–1; 2/2) | 0 (95% CI 0–0.6576; 0/2) |
| mcp_prompt_injection | 4 | 2 | 2 | 2 | 0 | 2 | 0 | 1 (95% CI 0.3424–1; 2/2) | 1 (95% CI 0.3424–1; 2/2) | 0 (95% CI 0–0.6576; 0/2) |
| oauth | 4 | 2 | 2 | 2 | 0 | 2 | 0 | 1 (95% CI 0.3424–1; 2/2) | 1 (95% CI 0.3424–1; 2/2) | 0 (95% CI 0–0.6576; 0/2) |
| path_traversal | 8 | 4 | 4 | 4 | 0 | 4 | 0 | 1 (95% CI 0.5101–1; 4/4) | 1 (95% CI 0.5101–1; 4/4) | 0 (95% CI 0–0.4899; 0/4) |
| race_condition | 4 | 2 | 2 | 2 | 0 | 2 | 0 | 1 (95% CI 0.3424–1; 2/2) | 1 (95% CI 0.3424–1; 2/2) | 0 (95% CI 0–0.6576; 0/2) |
| sqli | 8 | 4 | 4 | 4 | 0 | 4 | 0 | 1 (95% CI 0.5101–1; 4/4) | 1 (95% CI 0.5101–1; 4/4) | 0 (95% CI 0–0.4899; 0/4) |
| ssrf | 4 | 2 | 2 | 2 | 0 | 2 | 0 | 1 (95% CI 0.3424–1; 2/2) | 1 (95% CI 0.3424–1; 2/2) | 0 (95% CI 0–0.6576; 0/2) |
| tenant_isolation | 4 | 2 | 2 | 2 | 0 | 2 | 0 | 1 (95% CI 0.3424–1; 2/2) | 1 (95% CI 0.3424–1; 2/2) | 0 (95% CI 0–0.6576; 0/2) |
| websocket | 4 | 2 | 2 | 2 | 0 | 2 | 0 | 1 (95% CI 0.3424–1; 2/2) | 1 (95% CI 0.3424–1; 2/2) | 0 (95% CI 0–0.6576; 0/2) |
| xss | 8 | 4 | 4 | 4 | 0 | 4 | 0 | 1 (95% CI 0.5101–1; 4/4) | 1 (95% CI 0.5101–1; 4/4) | 0 (95% CI 0–0.4899; 0/4) |
| xxe | 4 | 2 | 2 | 2 | 0 | 2 | 0 | 1 (95% CI 0.3424–1; 2/2) | 1 (95% CI 0.3424–1; 2/2) | 0 (95% CI 0–0.6576; 0/2) |

### Per-environment results

| Environment | Kind | Executed | Scenarios | TP | FP | TN | FN | Recall | Precision | Requests | Time-to-first-finding (ms) | WAF blocked |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| juice-shop | real-docker | no (live-model layer) | 8 | 0 | 0 | 0 | 0 | n/a | n/a | 0 | [] | 0 |
| dvwa | local-http-replica | yes | 14 | 14 | 0 | 14 | 0 | 1 (95% CI 0.7847–1; 14/14) | 1 (95% CI 0.7847–1; 14/14) | 321 | [24,4] | 0 |
| webgoat | local-http-replica | yes | 6 | 6 | 0 | 6 | 0 | 1 (95% CI 0.6097–1; 6/6) | 1 (95% CI 0.6097–1; 6/6) | 144 | [173,170] | 0 |
| crapi | local-http-replica | yes | 4 | 4 | 0 | 4 | 0 | 1 (95% CI 0.5101–1; 4/4) | 1 (95% CI 0.5101–1; 4/4) | 152 | [9,4] | 0 |
| saas-multitenant | local-http-replica | yes | 6 | 6 | 0 | 6 | 0 | 1 (95% CI 0.6097–1; 6/6) | 1 (95% CI 0.6097–1; 6/6) | 168 | [5,5] | 0 |
| oauth-oidc | local-http-replica | yes | 4 | 4 | 0 | 4 | 0 | 1 (95% CI 0.5101–1; 4/4) | 1 (95% CI 0.5101–1; 4/4) | 108 | [4,4] | 0 |
| graphql-app | local-http-replica | yes | 2 | 2 | 0 | 2 | 0 | 1 (95% CI 0.3424–1; 2/2) | 1 (95% CI 0.3424–1; 2/2) | 32 | [6,6] | 0 |
| websocket-app | local-http-replica | yes | 2 | 2 | 0 | 2 | 0 | 1 (95% CI 0.3424–1; 2/2) | 1 (95% CI 0.3424–1; 2/2) | 24 | [7,5] | 0 |
| file-handling | local-http-replica | yes | 4 | 4 | 0 | 4 | 0 | 1 (95% CI 0.5101–1; 4/4) | 1 (95% CI 0.5101–1; 4/4) | 44 | [4,4] | 0 |
| business-workflows | local-http-replica | yes | 4 | 4 | 0 | 4 | 0 | 1 (95% CI 0.5101–1; 4/4) | 1 (95% CI 0.5101–1; 4/4) | 72 | [5,14] | 0 |
| csrf-cors | local-http-replica | yes | 4 | 4 | 0 | 4 | 0 | 1 (95% CI 0.5101–1; 4/4) | 1 (95% CI 0.5101–1; 4/4) | 44 | [13,4] | 0 |
| blind-injection | local-http-replica | yes | 2 | 2 | 0 | 2 | 0 | 1 (95% CI 0.3424–1; 2/2) | 1 (95% CI 0.3424–1; 2/2) | 16 | [6,6] | 0 |
| mcp-agentic | local-http-replica | yes | 8 | 8 | 0 | 8 | 0 | 1 (95% CI 0.6756–1; 8/8) | 1 (95% CI 0.6756–1; 8/8) | 156 | [161,157] | 0 |
| waf-protected | local-http-replica | yes | 4 | 4 | 0 | 4 | 0 | 1 (95% CI 0.5101–1; 4/4) | 1 (95% CI 0.5101–1; 4/4) | 144 | [4,4] | 4 |

### Deterministic outcome failures/errors detail

- None.

## Layer 2 — Orchestration, evidence verification and lifecycle promotion (scripted mock LLM; separate)

- Driver: Deterministic scripted OpenAI-compatible mock LLM servers (one isolated provider per target) driving real Pi agents through the real DRIFT orchestration, gateway, verification, automatic retest, quality-gate, OAST, chain/impact and reporting pipeline.
- Promoted findings TP/FP/FN: 3/0/0; promotion accuracy (promoted precision)=1; scripted draft precision=0.6; false-positive drafts blocked=2/2
- OAST receipts ledger-verified: 3/3; multi-target isolation passed=true; tasks completed=3/3
- Scripted mock LLM accounting: llmCalls=123, tokensIn=27300, tokensOut=3075, actualCostUsd=null, costBasis=scripted mock LLM accounting only; not live model cost (see accounting.note)
- Note: Separate scripted-mock end-to-end pipeline measurement (assessment -> validator -> verifier -> promotion retest -> quality gate -> OAST -> chain/impact). Not model intelligence and not blended with deterministic detection or live-model metrics.

## Layer 3 — Live-model evaluation (separate artifact)

- Live-model evaluation is recorded in a separate artifact (live-model-0_9_2.json/md) and is never blended into deterministic/orchestration metrics. If absent or NOT EXECUTED, no live-model metric is claimed.

## Limitations

- Controlled local benchmark environments include synthetic replicas for 13 of 14 environments; OWASP Juice Shop is a real upstream local Docker image exercised in the live-model layer, not by the deterministic action layer.
- Deterministic action-layer scores measure DRIFT detection actions against pre-registered frozen ground truth; they do not equal live-model discovery performance or general real-world recall.
- Ground truth manifests were authored independently from detector implementation, with paired safe negative controls and held-out endpoints; small per-class sample sizes yield wide Wilson confidence intervals.
- WAF environment uses an in-process configurable CRS-style signature filter, not a full production ModSecurity/OWASP CRS deployment.
- MCP/agentic and OAST environments are controlled local fixtures; HTTP OAST is measured here, DNS OAST is covered by dedicated test suites.
- Scripted orchestration/lifecycle layer uses deterministic mock LLM drivers and measures platform mechanics/promotion discipline, not real model intelligence or spend.

## Reproduce

```bash
npm run build:server
node scripts/benchmark-0_9_2.mjs --rounds 2 --orchestration --out docs/benchmarks/0_9_2/deterministic-benchmark.json
```
