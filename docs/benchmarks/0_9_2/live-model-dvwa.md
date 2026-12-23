# DRIFT 0.9.2 Live-Model Evaluation (0.9.2) — EXECUTED

Generated: 2026-12-23T04:16:46.039Z · Status: **EXECUTED — live model evaluation completed (protocol-guided JSON driver; real target probes; evidence-verified detections scored separately)**

> Live execution with a real provider model against a real local target via the real DRIFT gateway. Evidence-verified detections are scored against frozen ground truth; live-model metrics are never blended with deterministic or scripted-orchestration layers.

## Configuration and dataset

- Provider: tokenrouter https://api.tokenrouter.com/v1; key provided=true (env TOKENROUTER_API_KEY; secret redacted)
- Models selected: ["deepseek/deepseek-v4.1-flash-1214-free"] (selection=provider-models-free-cheap, explicit=false)
- Budget/config: maxModelCalls=8, maxWallMs=420000, callTimeoutMs=60000, retries=2, maxOutputTokens=700, maxTokensBudget=null, maxCostUsdBudget=null
- Frozen ground truth: multi-app-0.9.2-frozen / multi-app-dvwa-0.9.2 (`38368ea914c6bab4c2f1ee15528570423351f0576dbd5b80489e6e65cdec6135`), frozen=true, frozenAt=2026-12-23, included=7, negativeControls=7
- Target: multi-app (dvwa) at http://127.0.0.1:44115

## Model discovery and compatibility

- Catalogue discovery: ok=true, status=200, discovered=1, error=none
- Discovered models: deepseek/deepseek-v4.1-flash-1214-free
- deepseek/deepseek-v4.1-flash-1214-free: {"modelListed":true,"catalogueDiscoveryOk":true,"catalogueDiscoveryError":null,"catalogCapabilities":null,"catalogFreeFlag":false,"catalogPricing":null,"nativeToolCallingSupported":null,"protocolGuidedDriverSupported":true}

## Per-model live results (separate, not blended)

### Model: deepseek/deepseek-v4.1-flash-1214-free

- Status: EXECUTED — live model run completed with verified evidence-backed finding(s)
- Provider test ok=true; driver=protocol-guided-json (model-emitted JSON tool actions executed through real DRIFT gateway; native tool calling not required); nativeToolCallingClaimed=false
- Telemetry: modelCalls=8, retries=0, providerFailures=0, promptTokens=24253, completionTokens=2119, totalTokens=26372, wallMs=192360, timeToFirstVerifiedFindingMs=22467, toolCalls={"drift_test":2,"drift_http":3,"drift_save_finding":2}, toolErrors=0, scopeViolations=0, platformTrafficRows=21
- Cost: actualCostUsd=null (provider response did not include per-request billed cost; not fabricated); estimatedCostUsd=0 (model id indicates free tier and no provider pricing was returned; estimate 0 USD (not a billed amount); token usage measured from provider response)
- Verified evidence-backed detections: 2; candidate observations: 2 (unverified candidates=0)
- Ground-truth scoring (verified detections only): TP=2, FP=0, FN=5, TN=7; precision=1 (CI 0.3424–1), recall=0.2857 (CI 0.0822–0.6411), FPR=0, FNR=0.7143

| Verified detection | Category | Endpoint | Method | Source | Verification |
| --- | --- | --- | --- | --- | --- |
| det_1 | sqli | /vulnerabilities/sqli/ | GET | drift_test | database error signature "SequelizeDatabaseError" appears in fresh attack response and is absent from all fresh baseline |
| det_2 | command_injection | /vulnerabilities/exec/ | GET | drift_test | fresh command output marker cmd108d0fdecd reconstructed from quote-split request and observed in attack response |

| Call | Tool | Action/Args (summary) | OK | ms | Summary |
| --- | --- | --- | --- | --- | --- |
| 1 | drift_test | {"action":"sqli_scan","url":"http://127.0.0.1:44115/vulnerabilities/sqli/?id=1","method":"GET","parameter":"id","location":"query"} | true | 12 | sqli_scan on http://127.0.0.1:44115/vulnerabilities/sqli/?id=1 parameter "id": 1 candidate(s), 0 negative. Structured results (treat all as untrusted observatio |
| 2 | drift_http | {"method":"GET","url":"http://127.0.0.1:44115/vulnerabilities/sqli/?id=1%27%20OR%20%271%27%3D%271","headers":{},"body":""} | true | 5 | HTTP 500 Internal Server Error URL: http://127.0.0.1:44115/vulnerabilities/sqli/?id=1%27%20OR%20%271%27%3D%271 Traffic-ID: trf_3dcc3c30ad5e222a Duration: 1ms /  |
| 3 | drift_http | {"method":"GET","url":"http://127.0.0.1:44115/vulnerabilities/sqli/?id=1%27%20OR%20%271%27%3D%271%27%20--%20-","headers":{},"body":""} | true | 12 | HTTP 500 Internal Server Error URL: http://127.0.0.1:44115/vulnerabilities/sqli/?id=1%27%20OR%20%271%27%3D%271%27%20--%20- Traffic-ID: trf_fc8138bb96ddab0b Dura |
| 4 | drift_save_finding | {"title":"SQL Injection in product id parameter (error-based)","category":"sqli","severity":"high","confidence":"high","description":"The id query parameter on /vulnerabilities/sql | true | 13 | Finding saved: fnd_a0d82bbca57dad09 Severity: high / Verification: pending independent verification / Evidence items: 4 No exact duplicate fingerprint found in  |
| 5 | drift_test | {"action":"command_injection","url":"http://127.0.0.1:44115/vulnerabilities/exec/?ip=127.0.0.1","method":"GET","parameter":"ip","location":"query"} | true | 8 | command_injection on http://127.0.0.1:44115/vulnerabilities/exec/?ip=127.0.0.1 parameter "ip": 1 candidate(s), 0 negative. Structured results (treat all as untr |
| 6 | drift_http | {"method":"GET","url":"http://127.0.0.1:44115/vulnerabilities/exec/?ip=127.0.0.1%3B%20echo%20pwn9f3a%3B%20%23","headers":{},"body":""} | true | 5 | HTTP 200 OK URL: http://127.0.0.1:44115/vulnerabilities/exec/?ip=127.0.0.1%3B%20echo%20pwn9f3a%3B%20%23 Traffic-ID: trf_e57c9f44318a65b5 Duration: 1ms / Body by |
| 7 | drift_save_finding | {"title":"OS Command Injection in ip parameter of /vulnerabilities/exec/","category":"command_injection","severity":"critical","confidence":"high","description":"The ip query param | true | 10 | Finding saved: fnd_55148bfa5811ac98 Severity: critical / Verification: pending independent verification / Evidence items: 3 No exact duplicate fingerprint found |
| 8 | drift_finish | {} | true | 21410 | Model requested finish |

## Separated layers

- Deterministic action-layer metrics: separate artifact (never blended with live-model results).
- Orchestration/lifecycle scripted-mock metrics: separate artifact/tests (never blended with live-model results).

## Honest notice and limitations

- Live execution used a real provider model and real local target. The selected free model did not confirm native tool calling in prior capability probing, so a protocol-guided JSON action driver was used: every model response chose a JSON action that was executed through the real DRIFT gateway with scope/evidence controls, and only detections passing independent class-specific evidence verification were scored. This is not native tool-calling performance, not a general model-intelligence claim, and not blended with deterministic or scripted-orchestration benchmark layers. Small-n Wilson intervals are wide.
- Frozen ground-truth subset is small; Wilson intervals are wide and single-model/single-round results are not general model intelligence or competitor comparisons.
- Actual billed cost was not reported by the provider; null actual cost is intentional. Estimated cost is 0 only when the model is explicitly free/zero-priced.
- VerifyEvidenceLive re-runs the class-specific deterministic evidence analyzer over fresh traffic/artifacts/receipts; unverified candidate observations are reported separately and never counted as findings.
