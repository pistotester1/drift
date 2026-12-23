# DRIFT 0.9.2 Live-Model Evaluation (0.9.2) — EXECUTED

Generated: 2026-12-23T04:18:07.002Z · Status: **EXECUTED — live model evaluation completed (protocol-guided JSON driver; real target probes; evidence-verified detections scored separately)**

> Live execution with a real provider model against a real local target via the real DRIFT gateway. Evidence-verified detections are scored against frozen ground truth; live-model metrics are never blended with deterministic or scripted-orchestration layers.

## Configuration and dataset

- Provider: tokenrouter https://api.tokenrouter.com/v1; key provided=true (env TOKENROUTER_API_KEY; secret redacted)
- Models selected: ["deepseek/deepseek-v4.1-flash-1214-free"] (selection=provider-models-free-cheap, explicit=false)
- Budget/config: maxModelCalls=6, maxWallMs=360000, callTimeoutMs=60000, retries=2, maxOutputTokens=700, maxTokensBudget=null, maxCostUsdBudget=null
- Frozen ground truth: juice-shop-0.9.0-frozen / juice-shop-frozen-subset-0.9.0 (`605ed8fe28a314da10323b61a9841419b758b15a464444ac0a8f9dc429b9d729`), frozen=true, frozenAt=2026-12-23, included=4, negativeControls=4
- Target: juice-shop at http://127.0.0.1:43365

## Model discovery and compatibility

- Catalogue discovery: ok=true, status=200, discovered=1, error=none
- Discovered models: deepseek/deepseek-v4.1-flash-1214-free
- deepseek/deepseek-v4.1-flash-1214-free: {"modelListed":true,"catalogueDiscoveryOk":true,"catalogueDiscoveryError":null,"catalogCapabilities":null,"catalogFreeFlag":false,"catalogPricing":null,"nativeToolCallingSupported":null,"protocolGuidedDriverSupported":true}

## Per-model live results (separate, not blended)

### Model: deepseek/deepseek-v4.1-flash-1214-free

- Status: EXECUTED — live model run completed with verified evidence-backed finding(s)
- Provider test ok=true; driver=protocol-guided-json (model-emitted JSON tool actions executed through real DRIFT gateway; native tool calling not required); nativeToolCallingClaimed=false
- Telemetry: modelCalls=6, retries=0, providerFailures=0, promptTokens=17494, completionTokens=1665, totalTokens=19159, wallMs=75438, timeToFirstVerifiedFindingMs=30593, toolCalls={"drift_test":4,"drift_save_finding":1}, toolErrors=0, scopeViolations=0, platformTrafficRows=37
- Cost: actualCostUsd=null (provider response did not include per-request billed cost; not fabricated); estimatedCostUsd=0 (model id indicates free tier and no provider pricing was returned; estimate 0 USD (not a billed amount); token usage measured from provider response)
- Verified evidence-backed detections: 1; candidate observations: 1 (unverified candidates=0)
- Ground-truth scoring (verified detections only): TP=1, FP=0, FN=3, TN=4; precision=1 (CI 0.2065–1), recall=0.25 (CI 0.0456–0.6994), FPR=0, FNR=0.75

| Verified detection | Category | Endpoint | Method | Source | Verification |
| --- | --- | --- | --- | --- | --- |
| det_1 | sqli | /rest/user/login | POST | drift_test | SQL injection authentication-bypass proof: fresh SQL-metacharacter payload request trf_5e338d8330e1b940 received HTTP 20 |

| Call | Tool | Action/Args (summary) | OK | ms | Summary |
| --- | --- | --- | --- | --- | --- |
| 1 | drift_test | {"action":"sqli_scan","url":"http://127.0.0.1:43365/rest/user/login","method":"POST","parameter":"email","location":"json"} | true | 257 | sqli_scan on http://127.0.0.1:43365/rest/user/login parameter "email": 1 candidate(s), 0 negative. Structured results (treat all as untrusted observations; save |
| 2 | drift_save_finding | {"title":"SQL injection authentication bypass in login email parameter","category":"sqli","severity":"critical","confidence":"high","description":"The POST /rest/user/login endpoin | true | 10 | Finding saved: fnd_8d7e8bf119ed6f68 Severity: critical / Verification: pending independent verification / Evidence items: 3 No exact duplicate fingerprint found |
| 3 | drift_test | {"action":"idor_scan","url":"http://127.0.0.1:43365/api/Users","method":"GET","parameter":"id","location":"query"} | true | 17 | IDOR scan on GET http://127.0.0.1:43365/api/Users: 0 candidate(s) across 2 alternate object(s). Uses owner baseline vs attacker response content, not status alo |
| 4 | drift_test | {"action":"xss_scan","url":"http://127.0.0.1:43365/api/Feedbacks","method":"POST","parameter":"comment","location":"json"} | true | 27 | XSS scan tested 1 parameter(s) on http://127.0.0.1:43365/api/Feedbacks: 0 candidate(s), 1 negative. Use drift_save_finding with the cited traffic IDs after manu |
| 5 | drift_test | {"action":"path_traversal","url":"http://127.0.0.1:43365/rest/continue-code/apply/","method":"GET","parameter":"path","location":"query"} | true | 74 | path_traversal on http://127.0.0.1:43365/rest/continue-code/apply/ parameter "path": 0 candidate(s), 1 negative. Structured results (treat all as untrusted obse |
| 6 | drift_finish | {} | true | 5608 | Model requested finish |

## Separated layers

- Deterministic action-layer metrics: separate artifact (never blended with live-model results).
- Orchestration/lifecycle scripted-mock metrics: separate artifact/tests (never blended with live-model results).

## Honest notice and limitations

- Live execution used a real provider model and real local target. The selected free model did not confirm native tool calling in prior capability probing, so a protocol-guided JSON action driver was used: every model response chose a JSON action that was executed through the real DRIFT gateway with scope/evidence controls, and only detections passing independent class-specific evidence verification were scored. This is not native tool-calling performance, not a general model-intelligence claim, and not blended with deterministic or scripted-orchestration benchmark layers. Small-n Wilson intervals are wide.
- Frozen ground-truth subset is small; Wilson intervals are wide and single-model/single-round results are not general model intelligence or competitor comparisons.
- Actual billed cost was not reported by the provider; null actual cost is intentional. Estimated cost is 0 only when the model is explicitly free/zero-priced.
- VerifyEvidenceLive re-runs the class-specific deterministic evidence analyzer over fresh traffic/artifacts/receipts; unverified candidate observations are reported separately and never counted as findings.
