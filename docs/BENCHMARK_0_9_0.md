# DRIFT 0.9.0 Live-LLM End-to-End Benchmark — OWASP Juice Shop (NOT EXECUTED)

Generated: 2026-12-23T00:53:31.186Z · Status: **NOT EXECUTED — provider credentials unavailable**

> **NOT EXECUTED — provider credentials unavailable**

Reason: NOT EXECUTED — provider credentials unavailable

No live-model precision, recall, false-positive/false-negative rate, cost, latency or token measurements were produced. Null metrics below are explicit; nothing is estimated or fabricated.

## Configuration

- Provider kind/base URL: tokenrouter / https://api.tokenrouter.com/v1
- Model: (not resolved) (selection: not_resolved; explicit=false)
- Key provided: false
- Ground truth manifest: juice-shop-frozen-subset-0.9.0 (`605ed8fe28a314da10323b61a9841419b758b15a464444ac0a8f9dc429b9d729`), frozen=true, included=4, excluded=12, negativeControls=4

## Separated result sections

### Model / live-model intelligence (promoted findings vs frozen ground truth)

- NOT EXECUTED — precision, recall, FPR, FNR, tokens, latency and cost are null/unmeasured.

### Platform correctness (pipeline/scope/evidence ownership)

- NOT EXECUTED

### Evidence verification performance

- NOT EXECUTED

### Deterministic detection performance (separate; not blended)

- NOT PART OF THIS LIVE MODEL RUN: Live-model benchmark records live-model/end-to-end metrics separately; deterministic engine benchmark datasets are not re-run or blended here.

### Cost, tokens and latency

- NOT EXECUTED — no token/cost/latency measurements claimed.

## Honest limitations

- This is a frozen 4-challenge subset of OWASP Juice Shop with explicit exclusions; it is not full Juice Shop coverage or a general vulnerability benchmark.
- Single round/model/task; one run is not statistical generalization or a competitor comparison. Wilson intervals on tiny n are wide.
- Promoted-only matching uses DRIFT lifecycle/quality gate; platform correctness and evidence verification are reported separately from model intelligence.
- If NOT EXECUTED, no metrics/tokens/cost were measured; null values are deliberate and must remain null.
- Scripted mock benchmarks are different artifacts and are never presented as live-model results.

## Reproduce

```bash
npm run build:server
TOKENROUTER_API_KEY=… DRIFT_EVAL_MODEL=<tool-capable-model> node scripts/benchmark-0_9.mjs --live-model --out docs/BENCHMARK_0_9_0.json
# without credentials: node scripts/benchmark-0_9.mjs --live-model --out docs/BENCHMARK_0_9_0.json => NOT EXECUTED
```
