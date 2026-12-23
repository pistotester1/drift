# DRIFT 0.8.1 — Full vs Lean Orchestration Benchmark (Scripted Mock LLM Accounting)

Generated: 2026-12-23T00:20:55.492Z · version 0.8.1 · Accounting mode: **scripted-mock-LLM**, live-model cost **NOT MEASURED**

> **Important honesty note.** Both runs use the same fixed scripted-mock-LLM multi-target scenario (3 local targets: vulnerable web, safe control, blind OAST SSRF). Numbers are scripted-mock-LLM accounting for LLM calls and token usage; they are **NOT** measured live-model cost, **NOT** a claim of live-model cost reduction, and **NOT** model intelligence. Live-model cost reduction must be re-measured with actual live-model runs.

## Comparison (same fixed scenario)

| Metric | Full (default) | Lean (opt-in) | Change |
| --- | --- | --- | --- |
| LLM calls (mock chat completions) | 123 | 80 | 35.0% fewer |
| LLM runs (Pi agent run ledger) | 25 | 13 | 48.0% fewer |
| Total input tokens (measured usage) | 27300 | 19140 | 29.9% fewer |
| Total output tokens (measured usage) | 3075 | 2000 | 35.0% fewer |
| Execution time (whole benchmark wall clock) | 5345 ms | 2526 ms | 52.7% faster |
| Deterministic/control overhead approx (residual) | 231 ms | 118 ms | -113 ms |
| Promoted precision | 1 | 1 | equal (true) |
| Promoted recall | 1 | 1 | equal (true) |
| Promoted TP / FP / FN | 3 / 0 / 0 | 3 / 0 / 0 | parity |
| False-positive drafts blocked | 2/2 (100.0%) | 2/2 (100.0%) | equal (true) |
| Tasks completed | 3/3 | 3/3 | equal | |
| OAST receipts ledger-verified | 3/3 | 3/3 | verified in both | |
| Multi-target isolation | PASS | PASS | equal | |

## Deterministic processing overhead methodology

- **Measured**: `wallClockMs`/`executionTimeMs` wraps the entire benchmark invocation; `sumTaskActiveMs` is the sum of per-target task active wall time; `sumLlmRunElapsedMs` is the sum of `task_runs` start-to-end durations (all Pi runs, including tool execution inside agent turns).
- **Approximate deterministic/control residual**: `deterministicProcessingOverheadMs = sum(max(0, taskElapsedMs - sumRunElapsedMs))` per target. It includes deterministic validator triage, deterministic evidence validation/quality gate, planner operations, report generation, plus local tool execution, Pi RPC startup/cleanup, and other non-LLM-run overhead. It is not pure CPU timing and varies with local scheduling.

## Role ledger telemetry

Measured from `task_runs` during the scripted runs (mock provider usage). Tokens are actual recorded run tokens in this scripted environment, not live-model cost.

| Mode | Prompt role | Runtime role | Runs | Turns | Tokens in | Tokens out | Avg in | Avg out |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| full | lead | assessment | 3 | 30 | 8640 | 750 | 2880 | 250 |
| full | impact_escalation | impact_escalation | 7 | 28 | 5460 | 700 | 780 | 100 |
| full | retester | retest | 5 | 25 | 5250 | 625 | 1050 | 125 |
| full | verifier | verifier | 5 | 25 | 5250 | 625 | 1050 | 125 |
| full | validator | validator | 5 | 15 | 2700 | 375 | 540 | 75 |
| lean | lead | assessment | 3 | 30 | 8640 | 750 | 2880 | 250 |
| lean | retester | retest | 5 | 25 | 5250 | 625 | 1050 | 125 |
| lean | verifier | verifier | 5 | 25 | 5250 | 625 | 1050 | 125 |

## Per-target results

| Mode | Target | Status | Promoted | TP | FP | Drafts | False drafts blocked | Mock calls | Roles |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| full | alpha | completed | 2 | 2 | 0 | 2 | 0 | 57 | impact_escalation, retest, verifier, validator, assessment |
| full | beta | completed | 0 | 0 | 0 | 2 | 2 | 37 | retest, verifier, validator, assessment |
| full | gamma | completed | 1 | 1 | 0 | 1 | 0 | 29 | impact_escalation, retest, verifier, validator, assessment |
| lean | alpha | completed | 2 | 2 | 0 | 2 | 0 | 31 | retest, verifier, assessment |
| lean | beta | completed | 0 | 0 | 0 | 2 | 2 | 31 | retest, verifier, assessment |
| lean | gamma | completed | 1 | 1 | 0 | 1 | 0 | 18 | retest, verifier, assessment |

## What lean mode changes (deterministic layer preserved)

- Keeps **4 LLM role categories**: Lead/planner (`lead`), Specialist/hunter (only when delegated/scheduled), Verifier, Retester.
- Folds validator triage into deterministic code using existing scope/policy/evidence/category checks and deterministic class-specific validation plans; verifier evidence validation, fresh retest, quality gate and OAST proof requirements are unchanged.
- Disables separate planner-model LLM cycles (deterministic planner remains), blocks optional validator/review/reporter/chain/impact LLM delegation, and skips dedicated LLM chain-analyst/impact-escalation stages while retaining deterministic chain/impact proposals/ranking marked inconclusive (no verification or severity upgrade without evidence).
- Default remains `full`; lean is explicit opt-in via `orchestrationMode=lean` / `drift settings set --orchestration-mode lean`.

## Honest limitations

- Scripted deterministic mock LLM, not a real model; token accounting comes from scripted mock usage, and results validate orchestration mechanics/role elimination rather than model quality or live cost.
- Small n=3 local labs, one round; Wilson intervals/statistical generalization are not meaningful at this size.
- Execution time is local wall-clock and may vary between runs; call/token accounting is the primary deterministic comparison.
- Deterministic overhead is an approximate residual and includes tool execution/Pi startup/cleanup; it is not pure deterministic CPU time.
- Live model full-vs-lean cost reduction is **NOT measured**; no claim of live cost savings or intelligence gain is made until real live-model measurements exist.
- Full-mode role behavior/default is preserved; lean is opt-in while evaluated.

## Reproduce

```bash
npm run build:server
node scripts/benchmark-0_8_1.mjs --out docs/BENCHMARK_0_8_1.json
```

Total script wall time: 9s
