# DRIFT 0.3.0 expanded independent benchmark report

Generated from `docs/BENCHMARK_0_3.json` (product 0.3.0) on 2026-12-21T20:08:07.373Z (linux/x64, Node v22.23.3). Every number below is computed from actual execution in this run; datasets are separated and never blended into a single inflated score.

## Headline (separated)

| Dataset / metric | Result |
| --- | --- |
| Combined deterministic checks | 45 scenarios / 16 classes; accuracy 1, precision 1, recall 1, FPR 0 |
| Hunting new classes (12 matched classes) | 24 scenarios; precision 1, recall 1, FPR 0 |
| Hard negatives | 6 scenarios; 0 false positives (all expected negative) |
| Chain grounding | accuracy 1 |
| Stateful lifecycle/evidence | accuracy 1 |
| Recovery | accuracy 1 |
| Performance | cached retrieval x25 5ms; 150-node planner 11ms |
| Real-app ground truth (OWASP Juice Shop) | executed=true; matched 7/7 (accuracy 1) |
| Live model benchmark | executed=true; accuracy 1 |
| Competitor comparison | scansExecuted=0; scoresReported=0 (never invented) |

## Datasets

### 0.3 deterministic engine (hunting + hard negatives + chains + stateful + recovery) (`deterministicEngine`)

- Executed: **yes**
- Combined deterministic functional checks across the new 0.2 hunting-action lab, tricky hard negatives, relationship-grounded chains, stateful lifecycle/evidence gates and recovery behavior.
- Metrics: `scenarios=45`, `positives=21`, `negatives=24`, `tp=21`, `fp=0`, `tn=24`, `fn=0`, `precision=1`, `recall=1`, `fpr=0`, `fnr=0`, `accuracy=1`, `scenarioResults=30`, `chainChecks=4`, `statefulChecks=7`, `recoveryChecks=4`, `evidenceValidRate=1`, `tokensIn=0`, `tokensOut=0`, `costUsd=0`

### Hunting new classes (0.2 actions) (`huntingNewClasses`)

- Executed: **yes**
- 12 classes with matched positives/negatives plus hard negatives on the local lab: JWT trust, OAuth redirect_uri, GraphQL authz/batch, upload, download, WebSocket authz/CSWSH, API methods, session lifecycle, race persisted read-back, cache replay, cross-vs-own tenant and SQLi repeated boolean control.
- Metrics: `scenarios=24`, `positives=12`, `negatives=12`, `tp=12`, `fp=0`, `tn=12`, `fn=0`, `precision=1`, `recall=1`, `fpr=0`, `fnr=0`, `accuracy=1`, `durationMs=1153`, `tokensIn=0`, `costUsd=0`

### Hard negatives (tricky false-positive controls) (`hardNegatives`)

- Executed: **yes**
- Echo-only SQLi, transient-response race with unchanged persisted state, no-store cache reflection, own-tenant data exposure, safe upload rejection and enforced WebSocket auth/origin controls.
- Metrics: `scenarios=6`, `positives=0`, `negatives=6`, `tp=0`, `fp=0`, `tn=6`, `fn=0`, `precision=0`, `recall=0`, `fpr=0`, `fnr=0`, `accuracy=1`, `allRejectedAsNegative=true`, `tokensIn=0`, `costUsd=0`

### Chain grounding checks (`chainGrounding`)

- Executed: **yes**
- Cross-host same-domain/credential grounding, asset-edge grounding, category-only unrelated cross-host rejection and prior rejected exact-path pruning.
- Metrics: `scenarios=4`, `positives=2`, `negatives=2`, `tp=2`, `fp=0`, `tn=2`, `fn=0`, `precision=1`, `recall=1`, `fpr=0`, `fnr=0`, `accuracy=1`, `tokensIn=0`, `costUsd=0`

### Stateful lifecycle/evidence checks (`statefulLifecycle`)

- Executed: **yes**
- Validator triage gate proceed vs needs_evidence, fresh raw XSS verification vs encoded and reused evidence, fresh retest vs reused verification evidence.
- Metrics: `scenarios=7`, `positives=3`, `negatives=4`, `tp=3`, `fp=0`, `tn=4`, `fn=0`, `precision=1`, `recall=1`, `fpr=0`, `fnr=0`, `accuracy=1`, `tokensIn=0`, `costUsd=0`

### Recovery checks (`recovery`)

- Executed: **yes**
- Planner active-lease protection, expired-lease reclaim with stale-token rejection, provider open-circuit capability fallback and 503 fail-fast when fallback disabled.
- Metrics: `scenarios=4`, `positives=4`, `negatives=0`, `tp=4`, `fp=0`, `tn=0`, `fn=0`, `precision=1`, `recall=1`, `fpr=0`, `fnr=0`, `accuracy=1`, `tokensIn=0`, `costUsd=0`

### Performance measurements (`performance`)

- Executed: **yes**
- Local measured timings from this run: cached playbook retrieval, 150-node planner cycle and 4MB contained streamed artifact hash.
- Metrics: `cachedRetrieval25Ms=5`, `skillCacheHits=278`, `largeGraphNodes=150`, `largeGraphPlanMs=11`, `plannerSelected=2`, `artifactStreamHash4MbMs=3`, `artifactHashOk=true`

### Real-app ground truth (OWASP Juice Shop) (`realAppGroundTruth`)

- Executed: **yes**
- Real OWASP Juice Shop Docker execution with a safe observable-fact ground-truth manifest (status/body predicates on 7 public facts) routed through the scope-enforced gateway, plus one real httpx adapter run. Not a full vulnerability precision/recall test.
- Metrics: `matched=7`, `total=7`, `accuracy=1`, `trafficCaptured=true`, `adapterAttempted=true`, `adapterOk=true`, `adapterStatus=completed`, `adapterResults=1`

| Case | Observed | Expected | Matched |
| --- | --- | --- | --- |
| juice-root | 200 | 200 | yes |
| juice-api-products | 200 | 200 | yes |
| juice-search-products | 200 | 200 | yes |
| juice-login-invalid | 401 | 401 | yes |
| juice-users-unauth | 401 | 401 | yes |
| juice-securitytxt | 200 | 200 | yes |
| juice-robots | 200 | 200 | yes |

### Live model benchmark (`liveModel`)

- Executed: **yes**
- Real provider chat-completions decision/contract benchmark on fixed fixtures (env-only key; never stored), scored separately from deterministic and scripted datasets.
- Metrics: `passedChecks=8`, `totalChecks=8`, `accuracy=1`, `errors=0`, `avgLatencyMs=20269`, `tokensIn=557`, `tokensOut=641`, `costUsd=0`, `costBasis=free`
- Model: `deepseek/deepseek-v4.1-flash-1214-free` (baseUrl `https://api.tokenrouter.com/v1`)

| Live case | Score | Checks | Errors | Avg latency | Tokens in/out |
| --- | --- | --- | --- | --- | --- |
| evidence_decisions | 1 | 4/4 | 0 | 13402ms | 346/172 |
| next_action_plan | 1 | 4/4 | 0 | 27136ms | 211/469 |

### Competitor comparison (ARTEX / Strix) (`competitorComparison`)

- Executed: **not executed**
- Reproducible availability probe and optional operator-configured command harness. No competitor scores are invented; metrics/reportedFindings are null unless a validated common run/parser is configured.
- Metrics: `competitorCount=2`, `availableCount=1`, `scansExecuted=0`, `scoresReported=0`

| Competitor | Available | Scan executed | Reason | Metrics |
| --- | --- | --- | --- | --- |
| ARTEX | yes | no | ARTEX availability probe succeeded, but no scan was executed because ARTEX_RUN_ARGV_JSON is not configured (requires provider/config and authorized target command) | null (not fabricated) |
| Strix | no | no | Strix unavailable: spawn strix ENOENT | null (not fabricated) |

## Limitations

- Deterministic hunting/chain/stateful/recovery suites use synthetic local authorized labs and fixed fixtures; precision/recall and Wilson 95% CIs apply to these finite scenarios and are not general real-world guarantees.
- Scripted/mock execution is not included as model intelligence; live-model results are isolated in the liveModel dataset.
- Real-app ground truth is limited to safe observable public facts and real adapter execution on local OWASP Juice Shop, not exhaustive vulnerability precision/recall.
- Competitor comparison reports availability probes and optional raw command output only; no ARTEX/Strix scores are invented. metrics/reportedFindings remain null without a validated common run and parser.
- Performance timings are environment-specific and informational; cached retrieval/graph timings are not independent algorithmic proofs.
- Live model results (when executed) use a small fixed fixture set/sample count on the configured provider/model; not a peer-reviewed model-quality benchmark.

## Reproduce

```bash
npm run build:server && node scripts/benchmark-0_3.mjs --repeats 1 --real-apps --competitors --out docs/BENCHMARK_0_3.json [--live-llm with env key]
```

Live key policy: API keys are read from environment only and never written to benchmark artifacts, docs, logs or commits.
