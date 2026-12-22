# DRIFT 0.5.1 — Incremental Capability-Based Chains & Impact Intelligence

## Why capabilities instead of category-only pairing

0.1.2 introduced concrete relationship grounding (asset/domain/reference/identity/workflow/object context) so unrelated findings on different hosts were not chained. 0.5.1 adds a second, orthogonal proof dimension: **what capability does the first finding actually provide, and what capability does the next finding consume?**

Every promoted finding is deterministically profiled into capability tags with a stable hash:

- credential/secret disclosure, identifier or schema exposure, sensitive data access
- server-side request / internal network position
- client script execution / victim-browser context
- cross-site request / state-change trigger / workflow state manipulation / economic state impact
- object-boundary access, privilege-boundary access, auth/OAuth boundary weakness, redirect control
- file/content control, command/code execution, schema/API surface, cache/trust boundary

Derivation uses category rules plus concrete finding content signals (e.g., a credential word in a redirect finding description is required before `leak-to-takeover` can treat it as credential disclosure). Profiles stay deterministic and local—no model reasoning is used.

`CHAIN_CAPABILITY_RULES` defines required provider capabilities and accepted consumer capabilities for every chain relation. `ChainEngine` now rejects a category+grounding pair when no provider capability satisfies the relation or the consumer provides no accepted capability; rejected counts are reported in stats. Matching capability pairs are persisted on `chains.relations[].capabilityMatch`, reflected in chain descriptions, prerequisites (`[capability:<rule>] ...`) and rationale (`capability transition ...`).

Impact proposals use the same profiles: relevant capability basis adds a small ranking bonus (+2), hypotheses include `Derived capability basis: ...`, and suggested steps include a controlled capability-transition demonstration. Existing identity/tenant/control/workflow scoring remains intact.

## Persistent incremental cache (`analysis_cache`, schema v8)

`AnalysisCacheRepo` persists per-task snapshots (`chains:snapshot`, `chains:last_stats`, `impact:snapshot`, `impact:last_stats`) in the schema v8 `analysis_cache` table introduced in 0.5.0.

### Chain analysis (`ChainEngine.analyze`)

Inputs to the snapshot hash:
- per-finding capability hashes (id/category/severity/endpoint/parameter/text-signals/provides)
- relationship context hash (assets, asset edges, coverage cells, knowledge)
- chain ledger state hash (prior chain IDs/status/component/rule IDs)

Behavior:
1. **No promoted findings / <2 findings:** clean empty analysis.
2. **Cache hit:** same input hash → return `mode: 'cached'`, `evaluatedPairs: 0`, `reusedPairs: totalPairs`, no new chains; survives restart.
3. **Incremental:** if context and chain ledger hashes match and all prior finding IDs still exist, compute changed/new finding IDs, recompute pair grounding only for pairs touching changed findings, reuse cached pair groundings for the rest, and evaluate only candidate paths containing a changed finding. Stats report exact `evaluatedPairs = totalPairs - (n-k)(n-k-1)` vs `reusedPairs`.
4. **Full:** first run, `force:true`, `incremental:false`, context change, ledger change, or removed findings → full re-evaluation. Existing component+rule signatures are never duplicated; prior chains preserved. Newly grounded paths enabled by context changes may be added.
5. **Snapshot update:** stores merged pair groundings + ledger state after new chains are created so the next unchanged call is a cache hit, and `lastAnalysis()` / API / tool expose the latest stats.

### Impact analysis (`ImpactEngine.analyze`)

Inputs to the snapshot hash:
- promoted finding capability hashes
- impact context hash (coverage, assets, knowledge, verified chains only)
- impact ledger hash (existing assessment ID/finding/type/status/score)

Behavior:
- cache hit → `evaluatedFindings: 0`, `reusedFindings: totalFindings`, no duplicates;
- incremental when only new/changed promoted findings appear → evaluates only changed findings (context/ledger unchanged), preserving prior assessments;
- full on `force:true`, explicit changes to context/ledger, or removals;
- `oastReceipts`/receipt verification and demonstrated-only upgrade contracts from 0.4.1–0.5.0 remain unchanged.

## Visibility

- Tools: `drift_chain action=analyze` / `action=capabilities`; `drift_impact action=analyze` / `action=capabilities` (assessment/planner/chain_analyst or impact_escalation permissions as before). Proposal/analysis actions emit task events with stats/capabilities.
- REST: `POST /api/tasks/:id/chains/propose` and `/impacts/propose` accept `{ incremental?: boolean, force?: boolean }` and return `{ created, stats, capabilities, ... }`; `GET /api/tasks/:id/capabilities` returns promoted finding profiles, last chain/impact stats and analysis cache entries.
- CLI: `drift chains propose <task>` and `drift impacts propose <task>` print mode/evaluation stats (and `--json` includes stats/capabilities).

## Honest limitations

- Capability derivation is deterministic and category/text based; it is not semantic code analysis and may mis-tag ambiguous findings. It is a gating/ranking aid, never proof: chain verification still requires fresh complete-sequence evidence, and impact severity upgrades still require demonstrated fresh evidence.
- Cached pair groundings are capped at 5,000 pairs per snapshot; very large promoted sets fall back to recomputation for uncached pairs.
- Incremental runs guarantee evaluating only changed/new findings and pairs touching them; context changes intentionally force full re-evaluation (conservative correctness over speed).
- This is a performance/consistency improvement with deterministic unit/integration tests; it is not a claim of model reasoning quality or real-world recall.
