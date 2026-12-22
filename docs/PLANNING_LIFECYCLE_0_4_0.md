# DRIFT 0.4.0 — Lifecycle-Wide Planning & Structured Hybrid Proposals

## Lifecycle planning

`PlannerService.lifecycleState(task)` computes a re-entrant, persisted-state-aware view across stages:

1. **discovery** — endpoint/technology assets and discovery budget usage; recommends bounded `drift_recon` until assets exist.
2. **mapping** — parameter inventory and endpoint/method coverage groups; recommends OpenAPI/GraphQL/form/JS ingestion.
3. **testing** — closed/waived/open parameter/location/auth-state obligations and top parameter gaps.
4. **validation** — pending candidate verification/retest queue vs promoted findings.
5. **reporting** — completion/report readiness after testing/validation obligations.
6. **complete** — finished assessment.

`PlannerService.seed(task)` now creates one idempotent `asset_investigation` discovery workflow node per in-scope HTTP target (`metadata.lifecycleStage='discovery'`, specialist `recon`) with evidence expectations and budget metadata, re-entrant across replans and restarts. Coverage-gap seeding remains parameter-aware. Gateway `drift_planner action=lifecycle` and task detail API expose `lifecycleState`; dashboard Task Detail coverage tab shows lifecycle stage, discovery budget and next recommendation.

## Discovery workflow and budget

- New settings `discoveryMaxRequests` (default 80, API bounds 1–10000) and `discoveryMaxDepth` (default 3, bounds 1–4).
- The tool gateway enforces a persistent per-task discovery action budget stored in `task.runState` (`discoveryActionsUsed`, `discoveryBudgetMax`), emits warning/exhaustion events, blocks further `drift_recon` discovery actions once exhausted, and survives restart.
- Crawl depth requests are clamped to `discoveryMaxDepth` before execution and asset/coverage ingestion.

## Structured hybrid planner proposals

- Planner model output must include a strict `<DRIFT_PLANNER_PROPOSALS>` JSON block (or clearly fenced JSON) with a `proposals` array. `parsePlannerProposals()` validates action, reason length, node IDs, titles, priority bounds and target scheme.
- Supported validated actions: `prioritize` / `suppress` existing active task nodes (scoring boost ± clamped, rationale recorded), `create_intent` (scope-validated target, specialist/priority validated, duplicate-checked), `close_hypothesis` with reason. Unknown node IDs, out-of-scope targets, invalid specialists and invalid shapes are rejected and recorded in cycle decisions.
- `PlannerService.planCycle()` applies validated proposals before scoring/dispatch and records `apply_proposal_*` / `reject_proposal` / `model_proposals_applied` decisions. A cycle requested as `hybrid`/`llm` with **zero successfully applied proposals** is honestly recorded and emitted as `mode: deterministic` with `hybrid_output_labeled_deterministic` decision; narrative-only or hallucinated node proposals never influence selection.
- Orchestrator requests structured proposals from the planner model, parses them, passes them into `planCycle`, records proposal parse/apply telemetry in cycle ledger/events, while retaining tokens/model/cost provenance. Tests demonstrate prioritize+suppress measurably changing scores and selected node, scope rejection, and deterministic labeling for invalid/narrative output.

## Verification

`tests/discovery-lifecycle-0_4_0.test.ts` (2 tests) covers structured proposal parsing/validation, measurable selection influence, scope/unknown-node rejection, deterministic labeling, lifecycle stages/seeding idempotency, discovery budget enforcement/warning/exhaustion, depth clamp/settings bounds, `drift_planner lifecycle`, detail API and restart persistence.
