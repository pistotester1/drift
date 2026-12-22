# DRIFT 0.3.2 — Parameter-Aware Coverage Intelligence

0.3.2 replaces the endpoint-level coverage ledger with a parameter / location / identity / auth-state aware model.

## Data model (schema v6)

- `test_coverage` is migrated additively to schema **v6** (existing rows preserved) with new columns:
  - `location` — canonical parameter location (`query`, `path`, `json`, `form`, `header`, `cookie`, `graphql`, `url`, `host`, `fragment`, or empty for endpoint-level semantics).
  - `identity_fp` — opaque identity-context fingerprint (derived from redacted request fingerprint or session/identity hash; never stores credentials).
  - `waiver_reason` — explicit justification for closing a `tested`/`negative` cell without evidence.
  - `evidence_artifact_ids_json` — artifact evidence IDs alongside traffic IDs.
  - `source` — origin of the coverage record (structured hunting action, OpenAPI/GraphQL/crawl ingestion, agent, operator, adapter).
- Unique cell key now includes `identity_fp`, `parameter`, and `location` in addition to endpoint/method/class/identity/auth-state/role/methodology.
- New `endpoint_parameters` inventory table stores `(task_id, endpoint, method, parameter, location, source, required, notes, metadata_json)` with idempotent registration and semantic inference.

## Closure rules

- Closed statuses are `tested`, `negative`, `candidate`, `verified`, `falsified`.
- `candidate`, `verified`, `falsified` always require at least one task-owned evidence traffic or artifact ID.
- `tested` and `negative` require evidence IDs or a justified waiver reason (>= 8 characters). The repository enforces this centrally; gateway and REST also validate task ownership of evidence IDs.
- A closed cell only covers its exact `(endpoint, method, parameter, location, vulnClass family, auth-state)` interpretation. Testing one parameter (`status_1@query`) never closes other parameters or other locations/auth states on a 40-parameter endpoint.

## Semantic inference and auth-state obligations

- `inferCoverageClasses(parameter, location, endpoint, method)` maps parameter names/locations to focused classes (e.g. `tenant_id → authz`, `q_1 → xss, injection`, `status_* → business_logic, injection`, `url → ssrf`, `file_path → file_download, injection`, `Origin@header → cors`, `Host@header → host_header, cache_poisoning`).
- `requiredAuthStatesFor(vulnClass, endpoint, method, parameter)` derives required identity contexts:
  - authentication classes require both `anonymous` and `authenticated`;
  - authorization classes require `authenticated` and `other_identity` (cross-identity control);
  - sensitive/state-changing business flows require `authenticated`;
  - public read surfaces default to `anonymous`.
- Existing coverage entries with a named non-anonymous identity are treated as authenticated even if legacy auth state defaulted to anonymous.

## Ingestion, planner, API, dashboard and reports

- OpenAPI (`drift_recon action=openapi`) ingests operation path/query/header/cookie/request-body parameters with locations. GraphQL (`drift_recon action=graphql`) ingests query/mutation/subscription fields and arguments as `graphql` parameters with operation metadata. Crawl, JS analysis, API inventory and parameter recon also register inventory entries (best-effort, never failing recon).
- Structured hunting coverage writes (`drift_test`) now carry parameter/location/methodology/source/identityFp/authState and evidence IDs; `xss_scan`, `authz_matrix`, `mass_assignment`, `oauth`, `graphql_authz`, `file_upload`, `file_download`, `websocket`, `api_methods`, `jwt`, `hpp`, redirects, cache and injection probes persist their actual parameter/location context.
- `drift_coverage` adds `ingest`/`ingest_parameters`, `parameters`/`list_parameters`, and filters by parameter/location/auth-state; `gaps` returns endpoint gaps, parameterGaps and parameter totals.
- REST adds `GET/POST /api/tasks/:id/coverage/parameters`, extends `GET/POST /api/tasks/:id/coverage`, and task detail includes `coverageParameters`.
- Planner `intelligenceFrontier()`, `seed()`, `finishBlockers()` and coverage-gap triggers are parameter aware. Seeded `coverage_gap` nodes include `metadata.parameter/location/missingAuthStates`; finish-gate handles distinguish `coverage:<METHOD> <endpoint> <parameter>@<location>` so one waiver cannot waive a whole 40-parameter endpoint.
- Dashboard Task Detail coverage tab shows closed/waived/open counts, parameter tested/total, location and auth-state breakdowns, parameter-level gaps, entry location/waiver/source and the parameter inventory table. Reports include a coverage ledger section/summary and open parameter-level gaps.

## Verification

`tests/coverage-intelligence-0_3_2.test.ts` adds 3 tests:
1. 40-parameter endpoint acceptance: inventory remains 40 gaps; one tested status cell leaves 39+ parameters open; evidence/waiver closure rules; location isolation; `tenant_id` authenticated + other_identity closure; planner parameter seeding and distinct blocker handles.
2. OpenAPI/GraphQL ingestion into the parameter inventory, structured hunting coverage metadata, manual parameter ingestion API, coverage/detail API and report ledger integration.
3. Explicit v5 `test_coverage` migration to schema v6 preserving rows, adding all new columns/parameter table, and idempotent reopen.
