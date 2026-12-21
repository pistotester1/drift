# Authorization Testing (IDOR/BOLA/BFLA) Playbook

## Purpose
Systematically detect horizontal, vertical, tenant and ownership authorization failures across API and web endpoints by building an access matrix of identities, roles, objects and actions.
## When to use
Any authenticated/multi-user app, API profile, object endpoints, admin/role boundaries, GraphQL/REST.
## Required knowledge
RBAC/ABAC, ownership/tenant models, ID formats, session contexts, status vs content comparison, GraphQL resolvers.
## Reconnaissance requirements
Identify identities/roles/test accounts, object IDs, tenant/org headers, endpoints/methods, state-changing objects.
## Preconditions
At least two authorized test identities (or clearly synthetic lab data); approvals for writes/role changes.
## Testing methodology
1. Record identities and acquire sessions/cookie jars.
2. Capture baseline as owner/victim identity for each object/action.
3. Replay with attacker identity/anonymous, alternate object IDs/parent IDs, method/version changes, nested fields.
4. Use drift_test authz_matrix for initial scan then direct requests for anomalies; compare body/hash/fields/state.
5. Prove sensitive data access or unauthorized action; discard public/expected data; deduplicate root cause.
## Test cases
GET/PATCH/DELETE another user's object, tenant header/query override, parent/child object mismatch, admin endpoint with low role, role change via profile, invite/membership operations, GraphQL node/nested authz, export/report IDs.
## Positive controls
Owner identity accesses own object successfully; admin baseline for admin endpoints.
## Negative controls
Attacker receives 403/404/own data only; server ignores client tenant field; object is intentionally public/shared.
## Evidence requirements
Baseline Traffic-ID + attacker Traffic-ID with authorization headers provenance, response content/state proof, redacted PII.
## Common false positives
Status differences only; public profile data; non-sensitive metadata; test accounts sharing data intentionally; duplicate variants.
## Impact assessment
Unauthorized sensitive data/action, privilege/tenant escalation, account impact; report affected scope/preconditions.
## Validation requirements
Verifier uses fresh sessions/test objects to repeat baseline/attack and confirm sensitive unauthorized effect.
## Retesting methodology
Repeat matrix with fresh objects/tokens; fixed requires consistent enforcement across methods/objects; partial if another path remains.
## Relevant tools
drift_test (authz_matrix), drift_http, named sessions, drift_recon (api_inventory), drift_coverage.
## Related playbooks
tenant-isolation-authz, api-testing, graphql-security, business-logic, verification.
## Completion criteria
Identity/object/action matrix tested, root causes evidence-backed and deduplicated, gaps/blockers explicit.
