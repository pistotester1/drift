# API Security Testing Playbook

## Purpose
Discover and test REST/GraphQL APIs for broken authn/authz, data exposure, mass assignment, injection, SSRF, versioning and workflow flaws.
## When to use
API profile, SPAs/mobile backends, microservices, API gateways, OpenAPI/GraphQL endpoints.
## Required knowledge
HTTP/REST/GraphQL, OpenAPI/JSON Schema, JWT/OAuth/API keys, object models, multi-tenancy, status/content negotiation.
## Reconnaissance requirements
api_inventory, openapi/graphql, JS AST endpoints/parameters, auth surface, methods/content types/versions.
## Preconditions
Authorized test identities/sessions; approvals for state changes; avoid bulk/binary abuse.
## Testing methodology
1. Build endpoint -> auth -> role -> object -> fields -> workflow model.
2. Test authentication and token/session invariants (see session-jwt-oauth).
3. Run authz matrix across identities/roles/objects/tenants using named sessions; compare body/data, not only status.
4. Test mass assignment, excessive data exposure, version/method/content-type bypass, injection/SSRF in parameters, GraphQL nested authz.
5. Test multi-step workflows/state transitions/races with minimal controlled requests.
## Test cases
Missing auth, BOLA/IDOR, BFLA, tenant isolation, JWT/API key abuse, mass assignment role/tenant, excessive fields, deprecated API version bypass, SQLi/NoSQLi/SSTI/SSRF/XXE, webhook signature/replay, rate limit with tiny controlled attempts.
## Positive controls
Authorized owner/role receives own expected data; valid token works.
## Negative controls
Other identity denied/own data only; protected fields ignored; fixed version rejects; public data; benign input no injection differential.
## Evidence requirements
Baseline + attack Traffic-IDs, identities/sessions provenance, response fields/state change, redacted secrets.
## Common false positives
Public data, status-only diffs, fields present but ignored, expected 404s, rate-limit headers without bypass, duplicate root causes.
## Impact assessment
Sensitive data exposure, unauthorized action, tenant/privilege boundary break, workflow/economic impact with exact scope.
## Validation requirements
Verifier reproduces with fresh sessions/objects/controls; no reliance on original evidence.
## Retesting methodology
Re-run exact endpoint/method/version with fresh objects/identities; fixed requires enforcement; partial for adjacent path/version.
## Relevant tools
drift_recon (api_inventory/openapi/graphql/parameters/auth_surface), drift_http, drift_test (authz_matrix/diff/workflow/race), drift_tool, drift_coverage.
## Related playbooks
authz-testing, tenant-isolation-authz, authentication, session-jwt-oauth, graphql-security, api-workflows-mass-assignment, business-logic, verification.
## Completion criteria
API surface and high-value boundaries mapped/tested with evidence; remaining gaps/blockers documented.
