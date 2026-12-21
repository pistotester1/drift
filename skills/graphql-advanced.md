# GraphQL Advanced Security Testing

## Purpose
Find authorization, data exposure, injection and business-flow flaws across GraphQL queries/mutations/subscriptions beyond simple introspection.
## When to use
GraphQL endpoints, Apollo/Relay/Hasura/Yoga/AWS AppSync/federation gateways or GraphQL-backed SPAs/mobile apps.
## Required knowledge
Schema/introspection, persisted queries, field resolvers, object/interface/union authorization, aliases/fragments/directives, batching and query complexity, subscriptions/WebSocket, federation entity resolution, error leakage.
## Reconnaissance requirements
Discover /graphql, /api/graphql, /v1/graphql, /query, GraphQL over WebSocket; fetch introspection or recovered schema from JS; map queries/mutations/subscriptions, arguments, enums, roles, IDs, input types and error messages.
## Preconditions
Authorized test accounts across roles/tenants; scope-approved GraphQL endpoint; avoid high-complexity/batching load beyond minimal controlled probes.
## Testing methodology
1. Recover schema via introspection or JS/error/field-suggestion recovery; classify queries, mutations, subscriptions and sensitive fields.
2. Build baseline per identity/role and replay with another identity (authz_matrix style) including nested relationships and interface/union fragments.
3. Test aliases/duplicate fields, batch arrays and JSON batching for rate/authz bypass; keep request count minimal.
4. Test argument/input over-posting (mass assignment), IDOR/BOLA object IDs, hidden/deprecated fields and error-based information leaks.
5. Test query complexity/depth only with small bounded limits and explicit approval; record negatives honestly.
6. Test subscription channels/rooms authz and Cross-Site WebSocket behavior with controlled clients.
## Test cases
field-level missing authz; nested object BOLA; mutation privilege escalation; alias/batch bypass; introspection disabled but suggestions leak; deprecated/hidden field exposure; mass assignment input; GraphQL injection in args; subscription channel leak; federation _entities authz.
## Positive controls
Owner role can read/mutate own allowed fields; introspection/schema documented; valid query succeeds with expected data.
## Negative controls
Other identity receives partial/empty/403 on forbidden fields; alias/batch limits enforced; unknown fields rejected; mutation forbidden for low role; channel unauthorized rejected.
## Evidence requirements
Fresh GraphQL request/response traffic with operation name/query (redact secrets), identity baseline vs attacker, schema/source artifact, response field/hash comparison and negative control.
## Common false positives
Introspection enabled is not a vulnerability by itself; public schema fields; 403/validation differences; field suggestions without sensitive data; expected admin capabilities for admin role.
## Impact assessment
Demonstrate unauthorized query/mutation of sensitive fields/objects, role/tenant crossing, privilege change or business-state abuse—not schema exposure alone.
## Validation requirements
Verifier independently executes the same operation(s) in a fresh session with both identities/controls, extracts actual sensitive data/state change and rules out intended public fields.
## Retesting methodology
Re-run exact operation with fresh tokens/objects; verify resolver-level enforcement across nested fields, aliases, batching and subscriptions.
## Relevant tools
drift_http, drift_recon (graphql), drift_test authz_matrix/diff, drift_browser, named sessions, drift_coverage.
## Related playbooks
graphql-security, api-testing, authz-testing, tenant-isolation-authz, api-workflows-mass-assignment, session-jwt-oauth
## Completion criteria
Schema mapped; queries/mutations/subscriptions tested across identities/roles with authz/diff controls; findings evidenced and gaps/subscription scope documented.
