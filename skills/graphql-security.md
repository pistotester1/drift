# GraphQL Security Playbook

## Purpose
Test GraphQL APIs for introspection/schema exposure, resolver authentication/authorization flaws, mass assignment and query abuse.
## When to use
`/graphql`, `/api/graphql`, GraphQL endpoints discovered in JS/OpenAPI or app UI.
## Required knowledge
GraphQL schema/types/queries/mutations/subscriptions, introspection, aliases/fragments/directives, resolver authz, batching, depth/complexity limits.
## Reconnaissance requirements
Discover endpoint, introspection status, schema types/fields/mutations, auth headers, persisted queries.
## Preconditions
Authorized test accounts; avoid expensive/DoS queries; approvals for mutations.
## Testing methodology
1. Run introspection/schema extraction; identify sensitive queries/mutations and nested object relations.
2. Map auth requirements; test unauthenticated access and cross-identity object access at root and nested resolvers.
3. Test mass assignment on input types, excessive field exposure, alias/batch abuse for authorization bypass, IDOR via node/global IDs.
4. Prove unauthorized data/action with minimal queries; avoid deep recursive DoS.
## Test cases
Introspection enabled on production only if concrete sensitive schema exposure (policy/impact dependent); query another user's object via nested field; mutation with role/admin fields; aliases across identities; field suggestions/errors.
## Positive controls
Authorized user sees own allowed data; public fields intentionally public.
## Negative controls
Introspection disabled/limited; resolver enforces authentication/ownership; mass-assignment fields ignored; public schema not sensitive.
## Evidence requirements
Query/mutation + response Traffic-IDs for baseline and attacker identity; schema excerpt; no bulk PII extraction.
## Common false positives
Introspection alone without sensitive impact (potential/hardening, not confirmed high); public fields/expected mutation behavior; Playground serving only static HTML.
## Impact assessment
Unauthorized data/action via resolver authz, mass assignment privilege/tenant change, sensitive schema/data exposure; state demonstrated.
## Validation requirements
Verifier replays minimal query/mutation in fresh session with fresh identities/controls.
## Retesting methodology
Re-test affected query/mutation/nested path with fresh evidence; fixed requires resolver/input enforcement; partial for other nested path.
## Relevant tools
drift_recon (graphql), drift_http, drift_test (authz_matrix/diff), drift_coverage.
## Related playbooks
api-testing, authz-testing, tenant-isolation-authz, verification.
## Completion criteria
Schema-sensitive roots/nested paths mapped and tested with evidence; DoS/query-depth abuse left as limitations unless policy allows.
