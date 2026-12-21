# Tenant, Organization & Ownership Isolation Playbook

## Purpose
Detect cross-tenant/organization and object-ownership authorization failures using multiple identities and object-specific evidence.
## When to use
Multi-tenant SaaS, organization/workspace/team models, user profiles, orders, projects, documents, billing, invites, role management.
## Required knowledge
RBAC/ABAC/ReBAC, tenant scoping, object ownership, indirect references, nested GraphQL/REST objects, membership/role models.
## Reconnaissance requirements
Identify tenant/org/workspace identifiers and headers, user roles, object IDs, invite/membership endpoints, API schemas.
## Preconditions
At least two authorized test identities in different ownership/tenant contexts (or clearly labeled synthetic lab accounts); approvals for membership changes.
## Testing methodology
1. Build matrix of endpoint/object x identity (owner A, other user B, tenant admin, unauth).
2. Capture baseline as owner; replay same object with B/other-tenant/anonymous including required cookies/headers, alternate IDs/UUIDs/slugs, nested parent IDs.
3. Test listing/search/export/bulk endpoints and field-level exposure; check write/delete/role/invite operations with B.
4. Verify returned data/action is genuinely unauthorized/sensitive, not public/shared.
## Test cases
GET/PATCH/DELETE object ID with B; change tenant/org header/query; nested `/orgs/A/...` with B; invite/role change; export/report IDs; GraphQL node/edges; cache/vary issues.
## Positive controls
Owner A accesses own object; public objects consistently public for all.
## Negative controls
B gets 403/404 or only own data; server ignores client tenant override; object ID belongs to B; shared/public dataset.
## Evidence requirements
Victim/baseline Traffic-ID + attacker Traffic-ID showing sensitive response/action; identity/session provenance; redacted PII.
## Common false positives
Status-only differences; public profile data; IDOR on non-sensitive metadata missing impact; duplicate variants of same root cause.
## Impact assessment
Cross-user/tenant sensitive data access, unauthorized modification/delete, privilege escalation, billing/security impact; identify affected scope and preconditions.
## Validation requirements
Verifier uses fresh sessions/identities and object state, repeats baseline/attack, confirms sensitive impact and ownership.
## Retesting methodology
Re-run matrix for fixed object with fresh data; fixed requires ownership/tenant enforcement across methods; partial if adjacent operation/nested path remains.
## Relevant tools
drift_test (authz_matrix), drift_http named sessions, drift_recon api_inventory/openapi/auth_surface, drift_coverage.
## Related playbooks
authz-testing, api-testing, graphql-security, business-logic, verification.
## Completion criteria
High-value objects/identities matrix tested with evidence; root causes deduplicated; gaps/blockers documented.
