# Multi-Tenant Isolation Deep Testing

## Purpose
Detect cross-tenant data/action access, tenant confusion, membership/invite abuse and cache/session boundary leaks in multi-tenant applications.
## When to use
SaaS, B2B workspaces, organizations, teams, projects with tenant_id/org_id/workspace subdomains, tenant switchers or delegated admin.
## Required knowledge
Tenant resolution (subdomain/path/header/JWT claim/cookie), RLS/tenant scoping, role/membership models, invite flows, shared resources, cache keys, async jobs, admin/impersonation, object parent-child ownership.
## Reconnaissance requirements
Identify tenant identifiers everywhere (host, path, body, headers X-Tenant/Org, JWT claims, cookies), tenant switchers, invite/join flows, export/report/attachment/webhook endpoints and shared/public resources; create two isolated authorized test tenants/identities.
## Preconditions
Two authorized test tenants (or orgs/workspaces) and at least owner/member roles; approval for state-changing invite/membership tests.
## Testing methodology
1. Map tenant resolution and object hierarchy (org→project→resource→child).
2. Baseline as tenant A owner/member and tenant B attacker; replay every object/action with B and with A/B identifiers mixed (parent A, child B; header A + token B).
3. Test tenant switcher, membership/invite acceptance, role changes, export/webhook/attachment IDs, search/list filters and GraphQL nested objects.
4. Test cache/CDN/edge keying and session leakage with harmless canary data in tenant A.
5. Test background/async jobs and race windows with controlled test records; never access real tenant data.
## Test cases
cross-tenant object GET/PATCH/DELETE; IDOR via numeric/UUID IDs; parent/child mismatch; tenant header switch; invite to foreign tenant; role escalation; export/download leak; search/list leakage; cache key missing tenant; impersonation boundary.
## Positive controls
Tenant A identity accesses own resources; tenant B identity accesses own resources; admin within own tenant.
## Negative controls
Tenant B receives 403/404 or own data only; server ignores client-supplied tenant when token binds tenant; lists filtered by tenant; caches isolate by auth/tenant; invites bind tenant.
## Evidence requirements
Two identities/tenants fresh traffic with provenance, object IDs, response content/hash/field comparison, state read-back, redacted PII and negative control.
## Common false positives
Public/shared content; same data intentionally shared; tenant IDs sequential but access denied; UI-only tenant switch blocked server-side; admin cross-tenant capability intended and documented.
## Impact assessment
Cross-tenant sensitive data read/write, membership takeover, admin boundary crossing or business-state manipulation across tenants.
## Validation requirements
Fresh verifier session with two tenant identities/objects reproduces cross-tenant access/action with baseline/control and confirms sensitivity/authorization boundary.
## Retesting methodology
Re-run across all methods/endpoints and object hierarchy with fresh tenants/tokens; verify server-side tenant binding and cache isolation.
## Relevant tools
drift_http, drift_test authz_matrix/workflow/race/diff, drift_recon api_inventory/parameters, drift_browser, named sessions, drift_coverage.
## Related playbooks
tenant-isolation-authz, authz-testing, api-testing, graphql-security, business-logic, cache-poisoning-smuggling, race-conditions
## Completion criteria
Tenant resolution and object hierarchy mapped; cross-tenant matrix tested across identities/roles/methods with controls; gaps and shared-resource exceptions documented.
