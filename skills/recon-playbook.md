# Recon & Attack Surface Playbook

## Purpose
Build an accurate, scope-safe map of the authorized attack surface and translate observations into assets, technologies, auth surfaces, parameters and prioritized hypotheses.
## When to use
At engagement start, after major discoveries, or when planner finds unmapped high-value assets.
## Required knowledge
DNS/TLS/HTTP basics, JS/TS bundle structure, source maps, OpenAPI/Swagger/GraphQL, auth/session indicators, parameter discovery.
## Reconnaissance requirements
Resolve scope first; check project memory/assets/findings for prior work.
## Preconditions
Authorized scope; only in-scope hosts/ports; external adapters configured by operator.
## Testing methodology
1. Call drift_scope; inspect assets/memory/existing coverage.
2. Run scoped fingerprint, robots/sitemap, security headers/CORS/methods, sensitive paths with soft-404 controls.
3. Crawl with parser: links, forms/inputs, scripts, source maps, endpoints, parameters, comments, data attributes.
4. Analyze JS AST/source maps for API endpoints, methods, parameters, GraphQL ops, secrets (redact); fetch source maps.
5. Discover OpenAPI/Swagger/GraphQL schema, JWT/auth surface, API inventory; ingest assets/edges and record knowledge.
6. Summarize highest-value APIs/auth/state-changing/tenant/upload surfaces and handoff hypotheses.
## Test cases
JS bundle with API paths; form/login/password-reset pages; OpenAPI/GraphQL; source maps; auth cookies/storage keys; exposed secret-like values with proof; robots hidden paths; wildcard subdomain/CNAME takeover lead.
## Positive controls
Known root/health endpoint responds; parser-found links/scripts resolve in scope.
## Negative controls
Out-of-scope links not followed; soft-404 dynamic pages filtered; version banners/harmless source maps/public endpoints not findings.
## Evidence requirements
Traffic IDs/artifacts for discovered endpoints/specs/content; redacted secret evidence; asset/edge IDs.
## Common false positives
Raw inventory as findings; client-side env placeholders; public API keys/docs; version banners; source maps without secrets; localhost strings in JS.
## Impact assessment
Recon findings only when concrete sensitive exposure (e.g., real secret with demonstrated access); otherwise leads/coverage/knowledge.
## Validation requirements
Any finding requires independent verification with fresh evidence.
## Retesting methodology
Re-run scoped discovery after app changes; compare asset graph/coverage gaps.
## Relevant tools
drift_recon, drift_http, drift_browser, drift_tool (confined adapters), drift_assets, drift_memory, drift_planner, drift_coverage.
## Related playbooks
web-testing, api-testing, authentication, technology-stacks, engagement-planning.
## Completion criteria
Finite in-scope surface mapped, assets/params/auth/API recorded, high-value leads documented, no out-of-scope probing.
