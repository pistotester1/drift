# Technology Stack & Architecture Playbooks

## Purpose
Select relevant testing checks based on observed technologies, frameworks, gateways, identity providers and architecture rather than generic checklist noise.
## When to use
After fingerprint/JS/API/auth recon or when project memory/assets indicate specific stack.
## Required knowledge
Common web frameworks/ORMs, API gateways/CDNs/proxies, identity providers, SPA/SSR patterns, queues/webhooks, cloud metadata/services.
## Reconnaissance requirements
Technologies/assets/headers/cookies/JS frameworks/API specs/auth endpoints/DB/cloud hints from in-scope observations.
## Preconditions
Stack indicators evidence-based (headers/JS/specs/behavior), not version guess alone; policy allows relevant classes.
## Testing methodology
1. Map indicators to testable architecture risks: framework debug/actuator endpoints, ORM mass assignment/SQLi, proxy header/cache behavior, SPA token storage, IdP OAuth/OIDC/SAML flows, webhook signing, cloud metadata/SSRF.
2. Select related playbooks (xss, authz-testing, session-jwt-oauth, cache-poisoning-smuggling, xxe-ssrf, api-workflows-mass-assignment).
3. Validate only concrete reachable behavior with controls; no version-only CVE claims or default-path brute force.
4. Record stack facts in project memory for future tasks.
## Test cases
Spring Boot actuator/whitelabel errors, Express/Node JSON parser/prototype issues, Django/Flask debug/SSTI, Rails mass assignment, GraphQL/gateway, Nginx/Apache/IIS host/smuggling headers, React/Next client tokens/API routes, OAuth IdPs.
## Positive controls
Normal endpoint/framework behavior baseline; known public health endpoint.
## Negative controls
404/unauth for admin/debug; framework hardened; generic version banner only; public SPA bundle harmless.
## Evidence requirements
Stack indicator Traffic-ID/asset, concrete behavior diff with baseline, impact proof.
## Common false positives
Version banners, source maps without secrets, default paths returning SPA shell, public config, framework docs endpoints.
## Impact assessment
Only stack-specific weakness with demonstrated consequence; map to relevant category/severity.
## Validation requirements
Independent verifier reproduces specific behavior; no CVE speculation.
## Retesting methodology
Re-test exact stack behavior/endpoint with fresh evidence and control.
## Relevant tools
drift_recon (fingerprint/js_analysis/openapi/auth_surface), drift_assets, drift_memory, drift_skill, drift_http, drift_test, drift_coverage.
## Related playbooks
recon-playbook, web-testing, api-testing, authentication, cache-poisoning-smuggling.
## Completion criteria
Evidence-backed stack features mapped to relevant playbooks/hypotheses and tested or explicitly deprioritized.
