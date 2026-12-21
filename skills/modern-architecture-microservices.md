# Modern Architectures: SPA, BFF, API Gateway & Microservices

## Purpose
Identify trust-boundary and configuration flaws in modern distributed architectures rather than isolated endpoint bugs.
## When to use
SPA + API/BFF, microservices behind gateway, service mesh, serverless/lambda, GraphQL gateway, Next.js/Nuxt SSR, message queues, webhooks, WebSockets.
## Required knowledge
Trust headers (X-Forwarded-*, X-User-*, X-Original-URL), gateway vs service authn/authz, SSR data leakage, source maps, CORS/CSRF with BFF, internal service discovery, serverless IAM/event injection, async queue retries/idempotency, WebSocket auth.
## Reconnaissance requirements
Map frontend bundle/source maps/SSR endpoints, API gateway routes/versioning, BFF session endpoints, service hosts, SSRF boundaries, webhook/queue consumers and CORS/WebSocket endpoints.
## Preconditions
Authorized external surfaces and documented internal test endpoints only; do not port-scan or access internal services outside approved scope/policy.
## Testing methodology
1. Map external entry points and trust paths; identify client-visible config, source maps, SSR data and BFF session flows.
2. Test gateway/service trust headers (X-Forwarded-*, X-User-*, X-Original-URL, host/routing) for authz bypass or path confusion.
3. Test BFF/SSR session boundaries, proxy endpoints and SSRF-limited pivots to explicitly authorized internal test services only.
4. Test API versioning/deprecated routes, CORS/preflight and CSRF in BFF/SPA cookie flows.
5. Test webhook/queue payload authn/signature, replay/idempotency and serverless event-injection only with controlled test queues/endpoints.
## Test cases
gateway header authz bypass; internal admin route via routing header; SSR secret leak; source map secret exposure (secrets redacted); BFF CSRF/CORS; deprecated API version; webhook signature missing/replay; WebSocket origin/authz; serverless event injection.
## Positive controls
Gateway enforces authn/authz; service ignores spoofed trust headers from external clients; SPA/BFF config has no secrets; versioned routes enforce same policy.
## Negative controls
Spoofed trust headers ignored/overwritten; internal routes inaccessible externally; CORS denies arbitrary origin; webhook signatures validated/replay rejected; source maps absent or secret-free.
## Evidence requirements
Fresh traffic per layer/entry point, header manipulation baseline vs attack, browser bundle/source-map artifact (redacted), identity/session comparison and negative control.
## Common false positives
Public source maps without secrets; forwarded headers trusted only from gateway with network isolation; CORS permissive for public unauthenticated APIs; SSR includes public user data; expected internal-only service not reachable.
## Impact assessment
Demonstrated authz bypass, sensitive data exposure, internal authorized-service access, account/session compromise or state-changing abuse across trust boundary.
## Validation requirements
Verifier reproduces exact entry point/header/path/flow in fresh session with baseline controls and proves concrete unauthorized access/impact within scope.
## Retesting methodology
Re-test gateway/trust headers, SSR/BFF flow, deprecated routes, CORS/webhooks/WebSocket with fresh requests/config checks.
## Relevant tools
drift_http, drift_browser, drift_recon (crawl, js_analysis, api_inventory, openapi), drift_test diff/host_header/cors/cache_probe/ssrf_probe, drift_assets.
## Related playbooks
technology-stacks, api-testing, cache-poisoning-smuggling, xxe-ssrf, session-jwt-oauth, websocket-realtime
## Completion criteria
Entry points/trust boundaries mapped; gateway/SPA/BFF/internal-proxy/webhook cases tested within scope with controls; out-of-scope internals explicitly excluded.
