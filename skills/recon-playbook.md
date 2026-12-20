# Recon & Attack Surface Playbook

1. Call `drift_scope` and record scope, ports and approval policy.
2. Fingerprint every in-scope origin: `drift_recon action=fingerprint url=...`. Note server, framework, cookies, forms, inputs, scripts and links.
3. Run `drift_recon action=playbook name=web-recon url=...` for robots/sitemap, security headers, CORS, methods and common sensitive paths. For APIs use `api-recon`; for TLS use `tls-audit`.
4. Crawl the app with `drift_recon action=crawl url=... depth=2 max_pages=20` to map linked pages, forms, query parameters and JavaScript bundles. Use `action=js_analysis` on bundles to extract endpoint paths and suspicious client-side secrets.
5. Discover APIs: `action=openapi` on likely spec paths (`/openapi.json`, `/swagger.json`, `/v3/api-docs`, `/api-docs`) and `action=graphql` where GraphQL is suspected.
6. Use `action=subdomains` and `action=ports` only when scope covers them. Open services are recorded automatically in the project asset graph.
7. Store important facts (technologies, auth model, roles, interesting endpoints, dead ends) with `drift_memory action=remember`. Query prior knowledge with `drift_assets` and `drift_memory action=search`.
8. Prioritize reachable, stateful and access-controlled functionality over low-value banner info. Every observation still needs exploitation or verification before it becomes a finding.
