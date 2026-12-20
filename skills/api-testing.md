# API Security Playbook

1. Locate API documentation/specs (`/openapi.json`, `/swagger.json`, `/api-docs`, `/v3/api-docs`, `/graphql`). Parse them with `drift_recon action=openapi` / `graphql` and inspect the recorded assets.
2. Enumerate methods with OPTIONS and test versioning, content types and error handling. Note API base URLs and auth schemes from responses.
3. **BOLA/IDOR:** with two sessions, access objects owned by the other user via path IDs, query params, nested routes, bulk endpoints. Try UUIDs from own responses, not guessing.
4. **BFLA:** call admin/management endpoints and methods with a lower-privileged token. Check method override headers only when harmless.
5. **Mass assignment / excessive data exposure:** add unexpected writable fields to profile objects using own accounts; inspect responses for secrets/internal fields. Only with approval for writes.
6. **Authentication:** JWT structure/claims (`drift_recon action=jwt_analyze`), `alg:none`/weak secret signals only as leads, expiry/audience checks, API keys in URLs, refresh-token handling, OAuth redirect_uri/state/PKCE.
7. **Injection/SSRF:** JSON/XML/form bodies, query params, path segments, headers. Use differential testing and minimal payloads.
8. Record endpoints/parameters automatically through HTTP calls; remember attack surface facts and dead ends.
