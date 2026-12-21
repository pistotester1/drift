# Sessions, JWT, OAuth & OIDC Playbook

## Purpose
Test session lifecycle and token-based identity systems for fixation, replay, claim confusion, redirect abuse and token leakage.
## When to use
Cookie sessions, JWT access/refresh/id tokens, OAuth/OIDC clients, SSO/SAML assertions, API key auth.
## Required knowledge
JWT/JWS/JWE algorithms/claims, JWKS/key confusion, OAuth2 flows (code/PKCE/state/redirect_uri), OIDC nonce/aud/iss, cookie flags/SameSite, session rotation.
## Reconnaissance requirements
Collect token formats/claims (decoded locally only), cookie attributes, OAuth authorize/token endpoints, JWKS, redirect URIs, refresh/logout behavior.
## Preconditions
Authorized test identities; never attack real IdP/users; avoid secret brute force/key cracking beyond safe checks; state changes approved.
## Testing methodology
1. Decode tokens locally; inspect alg/kid/claims/expiry/audience/issuer without transmitting secrets.
2. Test signature/claim invariants with controlled modifications: alg none/confusion, kid injection, expired/not-before, audience/issuer mix-up, role/tenant claim tampering, refresh token replay/rotation.
3. Test session fixation/rotation/logout/invalidation and cookie scope/flags.
4. Test OAuth/OIDC state, nonce, redirect_uri exactness, PKCE downgrade, code reuse, open redirect/token leakage, mix-up across clients.
## Test cases
Tampered unsigned token vs valid baseline; login session ID pre/post cookie change; reset/logout old token reuse; OAuth `redirect_uri` suffix/path traversal/encoded tricks against registered URI; state missing/replay.
## Positive controls
Valid token/session accesses protected resource; legitimate OAuth client completes flow.
## Negative controls
Invalid signature/expired/wrong-audience token rejected; session rotates/revokes; redirect_uri mismatch rejected; state/nonce enforced.
## Evidence requirements
Decoded token (secrets redacted), request/response Traffic-IDs for valid and tampered sessions, cookie set/logout evidence, OAuth redirect/token response evidence.
## Common false positives
Client-side-only JWT parsing while server validates; public jwk/alg field; open redirect that does not carry token; logout only clears cookie client-side but server token still needed to prove impact.
## Impact assessment
Session hijack/fixation, privilege/tenant escalation via claims, account takeover via token replay/OAuth code theft; state demonstrated boundary crossing.
## Validation requirements
Verifier reproduces in fresh session with fresh tokens/controls; no reused original token as proof.
## Retesting methodology
Re-test exact token/session/redirect invariant with fresh tokens; fixed requires validation/rotation/redirect enforcement; partial if another flow remains weak.
## Relevant tools
drift_recon (jwt_analyze/auth_surface), drift_http (named sessions), drift_browser, drift_coverage.
## Related playbooks
authentication, authz-testing, csrf-cors-redirects, verification.
## Completion criteria
Token/session invariants and OAuth flows tested with controlled evidence; false positives explained.
