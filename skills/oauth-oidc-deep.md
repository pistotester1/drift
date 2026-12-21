# OAuth 2.0 & OpenID Connect Deep Testing

## Purpose
Detect authorization-code/token theft, redirect URI confusion, account takeover and identity-provider trust failures in OAuth2/OIDC/SSO deployments.
## When to use
Any OAuth2/OIDC login, social sign-in, SSO, API consent, device flow, BFF, mobile/SPA callback or refresh-token flow.
## Required knowledge
Authorization Code + PKCE, implicit/hybrid deprecations, redirect_uri matching rules, state/nonce binding, token audience/issuer/expiry validation, JWKS/alg confusion, mix-up attacks, dynamic client registration, device authorization grant.
## Reconnaissance requirements
Map authorize, callback, token, userinfo, logout, JWKS, well-known/openid-configuration, client_id/redirect_uri/scope/state/nonce/response_type/response_mode, mobile custom schemes, deep links, multiple IdPs and BFF endpoints.
## Preconditions
Authorized dedicated test IdP/client or lab accounts; explicit permission for login-flow tests; avoid real user accounts.
## Testing methodology
1. Record a complete legitimate flow with state/nonce/PKCE and session state.
2. Test redirect_uri matching with path traversal, subdomain, open redirect chaining, extra params, localhost variants, suffix tricks and fragment tricks.
3. Test missing/reused state/nonce and PKCE downgrade; replay codes and refresh tokens.
4. Test ID token claims/issuer/audience/expiry/signature and alg=none; check access-token audience confusion.
5. Test mix-up with multiple IdPs, token leakage via Referer/history/logs/fragment and SSO session/logout behavior.
6. Prove impact with controlled victim test account and fresh tokens; never touch real users.
## Test cases
redirect_uri bypass to attacker destination; code replay; missing PKCE for public client; missing state/nonce; ID token alg=none/claim confusion; refresh token rotation/reuse failure; logout does not revoke; consent scope escalation; device-code phishing; BFF session fixation.
## Positive controls
Legitimate flow completes with correct redirect, state/nonce, PKCE, issuer/audience validation and single-use code/refresh.
## Negative controls
IdP rejects altered redirect_uri strictly; code/replay rejected; state/nonce enforced; PKCE required; wrong audience/issuer/expired token rejected; logout invalidates session.
## Evidence requirements
Fresh traffic for authorize/token/userinfo/API requests, redacted tokens, decoded non-secret claims, response differences, controlled test account identity and baseline comparison.
## Common false positives
Redirect to a registered first-party path; implicit/hybrid only if truly required and PKCE/state enforced; public client without secret is normal if PKCE enforced; token in fragment may be mitigated by strict redirect_uri and no leak.
## Impact assessment
Require demonstrated account takeover, unauthorized API access, cross-user data access, consent/scope escalation or persistent session theft—not merely weak configuration.
## Validation requirements
Independent verifier replays the full flow in fresh session/test account with a negative control (strict redirect rejection/token validation), proving code/token misuse or unauthorized identity.
## Retesting methodology
Rerun flow with fresh codes/tokens and test accounts; verify redirect allowlist, PKCE/state enforcement, token validation and revocation; check both web and mobile callbacks.
## Relevant tools
drift_http, drift_browser, named sessions, drift_recon (openapi, js_analysis, auth_surface), drift_test diff/authz_matrix, traffic evidence.
## Related playbooks
authentication, session-jwt-oauth, session-management-deep, csrf-cors-redirects, tenant-isolation-authz, web-testing
## Completion criteria
All discovered OAuth/OIDC flows tested for redirect/state/PKCE/token/claim/logout boundaries with controls; candidates evidenced or negative results recorded; open gaps explicit.
