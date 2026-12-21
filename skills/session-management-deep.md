# Session, Cookie & Token Lifecycle Deep Testing

## Purpose
Detect session fixation/hijack, insufficient logout/revocation, cookie scope leaks, concurrent-session abuse and token lifecycle weaknesses.
## When to use
Web/API login sessions, cookie/JWT opaque tokens, remember-me, multi-device sessions, SSO logout, mobile/SPA token storage.
## Required knowledge
Cookie Secure/HttpOnly/SameSite/Domain/Path, session rotation on privilege change, fixation, CSRF, JWT/session expiry/revocation, token storage, concurrent session controls, cache/storage leaks.
## Reconnaissance requirements
Map login/logout/refresh/switch-role/MFA-change endpoints, cookies/attributes, localStorage/sessionStorage, token headers, multiple session endpoints and session expiry behavior.
## Preconditions
Dedicated test accounts and browsers/contexts; controlled cookie/token manipulation; authorization for session tests.
## Testing methodology
1. Capture baseline cookie/token lifecycle; inspect attributes and storage in browser.
2. Test session fixation (attacker-supplied session ID/token), rotation on login/privilege change, logout invalidation server-side, password/email/MFA change invalidation and concurrent sessions.
3. Test cookie domain/path/scope overlaps, cross-subdomain leakage, insecure transport and token in URLs/logs.
4. Test remember-me token entropy/persistence/revocation and refresh token rotation/reuse.
5. Test CSRF on session-authenticated state-changing endpoints with browser controls.
## Test cases
session fixation; logout leaves session valid; token not rotated; remember-me weak/reusable; cookie Domain too broad; cookie missing Secure/HttpOnly/SameSite with impact; concurrent session limits; localStorage XSS exposure; refresh reuse; session not revoked on password change.
## Positive controls
Session rotates on login/privilege change; logout revokes server-side; cookies scoped/secure; tokens expire/rotate; prior sessions invalidated on credential change.
## Negative controls
Attacker-supplied session invalid; old token rejected after logout/change; cookie not accepted cross-origin/domain; SameSite/CSRF controls enforced; idle/absolute expiry works.
## Evidence requirements
Fresh session traffic for login/logout/change requests, cookie attribute details (secrets redacted), browser storage snapshot/screenshot, old-vs-new token access control and negative control.
## Common false positives
Session persists until expiry by documented policy; logout only clears client cookie without server invalidation but token short-lived and no other impact; cookie subdomain sharing intentional; SameSite=Lax acceptable for read-only GETs.
## Impact assessment
Demonstrated session takeover/fixation, persistent access after logout/credential change, cross-user/cross-origin session access or CSRF state change.
## Validation requirements
Independent verifier repeats lifecycle with fresh test accounts/sessions/browser contexts, compares old/new tokens and protected endpoint access with controls.
## Retesting methodology
Verify rotation, logout revocation, cookie scope, refresh/remember-me handling, session expiry and CSRF with fresh sessions.
## Relevant tools
drift_http, drift_browser, named sessions, drift_test csrf/diff/authz_matrix, traffic evidence, artifacts.
## Related playbooks
authentication, session-jwt-oauth, oauth-oidc-deep, csrf-cors-redirects, password-reset-account-recovery, browser-testing
## Completion criteria
Session/token lifecycle mapped and tested across login/logout/change/expiry/CSRF; findings evidence-backed; browser/client storage limits documented.
