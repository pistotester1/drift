# Authentication & Account Recovery Playbook

## Purpose
Test identity proof mechanisms, account recovery, MFA and login flows for bypass, takeover, enumeration and logic flaws.
## When to use
Login/registration/logout, password reset/invite/email verification, OTP/MFA, SSO/OAuth entry, API auth endpoints.
## Required knowledge
Session establishment, token generation entropy, reset link construction, MFA binding, OAuth/OIDC/SAML, enumeration side channels, rate limits.
## Reconnaissance requirements
Map auth endpoints, token/cookie formats, response timing/status differences, rate-limit headers, test identities.
## Preconditions
Authorized dedicated test accounts; no brute force/lockout abuse/real users; approvals for account changes.
## Testing methodology
1. Capture normal flow and token/cookie baseline.
2. Test token/credential validation invariants: tampered/expired/reused/cross-session tokens, missing signatures, case/encoding, API key transport.
3. Test reset/invite/OTP flows: host header injection, token leakage via redirect/referrer, single-use/expiry, user binding, response enumeration, MFA bypass/step skipping.
4. Confirm realistic account takeover or identity boundary break with test accounts only.
## Test cases
Default/weak credentials where policy permits, no lockout on controlled attempts, reset token reuse, OTP replay, MFA skip, remember-me tampering, logout/session invalidation, login CSRF.
## Positive controls
Valid credentials/current token authenticate; normal reset/MFA flow succeeds once.
## Negative controls
Invalid/expired/tampered token rejected; cross-account token rejected; rate limit/WAF blocks abuse; enumeration differences explained by normal behavior.
## Evidence requirements
Baseline and attack Traffic-IDs, redacted tokens, before/after auth state, response showing unauthorized login/reset/MFA bypass.
## Common false positives
Timing noise without stable enumeration impact; reset email delivery unavailable; client-side checks with server enforcement; expected token expiration.
## Impact assessment
Account takeover, authentication bypass, MFA bypass, session hijack, user enumeration with actionable impact; state boundary crossed and affected account scope.
## Validation requirements
Verifier reproduces with fresh test identities/controlled state and negative controls; no reuse of original tokens as fresh proof.
## Retesting methodology
Re-run exact flow with new tokens/test account; fixed requires rejection/rotation/token binding; inconclusive if test environment cannot deliver email/OTP.
## Relevant tools
drift_http, drift_browser, drift_recon (auth_surface), drift_test, drift_coverage.
## Related playbooks
session-jwt-oauth, web-testing, authz-testing, verification.
## Completion criteria
Auth flows mapped and tested for invariant breaks with evidence; untestable external delivery documented.
