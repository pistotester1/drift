# Password Reset, Account Recovery & MFA Flows

## Purpose
Detect account takeover via reset/recovery token flaws, host-header/email poisoning, OTP bypass, enumeration and broken session invalidation.
## When to use
Login/forgot-password/reset/verify-email/MFA setup/reset/recovery codes/change-email/account-unlock flows.
## Required knowledge
Cryptographic token entropy/binding/expiry/single-use, reset link construction (Host header), email/link interception in labs, OTP rate limits/attempts, session invalidation, enumeration via timing/messages/status, MFA factor reset.
## Reconnaissance requirements
Map auth/recovery endpoints, request fields, response differences, token format/length, link origins, cookie/session changes, OTP length/lifetime and account states.
## Preconditions
Owned test accounts/email inbox (local mail catcher/lab), dedicated phone/TOTP simulator; authorization for auth flow tests; no real user accounts.
## Testing methodology
1. Baseline normal reset/verification for test account; capture redacted token/link/cookies.
2. Test token entropy/predictability/expiry/reuse/cross-account binding and token in URL/referrer.
3. Test Host/X-Forwarded-Host poisoning of reset links, email injection/newline, open redirect at reset path and token leakage.
4. Test OTP brute-force/rate-limit/replay/response manipulation and MFA reset/disable bypass.
5. Test user enumeration via messages/status/timing; verify whether password/MFA change invalidates existing sessions.
6. Prove takeover only with dedicated test victim account.
## Test cases
reset token guess/reuse/cross-user; host header poisoning; OTP missing rate limit/replay; response tampering; MFA bypass via reset; email verification bypass; session not invalidated; enumeration; token long-lived; reset link open redirect/Referer leak.
## Positive controls
Reset/verification works for owner with strong single-use expiring token; existing sessions invalidated per policy; generic responses; rate limiting enforced.
## Negative controls
Weak/reused/cross-account tokens rejected; Host header not trusted for links; OTP attempts limited/expired/single-use; MFA required; enumeration messages identical; old sessions revoked.
## Evidence requirements
Fresh auth traffic with secrets redacted, token/link metadata (length/expiry not secret), response timing/status comparison, controlled test account takeover/read-back and negative control.
## Common false positives
Generic response differences due to rate-limit/UI copy without account existence leak; reset link uses configured canonical origin; existing sessions remain by documented policy; trusted email provider link scanner.
## Impact assessment
Demonstrated takeover/access to dedicated test victim account, MFA bypass, password change without auth or persistent session hijack—not mere missing rate limit without exploitation.
## Validation requirements
Independent verifier reproduces flow with fresh dedicated test accounts/tokens and proves unauthorized password/MFA/session control with controls.
## Retesting methodology
Re-run reset/recovery/MFA sequence with fresh accounts/tokens; verify token binding, rate limits, canonical links, session invalidation and enumeration behavior.
## Relevant tools
drift_http, drift_browser, named sessions, drift_test diff/authz_matrix, local mail/OTP test infrastructure, drift_coverage.
## Related playbooks
authentication, session-jwt-oauth, session-management-deep, oauth-oidc-deep, csrf-cors-redirects, web-testing
## Completion criteria
Recovery/MFA flows mapped; token/OTP/host/header/enumeration/session cases tested with dedicated accounts and controls; limitations explicit.
