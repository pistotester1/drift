# CSRF, CORS & Open Redirects Playbook

## Purpose
Test browser trust-boundary flaws that require another origin/victim context and prove meaningful security impact.
## When to use
State-changing actions, cookie-based auth, sensitive GET/POST endpoints, API CORS policies, redirect/return/next/callback parameters.
## Required knowledge
SameSite/cookies, CSRF tokens/origin checks, CORS preflight/credentials, redirect parsing chains, OAuth token leakage.
## Reconnaissance requirements
Map auth mechanism, state-changing forms/API, CORS headers, redirect parameters, frontend/back-end origin differences.
## Preconditions
Approval for state-changing requests; dedicated accounts; never perform real harmful actions or contact third parties.
## Testing methodology
1. CSRF: identify sensitive state change, check token/SameSite/Origin/Referer enforcement; craft cross-origin request simulation via browser/HTML form policy; prove server accepts without unpredictable token.
2. CORS: send Origin attacker/null; check ACAO reflection + ACAC true + sensitive accessible data; preflight methods/headers; distinguish public data.
3. Redirect: test external URL, protocol-relative, encoded slashes, userinfo/backslashes; follow controlled chain and document token/OAuth impact.
## Test cases
- Password/email change, role/membership, payment/order actions, API CORS with credentials, OAuth redirect_uri/next.
## Positive controls
Action succeeds with legitimate same-origin request/token; benign local redirect allowed.
## Negative controls
Missing/invalid CSRF token rejected; SameSite blocks; CORS returns fixed allowlist or no credentials; redirect stays local/rejects external.
## Evidence requirements
Request/response Traffic-IDs showing missing enforcement and accepted state change(s) (may be test-only state), CORS headers with sensitive data, Location chain.
## Common false positives
Form accepts token via query not header; redirect blocked client-side but server open; CORS wildcard without credentials/data; CSRF on logout only; GET action with no sensitive effect.
## Impact assessment
Account takeover/state change, cross-origin data theft, OAuth/token leakage via redirect, privilege change; state concrete target/effect.
## Validation requirements
Verifier independently reproduces in fresh session/browser with control and demonstrates realistic attack sequence; verifies server-side effect.
## Retesting methodology
Repeat missing-token/Origin/redirect tests with fresh evidence; fixed requires control plus rejection; partial if alternate method/origin still works.
## Relevant tools
drift_test (cors, open_redirect, diff), drift_http, drift_browser, drift_recon, drift_coverage.
## Related playbooks
web-testing, authentication, browser-testing, chain-analysis, verification.
## Completion criteria
Each sensitive action/CORS/redirect parameter classified with concrete exploitation evidence or documented protection.
