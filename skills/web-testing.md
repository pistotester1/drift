# Web Application Testing Playbook

## Purpose
Coordinate end-to-end web application testing across authentication, access control, injection, browser, files, redirects and business logic.
## When to use
Web apps, portals, dashboards, SPAs; profile web/full tasks.
## Required knowledge
HTTP/browser security, session/auth, access control, injection, client-side code, uploads, redirects, business workflows.
## Reconnaissance requirements
Crawl/fingerprint/JS/source maps/forms/params/auth surface; identify JS-rendered views and state-changing actions.
## Preconditions
Authorized scope; test accounts/approvals for writes; browser available for SPA/DOM.
## Testing methodology
1. Load related playbooks via drift_skill (xss, xss-context, csrf-cors-redirects, file-upload-traversal-lfi, auth, business-logic, technology-stacks).
2. Map auth/session and access control; compare two identities/sessions with named cookie jars.
3. Test reflections/XSS in actual contexts; use browser for DOM/SPA execution proof.
4. Test injection/SSRF/path/upload with baseline/control and harmless markers.
5. Test state-changing features for CSRF/redirect/Origin issues and business-logic tampering; never destructive.
6. Record coverage, dead ends, durable facts; save only reproducible candidates.
## Test cases
Login/reset/session, IDOR/BOLA/BFLA, reflected/stored/DOM XSS, SQLi/NoSQLi, SSTI/command, SSRF, file upload/traversal, CSRF/CORS/open redirect, business workflows/race.
## Positive controls
Legitimate navigation/forms/API calls succeed with authorized test accounts.
## Negative controls
Encoded reflection, public data, expected errors, client-only hiding with server authz intact, blocked uploads/redirects.
## Evidence requirements
Fresh traffic/artifact IDs with exact requests/responses/DOM/screenshots and baseline comparisons.
## Common false positives
Missing headers without impact, raw reflection without execution, status-only changes, static version banners, self-XSS without vector, public data exposure.
## Impact assessment
Map each candidate to concrete unauthorized data/action/execution and affected users/tenants; calibrate severity honestly.
## Validation requirements
Independent verifier reproduces with fresh session/browser and negative controls.
## Retesting methodology
Re-run original flow and controls with fresh evidence; fixed needs mitigation proven; partial for alternate path.
## Relevant tools
drift_http, drift_browser, drift_recon, drift_test, drift_coverage, drift_skill.
## Related playbooks
xss, csrf-cors-redirects, file-upload-traversal-lfi, authz-testing, authentication, business-logic, verification.
## Completion criteria
High-value web surfaces tested with evidence, coverage recorded, false positives/dead ends documented, blockers explicit.
