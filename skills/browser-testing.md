# Browser Testing Playbook

## Purpose
Use the scope-enforced Chromium context to validate JS-rendered behavior, DOM sinks, authenticated UI flows and browser security boundaries.
## When to use
SPAs, DOM XSS, client-side routing, authenticated UI, cookies/storage/postMessage, screenshots, visual evidence.
## Required knowledge
DOM sources/sinks, browser origin/CSP/Trusted Types, cookies/storage, SPA frameworks, Playwright actions.
## Reconnaissance requirements
Navigate/snapshot pages, inspect forms/links/scripts/storage/cookies, JS bundles/API calls, UI auth flows.
## Preconditions
Browser enabled; target in scope; approval for click/press/evaluate_js unless task pre-approved.
## Testing methodology
1. Navigate to in-scope page; snapshot structure/forms/links and storage.
2. For DOM XSS trace source (URL/hash/storage/postMessage/API) to sink; use controlled payload and observe actual execution/marker.
3. Exercise authenticated UI flows with dedicated test accounts; check client-side auth vs server authorization.
4. Capture screenshot/DOM/network evidence; close browser sessions when done.
## Test cases
Hash/query DOM sink, innerHTML/document.write/eval, postMessage origin check, localStorage token exposure (only if impactful), CSRF/clickjacking impact, SPA role UI vs API authz, stored content render.
## Positive controls
Page renders normal content; benign marker visible; legitimate user action works.
## Negative controls
Encoded/static text not executed; CSP blocks; server authorization still enforced despite hidden UI; self-XSS not triggerable.
## Evidence requirements
Fresh proxy/browser traffic IDs, screenshot/artifact IDs, DOM result/snapshot, baseline comparison.
## Common false positives
Static reflection shown by DOM serializer not executed; client-only hidden menu claimed as authz; source text containing payload; browser cache from unrelated content.
## Impact assessment
Script execution in origin, session/action compromise, token/data exposure, UI-driven authz bypass with server impact.
## Validation requirements
Independent verifier reproduces in fresh browser profile/session with control.
## Retesting methodology
Re-test fresh navigation/flow/payload; fixed requires execution blocked/encoding/CSP/authorization enforced; partial for alternate sink.
## Relevant tools
drift_browser, drift_http, drift_recon (js_analysis/crawl), drift_coverage, drift_skill.
## Related playbooks
xss, csrf-cors-redirects, authentication, web-testing, verification.
## Completion criteria
Assigned browser flows/DOM hypotheses resolved with artifacts/evidence; session cleanly closed; gaps documented.
