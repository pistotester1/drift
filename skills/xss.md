# Cross-Site Scripting (XSS) Playbook

## Purpose
Find exploitable script execution in reflected, stored, DOM and mutation contexts while rejecting encoded/non-executable reflection.
## When to use
Parameters, headers, stored profile/content fields, search/filters, URLs, JS-rendered SPAs, postMessage/storage sinks.
## Required knowledge
HTML/attribute/JS/URL/CSS contexts, CSP/Trusted Types, DOM sources/sinks, sanitizers/mXSS, cookie/session impact.
## Reconnaissance requirements
Map reflections, form fields, rich-text/comment/markdown inputs, JS bundles/sinks, storage, templates and response content types.
## Preconditions
Owned/authorized target or approved program; test accounts for stored/DOM flows; approval for state-changing submissions.
## Testing methodology
1. Send unique harmless markers and locate exact response context (HTML body, attribute, script, JSON, URL, DOM).
2. Use context-appropriate minimal payloads; capture raw response/DOM evidence.
3. For DOM XSS trace source->sink and prove execution in browser context; for stored XSS submit via approved form/API and view as another authorized test user where relevant.
4. Prove executable context (parser/browser) and security consequence (session/token/action within origin).
## Test cases
- `<script>` in HTML body (raw vs encoded), event attribute breakout, `javascript:` in href/src, template literal/JS string breakout, DOM innerHTML/document.write/eval/localStorage + postMessage.
- Stored XSS in comments/profile/admin views; mutate sanitizer context (mXSS) only with safe proof.
## Positive controls
Benign marker `driftBase...` reflected in same context without executable markup; normal text renders safely.
## Negative controls
HTML-entity encoded payload, script tags stripped, CSP blocking execution, text rendered via textContent, reflection in JSON only without client sink.
## Evidence requirements
Request with payload Traffic-ID, response/DOM artifact/screenshot showing execution marker or raw executable context, baseline comparison; for browser proof include console/DOM artifact.
## Common false positives
Raw string present only in JSON/HTML-encoded response; payload inside `<textarea>` escaped; static marketing pages; WAF echo; CSP report-only vs enforced; self-XSS without victim vector.
## Impact assessment
Script execution in origin: session/token theft, privileged action as victim, data exposure, defacement; consider HttpOnly/CSP/Trusted Types/session scope.
## Validation requirements
Verifier must independently reproduce executable context in fresh session/browser; confirmed needs fresh evidence and control. Stored/DOM variants require realistic trigger.
## Retesting methodology
Retest exact context/payload with fresh response/browser; confirm encoding/stripping/CSP enforcement with control; partial if encoding incomplete or alternate context remains.
## Relevant tools
drift_test (xss_scan), drift_http, drift_browser, drift_recon (js_analysis/crawl), drift_coverage.
## Related playbooks
web-testing, csrf-cors-redirects, browser-testing, verification, chain-analysis.
## Completion criteria
Each candidate reflection/DOM sink tested for execution and impact with evidence; false positives recorded as negative/dead ends.
