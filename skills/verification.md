# Evidence & Verification Standard Playbook

## Purpose
Define the evidence, counterevidence and verdict standard that keeps DRIFT precision high and prevents speculative candidates from being promoted.
## When to use
Every agent before saving/submitting evidence; verifier, auto-retester, quality gate, chain and impact stages.
## Required knowledge
Fresh-evidence provenance, baseline/control design, vulnerability-specific impact criteria, false-positive patterns.
## Reconnaissance requirements
Read scope/policy, candidate claim, original evidence and prior verification/retest history; never reuse original evidence as fresh proof.
## Preconditions
Candidate has machine-verifiable evidence (traffic/artifact); independent session bound to candidate; gateway enforcements active.
## Testing methodology
1. Separate technical observation from security consequence.
2. Define hypothesis and expected observable proof; design baseline and attack/control.
3. Execute in fresh session with fresh traffic/artifact IDs; confirm provenance/session/run ownership.
4. Try alternative explanations (encoding, expected function, static text, non-sensitive data, missing actor boundary, WAF/parser noise).
5. Confirm only with reproduced security impact + negative control + impact assessment + medium/high confidence.
## Test cases
- Reflected string in HTML-encoded page: falsified/potential, not confirmed XSS.
- Same object JSON with attacker session vs victim baseline: confirm only if sensitive unauthorized data/action proven.
- SSRF: confirm only with actual server-side interaction/callback or concrete internal effect in scope.
## Positive controls
Baseline request with benign input and alternate condition; victim/authorized identity comparison.
## Negative controls
Encoded payload, benign parameter, anonymous/public data, true-vs-false condition, non-existent object, allowlisted URL.
## Evidence requirements
Fresh Traffic-IDs/Artifact-IDs from verifier/retester session; notes; controls; reproducible steps; redact secrets.
## Common false positives
Status/byte changes alone; reflection without execution; scanner match; public data; test artifacts; missing headers; speculative chains/escalations.
## Impact assessment
Describe concrete unauthorized data, action, scope of affected users/tenants, preconditions and realistic consequence; state limitations.
## Validation requirements
Verdict fields validated server-side; confirmed requires security_relevant=true, reproduced!=false, negative_control, impact_assessment; retest requires fresh evidence/comparison.
## Retesting methodology
Automatic pre-promotion retest and operator remediation retest use fresh session/evidence and comparison; never auto-confirm or turn inconclusive into fixed.
## Relevant tools
drift_get_finding, drift_scope, drift_http, drift_test, drift_browser, drift_traffic, drift_submit_verdict, drift_submit_retest_verdict, drift_coverage.
## Related playbooks
xss, authz-testing, business-logic, chain-analysis, impact-escalation, reporting.
## Completion criteria
Exactly one honest verdict with fresh evidence or documented blockers; main Findings contain only promoted candidates.
