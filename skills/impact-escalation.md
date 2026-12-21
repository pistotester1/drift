# Impact Assessment & Controlled Escalation Playbook

## Purpose
Establish the highest legitimate, authorized impact of a verified finding without inflating severity or causing harm.
## When to use
After verification/retest promotion; also combined chains.
## Required knowledge
Authorization boundaries, horizontal/vertical escalation, tenant/org isolation, session/account boundaries, business impact, CVSS calibration, approval policy.
## Reconnaissance requirements
Review verified finding, evidence, identities/roles/resources available, scope/policy limits and known application state.
## Preconditions
Promoted finding with fresh verification evidence; dedicated test data/accounts; explicit approval for state-changing/disruptive steps.
## Testing methodology
1. State original demonstrated impact and one concrete escalation hypothesis at a time.
2. List prerequisite resources/identities/data; discard hypotheses not testable in authorized environment or policy-excluded.
3. Execute minimal controlled proof (read-only/sensitive resource access, role boundary crossing, own-test-account takeover, business state invariant) with baseline control.
4. Never use destructive actions, persistent access, uncontrolled extraction, real payments or third-party data.
5. Record demonstrated impact, additional severity recommendation, evidence and limitations; if not demonstrated use not_demonstrated/inconclusive/blocked honestly.
## Test cases
User A reads B's sensitive data; low role reaches admin action; tenant A accesses B resource; session/token crosses account; coupon/checkout yields unpaid value; SSRF reaches sensitive internal resource; XSS performs privileged action as victim in controlled flow.
## Positive controls
Authorized baseline identity/resource works; escalation path fails for non-actor control.
## Negative controls
Expected denial/own-data-only response; same result for unrelated actor; hypothetical path requiring unavailable credentials; persistent/out-of-scope action disallowed.
## Evidence requirements
Fresh Traffic-IDs/Artifacts for original, escalation attempt, baseline/control and resulting sensitive impact; redact secrets/PII.
## Common false positives
Inflating severity from hypothetical chain; treating admin UI hidden link as server bypass; public data; duplicate of original finding without new impact.
## Impact assessment
Report additional severity only when demonstrated; explain affected users/tenants/data/actions and preconditions; preserve original finding severity otherwise.
## Validation requirements
Impact Specialist submits via drift_submit_impact with status/tested_path/demonstrated_impact/limitations/evidence; independent fresh evidence; quality gate/report consume results.
## Retesting methodology
Re-run controlled escalation with fresh state/evidence; if not reproducible record limitation; remediation retest verifies boundary restored.
## Relevant tools
drift_impact, drift_get_finding, drift_http, drift_test, drift_browser, drift_traffic, drift_submit_impact.
## Related playbooks
verification, chain-analysis, authz-testing, business-logic, reporting.
## Completion criteria
All proposed impact assessments resolved with honest status, evidence and combined severity guidance.
