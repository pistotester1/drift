# Vulnerability Chain Analysis Playbook

## Purpose
Determine whether individually verified findings combine into a real multi-step attack chain with substantially greater security impact.
## When to use
After verification, automatic retest and promotion; only on promoted findings with explicit relationships/prerequisites.
## Required knowledge
Attack graph modeling, trust boundaries, auth/session contexts, object ownership, SSRF/XSS/CSRF/open redirect/info disclosure/IDOR combinations, workflow sequencing.
## Reconnaissance requirements
Review component findings, verification/retest evidence, endpoints, auth contexts, identities, assets, knowledge and policy.
## Preconditions
At least two promoted findings with a plausible dependency; chain testing scope/policy allows sequence; state-changing steps approved.
## Testing methodology
1. List each component's demonstrated capability and required preconditions (identity, token, victim action, network position).
2. Test dependency direction: does finding A supply a prerequisite (token/data/access/context) for B? Reject shared-host-only or disjoint-user chains.
3. Define minimal complete sequence and expected combined impact; execute independently in fresh session with fresh evidence and controls.
4. If sequence fails or combined impact is not demonstrated, reject/inconclusive instead of speculating.
## Test cases
Info disclosure leaks reset token + IDOR/account action -> takeover; open redirect/token theft + XSS -> session compromise; SSRF reaches internal admin API + weak authz; CSRF + business-logic state change; IDOR + role change.
## Positive controls
Each step succeeds with required actor/session; final combined impact observed beyond individual finding.
## Negative controls
Missing prerequisite, wrong identity/order, benign sequence without impact, component works only independently with no cross-benefit.
## Evidence requirements
Fresh traffic/artifact for each chain step and final impact; component finding IDs; baseline/failed sequence when rejected; relationship graph/prerequisites.
## Common false positives
Combining unrelated high+medium findings; assuming attacker can know IDs/tokens not exposed; steps require different unattainable roles; final impact already same as component.
## Impact assessment
Combined impact must exceed strongest component materially; severity from demonstrated combined consequence; limitations honest.
## Validation requirements
Chain Analyst submits verified/rejected/inconclusive via drift_submit_chain with fresh session evidence; unrelated chains rejected; independent verification.
## Retesting methodology
Re-execute complete chain with fresh state/evidence; partial if some steps mitigated; record component/chain relationship.
## Relevant tools
drift_chain, drift_get_finding, drift_http, drift_browser, drift_test, drift_traffic, drift_submit_chain.
## Related playbooks
verification, impact-escalation, authz-testing, business-logic, xss, ssrf.
## Completion criteria
Every proposed chain resolved verified/rejected/inconclusive with reasoning and fresh evidence; chains visible in UI/API/reports.
