# Business Workflow Modeling & State-Machine Abuse

## Purpose
Discover abuse of business rules and multi-step workflows by modeling intended state transitions and testing invariant violations with controlled test data.
## When to use
Checkout, payments, refunds, coupons, subscriptions, signup/approval, invitations, billing, credits, transfer, order fulfillment or multi-step wizards.
## Required knowledge
State machines, invariants, idempotency keys, workflow/step tokens, trust boundaries between steps, price/quantity/role fields, server-side vs client-side validation, race windows, ledger consistency.
## Reconnaissance requirements
Map every workflow step, hidden/optional parameters, server responses, tokens, cookies, redirects, background jobs and final state; identify privileged transitions and value-bearing fields.
## Preconditions
Dedicated test accounts, coupons/cards/credits and test data; explicit approval for state-changing steps and payment-like actions (use non-real test modes only).
## Testing methodology
1. Model intended state transitions and invariants on paper/notes.
2. Execute normal baseline per role and record state/ledger.
3. Test step skipping/reordering, replay, extra repeated steps, tampered prices/quantities/role/currency/coupon, missing/forged workflow tokens and direct endpoint calls.
4. Test cross-user/cross-tenant transitions, race windows with minimal bursts, idempotency reuse and cancellation/refund after fulfillment.
5. Verify final persisted state with read-back; avoid destructive or real-money actions.
## Test cases
checkout discount tampering; negative/zero/float quantity; coupon stacking/reuse; skip payment/approval step; replay confirmation; role/owner change; refund after delivery; order/transfer race; invite acceptance boundary; billing plan downgrade/upgrade abuse.
## Positive controls
Normal workflow completes with server-enforced price/role/state invariants and idempotent side effects.
## Negative controls
Server rejects tampered value/step/state; workflow token required and bound; replay/idempotency prevented; role/owner checks enforced; state read-back unchanged.
## Evidence requirements
Step-by-step workflow traffic, baseline vs attack responses/state snapshots, workflow tokens redacted, final state/ledger read-back, and negative controls.
## Common false positives
Client-side validation present but server also enforces; discounts intentionally stack; test-mode behavior documented; UI-only hidden fields still rejected server-side.
## Impact assessment
Demonstrated economic gain/loss, unauthorized entitlement/role/ownership, policy bypass or persistent state manipulation with concrete business consequence.
## Validation requirements
Independent verifier repeats full workflow sequence in fresh session/test data/account with baseline control, shows resulting state/ledger difference and rules out intended behavior.
## Retesting methodology
Re-run exact multi-step sequence and direct-step probes with fresh objects/coupons; verify server-side invariants and idempotency.
## Relevant tools
drift_test workflow/diff/race/authz_matrix, drift_http, named sessions, drift_coverage, drift_plan.
## Related playbooks
business-logic, race-conditions, race-advanced, api-workflows-mass-assignment, tenant-isolation-authz, graphql-advanced
## Completion criteria
All discovered workflows modeled; step/value/role/state invariants tested across roles with controlled data; findings evidenced and untested paths/limits explicit.
