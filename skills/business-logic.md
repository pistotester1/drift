# Business Logic Testing Playbook

## Purpose
Model business invariants and workflow state machines to find abuse that produces real unauthorized value or state changes.
## When to use
Accounts/invites/membership/subscriptions/orders/checkout/discounts/coupons/refunds/transfers/approvals/roles/ownership workflows.
## Required knowledge
State machines, idempotency, transactions/races, pricing/quantity/role/ownership rules, workflow steps, access boundaries.
## Reconnaissance requirements
Map workflow endpoints/UI steps, expected order/preconditions, required roles, object states and validation points.
## Preconditions
Dedicated test accounts/data; approval for state changes; avoid real payments, irreversible actions, mass abuse.
## Testing methodology
1. Document intended workflow invariants (steps/order/limits/ownership/price/role).
2. Reproduce normal baseline sequence and state.
3. Test single mutations: skip/reorder/replay steps, tamper price/quantity/role/tenant/ownership, reuse tokens/coupons, manipulate hidden fields, call internal step endpoints directly.
4. Test minimal concurrency with drift_test race and workflow actions; verify resulting persistent business state via GET.
5. Prove unauthorized benefit/state change or boundary violation; avoid hypothetical impact.
## Test cases
Checkout skipping payment, discount/coupon stacking/reuse, negative quantity/price, refund duplicate, transfer race/double-spend, invite role escalation, approval self-approval, workflow step out-of-order, subscription/plan change downgrade/upgrade abuse.
## Positive controls
Normal workflow with authorized test data completes with expected state/price/role.
## Negative controls
Server rejects skipped/out-of-order step, ignores price/role fields, idempotent retries, second redemption denied, expected business outcome.
## Evidence requirements
Request sequence Traffic-IDs (normal + abuse), resulting state read, baseline comparison, test account/object references; no real financial harm.
## Common false positives
Client-side price change not accepted by server, UI hidden button with server authz, expected promo behavior, different response ID without state impact, harmless business rules.
## Impact assessment
Quantify demonstrated economic/access/state impact (e.g., unpaid order, duplicate credit, role boundary); map severity appropriately.
## Validation requirements
Verifier reproduces with fresh dedicated test data/state and controls; race requires post-state confirmation.
## Retesting methodology
Re-run sequence/abuse with fresh objects/accounts; fixed requires invariant enforcement server-side; partial if another step/transition bypass remains.
## Relevant tools
drift_http, drift_browser, drift_test (workflow/race/diff), drift_recon (api_inventory), drift_coverage.
## Related playbooks
race-conditions, api-workflows-mass-assignment, authz-testing, verification, impact-escalation.
## Completion criteria
Workflow invariants mapped/tested with evidence, financial/destructive risks avoided, remaining gaps/blockers documented.
