# Race Conditions & Concurrency Playbook

## Purpose
Identify and prove concurrency/limit-bypass flaws affecting redemption, balances, quotas, ownership or workflow state with minimal controlled bursts.
## When to use
Coupons/redeem/refund/transfer/quota/approval/vote/invite/order endpoints and single-use tokens.
## Required knowledge
Atomic transactions, idempotency, check-then-act, database isolation, distributed races, business invariants.
## Reconnaissance requirements
Map state-changing operations and invariants (one redemption per code/user, balance limits, ownership uniqueness), auth/session requirements.
## Preconditions
Test accounts/codes; approval; keep concurrency small (e.g., 2–10) and avoid production financial/destructive abuse.
## Testing methodology
1. Reproduce normal single request and expected failure/second request baseline.
2. Send small simultaneous burst using drift_test action=race or controlled parallel requests; vary intervals minimally.
3. Look for multiple 2xx with distinct successful effects/state/identifiers exceeding invariant, not merely different body hashes.
4. Confirm resulting persistent state/impact via subsequent read (e.g., multiple redemptions/credits) with evidence.
## Test cases
Coupon redeem same code multiple users, balance withdraw/transfer double-spend, invite/role acceptance twice, quota increment beyond limit, order/approval duplicate transition.
## Positive controls
Sequential second request rejected (409/400) and state shows one effect.
## Negative controls
Concurrent responses include idempotent same result/body or one succeeds and rest fail; distinct body hashes from request IDs not state change; read-only endpoint.
## Evidence requirements
Burst request/response Traffic-IDs, distinct effect IDs/statuses, post-state read evidence, baseline sequential control; keep concurrency minimal.
## Common false positives
Different response timestamps/request IDs counted as success; cache/proxy duplicates not actual state; rate limiting returns 429 but invariant holds; safe idempotent retries.
## Impact assessment
Double-spend, limit bypass, duplicate privilege/ownership, quota/credit gain, workflow state corruption; quantify demonstrated effect.
## Validation requirements
Verifier reproduces small burst in fresh session/test object and confirms state/impact with fresh evidence and control.
## Retesting methodology
Repeat burst + sequential control on fresh object; fixed requires atomic invariant enforcement; partial if alternate endpoint/interval still reproduces.
## Relevant tools
drift_test (race/workflow/diff), drift_http, drift_coverage.
## Related playbooks
business-logic, api-workflows-mass-assignment, verification, impact-escalation.
## Completion criteria
Concurrency invariants tested with minimal harm and post-state proof; false positives ruled out.
