# Race Conditions, Concurrency & TOCTOU Advanced

## Purpose
Prove concurrency/TOCTOU invariant violations with minimal controlled bursts and verify actual persisted domain effects rather than response anomalies alone.
## When to use
Single-use tokens/coupons, balance/credit transfer, quotas/rate limits, friend/owner transfer, approval/vote, inventory, username/email uniqueness, file/state transitions, parallel API calls.
## Required knowledge
Database isolation/locking, check-then-act windows, idempotency keys, atomic updates, HTTP/2 multiplexing, concurrent session/request handling, distributed workers.
## Reconnaissance requirements
Identify state-changing endpoints with single-use/limit/ownership invariants, idempotency keys, request methods/content-types, rate limits and workflow tokens; set up dedicated test records.
## Preconditions
Authorized test accounts/records and approval for bounded state-changing bursts; keep concurrency minimal (typically 2-10 requests) and avoid production DoS.
## Testing methodology
1. Establish baseline and verify target invariant (e.g., coupon single-use, balance, one owner).
2. Prepare exact concurrent requests differing only in timing; start with 2-3 then increase up to a small bounded count (≤10) only if needed.
3. Test same-session, multi-session, cross-identity and cross-tenant variants where relevant; include idempotency-key collisions.
4. Read back final persisted state/ledger to prove real domain effect; check side effects (emails/notifications/records).
5. Record negative control demonstrating atomicity under the same load when protected.
## Test cases
coupon redemption >1; double-spend transfer; duplicate withdrawal/refund; quota bypass; duplicate username/invite acceptance; approval/vote double-count; ownership transfer race; file upload/overwrite race; TOCTOU permission check.
## Positive controls
Single-use/limit invariant holds under sequential and concurrent normal requests; one success expected.
## Negative controls
Atomic DB constraint/lock enforces single success or idempotency; extra requests rejected/no duplicate state; final read-back matches baseline invariant.
## Evidence requirements
All concurrent request/response traffic (timestamps, statuses, bodies/hashes), final state/ledger read-back traffic, baseline control, explicit burst count.
## Common false positives
Multiple 2xx responses but only one persisted side effect (idempotent); distinct response bodies are normal request IDs while ledger unchanged; rate-limit 429s expected.
## Impact assessment
Demonstrated duplicate redemption/credit, unauthorized ownership/role, balance inflation, limit bypass or persistent state corruption with measurable consequence.
## Validation requirements
Verifier retries sequence with fresh test records and minimal burst, captures fresh traffic and final state read-back proving real domain effect beyond noise.
## Retesting methodology
Re-test exact endpoint/invariant with fresh records and same minimal concurrency; verify atomicity/idempotency constraints hold.
## Relevant tools
drift_test race/workflow/diff, drift_http, named sessions, drift_coverage, drift_traffic.
## Related playbooks
race-conditions, business-logic, business-workflow-modeling, api-workflows-mass-assignment, tenant-isolation-authz
## Completion criteria
All high-value state-changing invariants tested with bounded concurrency and read-back proof; negative controls recorded; burst limits/risks explicit.
