# Business Logic & Workflow Testing Playbook

- Map stateful workflows (cart/order/payment, onboarding, invitations, approvals, refunds, bookings, quotas). Use the browser tool to understand UI steps, then reproduce minimal requests via `drift_http`.
- Test step skipping (call step 3 without step 2), parameter tampering (price, quantity, currency, role, plan, discount), negative/overflow/rounding values, coupon reuse, idempotency and race conditions with a small number of concurrent requests.
- Check authorization at each workflow transition, not just at entry. Look for object ownership changes, re-invited users, removed members retaining access, expired links/tokens still valid.
- Use dedicated test accounts/data only. Avoid real payments; use sandbox/test modes. State changes need operator approval unless the task pre-approves them.
- Prove concrete impact (free purchase, unauthorized access, quota bypass, data exposure) with before/after evidence and clear reproduction.
