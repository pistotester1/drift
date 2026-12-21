# REST API Workflows, Mass Assignment & Versioning Playbook

## Purpose
Test API object lifecycle, over-posting, excessive data exposure, version/method bypass, webhooks, rate limits and multi-step workflows.
## When to use
REST/JSON APIs, versioned `/v1`/`/v2`, user/org/profile/order endpoints, webhooks, bulk APIs, API gateways.
## Required knowledge
HTTP methods/content-types, JSON schema/binding, object fields/roles, API versioning, method override, webhook signing/replay, rate-limit semantics.
## Reconnaissance requirements
API inventory/OpenAPI, methods, content types, versions, auth, object models, webhook endpoints, rate-limit headers.
## Preconditions
Test accounts/objects; approvals for writes; no real payment/destructive/abuse volume.
## Testing methodology
1. Map fields from GET and spec; test over-posting of privileged/ownership/role/tenant fields during registration/profile/update/create/import.
2. Check excessive data exposure: responses include secrets, other users, internal flags, full objects; compare minimal vs full views.
3. Test method override (`_method`, `X-HTTP-Method-Override`), version downgrade, content-type switching JSON/form, trailing slash/extension, batch/bulk endpoints.
4. Test multi-step workflows for step skipping/out-of-order/replay/parameter tampering; webhook signature/replay/SSRF only within policy.
5. Test rate-limit weaknesses with minimal, controlled attempts (never brute force/DoS).
## Test cases
Mass assignment `role=admin`, `isAdmin`, `tenantId`, `balance`, `verified`; excessive fields in user/order; `/v1` weak vs `/v2` fixed; `X-HTTP-Method-Override: DELETE`; webhook unsigned/replayable.
## Positive controls
Normal profile/update returns expected fields and ignores protected fields.
## Negative controls
Protected fields ignored/rejected; response fields filtered per role; deprecated endpoints removed; webhook signature verified; rate limits enforced.
## Evidence requirements
Baseline vs attack request/response Traffic-IDs, resulting object state, field exposure evidence, redacted secrets.
## Common false positives
Fields accepted but ignored on read/write; response includes data user already owns; deprecation warning without behavior difference; public metadata.
## Impact assessment
Privilege/tenant escalation, data exposure, workflow fraud, webhook forgery; state concrete unauthorized field/action.
## Validation requirements
Verifier reproduces field/endpoint effect with fresh session/object and baseline control.
## Retesting methodology
Re-test exact endpoint/version/field with fresh object; fixed requires allowlist/schema validation on all versions/methods; partial if another version/method remains.
## Relevant tools
drift_recon (openapi/api_inventory/parameters), drift_http, drift_test (diff/authz_matrix/workflow), drift_coverage.
## Related playbooks
api-testing, authz-testing, business-logic, verification.
## Completion criteria
High-value endpoints with object/state effects tested across methods/versions/fields; results evidence-backed.
