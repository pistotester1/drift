# DRIFT Changelog

## 0.1.0 — Milestone A: evidence/lifecycle hardening & pre-1.0 transition

### Versioning
- Normalized the next development cycle to controlled pre-1.0 versioning: product version **0.1.0** (historical v5.0.0 remains in git/docs as history). Database schema remains **v5**; no schema downgrade. See `docs/VERSIONING.md`.

### Audit
- Added `docs/AUDIT_0_1.md` with verified strengths, confirmed defects (evidence/lifecycle, planner/recovery, chains/impact, hunting, adapters, prompts/eval, Chat/model routing, security/performance), potential defects, missing capabilities and prioritized milestones.

### Evidence & verification
- Added `src/server/services/evidence-analysis.ts` with class-specific deterministic analyzers that never accept model reasoning as proof:
  - XSS: active HTML content-type, clean paired control, raw executable markup in active context, inert-context/comment/attribute/raw-text/script-data rejection, CSP inline-block check, explicit execution-marker artifact support, arbitrary artifact/screenshot rejection.
  - SQLi/NoSQLi: paired baseline/attack requirement, DB error signature absent from controls, matched true/false differential, NoSQL operator data/denial differential, SQL time-based latency delta; arbitrary response differences/reflection rejected.
  - SSRF: requires observable loopback callback marker in fresh attack response absent from request/control, or artifact bytes containing callback token + structured interaction receipt; reasoning-only/callback-word/reflected-URL rejected.
  - IDOR/BOLA/BFLA/authz/tenant/JWT/GraphQL: paired identity/object comparison required, sensitive data/privileged state in 2xx response, redacted request identity fingerprint enabled without storing secrets, status-only/public-data/single-request rejected.
  - Mass assignment: privileged over-posted field in mutating request plus persisted follow-up read-back differing from baseline; response echo alone rejected.
  - Business logic/race/CSRF: state/invariant/before-after proof, multiple distinct concurrent successes, cross-origin no-token state change + persisted read-back; 2xx-only/reasoning-only rejected.
  - Added class-specific checks for open redirect, CORS (fixed over-redaction of `Access-Control-Allow-Credentials`), host header, cache poisoning/deception, HPP, prototype pollution, SSTI, command injection, traversal/LFI/XXE, info disclosure, file upload, WebSocket; unknown classes fail closed.
- Artifact integrity now hashes actual artifact bytes from disk/inline content (not stored metadata); `inspectArtifact` verifies existence, size, sha256, role/session/run ownership.
- Verification/retest provenance now requires session/run binding, task ownership, postdating finding/attempt, non-reuse of assessment/verifier evidence, fresh count integrity; retest artifact freshness fixed.
- Validator triage is single-shot; `proceed` requires concrete class-specific validation plan validated deterministically; session is finding-bound.
- Impact severity upgrade requires `impact_escalation` role via gateway (REST operator endpoint remains), and demonstrated-only upgrade deterministically verifies fresh impact session ownership/timestamps/evidence substance/artifact bytes.
- Hunting engine fixes: XSS scan context/CSP-aware candidate classification; `mass_assignment` always performs baseline + attack + persisted GET read-back and reports inconclusive when only response echo is observed; open redirect/host header/CORS/SSRF/race/workflow capture paired control/all-step evidence.

### Small correctness fixes
- Request identity fingerprint for redacted headers (correlation without storing secrets); `Access-Control-Allow-Credentials` no longer redacted.
- Labs updated honestly for persisted read-back/state and CSRF read-back; mock LLM validator/verifier/retester updated to produce paired fresh evidence and persisted read-back.
- Added `tests/evidence-hardening.test.ts` (7 negative/positive evidence tests) and updated lifecycle/benchmark/prompt fixtures to satisfy strengthened evidence contracts.

### Verification
- Full Linux suite: **99 tests · 97 passed · 0 failed · 2 skipped**; `npm run typecheck` PASS. See `docs/TEST_REPORT.md` for details.
- Historical v5.0.0 benchmark artifacts are kept unchanged; new pre-1.0 benchmark artifacts will carry the 0.1.x product version when produced.
