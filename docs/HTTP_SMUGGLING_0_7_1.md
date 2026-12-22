# DRIFT 0.7.1 — HTTP request smuggling / desync deterministic class

Date: 2026-12-22 · Product version **0.7.1** (controlled pre-1.0) · Database schema **v9** (no schema change in 0.7.1)

## 1. What changed

- Added a confined raw HTTP transport adapter `src/server/tools/adapters/raw-http-adapter.ts` supporting pinned-IP raw requests over fresh persistent TCP/TLS connections, parsing multiple HTTP/1.x responses (including chunked framing and split responses) with bounded size and time.
- Added `drift_test action=smuggling_probe` (`src/server/hunting/engine.ts`) implementing bounded CL.TE and TE.CL differential probes versus well-formed controls.
- Added the dedicated `analyzeSmuggling()` analyzer, routed `request_smuggling`/`smuggling` evidence through it, registered the class in planner/coverage/capability/lifecycle mappings and added explicit approval gating and specialist playbook guidance (protocol-level testing only when explicitly authorized).
- Tests live in `tests/smuggling-0_7_1.test.ts`.

## 2. `smuggling_probe` action behavior

Required argument: `url` (http/https with explicit host/port). Optional: `method` (default `POST`), `repeats` (clamped to 3–5, default 3), `timeout_ms` (clamped 300–4000, default 1400), `quiet_ms` (clamped 80–600, default 160; response quiet window), `insecure_tls` (must be explicitly true for self-signed test labs).

- The adapter connects directly to the scope-verified pinned IP resolved by the ScopeEngine; no redirects are followed.
- A unique per-run canary path `drift-smuggle-<8 hex>` is generated, plus a smuggled inner request `POST /<canary> HTTP/1.1` that is never independently sent.
- For each repeat, exactly three fresh connections are used: one well-formed control (`Content-Length: 0`, no Transfer-Encoding), one CL.TE conflict request (`Content-Length` + `Transfer-Encoding: chunked` where chunked body carries the smuggled request), and one TE.CL conflict request.
- Results and controls are logged as real traffic rows with `x-drift-smuggling-phase` (`attack`/`control`), variant, repeat, canary and response metadata; the request governor is consulted for each exchange. Connection use is deliberately conservative and bounded.

## 3. Proof contract — `analyzeSmuggling()`

Requires at least one attack row containing conflicting `Content-Length` + `Transfer-Encoding: chunked` headers and at least one fresh well-formed control row. Passes **only** on either:

- **A. Response desynchronization:** a conflicting CL+TE request produced two or more HTTP responses on the same connection where the **unsolicited second response** contains the unique canary while the first response does not, the canary is absent from all control responses, and at least one clean control produced at most one response; or
- **B. Repeatable timing differential:** at least 3 attack samples and 3 control samples (fresh connections), median attack timing separated from control median by >= 200 ms and >= 1.5x ratio via the shared median-based timing helper.

Rejected as proof:

- A single anomalous response or a single slow sample; fewer than 3 repeats.
- One response that merely reflects the canary (e.g. server echoes request path in one response).
- Canary appearing in the first response, control responses containing the canary, controls producing multiple responses, or missing control traffic.
- Requests without both CL and TE conflict headers, or traffic where the canary is not present in the request.
- Stale/foreign assessment traffic reused as verifier evidence (deterministic provenance check fails).

## 4. Safety boundaries and limitations

- Protocol-level smuggling testing can affect shared proxies/load balancers. The action is gated by scope checks and requires task authorization / operator approval (state-changing test approval gate) unless the task is pre-approved for state changes; it must only be used on explicitly authorized targets.
- The probe sends bounded fresh connections only (3 variants × 3–5 repeats, max response capture 32 KB, bounded timeouts) and does not inject uncontrolled desync traffic or attempt persistent connection poisoning across users.
- Results can be affected by proxy/load-balancer behavior, HTTP/2 termination, TLS renegotiation and network jitter; negative results on such paths do not prove absence of desync. The analyzer is intentionally conservative and will report false negatives rather than accept a single anomaly.
- HTTP/2/HTTP/3-specific smuggling variants are not implemented; only HTTP/1.x CL.TE and TE.CL over raw TCP/TLS are tested.

## 5. Tested behavior (`tests/smuggling-0_7_1.test.ts`)

- Positive real local raw-socket lab: conflicting CL+TE request yields an unsolicited second response containing the canary with clean single-response control; action candidate, `doubleResponseProof=true`, analyzer and `analyzeVulnerabilityEvidence` pass; fresh verifier probe reproduces with fresh canary and deterministic verification passes; stale assessment evidence fails provenance and vulnerability-specific checks.
- Positive timing-only real local lab: conflict probes delayed ~360 ms, repeated x3 on fresh connections, no double response; repeatable timing differential accepted (`provenBy=repeatable-timing-differential:*`).
- Hardened local lab: rejects conflicting framing with a single 400 response quickly; action negative, analyzer and vulnerability analysis reject, no canary second response accepted.
- Raw transport persistent-connection parsing sanity (two sequential requests on one keep-alive connection).
- Ambiguous/incomplete/false-positive analyzer cases: single slow anomaly, <3 repeats, single-response canary reflection, canary in control, canary only in first response, missing Transfer-Encoding header, timing helper outlier/threshold checks.
- **Not executed:** real shared proxy/load-balancer/CDN infrastructure, external public targets, HTTP/2 smuggling and live LLM benchmark; local raw TCP labs only.
