# DRIFT 0.7.1 — Deserialization deterministic class

Date: 2026-12-22 · Product version **0.7.1** (controlled pre-1.0) · Database schema **v9** (no schema change in 0.7.1)

## 1. What changed

- Added the detection-first `drift_test action=deserialization_probe` (`src/server/hunting/engine.ts`) with serialized-object format detection via `detectSerializedFormats()` in `src/server/services/evidence-analysis.ts`.
- Added the dedicated `analyzeDeserialization()` analyzer and routed `insecure_deserialization`/`deserialization` evidence through it.
- Reused the shared median-based timing differential helper (extracted from SQLi time analysis) to provide a general repeatable timing proof with >=3 samples per arm.
- Registered the class in planner/coverage/capability/lifecycle mappings, gateway action lists/approval policy and specialist playbook guidance with explicit benign-payload safety constraints.
- Tests live in `tests/deserialization-0_7_1.test.ts`.

## 2. `deserialization_probe` action behavior

Arguments: `url` (required only when the indicator is supplied via `body`; otherwise may come from the existing traffic row), `method`, `headers`/`content_type`, `body` or `payload` (optional explicit serialized body to trigger detection), `baseline_body`, `attack_body_template`, `repeats` (clamped 3–5, default 3), `wait_ms` (bounded 0–8000 ms, default 800), `session`.

Detection-first behavior:

1. Scans existing task traffic (up to 500 rows) and any supplied `body`/`payload` for indicators. Supported fingerprints:
   - Java: base64 beginning `rO0` (0xACED0005 Java serialization stream magic) with continuation characters.
   - PHP: `O:<len>:"<Class>":<count>:{` objects and `a:<n>:{` arrays.
   - .NET: `AAEAAAD///` ViewState/BinaryFormatter-related base64 magic.
2. If **no indicator exists**, returns `negative` with `detectionFirst=true`, `requestsSent=0` and sends **zero HTTP requests** (verified by the test lab request counter and zero traffic rows).
3. If an indicator exists, derives a benign baseline control by replacing the serialized indicator with `driftBaselineControl` (JSON-aware for nested fields), then sends:
   - 3+ well-formed baseline control requests with no serialized indicator;
   - 3+ benign serialized timing sentinel probes (`x-drift-deserialization-phase: timing`) carrying a unique timing marker;
   - if OAST is available, a benign serialized HTTP OAST sentinel probe (token URL embedded in harmless serialized field) and a benign serialized DNS OAST sentinel probe (token FQDN embedded), then waits boundedly for callbacks/queries.
   Every request is logged as fresh traffic with role/session/run provenance; OAST tokens use `vuln_class=insecure_deserialization`.

### Hard safety constraint

Only harmless sentinel timing/OAST envelopes are generated. The action **never** uses reverse shells, file-write gadgets, destructive gadget chains, command execution payloads or uncontrolled exploit chains. This constraint is documented in source comments and the injection/API specialist playbook.

## 3. Proof contract — `analyzeDeserialization()`

Requires fresh attack/probe traffic plus controls and at least one fresh request containing a serialized-object indicator. Passes **only** on:

- **A. Repeatable timing proof:** at least 3 serialized timing probe samples and 3 non-serialized control samples with median attack timing separated from control median by >= 200 ms and >= 1.5x ratio (shared helper); or
- **B. Ledger-verified OAST receipt:** a verified HMAC-signed HTTP or DNS OAST receipt (`vuln_class=insecure_deserialization`, token/FQDN present in the fresh serialized request, clean control, matching persisted interaction/query timing window). HTTP and DNS channels remain separate.

Explicitly rejected:

- A stack trace or error mentioning `ObjectInputStream`, `readObject`, `unserialize`, `BinaryFormatter`, `TypeNameHandling` or deserialization without timing/OAST proof.
- Serialized indicator alone, single slow anomaly, fewer than 3 repeats, or ratio/delta below thresholds.
- Unsigned/forged receipt JSON or cross-channel receipt misuse.
- Stale/foreign assessment evidence reused for verification (deterministic provenance fails).

## 4. Limitations

- Detection is inherently format-signature based; custom/obfuscated serialization formats or encrypted tokens may not match the supported indicators.
- Timing probes depend on target behavior/Gadget availability and network stability; a negative timing result is not proof of safety, and OAST callbacks depend on reachable collaborator channels (`docs/OAST_AUTOMATION_0_7_0.md`).
- No gadget chains are attempted, so the class proves unsafe deserialization behavior only through timing or OAST side effects; it does not attempt code execution, file writes or data destruction.
- The local test lab emulates indicator-triggered timing and OAST callbacks for PHP-formatted input; real Java/.NET serialized endpoints are not exercised in the local lab.

## 5. Tested behavior (`tests/deserialization-0_7_1.test.ts`)

- Detection-first: clean task with no serialized indicator returns negative, `requestsSent=0`, no lab requests and no traffic rows.
- Positive real local PHP-serialized indicator lab: timing delay (~360 ms) and real HTTP callback + UDP DNS query; action candidate, timing proof, HTTP/DNS receipt verification, dedicated analyzer/`analyzeVulnerabilityEvidence`, cross-channel rejection, unsigned JSON rejection; timing-only endpoint without callbacks also passes by repeatable timing.
- Hardened local endpoint rejecting serialized input quickly with stack-trace text: action negative; analyzer and `analyzeVulnerabilityEvidence` reject; stack-trace-only mention explicitly rejected.
- Edge/ambiguous cases: empty/invalid formats, indicator without timing/OAST, <3 repeats, single slow anomaly, medians separated accepted, timing helper thresholds.
- Stale evidence: assessment OAST receipt/traffic replayed by verifier fails provenance and vulnerability-specific checks; fresh verifier probe + fresh signed receipt passes deterministic validation including OAST authenticity.
- **Not executed:** real Java/.NET/PHP production endpoints, weaponized gadgets (prohibited by design), external OAST tunnels/public DNS deployment and live LLM benchmark.
