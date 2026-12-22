# DRIFT 0.5.0 — First-Class OAST Collaborator & Blind Validation Receipts

## Architecture

- **Schema v8 additive tables:** `oast_tokens`, `oast_interactions`, `oast_receipts`, and `analysis_cache` (reserved/prepared for 0.5.1 incremental chain/impact analysis). Existing v3–v7 databases migrate idempotently; historical schema v5/v6/v7 artifacts remain unchanged.
- **`OastService`:** creates per-task high-entropy tokens (`oast_<32 hex>`), exposes unique callback URLs `${base}/oast/callback/<token>`, enforces TTL/revocation, per-task token budget (`oastMaxTokensPerTask`), per-token interaction cap (`oastMaxInteractionsPerToken`), and captures inbound interactions across methods with a 16 KB body cap.
- **Public callback route:** `/oast/callback/<token>` is handled before API auth/host validation for capability paths only, validates the strict token regex, rejects unknown/revoked/expired tokens (404) and over-limit interactions (429), stores only an allowlisted/redacted header set (never Authorization/Cookie), a redacted bounded body preview, method/path/query/remote address/user-agent/timestamp, and emits a safe `oast_interaction` task event. Callback base defaults to the local DRIFT URL; configure `oastPublicUrl` (settings/CLI `--oast-public-url`) or env `DRIFT_OAST_PUBLIC_URL` for remote targets / reverse-proxied tunnels.

## Workflow

1. `drift_oast action=allocate` (or REST/CLI) for a class/endpoint/parameter/location -> token + callback URL + expiry.
2. `drift_test action=oast_probe` automatically creates a token, sends a clean baseline request and an attack request injecting `{{CALLBACK_URL}}`, `{{TOKEN}}` or `{{TOKEN_PATH}}` (URL/query/header/JSON/form or custom `attack_body_template`/`attack_url_template` for blind XXE etc.), waits boundedly (0–8s) for a callback, and returns:
   - `candidate` only when the collaborator recorded a real persisted interaction; or
   - `inconclusive` with a still-active pollable token when no callback arrived yet (never auto-negative for async blind channels).
3. `drift_oast action=poll token=... wait_ms=... after_id=...` waits for async callbacks; `action=receipt` mints a signed receipt artifact tied to your role/session/run.
4. Attach the receipt `artifact_id` plus fresh attack and baseline traffic IDs to findings/verdicts/impact evidence.

## Receipt and evidence proof contract

- **Signed artifact (`drift.oast.receipt/v1`):** contains task/token metadata, token creation/expiry timestamps, exact interaction records (id/method/path/query/remote/user-agent/content-type/body-preview/receivedAt), count, SHA-256 digest and HMAC-SHA256 signature derived from the local master key (`drift-oast-receipt-v1` domain separation). `OastService.verifyReceiptArtifact` recomputes digest/HMAC, checks the receipt ledger row (`oast_receipts`), artifact ID/hash, token row, and every interaction against `oast_interactions`.
- **Gateway:** `drift_save_finding`, verdict/retest/chain/impact evidence submission reject artifact IDs that look like OAST receipts unless ledger verification passes.
- **Deterministic validation:** `validateVerificationEvidenceDeterministically`, `validateRetestEvidenceDeterministically`, `validateImpactEvidenceDeterministically`, quality gate, impact engine and lifecycle add blocking `oast_receipt_authenticity` / `impact_oast_receipt_authenticity` checks. Forged generic JSON like `{"interactions":[...]}` or unsigned/note text no longer counts as SSRF/XXE/impact proof.
- **Blind evidence analyzer:** verified receipts are accepted only when (a) fresh verifier/retester attack traffic contains the unique token in URL/body/headers, (b) paired baseline/control traffic for the same endpoint/origin lacks the token, (c) callback interaction path/query contains the token, and (d) interaction timestamp is after token allocation and within the attack request/async window. Verified OAST fallback supports blind SSRF, XXE, command injection, SSTI, XSS and SQLi evidence when the normal in-band analyzer cannot observe execution.
- **Freshness/staleness:** proof artifacts are owned by the independent verifier/retester session and must postdate the finding/attempt; assessment receipts cannot satisfy verifier provenance, and a verified receipt whose token interaction predates the attempt fails the timing/window contract.

## Limits and honest caveats

- Built-in callback is HTTP path-token based (no built-in DNS collaborator or external SaaS integration). For remote targets behind NAT/private networks, the operator must configure `oastPublicUrl` to a reachable reverse proxy/tunnel forwarding `/oast/callback/*` to DRIFT, or use an authorized external callback via `ssrf_probe callback_url` and supply ledger-verified evidence externally.
- Callback interactions are bounded/redacted and capped; missing callbacks are treated as inconclusive (not negative) because blind/asynchronous delivery is not ruled out by a timeout.
- Test coverage verifies the OAST proof pipeline deterministically with local labs; it does not establish third-party network reachability or real-world recall.
