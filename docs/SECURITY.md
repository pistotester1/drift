# DRIFT v2 — Security Model & Operational Safety

DRIFT is an offensive security platform. This document describes the controls enforced by the software, the limits of those controls, and how to operate DRIFT responsibly.

## 1. Authorization & engagement boundaries

- **Explicit attestation required:** tasks cannot be created without `authorized: true` and a non-empty authorization note, validated server-side from every interface. Retests inherit the original task scope/authorization/policy and record that inheritance in the note.
- **Scope is a technical control, not legal permission.** Operators remain responsible for permission to test. Never enter targets you are not authorized to test.
- **No automatic external submission:** DRIFT never submits reports or findings to bug-bounty platforms or target owners. Webhooks only send to operator-configured endpoints.

## 2. Scope enforcement

Implemented in `src/server/scope.ts` and applied by the gateway, HTTP tool, browser manager and recon v2 engine:

- Entry types: `domain` (optional subdomains/ports), `url` (scheme + host + port + path prefix), `ip` (optional ports), `cidr` (IPv4/IPv6, optional ports).
- WHATWG URL parsing normalizes case/trailing dot/punycode; subdomain matching is dot-boundary suffix (blocks `example.com.evil.com`); default-port normalization, explicit port restrictions, path-prefix boundary checks (`/app` does not match `/application`).
- IP/CIDR scopes resolve hostnames via lazy cached DNS and compare every resolved address; DNS failures never grant access.
- Port probes require host+port authorization. HTTP redirects are followed manually up to 5 hops with scope validation before every connection; out-of-scope redirects are captured/blocked and never contacted. Browser contexts install route handlers that abort out-of-scope navigations, subresources, XHR/fetch and redirects, logging `scope_violation`.
- Recon v2 (`crawl`, `js_analysis`, `openapi`, `graphql`, `jwt_analyze`, `content_discovery`) is scope-filtered; JWT analysis is purely local decoding and never transmits token material.
- Invalid scope input returns HTTP 400.

**Limitations:** matching is URL/host based. If a scoped domain resolves to an internal address (or DNS rebinding occurs) it is treated as authorized because the operator scoped that domain. There are no out-of-band channels available to agents (no shell/arbitrary sockets). Built-in recon does not query third-party passive APIs.

## 3. Agent isolation, roles & session tokens

- Pi launches with `--no-builtin-tools --no-extensions --no-mcp --no-skills --no-prompt-templates --no-context-files --no-approve --offline -e src/agent/extension.mjs`, an agent dir under the task directory, and a scrubbed environment (OS essentials + DRIFT variables + scoped `DRIFT_LLM_KEY`). A Pi `tool_call` hook blocks any non-`drift_*` tool; DRIFT only sends RPC commands `get_state`, `prompt`, `abort`, `steer`, so agents cannot invoke Pi's bash/RPC commands.
- **Session tokens:** lead/verifier/retest active auth is stored as SHA-256 hash + role on the task row and cleared on settle/pause/cancel/cleanup when hashes match. Specialist runs use `agent_sessions` rows (`role`, `name`, `token_hash`, `revoked_at`); `verifyAgent` validates the token hash, role equality and task state. Sessions are revoked on cleanup/startup recovery. Tokens are random 24-byte values, not derived from operator tokens.
- **Role tool allowlists** (`ROLE_TOOLS`) are enforced server-side before dispatch:
  - assessment: scope/http/browser/recon/traffic/list/get/save/update/note/finish/memory/plan/assets/skill/delegate;
  - specialist: same testing/read/write candidate/memory/plan/assets/skill tools but **no** delegate, finish or verdict tools;
  - verifier: read/inspection + submit_verdict + memory/plan read/asset/skill; cannot save/update/delete findings;
  - retest: read/inspection + submit_retest_verdict; cannot save/update findings or submit initial verdicts.
- `drift_delegate` is permitted only for assessment. Specialists cannot recurse; one delegation per task executes at a time (`delegateLocks`), turn budget 3–25, wall limit 300 s, and abort signals propagate from lead to specialist. Delegation calls bypass the per-task gateway lock to avoid deadlock; specialist tool calls themselves still serialize on that lock.
- Per-task tool calls are rejected when paused/canceled or (except passive tools) stopping.
- Prompts treat target output as untrusted data and instruct agents not to follow instructions found in responses. This is defense in depth, not a guarantee; **scope, role and approval controls are enforced outside the model** and cannot be bypassed by prompt injection. A manipulated model can still misuse its allowed in-scope tools (e.g. noisy requests) — monitor tasks and set budgets.
- **OS isolation limitation:** Pi is not an OS sandbox. It runs as the same OS user and could read files that user can read if Pi itself or a malicious extension is compromised. Do not install untrusted extensions into DRIFT/Pi dirs; run DRIFT under a dedicated OS account for stronger isolation.
- Pi session files and prompts are plaintext locally under the private data dir; they contain target/agent context, not provider keys.

## 4. State-changing action approvals

- Safe methods: GET/HEAD/OPTIONS. POST/PUT/PATCH/DELETE/TRACE and browser click/press/evaluate_js are state-changing.
- With `requireApprovalForStateChanges` enabled (default), tasks without `allowStateChanges` pause in `waiting_approval` per action until an operator approves/denies from dashboard, CLI or API. Denials, timeouts, pause, cancel, stop and restart deny pending approvals so actions never execute later unexpectedly.
- Out-of-scope requests never request approval and never execute.
- Approvals are not a sandbox against destructive GETs, expensive queries or high request volume. Budgets are turn/time based; no rate governor exists. Prompts forbid DoS/brute force/bulk modification; operators must monitor.

## 5. Knowledge, plan, assets & delegation security

- Memory (`knowledge_entries`) and plan (`task_plan_items`) writes are limited to assessment/specialist roles through the gateway; verifier/retest writes are rejected (they may read/search). Operators can CRUD via authenticated API/CLI/UI.
- Memory is project-scoped; gateway checks project/task ownership on get/list/update. Prompt memory digests exclude `finding` category for verifier/retest to avoid anchoring on candidate claims; verifiers can still search memory explicitly if needed.
- Findings saved by specialists record source `specialist:<name>`; verification/retest still verify all pending findings regardless of source.
- Attack-surface assets are project-scoped, deduplicated by `(project, type, normalized)` and auto-ingested only from in-scope traffic/recon/findings. Operators can delete stale assets (audited); assets re-appear if observed again.
- Webhook payloads contain task/finding metadata, not provider keys, agent tokens or raw traffic bodies. Check webhook receiver access controls.

## 6. Provider credential handling

- API keys are encrypted at rest with AES-256-GCM (random 12-byte IV + auth tag) using a 256-bit `master.key` (mode 0600, data dir 0700 on POSIX). Plaintext keys exist only in memory and the agent child environment (`DRIFT_LLM_KEY`) for that process's lifetime; `models.json` uses `$DRIFT_LLM_KEY` interpolation. Pi auth.json is not used for provider keys.
- Keys are never returned by `/api/providers` (only `hasKey`/last-4 hint), task events, audit log, reports, dashboard DOM or logs. Tests assert raw DB/WAL, API, audit, browser DOM and reports contain no plaintext key. Logs redact keys/tokens.
- Changing endpoint/key resets last test; keys are sent only to the configured base URL using its wire API auth header. Losing `master.key` makes keys unrecoverable; back it up protected. Deleting a provider removes the encrypted key and fails if active tasks reference it.
- Webhook signing secrets use the same `SecretBox`; API returns only `hasSecret`/last-4 hint; `clearSecret` removes them. Plaintext secret appears only in memory and the outbound HMAC calculation.

## 7. Captured target data, evidence integrity & redaction

- Every gateway HTTP hop is stored in `http_traffic` with sensitive header values redacted (Authorization, Proxy-Authorization, Cookie, Set-Cookie values with flags retained, API-key/token/secret/credential headers), URL credentials/query secrets masked, bodies capped at 512 KB. Live tool output returns real headers/bodies to the agent for testing; stored traffic/UI/evidence/reports use redaction.
- Request/response bodies are stored as captured for evidence integrity and may contain test data or tokens returned by the target. Reports apply best-effort free-text redaction (sk- keys, bearer/basic tokens, Cookie/Set-Cookie, password/secret fields); review reports before sharing. Do not retain data you are not permitted to store.
- Evidence items carry SHA-256 hashes: note text, inline artifact content/file bytes, traffic formatted evidence. `GET /api/findings/:id/evidence-integrity`, `drift findings integrity`, and the finding UI **Verify integrity** re-hash every item against recorded hashes and return per-item status + overall digest; check events are audited.
- **Integrity limitation:** hashes are stored in the same SQLite database. This detects accidental corruption, file changes and casual DB tampering, but an adversary with write access to both DB and evidence files could rewrite both. For tamper-evidence against a privileged local attacker, anchor report/evidence digests externally (e.g. sign/export them) or restrict OS account access.
- Screenshots/artifacts are accessible only via authenticated API with path containment checks. Evidence files are deleted with their task; reports persist until deleted/project removal.

## 8. Webhooks / outbound integrations

- Webhook URLs must be http/https without embedded credentials; secrets encrypted at rest and never returned; delivery has 8 s timeout; dispatch is asynchronous and failures never affect task execution.
- **SSRF consideration:** webhooks are operator-configured server-side outbound requests and can reach endpoints reachable by the server, including localhost/private networks. Treat webhook management as a trusted-operator capability; do not expose operator API access to untrusted users. Webhook delivery is a single JSON POST with an 8 s timeout; treat receiver responses as untrusted data.
- Explicit **Send test event** attempts delivery even if webhook is disabled; automatic events respect enabled + event subscription filters.

## 9. Local API security

- Default bind `127.0.0.1`; Host header validated against loopback hosts (DNS rebinding defense). Static/evidence/report paths resolve under approved roots with containment checks; traversal returns 404. Unknown API endpoints 404.
- Auth: bearer API token or HMAC-derived HttpOnly `SameSite=Strict` `drift_session` cookie set on loopback `/` (or login endpoint). Token file mode 0600. Invalid tokens 401/403.
- CSRF: cookie-auth unsafe requests require `X-Requested-With: DRIFT` and matching `Origin` if present. No CORS headers.
- Security headers: `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`, `X-Frame-Options: DENY`; dashboard CSP restricts scripts to self, styles self+inline, fonts self, images self/data/blob, connect self, no objects/base/frame ancestors. Local fonts bundled in `web/dist/fonts` (no third-party font/CDN requests). Generated HTML reports use `default-src 'none'; style-src 'unsafe-inline'; img-src data:; base-uri 'none'; form-action 'none'`, escape all dynamic content and have no scripts.
- Input validation: JSON body size 2 MB API / 4 MB internal; enum/range validation; webhook/provider URLs reject non-http(s) and credentials; evidence references must belong to task; report/artifact paths resolved by DB IDs; unknown IDs 404.
- Binding non-loopback (`--host 0.0.0.0`): Host check is relaxed for explicit bind, auth remains required and dashboard requires token login. Use TLS/reverse proxy or SSH tunnel; plain HTTP over a network exposes tokens in transit.

## 10. Findings integrity & verification controls

- Confirmed verdict requires at least one fresh verifier-owned evidence item (traffic or artifact captured by verifier role); original assessment/specialist evidence cannot be cited as fresh proof; cross-task IDs rejected.
- Retest verdicts for fixed/still_present/partial require fresh retest-role evidence; inconclusive requires explanation.
- Verifier runs use fresh Pi session/agent dir/wiped browser profile before and after each finding. Retest agents inherit scope but not session/cookies/browser profile from assessment.
- System-inconclusive verdicts recorded with `role: system` + reasoning; manual overrides use `kind=manual` with note/actor/audit.
- Fingerprints link duplicates automatically but never auto-falsify. SARIF excludes falsified candidates; HTML/Markdown keep them in appendix.

## 11. Reporting safety

- Reports are generated locally and never uploaded. HTML has strict CSP and no scripts; JSON/SARIF omit absolute paths, Pi session paths and binary screenshot data; HTML embeds screenshots only if ≤ 1.5 MB. SARIF includes only non-falsified findings and records excluded count in properties. Report counts label verification statuses explicitly; pending is never labeled confirmed.
- Report files are stored under the data directory and served only to authenticated API clients; content-type and attachment/inline disposition set explicitly.

## 12. Known limitations & recommendations

- Single-operator local application; no multi-user RBAC/SSO. Anyone with OS access to data dir can read DB/master key. Use OS account separation and file permissions.
- Free-text/bodies redaction is best-effort; target response bodies are stored as captured.
- No rate limiter/anti-DoS governor; budgets are turn/time-based. Monitor activity.
- Evidence hash integrity detects tampering within the DB/files but is not externally anchored.
- OS sandboxing is not provided; Pi runs as the DRIFT OS user with no built-in tools but full OS-user file permissions.
- Native Windows validated via win32 Node under Wine; NTFS ACL hardening and native Windows browser runtime were not independently penetration-tested. See [WINDOWS_TESTING.md](WINDOWS_TESTING.md).
- No formal third-party security audit. The automated suite includes auth/CSRF/host/traversal/scope/evidence/secret-leakage tests, not a substitute for external review.
- Report security issues privately to the maintainer; never test third-party systems without authorization.
