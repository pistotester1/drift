# Security Model and Operational Safety

ProofHound is an offensive security tool. This document covers what the platform enforces, what it does not, and how to run it responsibly.

## Authorization

- **Explicit attestation required:** a task cannot be created without `authorized: true` and a non-empty authorization note, from either interface. API clients cannot bypass this (validated server-side). Retests inherit the original task's authorization and record that inheritance in the note.
- **Scope is a technical control, not a legal permission.** ProofHound enforces which targets agents may touch, but the operator remains responsible for having permission. Never enter targets you are not authorized to test.
- **No automatic external submission:** ProofHound never submits reports or findings to HackerOne, Bugcrowd, Intigriti or any other external system, and never contacts target owners. Reports are local files.

## Scope enforcement

Implemented in `src/server/scope.ts` and applied by the gateway/browser/recon tools:

- Entry types: `domain` (optionally subdomains, optional ports), `url` (scheme + host + port + path prefix), `ip` (optional ports), `cidr` (IPv4/IPv6, optional ports).
- Matching uses parsed URLs from the WHATWG `URL` class (normalization of host case/trailing dot/punycode), exact host or dot-boundary subdomain suffix (prevents `example.com.evil.com`), default-port normalization, explicit port restrictions, and path-prefix boundaries (`/app` does not match `/application`).
- IP/CIDR scopes resolve hostnames via DNS (lazy, cached) and compare every resolved address. DNS resolution failures do not grant access.
- Port probes require host+port authorization (a URL scope for port 4100 does not authorize scanning port 22).
- HTTP redirects: handled manually; every target URL is checked before connecting. The HTTP tool blocks with `Blocked redirect to out-of-scope URL` (the 3xx response is captured as evidence; the external host is never contacted). The browser tool intercepts all HTTP(S) requests at the context route layer and aborts out-of-scope navigations, XHR/fetch, subresources and redirects, logging `scope_violation` task events.
- Validation errors (bad domains, URLs with credentials, invalid CIDR/ports, unsupported tokens) are rejected with HTTP 400.

**Limitations:** Scope matching is URL/host based; for domain scopes that resolve to internal addresses (or DNS rebinding), ProofHound treats the domain as authorized because that is what the operator scoped. Out-of-band channels not offered by the gateway cannot be used by agents (no shell, no arbitrary network sockets). Third-party passive APIs are not queried by built-in recon.

## Agent isolation and tool gateway

- Pi is launched with **no built-in tools**, no user extensions/project files/MCP/skills/prompt templates, `--offline`, `--no-approve`, explicit `-e src/agent/extension.mjs`, and an agent dir inside the data directory. A `tool_call` hook in the extension blocks any tool not named `proofhound_*`.
- Environment is scrubbed to OS necessities + `PROOFHOUND_LLM_KEY`, `PROOFHOUND_AGENT_TOKEN`, API URL/task/role; unrelated host environment variables/secrets are not inherited.
- Internal tool endpoint requires the random agent token, whose SHA-256 is stored in the task (`agent_token_hash`) and is only valid for the active role. Tokens rotate on every run and are cleared on settle/pause/cancel. The API/dashboard token is never given to agents.
- Per-role allowlists prevent verifiers/retest agents from creating/updating findings or finishing assessments; assessment cannot submit verdicts. Tool calls are serialized per task and rejected when the task is paused/canceled or (except passive completion/inspection) stopping.
- Agent prompts instruct the model that target responses are untrusted data and must not be followed as instructions (prompt-injection mitigation). This is defense in depth, not a guarantee: a model can still be manipulated by target content within its allowed tools. Scope and approval enforcement are server-side and cannot be bypassed by prompt injection.
- Pi itself has no OS sandbox. ProofHound reduces its capability surface (no shell/built-in tools) and passes a restricted env, but Pi runs as the same OS user and can read files that user can read if a Pi vulnerability or malicious extension were introduced. Do not install untrusted extensions into the ProofHound data/Pi agent dirs; run ProofHound under a dedicated OS account for stronger isolation.
- Pi session files and task prompts are stored locally (plaintext JSON/text) under the private data dir. They contain target/agent context, not provider API keys.

## State-changing action approvals

- Methods GET/HEAD/OPTIONS are considered safe. POST/PUT/PATCH/DELETE/TRACE and browser `click`, `press`, `evaluate_js` are state-changing.
- With `requireApprovalForStateChanges` on (default), tasks without `allow_destructive` (UI: “Pre-approve state-changing actions”) pause in `waiting_approval` for each such action. Operators approve/deny via dashboard, CLI, or API. Denials, timeouts, pause, cancel, stop and server restart deny pending approvals so no action executes later unexpectedly.
- `allowStateChanges` at task creation is an explicit up-front decision to skip per-action prompts for that task; use only for controlled labs/engagements where writes are permitted.
- Approvals are not a sandbox against destructive GETs (data deletion via GET, expensive queries, high request volume). Scope limits targets/ports, not request rate. Prompts forbid DoS, brute force, bulk data modification and third-party data access; the model is expected to respect them, and operators should monitor activity and set turn/time budgets.
- Destructive-sounding HTTP methods/actions are never sent to out-of-scope targets and never ask for approval for out-of-scope targets.

## Provider credential handling

- API keys are encrypted at rest with AES-256-GCM (random 12-byte IV, auth tag) using a 256-bit `master.key` created with mode 0600 in the data directory. Data directory permissions are tightened to 0700 on POSIX.
- Plaintext keys exist only in memory and in the agent child process environment (`PROOFHOUND_LLM_KEY`) for the lifetime of that process. `models.json` references `$PROOFHOUND_LLM_KEY`; Pi auth.json is not used for provider keys.
- **Never exposed** via `/api/providers` (returns `hasKey`, `keyHint` last 4 only), task events, audit log, reports, dashboard DOM, logs. Tests assert raw DB/WAL files, API responses, audit logs, browser DOM and generated reports do not contain the plaintext key. Pi stderr logs are filtered through `redactText` with the key/token as extra secrets.
- Changing endpoint/key resets the last test result; keys are only sent to the configured base URL via the configured auth header (`Authorization: Bearer`, `x-api-key`, or `x-goog-api-key`).
- Losing `master.key` makes keys unrecoverable; back it up with appropriate protection. Deleting a provider removes the encrypted key and fails if active tasks reference it.

## Captured target data and redaction

- Every HTTP request sent via the gateway is stored as traffic: method, URL (credentials/query secrets masked in the stored URL), duration, bodies (≤512 KB), and headers **with sensitive header values redacted** (`Authorization`, `Proxy-Authorization`, `Cookie`, `Set-Cookie` values while retaining cookie flags, API keys/tokens/secrets/credentials-named headers).
- Live tool results return real response headers/bodies to the agent because it needs them for authenticated testing (for example Set-Cookie); stored traffic/UI/evidence/reports use redacted headers. Cookie values are never exposed through the stored traffic.
- Request/response **bodies are stored as captured** (evidence integrity), as are request bodies the agent sent. They may contain test-account data, tokens returned in JSON, or other sensitive target data. Reports apply best-effort free-text redaction (sk-… keys, bearer/basic tokens, Cookie/Set-Cookie lines, password/token/secret JSON fields) and always use stored redacted headers. Do not store data you are not allowed to retain; review reports before sharing.
- Screenshots are PNG files under `evidence/` and can be viewed only through authenticated API endpoints with path containment checks.
- Evidence files are deleted with their task; report files persist until deleted or project removal.

## Local API security

- Default bind is `127.0.0.1`; Host header validated against loopback names (blocks DNS rebinding). Static files served only from `web/dist`; traversal resolves outside → 404.
- Auth: bearer API token or HMAC-derived HttpOnly SameSite=Strict session cookie set on loopback `/` (or via `/api/auth/login`). Token file mode 0600. Wrong tokens 401.
- CSRF: cookie-authenticated unsafe requests require `X-Requested-With: ProofHound` and, when `Origin` is present, a same-origin value. No CORS headers are returned. Cross-origin reads are blocked by the browser same-origin policy + no ACAO.
- Security headers on responses: `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`, `X-Frame-Options: DENY`; dashboard CSP `default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data: blob:; connect-src 'self'; font-src 'self' data:; object-src 'none'; base-uri 'none'; frame-ancestors 'none'`. Generated HTML reports use `default-src 'none'; style-src 'unsafe-inline'; img-src data:; base-uri 'none'; form-action 'none'` and are HTML-escaped.
- Input validation: JSON body size 2 MB API / 4 MB internal; enums and numeric ranges validated; URL/provider inputs reject embedded credentials/non-http(s); findings evidence references must belong to the task; report paths and artifact paths resolved via DB IDs; unknown endpoints 404.
- Binding non-loopback (`--host 0.0.0.0`): Host check is relaxed for that explicit configuration; authentication remains required for all API calls and the dashboard requires token login. Use TLS/reverse proxy or SSH tunneling; plain HTTP on a network exposes the token in transit.

## Findings integrity and verification controls

- Confirmed verdicts require at least one fresh verifier-owned evidence item (traffic captured by the verifier role, or an artifact created by the verifier role). Original assessment evidence cannot be cited as fresh proof; cross-task IDs are rejected.
- Retest verdicts for fixed/still_present/partial require fresh retest-role evidence. Inconclusive requires explanation.
- Verifier runs use a fresh Pi session, fresh agent dir and a wiped browser profile before/after each finding. They cannot call save/update finding tools. Retest agents inherit scope but not session/cookies/browser profile from the assessment.
- Automated system-inconclusive verdicts are recorded with `role: system` and reasoning; manual operator overrides record `kind=manual` with note, actor and audit entry.
- Duplicate fingerprints link duplicates automatically but do not auto-falsify them.

## Reporting safety

- Reports are generated locally and never uploaded. HTML reports have a locked-down CSP and no scripts. JSON reports omit absolute paths, Pi session paths, and binary screenshot data. Evidence screenshots are embedded only in HTML if ≤1.5 MB.
- Report counts separate falsified candidates from the main findings; the executive summary and tables report verification statuses explicitly; pending findings are labeled pending, not confirmed.

## Known security limitations and recommendations

- Single-user local application; no multi-user RBAC/SSO. Anyone with filesystem access to the data directory (as the server OS user) can read the database and master key. Use OS account separation/file permissions.
- Reports/free-text redaction is best-effort; bodies captured from targets are not structurally redacted.
- No rate limiter or anti-DoS governor on agent requests; budgets are turn/time based. Prompt rules forbid brute force/DoS, and operators must monitor tasks.
- Native Windows validation was performed via Wine (see WINDOWS_TESTING.md); platform-specific ACL hardening (NTFS permissions on data dir/master.key) relies on the user profile directory and was not independently penetration-tested on native Windows.
- No formal third-party security audit has been performed on ProofHound. The test suite includes security-focused tests (auth, CSRF, host guard, traversal, secret leakage, scope bypass attempts, cross-task evidence, fresh-evidence requirements), but that is not a substitute for an external audit.
- Report security issues privately to the maintainer; do not test third-party systems without authorization.
