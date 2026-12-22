# DRIFT v5 — Security Model & Operational Safety

DRIFT is an offensive security platform. This document describes the controls enforced by the software, their limits, and how to operate DRIFT responsibly. See [AUDIT_V4.md](AUDIT_V4.md) and [AUDIT_V3.md](AUDIT_V3.md) for audit findings and test evidence.


## v5 safety and integrity additions

- **Mandatory validator triage** in the default assessment lifecycle: candidates cannot reach the verifier without a `proceed` decision and concrete validation plan; reject/needs_evidence are excluded with lifecycle events. Operators can disable only via explicit `validatorMandatory=false` setting.
- **Deterministic evidence verification gate**: verifier/retest evidence must exist, belong to the task and the independent role/session, postdate the finding (and retest attempt), not reuse earlier-stage evidence, hash-validate, and be consistent with the vulnerability class (e.g. raw executable XSS rather than encoded reflection). Quality gate requires validator proceed, fresh independent verification evidence, class-specific validation, mandatory automatic retest with fresh retest-owned evidence, and demonstrated impact.
- **Demonstrated-only severity upgrade**: `/api/impact-assessments/:id/apply-upgrade` and `drift_impact action=apply_upgrade` accept only completed `demonstrated` assessments with fresh evidence and a higher advisory severity; `not_demonstrated`/hypothetical assessments return an error and never modify findings.
- **False-positive intelligence**: curated internal patterns + DRIFT lifecycle outcomes + human-confirmed discovered clusters are used as lesson text; pending/dismissed discovered candidates never influence prompts; untrusted target content is never ingested as instructions or lessons.
- **Chat target isolation**: structured intent parsing cannot silently retarget an existing engagement to a different origin; mismatch is refused and requires a new conversation. Authorization still requires verified official policy or explicit operator manual scope/authorization.
- **Planner safety**: closed hypotheses require reasons and reopen requires new evidence; work claims use random tokens and bounded retries; premature finish is blocked while actionable high-value frontier remains unless unresolved work is explicitly acknowledged.
- **External tools**: only the confined `drift_tool` adapters execute installed binaries (fixed argv, no shell, isolated workdir, scrubbed env, egress proxy + pre/post scope filtering, bounded output, timeout/process-tree cancellation, raw artifact/ledger). Adapter matches are leads only, never confirmed findings. `subfinder` requires explicit passive-OSINT opt-in.
- **Prompt-injection resistance** retained and tested: target/policy content remains untrusted data; scope/policy exclusions override scope; non-gateway tools blocked.
- **Migration**: schema v5 changes are additive/idempotent; v3/v4 fixture migration preserves data.

See [AUDIT_V5.md](AUDIT_V5.md) and [V5_DEVLOG.md](V5_DEVLOG.md) for audit remediation and residual limitations.

## 1. Authorization & engagement boundaries

- **Explicit attestation required:** tasks cannot be created without `authorized: true` and a non-empty authorization note, validated server-side from every interface. Retests inherit the original task scope/authorization/policy and record that inheritance.
- **Scope is a technical control, not legal permission.** Operators remain responsible for permission to test. Never enter targets you are not authorized to test.
- **No automatic external submission:** DRIFT never submits reports or findings to bug-bounty platforms or target owners. Webhooks only send to operator-configured endpoints.

## 2. Scope enforcement, DNS pinning & private networks

Implemented in `src/server/security/network.ts` and `src/server/scope.ts`, applied by the gateway, HTTP tool, browser manager/egress proxy, recon engine and external adapters:

- Entry types: `domain` (optional subdomains/ports), `url` (scheme + host + port + path prefix), `ip` (optional ports), `cidr` (IPv4/IPv6, optional ports).
- WHATWG URL parsing normalizes case/trailing dot/punycode; subdomain matching is dot-boundary suffix; default-port normalization, explicit port restrictions, path-prefix boundary checks.
- DNS resolution uses an injectable resolver with a TTL cache. Domain scopes fail closed on DNS failure and **reject any private/reserved answer**: loopback, RFC1918, CGNAT, link-local/metadata (169.254.169.254, fe80::/10), unspecified, multicast, documentation/benchmark, ULA (fc00::/7), IPv4-mapped IPv6 (`::ffff:`) and NAT64 (`64:ff9b::/96`) are classified and blocked.
- **DNS pinning:** scope checks return a validated public `pinnedAddress`; HTTP, TLS/recon and browser proxy connections connect to that pinned IP while preserving the original Host/SNI, so the hostname is not re-resolved after validation (DNS-rebinding defense).
- **Authorized local labs:** an explicit IP-literal/URL-IP or `ip`/`cidr` scope entry permits private/loopback targets. A hostname scope alone cannot reach a private address/loopback (for example `localhost` or a scoped domain resolving to 127.0.0.1 is blocked), even if a domain+IP scope pair is required for named local targets.
- Port probes require host+port authorization. HTTP redirects are followed manually up to 5 hops with scope validation before every connection and **cross-origin redirects strip Authorization/Cookie headers and block state-changing requests**. Browser contexts route all HTTP/HTTPS/WebSocket/CONNECT traffic through a local egress proxy that enforces scope against pinned IPs, rejects out-of-scope requests with 403, and logs blocked requests/events. Out-of-scope subresources, redirects and service-worker script requests are blocked.
- Recon actions (`crawl`, `js_analysis`, `openapi`, `graphql`, `jwt_analyze`, `content_discovery`, `parameters`, `auth_surface`, `api_inventory`, etc.) are scope-filtered; JWT analysis is purely local decoding and never transmits token material. Invalid scope input returns HTTP 400.

**Limitations:** scope matching is URL/domain/host based. Explicitly scoped hosts are treated as authorized. Agents have no raw shell or arbitrary out-of-band channel: outbound interactions are limited to confined adapter processes, the optional SSRF loopback listener, the first-class HTTP OAST collaborator (`/oast/callback/<token>`, capability-token protected, body-capped, count-limited, allowlisted redacted headers) and the 0.7.0 authoritative UDP DNS collaborator (fixed configured answer IP, no recursion/forwarding, strict query validation/size limits, matched-token query logging). Remote HTTP targets use automatic cloudflared/ngrok/manual reachability provisioning (confined child processes, timeout/process-group cleanup, env-only ngrok token, redacted logs) and DNS targets require operator zone delegation/public bind/firewall setup; failure/degradation is persisted and surfaced explicitly. Built-in recon does not query third-party passive APIs; `subfinder` requires explicit `allow_passive_osint=true`.

## 3. Agent isolation, roles & session tokens

- Pi launches with `--no-builtin-tools --no-extensions --no-mcp --no-skills --no-prompt-templates --no-context-files --no-approve --offline -e src/agent/extension.mjs`, an agent dir under the task directory, and a scrubbed environment (OS essentials + DRIFT variables + scoped `DRIFT_LLM_KEY`). A Pi `tool_call` hook blocks any non-`drift_*` tool; DRIFT only sends RPC commands `get_state`, `prompt`, `abort`, `steer`, so agents cannot invoke Pi's bash/RPC commands.
- **Session tokens:** lead/verifier/retest active auth is stored as SHA-256 hash + role on the task row; specialist/verifier sessions live in `agent_sessions` with `role`, `name`, `token_hash`, `run_id`, `finding_id`, `revoked_at`; `verifyAgent` validates hash, role equality, session binding and task state. Sessions are revoked on cleanup/startup recovery. Tokens are random 24-byte values, not derived from operator tokens.
- **Role tool allowlists** (`ROLE_TOOLS`) are enforced server-side before dispatch:
  - assessment: scope/http/browser/recon/traffic/list/get/save/update/note/finish/memory/plan/assets/skill/delegate/test/coverage/tool;
  - specialist: same testing/read/write candidate/memory/plan/assets/skill/test/coverage/tool tools but **no** delegate, finish or verdict tools;
  - verifier: read/inspection + submit_verdict + test/coverage/tool + memory/plan read/asset/skill; cannot save/update/delete findings;
  - retest: read/inspection + submit_retest_verdict + test/coverage/tool; cannot save/update findings or submit initial verdicts.
- `drift_delegate` is permitted only for assessment. Specialists cannot recurse; one delegation per task executes at a time, turn budget 3–25, wall limit 300 s, and abort signals propagate from lead to specialist.
- Per-task tool calls are rejected when paused/canceled or (except passive tools) stopping. After `drift_finish`, assessment/specialist tool calls are rejected.
- Prompts treat target output as untrusted data and instruct agents not to follow instructions found in responses. This is defense in depth, not a guarantee; **scope, role, resource and approval controls are enforced outside the model**.
- **External adapters are not shell tools:** agents/operators invoke only the nine adapters via `drift_tool`/API/CLI. Every adapter has fixed argv construction (no shell), input key allowlists, explicit binary resolution (`DRIFT_TOOL_<NAME>_PATH` / `DRIFT_TOOLS_DIR` / PATH), per-run workspace, run-scoped environment, process-tree kill on timeout/abort, bounded stdout/stderr, pre-spawn scope validation and post-filtering of observations/assets/result rows. Raw unfiltered output is stored as a hashed artifact for audit. Nuclei template paths restricted to the operator-configured directory; semgrep local config only; ffuf host/scheme fuzzing blocked; ZAP/nuclei/ffuf proxy routing.
- **OS isolation limitation:** Pi and adapter binaries run as the DRIFT OS user. Strong isolation requires a dedicated OS account/container/VM; DRIFT does not claim an OS sandbox for child processes.

## 4. Resource governance & blast-radius controls

- `ResourceGovernor` (`src/server/services/governor.ts`) enforces per-task limits configurable in Settings/CLI/API: max requests per task, max requests per host, max concurrent requests per host (queued with abort), sustained requests/second + burst token bucket, max raw response bytes, max decompressed bytes (zlib `maxOutputLength`), max tool calls, max external tool runs, external tool timeout (5–900 s).
- HTTP client enforces a total wall-clock deadline across slow-drip responses, bounds wire/decompressed/capture sizes, sends no GET/HEAD bodies, isolates cookie jars by origin and strips credentials on cross-origin redirects.
- Browser proxy caps tunnel bytes and concurrent browser traffic via the same governor; browser contexts are closed/cleaned on pause/cancel/terminal task states.
- The governor is per-task, not a global cgroup/CPU/memory limiter; process memory/uptime/storage/health are surfaced in `/api/system/health`. Operators should monitor active tasks.

## 5. State-changing action approvals

- Safe methods: GET/HEAD/OPTIONS. POST/PUT/PATCH/DELETE and browser click/press/evaluate_js are state-changing; `drift_test` actions are treated as state-changing when they use non-GET methods/bodies or workflow/race/authz mutations; `drift_tool` runs of nuclei/ffuf/zap require approval.
- With `requireApprovalForStateChanges` enabled (default), tasks without task-level pre-approval pause in `waiting_approval` per action until an operator approves/denies from dashboard, CLI or API. `defaultAllowStateChanges` controls the task-creation default.
- Approvals are atomically decided: conditional DB transition means only one approve/deny/timeout/cancel/abort wins; concurrent decisions return 409; abort signals/timeouts/cancel settle waiters and restore task status correctly. Out-of-scope requests never request approval and never execute.
- Each approval carries a deterministic heuristic `risk` score/level/reasons (`scoreActionRisk`, shown in API/UI) as operator guidance — not an authorization decision. Approvals are not a sandbox against destructive GETs or expensive queries; prompts forbid DoS/brute force/bulk modification and budgets/limits bound activity.

## 6. Knowledge, plan, assets, coverage & external adapters

- Memory (`knowledge_entries`) and plan (`task_plan_items`) writes are limited to assessment/specialist roles through the gateway; verifier/retest writes are rejected. Prompt memory digests exclude `finding` category for verifier/retest to reduce anchoring.
- Coverage (`test_coverage`) cells record endpoint/method/vuln class/identity/status/result/evidence; operator/agent writes validate statuses and evidence ownership. `drift_finish` requires non-empty coverage and explicit unresolved notes for open plan items.
- Attack-surface assets are project-scoped, deduplicated by `(project, type, normalized)`, auto-ingested only from in-scope traffic/recon/findings/adapters; `asset_edges` records relationships. Operators can delete stale assets (audited).
- External adapter observations/assets/results are scope-filtered and saved as leads only with a raw output artifact; agents must independently validate before saving/confirming findings. Visible `blocked`/drop counts are reported.
- Webhook payloads contain task/finding metadata, not provider keys, agent tokens or raw traffic bodies.

## 7. Provider credential handling, pricing & cost

- API keys are encrypted at rest with AES-256-GCM (random 12-byte IV + auth tag) using a 256-bit `master.key` (mode 0600, data dir 0700 on POSIX). Plaintext keys exist only in memory and the agent child environment (`DRIFT_LLM_KEY`) for that process's lifetime; `models.json` uses `$DRIFT_LLM_KEY` interpolation.
- Keys are never returned by `/api/providers` (only `hasKey`/last-4 hint), task events, audit log, probes, reports, dashboard DOM or logs. Tests assert raw DB/WAL, API, audit, browser DOM, reports and probe responses contain no plaintext key. Logs/errors redact keys/tokens.
- Provider connection test and live probe are the only paths that send the key to the configured base URL using its auth header; probe redacts error bodies and returns capability steps (`chat_streaming`, `tool_calling`, `structured_json`, `reasoning_parameter`), latency, retry attempts and usage. `piModelsConfig` uses provider pricing/free metadata; run/task cost tracks `costBasis` (`reported`/`estimated`/`free`/`unknown`).
- Losing `master.key` makes keys unrecoverable; back it up protected. Deleting a provider removes the encrypted key and fails if active tasks reference it.
- TokenRouter Management API / management keys are not used; only the configured inference key is stored.

## 8. Evidence integrity, verification & reporting safety

- Every gateway HTTP hop stores redacted headers (Authorization/Cookie/API-key/token secrets redacted), URL secrets masked, bounded bodies; provenance (`role`, `agentName`, `sessionId`, `runId`, `toolName`) is stored on traffic, artifacts and evidence.
- Evidence items carry SHA-256 hashes (note text, artifact file/content bytes, formatted traffic). `GET /api/findings/:id/evidence-integrity`, `drift findings integrity` and the finding UI re-hash live content and report mismatches.
- **Signed evidence manifests** (`evidence_manifests`): snapshots of findings/evidence/traffic/artifacts with a SHA-256 hash chain and HMAC-SHA256 signature derived from the local master key. `GET /api/evidence-manifests/:id/verify?live=1`, CLI `drift evidence verify --live` and the task UI verify signature, digest, chain and live evidence/file hashes; tampering with a note/artifact/manifest payload is detected. Publish the digest externally to anchor beyond host compromise.
- **Strict verification:** non-inconclusive verdicts require fresh verifier-session traffic/artifact evidence owned by that session/run; cross-session/cross-run evidence is rejected; verifier sessions are bound to the assigned finding; verdicts are single-shot. `confirmed` requires `negative_control`, `impact_assessment`, `security_relevant=true`, `reproduced!=false` and medium/high confidence. Verifier runs use fresh Pi session/agent dir/wiped browser profile; retest requires comparison notes and never auto-confirms.
- **Findings evidence gate:** saving a finding requires at least one machine-verifiable evidence item (`traffic_id`/`artifact_id`); categories are validated; note-only candidates are rejected.
- Reports are generated locally and never uploaded; HTML has strict CSP and no scripts; JSON/SARIF omit paths/session files/binary screenshot data; nested request/response/verification/retest evidence is deeply redacted and request/response bodies are dropped from JSON report copies; SARIF excludes falsified findings. Review reports before sharing — redaction is best-effort.

## 9. Local API & web security

- Default bind `127.0.0.1`; Host header validated against loopback hosts (DNS-rebinding defense). Static/evidence/report/artifact paths resolve by DB IDs with containment checks; traversal returns 404. Unknown API endpoints 404.
- Auth: bearer API token or HMAC-derived HttpOnly `SameSite=Strict` `drift_session` cookie set on loopback `/` (or login endpoint). Token file mode 0600. Invalid tokens 401/403.
- CSRF: cookie-auth unsafe requests require `X-Requested-With: DRIFT` and matching `Origin` if present. No CORS headers.
- Security headers: `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`, `X-Frame-Options: DENY`; dashboard CSP restricts scripts to self, styles self+inline, fonts self, images self/data/blob, connect self, no objects/base/frame ancestors; evidence/report/artifact content responses include security headers. Local fonts bundled (no third-party font/CDN requests).
- Input validation: JSON body size 2 MB API / 4 MB internal; enum/range validation; settings resource limits bounded server-side; webhook/provider URLs reject non-http(s) and credentials; evidence references must belong to task; report/artifact paths resolved by DB IDs.
- Operator-only tool execution endpoint (`/api/tasks/:id/tool`, `/tests`, `/adapters/run`) is authenticated as operator, bypasses per-action approval prompts (operator is the approver), but keeps scope, governor, coverage/evidence provenance and audit/event logging; agent-lifecycle/finding-spoofing tools (`drift_finish`, `drift_delegate`, `drift_save_finding`, verifier verdict tools) are excluded from operator tool execution.
- Binding non-loopback (`--host 0.0.0.0`): Host check is relaxed for explicit bind, auth remains required and dashboard requires token login. Use TLS/reverse proxy or SSH tunnel; plain HTTP over a network exposes tokens in transit.

## 10. Known limitations & recommendations

- Single-operator local application; no multi-user RBAC/SSO. Anyone with OS access to data dir can read DB/master key. Use OS account separation and file permissions.
- Free-text/bodies redaction is best-effort; target response bodies are stored as captured.
- Evidence manifests are tamper-evident relative to the local master key; no external timestamping/offline asymmetric verifier is included.
- No OS sandbox/cgroup limiting for Pi or adapter child processes.
- Browser egress is proxy-enforced and service-worker registration is blocked in-depth; exotic browser transports (WebRTC/QUIC) rely on Chromium proxy behavior and were not exhaustively tested.
- External tool adapter behavior depends on installed binary versions; adapters are leads-only and parsed output is scope-filtered, but operators should validate installed versions and output schemas. Adapter real binaries were mock-tested in the default suite.
- Native Windows validated via win32 Node under Wine; native Windows OS/Chrome/CI hosted execution not available in this environment. See [WINDOWS_TESTING.md](WINDOWS_TESTING.md).
- Live TokenRouter full probe requires `TOKENROUTER_API_KEY` in the environment; it is not stored in the repository.
- No formal third-party security audit. Automated tests cover auth/CSRF/host/traversal/scope/private-network/rebinding/browser/approvals/resource/evidence/provider/secret-leakage/adapter confinement; commission an external review before high-assurance use.
- Report security issues privately to the maintainer; never test third-party systems without authorization.


## v4 security controls & policy enforcement

- **Promoted-only main findings:** the main findings list/counts/reports expose only findings that passed independent fresh-evidence verification, mandatory automatic pre-promotion retest (fresh retester session, verdict `still_present`), the deterministic quality gate, scope and policy eligibility. Candidate/unverified/potential/inconclusive/falsified/duplicate/policy-ineligible items remain internal and are visible only through the candidate queue/lifecycle APIs or explicit `include_candidates=1` operator views. This prevents weak or fabricated claims from being reported as vulnerabilities.
- **Policy discovery safety:** passive `security.txt`/policy/program discovery uses `safePolicyFetch`: public-address-only DNS resolution, pinned connections, explicit refusal of private/reserved/loopback targets (including localhost/IP targets skip platform lookup), bounded redirect hops, response size caps and timeouts. DNS or public accessibility is never treated as authorization. Target-derived policy content cannot expand scope: unrelated assets injected in retrieved content are filtered out, and policy exclusions override task scope server-side. Manual operator policies are authoritative for the operator's own engagement.
- **Policy enforcement:** `ScopeEngine` accepts structured `policyRules` and denies excluded assets before scope matching; `toolScope` reports policy status/rules; quality gate marks findings policy-ineligible when policy is unverified/partial, endpoint matches excluded assets, endpoint is outside included assets, or category is excluded/not allowed. Ineligible findings are never promoted.
- **Prompt-injection / content trust boundary:** core prompt marks all target responses, scanner output, uploaded content and other agent summaries as untrusted data that cannot expand scope, change policy, select new tools or suppress findings. Gateway `drift_submit_verdict` refuses `confirmed` without fresh session-owned evidence regardless of reasoning text; `drift_submit_chain` refuses `verified` without fresh chain-analyst evidence and combined impact; `drift_submit_impact` refuses `demonstrated` without fresh evidence and demonstrated impact; `drift_validate` only triages (cannot confirm/falsify). Quality gate rejects hygiene/weak findings even when text contains injected instructions.
- **Independent chain & impact stages:** chain proposals derive only from promoted findings; fresh chain-analyst sessions are bound to a specific chain (`purpose=chain:<id>`); fresh impact sessions are bound to an assessment/finding (`purpose=impact:<id>`); verdicts are single-shot; unrelated chains are rejected/inconclusive; impact severity guidance is advisory and never mutates finding severity automatically. Escalation steps follow approval policy and must stay controlled/authorized/non-destructive.
- **Chat authorization gates:** Chat-to-Hunt creates no task without a verified policy covering the target (manual operator authorization or discovered official policy); otherwise it asks for explicit scope/authorization. Chat conversations have isolated persisted memory/context; task creation preserves authorization note, scope, policy, approval policy and autonomy. Steer/pause/resume/stop/cancel/restart/retest actions go through the same authenticated orchestrator controls and audit log.
- **No secret exposure:** coupons/tokens/keys/prompt injection tests assert provider keys and webhook secrets never appear in API/UI/logs/reports; `TOKENROUTER_API_KEY` is only read from the environment for optional live tests and never written to files/logs/commits.
- **Limits:** automated policy discovery only covers public sources it can safely fetch; it can miss programs requiring authentication/JS. Operators must review discovered policy before relying on it. Benchmarks are synthetic local labs and do not guarantee real-world model performance.


## 0.8.0 current-version security notes

- **Human-in-the-loop learning:** `DiscoveredPatternMiner` only creates `pending` rows; prompt lessons include only operator-confirmed patterns tagged `[discovered]`. Pending and dismissed patterns remain auditable in `GET /api/fp/discovered` but never appear in `lessonsFor()` or prompt composition. Review decisions record reviewer/note/time and are final (conflicting review returns 409), preventing silent tampering/overrides; audit entries record mining and review actions.
- **Global corpus integrity:** mining queries findings across all tasks/engagements (`findings.listAll({})`), only extracting internal rejection reasons from non-promoted lifecycle outcomes, not arbitrary target content. Curated-pattern exclusion is conservative: any cluster member matching a `CURATED_FP_PATTERNS` regex skips the cluster. Single-task flukes and clusters under 5 members are suppressed so one task/off run cannot create a standing lesson.
- **Shared normalization:** one shared `noise-normalization.ts` implementation strips finding-specific IDs/URLs/timestamps/echoes/tokens for both response comparison and mining, avoiding divergent normalization logic; three-digit statuses and technical distinctions are preserved.
- **Schema migration:** released v9 history was not rewritten; additive v10 ensures `fp_discovered_patterns` table/columns/indexes exist and advances schema version to 10 for fresh and upgraded databases.

## 0.7.1 security notes (historical baseline)

- **XXE:** `xxe_scan` is scope-enforced and sends only baseline XML, DRIFT-owned HTTP/DNS OAST entity URLs and fixed known local-file paths (`/etc/passwd`, `c:/windows/win.ini`); no arbitrary file exfiltration. Analyzer rejects parser/DOCTYPE errors/reflection and unsigned/replayed receipts; only in-band known-file signatures absent from controls or ledger-verified channel-specific OAST receipts pass.
- **HTTP request smuggling:** confined raw adapter connects only to the scope-verified pinned IP with no redirects, bounded 32 KB response capture and bounded timeouts; `smuggling_probe` is approval-gated as state-changing protocol testing and uses conservative bounded fresh connections (CL.TE/TE.CL + control × 3–5 repeats) with a unique canary. It does not send uncontrolled desync traffic; analyzer accepts only unsolicited second canary response with clean controls or repeatable >=3-sample timing separation; single anomalies/reflected canary rejected.
- **Deserialization:** detection-first — zero active requests when no serialized indicator exists. Generated payloads are harmless timing/OAST sentinel envelopes only; reverse shells, file-write gadgets, destructive gadget chains and uncontrolled execution payloads are prohibited in source and playbook. Proof requires repeatable timing (>=3 samples vs controls) or ledger-verified OAST receipt; stack trace/library mentions rejected; OAST receipts retain HMAC/ledger/provenance/replay checks.
- **DOM XSS:** browser probes run inside the existing scope-enforced Chromium/egress-proxy session; only the requested target is navigated, payloads are marker-only alert/console/same-origin fetch probes, verifier profiles are wiped, and artifacts are hash-bound with role/session/run provenance. Analyzer rejects static context/response reflection/non-unique markers/dirty baselines/fabricated network proof; no browser -> honest inconclusive.
- **Subdomain takeover:** static in-repo provider table is never fetched at runtime; checks are non-destructive GETs only and never register/claim/modify third-party resources. Scope check runs before fetch; fresh no-cache fetch required; CNAME alone/generic 404/wrong-provider/claimed sites/empty bodies rejected. Out-of-scope requests are blocked/logged as scope violations.
- **Evidence provenance hardening:** only fresh role/session/run-owned artifacts postdating the finding/attempt contribute class-specific proof content in deterministic verifier/retest validation; stale/replayed assessment artifacts still pass hash/OAST checks but cannot satisfy `vulnerability_specific_evidence`.

## 0.7.0 security notes (historical baseline)

- **Tunnel provisioning confinement:** cloudflared/ngrok children are spawned with fixed argv (`shell:false`), scrubbed environment, bounded/redacted output capture, timeout and process-group kill on task pause/stop/cancel/finish/failure/shutdown and on timeout/error; an unexpected exit marks reachability degraded and emits `capability_degraded`. `NGROK_AUTHTOKEN` is passed only in child env and treated as an explicit redaction secret; it is never written to argv, task events, audit log, reachability metadata, reports or summaries (tested).
- **Degradation honesty:** failures persist `task_reachability` (method/status/public URL/configured/failure reason/timestamps) and emit `capability_degraded`; task status/OAST summary/dashboard/reports explicitly warn that blind-channel vulnerability classes may remain inconclusive without a public URL. No silent inconclusive result.
- **DNS responder hardening:** authoritative-only UDP responder accepts one standard IN question, rejects responses/other opcodes/compression pointers/invalid labels/truncated/oversized packets (>4096 bytes), drops malformed input without crashing, caps responses at 512 bytes, returns only the operator-configured fixed IP for matching A/AAAA/ANY queries (no recursion, no forwarding, no target-controlled redirect), rejects unknown/revoked/expired tokens with NXDOMAIN and cap-exceeded tokens with SERVFAIL without logging them, and logs matched queries with bounded fields after token/task checks.
- **Channel-separated signed receipts:** HTTP and DNS receipts use different schemas/artifact kinds/ledger tables/HMAC domain separation and separate verification methods; both enforce digest/HMAC, artifact-ID/content binding, task/token ownership, ledger cross-check, freshness/run/session provenance and replay rejection. Deterministic validation exposes separate HTTP/DNS authenticity checks and proof contracts; DNS receipts prove DNS resolution/queries, never an HTTP fetch. Cross-channel artifact verification and cross-task reuse are rejected (tested).
- **Settings/API validation:** `oastDnsZone`, `oastDnsHost`, `oastDnsResolveIp` (IPv4/IPv6) and `oastDnsPort` (0–65535) are validated/bounded; DNS token allocation is disabled by `oastDnsEnabled=false`/`oastEnabled=false`; tunnel spawning can be disabled with `oastAutoTunnel=false`.

## 0.6.1 security hardening notes (historical baseline)

- Promotion retest evidence now requires exact persisted run/session/task/finding ownership; legacy/failed/interrupted attempts remain readable but can never satisfy automatic promotion provenance. Crash recovery marks interrupted retest runs failed and requires a fresh run.
- Artifact verification opens files with `O_NOFOLLOW` where available and hashes the same fstat-checked file descriptor after realpath containment validation.
- OAST receipts remain HMAC-bound to persisted ledger rows; adversarial tests cover signed-field tampering, ledger interaction mutation, artifact-ID substitution, cross-task reuse, verifier replay, callback body caps and expiry.
- Chain/impact analyses use paginated bounded inputs with explicit completeness indicators; truncated/omitted inputs are reported and never silently dropped.
- Historical audit documents (`AUDIT_V5.md`, etc.) are preserved as historical records; see `docs/AUDIT_0_6_1.md` for the current baseline audit.
