# DRIFT v3 — Source Audit & Hardening Record

This audit was performed before/while implementing v3 on branch `v3-deep-engine`, starting from v2 (`3f85ffb`). It records concrete weaknesses found in the v2 codebase and research references, the fixes implemented in v3, and how each fix is verified. It is an engineering self-audit, not a third-party penetration test.

## 1. Scope & method

- Manual source review of `src/server/scope.ts`, `tools/http.ts`, `tools/browser.ts`, `tools/recon.ts`, `tools/gateway.ts`, `agent/orchestrator.ts`, `providers/service.ts`, `repositories/{approvals,findings,tasks,assets}.ts`, `reports/service.ts`, `api/server.ts`, CLI and dashboard.
- Source-level study of local reference clones under `/var/tmp/research` (ARTEX, Strix, Shannon, PentAGI, CAI, Pi); ideas only, no code reused (see [V3_RESEARCH_MATRIX.md](V3_RESEARCH_MATRIX.md)).
- Automated verification added in `tests/v3-security.test.ts`, `tests/v3-hunting.test.ts`, `tests/v3-api.test.ts`, `tests/v3-browser.test.ts`, `tests/v3-adapters.test.ts`, `tests/v3-cli.test.ts`, `tests/v3-benchmark.test.ts`, plus existing regression suites (63+ tests total).

## 2. Findings & fixes

### A. Scope, DNS rebinding & private-address egress (High)

**Finding.** v2 `ScopeEngine` matched hostnames/suffixes but did not block private, loopback, link-local, metadata or reserved IP destinations returned by DNS, and HTTP/browser clients re-resolved hostnames after the scope check, enabling DNS rebinding/SSRF into internal networks.

**Fix.**
- `src/server/security/network.ts`: IPv4/IPv6 classification covering loopback, RFC1918, link-local/metadata, CGNAT, unspecified, multicast, documentation, benchmark, ULA, IPv4-mapped (`::ffff:`) and NAT64 (`64:ff9b::/96`), CIDR helpers and `pinnedLookup`.
- `src/server/scope.ts`: TTL-cached DNS resolution via injectable resolver; domain scopes reject any private/reserved answer; hostname scopes can only reach a private address if an explicit `ip`/`cidr` scope covers it; DNS failure denies; `checkUrl`/`checkHostPort` return `pinnedAddress`; explicit IP-literal/URL-IP scopes permit authorized local labs.
- `src/server/tools/http.ts`, `recon.ts`, `browser-proxy.ts`: all connections use the validated pinned IP (`lookup: pinnedLookup(...)`) instead of re-resolving the hostname. TLS uses the original servername with certificate verification on by default (`DRIFT_BROWSER_IGNORE_TLS=1` is an explicit operator opt-in).
- **Verified by:** `v3-security.test.ts` (IP classification, private DNS denial, mixed A records pinning a public answer, DNS failure, explicit IP+domain lab policy, TTL rebind rejection, pinned connection to an unresolvable hostname proving no re-resolution).

### B. HTTP resource exhaustion & redirects (High)

**Finding.** v2 HTTP client could buffer unbounded raw/decompressed responses, had no total wall-clock deadline across slow-drip responses, sent/recorded GET bodies, applied cookies across origins, and forwarded credentials/state-changing requests across cross-origin redirects.

**Fix (`src/server/tools/http.ts`).**
- Hard raw wire byte cap (`maxResponseBytes`) and zlib `maxOutputLength` decompression cap (`maxDecompressedBytes`) with truncation markers; bounded capture (512 KB) independent from parsing limit.
- Total wall-clock deadline across connect/headers/body via timer + socket/request destroy.
- GET/HEAD never send a request body and record `requestBody: null`; cookie jar scoped to initial origin only; redirects validate scope before every hop.
- Cross-origin redirects strip `Authorization`/`Proxy-Authorization`/`Cookie` headers and block state-changing redirects (POST/PUT/PATCH/DELETE) because the original approval does not cover a new origin.
- **Verified by:** decompression bomb rejection, large-body cap, slow-drip deadline, GET no-body evidence, cross-origin header stripping and state-changing redirect block tests.

### C. Browser egress & profile isolation (High)

**Finding.** Playwright route interception alone does not see service workers or WebSocket/CONNECT traffic and cannot guarantee IP pinning; persistent profiles were keyed too coarsely and TLS errors could be ignored.

**Fix.**
- `src/server/tools/browser-proxy.ts`: per-context local HTTP/CONNECT/upgrade egress proxy enforcing `ScopeEngine`, pinned IP connections, governor accounting, byte caps for tunnels, traffic capture with provenance, and explicit denial of service-worker script requests (`Service-Worker: script` / `sec-fetch-dest: serviceworker`) and unsupported protocols.
- `src/server/tools/browser.ts`: every Chromium context uses `--proxy-server` with `--proxy-bypass-list=<-loopback>`, `serviceWorkers: 'block'` plus an init script that rejects `ServiceWorkerContainer.register`, sandbox-first launch with recorded fallback flag, TLS verification on by default, per-full-role profile directories (specialists isolated), post-action URL scope checks, and cleanup/wiping of verifier/specialist profiles.
- **Verified by:** `v3-browser.test.ts` (role localStorage isolation, profile directory separation, service worker registration blocked, proxy HTTP/CONNECT/WebSocket out-of-scope 403s, provenance traffic) and `browser-tools.test.ts` (real Chromium navigation/forms/screenshot/approval/scope).

### D. Resource governance, cost & provider handling (High)

**Finding.** No per-task request/rate/concurrency/tool/external-execution budgets; decompression/response caps absent; provider model parsing ignored pricing/free/endpoints; `piModelsConfig` hardcoded zero costs; verifier/retest provider/model resolution could mix pairs; free-model cost accounting was inaccurate; task/run token/cost attribution was incomplete; task default thinking could override role configuration.

**Fix.**
- `src/server/services/governor.ts`: per-task request quota, per-host quota, concurrency queues with abort, sustained rate + burst token bucket, tool-call and external-tool-run budgets, process stats; wired into HTTP, HTTP proxy, browser proxy and adapters; settings API/CLI/UI bounds.
- `src/shared/types.ts` + `src/server/repositories/settings.ts`: `ResourceLimits`, `ModelPricing`, model tags/endpoints/free; deep merge + bounds validation.
- `src/server/db.ts`/repos/services: `task_runs` execution ledger, `test_coverage` ledger, `tool_executions`, `evidence_manifests`; task/run token cache/cost columns and `costBasis` (`reported`/`estimated`/`free`/`unknown`).
- `src/server/providers/service.ts`: parse provider pricing (normalizing per-token vs per-million), tags/endpoints/free flags; `piModelsConfig` uses real pricing/free; atomic role resolution; corrected role thinking fallback; live probe (`POST /api/providers/:id/probe`) for streaming, tool calls, structured JSON, reasoning parameter, retries, timeout and usage extraction with secret redaction.
- `src/server/tools/gateway.ts` / orchestrator: `drift_test`, `drift_coverage`, `drift_tool`; per-run ledger create/finalize/interrupt recovery; cost computed from pricing/free/reported usage; paused time excluded from timeout; redaction of agent messages.
- **Verified by:** governor tests (quotas, concurrency abort, rate, tool/external budgets), provider pricing/probe mock test (retry on 429, streaming chunks, tool arguments JSON, JSON response, cost config), CLI provider probe, benchmark estimated cost cross-check ($0.0288 equals sum of run ledger), v3 API limits/health tests.

### E. Evidence, verification strictness & reports (High)

**Finding.** v2 verification required fresh traffic for confirmed but allowed weak verdicts without explicit negative control/impact/reproduction fields, falsified without fresh evidence, retest auto-confirm concerns, evidence manifests absent, report redaction incomplete for nested request/response/verification data, GET body/evidence gaps.

**Fix.**
- `src/server/tools/gateway.ts`: finding categories validated; at least one machine-verifiable evidence item (`traffic_id`/`artifact_id`) required; non-inconclusive verdicts require fresh evidence captured by the verifier session bound to that finding (cross-session/cross-run evidence rejected); `confirmed` requires `negative_control`, `impact_assessment`, `security_relevant=true`, `reproduced!=false`, medium/high confidence; verdicts are single-shot; retest requires comparison notes for non-inconclusive and never auto-confirms; `drift_finish` requires coverage and explicit unresolved notes for open plan items; coverage auto-records for tests/HTTP/findings/verdicts.
- Provenance (`agentName`, `sessionId`, `runId`, `toolName`) stored on traffic, artifacts and evidence and returned by APIs/UI/CLI.
- `src/server/services/evidence.ts`: signed, hash-chained evidence manifests with live tamper verification (`GET/POST /api/tasks/:id/evidence-manifest(s)`, `GET /api/evidence-manifests/:id/verify?live=1`, CLI `drift evidence ...`, UI task tab).
- `src/server/reports/service.ts`: deep redaction of titles/requests/responses/verification/retest evidence, drop full request/response bodies from JSON report copy; security headers on content endpoints; integrity digest includes actual hashes and pass/fail state.
- `src/server/repositories/assets.ts` / DB: v3 recon ingestion (`parameters`, `auth_surface`, `api_inventory`, source maps, GraphQL structured fields), plus `asset_edges` relationship graph (`loads-script`, `form-submits-to`, `links-to`, `references-endpoint`, `exposes-endpoint`, `accepts-parameter`).
- **Verified by:** `gateway.test.ts` (fresh evidence/session enforcement), `v3-hunting.test.ts` (category validation, note-only rejection, missing negative_control, low confidence rejection, assignment enforcement, single-shot, coverage finish gate), `v3-security.test.ts` (manifest chain/tamper/live detection), `v2-capabilities.test.ts` (evidence integrity/SARIF/health), `v3-api.test.ts` (artifact edges), benchmark (12/12 confirmed fresh evidence, decoy falsified, duplicate detection).

### F. Approval race/abort & risk scoring (Medium)

**Finding.** Approval decision/timeout/cancel could race; no abort-signal handling during waits; no risk context for operators.

**Fix (`src/server/repositories/approvals.ts`, gateway, shared types, UI/CLI):**
- Atomic conditional `UPDATE ... WHERE status='pending'` with `changes` check so double-approve returns 409 and timeout/cancel cannot double-settle; abort signal support marks denied and restores task status; timeout uses conditional update; `cancelPendingForTask` settles waiters abortedly; deterministic `scoreActionRisk` included on every approval (`risk` in API/UI badges) and passed through AST/JSON details.
- **Verified by:** `v3-api.test.ts` (risk levels, concurrent double-approve race 200/409, timeout, abort, pre-abort, cancel pending waiters).

### G. External tools: safe adapters instead of shell (High)

**Finding.** Research tools rely on shell/Docker; v2 only detected binaries without safe execution. User requirement: explicit executable/argv allowlists, scope enforcement, isolation, timeout/cancellation, parsing, evidence.

**Fix (`src/server/tools/adapters/*`, gateway, API, CLI, catalog):**
- 9 adapters (`nuclei`, `httpx`, `subfinder`, `katana`, `naabu`, `dnsx`, `ffuf`, `semgrep`, `zap`) with fixed argv/no shell, input key allowlists, explicit binary resolution (`DRIFT_TOOL_<NAME>_PATH` / `DRIFT_TOOLS_DIR` / PATH), per-run isolated workspace, run-scoped env, process-tree kill, bounded stdout/stderr, timeout and abort signal, version probe/cache.
- Scope validation before spawn and post-filtering of observations, assets and result rows; raw unfiltered stdout/stderr preserved as hashed artifact; execution ledger (`tool_executions`), coverage cells, events, operator API/CLI parity.
- Passive tools require explicit opt-in (`subfinder allow_passive_osint=true`); nuclei templates restricted to operator-configured local directory; semgrep local config only; ffuf host/scheme fuzzing blocked; proxy routing for proxy-capable tools through the DRIFT egress proxy.
- **Verified by:** `v3-adapters.test.ts` (catalogue/version probe, mock httpx/nuclei binaries, in/out-of-scope filtering, raw artifact preservation, ledger/event/asset/coverage ingestion, template/input-key validation, pre-spawn scope block, timeout ~5s, abort cancellation, no-shell metacharacter test) and Wine v3 CLI check.

### H. Hunting engine & recon depth (Medium)

**Finding.** v2 had no deterministic differential test engine; recon crawled with regexes and limited JS analysis; no auth surface/API inventory/parameter extraction/source maps.

**Fix.**
- `src/server/hunting/engine.ts`: controlled baseline/attack engine: `diff`, `xss_scan`, `sqli_scan`, `nosqli_scan`, `ssti_scan`, `command_injection`, `path_traversal`, `open_redirect`, `cors`, `host_header`, `cache_probe`, `hpp`, `prototype_pollution`, `ssrf_probe` (loopback callback or authorized callback URL), `authz_matrix`, `workflow`, `race`; returns observations with negative controls, evidence traffic IDs and coverage cells.
- `src/server/tools/recon-intel.ts` + `recon.ts`: HTML parser (`node-html-parser`), AST JS analysis (`acorn`/`acorn-walk`) with source-map fetch/analysis, secret extraction redaction, TLS pinned chain/hostname checks, SPF/DMARC/classified DNS, wildcard/CNAME takeover leads, expanded content discovery with soft-404 control, structured OpenAPI/GraphQL/JWT, new `parameters`, `auth_surface`, `api_inventory` and `playbook` actions.
- **Verified by:** `v3-hunting.test.ts` (12 positive + 12 negative benchmark controls, auth/authz/workflow/race/diff/SSRF/XSS/etc.) and benchmark suite (precision/recall 1/1, FPR/FNR 0/0 on lab).

### I. CLI, API & dashboard parity (Medium)

**Finding.** v3 features needed terminal/dashboard equivalents over the same backend/DB/event stream; REPL `findings` shortcut mishandled subcommands; `--url` target option conflicted with global server `--url`.

**Fix:** v3 API routes (`/api/tasks/:id/{runs,coverage,tool-executions,traffic,artifacts,evidence-manifest,evidence-manifests,adapters/run,tool,tests}`, `/api/evidence-manifests/:id[/verify]`, `/api/resources`, `/api/adapters[/run]`, `/api/assets/edges`, health governor/limits/adapters); CLI commands (`providers probe`, `settings set --max-...`, `tasks runs|tools|coverage|traffic|artifacts|tool|test`, `evidence list|create|show|verify`, `adapters list|run`, `assets edges`); dashboard additions preserving Carbon & Signal (Settings limits card, Providers Probe model + result panel/free model labels, Task detail Coverage and Runs & tools tabs including manifests, approval risk badges) and REPL fix. `tasks test` uses `--target-url` to avoid global `--url` conflict.
- **Verified by:** `v3-cli.test.ts`, `v3-api.test.ts`, updated `dashboard.test.ts` (UI coverage/manifest/limits controls, zero console/page/HTTP errors), `cli.test.ts`, `v3-hunting.test.ts` edges.

### J. Asset graph & recovery (Medium)

**Fix:** `asset_edges` table/repo/API/CLI/UI exposure and recon relationship ingestion; startup recovery marks interrupted runs `aborted` and pauses active tasks with checkpoint; benchmark measures recovery ok; run ledger/tool executions cascade with task deletion; evidence/artifact cleanup improved.
- **Verified by:** `v3-api.test.ts` asset edges, `e2e-lifecycle.test.ts` pause/restart/resume/cancel/retest/restart, benchmark recovery metrics.

## 3. Residual risks & limitations (not hidden)

- **Live TokenRouter key not present in the environment during this delivery session.** The provider `/test` (`/models`) path had been validated live earlier; v3 adds live `providers probe` (streaming/tools/JSON/reasoning/usage) and tests it end-to-end against a local OpenAI-compatible server, but the real chat/stream/tool/JSON/reasoning probe still needs `TOKENROUTER_API_KEY` set in the environment (test `tests/tokenrouter-live.test.ts` is skipped without it). No key was written to files/logs/commits.
- **No OS sandbox:** Pi and external adapter processes run as the DRIFT OS user with scrubbed env and confined argv; a host compromise is out of scope. Run DRIFT under a dedicated account.
- **HMAC evidence manifests are tamper-evident only relative to the local master key;** publish the manifest digest externally to anchor beyond host compromise. A portable offline bundle/verifier with asymmetric signatures was studied but not implemented in this pass.
- **Rate/resource governor is per-task, not global across all concurrent tasks;** process-level memory/CPU is reported in health but not cgroup-limited.
- **Browser security:** service worker registration is blocked by Playwright policy + init script + proxy script-header rejection, and all browser egress still traverses the scope-enforcing proxy; exotic browser features (WebRTC data channels, QUIC/HTTP3) are expected to be covered by `--proxy-server` but not exhaustively tested. Chromium sandbox falls back to `--no-sandbox` only when OS sandbox is unavailable (recorded flag in status).
- **Approval risk score is heuristic guidance,** not an authorization decision; the operator remains responsible.
- **No native Windows VM/hosted CI run was available;** Windows runtime validated with real win32 Node under Wine (v3 checks included) and a CI workflow file is provided; hosted GitHub Actions execution depends on token `workflow` scope and network availability.
- **Adapter real binaries:** mock executables validate protocol/confinement and one optional real install is not required; real nuclei/httpx/etc. behavior and output schema drift should be validated when operators install specific versions. ZAP adapter is baseline report parser only (requires proxy configuration by the operator).
- **Report redaction is best-effort;** captured target bodies may contain sensitive data; review before sharing.
