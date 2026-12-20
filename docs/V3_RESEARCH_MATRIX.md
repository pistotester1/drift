# DRIFT v3 — Research Matrix & Clean-Room Provenance

This matrix records the source-level review used for v3. Reference repositories were cloned locally under `/var/tmp/research` and read only; **no source code was copied, adapted, or vendored** from ARTEX, Strix, Shannon, PentAGI or CAI. Pi (`@earendil-works/pi-coding-agent`, MIT) remains the only reference project used as a runtime dependency, unmodified. DRIFT is an original TypeScript implementation (Apache-2.0).

## 1. Licenses observed

| Project | Local reference | License observed | Code reuse | Notes |
| --- | --- | --- | --- | --- |
| ARTEX | `/var/tmp/research/ARTEX` | AGPL-3.0 root `LICENSE`; `web/LICENSE` MIT (conflict noted); README terms | **No** | Strong copyleft/ambiguity; ideas only |
| Strix | `/var/tmp/research/strix` | Apache-2.0 | No | Ideas only (permissive, but clean-room design) |
| Shannon | `/var/tmp/research/shannon` | AGPL-3.0-only + third-party notices | **No** | Ideas only |
| PentAGI | `/var/tmp/research/pentagi` | MIT core, EULA, Cloud SDK AGPL exception | No | Ideas only |
| CAI | `/var/tmp/research/cai` | Split MIT + proprietary research-only additions; archived | **No** | Ideas only |
| Pi (`pi-mono`) | `/var/tmp/research/pi-mono` | MIT | **Runtime dependency** | npm `@earendil-works/pi-coding-agent@1.10.0`; DRIFT code around RPC/extension APIs is original |

No new copyleft runtime dependency was added in v3. New npm packages: `node-html-parser` (MIT), `acorn` (MIT), `acorn-walk` (MIT). External tools are never bundled; operators install them under their own licenses (see THIRD_PARTY_NOTICES).

## 2. Research ideas → v3 implementation mapping

| Source/idea | Reference area | DRIFT v3 status | Where implemented / verified |
| --- | --- | --- | --- |
| Evidence-bound proof gates, quote/receipt-like freshness checks | ARTEX evidence/bindings | **Implemented (fresh evidence + provenance + session/run ownership)** | `src/server/tools/gateway.ts` `validateEvidence`/verification; `tests/v3-hunting.test.ts`, `v3-security.test.ts` |
| Negative controls, retest comparison, no auto-confirm | ARTEX/Shannon proof discipline | **Implemented** | Verifier requires `negative_control`, `impact_assessment`, `security_relevant`, `reproduced`; retest comparison required; decoy falsification in benchmark |
| Risk-scored approvals / state-changing gates | ARTEX/Strix/PentAGI | **Implemented (heuristic risk score + atomic decide/timeout/abort)** | `src/server/repositories/approvals.ts`, UI badges, `tests/v3-api.test.ts` |
| Test coverage ledger & methodology skills | Strix coverage/skills, Shannon methodology | **Implemented (task coverage cells, gaps, finish gate)** | `repositories/coverage.ts`, `drift_coverage`, `drift_test` auto-records, UI Coverage tab |
| Real crawling/DOM + JS AST recon | Strix/ARTEX recon toolsets | **Implemented (HTML parser, acorn AST, source maps, auth surface, API inventory)** | `tools/recon-intel.ts`, `tools/recon.ts`, `tests/v3-hunting.test.ts` |
| External security tool adapters | Strix/PentAGI tool breadth | **Implemented as confined adapters (9 tools), not shell** | `tools/adapters/*`, `drift_tool`, API/CLI, `tests/v3-adapters.test.ts` |
| Egress proxy / scope gates | ARTEX egress proxy; CAI SSRF-aware fetch | **Implemented (DNS pinning, private-address blocking, browser HTTP/CONNECT/upgrade proxy, WebSocket/test scope)** | `security/network.ts`, `scope.ts`, `tools/http.ts`, `tools/browser-proxy.ts`, `tests/v3-security.test.ts`, `v3-browser.test.ts` |
| Resource/budget guard (rate, concurrency, size, tool runs) | ARTEX/Strix budgets | **Implemented per-task governor (not global/cgroup)** | `services/governor.ts`, `tests/v3-security.test.ts`, settings UI/CLI/API |
| Immutable/hashed evidence & chained manifests | ARTEX evidence snapshots | **Implemented signed hash-chained manifests + live verification** | `services/evidence.ts`, API/CLI/UI; portable offline bundle **deferred** |
| Deterministic differential vulnerability tests | Shannon "no exploit, no report" / ARTEX validation | **Implemented controlled engine (17 actions)** | `hunting/engine.ts`, `tests/v3-hunting.test.ts`, benchmark |
| Durable execution ledger/recovery | Strix/PentAGI runs, Shannon Temporal-like durability | **Partially/implemented without external engine** (`task_runs`, tool executions, startup recovery; not a full durable workflow replay) | `repositories/runs.ts`, `tool-executions.ts`, orchestrator recovery, benchmark recovery metric |
| Cost/token accounting & provider pricing | Strix/PentAGI provider breadth; TokenRouter management docs | **Implemented estimated/free/reported cost basis, pricing parsing, free-model handling; failover/circuit-breaker not implemented** | `providers/service.ts`, orchestrator cost calc, benchmark mock pricing cross-check |
| Live model integration probe (chat/stream/tools/JSON/thinking/usage) | Strix/PentAGI provider readiness | **Implemented + mock-tested; live TokenRouter probe requires key** | `providers/service.ts`, API/CLI/dashboard, `tests/v3-security.test.ts`, `v3-cli.test.ts`, `tokenrouter-live.test.ts` (skipped without key) |
| Untrusted-content envelopes / prompt-injection hardening | CAI/Strix hardening notes | **Partial** (prompts label target output untrusted; tool output framed as untrusted observations; server-side scope/approval remain the boundary; no cryptographic prompt envelope) | `prompts.ts`, gateway text framing; audit §D/§E |
| Proof-gated plan obligations before finish | ARTEX/Strix planning | **Partial** (finish requires non-empty coverage and explicit unresolved notes for open plan items; not full per-item proof obligations) | `gateway.ts` `toolFinish`, `tests/v3-hunting.test.ts` |
| Directory skills / external skill packs | Strix skills | **Not implemented** (built-in 8 skills + new specialist playbooks only) | — |
| Parallel async specialists | ARTEX/Strix multi-agent | **Not implemented** (serialized per-task lock + one delegation at a time by design to preserve deterministic budget/audit) | `orchestrator.ts` delegate lock |
| Hierarchical budgets / wrap-up reserve | ARTEX/PentAGI budgets | **Partial** (task turn/time/tool/request/window budgets; no separate reserve pool) | `services/governor.ts`, orchestrator |
| TokenRouter Management API etc. | TokenRouter docs in `/var/tmp/research/tr-*.html` | **Not implemented** (separate management key not supplied; runtime uses public API key only) | — |
| Portable evidence zip / offline verifier | ARTEX evidence export | **Not implemented** (manifest JSON/API/CLI verify + external digest anchoring documented) | — |
| Quote attestation in response bytes / OAST collaborator | ARTEX evidence | **Not implemented** (fresh traffic/artifact hashes + response previews; loopback SSRF callback listener only; explicit `callback_url` supported) | — |

## 3. Clean-room implementation notes

- v3 additions (`scope.ts` rewrite, `security/network.ts`, `governor.ts`, `evidence.ts`, `hunting/engine.ts`, `recon-intel.ts`, adapters, browser proxy, CLI/API/UI/dashboard changes) were written from scratch in TypeScript using documented behavior and public specifications; no reference code was copied.
- Reference clones were used to understand architecture, failure modes and safety trade-offs. Where a feature is marked partial/deferred above, it is intentionally not claimed as complete.
- Third-party npm license notices and external tool license notes are recorded in [THIRD_PARTY_NOTICES.md](../THIRD_PARTY_NOTICES.md).
