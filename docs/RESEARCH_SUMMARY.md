# Research Summary & License Audit

This document summarizes the source-level research behind DRIFT. The v3 feature comparison, clean-room capability map and v3 source-level research matrix are in [FEATURE_MATRIX.md](FEATURE_MATRIX.md), [V3_RESEARCH_MATRIX.md](V3_RESEARCH_MATRIX.md) and [AUDIT_V3.md](AUDIT_V3.md). Full, file-cited analyses are in:

- [docs/research/01-strix-shannon.md](research/01-strix-shannon.md)
- [docs/research/02-pentagi-cai-artex.md](research/02-pentagi-cai-artex.md)
- [docs/research/03-pi-architecture.md](research/03-pi-architecture.md)

## License audit

| Project | License (verified from repository files) | Reuse |
| --- | --- | --- |
| ARTEX | GNU AGPL-3.0 root `LICENSE`; `web/LICENSE` is MIT (license ambiguity noted in report); README adds usage terms | **No code reused.** Strong copyleft and license inconsistency make code reuse unsuitable for a permissively licensed product. |
| Strix | Apache-2.0 `LICENSE` | No code reused. Permissive, but DRIFT is a clean-room TypeScript design; ideas only. |
| Shannon | AGPL-3.0-only `LICENSE` + `LICENSES/` third-party notices | **No code reused** (copyleft). |
| PentAGI | MIT core `LICENSE`; `EULA.md`; report notes Cloud SDK AGPL exception | No code reused; ideas only. |
| CAI | Split license: MIT-derived components + proprietary “research/academic only” additions; archived repository | **No code reused** (commercial/production use of additions prohibited). |
| Pi (`pi-mono`) | MIT | **Used as npm runtime dependency** (`@earendil-works/pi-coding-agent` 1.10.0). Original DRIFT extension/orchestration built around its documented RPC/SDK and extension APIs. |

No dependency with a copyleft license was added to DRIFT's runtime dependencies. Runtime deps: Pi (MIT), playwright-core (Apache-2.0), commander (MIT), picocolors (ISC), typebox (MIT), yaml (ISC), node-html-parser (MIT), acorn/acorn-walk (MIT). Dev deps: TypeScript (Apache-2.0), Vite/React tooling (MIT). External tool adapters are not bundled; upstream licenses (mostly MIT, Semgrep LGPL-2.1 external process only, ZAP Apache-2.0) are listed in THIRD_PARTY_NOTICES.md.

## Key lessons per project → DRIFT decisions

### ARTEX (Go, Postgres, Next.js, Docker)
- **Strongest:** immutable/hashed evidence snapshots, versioned bindings, quote-in-body receipt checks, proof-gated goals, negative-control/retest ideas, extensive security hardening and tests, explicit scope/approval gates and budgets.
- **Weaknesses:** very large/complex operational footprint (many services, Docker workers, Postgres, egress proxy, embedded Next.js), and “proof” is still largely model-attested/syntactic rather than independent execution replay.
- **Adopted:** evidence must be referenced by findings; scope and action approvals enforced outside the model; budget controls; retests; audit/checkpoint trails; report/settings/task parity across interfaces.
- **Improved:** single Node process + SQLite (zero external services), much smaller surface; fresh-context independent verifier with gateway-enforced evidence ownership; operator-visible falsified candidates and verification reasoning.

### Strix (Python)
- **Strongest:** multi-agent graph, skills library, coverage ledger, output storage, report dedupe/SARIF, pause/resume, budget/approval controls, broad pytest/Go tests, TUI/offline viewer.
- **Weaknesses:** relies on shell/sandbox for testing; no durable orchestration/workflow state; finding validation is agent-attested; complex multi-container execution; no first-class unified two-interface control plane.
- **Adopted:** methodology/skills-style role prompts, tool event streaming, dedupe and structured reporting, budget gates, live activity views, run limits and tests.
- **Improved:** independent verifier as a mandatory verification stage, server-side scope on every tool call, no shell for agents, single shared database/events for CLI + dashboard.

### Shannon (TypeScript/Temporal/Docker)
- **Strongest:** durable workflow orchestration (Temporal), deterministic report finalization, strong “No exploit, no report” principle, source-aware analysis and CI/launcher UX.
- **Weaknesses:** heavy infrastructure (Docker, Temporal, workers), rigid 5-class pipeline, very limited unit testing/typecheck coverage noted in the analysis, verification/exploitation run inside the same workflow context with model-attested evidence.
- **Adopted:** strict evidence/verdict semantics (confirmed requires reproduction), deterministic report generation from stored state, report formats and delivery UX.
- **Improved:** durable state without external Temporal/Docker; lightweight SQLite state + persisted Pi sessions + checkpoints + recovery; arbitrary web/API categories; independent verifier.

### PentAGI (Go/GraphQL, Postgres, Docker tools)
- **Strongest:** broad agent/team orchestration, 20+ pentest tools, long-term memory/knowledge graph, monitoring, provider breadth, GraphQL API, prompt engineering docs.
- **Weaknesses:** heavy Docker-in-Docker sandbox operations, no strong scope/approval model or evidence-bound findings (per analysis), EULA/AGPL tension, broad attack surface, CI tests non-gating in places.
- **Adopted:** role-specific prompts/tool selection, provider/model flexibility, task flow phases and activity monitoring; ideas for research/search tools.
- **Improved:** authorization-first scope engine, explicit per-action approvals, encrypted provider credentials scoped per agent env, fresh-evidence verification, local single-binary-like setup.

### CAI (Python)
- **Strongest:** extensive cybersecurity agent framework, rich tool taxonomy (recon/exploitation/C2/etc.), configurable agents, TUI/REPL/API, many safety/refusal/guardrail tests, SSRF-hardened fetch helpers.
- **Weaknesses:** archived; default host-shell access; guardrails optional; network/tool breadth exceeds safe default controls; proprietary research-only additions limit reuse; verification is prompt/agent-attested.
- **Adopted:** modular tool/agent configuration, security-focused test thinking, tool allowlists.
- **Improved:** no host shell, default-deny scope, first-class approvals, independent verification, permissive clean-room Apache-2.0 code.

### Pi (`badlogic/pi-mono`)
- **Architecture:** minimal agent harness; packages for AI providers (`pi-ai`), agent core (`pi-agent-core`), coding agent/TUI (`pi-coding-agent`), session JSONL persistence, RPC mode over stdin/stdout, extension system with TypeBox tools/events, models.json/custom providers, `--no-builtin-tools`, `--no-extensions -e`, `--agent-dir`, `--session`, system prompt file flags.
- **Strengths:** clean RPC protocol, strong session/resume/compaction, provider abstraction, easy custom tools via extensions, cross-platform Node implementation, MIT license.
- **Limitations relevant to security:** no built-in permission/sandbox model (runs with OS user permissions); RPC exposes a `bash` command independent of `--no-builtin-tools`; extensions run trusted code; sessions are plaintext JSONL; no built-in multi-agent orchestration.
- **How DRIFT uses it:** one Pi RPC subprocess per assessment/verifier/retest run; built-in tools disabled; only the original gateway extension loaded; scrubbed env; per-task agent/session/workspace dirs; system prompt supplied per role; sessions resumed after pause/restart. DRIFT's orchestrator only sends `get_state`, `prompt`, `abort`, `steer`; agents cannot issue RPC commands (no shell/RPC tool exposed). Pi is not given a bash tool; the extension blocks non-gateway tools.

## Market gap DRIFT targets

1. **Trustworthy output:** most tools optimize for finding volume; DRIFT makes independent reproduction with fresh evidence a mandatory, gateway-enforced gate and keeps falsified/potential/inconclusive distinctions explicit.
2. **Operational simplicity:** no Docker/Temporal/Postgres requirement; one Node process with SQLite and optional system browser.
3. **Dual-interface parity:** terminal is primary, dashboard is fully operational, both share the exact same API, DB, event stream and control state.
4. **Safe autonomy:** scope and approvals enforced outside the model, no shell, encrypted keys, explicit authorization attestation, no external report submission.
5. **Model independence:** TokenRouter first-class plus any OpenAI-compatible/Anthropic/Gemini/OpenRouter provider; different models per role.
6. **Closed-loop lifecycle:** findings → retest → comparison → reports, with pause/resume/cancel/restart/recovery at every stage.
