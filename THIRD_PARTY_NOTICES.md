# Third-Party Notices

ProofHound's original source code (everything in `src/`, `web/src/`, `tests/`, `bin/`, `scripts/`, docs) is licensed under Apache-2.0. It uses the following third-party packages as dependencies; they are not vendored into ProofHound source except as installed by npm.

## Runtime dependencies

| Package | Version | License | Use |
| --- | --- | --- | --- |
| `@earendil-works/pi-coding-agent` (and its workspace packages `pi-ai`, `pi-agent-core`, `pi-tui`, etc.) | 1.10.0 | MIT | Agent harness executed as a child process in RPC mode; includes Pi's bundled dependencies under their respective licenses |
| `playwright-core` | 1.x (1.66.1 installed) | Apache-2.0 | Browser automation via system Chromium/Chrome/Edge (no bundled browser download) |
| `commander` | 14.x | MIT | CLI argument parsing |
| `picocolors` | 1.1.1 | ISC | Terminal colors |
| `typebox` | 1.x | MIT | JSON schema definitions for Pi extension tool parameters |

## Development dependencies (not required at runtime unless running tests/build)

| Package | License | Use |
| --- | --- | --- |
| `typescript` | Apache-2.0 | Compiler |
| `vite`, `@vitejs/plugin-react` | MIT | Dashboard build |
| `react`, `react-dom` | MIT | Dashboard UI (bundled into `web/dist`) |
| `tsx` | MIT | Optional development runner |
| `@types/node`, `@types/react`, `@types/react-dom` | MIT | Type definitions |

Pi's MIT license text is distributed in `node_modules/@earendil-works/pi-coding-agent/LICENSE` and upstream at https://github.com/badlogic/pi-mono. Playwright's Apache-2.0 license is in its package; React/Vite/TypeScript licenses are in their respective npm packages.

## Research references — no code reused

ProofHound was designed after source-level study of these open-source projects. **No source code from these repositories was copied, adapted, or vendored into ProofHound.** Only architectural ideas and lessons informed the original design.

| Project | License observed | Reuse decision |
| --- | --- | --- |
| ARTEX (`BaaRai/ARTEX`) | AGPL-3.0 (note: `web/LICENSE` carries MIT while the root is AGPL; README has extra terms) | Ideas only; no code reused due to copyleft/ambiguity. Adopted concepts: evidence-bound findings, scope/approval gates, retests, budget controls, auditability. |
| Strix (`usestrix/strix`) | Apache-2.0 | Ideas only; no code reused. Studied multi-agent graph, coverage ledger, skills, reporting/dedupe, test suite. |
| Shannon (`KeygraphHQ/shannon`) | AGPL-3.0-only (with third-party notices) | Ideas only; no code reused. Studied durable orchestration, SAST/DAST pipeline, deterministic report finalization, “no exploit, no report”. |
| PentAGI (`pentagi-oss/pentagi`) | MIT for core (Cloud SDK AGPL exception noted; EULA separate) | Ideas only; no code reused. Studied specialist agents, tool execution, prompt/templates, monitoring, multi-provider setup. |
| CAI (`aliasrobotics/cai`) | Split: MIT components + proprietary “research-only” additions; archived | Ideas only; no code reused due to non-commercial research-only license on additions. Studied agent patterns, tool taxonomy, guardrails/refusal testing. |
| Pi (`badlogic/pi-mono`) | MIT | **Used as a runtime dependency** in unmodified form. Studied harness architecture, RPC, extensions, sessions, models/auth; built original ProofHound gateway extension and orchestration around it. |

License texts of the reference clones were inspected directly during research; summaries and file references are in [docs/research/](research) and [RESEARCH_SUMMARY.md](RESEARCH_SUMMARY.md).

## Research publications / specifications

- TokenRouter public documentation (base URL `https://api.tokenrouter.com/v1`, OpenAI/Anthropic/Responses compatibility, setup guides, model-id examples). Seed model IDs in ProofHound are examples taken from TokenRouter's public setup docs; live catalogue is refreshed with the user's key.
- OWASP-style vulnerability classes and CVSS conventions are used conceptually; no OWASP assets are bundled.
