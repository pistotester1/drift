# Third-Party Notices

DRIFT's original source code (everything in `src/`, `web/src/`, `tests/`, `bin/`, `scripts/`, `skills/`, docs) is licensed under Apache-2.0. It uses the following third-party packages and assets; they are not vendored into DRIFT source except as installed by npm or explicitly noted below.

## Runtime dependencies

| Package | Version (validated lock) | License | Use |
| --- | --- | --- | --- |
| `@earendil-works/pi-coding-agent` (and workspace packages `pi-ai`, `pi-agent-core`, `pi-tui`, etc.) | 1.10.0 | MIT | Agent harness executed as child processes in RPC mode; includes Pi's bundled dependencies under their respective licenses |
| `playwright-core` | 1.66.1 | Apache-2.0 | Browser automation via system Chromium/Chrome/Edge (no bundled browser download) |
| `commander` | 14.0.3 | MIT | CLI argument parsing |
| `picocolors` | 1.1.1 | ISC | Terminal colors |
| `typebox` | 1.4.10 | MIT | JSON schema definitions for Pi extension tool parameters |
| `yaml` | 2.9.0 | ISC | Parsing YAML OpenAPI/Swagger specifications in recon (`src/server/tools/recon.ts`) |
| `node-html-parser` | 9.x | MIT | HTML DOM parsing for crawl, parameter, auth-surface and API-inventory recon (`src/server/tools/recon-intel.ts`) |
| `acorn` | 8.x | MIT | JavaScript AST parsing for endpoint/parameter/GraphQL/source-map analysis (`src/server/tools/recon-intel.ts`) |
| `acorn-walk` | 8.x | MIT | AST traversal for JavaScript analysis |

## v0.9.2 dependency/license audit note (2026-12-23)

DRIFT 0.9.2 adds **no new npm/runtime or development dependencies** and vendors no third-party code, fixtures or datasets. The dependency set and licenses in the tables/notes above are unchanged; the benchmark fixtures/manifests, manifests and harness code added in 0.9.2 are original DRIFT code under Apache-2.0. Optional external binaries/OAST tooling and Docker image use remain operator-controlled and are not redistributed.

## v5 dependency note

DRIFT v5 adds **no new npm runtime dependencies** and vendors no ARTEX/Strix or other reference-project code/prompts. Optional external security binaries are **not bundled** with DRIFT; operators may install them separately and DRIFT executes them only through confined adapters. Versions verified in this environment: ProjectDiscovery nuclei v3.11.1 (MIT), httpx v1.13.1 (MIT), subfinder v2.17.0 (MIT), katana v1.9.0 (MIT), ffuf v2.3.0 (MIT), and Semgrep OSS 1.190.0 (LGPL-2.1 external process only). Nuclei templates downloaded from projectdiscovery/nuclei-templates (MIT) are used locally with a benign local template in tests; no template content is vendored into DRIFT source. See `docs/COMPARISON_V5.md` for clean-room statement.

## v4 dependency note

DRIFT v4 adds **no new npm/runtime dependencies** and vendors no reference-project code. The existing dependencies and external adapter licenses above remain unchanged. Reference repositories (ARTEX, Strix, Shannon, PentAGI, CAI) were consulted for architecture/research ideas only; no source code was copied (see `docs/V4_RESEARCH_MATRIX.md`).

## Development dependencies (not required at runtime unless running tests/build)

| Package | License | Use |
| --- | --- | --- |
| `typescript` | Apache-2.0 | Compiler |
| `vite`, `@vitejs/plugin-react` | MIT | Dashboard build/dev server |
| `react`, `react-dom` | MIT | Dashboard UI (bundled into `web/dist`) |
| `tsx` | MIT | Optional development runner |
| `@types/node`, `@types/react`, `@types/react-dom` | MIT | Type definitions |

Pi's MIT license text is distributed in `node_modules/@earendil-works/pi-coding-agent/LICENSE` and upstream at https://github.com/badlogic/pi-mono. Playwright's Apache-2.0 license is in its package; React/Vite/TypeScript/Commander/YAML licenses are in their respective npm packages.

## Bundled fonts (SIL Open Font License 1.1)

The dashboard ships two locally bundled variable fonts under `web/public/fonts/` (copied to `web/dist/fonts/` at build time). They are served from the DRIFT server only — the dashboard makes no external font requests.

| Font | Files | Copyright / source | License |
| --- | --- | --- | --- |
| **Space Grotesk** | `web/public/fonts/space-grotesk-latin-wght-normal.woff2` (22,288 bytes, variable weight 300–700) | Copyright 2018 The Space Grotesk Project Authors (Florian Karsten / https://github.com/floriankarsten/space-grotesk); obtained via Fontsource CDN | SIL Open Font License 1.1 |
| **JetBrains Mono** | `web/public/fonts/jetbrains-mono-latin-wght-normal.woff2` (40,404 bytes, variable weight 100–800) | Copyright 2020 The JetBrains Mono Project Authors (https://github.com/JetBrains/JetBrainsMono); obtained via Fontsource CDN | SIL Open Font License 1.1 |

The full SIL Open Font License 1.1 text is included at [docs/OFL-1.1.txt](docs/OFL-1.1.txt) and is also available at https://openfontlicense.org. The fonts are licensed free of charge for personal and commercial use, may be bundled/redistributed with software, and may not be sold by themselves; reserved font names (if any) apply to modified versions. DRIFT does not modify the font files.

## Research references — no code reused

DRIFT was designed after source-level study of these open-source projects. **No source code from these repositories was copied, adapted, or vendored into DRIFT.** Only architectural ideas and lessons informed the original TypeScript implementation. Comparison details are in [docs/FEATURE_MATRIX.md](docs/FEATURE_MATRIX.md), [docs/V3_RESEARCH_MATRIX.md](docs/V3_RESEARCH_MATRIX.md) and [docs/RESEARCH_SUMMARY.md](docs/RESEARCH_SUMMARY.md).

| Project | License observed | Reuse decision |
| --- | --- | --- |
| ARTEX (`BaaRai/ARTEX`) | AGPL-3.0 root (note: `web/LICENSE` carries MIT while root is AGPL; README adds terms) | Ideas only; no code reused due to copyleft/ambiguity. Adopted concepts: evidence-bound findings, hashed evidence integrity, scope/approval gates, retests, budgets, auditability. |
| Strix (`usestrix/strix`) | Apache-2.0 | Ideas only; no code reused. Studied multi-agent graph, coverage/plan, skills, reporting/dedupe/SARIF, test discipline. |
| Shannon (`KeygraphHQ/shannon`) | AGPL-3.0-only (with third-party notices) | Ideas only; no code reused. Studied deterministic report finalization, “no exploit, no report” verdict discipline, CLI/launcher UX. |
| PentAGI (`pentagi-oss/pentagi`) | MIT core (Cloud SDK AGPL exception noted; EULA separate) | Ideas only; no code reused. Studied specialist teams, tool taxonomy, memory, monitoring, multi-provider setup. |
| CAI (`aliasrobotics/cai`) | Split: MIT components + proprietary research-only additions; archived | Ideas only; no code reused due to non-commercial research-only additions. Studied agent/tool config, guardrail testing, SSRF-aware patterns. |
| Pi (`badlogic/pi-mono`) | MIT | **Used as runtime dependency** in unmodified form (`@earendil-works/pi-coding-agent` 1.10.0). Studied harness/RPC/extension/session/model architecture; DRIFT's extension, orchestrator, gateway and all other code are original. |

License texts of reference clones were inspected directly during research; summaries and file references are in [docs/research/](docs/research/) and [docs/RESEARCH_SUMMARY.md](docs/RESEARCH_SUMMARY.md).

## External security tool adapters (not bundled)

DRIFT v3 can invoke operator-installed external tools only through confined, scope-enforced adapters (`src/server/tools/adapters/`). No source code or binaries from these projects are bundled, copied or vendored; they are spawned as separate processes with fixed argv (no shell), input allowlists, per-run workspaces, timeouts/cancellation and scope pre/post-filtering. Operators install them under their own licenses.

| Adapter | Upstream tool | License (upstream) | Notes |
| --- | --- | --- | --- |
| `nuclei` | ProjectDiscovery nuclei | MIT | Local operator template directory only; no cloud/interactsh/auto-download |
| `httpx` | ProjectDiscovery httpx | MIT | Routed through DRIFT egress proxy |
| `subfinder` | ProjectDiscovery subfinder | MIT | Passive OSINT requires explicit `allow_passive_osint=true`; results not auto-scoped |
| `katana` | ProjectDiscovery katana | MIT | Routed through DRIFT egress proxy |
| `naabu` | ProjectDiscovery naabu | MIT | TCP connect scan with explicit ports only |
| `dnsx` | ProjectDiscovery dnsx | MIT | DNS answers scope-filtered |
| `ffuf` | ffuf | MIT | Path/query FUZZ only, curated wordlist, proxy-pinned |
| `semgrep` | Semgrep OSS | LGPL-2.1 | External process only; local rule config inside task workspace; no registry/auto |
| `zap` | OWASP ZAP baseline | Apache-2.0 | Passive baseline wrapper/parser; operator must configure ZAP proxy/install |

Adapter output is treated as leads only; observations/assets/results are scope-filtered and a raw output artifact is preserved for audit.

## Research publications / specifications

- TokenRouter public documentation (base URL `https://api.tokenrouter.com/v1`, OpenAI/Anthropic/Responses compatibility, setup guides, example model IDs). Seed model IDs in DRIFT are examples from TokenRouter public docs; live catalogue is refreshed with the user's key.
- OWASP-style vulnerability classes, CVSS conventions, SARIF 2.1.0 specification (`https://json.schemastore.org/sarif-2.1.0.json`), and GraphQL/OpenAPI/JWT specifications are used conceptually; no OWASP assets are bundled.
