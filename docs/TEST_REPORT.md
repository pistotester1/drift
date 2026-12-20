# DRIFT v3.0.0 — Test Report

Date: 2026-12-20. Host: Linux sandbox (x64), Node.js v22.23.3, system Chromium via Playwright. Windows runtime validated separately with win32 Node v22.23.3 under Wine 10.0. All tests run against local ephemeral labs; no external target is contacted and no real provider key is stored in the repository.

## Summary

| Check | Result |
| --- | --- |
| TypeScript typecheck (`npm run typecheck`, server + web) | **PASS** |
| Full Linux suite (`DRIFT_SCREENSHOT_DIR=docs/screenshots npm test`) | **65 tests · 63 passed · 0 failed · 2 skipped · 122.8 s** |
| Skipped in default suite | `tokenrouter-live` (requires `TOKENROUTER_API_KEY`; full probe test ready), `windows-wine` (requires Wine env; run separately) |
| Windows win32 Node under Wine (`DRIFT_WINE_TEST=1 ... npm run test:wine`) | **1 passed · 0 failed · 0 skipped · 39.6 s** |
| Dashboard E2E (Playwright, real dashboard/server/Pi/mock LLM) | **2 multi-stage flows passed, zero console/page/HTTP errors, 24 screenshots regenerated** |
| Reproducible benchmark (`node scripts/benchmark-v3.mjs --repeats 3 --out docs/BENCHMARK_V3.json`) | **24 scenarios × 3 repeats**, precision/recall 1/1, FPR/FNR 0/0, verification 12/12, decoy falsified 1/1, duplicates 12/12, evidence 100%, stability 3/3, recovery ok; scripted mock pipeline tokens 4410/450, cost $0.0288 (estimated) — see [BENCHMARK_V3.md](BENCHMARK_V3.md) |
| Clean build | `npm run build` (tsc + vite) **PASS** |

## Test files executed

- `tests/unit-core.test.ts`, `tests/unit-platform.test.ts` — crypto/redaction/fingerprints, scope/IP/DNS/pinning, provider parsing/pricing, report rendering/redaction, platform paths/browser discovery.
- `tests/api.test.ts` — auth/CSRF/host guard, provider encryption/no-leak, settings validation, projects/scopes/tasks lifecycle, internal auth, traversal, report security, v3 limits/coverage/operator endpoints/approvals/health/asset edges.
- `tests/gateway.test.ts` — role allowlists, scope/DNS/ports, traffic redaction, cookies, approvals, evidence/verdict strictness, duplicate fingerprints.
- `tests/browser-tools.test.ts`, `tests/v3-browser.test.ts` — real Chromium navigation/snapshot/fill/screenshot, scope-filtered subresources, approvals, role profile isolation, service-worker block, egress proxy HTTP/CONNECT/WebSocket denial + traffic provenance.
- `tests/v2-capabilities.test.ts` — catalog/assets/knowledge/plan/webhooks/health/evidence integrity/SARIF.
- `tests/v3-security.test.ts` — private/reserved IP classification, DNS rebinding/TTL/pinning, HTTP bounds/deadline/redirect policy, governor quotas/concurrency/abort, signed manifests tamper/live detection, provider pricing + streaming/tool/JSON probe + retry + cost config.
- `tests/v3-hunting.test.ts` — parser/AST recon, 12-class controlled engine positive + negative controls, coverage/finish gate, strict verification/session/assignment/single-shot.
- `tests/v3-api.test.ts` — risk scoring, approval race/timeout/abort/cancel, settings limits, operator tools/tests, coverage validation/ownership, asset edges.
- `tests/v3-adapters.test.ts` — 9-adapter catalogue/version probe, mock httpx/nuclei execution, scope pre/post-filtering, raw artifacts, execution ledger/events/assets/coverage, template/input validation, pre-spawn block, timeout, abort cancel, no-shell safety.
- `tests/v3-cli.test.ts` — CLI v3 parity (provider probe, settings limits, tasks test/coverage/traffic/tool/runs/tools/artifacts, evidence manifests, adapters, asset edges, health, operator denial).
- `tests/v3-benchmark.test.ts` — benchmark harness assertions on all measured metrics.
- `tests/e2e-agents.test.ts`, `tests/e2e-lifecycle.test.ts` — real Pi child processes, multi-agent delegation, pause/restart/resume/cancel/stop/retest/restart/max-turn.
- `tests/cli.test.ts` — CLI daemon lifecycle, REPL, v2/v3 commands, findings/reports/approvals/retest.
- `tests/dashboard.test.ts` — 2 Playwright flows covering v1/v2/v3 UI (provider probe button, task Coverage and Runs & tools tabs, manifest create/live verify, settings limits, approvals, reports, mobile viewport), 24 screenshots.
- Optional: `tests/tokenrouter-live.test.ts` (skip without `TOKENROUTER_API_KEY`), `tests/windows-wine.test.ts` (skip without Wine env; run separately below).

## Windows (win32 Node under Wine) v3 result

`DRIFT_WINE_TEST=1 DRIFT_WINE_PREFIX=/var/tmp/win/prefix DRIFT_WIN_NODE='Z:\var\tmp\win\node-v22.23.3-win-x64\node.exe' DRIFT_WINE_BIN=/usr/lib/wine/wine64 node --test --test-concurrency=1 dist/tests/windows-wine.test.ts`

Result: **1 passed, 0 failed, 0 skipped (39.6 s)**. Covers real win32 Node daemon start/stop/restart persistence, provider encrypted key + model refresh, Pi assessment/verification/retest on Windows Node, 4 report formats incl. SARIF download, v2 CLI parity (8 specialists, tools, skills, assets, knowledge, plan, integrity, SARIF), v3 CLI parity (settings limits, runs/traffic/coverage, evidence create/list/verify live, adapters list, assets edges, system health governor/adapters), and pause/resume. Details: [WINDOWS_TESTING.md](WINDOWS_TESTING.md).

## Live TokenRouter status

- Earlier live validation with the user-supplied key confirmed `GET https://api.tokenrouter.com/v1/models` (HTTP 200; single `deepseek/deepseek-v4.1-flash-1214-free`, endpoints `openai`/`openai-response`, `Text` tag, free metadata).
- v3 provider probe (streaming, tool calling, structured JSON, reasoning parameter, retries, timeout, usage, key redaction) is implemented in `src/server/providers/service.ts` with API/CLI/dashboard controls and verified end-to-end against a local OpenAI-compatible mock in `tests/v3-security.test.ts` and `tests/v3-cli.test.ts`.
- **The live TokenRouter key was not present in this delivery environment** (only in the earlier conversation), so the real live probe/assessment could not be executed in this pass; `tests/tokenrouter-live.test.ts` is ready and runs automatically when `TOKENROUTER_API_KEY` is set. The key was never written to files, logs or commits. No full live TokenRouter probe results are claimed here.

## CI workflow status

- `docs/ci-example.yml` defines the Ubuntu + Windows matrix workflow: Node 22.23.3, Chrome setup, `npm ci`, build, typecheck, `npm test`, reproducible benchmark and `doctor`. The identical file is staged locally at `.github/workflows/ci.yml`, but the push was rejected with `refusing to allow an OAuth App to create or update workflow .github/workflows/ci.yml without workflow scope` because the current GitHub OAuth token scopes are only `gist, read:org, repo`. To enable hosted CI, run `gh auth refresh -h github.com -s workflow` and commit/push `.github/workflows/ci.yml`.
- Hosted GitHub Actions execution was not available in this environment. Local Linux/typecheck/Wine/benchmark results are the measured evidence in this report.

## Reproducibility

```bash
npm run typecheck
DRIFT_SCREENSHOT_DIR=docs/screenshots npm test
node scripts/benchmark-v3.mjs --repeats 3 --out docs/BENCHMARK_V3.json
# optional live provider probe:
TOKENROUTER_API_KEY=sk-... node --test --test-concurrency=1 dist/tests/tokenrouter-live.test.js
# optional win32 runtime under Wine:
DRIFT_WINE_TEST=1 DRIFT_WINE_PREFIX=/var/tmp/win/prefix \
DRIFT_WIN_NODE='Z:\var\tmp\win\node-v22.23.3-win-x64\node.exe' npm run test:wine
```
