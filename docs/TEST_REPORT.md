# DRIFT v4.0.0 — Test Report

Date: 2026-12-21. Host: Linux sandbox (x64), Node.js v22.23.3, system Chromium via Playwright. Tests run against local ephemeral authorized labs and a deterministic local mock LLM endpoint; no external target is contacted and no provider key is stored in the repository.

## Summary

| Check | Result |
| --- | --- |
| TypeScript typecheck (`npm run typecheck`, server + web) | **PASS** |
| Clean build (`npm run build`: tsc + vite) | **PASS** |
| Full Linux suite (`node --test --test-concurrency=1 dist/tests/*.test.js` / `npm test`) | **83 tests · 81 passed · 0 failed · 2 skipped** |
| Skipped in default suite | `tokenrouter-live` (requires `TOKENROUTER_API_KEY`; ready), `windows-wine` (requires Wine env; not installed in this environment) |
| Dashboard E2E (Playwright, real dashboard/server/Pi/mock LLM) | **3 multi-stage flows passed, zero console/page/HTTP errors, 33 screenshots regenerated (01–32 plus 05b)** |
| Reproducible v4 benchmark (`node scripts/benchmark-v4.mjs --repeats 3 --out docs/BENCHMARK_V4.json`) | **36 scenarios / 18 classes × 3 repeats**: precision/recall 1/1, FPR/FNR 0/0, stability 3/3, deterministic 0 tokens/$0; lifecycle assurance: 18/18 verified, fresh evidence 1.0, negative control 1.0, auto-retest 18/18 + fixed blocked, 18 promoted / 0 unpromoted visible in main API, internal queue 20, chain/impact/policy 1.0, prompt-injection 3/3 blocked; scripted mock pipeline 7530 in / 850 out tokens, $0.0504 estimated; live LLM **not executed** (no key) — see [BENCHMARK_V4.md](BENCHMARK_V4.md) |
| Windows/Wine v4 runtime | **Not run** — `wine`/win32 Node unavailable in this environment; test updated and skip-gated |
| Live TokenRouter | **Not executed** — `TOKENROUTER_API_KEY` absent; no live metrics claimed |

## Test files

- Existing v1–v3 regression suites (updated for v4 counts/version/promoted-only semantics): `unit-core`, `unit-platform`, `api`, `gateway`, `browser-tools`, `v2-capabilities`, `v3-security`, `v3-hunting`, `v3-api`, `v3-browser`, `v3-adapters`, `v3-cli`, `v3-benchmark`, `e2e-agents`, `e2e-lifecycle`, `cli`, `dashboard`, `windows-wine` (skip-gated), `tokenrouter-live` (skip-gated).
- **v4 prompts/playbooks/catalog** (`tests/v4-prompts.test.ts`): 17 distinct/versioned role prompts + deterministic dynamic composer sections/hashes, verifier/retester/chain/impact independence boundaries, user prompt/facade mapping, 26 playbooks with all 17 required sections and related links, dynamic recommendation, 14 specialists and v4 tool catalog roles.
- **v4 lifecycle & API separation** (`tests/v4-lifecycle.test.ts`): happy-path promotion after verified fresh evidence + automatic pre-promotion retest + 100/100 quality gate; rejections for unverified, missing/fixed/inconclusive/failed auto-retest, missing negative control/impact/security relevance, weak hygiene, out-of-scope, policy-excluded host/category, partial/unverified policy, narrow policy included assets, same-task duplicate, incomplete report, CVSS inconsistency, missing evidence hashes; API main findings only promoted, candidate queue/lifecycle/counts/task candidates/report JSON promoted-only.
- **v4 policy & Chat** (`tests/v4-chat-policy.test.ts`): policy parser/structure/target authorization/exclusion override/Safe Fetch private refusal/injected-fetch discovery ignoring injected unrelated `evil.example` + ScopeEngine enforcement; Chat E2E no-auth ask → manual authorization → verified manual policy/project/guided task → promoted findings → prompt versions → automatic impact not_demonstrated severity unchanged → status → retest → chain check remains proposed/not fabricated on finished task → memory isolation/delete → steer/pause/resume; manual policy API + gateway scopeForTask exclusion.
- **v4 planner/chain/impact** (`tests/v4-planner-chains-impact.test.ts`): planner tool seed idempotency/frontier/specialist inference/update/graph/collab/validator triage/role restrictions/multi-playbook load; autonomous task dispatch bounded ≤2 with specialist prompt trace; chain engine proposals only related promoted findings, verified/rejected only with fresh chain-analyst session traffic, single-shot, no severity inflation; impact demonstrated/not_demonstrated fresh evidence and advisory severity; automatic post-promotion chain stage E2E with extra CSRF finding.
- **v4 platform/model routing** (`tests/v4-platform.test.ts`): 8 agent role configs, settings validation, verifier/assessment fallbacks, planner/validator/chain/impact/reporter routing, per-role mock model selection, runs ledger cost basis/estimated cost cross-check, system health v4 counts, prompt usage.
- **v4 CLI** (`tests/v4-cli.test.ts`): daemon start, provider, policy add/list/show/update/delete, chat new/send (no-auth ask → manual auth task → completion)/show/list, findings promoted-only/include-candidates, candidates queue/show lifecycle, prompts roles/history/detail, exploration show/seed, chains graph/propose/list, impacts list/show, tasks steer + cancel, benchmark JSON/text view.
- **v4 benchmark** (`tests/v4-benchmark.test.ts`): validates 36/18 deterministic engine, all lifecycle/chain/impact/policy/adversarial/mock/live honesty assertions and confidence intervals.
- **Dashboard** (`tests/dashboard.test.ts`): v1/v2/v3 flows updated for 14 specialists/26 playbooks/version 4.0.0 plus new v4 flow: Chat workspace no-auth ask → manual authorization → linked task completion → promoted count → status button; candidates queue + inspect modal; chains inspect; impacts inspect; manual policy create/delete; prompts catalogue/history/rendered prompt; benchmarks page separated datasets; promoted-only Findings list; task v4 tabs (Candidates/Exploration/Chains/Impacts/Prompts/Coverage dimensions); steer active task.

## v4 benchmark truthfulness notes

Deterministic engine and lifecycle assurance make **zero LLM calls**; their rates are deterministic properties of controlled synthetic labs and gates, not live model intelligence. Scripted mock-LLM metrics validate orchestration/cost/evidence/lifecycle plumbing only. Live LLM end-to-end was not executed without `TOKENROUTER_API_KEY`; no live accuracy/cost/latency is claimed. Wilson 95% intervals (e.g. 18/18 → 0.824–1.000) and limitations are in [BENCHMARK_V4.md](BENCHMARK_V4.md).

## Known gaps

- Live TokenRouter probe/assessment not run (no environment key). Optional test ready: `TOKENROUTER_API_KEY=... node --test --test-concurrency=1 dist/tests/tokenrouter-live.test.js`.
- Windows/Wine runtime not rerun here (Wine/win32 Node absent); workflow/CI example updated for v4.
- Hosted CI not executed / workflow push subject to GitHub `workflow` token scope.
- External security binaries (nuclei, nmap, etc.) remain optional/mock-tested.

## Reproducibility

```bash
npm run typecheck
npm run build
node --test --test-concurrency=1 dist/tests/*.test.js
DRIFT_SCREENSHOT_DIR=docs/screenshots node --test --test-concurrency=1 dist/tests/dashboard.test.js
node scripts/benchmark-v4.mjs --repeats 3 --out docs/BENCHMARK_V4.json
# optional live provider probe (never commit the key):
TOKENROUTER_API_KEY=sk-... node --test --test-concurrency=1 dist/tests/tokenrouter-live.test.js
```
