# DRIFT v4 — Implementation Audit & Hardening Record

Branch: `v4-autonomous-intelligence` (from v3/main `e4804a6`). Date: 2026-12-21.  
This is an engineering self-audit of the v4 transformation, not a third-party penetration test. It records concrete defects discovered and fixed while building v4, the evidence that each is resolved, and the limitations that remain.

## 1. Objective & architecture invariants

DRIFT v4 upgrades the assessment lifecycle and agent intelligence **without replacing** the v3 foundation: Pi RPC runtime, strict gateway/scope enforcement, signed evidence manifests, approvals, providers/TokenRouter, hunting/recon/adapters, reports, CLI/REPL/dashboard, and the Carbon & Signal visual identity are preserved. All new surfaces are additive over the same SQLite database, REST API and SSE stream.

Core v4 invariant: **only fully verified, automatically retested, quality-gated and policy-eligible findings are promoted into the main Findings list, counts and reports.** Everything else stays in internal candidate queues.

## 2. Defects found and fixed during v4 implementation

### 2.1 Lifecycle separation & duplicate semantics
- **Finding:** initial v4 draft excluded cross-task duplicate findings from promotion and left restarted tasks with zero promoted findings because duplicate prescreening treated any project-wide promoted fingerprint as blocking. Existing tests exposed `confirmedCount=0` on restarted tasks.
- **Fix:** duplicate prescreen/quality-gate blocking is scoped to duplicates within the same task; cross-task project links are recorded but do not suppress an independently verified task finding; restart continuations are explicitly linked without false duplicate blocking. Candidate queue/report/count APIs only expose promoted findings in main views.
- **Verified by:** `tests/v4-lifecycle.test.ts` (happy path + 15 negative cases + API separation), `tests/e2e-lifecycle.test.ts` (pause/restart/resume/retest/restart), `tests/unit-core.test.ts` (reports only promoted), `tests/v2-capabilities.test.ts` (SARIF promoted only), dashboard v4 test.

### 2.2 Automatic pre-promotion retest is genuinely mandatory
- **Finding:** early v4 pipeline could record an auto-retest verdict as ordinary verification history and promote without the dedicated promotion-retest record; retest verdicts other than `still_present` must block promotion.
- **Fix:** automatic retest creates a dedicated `promotion_retests` row; gateway updates only that record in auto-retest mode; quality gate requires completed `still_present` plus fresh retest evidence; `fixed`/`partial`/`inconclusive`/failed retests stop promotion; auto-retest sessions are finding-bound and single-shot.
- **Verified by:** `tests/v4-lifecycle.test.ts` (no retest / fixed / inconclusive / failed all rejected), `tests/v4-benchmark.test.ts` (18/18 still-present promoted; 1/1 fixed candidate blocked), `tests/v4-chat-policy.test.ts` (automatic stage history recorded in `promotionRetests`).

### 2.3 Policy parsing, discovery & target-content scope expansion
- **Finding:** initial parser treated "Not accepted vulnerability classes: csrf" as an *allowed* category because the `accepted` alternative matched inside `Not accepted`; overlapping in-scope/out-of-scope tokens kept the included copy; discovered policy content could introduce an unrelated domain (`evil.example`) into included assets; manual fallback stored a host:port pair that could create a malformed scope entry.
- **Fix:** parser adds a negative lookbehind for `not ` before allowed-category phrases, explicit out-of-scope overrides the same included asset, allowed categories subtract excluded categories, manual `scope includes <url>` lines parse URLs, and discovery filters included assets/wildcards to the target host/domain family while recording the ignored count. Chat scope construction skips duplicate target-host entries and parses host:port safely. Policy discovery skips external platform lookup for IP/localhost targets; safe fetch still refuses private/reserved addresses and only public-address DNS-pinned bounded requests are allowed. Manual operator policy remains authoritative; target content can never expand scope.
- **Verified by:** `tests/v4-chat-policy.test.ts` (parser unit, injected-fetch discovery with injected `evil.example`, private-fetch rejection, `ScopeEngine` policy exclusion, Chat manual policy/authorization flow), `tests/v4-benchmark.test.ts` adversarial policy case, `tests/v4-lifecycle.test.ts` policy-ineligible rejections.

### 2.4 Prompt system independence & context leakage
- **Finding:** legacy prompt tests expected a "Project memory" section; verifier/retester prompts must not receive other candidates, plan, coverage or worker reports, and dynamic project memory must exclude prior finding claims; role titles/markers differed from legacy expectations.
- **Fix:** dual core + 17 role prompt composer with explicit `independentRole` gating for verifier/retester/chain/impact; verifier/retester receive only the focused subject block plus knowledge without finding claims; chain/impact specialists receive only subject/online context; memory placeholder rendered for non-independent roles; verifier/retester identities strengthened; web specialist title aligned.
- **Verified by:** `tests/v4-prompts.test.ts` (17 roles deterministic distinct hashes, dynamic sections, independence assertions), `tests/v4-chat-policy.test.ts` & `tests/v4-planner-chains-impact.test.ts` (prompt version/context trace persisted per run), `tests/e2e-agents.test.ts`.

### 2.5 Explorer/planner/chain idempotency & list hydration
- **Finding:** `PlannerService.seed()` returned all existing nodes when 0 new nodes were created (`slice(-0)`), making orchestrator events/idempotency tests fail; `ChainEngine.propose()` keyed dedupe against the rule title instead of the composite stored title, duplicating chains on each call; `FindingRepo.list()` returns unhydrated evidence arrays, so `ChainEngine.propose()` saw zero evidence and proposed nothing until list results were hydrated; coverage-gap specialist inference always chose `auth` because the first missing class was always `authn`.
- **Fix:** planner returns the actual created-node array, selects specialist from endpoint context first, and preserves idempotent seeding; chain dedupe keys on sorted component set + rule id and hydrates promoted findings before evidence checks; chain engine no longer duplicates proposals.
- **Verified by:** `tests/v4-planner-chains-impact.test.ts` (planner seed idempotent, specialist inference, chain engine propose/reject/verify, automatic chain stage), `tests/v4-benchmark.test.ts` (chain assurance).

### 2.6 Repository patch/merge bugs
- **Finding:** `PolicyRepo.update()` and `ExplorationRepo.update()` spread partial patches containing explicit `undefined` values over current records, causing SQLite bind errors (`status` 500 on policy PATCH) or `undefined.slice` crashes on planner node updates. `ConversationRepo.messages()` referenced `rowid` in the outer query of a subselect that did not project it, causing 500 errors on every Chat message.
- **Fix:** patch merging ignores undefined keys (policies, exploration), preserving defaults; conversation message query projects `rowid AS rid` for stable newest-N ordering.
- **Verified by:** `tests/v4-chat-policy.test.ts` (Chat messages, policy PATCH), `tests/v4-planner-chains-impact.test.ts` (planner node update, collab listing).

### 2.7 Chat intent handling & UI usability
- **Finding:** an authorization reply containing "Allow state changes" was classified as a status question because the status regex matched the bare word `state`; a status query with no linked task returned the generic help text instead of a summary; the Chat workspace empty state hid the composer so users could not start a hunt from a new empty conversation.
- **Fix:** remove bare `state` from status detection; give pending authorization replies priority over status detection; allow status summaries without a linked task; render the composer and send flow in the empty Chat workspace so sending auto-creates a conversation.
- **Verified by:** `tests/v4-chat-policy.test.ts` (no-auth ask → manual authorization → linked task → status/retest/chain/steer/pause/resume/memory isolation), `tests/dashboard.test.ts` v4 flow (browser Chat UI end-to-end).

### 2.8 Quality-gate scope/policy consistency
- **Finding:** quality gate scope validation constructed `new ScopeEngine(task.scope)` without attached policy rules, and policy eligibility did not verify that the endpoint matched policy included assets when a policy was narrower than task scope.
- **Fix:** quality gate uses policy-aware `ScopeEngine`, checks policy status, excluded assets, included-asset coverage and category allow/deny lists; `toolScope` also describes policy-aware scope.
- **Verified by:** `tests/v4-lifecycle.test.ts` (excluded host/category, partial policy, narrow policy included assets), `tests/v4-chat-policy.test.ts` (gateway scopeForTask policy exclusion), `tests/v4-benchmark.test.ts`.

### 2.9 Gateway role/tool parity & chain/impact session binding
- **Finding:** new v4 tools were not registered in the Pi extension schema or tool catalog; `impact_escalation` role lacked read access to `drift_impact`; session-purpose binding needed to prevent a chain/impact session acting on a different assignment.
- **Fix:** added `drift_planner`, `drift_collab`, `drift_chain`, `drift_submit_chain`, `drift_impact`, `drift_submit_impact`, `drift_validate` schemas and catalog entries, expanded role allowlists, and bind `chain:<id>`/`impact:<id>` purposes in submit handlers. Retester/verifier/chain/impact evidence freshness is enforced by the existing `validateEvidence` session/run ownership checks.
- **Verified by:** `tests/v4-prompts.test.ts` catalog test, `tests/v4-planner-chains-impact.test.ts` gateway role restrictions/session/purpose/no-evidence rejections, `tests/v4-chat-policy.test.ts`.

### 2.10 Provider/model routing & cost accounting for new stages
- **Finding:** Settings/UI/CLI only exposed assessment/verifier/retest role models; new planner/validator/chain/impact/reporter stages needed configurable routing and fallbacks without regressing existing roles.
- **Fix:** default settings define all 8 `AGENT_ROLES`; provider resolution routes high-stakes roles (verifier/validator/chain/impact) to verifier→assessment fallback and other stages to assessment fallback when unconfigured; Settings API/CLI/UI expose all roles plus `defaultAutonomy`/`autonomousPlanning`; mock pricing/ledger test verifies per-role models and estimated cost cross-check.
- **Verified by:** `tests/v4-platform.test.ts`, `tests/v4-cli.test.ts`, benchmark scripted pipeline cost cross-check.

## 3. Test & benchmark evidence (this delivery)

- **Typecheck:** `npm run typecheck` passed (server + web).
- **Full Linux suite:** **83 tests, 81 passed, 0 failed, 2 skipped** (`tests/tokenrouter-live.test.ts` skipped because `TOKENROUTER_API_KEY` is absent; `tests/windows-wine.test.ts` skipped because Wine/win32 Node are not present in this environment). See [TEST_REPORT.md](TEST_REPORT.md).
- **New v4 suites:** `v4-prompts.test.ts`, `v4-lifecycle.test.ts`, `v4-chat-policy.test.ts`, `v4-planner-chains-impact.test.ts`, `v4-platform.test.ts`, `v4-cli.test.ts`, `v4-benchmark.test.ts`, plus v4 dashboard flow in `dashboard.test.ts` (3 E2E flows total).
- **Benchmark:** `docs/BENCHMARK_V4.{json,md}` — 36 scenarios/18 classes × 3 repeats deterministic engine (zero LLM cost), full lifecycle assurance over 18 positives + decoy + fixed-vulnerability candidate (18 promoted, 20 internal queue items, 0 unpromoted visible in main API), chain/impact/policy/prompt-injection checks, scripted mock pipeline tokens 7530/850 cost $0.0504 (estimated), live LLM **not executed** (no key; no metrics claimed). Wilson CIs and limitations are reported.
- **Dashboard:** 3 Playwright flows; new v4 pages/controls; screenshots 01–32 regenerated by the E2E suite (including new 24–32).
- **Windows/Wine:** not rerun in this environment (Wine and win32 Node binaries are absent; `which wine` empty). The Windows/Wine test was updated for v4 version/counts and remains skip-gated; previous v3 Wine run remains historical evidence only.

## 4. Known limitations & unimplemented items

- **No live TokenRouter / LLM end-to-end validation** in this pass: `TOKENROUTER_API_KEY` was not present in the environment. No key was written to files/logs/commits. `tests/tokenrouter-live.test.ts` is ready and skips cleanly; `/api/benchmark` records live LLM as not executed.
- **No hosted CI execution / workflow push if token lacks scope:** `.github/workflows/ci.yml` and `docs/ci-example.yml` are updated for v4 but GitHub rejects workflow-file pushes unless the OAuth token has `workflow` scope. Hosted Ubuntu/Windows CI was not run.
- **Benchmarks remain synthetic/local:** 18 controlled lab classes and deterministic lifecycle scenarios validate detector/controls/gate behaviour, not arbitrary real-world coverage. Mock-LLM pipeline metrics validate plumbing only. Scripted/perfect deterministic results must not be presented as live model performance.
- **Validator triage is wired but not automatically invoked as a blocking pre-verification stage in the default pipeline:** `drift_validate` and lifecycle events/collab handoff are implemented and tested; the orchestrator currently proceeds directly lead→verification (validator remains available for specialist/operator invocation and future stage policy).
- **Reporter stage** is a configured role/prompt and optional scripted stage support; default auto-report narrative remains deterministic template generation (no separate LLM reporter run launched by default).
- **Chain/impact verification is bounded to configured budgets** and does not execute destructive/persistent escalation; it reports inability honestly (`inconclusive`/`blocked`) when evidence or authorization is missing.
- **External binaries** (nuclei/nmap/etc.) remain optional/absent in this environment; adapters remain mock-tested.
- **No root-cause/writeup generation beyond existing structured findings/reports; no external platform submission by design.**
