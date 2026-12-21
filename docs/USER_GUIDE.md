# DRIFT v4 — User Guide

DRIFT is a local-first, authorization-gated security research platform. The dashboard, CLI and REPL are clients of the same REST API/SQLite database/SSE event stream. Start the server with `drift start` (default `http://127.0.0.1:4310`) or use `drift <command>`; loopback dashboard sessions authenticate automatically and the CLI reads `<dataDir>/api-token`. See [CLI.md](CLI.md) for full CLI reference and [API.md](API.md) for REST endpoints.

> **Authorization first.** Test only systems you own or are explicitly authorized to test. Every task requires an authorization attestation; scope and structured policy are enforced server-side; state-changing actions require approval unless pre-approved; reports are generated locally and never submitted.

## 1. Core finding lifecycle (v4)

1. **Candidate saved:** assessment lead/specialist saves a finding with machine-verifiable evidence (traffic/artifact IDs, hashes) and structured fields. Candidates do **not** appear in the main Findings list, reports or SARIF.
2. **Independent verification:** a fresh verifier Pi session bound to the finding reproduces or falsifies it with fresh evidence captured in its own session/run. Confirmed requires negative control, impact assessment, security relevance, reproduction and medium/high confidence.
3. **Mandatory automatic pre-promotion retest:** a fresh retester Pi session re-runs the reported behavior with fresh evidence. Only `still_present` advances; `fixed`, `partial`, `inconclusive` or failure stops promotion.
4. **Deterministic quality gate:** checks verification fields, machine evidence + hashes, fresh retest evidence, scope eligibility, policy eligibility (status, included/excluded assets, categories), duplicate freedom, report completeness, concrete impact (hygiene rejected), recognized category, confidence and CWE/CVSS consistency.
5. **Promoted:** only findings passing all checks are promoted into **Findings**, counts, reports and impact/chain inputs. Rejected/potential/inconclusive/falsified/duplicate/policy-ineligible items remain in the internal **Candidate verification queue** with full lifecycle events/quality-gate reasons/retest records.

## 2. Dashboard tour

- **Overview / Projects / Tasks / Findings / Reports / Approvals / Assets / Knowledge / Agents / Tools & skills / Integrations / Providers / System health / Settings / Audit** — existing Carbon & Signal workspaces preserved.
- **Chat workspace (`/chat`)** — conversational Chat-to-Hunt with persistent history/context, policy discovery/authorization flow, linked task status, quick controls (Status/Pause/Continue/Stop/Cancel) and composer. Sending in a new chat auto-creates a conversation.
- **Candidates (`/candidates`)** — internal verification queue with stage/lifecycle counts, policy/gate indicators, filters and Inspect modal (quality-gate checks, auto-retests, lifecycle timeline, chains/impacts).
- **Chains (`/chains`)** — proposed/verified/rejected chains from promoted findings; click to inspect hypothesis, prerequisites, components, test sequence, verification reasoning/evidence. Propose button derives hypotheses from a selected task's promoted findings.
- **Impact (`/impacts`)** — controlled impact/escalation assessments; click to inspect hypothesis, suggested steps, demonstrated impact, reasoning, limitations, evidence. Severity guidance is advisory; finding severity is not auto-mutated.
- **Policies & scope (`/policies`)** — create manual authoritative policy, passively discover public official policy, inspect parsed rules/citations/raw text, verify/partial/unverify/delete.
- **Prompts (`/prompts`)** — core version, 17 role prompt catalogue, inspect role definition, usage stats and rendered prompt trace (click history row to view exact system/user prompt/context).
- **Benchmarks (`/benchmarks`)** — latest `docs/BENCHMARK_V4.json` with separated deterministic engine/lifecycle/scripted mock/live status, confidence intervals, scenario table and limitations.
- **Task detail v4 tabs:** Activity (with steer input for active tasks), Plan, Findings (promoted only), Traffic, Artifacts, Coverage (multi-dimensional dimensions), **Candidates**, **Exploration**, **Chains**, **Impacts**, **Prompts**, Runs & tools, Details/checkpoints, Reports.
- **Settings:** all 8 agent role model configs (assessment, verifier, retest, planner, validator, chain_analyst, impact_escalation, reporter), default autonomy (`guided`/`autonomous`), autonomous planning toggle, plus existing workflow/limits.

## 3. Chat-to-Hunt workflow

1. Open **Chat workspace** or `drift chat new`.
2. Say `Start hunting on https://staging.example.com`. DRIFT passively checks public `security.txt`/policy/program pages via safe public-only fetch. It does not infer authorization from DNS/public accessibility; without a verified policy covering the target it asks for explicit scope/authorization and creates **no** task.
3. Reply with scope/authorization, e.g. `Target https://staging.example.com. Scope includes https://staging.example.com. This is my authorized lab; out of scope: none. Allow state changes: yes.` Add `guided mode` to request guided autonomy (Chat hunts default to autonomous). Add/scoped assets can be separated with commas; exclusions override scope.
4. DRIFT parses a structured manual policy, creates a project + authorized task carrying policy/scope/approval mode, and starts the pipeline (lead → planner seed → optional bounded specialist dispatch → verification → auto-retest/quality gate → chain/impact stages → report).
5. Chat controls/commands: `Status`, `Focus more on API authorization and tenant isolation` (steer + priority exploration node), `Pause`, `Continue where you stopped`, `Stop this assessment`, `Cancel this assessment`, `Restart`, `Retest finding fnd_…`, `Check whether findings fnd_… and fnd_… can be chained`. Conversation memory/context is isolated per conversation; deleting a conversation cascades its messages.
6. Inspect linked task/policy/context in the Chat context panel or **Policies & scope**. Manual policy is authoritative; discovered policy status/citations/rules should be reviewed before relying on it.

## 4. Policies & scope

- **Manual policy** (`Policies & scope → Manual policy`, `POST /api/policies {mode:'manual'}`, `drift policies add`): provide explicit included/out-of-scope assets, allowed/not-accepted categories, rate/auth/reporting requirements, restrictions and safe harbor. Explicit scope lines mark the policy verified.
- **Passive discovery** (`Discover policy`, `POST /api/policies {mode:'discover'}`, `drift policies discover`): safely checks `/.well-known/security.txt`, `/security.txt`, linked policy pages and bounded public program pages. Private/loopback targets are refused; unrelated domains injected by target content are ignored; discovery never authorizes active testing unless the target is included in verified rules.
- Exclusions override task scope in `ScopeEngine`; the quality gate rejects findings outside included assets, on excluded assets or in disallowed categories. Update status (`verified`/`partial`/`unverified`) after operator review where needed.

## 5. Chains, impact & escalation

- **Chains** are proposed only from independently verified promoted findings on the same engagement. They remain `proposed` until a fresh chain-analyst session executes the full sequence with fresh evidence and submits `verified` (requires combined impact >=15 chars, medium/high confidence, reasoning and fresh evidence IDs), `rejected` or `inconclusive`; verdicts are single-shot. Unrelated chains are rejected honestly; verified chains never alter component finding severity.
- **Impact assessments** are proposed for promoted findings. The impact-escalation specialist tests only controlled authorized escalation paths (approval policy applies to state-changing steps), submits `demonstrated` only with fresh evidence + demonstrated impact, otherwise `not_demonstrated`/`inconclusive`/`blocked` with limitations. Additional severity is advisory; finding severity is never automatically inflated.

## 6. Prompts, playbooks & specialists

- **17 versioned role prompts** compose with the global core prompt plus engagement context; every rendered prompt is hashed, versioned and persisted (`prompt_versions`) and shown in Task → Prompts and the Prompts page.
- **14 specialists:** planner, recon, web, api, auth, authz, business-logic, injection, browser, validator, chain-analyst, impact-escalation, review, reporter.
- **26 structured playbooks** cover web/API/auth/authz/business logic/injection/browser/chains/impact/reporting/technology stacks, each with complete methodology sections and related links; `drift_skill` supports list/get/load (multiple names)/recommend; Tools & skills page browses/reads them and links related playbooks.

## 7. Models, cost & reliability

- Configure per-role provider/model/thinking in Settings or `drift settings set --planner-provider ...`; unconfigured high-stakes roles (validator/chain_analyst/impact_escalation) fall back to verifier→assessment; planner/retest/reporter fall back to assessment. Assessment/verifier/retest explicit task overrides still apply.
- Runs ledger records per-role model/tokens/cost/costBasis; system health exposes v4 queue counts. `drift benchmark` / `/api/benchmark` / Benchmarks page summarize measured results honestly.

## 8. CLI quick reference

See [CLI.md](CLI.md) for all commands. Common v4 commands:

```bash
drift chat new --title "Acme hunt"
drift chat send <cnv_id> "Start hunting on https://staging.example.com"
drift chat send <cnv_id> "Status"
drift policies add --target app.example.com --text "In scope: app.example.com"
drift candidates list --task <tsk_id>
drift candidates show <fnd_id>
drift prompts list && drift prompts history --task <tsk_id>
drift exploration show <tsk_id>
drift chains list --task <tsk_id> && drift impacts list --task <tsk_id>
drift tasks steer <tsk_id> "Focus more on API authorization"
drift benchmark
```

## 9. Honest limitations

- Live TokenRouter/LLM end-to-end benchmark requires a provider key in the environment (`TOKENROUTER_API_KEY`); no live metrics are claimed when absent.
- Benchmarks use synthetic authorized local labs; deterministic engine/lifecycle perfection is not a live-model accuracy claim. See [BENCHMARK_V4.md](BENCHMARK_V4.md), [AUDIT_V4.md](AUDIT_V4.md), [SECURITY.md](SECURITY.md) and [TEST_REPORT.md](TEST_REPORT.md).
