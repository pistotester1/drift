# DRIFT 0.6.1 end-to-end multi-target agent benchmark

Generated: 2026-12-22T13:23:09.670Z · version 0.6.1 · Node v22.23.3 · Linux/local labs

> **Not model intelligence.** The driver is a deterministic scripted mock LLM (one isolated provider per target) driving real Pi agents through the real DRIFT pipeline. Every number below is computed from actual execution in this run. Live-model, full real-app benchmark and competitor scans were not executed here and are explicitly reported as not executed. Methodology: corrected candidate-level matching (origin + category + path + method + parameter) with individual blocking reasons for every false draft; historical 0.6.0 results remain preserved separately.

## Headline (separated, not a blended score)

| Metric | Result | Note |
| --- | --- | --- |
| Concurrent targets / rounds | 3 targets × 1 round(s) = 3 real agent task pipeline run(s) | All started concurrently in one platform using separate per-target projects for context isolation |
| Tasks completed | 3/3 | Assessment → verifier → automatic retest → quality gate → post-verification stages → report |
| Expected ground-truth vulnerabilities | 3 | alpha: XSS+BOLA; beta: safe control (0); gamma: blind OAST SSRF |
| Promoted reportable findings | 3 (TP 3, FP 0, FN 0) | Promoted-only after independent verification + auto-retest + quality gate |
| Promoted precision / recall | 1 / 1 | Wilson 95% CIs in JSON; finite scripted sample |
| Candidate drafts by scripted driver | 5 (2 false-positive drafts, 2 blocked; draft precision 0.6) | Safe-control agent intentionally drafts false candidates; platform must block promotion |
| OAST receipts ledger-verified | 3/3 | Signed HMAC receipts cross-checked against persisted interaction ledger |
| Multi-target isolation checks | PASS | Per-task findings/traffic/artifacts/OAST ownership, endpoint origin, provider routing, main API promoted-only |
| Live LLM / full real-app / competitor scans | Not executed | Explicit null/unavailable statuses; no fabricated metrics |

## Per-target results

| Round | Target | Kind | Status | Drafts | Promoted (TP/FP/FN) | OAST receipts (verified/total) | OAST proof bound (verifier/retest) | Isolation | Mock requests |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| 1 | alpha — Vulnerable web application (reflected XSS + BOLA) | vulnerable-web | completed | 2 | 2 (2/0/0) | 0/0 | no/no | PASS | 57 (assessment, validator, verifier, retest, impact_escalation) |
| 1 | beta — Safe control application (encoded output + ownership enforced) | safe-control | completed | 2 | 0 (0/0/0) | 0/0 | no/no | PASS | 37 (assessment, validator, verifier, retest) |
| 1 | gamma — Blind OAST SSRF target (out-of-band callback only) | blind-oast-ssrf | completed | 1 | 1 (1/0/0) | 3/3 | yes/yes | PASS | 29 (assessment, validator, verifier, retest, impact_escalation) |

## What each target exercises

- **alpha (vulnerable web):** real reflected XSS on `/search` + unauthenticated BOLA on `/api/users/2`; scripted driver saves candidate findings, verifier reproduces with fresh traffic, automatic retest still_present, quality gate promotes, chain/impact/declaration stages run and report completes.
- **beta (safe control):** encoded `/search` with CSP + ownership-enforced `/api/users/2`; scripted driver deliberately drafts two false candidates with traffic evidence; independent verification/retest/quality gate must prevent both from being promoted. Zero promoted false positives is the measured property.
- **gamma (blind OAST SSRF):** `/api/blind-fetch` performs a server-side fetch but returns no fetched body/marker in-band; assessment, verifier and automatic retester each allocate a unique OAST token, inject it with a clean baseline control, persist collaborator interactions, mint signed receipt artifacts and attach fresh traffic + receipt artifact evidence. Promotion requires ledger-verified OAST receipts at verification and retest.

## Honest limitations

- The driver is a deterministic scripted mock LLM, not a real model. Numbers measure platform pipeline mechanics, evidence/gate integrity, OAST handling and isolation, not model intelligence or general security reasoning.
- Targets are bundled synthetic local labs. The vulnerable target intentionally offers known XSS/BOLA paths, the safe control offers encoded/forbidden equivalents, and the OAST target returns no in-band callback marker; this is not a third-party or production benchmark.
- The safe control scripted agent intentionally drafts two false candidates that the platform must block from promotion; scripted-driver draft precision (0.6) is reported separately from promoted-finding precision and demonstrates quality-gate/retest discipline rather than model accuracy.
- Small-n Wilson intervals are wide; results are limited to the executed rounds/targets and should not be generalized.
- Live model end-to-end runs, real-app full precision/recall, and ARTEX/Strix comparable competitor scans were NOT executed for this run and are reported honestly as not executed; historical artifacts are separate.
- Concurrent execution verifies task/provider/target isolation across three local targets in one process; it does not establish multi-tenant production isolation or adversarial model behavior.

## Reproduce

```bash
npm run build:server
node scripts/benchmark-0_6.mjs --rounds 1 --out docs/BENCHMARK_0_6_1.json
```
