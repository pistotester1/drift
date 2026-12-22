# DRIFT 0.6.0 Multi-Target Agent Benchmark Methodology

## Question

Can DRIFT run multiple independent security assessment tasks simultaneously across distinct targets in one platform while preserving session/task/provider/evidence isolation, proving promoted findings against ground truth, blocking false candidate drafts through independent verification/retest/quality gates, and binding blind OAST proof to signed collaborator receipts end-to-end?

## Honest driver statement

The benchmark uses deterministic **scripted** OpenAI-compatible mock LLM servers (one isolated provider per target). They drive real Pi agent processes through the real DRIFT orchestration, gateway, scope enforcement, evidence storage, independent verifier, automatic promotion retest, quality gate, OAST collaborator, capability/incremental chain-impact engines and report finalization. This validates pipeline mechanics and proof/gate integrity—**not real LLM intelligence, real-world recall, or autonomous model behavior**.

## Targets and ground truth

Three local authorized labs are started concurrently and each task runs in a separate project (keeping project-scoped target profile/memory isolated) within one platform/DB:

1. **alpha — vulnerable web (`createLab`):** reflected XSS on `/search?q=` and unauthenticated cross-user BOLA on `/api/users/2`. Ground truth: 2 promoted vulnerabilities.
2. **beta — safe control (`createSafeControlLab`):** HTML-escaped `/search` with CSP and ownership-enforced `/api/users/2`. Ground truth: 0 vulnerabilities. The scripted standard driver still drafts both candidates with traffic evidence; independent verification/retest/deterministic quality gate must prevent either from being promoted.
3. **gamma — blind OAST SSRF (`createBlindOastLab`):** `/api/blind-fetch?url=` fetches a URL server-side but returns no fetched body/marker in-band (fetch success is invisible in-band); `/api/safe-fetch` blocks outbound fetch. The scripted `oast` profile makes assessment, verifier and automatic retester each run `drift_test action=oast_probe` with a clean baseline control, then mint a signed `drift_oast action=receipt` artifact and attach both fresh traffic and receipt artifact evidence. Ground truth: 1 promoted SSRF; verification and retest require ledger-verified OAST receipts.

## Procedures

- One `startTestServer` platform/database; three mock LLM servers with distinct API keys; three providers; three projects; three tasks started concurrently (`Promise.all`).
- Task terminal status bounded by `waitFor` (90s per task); all must reach `completed` without error.
- Ground-truth scoring uses **promoted findings only** from the main findings API and platform ledger. A promoted finding matches ground truth by category + URL pathname + target origin; unmatched promoted findings are false positives; unmatched expected entries are false negatives.
- Candidate drafts are counted separately from promoted findings. On beta, false-positive drafts and blocked drafts measure whether the verification/retest/quality-gate pipeline catches scripted over-claiming.
- OAST evidence: every `oast_receipt` artifact in each task is re-verified through `OastService.verifyReceiptArtifact` (HMAC + ledger + artifact hash + interactions). The gamma promoted finding's verification evidence artifact IDs and automatic promotion-retest evidence artifact IDs are individually ledger-verified.
- Isolation checks per task: all findings, traffic, artifacts and OAST tokens belong to that task; all finding endpoint origins match that task's target lab; runs use only that task's assigned provider; main findings API returns only promoted findings for that task; and each target's mock provider request transcripts contain no other target's lab URL.
- Metrics are separated: promoted precision/recall with Wilson 95% CIs; scripted-driver draft precision; false drafts blocked; ledger-verified OAST receipts; task/role/run summaries; honest external statuses. No blended score or 99% claim.

## Reproduce

```bash
npm run build:server
node scripts/benchmark-0_6.mjs --rounds 1 --out docs/BENCHMARK_0_6.json
```

## Limitations

- Scripted mock LLM driver is deterministic; results are **not** model intelligence.
- Targets are synthetic local labs; not third-party or production benchmarks.
- The safe control's two false drafts are intentional scripted behavior to exercise gate integrity; draft precision 0.6 is reported separately from promoted precision 1.0.
- Live LLM end-to-end runs, full real-app precision/recall benchmarks, and ARTEX/Strix comparable agent scans were not executed for 0.6.0 and are reported explicitly as not executed/null; historical 0.3/v5 artifacts remain separate.
- Small-n Wilson intervals are wide; concurrent in-process tasks do not prove multi-tenant production isolation or adversarial model resistance.
