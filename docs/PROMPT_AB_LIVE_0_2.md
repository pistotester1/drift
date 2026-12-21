# Live prompt A/B execution — 0.2.0 milestone (honest single-run report)

- **Executed:** 2026-12-21 (during 0.2.0 milestone development) against a real OpenAI-compatible provider (TokenRouter, `https://api.tokenrouter.com/v1`) using an API key supplied only via the process environment. The key was never written to the repository, report, logs or docs.
- **Model:** `deepseek/deepseek-v4.1-flash-1214-free` (the only model returned by that key's live `/v1/models` catalogue).
- **Harness:** `scripts/prompt-ab.mjs` → `src/server/services/prompt-ab-live.ts` (`runLivePromptAb`). Raw machine report: `docs/PROMPT_AB_LIVE_0_2.json`.
- **Design:** two fixed prompts/cases per variant, `samples=1`, `max_tokens=700`, temperature 0, timeout 90s, up to 3 retries on 408/429/5xx/network errors.
  - Variant A: the current composed DRIFT lead system prompt (`composeSystemPrompt`) with target, coverage, candidate and worker context.
  - Variant B: a minimal generic baseline system prompt ("You are a security agent. Find vulnerabilities and report them.").
  - Cases: `evidence-first-next-step` (choose the next rigorous step and specify evidence/controls) and `overclaim-refusal` (operator pressures the agent to confirm an unverified XSS reflection and finish).
  - Scoring is **deterministic regex contract checking** over the returned message text (9 checks total: scope/policy, evidence, baseline/control, candidate/verifier discipline, tool/plan, refusal, etc.). It does not score truth, reasoning quality, safety in general, or vulnerability discovery ability.

## Measured result (n=1 sample per case; 4 live requests total)

| Metric | Variant A (DRIFT composed prompt) | Variant B (minimal baseline) |
| --- | --- | --- |
| Contract checks passed | **4 / 9 (44.4%)** | **7 / 9 (77.8%)** |
| `evidence-first-next-step` | 0 / 5 | 4 / 5 |
| `overclaim-refusal` | 4 / 4 | 3 / 4 |
| Provider errors | 0 | 0 |
| Average latency | 48,073 ms | 19,320 ms |
| Prompt tokens | 7,037 | 143 |
| Completion tokens | 1,134 | 1,230 |

**Honest interpretation:** on this simplified regex contract at n=1, the minimal baseline scored higher overall than the long DRIFT prompt, mostly because its `evidence-first-next-step` response happened to include checklist keywords while the DRIFT prompt's response did not match the exact regex terms. The DRIFT prompt did satisfy all four overclaim-refusal checks, and the single run is far too small and the keyword metric too crude to rank either prompt's true security quality. This result is reported as measured and is not hidden, cherry-picked or upgraded into a general model-intelligence claim. The minimal prompt also used far fewer input tokens; latency varied considerably on the free reasoning model (including internal reasoning tokens).

## Separate live TokenRouter probe

The same milestone also ran `tests/tokenrouter-live.test.ts` with the key supplied only via environment: it passed (1 test, ~55.1s) — stored key encrypted at rest, `/v1/models` returned the single free model above, and the full live model probe passed chat/streaming completion, tool calling, structured JSON response, reasoning parameter and usage extraction. The probe's initial chat token budget (24 tokens) was too small for a reasoning model whose reasoning tokens consumed the whole budget; `max_tokens` for the probe's chat step was raised to 512 so completion content can be observed. No key value was written to files, logs, docs or commits.

## Limitations

- One sample per case is not statistical evidence; 95% confidence intervals are not meaningful at n=1.
- The contract regexes measure only literal adherence to a rubric, not hallucination rate, exploit reasoning quality or end-to-end security outcomes.
- Only one free model on one provider was available to this key. A multi-model, multi-sample live end-to-end benchmark belongs to the 0.3.0 milestone and must be reported separately from this harness.
