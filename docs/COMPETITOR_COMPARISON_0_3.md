# Competitor comparison harness (0.3.0) — honest status

This milestone provides a reproducible harness (`tests/helpers/competitor-0_3.ts`, executed by `scripts/benchmark-0_3.mjs --competitors`) for comparing DRIFT against external autonomous security tools without inventing scores.

## Protocol

- **Common target requirement:** the same authorized local target (OWASP Juice Shop or deterministic benchmark lab), identical scope, test identities, time/request budget and raw artifact retention.
- **Metric definitions:** precision, recall, false-positive rate, evidence/verification validity, runtime/request/token cost and reproducibility.
- **Fairness requirements:** identical target state/scope, same budgets and accounts, raw output validation with a reviewed parser, and explicit null/unavailable status for any missing score.
- **No fabricated metrics:** `metrics` and `reportedFindings` stay `null` unless a validated common run and parser are configured; availability of a container/CLI is never treated as comparative performance.

## Executed result in this environment (2026-12-21, 0.3.0 benchmark run)

| Competitor | Availability probe | Probe result | Scan executed | Scores reported |
| --- | --- | --- | --- | --- |
| ARTEX (`ghcr.io/baarai/artex:0.7.2`) | `docker run --rm ghcr.io/baarai/artex:0.7.2 --help` | Available; CLI usage printed | No — `ARTEX_RUN_ARGV_JSON` not configured; requires provider/config and authorized scan command | None (`null`, not fabricated) |
| Strix | `strix --version` | Unavailable (`spawn strix ENOENT`; no image/binary configured) | No | None (`null`, not fabricated) |

Raw machine-readable output is in `docs/BENCHMARK_0_3.json` under `datasets.competitorComparison`. The harness supports operator-supplied commands via JSON argv environment variables `ARTEX_RUN_ARGV_JSON` / `STRIX_RUN_ARGV_JSON`; when executed, it records bounded/redacted raw output and still does not invent metrics. No ARTEX/Strix comparative score is claimed in this milestone.
