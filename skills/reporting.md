# Security Reporting & Triage Quality Playbook

## Purpose
Ensure only verified, policy-eligible, impact-backed findings are reportable and presented accurately, clearly and without inflation.
## When to use
Quality gate review, reporter specialist work, final report generation and operator triage.
## Required knowledge
Finding lifecycle, evidence standards, CWE/CVSS/severity consistency, redaction, policy eligibility, executive/technical report structure.
## Reconnaissance requirements
Inspect promoted findings, verification/retest/chain/impact results, scope/policy, coverage and limitations; exclude candidates/potential/inconclusive/falsified/duplicates/policy-ineligible.
## Preconditions
Findings promoted through independent verification, auto-retest and quality gate; reports generated locally.
## Testing methodology
1. Verify every included finding has lifecycle promoted, fresh verification/retest evidence, consistent severity/CWE/CVSS, clear reproduction and impact.
2. Exclude weak/theoretical/missing-header/scanner-only/duplicate/out-of-scope/policy-excluded findings and bucket potential/inconclusive/falsified separately.
3. Ensure narrative doesn't invent evidence or overstate hypothetical escalation; incorporate chain/impact results only when verified.
4. Check redaction of secrets/PII and limitations section; cite evidence IDs/session provenance.
## Test cases
Finding with confirmed verification but no demonstrated impact -> quality gate rejects; duplicate -> excluded; chain verified -> separate chain section with component links; escalation demonstrated -> updated impact with limitations.
## Positive controls
All report findings trace to promoted DB records and evidence hashes.
## Negative controls
No candidate/potential/inconclusive/falsified in main findings; SARIF excludes falsified; no raw internal paths/secrets.
## Evidence requirements
Report metadata with finding IDs, lifecycle status, evidence references, verification/retest/chain/impact summaries, generated report SHA-256.
## Common false positives
Labeling pending/confirmed merged; counting duplicates twice; including hardening as vulnerability; narrative claiming exploitation not in evidence.
## Impact assessment
Executive summary severity distribution from promoted findings; accurate business/technical impact.
## Validation requirements
Reporter cannot alter technical conclusions/verdicts/evidence; ReportService deterministic generation; quality gate acts as reportability gate.
## Retesting methodology
Reports reflect latest retest state; fixed findings excluded from active findings and noted as remediated in history.
## Relevant tools
drift_list_findings (promoted/internal view), drift_get_finding, drift_traffic, drift_memory, drift_skill, drift_note.
## Related playbooks
verification, impact-escalation, chain-analysis.
## Completion criteria
Report generated with only promoted findings, verified chains/impacts, honest limitations and redacted evidence.
