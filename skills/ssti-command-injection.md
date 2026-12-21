# SSTI & Command Injection Playbook

## Purpose
Prove template expression evaluation and OS command execution with harmless arithmetic/marker proofs and strict echo controls.
## When to use
Template-rendered fields/emails/PDF/name/greeting/error pages; ping/DNS/convert/image/archive/backup parameters; diagnostics.
## Required knowledge
Template syntaxes (Jinja/Twig/Freemarker/Velocity/ERB/Handlebars/Spring), shell metacharacters, quote concatenation, reflection vs execution.
## Reconnaissance requirements
Identify render contexts, error traces, input that reaches shell/diagnostic utilities, tech stack/frameworks.
## Preconditions
State-changing requests follow approval; no destructive commands, filesystem writes, network scans or reverse shells.
## Testing methodology
1. Baseline benign input and capture output.
2. SSTI: inject arithmetic payloads in common template syntaxes; look for evaluated result absent in baseline/literal payload.
3. Command injection: use quote-split harmless echo marker so marker is contiguous only if shell evaluates quoted concatenation; compare echoed input vs command output.
4. Repeat with alternate separator/context; do not use sleep/outbound callbacks unless policy allows and needed.
## Test cases
- SSTI: `{{7*7}}`, `${7*7}`, `<%= 7*7 %>`, `#{7*7}`, nested `${{7*7}}` with randomized numbers.
- Command: `; echo dri''ftMARK; #`, `| echo ...`, `$(echo ...)`, backticks, `& echo ... &` in host/domain/filename fields.
## Positive controls
Randomized arithmetic result absent from literal payload/baseline; benign text renders unchanged.
## Negative controls
Payload echoed verbatim in response (input reflection), sanitized metacharacters, encoded payload not decoded, server error unrelated to execution.
## Evidence requirements
Baseline and attack Traffic-IDs, exact payload/output context, marker proof separate from echoed input.
## Common false positives
Reflected input containing marker; template syntax shown literally; command string included in error message; client-side template only.
## Impact assessment
Server-side code/template execution -> data access, file read, command capability; state exact harmless proof not destructive potential alone.
## Validation requirements
Verifier reproduces arithmetic/marker with fresh session and control; confirmed requires actual evaluation/execution evidence.
## Retesting methodology
Re-test equivalent context variants; fixed if syntax/metacharacters rejected/escaped and control holds; partial if alternate syntax/context still executes.
## Relevant tools
drift_test (ssti_scan/command_injection), drift_http, drift_recon (fingerprint), drift_coverage.
## Related playbooks
injection-testing, sql-nosql-injection, verification, technology-stacks.
## Completion criteria
Each template/command sink tested with harm-minimized proofs; results classified with control evidence.
