# Injection Testing Playbook

## Purpose
Coordinate baseline/control testing across injection classes while avoiding noisy/false-positive or destructive probes.
## When to use
Parameters, headers, JSON/form fields, uploads, XML, templates, URL fetchers, command-backed features.
## Required knowledge
SQL/NoSQL, template engines, shell metacharacters, XML entities, SSRF networking, path traversal, encoding/parser differentials.
## Reconnaissance requirements
Identify inputs, content types, error behavior, tech stack, file/URL/template sinks.
## Preconditions
Scope/policy authorized; approvals for state changes; harmless proof only; no bulk extraction/DoS/destructive writes.
## Testing methodology
1. Choose minimal payload family for the suspected parser/sink; load specific playbook(s).
2. Capture stable baseline/negative control.
3. Use differential/error/boolean/marker/callback proofs; repeat to exclude noise.
4. Escalate only to safe impact evidence (error signature, boolean divergence, arithmetic eval, quote-split echo marker, file signature, loopback callback); never weaponized payloads.
5. Record negative results/dedup root causes.
## Test cases
SQLi, NoSQLi, XSS, SSTI, command injection, XXE, SSRF, path traversal/LFI. Use drift_test scans and custom paired requests.
## Positive controls
Benign input returns stable expected response; authorized feature works.
## Negative controls
Encoded/escaped input, parameterized query, WAF generic error, reflected payload without execution, allowlisted URL/no callback, benign file.
## Evidence requirements
Baseline + attack Traffic-ID and exact marker/error/control excerpts; repeat stability.
## Common false positives
Generic 500s, reflection of marker, scanner output only, client-side templates, expected file/404, random timing noise.
## Impact assessment
Data/action/command/file/server-side access proven with minimal evidence; state actual scope and preconditions.
## Validation requirements
Verifier independently reproduces with fresh evidence and negative controls; blind classes need callback/timing controls.
## Retesting methodology
Repeat exact payload/control with fresh evidence; fixed requires parser/validation mitigation; partial for alternate syntax/input.
## Relevant tools
drift_test (xss/sqli/nosqli/ssti/command/traversal/ssrf/diff), drift_http, drift_browser, drift_coverage.
## Related playbooks
xss, sql-nosql-injection, ssti-command-injection, xxe-ssrf, file-upload-traversal-lfi, verification.
## Completion criteria
Injection sinks tested with stable controls and harm-minimized proof; false positives recorded; remaining blockers explicit.
