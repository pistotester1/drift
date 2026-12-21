# SQL & NoSQL Injection Playbook

## Purpose
Detect real database query manipulation using paired controls, minimal data exposure and dialect-aware evidence.
## When to use
IDs, filters, sort/order, search, JSON/form/API parameters, cookies/headers feeding server queries, search/sort/query builders.
## Required knowledge
SQL dialects/errors/boolean/time logic, ORM parameterization vs raw queries, NoSQL operator syntax, WAF normalization.
## Reconnaissance requirements
Identify parameter formats, content types, ORM/DB fingerprints, error pages and object listing behavior.
## Preconditions
Legal scope/approval; avoid destructive statements/exfiltration; state-changing probes require approval.
## Testing methodology
1. Capture two stable baselines (response hash/status/length).
2. Use minimal single-quote/operator/syntax probes; compare errors, boolean true/false differential and stable false-condition.
3. For SQLi verify true/false divergence matches baseline and repeats; for NoSQL test operator objects/arrays (`$ne`, `$gt`, `$regex`) in JSON/form/query when parser accepts.
4. Stop at harmless proof (DB error signature, boolean difference, limited current-user/version read only if policy allows minimal specific data).
## Test cases
- SQLi: `'`, `"`, `' AND '1'='1` vs `' AND '1'='2`, numeric `1 AND 1=1` vs `1 AND 1=2`, ORDER BY/sort parameter, JSON body.
- NoSQL: `{"$ne":null}`, `{"$gt":""}`, `[$ne]`, duplicate keys, content-type switch JSON->form/query.
## Positive controls
False-condition payload/control returns baseline or no data; benign quote-free input works.
## Negative controls
Parameterized endpoint, WAF/generic error pages, response differences from random noise/non-deterministic data, encoded payloads not decoded.
## Evidence requirements
Baseline + true/false attack Traffic-IDs, error/differential excerpts, stable repeatability; no bulk dumps.
## Common false positives
Generic 500 errors, single request noise, reflection of payload in error, expected empty results for false condition, client-side filtering.
## Impact assessment
Authentication/data bypass, unauthorized record read/write, DB information exposure; state what data/action was actually accessed.
## Validation requirements
Verifier independently reproduces differential/error with fresh evidence and negative control; blind time-based requires careful timing/control or callback proof.
## Retesting methodology
Repeat baseline/control and covered payload forms; fixed if parameterization/allowlist blocks all tested variants, still_present if any meaningful variant reproduces.
## Relevant tools
drift_test (sqli_scan/nosqli_scan/diff), drift_http, drift_recon (api_inventory), drift_coverage.
## Related playbooks
ssti-command-injection, api-testing, injection-testing, verification.
## Completion criteria
Each DB-backed input tested with stable controls; impact proven or false-positive reason documented.
