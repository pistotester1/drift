# XXE & SSRF Playbook

## Purpose
Prove XML external entity processing and server-side request forgery with controlled, in-scope callbacks and impact.
## When to use
XML/SOAP/SVG/DOCX/XLSX uploads and parsers; URL/webhook/image/PDF/import/proxy/fetch parameters; API integrations.
## Required knowledge
XML DTD/entity behavior, parser settings, SSRF network protocols/metadata/redirects/DNS rebinding, allowlists, cloud metadata.
## Reconnaissance requirements
Locate XML consumers, file uploads, URL-fetching features, callback receivers, parser error behavior.
## Preconditions
Callback URLs must be authorized/in-scope or DRIFT loopback listener; block cloud metadata/private targets unless explicit scope covers them; state-changing actions approved.
## Testing methodology
1. Baseline valid XML/URL request.
2. XXE: test harmless external entity referencing an in-scope callback URL or local known file signature where policy permits; inspect parser errors/response content.
3. SSRF: inject unique loopback callback URL; observe actual callback interaction from target server; vary URL forms/redirects only within scope/policy.
4. Demonstrate sensitive impact (internal service access, metadata/credentials, local file content); avoid uncontrolled scans.
## Test cases
- XXE: `<!DOCTYPE foo [<!ENTITY xxe SYSTEM "http://callback/xxe">]>` in body/upload; SVG/DOCX XML parts; error-based parser behavior.
- SSRF: `http://127.0.0.1:<listener>/token`, decimal/IPv6/redirect forms only if allowed, URL parser to internal allowlisted path.
## Positive controls
Callback listener receives interaction from target server (not from tester); file signature/content from DTD entity appears.
## Negative controls
No callback hit with benign URL/disabled external entities, XML parsed without entity expansion, URL rejected by allowlist, callback from tester browser only.
## Evidence requirements
Attack Traffic-ID, callback hit record/loopback listener log artifact, response showing entity/file; baseline.
## Common false positives
Client-side fetch only; callback caused by tester image prefetch; DNS-only resolution from our machine; allowlisted URL that does not reach internal target.
## Impact assessment
Server-side network access to internal services/metadata, local file disclosure, request forgery action; state demonstrated resource/response.
## Validation requirements
Verifier uses fresh loopback/callback target and fresh evidence; SSRF confirmed requires actual server-side interaction/impact; XXE requires entity/file evidence.
## Retesting methodology
Re-run fresh callback/file test and control; fixed when external entities disabled and fetch allowlist blocks proof; partial for limited parser/protocol bypass.
## Relevant tools
drift_test (ssrf_probe), drift_http, drift_recon, drift_browser, drift_coverage.
## Related playbooks
injection-testing, file-upload-traversal-lfi, api-testing, verification.
## Completion criteria
Each XML/fetch sink tested with controlled callback/file proof or documented blocker; no stray out-of-scope requests.
