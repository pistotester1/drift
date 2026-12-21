# Cloud-Native Storage, Serverless & CI/CD Exposure Testing

## Purpose
Detect unintended public/signed-URL data exposure, over-permissive cloud storage/serverless access and CI/CD secrets/artifacts leakage without destructive cloud actions.
## When to use
S3/GCS/Azure Blob assets, CDN buckets, signed upload/download URLs, serverless functions/API gateways, cloud metadata SSRF, GitHub Actions/CI artifacts, webhooks, package registries.
## Required knowledge
Bucket policies/ACLs/block-public-access, signed URL key/expiry/scope, path-style vs virtual-host, serverless function URLs/auth, IAM least privilege, metadata endpoints, CI artifact/secret exposure, webhook signatures.
## Reconnaissance requirements
Discover storage hostnames/domains/bucket URLs from HTML/JS/API/mobile configs, signed URLs, serverless endpoints, CI config/artifacts/webhooks; verify each asset is inside authorized scope/policy before requesting.
## Preconditions
Only cloud assets explicitly listed in authorized scope/policy; read-only controlled probes; no bucket enumeration outside scope, no credential use, no destructive writes.
## Testing methodology
1. Inventory cloud/storage/serverless/CI assets from in-scope app responses/config; associate with tenant/environment.
2. Test public listing/read and object access with harmless known keys only; inspect signed URL scope/expiry/tampering.
3. Test serverless function auth/CORS/event handling and metadata SSRF within explicit scope.
4. Inspect exposed CI artifacts/configs for secrets (redact; verify liveness only if authorized and safe; do not use real credentials).
5. Test webhook signature/replay only against authorized test receivers.
## Test cases
public bucket listing/object; signed URL cross-object/reuse; CDN cache leak; serverless unauthenticated function; metadata SSRF; CI artifact secret exposure (redacted); webhook unsigned/replay; over-permissive CORS on storage.
## Positive controls
Private objects require auth; signed URLs bound/expiring; serverless functions authn/authz; metadata blocked; CI artifacts secret-free.
## Negative controls
Anonymous access denied; tampered/expired URL rejected; metadata blocked; bucket listing disabled; only intended public assets accessible; webhook signature enforced.
## Evidence requirements
Fresh traffic for storage/serverless requests (secrets redacted), URL/headers/status/response comparison, artifact metadata/hash, scope verification and negative control.
## Common false positives
Intentionally public website assets; public bucket listing only for non-sensitive static files; signed URL broad path within single tenant test object; serverless endpoint intentionally public health check.
## Impact assessment
Unauthorized reading of sensitive objects/config/credentials, cross-tenant storage access, serverless function abuse or CI secret exposure with concrete consequence.
## Validation requirements
Verifier re-fetches exact in-scope resource/URL with fresh request/control and confirms sensitive unauthorized data/impact; excludes intentionally public assets.
## Retesting methodology
Verify bucket/signed-URL/serverless/metadata/webhook controls with fresh test object/URL and access attempts.
## Relevant tools
drift_http, drift_recon (crawl, js_analysis, dns, tls), drift_test ssrf_probe/diff, drift_assets, named sessions.
## Related playbooks
xxe-ssrf, file-handling-deep, modern-architecture-microservices, technology-stacks, authentication
## Completion criteria
In-scope cloud/storage/CI assets mapped; access/signed-URL/serverless/metadata/webhook cases tested safely with controls; unscoped assets explicitly excluded.
