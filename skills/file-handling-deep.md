# File Handling, Upload, Download & Storage Deep Testing

## Purpose
Find unauthorized file read/write/execute/exposure through upload, download, import/export, attachment, archive extraction and storage URL flows.
## When to use
Profile images, attachments, document/CSV/import/export, media processing, static/object storage buckets, filenames, download endpoints, avatars, templates.
## Required knowledge
Content-type/extension/magic validation, storage layout, public/private buckets, signed URL scope/expiry, filename normalization, traversal/encoding, archive extraction, image/PDF/SVG processing, parser exploits, CDN caching.
## Reconnaissance requirements
Map upload/download/import/export endpoints, allowed types/sizes, storage hosts/paths/URLs, signed URLs, CDN domains, filename reflection, parser/preview behavior and access controls.
## Preconditions
Authorized test storage bucket/path and accounts; use harmless marker files/payloads; do not upload/execute real malware or access other users’ files.
## Testing methodology
1. Baseline legitimate upload/download and inspect storage location/URLs/access/public exposure.
2. Test extension/content-type/magic mismatch, double extensions, null bytes, uppercase/unicode, polyglot/SVG/HTML, size/chunking and parser behavior.
3. Test filename/path traversal, archive extraction paths, download path/parameter manipulation and signed URL scope/expiry/reuse.
4. Test access control on private files across identities/tenants and CDN cache behavior with controlled files.
5. If code execution suspected, use a harmless command marker within lab only and confirm impact.
## Test cases
webshell via extension/magic bypass; stored XSS/SVG/HTML upload; traversal write/read; archive zip-slip; signed URL cross-object reuse; private file IDOR; delete/overwrite another user’s file; parser SSRF/XXE; temp file exposure.
## Positive controls
Legitimate file type uploads/downloads successfully; owner accesses own file; encoding/metadata preserved safely.
## Negative controls
Disallowed type rejected by server magic+policy; filename sanitized/stored outside webroot; path/archive traversal blocked; signed URL bound; private files denied to other identity/tenant.
## Evidence requirements
Fresh upload/download traffic, stored file URL/artifact (redacted), response/header differences, identity baseline vs attacker, negative control and read-back.
## Common false positives
Static files intentionally public; SVG accepted but sanitized/forced download; filename echoed but normalized server-side; upload stored on separate domain with content-disposition; expected owner access.
## Impact assessment
Unauthorized file read/write/overwrite/delete, code/template execution, stored client-side execution in origin, cross-tenant file exposure or storage takeover.
## Validation requirements
Verifier performs fresh upload/download/access with dedicated file/account, proves actual unauthorized file/execution/exposure with controls and rules out expected public assets.
## Retesting methodology
Re-upload fresh marker file through exact path and verify validation, storage isolation, access control, signed URL binding and parser handling.
## Relevant tools
drift_http, drift_browser, drift_recon (crawl, js_analysis), drift_test path_traversal/xss_scan/ssrf_probe/diff, artifacts, named sessions.
## Related playbooks
file-upload-traversal-lfi, xss, xxe-ssrf, cloud-native-storage-cicd, tenant-isolation-authz, browser-testing
## Completion criteria
Upload/download/storage/processing flows mapped; file validation/traversal/access/cache cases tested with harmless files and controls; limits and untested parsers documented.
