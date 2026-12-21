# File Upload, Traversal & LFI/RFI Playbook

## Purpose
Test upload validation, path traversal/LFI/RFI and dangerous file handling with non-destructive proof.
## When to use
Upload avatars/documents/imports, download/file viewers, template/PDF/log/preview endpoints, archive extraction.
## Required knowledge
Multipart parsing, MIME/extension/magic-byte checks, storage paths, traversal encodings, include wrappers, server config.
## Reconnaissance requirements
Map upload endpoints/auth, download/file parameters, error messages, file storage exposure, static directories.
## Preconditions
Dedicated test files/accounts; approval for uploads; never upload webshells/malware or overwrite critical files; avoid disk exhaustion.
## Testing methodology
1. Upload safe benign files and observe storage/response/URL/rendering.
2. Test extension/MIME/content mismatch, double extensions, null-byte/trailing dot/unicode, filename path control, SVG/HTML/script content and stored XSS.
3. For traversal/LFI use baseline file and `../`/encoded/absolute variants; detect known file signatures or error differences; stop at minimal file read proof.
4. For RFI only test in-scope URLs/callbacks with policy permission; no remote code execution payloads.
## Test cases
- Safe `.txt`/`.png` upload; disguised `.php.jpg`/`.svg` with harmless script marker; filename `../../test`.
- Download `file=readme.txt` vs `../../../../etc/passwd`, encoded variants, wrapper/null byte.
## Positive controls
Benign allowed file uploads/downloads/renders correctly.
## Negative controls
Uploaded file renamed/served inert, MIME validated, traversal blocked/404, file content not returned, sanitized SVG.
## Evidence requirements
Upload request/response Traffic-ID, artifact/storage URL if accessible, download attack response showing sensitive signature/content.
## Common false positives
Client-side extension checks only but server safe; static 404; file path leaked in error without content; benign public files mistaken as sensitive.
## Impact assessment
Arbitrary file read/write/execution, stored XSS via upload, sensitive file exposure, disk filling; state demonstrated consequence.
## Validation requirements
Verifier reproduces with fresh benign payload/file and control; never uses destructive content.
## Retesting methodology
Retest upload/server handling and file read with fresh evidence; fixed if validation/containment effective; partial if another type/path remains.
## Relevant tools
drift_http, drift_browser, drift_test (path_traversal), drift_coverage.
## Related playbooks
xxe-ssrf, xss, web-testing, verification.
## Completion criteria
Upload/download surfaces tested with safe files and proof; blocked/dangerous cases documented without harm.
