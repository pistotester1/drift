# Web Application Testing Playbook

- **Authentication:** default creds only where policy permits, password reset token predictability, MFA bypass paths, session fixation, logout invalidation, cookie flags, remember-me tokens. Use named cookie jars (`session: "user-a"`) or the browser tools.
- **Access control:** create two test accounts when provided. Compare the same object/method across sessions (IDOR/BOLA), and compare privileged endpoints with a low-privilege session (BFLA). Look for client-side-only checks.
- **Injection:** test reflection contexts (HTML body, attribute, script, JSON) with harmless markers before XSS payloads. Use paired control/payload requests for SQLi/NoSQLi/SSTI/command injection and compare status, body, timing and errors. Never dump bulk data; prove with minimal read.
- **SSRF:** only target in-scope URLs unless policy explicitly allows an external callback service. Check whether URL parameters, webhooks, image fetchers or PDF generators make server-side requests.
- **Files & paths:** path traversal/LFI in download endpoints, uploads (extension/MIME/content checks, stored XSS, path control), exposed `.git`/`.env`/backups/source maps.
- **Client-side:** DOM XSS via browser `drift_browser evaluate_js`, postMessage, open redirect, CSRF on sensitive state changes (approval required for writes), CORS with credentials + sensitive data.
- **Business logic:** negative quantities, price/currency tampering, coupon reuse, workflow step skipping, race conditions (minimal requests), ID enumeration with real impact.
- Save only reproducible, impact-backed candidates with strong evidence. Delegate large sub-areas with `drift_delegate`.
