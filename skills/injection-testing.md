# Injection Testing Playbook

- **Method:** baseline request → harmless marker → targeted payload → control comparison. Keep payloads minimal and non-destructive. Never run bulk dumping, time-based DoS loops or file writes outside proof-of-impact constraints.
- **XSS:** determine reflection context (HTML, attribute, JS string, DOM sink). Use unique harmless markers first. Verify execution with the browser tool (`evaluate_js` reading a DOM marker or observing dialog-free custom state) rather than relying on alert popups. Check stored flows where input is rendered later.
- **SQLi/NoSQLi:** single quote/boolean pairs, operator injection in JSON (`$ne`, `$gt`), compare status/body/timing. Prove read or auth bypass with one minimal record, not extraction dumps.
- **Command/SSTI:** arithmetic template probes (`{{7*7}}`, `${7*7}` when appropriate), error signatures, benign command output like `id`/hostname only if required to prove execution.
- **XXE/SSRF/LFI:** controlled in-scope targets only; show the server-side effect. For SSRF, prefer an in-scope callback endpoint or recorded behavior difference.
- Save exact requests/responses (Traffic-IDs), reproduction steps and remediation. If only a weak signal exists, report as potential or keep testing; do not inflate.
