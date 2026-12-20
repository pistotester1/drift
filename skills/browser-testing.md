# Browser Testing Playbook

- Use `drift_browser action=navigate url=...` then `action=snapshot` to get title, visible text, forms, inputs/selectors, buttons and links. Selectors in snapshots are safe to reuse.
- Fill fields with `action=fill selector=... value=...`; click/submit with `action=click selector=...` (state-changing → approval unless pre-approved). Wait for UI updates with `action=wait`.
- Use named/session browser profiles for authenticated flows; cookies are managed automatically by the browser context. `action=cookies` lists metadata only, `action=storage` shows local/session storage keys.
- For single-page apps, inspect network-triggered endpoints via `drift_traffic` and JS bundles via `drift_recon action=js_analysis`.
- For XSS/DOM testing, use `action=evaluate_js` (approval-gated) to check sinks/execution safely; capture `action=screenshot` artifacts for visual evidence.
- Every browser request is scope-filtered at the network route layer; out-of-scope requests are blocked and logged. Close the browser with `action=close` when finished.
