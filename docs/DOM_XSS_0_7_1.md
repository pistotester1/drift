# DRIFT 0.7.1 — Automated DOM-based XSS deterministic class

Date: 2026-12-22 · Product version **0.7.1** (controlled pre-1.0) · Database schema **v9** (no schema change in 0.7.1)

## 1. What changed

- Added first-class `drift_test action=dom_xss_scan` (`src/server/hunting/engine.ts`) backed by a new `BrowserManager.domXssProbe()` method (`src/server/tools/browser.ts`) running in the existing Playwright/Chromium integration and scope-enforced browser session.
- Added dedicated `analyzeDomXss()` proof contract and `dom_xss_execution` trusted browser artifact (`drift.browser.dom_xss_result/v1`).
- Added `dom_xss` to finding categories, lifecycle CWE mapping, capability/coverage mappings, planner routing to web/browser specialists, gateway action lists/approval gating and specialist role playbooks.
- Tests live in `tests/dom-xss-0_7_1.test.ts`.

## 2. `dom_xss_scan` action behavior

Arguments: `url` (required, absolute http/https in scope), `parameter`/`query_param`/`source_param` (query/referrer parameter name, default `q`), `fragment_param` (optional fragment parameter prefix; otherwise raw encoded fragment), `local_storage_key`/`storage_key` (optional; otherwise discovered keys from page HTML/storage, default `drift_dom_xss`), `sources` (subset of `query`, `fragment`, `postMessage`, `localStorage`, `referrer`; default all five), `timeout_ms` (clamped 1000–20000, default 6000).

- The probe generates a unique per-run marker `driftdomxss<12 hex>` (or accepts an explicit marker parameter; analyzer requires `driftdomxss` + >=6 hex chars and length >=12) and verifies the baseline navigation with no injected payload is clean (zero marker events).
- Hooks Playwright `dialog`, `console` and `request` events and records only events whose text/URL/post body contains the unique marker. It dismisses dialogs to avoid hangs.
- Injects controlled payload variants (`html` and `js` forms containing `alert(marker)`, `console.log(marker)` and `fetch('/__drift_dom_cb?m=marker')`) through the selected sources:
  - query string parameter;
  - URL fragment (URL-encoded, fresh navigation via `about:blank` to ensure hash navigation executes);
  - `postMessage` (posts and also dispatches a `MessageEvent`);
  - `localStorage` (writes payload to requested/discovered keys and reloads);
  - `document.referrer` (navigates with a same-origin referrer carrying the marker payload).
- Captures execution as structured events (`source`, `payloadKind`, `event`: `dialog|console|network`, `detail`, `timestamp`), bounded to 30 unique events, and persists a hash-bound artifact of kind `dom_xss_execution` / schema `drift.browser.dom_xss_result/v1` containing marker, URL, executions, clean baseline count and sources tested. Same-origin network requests containing the marker are also linked as traffic IDs when present in the session's captured traffic.

## 3. Proof contract — `analyzeDomXss()`

Passes **only** when a trusted browser artifact with schema `drift.browser.dom_xss_result/v1` exists and:

- marker is unique/valid (`driftdomxss` + >=6 hex chars, length >=12);
- baseline control was clean (`baseline.markerEvents === 0`);
- at least one browser-captured execution event of type `dialog`, `console` or `network` contains the unique marker;
- if `network` events are used and traffic rows are supplied, a matching traffic row contains the marker (URL/request/response body), preventing fabricated network proof without captured traffic.

Rejected:

- Static source/sink classification, response reflection or HTML/JS text mentioning `innerHTML`/`document.write` without browser-captured execution.
- Artifacts with ordinary/non-unique markers, dirty baseline, executions without the marker, empty executions, or unsupported event types.
- Network execution artifacts lacking matching captured traffic when traffic evidence is required; malformed/unsigned-looking JSON without the browser schema.
- Stale/replayed assessment artifact used by verifier (deterministic `evidence_provenance` fails; only fresh role/session-owned artifacts contribute class-specific proof).

## 4. Safety boundaries and limitations

- Browser sessions are scope-enforced by the existing DRIFT browser/egress proxy; only the requested target is navigated and the action runs under the same authorized task context and approval policy (state-changing test gate applies when configured).
- Payloads are benign marker-only probes (`alert`/`console.log`/same-origin `fetch`); no credential theft, persistence beyond the ephemeral test profile or destructive actions are performed. Verifier profiles are wiped after verification.
- The action proves execution in the headless Chromium session only; it does not claim victim-browser exploitation or external callback receipt. Network callbacks are same-origin page requests; no external callback receiver is used.
- Sink/source discovery is heuristic across the supported sources and payload forms; custom event channels, DOM clobbering or framework-specific gadget chains outside the five supported sources may require manual browser-specialist testing.
- Browser tests require Chromium/Chrome installed or `DRIFT_BROWSER_PATH`; if no browser is available the action returns `inconclusive` with `browserAvailable=false` and never fabricates candidate evidence.

## 5. Tested behavior (`tests/dom-xss-0_7_1.test.ts`)

- Uses a real local HTTP lab and real Playwright Chromium (if available; honest inconclusive fallback otherwise).
- Positive vulnerable pages for query, fragment, postMessage, localStorage and referrer: action candidate, browser-captured events contain the unique marker, clean baseline, trusted artifact kind/schema, analyzer and `analyzeVulnerabilityEvidence` pass; real browser network callback traffic containing the marker is captured.
- Hardened textContent page across all sources: negative, zero executions, clean baseline, artifact/analyzer reject with explicit static-insufficient detail.
- Static-only page and fabricated static artifact (no browser execution) rejected; plain response reflection without trusted artifact rejected.
- Ambiguous/incomplete cases: non-unique marker, dirty baseline, event without marker, network proof without matching traffic row accepted only with matching row, dialog artifact accepted, malformed artifact ignored.
- Stale evidence: assessment artifact reused by verifier fails provenance and vulnerability-specific checks; fresh verifier scan uses a new marker and verifier-owned artifact and passes deterministic validation.
- **Not executed:** real third-party SPA frameworks/sites outside the local lab, external callback receivers and live LLM benchmark. Local Chromium browser execution was exercised in this environment.
