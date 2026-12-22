# DRIFT 0.7.1 — Subdomain takeover reconnaissance class

Date: 2026-12-22 · Product version **0.7.1** (controlled pre-1.0) · Database schema **v9** (no schema change in 0.7.1)

## 1. What changed

- Added a static in-repository provider fingerprint table `src/server/tools/subdomain-fingerprints.ts` derived from the public can-i-take-over-xyz fingerprint collection/provider documentation. The table is repository data only and is **never fetched at runtime**.
- Implemented `checkSubdomainTakeover()` and the `drift_recon action=subdomain_takeover` reconnaissance action in `src/server/tools/recon.ts` (plus verification integration in the existing `subdomains` discovery action), dispatched during reconnaissance rather than hunting.
- Added the dedicated `analyzeSubdomainTakeover()` analyzer, `subdomain_takeover` finding category mapping, planner/coverage/capability/lifecycle registration, gateway recon catalogs/approval/context and recon specialist playbook guidance.
- Tests live in `tests/subdomain-takeover-0_7_1.test.ts`.

## 2. Fingerprint table and action behavior

Static providers include GitHub Pages, Heroku, AWS S3 (including regex for S3 regional/virtual-host CNAME targets), Microsoft Azure, Fastly, Shopify, Netlify, Vercel, Ghost, Surge.sh, Fly.io, Render, GitLab Pages and Bitbucket Cloud. Each entry has a stable provider id, label, CNAME suffix/regex, provider-specific unclaimed/not-found signatures and the `can-i-take-over-xyz` reference.

`drift_recon action=subdomain_takeover` accepts `subdomains` (or `hosts`) as an array of host strings or `{host, cname?, url?}` objects (bounded to 50 per call), with optional `scheme` (default `https`). For each item:

1. Resolves the CNAME via live DNS (`dns.resolveCname`) unless a CNAME value is explicitly supplied by discovery.
2. Matches the CNAME target against the static fingerprint table (exact suffix or dot-boundary subdomain match; regex where applicable; malformed targets/URLs rejected).
3. Only when a provider matches, performs a **fresh non-destructive scoped GET** (scope checked before fetch, `cache-control: no-cache`, `pragma: no-cache`, `follow_redirects: false`, bounded timeout) and matches the fresh response body against that provider's own signatures.
4. Returns structured status (`verified`, `no_cname`, `no_provider_match`, `no_signature_match`, `fetch_failed`), reason, fresh response preview/hash/traffic id, provider and matched signature. Verified candidates also persist a hash-bound `subdomain_takeover_proof` artifact with schema `drift.subdomain_takeover_proof/v1` (role/session/run provenance).

The existing `subdomains` discovery action was updated so discovered subdomains with CNAME service leads perform the same verification and include verified takeover proof only when both conditions hold; it does not flag CNAME existence alone.

## 3. Proof contract — `analyzeSubdomainTakeover()`

Passes **only** when a trusted proof artifact (`drift.subdomain_takeover_proof/v1`, `candidate=true`) exists for a host/CNAME/provider that matches the static table and:

- the artifact's `matchedSignature` belongs to the matched provider's signature list and matches the provider-specific signature in the fresh response body preview;
- fresh HTTP response traffic (matching the artifact `trafficId` when present) contains the provider-specific signature and matches the recorded status;
- both CNAME provider match and fresh provider-specific unclaimed/not-found response are present together.

Rejected:

- CNAME existence alone, even if pointing at a known provider.
- Generic 404/403/not-found/forbidden pages, empty bodies, claimed/configured live sites and wrong-provider signatures.
- Missing/foreign/non-fresh response traffic, status mismatch, malformed artifact, stale/replayed assessment evidence for verifier.
- No request is sent to out-of-scope hosts; scope violation blocks the action and is logged.

## 4. Safety boundaries and limitations

- Non-destructive GET checks only: DRIFT never registers, claims, modifies or deletes third-party resources/accounts and does not interact with provider dashboards.
- Fresh fetch disables cached responses; CNAME plus provider signature from a live fresh response is required. Fingerprints are static repository data, so newly introduced or changed provider messages not present in the table are reported as `no_signature_match` rather than guessed.
- DNS resolution and real public provider endpoints depend on environment network/DNS; local tests supply discovered CNAMEs and a local HTTP lab to exercise the full proof contract. Provider responses can change; the table may need maintenance updates.
- CNAME takeover checks require discovered subdomains and scope authorization for the target URLs/hosts; the action avoids broad brute-force discovery.

## 5. Tested behavior (`tests/subdomain-takeover-0_7_1.test.ts`)

- Static table tests: provider count/reference, suffix/dot-boundary/case/trailing-dot matching, S3 regex match, malicious suffix/URL rejection, provider signature matching and cross-provider signature rejection.
- Direct helper tests with injected resolvers/fetcher: no CNAME -> no fetch; unmatched provider -> no fetch; matched CNAME + provider signature -> verified proof.
- Positive real local HTTP lab: CNAME `drift-test.github.io` + fresh local response containing GitHub Pages unclaimed signature -> recon action verified candidate, proof artifact kind/schema, fresh fetch with no-cache headers/traffic, analyzer and `analyzeVulnerabilityEvidence` pass; distinct Heroku CNAME/signature pair also verified.
- Real local negatives: generic 404, generic 403, wrong-provider signature with GitHub CNAME, claimed normal site, empty body -> no candidate/proof artifact with explicit reasons (generic 404 rejected); out-of-scope URL blocked/logged before fetch; no lab request received.
- Ambiguous/false-positive analyzer cases: CNAME-only, generic body, wrong-provider signature, missing traffic, claimed traffic, status mismatch.
- Stale evidence: assessment proof/traffic replayed by verifier fails provenance and vulnerability-specific checks; fresh verifier recon action reproduces with verifier-owned artifact and fresh traffic and passes deterministic validation.
- **Not executed:** real public DNS delegation/CNAME resolution against third-party providers, real provider account/resource claims, external public services and live LLM benchmark; local DNS-supplied CNAME + local HTTP provider-signature lab only.
