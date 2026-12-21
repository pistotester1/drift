# Cache, Host Header, Smuggling & Parser Differentials Playbook

## Purpose
Test shared-cache poisoning/deception, host header attacks, HPP, request smuggling, prototype pollution and insecure deserialization with controlled evidence.
## When to use
CDN/reverse proxies/caching layers, multi-host routing, redirect/password-reset links, duplicate parameters, JSON merge objects, serialized cookies/objects.
## Required knowledge
HTTP caching (keys, Vary, Age, X-Cache), host routing, proxy/backend parsing differences (CL/TE), parameter pollution, prototype chains, deserialization formats.
## Reconnaissance requirements
Identify CDN/proxy/cache headers, host handling, reset links, frameworks/parsers, serialized inputs, headers reflected.
## Preconditions
Avoid cache poisoning impact to real users; use cache-buster/test paths; state-changing approvals; no smuggling payloads that harm shared infrastructure.
## Testing methodology
1. Host header: inject unique host in Host/X-Forwarded-Host/Forwarded; check reflected absolute URLs/password reset/cache keys; confirm cache hit with poisoned content only in controlled test key if possible.
2. Cache: compare responses with/without unkeyed headers; use cache-buster and verify Age/X-Cache hit; avoid poisoning shared paths beyond controlled proof.
3. HPP: duplicate parameters/keys; observe validation vs usage differences; require security impact.
4. Prototype pollution/deserialization: harmless marker payloads only; check observable effect/status/response; no RCE chains without controlled benign proof.
5. Smuggling: only with explicit authorization/safe lab; prefer non-destructive differential probes; never attack shared proxies.
## Test cases
Host header reflected in reset link; unkeyed `X-Forwarded-Host` in cached page; duplicate `role=user&role=admin`; `__proto__` merge effect; signed/serialized token tampering.
## Positive controls
Normal request returns expected page/Location; cache MISS then HIT for benign content.
## Negative controls
Headers ignored/allowlisted; cache key includes headers/Vary correct; duplicate parameter rejected; JSON schema drops prototype keys; parser rejects tampered serialization.
## Evidence requirements
Traffic IDs for baseline/poison/cache-hit/control, cache headers, reflected URL/effect, resulting state/data; no real-user impact.
## Common false positives
Header reflected without cacheability or security effect; X-Cache HIT from unrelated response; duplicate parameter parsed safely; prototype key ignored; 500 from app error without exploit.
## Impact assessment
Cache poisoning to XSS/redirect, web cache deception exposing authenticated data, password reset token theft via host header, authz bypass via HPP/deserialization; state demonstrated impact.
## Validation requirements
Verifier reproduces in fresh session with control/cache state; avoid production-wide poisoning; chain analysis required if impact depends on another finding.
## Retesting methodology
Repeat exact header/cache/parser test with fresh cache-buster and control; fixed requires allowlist/keying/schema enforcement; partial for alternate header/parser path.
## Relevant tools
drift_test (host_header/cache_probe/hpp/prototype_pollution), drift_http, drift_recon, drift_coverage.
## Related playbooks
web-testing, xss, api-workflows-mass-assignment, chain-analysis, verification.
## Completion criteria
Cache/host/parser surfaces tested with controlled proof; risky smuggling left as limitation unless explicitly authorized.
