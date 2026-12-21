# WebSocket & Real-Time Channel Security

## Purpose
Detect cross-site WebSocket hijacking, unauthorized channel subscriptions, message-level authz flaws and realtime session leakage.
## When to use
WebSocket chat/notifications/collaboration/presence/trading, Socket.IO, SignalR, SSE streams, GraphQL subscriptions.
## Required knowledge
WebSocket handshake/cookies/Origin, CSWSH, Socket.IO namespaces/rooms, message schema/authz, token expiry, subscription filters, backpressure, event injection, SSE/CORS.
## Reconnaissance requirements
Identify WS/SSE URLs, protocols, subprotocols, namespaces/events/message schema from JS, authentication cookie/token usage, rooms/channels and server events.
## Preconditions
Authorized test accounts/workspaces and a controlled WS client; avoid message floods/DoS; state-changing messages require approval policy.
## Testing methodology
1. Capture legitimate handshake and message flow; map events/auth/channel IDs.
2. Test handshake without auth/expired token and with hostile Origin (Cross-Site WebSocket Hijacking) carrying victim cookies.
3. Test subscribe/send events for other users/tenants/rooms by tampering IDs; confirm server-side authorization vs client filtering.
4. Test message schema/type confusion, injection into broadcasts, replay/out-of-order, session/logout revocation and token expiry.
5. Keep connections/bursts minimal; verify negative controls.
## Test cases
no-auth handshake; CSWSH via Origin reflection; cross-tenant room subscription; spoofed sender/role message; broadcast injection; replay old message; connection remains after logout; token expiry not enforced.
## Positive controls
Authenticated handshake succeeds; Origin validated; authorized rooms deliver events; messages validated/persisted correctly.
## Negative controls
Unauthenticated/expired handshake rejected; hostile Origin rejected; unauthorized rooms/events denied server-side; invalid message schema rejected; logout closes/revokes session.
## Evidence requirements
Fresh WS handshake/message capture (or drift_http upgrade logs/artifacts), Origin/identity/tenant comparison, verified unauthorized data/action and negative control.
## Common false positives
Public realtime channels; Origin check absent but token required and non-cookie auth; server broadcasts only public data; client-side filtering backed by server authorization.
## Impact assessment
Unauthorized realtime data (cross-user/tenant/room), spoofed state-changing events, CSWSH with session-authenticated action/data or session not revoked.
## Validation requirements
Verifier repeats handshake/subscription/message with fresh accounts/session/Origin and proves unauthorized event/data/action with controls.
## Retesting methodology
Re-run handshake Origin/authz, room scoping, message validation, logout revocation and expiry with fresh connections.
## Relevant tools
drift_http, drift_browser, drift_test authz_matrix/diff, named sessions, artifacts, drift_coverage.
## Related playbooks
csrf-cors-redirects, session-management-deep, modern-architecture-microservices, graphql-advanced, tenant-isolation-authz
## Completion criteria
WS/SSE endpoints/events/channels mapped; handshake/Origin/room/message/lifecycle cases tested with controls; scope/load limits documented.
