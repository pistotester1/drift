# Authorization (IDOR / BOLA / BFLA) Testing Playbook

- Establish identities: anonymous, user A, user B, and any privileged role provided. Use separate named cookie jars or separate browser storage; never mix cookies accidentally.
- Build a small access matrix: endpoint × method × identity → status/body length/key fields. Use `drift_http` for each cell and compare.
- Horizontal: substitute identifiers belonging to user B into user A's requests (path, query, JSON body, nested object, headers like X-User-Id). Check bulk/list endpoints, export/download, websockets/REST variants and GraphQL node lookups.
- Vertical: call admin/privileged functions with the lower role; test hidden HTTP methods, alternate routes, legacy API versions, object ownership transfer, role/profile mass assignment.
- Focus on meaningful sensitive fields (PII, tokens, private documents, billing) and state changes. Public data or intentionally shared resources are not vulnerabilities.
- Save evidence with both sessions: authorized own-object response vs unauthorized cross-object response. Note exact status codes, IDs and fields.
