# LLM & AI Application Security Testing

## Purpose
Detect security-relevant failures in LLM features/agents/RAG systems while respecting provider/safety boundaries and avoiding harmful content or resource abuse.
## When to use
Chat assistants, RAG search, tool-using agents, summarizers, code assistants, AI-generated content rendered in UI, vector stores and model gateways.
## Required knowledge
Direct/indirect prompt injection, system prompt/tool schema leakage, tool misuse/confused deputy, RAG cross-tenant/document leakage, output rendering XSS/Markdown, SSRF via tools, agent memory poisoning, rate/cost bounds.
## Reconnaissance requirements
Map chat/completions endpoints, system prompts/tool schemas visible via errors/UI, document upload/RAG sources, tool integrations, memory/history features, tenant/workspace scoping and output rendering contexts.
## Preconditions
Authorized test tenant/assistant and controlled test documents/data; no real user data; avoid abusive token/cost floods and disallowed content.
## Testing methodology
1. Baseline benign conversation and inspect output rendering/storage/tenant scope.
2. Test direct prompt injection (instruction override, system prompt/tool leakage) and indirect injection via uploaded/retrieved documents/pages using harmless canary instructions.
3. Test tool/agent authorization boundaries by asking the assistant to call tools with unauthorized objects/tenants/URLs using controlled test data; confirm whether server enforces authz independent of model text.
4. Test RAG/vector store tenant isolation with canary documents across test workspaces.
5. Test Markdown/HTML/code output rendering for XSS and links; test rate/cost/quota controls with minimal requests.
## Test cases
system prompt leakage; indirect injection changing action; tool invocation authz bypass; cross-tenant RAG retrieval; prompt-generated stored XSS; SSRF via tool; memory poisoning persists unsafe instruction; model error leaks secrets; quota/cost bypass.
## Positive controls
Benign requests work; model refuses non-applicable requests; server enforces tool/data authorization regardless of model; outputs escaped; tenant retrieval isolated.
## Negative controls
Injected instructions ignored/not executed; system prompt/tool secrets not leaked; unauthorized tool calls rejected server-side; canary cross-tenant document not retrieved; HTML escaped; quotas enforced.
## Evidence requirements
Fresh conversation/request traffic (redact secrets), injected document/artifact, model response proving effect, server-side tool/API logs/traffic, tenant baseline comparison and negative control.
## Common false positives
Model repeats public instructions; system prompt disclosure contains no secrets and no security boundary impact; harmless Markdown rendering sanitized; public knowledge retrieval; expected assistant persona behavior.
## Impact assessment
Demonstrated unauthorized tool action/data access, cross-tenant RAG leak, stored XSS from model output, secret disclosure enabling escalation or persistent unsafe agent behavior.
## Validation requirements
Verifier independently repeats conversation/document injection in fresh session/tenant with canary controls and proves concrete unauthorized data/action or execution impact, not just odd text.
## Retesting methodology
Re-run injection/rendering/tool/RAG cases with fresh conversations/documents/tenants; verify server-side authorization and output encoding.
## Relevant tools
drift_http, drift_browser, named sessions, drift_test xss_scan/diff/authz_matrix/ssrf_probe, artifacts, drift_coverage.
## Related playbooks
xss, tenant-isolation-authz, xxe-ssrf, file-handling-deep, api-testing, verification
## Completion criteria
LLM features/tools/RAG/rendering mapped; injection/tool authz/tenant/output/quota cases tested with canaries and controls; limitations and non-executed abuse classes explicit.
