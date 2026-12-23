import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { skillsDir } from './config.js';

export type ToolRisk = 'read' | 'network' | 'state_changing' | 'orchestration' | 'internal';

export interface ToolInfo {
  name: string;
  label: string;
  category: string;
  risk: ToolRisk;
  description: string;
  roles: string[];
}

const ALL = ['assessment', 'specialist', 'verifier', 'retest', 'planner', 'validator', 'chain_analyst', 'impact_escalation', 'reporter'];
const READ_ALL = ALL;

export const TOOL_CATALOG: ToolInfo[] = [
  { name: 'drift_scope', label: 'Scope & policy', category: 'Recon', risk: 'read', description: 'Inspect task scope, authorization attestation, action policy and budget.', roles: ALL },
  { name: 'drift_http', label: 'HTTP gateway', category: 'Web', risk: 'network', description: 'Send an in-scope HTTP(S) request; captures redacted traffic; named cookie jars; state-changing methods need approval.', roles: ALL },
  { name: 'drift_browser', label: 'Headless browser', category: 'Browser', risk: 'network', description: 'Scope-filtered Chromium: navigate, snapshot, fill, click, press, JS evaluation, screenshots/artifacts, cookies, storage, headers.', roles: ALL },
  { name: 'drift_recon', label: 'Recon & probes', category: 'Recon', risk: 'network', description: 'dns, tls, ports, subdomains, subdomain_takeover (static provider fingerprints + fresh unclaimed response proof; never CNAME alone), mcp_discover (MCP/agentic endpoints via .well-known/mcp and tool manifests only), fingerprint, robots, security_headers, cors, methods, sensitive_paths, crawl, js_analysis (AST), openapi, graphql, jwt_analyze, content_discovery, parameters, auth_surface, api_inventory, playbook.', roles: ALL },
  { name: 'drift_test', label: 'Controlled vulnerability tests', category: 'Hunting', risk: 'network', description: 'Deterministic controlled probes with paired controls: differential, XSS, SQLi/NoSQLi (repeated boolean controls), SSTI, command injection, path traversal, open redirect, CORS, host header, cache replay/cacheability, HPP, prototype pollution, SSRF callback, XXE (file entities + HTTP/DNS OAST), authorized request-smuggling raw-socket probes (CL.TE/TE.CL desync/second-response/repeatable timing), detection-first benign deserialization probes (timing/OAST only), real browser-captured DOM XSS marker execution, CSRF cross-site ambient-cookie persisted read-back proof, MCP/agentic trust-boundary probes (manifest rug-pull, confused-deputy chaining, tool-output prompt injection with dedicated bound-evidence analyzers), first-class OAST HTTP/DNS blind probes, authz matrix, IDOR/session/tenant comparison (own-tenant filtering), mass assignment with persisted read-back, workflow, race with mandatory persisted before/after read-back, JWT trust, OAuth redirect_uri, GraphQL field/batch authz, file upload/download, WebSocket authz/CSWSH, API method/content-type matrix and session lifecycle probes.', roles: ALL },
  { name: 'drift_coverage', label: 'Coverage ledger', category: 'Orchestration', risk: 'internal', description: 'Inspect/record testing coverage per endpoint/method/vuln class/identity and identify gaps before finishing.', roles: ALL },
  { name: 'drift_tool', label: 'External tool adapters', category: 'Hunting', risk: 'network', description: 'Run confined external tool adapters (nuclei, httpx, subfinder, katana, naabu, dnsx, ffuf, semgrep, zap) through scope-enforced fixed argv, isolated workspaces and structured parsing.', roles: ALL },
  { name: 'drift_traffic', label: 'Traffic inspector', category: 'Evidence', risk: 'read', description: 'List or fetch captured HTTP traffic for this task.', roles: ALL },
  { name: 'drift_list_findings', label: 'List findings', category: 'Findings', risk: 'read', description: 'List findings recorded for this task.', roles: READ_ALL },
  { name: 'drift_get_finding', label: 'Inspect finding', category: 'Findings', risk: 'read', description: 'Read a finding with evidence, verification history and retests.', roles: READ_ALL },
  { name: 'drift_save_finding', label: 'Save candidate finding', category: 'Findings', risk: 'internal', description: 'Save an evidence-backed candidate finding; independent verification follows.', roles: ['assessment', 'specialist', 'validator', 'planner'] },
  { name: 'drift_update_finding', label: 'Refine candidate', category: 'Findings', risk: 'internal', description: 'Update your own candidate narrative/severity/reproduction fields.', roles: ['assessment', 'specialist', 'validator', 'planner'] },
  { name: 'drift_note', label: 'Activity note', category: 'Orchestration', risk: 'internal', description: 'Record notes, phase and progress checkpoints.', roles: ALL },
  { name: 'drift_finish', label: 'Finish assessment', category: 'Orchestration', risk: 'internal', description: 'Signal assessment completion with summary, coverage and unresolved areas.', roles: ['assessment'] },
  { name: 'drift_submit_verdict', label: 'Verification verdict', category: 'Verification', risk: 'internal', description: 'Verifier-only verdict: confirmed / potential / inconclusive / falsified. Confirmed needs fresh verifier evidence.', roles: ['verifier'] },
  { name: 'drift_submit_retest_verdict', label: 'Retest verdict', category: 'Verification', risk: 'internal', description: 'Retest-only verdict: still_present / fixed / partial / inconclusive, with fresh evidence.', roles: ['retest'] },
  { name: 'drift_delegate', label: 'Delegate to specialist', category: 'Multi-agent', risk: 'orchestration', description: 'Lead agent launches a scoped specialist Pi session (planner, recon, web, api, auth, authz, business-logic, injection, browser, validator, review, reporter) that returns a summary and saves evidence-backed findings.', roles: ['assessment'] },
  { name: 'drift_memory', label: 'Project knowledge', category: 'Memory', risk: 'internal', description: 'Search/remember durable project knowledge (technologies, endpoints, auth model, behavior, dead ends, findings). Read/search only for verifier and retest roles.', roles: ALL },
  { name: 'drift_identity', label: 'Test identities', category: 'Auth', risk: 'internal', description: 'Manage first-class encrypted per-task test identities (cookie/bearer/API-key headers) with optional in-scope refresh configuration; list/get are read-only, upsert/refresh/remove restricted to assessment/specialist. Secrets are encrypted at rest and never returned.', roles: ALL },
  { name: 'drift_oast', label: 'OAST collaborator', category: 'Validation', risk: 'internal', description: 'First-class OAST collaborator with automatic tunnel provisioning and separate HTTP + authoritative DNS channels: allocate high-entropy callback tokens/FQDNs, persist inbound interactions and DNS queries, poll asynchronous blind callbacks, and mint HMAC-signed receipt artifacts bound to channel-specific collaborator ledgers.', roles: ALL },
  { name: 'drift_plan', label: 'Plan & coverage', category: 'Orchestration', risk: 'internal', description: 'Maintain the engagement plan/checklist and coverage status. Read-only for verifier and retest roles.', roles: ['assessment', 'specialist', 'verifier', 'retest'] },
  { name: 'drift_assets', label: 'Attack surface assets', category: 'Recon', risk: 'read', description: 'Query assets automatically discovered for this project (domains, IPs, endpoints, services, technologies, parameters).', roles: ALL },
  { name: 'drift_skill', label: 'Security playbooks', category: 'Knowledge', risk: 'read', description: 'List, recommend or load built-in security methodology playbooks (38 structured playbooks, token-budgeted full content, multi-load, cross-domain bundles, load ledger and role/target-aware recommendations).', roles: ALL },
  { name: 'drift_planner', label: 'Exploration graph & planning', category: 'Orchestration', risk: 'internal', description: 'Maintain persistent goals/hypotheses/intents, inspect prioritized frontier with rationale, claim/heartbeat/complete/fail leased work, trigger planning cycles, seed from coverage gaps/assets and record hypothesis status to avoid duplicate work.', roles: ['assessment', 'specialist', 'planner', 'validator', 'chain_analyst', 'impact_escalation', 'reporter'] },
  { name: 'drift_collab', label: 'Agent collaboration', category: 'Multi-agent', risk: 'internal', description: 'Share concise observations, handoffs, requests and warnings across lead, planner and specialist sessions.', roles: ALL },
  { name: 'drift_chain', label: 'Chain analysis', category: 'Verification', risk: 'read', description: 'Inspect proposed vulnerability chains, component findings, prerequisites, sequence steps and finding relationship graph. Proposals exist only from independently verified promoted findings.', roles: ['assessment', 'specialist', 'verifier', 'retest', 'planner', 'chain_analyst', 'impact_escalation', 'reporter'] },
  { name: 'drift_submit_chain', label: 'Chain verification verdict', category: 'Verification', risk: 'internal', description: 'Chain-analyst-only independent verdict: verified (fresh evidence + combined impact) / rejected / inconclusive. Never fabricates chains or impact.', roles: ['chain_analyst'] },
  { name: 'drift_impact', label: 'Impact & escalation assessments', category: 'Verification', risk: 'read', description: 'Inspect controlled impact/escalation hypotheses derived from promoted findings and their status/results.', roles: ['assessment', 'specialist', 'verifier', 'retest', 'chain_analyst', 'impact_escalation', 'reporter'] },
  { name: 'drift_submit_impact', label: 'Impact assessment result', category: 'Verification', risk: 'internal', description: 'Impact-escalation-specialist result: demonstrated (fresh evidence) / not_demonstrated / inconclusive / blocked with honest limitations.', roles: ['impact_escalation'] },
  { name: 'drift_validate', label: 'Validator triage', category: 'Verification', risk: 'internal', description: 'Validator-only pre-verification triage: proceed with concrete validation plan, reject or request more evidence. Never confirms or falsifies findings directly.', roles: ['validator'] },
];

export interface SpecialistDef {
  id: string;
  title: string;
  description: string;
  focus: string;
  skills: string[];
  defaultMaxTurns: number;
}

export const SPECIALISTS: SpecialistDef[] = [
  { id: 'planner', title: 'Autonomous Planner', description: 'Exploration graph, coverage frontiers, hypothesis prioritization and specialist dispatch planning.', focus: 'Maintain the exploration graph and decide the highest-value next actions from coverage gaps, assets, findings, worker reports and counterevidence. Decompose goals into bounded assignments for the right specialist. Never scan or duplicate completed work; update exploration nodes and return prioritized next actions.', skills: ['engagement-planning', 'recon-playbook'], defaultMaxTurns: 8 },
  { id: 'recon', title: 'Reconnaissance Specialist', description: 'Attack-surface mapping, parser-based crawling, JS AST/source maps, API specs, auth surface and scope-filtered discovery.', focus: 'Map the in-scope attack surface with recon, parser crawl, JS AST/source-map analysis, api_inventory, auth_surface, parameters, openapi/graphql and scoped DNS/TLS/port discovery. Record assets, technologies, edges, parameters and durable facts. Avoid deep exploitation; save findings only for concrete sensitive exposure with evidence.', skills: ['recon-playbook', 'api-testing', 'browser-testing'], defaultMaxTurns: 10 },
  { id: 'web', title: 'Web Application Specialist', description: 'Browser-facing application security: XSS, CSRF, redirects, uploads, traversal, session and client-side testing.', focus: 'Test web application behavior: reflected/stored/DOM XSS, CSRF, open redirect, file upload, traversal/LFI, information disclosure, client-side logic and session flows. Use browser for JS-rendered apps and DOM contexts. Distinguish encoded/non-executable reflection from real XSS.', skills: ['web-testing', 'xss', 'csrf-cors-redirects', 'file-upload-traversal-lfi', 'browser-testing'], defaultMaxTurns: 14 },
  { id: 'api', title: 'API Security Specialist', description: 'REST/GraphQL API discovery, BOLA/BFLA, mass assignment, versioning, token and injection testing.', focus: 'Focus on APIs: schema/spec discovery, BOLA/IDOR, BFLA, excessive data exposure, mass assignment, tenant/organization boundaries, API versioning, JWT/OAuth/API-key weaknesses, API injection and SSRF. Use named sessions and compare actual response data across identities.', skills: ['api-testing', 'authz-testing', 'tenant-isolation-authz', 'graphql-security', 'api-workflows-mass-assignment'], defaultMaxTurns: 14 },
  { id: 'auth', title: 'Authentication Specialist', description: 'Login, session, JWT, OAuth/OIDC, SSO, password-reset and MFA authentication flow weaknesses.', focus: 'Map and test authentication surfaces: login/registration/password-reset flows, session cookie/token lifecycle, JWT signing/claims/expiry/key handling, OAuth/OIDC redirect URI/state/PKCE/token leakage, SSO assertions, MFA bypass, account enumeration and API key handling. Use dedicated test identities and validate identity boundary breaks with fresh evidence.', skills: ['authentication', 'session-jwt-oauth', 'web-testing'], defaultMaxTurns: 14 },
  { id: 'authz', title: 'Access Control Specialist', description: 'Systematic IDOR/BOLA/BFLA, tenant isolation, ownership and privilege-escalation analysis across identities and roles.', focus: 'Build an endpoint x identity x role access matrix and hunt horizontal/vertical authorization flaws: IDOR/BOLA/BFLA, privilege escalation, forced browsing, ownership changes, hidden methods and GraphQL nested object access. Use drift_test authz_matrix with multiple authorized identities and prove with sensitive data/actions, not status codes alone.', skills: ['authz-testing', 'tenant-isolation-authz', 'api-testing'], defaultMaxTurns: 14 },
  { id: 'business-logic', title: 'Business Logic Specialist', description: 'Workflow abuse, state machine skips, parameter tampering, race conditions and quota bypass.', focus: 'Analyze business workflows and state transitions: step skipping, price/quantity/role tampering, coupon/referral abuse, race conditions with minimal requests, token/link reuse, quota bypass and ownership changes. Use drift_test workflow/race/diff for reproducible state-aware sequences; prove real business consequence with dedicated approved test data.', skills: ['business-logic', 'race-conditions', 'api-workflows-mass-assignment'], defaultMaxTurns: 12 },
  { id: 'injection', title: 'Injection Specialist', description: 'XSS, SQLi/NoSQLi, SSTI, command/XXE, SSRF and traversal validation with controlled probes.', focus: 'Hunt injection classes with baseline/control pairs: SQLi/NoSQLi, SSTI, command injection, XXE, SSRF, LFI/path traversal and expression/log injection. Use minimal non-destructive payloads, establish impact with harmless markers/errors/callbacks, and rule out reflection/parser noise.', skills: ['sql-nosql-injection', 'ssti-command-injection', 'xxe-ssrf', 'file-upload-traversal-lfi', 'injection-testing'], defaultMaxTurns: 14 },
  { id: 'browser', title: 'Browser Security Specialist', description: 'Real scope-enforced Chromium for DOM XSS, SPA flows, storage/cookie/postMessage and client-side auth behavior.', focus: 'Use the controlled browser context to validate DOM/mutation XSS, SPA authentication/UI authorization behavior, storage/cookie/postMessage/CORS/CSRF effects and authenticated UI flows. Prove actual browser execution or state impact with snapshots/artifacts, not source-text inference.', skills: ['browser-testing', 'xss', 'csrf-cors-redirects'], defaultMaxTurns: 12 },
  { id: 'validator', title: 'Vulnerability Validator', description: 'Pre-verification triage: evidence sufficiency, scope/policy/duplicates and validation planning.', focus: 'Review candidates against strict technical criteria: evidence completeness, scope/policy eligibility, duplicate likelihood, technical plausibility and missing controls. Produce a concrete validation plan for the independent verifier or reject/ask for evidence via drift_validate. Never confirm or falsify a finding yourself.', skills: ['verification'], defaultMaxTurns: 6 },
  { id: 'chain-analyst', title: 'Vulnerability Chain Analyst', description: 'Relationship graph analysis and independent verification of multi-step attack chains.', focus: 'Inspect proposed chains of independently verified findings; reject unrelated combinations; reason about prerequisites, auth context, trust boundaries and ordering; test the complete sequence with fresh evidence and submit one verified/rejected/inconclusive verdict via drift_submit_chain. Never fabricate chains or claim undemonstrated combined impact.', skills: ['chain-analysis', 'verification'], defaultMaxTurns: 12 },
  { id: 'impact-escalation', title: 'Impact and Escalation Specialist', description: 'Controlled exploration of legitimate escalation paths and demonstrated security impact.', focus: 'For verified findings, evaluate escalation hypotheses (horizontal/vertical privilege, cross-tenant/org, sensitive resources, account/session boundaries, multi-step business logic). Test only controlled authorized paths with dedicated test data and approval policy; report demonstrated impact, additional severity guidance and limitations honestly via drift_submit_impact. Never inflate severity for hypothetical escalation.', skills: ['impact-escalation', 'verification'], defaultMaxTurns: 10 },
  { id: 'review', title: 'Technical Review Specialist', description: 'Final coverage, evidence quality, false-positive and severity calibration review before completion.', focus: 'Review the task plan, exploration frontier, coverage ledger gaps, saved candidate findings and evidence quality. Do not duplicate testing or invent new findings; identify weak evidence, inconsistent severity/confidence, unresolved coverage gaps, duplicate candidates and clear next steps for the lead. Record review notes and collab messages.', skills: ['verification', 'engagement-planning'], defaultMaxTurns: 6 },
  { id: 'reporter', title: 'Reporting Specialist', description: 'Turns only verified promoted findings and persisted evidence into accurate professional narrative.', focus: 'Review promoted findings, verification/retest/chain/impact results and coverage to ensure report accuracy. Improve clarity of narrative while preserving technical meaning, exact reproduction steps and evidence references; flag inconsistencies without inventing evidence or altering verdicts/severity. Never include unverified candidates.', skills: ['reporting', 'verification'], defaultMaxTurns: 6 },
];

export interface SkillInfo {
  name: string;
  title: string;
  description: string;
  tags: string[];
  roles: string[];
  content: string;
  bytes: number;
}

const ALL_SKILL_ROLES = ['assessment', 'specialist', 'verifier', 'retest', 'planner', 'validator', 'chain_analyst', 'impact_escalation', 'reporter'];
const SKILL_META: Record<string, { title: string; description: string; tags: string[]; roles: string[] }> = {
  'recon-playbook': { title: 'Recon & Attack Surface Playbook', description: 'End-to-end scoped reconnaissance, parser crawling, JS/source-map analysis, API specs, auth surface and asset graph recording.', tags: ['recon', 'assets', 'crawl', 'openapi', 'graphql', 'js'], roles: ['assessment', 'specialist', 'planner'] },
  'web-testing': { title: 'Web Application Testing', description: 'Integrated web application methodology across auth, access control, injection, files, browser and business logic.', tags: ['web', 'xss', 'csrf', 'overview'], roles: ['assessment', 'specialist', 'validator', 'planner'] },
  'api-testing': { title: 'API Security Testing', description: 'OpenAPI/GraphQL discovery, BOLA/BFLA, mass assignment, JWT and API injection with identity matrices.', tags: ['api', 'bola', 'jwt', 'rest', 'openapi'], roles: ['assessment', 'specialist', 'validator', 'planner'] },
  'authz-testing': { title: 'Authorization Testing (IDOR/BOLA/BFLA)', description: 'Identity/role matrix methodology for horizontal and vertical access-control flaws, ownership and privilege boundaries.', tags: ['authz', 'idor', 'bola', 'bfla', 'authorization'], roles: ['assessment', 'specialist', 'validator', 'planner'] },
  'injection-testing': { title: 'Injection Testing', description: 'Baseline/control methodology overview for XSS, SQLi/NoSQLi, SSTI, command injection, XXE and SSRF.', tags: ['injection', 'xss', 'sqli', 'ssrf', 'overview'], roles: ['assessment', 'specialist', 'validator', 'planner'] },
  'business-logic': { title: 'Business Logic Testing', description: 'Workflow abuse, state tampering, role/ownership changes, race conditions and impact proof.', tags: ['logic', 'race', 'workflow', 'business'], roles: ['assessment', 'specialist', 'validator', 'planner'] },
  'browser-testing': { title: 'Browser Testing', description: 'Using the scope-enforced Chromium context for SPA, DOM XSS, authenticated flows and screenshots.', tags: ['browser', 'dom', 'spa'], roles: ['assessment', 'specialist', 'validator', 'planner'] },
  'verification': { title: 'Evidence & Verification Standard', description: 'Verdict definitions, fresh evidence ownership, counterevidence, quality gates and retest standards.', tags: ['verification', 'evidence', 'retest', 'quality'], roles: ALL_SKILL_ROLES },
  'engagement-planning': { title: 'Engagement Planning & Exploration Graph', description: 'Hypothesis-driven planning, exploration graph maintenance, coverage frontiers, prioritization and dynamic replanning.', tags: ['planning', 'exploration', 'coverage', 'strategy'], roles: ['assessment', 'specialist', 'planner'] },
  'xss': { title: 'Cross-Site Scripting (XSS)', description: 'Reflected, stored, DOM and mutation-based XSS with context analysis, browser execution proof, controls and false-positive handling.', tags: ['xss', 'web', 'dom', 'browser'], roles: ['assessment', 'specialist', 'validator', 'planner'] },
  'sql-nosql-injection': { title: 'SQL & NoSQL Injection', description: 'Error/boolean/differential SQLi and NoSQL operator injection with stable baselines, harm-minimizing proof and false-positive controls.', tags: ['sqli', 'nosqli', 'injection', 'api'], roles: ['assessment', 'specialist', 'validator', 'planner'] },
  'ssti-command-injection': { title: 'SSTI & Command Injection', description: 'Template arithmetic/evaluation and harmless command-output markers with control/reflection separation.', tags: ['ssti', 'command_injection', 'injection'], roles: ['assessment', 'specialist', 'validator', 'planner'] },
  'xxe-ssrf': { title: 'XXE & SSRF', description: 'XML external entity and server-side request forgery testing with loopback/callback proofs, allowlist controls and impact analysis.', tags: ['xxe', 'ssrf', 'injection', 'api'], roles: ['assessment', 'specialist', 'validator', 'planner'] },
  'file-upload-traversal-lfi': { title: 'File Upload, Traversal & LFI/RFI', description: 'Upload validation, content-type/extension bypass, path traversal/LFI/RFI signatures and controlled proof.', tags: ['upload', 'traversal', 'lfi', 'rfi'], roles: ['assessment', 'specialist', 'validator', 'planner'] },
  'csrf-cors-redirects': { title: 'CSRF, CORS & Open Redirects', description: 'State-changing cross-site request forgery, credentialed CORS reflection, redirect chains and browser-boundary impact.', tags: ['csrf', 'cors', 'redirect', 'web'], roles: ['assessment', 'specialist', 'validator', 'planner'] },
  'authentication': { title: 'Authentication & Account Recovery', description: 'Login, registration, MFA/OTP, password reset, account enumeration, session establishment and identity boundary testing.', tags: ['auth', 'authentication', 'login', 'mfa', 'reset'], roles: ['assessment', 'specialist', 'validator', 'planner'] },
  'session-jwt-oauth': { title: 'Sessions, JWT, OAuth & OIDC', description: 'Cookie/session lifecycle, JWT/JWS/JWE validation, OAuth/OIDC redirect/state/PKCE/token flows and claim confusion.', tags: ['session', 'jwt', 'oauth', 'oidc', 'sso'], roles: ['assessment', 'specialist', 'validator', 'planner'] },
  'tenant-isolation-authz': { title: 'Tenant, Organization & Ownership Isolation', description: 'Multi-tenant and multi-organization authorization boundary testing with object ownership and cross-tenant data proof.', tags: ['tenant', 'organization', 'isolation', 'authz', 'bola'], roles: ['assessment', 'specialist', 'validator', 'planner'] },
  'graphql-security': { title: 'GraphQL Security', description: 'Introspection, schema abuse, resolver authentication/authorization, nested object access, mass assignment and batching/rate controls.', tags: ['graphql', 'api', 'authz', 'introspection'], roles: ['assessment', 'specialist', 'validator', 'planner'] },
  'api-workflows-mass-assignment': { title: 'REST API Workflows, Mass Assignment & Versioning', description: 'Multi-step API workflows, over-posting/under-filtering, excessive data exposure, version/method bypass, webhook and rate-limit weaknesses.', tags: ['api', 'mass_assignment', 'workflow', 'webhook', 'versioning', 'rate_limit'], roles: ['assessment', 'specialist', 'validator', 'planner'] },
  'race-conditions': { title: 'Race Conditions & Concurrency', description: 'Limit/redemption/ownership race testing with minimal concurrent bursts, idempotency analysis and domain-effect proof.', tags: ['race', 'concurrency', 'logic'], roles: ['assessment', 'specialist', 'validator', 'planner'] },
  'cache-poisoning-smuggling': { title: 'Cache, Host Header, Smuggling & Parser Differentials', description: 'Cache poisoning/deception, host header, HPP, request smuggling, prototype pollution and insecure deserialization controls.', tags: ['cache', 'smuggling', 'host_header', 'hpp', 'prototype_pollution', 'deserialization'], roles: ['assessment', 'specialist', 'validator', 'planner'] },
  'chain-analysis': { title: 'Vulnerability Chain Analysis', description: 'Relationship graph, prerequisites, trust boundaries and independent multi-step attack chain verification.', tags: ['chain', 'exploitation', 'graph', 'impact'], roles: ['assessment', 'specialist', 'chain_analyst'] },
  'impact-escalation': { title: 'Impact Assessment & Controlled Escalation', description: 'Legitimate escalation hypotheses, controlled proof with test accounts, severity calibration and limitations.', tags: ['impact', 'escalation', 'severity', 'cvss'], roles: ['assessment', 'specialist', 'impact_escalation'] },
  'reporting': { title: 'Security Reporting & Triage Quality', description: 'Reportability, precision, evidence citation, severity/CWE/CVSS consistency, limitations and professional narrative.', tags: ['reporting', 'triage', 'quality'], roles: ['assessment', 'specialist', 'reporter'] },
  'technology-stacks': { title: 'Technology Stack & Architecture Playbooks', description: 'Conditional checks for common frameworks, API gateways, identity providers, SPAs, proxies, cloud metadata and multi-tenant architectures.', tags: ['technology', 'framework', 'gateway', 'idp', 'spa', 'cloud'], roles: ['assessment', 'specialist', 'planner'] },
  'oauth-oidc-deep': { title: 'OAuth 2.0 & OpenID Connect Deep Testing', description: 'Deep OAuth/OIDC authorization-flow testing: redirect URI, state, PKCE, token leakage, mix-up, ID-token validation, dynamic registration, device flow and SSO.', tags: ['oauth','oidc','sso','redirect_uri','pkce','jwt','authentication'], roles: ['assessment','specialist','validator'] },
  'graphql-advanced': { title: 'GraphQL Advanced Security Testing', description: 'Advanced GraphQL testing: schema/introspection, field-level authorization, nested objects, batching/aliases, mutations, subscriptions, federation and safe complexity probes.', tags: ['graphql','api','authz','introspection','batching','subscriptions'], roles: ['assessment','specialist','validator'] },
  'multi-tenant-deep': { title: 'Multi-Tenant Isolation Deep Testing', description: 'Tenant/org/workspace isolation testing across headers, subdomains, paths, tokens, objects, caching, background jobs and admin boundaries.', tags: ['tenant','organization','isolation','authz','bola','cache'], roles: ['assessment','specialist','validator'] },
  'business-workflow-modeling': { title: 'Business Workflow Modeling & State-Machine Abuse', description: 'Model application workflows/state machines and test step skipping, value/price/role tampering, idempotency, approvals, refunds and policy invariants.', tags: ['business_logic','workflow','state_machine','checkout','payments','approvals'], roles: ['assessment','specialist','validator'] },
  'race-advanced': { title: 'Race Conditions, Concurrency & TOCTOU Advanced', description: 'Controlled concurrency testing for limits, coupons, balances, ownership, approvals, idempotency and TOCTOU flaws with minimal request bursts and domain-effect proof.', tags: ['race','concurrency','toctou','business_logic','idempotency'], roles: ['assessment','specialist','validator'] },
  'file-handling-deep': { title: 'File Handling, Upload, Download & Storage Deep Testing', description: 'Deep file upload/download/processing/storage testing: validation bypass, polyglot, traversal, signed URLs, CDN exposure, archive/metadata and access control.', tags: ['file_upload','path_traversal','lfi','storage','cdn','archive'], roles: ['assessment','specialist'] },
  'password-reset-account-recovery': { title: 'Password Reset, Account Recovery & MFA Flows', description: 'Testing password reset, forgot-password, email verification, MFA/OTP recovery, account unlock and recovery-token flows for takeover and enumeration.', tags: ['auth','password_reset','mfa','otp','account_recovery','enumeration'], roles: ['assessment','specialist'] },
  'session-management-deep': { title: 'Session, Cookie & Token Lifecycle Deep Testing', description: 'Deep session/cookie/token lifecycle testing: fixation/rotation, logout/revocation, scope/domain/path, concurrent sessions, remember-me, client storage and CSRF interactions.', tags: ['session','cookie','jwt','logout','fixation','csrf'], roles: ['assessment','specialist'] },
  'modern-architecture-microservices': { title: 'Modern Architectures: SPA, BFF, API Gateway & Microservices', description: 'Testing modern app architectures: SPA/BFF, API gateways, service-to-service trust headers, internal APIs, WebSockets, serverless, async queues and trust boundaries.', tags: ['architecture','microservices','gateway','spa','bff','serverless','websocket'], roles: ['assessment','specialist','planner'] },
  'cloud-native-storage-cicd': { title: 'Cloud-Native Storage, Serverless & CI/CD Exposure Testing', description: 'Controlled testing of object storage, signed URLs, serverless endpoints, cloud metadata and CI/CD artifact/webhook exposure within authorized scope.', tags: ['cloud','storage','s3','serverless','cicd','metadata','iam'], roles: ['assessment','specialist','planner'] },
  'llm-ai-application-security': { title: 'LLM & AI Application Security Testing', description: 'Testing LLM/agent/RAG applications for prompt injection, tool/agent boundary misuse, data leakage, unsafe output rendering and tenant isolation.', tags: ['llm','ai','prompt_injection','rag','agent','tool_use'], roles: ['assessment','specialist'] },
  'websocket-realtime': { title: 'WebSocket & Real-Time Channel Security', description: 'Testing WebSocket/SSE/realtime channels: handshake authz, Origin/CSWSH, channel/room authorization, message validation and session lifecycle.', tags: ['websocket','realtime','sse','csrf','authz'], roles: ['assessment','specialist'] },
};

export interface SkillRecommendationInput {
  roleId?: string;
  profile?: string;
  technologies?: string[];
  categories?: string[];
  authTypes?: string[];
  endpoints?: string[];
  keywords?: string[];
  /** Available test identities/sessions, roles and tenants/orgs enrich multi-identity/authz retrieval. */
  identities?: string[];
  roles?: string[];
  tenants?: string[];
  /** Observed application workflows/object types (e.g. checkout, order, role-change). */
  workflows?: string[];
  /** Attack-surface relationships (e.g. trusts-issuer, loads-script, form-submits-to, shared-origin). */
  relationships?: string[];
  /** Free-form hypothesis / observation text for retrieval scoring. */
  query?: string;
  limit?: number;
}

export interface SkillScore {
  name: string;
  title: string;
  score: number;
  reasons: string[];
  tags: string[];
}

export function skillHash(nameOrContent: string): string {
  const sk = getSkill(nameOrContent);
  return crypto.createHash('sha256').update(sk?.content ?? nameOrContent).digest('hex');
}

/** Interpretable retrieval scoring over role, recon, hypothesis, category and related-playbook graph signals. */
export function scoreSkills(input: SkillRecommendationInput): SkillScore[] {
  const valid = Object.keys(SKILL_META);
  const scores = new Map<string, { score: number; reasons: string[] }>();
  const add = (name: string, delta: number, reason: string) => {
    if (!valid.includes(name) || delta === 0) return;
    const cur = scores.get(name) ?? { score: 0, reasons: [] };
    cur.score += delta;
    if (reason && !cur.reasons.includes(reason)) cur.reasons.push(reason);
    scores.set(name, cur);
  };
  const roleId = input.roleId ?? 'lead';
  for (const name of valid) if (SKILL_META[name].roles.includes(roleId)) add(name, 1, `role-compatible:${roleId}`);
  const roleDefaults: Record<string, string[]> = {
    lead: ['engagement-planning', 'web-testing', 'api-testing', 'verification', 'business-workflow-modeling'],
    planner: ['engagement-planning', 'recon-playbook', 'technology-stacks'],
    recon: ['recon-playbook', 'api-testing', 'browser-testing', 'modern-architecture-microservices', 'cloud-native-storage-cicd'],
    web: ['web-testing', 'xss', 'csrf-cors-redirects', 'file-upload-traversal-lfi', 'file-handling-deep', 'browser-testing'],
    api: ['api-testing', 'authz-testing', 'tenant-isolation-authz', 'graphql-security', 'graphql-advanced', 'api-workflows-mass-assignment', 'websocket-realtime'],
    auth: ['authentication', 'session-jwt-oauth', 'oauth-oidc-deep', 'session-management-deep', 'password-reset-account-recovery'],
    authz: ['authz-testing', 'tenant-isolation-authz', 'multi-tenant-deep', 'api-testing'],
    business_logic: ['business-logic', 'race-conditions', 'race-advanced', 'business-workflow-modeling', 'api-workflows-mass-assignment'],
    injection: ['sql-nosql-injection', 'ssti-command-injection', 'xxe-ssrf', 'file-upload-traversal-lfi', 'file-handling-deep'],
    browser: ['browser-testing', 'xss', 'csrf-cors-redirects', 'session-management-deep'],
    validator: ['verification', 'reporting', 'engagement-planning'],
    verifier: ['verification', 'reporting', 'engagement-planning'],
    retester: ['verification', 'reporting'],
    chain_analyst: ['chain-analysis', 'verification', 'impact-escalation'],
    impact_escalation: ['impact-escalation', 'verification', 'business-workflow-modeling'],
    reporter: ['reporting', 'verification'],
    reviewer: ['verification', 'engagement-planning', 'reporting'],
  };
  for (const n of roleDefaults[roleId] ?? roleDefaults.lead ?? []) add(n, 8, `role-default:${roleId}`);
  const hay = [...(input.technologies ?? []), ...(input.categories ?? []), ...(input.authTypes ?? []), ...(input.endpoints ?? []), ...(input.keywords ?? []), ...(input.identities ?? []), ...(input.roles ?? []), ...(input.tenants ?? []), ...(input.workflows ?? []), ...(input.relationships ?? []), input.query ?? '', input.profile ?? ''].join(' ').toLowerCase();
  const match = (re: RegExp, names: string[], weight = 6, label = 'signal') => { if (re.test(hay)) for (const n of names) add(n, weight, `${label}:${re.source.slice(0, 28)}`); };
  // Structured target-context signals: available identities/roles/tenants, workflows and attack-surface relationships.
  if ((input.identities?.length ?? 0) > 0 || (input.roles?.length ?? 0) > 0) {
    for (const n of ['authz-testing', 'tenant-isolation-authz', 'authentication']) add(n, 4, 'identity-context:available-test-identities');
  }
  if ((input.tenants?.length ?? 0) > 0 || /multi[- ]?tenant/.test(hay)) {
    for (const n of ['tenant-isolation-authz', 'multi-tenant-deep', 'authz-testing']) add(n, 6, 'tenant-context:known-tenants');
  }
  if ((input.roles?.length ?? 0) > 1 || /(?:admin|owner|member|billing|role).*\b(?:admin|owner|member|billing|role)/.test((input.roles ?? []).join(' ').toLowerCase())) {
    for (const n of ['authz-testing', 'authentication', 'business-workflow-modeling']) add(n, 3, 'role-context:known-roles');
  }
  if ((input.identities?.length ?? 0) > 1) for (const n of ['session-management-deep', 'session-jwt-oauth']) add(n, 2, 'identity-context:multi-session');
  if ((input.workflows?.length ?? 0) > 0) {
    for (const n of ['business-workflow-modeling', 'api-workflows-mass-assignment']) add(n, 6, 'workflow-context:observed-workflows');
    if ((input.workflows ?? []).some((w) => /coupon|redeem|refund|transfer|balance|checkout|payment|quota|limit/i.test(w))) for (const n of ['race-advanced', 'race-conditions']) add(n, 4, 'workflow-context:concurrency-sensitive');
  }
  const relationshipText = (input.relationships ?? []).join(' ').toLowerCase();
  if (/oauth|issuer|trusts-|identity|redirect|token|sso/.test(relationshipText)) for (const n of ['oauth-oidc-deep', 'session-jwt-oauth', 'modern-architecture-microservices']) add(n, 5, 'relationship-context:identity-trust-edge');
  if (/loads-script|form-submits|references-endpoint|links-to|redirects/.test(relationshipText)) for (const n of ['browser-testing', 'xss', 'modern-architecture-microservices']) add(n, 4, 'relationship-context:application-flow-edge');
  if (/websocket|subscribe|realtime/.test(relationshipText)) for (const n of ['websocket-realtime', 'graphql-advanced']) add(n, 6, 'relationship-context:realtime-edge');
  match(/graphql/, ['graphql-security', 'graphql-advanced', 'api-testing'], 7, 'graphql');
  match(/jwt|oauth|oidc|sso|saml|login|session|token|cookie|mfa|otp|password|reset|forgot|recovery/, ['authentication', 'session-jwt-oauth', 'oauth-oidc-deep', 'session-management-deep', 'password-reset-account-recovery'], 6, 'auth-signal');
  match(/react|vue|angular|next|nuxt|spa|dom|frontend|javascript|typescript|bff|ssr/, ['browser-testing', 'xss', 'technology-stacks', 'modern-architecture-microservices'], 6, 'frontend-signal');
  match(/sql|mysql|postgres|mssql|oracle|sqlite|prisma|sequelize|nosql|mongo|redis/, ['sql-nosql-injection'], 6, 'database-signal');
  match(/template|jinja|twig|freemarker|velocity|ssti|handlebars/, ['ssti-command-injection'], 6, 'template-signal');
  match(/upload|filename|multipart|image|media|attachment|avatar|archive|zip|pdf|svg/, ['file-upload-traversal-lfi', 'file-handling-deep'], 6, 'file-signal');
  match(/traversal|download|file|path|lfi|rfi/, ['file-upload-traversal-lfi', 'file-handling-deep'], 5, 'file-signal');
  match(/redirect|returnurl|next=|continue=|callback|code|pkce|redirect_uri/, ['csrf-cors-redirects', 'oauth-oidc-deep'], 5, 'redirect-oauth-signal');
  match(/cors|access-control-allow-origin/, ['csrf-cors-redirects'], 5, 'cors-signal');
  match(/csrf|state.chang|checkout|payment|order|transfer|invite|role|password|approval|refund|coupon|discount|workflow|cart|billing|subscription/, ['csrf-cors-redirects', 'business-logic', 'business-workflow-modeling'], 6, 'workflow-signal');
  match(/tenant|org|organization|workspace|team|account|owner|user|profile|member|multi-tenant/, ['tenant-isolation-authz', 'multi-tenant-deep', 'authz-testing', 'api-testing'], 6, 'tenant-signal');
  match(/race|coupon|redeem|discount|refund|quota|limit|concurrent|toctou|idempotency|balance|transfer/, ['race-conditions', 'race-advanced', 'business-logic', 'api-workflows-mass-assignment'], 6, 'race-signal');
  match(/openapi|swagger|api|rest|json|endpoint|mass assignment|over-posting|versioning|api key|webhook/, ['api-testing', 'api-workflows-mass-assignment'], 5, 'api-signal');
  match(/xml|xxe|soap|svg|docx|xlsx/, ['xxe-ssrf'], 6, 'xml-signal');
  match(/ssrf|fetch|proxy|url=|webhook|image|metadata|169\.254|internal url/, ['xxe-ssrf', 'cloud-native-storage-cicd'], 6, 'ssrf-cloud-signal');
  match(/cache|cdn|vary|x-forwarded|host|smuggl|cli\.te|te:|prototype|deserial|hpp|parameter pollution/, ['cache-poisoning-smuggling'], 6, 'parser-cache-signal');
  match(/xss|script|html|reflection|innerhtml|document\.write|stored xss|markdown|llm|prompt injection|rag|agent/, ['xss', 'llm-ai-application-security'], 6, 'xss-llm-signal');
  match(/s3|bucket|gcs|azure blob|serverless|lambda|ci\/?cd|github actions|artifact|storage|signed url|cloud|kubernetes/, ['cloud-native-storage-cicd', 'modern-architecture-microservices'], 7, 'cloud-signal');
  match(/websocket|socket\.io|sse|realtime|real-time|subscription|signalr/, ['websocket-realtime', 'graphql-advanced'], 8, 'realtime-signal');
  match(/gateway|microservice|service mesh|bff|trust header|x-forwarded|internal api|serverless|ssr/, ['modern-architecture-microservices', 'technology-stacks'], 7, 'architecture-signal');
  match(/prompt injection|llm|rag|vector|agent|tool use|system prompt|ai assistant/, ['llm-ai-application-security'], 9, 'llm-signal');
  match(/command|ping|exec|shell|subprocess/, ['ssti-command-injection'], 5, 'command-signal');
  match(/aws|gcp|azure|cloud|lambda|kubernetes|docker|metadata|gateway|nginx|apache|iis|node|express|django|flask|rails|spring/, ['technology-stacks'], 4, 'tech-signal');
  for (const c of input.categories ?? []) {
    const m: Record<string, string> = { xss: 'xss', sqli: 'sql-nosql-injection', nosqli: 'sql-nosql-injection', ssti: 'ssti-command-injection', command_injection: 'ssti-command-injection', xxe: 'xxe-ssrf', ssrf: 'xxe-ssrf', file_upload: 'file-handling-deep', path_traversal: 'file-handling-deep', lfi: 'file-handling-deep', csrf: 'csrf-cors-redirects', cors: 'csrf-cors-redirects', open_redirect: 'csrf-cors-redirects', auth: 'authentication', session: 'session-management-deep', jwt: 'session-jwt-oauth', oauth: 'oauth-oidc-deep', tenant_isolation: 'multi-tenant-deep', idor: 'authz-testing', bola: 'authz-testing', bfla: 'authz-testing', graphql_authz: 'graphql-advanced', business_logic: 'business-workflow-modeling', race_condition: 'race-advanced', cache_poisoning: 'cache-poisoning-smuggling', host_header: 'cache-poisoning-smuggling', hpp: 'cache-poisoning-smuggling', prototype_pollution: 'cache-poisoning-smuggling', insecure_deserialization: 'cache-poisoning-smuggling', request_smuggling: 'cache-poisoning-smuggling', mass_assignment: 'api-workflows-mass-assignment', api: 'api-testing' };
    if (m[c]) add(m[c]!, 6, `category:${c}`);
  }
  // Cross-playbook graph expansion: related methodology from already-strong skills.
  const topBeforeGraph = [...scores.entries()].sort((a, b) => b[1].score - a[1].score).slice(0, 3).map(([n]) => n);
  for (const name of topBeforeGraph) {
    const sk = getSkill(name);
    if (!sk) continue;
    const relatedBlock = sk.content.match(/## Related playbooks\s*\n([\s\S]*?)(?=\n## |$)/i)?.[1] ?? '';
    const related = relatedBlock.split(/[,\n]/).map((x) => x.replace(/^[-*\s]+/, '').trim().replace(/[.\"'`]+$/g, '').trim()).filter((x) => valid.includes(x));
    for (const rel of related.slice(0, 6)) add(rel, 2, `related-to:${name}`);
  }
  return [...scores.entries()].map(([name, v]) => ({ name, title: SKILL_META[name]!.title, score: v.score, reasons: v.reasons, tags: SKILL_META[name]!.tags })).sort((a, b) => b.score - a.score || a.name.localeCompare(b.name));
}

/** Dynamic playbook recommendation from role, recon technology/auth signals, findings and operator focus. */
export function recommendSkills(input: SkillRecommendationInput): string[] {
  const limit = Math.min(Math.max(input.limit ?? 6, 1), 12);
  return scoreSkills(input).slice(0, limit).map((x) => x.name);
}

export interface PlaybookRetrievalResult {
  selected: Array<{ name: string; title: string; hash: string; score: number; reasons: string[]; content: string; approxTokens: number; truncated: boolean }>;
  recommended: string[];
  omitted: Array<{ name: string; score: number; reason: string }>;
  approxTokens: number;
  tokenBudget: number;
}

/**
 * Token-budget-aware retrieval with actual playbook content. Higher-scored playbooks are loaded in full
 * (or long-section-trimmed) until budget is reached; remaining recommendations are explicitly marked as
 * NOT LOADED so agents must call drift_skill before relying on them.
 */
export function retrievePlaybooks(input: SkillRecommendationInput & { tokenBudget?: number; maxSkills?: number }): PlaybookRetrievalResult {
  const scored = scoreSkills(input);
  const tokenBudget = Math.max(1200, Math.min(120000, Math.round(input.tokenBudget ?? 18000)));
  const maxSkills = Math.min(Math.max(input.maxSkills ?? 5, 1), 8);
  const selected: PlaybookRetrievalResult['selected'] = [];
  const omitted: PlaybookRetrievalResult['omitted'] = [];
  let usedTokens = 0;
  for (const sc of scored.slice(0, Math.max(maxSkills, Math.min(scored.length, 8)))) {
    const sk = getSkill(sc.name);
    if (!sk) continue;
    if (selected.length >= maxSkills) { omitted.push({ name: sc.name, score: sc.score, reason: 'maxSkills cap' }); continue; }
    const allocated = Math.min(tokenBudget - usedTokens, Math.max(1200, Math.floor(tokenBudget / Math.min(maxSkills, 4))));
    if (allocated < 600) { omitted.push({ name: sc.name, score: sc.score, reason: 'token budget' }); continue; }
    const maxChars = Math.floor(allocated * 3.6);
    let content = sk.content;
    let truncated = false;
    if (content.length > maxChars) { content = content.slice(0, maxChars).replace(/\n[^\n]*$/, '') + '\n\n[playbook truncated by prompt token budget — call drift_skill action=load name=' + sk.name + ' for full text]'; truncated = true; }
    const approxTokens = Math.ceil(content.length / 4);
    usedTokens += approxTokens;
    selected.push({ name: sk.name, title: sk.title, hash: skillHash(sk.content), score: sc.score, reasons: sc.reasons, content, approxTokens, truncated });
  }
  const selectedNames = new Set(selected.map((x) => x.name));
  for (const sc of scored) if (!selectedNames.has(sc.name) && !omitted.some((o) => o.name === sc.name)) omitted.push({ name: sc.name, score: sc.score, reason: 'not in retrieved top set — call drift_skill to load' });
  return { selected, recommended: scored.map((x) => x.name).slice(0, 10), omitted: omitted.slice(0, 12), approxTokens: usedTokens, tokenBudget };
}

/** Cross-playbook methodology bundles for multi-methodology hypotheses. */
export function recommendPlaybookBundles(input: SkillRecommendationInput & { limit?: number }): Array<{ id: string; title: string; skills: string[]; rationale: string }> {
  const hay = [...(input.categories ?? []), ...(input.keywords ?? []), input.query ?? '', ...(input.endpoints ?? []), ...(input.technologies ?? [])].join(' ').toLowerCase();
  const bundles: Array<{ id: string; title: string; test: RegExp; skills: string[]; rationale: string }> = [
    { id: 'api-authz-tenant-workflow', title: 'API authorization + tenant isolation + workflow', test: /api|graphql|idor|bola|bfla|tenant|organization|workspace|member|invite|workflow|order|checkout|payment|role|permission/, skills: ['authz-testing', 'tenant-isolation-authz', 'multi-tenant-deep', 'business-workflow-modeling', 'api-workflows-mass-assignment', 'authentication'], rationale: 'Cross-tenant/object authorization bugs often require identity, tenant ownership and workflow-step analysis together.' },
    { id: 'auth-session-oauth-reset', title: 'Authentication + sessions + OAuth/OIDC + recovery', test: /auth|login|session|cookie|jwt|oauth|oidc|sso|reset|forgot|mfa|otp|token|password/, skills: ['authentication', 'session-jwt-oauth', 'oauth-oidc-deep', 'session-management-deep', 'password-reset-account-recovery'], rationale: 'Authentication boundary breaks span login, token/session lifecycle, recovery and federation flows.' },
    { id: 'browser-xss-csrf-session', title: 'Browser + XSS + CSRF/session', test: /xss|browser|dom|spa|react|vue|angular|csrf|cors|redirect|session|cookie|markdown|stored/, skills: ['browser-testing', 'xss', 'csrf-cors-redirects', 'session-management-deep'], rationale: 'Client-side execution impact depends on origin context, browser flow, cookies/CSRF and session boundaries.' },
    { id: 'file-upload-storage-ssrf', title: 'File handling + storage + SSRF/XXE', test: /upload|download|file|attachment|avatar|archive|storage|bucket|s3|signed|ssrf|xxe|xml|pdf|image/, skills: ['file-handling-deep', 'file-upload-traversal-lfi', 'xxe-ssrf', 'cloud-native-storage-cicd'], rationale: 'File features combine parser validation, traversal/storage access, SSRF/XXE and CDN/signed URL boundaries.' },
    { id: 'business-race-state', title: 'Business workflow + race/TOCTOU', test: /business|workflow|checkout|payment|refund|coupon|discount|race|concurrent|limit|quota|balance|transfer|order|idempotency/, skills: ['business-workflow-modeling', 'business-logic', 'race-advanced', 'race-conditions', 'api-workflows-mass-assignment'], rationale: 'Economic/workflow abuse frequently arises from multi-step invariants combined with concurrency windows.' },
    { id: 'graphql-realtime-architecture', title: 'GraphQL + WebSocket + modern architecture', test: /graphql|websocket|socket|realtime|sse|subscription|gateway|microservice|bff|spa|serverless|ssr|grpc/, skills: ['graphql-advanced', 'graphql-security', 'websocket-realtime', 'modern-architecture-microservices'], rationale: 'Modern distributed/API surfaces need schema/field authz, realtime channel authorization and gateway trust-boundary checks.' },
  ];
  const matched = bundles.filter((b) => b.test.test(hay));
  if (!matched.length) {
    const roleDefaults = roleDefaultsForBundle(input.roleId);
    return [{ id: 'role-methodology', title: 'Role methodology bundle', skills: roleDefaults.skills, rationale: roleDefaults.rationale }];
  }
  return matched.slice(0, Math.min(Math.max(input.limit ?? 2, 1), 4)).map((b) => ({ id: b.id, title: b.title, skills: b.skills, rationale: b.rationale }));
}

function roleDefaultsForBundle(roleId?: string): { skills: string[]; rationale: string } {
  if (roleId === 'verifier' || roleId === 'retester' || roleId === 'validator') return { skills: ['verification', 'reporting'], rationale: 'Verification quality depends on evidence/control and severity/reporting standards.' };
  if (roleId === 'chain_analyst') return { skills: ['chain-analysis', 'verification', 'impact-escalation'], rationale: 'Chains require relationship reasoning, fresh evidence and impact calibration.' };
  if (roleId === 'planner') return { skills: ['engagement-planning', 'technology-stacks', 'web-testing', 'api-testing'], rationale: 'Planner methodology spans exploration planning and architecture-specific testing.' };
  return { skills: ['web-testing', 'api-testing', 'engagement-planning', 'verification'], rationale: 'General assessment methodology baseline.' };
}

// Per-file mtime/size-validated cache: playbook retrieval and repeated catalog reads no longer re-read 38 files on every call,
// while edits to a skill file invalidate automatically. Bounded to the fixed skill metadata set.
const skillFileCache = new Map<string, { mtimeMs: number; size: number; skill: SkillInfo }>();
const skillCacheStats = { hits: 0, misses: 0 };

function loadSkillFile(name: string, meta: { title: string; description: string; tags: string[]; roles: string[] }, dir: string): SkillInfo {
  const file = path.join(dir, `${name}.md`);
  let st: fs.Stats | null = null;
  try { st = fs.statSync(file); } catch { st = null; }
  if (st) {
    const cached = skillFileCache.get(file);
    if (cached && cached.mtimeMs === st.mtimeMs && cached.size === st.size) {
      skillCacheStats.hits++;
      return cached.skill;
    }
  }
  skillCacheStats.misses++;
  let content = '';
  try {
    content = fs.readFileSync(file, 'utf8');
  } catch {
    content = `# ${meta.title}\n\nSkill file missing.`;
  }
  const skill: SkillInfo = { name, ...meta, content, bytes: Buffer.byteLength(content) };
  if (st) skillFileCache.set(file, { mtimeMs: st.mtimeMs, size: st.size, skill });
  return skill;
}

export function listSkills(): SkillInfo[] {
  const dir = skillsDir();
  const out: SkillInfo[] = [];
  for (const [name, meta] of Object.entries(SKILL_META)) out.push(loadSkillFile(name, meta, dir));
  return out;
}

export function getSkill(name: string): SkillInfo | undefined {
  const dir = skillsDir();
  const meta = SKILL_META[name];
  if (meta) return loadSkillFile(name, meta, dir);
  const lower = String(name ?? '').toLowerCase();
  const entry = Object.entries(SKILL_META).find(([n, m]) => n.toLowerCase() === lower || m.title.toLowerCase() === lower);
  if (!entry) return undefined;
  return loadSkillFile(entry[0], entry[1], dir);
}

/** Lightweight diagnostics for tests/health: cache hit/miss counts for skill file reads. */
export function skillCacheDiagnostics(): { entries: number; hits: number; misses: number } {
  return { entries: skillFileCache.size, hits: skillCacheStats.hits, misses: skillCacheStats.misses };
}

export function resolveSkillNames(input: unknown): string[] {
  if (!Array.isArray(input)) return [];
  const valid = new Set(Object.keys(SKILL_META));
  return [...new Set(input.map(String).filter((s) => valid.has(s)))];
}

export interface ExternalToolInfo {
  name: string;
  description: string;
  installed: boolean;
  path: string;
  version: string;
}

const EXTERNAL_TOOLS: Array<{ name: string; description: string; args: string[] }> = [
  { name: 'nmap', description: 'Network/port scanner (DRIFT uses built-in scope-filtered TCP connect scan primarily)', args: ['--version'] },
  { name: 'nuclei', description: 'Template-based scanner — available to agents only via the confined nuclei adapter', args: ['-version'] },
  { name: 'subfinder', description: 'Passive subdomain discovery — confined adapter; requires explicit passive-OSINT opt-in', args: ['-version'] },
  { name: 'httpx', description: 'HTTP probing toolkit — confined adapter via drift_tool', args: ['-version'] },
  { name: 'ffuf', description: 'Content/parameter fuzzer — confined adapter via drift_tool', args: ['-V'] },
  { name: 'katana', description: 'JS-aware crawler — confined adapter via drift_tool', args: ['-version'] },
  { name: 'naabu', description: 'Port scanner — confined adapter via drift_tool', args: ['-version'] },
  { name: 'dnsx', description: 'DNS toolkit — confined adapter via drift_tool', args: ['-version'] },
  { name: 'semgrep', description: 'Local source SAST (OSS, local rules only) — confined adapter via drift_tool', args: ['--version'] },
  { name: 'sqlmap', description: 'SQL injection tool', args: ['--version'] },
  { name: 'curl', description: 'Command-line HTTP client', args: ['--version'] },
  { name: 'openssl', description: 'TLS/crypto toolkit', args: ['version'] },
  { name: 'git', description: 'Source control', args: ['--version'] },
];

let externalCache: { at: number; tools: ExternalToolInfo[] } | null = null;

/** Detect optional external binaries for the Tool Management screen. DRIFT agents never execute these directly. */
export function detectExternalTools(force = false): ExternalToolInfo[] {
  if (!force && externalCache && Date.now() - externalCache.at < 60000) return externalCache.tools;
  // Availability detection only — never executes binaries during health/catalog refresh.
  const pathDirs = String(process.env.PATH ?? '').split(path.delimiter).filter(Boolean);
  const exts = process.platform === 'win32' ? ['.exe', '.cmd', '.bat', ''] : [''];
  const isExec = (p: string): boolean => { try { const st = fs.statSync(p); return st.isFile() && (process.platform === 'win32' || (st.mode & 0o111) !== 0); } catch { return false; } };
  const find = (name: string): string => {
    // Honor the same operator configuration the adapters use: DRIFT_TOOL_<NAME>_PATH and DRIFT_TOOLS_DIR, then PATH.
    const key = `DRIFT_TOOL_${name.toUpperCase().replace(/[^A-Z0-9]/g, '_')}_PATH`;
    if (process.env[key] && isExec(process.env[key]!)) return process.env[key]!;
    if (process.env.DRIFT_TOOLS_DIR) for (const e of exts) { const p = path.join(process.env.DRIFT_TOOLS_DIR, name + e); if (isExec(p)) return p; }
    for (const dir of pathDirs) for (const e of exts) { const p = path.join(dir, name + e); if (isExec(p)) return p; }
    return '';
  };
  const tools: ExternalToolInfo[] = EXTERNAL_TOOLS.map((t) => {
    const p = find(t.name);
    return { name: t.name, description: t.description, installed: Boolean(p), path: p, version: '' };
  });
  externalCache = { at: Date.now(), tools };
  return tools;
}