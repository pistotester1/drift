import fs from 'node:fs';
import path from 'node:path';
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
  { name: 'drift_recon', label: 'Recon & probes', category: 'Recon', risk: 'network', description: 'dns, tls, ports, subdomains, fingerprint, robots, security_headers, cors, methods, sensitive_paths, crawl, js_analysis (AST), openapi, graphql, jwt_analyze, content_discovery, parameters, auth_surface, api_inventory, playbook.', roles: ALL },
  { name: 'drift_test', label: 'Controlled vulnerability tests', category: 'Hunting', risk: 'network', description: 'Differential, XSS, SQLi/NoSQLi, SSTI, command injection, path traversal, open redirect, CORS, host header, cache, HPP, prototype pollution, SSRF callback, authz matrix, workflow and race tests with baseline controls.', roles: ALL },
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
  { name: 'drift_plan', label: 'Plan & coverage', category: 'Orchestration', risk: 'internal', description: 'Maintain the engagement plan/checklist and coverage status. Read-only for verifier and retest roles.', roles: ['assessment', 'specialist', 'verifier', 'retest'] },
  { name: 'drift_assets', label: 'Attack surface assets', category: 'Recon', risk: 'read', description: 'Query assets automatically discovered for this project (domains, IPs, endpoints, services, technologies, parameters).', roles: ALL },
  { name: 'drift_skill', label: 'Security playbooks', category: 'Knowledge', risk: 'read', description: 'List, recommend or load built-in security methodology playbooks (26 structured playbooks, multi-load and role/recon-aware recommendations).', roles: ALL },
  { name: 'drift_planner', label: 'Exploration graph & planning', category: 'Orchestration', risk: 'internal', description: 'Maintain persistent exploration hypotheses/edges, inspect prioritized frontier, seed from coverage gaps/assets and record hypothesis status to avoid duplicate work.', roles: ['assessment', 'specialist', 'planner', 'review'] },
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
};

export interface SkillRecommendationInput {
  roleId?: string;
  profile?: string;
  technologies?: string[];
  categories?: string[];
  authTypes?: string[];
  endpoints?: string[];
  keywords?: string[];
  limit?: number;
}

/** Dynamic playbook recommendation from role, recon technology/auth signals, findings and operator focus. */
export function recommendSkills(input: SkillRecommendationInput): string[] {
  const valid = Object.keys(SKILL_META);
  const scores = new Map<string, number>();
  const add = (name: string, score: number) => { if (valid.includes(name)) scores.set(name, (scores.get(name) ?? 0) + score); };
  for (const name of valid) if (SKILL_META[name].roles.includes(input.roleId ?? 'assessment')) add(name, 1);
  const roleDefaults: Record<string, string[]> = {
    lead: ['engagement-planning', 'web-testing', 'api-testing', 'verification'],
    planner: ['engagement-planning', 'recon-playbook'],
    recon: ['recon-playbook', 'api-testing', 'browser-testing'],
    web: ['web-testing', 'xss', 'csrf-cors-redirects', 'file-upload-traversal-lfi', 'browser-testing'],
    api: ['api-testing', 'authz-testing', 'tenant-isolation-authz', 'graphql-security', 'api-workflows-mass-assignment'],
    auth: ['authentication', 'session-jwt-oauth'],
    authz: ['authz-testing', 'tenant-isolation-authz'],
    business_logic: ['business-logic', 'race-conditions', 'api-workflows-mass-assignment'],
    injection: ['sql-nosql-injection', 'ssti-command-injection', 'xxe-ssrf', 'file-upload-traversal-lfi'],
    browser: ['browser-testing', 'xss', 'csrf-cors-redirects'],
    validator: ['verification'],
    verifier: ['verification'],
    retester: ['verification'],
    chain_analyst: ['chain-analysis', 'verification'],
    impact_escalation: ['impact-escalation', 'verification'],
    reporter: ['reporting', 'verification'],
    reviewer: ['verification', 'engagement-planning'],
  };
  for (const n of roleDefaults[input.roleId ?? 'lead'] ?? []) add(n, 8);
  const hay = [...(input.technologies ?? []), ...(input.categories ?? []), ...(input.authTypes ?? []), ...(input.endpoints ?? []), ...(input.keywords ?? []), input.profile ?? ''].join(' ').toLowerCase();
  const match = (re: RegExp, names: string[]) => { if (re.test(hay)) for (const n of names) add(n, 6); };
  match(/graphql/, ['graphql-security', 'api-testing']);
  match(/jwt|oauth|oidc|sso|saml|login|session|token|cookie|mfa|otp|password|reset/, ['authentication', 'session-jwt-oauth']);
  match(/react|vue|angular|next|spa|dom|frontend|javascript|typescript/, ['browser-testing', 'xss', 'technology-stacks']);
  match(/sql|mysql|postgres|mssql|oracle|sqlite|prisma|sequelize|nosql|mongo|redis/, ['sql-nosql-injection']);
  match(/template|jinja|twig|freemarker|velocity|ssti|handlebars/, ['ssti-command-injection']);
  match(/upload|filename|multipart|image|media|attachment/, ['file-upload-traversal-lfi']);
  match(/traversal|download|file|path|lfi|rfi/, ['file-upload-traversal-lfi']);
  match(/redirect|returnurl|next=|continue=|callback/, ['csrf-cors-redirects']);
  match(/cors|access-control-allow-origin/, ['csrf-cors-redirects']);
  match(/csrf|state.chang|checkout|payment|order|transfer|invite|role|password/, ['csrf-cors-redirects', 'business-logic']);
  match(/tenant|org|organization|workspace|team|account|owner|user|profile|member/, ['tenant-isolation-authz', 'authz-testing', 'api-testing']);
  match(/race|coupon|redeem|discount|refund|quota|limit|approval|workflow|checkout|payment|subscription|invite/, ['race-conditions', 'business-logic', 'api-workflows-mass-assignment']);
  match(/openapi|swagger|api|rest|json|endpoint/, ['api-testing', 'api-workflows-mass-assignment']);
  match(/xml|xxe|soap|svg|docx|xlsx/, ['xxe-ssrf']);
  match(/ssrf|fetch|proxy|url=|webhook|image/, ['xxe-ssrf']);
  match(/cache|cdn|vary|x-forwarded|host|smuggl|cli\.te|te:|prototype|deserial/, ['cache-poisoning-smuggling']);
  match(/xss|script|html|reflection|innerhtml|document\.write/, ['xss']);
  match(/command|ping|exec|shell|subprocess/, ['ssti-command-injection']);
  match(/aws|gcp|azure|cloud|lambda|kubernetes|docker|metadata|gateway|nginx|apache|iis|node|express|django|flask|rails|spring/, ['technology-stacks', 'xxe-ssrf']);
  for (const c of input.categories ?? []) {
    const m: Record<string, string> = { xss: 'xss', sqli: 'sql-nosql-injection', nosqli: 'sql-nosql-injection', ssti: 'ssti-command-injection', command_injection: 'ssti-command-injection', xxe: 'xxe-ssrf', ssrf: 'xxe-ssrf', file_upload: 'file-upload-traversal-lfi', path_traversal: 'file-upload-traversal-lfi', lfi: 'file-upload-traversal-lfi', csrf: 'csrf-cors-redirects', cors: 'csrf-cors-redirects', open_redirect: 'csrf-cors-redirects', auth: 'authentication', session: 'session-jwt-oauth', jwt: 'session-jwt-oauth', oauth: 'session-jwt-oauth', tenant_isolation: 'tenant-isolation-authz', idor: 'authz-testing', bola: 'authz-testing', bfla: 'authz-testing', graphql_authz: 'graphql-security', business_logic: 'business-logic', race_condition: 'race-conditions', cache_poisoning: 'cache-poisoning-smuggling', host_header: 'cache-poisoning-smuggling', hpp: 'cache-poisoning-smuggling', prototype_pollution: 'cache-poisoning-smuggling', insecure_deserialization: 'cache-poisoning-smuggling', request_smuggling: 'cache-poisoning-smuggling', mass_assignment: 'api-workflows-mass-assignment', api: 'api-testing' };
    if (m[c]) add(m[c], 5);
  }
  return [...scores.entries()].sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0])).slice(0, Math.min(Math.max(input.limit ?? 6, 1), 10)).map(([n]) => n);
}

export function listSkills(): SkillInfo[] {
  const dir = skillsDir();
  const out: SkillInfo[] = [];
  for (const [name, meta] of Object.entries(SKILL_META)) {
    const file = path.join(dir, `${name}.md`);
    let content = '';
    try {
      content = fs.readFileSync(file, 'utf8');
    } catch {
      content = `# ${meta.title}\n\nSkill file missing.`;
    }
    out.push({ name, ...meta, content, bytes: Buffer.byteLength(content) });
  }
  return out;
}

export function getSkill(name: string): SkillInfo | undefined {
  return listSkills().find((s) => s.name === name || s.title.toLowerCase() === name.toLowerCase());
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
  { name: 'subfinder', description: 'Passive subdomain discovery (DRIFT uses scope-filtered DNS enum)', args: ['-version'] },
  { name: 'httpx', description: 'HTTP probing toolkit — confined adapter or built-in reachable via drift_tool', args: ['-version'] },
  { name: 'ffuf', description: 'Content/parameter fuzzer — confined adapter available via drift_tool', args: ['-V'] },
  { name: 'sqlmap', description: 'SQL injection tool', args: ['--version'] },
  { name: 'curl', description: 'Command-line HTTP client', args: ['--version'] },
  { name: 'openssl', description: 'TLS/crypto toolkit', args: ['version'] },
  { name: 'git', description: 'Source control', args: ['--version'] },
];

let externalCache: { at: number; tools: ExternalToolInfo[] } | null = null;

/** Detect optional external binaries for the Tool Management screen. DRIFT agents never execute these directly. */
export function detectExternalTools(_force = false): ExternalToolInfo[] {
  if (externalCache && Date.now() - externalCache.at < 60000) return externalCache.tools;
  // Path/availability detection only — never executes binaries during health/catalog refresh.
  const pathDirs = String(process.env.PATH ?? '').split(path.delimiter).filter(Boolean);
  const exts = process.platform === 'win32' ? ['.exe', '.cmd', '.bat', ''] : [''];
  const find = (name: string): string => {
    for (const dir of pathDirs) for (const e of exts) {
      const p = path.join(dir, name + e);
      try {
        const st = fs.statSync(p);
        if (st.isFile() && (process.platform === 'win32' || (st.mode & 0o111) !== 0)) return p;
      } catch { /* keep looking */ }
    }
    return '';
  };
  const tools: ExternalToolInfo[] = EXTERNAL_TOOLS.map((t) => {
    const p = find(t.name);
    return { name: t.name, description: t.description, installed: Boolean(p), path: p, version: '' };
  });
  externalCache = { at: Date.now(), tools };
  return tools;
}