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

const ALL = ['assessment', 'specialist', 'verifier', 'retest'];
const READ_ALL = ['assessment', 'specialist', 'verifier', 'retest'];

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
  { name: 'drift_save_finding', label: 'Save candidate finding', category: 'Findings', risk: 'internal', description: 'Save an evidence-backed candidate finding; independent verification follows.', roles: ['assessment', 'specialist'] },
  { name: 'drift_update_finding', label: 'Refine candidate', category: 'Findings', risk: 'internal', description: 'Update your own candidate narrative/severity/reproduction fields.', roles: ['assessment', 'specialist'] },
  { name: 'drift_note', label: 'Activity note', category: 'Orchestration', risk: 'internal', description: 'Record notes, phase and progress checkpoints.', roles: ALL },
  { name: 'drift_finish', label: 'Finish assessment', category: 'Orchestration', risk: 'internal', description: 'Signal assessment completion with summary, coverage and unresolved areas.', roles: ['assessment'] },
  { name: 'drift_submit_verdict', label: 'Verification verdict', category: 'Verification', risk: 'internal', description: 'Verifier-only verdict: confirmed / potential / inconclusive / falsified. Confirmed needs fresh verifier evidence.', roles: ['verifier'] },
  { name: 'drift_submit_retest_verdict', label: 'Retest verdict', category: 'Verification', risk: 'internal', description: 'Retest-only verdict: still_present / fixed / partial / inconclusive, with fresh evidence.', roles: ['retest'] },
  { name: 'drift_delegate', label: 'Delegate to specialist', category: 'Multi-agent', risk: 'orchestration', description: 'Lead agent launches a scoped specialist Pi session (recon, web, api, auth, authz, injection, business-logic, review) that returns a summary and saves evidence-backed findings.', roles: ['assessment'] },
  { name: 'drift_memory', label: 'Project knowledge', category: 'Memory', risk: 'internal', description: 'Search/remember durable project knowledge (technologies, endpoints, auth model, behavior, dead ends, findings). Read/search only for verifier and retest roles.', roles: ALL },
  { name: 'drift_plan', label: 'Plan & coverage', category: 'Orchestration', risk: 'internal', description: 'Maintain the engagement plan/checklist and coverage status. Read-only for verifier and retest roles.', roles: ['assessment', 'specialist', 'verifier', 'retest'] },
  { name: 'drift_assets', label: 'Attack surface assets', category: 'Recon', risk: 'read', description: 'Query assets automatically discovered for this project (domains, IPs, endpoints, services, technologies, parameters).', roles: ALL },
  { name: 'drift_skill', label: 'Security playbooks', category: 'Knowledge', risk: 'read', description: 'List or load built-in security testing playbooks/skills by name.', roles: ALL },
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
  { id: 'recon', title: 'Recon Specialist', description: 'Attack-surface mapping, crawling, JS analysis, specs and port/TLS discovery.', focus: 'Map the in-scope attack surface with recon, crawl, js_analysis, openapi, subdomains/tls/ports (only in scope). Record assets and durable facts. Avoid deep exploitation; save findings only for concrete exposed secrets or high-signal issues with evidence.', skills: ['recon-playbook', 'verification'], defaultMaxTurns: 10 },
  { id: 'web', title: 'Web Application Specialist', description: 'Web flows, sessions, XSS, CSRF, redirects, uploads and client-side testing.', focus: 'Test browser/web application behavior: authentication/session flows, reflected/stored/DOM XSS, CSRF, open redirects, file upload, path traversal/LFI, information disclosure and client-side logic. Use the browser where JS-rendered.', skills: ['web-testing', 'injection-testing'], defaultMaxTurns: 14 },
  { id: 'api', title: 'API Specialist', description: 'REST/GraphQL API discovery, BOLA/BFLA, mass assignment, token and injection testing.', focus: 'Focus on APIs: schema/spec discovery, BOLA/IDOR, BFLA, excessive data exposure, mass assignment, auth/token/JWT weaknesses, API injection and SSRF. Use two sessions for authorization comparisons.', skills: ['api-testing', 'authz-testing'], defaultMaxTurns: 14 },
  { id: 'auth', title: 'Authentication Specialist', description: 'Login, session, JWT, OAuth/OIDC, SSO, password-reset and MFA authentication flow weaknesses.', focus: 'Map and test authentication surfaces: login/registration/password-reset flows, session cookie flags and rotation, JWT signing/claim/expiry/key handling, OAuth/OIDC redirect URI/state/PKCE/token leakage, SSO assertions, MFA bypass, account enumeration and API key handling. Use dedicated test identities; validate with baseline/control comparisons and capture fresh evidence.', skills: ['api-testing', 'authz-testing', 'web-testing'], defaultMaxTurns: 14 },
  { id: 'authz', title: 'Access Control Specialist', description: 'Systematic IDOR/BOLA/BFLA and privilege-escalation analysis across identities and roles.', focus: 'Build an identity/endpoint access matrix and hunt horizontal and vertical authorization flaws: IDOR/BOLA/BFLA, privilege escalation, forced browsing, ownership changes, hidden methods, GraphQL object access. Use drift_test action=authz_matrix with multiple authorized identities and compare actual response content, not status codes alone. Prove with cross-identity responses.', skills: ['authz-testing'], defaultMaxTurns: 14 },
  { id: 'injection', title: 'Injection Specialist', description: 'XSS, SQLi/NoSQLi, SSTI, command/XXE, SSRF and traversal validation with controlled probes.', focus: 'Hunt injection classes with baseline/control pairs: XSS (including DOM via browser), SQLi/NoSQLi, command/SSTI, XXE, SSRF, LFI/path traversal. Use minimal non-destructive payloads and prove impact.', skills: ['injection-testing', 'web-testing'], defaultMaxTurns: 14 },
  { id: 'business-logic', title: 'Business Logic Specialist', description: 'Workflow abuse, state machine skips, parameter tampering, race conditions and quota bypass.', focus: 'Analyze business workflows and state transitions: step skipping, price/quantity/role tampering, coupon/referral abuse, race conditions with minimal requests, token/link reuse, quota bypass. Use drift_test workflow/race actions to test state-aware sequences and compare behavior against expected business rules. Use dedicated accounts/data and avoid real payments.', skills: ['business-logic'], defaultMaxTurns: 12 },
  { id: 'review', title: 'Technical Review Specialist', description: 'Final coverage, evidence quality and finding calibration review before assessment completion.', focus: 'Review the task plan, coverage ledger gaps, saved candidate findings and evidence quality. Do not duplicate testing or invent new findings; identify weak evidence, inconsistent severity/confidence, unresolved coverage gaps, duplicate candidates and clear next steps for the lead. You may record coverage notes and update memory; recommend concrete follow-up tests for the lead.', skills: ['verification'], defaultMaxTurns: 6 },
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

const SKILL_META: Record<string, { title: string; description: string; tags: string[]; roles: string[] }> = {
  'recon-playbook': { title: 'Recon & Attack Surface Playbook', description: 'End-to-end reconnaissance, crawling, JS extraction, APIs and asset recording.', tags: ['recon', 'assets', 'crawl', 'openapi'], roles: ['assessment', 'specialist'] },
  'web-testing': { title: 'Web Application Testing', description: 'Auth, access control, injection, SSRF, files and business logic on web apps.', tags: ['web', 'xss', 'csrf'], roles: ['assessment', 'specialist'] },
  'api-testing': { title: 'API Security Testing', description: 'OpenAPI/GraphQL discovery, BOLA/BFLA, mass assignment, JWT and API injection.', tags: ['api', 'bola', 'jwt'], roles: ['assessment', 'specialist'] },
  'authz-testing': { title: 'Authorization Testing (IDOR/BOLA/BFLA)', description: 'Identity matrix method for horizontal and vertical access-control flaws.', tags: ['authz', 'idor', 'bola', 'bfla'], roles: ['assessment', 'specialist'] },
  'injection-testing': { title: 'Injection Testing', description: 'Baseline/control methodology for XSS, SQLi, SSTI, command injection, SSRF.', tags: ['injection', 'xss', 'sqli', 'ssrf'], roles: ['assessment', 'specialist'] },
  'business-logic': { title: 'Business Logic Testing', description: 'Workflow abuse, tampering, race conditions and impact proof.', tags: ['logic', 'race', 'workflow'], roles: ['assessment', 'specialist'] },
  'browser-testing': { title: 'Browser Testing', description: 'Using the controlled Chromium tools for SPA, DOM XSS, flows and screenshots.', tags: ['browser', 'dom', 'spa'], roles: ['assessment', 'specialist'] },
  'verification': { title: 'Evidence & Verification Standard', description: 'Verdict definitions, fresh evidence requirements and retest standard.', tags: ['verification', 'evidence', 'retest'], roles: ['assessment', 'specialist', 'verifier', 'retest'] },
};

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