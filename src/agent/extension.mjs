/**
 * DRIFT Pi extension: exposes the controlled security tool gateway to Pi.
 * This file is loaded with `pi -e extension.mjs --no-builtin-tools --no-extensions`.
 * It deliberately contains no security logic of its own — every call is
 * authorized, scope-checked, approval-gated and audited by the DRIFT server.
 */
import { Type } from 'typebox';

const API_URL = (process.env.DRIFT_API_URL || 'http://127.0.0.1:4310').replace(/\/+$/, '');
const AGENT_TOKEN = process.env.DRIFT_AGENT_TOKEN || '';
const TASK_ID = process.env.DRIFT_TASK_ID || '';
const ROLE = process.env.DRIFT_AGENT_ROLE || 'assessment';

async function callGateway(toolName, args, signal) {
  const res = await fetch(`${API_URL}/internal/agent/tools/${encodeURIComponent(toolName)}`, {
    method: 'POST',
    headers: {
      'content-type': 'application/json',
      'x-agent-token': AGENT_TOKEN,
      'x-agent-role': ROLE,
      'x-drift-task': TASK_ID,
    },
    body: JSON.stringify({ taskId: TASK_ID, role: ROLE, toolName, args: args || {} }),
    signal,
  });
  let payload;
  const text = await res.text();
  try {
    payload = JSON.parse(text);
  } catch {
    payload = { ok: false, text: `Gateway returned HTTP ${res.status}: ${text.slice(0, 500)}` };
  }
  if (!res.ok) {
    const msg = payload?.error?.message || payload?.error || payload?.text || `Gateway HTTP ${res.status}`;
    return { ok: false, text: `ERROR: ${typeof msg === 'string' ? msg : JSON.stringify(msg)}`, data: payload };
  }
  return payload;
}

function makeTool(name, label, description, parameters) {
  return {
    name,
    label,
    description,
    parameters,
    async execute(_toolCallId, params, signal) {
      try {
        const result = await callGateway(name, params, signal);
        const text = typeof result.text === 'string' && result.text.length ? result.text : JSON.stringify(result.data ?? result);
        return {
          content: [{ type: 'text', text }],
          details: result.data && typeof result.data === 'object' ? result.data : { ok: result.ok !== false },
        };
      } catch (err) {
        if (err && (err.name === 'AbortError' || signal?.aborted)) throw err;
        return {
          content: [{ type: 'text', text: `ERROR: tool gateway request failed: ${err?.message || String(err)}` }],
          details: { ok: false, error: String(err?.message || err) },
        };
      }
    },
  };
}

export default function driftExtension(pi) {
  // Backstop: only DRIFT gateway tools may ever execute, even if a built-in tool is re-enabled accidentally.
  pi.on('tool_call', async (event) => {
    if (!String(event.toolName || '').startsWith('drift_')) {
      return { block: true, reason: 'DRIFT agents may only use drift_* gateway tools.' };
    }
    return undefined;
  });

  pi.registerTool(
    makeTool(
      'drift_scope',
      'Task scope and policy',
      'Show the task scope, authorization attestation, state-changing request policy and turn budget. Call this first. Every network action is enforced against this scope by the server.',
      Type.Object({}),
    ),
  );

  pi.registerTool(
    makeTool(
      'drift_http',
      'Controlled HTTP request',
      'Send an HTTP(S) request to an in-scope target through the platform gateway. Captures redacted request/response traffic with a Traffic-ID for evidence. Redirects are followed only within scope. Non-GET/HEAD/OPTIONS methods require operator approval unless pre-approved. Use `session` (any label) to keep a server-side cookie jar across requests for a login flow.',
      Type.Object({
        method: Type.Optional(Type.String({ description: 'GET, HEAD, OPTIONS, POST, PUT, PATCH, DELETE, TRACE (default GET)' })),
        url: Type.String({ description: 'Absolute http:// or https:// URL inside task scope' }),
        headers: Type.Optional(Type.Record(Type.String(), Type.String(), { description: 'Request headers' })),
        body: Type.Optional(Type.String({ description: 'Raw request body' })),
        follow_redirects: Type.Optional(Type.Boolean({ description: 'Follow same/in-scope redirects (default true, max 5)' })),
        timeout_ms: Type.Optional(Type.Number({ description: 'Timeout 1000-120000ms (default 30000)' })),
        insecure_tls: Type.Optional(Type.Boolean({ description: 'Accept self-signed/invalid TLS certificates for this request' })),
        session: Type.Optional(Type.String({ description: 'Optional cookie-jar label, e.g. "user-a" or "user-b", for authenticated testing' })),
      }),
    ),
  );

  pi.registerTool(
    makeTool(
      'drift_browser',
      'Controlled headless browser',
      'Drive a real Chromium browser for browser-based testing, SPAs, DOM XSS and authenticated UI flows. Every browser request is scope-filtered. Actions: navigate(url), snapshot, click(selector), fill(selector,value), press(key,selector?), evaluate_js(script), screenshot(title?,full_page?), cookies, storage, set_headers(headers), clear_cookies, back, reload, wait(selector?|ms?), close. Click, press and evaluate_js may mutate state and require approval unless pre-approved. Use screenshot to create an Artifact-ID for visual evidence.',
      Type.Object({
        action: Type.String({ description: 'navigate | snapshot | click | fill | press | evaluate_js | screenshot | cookies | storage | set_headers | clear_cookies | back | reload | wait | close' }),
        url: Type.Optional(Type.String()),
        selector: Type.Optional(Type.String()),
        value: Type.Optional(Type.String()),
        key: Type.Optional(Type.String()),
        script: Type.Optional(Type.String()),
        full_page: Type.Optional(Type.Boolean()),
        title: Type.Optional(Type.String()),
        headers: Type.Optional(Type.Record(Type.String(), Type.String())),
        timeout_ms: Type.Optional(Type.Number()),
        ms: Type.Optional(Type.Number()),
      }),
    ),
  );

  pi.registerTool(
    makeTool(
      'drift_recon',
      'Reconnaissance and safe probes',
      'Run built-in reconnaissance and safe probes: dns(host,types?), tls(url,port?), ports(host,ports?), subdomains(domain), fingerprint(url), robots(url), security_headers(url), cors(url,origin?), methods(url), sensitive_paths(url,paths?), crawl(url,max_pages?,depth?), js_analysis(url|urls), openapi(url), graphql(url), jwt_analyze(token), content_discovery(url,paths?), playbook(name: web-recon | api-recon | tls-audit, url, extra_paths?). All network actions are scope-filtered; observations are leads, not confirmed vulnerabilities.',
      Type.Object({
        action: Type.String({ description: 'dns | tls | ports | subdomains | fingerprint | robots | security_headers | cors | methods | sensitive_paths | crawl | js_analysis | openapi | graphql | jwt_analyze | content_discovery | parameters | auth_surface | api_inventory | playbook' }),
        url: Type.Optional(Type.String()),
        host: Type.Optional(Type.String()),
        domain: Type.Optional(Type.String()),
        port: Type.Optional(Type.Number()),
        ports: Type.Optional(Type.Any({ description: 'Array of ports, comma list, or range like 8000-8010' })),
        types: Type.Optional(Type.Array(Type.String())),
        paths: Type.Optional(Type.Array(Type.String())),
        wordlist: Type.Optional(Type.Array(Type.String())),
        origin: Type.Optional(Type.String()),
        preflight: Type.Optional(Type.Boolean()),
        timeout_ms: Type.Optional(Type.Number()),
        name: Type.Optional(Type.String({ description: 'Playbook name for action=playbook' })),
        extra_paths: Type.Optional(Type.Array(Type.String())),
        urls: Type.Optional(Type.Array(Type.String(), { description: 'Script URLs for js_analysis' })),
        token: Type.Optional(Type.String({ description: 'JWT string for jwt_analyze (offline decode only)' })),
        max_pages: Type.Optional(Type.Number()),
        depth: Type.Optional(Type.Number()),
        limit: Type.Optional(Type.Number()),
        fetch_source_maps: Type.Optional(Type.Boolean()),
        include_openapi: Type.Optional(Type.Boolean()),
        include_graphql: Type.Optional(Type.Boolean()),
      }),
    ),
  );

  pi.registerTool(
    makeTool(
      'drift_traffic',
      'Captured HTTP traffic',
      'Inspect HTTP traffic captured during this task. action=list (optional search, method, status, limit) returns compact rows; action=get with id returns headers and body excerpts. Sensitive header values are redacted in stored traffic.',
      Type.Object({
        action: Type.Optional(Type.String({ description: 'list (default) or get' })),
        id: Type.Optional(Type.String()),
        search: Type.Optional(Type.String()),
        method: Type.Optional(Type.String()),
        status: Type.Optional(Type.Number()),
        limit: Type.Optional(Type.Number()),
      }),
    ),
  );

  pi.registerTool(
    makeTool('drift_list_findings', 'List task findings', 'List candidate/current findings recorded for this task with id, title, severity and verification status.', Type.Object({})),
  );

  pi.registerTool(
    makeTool(
      'drift_get_finding',
      'Get finding details',
      'Get a finding recorded for this task including description, reproduction steps, captured evidence traffic, prior verification records and retests. Retest/verifier agents should call this with the finding id.',
      Type.Object({ id: Type.Optional(Type.String({ description: 'Finding ID (optional when the task has exactly one finding or is a retest)' })) }),
    ),
  );

  pi.registerTool(
    makeTool(
      'drift_save_finding',
      'Save candidate finding',
      'Record a candidate vulnerability with structured evidence. Requires title, category, severity, description, endpoint, reproduction_steps and at least one machine-verifiable evidence item (traffic id from drift_http/drift_test/recon or artifact id from a browser screenshot/tool output; free-text notes may supplement but cannot replace machine evidence). Saving does NOT confirm the finding: an independent verifier agent will reproduce it later. Do not save speculative scanner output without evidence. Categories: idor, bola, bfla, privilege_escalation, auth, session, oauth, business_logic, xss, dom_xss, mcp_manifest_tampering, mcp_confused_deputy, mcp_prompt_injection, mcp_cross_session_injection, mcp_trust_boundary, sqli, nosqli, command_injection, ssti, xxe, ssrf, csrf, open_redirect, file_upload, path_traversal, lfi, info_disclosure, cors, security_misconfiguration, tls, subdomain_takeover, api, cache_poisoning, cache_deception, request_smuggling, host_header, hpp, prototype_pollution, insecure_deserialization, race_condition, rate_limit, tenant_isolation, mass_assignment, jwt, graphql_authz, webhook, other.',
      Type.Object({
        title: Type.String(),
        category: Type.String(),
        severity: Type.String({ description: 'critical | high | medium | low | info' }),
        confidence: Type.Optional(Type.String({ description: 'high | medium | low' })),
        description: Type.String({ description: 'Technical root cause and observation' }),
        endpoint: Type.String({ description: 'Affected URL or asset' }),
        method: Type.Optional(Type.String()),
        parameter: Type.Optional(Type.String()),
        impact: Type.Optional(Type.String({ description: 'Concrete security/business impact' })),
        remediation: Type.Optional(Type.String()),
        reproduction_steps: Type.Array(Type.String(), { description: 'Ordered, reproducible steps' }),
        evidence: Type.Array(Type.Any(), { description: 'Array of {type:"traffic",id:"trf_..."} | {type:"artifact",id:"art_..."} | {type:"note",title,content}' }),
        cvss_vector: Type.Optional(Type.String()),
        cvss_score: Type.Optional(Type.Number()),
      }),
    ),
  );

  pi.registerTool(
    makeTool(
      'drift_update_finding',
      'Update candidate finding',
      'Update a candidate finding recorded during this assessment (description, impact, remediation, severity, confidence, category, reproduction_steps, endpoint, method, parameter). You cannot change verification_status or triage status.',
      Type.Object({
        id: Type.String(),
        title: Type.Optional(Type.String()),
        category: Type.Optional(Type.String()),
        description: Type.Optional(Type.String()),
        impact: Type.Optional(Type.String()),
        remediation: Type.Optional(Type.String()),
        severity: Type.Optional(Type.String()),
        confidence: Type.Optional(Type.String()),
        reproduction_steps: Type.Optional(Type.Array(Type.String())),
        endpoint: Type.Optional(Type.String()),
        method: Type.Optional(Type.String()),
        parameter: Type.Optional(Type.String()),
      }),
    ),
  );

  pi.registerTool(
    makeTool(
      'drift_note',
      'Record note, phase and progress',
      'Record an activity note/checkpoint. Assessment agents should update phase (planning, recon, enumeration, testing), progress (0-99) and progressNote as they work so operators can follow progress. Note: include any important finding context, credentials usage, dead ends or coverage notes.',
      Type.Object({
        message: Type.String(),
        phase: Type.Optional(Type.String({ description: 'planning | recon | enumeration | testing' })),
        progress: Type.Optional(Type.Number({ description: '0-100; completion is controlled by the platform' })),
        checkpoint: Type.Optional(Type.Boolean()),
      }),
    ),
  );

  pi.registerTool(
    makeTool(
      'drift_finish',
      'Finish assessment',
      'Call exactly once when the assessment is complete. Provide a summary, tests performed/coverage, and unresolved limitations. After this, stop calling tools. The platform then runs independent verification of every pending finding.',
      Type.Object({
        summary: Type.String(),
        coverage: Type.Optional(Type.Array(Type.String())),
        unresolved: Type.Optional(Type.Array(Type.String())),
      }),
    ),
  );

  pi.registerTool(
    makeTool(
      'drift_submit_verdict',
      'Submit verification verdict',
      'Verifier agents only: submit the independent verdict for the finding after attempting reproduction. verdict = confirmed | potential | inconclusive | falsified. Non-inconclusive verdicts require fresh evidence captured by YOU in this execution session (traffic_ids from your own drift_http/drift_test/recon calls or artifact_ids you created). Confirmed additionally requires negative_control, impact_assessment, security_relevant=true, reproduced!=false and medium/high confidence. reasoning must explain exactly what you executed and observed. Do not trust the original claim without testing it.',
      Type.Object({
        finding_id: Type.String(),
        verdict: Type.String({ description: 'confirmed | potential | inconclusive | falsified' }),
        confidence: Type.String({ description: 'high | medium | low' }),
        reasoning: Type.String(),
        negative_control: Type.Optional(Type.String({ description: 'Required for confirmed: describe baseline/control request or why a control does not apply (>=10 chars)' })),
        impact_assessment: Type.Optional(Type.String({ description: 'Realistic security/business impact assessment (>=10 chars)' })),
        security_relevant: Type.Optional(Type.Boolean({ description: 'Required true for confirmed/potential; whether observed behavior is actually security-relevant' })),
        reproduced: Type.Optional(Type.Boolean({ description: 'Whether you independently reproduced the claimed behavior' })),
        evidence: Type.Optional(Type.Object({
          notes: Type.Optional(Type.String()),
          traffic_ids: Type.Optional(Type.Array(Type.String())),
          artifact_ids: Type.Optional(Type.Array(Type.String())),
        })),
      }),
    ),
  );

  pi.registerTool(
    makeTool(
      'drift_submit_retest_verdict',
      'Submit retest verdict',
      'Retest agents only: submit the retest outcome for the finding after independently attempting reproduction. verdict = still_present | fixed | partial | inconclusive. Non-inconclusive verdicts require fresh evidence captured by YOU in this execution session (traffic_ids/artifact_ids) and comparison notes describing original vs fresh behavior/control. summary and reasoning must describe what you executed and observed.',
      Type.Object({
        finding_id: Type.String(),
        verdict: Type.String({ description: 'still_present | fixed | partial | inconclusive' }),
        summary: Type.String(),
        reasoning: Type.String(),
        comparison: Type.Optional(Type.String({ description: 'Required for non-inconclusive: contrast original behaviour with fresh retest response/control (>=10 chars)' })),
        evidence: Type.Optional(Type.Object({
          notes: Type.Optional(Type.String()),
          traffic_ids: Type.Optional(Type.Array(Type.String())),
          artifact_ids: Type.Optional(Type.Array(Type.String())),
        })),
      }),
    ),
  );
  pi.registerTool(
    makeTool(
      'drift_delegate',
      'Delegate to specialist subagent',
      'Assessment lead only: launch a focused specialist Pi session that works in the same task scope. Specialists execute their assignment, save evidence-backed candidate findings directly, and return a structured summary with finding IDs. Use for well-scoped workstreams (recon, web, api, authz, injection, business-logic) — provide concrete endpoints/hypotheses and expected deliverables. Do not delegate the entire engagement.',
      Type.Object({
        specialist: Type.String({ description: 'planner | recon | web | api | auth | authz | business-logic | injection | browser | validator | chain-analyst | impact-escalation | review | reporter' }),
        assignment: Type.String({ description: 'Specific task for the specialist: targets/endpoints, hypotheses to test, constraints, deliverables' }),
        max_turns: Type.Optional(Type.Number({ description: 'Specialist turn budget (3-25, default specialist preset)' })),
      }),
    ),
  );

  pi.registerTool(
    makeTool(
      'drift_identity',
      'Encrypted test identities',
      'Manage first-class encrypted task identities. action=list/get; action=upsert (assessment/specialist): name, headers {Cookie/Authorization/...} or safe_headers, auth_state (authenticated/anonymous/other_identity), auth_role, tenant, object_scope, notes, optional refresh {url, method, headers?, body?, responseMap:{header,path,prefix?}}; action=refresh (id/name) refreshes in-scope credentials; action=remove. Secrets are encrypted at rest and never returned. Reference stored identities in drift_http/drift_test via identity, identity_ref, identity_refs, baseline_identity_ref/attack_identity_ref or identities entries.',
      Type.Object({
        action: Type.Optional(Type.String({ description: 'list | get | upsert | refresh | remove' })),
        id: Type.Optional(Type.String()),
        name: Type.Optional(Type.String()),
        kind: Type.Optional(Type.String()),
        headers: Type.Optional(Type.Record(Type.String(), Type.String())),
        safe_headers: Type.Optional(Type.Record(Type.String(), Type.String())),
        auth_state: Type.Optional(Type.String()),
        auth_role: Type.Optional(Type.String()),
        tenant: Type.Optional(Type.String()),
        object_scope: Type.Optional(Type.String()),
        notes: Type.Optional(Type.String()),
        refresh: Type.Optional(Type.Any()),
      }),
    ),
  );

  pi.registerTool(
    makeTool(
      'drift_oast',
      'OAST collaborator & interaction receipts',
      'First-class in-process OAST collaborator for blind validation with separate HTTP and DNS channels. HTTP: action=list/get/allocate (assessment/specialist/verifier/retest/chain_analyst/impact_escalation): vuln_class, endpoint, method, parameter, location, notes -> unique callback_url/token; action=poll (token, wait_ms<=10000, after_id?) returns interactions; action=receipt (token) mints a signed HTTP receipt artifact tied to your session; action=revoke. DNS: action=allocate_dns -> unique token/fqdn/expiry/responder metadata (authoritative UDP collaborator returns configured fixed IP); action=list_dns/get_dns/dns_interactions/poll_dns (token, wait_ms<=10000, after_id?); action=receipt_dns (token, query_ids?) mints a signed DNS receipt artifact; action=revoke_dns. DNS proof is separate from HTTP proof: a DNS receipt proves DNS resolution/queries, never an HTTP fetch. Attach receipt artifact_id + fresh attack/baseline traffic IDs as evidence. Receipts are HMAC-signed and validated against the channel-specific ledger, so fabricated JSON note artifacts never confirm.',
      Type.Object({
        action: Type.Optional(Type.String({ description: 'list | get | allocate | poll | interactions | receipt | revoke | list_dns | get_dns | allocate_dns | dns_interactions | poll_dns | receipt_dns | revoke_dns' })),
        token: Type.Optional(Type.String()),
        token_id: Type.Optional(Type.String()),
        id: Type.Optional(Type.String()),
        vuln_class: Type.Optional(Type.String()),
        endpoint: Type.Optional(Type.String()),
        method: Type.Optional(Type.String()),
        parameter: Type.Optional(Type.String()),
        location: Type.Optional(Type.String()),
        notes: Type.Optional(Type.String()),
        wait_ms: Type.Optional(Type.Number()),
        after_id: Type.Optional(Type.String()),
        interaction_ids: Type.Optional(Type.Array(Type.String())),
        limit: Type.Optional(Type.Number()),
      }),
    ),
  );

  pi.registerTool(
    makeTool(
      'drift_memory',
      'Project knowledge memory',
      'Read or write durable project knowledge shared across tasks and agents. action=remember (assessment/specialist only): category (finding, target, technology, endpoint, behavior, dead_end, note, credential_hint, auth, role), title, content, optional key (upsert identifier), tags, confidence. action=search: query?, category?, limit?. action=get: id. action=list. Use memory to avoid repeating dead ends and to record auth model, technologies, endpoints and behaviors.',
      Type.Object({
        action: Type.Optional(Type.String({ description: 'search (default) | list | get | remember' })),
        id: Type.Optional(Type.String()),
        category: Type.Optional(Type.String()),
        key: Type.Optional(Type.String()),
        title: Type.Optional(Type.String()),
        content: Type.Optional(Type.String()),
        query: Type.Optional(Type.String()),
        tags: Type.Optional(Type.Array(Type.String())),
        confidence: Type.Optional(Type.String()),
        limit: Type.Optional(Type.Number()),
      }),
    ),
  );

  pi.registerTool(
    makeTool(
      'drift_plan',
      'Engagement plan & coverage',
      'Maintain the task plan/checklist. action=add (assessment/specialist): title, phase (planning|recon|enumeration|testing), priority (1 high - 3 low), notes. action=update: id, status (pending|in_progress|done|skipped), notes/title/priority. action=list. Create a short plan early and update statuses as work completes.',
      Type.Object({
        action: Type.Optional(Type.String({ description: 'list (default) | add | update' })),
        id: Type.Optional(Type.String()),
        title: Type.Optional(Type.String()),
        phase: Type.Optional(Type.String()),
        priority: Type.Optional(Type.Number()),
        status: Type.Optional(Type.String()),
        notes: Type.Optional(Type.String()),
      }),
    ),
  );

  pi.registerTool(
    makeTool(
      'drift_assets',
      'Attack-surface assets',
      'Query the project attack-surface graph that DRIFT builds automatically from targets, HTTP requests, recon actions and findings. Optional filter type (domain, ip, endpoint, service, technology, parameter, certificate) and search; returns counts by type and matching assets.',
      Type.Object({
        type: Type.Optional(Type.String()),
        search: Type.Optional(Type.String()),
        limit: Type.Optional(Type.Number()),
      }),
    ),
  );

  pi.registerTool(
    makeTool(
      'drift_skill',
      'Security playbooks (skills)',
      'List, recommend or load built-in security testing playbooks (38 structured methodology playbooks covering web/API/auth/authz/business logic/injection/browser/chains/impact/reporting/tech stacks/advanced modern surfaces). action=recommend returns full selected playbook content within token budget and lists omitted playbooks; action=load records load-state traceability. action=list (default) shows names/descriptions; action=recommend selects relevant playbooks from role, recon technologies, endpoints and findings; action=load/get accepts name or names[] to load multiple related playbooks. Load relevant playbooks before testing unfamiliar areas and cross-reference when a hypothesis crosses classes.',
      Type.Object({
        action: Type.Optional(Type.String({ description: 'list (default) | recommend | load | get' })),
        name: Type.Optional(Type.String()),
        names: Type.Optional(Type.Array(Type.String(), { description: 'Load multiple related playbooks' })),
        query: Type.Optional(Type.String()),
        limit: Type.Optional(Type.Number()),
      }),
    ),
  );

  pi.registerTool(
    makeTool(
      'drift_test',
      'Controlled vulnerability testing',
      'Run deterministic controlled security tests with baseline/negative controls and evidence capture. Actions: diff (baseline vs attack request), xss_scan (parameter reflected-XSS canaries/context), sqli_scan (error/boolean differential), nosqli_scan, ssti_scan (arithmetic evaluation), command_injection (harmless marker), path_traversal (sensitive file signature), open_redirect, cors (credentialed reflection), host_header, cache_probe, hpp, prototype_pollution, ssrf_probe (loopback callback listener or callback_url), xxe_scan (XML external entity: HTTP+DNS OAST entity plus classic /etc/passwd/win.ini file entities; parser errors alone never proof), smuggling_probe (authorized protocol-level sequential CL.TE/TE.CL raw-socket probes over fresh bounded connections with unique canary; only unsolicited second response or repeatable >=3 timing differential proof), deserialization_probe (detection-first serialized-indicator inspection then benign timing/OAST sentinel probes only; never destructive gadget chains), dom_xss_scan (real scope-enforced browser automation injecting unique marker via query/fragment/postMessage/localStorage/referrer and capturing dialog/console/network execution artifact), csrf_probe (cross-site Origin + ambient Cookie state-changing POST followed by independent read-back; requires persisted marker absent from baseline), mcp_trust_probe (MCP/agentic trust-boundary only on /mcp, .well-known/mcp, discovered manifests or operator-declared agentic-service targets: time-separated manifest rug-pull diff, controlled confused-deputy chain with actual unauthorized side effect/control, prompt-injection-via-tool-output with planted marker and observable unexpected follow-up call; requires explicit controlled chain/injection config, operator approval and dedicated analyzers), oast_probe (first-class OAST HTTP/DNS token + baseline/attack + callback wait; channel=http|dns|both; placeholders {{CALLBACK_URL}}/{{TOKEN}}/{{TOKEN_PATH}} and {{DNS_FQDN}}/{{DNS_TOKEN}}/{{DNS_LOOKUP}}), authz_matrix (identities x endpoints response/content comparison — BOLA/BFLA), workflow (multi-step stateful business-logic sequence with variable extraction/expectations), race (concurrent burst anomaly). State-changing actions/methods require operator approval. Results are structured observations/leads with traffic IDs; save findings separately with drift_save_finding using those evidence IDs.',
      Type.Object({
        action: Type.String({ description: 'diff | xss_scan | sqli_scan | nosqli_scan | ssti_scan | command_injection | path_traversal | open_redirect | cors | host_header | cache_probe | hpp | prototype_pollution | ssrf_probe | xxe_scan | smuggling_probe | deserialization_probe | dom_xss_scan | mcp_trust_probe | csrf_probe | authz_matrix | idor_scan | session_compare | tenant_compare | mass_assignment | workflow | race' }),
        url: Type.Optional(Type.String()),
        method: Type.Optional(Type.String()),
        parameter: Type.Optional(Type.String()),
        parameters: Type.Optional(Type.Any()),
        location: Type.Optional(Type.String({ description: 'query | body | json | header | path' })),
        headers: Type.Optional(Type.Record(Type.String(), Type.String())),
        body: Type.Optional(Type.Any()),
        session: Type.Optional(Type.String()),
        baseline_value: Type.Optional(Type.String()),
        attack_value: Type.Optional(Type.String()),
        baseline_url: Type.Optional(Type.String()),
        attack_url: Type.Optional(Type.String()),
        baseline_body: Type.Optional(Type.Any()),
        attack_body: Type.Optional(Type.Any()),
        baseline_headers: Type.Optional(Type.Any()),
        attack_headers: Type.Optional(Type.Any()),
        baseline_session: Type.Optional(Type.String()),
        attack_session: Type.Optional(Type.String()),
        vuln_class: Type.Optional(Type.String()),
        repeats: Type.Optional(Type.Number()),
        origins: Type.Optional(Type.Array(Type.String())),
        callback_url: Type.Optional(Type.String()),
        payload_template: Type.Optional(Type.String({ description: 'oast_probe: replacement value with {{CALLBACK_URL}}/{{TOKEN}}/{{TOKEN_PATH}} and {{DNS_FQDN}}/{{DNS_TOKEN}}/{{DNS_LOOKUP}} placeholders' })),
        attack_body_template: Type.Optional(Type.String({ description: 'oast_probe: full replacement body with callback/DNS placeholders (e.g. XXE XML)' })),
        attack_url_template: Type.Optional(Type.String({ description: 'oast_probe: full replacement URL with callback/DNS placeholders' })),
        channel: Type.Optional(Type.String({ description: 'oast_probe: channel=http|dns|both (default http)' })),
        dns_primitive: Type.Optional(Type.String({ description: 'oast_probe dns: lookup primitive for {{DNS_LOOKUP}} placeholder (nslookup|dig)' })),
        wait_ms: Type.Optional(Type.Number({ description: 'oast_probe/xxe_scan/deserialization_probe: bounded callback wait (0-8000ms)' })),
        sources: Type.Optional(Type.Array(Type.String(), { description: 'dom_xss_scan: sources to test (query|fragment|postMessage|localStorage|referrer)' })),
        marker: Type.Optional(Type.String({ description: 'dom_xss_scan: optional unique marker override (generated by default)' })),
        source_param: Type.Optional(Type.String({ description: 'dom_xss_scan: query/fragment parameter name' })),
        fragment_param: Type.Optional(Type.String({ description: 'dom_xss_scan: fragment parameter name (optional)' })),
        local_storage_key: Type.Optional(Type.String({ description: 'dom_xss_scan: localStorage key to seed' })),
        timeout_ms: Type.Optional(Type.Number({ description: 'smuggling_probe/dom_xss_scan: bounded timeout' })),
        insecure_tls: Type.Optional(Type.Boolean({ description: 'smuggling_probe: allow self-signed TLS only for authorized lab targets' })),
        target_type: Type.Optional(Type.String({ description: 'mcp_trust_probe: operator-declared target type (agentic-service) when URL is not a standard /mcp path' })),
        operator_declared_agentic: Type.Optional(Type.Boolean({ description: 'mcp_trust_probe: explicit operator declaration that target is an authorized agentic/MCP service' })),
        mcp_url: Type.Optional(Type.String({ description: 'mcp_trust_probe: explicit JSON-RPC MCP endpoint' })),
        manifest_url: Type.Optional(Type.String({ description: 'mcp_trust_probe: explicit HTTP tool manifest URL' })),
        primitives: Type.Optional(Type.Array(Type.String(), { description: 'mcp_trust_probe: subset of manifest|chain|injection' })),
        chain: Type.Optional(Type.Any({ description: 'mcp_trust_probe chain config: controlled steps/control_steps/readback_steps/unauthorized_marker (authorized lab only)' })),
        injection: Type.Optional(Type.Any({ description: 'mcp_trust_probe injection config: agent_url/tool/forbidden_tool/arguments/control_arguments (authorized lab only)' })),
        baseline_body: Type.Optional(Type.Any({ description: 'xxe_scan/deserialization_probe: explicit baseline control body' })),
        attack_body_template: Type.Optional(Type.String({ description: 'xxe_scan/deserialization_probe: template with {{CALLBACK_URL}}/{{DNS_FQDN}}/{{DNS_TOKEN}}/{{DNS_LOOKUP}}/{{TIMING_MARKER}}/{{SERIALIZED_INDICATOR}} placeholders' })),
        identities: Type.Optional(Type.Any({ description: 'authz_matrix: [{name, role?, session?, headers?}]' })),
        endpoints: Type.Optional(Type.Any({ description: 'authz_matrix: [{method?, path, body?, headers?}]' })),
        baseline_identity: Type.Optional(Type.String()),
        expect_denied_for: Type.Optional(Type.Array(Type.String())),
        steps: Type.Optional(Type.Any({ description: 'workflow: [{name, method, url, headers?, body?, session?, expect_status?, extract?}] — supports {{var}} interpolation' })),
        variables: Type.Optional(Type.Any()),
        request: Type.Optional(Type.Any({ description: 'race: {method, url, headers?, body?, session?}' })),
        count: Type.Optional(Type.Number()),
        expected_success: Type.Optional(Type.Number()),
        ids: Type.Optional(Type.Array(Type.String(), { description: 'idor_scan: alternate object IDs to compare against owner baseline' })),
        objects: Type.Optional(Type.Any({ description: 'idor_scan: [{id, path?}] alternate objects' })),
        fields: Type.Optional(Type.Array(Type.String(), { description: 'mass_assignment: privileged fields to over-post' })),
        readback_url: Type.Optional(Type.String({ description: 'mass_assignment: GET URL to confirm persisted privileged field' })),
        baseline_name: Type.Optional(Type.String()),
        attack_name: Type.Optional(Type.String()),
        baseline_identity: Type.Optional(Type.String()),
      }),
    ),
  );

  pi.registerTool(
    makeTool(
      'drift_coverage',
      'Testing coverage ledger',
      'Track and inspect testing coverage per endpoint/method/vulnerability class/identity. action=summary (default) shows counts and gaps; action=list shows cells; action=gaps lists endpoints missing expected classes; action=record (assessment/specialist) records a tested/negative/candidate/blocked cell with optional evidence_traffic_ids. Use this to avoid duplicate testing and ensure all surfaces are covered before drift_finish.',
      Type.Object({
        action: Type.Optional(Type.String({ description: 'summary (default) | list | gaps | record' })),
        endpoint: Type.Optional(Type.String()),
        method: Type.Optional(Type.String()),
        vuln_class: Type.Optional(Type.String()),
        identity: Type.Optional(Type.String()),
        status: Type.Optional(Type.String()),
        result: Type.Optional(Type.String()),
        notes: Type.Optional(Type.String()),
        evidence_traffic_ids: Type.Optional(Type.Array(Type.String())),
      }),
    ),
  );

  pi.registerTool(
    makeTool(
      'drift_tool',
      'External security tool adapters',
      'Run confined external security tool adapters through the scope-enforcing gateway. action=list/status shows adapters, availability, versions, capabilities and allowed input keys; action=run executes a configured adapter (nuclei, httpx, subfinder, katana, naabu, dnsx, ffuf, semgrep, zap) with fixed safe argv, no shell, isolated workspace, timeouts/cancellation, scope validation/post-filtering, raw output artifact and structured JSON parsing. Pass tool name and args object with tool-specific inputs (see action=list). External scanner findings are leads requiring independent validation; cite artifact_id for raw output.',
      Type.Object({
        action: Type.Optional(Type.String({ description: 'list | status | run' })),
        tool: Type.Optional(Type.String()),
        args: Type.Optional(Type.Any({ description: 'Adapter-specific input object (see allowedInputKeys from action=list)' })),
        probe: Type.Optional(Type.Boolean({ description: 'For action=list: probe versions' })),
      }),
    ),
  );
  pi.registerTool(
    makeTool(
      'drift_planner',
      'Exploration graph & autonomous planning',
      'Persistent exploration graph and coverage frontier for this engagement. action=summary (default), action=seed (create nodes from high-value coverage gaps/assets), action=frontier|next (prioritized hypotheses with scores/rationale/assignments), action=graph (nodes+edges), action=goal (persistent goal), action=hypothesis (create/close with close_reason, or reopen with new_evidence + reopen_reason), action=intent (falsifiable work item), action=claim (worker lease + claim_token), action=heartbeat (claim_token), action=complete|fail (claim_token, status/result/error), action=cycle|replan (trigger a deterministic planning cycle), action=cycles (cycle ledger), action=add, action=update|record (status open|in_progress|done|blocked|dead|superseded|closed|failed, notes, assigned_to). Use to avoid duplicate work and feed the planner with discoveries; do not blindly repeat completed checks.',
      Type.Object({
        action: Type.Optional(Type.String({ description: 'summary | seed | frontier | next | graph | goal | hypothesis | intent | claim | heartbeat | complete | fail | cycle | replan | cycles | add | update | record' })),
        id: Type.Optional(Type.String()),
        node_id: Type.Optional(Type.String()),
        title: Type.Optional(Type.String()),
        description: Type.Optional(Type.String()),
        kind: Type.Optional(Type.String()),
        status: Type.Optional(Type.String()),
        priority: Type.Optional(Type.Number()),
        target: Type.Optional(Type.String()),
        vuln_class: Type.Optional(Type.String()),
        specialist: Type.Optional(Type.String()),
        skill_names: Type.Optional(Type.Array(Type.String())),
        expected_evidence: Type.Optional(Type.String()),
        assigned_to: Type.Optional(Type.String()),
        notes: Type.Optional(Type.String()),
        seed: Type.Optional(Type.Boolean()),
        limit: Type.Optional(Type.Number()),
        metadata: Type.Optional(Type.Any()),
        hypothesis: Type.Optional(Type.String()),
        direction: Type.Optional(Type.String()),
        close_reason: Type.Optional(Type.String()),
        new_evidence: Type.Optional(Type.String()),
        reopen_reason: Type.Optional(Type.String()),
        hypothesis_id: Type.Optional(Type.String()),
        objective: Type.Optional(Type.String()),
        completion_condition: Type.Optional(Type.String()),
        parent_ids: Type.Optional(Type.Array(Type.String())),
        worker: Type.Optional(Type.String()),
        claim_token: Type.Optional(Type.String()),
        lease_ms: Type.Optional(Type.Number()),
        result: Type.Optional(Type.String()),
        error: Type.Optional(Type.String()),
        trigger: Type.Optional(Type.String()),
        detail: Type.Optional(Type.Any()),
        max_dispatch: Type.Optional(Type.Number()),
        max_cycles: Type.Optional(Type.Number()),
      }),
    ),
  );

  pi.registerTool(
    makeTool(
      'drift_collab',
      'Agent collaboration messages',
      'Share concise worker reports, observations, handoffs, requests or warnings with the lead/planner/specialists. action=post (content, to?, kind observation|request|handoff|result|warning, refs?) or action=list (limit?). Use for cross-agent trace sharing; do not include secrets or huge raw dumps.',
      Type.Object({
        action: Type.Optional(Type.String({ description: 'list (default) | post | send | report' })),
        content: Type.Optional(Type.String()),
        to: Type.Optional(Type.String()),
        kind: Type.Optional(Type.String()),
        refs: Type.Optional(Type.Any()),
        limit: Type.Optional(Type.Number()),
      }),
    ),
  );

  pi.registerTool(
    makeTool(
      'drift_chain',
      'Vulnerability chain analysis',
      'Inspect proposed vulnerability chains linking independently verified findings. action=list (status?), action=get (id) shows chain hypothesis/prerequisites/sequence/rank/rationale/relations/component findings, action=graph shows application/trust/asset/identity/flow relation graph, action=propose (lead/planner) derives ranked multi-step graph proposals from promoted findings. Verified chains require complete-sequence fresh proof covering each step. Chains are proposals until independently tested with fresh evidence via drift_submit_chain.',
      Type.Object({
        action: Type.Optional(Type.String({ description: 'list (default) | get | graph | propose' })),
        id: Type.Optional(Type.String()),
        chain_id: Type.Optional(Type.String()),
        status: Type.Optional(Type.String()),
        limit: Type.Optional(Type.Number()),
      }),
    ),
  );

  pi.registerTool(
    makeTool(
      'drift_submit_chain',
      'Submit independent chain verdict',
      'Chain Analyst only: submit a single verdict for a proposed chain after independently testing the complete sequence with fresh evidence from this session. verdict=verified requires combined_impact (>=15 chars), medium/high confidence, reasoning, prerequisites and fresh traffic/artifact IDs. Reject unrelated/fictional chains honestly with rejected/inconclusive. Never claim combined impact not demonstrated.',
      Type.Object({
        chain_id: Type.String(),
        verdict: Type.String({ description: 'verified | rejected | inconclusive' }),
        confidence: Type.String({ description: 'high | medium | low' }),
        reasoning: Type.String(),
        combined_impact: Type.Optional(Type.String()),
        prerequisites: Type.Optional(Type.Array(Type.String())),
        severity: Type.Optional(Type.String()),
        limitations: Type.Optional(Type.String()),
        evidence: Type.Optional(Type.Object({ notes: Type.Optional(Type.String()), traffic_ids: Type.Optional(Type.Array(Type.String())), artifact_ids: Type.Optional(Type.Array(Type.String())) })),
      }),
    ),
  );

  pi.registerTool(
    makeTool(
      'drift_impact',
      'Impact & escalation assessments',
      'Inspect proposed impact/escalation assessments for promoted findings. action=list (status?), action=get (id) shows finding and ranked hypotheses/rationale, action=propose generates multiple ranked category-aware controlled escalation hypotheses, action=apply_upgrade (finding_id, assessment_id?) applies severity upgrade ONLY from a completed demonstrated assessment with fresh evidence (hypothetical/not_demonstrated can never upgrade). Submit results with drift_submit_impact after controlled testing.',
      Type.Object({
        action: Type.Optional(Type.String({ description: 'list (default) | get | propose' })),
        id: Type.Optional(Type.String()),
        assessment_id: Type.Optional(Type.String()),
        status: Type.Optional(Type.String()),
        limit: Type.Optional(Type.Number()),
      }),
    ),
  );

  pi.registerTool(
    makeTool(
      'drift_submit_impact',
      'Submit impact/escalation result',
      'Impact and Escalation Specialist only: submit one result for a proposed impact assessment. status=demonstrated requires demonstrated_impact (>=15 chars), reasoning, limitations and fresh evidence traffic/artifact IDs from this session; not_demonstrated/inconclusive/blocked require honest reasoning. Never inflate severity for hypothetical escalation; no destructive/persistent/out-of-scope actions.',
      Type.Object({
        assessment_id: Type.String(),
        status: Type.String({ description: 'demonstrated | not_demonstrated | inconclusive | blocked' }),
        reasoning: Type.String(),
        demonstrated_impact: Type.Optional(Type.String()),
        tested_path: Type.Optional(Type.Any()),
        additional_severity: Type.Optional(Type.String()),
        limitations: Type.Optional(Type.String()),
        evidence: Type.Optional(Type.Object({ notes: Type.Optional(Type.String()), traffic_ids: Type.Optional(Type.Array(Type.String())), artifact_ids: Type.Optional(Type.Array(Type.String())) })),
      }),
    ),
  );

  pi.registerTool(
    makeTool(
      'drift_validate',
      'Validator triage decision',
      'Vulnerability Validator only: pre-verification triage of a candidate finding. decision=proceed requires a concrete vulnerability-class-specific validation_plan (>=15 chars) with baseline/negative controls, identities and expected evidence for the independent verifier; reject or needs_evidence with precise reasons. You do not confirm or falsify findings yourself; the independent verifier runs next. Recorded in lifecycle events and collaboration for audit.',
      Type.Object({
        finding_id: Type.String(),
        decision: Type.String({ description: 'proceed | reject | needs_evidence' }),
        reasoning: Type.String(),
        validation_plan: Type.Optional(Type.String()),
        checks: Type.Optional(Type.Any()),
      }),
    ),
  );

}
