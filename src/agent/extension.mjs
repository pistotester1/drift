/**
 * ProofHound Pi extension: exposes the controlled security tool gateway to Pi.
 * This file is loaded with `pi -e extension.mjs --no-builtin-tools --no-extensions`.
 * It deliberately contains no security logic of its own — every call is
 * authorized, scope-checked, approval-gated and audited by the ProofHound server.
 */
import { Type } from 'typebox';

const API_URL = (process.env.PROOFHOUND_API_URL || 'http://127.0.0.1:4310').replace(/\/+$/, '');
const AGENT_TOKEN = process.env.PROOFHOUND_AGENT_TOKEN || '';
const TASK_ID = process.env.PROOFHOUND_TASK_ID || '';
const ROLE = process.env.PROOFHOUND_AGENT_ROLE || 'assessment';

async function callGateway(toolName, args, signal) {
  const res = await fetch(`${API_URL}/internal/agent/tools/${encodeURIComponent(toolName)}`, {
    method: 'POST',
    headers: {
      'content-type': 'application/json',
      'x-agent-token': AGENT_TOKEN,
      'x-agent-role': ROLE,
      'x-proofhound-task': TASK_ID,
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

export default function proofhoundExtension(pi) {
  // Backstop: only ProofHound gateway tools may ever execute, even if a built-in tool is re-enabled accidentally.
  pi.on('tool_call', async (event) => {
    if (!String(event.toolName || '').startsWith('proofhound_')) {
      return { block: true, reason: 'ProofHound agents may only use proofhound_* gateway tools.' };
    }
    return undefined;
  });

  pi.registerTool(
    makeTool(
      'proofhound_scope',
      'Task scope and policy',
      'Show the task scope, authorization attestation, state-changing request policy and turn budget. Call this first. Every network action is enforced against this scope by the server.',
      Type.Object({}),
    ),
  );

  pi.registerTool(
    makeTool(
      'proofhound_http',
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
      'proofhound_browser',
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
      'proofhound_recon',
      'Reconnaissance and safe probes',
      'Run built-in security reconnaissance actions: dns(host,types?), tls(url,port?), ports(host,ports? array/string/"80,443" or "8000-8010"), subdomains(domain), fingerprint(url), robots(url), security_headers(url), cors(url,origin?,preflight?), methods(url), sensitive_paths(url,paths?), playbook(name: web-recon | api-recon | tls-audit, url, extra_paths?). Port scans are scope-filtered. Observations are leads, not confirmed vulnerabilities.',
      Type.Object({
        action: Type.String({ description: 'dns | tls | ports | subdomains | fingerprint | robots | security_headers | cors | methods | sensitive_paths | playbook' }),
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
      }),
    ),
  );

  pi.registerTool(
    makeTool(
      'proofhound_traffic',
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
    makeTool('proofhound_list_findings', 'List task findings', 'List candidate/current findings recorded for this task with id, title, severity and verification status.', Type.Object({})),
  );

  pi.registerTool(
    makeTool(
      'proofhound_get_finding',
      'Get finding details',
      'Get a finding recorded for this task including description, reproduction steps, captured evidence traffic, prior verification records and retests. Retest/verifier agents should call this with the finding id.',
      Type.Object({ id: Type.Optional(Type.String({ description: 'Finding ID (optional when the task has exactly one finding or is a retest)' })) }),
    ),
  );

  pi.registerTool(
    makeTool(
      'proofhound_save_finding',
      'Save candidate finding',
      'Record a candidate vulnerability with structured evidence. Requires title, category, severity, description, endpoint, reproduction_steps and at least one evidence item (traffic id from proofhound_http, artifact id from a screenshot, or a note). Saving does NOT confirm the finding: an independent verifier agent will reproduce it later. Do not save speculative scanner output without evidence. Categories: idor, bola, bfla, privilege_escalation, auth, session, oauth, business_logic, xss, sqli, nosqli, command_injection, ssti, xxe, ssrf, csrf, open_redirect, file_upload, path_traversal, lfi, info_disclosure, cors, security_misconfiguration, tls, api, other.',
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
      'proofhound_update_finding',
      'Update candidate finding',
      'Update a candidate finding recorded during this assessment (description, impact, remediation, severity, confidence, reproduction_steps, endpoint, method, parameter). You cannot change verification_status or triage status.',
      Type.Object({
        id: Type.String(),
        title: Type.Optional(Type.String()),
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
      'proofhound_note',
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
      'proofhound_finish',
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
      'proofhound_submit_verdict',
      'Submit verification verdict',
      'Verifier agents only: submit the independent verdict for the finding after attempting reproduction. verdict = confirmed | potential | inconclusive | falsified. Confirmed requires fresh evidence captured by YOU (traffic_ids from your own proofhound_http calls or artifact_ids you created). reasoning must explain exactly what you executed and observed. Do not trust the original claim without testing it.',
      Type.Object({
        finding_id: Type.String(),
        verdict: Type.String({ description: 'confirmed | potential | inconclusive | falsified' }),
        confidence: Type.String({ description: 'high | medium | low' }),
        reasoning: Type.String(),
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
      'proofhound_submit_retest_verdict',
      'Submit retest verdict',
      'Retest agents only: submit the retest outcome for the finding after independently attempting reproduction. verdict = still_present | fixed | partial | inconclusive. Non-inconclusive verdicts require fresh evidence captured by YOU (traffic_ids from your own requests or artifact_ids you created). summary and reasoning must describe what you executed and observed, and contrast with the original evidence.',
      Type.Object({
        finding_id: Type.String(),
        verdict: Type.String({ description: 'still_present | fixed | partial | inconclusive' }),
        summary: Type.String(),
        reasoning: Type.String(),
        evidence: Type.Optional(Type.Object({
          notes: Type.Optional(Type.String()),
          traffic_ids: Type.Optional(Type.Array(Type.String())),
          artifact_ids: Type.Optional(Type.Array(Type.String())),
        })),
      }),
    ),
  );
}
