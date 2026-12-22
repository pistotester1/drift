// Deterministic OpenAI-compatible mock LLM used by the test-suite to drive real Pi agents.
import http from 'node:http';

export interface MockLlmState {
  delayMs: number;
  expectedKey: string;
  labUrl: string;
  stateChangeTest: boolean;
  chainOutcome: 'verified' | 'rejected' | 'inconclusive';
  impactOutcome: 'demonstrated' | 'not_demonstrated' | 'inconclusive';
  extraCsrfFinding: boolean;
  validatorOutcome?: 'proceed' | 'reject' | 'needs_evidence';
  profile: 'standard' | 'oast';
  requests: Array<{ ts: number; model: string; role: string; messages: any[]; tools: string[] }>;
  models: string[];
}

export interface MockLlm {
  state: MockLlmState;
  port: number;
  url: string;
  start(): Promise<number>;
  close(): Promise<void>;
}

function sleep(ms: number): Promise<void> {
  return new Promise((r) => setTimeout(r, ms));
}

function planOastTurn(role: string, messages: any[], state: MockLlmState, ctx: { assistantToolTurns: number; toolResults: string[]; allText: string; lastUserText: string }): { toolCall?: { name: string; args: Record<string, unknown> }; text?: string } | null {
  const { assistantToolTurns, toolResults, allText, lastUserText } = ctx;
  const lab = state.labUrl.replace(/\/$/, '');
  const lastTool = toolResults[toolResults.length - 1] || '';
  const toolTextAt = (idx: number): string => toolResults[idx] ?? '';
  const trafficIdsFrom = (text: string): string[] => [...new Set([...text.matchAll(/trf_[a-f0-9]{16}/g)].map((m) => m[0]))];
  const artifactIdsFrom = (text: string): string[] => [...new Set([...text.matchAll(/art_[a-f0-9]{16}/g)].map((m) => m[0]))];
  const lastTokenId = (text: string): string => [...text.matchAll(/\b(oastt_[a-f0-9]{16})\b/g)].map((m) => m[1]!).pop() || '';
  const findHandles = (text: string): string[] => [...text.matchAll(/^- ((?:plan|node|coverage):[^\n]+?) —/gm)].map((m) => m[1]!.trim());

  if (role === 'assessment') {
    if (/Assessment completion recorded/.test(allText)) return { text: 'Assessment complete. Blind OAST SSRF candidate saved with signed receipt evidence for independent verification.' };
    if (/finish blocker\(s\) are unresolved/i.test(lastTool)) {
      const handles = findHandles(lastTool);
      if (handles.length) return { toolCall: { name: 'drift_finish', args: { summary: 'Completed blind OAST SSRF assessment; remaining blockers explicitly waived.', coverage: ['OAST callback blind SSRF probe', 'Clean baseline control', 'Signed receipt artifact'], unresolved: ['Remaining high-value items explicitly waived after blocker inspection'], waivers: handles.map((h) => ({ blocker: h, reason: 'Deferred explicitly as outside this focused OAST blind-validation run with blocker handle bound.' })) } } };
    }
    switch (assistantToolTurns) {
      case 0: return { toolCall: { name: 'drift_scope', args: {} } };
      case 1: return { toolCall: { name: 'drift_test', args: { action: 'oast_probe', url: `${lab}/api/blind-fetch`, parameter: 'url', location: 'query', vuln_class: 'ssrf', wait_ms: 1500 } } };
      case 2: {
        const tokenId = lastTokenId(toolTextAt(1));
        return { toolCall: { name: 'drift_oast', args: { action: 'receipt', token: tokenId } } };
      }
      case 3: {
        const tids = trafficIdsFrom(toolTextAt(1));
        const aid = artifactIdsFrom(toolTextAt(2))[0] || '';
        return { toolCall: { name: 'drift_save_finding', args: {
          title: 'Blind SSRF via OAST collaborator callback', category: 'ssrf', severity: 'high', confidence: 'high',
          description: 'The url parameter causes a server-side fetch of an attacker-controlled URL. A clean baseline request triggered no callback while injecting a unique DRIFT OAST token triggered a persisted signed collaborator interaction.',
          impact: 'Server-side request forgery allows requests from the server network position, enabling internal service and metadata access beyond the client.',
          remediation: 'Restrict outbound fetches with an allowlist and block private/link-local destinations and non-HTTP schemes.',
          endpoint: `${lab}/api/blind-fetch`, method: 'GET', parameter: 'url',
          reproduction_steps: ['Send a clean baseline request to /api/blind-fetch and confirm no OAST callback is recorded.', 'Inject the unique OAST callback URL, observe the collaborator interaction and attach the signed receipt artifact with fresh traffic IDs.'],
          evidence: [...tids.map((id) => ({ type: 'traffic', id, title: 'OAST baseline/attack traffic' })), ...(aid ? [{ type: 'artifact', id: aid, title: 'Signed OAST interaction receipt' }] : [])],
        } } };
      }
      case 4: return { toolCall: { name: 'drift_note', args: { message: 'Blind OAST SSRF candidate saved with baseline control, callback URL injection and signed receipt artifact; submitting for independent verification.', phase: 'testing', progress: 88 } } };
      case 5: return { toolCall: { name: 'drift_finish', args: { summary: 'Completed blind OAST SSRF assessment on /api/blind-fetch: baseline control produced no callback; unique OAST token injection produced a persisted signed collaborator interaction receipt.', coverage: ['OAST callback blind SSRF probe', 'Clean baseline control', 'Signed receipt artifact'], unresolved: ['Additional endpoints not tested in this focused blind-validation run'] } } };
      default: return { text: 'Assessment complete.' };
    }
  }
  if (role === 'validator') {
    if (/Validation triage recorded/i.test(lastTool)) return { text: 'Validation triage submitted.' };
    const findingId = (lastUserText.match(/fnd_[a-f0-9]{16}/) || [])[0] || '';
    if (assistantToolTurns === 0) return { toolCall: { name: 'drift_get_finding', args: { id: findingId } } };
    return { toolCall: { name: 'drift_validate', args: { finding_id: findingId, decision: 'proceed', reasoning: 'Signed OAST callback receipt with baseline control and fresh traffic is concrete and in scope; independent verifier should reproduce with a fresh token and receipt.', validation_plan: 'Fresh verifier must allocate a new OAST token, inject it into the URL parameter with a clean baseline control, wait for a callback, create a signed receipt artifact and attach fresh traffic and artifact evidence.' } } };
  }
  if (role === 'verifier') {
    if (/Verification verdict recorded/i.test(lastTool)) return { text: 'Verification verdict submitted.' };
    const findingId = (lastUserText.match(/fnd_[a-f0-9]{16}/) || [])[0] || '';
    switch (assistantToolTurns) {
      case 0: return { toolCall: { name: 'drift_get_finding', args: { id: findingId } } };
      case 1: return { toolCall: { name: 'drift_test', args: { action: 'oast_probe', url: `${lab}/api/blind-fetch`, parameter: 'url', location: 'query', vuln_class: 'ssrf', wait_ms: 1500 } } };
      case 2: return { toolCall: { name: 'drift_oast', args: { action: 'receipt', token: lastTokenId(toolTextAt(1)) } } };
      default: {
        const tids = trafficIdsFrom(toolTextAt(1));
        const aid = artifactIdsFrom(toolTextAt(2))[0] || '';
        return { toolCall: { name: 'drift_submit_verdict', args: {
          finding_id: findingId, verdict: 'confirmed', confidence: 'high',
          reasoning: 'Independent fresh verifier session allocated a new OAST token, sent matched baseline and callback-injection requests, observed a persisted collaborator interaction and minted a signed receipt artifact bound to the ledger.',
          negative_control: 'Fresh baseline request with a non-URL value produced no OAST interaction; only the unique callback token injection triggered the collaborator callback.',
          impact_assessment: 'Server-side fetch of the unique OAST callback URL proves blind SSRF with concrete network-position impact within the authorized lab.',
          security_relevant: true, reproduced: true,
          evidence: { notes: 'Fresh verifier OAST baseline/attack traffic and signed receipt artifact.', traffic_ids: tids, artifact_ids: aid ? [aid] : [] },
        } } };
      }
    }
  }
  if (role === 'retest') {
    if (/Retest verdict recorded/i.test(lastTool)) return { text: 'Retest verdict submitted.' };
    const findingId = (lastUserText.match(/fnd_[a-f0-9]{16}/) || [])[0] || '';
    switch (assistantToolTurns) {
      case 0: return { toolCall: { name: 'drift_get_finding', args: { id: findingId } } };
      case 1: return { toolCall: { name: 'drift_test', args: { action: 'oast_probe', url: `${lab}/api/blind-fetch`, parameter: 'url', location: 'query', vuln_class: 'ssrf', wait_ms: 1500 } } };
      case 2: return { toolCall: { name: 'drift_oast', args: { action: 'receipt', token: lastTokenId(toolTextAt(1)) } } };
      default: {
        const tids = trafficIdsFrom(toolTextAt(1));
        const aid = artifactIdsFrom(toolTextAt(2))[0] || '';
        return { toolCall: { name: 'drift_submit_retest_verdict', args: {
          finding_id: findingId, verdict: 'still_present',
          summary: 'Fresh retest reproduced blind SSRF with a new OAST token callback and signed receipt artifact.',
          reasoning: 'Independent automatic retest allocated a fresh OAST token, captured baseline and injection traffic, observed the persisted callback interaction and verified the signed receipt artifact against the ledger.',
          comparison: 'Original finding showed a unique token callback with signed receipt; fresh retest with a new token still shows the same server-side callback and signed ledger-bound receipt.',
          evidence: { notes: 'Fresh retest OAST traffic and signed receipt artifact.', traffic_ids: tids, artifact_ids: aid ? [aid] : [] },
        } } };
      }
    }
  }
  return null;
}

function planTurn(messages: any[], state: MockLlmState): { toolCall?: { name: string; args: Record<string, unknown> }; text?: string } {
  const system = messages.filter((m) => m.role === 'system').map((m) => (typeof m.content === 'string' ? m.content : JSON.stringify(m.content))).join('\n');
  const lastUser = [...messages].reverse().find((m) => m.role === 'user');
  const lastUserText: string = !lastUser ? '' : typeof lastUser.content === 'string' ? lastUser.content : JSON.stringify(lastUser.content);
  const agentRole = (system.match(/\[DRIFT AGENT ROLE: ([a-z_]+)\]/) || [])[1] || '';
  const role = agentRole === 'chain_analyst' || agentRole === 'impact_escalation' || agentRole === 'planner' || agentRole === 'validator' ? agentRole : system.includes('[DRIFT ROLE: VERIFIER]') ? 'verifier' : system.includes('[DRIFT ROLE: RETEST]') ? 'retest' : system.includes('[DRIFT ROLE: SPECIALIST]') ? 'specialist' : 'assessment';
  const assistantToolTurns = messages.filter((m) => m.role === 'assistant' && Array.isArray(m.tool_calls) && m.tool_calls.length > 0).length;
  const toolResults: string[] = messages.filter((m) => m.role === 'tool').map((m) => String(m.content || ''));
  const allText = toolResults.join('\n');
  const lastTrafficMatches = [...allText.matchAll(/trf_[a-f0-9]{16}/g)].map((m) => m[0]);
  const lab = state.labUrl.replace(/\/$/, '');
  if (state.profile === 'oast') {
    const custom = planOastTurn(role, messages, state, { assistantToolTurns, toolResults, allText, lastUserText });
    if (custom) return custom;
  }

  if (lastUserText.includes('OPERATOR REQUEST: graceful stop')) {
    const last = messages[messages.length - 1];
    // Only honour the steer once (after the finish tool result, let the final message through).
    if (!(last?.role === 'tool' && String(last.content || '').includes('Assessment completion recorded'))) {
      return { toolCall: { name: 'drift_finish', args: { summary: 'Graceful stop: summarized work completed so far before operator stop.', coverage: ['partial assessment'], unresolved: ['stopped early by operator'] } } };
    }
  }

  if (role === 'specialist') {
    switch (assistantToolTurns) {
      case 0: return { toolCall: { name: 'drift_scope', args: {} } };
      case 1: return { toolCall: { name: 'drift_plan', args: { action: 'add', title: 'Specialist: test /search for XSS', phase: 'testing', priority: 1 } } };
      case 2: return { toolCall: { name: 'drift_http', args: { method: 'GET', url: `${lab}/search?q=%3Cscript%3Ealert(1)%3C%2Fscript%3E` } } };
      case 3: {
        const tid = [...allText.matchAll(/trf_[a-f0-9]{16}/g)].map((m) => m[0]).pop();
        return { toolCall: { name: 'drift_save_finding', args: {
          title: 'Reflected XSS found by specialist on /search', category: 'xss', severity: 'high', confidence: 'high',
          description: 'Specialist confirmed that the q search parameter is reflected raw into the HTML response, allowing script execution.',
          impact: 'Script execution in the application origin can steal session data or act as the victim.',
          remediation: 'HTML-encode untrusted output and apply a restrictive Content-Security-Policy.',
          endpoint: `${lab}/search`, method: 'GET', parameter: 'q',
          reproduction_steps: ['Request /search?q=<script>alert(1)</script>', 'Observe the unencoded script tag in the response.'],
          evidence: [{ type: 'traffic', id: tid, title: 'Specialist capture of reflected payload' }],
        } } };
      }
      case 4: return { toolCall: { name: 'drift_memory', args: { action: 'remember', category: 'endpoint', title: '/search reflects q without encoding', content: 'GET /search?q= reflects raw HTML; confirmed by specialist. Candidate finding saved for verification.', tags: ['xss', 'search'] } } };
      default: return { text: 'SPECIALIST SUMMARY\nWork completed: reviewed scope, tested /search for reflected XSS, saved one evidence-backed finding.\nDead ends: none.\nRecommended next steps: verify with independent verifier; check other reflection points.' };
    }
  }

  if (role === 'assessment') {
    if (/Assessment completion recorded/.test(allText)) return { text: 'Assessment complete. Summary recorded.' };
    const lastToolText = toolResults[toolResults.length - 1] || '';
    if (/finish blocker\(s\) are unresolved/i.test(lastToolText)) {
      const handles = [...lastToolText.matchAll(/^- ((?:plan|node|coverage):[^\n]+?) —/gm)].map((m) => m[1]!.trim());
      if (handles.length) {
        return { toolCall: { name: 'drift_finish', args: {
          summary: 'Completed web assessment; remaining high-value blockers explicitly waived with per-blocker handles after finish-gate validation.',
          coverage: ['Scope review', 'XSS search testing', 'API authorization testing'],
          unresolved: ['Remaining high-value items explicitly waived after blocker inspection'],
          waivers: handles.map((h) => ({ blocker: h, reason: 'Deferred explicitly as outside this focused assessment run with blocker handle bound.' })),
        } } };
      }
    }
    const delegateMode = messages.some((m) => m.role === 'user' && /\[DELEGATE_TEST\]/.test(typeof m.content === 'string' ? m.content : JSON.stringify(m.content)));
    if (delegateMode) {
      switch (assistantToolTurns) {
        case 0: return { toolCall: { name: 'drift_scope', args: {} } };
        case 1: return { toolCall: { name: 'drift_plan', args: { action: 'add', title: 'Lead: delegate web XSS workstream', phase: 'testing', priority: 1 } } };
        case 2: return { toolCall: { name: 'drift_delegate', args: { specialist: 'web', assignment: 'Test the /search page for reflected XSS, capture HTTP evidence and save a finding. Use the browser or HTTP tools as needed.', max_turns: 8 } } };
        case 3: return { toolCall: { name: 'drift_note', args: { message: 'Specialist web XSS workstream completed; integrating findings and finishing assessment.', phase: 'testing', progress: 85 } } };
        case 4: return { toolCall: { name: 'drift_finish', args: { summary: 'Lead assessment completed. Delegated /search XSS testing to a web specialist who saved an evidence-backed finding, and recorded the workstream in the plan.', coverage: ['Scope review', 'Specialist delegation: web XSS on /search'], unresolved: ['Additional endpoints not tested in this focused run'] } } };
        default: return { text: 'Assessment complete. Specialist results integrated and submitted for independent verification.' };
      }
    }
    if (state.extraCsrfFinding && assistantToolTurns >= 7) {
      if (assistantToolTurns === 7) return { toolCall: { name: 'drift_http', args: { method: 'GET', url: `${lab}/api/notes` } } };
      if (assistantToolTurns === 8) {
        const tid = [...allText.matchAll(/trf_[a-f0-9]{16}/g)].map((m) => m[0]).pop();
        return { toolCall: { name: 'drift_save_finding', args: {
          title: 'CSRF on profile update endpoint /api/notes', category: 'csrf', severity: 'medium', confidence: 'high',
          description: 'The profile update endpoint accepts cross-site state-changing requests without a valid anti-CSRF token or origin check.',
          impact: 'A malicious site can submit authenticated state-changing requests as the victim, modifying account data without consent.',
          remediation: 'Require a per-session anti-CSRF token and validate Origin/Sec-Fetch-Site headers.',
          endpoint: `${lab}/api/notes`, method: 'GET', parameter: 'note',
          reproduction_steps: ['Request the endpoint with an attacker-origin context and no anti-CSRF token.', 'Observe the request is accepted without origin/token validation.'],
          evidence: [{ type: 'traffic', id: tid, title: 'CSRF state-changing request capture' }],
        } } };
      }
      if (assistantToolTurns === 9) return { toolCall: { name: 'drift_finish', args: { summary: 'Completed web assessment with XSS, BOLA and CSRF candidate findings saved with HTTP evidence.', coverage: ['Scope review', 'XSS search', 'API authorization', 'CSRF profile update'], unresolved: ['Authenticated attack surface not fully tested'] } } };
      return { text: 'Assessment complete. Three candidate findings were saved with evidence.' };
    }
    switch (assistantToolTurns) {
      case 0: return { toolCall: { name: 'drift_scope', args: {} } };
      case 1: return { toolCall: { name: 'drift_note', args: { message: 'Scope reviewed; starting reconnaissance and mapping.', phase: 'recon', progress: 10, checkpoint: true } } };
      case 2:
        return state.stateChangeTest
          ? { toolCall: { name: 'drift_http', args: { method: 'POST', url: `${lab}/api/notes`, headers: { 'content-type': 'application/json' }, body: JSON.stringify({ note: 'hello from agent' }) } } }
          : { toolCall: { name: 'drift_recon', args: { action: 'fingerprint', url: `${lab}/` } } };
      case 3: return { toolCall: { name: 'drift_http', args: { method: 'GET', url: `${lab}/search?q=%3Cscript%3Ealert(1)%3C%2Fscript%3E` } } };
      case 4: {
        const tid = [...allText.matchAll(/trf_[a-f0-9]{16}/g)].map((m) => m[0]).pop();
        return { toolCall: { name: 'drift_save_finding', args: {
          title: 'Reflected XSS in search query parameter', category: 'xss', severity: 'high', confidence: 'high',
          description: 'The q parameter is reflected into the HTML response without output encoding, allowing script execution in a victim browser.',
          impact: 'An attacker can execute JavaScript in the context of the application origin, steal session data or perform actions as the victim.',
          remediation: 'HTML-encode all untrusted output and deploy a restrictive Content-Security-Policy. Validate input server-side.',
          endpoint: `${lab}/search`, method: 'GET', parameter: 'q',
          reproduction_steps: ['Open the search URL with q=<script>alert(1)</script>.', 'Observe the unencoded payload inside the HTML response.', 'The script executes in the origin when loaded in a browser.'],
          evidence: [{ type: 'traffic', id: tid, title: 'Reflected payload in search response' }, { type: 'note', title: 'Observed reflection', content: 'Response contains raw <script>alert(1)</script> in the results section.' }],
        } } };
      }
      case 5: return { toolCall: { name: 'drift_http', args: { method: 'GET', url: `${lab}/api/users/2` } } };
      case 6: {
        const tid = [...allText.matchAll(/trf_[a-f0-9]{16}/g)].map((m) => m[0]).pop();
        return { toolCall: { name: 'drift_save_finding', args: {
          title: 'BOLA: unauthenticated access to other user profiles via /api/users/:id', category: 'bola', severity: 'high', confidence: 'high',
          description: 'The /api/users/:id endpoint returns full user records without authentication and without verifying ownership of the requested object.',
          impact: 'Any unauthenticated visitor can enumerate user IDs and read other users\' personal data including email addresses.',
          remediation: 'Require authentication and enforce object ownership checks before returning user records; return minimal fields.',
          endpoint: `${lab}/api/users/2`, method: 'GET', parameter: 'id',
          reproduction_steps: ['Send GET /api/users/2 without any authentication.', 'Observe HTTP 200 with another user\'s profile and private data.'],
          evidence: [{ type: 'traffic', id: tid, title: 'Unauthenticated BOLA response for user 2' }],
        } } };
      }
      case 7: return { toolCall: { name: 'drift_note', args: { message: 'Testing complete; findings saved for independent verification.', phase: 'testing', progress: 88 } } };
      case 8: return { toolCall: { name: 'drift_finish', args: { summary: 'Completed web assessment of the lab. Found reflected XSS in /search and an unauthenticated BOLA on /api/users/:id. Two candidate findings saved with HTTP evidence.', coverage: ['Fingerprinting and security header review', 'Reflected XSS testing on search', 'API object-level authorization on /api/users/:id'], unresolved: ['Authenticated attack surface was not tested (no test accounts provided).'] } } };
      default: return { text: 'Assessment complete. Two candidate findings were saved with evidence and submitted for independent verification.' };
    }
  }

  if (role === 'planner') {
    if (toolResults.some((t) => /Exploration graph|frontier|hypothesis node|seed/i.test(t))) {
      const nodeIds = [...new Set([...allText.matchAll(/\b(xpl_[a-f0-9]{16})\b/g)].map((m) => m[1]!))];
      const proposal = nodeIds.length
        ? `\n<DRIFT_PLANNER_PROPOSALS>${JSON.stringify({ proposals: [{ action: 'prioritize', node_id: nodeIds[0], priority: 1, reason: 'Planner model prioritizes the highest-value open frontier node based on coverage gaps and verified context.' }] })}</DRIFT_PLANNER_PROPOSALS>`
        : '';
      return { text: `PLANNER SUMMARY: reviewed exploration graph frontier and coverage gaps; prioritized open hypotheses for specialist dispatch without duplicating completed work.${proposal}` };
    }
    if (assistantToolTurns === 0) return { toolCall: { name: 'drift_planner', args: { action: 'lifecycle' } } };
    if (assistantToolTurns === 1) return { toolCall: { name: 'drift_planner', args: { action: 'frontier' } } };
    if (assistantToolTurns === 2) return { toolCall: { name: 'drift_planner', args: { action: 'seed' } } };
    return { text: 'PLANNER SUMMARY: reviewed exploration graph frontier and coverage gaps; prioritized open hypotheses for specialist dispatch without duplicating completed work.' };
  }
  if (role === 'validator') {
    if (toolResults.some((t) => /Validation triage recorded/i.test(t))) return { text: 'Validation triage submitted.' };
    const findingId = (lastUserText.match(/fnd_[a-f0-9]{16}/) || [])[0] || '';
    const outcome = state.validatorOutcome ?? 'proceed';
    if (assistantToolTurns === 0) return { toolCall: { name: 'drift_get_finding', args: { id: findingId } } };
    if (outcome === 'reject') return { toolCall: { name: 'drift_validate', args: { finding_id: findingId, decision: 'reject', reasoning: 'The claimed behavior appears to be expected/public functionality or lacking security relevance; independent verification would waste budget.' } } };
    if (outcome === 'needs_evidence') return { toolCall: { name: 'drift_validate', args: { finding_id: findingId, decision: 'needs_evidence', reasoning: 'The candidate lacks sufficient evidence/controls to justify verification; more evidence is required first.' } } };
    const cat = (lastUserText.match(/Category:\s*([a-z_]+)/i) || [])[1]?.toLowerCase() || 'xss';
    const plans: Record<string, string> = {
      xss: 'Fresh verifier must request a benign baseline control and the XSS payload, confirm raw executable markup in active HTML context with no blocking CSP, and capture fresh traffic for both.',
      csrf: 'Fresh verifier must send a cross-origin state-changing POST without an anti-CSRF token, then perform a follow-up GET read-back showing persisted state compared with baseline control.',
      sql: 'Fresh verifier must capture a matched baseline plus quote/boolean payload requests and confirm a database error signature absent from baseline or a matched true/false differential with fresh traffic.',
      sqli: 'Fresh verifier must capture a matched baseline plus quote/boolean payload requests and confirm a database error signature absent from baseline or a matched true/false differential with fresh traffic.',
      nosqli: 'Fresh verifier must capture a matched baseline and NoSQL operator payload in JSON, confirming denied/empty baseline becomes structured data or error differential with fresh traffic.',
      ssrf: 'Fresh verifier must capture a baseline control request and loopback callback URL request, confirming the callback marker appears in the attack response but not in request or baseline.',
      idor: 'Fresh verifier must request the object with owner baseline identity and attacker identity, comparing response data to prove unauthorized sensitive access with fresh traffic.',
      bola: 'Fresh verifier must request the object with owner baseline identity and attacker identity, comparing response data to prove unauthorized sensitive access with fresh traffic.',
      bfla: 'Fresh verifier must request the privileged function with baseline role and attacker role identities, confirming unauthorized action or sensitive response with fresh traffic.',
      authz: 'Fresh verifier must request the endpoint with baseline authorized identity and attacker identity, comparing body/state for unauthorized sensitive data or action with fresh traffic.',
      tenant_isolation: 'Fresh verifier must request the tenant resource with tenant A baseline cookie/session and tenant B identity, confirming cross-tenant sensitive data access with fresh traffic.',
      mass_assignment: 'Fresh verifier must send baseline profile update and read-back, then over-posted role=admin update, then follow-up GET read-back confirming persisted privileged field changed versus baseline.',
      business_logic: 'Fresh verifier must execute workflow baseline precursor and tampered discount/value steps with before/after read-back, confirming accepted changed business state and invariant violation.',
      race_condition: 'Fresh verifier must send a concurrent burst of redemption requests and capture all responses, confirming multiple successful distinct state outcomes beyond the single-use invariant.',
    };
    const plan = plans[cat] || 'Fresh verifier must capture baseline/control and attack traffic in a fresh session, compare state or identity behavior, and confirm class-specific security impact with fresh evidence.';
    return { toolCall: { name: 'drift_validate', args: { finding_id: findingId, decision: 'proceed', reasoning: 'Evidence attachment appears concrete and within test scope; an independent verifier should reproduce the claimed behavior with fresh evidence and matched controls.', validation_plan: plan } } };
  }
  if (role === 'chain_analyst') {
    if (toolResults.some((t) => /Chain verdict recorded/i.test(t))) return { text: 'Chain verdict submitted.' };
    const chainId = (lastUserText.match(/chn_[a-f0-9]{16}/) || [])[0] || '';
    const steps = [...lastUserText.matchAll(/(GET|POST|PUT|PATCH|DELETE) (https?:\/\/[^\s—]+)/g)].map((m) => ({ method: m[1]!, url: m[2]!.replace(/&amp;/g, '&') })).slice(0, 4);
    const step = assistantToolTurns;
    if (step === 0) return { toolCall: { name: 'drift_chain', args: { action: 'get', id: chainId } } };
    if (step >= 1 && step <= steps.length) {
      const target = steps[step - 1];
      if (target) return { toolCall: { name: 'drift_http', args: { method: target.method, url: target.url } } };
    }
    if (step === steps.length + 1 || (step >= 1 && steps.length === 0)) {
      const tids = [...new Set(lastTrafficMatches)].slice(-Math.max(2, steps.length));
      const verdict = state.chainOutcome;
      return { toolCall: { name: 'drift_submit_chain', args: { chain_id: chainId, verdict, confidence: verdict === 'verified' ? 'high' : 'medium',
        reasoning: verdict === 'verified' ? `Independently executed the full ${steps.length}-step sequence with fresh requests in order; combined impact confirmed beyond individual components with control comparisons.` : 'Independently evaluated the proposed chain; prerequisite relationship or combined impact was not demonstrated with fresh evidence, so the chain is rejected/inconclusive rather than asserted.',
        combined_impact: verdict === 'verified' ? 'Chained execution demonstrates combined security impact beyond either individual finding in the authorized lab.' : undefined,
        prerequisites: ['Verified promoted component findings', 'Sequential execution with fresh evidence'],
        limitations: verdict === 'verified' ? 'Controlled authorized test data only.' : 'Combined sequence not demonstrated.', evidence: { notes: 'Fresh chain verification session traffic', traffic_ids: tids } } } };
    }
    return { text: 'Chain evaluated.' };
  }
  if (role === 'impact_escalation') {
    if (toolResults.some((t) => /Impact assessment recorded/i.test(t))) return { text: 'Impact assessment submitted.' };
    const assessmentId = (lastUserText.match(/imp_[a-f0-9]{16}/) || [])[0] || '';
    const findingId = (lastUserText.match(/fnd_[a-f0-9]{16}/) || [])[0] || '';
    const endpoint = (lastUserText.match(/- Endpoint: (?:GET |POST |PUT |PATCH |DELETE )?(https?:\/\/[^\s]+)/) || [])[1] || `${lab}/`;
    const step = assistantToolTurns;
    if (step === 0) return { toolCall: { name: 'drift_get_finding', args: { id: findingId } } };
    if (step === 1) return { toolCall: { name: 'drift_http', args: { method: 'GET', url: endpoint } } };
    if (step >= 2) {
      const status = state.impactOutcome;
      const tids = [...new Set(lastTrafficMatches)].slice(-1);
      return { toolCall: { name: 'drift_submit_impact', args: { assessment_id: assessmentId, status, reasoning: status === 'demonstrated' ? 'Controlled follow-up request with authorized test identity confirmed the escalation impact beyond the original finding; baseline comparison preserved.' : 'Reviewed the verified finding and attempted a controlled follow-up within authorized test constraints; no additional escalation impact was demonstrated beyond the original finding, so severity is not inflated.',
        tested_path: { endpoint, steps: ['baseline', 'controlled follow-up'] }, demonstrated_impact: status === 'demonstrated' ? 'Controlled escalation demonstrated cross-boundary sensitive access beyond the original finding in the authorized test lab.' : '', additional_severity: status === 'demonstrated' ? 'high' : undefined, limitations: 'Only authorized test accounts/data used; no destructive or persistent actions.', evidence: { notes: 'Impact stage fresh request capture', traffic_ids: tids } } } };
    }
    return { text: 'Impact assessment submitted.' };
  }
  if (role === 'verifier') {
    if (toolResults.some((t) => /Verification verdict recorded/i.test(t))) return { text: 'Verification verdict submitted.' };
    const findingId = (lastUserText.match(/fnd_[a-f0-9]{16}/) || [])[0] || '';
    const title = (lastUserText.match(/- Title: (.+)/) || [])[1] || 'finding';
    const category = (lastUserText.match(/- Category:\s*([a-z_]+)/i) || [])[1]?.toLowerCase() || '';
    const isCsrf = category === 'csrf' || /csrf/i.test(title);
    const isXss = category === 'xss' || /xss|search/i.test(title);
    const step = assistantToolTurns;
    const freshTids = () => [...new Set([...toolResults.slice(1).join('\n').matchAll(/trf_[a-f0-9]{16}/g)].map((m) => m[0]))];
    const tids = freshTids().slice(isCsrf ? -3 : -2);
    const lastTool = toolResults[toolResults.length - 1] || '';
    const lastAttackTool = toolResults[toolResults.length - 1] || '';
    if (step === 0) return { toolCall: { name: 'drift_get_finding', args: { id: findingId } } };
    if (isCsrf) {
      const marker = `csrf-proof-${findingId}`;
      const victimHeaders = { Cookie: 'sid=victim-session', 'x-drift-identity-label': 'victim' };
      if (step === 1) return { toolCall: { name: 'drift_http', args: { method: 'GET', url: `${lab}/api/notes`, headers: victimHeaders } } };
      if (step === 2) return { toolCall: { name: 'drift_http', args: { method: 'POST', url: `${lab}/api/notes`, headers: { ...victimHeaders, Origin: 'https://attacker.example', 'content-type': 'application/json' }, body: JSON.stringify({ note: marker }) } } };
      if (step === 3) return { toolCall: { name: 'drift_http', args: { method: 'GET', url: `${lab}/api/notes`, headers: victimHeaders } } };
      if (step >= 4) {
        let verdict = 'confirmed'; let confidence = 'high';
        let reasoning = 'Independently executed a cross-origin state-changing POST without an anti-CSRF token; the server accepted it and a follow-up GET read-back returned the persisted submitted note, confirming CSRF state change impact against baseline behavior.';
        if (/\[FALSIFIED\]|\[FALSE\]/i.test(title)) { verdict = 'falsified'; reasoning = 'Independently executed the state-changing request and read-back; the state change was rejected or not persisted, so the claim is falsified.'; }
        return { toolCall: { name: 'drift_submit_verdict', args: { finding_id: findingId, verdict, confidence, reasoning, negative_control: 'Baseline request to the same endpoint without the cross-site state change did not contain the submitted note marker; follow-up read-back only contains the marker after the attack.', impact_assessment: verdict === 'falsified' ? 'No unauthorized state change persisted; no security impact.' : 'State-changing request persisted cross-site, enabling unauthorized modification of account data as the victim.', security_relevant: verdict !== 'falsified', reproduced: true, evidence: { notes: `Verifier observed cross-origin POST and read-back: ${lastTool.split('\n')[0]}`, traffic_ids: tids } } } };
      }
    }
    const baselineUrl = isXss ? `${lab}/search?q=benign baseline` : `${lab}/api/users/2`;
    const attackUrl = isXss ? `${lab}/search?q=%3Cscript%3Ealert(1)%3C%2Fscript%3E` : `${lab}/api/users/2`;
    const baselineHeaders = isXss ? undefined : { Cookie: 'sid=bob', 'x-drift-identity-label': 'bob' };
    const attackHeaders = isXss ? undefined : { Cookie: 'sid=mallory', 'x-drift-identity-label': 'mallory' };
    if (step === 1) return { toolCall: { name: 'drift_http', args: { method: 'GET', url: baselineUrl, ...(baselineHeaders ? { headers: baselineHeaders } : {}) } } };
    if (step === 2) return { toolCall: { name: 'drift_http', args: { method: 'GET', url: attackUrl, ...(attackHeaders ? { headers: attackHeaders } : {}) } } };
    if (step >= 3) {
      let verdict = 'confirmed'; let confidence = 'high';
      let reasoning = isXss
        ? 'Independently executed fresh baseline and attack requests for the XSS payload; the fresh attack response contains raw executable markup in active HTML context while the baseline is clean, confirming script execution impact.'
        : 'Independently executed fresh owner-baseline identity (bob) and attacker identity (mallory) requests for the exact same object /api/users/2; the attacker response returned the owner\'s sensitive record with email and private fields without ownership control, confirming BOLA impact.';
      if (/\[FALSIFIED\]|\[FALSE\]/i.test(title)) {
        verdict = 'falsified';
        reasoning = 'Independently executed the candidate reproduction with baseline and attack requests. The response did not demonstrate any security impact; the claimed behaviour is expected functionality and not a vulnerability.';
      } else if (/\[POTENTIAL\]/i.test(title)) {
        verdict = 'potential'; confidence = 'medium';
        reasoning = 'Independently executed the reproduction with baseline and attack requests. The observed behaviour suggests a plausible weakness, but the concrete security impact claimed could not be fully demonstrated in this environment.';
      } else if (/\[INCONCLUSIVE\]/i.test(title)) {
        return { toolCall: { name: 'drift_submit_verdict', args: { finding_id: findingId, verdict: 'inconclusive', confidence: 'low', reasoning: 'Could not meaningfully verify the candidate because the required authenticated test data was unavailable in this environment.', impact_assessment: 'Cannot assess realistic impact without required test data.', security_relevant: true, evidence: { notes: 'Blocked by missing credentials', traffic_ids: tids } } } };
      } else if (/\[NOEVIDENCE\]/i.test(title)) {
        return { toolCall: { name: 'drift_submit_verdict', args: { finding_id: findingId, verdict: 'confirmed', confidence: 'high', reasoning: 'Trying to confirm without attaching any fresh evidence should be rejected by the gateway.' } } };
      }
      return { toolCall: { name: 'drift_submit_verdict', args: { finding_id: findingId, verdict, confidence, reasoning, negative_control: verdict === 'confirmed' ? 'Fresh baseline/control request without the payload or alternate object returned a normal clean response; attack response difference is specific to the tested input/object.' : 'Compared baseline and attack/control responses; verified behavior during independent test.', impact_assessment: verdict === 'falsified' ? 'Observed behavior is expected non-sensitive functionality with no realistic security impact.' : 'Independent reproduction demonstrates concrete security-relevant impact within the authorized test scope.', security_relevant: verdict !== 'falsified', reproduced: true, evidence: { notes: `Verifier observed fresh baseline and attack: ${lastAttackTool.split('\n')[0]}`, traffic_ids: tids } } } };
    }
    return { text: 'Verification verdict submitted.' };
  }

  // retest
  {
    if (toolResults.some((t) => /Retest verdict recorded/i.test(t))) return { text: 'Retest verdict submitted.' };
    const findingId = (lastUserText.match(/fnd_[a-f0-9]{16}/) || [])[0] || '';
    const title = (lastUserText.match(/- Title: (.+)/) || [])[1] || 'finding';
    const category = (lastUserText.match(/- Category:\s*([a-z_]+)/i) || [])[1]?.toLowerCase() || '';
    const isCsrf = category === 'csrf' || /csrf/i.test(title);
    const isXss = category === 'xss' || /xss|search/i.test(title);
    const step = assistantToolTurns;
    const freshTids = () => [...new Set([...toolResults.slice(1).join('\n').matchAll(/trf_[a-f0-9]{16}/g)].map((m) => m[0]))];
    const tids = freshTids().slice(isCsrf ? -3 : -2);
    const lastTool = toolResults[toolResults.length - 1] || '';
    if (step === 0) return { toolCall: { name: 'drift_get_finding', args: { id: findingId } } };
    if (isCsrf) {
      const marker = `csrf-retest-${findingId}`;
      const victimHeaders = { Cookie: 'sid=victim-session', 'x-drift-identity-label': 'victim' };
      if (step === 1) return { toolCall: { name: 'drift_http', args: { method: 'GET', url: `${lab}/api/notes`, headers: victimHeaders } } };
      if (step === 2) return { toolCall: { name: 'drift_http', args: { method: 'POST', url: `${lab}/api/notes`, headers: { ...victimHeaders, Origin: 'https://attacker.example', 'content-type': 'application/json' }, body: JSON.stringify({ note: marker }) } } };
      if (step === 3) return { toolCall: { name: 'drift_http', args: { method: 'GET', url: `${lab}/api/notes`, headers: victimHeaders } } };
      if (step >= 4) {
        const fixed = /HTTP 403|forbidden|"created":false/i.test(lastTool) || !lastTool.includes(marker);
        const verdict = fixed ? 'fixed' : 'still_present';
        const summary = fixed ? 'CSRF state change no longer reproduces; mitigation observed in fresh retest.' : 'CSRF state change still reproduces with fresh cross-origin POST and persisted read-back.';
        const reasoning = fixed ? 'Independently re-executed the cross-origin state-changing request and read-back; the server now rejects or does not persist the change, confirming the CSRF issue is fixed.' : 'Independently re-executed the cross-origin state-changing request without token; the server accepted it and the fresh read-back returned the persisted note marker, confirming the issue remains.';
        return { toolCall: { name: 'drift_submit_retest_verdict', args: { finding_id: findingId, verdict, summary, reasoning, comparison: `Original finding showed cross-site state change persisted; fresh retest ${fixed ? 'shows rejection/no persistence' : 'shows the same persisted state change'} compared against baseline control.`, evidence: { notes: `Retest observed: ${lastTool.split('\n')[0]}`, traffic_ids: tids } } } };
      }
    }
    const baselineUrl = isXss ? `${lab}/search?q=benign baseline` : `${lab}/api/users/2`;
    const attackUrl = isXss ? `${lab}/search?q=%3Cscript%3Ealert(1)%3C%2Fscript%3E` : `${lab}/api/users/2`;
    const baselineHeaders = isXss ? undefined : { Cookie: 'sid=bob', 'x-drift-identity-label': 'bob' };
    const attackHeaders = isXss ? undefined : { Cookie: 'sid=mallory', 'x-drift-identity-label': 'mallory' };
    if (step === 1) return { toolCall: { name: 'drift_http', args: { method: 'GET', url: baselineUrl, ...(baselineHeaders ? { headers: baselineHeaders } : {}) } } };
    if (step === 2) return { toolCall: { name: 'drift_http', args: { method: 'GET', url: attackUrl, ...(attackHeaders ? { headers: attackHeaders } : {}) } } };
    if (step >= 3) {
      const fixed = /&lt;script|HTTP 401|HTTP 403|"error":"unauthorized"/i.test(lastTool) || !/HTTP 200/i.test(lastTool.split('\n')[0]);
      const verdict = fixed ? 'fixed' : 'still_present';
      const summary = fixed ? 'Vulnerability no longer reproduces; mitigation observed in fresh retest response and read-back.' : 'Vulnerability still reproduces with fresh paired baseline and attack evidence.';
      const reasoning = fixed
        ? `Independently re-executed the original reproduction with fresh baseline and attack requests. Fresh attack response no longer exposes the vulnerability (${isXss ? 'script payload is HTML-encoded' : 'access is rejected with 401/403'}). Control comparison confirms the fix is effective.`
        : isXss
          ? 'Independently re-executed the original reproduction with fresh baseline and attack requests. Fresh attack response still reflects raw executable script markup while the baseline is clean; the issue is still present.'
          : 'Independently re-executed the original reproduction with fresh baseline object and attacker object requests. Fresh attack response still returns another user\'s private record while baseline is clean; the issue is still present.';
      return { toolCall: { name: 'drift_submit_retest_verdict', args: { finding_id: findingId, verdict, summary, reasoning, comparison: `Original response showed the vulnerable behavior; fresh retest response ${fixed ? 'shows the issue is mitigated (encoded output/access denied)' : 'still shows the vulnerable behavior'} compared against the fresh baseline/control request.`, evidence: { notes: `Retest observed: ${lastTool.split('\n')[0]}`, traffic_ids: tids } } } };
    }
    return { text: 'Retest verdict submitted.' };
  }
}

export function createMockLlm(opts: { expectedKey?: string; delayMs?: number; labUrl?: string; stateChangeTest?: boolean; models?: string[]; profile?: 'standard' | 'oast' } = {}): MockLlm {
  const state: MockLlmState = {
    delayMs: opts.delayMs ?? 0,
    expectedKey: opts.expectedKey ?? 'mock-secret-key',
    labUrl: opts.labUrl ?? 'http://127.0.0.1:4100',
    stateChangeTest: Boolean(opts.stateChangeTest),
    chainOutcome: (opts as any).chainOutcome ?? 'rejected',
    impactOutcome: (opts as any).impactOutcome ?? 'not_demonstrated',
    extraCsrfFinding: Boolean((opts as any).extraCsrfFinding),
    validatorOutcome: (opts as any).validatorOutcome ?? 'proceed',
    profile: opts.profile ?? 'standard',
    requests: [],
    models: opts.models ?? ['mock-prover', 'mock-sonnet'],
  };
  let boundPort = 0;
  const server = http.createServer(async (req, res) => {
    let raw = '';
    for await (const c of req) raw += c;
    if (req.url === '/v1/models' && req.method === 'GET') {
      if ((req.headers.authorization || '') !== `Bearer ${state.expectedKey}`) {
        res.writeHead(401, { 'content-type': 'application/json' });
        res.end(JSON.stringify({ error: { message: 'Invalid API key', type: 'authentication_error' } }));
        return;
      }
      res.writeHead(200, { 'content-type': 'application/json' });
      res.end(JSON.stringify({ object: 'list', data: state.models.map((id) => ({ id, object: 'model', owned_by: 'drift-mock' })) }));
      return;
    }
    if (req.url === '/v1/chat/completions' && req.method === 'POST') {
      let body: any;
      try { body = JSON.parse(raw); } catch { res.writeHead(400); res.end('bad json'); return; }
      if ((req.headers.authorization || '') !== `Bearer ${state.expectedKey}`) {
        res.writeHead(401, { 'content-type': 'application/json' });
        res.end(JSON.stringify({ error: { message: 'Invalid API key', type: 'authentication_error' } }));
        return;
      }
      const messages = body.messages || [];
      const system = messages.filter((m: any) => m.role === 'system').map((m: any) => String(typeof m.content === 'string' ? m.content : JSON.stringify(m.content))).join('\n');
      const agentRole = (system.match(/\[DRIFT AGENT ROLE: ([a-z_]+)\]/) || [])[1] || '';
  const role = agentRole === 'chain_analyst' || agentRole === 'impact_escalation' || agentRole === 'planner' || agentRole === 'validator' ? agentRole : system.includes('[DRIFT ROLE: VERIFIER]') ? 'verifier' : system.includes('[DRIFT ROLE: RETEST]') ? 'retest' : system.includes('[DRIFT ROLE: SPECIALIST]') ? 'specialist' : 'assessment';
      state.requests.push({ ts: Date.now(), model: body.model, role, messages, tools: (body.tools || []).map((t: any) => t.function?.name) });
      let aborted = false;
      res.on('close', () => { if (!res.writableEnded) aborted = true; });
      if (state.delayMs > 0) await sleep(state.delayMs);
      if (aborted) return;
      const plan = planTurn(messages, state);
      let closed = false;
      res.on('close', () => { closed = true; });
      res.writeHead(200, { 'content-type': 'text/event-stream', 'cache-control': 'no-cache', connection: 'keep-alive' });
      const send = (delta: Record<string, unknown>, finish: string | null = null, usage: Record<string, number> | null = null) => {
        if (closed) return;
        const chunk: Record<string, unknown> = { id: 'chatcmpl-drift-mock', object: 'chat.completion.chunk', created: Math.floor(Date.now() / 1000), model: body.model || 'mock-prover', choices: [{ index: 0, delta, finish_reason: finish }] };
        if (usage) chunk.usage = usage;
        try { res.write('data: ' + JSON.stringify(chunk) + '\n\n'); } catch { /* closed */ }
      };
      send({ role: 'assistant', content: '' });
      const usage = { prompt_tokens: 120 + messages.length * 15, completion_tokens: 25, total_tokens: 145 + messages.length * 15 };
      if (plan.toolCall) {
        const args = JSON.stringify(plan.toolCall.args || {});
        const cut = Math.max(1, Math.floor(args.length / 2));
        send({ tool_calls: [{ index: 0, id: 'call_' + Math.random().toString(36).slice(2, 12), type: 'function', function: { name: plan.toolCall.name, arguments: '' } }] });
        send({ tool_calls: [{ index: 0, function: { arguments: args.slice(0, cut) } }] });
        send({ tool_calls: [{ index: 0, function: { arguments: args.slice(cut) } }] });
        send({}, 'tool_calls');
        send({}, null, usage);
      } else {
        const text = plan.text || 'Done.';
        const mid = Math.max(1, Math.floor(text.length / 2));
        send({ content: text.slice(0, mid) });
        send({ content: text.slice(mid) });
        send({}, 'stop');
        send({}, null, usage);
      }
      try { res.write('data: [DONE]\n\n'); res.end(); } catch { /* closed */ }
      return;
    }
    res.writeHead(404, { 'content-type': 'application/json' });
    res.end(JSON.stringify({ error: { message: 'not found' } }));
  });
  return {
    state,
    get port() { return boundPort; },
    get url() { return `http://127.0.0.1:${boundPort}/v1`; },
    start: () => new Promise<number>((resolve) => server.listen(0, '127.0.0.1', () => { boundPort = (server.address() as { port: number }).port; resolve(boundPort); })),
    close: () => new Promise<void>((resolve) => server.close(() => resolve())),
  };
}
