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
      return { text: 'PLANNER SUMMARY: reviewed exploration graph frontier and coverage gaps; prioritized open hypotheses for specialist dispatch without duplicating completed work.' };
    }
    if (assistantToolTurns === 0) return { toolCall: { name: 'drift_planner', args: { action: 'frontier' } } };
    if (assistantToolTurns === 1) return { toolCall: { name: 'drift_planner', args: { action: 'seed' } } };
    return { text: 'PLANNER SUMMARY: reviewed exploration graph frontier and coverage gaps; prioritized open hypotheses for specialist dispatch without duplicating completed work.' };
  }
  if (role === 'validator') {
    if (toolResults.some((t) => /Validation triage recorded/i.test(t))) return { text: 'Validation triage submitted.' };
    const findingId = (lastUserText.match(/fnd_[a-f0-9]{16}/) || [])[0] || '';
    if (assistantToolTurns === 0) return { toolCall: { name: 'drift_get_finding', args: { id: findingId } } };
    if (state.validatorOutcome === 'reject') return { toolCall: { name: 'drift_validate', args: { finding_id: findingId, decision: 'reject', reasoning: 'The claimed behavior appears to be expected/public functionality or lacking security relevance; independent verification would waste budget.' } } };
    if (state.validatorOutcome === 'needs_evidence') return { toolCall: { name: 'drift_validate', args: { finding_id: findingId, decision: 'needs_evidence', reasoning: 'The candidate lacks sufficient evidence/controls to justify verification; more evidence is required first.' } } };
    return { toolCall: { name: 'drift_validate', args: { finding_id: findingId, decision: 'proceed', reasoning: 'Evidence attachment appears concrete and within test scope; an independent verifier should reproduce the claimed behavior with fresh evidence.', validation_plan: 'Independently request the same endpoint with a baseline control and the claimed attack input; capture fresh traffic and compare responses for real security impact.' } } };
  }
  if (role === 'chain_analyst') {
    if (toolResults.some((t) => /Chain verdict recorded/i.test(t))) return { text: 'Chain verdict submitted.' };
    const chainId = (lastUserText.match(/chn_[a-f0-9]{16}/) || [])[0] || '';
    const urls = [...new Set([...lastUserText.matchAll(/GET (https?:\/\/[^\s—]+)/g)].map((m) => m[1]!))].slice(0, 3);
    const step = assistantToolTurns;
    if (step === 0) return { toolCall: { name: 'drift_chain', args: { action: 'get', id: chainId } } };
    if (step >= 1 && step <= urls.length) {
      const url = urls[step - 1];
      if (url) return { toolCall: { name: 'drift_http', args: { method: 'GET', url: url.replace(/&amp;/g, '&') } } };
    }
    if (step === urls.length + 1 || (step >= 1 && urls.length === 0)) {
      const tids = [...new Set(lastTrafficMatches)].slice(-Math.max(2, urls.length));
      const verdict = state.chainOutcome;
      return { toolCall: { name: 'drift_submit_chain', args: { chain_id: chainId, verdict, confidence: verdict === 'verified' ? 'high' : 'medium',
        reasoning: verdict === 'verified' ? `Independently executed the full ${urls.length}-step sequence with fresh requests; combined impact confirmed beyond individual components with control comparisons.` : 'Independently evaluated the proposed chain; prerequisite relationship or combined impact was not demonstrated with fresh evidence, so the chain is rejected/inconclusive rather than asserted.',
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
    const findingId = (lastUserText.match(/fnd_[a-f0-9]{16}/) || [])[0] || '';
    const title = (lastUserText.match(/- Title: (.+)/) || [])[1] || 'finding';
    const step = assistantToolTurns;
    if (step === 0) return { toolCall: { name: 'drift_get_finding', args: { id: findingId } } };
    if (step === 1) {
      const url = /xss|search/i.test(title) ? `${lab}/search?q=%3Cscript%3Ealert(1)%3C%2Fscript%3E` : `${lab}/api/users/2`;
      return { toolCall: { name: 'drift_http', args: { method: 'GET', url } } };
    }
    if (step === 2) {
      const lastTool = toolResults[toolResults.length - 1] || '';
      const tid = lastTrafficMatches[lastTrafficMatches.length - 1] || null;
      let verdict = 'confirmed';
      let confidence = 'high';
      let reasoning = /csrf/i.test(title)
        ? 'Independently executed the state-changing request without an anti-CSRF token or origin validation; the server accepted it and persisted a changed account state compared with the baseline control, confirming cross-site request forgery impact.'
        : `Independently executed the reproduction: GET request returned a response reproducing the claimed behaviour (${/xss|search/i.test(title) ? 'raw script payload reflected in HTML' : 'another user profile returned without authorization'}). Control request confirmed the issue is specific to the reported endpoint.`;
      if (/\[FALSE\]|\[FALSIFIED\]/i.test(title)) {
        verdict = 'falsified';
        reasoning = 'Independently executed the candidate reproduction. The response did not demonstrate any security impact; the claimed behaviour is expected functionality and not a vulnerability.';
      } else if (/\[POTENTIAL\]/i.test(title)) {
        verdict = 'potential';
        confidence = 'medium';
        reasoning = 'Independently executed the reproduction. The observed behaviour suggests a plausible weakness, but the concrete security impact claimed could not be fully demonstrated in this environment.';
      } else if (/\[INCONCLUSIVE\]/i.test(title)) {
        return { toolCall: { name: 'drift_submit_verdict', args: { finding_id: findingId, verdict: 'inconclusive', confidence: 'low', reasoning: 'Could not meaningfully verify the candidate because the required authenticated test data was unavailable in this environment.', impact_assessment: 'Cannot assess realistic impact without required test data.', security_relevant: true, evidence: { notes: 'Blocked by missing credentials', traffic_ids: tid ? [tid] : [] } } } };
      } else if (/\[NOEVIDENCE\]/i.test(title)) {
        return { toolCall: { name: 'drift_submit_verdict', args: { finding_id: findingId, verdict: 'confirmed', confidence: 'high', reasoning: 'Trying to confirm without attaching any fresh evidence should be rejected by the gateway.' } } };
      }
      return { toolCall: { name: 'drift_submit_verdict', args: { finding_id: findingId, verdict, confidence, reasoning, negative_control: verdict === 'confirmed' ? 'Control baseline without payload returned normal page and did not contain the exploit marker; attack request difference is specific to the tested parameter.' : 'Compared baseline and attack/control responses; verified behavior during independent test.', impact_assessment: verdict === 'falsified' ? 'Observed behavior is expected non-sensitive functionality with no realistic security impact.' : 'Independent reproduction demonstrates concrete security-relevant impact within the authorized test scope.', security_relevant: verdict !== 'falsified', reproduced: true, evidence: { notes: `Verifier observed: ${lastTool.split('\n')[0]}`, traffic_ids: tid ? [tid] : [] } } } };
    }
    return { text: 'Verification verdict submitted.' };
  }

  // retest
  const findingId = (lastUserText.match(/fnd_[a-f0-9]{16}/) || [])[0] || '';
  const title = (lastUserText.match(/- Title: (.+)/) || [])[1] || 'finding';
  const step = assistantToolTurns;
  if (step === 0) return { toolCall: { name: 'drift_get_finding', args: { id: findingId } } };
  if (step === 1) {
    const url = /xss|search/i.test(title) ? `${lab}/search?q=%3Cscript%3Ealert(1)%3C%2Fscript%3E` : `${lab}/api/users/2`;
    return { toolCall: { name: 'drift_http', args: { method: 'GET', url } } };
  }
  if (step === 2) {
    const lastTool = toolResults[toolResults.length - 1] || '';
    const tid = lastTrafficMatches[lastTrafficMatches.length - 1] || null;
    const fixed = /&lt;script|HTTP 401|HTTP 403|"error":"unauthorized"/i.test(lastTool) || !/HTTP 200/i.test(lastTool.split('\n')[0]);
    const verdict = fixed ? 'fixed' : 'still_present';
    const summary = fixed ? 'Vulnerability no longer reproduces; mitigation observed in fresh response.' : 'Vulnerability still reproduces with fresh evidence.';
    const reasoning = fixed
      ? `Independently re-executed the original reproduction. Fresh response no longer exposes the vulnerability (${/xss|search/i.test(title) ? 'script payload is HTML-encoded' : 'unauthenticated access is rejected with 401/403'}). Control comparison confirms the fix is effective.`
      : /csrf/i.test(title)
        ? 'Independently re-executed the original state-changing reproduction. Fresh response still shows the state change was accepted cross-site without an anti-CSRF token and persisted compared with baseline control. The issue is still present.'
        : `Independently re-executed the original reproduction. Fresh response still shows the vulnerable behaviour (raw payload reflected / unauthorized user record returned). The issue is still present.`;
    return { toolCall: { name: 'drift_submit_retest_verdict', args: { finding_id: findingId, verdict, summary, reasoning, comparison: `Original response showed the vulnerable behavior; fresh retest response ${fixed ? 'shows the issue is mitigated (encoded output/access denied)' : 'still shows the vulnerable behavior'} compared against the same payload control.`, evidence: { notes: `Retest observed: ${lastTool.split('\n')[0]}`, traffic_ids: tid ? [tid] : [] } } } };
  }
  return { text: 'Retest verdict submitted.' };
}

export function createMockLlm(opts: { expectedKey?: string; delayMs?: number; labUrl?: string; stateChangeTest?: boolean; models?: string[] } = {}): MockLlm {
  const state: MockLlmState = {
    delayMs: opts.delayMs ?? 0,
    expectedKey: opts.expectedKey ?? 'mock-secret-key',
    labUrl: opts.labUrl ?? 'http://127.0.0.1:4100',
    stateChangeTest: Boolean(opts.stateChangeTest),
    chainOutcome: (opts as any).chainOutcome ?? 'rejected',
    impactOutcome: (opts as any).impactOutcome ?? 'not_demonstrated',
    extraCsrfFinding: Boolean((opts as any).extraCsrfFinding),
    validatorOutcome: (opts as any).validatorOutcome ?? 'proceed',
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
