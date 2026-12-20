import test, { after, before } from 'node:test';
import assert from 'node:assert/strict';
import { startTestServer, waitFor, type TestServer } from './helpers/harness.js';
import { createLab, type Lab } from './helpers/lab.js';
import { hashToken, randomToken } from '../src/server/crypto.js';

let lab: Lab;
let outside: Lab;
let t: TestServer;
let projectId: string;

before(async () => {
  lab = createLab();
  outside = createLab();
  await lab.start();
  await outside.start();
  t = await startTestServer();
  const p = await t.api('POST', '/api/projects', { name: 'Gateway Project' });
  projectId = p.id;
});
after(async () => {
  await t.close();
  await outside.close();
  await lab.close();
});

async function newTask(title: string, opts: { allowStateChanges?: boolean } = {}): Promise<{ taskId: string; assessmentToken: string }> {
  const task = await t.api('POST', '/api/tasks', { projectId, title, targets: [lab.url], authorized: true, authorizationNote: 'Owned local test lab', allowStateChanges: Boolean(opts.allowStateChanges), maxTurns: 30 });
  t.platform.tasks.update(task.id, { status: 'running', phase: 'testing', progress: 10, startedAt: new Date().toISOString() });
  const token = randomToken(24);
  t.platform.tasks.setAgentAuth(task.id, hashToken(token), 'assessment');
  return { taskId: task.id, assessmentToken: token };
}

function agentToken(taskId: string, role: 'assessment' | 'verifier' | 'retest'): string {
  const token = randomToken(24);
  t.platform.tasks.setAgentAuth(taskId, hashToken(token), role);
  return token;
}

async function tool(taskId: string, role: 'assessment' | 'verifier' | 'retest', token: string, name: string, args: Record<string, unknown> = {}): Promise<any> {
  const r = await t.request('POST', `/internal/agent/tools/${name}`, { taskId, role, toolName: name, args }, { token: null, headers: { 'x-agent-token': token } });
  assert.equal(r.status, 200, `internal tool HTTP ${r.status}: ${r.text.slice(0, 200)}`);
  return r.data;
}

async function pendingApproval(taskId: string): Promise<any> {
  return waitFor(async () => {
    const list = await t.api('GET', `/api/approvals?task_id=${taskId}&status=pending`);
    return list[0] ?? null;
  }, { timeoutMs: 6000, intervalMs: 80, label: 'pending approval' });
}

test('gateway: scope enforcement blocks out-of-scope HTTP, redirects, recon; captures redacted traffic and cookie jars', async () => {
  const { taskId, assessmentToken: tok } = await newTask('Scope gateway test', { allowStateChanges: true });
  const scope = await tool(taskId, 'assessment', tok, 'drift_scope');
  assert.equal(scope.ok, true);
  assert.match(scope.text, /Authorization: ATTESTED/);
  assert.match(scope.text, new RegExp(lab.url.replace(/[.*+?^${}()|[\]\\]/g, '\\$&').replace(/^http:\/\//, '')));

  // In-scope GET with sensitive headers
  const res = await tool(taskId, 'assessment', tok, 'drift_http', { method: 'GET', url: `${lab.url}/search?q=hello`, headers: { Authorization: 'Bearer super-secret-agent-token', Cookie: 'connect.sid=abcdef123456' } });
  assert.equal(res.ok, true);
  assert.match(res.text, /HTTP 200 OK/);
  assert.match(res.text, /hello/);
  const tid = res.data.traffic_id;
  assert.match(tid, /^trf_[a-f0-9]{16}$/);
  assert.equal(res.data.headers['x-powered-by'], 'DRIFTLab/1.0');
  const stored = await t.api('GET', `/api/traffic/${tid}`);
  assert.equal(stored.requestHeaders.authorization, '[REDACTED]');
  assert.equal(stored.requestHeaders.cookie, '[REDACTED]');
  assert.ok(!JSON.stringify(stored).includes('super-secret-agent-token'));
  assert.ok(!JSON.stringify(stored).includes('abcdef123456'));
  assert.equal(stored.role, 'assessment');
  assert.match(stored.responseBody, /hello/);

  // Out-of-scope HTTP: blocked before any request reaches the outside server.
  const before = outside.state.requests.length;
  const blocked = await tool(taskId, 'assessment', tok, 'drift_http', { method: 'GET', url: `${outside.url}/anything` });
  assert.equal(blocked.ok, false);
  assert.match(blocked.text, /SCOPE VIOLATION/);
  assert.equal(blocked.data.scopeViolation, true);
  assert.equal(outside.state.requests.length, before, 'outside target must receive zero requests');
  // Out-of-scope redirect: first hop captured, redirect target blocked.
  const redir = await tool(taskId, 'assessment', tok, 'drift_http', { method: 'GET', url: `${lab.url}/redirect?to=${encodeURIComponent(outside.url + '/pwn')}` });
  assert.equal(redir.ok, false);
  assert.match(redir.text, /Blocked redirect to out-of-scope URL/);
  assert.equal(outside.state.requests.length, before, 'redirect target must receive zero requests');
  assert.ok(redir.data.traffic_ids.length === 1);
  // Out-of-scope port via DNS/port recon
  const dns = await tool(taskId, 'assessment', tok, 'drift_recon', { action: 'dns', host: 'localhost' });
  assert.equal(dns.ok, false);
  assert.match(dns.text, /SCOPE VIOLATION/);
  const ports = await tool(taskId, 'assessment', tok, 'drift_recon', { action: 'ports', host: '127.0.0.1', ports: `${lab.port},${outside.port}` });
  assert.equal(ports.ok, true);
  assert.ok(ports.data.open.some((x: any) => x.port === lab.port));
  assert.ok(ports.data.blocked.some((x: any) => x.port === outside.port));
  assert.equal(ports.data.open.some((x: any) => x.port === outside.port), false);
  // Recon within scope
  const fp = await tool(taskId, 'assessment', tok, 'drift_recon', { action: 'fingerprint', url: lab.url });
  assert.equal(fp.ok, true);
  assert.equal(fp.data.title, 'DRIFT Vulnerable Lab');
  assert.ok(fp.data.technologies.includes('DRIFTLab'));
  const headersProbe = await tool(taskId, 'assessment', tok, 'drift_recon', { action: 'security_headers', url: `${lab.url}/search?q=x` });
  assert.ok(headersProbe.data.checks.some((c: any) => c.id === 'csp' && c.status === 'missing'));
  const paths = await tool(taskId, 'assessment', tok, 'drift_recon', { action: 'sensitive_paths', url: lab.url, paths: ['/.env', '/does-not-exist-xyz'] });
  assert.ok(paths.data.exposed.includes('/.env'));
  assert.equal(paths.data.exposed.includes('/does-not-exist-xyz'), false);
  const robots = await tool(taskId, 'assessment', tok, 'drift_recon', { action: 'robots', url: lab.url });
  assert.ok(robots.data.robots.disallow.includes('/admin'));
  // Cookie jar via `session` + Set-Cookie redaction in stored traffic
  const c1 = await tool(taskId, 'assessment', tok, 'drift_http', { method: 'GET', url: `${lab.url}/api/cookie`, session: 'jar-a' });
  assert.equal(c1.ok, true);
  assert.match(c1.data.headers['set-cookie'], /lab-session-cookie/);
  const c2 = await tool(taskId, 'assessment', tok, 'drift_http', { method: 'GET', url: `${lab.url}/api/whoami`, session: 'jar-a' });
  assert.equal(c2.ok, true);
  assert.match(c2.data.body, /sid=lab-session-cookie/);
  const storedC2 = await t.api('GET', `/api/traffic/${c2.data.traffic_id}`);
  assert.equal(storedC2.requestHeaders.cookie, '[REDACTED]', 'cookie request header must be redacted in stored traffic');
  assert.ok(!JSON.stringify(storedC2.requestHeaders).includes('lab-session-cookie'));
  const storedC1 = await t.api('GET', `/api/traffic/${c1.data.traffic_id}`);
  assert.match(storedC1.responseHeaders['set-cookie'], /sid=\[REDACTED\]; Path=\/; HttpOnly; Secure; SameSite=Strict/);
  // Traffic inspection tool
  const tl = await tool(taskId, 'assessment', tok, 'drift_traffic', { action: 'list', limit: 50 });
  assert.equal(tl.ok, true);
  assert.ok(tl.data.length >= 5);
  const tg = await tool(taskId, 'assessment', tok, 'drift_traffic', { action: 'get', id: tid });
  assert.equal(tg.ok, true);
  assert.match(tg.text, /\[REDACTED\]/);
  // A traffic ID from another task is not readable
  const { taskId: otherTask, assessmentToken: otherTok } = await newTask('Other task');
  const cross = await tool(otherTask, 'assessment', otherTok, 'drift_traffic', { action: 'get', id: tid });
  assert.equal(cross.ok, false);
});

test('gateway: state-changing HTTP requires approval; deny blocks and approve executes; out-of-scope never asks', async () => {
  const { taskId, assessmentToken: tok } = await newTask('Approval gateway test', { allowStateChanges: false });
  outside.state.requests.length = 0;
  // Deny path
  const p1 = tool(taskId, 'assessment', tok, 'drift_http', { method: 'POST', url: `${lab.url}/api/notes`, headers: { 'content-type': 'application/json', Authorization: 'Bearer should-not-leak' }, body: JSON.stringify({ note: 'denied attempt' }) });
  const a1 = await pendingApproval(taskId);
  assert.match(a1.action, /HTTP POST/);
  assert.match(a1.reason, /State-changing/);
  assert.equal(a1.details.headers.authorization, '[REDACTED]');
  assert.ok(!JSON.stringify(a1).includes('should-not-leak'));
  const waiting = await t.api('GET', `/api/tasks/${taskId}`);
  assert.equal(waiting.status, 'waiting_approval');
  const denied = await t.api('POST', `/api/approvals/${a1.id}/deny`, { note: 'Not needed for this test' });
  assert.equal(denied.status, 'denied');
  const r1 = await p1;
  assert.equal(r1.ok, false);
  assert.match(r1.text, /ACTION NOT EXECUTED/);
  assert.ok(!JSON.stringify(r1).includes('should-not-leak'));
  assert.equal(lab.state.requests.some((r) => r.method === 'POST' && r.url === '/api/notes' && r.ts >= Date.now() - 20000), false, 'denied POST must not be sent');
  assert.equal((await t.api('GET', `/api/tasks/${taskId}`)).status, 'running', 'task returns to running after decision');
  // Second approval attempt: double decision rejected
  assert.equal((await t.request('POST', `/api/approvals/${a1.id}/approve`, { note: 'late' })).status, 409);
  // Approve path
  const reqsBefore = lab.state.requests.filter((r) => r.method === 'POST' && r.url === '/api/notes').length;
  const p2 = tool(taskId, 'assessment', tok, 'drift_http', { method: 'POST', url: `${lab.url}/api/notes`, headers: { 'content-type': 'application/json' }, body: JSON.stringify({ note: 'approved attempt' }) });
  const a2 = await pendingApproval(taskId);
  assert.notEqual(a2.id, a1.id);
  const approved = await t.api('POST', `/api/approvals/${a2.id}/approve`, { note: 'Approved for lab test' });
  assert.equal(approved.status, 'approved');
  const r2 = await p2;
  assert.equal(r2.ok, true);
  assert.equal(r2.data.status, 201);
  assert.match(r2.data.body, /approved attempt/);
  const reqsAfter = lab.state.requests.filter((r) => r.method === 'POST' && r.url === '/api/notes').length;
  assert.equal(reqsAfter, reqsBefore + 1, 'approved POST executed exactly once');
  // Out-of-scope state-changing request is rejected as scope violation and must not create an approval row.
  const approvalCountBefore = (await t.api('GET', `/api/approvals?task_id=${taskId}`)).length;
  const p3 = await tool(taskId, 'assessment', tok, 'drift_http', { method: 'POST', url: `${outside.url}/api/notes`, body: '{}' });
  assert.equal(p3.ok, false);
  assert.match(p3.text, /SCOPE VIOLATION/);
  assert.equal((await t.api('GET', `/api/approvals?task_id=${taskId}`)).length, approvalCountBefore);
  // Audit trail records both decisions and notes.
  const audit = await t.api('GET', '/api/audit?limit=300');
  assert.ok(audit.some((a: any) => a.action === 'approval.approved' && a.entityId === a2.id));
  assert.ok(audit.some((a: any) => a.action === 'approval.denied' && a.entityId === a1.id));
  // Pre-approved task executes POST without creating an approval
  const pre = await newTask('Preapproved task', { allowStateChanges: true });
  const p4 = await tool(pre.taskId, 'assessment', pre.assessmentToken, 'drift_http', { method: 'POST', url: `${lab.url}/api/notes`, headers: { 'content-type': 'application/json' }, body: JSON.stringify({ note: 'preapproved' }) });
  assert.equal(p4.ok, true);
  assert.equal(p4.data.status, 201);
  assert.equal((await t.api('GET', `/api/approvals?task_id=${pre.taskId}`)).length, 0);
  // Paused task rejects tool calls
  t.platform.tasks.update(pre.taskId, { status: 'paused' });
  const paused = await tool(pre.taskId, 'assessment', pre.assessmentToken, 'drift_scope');
  assert.equal(paused.ok, false);
  assert.match(paused.text, /Task is paused/);
  // Stopping task allows only passive completion tools
  t.platform.tasks.update(pre.taskId, { status: 'stopping' });
  const blockedHttp = await tool(pre.taskId, 'assessment', pre.assessmentToken, 'drift_http', { method: 'GET', url: `${lab.url}/` });
  assert.equal(blockedHttp.ok, false);
  assert.match(blockedHttp.text, /graceful stop/i);
  const allowedScope = await tool(pre.taskId, 'assessment', pre.assessmentToken, 'drift_scope');
  assert.equal(allowedScope.ok, true);
});

test('gateway: role permissions, evidence validation, duplicate detection, verdicts require fresh evidence', async () => {
  const { taskId, assessmentToken: tok } = await newTask('Verification gateway test', { allowStateChanges: true });
  // Unknown/out-of-role tools
  const assessmentVerdict = await tool(taskId, 'assessment', tok, 'drift_submit_verdict', { finding_id: 'fnd_x', verdict: 'confirmed', confidence: 'high', reasoning: 'should not be allowed for assessment role' });
  assert.equal(assessmentVerdict.ok, false);
  assert.match(assessmentVerdict.text, /not available to the assessment agent/);
  const badToken = await tool(taskId, 'assessment', 'not-a-real-agent-token', 'drift_scope');
  assert.equal(badToken.ok, false);
  assert.match(badToken.text, /Invalid or expired agent token/);

  // Capture a traffic id
  const search = await tool(taskId, 'assessment', tok, 'drift_http', { method: 'GET', url: `${lab.url}/search?q=%3Cscript%3Ealert(1)%3C%2Fscript%3E` });
  const tid = search.data.traffic_id;
  // Missing evidence rejected
  const baseFinding = {
    title: 'Reflected XSS in search', category: 'xss', severity: 'high', confidence: 'high',
    description: 'The q parameter is reflected without HTML encoding, executing script in the origin.', endpoint: `${lab.url}/search`, method: 'GET', parameter: 'q',
    reproduction_steps: ['GET /search?q=<script>alert(1)</script>', 'Observe raw script reflection'], impact: 'Script execution', remediation: 'Encode output',
  };
  const noEvidence = await tool(taskId, 'assessment', tok, 'drift_save_finding', baseFinding);
  assert.equal(noEvidence.ok, false);
  assert.match(noEvidence.text, /evidence item is required/);
  const badEvidence = await tool(taskId, 'assessment', tok, 'drift_save_finding', { ...baseFinding, evidence: [{ type: 'traffic', id: 'trf_ffffffffffffffff' }] });
  assert.equal(badEvidence.ok, false);
  assert.match(badEvidence.text, /does not belong to this task/);
  const badSeverity = await tool(taskId, 'assessment', tok, 'drift_save_finding', { ...baseFinding, severity: 'catastrophic', evidence: [{ type: 'traffic', id: tid }] });
  assert.equal(badSeverity.ok, false);

  const saved1 = await tool(taskId, 'assessment', tok, 'drift_save_finding', { ...baseFinding, evidence: [{ type: 'traffic', id: tid, title: 'Reflected payload' }, { type: 'note', title: 'Observed', content: 'Raw <script> reflected in body' }] });
  assert.equal(saved1.ok, true);
  const f1 = saved1.data.findingId;
  assert.equal(saved1.data.duplicateOf, null);
  const afterSave1 = await t.api('GET', `/api/findings/${f1}`);
  assert.equal(afterSave1.verificationStatus, 'pending');
  assert.equal(afterSave1.evidence.length, 2);
  assert.equal(afterSave1.evidence[0].kind, 'traffic');
  assert.ok(afterSave1.request && afterSave1.response, 'request/response auto-populated from primary traffic evidence');
  assert.equal(afterSave1.request.headers.authorization, undefined);
  // Duplicate candidate linked automatically by fingerprint (same category/method/endpoint/parameter)
  const saved2 = await tool(taskId, 'assessment', tok, 'drift_save_finding', { ...baseFinding, title: 'XSS again on search endpoint', evidence: [{ type: 'traffic', id: tid }] });
  assert.equal(saved2.ok, true);
  assert.equal(saved2.data.duplicateOf, f1);
  const f2 = saved2.data.findingId;
  assert.match(saved2.text, /POSSIBLE DUPLICATE/);
  // Distinct candidate for falsified + another for potential
  const health = await tool(taskId, 'assessment', tok, 'drift_http', { method: 'GET', url: `${lab.url}/api/health` });
  const healthTid = health.data.traffic_id;
  const saved3 = await tool(taskId, 'assessment', tok, 'drift_save_finding', { title: 'Health endpoint leaks sensitive info', category: 'info_disclosure', severity: 'medium', description: 'Claims the health endpoint exposes sensitive system details to anonymous users.', endpoint: `${lab.url}/api/health`, method: 'GET', reproduction_steps: ['GET /api/health'], impact: 'Information disclosure', evidence: [{ type: 'traffic', id: healthTid }] });
  assert.equal(saved3.ok, true);
  const f3 = saved3.data.findingId;
  const saved4 = await tool(taskId, 'assessment', tok, 'drift_save_finding', { title: 'Potential weak CORS configuration', category: 'cors', severity: 'low', description: 'Suggests a permissive CORS configuration that might expose data under specific conditions.', endpoint: `${lab.url}/api/users`, method: 'GET', reproduction_steps: ['GET /api/users with Origin header'], evidence: [{ type: 'traffic', id: healthTid }] });
  assert.equal(saved4.ok, true);
  const f4 = saved4.data.findingId;
  // list/get finding tool
  const listed = await tool(taskId, 'assessment', tok, 'drift_list_findings');
  assert.equal(listed.data.length, 4);

  // Switch to verifier role
  const vtok = agentToken(taskId, 'verifier');
  const verifierSave = await tool(taskId, 'verifier', vtok, 'drift_save_finding', { ...baseFinding, evidence: [{ type: 'traffic', id: healthTid }] });
  assert.equal(verifierSave.ok, false);
  assert.match(verifierSave.text, /not available to the verifier agent/);
  const verifierScope = await tool(taskId, 'verifier', vtok, 'drift_scope');
  assert.equal(verifierScope.ok, true);
  const got = await tool(taskId, 'verifier', vtok, 'drift_get_finding', { id: f1 });
  assert.equal(got.ok, true);
  assert.equal(got.data.id, f1);

  // Verdict validation
  const noFresh = await tool(taskId, 'verifier', vtok, 'drift_submit_verdict', { finding_id: f1, verdict: 'confirmed', confidence: 'high', reasoning: 'I tested the endpoint and the payload is reflected raw, confirming XSS.', negative_control: 'Control baseline request returned no script payload.', impact_assessment: 'Script execution in victim browser can steal session data.', security_relevant: true, reproduced: true, evidence: {} });
  assert.equal(noFresh.ok, false);
  assert.match(noFresh.text, /requires fresh evidence/);
  const stale = await tool(taskId, 'verifier', vtok, 'drift_submit_verdict', { finding_id: f1, verdict: 'confirmed', confidence: 'high', reasoning: 'I tested the endpoint and the payload is reflected raw, confirming XSS.', negative_control: 'Control baseline request returned no script payload.', impact_assessment: 'Script execution in victim browser can steal session data.', security_relevant: true, reproduced: true, evidence: { traffic_ids: [tid] } });
  assert.equal(stale.ok, false);
  assert.match(stale.text, /different execution session \(assessment\), not by this independent verifier run/);
  // Fresh verifier request
  const vhttp = await tool(taskId, 'verifier', vtok, 'drift_http', { method: 'GET', url: `${lab.url}/search?q=%3Cscript%3Ealert(1)%3C%2Fscript%3E` });
  assert.equal(vhttp.ok, true);
  const vtid = vhttp.data.traffic_id;
  const vt = await t.api('GET', `/api/traffic/${vtid}`);
  assert.equal(vt.role, 'verifier');
  const confirmed = await tool(taskId, 'verifier', vtok, 'drift_submit_verdict', { finding_id: f1, verdict: 'confirmed', confidence: 'high', reasoning: 'Independently requested the search URL and observed the raw script payload reflected in the HTML response.', negative_control: 'Control request with benign q value returned no script payload; only the payload request reflected raw HTML/JS.', impact_assessment: 'Script execution in the application origin can steal session data or act as the victim.', security_relevant: true, reproduced: true, evidence: { notes: 'Raw reflection observed in verifier capture', traffic_ids: [vtid] } });
  assert.equal(confirmed.ok, true);
  const f1After = await t.api('GET', `/api/findings/${f1}`);
  assert.equal(f1After.verificationStatus, 'confirmed');
  assert.equal(f1After.verifiedAt !== null, true);
  assert.equal(f1After.verifications.length, 1);
  assert.equal(f1After.verifications[0].kind, 'initial');
  assert.deepEqual(f1After.verifications[0].evidence.traffic_ids, [vtid]);
  assert.equal(f1After.confidence, 'high');
  // Falsified requires fresh evidence from the verifier session and baseline/control reasoning
  const vhealth = await tool(taskId, 'verifier', vtok, 'drift_http', { method: 'GET', url: `${lab.url}/api/health` });
  const falsified = await tool(taskId, 'verifier', vtok, 'drift_submit_verdict', { finding_id: f3, verdict: 'falsified', confidence: 'high', reasoning: 'Independently requested /api/health; it only returns {status:ok,fixed:false}, no sensitive information, so the claim is false.', negative_control: 'Compared health response with baseline; only public status fields present, no sensitive system details.', impact_assessment: 'No sensitive data or security impact observed; claim is not supported.', security_relevant: false, reproduced: false, evidence: { notes: 'Verifier captured /api/health directly', traffic_ids: [vhealth.data.traffic_id] } });
  assert.equal(falsified.ok, true);
  assert.equal((await t.api('GET', `/api/findings/${f3}`)).verificationStatus, 'falsified');
  // Potential with fresh evidence from another verifier call
  const vhttp2 = await tool(taskId, 'verifier', vtok, 'drift_http', { method: 'GET', url: `${lab.url}/api/users`, headers: { Origin: 'https://drift.invalid' } });
  const potential = await tool(taskId, 'verifier', vtok, 'drift_submit_verdict', { finding_id: f4, verdict: 'potential', confidence: 'medium', reasoning: 'Response has no CORS headers in this simple request, but browser-conditioned exposure cannot be fully ruled out without a credentialed cross-origin context.', negative_control: 'Baseline GET compared with Origin header; no Access-Control-Allow-Origin reflection observed in this simple request.', impact_assessment: 'If credentialed cross-origin reflection occurs under another route, sensitive API data could be exposed to an attacker origin.', security_relevant: true, evidence: { traffic_ids: [vhttp2.data.traffic_id] } });
  assert.equal(potential.ok, true);
  const f4After = await t.api('GET', `/api/findings/${f4}`);
  assert.equal(f4After.verificationStatus, 'potential');
  assert.equal(f4After.confidence, 'medium');
  // Invalid verdict/reasoning rejected
  const badVerdict = await tool(taskId, 'verifier', vtok, 'drift_submit_verdict', { finding_id: f2, verdict: 'confirmed', confidence: 'high', reasoning: 'short' });
  assert.equal(badVerdict.ok, false);
  // Manual operator triage recorded via API, not overwriting automatic evidence rules
  const triaged = await t.api('PATCH', `/api/findings/${f2}`, { status: 'triaged', verificationStatus: 'inconclusive', confidence: 'low', note: 'Duplicate candidate parked for manual review' });
  assert.equal(triaged.status, 'triaged');
  assert.equal(triaged.verificationStatus, 'inconclusive');
  assert.ok(triaged.verifications[0].kind === 'manual');
  // Task events include tool calls, scope violations, findings and verdicts
  const events = await t.api('GET', `/api/tasks/${taskId}/events?limit=500`);
  assert.ok(events.some((e: any) => e.type === 'finding_created'));
  assert.ok(events.some((e: any) => e.type === 'verification_result'));
  // Event data never contains raw secrets sent in requests
  assert.ok(!JSON.stringify(events).includes('super-secret-agent-token'));
});
