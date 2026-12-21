import test, { after, before } from 'node:test';
import assert from 'node:assert/strict';
import { startTestServer, type TestServer } from './helpers/harness.js';
import { createBenchmarkLab, type BenchmarkLab } from './helpers/benchmark-lab.js';
import { hashToken, randomToken } from '../src/server/crypto.js';

let lab: BenchmarkLab;
let t: TestServer;
let projectId: string;
let taskId: string;
let token: string;

async function newAgentTask(title: string, opts: { allowStateChanges?: boolean } = {}): Promise<{ taskId: string; token: string }> {
  const task = await t.api('POST', '/api/tasks', { projectId, title, targets: [lab.url], authorized: true, authorizationNote: 'Owned local benchmark lab', allowStateChanges: opts.allowStateChanges ?? true, maxTurns: 60 });
  t.platform.tasks.update(task.id, { status: 'running', phase: 'testing', startedAt: new Date().toISOString() });
  const tok = randomToken(24);
  t.platform.tasks.setAgentAuth(task.id, hashToken(tok), 'assessment');
  return { taskId: task.id, token: tok };
}

async function tool(taskId: string, role: string, token: string, name: string, args: Record<string, unknown> = {}): Promise<any> {
  const r = await t.request('POST', `/internal/agent/tools/${name}`, { taskId, role, toolName: name, args }, { token: null, headers: { 'x-agent-token': token } });
  assert.equal(r.status, 200);
  return r.data;
}

before(async () => {
  lab = createBenchmarkLab();
  await lab.start();
  t = await startTestServer();
  const p = await t.api('POST', '/api/projects', { name: 'v3 Hunting Lab' });
  projectId = p.id;
  const nt = await newAgentTask('Primary controlled hunting task');
  taskId = nt.taskId;
  token = nt.token;
});
after(async () => {
  await t.close();
  await lab.close();
});

test('v3 recon intelligence: crawl uses HTML parser, parameters/auth_surface/api_inventory map endpoints, forms, auth links and JS AST relationships', async () => {
  const crawl = await tool(taskId, 'assessment', token, 'drift_recon', { action: 'crawl', url: lab.url, max_pages: 5, depth: 2 });
  assert.equal(crawl.ok, true, crawl.text);
  assert.ok(crawl.data.forms.some((f: any) => f.action.includes('/login') && f.hasPassword));
  assert.ok(crawl.data.scripts.some((s: string) => s.includes('/static/app.js')));
  assert.ok(crawl.data.parameters.some((p: any) => p.name === 'username' && p.kind === 'form'));
  assert.ok(crawl.data.sourceMaps.some((s: string) => s.endsWith('/static/app.js.map')));
  const js = await tool(taskId, 'assessment', token, 'drift_recon', { action: 'js_analysis', url: `${lab.url}/static/app.js` });
  assert.equal(js.ok, true, js.text);
  assert.ok(js.data.endpoints.some((e: any) => e.endpoint === '/api/products' && e.methods.includes('GET')));
  assert.ok(js.data.endpoints.some((e: any) => e.endpoint === '/api/orders/1'));
  assert.ok(js.data.sourceMaps.some((s: string) => s.endsWith('/static/app.js.map')));
  assert.ok(Array.isArray(js.data.sourceMapAnalysis));
  const params = await tool(taskId, 'assessment', token, 'drift_recon', { action: 'parameters', url: lab.url });
  assert.equal(params.ok, true, params.text);
  assert.ok(params.data.parameters.some((p: any) => p.name === 'q' && p.kind === 'form'));
  assert.ok(params.data.parameters.some((p: any) => p.name === 'csrf_token' && p.kind === 'hidden'));
  assert.ok(params.data.parameters.some((p: any) => p.name === 'user' && p.kind === 'query'));
  const auth = await tool(taskId, 'assessment', token, 'drift_recon', { action: 'auth_surface', url: lab.url });
  assert.equal(auth.ok, true, auth.text);
  assert.ok(auth.data.loginForms.some((f: any) => f.action.includes('/login')));
  assert.ok(auth.data.authLinks.some((l: any) => l.href.includes('/forgot-password')));
  assert.ok(auth.data.oauthProviders.includes('google'));
  assert.ok(auth.data.authMechanisms.includes('password-form'));
  assert.ok(auth.data.candidateAuthEndpoints.some((e: any) => e.path === '/login' && e.status === 200));
  assert.ok(auth.data.tokenStorageKeys.length >= 0);
  const inv = await tool(taskId, 'assessment', token, 'drift_recon', { action: 'api_inventory', url: lab.url, include_openapi: false, include_graphql: false });
  assert.equal(inv.ok, true, inv.text);
  const epPaths = inv.data.endpoints.map((e: any) => e.endpoint);
  assert.ok(epPaths.some((p: string) => p.includes('/api/products')));
  assert.ok(epPaths.some((p: string) => p.includes('/api/orders/1')));
  assert.ok(epPaths.some((p: string) => p.includes('/api/workflow/checkout')));
  assert.ok(inv.data.relationships.some((r: any) => r.type === 'loads-script'));
  assert.ok(inv.data.relationships.some((r: any) => r.type === 'references-endpoint'));
  const assets = await t.api('GET', `/api/assets?project_id=${projectId}&type=endpoint`);
  assert.ok(assets.some((a: any) => a.value.includes('/api/orders/1')));
  // Out-of-scope recon URL is blocked with standard scope-violation framing.
  const outside = await tool(taskId, 'assessment', token, 'drift_recon', { action: 'crawl', url: 'http://example.com/' });
  assert.equal(outside.ok, false);
  assert.match(outside.text, /SCOPE VIOLATION/);
});

test('v3 hunting engine: deterministic tests detect every positive benchmark scenario and reject its negative control', async () => {
  const nt = await newAgentTask('Engine controlled scans');
  const run = (name: string, args: Record<string, unknown>) => tool(nt.taskId, 'assessment', nt.token, 'drift_test', args);
  const check = async (label: string, name: string, args: Record<string, unknown>, expectCandidate = true) => {
    const r = await run(name, args);
    assert.equal(r.ok, true, `${label} failed: ${r.text}`);
    const obs = r.data.observations as any[];
    assert.ok(Array.isArray(obs) && obs.length > 0, `${label}: observations missing`);
    if (expectCandidate) {
      assert.ok(obs.some((o) => o.status === 'candidate'), `${label}: expected candidate observation, got ${JSON.stringify(obs.map((o) => ({ s: o.status, m: o.summary })))}`);
      const cand = obs.find((o) => o.status === 'candidate');
      assert.ok(cand.evidenceTrafficIds.length >= 1, `${label}: candidate must cite evidence traffic IDs`);
    } else {
      assert.ok(!obs.some((o) => o.status === 'candidate'), `${label}: negative control must not produce candidate, got ${JSON.stringify(obs.map((o) => o.summary))}`);
    }
    return r;
  };
  await check('xss positive', 'xss_scan', { action: 'xss_scan', url: `${lab.url}/search`, parameter: 'q' });
  await check('xss negative', 'xss_scan', { action: 'xss_scan', url: `${lab.url}/safe-search`, parameter: 'q' }, false);
  await check('sqli positive', 'sqli_scan', { action: 'sqli_scan', url: `${lab.url}/api/products`, parameter: 'id' });
  await check('sqli negative', 'sqli_scan', { action: 'sqli_scan', url: `${lab.url}/api/safe-products`, parameter: 'id' }, false);
  await check('ssti positive', 'ssti_scan', { action: 'ssti_scan', url: `${lab.url}/greet`, parameter: 'name' });
  await check('ssti negative', 'ssti_scan', { action: 'ssti_scan', url: `${lab.url}/safe-greet`, parameter: 'name' }, false);
  await check('command injection positive', 'command_injection', { action: 'command_injection', url: `${lab.url}/ping`, parameter: 'host' });
  await check('command injection negative', 'command_injection', { action: 'command_injection', url: `${lab.url}/safe-ping`, parameter: 'host' }, false);
  await check('path traversal positive', 'path_traversal', { action: 'path_traversal', url: `${lab.url}/download`, parameter: 'file' });
  await check('path traversal negative', 'path_traversal', { action: 'path_traversal', url: `${lab.url}/safe-download`, parameter: 'file' }, false);
  await check('open redirect positive', 'open_redirect', { action: 'open_redirect', url: `${lab.url}/redirect`, parameter: 'next' });
  await check('open redirect negative', 'open_redirect', { action: 'open_redirect', url: `${lab.url}/safe-redirect`, parameter: 'next' }, false);
  await check('cors positive', 'cors', { action: 'cors', url: `${lab.url}/api/cors-vuln`, headers: { Cookie: 'sid=benchmark' } });
  await check('cors negative', 'cors', { action: 'cors', url: `${lab.url}/api/cors-safe`, headers: { Cookie: 'sid=benchmark' } }, false);
  await check('host header positive', 'host_header', { action: 'host_header', url: `${lab.url}/host-header` });
  await check('host header negative', 'host_header', { action: 'host_header', url: `${lab.url}/safe-host-header` }, false);
  await check('ssrf positive', 'ssrf_probe', { action: 'ssrf_probe', url: `${lab.url}/fetch`, parameter: 'url' });
  const ssrfNeg = await check('ssrf negative', 'ssrf_probe', { action: 'ssrf_probe', url: `${lab.url}/safe-fetch`, parameter: 'url' }, false);
  assert.ok(!ssrfNeg.data.hits.length);
  await check('authz BOLA positive', 'authz_matrix', { action: 'authz_matrix', url: lab.url, endpoints: [{ method: 'GET', path: '/api/orders/1' }], identities: [{ name: 'alice', headers: { Cookie: 'sid=alice' } }, { name: 'bob', headers: { Cookie: 'sid=bob' } }], baseline_identity: 'alice', expect_denied_for: ['bob'] });
  await check('authz negative', 'authz_matrix', { action: 'authz_matrix', url: lab.url, endpoints: [{ method: 'GET', path: '/api/safe/orders/1' }], identities: [{ name: 'alice', headers: { Cookie: 'sid=alice' } }, { name: 'bob', headers: { Cookie: 'sid=bob' } }], baseline_identity: 'alice', expect_denied_for: ['bob'] }, false);
  const wfPos = await check('workflow positive', 'workflow', { action: 'workflow', base_url: lab.url, steps: [{ name: 'step1', url: `${lab.url}/api/workflow/step1`, extract: { next: 'json:next' } }, { name: 'checkout', url: '{{next}}&discount=100', expect_status: 400 }] });
  assert.equal(wfPos.data.results[1].status, 200);
  const wfNeg = await check('workflow negative', 'workflow', { action: 'workflow', base_url: lab.url, steps: [{ name: 'step1', url: `${lab.url}/api/safe-workflow/step1`, extract: { next: 'json:next' } }, { name: 'checkout', url: '{{next}}&discount=100', expect_status: 400 }] }, false);
  assert.equal(wfNeg.data.results[1].expectationMet, true);
  await check('race positive', 'race', { action: 'race', readback_url: `${lab.url}/api/redeem-state?code=ONCE`, request: { method: 'GET', url: `${lab.url}/api/redeem?code=ONCE` }, count: 5, expected_success: 1 });
  await check('race negative', 'race', { action: 'race', readback_url: `${lab.url}/api/safe-redeem-state?code=ONCE`, request: { method: 'GET', url: `${lab.url}/api/safe-redeem?code=ONCE` }, count: 5, expected_success: 1 }, false);
  // Differential baseline vs attack + negative control on safe endpoint
  const diff = await check('diff positive', 'diff', { action: 'diff', url: `${lab.url}/api/products`, baseline_url: `${lab.url}/api/products?id=1%20AND%201=1`, attack_url: `${lab.url}/api/products?id=1%20AND%201=2`, vuln_class: 'sqli' });
  assert.ok(diff.data.differences.bodyHash);
  await check('diff negative', 'diff', { action: 'diff', url: `${lab.url}/api/safe-products`, baseline_url: `${lab.url}/api/safe-products?id=1%20AND%201=1`, attack_url: `${lab.url}/api/safe-products?id=1%20AND%201=2`, vuln_class: 'sqli' }, false);
  // Coverage ledger recorded cells
  const cov = await t.api('GET', `/api/tasks/${nt.taskId}/coverage`);
  assert.ok(cov.summary.total >= 20);
  assert.ok(cov.summary.byStatus.candidate >= 12);
  assert.ok(cov.summary.byStatus.negative >= 12);
  assert.ok(cov.entries.some((e: any) => e.vulnClass === 'xss' && e.status === 'candidate' && e.evidenceTrafficIds.length > 0));
  const gaps = await tool(nt.taskId, 'assessment', nt.token, 'drift_coverage', { action: 'gaps' });
  assert.equal(gaps.ok, true);
});

test('v3 gateway: coverage permissions, finish gate, verification run-provenance, negative-control fields and single-shot assignment enforcement', async () => {
  const nt = await newAgentTask('Verification discipline task');
  const httpRes = await tool(nt.taskId, 'assessment', nt.token, 'drift_http', { method: 'GET', url: `${lab.url}/search?q=%3Cscript%3Ealert(1)%3C%2Fscript%3E` });
  assert.equal(httpRes.ok, true);
  const tid = httpRes.data.traffic_id;
  // Category validation and machine evidence requirement
  const badCat = await tool(nt.taskId, 'assessment', nt.token, 'drift_save_finding', { title: 'Bad category', category: 'made_up_class', severity: 'high', description: 'This category does not exist and must be rejected.', endpoint: `${lab.url}/search`, reproduction_steps: ['x'], evidence: [{ type: 'traffic', id: tid }] });
  assert.equal(badCat.ok, false);
  assert.match(badCat.text, /not recognised/);
  const noteOnly = await tool(nt.taskId, 'assessment', nt.token, 'drift_save_finding', { title: 'Note only candidate', category: 'xss', severity: 'high', description: 'A candidate with note-only evidence must be rejected by the gateway.', endpoint: `${lab.url}/search`, reproduction_steps: ['x'], evidence: [{ type: 'note', title: 'n', content: 'just a note' }] });
  assert.equal(noteOnly.ok, false);
  assert.match(noteOnly.text, /machine-verifiable evidence/);
  const save1 = await tool(nt.taskId, 'assessment', nt.token, 'drift_save_finding', { title: 'Reflected XSS candidate one', category: 'xss', severity: 'high', confidence: 'high', description: 'The q parameter reflects raw script markup in the HTML response.', endpoint: `${lab.url}/search`, method: 'GET', parameter: 'q', reproduction_steps: ['GET /search?q=<script>'], impact: 'Script execution', remediation: 'Encode output', evidence: [{ type: 'traffic', id: tid }] });
  assert.equal(save1.ok, true, save1.text);
  const f1 = save1.data.findingId;
  const save2 = await tool(nt.taskId, 'assessment', nt.token, 'drift_save_finding', { title: 'Second candidate for assignment test', category: 'info_disclosure', severity: 'low', description: 'A second distinct candidate used to verify finding assignment enforcement.', endpoint: `${lab.url}/api/health`, method: 'GET', reproduction_steps: ['GET /api/health'], evidence: [{ type: 'traffic', id: tid }] });
  assert.equal(save2.ok, true, save2.text);
  const f2 = save2.data.findingId;
  // Verifier session assigned to f1 only
  const vtok = randomToken(24);
  t.platform.tasks.setAgentAuth(nt.taskId, hashToken(vtok), 'verifier', { findingId: f1, runId: 'run_test_verifier_1' });
  const wrongFinding = await tool(nt.taskId, 'verifier', vtok, 'drift_submit_verdict', { finding_id: f2, verdict: 'inconclusive', confidence: 'low', reasoning: 'Trying to submit a verdict for a finding not assigned to this verifier session should fail.' });
  assert.equal(wrongFinding.ok, false);
  assert.match(wrongFinding.text, /assigned to finding/);
  // Fresh verifier traffic captured in this session
  const vhttp = await tool(nt.taskId, 'verifier', vtok, 'drift_http', { method: 'GET', url: `${lab.url}/search?q=%3Cscript%3Ealert(2)%3C%2Fscript%3E` });
  const vtid = vhttp.data.traffic_id;
  const missingControl = await tool(nt.taskId, 'verifier', vtok, 'drift_submit_verdict', { finding_id: f1, verdict: 'confirmed', confidence: 'high', reasoning: 'Independently requested the search endpoint and observed raw script reflection.', impact_assessment: 'Script execution in victim browser can steal sessions.', security_relevant: true, reproduced: true, evidence: { traffic_ids: [vtid] } });
  assert.equal(missingControl.ok, false);
  assert.match(missingControl.text, /negative_control/);
  const lowConf = await tool(nt.taskId, 'verifier', vtok, 'drift_submit_verdict', { finding_id: f1, verdict: 'confirmed', confidence: 'low', reasoning: 'Independently requested the search endpoint and observed raw script reflection.', negative_control: 'Baseline benign q value returned no script reflection.', impact_assessment: 'Script execution can steal session data.', security_relevant: true, reproduced: true, evidence: { traffic_ids: [vtid] } });
  assert.equal(lowConf.ok, false);
  assert.match(lowConf.text, /medium or high confidence/);
  const confirmed = await tool(nt.taskId, 'verifier', vtok, 'drift_submit_verdict', { finding_id: f1, verdict: 'confirmed', confidence: 'high', reasoning: 'Independently requested the search endpoint and observed raw script reflection in the verifier response.', negative_control: 'Control request with benign q=hello returned no script tag or marker; attack request reflected raw HTML/JS payload.', impact_assessment: 'Script execution in the application origin can steal session data or perform actions as the victim.', security_relevant: true, reproduced: true, evidence: { traffic_ids: [vtid], notes: 'Fresh verifier capture' } });
  assert.equal(confirmed.ok, true, confirmed.text);
  const f1Detail = await t.api('GET', `/api/findings/${f1}`);
  assert.equal(f1Detail.verificationStatus, 'confirmed');
  assert.equal(f1Detail.verification.evidence.negative_control.length > 10, true);
  assert.equal(f1Detail.verification.evidence.security_relevant, true);
  assert.equal(f1Detail.verification.sessionId.length > 5, true);
  // Cross-finding evidence reuse: issue fresh session for f2 (same task) cannot cite f1 verifier traffic from old session
  const vtok2 = randomToken(24);
  t.platform.tasks.setAgentAuth(nt.taskId, hashToken(vtok2), 'verifier', { findingId: f2, runId: 'run_test_verifier_2' });
  const reuse = await tool(nt.taskId, 'verifier', vtok2, 'drift_submit_verdict', { finding_id: f2, verdict: 'falsified', confidence: 'high', reasoning: 'Trying to reuse traffic captured by a different verifier execution session.', negative_control: 'No control run in this session.', impact_assessment: 'No impact proven.', security_relevant: false, evidence: { traffic_ids: [vtid] } });
  assert.equal(reuse.ok, false);
  assert.match(reuse.text, /different execution session/);
  // Single-shot: cannot re-submit verdict for f1 under another assigned session
  const vtok3 = randomToken(24);
  t.platform.tasks.setAgentAuth(nt.taskId, hashToken(vtok3), 'verifier', { findingId: f1, runId: 'run_test_verifier_3' });
  const replay = await tool(nt.taskId, 'verifier', vtok3, 'drift_submit_verdict', { finding_id: f1, verdict: 'falsified', confidence: 'high', reasoning: 'Attempting to overwrite an existing verdict must fail by single-shot rule.', evidence: {} });
  assert.equal(replay.ok, false);
  assert.match(replay.text, /single-shot/);
  // Operator coverage API validation
  const covBad = await t.request('POST', `/api/tasks/${nt.taskId}/coverage`, { endpoint: '/x', status: 'bogus' });
  assert.equal(covBad.status, 400);
  // Restore assessment token (setAgentAuth revoked it); create operator token via createAgentSession to test finish gate
  const atok = randomToken(24);
  t.platform.tasks.createAgentSession(nt.taskId, 'assessment', hashToken(atok), 'assessment');
  // open plan item + no unresolved -> finish rejected
  const planAdd = await tool(nt.taskId, 'assessment', atok, 'drift_plan', { action: 'add', title: 'Open plan item' });
  const noCoverage = await tool(nt.taskId, 'assessment', atok, 'drift_finish', { summary: 'Attempting to finish without coverage', coverage: [], unresolved: ['none'] });
  assert.equal(noCoverage.ok, false);
  assert.match(noCoverage.text, /coverage is required/i);
  const openPlan = await tool(nt.taskId, 'assessment', atok, 'drift_finish', { summary: 'Attempting to finish with an open plan item', coverage: ['scope reviewed'], unresolved: [] });
  assert.equal(openPlan.ok, false);
  assert.match(openPlan.text, /plan item|blocker/i);
  const taskNow = t.platform.tasks.get(nt.taskId)!;
  const blockers = t.platform.planner.finishBlockers(taskNow);
  const waivers = [
    ...t.platform.plans.list(nt.taskId).filter((i) => ['pending', 'in_progress'].includes(i.status)).map((i) => ({ blocker: `plan:${i.id}`, reason: 'Open plan item acknowledged as out of scope for this controlled finish-gate test.' })),
    ...blockers.frontier.map((x) => ({ blocker: `node:${x.node.id}`, reason: 'Frontier hypothesis deferred for this controlled finish-gate test.' })),
    ...blockers.coverageGaps.map((g) => ({ blocker: `coverage:${g.method} ${g.endpoint}`, reason: 'Coverage gap explicitly deferred for this controlled finish-gate test.' })),
  ];
  assert.ok(waivers.some((w) => w.blocker === `plan:${planAdd.data.item.id}`));
  // Narrative-only unresolved acknowledgements cannot bypass blockers without explicit blocker handles.
  const narrativeOnly = await tool(nt.taskId, 'assessment', atok, 'drift_finish', { summary: 'Attempting to finish with narrative-only acknowledgement.', coverage: ['scope reviewed'], unresolved: ['Open plan item acknowledged as out of scope for this test'] });
  assert.equal(narrativeOnly.ok, false);
  const finish = await tool(nt.taskId, 'assessment', atok, 'drift_finish', { summary: 'Completed controlled finish gate test with explicitly bound waivers.', coverage: ['scope reviewed', 'controlled tests'], unresolved: ['Open plan item waived explicitly'], waivers });
  assert.equal(finish.ok, true, finish.text);
  const afterFinish = await tool(nt.taskId, 'assessment', atok, 'drift_http', { method: 'GET', url: `${lab.url}/` });
  assert.equal(afterFinish.ok, false);
  assert.match(afterFinish.text, /completion already recorded/);
});
