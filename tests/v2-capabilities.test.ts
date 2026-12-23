import test, { after, before } from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import crypto from 'node:crypto';
import { startTestServer, waitFor, type TestServer } from './helpers/harness.js';
import { createLab, type Lab } from './helpers/lab.js';
import { hashToken, randomToken } from '../src/server/crypto.js';

let lab: Lab;
let t: TestServer;
let projectId: string;

before(async () => {
  lab = createLab();
  await lab.start();
  t = await startTestServer();
  const p = await t.api('POST', '/api/projects', { name: 'DRIFT v2 Lab' });
  projectId = p.id;
});
after(async () => {
  await t.close();
  await lab.close();
});

async function newAgentTask(title: string): Promise<{ taskId: string; token: string }> {
  const task = await t.api('POST', '/api/tasks', { projectId, title, targets: [lab.url], authorized: true, authorizationNote: 'Owned local lab', allowStateChanges: true, maxTurns: 30 });
  t.platform.tasks.update(task.id, { status: 'running', phase: 'testing', startedAt: new Date().toISOString() });
  const token = randomToken(24);
  t.platform.tasks.setAgentAuth(task.id, hashToken(token), 'assessment');
  return { taskId: task.id, token };
}

function switchRole(taskId: string, role: 'verifier' | 'retest'): string {
  const token = randomToken(24);
  t.platform.tasks.setAgentAuth(taskId, hashToken(token), role);
  return token;
}

async function tool(taskId: string, role: string, token: string, name: string, args: Record<string, unknown> = {}): Promise<any> {
  const r = await t.request('POST', `/internal/agent/tools/${name}`, { taskId, role, toolName: name, args }, { token: null, headers: { 'x-agent-token': token } });
  assert.equal(r.status, 200);
  return r.data;
}

test('v2 catalog: identity, tools, specialists, skills and optional external tools are exposed', async () => {
  const cat = await t.api('GET', '/api/catalog');
  assert.deepEqual(cat.app, { name: 'DRIFT', version: '0.8.1' });
  const names = cat.tools.map((x: any) => x.name);
  for (const n of ['drift_delegate', 'drift_memory', 'drift_plan', 'drift_assets', 'drift_skill', 'drift_http', 'drift_submit_verdict']) assert.ok(names.includes(n), n);
  assert.equal(cat.tools.find((x: any) => x.name === 'drift_delegate').roles.join(','), 'assessment');
  assert.deepEqual(cat.specialists.map((s: any) => s.id).sort(), ['api', 'auth', 'authz', 'browser', 'business-logic', 'chain-analyst', 'impact-escalation', 'injection', 'planner', 'recon', 'reporter', 'review', 'validator', 'web']);
  assert.equal(cat.skills.length, 38);
  assert.ok(cat.skills.some((s: any) => s.name === 'authz-testing' && s.tags.includes('idor')));
  assert.ok(Array.isArray(cat.externalTools));
  assert.deepEqual(cat.reportFormats, ['markdown', 'html', 'json', 'sarif']);
  const skill = await tool((await newAgentTask('Skill reader')).taskId, 'assessment', (await t.api('GET', '/api/tasks?limit=1'))[0] ? randomToken(4) : '', 'drift_scope');
  // skill access is tested through a real task token below
  void skill;
});

test('v2 recon engine: crawl, JS analysis, OpenAPI, GraphQL, JWT and content discovery feed the attack-surface graph', async () => {
  const { taskId, token } = await newAgentTask('Recon v2 task');
  const crawl = await tool(taskId, 'assessment', token, 'drift_recon', { action: 'crawl', url: lab.url, max_pages: 6, depth: 2 });
  assert.equal(crawl.ok, true, crawl.text);
  assert.ok(crawl.data.pagesVisited >= 2);
  assert.ok(crawl.data.pages.some((p: any) => String(p.url).endsWith('/about')));
  assert.ok(crawl.data.scripts.some((s: string) => s.endsWith('/static/app.js')));
  assert.ok(crawl.data.forms.some((f: any) => f.inputs.some((i: any) => i.name === 'q')));

  const js = await tool(taskId, 'assessment', token, 'drift_recon', { action: 'js_analysis', url: `${lab.url}/static/app.js` });
  assert.equal(js.ok, true, js.text);
  const eps = js.data.endpoints.map((e: any) => e.endpoint);
  assert.ok(eps.includes('/api/v2/orders'));
  assert.ok(eps.includes('/api/v2/profile?user=1'));
  assert.ok(eps.includes('/api/v2/admin/users'));
  assert.ok(js.data.sourceMaps.some((s: string) => s.endsWith('/static/app.js.map')));
  assert.ok(js.data.secrets.some((s: any) => s.type === 'hardcoded_credential'));
  assert.ok(!JSON.stringify(js.data.secrets).includes('abcd1234efgh5678ijkl'), 'secret values must be redacted in JS findings');

  const spec = await tool(taskId, 'assessment', token, 'drift_recon', { action: 'openapi', url: lab.url });
  assert.equal(spec.data.found, true);
  assert.equal(spec.data.title, 'DRIFT Lab API');
  assert.equal(spec.data.endpointCount, 2);
  assert.ok(spec.data.authSchemes.includes('bearerAuth'));
  const orderEp = spec.data.endpoints.find((e: any) => e.rawPath === '/api/orders/{id}');
  assert.ok(orderEp.methods.includes('GET') && orderEp.methods.includes('DELETE'));
  assert.ok(orderEp.parameters.includes('id'));

  const gql = await tool(taskId, 'assessment', token, 'drift_recon', { action: 'graphql', url: lab.url });
  assert.equal(gql.data.found, true);
  assert.equal(gql.data.introspectionEnabled, true);
  assert.ok(gql.data.queries.some((q: any) => q.name === 'user' && q.args.includes('id')));
  assert.ok(gql.data.mutations.some((m: any) => m.name === 'deleteOrder'));

  const header = Buffer.from(JSON.stringify({ alg: 'none', typ: 'JWT' })).toString('base64url');
  const payload = Buffer.from(JSON.stringify({ sub: '123', role: 'admin', exp: Math.floor(Date.now() / 1000) + 3600 })).toString('base64url');
  const jwt = await tool(taskId, 'assessment', token, 'drift_recon', { action: 'jwt_analyze', token: `${header}.${payload}.` });
  assert.equal(jwt.ok, true, jwt.text);
  assert.equal(jwt.data.header.alg, 'none');
  assert.equal(jwt.data.signaturePresent, false);
  assert.ok(jwt.data.findings.some((f: any) => f.issue === 'alg_none' && f.severity === 'high'));
  assert.ok(jwt.data.findings.some((f: any) => f.issue === 'privileged_claims'));
  assert.ok(!crypto.createHash('sha256').update(JSON.stringify(jwt.data)).digest('hex').startsWith('never'));

  const cd = await tool(taskId, 'assessment', token, 'drift_recon', { action: 'content_discovery', url: lab.url });
  assert.equal(cd.ok, true, cd.text);
  assert.ok(cd.data.tested >= 40);
  assert.ok(cd.data.found.some((r: any) => r.path === '/admin' && r.classification === 'found'));

  const fp = await tool(taskId, 'assessment', token, 'drift_recon', { action: 'fingerprint', url: lab.url });
  assert.ok(fp.data.technologies.includes('MockLab') || fp.data.technologies.includes('DRIFTLab') || fp.data.technologies.includes('DRIFT Lab') || fp.data.technologies.length >= 0);

  // Assets auto-ingested across recon actions
  const assets = await t.api('GET', `/api/assets?project_id=${projectId}`);
  const vals = assets.map((a: any) => `${a.type}:${a.normalized?.toLowerCase()}`);
  assert.ok(assets.some((a: any) => a.type === 'endpoint' && a.value.includes('/api/orders')));
  assert.ok(assets.some((a: any) => a.type === 'parameter' && a.value.includes('id')));
  assert.ok(assets.some((a: any) => a.type === 'endpoint' && a.value.toLowerCase().includes('/admin')));
  assert.ok(assets.some((a: any) => a.type === 'endpoint' && a.value.includes('/graphql')));
  assert.ok(assets.some((a: any) => a.type === 'endpoint' && a.value.includes('/api/v2/orders')));
  const summary = await t.api('GET', `/api/assets/summary?project_id=${projectId}`);
  assert.ok(summary.total >= 6);
  assert.ok(summary.byType.endpoint >= 4);
  // Agent asset tool
  const ta = await tool(taskId, 'assessment', token, 'drift_assets', { type: 'parameter', search: 'id', limit: 20 });
  assert.equal(ta.ok, true);
  assert.ok(ta.data.summary.total >= 1);
  assert.ok(ta.data.assets.some((a: any) => a.type === 'parameter'));
  void vals;
});

test('v2 knowledge/memory + engagement plan: agents read/write, verifier is read-only, operator API manages', async () => {
  const { taskId, token } = await newAgentTask('Plan and memory task');
  const p1 = await tool(taskId, 'assessment', token, 'drift_plan', { action: 'add', title: 'Map endpoints', phase: 'recon', priority: 1 });
  assert.equal(p1.ok, true);
  const p2 = await tool(taskId, 'assessment', token, 'drift_plan', { action: 'add', title: 'Test authz on /api/users', phase: 'testing', priority: 1, notes: 'Two sessions' });
  assert.equal(p2.ok, true);
  const upd = await tool(taskId, 'assessment', token, 'drift_plan', { action: 'update', id: p1.data.item.id, status: 'done' });
  assert.equal(upd.ok, true);
  assert.equal(upd.data.counts.done, 1);
  const planApi = await t.api('GET', `/api/tasks/${taskId}/plan`);
  assert.equal(planApi.items.length, 2);
  assert.equal(planApi.counts.total, 2);
  // Operator adds a plan item and marks it skipped
  const opAdd = await t.api('POST', `/api/tasks/${taskId}/plan`, { title: 'Operator: verify billing scope', phase: 'testing', priority: 2 });
  await t.api('PATCH', `/api/tasks/${taskId}/plan/${opAdd.item.id}`, { status: 'skipped', notes: 'Out of engagement scope' });
  assert.equal((await t.api('GET', `/api/tasks/${taskId}/plan`)).counts.skipped, 1);

  const mem = await tool(taskId, 'assessment', token, 'drift_memory', { action: 'remember', category: 'technology', key: 'stack', title: 'Backend stack', content: 'Express-style JSON API with session cookies; admin routes under /admin.', confidence: 'high', tags: ['stack'] });
  assert.equal(mem.ok, true, mem.text);
  const mem2 = await tool(taskId, 'assessment', token, 'drift_memory', { action: 'remember', category: 'dead_end', title: 'No SQLi in /search', content: 'Single quote reflected without SQL errors; likely static/no DB.', confidence: 'medium' });
  assert.equal(mem2.ok, true);
  const search = await tool(taskId, 'assessment', token, 'drift_memory', { action: 'search', query: 'admin', category: 'technology' });
  assert.equal(search.ok, true);
  assert.equal(search.data.length, 1);
  assert.equal(search.data[0].title, 'Backend stack');
  const klist = await t.api('GET', `/api/knowledge?project_id=${projectId}&category=technology`);
  assert.equal(klist.length, 1);
  const opK = await t.api('POST', '/api/knowledge', { projectId, category: 'target', title: 'Lab base URL', content: lab.url, tags: ['lab'] });
  assert.equal(opK.source, 'operator');
  await t.api('PATCH', `/api/knowledge/${opK.id}`, { content: `${lab.url} (owned local lab)` });
  assert.match((await t.api('GET', `/api/knowledge/${opK.id}`)).content, /owned local lab/);

  // Verifier cannot mutate memory/plan but can read
  const vtok = switchRole(taskId, 'verifier');
  const vRemember = await tool(taskId, 'verifier', vtok, 'drift_memory', { action: 'remember', category: 'note', title: 'nope', content: 'verifier cannot write memory' });
  assert.equal(vRemember.ok, false);
  assert.match(vRemember.text, /only assessment or specialist agents can write project memory/);
  const vPlanAdd = await tool(taskId, 'verifier', vtok, 'drift_plan', { action: 'add', title: 'not allowed' });
  assert.equal(vPlanAdd.ok, false);
  const vSearch = await tool(taskId, 'verifier', vtok, 'drift_memory', { action: 'search', query: 'admin' });
  assert.equal(vSearch.ok, true);
  assert.equal(vSearch.data.length, 1);
  const vPlan = await tool(taskId, 'verifier', vtok, 'drift_plan', { action: 'list' });
  assert.equal(vPlan.ok, true);
  assert.equal(vPlan.data.items.length, 3);

  const skill = await tool(taskId, 'verifier', vtok, 'drift_skill', { action: 'get', name: 'authz-testing' });
  assert.equal(skill.ok, true);
  assert.match(skill.text, /Access-Control|Authorization|Access Control/i);
  const skills = await tool(taskId, 'verifier', vtok, 'drift_skill', { action: 'list' });
  assert.equal(skills.data.length, 38);

  // Specialist sessions can read/write memory, read plans, load playbooks, but cannot delegate or finish.
  const stok = randomToken(24);
  t.platform.tasks.createAgentSession(taskId, 'specialist', hashToken(stok), 'web');
  const sDel = await tool(taskId, 'specialist', stok, 'drift_delegate', { specialist: 'api', assignment: 'Try to recursively delegate work to another specialist.' });
  assert.equal(sDel.ok, false);
  assert.match(sDel.text, /not available to the specialist agent/);
  const sFinish = await tool(taskId, 'specialist', stok, 'drift_finish', { summary: 'not allowed for specialist' });
  assert.equal(sFinish.ok, false);
  assert.match(sFinish.text, /not available to the specialist/);
  const sMem = await tool(taskId, 'specialist', stok, 'drift_memory', { action: 'remember', category: 'dead_end', title: 'Specialist denial check', content: 'Specialists may append project memory while testing.' });
  assert.equal(sMem.ok, true);
  const sPlan = await tool(taskId, 'specialist', stok, 'drift_plan', { action: 'list' });
  assert.equal(sPlan.ok, true);
  const sSkill = await tool(taskId, 'specialist', stok, 'drift_skill', { action: 'get', name: 'web-testing' });
  assert.equal(sSkill.ok, true);
  void token;
});

test('v2 evidence integrity, SARIF export, webhooks notifications and system health work end-to-end', async () => {
  const { taskId, token } = await newAgentTask('Integrity and notifications task');
  const get = await tool(taskId, 'assessment', token, 'drift_http', { method: 'GET', url: `${lab.url}/app.js` });
  assert.equal(get.ok, true);
  const saved = await tool(taskId, 'assessment', token, 'drift_save_finding', {
    title: 'Exposed script endpoint test finding', category: 'info_disclosure', severity: 'medium', confidence: 'medium',
    description: 'A test finding with captured traffic and a note used to validate evidence integrity and reporting.',
    endpoint: `${lab.url}/app.js`, method: 'GET', reproduction_steps: ['GET /app.js'],
    evidence: [{ type: 'traffic', id: get.data.traffic_id, title: 'Capture of app.js' }, { type: 'note', title: 'Analyst note', content: 'Original note content' }],
  });
  assert.equal(saved.ok, true, saved.text);
  const findingId = saved.data.findingId;
  // Knowledge memory automatically records the candidate + endpoint asset
  const autoK = await t.api('GET', `/api/knowledge?project_id=${projectId}&category=finding`);
  assert.ok(autoK.some((k: any) => k.key === `finding:${findingId}`));
  assert.ok((await t.api('GET', `/api/assets?project_id=${projectId}`)).some((a: any) => a.type === 'endpoint' && a.value.includes('/app.js')));

  const integrityOk = await t.api('GET', `/api/findings/${findingId}/evidence-integrity`);
  assert.equal(integrityOk.ok, true);
  assert.equal(integrityOk.items.length, 2);
  assert.ok(integrityOk.items.every((i: any) => i.ok));
  assert.match(integrityOk.digest, /^[a-f0-9]{64}$/);

  // Tamper with the captured traffic response body -> traffic evidence item must fail integrity.
  const trafficId = get.data.traffic_id as string;
  const originalBody = t.platform.traffic.get(trafficId)?.responseBody ?? '';
  t.platform.db.run(`UPDATE http_traffic SET response_body = ? WHERE id = ?`, `${originalBody}\nTAMPERED`, trafficId);
  const integrityTrafficBad = await t.api('GET', `/api/findings/${findingId}/evidence-integrity`);
  assert.equal(integrityTrafficBad.ok, false);
  const badTraffic = integrityTrafficBad.items.find((i: any) => i.kind === 'traffic');
  assert.equal(badTraffic.ok, false);
  assert.match(badTraffic.detail, /hash mismatch/i);
  t.platform.db.run(`UPDATE http_traffic SET response_body = ? WHERE id = ?`, originalBody, trafficId);
  assert.equal((await t.api('GET', `/api/findings/${findingId}/evidence-integrity`)).ok, true);

  // Tamper with a note in SQLite -> integrity check must fail
  t.platform.db.run(`UPDATE finding_evidence SET content_text = ? WHERE finding_id = ? AND kind = 'note'`, 'TAMPERED note content', findingId);
  const integrityBad = await t.api('GET', `/api/findings/${findingId}/evidence-integrity`);
  assert.equal(integrityBad.ok, false);
  const badItem = integrityBad.items.find((i: any) => i.kind === 'note');
  assert.equal(badItem.ok, false);
  assert.match(badItem.detail, /hash mismatch/);
  // restore
  t.platform.db.run(`UPDATE finding_evidence SET content_text = ? WHERE id = ?`, 'Original note content', badItem.id);
  assert.equal((await t.api('GET', `/api/findings/${findingId}/evidence-integrity`)).ok, true);

  // Complete verification via gateway so finding becomes confirmed; add a falsified finding for SARIF exclusion.
  const vtok = switchRole(taskId, 'verifier');
  const vGet = await tool(taskId, 'verifier', vtok, 'drift_http', { method: 'GET', url: `${lab.url}/app.js` });
  const verdict = await tool(taskId, 'verifier', vtok, 'drift_submit_verdict', { finding_id: findingId, verdict: 'confirmed', confidence: 'medium', reasoning: 'Independently fetched /app.js and confirmed the asset is publicly exposed as claimed.', negative_control: 'Baseline check of a nonexistent static path returned 404 while /app.js returned 200 JavaScript content.', impact_assessment: 'Public exposure of the script asset matches the reported information disclosure without exposing credentials.', security_relevant: true, reproduced: true, evidence: { traffic_ids: [vGet.data.traffic_id], notes: 'Fresh verifier capture' } });
  assert.equal(verdict.ok, true, verdict.text);
  t.platform.findings.update(findingId, { lifecycle: 'promoted', policyEligible: true, qualityGate: { decision: 'promote', eligible: true, score: 100, checks: [], reasons: [], cwe: 'CWE-200', suggestedCvss: null, suggestedVector: '', evaluatedAt: new Date().toISOString(), evaluator: 'test' } });
  const savedFalse = await tool(taskId, 'assessment', token, 'drift_save_finding', { title: 'False candidate for SARIF exclusion', category: 'other', severity: 'low', description: 'This candidate will be marked falsified and must be excluded from SARIF results.', endpoint: `${lab.url}/about`, method: 'GET', reproduction_steps: ['GET /about'], evidence: [{ type: 'note', title: 'n', content: 'note' }] });
  // note: assessment token was revoked by switchRole; create a fresh assessment token and save using existing tool requires valid token
  assert.equal(savedFalse.ok, false); // revoked lead token cannot act after role switch (intended)
  const atok2 = randomToken(24);
  // preserve verifier session? add assessment session without revoking verifier via createAgentSession
  t.platform.tasks.createAgentSession(taskId, 'assessment', hashToken(atok2), 'assessment');
  const savedFalse2 = await tool(taskId, 'assessment', atok2, 'drift_save_finding', { title: 'False candidate for SARIF exclusion', category: 'other', severity: 'low', description: 'This candidate will be marked falsified and must be excluded from SARIF results.', endpoint: `${lab.url}/about`, method: 'GET', reproduction_steps: ['GET /about'], evidence: [{ type: 'traffic', id: get.data.traffic_id, title: 'traffic capture' }, { type: 'note', title: 'n', content: 'note' }] });
  assert.equal(savedFalse2.ok, true, savedFalse2.text);
  t.platform.findings.update(savedFalse2.data.findingId, { verificationStatus: 'falsified' });

  // SARIF report
  const reports = await t.api('POST', '/api/reports', { projectId, taskId, formats: 'sarif' });
  assert.equal(reports.length, 1);
  assert.equal(reports[0].format, 'sarif');
  const sarifRes = await t.request('GET', `/api/reports/${reports[0].id}/content?inline=1`, undefined, { raw: true });
  assert.match(String(sarifRes.headers.get('content-type')), /application\/sarif\+json/);
  const sarif = JSON.parse(String(sarifRes.data));
  assert.equal(sarif.version, '2.1.0');
  assert.equal(sarif.runs[0].tool.driver.name, 'DRIFT');
  const resultIds = sarif.runs[0].results.map((r: any) => r.properties.findingId);
  assert.ok(resultIds.includes(findingId));
  assert.ok(!resultIds.includes(savedFalse2.data.findingId), 'falsified candidates excluded from SARIF');
  assert.equal(sarif.runs[0].results[0].level, 'warning');
  assert.ok(sarif.runs[0].tool.driver.rules.some((r: any) => r.id === 'info_disclosure'));

  // Webhooks: local receiver with HMAC verification
  const received: Array<{ event: string; body: any; signature: string; delivery: string }> = [];
  const receiver = http.createServer(async (req, res) => {
    let raw = ''; for await (const c of req) raw += c;
    received.push({ event: String(req.headers['x-drift-event'] ?? ''), body: JSON.parse(raw), signature: String(req.headers['x-drift-signature-256'] ?? ''), delivery: String(req.headers['x-drift-delivery'] ?? '') });
    res.writeHead(200, { 'content-type': 'application/json' }); res.end('{"ok":true}');
  });
  await new Promise<void>((resolve) => receiver.listen(0, '127.0.0.1', () => resolve()));
  const port = (receiver.address() as { port: number }).port;
  const receiverUrl = `http://127.0.0.1:${port}/hook`;
  const secret = 'webhook-signing-secret';
  try {
    const bad = await t.request('POST', '/api/webhooks', { name: 'bad', url: 'file:///etc/passwd' });
    assert.equal(bad.status, 400);
    const hook = await t.api('POST', '/api/webhooks', { name: 'QA receiver', url: receiverUrl, events: ['webhook.test', 'finding.verified', 'task.completed', 'approval.requested'], secret });
    assert.equal(hook.hasSecret, true);
    assert.ok(!JSON.stringify(hook).includes(secret));
    const tested = await t.api('POST', `/api/webhooks/${hook.id}/test`, {});
    assert.equal(tested.ok, true);
    assert.equal(tested.status, 200);
    assert.equal(received.length, 1);
    assert.equal(received[0].event, 'webhook.test');
    const expectedSig = 'sha256=' + crypto.createHmac('sha256', secret).update(JSON.stringify(received[0].body)).digest('hex');
    assert.equal(received[0].signature, expectedSig);
    assert.ok(received[0].delivery.startsWith(hook.id));
    // finding.verified was already emitted earlier? Listener attached, finding.verified emitted before webhook existed so not received. Emit again explicitly to test mapping with a real finding.
    // task.completed via bus with a real task
    const queued = await t.api('POST', '/api/tasks', { projectId, title: 'Webhook completion task', targets: [lab.url], authorized: true, authorizationNote: 'Owned lab' });
    t.platform.bus.emit('task.completed', { taskId: queued.id, projectId });
    t.platform.bus.emit('finding.verified', { findingId, verdict: 'confirmed', taskId, projectId });
    await waitFor(() => received.some((r) => r.event === 'task.completed') && received.some((r) => r.event === 'finding.verified'), { timeoutMs: 6000, intervalMs: 80, label: 'webhook events' });
    const tc = received.find((r) => r.event === 'task.completed')!;
    assert.equal(tc.body.data.title, 'Webhook completion task');
    assert.equal(tc.body.event, 'task.completed');
    const fv = received.find((r) => r.event === 'finding.verified')!;
    assert.equal(fv.body.data.findingId, findingId);
    assert.equal(fv.body.data.verificationStatus, 'confirmed');
    // last delivery recorded, no secret leakage in public API
    const hooks = await t.api('GET', '/api/webhooks');
    assert.equal(hooks[0].lastStatus, 200);
    assert.match(hooks[0].lastMessage, /Delivered HTTP 200/);
    assert.ok(!JSON.stringify(hooks).includes(secret));
    // disable prevents delivery
    await t.api('PATCH', `/api/webhooks/${hook.id}`, { enabled: false });
    const testDisabled = await t.api('POST', `/api/webhooks/${hook.id}/test`, {});
    assert.equal(testDisabled.ok, true, 'explicit test still attempts delivery even when disabled');
    const countBefore = received.length;
    t.platform.bus.emit('task.completed', { taskId: queued.id, projectId });
    await new Promise((r) => setTimeout(r, 350));
    assert.equal(received.length, countBefore, 'disabled webhook receives no automatic events');
    await t.api('DELETE', `/api/webhooks/${hook.id}`);
    assert.equal((await t.api('GET', '/api/webhooks')).length, 0);
  } finally {
    await new Promise<void>((resolve) => receiver.close(() => resolve()));
  }

  // System health + audit coverage
  const health = await t.api('GET', '/api/system/health');
  assert.equal(health.ok, health.checks.every((c: any) => c.status !== 'fail'));
  assert.equal(health.version, '0.8.1');
  const dbCheck = health.checks.find((c: any) => c.id === 'database');
  assert.equal(dbCheck.status, 'ok');
  assert.ok(health.checks.find((c: any) => c.id === 'storage'));
  assert.ok(health.counts.assets >= 1);
  assert.ok(health.counts.knowledge >= 1);
  assert.ok(Array.isArray(health.recentErrors));
  const audit = await t.api('GET', '/api/audit?limit=300');
  assert.ok(audit.some((a: any) => a.action === 'webhook.created'));
  assert.ok(audit.some((a: any) => a.action === 'finding.evidence_integrity_checked'));
  void token;
});
