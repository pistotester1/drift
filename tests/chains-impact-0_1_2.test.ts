import test from 'node:test';
import assert from 'node:assert/strict';
import { startTestServer, type TestServer } from './helpers/harness.js';
import { createLab } from './helpers/lab.js';
import { hashToken, randomToken, sha256 } from '../src/server/crypto.js';
import { validateChainStepCoverage, inspectArtifact } from '../src/server/services/evidence-analysis.js';
import type { Finding, Task } from '../src/shared/types.js';

async function tool(t: TestServer, taskId: string, role: string, token: string, name: string, args: Record<string, unknown> = {}): Promise<any> {
  const r = await t.request('POST', `/internal/agent/tools/${name}`, { taskId, role, toolName: name, args }, { token: null, headers: { 'x-agent-token': token } });
  assert.equal(r.status, 200, `${name} HTTP ${r.status}`);
  return r.data;
}

function addPromoted(t: TestServer, task: Task, opts: { title: string; category: string; severity?: string; endpoint: string; method?: string; parameter?: string; description?: string; impact?: string; evidenceNote?: string }): string {
  const f = t.platform.findings.create({
    taskId: task.id, projectId: task.projectId, title: opts.title, category: opts.category, severity: (opts.severity ?? 'high') as any, confidence: 'high',
    description: opts.description ?? `Verified ${opts.category} issue on ${opts.endpoint} with reproducible security impact in the authorized lab.`,
    impact: opts.impact ?? 'Concrete unauthorized data/action impact demonstrated with controls in the authorized lab.',
    remediation: 'Apply appropriate server-side control.', endpoint: opts.endpoint, method: opts.method ?? 'GET', parameter: opts.parameter ?? '',
    reproductionSteps: ['Baseline request with control', 'Attack request demonstrating concrete impact'],
  });
  const tr = t.platform.traffic.add({ taskId: task.id, role: 'assessment', method: opts.method ?? 'GET', url: opts.endpoint, requestHeaders: {}, requestBody: null, status: 200, responseHeaders: { 'content-type': 'application/json' }, responseBody: opts.evidenceNote ?? '{"email":"owner@example.test","role":"user"}', responseTruncated: false, durationMs: 3, error: null });
  t.platform.findings.addEvidence(f.id, task.id, { kind: 'traffic', title: 'Verified evidence capture', trafficId: tr.id, contentText: opts.evidenceNote ?? 'verified evidence', sha256: sha256(`ev-${f.id}`) });
  t.platform.findings.update(f.id, { verificationStatus: 'confirmed', lifecycle: 'promoted', promotedAt: new Date().toISOString(), policyEligible: true, cwe: 'CWE-79' });
  return f.id;
}

async function makeRunningTask(t: TestServer, projectId: string, title: string, opts: { allowStateChanges?: boolean } = {}): Promise<Task> {
  const task = await t.api('POST', '/api/tasks', { projectId, title, targets: ['http://127.0.0.1:1'], scope: [{ type: 'url', value: 'http://127.0.0.1:1' }], authorized: true, authorizationNote: 'owned local test', allowStateChanges: opts.allowStateChanges ?? true, maxTurns: 20 });
  t.platform.tasks.update(task.id, { status: 'running', phase: 'verification', startedAt: new Date().toISOString() });
  return t.platform.tasks.get(task.id)!;
}

test('0.1.2 relationship-grounded chains: cross-host asset/domain/reference grounding, identity/workflow context, category-only cross-host rejection and rejected-path pruning/counterevidence', async () => {
  const t = await startTestServer();
  try {
    // 1) Cross-host same registrable domain: IdP disclosure -> API authorization flaw, grounded by domain + credential context.
    const p1 = await t.api('POST', '/api/projects', { name: 'Chain relationships - domain' });
    const task1 = await makeRunningTask(t, p1.id, 'Cross-host domain trust chain task');
    const idpLeak = addPromoted(t, task1, { title: 'OAuth debug endpoint discloses authorization token', category: 'info_disclosure', endpoint: 'http://idp.example.test/oauth/debug', description: 'The OAuth debug response leaks an authorization token and callback secret used by downstream API services.' });
    const apiBola = addPromoted(t, task1, { title: 'BOLA on user object API', category: 'bola', endpoint: 'http://api.example.test/api/users/2', parameter: 'id' });
    const unrelatedLeak = addPromoted(t, task1, { title: 'Unrelated public build info disclosure', category: 'info_disclosure', endpoint: 'http://unrelated.other.test/status', description: 'Public status page shows build version only; no credentials or tokens are exposed.' });
    let chains = t.platform.chainEngine.propose(task1);
    const crossDomain = chains.find((c) => c.componentFindingIds.includes(idpLeak) && c.componentFindingIds.includes(apiBola));
    assert.ok(crossDomain, 'same registrable domain + credential context grounds a cross-host IdP -> API chain');
    assert.ok(crossDomain!.relations!.every((r: any) => r.crossService === true));
    const rel = crossDomain!.relations![0] as any;
    assert.ok(rel.grounds.some((g: any) => g.kind === 'shared-domain' && /example\.test/.test(g.detail)));
    assert.ok(rel.grounds.some((g: any) => g.kind === 'credential-context'));
    assert.match(rel.rationale, /Grounding evidence:.*shared registrable domain/i);
    assert.ok(crossDomain!.rationale!.some((r) => /cross-service\/trust-boundary relationship is grounded/i.test(r)));
    assert.ok(!chains.some((c) => c.componentFindingIds.includes(unrelatedLeak) && c.componentFindingIds.includes(apiBola)), 'category-compatible findings on unrelated hosts are not proposed without concrete grounding');

    // 2) Explicit attack-surface asset edge between unrelated domains grounds a cross-service chain.
    const p2 = await t.api('POST', '/api/projects', { name: 'Chain relationships - asset edge' });
    const task2 = await makeRunningTask(t, p2.id, 'Asset edge chain task');
    const cdnLeak = addPromoted(t, task2, { title: 'CDN debug bucket leaks internal service token', category: 'info_disclosure', endpoint: 'http://cdn.thirdparty.test/assets/config', description: 'Configuration response leaks a bearer token consumed by the backend service.' });
    const backendAuthz = addPromoted(t, task2, { title: 'Broken authorization on backend accounts API', category: 'authz', endpoint: 'http://backend.other.test/api/accounts/1', parameter: 'id' });
    const cdnAsset = t.platform.assets.upsert({ projectId: p2.id, taskId: task2.id, type: 'endpoint', value: 'http://cdn.thirdparty.test/assets/config', normalized: 'http://cdn.thirdparty.test/assets/config', source: 'test' });
    const backendAsset = t.platform.assets.upsert({ projectId: p2.id, taskId: task2.id, type: 'endpoint', value: 'http://backend.other.test/api/accounts/1', normalized: 'http://backend.other.test/api/accounts/1', source: 'test' });
    t.platform.assets.link(p2.id, task2.id, cdnAsset.id, backendAsset.id, 'trusts-issuer', { source: 'test' });
    chains = t.platform.chainEngine.propose(task2);
    const assetChain = chains.find((c) => c.componentFindingIds.includes(cdnLeak) && c.componentFindingIds.includes(backendAuthz));
    assert.ok(assetChain, 'attack-surface asset edge grounds a cross-domain chain');
    const assetRel = assetChain!.relations![0] as any;
    assert.ok(assetRel.grounds.some((g: any) => g.kind === 'asset-edge' && /trusts-issuer/.test(g.detail)), JSON.stringify(assetRel.grounds));
    assert.ok(assetRel.grounds.some((g: any) => g.kind === 'credential-context'));

    // 3) Explicit URL reference in finding evidence/text grounds a cross-domain redirect -> OAuth chain.
    const p3 = await t.api('POST', '/api/projects', { name: 'Chain relationships - reference' });
    const task3 = await makeRunningTask(t, p3.id, 'Explicit reference chain task');
    const redirect = addPromoted(t, task3, { title: 'Open redirect on login service', category: 'open_redirect', endpoint: 'http://login.one.test/redirect', description: 'Redirect parameter accepts external destination http://portal.two.test/oauth/callback and forwards authorization codes there.', evidenceNote: 'redirect target http://portal.two.test/oauth/callback accepted with token=code' });
    const oauth = addPromoted(t, task3, { title: 'OAuth callback code handling weakness', category: 'oauth', endpoint: 'http://portal.two.test/oauth/callback', parameter: 'code' });
    chains = t.platform.chainEngine.propose(task3);
    const refChain = chains.find((c) => c.componentFindingIds.includes(redirect) && c.componentFindingIds.includes(oauth));
    assert.ok(refChain, 'explicit cross-host URL reference grounds redirect -> OAuth chain');
    assert.ok((refChain!.relations![0] as any).grounds.some((g: any) => g.kind === 'explicit-reference' && /portal\.two\.test/.test(g.detail)));

    // 4) Same-host identity/tenant/object/workflow grounding and rationale.
    const p4 = await t.api('POST', '/api/projects', { name: 'Chain relationships - context' });
    const task4 = await makeRunningTask(t, p4.id, 'Context grounding chain task');
    const bola = addPromoted(t, task4, { title: 'Tenant acme order BOLA', category: 'bola', endpoint: 'http://app.example.test/api/tenants/7/orders/42', description: 'Tenant acme order object readable across users; role member can access billing fields.' });
    const workflow = addPromoted(t, task4, { title: 'Coupon role workflow tampering in tenant acme order', category: 'business_logic', endpoint: 'http://app.example.test/api/tenants/7/orders/42/coupon', method: 'POST', parameter: 'role', description: 'Tenant acme order coupon redemption allows role and discount tampering in the billing workflow.' });
    chains = t.platform.chainEngine.propose(task4);
    const ctxChain = chains.find((c) => c.componentFindingIds.includes(bola) && c.componentFindingIds.includes(workflow));
    assert.ok(ctxChain, 'same-host object/workflow/role-tenant findings form a grounded chain');
    const ctxRel = ctxChain!.relations![0] as any;
    assert.ok(ctxRel.grounds.some((g: any) => g.kind === 'shared-role-tenant' && /acme/.test(g.detail)));
    assert.ok(ctxRel.grounds.some((g: any) => g.kind === 'shared-object' && /order/.test(g.detail)));
    assert.ok(ctxRel.grounds.some((g: any) => g.kind === 'shared-workflow'));
    assert.ok(ctxChain!.rationale!.some((r) => /identity\/role\/tenant\/credential relationship context/i.test(r)));

    // 5) Rejected path is skipped and overlapping longer path carries counterevidence/penalty.
    const p5 = await t.api('POST', '/api/projects', { name: 'Chain relationships - counterevidence' });
    const task5 = await makeRunningTask(t, p5.id, 'Counterevidence chain task');
    const leak = addPromoted(t, task5, { title: 'Reset token leak on profile endpoint', category: 'info_disclosure', endpoint: 'http://counter.example.test/api/profile', description: 'Response leaks a password reset token.' });
    const bola2 = addPromoted(t, task5, { title: 'BOLA on account object', category: 'bola', endpoint: 'http://counter.example.test/api/accounts/2', parameter: 'id', description: 'Cross-account access via id parameter.' });
    const biz2 = addPromoted(t, task5, { title: 'Business logic role update', category: 'business_logic', endpoint: 'http://counter.example.test/api/roles/update', method: 'POST', parameter: 'role', description: 'Role update workflow allows privilege change.' });
    const priorRejected = t.platform.chains.create({
      taskId: task5.id, projectId: p5.id, title: 'Prior rejected leak -> BOLA relation', hypothesis: 'Leaked reset token enables direct BOLA on account object.',
      severity: 'high', confidence: 'low', combinedImpact: 'Unverified combined impact.', prerequisites: ['Test manually'], testSteps: [{ method: 'GET', url: leak }, { method: 'GET', url: bola2 }],
      componentFindingIds: [leak, bola2], status: 'rejected', relations: [{ fromFindingId: leak, toFindingId: bola2, relation: 'manual-discloses-prerequisite', rule: 'manual-test' }],
    });
    t.platform.chains.update(priorRejected.id, { status: 'rejected', reasoning: 'Independent chain analyst tested the sequence; the reset token was single-use and could not exercise the BOLA object, so the relation was rejected.', verifiedAt: null });
    chains = t.platform.chainEngine.propose(task5);
    assert.ok(!chains.some((c) => c.componentFindingIds.length === 2 && c.componentFindingIds.includes(leak) && c.componentFindingIds.includes(bola2)), 'exact prior rejected ordered path is pruned');
    const overlapping = chains.find((c) => c.componentFindingIds.includes(leak) && c.componentFindingIds.includes(bola2) && c.componentFindingIds.includes(biz2));
    assert.ok(overlapping, 'longer overlapping path may still be proposed with counterevidence');
    assert.ok(overlapping!.rationale!.some((r) => /counterevidence/i.test(r) && r.includes(priorRejected.id)));
    assert.ok((overlapping!.rankScore ?? 0) > 0);
    const graph = t.platform.chainEngine.graph(task2.id);
    assert.ok(graph.edges.some((e: any) => e.relation === 'asset-edge' && e.grounds?.some((g: any) => g.kind === 'asset-edge')));
  } finally { await t.close(); }
});

test('0.1.2 per-step fresh chain proof: every step method+URL must be covered in order by fresh chain-analyst evidence (traffic or matching artifact bytes)', { timeout: 30000 }, async () => {
  const lab = createLab(); await lab.start();
  const t = await startTestServer();
  try {
    const project = await t.api('POST', '/api/projects', { name: 'Chain step coverage' });
    const task = await t.api('POST', '/api/tasks', { projectId: project.id, title: 'Chain per-step proof task', targets: [lab.url], scope: [{ type: 'url', value: lab.url }], authorized: true, authorizationNote: 'owned local lab', allowStateChanges: true, maxTurns: 20 });
    t.platform.tasks.update(task.id, { status: 'running', phase: 'verification', startedAt: new Date().toISOString() });
    const taskRow = t.platform.tasks.get(task.id)!;
    const xssId = addPromoted(t, taskRow, { title: 'Reflected XSS on search', category: 'xss', severity: 'high', endpoint: `${lab.url}/search?q=chain-step`, description: 'Reflected XSS executes in the application origin.' });
    const bizId = addPromoted(t, taskRow, { title: 'Business logic coupon workflow tampering', category: 'business_logic', severity: 'high', endpoint: `${lab.url}/api/notes`, method: 'POST', parameter: 'note', description: 'Business workflow state tampering can alter notes/roles.' });
    const proposed = t.platform.chainEngine.propose(taskRow);
    const chain = proposed.find((c) => c.componentFindingIds.includes(xssId) && c.componentFindingIds.includes(bizId))!;
    assert.ok(chain, 'chain proposed');
    assert.deepEqual(chain.testSteps!.map((s) => s.method), ['GET', 'POST']);
    const tok = randomToken(24);
    const sess = t.platform.tasks.createAgentSession(task.id, 'chain_analyst', hashToken(tok), 'chain-analyst', { purpose: `chain:${chain.id}` });
    const getStep = async (): Promise<string> => {
      const r = await tool(t, task.id, 'chain_analyst', tok, 'drift_http', { method: 'GET', url: chain.testSteps![0]!.url });
      assert.equal(r.ok, true, r.text);
      return r.data.traffic_id as string;
    };
    const postStep = async (): Promise<string> => {
      const r = await tool(t, task.id, 'chain_analyst', tok, 'drift_http', { method: 'POST', url: chain.testSteps![1]!.url, headers: { 'content-type': 'application/json' }, body: JSON.stringify({ note: 'chain proof' }) });
      assert.equal(r.ok, true, r.text);
      return r.data.traffic_id as string;
    };
    const submit = (ids: string[]) => tool(t, task.id, 'chain_analyst', tok, 'drift_submit_chain', { chain_id: chain.id, verdict: 'verified', confidence: 'high', reasoning: 'Independently executed the full sequence with fresh chain-analyst evidence in order and compared controls.', combined_impact: 'The complete sequence demonstrates combined privileged state/action impact beyond either component.', evidence: { traffic_ids: ids } });
    const g1 = await getStep();
    const partial = await submit([g1]);
    assert.equal(partial.ok, false);
    assert.match(partial.text, /complete-sequence|fresh evidence/i);

    // Two fresh GET requests satisfy count but do not cover the POST second step.
    const g2 = await getStep();
    const wrongStep = await submit([g1, g2]);
    assert.equal(wrongStep.ok, false);
    assert.match(wrongStep.text, /per-step|step 2|coverage/i);

    // Wrong method for second URL (GET instead of POST) must also fail.
    const wrongMethodRes = await tool(t, task.id, 'chain_analyst', tok, 'drift_http', { method: 'GET', url: chain.testSteps![1]!.url });
    assert.equal(wrongMethodRes.ok, true);
    const wrongMethod = await submit([g1, wrongMethodRes.data.traffic_id]);
    assert.equal(wrongMethod.ok, false);
    assert.match(wrongMethod.text, /per-step|step 2|method/i);

    // Execute in reverse order -> chronological sequence proof fails.
    await new Promise((r) => setTimeout(r, 5));
    const pRev = await postStep();
    await new Promise((r) => setTimeout(r, 5));
    const gRev = await getStep();
    const reversed = await submit([gRev, pRev]);
    assert.equal(reversed.ok, false);
    assert.match(reversed.text, /sequence order|predates/i);
    assert.ok(!['verified', 'rejected'].includes(t.platform.chains.get(chain.id)!.status), 'failed submissions do not finalize the chain');

    // Correct order (GET then POST) with fresh traffic verifies and records step coverage.
    await new Promise((r) => setTimeout(r, 5));
    const gOk = await getStep();
    await new Promise((r) => setTimeout(r, 5));
    const pOk = await postStep();
    const verified = await submit([gOk, pOk]);
    assert.equal(verified.ok, true, verified.text);
    const final = t.platform.chains.get(chain.id)!;
    assert.equal(final.status, 'verified');
    const cov = final.evidence.step_coverage as any[];
    assert.equal(cov.length, 2);
    assert.ok(cov.every((s) => s.covered && s.evidenceKind === 'traffic'));
    assert.deepEqual(cov.map((s) => s.method), ['GET', 'POST']);
    assert.deepEqual(final.evidence.step_traffic_ids, [gOk, pOk]);
    for (const tid of [gOk, pOk]) {
      const tr = t.platform.traffic.get(tid)!;
      assert.equal(tr.role, 'chain_analyst');
      assert.equal(tr.sessionId, final.verificationSessionId);
    }
    // Artifact bytes matching a step method+URL can also cover a step in the deterministic contract.
    const artText = `GET ${chain.testSteps![0]!.url}\nHTTP 200 response body captured`;
    const art = t.platform.tasks.addArtifact(task.id, { kind: 'tool_output', role: 'chain_analyst', sessionId: sess, title: 'step artifact', contentType: 'text/plain', contentText: artText, sha256: sha256(artText), size: Buffer.byteLength(artText) });
    await new Promise((r) => setTimeout(r, 5));
    const row = t.platform.tasks.getArtifactRow(art.id)!;
    const inspection = inspectArtifact(row);
    const artCov = validateChainStepCoverage({ chainId: chain.id, chainCreatedAt: chain.createdAt, steps: [{ method: 'GET', url: chain.testSteps![0]!.url }], sessionId: sess, traffic: [], artifacts: [inspection], evidence: { artifact_ids: [row.id] } });
    assert.ok(artCov.checks.every((c) => c.passed), JSON.stringify(artCov.checks));
    assert.equal(artCov.steps[0]!.evidenceKind, 'artifact');
  } finally { await t.close(); await lab.close(); }
});

test('0.1.2 context-aware impact ranking: known identities/roles/tenants, controls, workflow/state constraints, sensitive data and related/chain context shape hypotheses and scores', async () => {
  const t = await startTestServer();
  try {
    const project = await t.api('POST', '/api/projects', { name: 'Impact context' });
    const task = await makeRunningTask(t, project.id, 'Impact context ranking task', { allowStateChanges: false });
    // Context signals: coverage identities/roles, asset technologies + domain roles/tenants, knowledge roles/tenants.
    t.platform.coverage.upsert({ taskId: task.id, endpoint: '/api/tenants/42/orders', method: 'GET', vulnClass: 'authz', identity: 'alice@test.local', role: 'owner', authState: 'authenticated', status: 'tested', waiverReason: 'identity/role context fixture for impact ranking test' });
    t.platform.coverage.upsert({ taskId: task.id, endpoint: '/api/tenants/42/orders', method: 'GET', vulnClass: 'authz', identity: 'bob@test.local', role: 'admin', authState: 'other_identity', status: 'tested', waiverReason: 'identity/role context fixture for impact ranking test' });
    t.platform.coverage.upsert({ taskId: task.id, endpoint: '/api/checkout/coupon', method: 'POST', vulnClass: 'business_logic', identity: 'carol@test.local', role: 'member', authState: 'authenticated', status: 'tested', waiverReason: 'identity/role context fixture for impact ranking test' });
    t.platform.assets.upsert({ projectId: project.id, taskId: task.id, type: 'technology', value: 'Express', normalized: 'express', source: 'test' });
    t.platform.assets.upsert({ projectId: project.id, taskId: task.id, type: 'domain', value: 'app.example.test', normalized: 'app.example.test', source: 'test', metadata: { roles: ['owner', 'admin', 'billing'], tenants: ['tenant-a', 'tenant-b'] } });
    t.platform.knowledge.upsert({ projectId: project.id, taskId: task.id, category: 'tenant', title: 'tenant-b', content: 'Second tenant context for controlled cross-tenant tests.', source: 'test' });
    t.platform.knowledge.upsert({ projectId: project.id, taskId: task.id, category: 'role', title: 'billing', content: 'Billing role context for privileged workflow tests.', source: 'test' });

    const bolaId = addPromoted(t, task, { title: 'BOLA on tenant orders', category: 'bola', endpoint: 'http://app.example.test/api/tenants/42/orders/7', description: 'Authenticated tenant acme order access via session cookie exposes billing email and role fields.', impact: 'Cross-tenant sensitive billing/account data exposed.' });
    const xssId = addPromoted(t, task, { title: 'XSS with HttpOnly session cookie and CSP', category: 'xss', endpoint: 'http://app.example.test/search', parameter: 'q', description: 'Reflected XSS executes, but evidence notes the session cookie is HttpOnly and a Content-Security-Policy is present; non-HttpOnly storage token may exist.', impact: 'Script execution in origin could act as victim within CSP/HttpOnly constraints.' });
    const bizId = addPromoted(t, task, { title: 'Checkout coupon role workflow tampering', category: 'business_logic', endpoint: 'http://app.example.test/api/checkout/coupon', method: 'POST', parameter: 'coupon', description: 'Checkout payment coupon refund workflow allows role tampering and state change on test orders.', impact: 'Economic workflow abuse and unauthorized role change.' });
    const sqliId = addPromoted(t, task, { title: 'SQL injection leaks sensitive account records', category: 'sqli', endpoint: 'http://app.example.test/api/search', parameter: 'q', description: 'SQL error/boolean injection can read internal user email, password hash, session token and billing records.', impact: 'Sensitive PII and credential data exposure.' });

    const impacts = t.platform.impactEngine.propose(task);
    assert.ok(impacts.length >= 6);
    const bolaImpacts = impacts.filter((i) => i.findingId === bolaId);
    const crossIdentity = bolaImpacts.find((i) => i.escalationType === 'cross_user_tenant_or_privilege')!;
    assert.ok(crossIdentity);
    assert.ok(crossIdentity.rationale!.some((r) => /known distinct test identities available \(3/i.test(r)), crossIdentity.rationale!.join(' | '));
    assert.ok(crossIdentity.rationale!.some((r) => /known tenant context/i.test(r)));
    assert.ok(crossIdentity.rationale!.some((r) => /sensitive data context/i.test(r)));
    assert.match(crossIdentity.hypothesis, /Known test context: 3 identities/);
    assert.ok(crossIdentity.suggestedSteps.some((s) => /Use authorized test identities/i.test(s)));

    const xssImpacts = impacts.filter((i) => i.findingId === xssId);
    const sessionRule = xssImpacts.find((i) => i.escalationType === 'session_or_action_compromise')!;
    const tokenRule = xssImpacts.find((i) => i.escalationType === 'token_or_oauth_material_access')!;
    assert.ok(sessionRule && tokenRule);
    assert.ok((tokenRule.rankScore ?? 0) < (sessionRule.rankScore ?? 0), 'HttpOnly/SameSite/CSP controls penalize token/session rule appropriately');
    assert.ok(tokenRule.rationale!.some((r) => /HttpOnly/i.test(r) && /limits this hypothesis/i.test(r)));
    assert.match(tokenRule.hypothesis, /controls \(HttpOnly/i);
    assert.ok(tokenRule.suggestedSteps.some((s) => /observed control signal/i.test(s)));

    const bizImpacts = impacts.filter((i) => i.findingId === bizId);
    const economic = bizImpacts.find((i) => i.escalationType === 'economic_or_state_abuse')!;
    assert.ok(economic);
    assert.ok(economic.rationale!.some((r) => /business workflow context/i.test(r)));
    assert.ok(economic.rationale!.some((r) => /state-changing workflow/i.test(r)));
    assert.ok(economic.rationale!.some((r) => /approval policy applies/i.test(r)));
    assert.ok(economic.suggestedSteps.some((s) => /approval policy/i.test(s)));
    assert.ok(economic.suggestedSteps.some((s) => /workflow context/i.test(s)));

    const sqliImpacts = impacts.filter((i) => i.findingId === sqliId);
    const codeImpact = sqliImpacts.find((i) => i.escalationType === 'data_or_code_execution')!;
    assert.ok(codeImpact.rationale!.some((r) => /sensitive data context/i.test(r)));
    assert.ok(impacts.some((i) => i.rationale!.some((r) => /related verified finding\(s\)/i.test(r))), 'related promoted finding context influences ranking');
    for (const findingId of [bolaId, xssId, bizId, sqliId]) {
      const list = impacts.filter((i) => i.findingId === findingId).map((i) => i.rankScore ?? 0);
      assert.deepEqual(list, list.slice().sort((a, b) => b - a), 'impact hypotheses ranked descending');
    }
    assert.equal(t.platform.impactEngine.propose(task).length, 0, 'context-aware proposals remain idempotent');
  } finally { await t.close(); }
});

test('0.1.2 demonstrated-only impact upgrade: rejects inapplicable type, session mismatch, pre-verification/unrelated/weak evidence, bad severity/claim, and accepts a fully consistent demonstrated assessment', async () => {
  const t = await startTestServer();
  try {
    const project = await t.api('POST', '/api/projects', { name: 'Impact validation' });
    const task = await makeRunningTask(t, project.id, 'Impact validation task');
    const findingId = addPromoted(t, task, { title: 'BOLA on account object', category: 'bola', severity: 'medium', endpoint: 'http://app.example.test/api/users/2', parameter: 'id', description: 'Verified BOLA object access on account endpoint.' });
    const setPromoted = () => t.platform.findings.update(findingId, { severity: 'medium', lifecycle: 'promoted', verificationStatus: 'confirmed', verifiedAt: new Date(Date.now() - 60000).toISOString() });
    setPromoted();
    let seq = 0;
    const makeDemo = (opts: { type?: string; sessionId?: string; evidenceSessionId?: string | null; verificationSessionId?: string | null; url?: string; body?: string; role?: string; severity?: string | null; impact?: string; reasoning?: string; trafficSession?: string } = {}) => {
      seq++;
      const session = opts.sessionId ?? `imp-session-${seq}`;
      const assessment = t.platform.impact.create({ taskId: task.id, projectId: project.id, findingId, escalationType: opts.type ?? 'cross_user_tenant_or_privilege', hypothesis: 'Cross-user/tenant escalation hypothesis' });
      const attackBody = opts.body ?? '{"tenant":"tenant-b","owner":"victim","email":"victim@example.test","secret":"victim-token-1234","role":"admin","balance":9999}';
      const ownerBody = opts.body !== undefined ? opts.body : '{"tenant":"tenant-a","owner":"victim","email":"victim@example.test","secret":"owner-token-1234","role":"user","balance":10}';
      const tr = t.platform.traffic.add({
        taskId: task.id, role: (opts.role ?? 'impact_escalation') as string, method: 'GET', url: opts.url ?? 'http://app.example.test/api/users/2',
        requestHeaders: { 'x-drift-identity-label': 'attacker' }, requestBody: null, status: 200, responseHeaders: { 'content-type': 'application/json' },
        responseBody: attackBody,
        responseTruncated: false, durationMs: 5, error: null, agentName: 'impact_escalation', sessionId: opts.trafficSession ?? session, runId: null, toolName: 'drift_http',
      });
      const ownerTr = t.platform.traffic.add({
        taskId: task.id, role: (opts.role ?? 'impact_escalation') as string, method: 'GET', url: opts.url ?? 'http://app.example.test/api/users/2',
        requestHeaders: { 'x-drift-identity-label': 'victim' }, requestBody: null, status: 200, responseHeaders: { 'content-type': 'application/json' },
        responseBody: ownerBody, responseTruncated: false, durationMs: 5, error: null, agentName: 'impact_escalation', sessionId: opts.trafficSession ?? session, runId: null, toolName: 'drift_http',
      });
      const demo = t.platform.impact.update(assessment.id, {
        status: 'demonstrated', reasoning: opts.reasoning ?? 'Fresh controlled testing with authorized identities demonstrated cross-tenant sensitive record access beyond the original finding.',
        demonstratedImpact: opts.impact ?? 'Fresh evidence demonstrated unauthorized cross-tenant access to another tenant sensitive account records beyond the single object.',
        additionalSeverity: (opts.severity === undefined ? 'high' : opts.severity) as any,
        evidence: { traffic_ids: [ownerTr.id, tr.id], ...(opts.evidenceSessionId === null ? {} : { sessionId: opts.evidenceSessionId ?? session }) },
        verificationSessionId: opts.verificationSessionId === null ? null : (opts.verificationSessionId ?? session),
      })!;
      return { assessment, traffic: tr, ownerTraffic: ownerTr, demo };
    };
    // 1) Inapplicable escalation type for BOLA.
    const wrongType = makeDemo({ type: 'economic_or_state_abuse' });
    let res = t.platform.impactEngine.applyDemonstratedUpgrade(task, findingId, wrongType.demo.id);
    assert.equal(res.ok, false);
    assert.match(res.error!, /not applicable|applicability/i);
    // 2) Evidence session != verification session.
    const mismatch = makeDemo({ sessionId: 'imp-session-mismatch', evidenceSessionId: 'imp-session-mismatch', verificationSessionId: 'different-session', trafficSession: 'imp-session-mismatch' });
    res = t.platform.impactEngine.applyDemonstratedUpgrade(task, findingId, mismatch.demo.id);
    assert.equal(res.ok, false);
    assert.match(res.error!, /session/i);
    // 3) Missing recorded verification session.
    const noSession = makeDemo({ verificationSessionId: null });
    res = t.platform.impactEngine.applyDemonstratedUpgrade(task, findingId, noSession.demo.id);
    assert.equal(res.ok, false);
    assert.match(res.error!, /verification session/i);
    // 4) Wrong role evidence.
    const wrongRole = makeDemo({ role: 'verifier' });
    res = t.platform.impactEngine.applyDemonstratedUpgrade(task, findingId, wrongRole.demo.id);
    assert.equal(res.ok, false);
    assert.match(res.error!, /role|provenance/i);
    // 5) Unrelated endpoint evidence.
    const unrelated = makeDemo({ url: 'http://unrelated.evil.test/other' });
    res = t.platform.impactEngine.applyDemonstratedUpgrade(task, findingId, unrelated.demo.id);
    assert.equal(res.ok, false);
    assert.match(res.error!, /relevant|affected finding|evidence/i);
    // 6) No sensitive/state substance.
    const weak = makeDemo({ body: '{"status":"ok"}' });
    res = t.platform.impactEngine.applyDemonstratedUpgrade(task, findingId, weak.demo.id);
    assert.equal(res.ok, false);
    assert.match(res.error!, /substance|observable|sensitive/i);
    // 7) Advisory severity not higher.
    const notHigher = makeDemo({ severity: 'medium' });
    res = t.platform.impactEngine.applyDemonstratedUpgrade(task, findingId, notHigher.demo.id);
    assert.equal(res.ok, false);
    assert.match(res.error!, /severity|exceed/i);
    // 8) Hypothetical claim without observed consequence.
    const hypothetical = makeDemo({ impact: 'Potential impact might possibly be possible if conditions allowed in theory later.' });
    res = t.platform.impactEngine.applyDemonstratedUpgrade(task, findingId, hypothetical.demo.id);
    assert.equal(res.ok, false);
    assert.match(res.error!, /claim|consequence|substance/i);
    // 9) Too-short reasoning.
    const noReason = makeDemo({ reasoning: 'short' });
    res = t.platform.impactEngine.applyDemonstratedUpgrade(task, findingId, noReason.demo.id);
    assert.equal(res.ok, false);
    assert.match(res.error!, /reasoning/i);
    // 10) Evidence predating finding verification: emulate by setting finding verifiedAt just after evidence creation.
    const pre = makeDemo();
    const future = new Date(Date.now() + 10000).toISOString();
    t.platform.findings.update(findingId, { verifiedAt: future });
    res = t.platform.impactEngine.applyDemonstratedUpgrade(task, findingId, pre.demo.id);
    assert.equal(res.ok, false);
    assert.match(res.error!, /predates finding verification/i);
    setPromoted();
    // 11) Fully consistent demonstrated assessment succeeds and mutates severity only.
    const good = makeDemo();
    res = t.platform.impactEngine.applyDemonstratedUpgrade(task, findingId, good.demo.id);
    assert.equal(res.ok, true, res.error);
    assert.equal(res.finding?.severity, 'high');
    assert.equal(t.platform.findings.get(findingId)!.severity, 'high');
    assert.match(t.platform.findings.get(findingId)!.impact, /Demonstrated escalation/i);
    assert.equal(t.platform.impact.get(good.demo.id)!.status, 'demonstrated');
  } finally { await t.close(); }
});
