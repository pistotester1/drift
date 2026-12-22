import test from 'node:test';
import assert from 'node:assert/strict';
import { startTestServer, addMockProvider, waitFor, type TestServer } from './helpers/harness.js';
import { createLab, type Lab } from './helpers/lab.js';
import { createMockLlm, type MockLlm } from './helpers/mock-llm.js';
import { hashToken, randomToken } from '../src/server/crypto.js';
import { emptyPolicyRules } from '../src/server/repositories/policies.js';
import type { Task } from '../src/shared/types.js';

async function tool(t: TestServer, taskId: string, role: string, token: string, name: string, args: Record<string, unknown> = {}): Promise<any> {
  const r = await t.request('POST', `/internal/agent/tools/${name}`, { taskId, role, toolName: name, args }, { token: null, headers: { 'x-agent-token': token } });
  assert.equal(r.status, 200, `${name} HTTP ${r.status}`);
  return r.data;
}

function addPromotedFinding(t: TestServer, task: Task, opts: { title: string; category: string; severity: string; endpoint: string; method?: string; parameter?: string }): string {
  const f = t.platform.findings.create({
    taskId: task.id, projectId: task.projectId, title: opts.title, category: opts.category, severity: opts.severity as any, confidence: 'high',
    description: `Verified ${opts.category} issue on ${opts.endpoint} with reproducible security impact in the authorized lab.`,
    impact: 'Concrete unauthorized data/action impact demonstrated with controls.', remediation: 'Apply appropriate server-side control.',
    endpoint: opts.endpoint, method: opts.method ?? 'GET', parameter: opts.parameter ?? '', reproductionSteps: ['Baseline request', 'Attack request demonstrating impact'],
  });
  const tr = t.platform.traffic.add({ taskId: task.id, role: 'assessment', method: opts.method ?? 'GET', url: opts.endpoint, requestHeaders: {}, requestBody: null, status: 200, responseHeaders: { 'content-type': 'text/html' }, responseBody: 'fresh response', responseTruncated: false, durationMs: 3, error: null });
  t.platform.findings.addEvidence(f.id, task.id, { kind: 'traffic', title: 'Verified evidence', trafficId: tr.id, contentText: 'evidence' });
  t.platform.findings.update(f.id, { verificationStatus: 'confirmed', lifecycle: 'promoted', promotedAt: new Date().toISOString(), policyEligible: true, cwe: 'CWE-79' });
  return f.id;
}

test('v4 planner/exploration/collab + gateway tools: seed/frontier/update, specialist inference, collab, planner/validator restrictions and multi-playbook loading', async () => {
  const lab = createLab(); await lab.start();
  const t = await startTestServer();
  try {
    const project = await t.api('POST', '/api/projects', { name: 'Planner Tools Project' });
    const task = await t.api('POST', '/api/tasks', { projectId: project.id, title: 'Planner tool test', targets: [lab.url], authorized: true, authorizationNote: 'owned lab', allowStateChanges: true, maxTurns: 10 });
    t.platform.tasks.update(task.id, { status: 'running', phase: 'testing', startedAt: new Date().toISOString() });
    await t.api('POST', `/api/tasks/${task.id}/plan`, { title: 'Test authz on /api/users', phase: 'testing', priority: 1 });
    // Seed from coverage gaps + high-value assets + collab.
    t.platform.coverage.upsert({ taskId: task.id, endpoint: '/search', method: 'GET', vulnClass: 'xss', identity: 'assessment', status: 'tested', methodology: 'xss_scan', verificationState: 'verified', waiverReason: 'planner seed fixture coverage without captured traffic' });
    t.platform.coverage.upsert({ taskId: task.id, endpoint: '/api/users/:id', method: 'GET', vulnClass: 'authz', identity: 'assessment', status: 'tested', methodology: 'authz_matrix', waiverReason: 'planner seed fixture coverage without captured traffic' });
    t.platform.assets.upsert({ projectId: project.id, type: 'endpoint', value: `${lab.url}/api/users/:id`, normalized: `/api/users/:id`, source: 'test', metadata: { method: 'GET' } });
    t.platform.assets.upsert({ projectId: project.id, type: 'technology', value: 'Express', normalized: 'express', source: 'test' });

    const plannerTok = randomToken(24);
    t.platform.tasks.createAgentSession(task.id, 'planner', hashToken(plannerTok), 'planner', { purpose: 'planner' });
    const add = await tool(t, task.id, 'planner', plannerTok, 'drift_planner', { action: 'add', title: 'Investigate /api/users/:id authorization matrix', target: `${lab.url}/api/users/:id`, vuln_class: 'authz', specialist: 'authz', priority: 1, expected_evidence: 'Baseline and cross-user traffic IDs' });
    assert.equal(add.ok, true, add.text);
    assert.ok(add.data.id.startsWith('xpl_'));
    const seed = await tool(t, task.id, 'planner', plannerTok, 'drift_planner', { action: 'seed' });
    assert.equal(seed.ok, true, seed.text);
    assert.ok((seed.data.created as any[]).length >= 1);
    const seed2 = await tool(t, task.id, 'planner', plannerTok, 'drift_planner', { action: 'seed' });
    assert.equal(seed2.data.created.length, 0, 'planner seed idempotent (no duplicate nodes)');
    const frontier = await tool(t, task.id, 'planner', plannerTok, 'drift_planner', { action: 'frontier', limit: 20 });
    assert.equal(frontier.ok, true);
    assert.ok(frontier.data.frontier.length >= 2);
    assert.ok(frontier.data.frontier.every((x: any) => x.score >= 1 && x.node && x.assignment));
    assert.ok(frontier.data.frontier.some((x: any) => /api\/users/.test(x.node.target) && x.node.specialist === 'authz'));
    assert.ok(frontier.data.frontier.some((x: any) => /search/.test(x.node.target) && x.node.specialist === 'injection'));
    assert.ok(frontier.data.frontier[0].score >= frontier.data.frontier[frontier.data.frontier.length - 1].score);
    const update = await tool(t, task.id, 'planner', plannerTok, 'drift_planner', { action: 'update', id: add.data.id, status: 'done', notes: 'authorization matrix completed with controls' });
    assert.equal(update.ok, true, update.text);
    assert.equal(update.data.status, 'done');
    const summary = await tool(t, task.id, 'planner', plannerTok, 'drift_planner', { action: 'summary' });
    assert.ok(summary.text.includes('Exploration graph'));
    const graphTool = await tool(t, task.id, 'planner', plannerTok, 'drift_planner', { action: 'graph' });
    assert.ok(Array.isArray(graphTool.data.nodes) && graphTool.data.nodes.length >= 2);
    const post = await tool(t, task.id, 'planner', plannerTok, 'drift_collab', { action: 'post', content: 'Prioritize authorization matrix on /api/users/:id before deep injection testing.', kind: 'handoff', to: 'lead' });
    assert.equal(post.ok, true);
    const collabList = await tool(t, task.id, 'planner', plannerTok, 'drift_collab', { action: 'list', limit: 20 });
    assert.ok(collabList.data.some((m: any) => /Prioritize authorization matrix/.test(m.content)));
    const skillLoad = await tool(t, task.id, 'planner', plannerTok, 'drift_skill', { action: 'load', names: ['xss', 'csrf-cors-redirects'] });
    assert.equal(skillLoad.ok, true);
    assert.ok(skillLoad.text.includes('Cross-Site Scripting') && skillLoad.text.includes('CSRF'));
    const skillRec = await tool(t, task.id, 'planner', plannerTok, 'drift_skill', { action: 'recommend', query: 'graphql jwt tenant', limit: 6 });
    assert.equal(skillRec.ok, true);
    assert.ok(skillRec.text.length > 20);
    // Planner/API endpoints match repo graph.
    const apiExp = await t.api('GET', `/api/tasks/${task.id}/exploration`);
    assert.ok(apiExp.nodes.length >= 2);
    assert.ok(Array.isArray(apiExp.frontier));
    const apiCollab = await t.api('GET', `/api/tasks/${task.id}/collab`);
    assert.ok(apiCollab.length >= 1);
    // API manual node create/update works.
    const node = await t.api('POST', `/api/tasks/${task.id}/exploration`, { title: 'Operator hypothesis: coupon reuse race', vulnClass: 'business_logic', specialist: 'business-logic', priority: 1 });
    assert.ok(node.id.startsWith('xpl_'));
    const nodeUpd = await t.api('PATCH', `/api/tasks/${task.id}/exploration/${node.id}`, { status: 'blocked' });
    assert.equal(nodeUpd.status, 'blocked');

    // Verifier cannot mutate exploration; validator triage records plan + collab without asserting verdicts.
    const verTok = randomToken(24);
    t.platform.tasks.createAgentSession(task.id, 'verifier', hashToken(verTok), 'verifier', { purpose: 'verification' });
    const verSeed = await tool(t, task.id, 'verifier', verTok, 'drift_planner', { action: 'seed' });
    assert.equal(verSeed.ok, false);
    assert.match(verSeed.text, /not available|read-only|only.*assessment|specialist/i);
    const verSubmitChain = await tool(t, task.id, 'verifier', verTok, 'drift_submit_chain', { chain_id: 'chn_x', verdict: 'verified', confidence: 'high', reasoning: 'short' });
    assert.equal(verSubmitChain.ok, false);
    const candidate = t.platform.findings.create({ taskId: task.id, projectId: project.id, title: 'Candidate for validator triage', category: 'xss', severity: 'high', confidence: 'medium', description: 'A sufficiently detailed candidate description for validator review.', impact: 'Script execution in browser origin.', endpoint: `${lab.url}/search`, method: 'GET', parameter: 'q', reproductionSteps: ['a', 'b'] });
    const valTok = randomToken(24);
    t.platform.tasks.createAgentSession(task.id, 'validator', hashToken(valTok), 'validator', { purpose: 'validator' });
    const valBad = await tool(t, task.id, 'validator', valTok, 'drift_validate', { finding_id: candidate.id, decision: 'proceed', reasoning: 'Looks plausible enough to validate carefully.' });
    assert.equal(valBad.ok, false);
    assert.match(valBad.text, /validation_plan/i);
    const val = await tool(t, task.id, 'validator', valTok, 'drift_validate', { finding_id: candidate.id, decision: 'proceed', reasoning: 'Candidate evidence is concrete and within scope; independent validation is appropriate.', validation_plan: 'Request the endpoint with baseline and payload controls in a fresh verifier session and capture fresh traffic.' });
    assert.equal(val.ok, true, val.text);
    const lc = await t.api('GET', `/api/findings/${candidate.id}/lifecycle`);
    assert.ok(lc.events.some((e: any) => e.stage === 'validator_triage' && e.decision === 'proceed'));
    const lcCollab = await t.api('GET', `/api/tasks/${task.id}/collab`);
    assert.ok(lcCollab.some((m: any) => m.kind === 'validation_decision' && m.toAgent === 'verifier'));
  } finally { await t.close(); await lab.close(); }
});

test('v4 planner autonomous dispatch: autonomous task seeds frontier and dispatches bounded specialist hypotheses; guided default stays deterministic', { timeout: 60000 }, async () => {
  const lab = createLab(); await lab.start();
  const mock = createMockLlm({ expectedKey: 'mock-secret-key', labUrl: lab.url });
  await mock.start();
  const t = await startTestServer();
  try {
    const provider = await addMockProvider(t, mock.url, { makeDefault: true });
    await t.api('POST', `/api/providers/${provider.id}/test`, {});
    const settings = await t.api('GET', '/api/settings');
    assert.equal(settings.defaultAutonomy, 'guided');
    const project = await t.api('POST', '/api/projects', { name: 'Autonomous Dispatch Project' });
    const task = await t.api('POST', '/api/tasks', { projectId: project.id, title: 'Autonomous planner task', targets: [lab.url], authorized: true, authorizationNote: 'owned local lab', allowStateChanges: true, maxTurns: 40, providerId: provider.id, autonomy: 'autonomous' });
    await t.api('POST', `/api/tasks/${task.id}/start`, {});
    const done = await waitFor(async () => { const x = await t.api('GET', `/api/tasks/${task.id}`); return ['completed', 'failed', 'canceled', 'stopped'].includes(x.status) ? x : null; }, { timeoutMs: 45000, intervalMs: 150, label: 'autonomous task terminal' });
    assert.equal(done.status, 'completed', done.error);
    const events = await t.api('GET', `/api/tasks/${task.id}/events?limit=500`);
    const cycle = events.find((e: any) => e.type === 'autonomous_plan_cycle');
    assert.ok(cycle, 'autonomous planner cycle ran');
    assert.ok(cycle.data.items.length >= 1 && cycle.data.items.length <= 2, 'bounded to <=2 high-value nodes');
    assert.ok(cycle.data.items.every((i: any) => i.score >= 12 && i.specialist && i.nodeId));
    const dispatched = events.filter((e: any) => e.type === 'autonomous_plan_dispatched');
    assert.ok(dispatched.length >= 1, 'at least one specialist dispatched');
    const perCycle = new Map<string, number>();
    for (const d of dispatched) perCycle.set(String(d.data.cycleId), (perCycle.get(String(d.data.cycleId)) ?? 0) + 1);
    assert.ok([...perCycle.values()].every((n) => n >= 1 && n <= 2), 'each autonomous planning cycle dispatches at most maxParallelSpecialists nodes');
    assert.ok(dispatched.every((e: any) => e.data.ok === true && ['done', 'blocked'].includes(e.data.status)));
    const cyclesApi = await t.api('GET', `/api/planner-cycles?task_id=${task.id}`);
    assert.ok(cyclesApi.length >= 1);
    assert.ok(cyclesApi.some((c: any) => c.mode === 'hybrid' && c.tokensIn > 0 && c.tokensOut > 0 && c.model && c.promptVersionId), 'planner cycle ledger records hybrid model/tokens/prompt metrics');
    assert.ok(events.some((e: any) => e.type === 'autonomous_planner_completed'));
    const exp = await t.api('GET', `/api/tasks/${task.id}/exploration`);
    const nodeIds = new Set(cycle.data.items.map((i: any) => i.nodeId));
    for (const n of exp.nodes.filter((x: any) => nodeIds.has(x.id))) assert.ok(['done', 'blocked'].includes(n.status), `dispatched node ${n.id} finalized`);
    const collab = await t.api('GET', `/api/tasks/${task.id}/collab?limit=100`);
    assert.ok(collab.some((m: any) => m.fromAgent === 'agent:planner' && m.kind === 'result'));
    // Prompt versions include the dispatched specialist role prompt(s) and lead/verifier/retester/impact stage prompts.
    const prompts = await t.api('GET', `/api/tasks/${task.id}/prompts?limit=200`);
    const roles = new Set(prompts.map((p: any) => p.agentRole));
    assert.ok(roles.has('lead') && roles.has('verifier') && roles.has('retester') && roles.has('impact_escalation'));
    const dispatchedSpecialists = new Set<string>(cycle.data.items.map((i: any) => String(i.specialist)));
    assert.ok([...dispatchedSpecialists].some((sp) => [...roles].some((r) => r === sp || r === sp.replace('-', '_'))), `specialist prompt role recorded (${[...dispatchedSpecialists].join(',')} vs ${[...roles].join(',')})`);
    // Main promoted findings remain verified; duplicate candidates saved by dispatched specialists stay internal.
    const promoted = await t.api('GET', `/api/findings?task_id=${task.id}`);
    assert.ok(promoted.length >= 2);
    assert.ok(promoted.every((f: any) => f.lifecycle === 'promoted' && f.verificationStatus === 'confirmed'));
    const queue = await t.api('GET', `/api/candidates?task_id=${task.id}`);
    assert.ok(queue.total >= 0);
  } finally { await t.close(); await mock.close(); await lab.close(); }
});

test('v4 chains & impact: engine proposals only from promoted related findings; chain verified/rejected only with fresh session evidence; impact demonstrated vs not_demonstrated never inflates finding severity', async () => {
  const lab = createLab(); await lab.start();
  const t = await startTestServer();
  try {
    const project = await t.api('POST', '/api/projects', { name: 'Chains Impacts Project' });
    const task = await t.api('POST', '/api/tasks', { projectId: project.id, title: 'Chain and impact verification task', targets: [lab.url], authorized: true, authorizationNote: 'owned lab', allowStateChanges: true, maxTurns: 20 });
    t.platform.tasks.update(task.id, { status: 'running', phase: 'verification', startedAt: new Date().toISOString() });
    const xssId = addPromotedFinding(t, t.platform.tasks.get(task.id)!, { title: 'Reflected XSS in search parameter', category: 'xss', severity: 'high', endpoint: `${lab.url}/search?q=%3Cscript%3Ealert(1)%3C%2Fscript%3E`, method: 'GET', parameter: 'q' });
    const bizId = addPromotedFinding(t, t.platform.tasks.get(task.id)!, { title: 'Business logic coupon tampering', category: 'business_logic', severity: 'medium', endpoint: `${lab.url}/api/notes`, method: 'POST' });
    const bolaId = addPromotedFinding(t, t.platform.tasks.get(task.id)!, { title: 'BOLA on user profile endpoint', category: 'bola', severity: 'high', endpoint: `${lab.url}/api/users/2`, method: 'GET' });

    // Engine proposes plausible chain xss -> business_logic, idempotently; unrelated xss+bola is not proposed.
    const proposed = t.platform.chainEngine.propose(t.platform.tasks.get(task.id)!);
    assert.ok(proposed.length >= 1);
    const chain = proposed.find((c) => c.componentFindingIds.includes(xssId) && c.componentFindingIds.includes(bizId))!;
    assert.ok(chain, 'xss -> business_logic chain proposed');
    assert.equal(chain!.status, 'proposed');
    assert.equal(chain!.confidence, 'low');
    assert.ok(chain.prerequisites.length >= 2 && (chain.testSteps?.length ?? 0) === 2 && chain!.hypothesis.length > 20);
    assert.ok(!proposed.some((c) => c.componentFindingIds.includes(xssId) && c.componentFindingIds.includes(bolaId)), 'unrelated pair not auto-proposed');
    assert.equal(t.platform.chainEngine.propose(t.platform.tasks.get(task.id)!).length, 0, 'propose idempotent');
    const graph = t.platform.chainEngine.graph(task.id);
    assert.ok(graph.nodes.length >= 3 && graph.edges.some((e) => e.relation === 'proposed-chain-component' && e.from === chain!.id));
    assert.equal(graph.edges.filter((e) => e.relation === 'shared-origin').length >= 1, true);

    const chainTok = randomToken(24);
    t.platform.tasks.createAgentSession(task.id, 'chain_analyst', hashToken(chainTok), 'chain-analyst', { purpose: `chain:${chain!.id}` });
    const get = await tool(t, task.id, 'chain_analyst', chainTok, 'drift_chain', { action: 'get', id: chain!.id });
    assert.equal(get.ok, true);
    assert.equal(get.data.chain.id, chain!.id);
    assert.ok(get.data.components.length === 2);
    const wrongChain = await tool(t, task.id, 'chain_analyst', chainTok, 'drift_submit_chain', { chain_id: 'chn_0000000000000000', verdict: 'rejected', confidence: 'medium', reasoning: 'Session is bound to a specific chain and must not act on others.' });
    assert.equal(wrongChain.ok, false);
    const t1 = await tool(t, task.id, 'chain_analyst', chainTok, 'drift_http', { method: 'GET', url: `${lab.url}/search?q=%3Cscript%3Ealert(1)%3C%2Fscript%3E` });
    const t2 = await tool(t, task.id, 'chain_analyst', chainTok, 'drift_http', { method: 'POST', url: `${lab.url}/api/notes`, headers: { 'content-type': 'application/json' }, body: JSON.stringify({ note: 'chain verification state transition' }) });
    assert.equal(t1.ok, true); assert.equal(t2.ok, true);
    // Verified without fresh evidence or combined impact is rejected by gateway.
    const noEv = await tool(t, task.id, 'chain_analyst', chainTok, 'drift_submit_chain', { chain_id: chain!.id, verdict: 'verified', confidence: 'high', reasoning: 'Trying to verify without fresh traffic evidence or combined impact.', combined_impact: 'Combined impact claim with enough length.' });
    assert.equal(noEv.ok, false);
    assert.match(noEv.text, /fresh evidence|traffic|artifact/i);
    const noImpact = await tool(t, task.id, 'chain_analyst', chainTok, 'drift_submit_chain', { chain_id: chain!.id, verdict: 'verified', confidence: 'high', reasoning: 'Executed both requests with fresh evidence and repeated the sequence.', combined_impact: '', evidence: { traffic_ids: [t1.data.traffic_id, t2.data.traffic_id] } });
    assert.equal(noImpact.ok, false);
    assert.match(noImpact.text, /combined_impact/i);
    const verified = await tool(t, task.id, 'chain_analyst', chainTok, 'drift_submit_chain', { chain_id: chain!.id, verdict: 'verified', confidence: 'high', reasoning: 'Independently executed the complete sequence using fresh chain-analyst requests and verified the prerequisite relationship with baseline comparison.', combined_impact: 'Chained execution demonstrates combined session/action impact beyond either individual finding.', prerequisites: ['Verified promoted component findings', 'Fresh sequential execution'], limitations: 'Controlled lab test data only.', evidence: { notes: 'Fresh chain verification traffic', traffic_ids: [t1.data.traffic_id, t2.data.traffic_id] } });
    assert.equal(verified.ok, true, verified.text);
    const verifiedChain = t.platform.chains.get(chain!.id)!;
    assert.equal(verifiedChain.status, 'verified');
    assert.ok(verifiedChain.verifiedAt);
    assert.equal(verifiedChain.confidence, 'high');
    assert.deepEqual(verifiedChain.evidence.traffic_ids, [t1.data.traffic_id, t2.data.traffic_id]);
    assert.match(verifiedChain.reasoning, /Independently executed/);
    const xssFinding = t.platform.findings.get(xssId)!;
    assert.equal(xssFinding.severity, 'high', 'chain verification does not inflate component finding severity');
    assert.ok((xssFinding.chainIds ?? []).includes(chain!.id));
    // Single-shot verdict guard.
    const second = await tool(t, task.id, 'chain_analyst', chainTok, 'drift_submit_chain', { chain_id: chain!.id, verdict: 'rejected', confidence: 'medium', reasoning: 'Attempting to overwrite an already verified chain verdict.' });
    assert.equal(second.ok, false);

    // Operator-proposed unrelated chain can be rejected honestly with fresh evidence; no fabricated impact.
    const unrelated = t.platform.chains.create({ taskId: task.id, projectId: project.id, title: 'Unrelated pair check', hypothesis: 'Could the XSS and BOLA be combined?', severity: 'high', confidence: 'low', combinedImpact: 'Unverified hypothesis only.', prerequisites: ['Requires demonstrated relationship'], testSteps: [{ method: 'GET', url: `${lab.url}/search` }, { method: 'GET', url: `${lab.url}/api/users/2` }], componentFindingIds: [xssId, bolaId] });
    const rejTok = randomToken(24);
    t.platform.tasks.createAgentSession(task.id, 'chain_analyst', hashToken(rejTok), 'chain-analyst', { purpose: `chain:${unrelated.id}` });
    const r1 = await tool(t, task.id, 'chain_analyst', rejTok, 'drift_http', { method: 'GET', url: `${lab.url}/api/users/2` });
    const rejected = await tool(t, task.id, 'chain_analyst', rejTok, 'drift_submit_chain', { chain_id: unrelated.id, verdict: 'rejected', confidence: 'medium', reasoning: 'Independent testing showed the two issues do not share a prerequisite or produce added impact; rejecting rather than fabricating a chain.', evidence: { traffic_ids: [r1.data.traffic_id] } });
    assert.equal(rejected.ok, true, rejected.text);
    const rejChain = t.platform.chains.get(unrelated.id)!;
    assert.equal(rejChain.status, 'rejected');
    assert.equal(rejChain.verifiedAt, null);

    // Impact proposals from promoted findings; escalation specialist demonstrates honest outcomes with fresh evidence.
    const assessments = t.platform.impactEngine.propose(t.platform.tasks.get(task.id)!);
    assert.ok(assessments.length >= 3);
    const impXss = assessments.find((a) => a.findingId === xssId)!;
    assert.ok(impXss && impXss.status === 'proposed' && impXss.escalationType === 'session_or_action_compromise');
    assert.equal(t.platform.impactEngine.propose(t.platform.tasks.get(task.id)!).length, 0, 'impact proposal idempotent');
    const impTok = randomToken(24);
    t.platform.tasks.createAgentSession(task.id, 'impact_escalation', hashToken(impTok), 'impact_escalation', { purpose: `impact:${impXss.id}`, findingId: xssId });
    const impGet = await tool(t, task.id, 'impact_escalation', impTok, 'drift_impact', { action: 'get', id: impXss.id });
    assert.equal(impGet.ok, true, impGet.text);
    assert.equal(impGet.data.assessment.id, impXss.id);
    assert.equal(impGet.data.finding.id, xssId);
    const impHttp = await tool(t, task.id, 'impact_escalation', impTok, 'drift_http', { method: 'GET', url: `${lab.url}/search?q=%3Cscript%3Ealert(1)%3C%2Fscript%3E` });
    assert.equal(impHttp.ok, true);
    const impNoEv = await tool(t, task.id, 'impact_escalation', impTok, 'drift_submit_impact', { assessment_id: impXss.id, status: 'demonstrated', reasoning: 'Trying to claim demonstrated impact without fresh evidence.', demonstrated_impact: 'Cross-boundary sensitive data access claim.' });
    assert.equal(impNoEv.ok, false);
    assert.match(impNoEv.text, /fresh evidence|traffic|artifact/i);
    const notDemo = await tool(t, task.id, 'impact_escalation', impTok, 'drift_submit_impact', { assessment_id: impXss.id, status: 'not_demonstrated', reasoning: 'Reviewed the verified finding and attempted a controlled follow-up within authorized test constraints; no additional escalation impact was demonstrated beyond the original finding.', limitations: 'Only authorized test data used; no real user data accessed.', evidence: { traffic_ids: [impHttp.data.traffic_id] } });
    assert.equal(notDemo.ok, true, notDemo.text);
    const afterXss = t.platform.findings.get(xssId)!;
    assert.equal(afterXss.severity, 'high', 'not_demonstrated impact never inflates severity');
    const impAfter = t.platform.impact.get(impXss.id)!;
    assert.equal(impAfter.status, 'not_demonstrated');
    assert.equal(impAfter.additionalSeverity, null);
    assert.ok(impAfter.demonstratedImpact.length > 10);
    assert.equal(impAfter.verificationSessionId !== null, true);

    // Separate assessment with demonstrated controlled impact records advisory severity only; finding severity still unchanged.
    const impBola = assessments.find((a) => a.findingId === bolaId)!;
    const impTok2 = randomToken(24);
    t.platform.tasks.createAgentSession(task.id, 'impact_escalation', hashToken(impTok2), 'impact_escalation', { purpose: `impact:${impBola.id}`, findingId: bolaId });
    const impHttpOwner = await tool(t, task.id, 'impact_escalation', impTok2, 'drift_http', { method: 'GET', url: `${lab.url}/api/users/2`, headers: { Cookie: 'sid=bob', 'x-drift-identity-label': 'bob' } });
    const impHttp2 = await tool(t, task.id, 'impact_escalation', impTok2, 'drift_http', { method: 'GET', url: `${lab.url}/api/users/2`, headers: { Cookie: 'sid=mallory', 'x-drift-identity-label': 'mallory' } });
    const demo = await tool(t, task.id, 'impact_escalation', impTok2, 'drift_submit_impact', { assessment_id: impBola.id, status: 'demonstrated', reasoning: 'Controlled follow-up with an authorized test identity demonstrated cross-boundary sensitive access beyond the originally reported single object.', demonstrated_impact: 'Controlled escalation demonstrated cross-boundary sensitive access beyond the original finding in the authorized test lab.', additional_severity: 'critical', tested_path: { steps: ['baseline as owner', 'attacker identity request', 'state/data comparison'] }, limitations: 'Authorized lab test accounts only; no real user data accessed.', evidence: { notes: 'Fresh owner baseline and attacker escalation requests', traffic_ids: [impHttpOwner.data.traffic_id, impHttp2.data.traffic_id] } });
    assert.equal(demo.ok, true, demo.text);
    const impBolaAfter = t.platform.impact.get(impBola.id)!;
    assert.equal(impBolaAfter.status, 'demonstrated');
    assert.equal(impBolaAfter.additionalSeverity, 'critical');
    assert.equal(t.platform.findings.get(bolaId)!.severity, 'high', 'impact guidance is advisory, not automatic severity mutation');
    // Global list + API detail endpoints.
    const impactsApi = await t.api('GET', '/api/impact-assessments?task_id=' + task.id);
    assert.ok(impactsApi.length >= 3);
    const chainsApi = await t.api('GET', `/api/chains?task_id=${task.id}`);
    assert.ok(chainsApi.some((c: any) => c.id === chain!.id && c.status === 'verified'));
    const chainDetail = await t.api('GET', `/api/chains/${chain!.id}`);
    assert.equal(chainDetail.chain.status, 'verified');
    assert.equal(chainDetail.components.length, 2);
    const impactDetail = await t.api('GET', `/api/impact-assessments/${impXss.id}`);
    assert.equal(impactDetail.status, 'not_demonstrated');
    assert.equal(impactDetail.finding.id, xssId);
  } finally { await t.close(); await lab.close(); }
});

test('v4 automatic pipeline: post-promotion chain stage launches fresh chain-analyst prompt and verifies chain only with fresh evidence', { timeout: 60000 }, async () => {
  const lab = createLab(); await lab.start();
  const mock = createMockLlm({ expectedKey: 'mock-secret-key', labUrl: lab.url, extraCsrfFinding: true, chainOutcome: 'verified' } as any);
  await mock.start();
  const t = await startTestServer();
  try {
    const provider = await addMockProvider(t, mock.url, { makeDefault: true });
    await t.api('POST', `/api/providers/${provider.id}/test`, {});
    const project = await t.api('POST', '/api/projects', { name: 'Auto Chain Project' });
    const task = await t.api('POST', '/api/tasks', { projectId: project.id, title: 'Auto chain stage task', targets: [lab.url], authorized: true, authorizationNote: 'owned local lab', allowStateChanges: true, maxTurns: 50, providerId: provider.id });
    await t.api('POST', `/api/tasks/${task.id}/start`, {});
    const done = await waitFor(async () => { const x = await t.api('GET', `/api/tasks/${task.id}`); return ['completed', 'failed', 'canceled', 'stopped'].includes(x.status) ? x : null; }, { timeoutMs: 50000, intervalMs: 150, label: 'auto chain task terminal' });
    assert.equal(done.status, 'completed', done.error);
    const promoted = await t.api('GET', `/api/findings?task_id=${task.id}`);
    assert.equal(promoted.length, 3, 'xss + bola + csrf promoted after verification/auto-retest/quality gate');
    const xss = promoted.find((f: any) => f.category === 'xss');
    const csrf = promoted.find((f: any) => f.category === 'csrf');
    assert.ok(xss && csrf);
    const chains = await t.api('GET', `/api/chains?task_id=${task.id}`);
    assert.ok(chains.length >= 1);
    const chain = chains.find((c: any) => c.componentFindingIds.includes(xss.id) && c.componentFindingIds.includes(csrf.id));
    assert.ok(chain, 'xss -> csrf chain proposed and verified');
    assert.equal(chain.status, 'verified');
    assert.ok(chains.every((c: any) => c.status === 'verified' || c.status === 'rejected' || c.status === 'inconclusive'), 'no chain left unverified after analyst stage');
    assert.ok(chain.verifiedAt && chain.verificationSessionId);
    assert.match(chain.reasoning, /Independently executed/);
    assert.ok(Array.isArray(chain.evidence.traffic_ids) && chain.evidence.traffic_ids.length >= 1);
    // Chain verification traffic belongs to chain_analyst role/session, not assessment/verifier.
    const tr = await t.api('GET', `/api/traffic/${chain.evidence.traffic_ids[0]}`);
    assert.equal(tr.role, 'chain_analyst');
    assert.equal(tr.sessionId, chain.verificationSessionId);
    const events = await t.api('GET', `/api/tasks/${task.id}/events?limit=500`);
    assert.ok(events.some((e: any) => e.type === 'chain_phase_started'));
    assert.ok(events.some((e: any) => e.type === 'chain_result' && /VERIFIED/.test(e.message)));
    const autoTriggers = new Set(events.filter((e: any) => e.type === 'planner_trigger').map((e: any) => String(e.data?.trigger)));
    for (const trig of ['new_endpoint', 'new_asset', 'candidate_created', 'validator_triage', 'finding_verified', 'chain_discovered']) {
      assert.ok(autoTriggers.has(trig), `automatic planner trigger ${trig} recorded from normal pipeline paths`);
    }
    const prompts = await t.api('GET', `/api/tasks/${task.id}/prompts?limit=200`);
    const chainPrompts = prompts.filter((p: any) => p.agentRole === 'chain_analyst');
    assert.ok(chainPrompts.length >= 1);
    let pv: any = null;
    for (const cp of chainPrompts) { const full = await t.api('GET', `/api/prompts/${cp.id}`); if (full.userPrompt.includes(chain.id)) { pv = full; break; } }
    assert.ok(pv, 'chain analyst prompt trace recorded for the verified chain');
    assert.ok(pv.systemPrompt.includes('[DRIFT AGENT ROLE: chain_analyst]'));
    assert.ok(pv.systemPrompt.includes('# SUBJECT UNDER REVIEW'));
    assert.ok(pv.userPrompt.includes(chain.id));
    // Findings remain promoted and component severity untouched by chain.
    assert.equal((await t.api('GET', `/api/findings/${xss.id}`)).severity, 'high');
    assert.equal((await t.api('GET', `/api/findings/${csrf.id}`)).severity, 'medium');
    // Impact stage ran for all promoted findings honestly.
    const impacts = await t.api('GET', `/api/tasks/${task.id}/impacts`);
    assert.ok(impacts.length >= 3, 'at least one ranked impact hypothesis per promoted finding');
    assert.ok(impacts.every((x: any) => x.status === 'not_demonstrated' && !x.additionalSeverity));
  } finally { await t.close(); await mock.close(); await lab.close(); }
});
