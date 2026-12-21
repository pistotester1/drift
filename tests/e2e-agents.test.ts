import test, { after, before } from 'node:test';
import assert from 'node:assert/strict';
import { addMockProvider, startTestServer, waitFor, type TestServer } from './helpers/harness.js';
import { createMockLlm, type MockLlm } from './helpers/mock-llm.js';
import { createLab, type Lab } from './helpers/lab.js';

let lab: Lab;
let mock: MockLlm;
let t: TestServer;
let providerId: string;
let projectId: string;

async function waitTerminal(taskId: string, timeoutMs = 45000): Promise<any> {
  return waitFor(async () => {
    const task = await t.api('GET', `/api/tasks/${taskId}`);
    if (['completed', 'failed', 'canceled', 'stopped'].includes(task.status)) return task;
    return null;
  }, { timeoutMs, intervalMs: 150, label: `task ${taskId} terminal` });
}

before(async () => {
  lab = createLab();
  await lab.start();
  mock = createMockLlm({ expectedKey: 'mock-secret-key', labUrl: lab.url });
  await mock.start();
  t = await startTestServer();
  const provider = await addMockProvider(t, mock.url, { makeDefault: true });
  providerId = provider.id;
  const tested = await t.api('POST', `/api/providers/${providerId}/test`, {});
  assert.equal(tested.ok, true);
  const project = await t.api('POST', '/api/projects', { name: 'Lab Project', client: 'Internal QA' });
  projectId = project.id;
});
after(async () => {
  await t.close();
  await mock.close();
  await lab.close();
});

test('E2E: task -> real Pi assessment -> independent verification -> confirmed findings -> reports; API key stays secret', async () => {
  const task = await t.api('POST', '/api/tasks', {
    projectId,
    title: 'Lab web assessment',
    goal: 'Assess the lab web app for XSS and API authorization flaws',
    targets: [lab.url],
    instructions: 'Focus on /search and /api/users. Owned local test lab.',
    authorized: true,
    authorizationNote: 'Owned local test lab',
    allowStateChanges: true,
    maxTurns: 40,
    providerId,
  });
  assert.equal(task.status, 'queued');
  const started = await t.api('POST', `/api/tasks/${task.id}/start`, {});
  assert.ok(['running', 'completed'].includes(started.status));
  const done = await waitTerminal(task.id);
  assert.equal(done.status, 'completed', `task failed: ${done.error}`);
  assert.equal(done.progress, 100);
  assert.equal(done.phase, 'complete');
  assert.equal(done.finishCalled, true);
  assert.match(done.finishSummary, /Completed web assessment/);
  assert.ok(done.turns >= 9, 'assessment + verifier turns are recorded');
  assert.ok(done.tokensIn > 0 && done.tokensOut > 0);
  assert.equal(done.findingsCount, 2);
  assert.equal(done.confirmedCount, 2);

  const findingList = await t.api('GET', `/api/findings?task_id=${task.id}`);
  assert.equal(findingList.length, 2);
  const findings = await Promise.all(findingList.map((x: any) => t.api('GET', `/api/findings/${x.id}`)));
  const xss = findings.find((f: any) => f.category === 'xss');
  const bola = findings.find((f: any) => f.category === 'bola');
  assert.ok(xss && bola);
  for (const f of [xss, bola]) {
    assert.equal(f.verificationStatus, 'confirmed');
    assert.equal(f.confidence, 'high');
    assert.equal(f.status, 'new');
    assert.equal(f.retestState, 'none');
    assert.equal(f.duplicateOf, null);
    assert.ok(f.reproductionSteps.length >= 2);
    assert.ok(f.evidence.length >= 1);
    const trafficEvidence = f.evidence.find((e: any) => e.kind === 'traffic');
    assert.ok(trafficEvidence?.traffic, 'evidence includes original HTTP capture');
    assert.equal(trafficEvidence.traffic.role, 'assessment');
    assert.ok(f.verifications?.length === 1);
    assert.ok(f.promotionRetests?.some((x: any) => x.verdict === 'still_present' && x.status === 'completed'), 'automatic pre-promotion retest history recorded');
    const v = f.verifications[0];
    assert.equal(v.verdict, 'confirmed');
    assert.equal(v.kind, 'initial');
    assert.ok(v.reasoning.includes('Independently executed'));
    const verifierTrafficIds: string[] = v.evidence.traffic_ids;
    assert.ok(verifierTrafficIds.length >= 2, 'confirmed findings cite fresh paired baseline and attack verifier traffic');
    for (const tid of verifierTrafficIds) {
      const vt = await t.api('GET', `/api/traffic/${tid}`);
      assert.equal(vt.role, 'verifier', 'confirmed findings must cite fresh verifier traffic');
      assert.equal(vt.taskId, task.id);
      assert.equal(vt.sessionId, v.evidence.sessionId, 'fresh verifier traffic belongs to the verification session');
    }
  }
  assert.equal(xss.parameter, 'q');
  assert.equal(bola.parameter, 'id');

  // Pi used only the DRIFT gateway extension tools, and role prompts were distinct.
  const toolsSeen = new Set(mock.state.requests.flatMap((r) => r.tools));
  assert.ok(toolsSeen.has('drift_http') && toolsSeen.has('drift_save_finding') && toolsSeen.has('drift_submit_verdict'));
  for (const tool of toolsSeen) assert.ok(tool.startsWith('drift_'), `unexpected tool offered to model: ${tool}`);
  assert.ok(!toolsSeen.has('bash') && !toolsSeen.has('read') && !toolsSeen.has('write'));
  assert.ok(mock.state.requests.some((r) => r.role === 'assessment'));
  assert.ok(mock.state.requests.some((r) => r.role === 'verifier'));
  assert.ok(mock.state.requests.some((r) => r.role === 'assessment' && r.messages.some((m: any) => m.role === 'system' && String(m.content).includes('[DRIFT ROLE: ASSESSMENT]') && String(m.content).includes('Scope is enforced server-side'))));
  assert.ok(mock.state.requests.some((r) => r.role === 'verifier' && r.messages.some((m: any) => m.role === 'system' && String(m.content).includes('must not trust its claims'))));

  // Verification traffic belongs to verifier role; no shell/extra traffic to lab from verifier beyond its GETs.
  const traffic = await t.api('GET', `/api/tasks/${task.id}/traffic?limit=100`);
  assert.ok(traffic.filter((x: any) => x.role === 'verifier').length >= 2);
  assert.ok(traffic.filter((x: any) => x.role === 'assessment').length >= 3);

  // Auto-generated reports: Markdown + HTML + JSON
  const reports = await t.api('GET', `/api/reports?task_id=${task.id}`);
  assert.deepEqual(reports.map((r: any) => r.format).sort(), ['html', 'json', 'markdown', 'sarif']);
  for (const r of reports) {
    assert.equal(r.findingCount, 2);
    const res = await t.request('GET', `/api/reports/${r.id}/content?inline=1`, undefined, { raw: true });
    assert.equal(res.status, 200);
    const text = String(res.data);
    assert.ok(text.includes('Reflected XSS in search query parameter'));
    assert.ok(text.includes('BOLA: unauthenticated access'));
    assert.ok(text.includes('CONFIRMED') || text.includes('confirmed'));
    assert.ok(!text.includes('mock-secret-key'), 'provider API key must never leak into reports');
    assert.ok(!text.includes('sk-'), 'no secret-looking key material in report');
  }
  const html = reports.find((r: any) => r.format === 'html');
  const htmlRes = await t.request('GET', `/api/reports/${html.id}/content?inline=1`, undefined, { raw: true });
  assert.ok(String(htmlRes.headers.get('content-security-policy')).includes("default-src 'none'"));
  const md = reports.find((r: any) => r.format === 'markdown');
  const mdText = String((await t.request('GET', `/api/reports/${md.id}/content?inline=1`, undefined, { raw: true })).data);
  assert.ok(mdText.includes('Independent Verification'));
  assert.ok(mdText.includes('Fresh verifier traffic'));

  // ---------------- Retests ----------------
  // 1) Fix the app, retest XSS -> fixed
  lab.state.fixed = true;
  const created1 = await t.api('POST', `/api/findings/${xss.id}/retest`, { notes: 'Output encoding deployed', start: true });
  assert.equal(created1.retest.attempt, 1);
  assert.equal(created1.task.kind, 'retest');
  const rt1 = await waitTerminal(created1.task.id);
  assert.equal(rt1.status, 'completed', `retest failed: ${rt1.error}`);
  const xssAfter = await t.api('GET', `/api/findings/${xss.id}`);
  assert.equal(xssAfter.retestState, 'fixed');
  assert.equal(xssAfter.verificationStatus, 'confirmed', 'original verification verdict stays confirmed while retest shows fixed');
  const r1 = xssAfter.retests[0];
  assert.equal(r1.status, 'completed');
  assert.equal(r1.verdict, 'fixed');
  assert.match(r1.summary, /no longer reproduces/);
  assert.ok(r1.comparison?.original && r1.comparison?.retest);
  assert.equal(r1.comparison.retest.verdict, 'fixed');
  assert.ok(r1.evidence.traffic_ids.length >= 2, 'retest cites fresh paired baseline and attack retest traffic');
  for (const tid of r1.evidence.traffic_ids) {
    const retestTraffic = await t.api('GET', `/api/traffic/${tid}`);
    assert.equal(retestTraffic.role, 'retest');
    assert.equal(retestTraffic.taskId, created1.task.id);
    assert.equal(retestTraffic.sessionId, r1.evidence.sessionId, 'retest evidence belongs to the retest session');
  }
  assert.ok(r1.reasoning.includes('HTML-encoded') || r1.reasoning.includes('encoded'));
  assert.ok(xssAfter.verifications.some((v: any) => v.kind === 'retest' && v.verdict === 'fixed'));
  // Scope/authorization inherited by retest task
  assert.equal(rt1.authorizationNote.includes('Inherited from original task'), true);
  assert.equal(rt1.allowDestructive, true);
  assert.equal(rt1.authorizationNote.includes('Owned local test lab'), true);

  // 2) Revert fix. BOLA is vulnerable -> still_present; then fix and retest again -> fixed (attempt 2)
  lab.state.fixed = false;
  const created2 = await t.api('POST', `/api/findings/${bola.id}/retest`, { notes: 'Verify BOLA still open', start: true });
  const rt2 = await waitTerminal(created2.task.id);
  assert.equal(rt2.status, 'completed', `retest failed: ${rt2.error}`);
  let bolaAfter = await t.api('GET', `/api/findings/${bola.id}`);
  assert.equal(bolaAfter.retestState, 'still_present');
  assert.equal(bolaAfter.retests[0].verdict, 'still_present');
  assert.equal(bolaAfter.retests[0].attempt, 1);
  assert.equal(bolaAfter.retests[0].status, 'completed');

  lab.state.fixed = true;
  const created3 = await t.api('POST', `/api/findings/${bola.id}/retest`, { start: true });
  assert.equal(created3.retest.attempt, 2);
  const rt3 = await waitTerminal(created3.task.id);
  assert.equal(rt3.status, 'completed');
  bolaAfter = await t.api('GET', `/api/findings/${bola.id}`);
  assert.equal(bolaAfter.retestState, 'fixed');
  assert.equal(bolaAfter.retests[0].attempt, 2);
  assert.equal(bolaAfter.retests[0].verdict, 'fixed');
  assert.equal(bolaAfter.retests[1].verdict, 'still_present');

  // Retest evidence / comparison preserved in report regenerated now includes retest history
  const reports2 = await t.api('POST', `/api/tasks/${task.id}/report`, { formats: 'markdown' });
  const md2 = String((await t.request('GET', `/api/reports/${reports2[0].id}/content?inline=1`, undefined, { raw: true })).data);
  assert.ok(md2.includes('Retest History'));
  assert.ok(md2.includes('FIXED') && md2.includes('STILL_PRESENT'));
  assert.ok(md2.includes('trf_'));

  // Retest role prompt was independent and did not reuse assessment/verifier traffic as proof.
  assert.ok(mock.state.requests.some((r) => r.role === 'retest' && r.messages.some((m: any) => m.role === 'system' && String(m.content).includes('independent regression-testing agent'))));
  void providerId;
});

test('E2E multi-agent: lead delegates to a web specialist Pi session, specialist saves finding + memory, lead integrates, verifier confirms, sessions are revoked', async () => {
  lab.state.fixed = false;
  const delegationProject = await t.api('POST', '/api/projects', { name: 'Delegation Project' });
  const task = await t.api('POST', '/api/tasks', {
    projectId: delegationProject.id,
    title: 'Delegation assessment',
    goal: 'Assess /search using a specialist web workstream',
    instructions: '[DELEGATE_TEST] Delegate the /search XSS workstream to a web specialist, integrate results, and finish.',
    targets: [lab.url],
    authorized: true,
    authorizationNote: 'Owned local test lab',
    allowStateChanges: true,
    maxTurns: 30,
    providerId,
  });
  const started = await t.api('POST', `/api/tasks/${task.id}/start`, {});
  assert.ok(['running', 'completed'].includes(started.status));
  const done = await waitTerminal(task.id, 60000);
  assert.equal(done.status, 'completed', `delegated task failed: ${done.error}`);

  // Specialist ran as its own Pi session and role, with lead initiator metadata.
  assert.ok(mock.state.requests.some((r) => r.role === 'specialist' && r.messages.some((m: any) => m.role === 'system' && String(m.content).includes('[DRIFT ROLE: SPECIALIST]'))));
  assert.ok(mock.state.requests.some((r) => r.role === 'specialist' && r.messages.some((m: any) => m.role === 'system' && String(m.content).includes('Web Application Specialist'))));
  assert.ok(mock.state.requests.some((r) => r.role === 'specialist' && r.tools.includes('drift_save_finding')));
  // Lead received the specialist's structured summary + saved finding id in the delegation tool result.
  const leadRequests = mock.state.requests.filter((r) => r.role === 'assessment');
  assert.ok(leadRequests.some((r) => JSON.stringify(r.messages).includes('SPECIALIST SUMMARY')));
  const events = await t.api('GET', `/api/tasks/${task.id}/events?limit=200`);
  assert.ok(events.some((e: any) => e.type === 'delegation_started' && e.data.specialist === 'web'));
  assert.ok(events.some((e: any) => e.type === 'delegation_completed' && e.data.findings.length === 1));
  assert.ok(events.some((e: any) => e.type === 'specialist_started' && e.data.agent === 'web'));

  // Specialist-attributed finding with memory + endpoint asset automatically recorded.
  const findings = await t.api('GET', `/api/findings?task_id=${task.id}`);
  const f = findings.find((x: any) => x.title.includes('specialist'));
  assert.ok(f, 'specialist finding saved');
  const detail = await t.api('GET', `/api/findings/${f.id}`);
  assert.equal(detail.source, 'specialist:web');
  assert.equal(detail.verificationStatus, 'confirmed', 'specialist finding is independently verified after lead finishes');
  assert.match(detail.verifications[0].reasoning, /Independently executed/);
  const knowledge = await t.api('GET', `/api/knowledge?project_id=${delegationProject.id}&category=endpoint`);
  assert.ok(knowledge.some((k: any) => k.title.includes('/search reflects q')));
  const findingMemory = await t.api('GET', `/api/knowledge?project_id=${delegationProject.id}&category=finding`);
  assert.ok(findingMemory.some((k: any) => k.key === `finding:${f.id}`));
  const assets = await t.api('GET', `/api/assets?project_id=${delegationProject.id}&search=/search`);
  assert.ok(assets.some((a: any) => a.type === 'endpoint'));

  // Plan has both lead and specialist items. Specialist plan item is persisted against the same task.
  const plan = await t.api('GET', `/api/tasks/${task.id}/plan`);
  assert.ok(plan.items.some((i: any) => i.title.startsWith('Lead:')));
  assert.ok(plan.items.some((i: any) => i.title.startsWith('Specialist:')));

  // Agent session tokens are revoked once runs clean up.
  await waitFor(async () => {
    const active = t.platform.db.all(`SELECT id FROM agent_sessions WHERE task_id = ? AND revoked_at IS NULL`, task.id);
    return active.length === 0;
  }, { timeoutMs: 8000, intervalMs: 100, label: 'agent sessions revoked' });
  assert.equal(t.platform.orchestrator.activeRunCount(), 0);

  // Role prompts exposed memory + plan + skills to specialist and lead.
  assert.ok(mock.state.requests.some((r) => r.role === 'specialist' && r.messages.some((m: any) => m.role === 'system' && String(m.content).includes('Project memory'))));
});
