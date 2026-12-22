import test from 'node:test';
import assert from 'node:assert/strict';
import { execFile } from 'node:child_process';
import { startTestServer, makeTempDir, type TestServer } from './helpers/harness.js';
import { hashToken, nowIso, randomToken, sha256 } from '../src/server/crypto.js';
import { deriveCapabilityProfile, capabilityPairCompatible } from '../src/server/services/capabilities.js';
import type { Finding, Task } from '../src/shared/types.js';

async function agentTool(t: TestServer, taskId: string, role: string, token: string, name: string, args: Record<string, unknown> = {}): Promise<any> {
  const r = await t.request('POST', `/internal/agent/tools/${name}`, { taskId, role, toolName: name, args }, { token: null, headers: { 'x-agent-token': token } });
  assert.equal(r.status, 200, `${name} HTTP ${r.status}`);
  return r.data;
}

function runCli(t: TestServer, dataDir: string, args: string[]): Promise<{ stdout: string; stderr: string }> {
  return new Promise((resolve, reject) => {
    execFile(process.execPath, ['bin/drift.js', '--url', t.baseUrl, '--data-dir', dataDir, '--json', ...args], { cwd: process.cwd(), timeout: 20000 }, (err, stdout, stderr) => err ? reject(new Error(`${(err as Error).message}\n${stderr}`)) : resolve({ stdout, stderr }));
  });
}

function addPromoted(t: TestServer, task: Task, opts: { title: string; category: string; endpoint: string; description?: string; parameter?: string; evidence?: string }): Finding {
  const f = t.platform.findings.create({
    taskId: task.id, projectId: task.projectId, title: opts.title, category: opts.category, severity: 'high', confidence: 'high',
    description: opts.description ?? `Verified ${opts.category} issue on ${opts.endpoint} with concrete reproducible impact in the authorized lab.`,
    impact: 'Concrete unauthorized data or state/action impact demonstrated with controls.', remediation: 'Apply server-side boundary/validation control.',
    endpoint: opts.endpoint, method: 'GET', parameter: opts.parameter ?? '', reproductionSteps: ['Baseline request with control', 'Attack request demonstrating impact'],
  });
  const tr = t.platform.traffic.add({ taskId: task.id, role: 'assessment', method: 'GET', url: opts.endpoint, requestHeaders: {}, requestBody: null, status: 200, responseHeaders: { 'content-type': 'application/json' }, responseBody: opts.evidence ?? '{"email":"owner@example.test","role":"user","token":"sensitive-token-value"}', responseTruncated: false, durationMs: 4, error: null });
  t.platform.findings.addEvidence(f.id, task.id, { kind: 'traffic', title: 'Verified evidence capture', trafficId: tr.id, contentText: opts.evidence ?? 'verified evidence', sha256: sha256(`ev-${f.id}`) });
  return t.platform.findings.update(f.id, { verificationStatus: 'confirmed', lifecycle: 'promoted', promotedAt: nowIso(), policyEligible: true, cwe: 'CWE-639' })!;
}

async function makeTask(t: TestServer, projectId: string, title: string): Promise<Task> {
  const task = await t.api('POST', '/api/tasks', { projectId, title, targets: ['http://127.0.0.1:1'], scope: [{ type: 'url', value: 'http://127.0.0.1:1' }], authorized: true, authorizationNote: 'owned local test', allowStateChanges: true, maxTurns: 20 });
  t.platform.tasks.update(task.id, { status: 'running', phase: 'verification', startedAt: nowIso() });
  return t.platform.tasks.get(task.id)!;
}

test('0.5.1 incremental capability-based chain analysis: capability transitions, cached repeat, incremental new-finding evaluation, capability mismatch rejection, API/tool/CLI and restart cache', { timeout: 60000 }, async () => {
  const dataDir = makeTempDir('drift-cap-051-');
  let t = await startTestServer({ dataDir });
  let taskId = ''; let projectId = '';
  try {
    const project = await t.api('POST', '/api/projects', { name: 'Capability chains' });
    projectId = project.id;
    const task = await makeTask(t, projectId, 'Capability chain task');
    taskId = task.id;
    const host = 'http://app.cap.test';
    const f1 = addPromoted(t, task, { title: 'OAuth debug response leaks authorization token', category: 'info_disclosure', endpoint: `${host}/oauth/debug`, description: 'Debug endpoint leaks an authorization token consumed by downstream API services.' });
    const f2 = addPromoted(t, task, { title: 'BOLA on tenant account object', category: 'bola', endpoint: `${host}/api/accounts/2`, parameter: 'id', description: 'Object-level access exposes another tenant account object by id.' });
    const fBad = addPromoted(t, task, { title: 'Public open redirect page banner', category: 'open_redirect', endpoint: `${host}/banner`, description: 'Public banner link redirects visitors to a configured homepage path.' });
    const f2cap = deriveCapabilityProfile(f2);
    assert.ok(f2cap.provides.includes('object_boundary_access') && f2cap.provides.includes('sensitive_data_access'));

    const first = t.platform.chainEngine.analyze(task);
    assert.equal(first.stats.mode, 'full');
    assert.equal(first.stats.cacheHit, false);
    assert.equal(first.stats.totalFindings, 3);
    assert.equal(first.stats.totalPairs, 6);
    assert.equal(first.stats.evaluatedPairs, 6);
    assert.ok(first.created.length >= 1, 'leaked token + BOLA forms a capability-grounded chain');
    const leakChain = first.created.find((c) => c.componentFindingIds.includes(f1.id) && c.componentFindingIds.includes(f2.id));
    assert.ok(leakChain, 'expected leak -> BOLA chain');
    const rel = leakChain!.relations![0] as any;
    assert.equal(rel.capabilityMatch.providerCapability, 'credential_or_secret');
    assert.ok(['object_boundary_access', 'auth_boundary_weakness'].includes(rel.capabilityMatch.consumerCapability));
    assert.ok(leakChain!.prerequisites!.some((p) => p.startsWith('[capability:leak-to-takeover]')));
    assert.ok(leakChain!.rationale!.some((r) => /capability transition leak-to-takeover/.test(r)));
    assert.match(leakChain!.description!, /capability|provides/i);
    assert.ok(first.capabilities.find((c) => c.findingId === f1.id)!.provides.includes('credential_or_secret'));
    // Capability-incompatible category relation (public open redirect lacking credential context) is rejected, not chained.
    assert.equal(first.created.some((c) => c.componentFindingIds.includes(fBad.id)), false);
    assert.ok(first.stats.capabilityRejectedPairs >= 1, `expected capability rejection count, got ${first.stats.capabilityRejectedPairs}`);
    assert.equal(capabilityPairCompatible('leak-to-takeover', deriveCapabilityProfile(t.platform.findings.get(fBad.id)!), f2cap).compatible, false);

    // Second run is a persistent cache hit with zero evaluation and no duplicate chains.
    const second = t.platform.chainEngine.analyze(task);
    assert.equal(second.stats.mode, 'cached');
    assert.equal(second.stats.cacheHit, true);
    assert.equal(second.stats.evaluatedPairs, 0);
    assert.equal(second.stats.reusedPairs, 6);
    assert.equal(second.created.length, 0);
    assert.equal(t.platform.chainEngine.propose(task).length, 0);

    // Add one new promoted finding: incremental analysis evaluates only pairs touching the new finding.
    const f3 = addPromoted(t, task, { title: 'Business logic coupon workflow tampering', category: 'business_logic', endpoint: `${host}/api/tenants/7/orders/42/coupon`, parameter: 'role', description: 'Coupon redemption workflow allows role and discount tampering in the tenant billing workflow.' });
    const third = t.platform.chainEngine.analyze(task);
    assert.equal(third.stats.mode, 'incremental');
    assert.equal(third.stats.cacheHit, false);
    assert.deepEqual(third.stats.changedFindingIds, [f3.id]);
    assert.equal(third.stats.totalFindings, 4);
    assert.equal(third.stats.totalPairs, 12);
    assert.equal(third.stats.evaluatedPairs, 6, 'only pairs touching the new/changed finding are re-evaluated (12 - 3*2)');
    assert.equal(third.stats.reusedPairs, 6);
    assert.ok(third.created.length >= 1);
    assert.ok(third.created.every((c) => c.componentFindingIds.includes(f3.id)), 'incremental run only creates newly enabled chains involving the changed finding');
    const newChain = third.created.find((c) => c.componentFindingIds.includes(f2.id) && c.componentFindingIds.includes(f3.id));
    assert.ok(newChain, 'BOLA capability -> business workflow capability forms a new chain');
    const newRel = newChain!.relations!.find((r: any) => (r.fromFindingId === f2.id && r.toFindingId === f3.id) || (r.fromFindingId === f3.id && r.toFindingId === f2.id)) as any;
    assert.ok(newRel?.capabilityMatch?.providerCapability && newRel?.capabilityMatch?.consumerCapability);
    assert.ok(t.platform.chains.get(leakChain!.id), 'prior chain preserved');

    // Context change invalidates incremental snapshot and forces full re-evaluation without duplicating existing chains.
    const priorChains = t.platform.chains.list({ taskId });
    const sig = (c: any) => `${c.componentFindingIds.slice().sort().join('|')}|${(c.relations ?? []).map((r: any) => String(r.rule ?? '')).join('>')}`;
    const priorSignatures = new Set(priorChains.map(sig));
    assert.ok(priorSignatures.has(sig(leakChain)));
    t.platform.coverage.upsert({ taskId, endpoint: '/api/tenants/7/orders/42/coupon', method: 'POST', vulnClass: 'business_logic', identity: 'analyst', authState: 'authenticated', role: 'member', status: 'tested', result: 'context-update', waiverReason: 'Context change fixture for incremental invalidation test.' });
    const fourth = t.platform.chainEngine.analyze(task);
    assert.equal(fourth.stats.mode, 'full');
    assert.equal(fourth.stats.evaluatedPairs, 12);
    // Full re-evaluation can discover new multi-step chains enabled by the newly recorded coverage context, but must never duplicate prior signatures.
    assert.ok(fourth.created.every((c) => !priorSignatures.has(sig(c))), 'full re-evaluation never duplicates an existing component+rule signature');
    assert.ok(t.platform.chains.get(leakChain!.id), 'prior chain preserved after context invalidation');
    const allAfter = t.platform.chains.list({ taskId });
    assert.equal(new Set(allAfter.map(sig)).size, allAfter.length, 'all chain signatures remain unique');
    const fifth = t.platform.chainEngine.analyze(task);
    assert.equal(fifth.stats.mode, 'cached');

    // Gateway tool and REST/CLI expose capability analysis stats.
    const tok = randomToken(24);
    t.platform.tasks.setAgentAuth(taskId, hashToken(tok), 'assessment');
    const toolAnalysis = await agentTool(t, taskId, 'assessment', tok, 'drift_chain', { action: 'analyze' });
    assert.equal(toolAnalysis.ok, true, toolAnalysis.text);
    assert.equal(toolAnalysis.data.stats.mode, 'cached');
    assert.ok(toolAnalysis.data.capabilities.some((c: any) => c.findingId === f2.id && c.provides.includes('object_boundary_access')));
    const toolCaps = await agentTool(t, taskId, 'assessment', tok, 'drift_chain', { action: 'capabilities' });
    assert.equal(toolCaps.ok, true);
    assert.ok(toolCaps.data.capabilities.some((c: any) => c.findingId === f1.id));
    const apiCaps: any = await t.api('GET', `/api/tasks/${taskId}/capabilities`);
    assert.ok(apiCaps.capabilities.length === 4);
    assert.ok(apiCaps.cacheEntries.some((c: any) => c.key === 'chains:snapshot'));
    const forced: any = await t.api('POST', `/api/tasks/${taskId}/chains/propose`, { force: true });
    assert.equal(forced.stats.mode, 'full');
    assert.equal(forced.stats.evaluatedPairs, 12);
    assert.equal(forced.created.length, 0);
    const cli = await runCli(t, dataDir, ['chains', 'propose', taskId]);
    const cliData = JSON.parse(cli.stdout);
    assert.ok(cliData.stats && typeof cliData.stats.mode === 'string');
    assert.ok(Array.isArray(cliData.capabilities) && cliData.capabilities.length === 4);
  } finally {
    await t.close({ keepFiles: true });
  }
  // Restart: persisted snapshot still yields cache hit and capability profiles stay stable.
  t = await startTestServer({ dataDir });
  try {
    const taskRow = t.platform.tasks.get(taskId)!;
    const after = t.platform.chainEngine.analyze(taskRow);
    assert.equal(after.stats.mode, 'cached');
    assert.equal(after.stats.cacheHit, true);
    assert.equal(after.created.length, 0);
    assert.equal(after.capabilities.length, 4);
  } finally { await t.close(); }
});

test('0.5.1 incremental capability-based impact proposals: capability rationale in hypotheses, cached repeat, incremental new-finding evaluation, restart cache', async () => {
  const dataDir = makeTempDir('drift-impact-051-');
  let t = await startTestServer({ dataDir });
  let taskId = '';
  try {
    const project = await t.api('POST', '/api/projects', { name: 'Capability impact' });
    const task = await makeTask(t, project.id, 'Capability impact task');
    taskId = task.id;
    const host = 'http://app.impact.test';
    const f1 = addPromoted(t, task, { title: 'Reflected XSS in search query', category: 'xss', endpoint: `${host}/search`, parameter: 'q', description: 'Raw script executes in the application origin and can read session tokens or act as the victim.' });
    const f2 = addPromoted(t, task, { title: 'BOLA cross-tenant invoice read', category: 'bola', endpoint: `${host}/api/invoices/7`, parameter: 'id', description: 'Cross-tenant invoice object with email, billing and secret fields is readable by another member.' });

    const first = t.platform.impactEngine.analyze(task);
    assert.equal(first.stats.mode, 'full');
    assert.equal(first.stats.cacheHit, false);
    assert.equal(first.stats.totalFindings, 2);
    assert.equal(first.stats.evaluatedFindings, 2);
    assert.equal(first.stats.reusedFindings, 0);
    assert.ok(first.created.length >= 2);
    const xssImpacts = first.created.filter((x) => x.findingId === f1.id);
    const bolaImpacts = first.created.filter((x) => x.findingId === f2.id);
    assert.ok(xssImpacts.length >= 2 && bolaImpacts.length >= 2);
    assert.ok(bolaImpacts.every((x) => x.rationale!.some((r) => /capability basis/i.test(r))), 'capability basis appears in ranking rationale');
    assert.ok(bolaImpacts.every((x) => /Derived capability basis:/i.test(x.hypothesis)), 'capability basis appears in hypothesis');
    assert.ok(bolaImpacts.every((x) => x.suggestedSteps.some((s) => /capability transition/i.test(s))));
    assert.ok(first.capabilities.find((c) => c.findingId === f2.id)!.provides.includes('object_boundary_access'));

    const second = t.platform.impactEngine.analyze(task);
    assert.equal(second.stats.mode, 'cached');
    assert.equal(second.stats.cacheHit, true);
    assert.equal(second.stats.evaluatedFindings, 0);
    assert.equal(second.stats.reusedFindings, 2);
    assert.equal(second.created.length, 0);
    assert.equal(t.platform.impactEngine.propose(task).length, 0);

    // Add one new promoted finding -> incremental analysis evaluates only that finding.
    const f3 = addPromoted(t, task, { title: 'CSRF state-changing role update', category: 'csrf', endpoint: `${host}/api/profile/role`, description: 'Cross-site POST without CSRF token changes role and profile state using the victim session.' });
    const third = t.platform.impactEngine.analyze(task);
    assert.equal(third.stats.mode, 'incremental');
    assert.deepEqual(third.stats.changedFindingIds, [f3.id]);
    assert.equal(third.stats.totalFindings, 3);
    assert.equal(third.stats.evaluatedFindings, 1);
    assert.equal(third.stats.reusedFindings, 2);
    assert.ok(third.created.length >= 1);
    assert.ok(third.created.every((x) => x.findingId === f3.id));
    assert.equal(t.platform.impactEngine.analyze(task).stats.mode, 'cached');

    // REST/API/tool analysis exposes stats and capabilities; force re-analysis does not duplicate existing hypotheses.
    const tok = randomToken(24);
    t.platform.tasks.setAgentAuth(taskId, hashToken(tok), 'assessment');
    const toolRes = await agentTool(t, taskId, 'assessment', tok, 'drift_impact', { action: 'analyze' });
    assert.equal(toolRes.ok, true, toolRes.text);
    assert.equal(toolRes.data.stats.mode, 'cached');
    const toolCaps = await agentTool(t, taskId, 'assessment', tok, 'drift_impact', { action: 'capabilities' });
    assert.equal(toolCaps.ok, true);
    assert.ok(toolCaps.data.capabilities.some((c: any) => c.findingId === f2.id && c.provides.includes('sensitive_data_access')));
    const apiForce: any = await t.api('POST', `/api/tasks/${taskId}/impacts/propose`, { force: true });
    assert.equal(apiForce.stats.mode, 'full');
    assert.equal(apiForce.stats.evaluatedFindings, 3);
    assert.equal(apiForce.created.length, 0);
    const apiCaps: any = await t.api('GET', `/api/tasks/${taskId}/capabilities`);
    assert.ok(apiCaps.impacts.lastAnalysis);
    assert.ok(apiCaps.cacheEntries.some((c: any) => c.key === 'impact:snapshot'));
  } finally {
    await t.close({ keepFiles: true });
  }
  t = await startTestServer({ dataDir });
  try {
    const after = t.platform.impactEngine.analyze(t.platform.tasks.get(taskId)!);
    assert.equal(after.stats.mode, 'cached');
    assert.equal(after.created.length, 0);
    assert.equal(after.capabilities.length, 3);
  } finally { await t.close(); }
});
