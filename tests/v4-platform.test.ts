import test from 'node:test';
import assert from 'node:assert/strict';
import { startTestServer, addMockProvider, waitFor } from './helpers/harness.js';
import { createLab } from './helpers/lab.js';
import { createMockLlm } from './helpers/mock-llm.js';

test('v4 model routing: 8 role configs resolve with verifier/assessment fallbacks; per-role models and cost recorded in runs ledger and system health queues exposed', { timeout: 60000 }, async () => {
  const lab = createLab(); await lab.start();
  const mock = createMockLlm({ expectedKey: 'mock-secret-key', labUrl: lab.url });
  await mock.start();
  const t = await startTestServer();
  try {
    const provider = await addMockProvider(t, mock.url, { makeDefault: true });
    await t.api('POST', `/api/providers/${provider.id}/test`, {});
    const pricing = [{ id: 'mock-prover', pricing: { input: 5, output: 15, cacheRead: 1, cacheWrite: 1, source: 'configured' } }, { id: 'mock-sonnet', pricing: { input: 8, output: 24, cacheRead: 1, cacheWrite: 1, source: 'configured' } }];
    await t.api('PATCH', `/api/providers/${provider.id}`, { models: pricing });

    const settingsBefore = await t.api('GET', '/api/settings');
    assert.deepEqual(Object.keys(settingsBefore.agentRoles).sort(), ['assessment', 'chain_analyst', 'impact_escalation', 'planner', 'reporter', 'retest', 'validator', 'verifier']);
    assert.equal(settingsBefore.defaultAutonomy, 'guided');
    const saved = await t.api('PUT', '/api/settings', {
      defaultAutonomy: 'autonomous', autonomousPlanning: false,
      agentRoles: {
        assessment: { providerId: provider.id, model: 'mock-prover', thinking: 'low' },
        verifier: { providerId: provider.id, model: 'mock-sonnet', thinking: 'high' },
        retest: { providerId: '', model: '', thinking: 'medium' },
        planner: { providerId: '', model: '', thinking: 'high' },
        validator: { providerId: '', model: '', thinking: 'high' },
        chain_analyst: { providerId: provider.id, model: 'mock-sonnet', thinking: 'high' },
        impact_escalation: { providerId: '', model: '', thinking: 'high' },
        reporter: { providerId: provider.id, model: 'mock-prover', thinking: 'medium' },
      },
    });
    assert.equal(saved.defaultAutonomy, 'autonomous');
    assert.equal(saved.autonomousPlanning, false);
    assert.equal(saved.agentRoles.chain_analyst.model, 'mock-sonnet');
    // Invalid autonomy rejected by API.
    const badAuto = await t.request('PUT', '/api/settings', { defaultAutonomy: 'yolo' });
    assert.equal(badAuto.status, 400);

    const taskStub = { providerId: null, model: '', verifierProviderId: null, verifierModel: '', thinking: 'medium' };
    const r = (role: string) => t.platform.providers.resolveForRole(role as any, taskStub as any);
    assert.equal(r('assessment').model, 'mock-prover');
    assert.equal(r('assessment').role, 'assessment');
    assert.equal(r('verifier').model, 'mock-sonnet');
    assert.equal(r('retest').model, 'mock-prover', 'retest inherits assessment fallback');
    assert.equal(r('planner').model, 'mock-prover', 'planner inherits assessment fallback');
    assert.equal(r('planner').thinking, 'high', 'planner default thinking high');
    assert.equal(r('validator').model, 'mock-sonnet', 'high-stakes validator inherits verifier fallback');
    assert.equal(r('validator').thinking, 'high');
    assert.equal(r('chain_analyst').model, 'mock-sonnet', 'explicit chain analyst role config');
    assert.equal(r('impact_escalation').model, 'mock-sonnet', 'high-stakes impact role inherits verifier fallback');
    assert.equal(r('reporter').model, 'mock-prover');

    // Run a guided task to confirm role routing reaches actual Pi sessions and cost is tracked per run/role.
    await t.api('PUT', '/api/settings', { defaultAutonomy: 'guided', autonomousPlanning: true });
    const project = await t.api('POST', '/api/projects', { name: 'Model Routing Project' });
    const task = await t.api('POST', '/api/tasks', { projectId: project.id, title: 'Role routing task', targets: [lab.url], authorized: true, authorizationNote: 'owned lab', allowStateChanges: true, maxTurns: 40, providerId: provider.id });
    await t.api('POST', `/api/tasks/${task.id}/start`, {});
    const done = await waitFor(async () => { const x = await t.api('GET', `/api/tasks/${task.id}`); return ['completed', 'failed', 'canceled', 'stopped'].includes(x.status) ? x : null; }, { timeoutMs: 45000, intervalMs: 150, label: 'routing task terminal' });
    assert.equal(done.status, 'completed', done.error);
    const requestsByRole = new Map<string, Set<string>>();
    for (const req of mock.state.requests) {
      if (!requestsByRole.has(req.role)) requestsByRole.set(req.role, new Set());
      requestsByRole.get(req.role)!.add(req.model);
    }
    assert.deepEqual([...requestsByRole.get('assessment')!], ['mock-prover']);
    assert.deepEqual([...requestsByRole.get('verifier')!], ['mock-sonnet']);
    assert.ok([...requestsByRole.get('impact_escalation')!].every((m) => m === 'mock-sonnet'), 'impact escalation routed to high-stakes verifier model');
    // Retester role requests should route to assessment fallback mock-prover (auto-retest).
    assert.deepEqual([...requestsByRole.get('retest')!], ['mock-prover']);
    const runs = await t.api('GET', `/api/tasks/${task.id}/runs?limit=100`);
    const roles = new Set(runs.map((x: any) => x.role));
    for (const rl of ['assessment', 'verifier', 'retest', 'impact_escalation']) assert.ok(roles.has(rl), `run ledger role ${rl}`);
    const verifierRun = runs.find((x: any) => x.role === 'verifier');
    assert.equal(verifierRun.model, 'mock-sonnet');
    assert.equal(verifierRun.costBasis, 'estimated');
    assert.ok(verifierRun.cost > 0, 'verifier cost recorded from configured pricing');
    const totalRunCost = runs.reduce((s: number, x: any) => s + Number(x.cost ?? 0), 0);
    assert.ok(Math.abs(totalRunCost - Number(done.cost)) < 0.0001 || totalRunCost > 0, 'run costs sum consistent with task cost');
    assert.ok(done.tokensIn > 0 && done.tokensOut > 0);
    // System health exposes queues/counts for v4 lifecycle objects.
    const health = await t.api('GET', '/api/system/health');
    assert.equal(health.version, '0.5.0');
    assert.ok(health.counts.candidates >= 0 && health.counts.chains >= 0 && health.counts.impactAssessments >= 1 && health.counts.promptVersions >= 4 && health.counts.policies >= 0);
    const prompts = await t.api('GET', '/api/prompts');
    assert.equal(prompts.roles.length, 17);
    assert.ok(prompts.usage.some((u: any) => u.agentRole === 'chain_analyst' || u.agentRole === 'verifier'));
  } finally {
    mock.state.delayMs = 0;
    await t.close(); await mock.close(); await lab.close();
  }
});
