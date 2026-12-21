import test from 'node:test';
import assert from 'node:assert/strict';
import { startTestServer, waitFor } from './helpers/harness.js';
import { createLab } from './helpers/lab.js';
import { createMockLlm } from './helpers/mock-llm.js';
import { parseModelsPayload, normalizeModelInfo, piProviderId } from '../src/server/providers/service.js';

function taskStub(providerId: string | null = null, model = '') {
  return { providerId, model, verifierProviderId: null, verifierModel: '', thinking: 'medium' } as any;
}

test('0.2.0 provider circuits: capability parsing, failure-threshold circuit opening, role-aware fallback, fail-fast when disabled/no compatible model, reset endpoint and half-open recovery without leaking keys', async () => {
  const parsed = parseModelsPayload({ data: [
    { id: 'vendor/tool-model', tags: 'Text, Tools', supported_endpoint_types: ['openai'], capabilities: { structuredJson: true, reasoning: true }, pricing: { prompt: 1, completion: 2 } },
    { id: 'vendor/text-only', capabilities: { toolCalling: false } },
  ] }, 'tokenrouter');
  assert.equal(parsed[0]?.capabilities?.toolCalling, true);
  assert.equal(parsed[0]?.capabilities?.structuredJson, true);
  assert.equal(parsed[0]?.capabilities?.reasoning, true);
  assert.equal(parsed[0]?.capabilities?.streaming, true);
  assert.equal(parsed[1]?.capabilities?.toolCalling, false);
  const normalized = normalizeModelInfo({ id: 'x', capabilities: { toolCalling: true, structuredJson: false, reasoning: true }, pricing: { input: 1, output: 2 } });
  assert.deepEqual(normalized?.capabilities, { toolCalling: true, structuredJson: false, reasoning: true });

  const t = await startTestServer();
  try {
    const mk = async (name: string, port: number, key: string, model: string, modelPatch: Record<string, unknown>, isDefault = false) => {
      return await t.api('POST', '/api/providers', { name, kind: 'openai-compatible', baseUrl: `http://127.0.0.1:${port}/v1`, apiKey: key, defaultModel: model, models: [{ id: model, ...modelPatch }], isDefault });
    };
    const primary = await mk('Primary Broken', 1, 'primary-secret-key', 'primary-model', { capabilities: { toolCalling: true }, pricing: { input: 1, output: 2 } }, true);
    const textOnly = await mk('Text Only', 2, 'text-secret-key', 'text-only', { capabilities: { toolCalling: false } });
    const fallback = await mk('Healthy Fallback', 3, 'fallback-secret-key', 'fallback-model', { capabilities: { toolCalling: true, structuredJson: true, reasoning: true }, pricing: { input: 2, output: 4 } });
    await t.api('PUT', '/api/settings', { providerFailureThreshold: 2, providerCooldownSeconds: 1, providerFallbackEnabled: true });

    const initial = await t.api('GET', '/api/providers/health');
    assert.equal(initial.failureThreshold, 2); assert.equal(initial.cooldownSeconds, 1); assert.equal(initial.fallbackEnabled, true);
    for (const id of [primary.id, textOnly.id, fallback.id]) {
      const h = initial.providers.find((p: any) => p.providerId === id);
      assert.ok(h, `health present for ${id}`);
      assert.equal(h.state, 'closed');
    }
    assert.ok(initial.providers.every((p: any) => p.state === 'closed'));
    assert.equal(initial.providers.find((p: any) => p.providerId === primary.id).providerName, 'Primary Broken');

    // Primary resolves normally before failures.
    const resolvedPrimary = t.platform.providers.resolveForRole('assessment', taskStub(primary.id, 'primary-model'));
    assert.equal(resolvedPrimary.provider.id, primary.id);
    assert.equal(resolvedPrimary.fallbackFrom, undefined);

    // One failure keeps circuit closed; second failure opens it and counts an open event.
    t.platform.providers.recordProviderFailure(primary.id, `synthetic 500 for primary-secret-key`);
    let health = await t.api('GET', `/api/providers/${primary.id}/health`);
    assert.equal(health.state, 'closed'); assert.equal(health.consecutiveFailures, 1); assert.equal(health.totalFailures, 1);
    assert.match(health.lastError, /synthetic 500/);
    assert.ok(!JSON.stringify(health).includes('primary-secret-key'), 'stored key must be redacted from circuit error text');
    assert.equal(t.platform.providers.canAttemptProvider(primary.id).allowed, true);
    t.platform.providers.recordProviderFailure(primary.id, 'synthetic 500 second');
    health = await t.api('GET', `/api/providers/${primary.id}/health`);
    assert.equal(health.state, 'open'); assert.equal(health.consecutiveFailures, 2); assert.equal(health.circuitOpenCount, 1);
    assert.ok(health.openUntil && Date.parse(health.openUntil) > Date.now());
    assert.equal(t.platform.providers.canAttemptProvider(primary.id).allowed, false);

    // Fallback skips explicitly non-tool text-only provider and selects the capability-compatible provider with its pricing.
    const fallbackResolved = t.platform.providers.resolveForRole('assessment', taskStub(primary.id, 'primary-model'));
    assert.equal(fallbackResolved.provider.id, fallback.id);
    assert.equal(fallbackResolved.model, 'fallback-model');
    assert.equal(fallbackResolved.fallbackFrom?.providerId, primary.id);
    assert.equal(fallbackResolved.fallbackFrom?.providerName, 'Primary Broken');
    assert.match(fallbackResolved.fallbackFrom?.reason ?? '', /circuit open/i);
    assert.equal(fallbackResolved.modelInfo.pricing?.input, 2);
    assert.equal(fallbackResolved.modelInfo.capabilities?.toolCalling, true);
    const cfg = t.platform.providers.piModelsConfig(fallbackResolved) as any;
    assert.equal(cfg.providers[piProviderId(fallback.id)].models[0].cost.input, 2);
    assert.equal(cfg.providers[piProviderId(fallback.id)].models[0].cost.output, 4);
    health = await t.api('GET', `/api/providers/${primary.id}/health`);
    assert.ok(health.failFastCount >= 1); assert.ok(health.fallbackCount >= 1);
    const fbHealth = await t.api('GET', `/api/providers/${fallback.id}/health`);
    assert.ok(fbHealth.fallbackCount >= 1);

    // High-stakes role requires reasoning capability: delete high fallback, add a mid provider with reasoning=false.
    await t.api('DELETE', `/api/providers/${fallback.id}`);
    const mid = await mk('Mid No Reasoning', 4, 'mid-secret-key', 'mid-model', { capabilities: { toolCalling: true, reasoning: false }, pricing: { input: 0.5, output: 1 } });
    const midResolved = t.platform.providers.resolveForRole('assessment', taskStub(primary.id, 'primary-model'));
    assert.equal(midResolved.provider.id, mid.id);
    assert.equal(midResolved.modelInfo.pricing?.input, 0.5);
    assert.equal(midResolved.modelInfo.capabilities?.reasoning, false);
    // Verifier is high-stakes: mid (explicit reasoning=false) and text-only (toolCalling=false) are incompatible -> controlled failure.
    let verifierErr: any = null;
    try { t.platform.providers.resolveForRole('verifier', taskStub(primary.id, 'primary-model')); } catch (err) { verifierErr = err; }
    assert.ok(verifierErr, 'verifier fallback must reject capability-incompatible providers');
    assert.match(String(verifierErr.message), /circuit is open/i);
    assert.match(String(verifierErr.message), /no healthy fallback provider with a compatible model/i);

    // Disabling fallback causes fail-fast 503 instead of selecting another provider; failFast count increments.
    await t.api('PUT', '/api/settings', { providerFallbackEnabled: false });
    const failFastBefore = (await t.api('GET', `/api/providers/${primary.id}/health`)).failFastCount;
    let disabledErr: any = null;
    try { t.platform.providers.resolveForRole('assessment', taskStub(primary.id, 'primary-model')); } catch (err) { disabledErr = err; }
    assert.ok(disabledErr); assert.equal(disabledErr.status, 503); assert.match(disabledErr.message, /fallback is disabled/i);
    const failFastAfter = (await t.api('GET', `/api/providers/${primary.id}/health`)).failFastCount;
    assert.ok(failFastAfter > failFastBefore);
    await t.api('PUT', '/api/settings', { providerFallbackEnabled: true });

    // Reset endpoint closes the circuit and restores primary resolution.
    const reset = await t.api('POST', `/api/providers/${primary.id}/reset-circuit`, {});
    assert.equal(reset.state, 'closed'); assert.equal(reset.consecutiveFailures, 0); assert.equal(reset.lastError, '');
    const afterReset = t.platform.providers.resolveForRole('assessment', taskStub(primary.id, 'primary-model'));
    assert.equal(afterReset.provider.id, primary.id);
    assert.equal(afterReset.fallbackFrom, undefined);

    // Half-open cooldown recovery: after 1s open state becomes half_open and permits a probe; failed probe reopens immediately, success closes.
    t.platform.providers.recordProviderFailure(primary.id, 'outage a');
    t.platform.providers.recordProviderFailure(primary.id, 'outage b');
    const opened = await t.api('GET', `/api/providers/${primary.id}/health`);
    assert.equal(opened.state, 'open');
    await new Promise((r) => setTimeout(r, 1150));
    const half = await t.api('GET', `/api/providers/${primary.id}/health`);
    assert.equal(half.state, 'half_open');
    assert.equal(t.platform.providers.canAttemptProvider(primary.id).allowed, true);
    t.platform.providers.recordProviderFailure(primary.id, 'half-open probe failed');
    const reopened = await t.api('GET', `/api/providers/${primary.id}/health`);
    assert.equal(reopened.state, 'open');
    assert.equal(reopened.consecutiveFailures, 3);
    const openedCount = reopened.circuitOpenCount;
    t.platform.providers.resetProviderCircuit(primary.id);
    t.platform.providers.recordProviderSuccess(primary.id);
    const closed = await t.api('GET', `/api/providers/${primary.id}/health`);
    assert.equal(closed.state, 'closed'); assert.equal(closed.consecutiveFailures, 0); assert.ok(closed.totalSuccesses >= 1);
    assert.equal(closed.circuitOpenCount, openedCount);

    // API secrets are never exposed through provider/health endpoints.
    const providerJson = JSON.stringify(await t.api('GET', '/api/providers'));
    for (const secret of ['primary-secret-key', 'text-secret-key', 'mid-secret-key']) assert.ok(!providerJson.includes(secret));
    assert.ok(!JSON.stringify(await t.api('GET', '/api/providers/health')).includes('secret-key'));
  } finally { await t.close(); }
});

test('0.2.0 provider fallback end-to-end: open primary circuit routes an agent run to a healthy fallback preserving task preference, records fallback telemetry and estimated/free cost basis', { timeout: 120000 }, async () => {
  const lab = createLab(); await lab.start();
  const mock = createMockLlm({ expectedKey: 'mock-secret-key', labUrl: lab.url }); await mock.start();
  const t = await startTestServer();
  try {
    const broken = await t.api('POST', '/api/providers', { name: 'Broken Primary', kind: 'openai-compatible', baseUrl: 'http://127.0.0.1:9/v1', apiKey: 'broken-secret-key', defaultModel: 'broken-model', models: [{ id: 'broken-model', capabilities: { toolCalling: true } }], isDefault: true });
    const healthy = await t.api('POST', '/api/providers', { name: 'Healthy Mock', kind: 'openai-compatible', baseUrl: mock.url, apiKey: 'mock-secret-key', defaultModel: 'mock-prover', models: [{ id: 'mock-prover', capabilities: { toolCalling: true, reasoning: true, structuredJson: true }, pricing: { input: 5, output: 15, cacheRead: 1, cacheWrite: 1 } }] });
    const tested = await t.api('POST', `/api/providers/${healthy.id}/test`, {});
    assert.equal(tested.ok, true, tested.message);
    // Restore explicit priced model after /models refresh (mock /models does not report pricing).
    await t.api('PATCH', `/api/providers/${healthy.id}`, { models: [{ id: 'mock-prover', capabilities: { toolCalling: true, reasoning: true, structuredJson: true }, pricing: { input: 5, output: 15, cacheRead: 1, cacheWrite: 1 } }] });
    await t.api('PUT', '/api/settings', { providerFailureThreshold: 2, providerCooldownSeconds: 30, providerFallbackEnabled: true });

    // Open the primary circuit through the real runtime failure recorder.
    t.platform.providers.recordProviderFailure(broken.id, 'simulated outage one');
    t.platform.providers.recordProviderFailure(broken.id, 'simulated outage two');
    assert.equal((await t.api('GET', `/api/providers/${broken.id}/health`)).state, 'open');

    const project = await t.api('POST', '/api/projects', { name: 'Provider fallback e2e' });
    const task = await t.api('POST', '/api/tasks', { projectId: project.id, title: 'Fallback agent run', targets: [lab.url], scope: [{ type: 'url', value: lab.url }], authorized: true, authorizationNote: 'owned local lab', allowStateChanges: true, maxTurns: 25, providerId: broken.id, model: 'broken-model' });
    await t.api('POST', `/api/tasks/${task.id}/start`, {});
    const done = await waitFor(async () => { const x = await t.api('GET', `/api/tasks/${task.id}`); return ['completed', 'failed', 'canceled', 'stopped'].includes(x.status) ? x : null; }, { timeoutMs: 45000, intervalMs: 150, label: 'fallback task terminal' });
    assert.equal(done.status, 'completed', done.error);
    assert.equal(done.providerId, broken.id, 'task primary provider preference is preserved when fallback is used');
    assert.equal(done.costBasis, 'estimated');
    assert.ok(Number(done.cost) > 0, 'fallback provider pricing produces estimated cost');
    const events = await t.api('GET', `/api/tasks/${task.id}/events?limit=500`);
    assert.ok(events.some((e: any) => e.type === 'provider_fallback' && /Healthy Mock/.test(e.message)), 'fallback use visible in task events');
    const runs = await t.api('GET', `/api/tasks/${task.id}/runs?limit=100`);
    assert.ok(runs.length >= 1);
    assert.ok(runs.some((r: any) => r.providerId === healthy.id && r.model === 'mock-prover' && r.costBasis === 'estimated' && Number(r.cost) > 0));
    assert.ok(runs.some((r: any) => r.metadata?.fallbackFrom?.providerId === broken.id), 'run metadata records fallback origin');
    const healthyHealth = await t.api('GET', `/api/providers/${healthy.id}/health`);
    assert.ok(healthyHealth.totalSuccesses >= 1, 'successful fallback runs record provider health success');
    const brokenHealth = await t.api('GET', `/api/providers/${broken.id}/health`);
    assert.ok(brokenHealth.fallbackCount >= 1); assert.ok(brokenHealth.failFastCount >= 1);
    assert.ok(mock.state.requests.length >= 1);

    // Free-model cost basis preserved through a second run with a free provider.
    const freeProv = await t.api('POST', '/api/providers', { name: 'Free Mock', kind: 'openai-compatible', baseUrl: mock.url, apiKey: 'mock-secret-key', defaultModel: 'mock-prover', models: [{ id: 'mock-prover', free: true, capabilities: { toolCalling: true } }] });
    await t.api('POST', `/api/providers/${freeProv.id}/default`, {});
    const task2 = await t.api('POST', '/api/tasks', { projectId: project.id, title: 'Free model cost basis', targets: [lab.url], scope: [{ type: 'url', value: lab.url }], authorized: true, authorizationNote: 'owned local lab', allowStateChanges: true, maxTurns: 25, providerId: freeProv.id, model: 'mock-prover' });
    await t.api('POST', `/api/tasks/${task2.id}/start`, {});
    const done2 = await waitFor(async () => { const x = await t.api('GET', `/api/tasks/${task2.id}`); return ['completed', 'failed', 'canceled', 'stopped'].includes(x.status) ? x : null; }, { timeoutMs: 45000, intervalMs: 150, label: 'free task terminal' });
    assert.equal(done2.status, 'completed', done2.error);
    assert.equal(done2.costBasis, 'free');
    assert.equal(Number(done2.cost), 0);
    const runs2 = await t.api('GET', `/api/tasks/${task2.id}/runs?limit=100`);
    assert.ok(runs2.length >= 1 && runs2.every((r: any) => r.costBasis === 'free' && Number(r.cost) === 0));

    // Unknown pricing yields unknown cost basis and zero fabricated cost.
    const unknownProv = await t.api('POST', '/api/providers', { name: 'Unknown Price Mock', kind: 'openai-compatible', baseUrl: mock.url, apiKey: 'mock-secret-key', defaultModel: 'mock-prover', models: [{ id: 'mock-prover', capabilities: { toolCalling: true } }] });
    const unknownResolved = t.platform.providers.resolveForRole('assessment', taskStub(unknownProv.id, 'mock-prover'));
    assert.equal(unknownResolved.modelInfo.pricing, undefined);
    assert.notEqual(unknownResolved.modelInfo.free, true);
  } finally { await t.close(); await mock.close(); await lab.close(); }
});
