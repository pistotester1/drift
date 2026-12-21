// Optional live TokenRouter integration check. Skipped unless TOKENROUTER_API_KEY is set.
// Run: TOKENROUTER_API_KEY=sk-... node --test --test-concurrency=1 dist/tests/tokenrouter-live.test.js
// The key is never written to files, logs, reports or committed; it is stored encrypted in the test data dir only.
import test from 'node:test';
import assert from 'node:assert/strict';
import { startTestServer } from './helpers/harness.js';

const key = process.env.TOKENROUTER_API_KEY || '';

test('TokenRouter live: store key, test /models, refresh catalogue and run the full model probe (streaming, tools, JSON, thinking, usage)', { skip: !key ? 'TOKENROUTER_API_KEY is not set' : false, timeout: 180000 }, async () => {
  const t = await startTestServer();
  try {
    const providers = await t.api('GET', '/api/providers');
    const tr = providers.find((p: any) => p.kind === 'tokenrouter');
    assert.ok(tr);
    assert.equal(tr.baseUrl, 'https://api.tokenrouter.com/v1');
    const updated = await t.api('PATCH', `/api/providers/${tr.id}`, { apiKey: key });
    assert.equal(updated.hasKey, true);
    assert.ok(!JSON.stringify(updated).includes(key));
    const testRes = await t.request('POST', `/api/providers/${tr.id}/test`, {}, { timeoutMs: 60000 });
    assert.equal(testRes.status, 200, `provider test HTTP ${testRes.status}`);
    const result = testRes.data;
    assert.equal(result.ok, true, result.message);
    assert.ok(result.modelCount > 0, 'live TokenRouter catalogue should return models');
    const fresh = await t.api('GET', `/api/providers/${tr.id}`);
    assert.ok(fresh.models.length > 0);
    // Prefer the configured default; otherwise the first available model (may be a free tier model).
    const model = fresh.models.find((m: any) => m.id === fresh.defaultModel) ?? fresh.models[0];
    assert.ok(model?.id);
    assert.ok(Array.isArray(model.supportedEndpoints) || model.supportedEndpoints === undefined);
    const probeRes = await t.request('POST', `/api/providers/${tr.id}/probe`, { model: model.id, thinking: 'low' }, { timeoutMs: 240000 });
    assert.equal(probeRes.status, 200, `probe HTTP ${probeRes.status}`);
    const probe = probeRes.data;
    assert.equal(probe.ok, true, `probe failed: ${JSON.stringify(probe).slice(0, 1200)}`);
    assert.equal(probe.model, model.id);
    assert.equal(probe.capabilities.chat, true);
    assert.equal(probe.capabilities.streaming, true, 'OpenAI-compatible streaming should produce SSE chunks');
    assert.equal(typeof probe.capabilities.toolCalling, 'boolean');
    assert.equal(typeof probe.capabilities.structuredJson, 'boolean');
    assert.ok(Array.isArray(probe.steps) && probe.steps.length >= 3);
    const chatStep = probe.steps.find((s: any) => s.name === 'chat_streaming');
    assert.ok(chatStep?.latencyMs >= 0);
    assert.ok(chatStep?.attempts >= 1);
    assert.ok(probe.usage && (probe.usage.total_tokens !== undefined || probe.usage.prompt_tokens !== undefined), 'usage should be extracted when the provider reports it');
    assert.ok(!JSON.stringify(probe).includes(key), 'provider probe response must not leak the API key');
    // If tool calling or structured JSON are not supported by the selected free/limited model, record a clear diagnostic
    // in the assertion message rather than claiming full capability.
    if (!probe.capabilities.toolCalling) console.error(`TokenRouter live note: model ${model.id} did not satisfy tool calling in probe`);
    if (!probe.capabilities.structuredJson) console.error(`TokenRouter live note: model ${model.id} did not satisfy response_format=json_object in probe`);
  } finally {
    await t.close();
  }
});
