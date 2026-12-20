// Optional live TokenRouter integration check. Skipped unless TOKENROUTER_API_KEY is set.
// Run: TOKENROUTER_API_KEY=sk-... node --test --test-concurrency=1 dist/tests/tokenrouter-live.test.js
import test from 'node:test';
import assert from 'node:assert/strict';
import { startTestServer } from './helpers/harness.js';

const key = process.env.TOKENROUTER_API_KEY || '';

test('TokenRouter live: store key, test connection, refresh models and run a minimal chat completion', { skip: !key ? 'TOKENROUTER_API_KEY is not set' : false, timeout: 60000 }, async () => {
  const t = await startTestServer();
  try {
    const providers = await t.api('GET', '/api/providers');
    const tr = providers.find((p: any) => p.kind === 'tokenrouter');
    assert.ok(tr);
    assert.equal(tr.baseUrl, 'https://api.tokenrouter.com/v1');
    const updated = await t.api('PATCH', `/api/providers/${tr.id}`, { apiKey: key });
    assert.equal(updated.hasKey, true);
    assert.ok(!JSON.stringify(updated).includes(key));
    const result = await t.api('POST', `/api/providers/${tr.id}/test`, {});
    assert.equal(result.ok, true, result.message);
    assert.ok(result.modelCount > 0, 'live TokenRouter catalogue should return models');
    const fresh = await t.api('GET', `/api/providers/${tr.id}`);
    const model = fresh.models.find((m: any) => m.id === 'anthropic/claude-haiku-4.5') ?? fresh.models[0];
    const res = await fetch('https://api.tokenrouter.com/v1/chat/completions', {
      method: 'POST',
      headers: { 'content-type': 'application/json', authorization: `Bearer ${key}` },
      body: JSON.stringify({ model: model.id, messages: [{ role: 'user', content: 'Reply with exactly: PROOFHOUND_OK' }], max_tokens: 16 }),
      signal: AbortSignal.timeout(45000),
    });
    assert.ok(res.ok, `chat completion HTTP ${res.status}: ${(await res.text()).slice(0, 300)}`);
    const body = (await res.json()) as any;
    assert.ok(body.choices?.[0]?.message, 'expected a chat completion choice');
    assert.ok(!JSON.stringify(body).includes(key), 'provider response must not echo the API key');
  } finally {
    await t.close();
  }
});
