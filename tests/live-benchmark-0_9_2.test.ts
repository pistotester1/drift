import test from 'node:test';
import assert from 'node:assert/strict';
import {
  resolveLiveConfig092, parseModelAction, extractFirstJsonObject, callChatModel, runLiveBenchmark092, renderLiveBenchmark092Markdown,
} from './helpers/live-benchmark-0_9_2.js';

test('0.9.2 live-model harness: env-only config, multi-model selection, action parsing, retry/timeout/failure classification, budget and missing-credential honesty', { timeout: 120000 }, async () => {
  // 1) Config resolution: credentials only from env, multi-model explicit selection, bounded budgets.
  const missing = resolveLiveConfig092({ env: {} });
  assert.equal(missing.keyProvided, false);
  assert.equal(missing.keySource, 'none');
  assert.equal(missing.models.length, 0);
  assert.equal(missing.autoSelect, true);
  assert.equal(missing.maxModelCalls, 8);
  assert.equal(missing.target, 'juice-shop');
  const multi = resolveLiveConfig092({ env: { TOKENROUTER_API_KEY: 'sk-test-secret-123456', DRIFT_EVAL_MODELS: 'model-a,model-b', DRIFT_LIVE_MAX_CALLS: '3', DRIFT_LIVE_MAX_WALL_MS: '99999999', DRIFT_LIVE_RETRIES: '1', DRIFT_LIVE_MAX_TOKENS: '5000', DRIFT_LIVE_TARGET: 'multi-app', DRIFT_LIVE_ENV: 'dvwa' } });
  assert.equal(multi.keyProvided, true);
  assert.equal(multi.keySource, 'TOKENROUTER_API_KEY');
  assert.deepEqual(multi.models, ['model-a', 'model-b']);
  assert.equal(multi.modelsExplicit, true);
  assert.equal(multi.autoSelect, false);
  assert.equal(multi.maxModelCalls, 3);
  assert.equal(multi.maxWallMs, 3_600_000, 'wall budget clamped to maximum');
  assert.equal(multi.retries, 1);
  assert.equal(multi.maxTokensBudget, 5000);
  assert.equal(multi.target, 'multi-app');
  assert.equal(multi.envId, 'dvwa');
  assert.equal(resolveLiveConfig092({ env: {}, target: 'multi-app', envId: 'waf-protected' }).envId, 'waf-protected');

  // 2) Action JSON extraction/validation (including markdown fences/prose and unsafe/unknown tool rejection).
  assert.deepEqual(extractFirstJsonObject('prefix {"tool":"drift_finish","args":{}} suffix'), { tool: 'drift_finish', args: {} });
  assert.equal(extractFirstJsonObject('no json here'), null);
  assert.deepEqual(parseModelAction('```json\n{"tool":"drift_test","args":{"action":"sqli_scan","url":"http://127.0.0.1:1/x","parameter":"id"}}\n```'), { ok: true, tool: 'drift_test', args: { action: 'sqli_scan', url: 'http://127.0.0.1:1/x', parameter: 'id' } });
  assert.deepEqual(parseModelAction('{"tool":"GET","url":"http://127.0.0.1:1/"}'), { ok: true, tool: 'drift_http', args: { method: 'GET', url: 'http://127.0.0.1:1/', headers: undefined, body: undefined } });
  assert.equal(parseModelAction('{"tool":"shell","args":{"cmd":"id"}}').ok, false, 'non-allowlisted tool rejected');
  assert.equal(parseModelAction('{"tool":"drift_test","args":[]}').ok, false, 'non-object args rejected');
  assert.equal(parseModelAction('{"args":{"url":"x"}}').ok, false, 'missing tool rejected');

  // 3) Chat retry classification and timeout handling with injected deterministic fetch (unit mechanics only, not a live result).
  let attempts = 0;
  const retryRes = await callChatModel({
    baseUrl: 'https://provider.invalid/v1', apiKey: 'secret-key-abcdef', model: 'fake/model', messages: [{ role: 'user', content: 'hi' }], maxOutputTokens: 32, timeoutMs: 5000, retries: 2,
    fetchImpl: async () => {
      attempts++;
      if (attempts === 1) return new Response('overloaded', { status: 503 });
      return new Response(JSON.stringify({ choices: [{ message: { content: '{"tool":"drift_finish","args":{}}', reasoning_content: 'thinking' } }], usage: { prompt_tokens: 10, completion_tokens: 5, total_tokens: 15 } }), { status: 200, headers: { 'content-type': 'application/json' } });
    },
  });
  assert.equal(retryRes.ok, true);
  assert.equal(attempts, 2);
  assert.equal(retryRes.retries, 1);
  assert.equal(retryRes.usage.totalTokens, 15);
  assert.equal(retryRes.reasoningChars, 'thinking'.length);
  const authFail = await callChatModel({
    baseUrl: 'https://provider.invalid/v1', apiKey: 'secret-key-abcdef', model: 'fake/model', messages: [], maxOutputTokens: 32, timeoutMs: 5000, retries: 2,
    fetchImpl: async () => new Response('unauthorized', { status: 401 }),
  });
  assert.equal(authFail.ok, false);
  assert.equal(authFail.failureClass, 'auth_error');
  assert.equal(authFail.attempts, 1, 'auth errors are not retried');
  const timeoutFail = await callChatModel({
    baseUrl: 'https://provider.invalid/v1', apiKey: 'secret-key-abcdef', model: 'fake/model', messages: [], maxOutputTokens: 32, timeoutMs: 5000, retries: 0,
    fetchImpl: async () => { const e = new Error('timed out'); e.name = 'TimeoutError'; throw e; },
  });
  assert.equal(timeoutFail.ok, false);
  assert.equal(timeoutFail.failureClass, 'timeout');

  // 4) Missing credentials / not requested: NOT EXECUTED with zero fetch/docker calls, null metrics, redaction.
  let networkCalls = 0; let dockerCalls = 0;
  const notExecuted = await runLiveBenchmark092({
    env: { PATH: process.env.PATH }, liveModelRequested: true,
    fetchImpl: async () => { networkCalls++; throw new Error('must not call network without credentials'); },
    dockerStart: async () => { dockerCalls++; return { ok: false, reason: 'must not start docker' }; },
  });
  assert.equal(networkCalls, 0);
  assert.equal(dockerCalls, 0);
  assert.equal(notExecuted.executed, false);
  assert.equal(notExecuted.status, 'NOT EXECUTED — provider credentials unavailable');
  assert.equal(notExecuted.modelIntelligence, null);
  assert.equal(notExecuted.telemetry.promptTokens, null);
  assert.equal(notExecuted.cost.actualCostUsd, null);
  assert.equal(notExecuted.cost.estimatedCostUsd, null);
  assert.match(renderLiveBenchmark092Markdown(notExecuted), /NOT EXECUTED/);
  const notRequested = await runLiveBenchmark092({ env: { TOKENROUTER_API_KEY: 'sk-fake-secret-xyz' }, liveModelRequested: false, fetchImpl: async () => { networkCalls++; return new Response('{}'); } });
  assert.equal(notRequested.executed, false);
  assert.match(notRequested.status, /NOT EXECUTED — live model execution was not requested/);
  assert.equal(networkCalls, 0);
  assert.equal(JSON.stringify(notRequested).includes('sk-fake-secret-xyz'), false, 'secret never appears in artifact');

  // 5) Key present but target unavailable: honest NOT EXECUTED, secret redacted, zero fabricated metrics.
  const fakeKey = 'sk-live-secret-abcdef0123456789';
  const targetUnavailable = await runLiveBenchmark092({
    env: { TOKENROUTER_API_KEY: fakeKey }, models: ['fake/model'], liveModelRequested: true,
    fetchImpl: async () => new Response(JSON.stringify({ data: [{ id: 'fake/model', free: true, capabilities: { toolCalling: false } }] }), { status: 200, headers: { 'content-type': 'application/json' } }),
    dockerStart: async () => ({ ok: false, reason: 'Docker image unavailable for test' }),
  });
  assert.equal(targetUnavailable.executed, false);
  assert.equal(targetUnavailable.status, 'NOT EXECUTED — target unavailable: Docker image unavailable for test');
  assert.equal(targetUnavailable.groundTruth.includedChallenges, 4);
  assert.equal(JSON.stringify(targetUnavailable).includes(fakeKey), false, 'API key never persisted in artifact');
  assert.equal(JSON.stringify(targetUnavailable.cost).includes(fakeKey), false);
  assert.equal(targetUnavailable.cost.estimatedCostUsd, null);
});
