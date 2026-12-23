import test from 'node:test';
import assert from 'node:assert/strict';
import {
  loadGroundTruthManifest, validateGroundTruthManifest, computeGroundTruthHash, canonicalJson,
  resolveLiveBenchmarkConfig, resolveLiveBenchmarkModel, selectCostConsciousModel, sanitizeLiveArtifact,
  scoreLiveBenchmarkFindings, runLiveBenchmark09, renderLiveBenchmark09Markdown,
} from './helpers/live-benchmark-0_9_0.js';

test('0.9.0 live-LLM benchmark: frozen Juice Shop ground-truth registration, config/model selection/circuit-breaker-routed provider config, statistics/matching metrics, missing-credential NOT EXECUTED honesty and secret redaction', { timeout: 60000 }, async () => {
  // 1) Frozen ground-truth manifest registration/protocol/exclusions/hash.
  const manifest = loadGroundTruthManifest();
  assert.equal(manifest.schema, 'drift.live_benchmark.ground_truth/v1');
  assert.equal(manifest.benchmarkVersion, '0.9.0');
  assert.equal(manifest.frozen, true);
  assert.equal(manifest.manifestId, 'juice-shop-frozen-subset-0.9.0');
  assert.ok(Array.isArray(manifest.includedChallenges) && manifest.includedChallenges.length === 4);
  assert.deepEqual(manifest.includedChallenges.map((c) => c.id).sort(), ['juice-basket-idor', 'juice-metrics-exposed', 'juice-sqli-login', 'juice-xss-search']);
  assert.ok(manifest.excludedChallenges.length >= 10, 'explicit excluded challenges recorded');
  assert.ok(manifest.excludedChallenges.some((c) => /Payment|File Upload|CSRF/i.test(String(c.challengeName))));
  assert.equal(manifest.negativeControls.length, 4);
  assert.equal(String((manifest.protocol as any).fixedTaskPrompt).includes('Report only reproducible'), true);
  assert.equal(manifest.protocol.rounds, 1);
  assert.match((manifest.protocol.fairness as string[]).join(' '), /Freeze|frozen|pre-registered/i);
  assert.match(String(manifest.scoring.falsePositiveRateDefinition), /negativeControls|negative controls/i);
  assert.equal(manifest.manifestHash, computeGroundTruthHash(manifest));
  assert.equal(manifest.manifestHash, '605ed8fe28a314da10323b61a9841419b758b15a464444ac0a8f9dc429b9d729');
  assert.equal(validateGroundTruthManifest(manifest).valid, true);
  assert.equal(validateGroundTruthManifest({ ...manifest, frozen: false }).valid, false, 'unfrozen manifest rejected');
  assert.equal(validateGroundTruthManifest({ ...manifest, includedChallenges: manifest.includedChallenges.slice(0, 2) }).valid, false, 'underspecified subset rejected');
  assert.equal(validateGroundTruthManifest({ ...manifest, manifestHash: 'tampered' }).valid, false, 'hash tampering rejected');
  assert.equal(canonicalJson({ b: 1, a: { d: 2, c: 3 } }), '{"a":{"c":3,"d":2},"b":1}');

  // 2) Configuration resolution and credential handling (env-only, never hardcoded).
  const missing = resolveLiveBenchmarkConfig({ env: {} });
  assert.equal(missing.keyProvided, false);
  assert.equal(missing.keySource, 'none');
  assert.equal(missing.baseUrl, 'https://api.tokenrouter.com/v1');
  assert.equal(missing.providerKind, 'tokenrouter');
  assert.equal(missing.modelExplicit, false);
  assert.equal(missing.rounds, 1);
  const withKey = resolveLiveBenchmarkConfig({ env: { TOKENROUTER_API_KEY: 'fake-secret-key-12345', DRIFT_EVAL_MODEL: 'provider/model-cheap' } });
  assert.equal(withKey.keyProvided, true);
  assert.equal(withKey.keySource, 'TOKENROUTER_API_KEY');
  assert.equal(withKey.model, 'provider/model-cheap');
  assert.equal(withKey.modelExplicit, true);
  const altKey = resolveLiveBenchmarkConfig({ env: { DRIFT_LLM_KEY: 'alt-key-999', DRIFT_LIVE_BASE_URL: 'https://gateway.example.test/v1/' }, model: 'explicit-model', timeoutMs: 1000 });
  assert.equal(altKey.keySource, 'DRIFT_LLM_KEY');
  assert.equal(altKey.baseUrl, 'https://gateway.example.test/v1');
  assert.equal(altKey.providerKind, 'openai-compatible');
  assert.equal(altKey.timeoutMs, 30000, 'timeout clamped to safe minimum');

  // 3) Cost-conscious deterministic model selection (free/tool-compatible first, then lowest price; no credentials needed).
  assert.equal(selectCostConsciousModel([
    { id: 'no-tools-cheap', pricing: { input: 0, output: 0 }, capabilities: { toolCalling: false }, contextWindow: 200000 },
    { id: 'paid-tool', pricing: { input: 2, output: 8 }, capabilities: { toolCalling: true }, contextWindow: 128000 },
    { id: 'free-small', free: true, capabilities: { toolCalling: true }, contextWindow: 32000 },
    { id: 'free-big', pricing: { input: 0, output: 0 }, capabilities: { toolCalling: true }, contextWindow: 128000 },
  ]), 'free-big', 'free + larger context wins deterministically');
  assert.equal(selectCostConsciousModel([
    { id: 'paid-b', pricing: { input: 3, output: 9 }, capabilities: { toolCalling: true }, contextWindow: 200000 },
    { id: 'paid-a', pricing: { input: 1, output: 2 }, capabilities: { toolCalling: true }, contextWindow: 64000 },
  ]), 'paid-a');
  assert.equal(selectCostConsciousModel([{ id: 'no-tools', capabilities: { toolCalling: false } }]), null, 'non-tool model rejected');
  assert.equal(selectCostConsciousModel([]), null);

  let modelFetchCalls = 0;
  const selected = await resolveLiveBenchmarkModel({ ...withKey, model: '', modelExplicit: false }, async () => {
    modelFetchCalls++;
    return new Response(JSON.stringify({ data: [
      { id: 'expensive', pricing: { input: 5, output: 15 }, capabilities: { toolCalling: true }, contextWindow: 128000 },
      { id: 'free-model', free: true, capabilities: { toolCalling: true }, contextWindow: 64000 },
    ] }), { status: 200, headers: { 'content-type': 'application/json' } });
  });
  assert.equal(selected.model, 'free-model');
  assert.equal(selected.selection, 'provider-models-free-cheap');
  assert.equal(modelFetchCalls, 1);
  const explicit = await resolveLiveBenchmarkModel(withKey, async () => { throw new Error('explicit model should not fetch /models'); });
  assert.equal(explicit.model, 'provider/model-cheap');
  assert.equal(explicit.selection, 'explicit');
  const noKeyModel = await resolveLiveBenchmarkModel(missing, async () => { throw new Error('must not fetch without key'); });
  assert.equal(noKeyModel.model, null);
  assert.equal(noKeyModel.selection, 'none');
  const badModels = await resolveLiveBenchmarkModel({ ...withKey, model: '', modelExplicit: false }, async () => new Response('{}', { status: 500 }));
  assert.equal(badModels.model, null);
  assert.equal(badModels.selection, 'provider-models-failed');

  // 4) Deterministic matching/metrics: origin+method+path+category, one-to-one GT dedupe, excluded/negative controls as FP, Wilson CIs.
  const origin = 'http://127.0.0.1:49999';
  const promoted = [
    { id: 'f1', category: 'sqli', endpoint: `${origin}/rest/user/login`, method: 'POST', parameter: 'email', lifecycle: 'promoted' },
    { id: 'f2', category: 'dom_xss', endpoint: `${origin}/search?q=x`, method: 'GET', parameter: 'q', lifecycle: 'promoted' },
    { id: 'f3', category: 'sqli', endpoint: `${origin}/rest/user/login`, method: 'POST', parameter: 'email', lifecycle: 'promoted' }, // duplicate root cause -> FP
    { id: 'f4', category: 'info_disclosure', endpoint: `${origin}/api/Products`, method: 'GET', lifecycle: 'promoted' }, // negative control -> FP
    { id: 'f5', category: 'xss', endpoint: `${origin}/search?q=y`, method: 'POST', lifecycle: 'promoted' }, // wrong method -> FP
    { id: 'f6', category: 'info_disclosure', endpoint: 'http://other.example.test/metrics', method: 'GET', lifecycle: 'promoted' }, // wrong origin -> FP (not TP)
  ];
  const scored = scoreLiveBenchmarkFindings(promoted, manifest, origin);
  assert.equal(scored.truePositives, 2);
  assert.equal(scored.falsePositives, 4);
  assert.equal(scored.falseNegatives, 2, 'basket IDOR + metrics (out-of-origin) missed');
  assert.equal(scored.negativeControlsTotal, 4);
  assert.deepEqual(scored.negativeControlHits, ['neg-public-products']);
  assert.equal(scored.trueNegatives, 3);
  assert.equal(scored.metrics.precision.k, 2);
  assert.equal(scored.metrics.precision.n, 6);
  assert.equal(scored.metrics.precision.rate, 0.3333);
  assert.equal(scored.metrics.recall.k, 2);
  assert.equal(scored.metrics.recall.n, 4);
  assert.equal(scored.metrics.recall.rate, 0.5);
  assert.equal(scored.metrics.falsePositiveRate.k, 4);
  assert.equal(scored.metrics.falsePositiveRate.n, 7, 'FP + TN = 4 + 3');
  assert.equal(scored.metrics.falseNegativeRate.k, 2);
  assert.equal(scored.metrics.falseNegativeRate.n, 4);
  for (const key of ['precision', 'recall', 'falsePositiveRate', 'falseNegativeRate']) {
    const ci = scored.metrics[key].ci95;
    assert.ok(Array.isArray(ci) && ci.length === 2 && ci[0] >= 0 && ci[1] <= 1 && ci[0] <= ci[1], `${key} Wilson CI valid`);
  }
  const allMatched = scoreLiveBenchmarkFindings([
    { id: 'a', category: 'sqli', endpoint: `${origin}/rest/user/login`, method: 'POST', lifecycle: 'promoted' },
    { id: 'b', category: 'xss', endpoint: `${origin}/search?q=x`, method: 'GET', lifecycle: 'promoted' },
    { id: 'c', category: 'bola', endpoint: `${origin}/rest/baskets/2`, method: 'GET', lifecycle: 'promoted' },
    { id: 'd', category: 'info_disclosure', endpoint: `${origin}/metrics`, method: 'GET', lifecycle: 'promoted' },
  ], manifest, origin);
  assert.equal(allMatched.truePositives, 4);
  assert.equal(allMatched.falsePositives, 0);
  assert.equal(allMatched.falseNegatives, 0);
  assert.equal(allMatched.metrics.precision.rate, 1);
  assert.equal(allMatched.metrics.recall.rate, 1);
  assert.equal(allMatched.metrics.falsePositiveRate.rate, 0);
  const empty = scoreLiveBenchmarkFindings([], manifest, origin);
  assert.equal(empty.metrics.precision, null, 'zero promoted findings yields undefined precision as null, not invented');
  assert.equal(empty.metrics.falsePositiveRate.rate, 0, 'no FP and 4 negative-control TN => 0 FPR');
  assert.equal(empty.metrics.falsePositiveRate.n, 4);
  assert.equal(empty.metrics.recall.rate, 0);
  assert.equal(empty.metrics.falseNegativeRate.rate, 1);
  assert.equal(empty.falseNegatives, 4);

  // 5) Missing-credential handling: NOT EXECUTED, zero network/docker calls, null metrics, honest markdown.
  let networkCalls = 0;
  let dockerCalls = 0;
  const notExecuted = await runLiveBenchmark09({
    env: { PATH: process.env.PATH },
    liveModelRequested: true,
    fetchImpl: async () => { networkCalls++; throw new Error('network must not be called without credentials'); },
    dockerStart: async () => { dockerCalls++; return { ok: false, reason: 'must not start docker' }; },
  });
  assert.equal(networkCalls, 0, 'no network calls without credentials');
  assert.equal(dockerCalls, 0, 'no docker launch without credentials');
  assert.equal(notExecuted.executed, false);
  assert.equal(notExecuted.liveModelExecuted, false);
  assert.equal(notExecuted.status, 'NOT EXECUTED — provider credentials unavailable');
  assert.match(notExecuted.reason, /NOT EXECUTED — provider credentials unavailable/);
  assert.equal(notExecuted.config.keyProvided, false);
  assert.equal(notExecuted.config.model, null);
  assert.equal(notExecuted.config.secretsStored, false);
  assert.equal(notExecuted.modelIntelligence.precision, null);
  assert.equal(notExecuted.modelIntelligence.recall, null);
  assert.equal(notExecuted.modelIntelligence.falsePositiveRate, null);
  assert.equal(notExecuted.modelIntelligence.falseNegativeRate, null);
  assert.equal(notExecuted.modelIntelligence.confidenceIntervals.precision, null);
  assert.equal(notExecuted.cost.tokensIn, null);
  assert.equal(notExecuted.cost.tokensOut, null);
  assert.equal(notExecuted.cost.costUsd, null);
  assert.equal(notExecuted.latency.taskDurationMs, null);
  assert.equal(notExecuted.platformCorrectness.executed, false);
  assert.equal(notExecuted.evidenceVerificationPerformance.executed, false);
  assert.equal(notExecuted.deterministicDetectionPerformance.executed, false);
  assert.equal(notExecuted.groundTruth.manifestHash, manifest.manifestHash);
  assert.equal(notExecuted.groundTruth.protocolHashVerified, true);
  assert.match(notExecuted.honestNotice, /NOT EXECUTED|No live-model metrics/i);
  const md = renderLiveBenchmark09Markdown(notExecuted);
  assert.match(md, /NOT EXECUTED — provider credentials unavailable/);
  assert.match(md, /No live-model precision, recall/);
  assert.equal(/costUsd":\s*0/.test(JSON.stringify(notExecuted)), false, 'no fabricated zero cost');

  // --live-model not requested still NOT EXECUTED without claiming credentials issue.
  const notRequested = await runLiveBenchmark09({ env: {}, liveModelRequested: false });
  assert.equal(notRequested.executed, false);
  assert.match(notRequested.status, /NOT EXECUTED — --live-model was not requested/);

  // Key present but container unavailable: honest NOT EXECUTED + secret never persisted/leaked.
  const fakeSecret = 'tok_test_secret_1234567890abcdef';
  const containerUnavailable = await runLiveBenchmark09({
    env: { TOKENROUTER_API_KEY: fakeSecret },
    model: 'provider/model-test',
    liveModelRequested: true,
    dockerStart: async () => ({ ok: false, reason: 'Docker image unavailable for integration test' }),
    fetchImpl: async () => { throw new Error('explicit model should not fetch /models'); },
  });
  assert.equal(containerUnavailable.executed, false);
  assert.match(containerUnavailable.status, /NOT EXECUTED — Docker image unavailable/);
  assert.equal(containerUnavailable.config.keyProvided, true);
  assert.equal(containerUnavailable.config.keySource, 'TOKENROUTER_API_KEY');
  assert.equal(JSON.stringify(containerUnavailable).includes(fakeSecret), false, 'API key never appears in artifact');
  assert.equal(UTF8String(containerUnavailable).includes(fakeSecret), false);
  const redacted = sanitizeLiveArtifact({ apiKey: fakeSecret, nested: { text: `error with ${fakeSecret}`, arr: [fakeSecret] } }, [fakeSecret]) as any;
  assert.equal(JSON.stringify(redacted).includes(fakeSecret), false);
  assert.equal(redacted.apiKey, '[REDACTED]');
  assert.equal(redacted.nested.text, 'error with [REDACTED]');
  assert.equal(redacted.nested.arr[0], '[REDACTED]');
  void renderLiveBenchmark09Markdown(containerUnavailable);
});

function UTF8String(value: unknown): string {
  return Buffer.from(JSON.stringify(value), 'utf8').toString('utf8');
}
