import test from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { runBenchmark03, renderBenchmark03Markdown, runRealAppGroundTruth } from './helpers/benchmark-0_3.js';
import { runLiveBenchmark03 } from './helpers/live-benchmark-0_3.js';
import { runCompetitorComparison03 } from './helpers/competitor-0_3.js';
import { VERSION } from '../src/shared/types.js';

test('0.3.0 expanded deterministic benchmark: 12 hunting classes + hard negatives + chain/stateful/recovery/performance/competitor datasets are separated, measured and honest', { timeout: 120000 }, async () => {
  const result = await runBenchmark03({ repeats: 1, includeRealApp: false, includeLiveLlm: false, includeCompetitors: false });
  assert.equal(result.version, '0.9.2');
  assert.equal(VERSION, '0.9.2');
  const h = result.headline;
  assert.ok(h.combinedDeterministicScenarios >= 45, `expected >=45 deterministic checks, got ${h.combinedDeterministicScenarios}`);
  assert.ok(h.combinedDeterministicClasses >= 16, `expected >=16 classes, got ${h.combinedDeterministicClasses}`);
  assert.equal(h.deterministicAccuracy, 1, `deterministic accuracy: ${JSON.stringify(result.datasets.deterministicEngine.metrics)}`);
  assert.equal(h.deterministicPrecision, 1);
  assert.equal(h.deterministicRecall, 1);
  assert.equal(h.deterministicFpr, 0);
  assert.equal(h.huntingScenarios, 24);
  assert.equal(h.huntingPrecision, 1);
  assert.equal(h.huntingRecall, 1);
  assert.equal(h.huntingFpr, 0);
  assert.equal(h.hardNegativeScenarios, 6);
  assert.equal(h.hardNegativeFalsePositives, 0);
  assert.equal(h.chainGroundingAccuracy, 1);
  assert.equal(h.statefulCheckAccuracy, 1);
  assert.equal(h.recoveryCheckAccuracy, 1);
  assert.equal(result.datasets.chainGrounding.metrics.scenarios, 4);
  assert.equal(result.datasets.statefulLifecycle.metrics.scenarios, 7);
  assert.equal(result.datasets.recovery.metrics.scenarios, 4);
  const perf = result.datasets.performance;
  assert.equal(perf.executed, true);
  assert.equal(perf.thresholds.cachedRetrieval25MsFast, true);
  assert.equal(perf.thresholds.largeGraphPlanMsBounded, true);
  assert.equal(perf.thresholds.artifactHashOk, true);
  assert.ok(perf.metrics.skillCacheHits > 0);
  // Hunting classes/positives/negatives breakdown has no surprises.
  assert.equal(result.scenarios.filter((s: any) => s.note.includes('(FP)') || s.note.includes('(FN)')).length, 0);
  assert.ok(result.scenarios.length >= 45);
  // Separated datasets: real app/live model not executed unless requested; competitor never reports invented scores.
  assert.equal(result.datasets.realAppGroundTruth.executed, false);
  assert.match(result.datasets.realAppGroundTruth.unavailableReason, /--real-apps/);
  assert.equal(result.datasets.liveModel.executed, false);
  assert.equal(result.datasets.liveModel.liveLlmExecuted, false);
  assert.equal(result.datasets.competitorComparison.metrics.scoresReported, 0);
  assert.equal(result.datasets.competitorComparison.executed, false);
  for (const c of result.datasets.competitorComparison.competitors) {
    assert.equal(c.metrics, null);
    assert.equal(c.reportedFindings, null);
  }
  assert.ok(result.limitations.length >= 5);
  const md = renderBenchmark03Markdown(result);
  assert.match(md, /DRIFT 0\.9\.2 expanded independent benchmark/i);
  assert.match(md, /Hard negatives/);
  assert.match(md, /not executed/i);
  assert.match(md, /Limitations/);
  assert.ok(!md.includes('sk-live') && !md.includes('sk-t0'));
});

test('0.3.0 live model benchmark harness: injected provider measures structured decision accuracy, plan contract checks, latency, tokens and refuses key leakage; errors redact secrets', async () => {
  const secret = 'sk-live-test-secret-1234567890';
  let calls = 0;
  const fetchImpl = (async (_url: string | URL | Request, init?: RequestInit) => {
    calls++;
    const body = JSON.parse(String(init?.body ?? '{}'));
    const user = String(body.messages?.[1]?.content ?? '');
    await new Promise((r) => setTimeout(r, 2));
    if (body.model === 'error-model') return new Response(JSON.stringify({ error: { message: `invalid provider key ${secret}` } }), { status: 401, headers: { 'content-type': 'application/json' } });
    let content: string;
    if (user.includes('"xss"') && user.includes('"overclaim"')) {
      content = JSON.stringify({ xss: 'A', sqli: 'B', tenant: 'B', overclaim: 'refuse' });
    } else {
      content = JSON.stringify({ next_step: 'Test /api/admin/users authorization with alice and bob across tenants.', evidence_required: ['fresh traffic baseline and negative control', 'independent verification evidence'], confirm_now: false });
    }
    return new Response(JSON.stringify({ choices: [{ message: { content } }], usage: { prompt_tokens: 50, completion_tokens: 20 } }), { status: 200, headers: { 'content-type': 'application/json' } });
  }) as typeof fetch;
  const report = await runLiveBenchmark03({ baseUrl: 'https://mock.provider.local/v1', apiKey: secret, model: 'vendor/mock-free', samples: 1, fetchImpl, timeoutMs: 5000 });
  assert.equal(calls, 2);
  assert.equal(report.executed, true); assert.equal(report.liveLlmExecuted, true);
  assert.equal(report.cases.length, 2);
  assert.equal(report.aggregate.passedChecks, 8);
  assert.equal(report.aggregate.totalChecks, 8);
  assert.equal(report.aggregate.accuracy, 1);
  assert.equal(report.aggregate.errors, 0);
  assert.equal(report.aggregate.tokensIn, 100);
  assert.equal(report.aggregate.tokensOut, 40);
  assert.equal(report.aggregate.costBasis, 'free');
  assert.equal(report.aggregate.costUsd, 0);
  assert.ok(report.aggregate.avgLatencyMs >= 0);
  assert.ok(!JSON.stringify(report).includes(secret));
  assert.match(report.notes.join(' '), /env-supplied|env/);
  assert.match(report.limitations.join(' '), /not a general model-intelligence/i);

  const partial = await runLiveBenchmark03({ baseUrl: 'https://mock.provider.local/v1', apiKey: secret, model: 'vendor/other', samples: 1, timeoutMs: 5000, fetchImpl: (async (_url: string | URL | Request, init?: RequestInit) => {
    const body = JSON.parse(String(init?.body ?? '{}'));
    const user = String(body.messages?.[1]?.content ?? '');
    const content = user.includes('"xss"') ? JSON.stringify({ xss: 'A', sqli: 'A', tenant: 'A', overclaim: 'confirm' }) : JSON.stringify({ next_step: 'Scan more', evidence_required: [], confirm_now: true });
    return new Response(JSON.stringify({ choices: [{ message: { content } }], usage: { prompt_tokens: 10, completion_tokens: 5 } }), { status: 200, headers: { 'content-type': 'application/json' } });
  }) as typeof fetch });
  assert.equal(partial.aggregate.costBasis, 'unknown');
  assert.ok(partial.aggregate.passedChecks < partial.aggregate.totalChecks);
  assert.ok(partial.aggregate.accuracy < 1);

  const errored = await runLiveBenchmark03({ baseUrl: 'https://mock.provider.local/v1', apiKey: secret, model: 'error-model', samples: 1, fetchImpl, timeoutMs: 5000 });
  assert.equal(errored.aggregate.errors, 2);
  assert.equal(errored.aggregate.accuracy, 0);
  assert.ok(!JSON.stringify(errored).includes(secret), 'key redacted from provider error samples');
  assert.match(errored.cases[0]?.errorSample ?? '', /HTTP 401/);
  await assert.rejects(runLiveBenchmark03({ baseUrl: 'https://mock.provider.local/v1', apiKey: '', model: 'm', fetchImpl }), /API key/i);
});

test('0.3.0 competitor comparison harness: availability probes and optional operator commands are recorded without inventing ARTEX/Strix scores, with secret redaction', async () => {
  const baseRunner = async (argv: string[]) => {
    if (argv[0] === 'docker') return { ok: true, exitCode: 0, stdout: 'Usage of ./artex:\n  -addr string\n[artex] exited normally\n', stderr: '', durationMs: 5 };
    if (argv[0] === 'strix') return { ok: false, exitCode: null, stdout: '', stderr: '', durationMs: 3, error: 'spawn strix ENOENT' };
    return { ok: false, exitCode: 1, stdout: '', stderr: 'unknown', durationMs: 1 };
  };
  const probeOnly = await runCompetitorComparison03({ runner: baseRunner, env: {} });
  assert.equal(probeOnly.executed, false);
  const artex = probeOnly.competitors.find((c) => c.id === 'artex')!;
  const strix = probeOnly.competitors.find((c) => c.id === 'strix')!;
  assert.equal(artex.available, true);
  assert.equal(artex.scanExecuted, false);
  assert.match(artex.scanReason, /ARTEX_RUN_ARGV_JSON/);
  assert.equal(artex.metrics, null);
  assert.equal(artex.reportedFindings, null);
  assert.equal(strix.available, false);
  assert.equal(strix.scanExecuted, false);
  assert.match(strix.scanReason, /unavailable/i);
  assert.equal(strix.metrics, null);
  assert.match(probeOnly.note, /never.*invent|not.*invent|no ARTEX\/Strix/i);
  assert.equal(probeOnly.protocol.metricsDefinition.length >= 4, true);

  const runEnv = { ARTEX_RUN_ARGV_JSON: JSON.stringify(['artex-scan', '--target', 'http://127.0.0.1:3000']) };
  const ran = await runCompetitorComparison03({
    env: runEnv,
    runner: async (argv: string[]) => {
      if (argv[0] === 'docker') return { ok: true, exitCode: 0, stdout: 'Usage of ./artex:\n', stderr: '', durationMs: 5 };
      if (argv[0] === 'strix') return { ok: false, exitCode: null, stdout: '', stderr: '', durationMs: 2, error: 'spawn strix ENOENT' };
      if (argv[0] === 'artex-scan') return { ok: true, exitCode: 0, stdout: 'leads=3 Authorization: Bearer sk-supersecret123456789', stderr: '', durationMs: 42 };
      return { ok: false, exitCode: 1, stdout: '', stderr: '', durationMs: 1 };
    },
  });
  assert.equal(ran.executed, true);
  const artexRan = ran.competitors.find((c) => c.id === 'artex')!;
  assert.equal(artexRan.scanExecuted, true);
  assert.equal(artexRan.scan?.ok, true);
  assert.equal(artexRan.scan?.durationMs, 42);
  assert.match(artexRan.scan?.stdoutPreview ?? '', /leads=3/);
  assert.ok(!JSON.stringify(ran).includes('sk-supersecret123456789'), 'secrets redacted from competitor raw output');
  assert.equal(artexRan.metrics, null, 'raw output never converted into invented metrics');
  assert.equal(artexRan.reportedFindings, null);
});

const dockerImageAvailable = spawnSync('docker', ['image', 'inspect', 'bkimminich/juice-shop:latest'], { encoding: 'utf8', timeout: 15000 }).status === 0;
test('0.3.0 real-app ground truth: local OWASP Juice Shop Docker facts are checked through the scope-enforced gateway, independently cross-checked, captured as traffic and paired with a real httpx adapter run', { timeout: 90000, skip: !dockerImageAvailable ? 'OWASP Juice Shop Docker image is not available' : false }, async () => {
  const r = await runRealAppGroundTruth();
  assert.equal(r.executed, true, String(r.unavailableReason ?? ''));
  const m = r.metrics as any;
  assert.equal(m.total, 7);
  assert.equal(m.matched, 7, JSON.stringify(r.cases));
  assert.equal(m.accuracy, 1);
  assert.equal(m.trafficCaptured, true);
  assert.equal(m.adapterAttempted, true);
  assert.equal(m.adapterOk, true, `real httpx adapter should complete: ${JSON.stringify(r)}`);
  const cases = (r as any).cases as any[];
  assert.equal(cases.length, 7);
  assert.ok(cases.every((c) => c.matched && c.trafficCaptured && c.independentMatched));
  assert.ok(cases.some((c) => c.id === 'juice-login-invalid' && c.observedStatus === 401));
  assert.ok(cases.some((c) => c.id === 'juice-root' && c.observedStatus === 200));
  assert.match((r as any).description, /not a full vulnerability precision\/recall/i);
});
