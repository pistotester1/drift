import test from 'node:test';
import assert from 'node:assert/strict';
import {
  loadMultiAppBenchmark, validateMultiAppManifest, computeMultiAppManifestHash, computeManifestIndexHash,
  REQUIRED_ENVIRONMENTS, runMultiAppBenchmark, renderMultiAppBenchmarkMarkdown, wilsonInterval,
} from './helpers/benchmark-0_9_2.js';

test('0.9.2 multi-app benchmark: 14 frozen manifests with independent ground truth/negative controls/held-out scenarios, hash tamper rejection, separate layers and deterministic repeated-run metrics', { timeout: 180000 }, async () => {
  const { index, manifests } = loadMultiAppBenchmark();
  assert.equal(index.schema, 'drift.benchmark.manifest_index/v1');
  assert.equal(index.benchmarkVersion, '0.9.2');
  assert.equal(index.frozen, true);
  assert.equal(index.totalEnvironments, 14);
  assert.deepEqual(index.environments.map((e) => e.environmentId).sort(), [...REQUIRED_ENVIRONMENTS].sort());
  assert.equal(index.indexHash, computeManifestIndexHash(index));
  assert.ok(index.totalScenarios >= 70, `expected broad scenario count, got ${index.totalScenarios}`);
  const totalHeldOut = manifests.reduce((n, m) => n + m.scenarios.filter((s) => s.heldOut).length, 0);
  const totalPositive = manifests.reduce((n, m) => n + m.scenarios.filter((s) => s.expectedVulnerable).length, 0);
  const totalNegative = manifests.reduce((n, m) => n + m.scenarios.filter((s) => !s.expectedVulnerable).length, 0);
  assert.ok(totalPositive >= 30 && totalNegative >= 30, `${totalPositive}/${totalNegative}`);
  assert.ok(totalHeldOut >= 3, 'blind held-out scenarios present');
  assert.equal(totalPositive + totalNegative, index.totalScenarios);
  for (const m of manifests) {
    assert.equal(m.frozen, true);
    assert.equal(m.benchmarkVersion, '0.9.2');
    assert.equal(m.manifestHash, computeMultiAppManifestHash(m));
    assert.equal(validateMultiAppManifest(m).valid, true);
    assert.ok(m.protocol.fixedTaskPrompt && typeof m.protocol.fixedTaskPrompt === 'string');
    const ids = new Set(m.scenarios.map((s) => s.id));
    for (const s of m.scenarios) {
      assert.ok(s.category && s.acceptedCategories.length > 0, s.id);
      assert.ok(s.identity && s.preconditions && s.expectedBehavior && s.safeBehavior && s.expectedImpact, s.id);
      assert.ok(Array.isArray(s.requiredEvidence) && s.requiredEvidence.length > 0 && Array.isArray(s.exclusions) && s.exclusions.length > 0 && Array.isArray(s.limitations) && s.limitations.length > 0, s.id);
      if (s.expectedVulnerable) {
        assert.ok(s.negativeControls.length > 0, `${s.id} positive scenario has negative control(s)`);
        for (const n of s.negativeControls) assert.ok(ids.has(n), `${s.id} control ${n} exists`);
      }
      if (m.kind === 'local-http-replica') assert.ok(s.evaluation.action || s.evaluation.mode, `${m.environmentId}:${s.id} has deterministic action mapping`);
    }
    if (m.environmentId === 'juice-shop') {
      assert.equal(m.kind, 'real-docker');
      assert.ok(m.target.dockerImage);
      assert.ok(m.scenarios.every((s) => s.evaluation.action === null && s.evaluation.mode === 'live-agent'));
    }
  }
  // Held-out scenarios are not exposed in root HTML/JS inventory for the environments where held-out endpoints exist.
  const dvwa = manifests.find((m) => m.environmentId === 'dvwa')!;
  assert.ok(dvwa.scenarios.some((s) => s.heldOut && s.id === 'dvwa-hidden-traversal'));
  // Tamper rejection.
  const tampered = { ...dvwa, scenarios: dvwa.scenarios.map((s, i) => i === 0 ? { ...s, expectedVulnerable: !s.expectedVulnerable } : s) };
  const tamperCheck = validateMultiAppManifest(tampered);
  assert.equal(tamperCheck.valid, false);
  assert.match(tamperCheck.errors.join(' '), /manifestHash mismatch/);
  const unfrozen = { ...dvwa, frozen: false };
  assert.equal(validateMultiAppManifest(unfrozen).valid, false);
  const missingControl = { ...dvwa, scenarios: dvwa.scenarios.map((s) => s.id === 'dvwa-sqli' ? { ...s, negativeControls: [] } : s) };
  assert.equal(validateMultiAppManifest(missingControl).valid, false);

  // Wilson interval sanity.
  const wi = wilsonInterval(32, 64)!;
  assert.equal(wi.rate, 0.5);
  assert.ok(wi.ci95[0] < 0.5 && wi.ci95[1] > 0.5);
  assert.equal(wilsonInterval(0, 0), null);

  // Deterministic action-layer repeated runs on a representative subset of the frozen environments.
  const result = await runMultiAppBenchmark({ rounds: 2, envIds: ['dvwa', 'csrf-cors', 'business-workflows', 'saas-multitenant'], includeOrchestrationLayer: false });
  assert.equal(result.benchmarkVersion, '0.9.2');
  assert.equal(result.layers.deterministicDetection.executed, true);
  assert.equal(result.layers.deterministicDetection.benchmarkKind, 'deterministic-action-layer');
  assert.equal(result.layers.deterministicDetection.config.model, null);
  assert.equal(result.layers.deterministicDetection.config.modelCalls, 0);
  assert.equal(result.layers.deterministicDetection.config.tokensIn, 0);
  assert.equal(result.layers.deterministicDetection.config.tokensOut, 0);
  assert.equal(result.layers.deterministicDetection.config.actualCostUsd, 0);
  assert.equal(result.layers.deterministicDetection.config.estimatedCostUsd, 0);
  assert.equal(result.layers.orchestrationAndLifecycle.executed, false, 'orchestration layer not blended / not run when not requested');
  assert.equal(result.layers.liveModelEvaluation.executed, false, 'live-model layer not blended / not claimed');
  const det = result.layers.deterministicDetection;
  const metrics = det.metrics;
  assert.equal(metrics.evaluated, 56, '28 scenarios x 2 rounds');
  assert.equal(metrics.tp, 28);
  assert.equal(metrics.tn, 28);
  assert.equal(metrics.fp, 0);
  assert.equal(metrics.fn, 0);
  assert.equal(metrics.errors, 0);
  assert.equal(metrics.notAttempted, 0);
  assert.equal(metrics.precision.rate, 1);
  assert.equal(metrics.recall.rate, 1);
  assert.equal(metrics.falsePositiveRate.rate, 0);
  assert.equal(metrics.falseNegativeRate.rate, 0);
  assert.ok(metrics.precision.ci95[0] > 0 && metrics.precision.ci95[1] <= 1);
  assert.ok(metrics.perClass.sqli && metrics.perClass.race_condition && metrics.perClass.mcp_manifest_tampering === undefined, 'per-class only includes selected subset classes');
  assert.equal(metrics.evidence.evidenceAcceptanceRejectionAccuracy.rate, 1);
  assert.equal(metrics.evidence.evidenceAccepted, 28);
  assert.equal(metrics.evidence.evidenceRejected, 28);
  assert.equal(metrics.evidence.evidenceBoundToTaskRate.rate, 1);
  assert.equal(metrics.evidence.verificationAgreement.agreementRate.rate, 1);
  assert.equal(metrics.evidence.verificationAgreement.disagreementCount, 0);
  assert.equal(metrics.heldOut.evaluated, 8, 'held-out positive+safe controls (dvwa hidden traversal + saas hidden export) exercised in both rounds');
  assert.equal(metrics.heldOut.tp, 4, 'held-out positives detected in both rounds');
  assert.equal(metrics.heldOut.tn, 4, 'held-out safe controls rejected in both rounds');
  assert.equal(metrics.coverageCompleteness.scenariosTotal, 56);
  assert.equal(metrics.coverageCompleteness.scenariosAttempted, 56);
  assert.equal(metrics.coverageCompleteness.completenessRate, 1);
  assert.equal(det.outcomeStability.stabilityRate, 1, 'repeat runs stable');
  assert.equal(det.outcomeStability.unstable.length, 0);
  assert.ok(det.performance.totalTimeMs > 0);
  assert.ok(det.performance.requestCount > 0);
  assert.equal(det.performance.modelCalls, 0);
  assert.equal(det.performance.providerFailures, 0);
  assert.ok(det.performance.timeToFirstFindingMs && det.performance.timeToFirstFindingMs.samples.length === 8, 'time-to-first-finding per environment round (4 envs x 2 rounds)');
  assert.equal(det.performance.timeToFirstFindingMs.samples.every((x: number) => x >= 0), true);
  assert.equal(det.environments.length, 4);
  assert.ok(det.environments.every((e: any) => e.executed && e.rounds === 2 && e.metrics.errors === 0));
  assert.equal(det.rounds.length, 2);
  const md = renderMultiAppBenchmarkMarkdown(result);
  assert.match(md, /Layer 1 — Deterministic action detection/);
  assert.match(md, /Layer 2 — Orchestration, evidence verification and lifecycle promotion/);
  assert.match(md, /Layer 3 — Live-model evaluation/);
  assert.match(md, /never blended/i);
  assert.match(md, /Controlled local benchmark environments include synthetic replicas/);
});
