import test from 'node:test';
import assert from 'node:assert/strict';
import { runBenchmarkV5 } from './helpers/benchmark-v5.js';

test('v5 benchmark: expanded deterministic + blind held-out + v5 assurance + autonomous mock pipeline + honest real-app/live/competitor status', { timeout: 300000 }, async () => {
  const result = await runBenchmarkV5({ repeats: 1, includeScripted: true, includeRealApps: true }) as any;
  assert.equal(result.version, '0.3.1');
  const dev = result.datasets.deterministicV5.metrics;
  assert.equal(dev.scenarios, 12);
  assert.equal(dev.fp, 0, JSON.stringify(dev.errors));
  assert.equal(dev.fn, 0, JSON.stringify(dev.errors));
  assert.equal(dev.tp, 6); assert.equal(dev.tn, 6);
  assert.equal(dev.precision, 1); assert.equal(dev.recall, 1); assert.equal(dev.fpr, 0);
  assert.equal(dev.confidenceIntervals.precision.ci95.length, 2);
  const blind = result.datasets.blindHeldout.metrics;
  assert.equal(blind.scenarios, 24);
  assert.equal(blind.classes, 12);
  assert.equal(blind.fp, 0, JSON.stringify(blind.errors));
  assert.equal(blind.fn, 0, JSON.stringify(blind.errors));
  assert.equal(blind.tp, 12); assert.equal(blind.tn, 12);
  assert.equal(blind.precision, 1); assert.equal(blind.recall, 1);
  assert.equal(blind.confidenceIntervals.recall.ci95.length, 2);
  const a = result.datasets.v5Assurance;
  assert.equal(a.executed, true);
  assert.equal(a.mandatoryValidatorTriage.noPlanRejected, true);
  assert.equal(a.mandatoryValidatorTriage.proceedAccepted, true);
  assert.equal(a.mandatoryValidatorTriage.triageRecorded, true);
  assert.equal(a.mandatoryValidatorTriage.needsEvidenceRecorded, true);
  assert.equal(a.mandatoryValidatorTriage.gateRequiresProceed, true);
  assert.equal(a.deterministicEvidenceGate.encodedXssRejectedDeterministically, true);
  assert.equal(a.deterministicEvidenceGate.freshVerifierProvenancePassed, true);
  assert.equal(a.deterministicEvidenceGate.reusedAssessmentEvidenceRejected, true);
  assert.ok(a.falsePositiveIntelligence.encodedReflectionCount >= 1);
  assert.equal(a.falsePositiveIntelligence.lessonsNonEmpty, true);
  assert.equal(a.playbookRetrieval.ok, true);
  assert.equal(a.demonstratedOnlySeverityUpgrade.hypotheticalRejected, true);
  assert.equal(a.demonstratedOnlySeverityUpgrade.demonstratedApplied, true);
  assert.equal(a.demonstratedOnlySeverityUpgrade.resultingSeverity, 'high');
  const p = result.datasets.v5AutonomousPipeline;
  assert.equal(p.executed, true);
  assert.equal(p.status, 'completed', JSON.stringify(p));
  assert.ok(p.metrics.plannerCycles >= 1, 'planner cycles recorded');
  assert.ok(p.metrics.mandatoryValidatorPrompts >= 1, 'mandatory validator prompt recorded');
  assert.ok(p.metrics.triageProceedEvents >= 1 && p.metrics.findingsWithTriageProceed >= 1);
  assert.ok(p.metrics.playbookLoads >= 1 && p.metrics.uniquePlaybooksLoaded >= 1);
  assert.ok(p.metrics.promptEvaluationAverage > 50 && p.metrics.promptEvaluationByRole >= 3);
  assert.ok(p.metrics.promptVersionsRecorded >= 5);
  // Honest statuses
  assert.equal(result.headline.liveLlmExecuted, false);
  assert.equal(result.datasets.liveLlm.executed, false);
  assert.match(result.datasets.liveLlm.unavailableReason, /TOKENROUTER_API_KEY|not run|No live/i);
  assert.equal(result.datasets.competitorComparison.executed, false);
  assert.match(result.datasets.competitorComparison.unavailableReason, /no competitor|not.*fabricat|fresh/i);
  assert.ok(result.limitations.length >= 6);
  // Real app is either executed (Docker + image available) or honestly reported unavailable.
  const ra = result.datasets.realApps;
  if (ra.executed) {
    assert.equal(ra.app, 'OWASP Juice Shop (bkimminich/juice-shop:latest)');
    assert.ok(ra.metrics.toolsSucceeded >= 8, JSON.stringify(ra));
    assert.ok(ra.metrics.trafficCaptured >= 1);
    assert.ok(ra.adapters.some((x: any) => x.tool === 'httpx' && x.ok));
    assert.ok(ra.adapters.some((x: any) => x.tool === 'nuclei' && x.ok));
  } else {
    assert.ok(ra.unavailableReason, 'real app status must be explicit');
  }
});
