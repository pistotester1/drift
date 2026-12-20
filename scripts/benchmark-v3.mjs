#!/usr/bin/env node
// Reproducible DRIFT v3 benchmark runner.
// Usage: npm run build:server && node scripts/benchmark-v3.mjs [--repeats 3] [--out docs/BENCHMARK_V3.json] [--no-mock-agent]
import fs from 'node:fs';
import path from 'node:path';
import { runBenchmarkV3 } from '../dist/tests/helpers/benchmark-runner.js';

function arg(name, fallback) {
  const i = process.argv.indexOf(name);
  return i >= 0 && process.argv[i + 1] ? process.argv[i + 1] : fallback;
}
const repeats = Math.max(1, Math.min(5, Number(arg('--repeats', '3')) || 3));
const includeMockAgent = !process.argv.includes('--no-mock-agent');
const out = arg('--out', '');
const started = Date.now();
const result = await runBenchmarkV3({ repeats, includeMockAgent });
if (out) {
  const target = path.resolve(out);
  fs.mkdirSync(path.dirname(target), { recursive: true });
  fs.writeFileSync(target, JSON.stringify(result, null, 2) + '\n');
}
const d = result.discovery.primary;
console.log(`DRIFT v${result.version} benchmark — ${result.benchmarkScenarios} scenarios × ${repeats} repeats (${Math.round((Date.now() - started) / 1000)}s)`);
console.log(`Discovery: precision=${d.precision} recall=${d.recall} FPR=${d.fpr} FNR=${d.fnr} accuracy=${d.accuracy} (TP=${d.tp} FP=${d.fp} TN=${d.tn} FN=${d.fn})`);
console.log(`Verification: confirmed=${result.verification.confirmed}/${result.verification.verifierAttempts} rate=${result.verification.verificationRate} freshEvidence=${result.verification.freshEvidenceRate} decoyFalsified=${result.verification.decoyFalsified}/${result.verification.decoyFindings}`);
console.log(`Duplicates: flagged=${result.duplicates.duplicatesFlagged}/${result.duplicates.duplicateAttempts} rate=${result.duplicates.duplicateDetectionRate} noteOnlyRejected=${result.duplicates.noteOnlyEvidenceRejected}`);
console.log(`Evidence: candidateEvidenceRate=${result.evidence.candidateEvidenceRate} findingEvidenceRate=${result.evidence.findingEvidenceRate}`);
console.log(`Coverage: cells=${result.coverage.cells} endpoints=${result.coverage.endpoints} gaps=${result.coverage.gaps}`);
console.log(`Performance: ${result.performance.durationMs}ms total, ${result.performance.avgMsPerScenario}ms/scenario, requests=${result.performance.requests}, toolCalls=${result.performance.toolCalls}`);
console.log(`Stability: ${result.stability.identicalRuns}/${result.stability.repeats} identical runs (${result.stability.stabilityRate})`);
console.log(`Recovery: ok=${result.recovery.recoveryOk} tasksPaused=${result.recovery.tasksPaused} runsMarkedAborted=${result.recovery.runsMarkedAborted}`);
if (result.scriptedMockAgent && !result.scriptedMockAgent.skipped) {
  const m = result.scriptedMockAgent;
  console.log(`Scripted mock agent pipeline: status=${m.status} turns=${m.turns} tokens=${m.tokensIn}in/${m.tokensOut}out cost=$${m.costUsd} (${m.costBasis}) findings=${m.findingsTotal} confirmed=${m.confirmed} evidence=${m.evidenceComplete} time=${m.durationMs}ms`);
}
if (out) console.log(`Wrote ${out}`);
