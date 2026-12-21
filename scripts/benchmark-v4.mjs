#!/usr/bin/env node
// Reproducible DRIFT v4 benchmark runner.
// Usage: npm run build:server && node scripts/benchmark-v4.mjs [--repeats 3] [--out docs/BENCHMARK_V4.json] [--no-mock-agent]
import fs from 'node:fs';
import path from 'node:path';
import { runBenchmarkV4 } from '../dist/tests/helpers/benchmark-v4.js';

function arg(name, fallback) {
  const i = process.argv.indexOf(name);
  return i >= 0 && process.argv[i + 1] ? process.argv[i + 1] : fallback;
}
const repeats = Math.max(1, Math.min(5, Number(arg('--repeats', '3')) || 3));
const includeScripted = !process.argv.includes('--no-mock-agent');
const out = arg('--out', '');
const started = Date.now();
const result = await runBenchmarkV4({ repeats, includeScripted });
if (out) {
  const target = path.resolve(out);
  fs.mkdirSync(path.dirname(target), { recursive: true });
  fs.writeFileSync(target, JSON.stringify(result, null, 2) + '\n');
}
console.log(`DRIFT v${result.version} v4 benchmark — 36 scenarios × ${repeats} repeats (${Math.round((Date.now() - started) / 1000)}s)`);
const d = result.datasets.deterministicEngine.metrics;
console.log(`Deterministic engine: classes=${d.classes} precision=${d.precision} recall=${d.recall} FPR=${d.fpr} FNR=${d.fnr} accuracy=${d.accuracy} (TP=${d.tp} FP=${d.fp} TN=${d.tn} FN=${d.fn}) stability=${d.identicalRuns}/${repeats}`);
const a = result.datasets.lifecycleAssurance.metrics;
console.log(`Lifecycle: verified=${a.verifiedConfirmed}/${a.findingsAssured} (${a.verificationAccuracy}) freshEvidence=${a.freshVerificationEvidenceRate} autoRetest=${a.autoRetestStillPresent}/${a.autoRetestAttempts} retestAccuracy=${a.retestAccuracy} fixedBlocked=${a.fixedRetestBlockedPromotion} promoted=${a.qualityGatePromoted} rejected=${a.qualityGateRejected} internalQueue=${a.candidateQueueInternal} unverifiedVisible=${a.unverifiedVisibleInMainFindings}`);
console.log(`Assurance: chains=${a.chainVerificationAccuracy} impacts=${a.impactAccuracy} severityInflated=${a.impactSeverityInflated} policy=${a.policyAccuracy} promptInjectionBlocked=${a.adversarialBlocked}/${a.adversarialCases}`);
const m = result.datasets.scriptedMockLlm.metrics;
if (result.datasets.scriptedMockLlm.executed) console.log(`Scripted mock LLM pipeline: status=${m.status} tokens=${m.tokensIn}in/${m.tokensOut}out cost=$${m.costUsd} (${m.costBasis}) findings=${m.findingsTotal} promoted=${m.promoted} time=${m.durationMs}ms`);
console.log(`Live LLM: executed=${result.datasets.liveLlm.executed} ${result.datasets.liveLlm.unavailableReason ? '- ' + result.datasets.liveLlm.unavailableReason : ''}`);
if (out) console.log(`Wrote ${out}`);
