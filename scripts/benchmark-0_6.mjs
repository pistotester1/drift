#!/usr/bin/env node
// Reproducible DRIFT 0.6.0 end-to-end multi-target agent benchmark runner.
// Usage: npm run build:server && node scripts/benchmark-0_6.mjs [--rounds 1] [--out docs/BENCHMARK_0_6.json]
import fs from 'node:fs';
import path from 'node:path';
import { runBenchmarkV6, renderBenchmarkV6Markdown } from '../dist/tests/helpers/multi-target-benchmark.js';
function arg(name, fallback = '') { const i = process.argv.indexOf(`--${name}`); return i >= 0 && process.argv[i + 1] && !process.argv[i + 1].startsWith('--') ? process.argv[i + 1] : fallback; }
const rounds = Math.max(1, Math.min(3, Number(arg('rounds', '1')) || 1));
const out = arg('out', '');
const started = Date.now();
const result = await runBenchmarkV6({ rounds });
if (out) {
  const target = path.resolve(out);
  fs.mkdirSync(path.dirname(target), { recursive: true });
  fs.writeFileSync(target, JSON.stringify(result, null, 2) + '\n');
  const mdTarget = target.endsWith('.json') ? target.replace(/\.json$/, '.md') : `${target}.md`;
  fs.writeFileSync(mdTarget, renderBenchmarkV6Markdown(result));
}
const h = result.headline;
console.log(`DRIFT v${result.version} 0.6.0 multi-target agent benchmark (${Math.round((Date.now() - started) / 1000)}s)`);
console.log(`Targets: ${h.targetsPerRound} concurrent x ${h.rounds} round(s); tasks completed=${h.tasksCompleted}/${h.totalTaskRuns}; promoted=${h.promotedToolkitFindings} TP=${h.promotedTruePositives} FP=${h.promotedFalsePositives} FN=${h.promotedFalseNegatives} precision=${h.promotedPrecision} recall=${h.promotedRecall}`);
console.log(`Scripted driver drafts=${h.candidateDrafts} falseDrafts=${h.falsePositiveDraftCandidates} blocked=${h.falsePositiveDraftsBlocked} draftPrecision=${h.draftPrecisionOfScriptedDriver}; OAST receipts verified=${h.oastReceiptsLedgerVerified}/${h.oastReceiptsTotal}; isolation=${h.multiTargetIsolationPassed ? 'PASS' : 'FAIL'}`);
console.log(`Live LLM executed=${h.liveLlmExecuted}; real-app benchmark executed=${h.realAppBenchmarkExecuted}; competitor comparison executed=${h.competitorComparisonExecuted}`);
if (out) console.log(`Wrote ${out} and ${out.replace(/\.json$/, '.md')}`);
