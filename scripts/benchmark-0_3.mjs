#!/usr/bin/env node
// Reproducible DRIFT 0.3.0 expanded benchmark runner.
// Usage:
//   npm run build:server
//   node scripts/benchmark-0_3.mjs [--repeats 1] [--real-apps] [--competitors] [--live-llm --model <model-id>] [--out docs/BENCHMARK_0_3.json]
// Live model keys are read from TOKENROUTER_API_KEY / DRIFT_LLM_KEY in the environment only and are never written to output.
import fs from 'node:fs';
import path from 'node:path';
import { runBenchmark03, renderBenchmark03Markdown } from '../dist/tests/helpers/benchmark-0_3.js';

function arg(name, fallback = '') {
  const i = process.argv.indexOf(`--${name}`);
  return i >= 0 && process.argv[i + 1] && !process.argv[i + 1].startsWith('--') ? process.argv[i + 1] : fallback;
}
const repeats = Math.max(1, Math.min(5, Number(arg('repeats', '1')) || 1));
const includeRealApp = process.argv.includes('--real-apps');
const includeLiveLlm = process.argv.includes('--live-llm');
const includeCompetitors = !process.argv.includes('--no-competitors');
const out = arg('out', '');
const liveApiKey = process.env.TOKENROUTER_API_KEY || process.env.DRIFT_LLM_KEY || '';
const liveModel = arg('model', process.env.DRIFT_EVAL_MODEL || '');
const liveBaseUrl = arg('base-url', process.env.DRIFT_LIVE_BASE_URL || 'https://api.tokenrouter.com/v1');
const started = Date.now();
if (includeLiveLlm && !liveApiKey) console.error('NOTE: --live-llm requested but no API key is set in TOKENROUTER_API_KEY/DRIFT_LLM_KEY; liveModel will be recorded as not executed.');
if (includeLiveLlm && liveApiKey && !liveModel) console.error('NOTE: --live-llm requested with key but no --model/DRIFT_EVAL_MODEL; live benchmark will fail honestly without calling a model.');

const result = await runBenchmark03({
  repeats,
  includeRealApp,
  includeLiveLlm,
  liveApiKey: liveApiKey || undefined,
  liveBaseUrl,
  liveModel: liveModel || undefined,
  includeCompetitors,
});
let text = JSON.stringify(result, null, 2);
if (liveApiKey) text = text.split(liveApiKey).join('[REDACTED]');
if (out) {
  const target = path.resolve(out);
  fs.mkdirSync(path.dirname(target), { recursive: true });
  fs.writeFileSync(target, text + '\n');
  const mdTarget = target.endsWith('.json') ? target.replace(/\.json$/, '.md') : `${target}.md`;
  fs.writeFileSync(mdTarget, renderBenchmark03Markdown(result));
}
const h = result.headline;
console.log(`DRIFT v${result.version} 0.3.0 benchmark (${Math.round((Date.now() - started) / 1000)}s)`);
console.log(`Deterministic combined: ${h.combinedDeterministicScenarios} checks / ${h.combinedDeterministicClasses} classes; accuracy=${h.deterministicAccuracy} precision=${h.deterministicPrecision} recall=${h.deterministicRecall} FPR=${h.deterministicFpr}`);
console.log(`Hunting: ${h.huntingScenarios} matched scenarios precision=${h.huntingPrecision} recall=${h.huntingRecall} FPR=${h.huntingFpr}; hard negatives=${h.hardNegativeScenarios} FP=${h.hardNegativeFalsePositives}`);
console.log(`Chain=${h.chainGroundingAccuracy} Stateful=${h.statefulCheckAccuracy} Recovery=${h.recoveryCheckAccuracy} Perf(cache25=${h.performanceCachedRetrieval25Ms}ms, graph=${h.performanceLargeGraphPlanMs}ms)`);
console.log(`Real app: executed=${h.realAppExecuted} matched=${h.realAppGroundTruthMatched ?? 'n/a'}/7 accuracy=${h.realAppGroundTruthAccuracy ?? 'n/a'}`);
console.log(`Live model: executed=${h.liveLlmExecuted} accuracy=${h.liveModelAccuracy ?? 'n/a'} | Competitor scans=${h.competitorScansExecuted} scoresReported=${h.competitorScoresReported}`);
if (out) console.log(`Wrote ${out} and ${out.replace(/\.json$/, '.md')}`);
