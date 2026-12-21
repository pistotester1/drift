#!/usr/bin/env node
// Reproducible DRIFT v5 benchmark runner.
// Usage: npm run build:server && node scripts/benchmark-v5.mjs [--repeats 1] [--out docs/BENCHMARK_V5.json] [--real-apps] [--no-mock-agent]
import fs from 'node:fs';
import path from 'node:path';
import { runBenchmarkV5 } from '../dist/tests/helpers/benchmark-v5.js';
function arg(name, fallback) { const i = process.argv.indexOf(name); return i >= 0 && process.argv[i + 1] ? process.argv[i + 1] : fallback; }
const repeats = Math.max(1, Math.min(5, Number(arg('--repeats', '1')) || 1));
const includeScripted = !process.argv.includes('--no-mock-agent');
const includeRealApps = process.argv.includes('--real-apps');
const out = arg('--out', '');
const started = Date.now();
const result = await runBenchmarkV5({ repeats, includeScripted, includeRealApps });
if (out) { const target = path.resolve(out); fs.mkdirSync(path.dirname(target), { recursive: true }); fs.writeFileSync(target, JSON.stringify(result, null, 2) + '\n'); }
const h = result.headline;
console.log(`DRIFT v${result.version} v5 benchmark (${Math.round((Date.now() - started) / 1000)}s)`);
console.log(`Combined deterministic coverage: ${h.combinedDeterministicScenarios} scenarios / ${h.combinedDeterministicClasses} classes (v4 baseline ${h.v4BaselineScenarios}/${h.v4BaselineClasses} + v5 dev ${h.v5NewDevelopmentScenarios} + blind held-out ${h.v5BlindHeldoutScenarios})`);
console.log(`v5 dev precision=${h.v5DevelopmentPrecision} recall=${h.v5DevelopmentRecall} FPR=${h.v5DevelopmentFpr}; blind precision=${h.blindHeldoutPrecision} recall=${h.blindHeldoutRecall} FPR=${h.blindHeldoutFpr}`);
console.log(`Lifecycle assurance + mock pipeline: ${result.datasets.v5Assurance.executed}/${result.datasets.v5AutonomousPipeline.executed}; live LLM executed=${h.liveLlmExecuted}; real apps executed=${h.realAppExecuted}${h.realAppMetrics ? ` (${h.realAppMetrics.toolsSucceeded}/${h.realAppMetrics.safeToolsExecuted} tools, adapters=${h.realAppMetrics.adapterRuns})` : ''}; competitor comparison executed=${h.competitorComparisonExecuted}`);
if (out) console.log(`Wrote ${out}`);
