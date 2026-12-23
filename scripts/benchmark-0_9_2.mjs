#!/usr/bin/env node
// DRIFT 0.9.2 reproducible multi-application benchmark CLI.
// Usage: npm run build:server && node scripts/benchmark-0_9_2.mjs [--rounds 2] [--orchestration] [--envs id,id] [--out path.json]
import fs from 'node:fs';
import path from 'node:path';
import { runMultiAppBenchmark, renderMultiAppBenchmarkMarkdown } from '../dist/tests/helpers/benchmark-0_9_2.js';

function arg(name, fallback = '') {
  const i = process.argv.indexOf(`--${name}`);
  return i >= 0 && process.argv[i + 1] && !process.argv[i + 1].startsWith('--') ? process.argv[i + 1] : fallback;
}
const rounds = Math.max(1, Math.min(5, Number(arg('rounds', '2')) || 2));
const out = arg('out', '');
const envIds = arg('envs', '') ? arg('envs', '').split(',').map((s) => s.trim()).filter(Boolean) : undefined;
const includeOrchestrationLayer = process.argv.includes('--orchestration');
const started = Date.now();
const result = await runMultiAppBenchmark({ rounds, envIds, includeOrchestrationLayer });
if (out) {
  const target = path.resolve(out);
  fs.mkdirSync(path.dirname(target), { recursive: true });
  fs.writeFileSync(target, JSON.stringify(result, null, 2) + '\n');
  const mdTarget = target.endsWith('.json') ? target.replace(/\.json$/, '.md') : `${target}.md`;
  fs.writeFileSync(mdTarget, renderMultiAppBenchmarkMarkdown(result));
  console.log(`Wrote ${out} and ${mdTarget}`);
}
const m = result.layers.deterministicDetection.metrics;
console.log(`DRIFT v${result.version} 0.9.2 multi-app benchmark (${Math.round((Date.now() - started) / 1000)}s): TP=${m.tp} FP=${m.fp} TN=${m.tn} FN=${m.fn} precision=${m.precision?.rate ?? 'n/a'} recall=${m.recall?.rate ?? 'n/a'} errors=${m.errors} notAttempted=${m.notAttempted}`);
if (result.layers.orchestrationAndLifecycle.executed) console.log(`Orchestration layer (scripted mock separately): promotionAccuracy=${result.layers.orchestrationAndLifecycle.promotionAccuracy} blockedFalseDrafts=${result.layers.orchestrationAndLifecycle.scriptedHeadline.falsePositiveDraftsBlocked}/${result.layers.orchestrationAndLifecycle.scriptedHeadline.falsePositiveDraftCandidates}`);
