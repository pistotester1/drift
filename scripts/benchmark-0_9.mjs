#!/usr/bin/env node
// DRIFT 0.9.0 live-LLM end-to-end benchmark runner (OWASP Juice Shop frozen subset).
// Live model credentials are read only from TOKENROUTER_API_KEY / DRIFT_LLM_KEY env vars and redacted from artifacts.
// If credentials are absent (or --live-model is not passed), writes an honest NOT EXECUTED artifact with null metrics.
import fs from 'node:fs';
import path from 'node:path';
import { runLiveBenchmark09, renderLiveBenchmark09Markdown, sanitizeLiveArtifact } from '../dist/tests/helpers/live-benchmark-0_9_0.js';

function arg(name, fallback = '') {
  const i = process.argv.indexOf(`--${name}`);
  return i >= 0 && process.argv[i + 1] && !process.argv[i + 1].startsWith('--') ? process.argv[i + 1] : fallback;
}
const liveModelRequested = process.argv.includes('--live-model');
const out = arg('out', '');
const started = Date.now();
const secret = String(process.env.TOKENROUTER_API_KEY || process.env.DRIFT_LLM_KEY || '');
const result = await runLiveBenchmark09({
  liveModelRequested,
  model: arg('model', '') || undefined,
  baseUrl: arg('base-url', '') || undefined,
  timeoutMs: arg('timeout-ms', '') ? Number(arg('timeout-ms', '')) : undefined,
  groundTruthPath: arg('ground-truth', '') || undefined,
});
const sanitized = sanitizeLiveArtifact(result, secret ? [secret] : []);
if (out) {
  const target = path.resolve(out);
  fs.mkdirSync(path.dirname(target), { recursive: true });
  let text = JSON.stringify(sanitized, null, 2);
  if (secret) text = text.split(secret).join('[REDACTED]');
  fs.writeFileSync(target, text + '\n');
  const mdTarget = target.endsWith('.json') ? target.replace(/\.json$/, '.md') : `${target}.md`;
  const md = renderLiveBenchmark09Markdown(sanitized);
  fs.writeFileSync(mdTarget, secret ? md.split(secret).join('[REDACTED]') : md);
  console.log(`Wrote ${out} and ${mdTarget}`);
}
console.log(`DRIFT v${sanitized.version} 0.9.0 live benchmark (${Math.round((Date.now() - started) / 1000)}s): ${sanitized.status}`);
if (!sanitized.executed) console.log(`Reason: ${sanitized.reason}`);
else console.log(`Model=${sanitized.config.model} precision=${sanitized.modelIntelligence?.metrics?.precision?.rate ?? 'n/a'} recall=${sanitized.modelIntelligence?.metrics?.recall?.rate ?? 'n/a'} tokensIn=${sanitized.cost.tokensIn} tokensOut=${sanitized.cost.tokensOut} costUsd=${sanitized.cost.costUsd ?? 'null'} (${sanitized.cost.costBasis})`);
