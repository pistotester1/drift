#!/usr/bin/env node
// DRIFT 0.9.2 live-model evaluation runner.
// Reads provider credentials ONLY from environment (TOKENROUTER_API_KEY / DRIFT_LLM_KEY); never persists or logs them.
// Without --live-model or credentials, writes an honest NOT EXECUTED artifact with null metrics.
import fs from 'node:fs';
import path from 'node:path';
import { runLiveBenchmark092, renderLiveBenchmark092Markdown } from '../dist/tests/helpers/live-benchmark-0_9_2.js';
import { sanitizeLiveArtifact } from '../dist/tests/helpers/live-benchmark-0_9_0.js';

function arg(name, fallback = '') {
  const i = process.argv.indexOf(`--${name}`);
  return i >= 0 && process.argv[i + 1] && !process.argv[i + 1].startsWith('--') ? process.argv[i + 1] : fallback;
}
const liveModelRequested = process.argv.includes('--live-model');
const out = arg('out', '');
const modelsArg = arg('models', '');
const models = modelsArg ? modelsArg.split(',').map((s) => s.trim()).filter(Boolean) : undefined;
const secret = String(process.env.TOKENROUTER_API_KEY || process.env.DRIFT_LLM_KEY || '');
const started = Date.now();
const result = await runLiveBenchmark092({
  liveModelRequested,
  models,
  model: arg('model', '') || undefined,
  baseUrl: arg('base-url', '') || undefined,
  maxModelCalls: arg('max-calls', '') ? Number(arg('max-calls', '')) : undefined,
  maxWallMs: arg('max-wall-ms', '') ? Number(arg('max-wall-ms', '')) : undefined,
  callTimeoutMs: arg('call-timeout-ms', '') ? Number(arg('call-timeout-ms', '')) : undefined,
  retries: arg('retries', '') ? Number(arg('retries', '')) : undefined,
  maxTokensBudget: arg('max-tokens', '') ? Number(arg('max-tokens', '')) : null,
  maxCostUsdBudget: arg('max-cost-usd', '') ? Number(arg('max-cost-usd', '')) : null,
  target: arg('target', 'juice-shop') === 'multi-app' ? 'multi-app' : 'juice-shop',
  envId: arg('env', 'dvwa'),
});
const sanitized = sanitizeLiveArtifact(result, secret ? [secret] : []);
if (out) {
  const target = path.resolve(out);
  fs.mkdirSync(path.dirname(target), { recursive: true });
  let text = JSON.stringify(sanitized, null, 2);
  if (secret) text = text.split(secret).join('[REDACTED]');
  fs.writeFileSync(target, text + '\n');
  const mdTarget = target.endsWith('.json') ? target.replace(/\.json$/, '.md') : `${target}.md`;
  let md = renderLiveBenchmark092Markdown(sanitized);
  if (secret) md = md.split(secret).join('[REDACTED]');
  fs.writeFileSync(mdTarget, md);
  console.log(`Wrote ${out} and ${mdTarget}`);
}
console.log(`DRIFT v${sanitized.version} 0.9.2 live benchmark (${Math.round((Date.now() - started) / 1000)}s): ${sanitized.status}`);
if (!sanitized.executed) console.log(`Reason: ${sanitized.reason}`);
else for (const s of sanitized.summaryByModel ?? []) console.log(`model=${s.model} calls=${s.modelCalls} detections=${s.verifiedDetections} precision=${s.precision?.rate ?? 'n/a'} recall=${s.recall?.rate ?? 'n/a'} tokens=${s.totalTokens ?? 'n/a'} stop=${s.stopReason ?? 'n/a'}`);
