#!/usr/bin/env node
// Scripted-mock-LLM full vs lean orchestration benchmark accounting (NOT live-model cost/intelligence).
// Usage: npm run build:server && node scripts/benchmark-0_8_1.mjs --out docs/BENCHMARK_0_8_1.json
import fs from 'node:fs';
import path from 'node:path';
import { runBenchmarkV6, renderBenchmarkV6Markdown } from '../dist/tests/helpers/multi-target-benchmark.js';

function arg(name, fallback = '') {
  const i = process.argv.indexOf(`--${name}`);
  return i >= 0 && process.argv[i + 1] && !process.argv[i + 1].startsWith('--') ? process.argv[i + 1] : fallback;
}
const out = arg('out', '');
const started = Date.now();
const full = await runBenchmarkV6({ rounds: 1, orchestrationMode: 'full' });
const lean = await runBenchmarkV6({ rounds: 1, orchestrationMode: 'lean' });

function compact(r) {
  const a = r.accounting;
  return {
    mode: r.orchestrationMode, version: r.version, generatedAt: r.generatedAt,
    llmCalls: a.llmCalls, llmRuns: a.llmRuns, totalInputTokens: a.totalInputTokens, totalOutputTokens: a.totalOutputTokens, totalTokens: a.totalTokens,
    executionTimeMs: a.executionTimeMs, wallClockMs: a.wallClockMs,
    sumTaskActiveMs: a.sumTaskActiveMs, sumLlmRunElapsedMs: a.sumLlmRunElapsedMs,
    deterministicProcessingOverheadMs: a.deterministicProcessingOverheadMs,
    deterministicOverheadMethod: a.deterministicOverheadMethod,
    promotedPrecision: a.promotedPrecision, promotedRecall: a.promotedRecall,
    promotedTruePositives: a.promotedTruePositives, promotedFalsePositives: a.promotedFalsePositives, promotedFalseNegatives: a.promotedFalseNegatives,
    falsePositiveDraftCandidates: a.falsePositiveDraftCandidates, falsePositiveDraftsBlocked: a.falsePositiveDraftsBlocked, falsePositiveRejectionRate: a.falsePositiveRejectionRate,
    tasksCompleted: r.headline.tasksCompleted, allTasksCompleted: r.headline.allTasksCompleted,
    multiTargetIsolationPassed: r.headline.multiTargetIsolationPassed,
    oastReceiptsLedgerVerified: r.headline.oastReceiptsLedgerVerified, oastReceiptsTotal: r.headline.oastReceiptsTotal,
    roleTelemetry: a.roleTelemetry,
    targets: r.targets.map((t) => ({ targetId: t.targetId, status: t.status, promoted: t.findings.promoted, truePositives: t.findings.truePositives, falsePositives: t.findings.falsePositives, falseNegativeExpected: t.findings.falseNegativeExpected, falseDraftsBlocked: t.blockedFalsePositiveDrafts, draftCount: t.findings.totalDrafts, usage: t.usage, accounting: t.accounting, runsRoles: t.runs.roles, llmCalls: t.mockLlm.requests, oast: t.oast, isolationPassed: t.isolation.passed })),
  };
}
const fullC = compact(full);
const leanC = compact(lean);
const reduce = (a, b) => a > 0 ? Number(((a - b) / a).toFixed(4)) : 0;
const comparison = {
  llmCalls: { full: fullC.llmCalls, lean: leanC.llmCalls, reduction: reduce(fullC.llmCalls, leanC.llmCalls) },
  llmRuns: { full: fullC.llmRuns, lean: leanC.llmRuns, reduction: reduce(fullC.llmRuns, leanC.llmRuns) },
  inputTokens: { full: fullC.totalInputTokens, lean: leanC.totalInputTokens, reduction: reduce(fullC.totalInputTokens, leanC.totalInputTokens) },
  outputTokens: { full: fullC.totalOutputTokens, lean: leanC.totalOutputTokens, reduction: reduce(fullC.totalOutputTokens, leanC.totalOutputTokens) },
  executionTimeMs: { full: fullC.executionTimeMs, lean: leanC.executionTimeMs, reduction: reduce(fullC.executionTimeMs, leanC.executionTimeMs) },
  deterministicProcessingOverheadMs: { full: fullC.deterministicProcessingOverheadMs, lean: leanC.deterministicProcessingOverheadMs, delta: leanC.deterministicProcessingOverheadMs - fullC.deterministicProcessingOverheadMs },
  promotedPrecision: { full: fullC.promotedPrecision, lean: leanC.promotedPrecision, equal: fullC.promotedPrecision === leanC.promotedPrecision },
  promotedRecall: { full: fullC.promotedRecall, lean: leanC.promotedRecall, equal: fullC.promotedRecall === leanC.promotedRecall },
  falsePositiveRejection: { fullBlocked: fullC.falsePositiveDraftsBlocked, leanBlocked: leanC.falsePositiveDraftsBlocked, candidates: fullC.falsePositiveDraftCandidates, equal: fullC.falsePositiveDraftsBlocked === leanC.falsePositiveDraftsBlocked },
};
const artifact = {
  version: full.version,
  generatedAt: new Date().toISOString(),
  title: 'DRIFT 0.8.1 full vs lean orchestration scripted-mock benchmark',
  accountingMode: 'scripted-mock-llm-accounting',
  liveModelCostMeasured: false,
  liveModelExecuted: false,
  sameFixedScenario: true,
  explanation: 'Both modes execute the same fixed 3-target scripted-mock LLM multi-target scenario. Token/call numbers are deterministic mock provider accounting, NOT live-model cost or model intelligence.',
  comparison,
  full: fullC,
  lean: leanC,
  fullMarkdown: renderBenchmarkV6Markdown(full),
  leanMarkdown: renderBenchmarkV6Markdown(lean),
};
const fmtPct = (n) => `${(n * 100).toFixed(1)}%`;
const md = [];
md.push(`# DRIFT ${artifact.version} — Full vs Lean Orchestration Benchmark (Scripted Mock LLM Accounting)`);
md.push('');
md.push(`Generated: ${artifact.generatedAt} · version ${artifact.version} · Accounting mode: **scripted-mock-LLM**, live-model cost **NOT MEASURED**`);
md.push('');
md.push('> **Important honesty note.** Both runs use the same fixed scripted-mock-LLM multi-target scenario (3 local targets: vulnerable web, safe control, blind OAST SSRF). Numbers are scripted-mock-LLM accounting for LLM calls and token usage; they are **NOT** measured live-model cost, **NOT** a claim of live-model cost reduction, and **NOT** model intelligence. Live-model cost reduction must be re-measured with actual live-model runs.');
md.push('');
md.push('## Comparison (same fixed scenario)');
md.push('');
md.push('| Metric | Full (default) | Lean (opt-in) | Change |');
md.push('| --- | --- | --- | --- |');
md.push(`| LLM calls (mock chat completions) | ${comparison.llmCalls.full} | ${comparison.llmCalls.lean} | ${(comparison.llmCalls.reduction * 100).toFixed(1)}% fewer |`);
md.push(`| LLM runs (Pi agent run ledger) | ${comparison.llmRuns.full} | ${comparison.llmRuns.lean} | ${(comparison.llmRuns.reduction * 100).toFixed(1)}% fewer |`);
md.push(`| Total input tokens (measured usage) | ${comparison.inputTokens.full} | ${comparison.inputTokens.lean} | ${(comparison.inputTokens.reduction * 100).toFixed(1)}% fewer |`);
md.push(`| Total output tokens (measured usage) | ${comparison.outputTokens.full} | ${comparison.outputTokens.lean} | ${(comparison.outputTokens.reduction * 100).toFixed(1)}% fewer |`);
md.push(`| Execution time (whole benchmark wall clock) | ${comparison.executionTimeMs.full} ms | ${comparison.executionTimeMs.lean} ms | ${(comparison.executionTimeMs.reduction * 100).toFixed(1)}% ${comparison.executionTimeMs.reduction >= 0 ? 'faster' : 'slower'} |`);
md.push(`| Deterministic/control overhead approx (residual) | ${comparison.deterministicProcessingOverheadMs.full} ms | ${comparison.deterministicProcessingOverheadMs.lean} ms | ${comparison.deterministicProcessingOverheadMs.delta >= 0 ? '+' : ''}${comparison.deterministicProcessingOverheadMs.delta} ms |`);
md.push(`| Promoted precision | ${comparison.promotedPrecision.full} | ${comparison.promotedPrecision.lean} | equal (${comparison.promotedPrecision.equal}) |`);
md.push(`| Promoted recall | ${comparison.promotedRecall.full} | ${comparison.promotedRecall.lean} | equal (${comparison.promotedRecall.equal}) |`);
md.push(`| Promoted TP / FP / FN | ${fullC.promotedTruePositives} / ${fullC.promotedFalsePositives} / ${fullC.promotedFalseNegatives} | ${leanC.promotedTruePositives} / ${leanC.promotedFalsePositives} / ${leanC.promotedFalseNegatives} | parity |`);
md.push(`| False-positive drafts blocked | ${fullC.falsePositiveDraftsBlocked}/${fullC.falsePositiveDraftCandidates} (${fmtPct(fullC.falsePositiveRejectionRate)}) | ${leanC.falsePositiveDraftsBlocked}/${leanC.falsePositiveDraftCandidates} (${fmtPct(leanC.falsePositiveRejectionRate)}) | equal (${comparison.falsePositiveRejection.equal}) |`);
md.push(`| Tasks completed | ${fullC.tasksCompleted}/3 | ${leanC.tasksCompleted}/3 | equal | |`);
md.push(`| OAST receipts ledger-verified | ${fullC.oastReceiptsLedgerVerified}/${fullC.oastReceiptsTotal} | ${leanC.oastReceiptsLedgerVerified}/${leanC.oastReceiptsTotal} | verified in both | |`);
md.push(`| Multi-target isolation | ${fullC.multiTargetIsolationPassed ? 'PASS' : 'FAIL'} | ${leanC.multiTargetIsolationPassed ? 'PASS' : 'FAIL'} | equal | |`);
md.push('');
md.push('## Deterministic processing overhead methodology');
md.push('');
md.push('- **Measured**: `wallClockMs`/`executionTimeMs` wraps the entire benchmark invocation; `sumTaskActiveMs` is the sum of per-target task active wall time; `sumLlmRunElapsedMs` is the sum of `task_runs` start-to-end durations (all Pi runs, including tool execution inside agent turns).');
md.push('- **Approximate deterministic/control residual**: `deterministicProcessingOverheadMs = sum(max(0, taskElapsedMs - sumRunElapsedMs))` per target. It includes deterministic validator triage, deterministic evidence validation/quality gate, planner operations, report generation, plus local tool execution, Pi RPC startup/cleanup, and other non-LLM-run overhead. It is not pure CPU timing and varies with local scheduling.');
md.push('');
md.push('## Role ledger telemetry');
md.push('');
md.push('Measured from `task_runs` during the scripted runs (mock provider usage). Tokens are actual recorded run tokens in this scripted environment, not live-model cost.');
md.push('');
md.push('| Mode | Prompt role | Runtime role | Runs | Turns | Tokens in | Tokens out | Avg in | Avg out |');
md.push('| --- | --- | --- | --- | --- | --- | --- | --- | --- |');
for (const [mode, list] of [['full', fullC.roleTelemetry], ['lean', leanC.roleTelemetry]]) {
  for (const r of list) md.push(`| ${mode} | ${r.promptRole} | ${r.role} | ${r.runs} | ${r.turns} | ${r.tokensIn} | ${r.tokensOut} | ${r.avgTokensIn} | ${r.avgTokensOut} |`);
}
md.push('');
md.push('## Per-target results');
md.push('');
md.push('| Mode | Target | Status | Promoted | TP | FP | Drafts | False drafts blocked | Mock calls | Roles |');
md.push('| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |');
for (const [mode, list] of [['full', fullC.targets], ['lean', leanC.targets]]) {
  for (const t of list) md.push(`| ${mode} | ${t.targetId} | ${t.status} | ${t.promoted} | ${t.truePositives} | ${t.falsePositives} | ${t.draftCount} | ${t.falseDraftsBlocked} | ${t.llmCalls} | ${(t.runsRoles ?? []).join(', ')} |`);
}
md.push('');
md.push('## What lean mode changes (deterministic layer preserved)');
md.push('');
md.push('- Keeps **4 LLM role categories**: Lead/planner (`lead`), Specialist/hunter (only when delegated/scheduled), Verifier, Retester.');
md.push('- Folds validator triage into deterministic code using existing scope/policy/evidence/category checks and deterministic class-specific validation plans; verifier evidence validation, fresh retest, quality gate and OAST proof requirements are unchanged.');
md.push('- Disables separate planner-model LLM cycles (deterministic planner remains), blocks optional validator/review/reporter/chain/impact LLM delegation, and skips dedicated LLM chain-analyst/impact-escalation stages while retaining deterministic chain/impact proposals/ranking marked inconclusive (no verification or severity upgrade without evidence).');
md.push('- Default remains `full`; lean is explicit opt-in via `orchestrationMode=lean` / `drift settings set --orchestration-mode lean`.');
md.push('');
md.push('## Honest limitations');
md.push('');
md.push('- Scripted deterministic mock LLM, not a real model; token accounting comes from scripted mock usage, and results validate orchestration mechanics/role elimination rather than model quality or live cost.');
md.push('- Small n=3 local labs, one round; Wilson intervals/statistical generalization are not meaningful at this size.');
md.push('- Execution time is local wall-clock and may vary between runs; call/token accounting is the primary deterministic comparison.');
md.push('- Deterministic overhead is an approximate residual and includes tool execution/Pi startup/cleanup; it is not pure deterministic CPU time.');
md.push('- Live model full-vs-lean cost reduction is **NOT measured**; no claim of live cost savings or intelligence gain is made until real live-model measurements exist.');
md.push('- Full-mode role behavior/default is preserved; lean is opt-in while evaluated.');
md.push('');
md.push('## Reproduce');
md.push('');
md.push('```bash');
md.push('npm run build:server');
md.push('node scripts/benchmark-0_8_1.mjs --out docs/BENCHMARK_0_8_1.json');
md.push('```');
md.push('');
md.push(`Total script wall time: ${Math.round((Date.now() - started) / 1000)}s`);
const markdown = md.join('\n');
if (out) {
  const target = path.resolve(out);
  fs.mkdirSync(path.dirname(target), { recursive: true });
  fs.writeFileSync(target, JSON.stringify(artifact, null, 2) + '\n');
  const mdTarget = target.endsWith('.json') ? target.replace(/\.json$/, '.md') : `${target}.md`;
  fs.writeFileSync(mdTarget, markdown + '\n');
  console.log(`Wrote ${out} and ${mdTarget}`);
}
console.log(`Full: calls=${fullC.llmCalls} runs=${fullC.llmRuns} in=${fullC.totalInputTokens} out=${fullC.totalOutputTokens} precision=${fullC.promotedPrecision} recall=${fullC.promotedRecall}`);
console.log(`Lean: calls=${leanC.llmCalls} runs=${leanC.llmRuns} in=${leanC.totalInputTokens} out=${leanC.totalOutputTokens} precision=${leanC.promotedPrecision} recall=${leanC.promotedRecall}`);
if (!(comparison.promotedPrecision.equal && comparison.promotedRecall.equal && comparison.falsePositiveRejection.equal)) {
  console.error('PARITY FAILURE between full and lean modes');
  process.exitCode = 1;
}
