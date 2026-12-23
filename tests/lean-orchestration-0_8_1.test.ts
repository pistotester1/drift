import test from 'node:test';
import assert from 'node:assert/strict';
import { execFile } from 'node:child_process';
import { startTestServer, type TestServer } from './helpers/harness.js';
import { runBenchmarkV6 } from './helpers/multi-target-benchmark.js';
import { VERSION } from '../src/shared/types.js';
import { deterministicTriageCandidate, LEAN_DELEGATION_BLOCKED_SPECIALISTS, validationPlanForCategory } from '../src/server/services/lean-orchestration.js';
import { LEAN_LLM_SLOTS, ROLE_AUDIT, estimateBasePromptTokens, leanLlmRoleCount } from '../src/server/services/role-audit.js';

function runCli(t: TestServer, dataDir: string, args: string[]): Promise<{ stdout: string; stderr: string }> {
  return new Promise((resolve, reject) => {
    execFile(process.execPath, ['bin/drift.js', '--url', t.baseUrl, '--data-dir', dataDir, '--json', ...args], { cwd: process.cwd(), timeout: 30000 }, (err, stdout, stderr) => err ? reject(new Error(`${(err as Error).message}\n${stderr}`)) : resolve({ stdout, stderr }));
  });
}

test('0.8.1 role audit & lean orchestration: 17-role classification, opt-in full|lean feature flag, deterministic validator triage, measured role telemetry, and scripted multi-target benchmark parity with lower LLM calls/tokens', { timeout: 300000 }, async () => {
  // Static role audit invariants: all 17 roles classified; <= 4 LLM role categories in lean.
  assert.equal(ROLE_AUDIT.length, 17);
  assert.equal(new Set(ROLE_AUDIT.map((r) => r.id)).size, 17);
  assert.equal(LEAN_LLM_SLOTS.length, 4);
  assert.equal(leanLlmRoleCount(), 4);
  const auditedIds = new Set(ROLE_AUDIT.map((r) => r.id));
  for (const id of ['lead','planner','recon','web','api','auth','authz','business_logic','injection','browser','validator','verifier','retester','chain_analyst','impact_escalation','reviewer','reporter']) assert.ok(auditedIds.has(id), `audit includes ${id}`);
  const leanLlm = ROLE_AUDIT.filter((r) => r.remainsLlmInvoked && r.leanLlmSlot);
  assert.deepEqual([...new Set(leanLlm.map((r) => r.leanLlmSlot))].sort(), [...LEAN_LLM_SLOTS].sort());
  const validatorAudit = ROLE_AUDIT.find((r) => r.id === 'validator')!;
  assert.equal(validatorAudit.classification, 'deterministic-decision-tree');
  assert.equal(validatorAudit.remainsLlmInvoked, false);
  assert.equal(validatorAudit.leanModeInvocation, 'deterministic-folded');
  const verifierAudit = ROLE_AUDIT.find((r) => r.id === 'verifier')!;
  const retesterAudit = ROLE_AUDIT.find((r) => r.id === 'retester')!;
  assert.equal(verifierAudit.remainsLlmInvoked, true);
  assert.equal(retesterAudit.remainsLlmInvoked, true);
  assert.equal(retesterAudit.leanLlmSlot, 'retester');
  for (const id of ['planner','chain_analyst','impact_escalation','reviewer','reporter']) assert.equal(ROLE_AUDIT.find((r) => r.id === id)!.remainsLlmInvoked, false, `${id} not LLM-invoked in lean`);
  assert.ok(ROLE_AUDIT.every((r) => estimateBasePromptTokens(r.id) > 500), 'base prompt token estimate exists for every role');
  assert.ok(LEAN_DELEGATION_BLOCKED_SPECIALISTS.has('validator') && LEAN_DELEGATION_BLOCKED_SPECIALISTS.has('review') && LEAN_DELEGATION_BLOCKED_SPECIALISTS.has('chain-analyst'));
  assert.match(validationPlanForCategory('xss'), /raw executable markup/i);

  const t = await startTestServer();
  try {
    // Feature flag defaults to full, validates values, supports opt-in via API and CLI.
    const initial = await t.api('GET', '/api/settings');
    assert.equal(initial.orchestrationMode, 'full', 'legacy full mode remains default');
    const badMode = await t.request('PUT', '/api/settings', { orchestrationMode: 'turbo' });
    assert.equal(badMode.status, 400);
    const leanSetting = await t.api('PUT', '/api/settings', { orchestrationMode: 'lean' });
    assert.equal(leanSetting.orchestrationMode, 'lean');
    const cliShow = JSON.parse((await runCli(t, t.dataDir, ['settings', 'show'])).stdout);
    assert.equal(cliShow.orchestrationMode, 'lean');
    const cliSetFull = JSON.parse((await runCli(t, t.dataDir, ['settings', 'set', '--orchestration-mode', 'full'])).stdout);
    assert.equal(cliSetFull.orchestrationMode, 'full');
    await t.api('PUT', '/api/settings', { orchestrationMode: 'lean' });

    // API role audit + measured per-role token telemetry from task_runs ledger.
    const seedTask = await t.api('POST', '/api/tasks', { projectId: (await t.api('POST', '/api/projects', { name: 'Lean audit lab' })).id, title: 'Telemetry seed task', targets: ['http://127.0.0.1:1'], scope: [{ type: 'url', value: 'http://127.0.0.1:1' }], authorized: true, authorizationNote: 'Owned local audit lab', maxTurns: 5 });
    const run = t.platform.runs.create({ taskId: seedTask.id, role: 'verifier', agentName: 'verifier', agentRole: 'verifier', model: 'mock-prover', providerId: null, metadata: { source: 'telemetry-test' } });
    t.platform.runs.update(run.id, { turns: 4, tokensIn: 1234, tokensOut: 234, cost: 0, costBasis: 'free', status: 'completed', endedAt: new Date().toISOString() });
    const telemetry = await t.api('GET', `/api/roles/telemetry?task_id=${seedTask.id}`);
    assert.equal(telemetry.roles.length, 1);
    assert.equal(telemetry.roles[0].promptRole, 'verifier');
    assert.equal(telemetry.roles[0].runs, 1);
    assert.equal(telemetry.roles[0].tokensIn, 1234);
    assert.equal(telemetry.roles[0].tokensOut, 234);
    assert.equal(telemetry.roles[0].measured, true);
    assert.equal(telemetry.totals.totalTokens, 1468);
    const missingTask = await t.request('GET', '/api/roles/telemetry?task_id=tsk_missing');
    assert.equal(missingTask.status, 404);
    const cliTelemetry = JSON.parse((await runCli(t, t.dataDir, ['roles', 'telemetry', '--task', seedTask.id])).stdout);
    assert.equal(cliTelemetry.roles[0].tokensIn, 1234);
    const auditApi = await t.api('GET', '/api/roles/audit');
    assert.equal(auditApi.orchestrationMode, 'lean');
    assert.equal(auditApi.roles.length, 17);
    assert.equal(auditApi.leanLlmRoleCount, 4);
    assert.equal(auditApi.leanLlmRoleCap, 4);
    const cliAudit = JSON.parse((await runCli(t, t.dataDir, ['roles', 'audit'])).stdout);
    assert.equal(cliAudit.roles.length, 17);

    // Deterministic validator triage replacement reuses scope/evidence/category contracts (no LLM).
    const task = await t.api('POST', '/api/tasks', { projectId: (await t.api('POST', '/api/projects', { name: 'Lean triage lab' })).id, title: 'Lean triage task', targets: ['http://127.0.0.1:1'], scope: [{ type: 'url', value: 'http://127.0.0.1:1' }], authorized: true, authorizationNote: 'Owned local deterministic triage lab', maxTurns: 5 });
    const taskRow = t.platform.tasks.get(task.id)!;
    const baseFinding = t.platform.findings.create({ taskId: task.id, projectId: task.projectId, title: 'Candidate without machine evidence', category: 'xss', severity: 'high', confidence: 'high', description: 'A sufficiently detailed candidate description for deterministic triage validation checks.', impact: 'Concrete script execution impact within the authorized scope for validation.', endpoint: 'http://127.0.0.1:1/search', method: 'GET', parameter: 'q', reproductionSteps: ['first reproduction step', 'second reproduction step'] });
    const noEvidence = await deterministicTriageCandidate({ task: taskRow, finding: t.platform.findings.get(baseFinding.id)! });
    assert.equal(noEvidence.decision, 'needs_evidence');
    assert.match(noEvidence.reasoning, /machine_evidence|evidence_hashes/);
    const tr = t.platform.traffic.add({ taskId: task.id, role: 'assessment', method: 'GET', url: 'http://127.0.0.1:1/search?q=%3Cscript%3Ealert(1)%3C%2Fscript%3E', requestHeaders: {}, requestBody: null, status: 200, responseHeaders: { 'content-type': 'text/html' }, responseBody: 'Reflected <script>alert(1)</script>', responseTruncated: false, durationMs: 8, error: null });
    t.platform.findings.addEvidence(baseFinding.id, task.id, { kind: 'traffic', title: 'Attempt traffic', trafficId: tr.id, contentText: 'capture' });
    const proceed = await deterministicTriageCandidate({ task: taskRow, finding: t.platform.findings.get(baseFinding.id)! });
    assert.equal(proceed.decision, 'proceed', JSON.stringify(proceed));
    assert.equal(proceed.mode, 'deterministic-lean');
    assert.match(proceed.validationPlan, /raw executable markup/i);
    assert.equal(proceed.checks.find((c) => c.id === 'scope_eligibility')?.passed, true);
    const outScopeFinding = t.platform.findings.create({ taskId: task.id, projectId: task.projectId, title: 'Out of scope candidate', category: 'xss', severity: 'high', confidence: 'high', description: 'A sufficiently detailed candidate description for deterministic triage validation checks.', impact: 'Concrete script execution impact within the authorized scope for validation.', endpoint: 'http://outside.example.test/search', method: 'GET', parameter: 'q', reproductionSteps: ['first reproduction step', 'second reproduction step'] });
    t.platform.findings.addEvidence(outScopeFinding.id, task.id, { kind: 'note', title: 'Note', contentText: 'note evidence' });
    const rejected = await deterministicTriageCandidate({ task: taskRow, finding: t.platform.findings.get(outScopeFinding.id)! });
    assert.equal(rejected.decision, 'reject');
    assert.equal(rejected.checks.find((c) => c.id === 'scope_eligibility')?.passed, false);

    // Existing full multi-target benchmark behavior remains default-compatible.
    const full = await runBenchmarkV6({ rounds: 1, orchestrationMode: 'full' }) as any;
    assert.equal(full.version, VERSION);
    assert.equal(full.orchestrationMode, 'full');
    assert.equal(full.headline.orchestrationMode, 'full');
    assert.equal(full.headline.tasksCompleted, 3);
    assert.equal(full.headline.promotedPrecision, 1);
    assert.equal(full.headline.promotedRecall, 1);
    assert.equal(full.headline.promotedTruePositives, 3);
    assert.equal(full.headline.promotedFalsePositives, 0);
    assert.equal(full.headline.promotedFalseNegatives, 0);
    assert.equal(full.headline.falsePositiveDraftCandidates, 2);
    assert.equal(full.headline.falsePositiveDraftsBlocked, 2);
    assert.equal(full.headline.multiTargetIsolationPassed, true);
    assert.equal(full.accounting.mode, 'full');
    assert.equal(full.accounting.scriptedMockLlmAccounting, true);
    assert.equal(full.accounting.liveModelCostMeasured, false);
    assert.match(full.accounting.note, /scripted|mock|not measured live/i);
    assert.ok(full.accounting.llmCalls > 0 && full.accounting.llmRuns > 0);
    assert.ok(full.accounting.totalInputTokens > 0 && full.accounting.totalOutputTokens > 0);
    assert.ok(full.accounting.executionTimeMs > 0);
    assert.ok(full.accounting.deterministicProcessingOverheadMs >= 0);
    assert.ok(full.accounting.roleTelemetry.some((r: any) => r.promptRole === 'validator'), 'full mode invokes validator LLM role');
    assert.equal(full.headline.liveLlmExecuted, false);

    // Same fixed scripted scenario under opt-in lean mode: equal precision/recall/FP rejection, fewer LLM calls/tokens, max 4 role categories.
    const lean = await runBenchmarkV6({ rounds: 1, orchestrationMode: 'lean' }) as any;
    assert.equal(lean.version, VERSION);
    assert.equal(lean.orchestrationMode, 'lean');
    assert.equal(lean.headline.orchestrationMode, 'lean');
    assert.equal(lean.headline.tasksCompleted, 3);
    assert.equal(lean.headline.promotedTruePositives, full.headline.promotedTruePositives);
    assert.equal(lean.headline.promotedFalsePositives, 0);
    assert.equal(lean.headline.promotedFalseNegatives, 0);
    assert.equal(lean.headline.promotedPrecision, full.headline.promotedPrecision, 'lean preserves promoted precision');
    assert.equal(lean.headline.promotedRecall, full.headline.promotedRecall, 'lean preserves promoted recall');
    assert.equal(lean.headline.falsePositiveDraftCandidates, 2);
    assert.equal(lean.headline.falsePositiveDraftsBlocked, 2, 'lean still blocks both safe-control false drafts');
    assert.equal(lean.headline.falsePositiveDraftsBlocked, full.headline.falsePositiveDraftsBlocked);
    assert.equal(lean.headline.multiTargetIsolationPassed, true);
    assert.equal(lean.headline.liveLlmExecuted, false);
    assert.equal(lean.accounting.mode, 'lean');
    assert.equal(lean.accounting.scriptedMockLlmAccounting, true);
    assert.equal(lean.accounting.liveModelCostMeasured, false);
    assert.ok(lean.accounting.wallClockMs > 0);
    assert.ok(lean.accounting.deterministicProcessingOverheadMs >= 0);
    assert.ok(lean.accounting.roleTelemetry.length > 0);
    const leanPromptRoles = lean.accounting.roleTelemetry.map((r: any) => r.promptRole);
    assert.ok(!leanPromptRoles.includes('validator'), `lean must not invoke validator LLM: ${leanPromptRoles.join(',')}`);
    assert.ok(!leanPromptRoles.includes('planner'), `lean must not invoke planner LLM: ${leanPromptRoles.join(',')}`);
    assert.ok(!leanPromptRoles.includes('chain_analyst') && !leanPromptRoles.includes('impact_escalation'), `lean must not invoke chain/impact LLM roles: ${leanPromptRoles.join(',')}`);
    assert.ok(lean.accounting.roleTelemetry.every((r: any) => ['lead', 'recon', 'web', 'api', 'auth', 'authz', 'business_logic', 'injection', 'browser', 'verifier', 'retester', 'retest'].includes(r.promptRole)), `unexpected lean prompt role: ${leanPromptRoles.join(',')}`);
    assert.ok(lean.accounting.llmCalls < full.accounting.llmCalls, `lean calls ${lean.accounting.llmCalls} should be < full ${full.accounting.llmCalls}`);
    assert.ok(lean.accounting.llmRuns < full.accounting.llmRuns, `lean runs ${lean.accounting.llmRuns} should be < full ${full.accounting.llmRuns}`);
    assert.ok(lean.accounting.totalInputTokens < full.accounting.totalInputTokens, `lean input ${lean.accounting.totalInputTokens} should be < full ${full.accounting.totalInputTokens}`);
    assert.ok(lean.accounting.totalOutputTokens < full.accounting.totalOutputTokens, `lean output ${lean.accounting.totalOutputTokens} should be < full ${full.accounting.totalOutputTokens}`);
    // Lean event trail documents deterministic triage and skipped LLM post-verification agents.
    assert.equal(lean.headline.oastReceiptsLedgerVerified, lean.headline.oastReceiptsTotal);
    assert.ok(lean.headline.oastReceiptsTotal >= 3);
  } finally {
    await t.close();
  }
});
