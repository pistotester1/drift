import test from 'node:test';
import assert from 'node:assert/strict';
import { startTestServer, type TestServer } from './helpers/harness.js';
import { createLab } from './helpers/lab.js';
import { makeTempDir } from './helpers/harness.js';
import { parsePlannerProposals } from '../src/server/services/planner.js';
import { hashToken, randomToken, nowIso } from '../src/server/crypto.js';
import type { Task } from '../src/shared/types.js';

async function agentTool(t: TestServer, taskId: string, role: string, token: string, name: string, args: Record<string, unknown> = {}): Promise<any> {
  const r = await t.request('POST', `/internal/agent/tools/${name}`, { taskId, role, toolName: name, args }, { token: null, headers: { 'x-agent-token': token } });
  assert.equal(r.status, 200, `${name} HTTP ${r.status}`);
  return r.data;
}

test('0.4.0 hybrid planner: structured proposals are parsed/validated, measurably affect selection, and narrative/invalid output is honestly labeled deterministic', async () => {
  const narrative = parsePlannerProposals('PLANNER SUMMARY: prioritize /api/users because it looks interesting.');
  assert.equal(narrative.found, false);
  assert.equal(narrative.proposals.length, 0);
  const parsed = parsePlannerProposals(`Planning complete.\n<DRIFT_PLANNER_PROPOSALS>${JSON.stringify({ proposals: [
    { action: 'prioritize', node_id: 'xpl_aaaaaaaaaaaaaaaa', priority: 1, reason: 'High-value authorization surface with cross-identity evidence.' },
    { action: 'create_intent', title: 'Check tenant export authorization', target: '/api/export', vuln_class: 'authz', specialist: 'authz', priority: 1, reason: 'Export surface lacks identity coverage.' },
    { action: 'bogus', reason: 'invalid action should be rejected' },
    { action: 'suppress', node_id: 'xpl_bbbbbbbbbbbbbbbb', reason: 'short' },
  ] })}</DRIFT_PLANNER_PROPOSALS>`);
  assert.equal(parsed.found, true);
  assert.equal(parsed.proposals.length, 2);
  assert.ok(parsed.errors.length >= 2);

  const t = await startTestServer();
  try {
    const project = await t.api('POST', '/api/projects', { name: 'Hybrid planner proposals' });
    const task = await t.api('POST', '/api/tasks', { projectId: project.id, title: 'Hybrid proposal selection task', targets: ['http://127.0.0.1:1'], scope: [{ type: 'url', value: 'http://127.0.0.1:1' }], authorized: true, authorizationNote: 'owned local test', allowStateChanges: true, maxTurns: 20 });
    const taskRow = t.platform.tasks.get(task.id) as Task;
    const high = t.platform.exploration.create({ taskId: task.id, kind: 'operator_focus', title: 'High priority focus node', target: 'http://127.0.0.1:1/api/a', vulnClass: 'xss', specialist: 'injection', priority: 1, direction: 'focus-high' });
    const low = t.platform.exploration.create({ taskId: task.id, kind: 'operator_focus', title: 'Lower priority focus node', target: 'http://127.0.0.1:1/api/b', vulnClass: 'authz', specialist: 'authz', priority: 3, direction: 'focus-low' });
    const before = t.platform.planner.scoreFrontier(taskRow);
    const beforeHigh = before.find((x) => x.node.id === high.id)!;
    const beforeLow = before.find((x) => x.node.id === low.id)!;
    assert.ok(beforeHigh.score > beforeLow.score);

    const hybrid = t.platform.planner.planCycle(taskRow, {
      trigger: 'hybrid_test', mode: 'hybrid', model: 'mock-model', promptVersionId: 'pv-test', tokensIn: 10, tokensOut: 5, maxDispatch: 1,
      modelProposals: [
        { action: 'suppress', node_id: high.id, reason: 'Planner model suppresses this node as lower expected value for this cycle.' },
        { action: 'prioritize', node_id: low.id, priority: 1, reason: 'Planner model prioritizes cross-identity authorization coverage.' },
        { action: 'create_intent', title: 'Verify out-of-scope rejection', target: 'https://evil.example/out', vuln_class: 'authz', specialist: 'authz', priority: 1, reason: 'This out-of-scope target must be rejected by validation.' },
        { action: 'create_intent', title: 'Check scope target export authz', target: '/api/export', vuln_class: 'authz', specialist: 'authz', priority: 1, reason: 'Export endpoint needs cross-identity authorization coverage.' },
      ],
    });
    assert.equal(hybrid.mode, 'hybrid');
    assert.equal(hybrid.selected.length, 1);
    const afterHigh = t.platform.planner.scoreFrontier(t.platform.tasks.get(task.id)!).find((x) => x.node.id === high.id)!;
    const afterLow = t.platform.planner.scoreFrontier(t.platform.tasks.get(task.id)!).find((x) => x.node.id === low.id)!;
    assert.ok(afterHigh.score < beforeHigh.score, 'suppress proposal measurably lowers target node score');
    assert.ok(afterLow.score > beforeLow.score, 'prioritize proposal measurably raises target node score');
    assert.ok(afterHigh.rationale.some((r) => /planner structured proposal adjustment/.test(r)));
    assert.equal(hybrid.selected[0]!.node.id, low.id, 'prioritize+suppress proposals change which node is selected');
    assert.ok(hybrid.decisions.some((d) => d.action === 'apply_proposal_prioritize' && d.nodeId === low.id));
    assert.ok(hybrid.decisions.some((d) => d.action === 'apply_proposal_suppress' && d.nodeId === high.id));
    assert.ok(hybrid.decisions.some((d) => d.action === 'apply_proposal_create_intent' && /export/i.test(String(d.title))));
    assert.ok(hybrid.decisions.some((d) => d.action === 'reject_proposal' && /outside task scope/i.test(String(d.reason))));
    // Unknown model node ID is rejected; a hybrid cycle with no applied proposal must be honestly labeled deterministic.
    const rejectedOnly = t.platform.planner.planCycle(t.platform.tasks.get(task.id)!, { trigger: 'reject_test', mode: 'hybrid', maxDispatch: 1, modelProposals: [{ action: 'prioritize', node_id: 'xpl_ffffffffffffffff', reason: 'Hallucinated node ID must not influence selection.' }] });
    assert.equal(rejectedOnly.mode, 'deterministic');
    assert.ok(rejectedOnly.decisions.some((d) => d.action === 'hybrid_output_labeled_deterministic'));
    assert.ok(rejectedOnly.decisions.some((d) => d.action === 'reject_proposal'));
    const noProposals = t.platform.planner.planCycle(t.platform.tasks.get(task.id)!, { trigger: 'narrative_test', mode: 'hybrid', maxDispatch: 1 });
    assert.equal(noProposals.mode, 'deterministic');
    assert.ok(noProposals.decisions.some((d) => d.action === 'hybrid_output_labeled_deterministic'));
    // Ledger records the honest mode.
    const cycles = t.platform.plannerCycles.list(task.id, 20);
    assert.ok(cycles.some((c) => c.mode === 'hybrid' && c.trigger === 'hybrid_test'));
    assert.ok(cycles.some((c) => c.mode === 'deterministic' && c.trigger === 'reject_test'));
  } finally { await t.close(); }
});

test('0.4.0 lifecycle/discovery workflow: lifecycle stages, idempotent discovery seeding, bounded discovery budget persisted and depth clamped', { timeout: 60000 }, async () => {
  const dataDir = makeTempDir('drift-lifecycle-040-');
  const lab = createLab(); await lab.start();
  let t = await startTestServer({ dataDir, });
  let projectId = ''; let taskId = '';
  try {
    const project = await t.api('POST', '/api/projects', { name: 'Lifecycle discovery project' });
    projectId = project.id;
    const task = await t.api('POST', '/api/tasks', { projectId, title: 'Lifecycle discovery budget task', targets: [lab.url], scope: [{ type: 'url', value: lab.url }], authorized: true, authorizationNote: 'Owned local lab test target', allowStateChanges: true, maxTurns: 30 });
    taskId = task.id;
    t.platform.tasks.update(taskId, { status: 'running', phase: 'planning', startedAt: nowIso() });
    const tok = randomToken(24);
    t.platform.tasks.setAgentAuth(taskId, hashToken(tok), 'assessment');

    // Settings expose bounded discovery budget/depth.
    const saved = await t.api('PUT', '/api/settings', { discoveryMaxRequests: 2, discoveryMaxDepth: 1 });
    assert.equal(saved.discoveryMaxRequests, 2);
    assert.equal(saved.discoveryMaxDepth, 1);
    const clamped = await t.api('PUT', '/api/settings', { discoveryMaxRequests: 2, discoveryMaxDepth: 99 });
    assert.equal(clamped.discoveryMaxDepth, 4);
    await t.api('PUT', '/api/settings', { discoveryMaxRequests: 2, discoveryMaxDepth: 1 });

    let taskRow = t.platform.tasks.get(taskId) as Task;
    let lifecycle = t.platform.planner.lifecycleState(taskRow);
    assert.equal(lifecycle.stage, 'discovery');
    assert.ok(lifecycle.stages.find((s) => s.stage === 'discovery')!.recommendations.some((r) => /drift_recon/i.test(r)));

    // Planner seed creates one discovery workflow node per scope target; re-running is idempotent/re-entrant.
    const seeded1 = t.platform.planner.seed(taskRow);
    const discoveryNodes = seeded1.filter((n) => n.metadata?.lifecycleStage === 'discovery' && n.metadata?.discoveryWorkflow === true);
    assert.ok(discoveryNodes.length >= 1, 'seed created lifecycle discovery node');
    assert.equal(discoveryNodes[0]!.specialist, 'recon');
    assert.equal(discoveryNodes[0]!.metadata.discoveryWorkflow, true);
    const seeded2 = t.platform.planner.seed(t.platform.tasks.get(taskId)!);
    assert.equal(seeded2.filter((n) => n.metadata?.lifecycleStage === 'discovery').length, 0, 'discovery seed is idempotent');

    const plannerLifecycle = await agentTool(t, taskId, 'assessment', tok, 'drift_planner', { action: 'lifecycle' });
    assert.equal(plannerLifecycle.ok, true);
    assert.equal(plannerLifecycle.data.stage, 'discovery');

    // Discovery budget: two recon actions allowed; third is blocked and state survives restart.
    const r1 = await agentTool(t, taskId, 'assessment', tok, 'drift_recon', { action: 'fingerprint', url: `${lab.url}/` });
    assert.equal(r1.ok, true, r1.text);
    const r2 = await agentTool(t, taskId, 'assessment', tok, 'drift_recon', { action: 'openapi', url: `${lab.url}/openapi.json` });
    assert.equal(r2.ok, true, r2.text);
    const r3 = await agentTool(t, taskId, 'assessment', tok, 'drift_recon', { action: 'robots', url: `${lab.url}/` });
    assert.equal(r3.ok, false);
    assert.match(r3.text, /discovery.*budget exhausted/i);
    taskRow = t.platform.tasks.get(taskId) as Task;
    assert.equal(taskRow.runState.discoveryActionsUsed, 2);
    assert.equal(taskRow.runState.discoveryBudgetMax, 2);
    lifecycle = t.platform.planner.lifecycleState(taskRow);
    assert.deepEqual(lifecycle.discoveryBudget, { used: 2, max: 2, remaining: 0 });
    assert.notEqual(lifecycle.stage, 'discovery', 'discovery assets moved lifecycle forward');
    assert.ok(['mapping', 'testing'].includes(lifecycle.stage));
    assert.ok(Number(lifecycle.stages.find((s) => s.stage === 'mapping')!.evidence.parameters) >= 1, 'OpenAPI ingestion populated mapping parameters');
    const events = t.platform.tasks.listEvents(taskId, { limit: 200 });
    assert.ok(events.some((e) => e.type === 'discovery_budget_warning'));
    assert.ok(events.some((e) => e.type === 'discovery_budget_exhausted'));

    // Lifecycle planner sees recommendation progression and detail API includes lifecycleState.
    const detail: any = await t.api('GET', `/api/tasks/${taskId}`);
    assert.ok(detail.lifecycleState && typeof detail.lifecycleState.stage === 'string');
    assert.equal(detail.lifecycleState.discoveryBudget.used, 2);

    // Restart preserves discovery budget usage and lifecycle state (recoverable/re-entrant).
    await t.close({ keepFiles: true });
    t = await startTestServer({ dataDir });
    const afterRestart = t.platform.tasks.get(taskId)!;
    assert.equal(afterRestart.runState.discoveryActionsUsed, 2);
    const lifecycleAfter = t.platform.planner.lifecycleState(afterRestart);
    assert.equal(lifecycleAfter.discoveryBudget.used, 2);
    t.platform.tasks.update(taskId, { status: 'running', phase: 'planning' });
    const tok2 = randomToken(24);
    t.platform.tasks.setAgentAuth(taskId, hashToken(tok2), 'assessment');
    const r4 = await agentTool(t, taskId, 'assessment', tok2, 'drift_recon', { action: 'robots', url: `${lab.url}/` });
    assert.equal(r4.ok, false, 'budget remains enforced after restart');
    assert.match(r4.text, /discovery.*budget exhausted/i);
  } finally { await t.close(); await lab.close(); }
});
