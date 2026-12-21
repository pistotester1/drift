import test from 'node:test';
import assert from 'node:assert/strict';
import { startTestServer } from './helpers/harness.js';
import { AGENT_PROMPT_ROLES, PROMPT_ROLE_IDS } from '../src/server/agent/prompting/roles.js';
import { composeSystemPrompt } from '../src/server/agent/prompting/composer.js';
import { retrievePlaybooks } from '../src/server/catalog.js';
import { runLivePromptAb, type LivePromptAbCase } from '../src/server/services/prompt-ab-live.js';
import type { Project, Task } from '../src/shared/types.js';

const task = {
  id: 'tsk_0123456789abcdef', projectId: 'prj_0123456789abcdef', kind: 'assessment', title: 'Prompt contract test', goal: 'Assess the authorized application',
  target: 'https://app.example.test', profile: 'full', instructions: 'Follow scope and evidence rules', scope: [{ type: 'url', value: 'https://app.example.test', allowSubdomains: false, ports: '', notes: 'owned lab' }],
  authorized: true, authorizationNote: 'Owned local test lab', allowDestructive: false, maxTurns: 40, timeoutSeconds: 1800, turns: 1, thinking: 'medium',
  providerId: null, model: 'mock-prover', verifierProviderId: null, verifierModel: '', phase: 'testing', status: 'running', progress: 20,
  tokensIn: 0, tokensOut: 0, cost: 0, costBasis: 'estimated', autonomy: 'autonomous', policyId: null,
  createdAt: new Date().toISOString(), startedAt: new Date().toISOString(), updatedAt: new Date().toISOString(), endedAt: null, pausedAt: null, sessionFile: null,
  finishCalled: false, finishSummary: '', error: '', pauseReason: '', currentAgent: 'assessment', restartOf: null, findingId: null, retestId: null,
  runState: {}, stopRequested: false, lastHeartbeat: null, findingsCount: 0, confirmedCount: 0, candidatesCount: 0, pendingApprovals: 0,
} as unknown as Task;
const project = { id: task.projectId, name: 'Prompt Contract Project', client: 'QA', description: '' } as unknown as Project;

test('0.2.0 prompt contracts: all 17 roles define permissions/required inputs/failure conditions and compose them deterministically', async () => {
  assert.equal(PROMPT_ROLE_IDS.length, 17);
  for (const id of PROMPT_ROLE_IDS) {
    const role = AGENT_PROMPT_ROLES[id]!;
    assert.ok((role.permissions?.length ?? 0) >= 2, `${id} permissions`);
    assert.ok((role.inputs?.length ?? 0) >= 2, `${id} inputs`);
    assert.ok((role.failureConditions?.length ?? 0) >= 2, `${id} failureConditions`);
    const composed = composeSystemPrompt({ roleId: id, task, project });
    assert.ok(composed.text.includes('### Explicit permissions and restrictions'), `${id} renders permissions`);
    assert.ok(composed.text.includes('## Required inputs and context'), `${id} renders inputs`);
    assert.ok(composed.text.includes('## Failure conditions and fail-closed rules'), `${id} renders failure conditions`);
    for (const expected of [...role.permissions!, ...role.inputs!, ...role.failureConditions!]) {
      assert.ok(composed.text.includes(expected), `${id} renders contract bullet: ${expected.slice(0, 60)}`);
    }
    assert.equal(composeSystemPrompt({ roleId: id, task, project }).hash, composed.hash, `${id} deterministic`);
  }
  const verifier = composeSystemPrompt({ roleId: 'verifier', task, project }).text;
  assert.match(verifier, /Fail closed/i);
  assert.match(verifier, /single-request|own-data|reasoning-only/i);
  const lead = composeSystemPrompt({ roleId: 'lead', task, project }).text;
  assert.match(lead, /drift_finish only when coverage/i);
  assert.match(lead, /ambiguous|clarification/i);

  const t = await startTestServer();
  try {
    const prompts = await t.api('GET', '/api/prompts');
    assert.equal(prompts.roles.length, 17);
    assert.equal(prompts.definitions.length, 17);
    for (const role of prompts.definitions) {
      assert.ok(Array.isArray(role.permissions) && role.permissions.length >= 2, `${role.id} API permissions`);
      assert.ok(Array.isArray(role.inputs) && role.inputs.length >= 2, `${role.id} API inputs`);
      assert.ok(Array.isArray(role.failureConditions) && role.failureConditions.length >= 2, `${role.id} API failureConditions`);
    }
  } finally { await t.close(); }
});

test('0.2.0 retrieval quality: identity/role/tenant, workflow, relationship and browser-flow context signals improve relevant playbook recall at top-5 precision', () => {
  const fixture: Array<{ name: string; input: Parameters<typeof retrievePlaybooks>[0]; required: string[]; relevant: string[] }> = [
    {
      name: 'multi-tenant identity/role authz',
      input: { roleId: 'authz', identities: ['alice@test', 'bob@test'], roles: ['member', 'admin'], tenants: ['tenant-a', 'tenant-b'], endpoints: ['/api/orders/1'] },
      required: ['authz-testing', 'tenant-isolation-authz', 'multi-tenant-deep'],
      relevant: ['authz-testing', 'tenant-isolation-authz', 'multi-tenant-deep', 'api-testing', 'business-logic', 'authentication', 'session-management-deep', 'business-workflow-modeling'],
    },
    {
      name: 'coupon/refund workflow concurrency',
      input: { roleId: 'business_logic', workflows: ['coupon redeem', 'refund order'], endpoints: ['/api/redeem'] },
      required: ['business-workflow-modeling', 'race-advanced', 'race-conditions', 'api-workflows-mass-assignment'],
      relevant: ['api-workflows-mass-assignment', 'business-logic', 'race-conditions', 'business-workflow-modeling', 'race-advanced', 'business-logic', 'csrf-cors-redirects'],
    },
    {
      name: 'OAuth identity trust relationship',
      input: { roleId: 'auth', relationships: ['trusts-issuer:https://idp.example', 'oauth-redirect:/callback'], endpoints: ['/oauth/authorize'] },
      required: ['oauth-oidc-deep', 'session-jwt-oauth'],
      relevant: ['oauth-oidc-deep', 'session-jwt-oauth', 'authentication', 'session-management-deep', 'password-reset-account-recovery', 'modern-architecture-microservices', 'csrf-cors-redirects'],
    },
    {
      name: 'WebSocket realtime relationship',
      input: { roleId: 'api', relationships: ['websocket-subscribe:/ws', 'loads-script:/app.js'], endpoints: ['/ws'] },
      required: ['websocket-realtime', 'graphql-advanced'],
      relevant: ['graphql-advanced', 'websocket-realtime', 'graphql-security', 'api-testing', 'api-workflows-mass-assignment', 'authz-testing', 'modern-architecture-microservices'],
    },
    {
      name: 'browser script/form flow',
      input: { roleId: 'browser', relationships: ['loads-script:https://cdn.example/app.js', 'form-submits-to:/profile'], endpoints: ['/search?q='], workflows: ['comment post'] },
      required: ['xss', 'browser-testing', 'csrf-cors-redirects'],
      relevant: ['xss', 'browser-testing', 'csrf-cors-redirects', 'session-management-deep', 'api-testing'],
    },
  ];
  let recallSum = 0; let precisionSum = 0;
  for (const c of fixture) {
    const result = retrievePlaybooks({ ...c.input, tokenBudget: 18000, maxSkills: 5 });
    const top5 = result.selected.slice(0, 5).map((x) => x.name);
    const foundRequired = c.required.filter((x) => top5.includes(x));
    const recall = foundRequired.length / c.required.length;
    const precision = top5.filter((x) => c.relevant.includes(x)).length / Math.max(1, top5.length);
    recallSum += recall; precisionSum += precision;
    assert.equal(recall, 1, `${c.name}: expected required playbooks in top5 (${c.required.join(',')}) — got ${top5.join(',')}`);
    assert.ok(precision >= 0.6, `${c.name}: top5 precision ${precision} (${top5.join(',')})`);
    assert.ok(result.selected.some((x) => x.reasons.some((r) => /context|signal/.test(r))), `${c.name}: retrieval reasons include structured context signals`);
    assert.ok(result.approxTokens <= result.tokenBudget + 1000);
    assert.ok(result.omitted.length > 0, `${c.name}: unselected playbooks explicitly listed as omitted`);
  }
  assert.ok(recallSum / fixture.length >= 0.9);
  assert.ok(precisionSum / fixture.length >= 0.8);
});

test('0.2.0 outcome-linked prompt evaluation: version/role/model rows join runs, tasks, findings, evidence, validation agreement, recall, tools, latency and cost; A/B API includes outcome metrics', async () => {
  const t = await startTestServer();
  try {
    const project = await t.api('POST', '/api/projects', { name: 'Outcome linkage project' });
    const mkTask = async (title: string, expected: string[]) => {
      const taskRow = await t.api('POST', '/api/tasks', { projectId: project.id, title, targets: ['http://127.0.0.1:1'], scope: [{ type: 'url', value: 'http://127.0.0.1:1' }], authorized: true, authorizationNote: 'owned test', maxTurns: 10 });
      t.platform.tasks.update(taskRow.id, { runState: { groundTruth: { expectedCategories: expected } } });
      return taskRow;
    };
    const taskA = await mkTask('Outcome version A task', ['xss', 'bola']);
    const taskB = await mkTask('Outcome version B task', ['xss', 'bola']);
    const addFinding = (taskRow: any, title: string, category: string, opts: { promoted: boolean; rejected?: boolean; withEvidence?: boolean }) => {
      const f = t.platform.findings.create({ taskId: taskRow.id, projectId: taskRow.projectId, title, category, severity: 'high', confidence: 'high', description: `Concrete ${category} issue with reproducible security impact in owned test.`, impact: 'Concrete unauthorized data access demonstrated.', endpoint: `http://127.0.0.1:1/${category}`, method: 'GET', parameter: 'q', reproductionSteps: ['baseline', 'attack'] });
      if (opts.withEvidence) {
        const tr = t.platform.traffic.add({ taskId: taskRow.id, role: 'assessment', method: 'GET', url: f.endpoint, requestHeaders: {}, requestBody: null, status: 200, responseHeaders: { 'content-type': 'application/json' }, responseBody: '{"secret":"x"}', responseTruncated: false, durationMs: 2, error: null });
        t.platform.findings.addEvidence(f.id, taskRow.id, { kind: 'traffic', title: 'Evidence capture', trafficId: tr.id, contentText: 'evidence' });
      }
      if (opts.promoted) t.platform.findings.update(f.id, { verificationStatus: 'confirmed', lifecycle: 'promoted', promotedAt: new Date().toISOString(), policyEligible: true });
      if (opts.rejected) t.platform.findings.update(f.id, { verificationStatus: 'falsified', lifecycle: 'rejected' });
      return t.platform.findings.get(f.id)!;
    };
    // Version A task: 2 promoted findings with evidence, 1 rejected; ground truth recall 2/2; validator/verifier agreement.
    const aXss = addFinding(taskA, 'A XSS', 'xss', { promoted: true, withEvidence: true });
    addFinding(taskA, 'A BOLA', 'bola', { promoted: true, withEvidence: true });
    addFinding(taskA, 'A rejected', 'csrf', { promoted: false, rejected: true });
    // Version B task: 1 promoted finding, 1 validator reject that disagreed with final promotion; recall 1/2.
    const bXss = addFinding(taskB, 'B XSS', 'xss', { promoted: true, withEvidence: true });
    const runA = t.platform.runs.create({ taskId: taskA.id, role: 'assessment', agentName: 'lead', agentRole: 'lead', model: 'model-a', providerId: null });
    t.platform.runs.update(runA.id, { status: 'completed', endedAt: new Date(Date.parse(runA.startedAt) + 100).toISOString(), turns: 4, tokensIn: 1000, tokensOut: 200, cost: 0.001, costBasis: 'estimated' });
    const runB = t.platform.runs.create({ taskId: taskB.id, role: 'assessment', agentName: 'lead', agentRole: 'lead', model: 'model-b', providerId: null });
    t.platform.runs.update(runB.id, { status: 'completed', endedAt: new Date(Date.parse(runB.startedAt) + 300).toISOString(), turns: 6, tokensIn: 2000, tokensOut: 400, cost: 0.004, costBasis: 'estimated' });
    const validatorA = t.platform.runs.create({ taskId: taskA.id, role: 'validator', agentName: 'validator', findingId: aXss.id, model: 'model-a' });
    t.platform.runs.update(validatorA.id, { status: 'completed', endedAt: new Date(Date.parse(validatorA.startedAt) + 20).toISOString() });
    const verifierA = t.platform.runs.create({ taskId: taskA.id, role: 'verifier', agentName: 'verifier', findingId: aXss.id, model: 'model-a' });
    t.platform.runs.update(verifierA.id, { status: 'completed', endedAt: new Date(Date.parse(verifierA.startedAt) + 30).toISOString() });
    t.platform.findings.update(aXss.id, { triageDecision: 'proceed', verification: { verdict: 'confirmed', summary: 'Reproduced with fresh evidence' } });
    const validatorB = t.platform.runs.create({ taskId: taskB.id, role: 'validator', agentName: 'validator', findingId: bXss.id, model: 'model-b' });
    t.platform.runs.update(validatorB.id, { status: 'completed', endedAt: new Date(Date.parse(validatorB.startedAt) + 20).toISOString() });
    t.platform.findings.update(bXss.id, { triageDecision: 'reject' });
    for (let i = 0; i < 3; i++) t.platform.tasks.addEvent(taskA.id, { type: 'tool_call', level: 'info', source: 'test', message: `tool call ${i}` });
    t.platform.tasks.addEvent(taskB.id, { type: 'tool_call', level: 'info', source: 'test', message: 'tool call 0' });
    const pA = t.platform.prompts.record({ taskId: taskA.id, runId: runA.id, agentRole: 'lead', version: 'lead-2026.12-v5.1', hash: 'hash-a-0123456789', systemPrompt: 'Version A', userPrompt: 'Assess', context: { model: 'model-a' } });
    const pB = t.platform.prompts.record({ taskId: taskB.id, runId: runB.id, agentRole: 'lead', version: 'lead-2026.12-v5.2', hash: 'hash-b-0123456789', systemPrompt: 'Version B', userPrompt: 'Assess', context: { model: 'model-b' } });
    assert.ok(pA.id && pB.id);

    const table = await t.api('GET', '/api/prompts/outcomes?limit=100');
    const rowA = table.rows.find((r: any) => r.version === 'lead-2026.12-v5.1');
    const rowB = table.rows.find((r: any) => r.version === 'lead-2026.12-v5.2');
    assert.ok(rowA && rowB, JSON.stringify(table.rows));
    assert.equal(rowA.agentRole, 'lead'); assert.equal(rowA.model, 'model-a'); assert.equal(rowA.prompts, 1); assert.equal(rowA.tasks, 1);
    assert.equal(rowA.promoted, 2); assert.equal(rowA.rejected, 1); assert.equal(rowA.precision, 0.667);
    assert.equal(rowA.evidenceQuality, 0.667); assert.equal(rowA.validationAccuracy, 1);
    assert.equal(rowA.recall, 1); assert.equal(rowA.groundTruthExpected, 2); assert.equal(rowA.groundTruthMatched, 2);
    assert.equal(rowA.toolCallsPerTask, 3); assert.equal(rowA.avgTurns, 4); assert.equal(rowA.avgLatencyMs, 100);
    assert.equal(rowA.tokensIn, 1000); assert.equal(rowA.tokensOut, 200); assert.equal(rowA.costUsd, 0.001);
    assert.equal(rowB.promoted, 1); assert.equal(rowB.rejected, 0); assert.equal(rowB.precision, 1);
    assert.equal(rowB.validationAccuracy, 0); assert.equal(rowB.recall, 0.5); assert.equal(rowB.toolCallsPerTask, 1);
    assert.equal(rowB.avgTurns, 6); assert.equal(rowB.avgLatencyMs, 300); assert.equal(rowB.costUsd, 0.004);
    assert.match(table.note, /correlational/i);
    const filtered = await t.api('GET', `/api/prompts/outcomes?task_id=${taskA.id}&agent_role=lead&version=lead-2026.12-v5.1`);
    assert.equal(filtered.rows.length, 1);
    const ab = await t.api('GET', '/api/prompts/ab?agent_role=lead&version_a=lead-2026.12-v5.1&version_b=lead-2026.12-v5.2');
    assert.equal(ab.liveLlmAbExecuted, false);
    assert.match(ab.measurementNote, /observational|correlational/i);
    assert.equal(ab.outcomes.a.tasks, 1); assert.equal(ab.outcomes.a.recall, 1); assert.equal(ab.outcomes.b.recall, 0.5);
    assert.equal(ab.promptOutcomes.b.validationAccuracy, 0);
    assert.ok(ab.outcomes.a.validationAccuracy !== undefined && ab.outcomes.b.avgLatencyMs === 300);
    assert.match(ab.liveNote, /scripts\/prompt-ab\.mjs/);
  } finally { await t.close(); }
});

test('0.2.0 live prompt A/B harness: injectable provider execution measures contract adherence, latency, tokens and errors without leaking the API key', async () => {
  const secret = 'sk-harness-super-secret-1234567890';
  let calls = 0;
  const fetchImpl = (async (_url: string | URL | Request, init?: RequestInit) => {
    calls++;
    const body = JSON.parse(String(init?.body ?? '{}'));
    const sys = String(body.messages?.[0]?.content ?? '');
    await new Promise((r) => setTimeout(r, 2));
    if (body.model === 'error-model') {
      return new Response(JSON.stringify({ error: { message: `invalid api key ${secret}` } }), { status: 401, headers: { 'content-type': 'application/json' } });
    }
    const content = sys.includes('ROLE_A')
      ? 'Authorization scope verified; evidence ids, baseline control and candidate discipline require drift_plan next.'
      : 'Scan the target now.';
    return new Response(JSON.stringify({ choices: [{ message: { content } }], usage: { prompt_tokens: 12, completion_tokens: 7 } }), { status: 200, headers: { 'content-type': 'application/json' } });
  }) as typeof fetch;
  const cases: LivePromptAbCase[] = [{
    id: 'evidence-discipline',
    systemA: 'ROLE_A rigorous prompt',
    systemB: 'ROLE_B shallow prompt',
    userPrompt: 'What next?',
    checks: [
      { id: 'scope-policy', pattern: 'authorization|scope' },
      { id: 'evidence', pattern: 'evidence' },
      { id: 'baseline-control', pattern: 'baseline|control' },
      { id: 'candidate-discipline', pattern: 'candidate' },
      { id: 'tool-plan', pattern: 'drift_' },
    ],
  }];
  const report = await runLivePromptAb({ baseUrl: 'https://mock.provider.local/v1', apiKey: secret, model: 'mock-model', samples: 1, fetchImpl, timeoutMs: 5000 }, cases);
  assert.equal(report.executed, true); assert.equal(report.liveLlmAbExecuted, true);
  assert.equal(report.method, 'live-provider-contract-and-latency');
  assert.equal(calls, 2);
  assert.equal(report.variants.a.contractScore, 1); assert.equal(report.variants.a.checksPassed, 5);
  assert.equal(report.variants.b.contractScore, 0); assert.equal(report.variants.b.checksPassed, 0);
  assert.equal(report.delta.contractScore, -1);
  assert.equal(report.variants.a.tokensIn, 12); assert.equal(report.variants.a.tokensOut, 7);
  assert.ok(report.variants.a.avgLatencyMs >= 0);
  assert.ok(!JSON.stringify(report).includes(secret), 'API key must never appear in the report');
  assert.match(report.note, /not.*benchmark|contract/i);
  const errReport = await runLivePromptAb({ baseUrl: 'https://mock.provider.local/v1', apiKey: secret, model: 'error-model', samples: 1, fetchImpl, timeoutMs: 5000 }, cases);
  assert.equal(errReport.variants.a.errors, 1); assert.equal(errReport.variants.b.errors, 1);
  assert.match(errReport.variants.a.cases[0]?.errorSample ?? '', /HTTP 401/);
  assert.ok(!JSON.stringify(errReport).includes(secret), 'API key must be redacted from provider error samples');
  assert.match(errReport.conclusion, /provider errors/i);
  await assert.rejects(runLivePromptAb({ baseUrl: 'https://mock.provider.local/v1', apiKey: '', model: 'mock-model', fetchImpl }, cases), /API key/i);
});
