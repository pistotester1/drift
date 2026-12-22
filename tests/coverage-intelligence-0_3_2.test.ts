import test from 'node:test';
import assert from 'node:assert/strict';
import { startTestServer, type TestServer } from './helpers/harness.js';
import { createLab } from './helpers/lab.js';
import { makeTempDir } from './helpers/harness.js';
import { Database } from '../src/server/db.js';
import { coverageGapHandle, inferCoverageClasses, normalizeCoverageLocation } from '../src/server/repositories/coverage.js';
import { hashToken, randomToken, nowIso } from '../src/server/crypto.js';
import type { Task } from '../src/shared/types.js';

async function agentTool(t: TestServer, taskId: string, role: string, token: string, name: string, args: Record<string, unknown> = {}): Promise<any> {
  const r = await t.request('POST', `/internal/agent/tools/${name}`, { taskId, role, toolName: name, args }, { token: null, headers: { 'x-agent-token': token } });
  assert.equal(r.status, 200, `${name} HTTP ${r.status}`);
  return r.data;
}

test('coverage intelligence 0.3.2: 40-parameter endpoint stays open per parameter/location/class/auth-state; one tested parameter never closes it', async () => {
  const t = await startTestServer();
  try {
    const project = await t.api('POST', '/api/projects', { name: 'Coverage parameter awareness' });
    const task = await t.api('POST', '/api/tasks', { projectId: project.id, title: '40-parameter coverage test', targets: ['http://127.0.0.1:1'], authorized: true, authorizationNote: 'owned local test', allowStateChanges: true, maxTurns: 20 });
    const taskId = task.id as string;
    const params = [
      'tenant_id', 'file_path',
      ...Array.from({ length: 10 }, (_, i) => `status_${i + 1}`),
      ...Array.from({ length: 10 }, (_, i) => `q_${i + 1}`),
      ...Array.from({ length: 10 }, (_, i) => `filter_${i + 1}`),
      ...Array.from({ length: 8 }, (_, i) => `sort_${i + 1}`),
    ];
    assert.equal(params.length, 40);
    const ingested = t.platform.coverage.ingestParameters(taskId, { endpoint: '/api/orders', method: 'GET', source: 'openapi', parameters: params.map((name) => ({ name, location: 'query', required: true })) });
    assert.equal(ingested.registered, 40);
    assert.equal(t.platform.coverage.listParameters(taskId, { endpoint: '/api/orders' }).length, 40);
    assert.deepEqual(inferCoverageClasses('tenant_id', 'query', '/api/orders', 'GET'), ['authz']);
    assert.deepEqual(inferCoverageClasses('q_1', 'query', '/api/orders', 'GET'), ['xss', 'injection']);
    assert.ok(inferCoverageClasses('status_1', 'query', '/api/orders', 'GET').includes('business_logic'));
    assert.equal(normalizeCoverageLocation('request-body'), 'json');

    let summary = t.platform.coverage.summary(taskId);
    assert.equal(summary.parameters?.total, 40);
    assert.equal(summary.parameters?.tested, 0);
    assert.equal(summary.parameters?.untested.length, 40);
    assert.equal(summary.parameterGaps?.length, 40);
    const frontier = t.platform.coverage.intelligenceFrontier(taskId);
    assert.equal(frontier.filter((g) => g.endpoint === '/api/orders').length, 40);
    assert.ok(frontier.some((g) => g.parameter === 'q_1' && g.location === 'query' && g.missingClasses.includes('xss')));
    assert.ok(frontier.some((g) => g.parameter === 'tenant_id' && g.missingAuthStates.includes('other_identity')));

    // Record one parameter cell with real evidence; the other 39 parameters and remaining classes/auth states stay open.
    const traffic = t.platform.traffic.add({ taskId, role: 'assessment', method: 'GET', url: 'http://127.0.0.1:1/api/orders?status_1=paid', requestHeaders: { cookie: '[REDACTED]', 'x-drift-request-fingerprint': 'fp-alice-1234' }, requestBody: null, status: 200, responseHeaders: { 'content-type': 'application/json' }, responseBody: '{"orders":[]}', responseTruncated: false, durationMs: 5, error: null, agentName: 'assessment', sessionId: 'sess-cov', runId: null, toolName: 'drift_http' });
    t.platform.coverage.upsert({ taskId, endpoint: '/api/orders', method: 'GET', vulnClass: 'business_logic', identity: 'alice', identityFp: 'fp-alice-1234', parameter: 'status_1', location: 'query', authState: 'authenticated', status: 'negative', result: 'baseline status filter behaves normally', source: 'hunting:test', evidenceTrafficIds: [traffic.id] });
    summary = t.platform.coverage.summary(taskId);
    assert.equal(summary.parameters?.tested, 1);
    assert.ok((summary.parameters?.untested.length ?? 0) >= 39);
    assert.ok(summary.parameterGaps!.some((g) => g.parameter === 'q_10'));
    assert.ok(summary.parameterGaps!.some((g) => g.parameter === 'filter_1'));
    assert.ok(summary.parameterGaps!.some((g) => g.parameter === 'status_1' && g.missingClasses.includes('injection')));
    assert.ok((summary.gaps.find((g) => g.endpoint === '/api/orders')?.missingParameters?.length ?? 0) >= 39, 'endpoint gap lists all still-missing parameters');
    assert.ok((summary.openCells ?? 0) > 0);

    // Closure requires evidence or justified waiver; candidate/verified/falsified always require evidence.
    assert.throws(() => t.platform.coverage.upsert({ taskId, endpoint: '/api/orders', method: 'GET', vulnClass: 'xss', identity: 'alice', parameter: 'q_2', location: 'query', status: 'negative' }), /evidence|waiver/i);
    assert.throws(() => t.platform.coverage.upsert({ taskId, endpoint: '/api/orders', method: 'GET', vulnClass: 'xss', identity: 'alice', parameter: 'q_2', location: 'query', status: 'candidate', waiverReason: 'candidate cannot be waived without evidence' }), /evidence/i);
    t.platform.coverage.upsert({ taskId, endpoint: '/api/orders', method: 'GET', vulnClass: 'xss', identity: 'alice', parameter: 'q_2', location: 'query', status: 'negative', waiverReason: 'Endpoint temporarily unavailable during this controlled run.' });
    summary = t.platform.coverage.summary(taskId);
    assert.ok((summary.waivedCells ?? 0) >= 1);
    assert.ok(summary.parameterGaps!.some((g) => g.parameter === 'q_2' && g.missingAuthStates.includes('authenticated')), 'a waiver closes only the anonymous/key cell it was recorded for, not authenticated coverage');

    // Location awareness: coverage for q_1 in header does not close q_1@query.
    t.platform.coverage.upsert({ taskId, endpoint: '/api/orders', method: 'GET', vulnClass: 'xss', identity: 'alice', parameter: 'q_1', location: 'header', authState: 'authenticated', status: 'negative', evidenceTrafficIds: [traffic.id] });
    summary = t.platform.coverage.summary(taskId);
    assert.ok(summary.parameterGaps!.some((g) => g.parameter === 'q_1' && g.location === 'query' && g.missingClasses.includes('xss')));
    // Closing q_1@query requires all inferred classes and required auth state.
    t.platform.coverage.upsert({ taskId, endpoint: '/api/orders', method: 'GET', vulnClass: 'xss', identity: 'alice', parameter: 'q_1', location: 'query', authState: 'authenticated', status: 'negative', evidenceTrafficIds: [traffic.id] });
    t.platform.coverage.upsert({ taskId, endpoint: '/api/orders', method: 'GET', vulnClass: 'injection', identity: 'alice', parameter: 'q_1', location: 'query', authState: 'authenticated', status: 'negative', evidenceTrafficIds: [traffic.id] });
    summary = t.platform.coverage.summary(taskId);
    assert.ok(!summary.parameterGaps!.some((g) => g.parameter === 'q_1' && g.location === 'query'), 'q_1 is fully closed only when its classes and required auth state are covered');

    // Identity/auth-state awareness: tenant_id requires authenticated + other_identity.
    t.platform.coverage.upsert({ taskId, endpoint: '/api/orders', method: 'GET', vulnClass: 'authz', identity: 'alice', identityFp: 'fp-alice-1234', parameter: 'tenant_id', location: 'query', authState: 'authenticated', status: 'negative', evidenceTrafficIds: [traffic.id] });
    summary = t.platform.coverage.summary(taskId);
    let tenantGap = summary.parameterGaps!.find((g) => g.parameter === 'tenant_id');
    assert.ok(tenantGap);
    assert.deepEqual(tenantGap!.missingAuthStates, ['other_identity']);
    t.platform.coverage.upsert({ taskId, endpoint: '/api/orders', method: 'GET', vulnClass: 'authz', identity: 'bob', identityFp: 'fp-bob-5678', parameter: 'tenant_id', location: 'query', authState: 'other_identity', status: 'negative', evidenceTrafficIds: [traffic.id] });
    summary = t.platform.coverage.summary(taskId);
    assert.ok(!summary.parameterGaps!.some((g) => g.parameter === 'tenant_id'));
    assert.ok(summary.parameterGaps!.some((g) => g.parameter === 'status_1'));
    assert.ok((summary.byLocation?.query ?? 0) >= 4);
    assert.ok((summary.byAuthState?.authenticated ?? 0) >= 1 && (summary.byAuthState?.other_identity ?? 0) >= 1);
    assert.ok((summary.byIdentity?.alice ?? 0) >= 1 && (summary.byIdentity?.bob ?? 0) >= 1);

    // Parameter-aware planner seeding and distinct finish-gate coverage handles.
    const taskRow = t.platform.tasks.get(taskId) as Task;
    const seeded = t.platform.planner.seed(taskRow);
    const paramNodes = seeded.filter((n) => n.kind === 'coverage_gap' && n.metadata?.parameter);
    assert.ok(paramNodes.length >= 1, 'planner seeds parameter-specific coverage gap nodes');
    assert.ok(paramNodes.every((n) => n.metadata.location && /@/.test(n.title)));
    const blockers = t.platform.planner.finishBlockers(taskRow);
    assert.ok(blockers.coverageGaps.some((g) => g.parameter));
    const handles = blockers.coverageGaps.map((g) => coverageGapHandle(g));
    assert.equal(new Set(handles).size, handles.length, 'every parameter/location gap has a distinct blocker handle');
    assert.ok(handles.some((h) => /^coverage:GET \/api\/orders \S+@query$/.test(h)));
  } finally { await t.close(); }
});

test('coverage intelligence 0.3.2: OpenAPI/GraphQL/structured hunting ingestion, API/detail/report integration and parameter inventory', { timeout: 60000 }, async () => {
  const lab = createLab(); await lab.start();
  const t = await startTestServer();
  try {
    const project = await t.api('POST', '/api/projects', { name: 'Coverage recon ingestion' });
    const task = await t.api('POST', '/api/tasks', { projectId: project.id, title: 'Coverage recon ingestion task', targets: [lab.url], scope: [{ type: 'url', value: lab.url }], authorized: true, authorizationNote: 'owned lab', allowStateChanges: true, maxTurns: 30 });
    t.platform.tasks.update(task.id, { status: 'running', phase: 'testing', startedAt: nowIso() });
    const tok = randomToken(24);
    t.platform.tasks.setAgentAuth(task.id, hashToken(tok), 'assessment');

    // OpenAPI ingestion through recon action.
    const oa = await agentTool(t, task.id, 'assessment', tok, 'drift_recon', { action: 'openapi', url: `${lab.url}/openapi.json` });
    assert.equal(oa.ok, true, oa.text);
    const oaParams = t.platform.coverage.listParameters(task.id, { endpoint: '/api/orders/{id}', method: 'GET' });
    assert.ok(oaParams.some((p) => p.parameter === 'id' && p.location === 'path' && p.source === 'openapi'), JSON.stringify(oaParams));
    assert.ok(!t.platform.coverage.listParameters(task.id, { endpoint: '/api/orders/{id}', method: 'DELETE' }).some((p) => p.location === 'json'), 'OpenAPI path parameter is not misclassified as JSON body');

    // GraphQL introspection ingestion registers query/mutation fields and arguments with graphql location.
    const gql = await agentTool(t, task.id, 'assessment', tok, 'drift_recon', { action: 'graphql', url: `${lab.url}/graphql` });
    assert.equal(gql.ok, true, gql.text);
    const gqlParams = t.platform.coverage.listParameters(task.id, { endpoint: '/graphql', method: 'POST' });
    assert.ok(gqlParams.some((p) => p.parameter === 'deleteOrder' && p.location === 'graphql' && p.source === 'graphql'), JSON.stringify(gqlParams.slice(0, 10)));
    assert.ok(gqlParams.some((p) => p.parameter === 'deleteOrder.id' && p.location === 'graphql' && p.source === 'graphql'));
    assert.ok(gqlParams.some((p) => p.parameter === 'user.id'));
    assert.equal(gqlParams.find((p) => p.parameter === 'deleteOrder.id')?.metadata.operationType, 'mutation');

    // Structured hunting coverage write includes parameter/location/identity fingerprint/evidence.
    const xss = await agentTool(t, task.id, 'assessment', tok, 'drift_test', { action: 'xss_scan', url: `${lab.url}/search`, parameter: 'q' });
    assert.equal(xss.ok, true, xss.text);
    const entries = t.platform.coverage.list(task.id, { endpoint: '/search', vulnClass: 'xss' });
    const xssEntry = entries.find((e) => e.parameter === 'q' && e.location === 'query');
    assert.ok(xssEntry, JSON.stringify(entries));
    assert.equal(xssEntry!.methodology, 'xss_scan');
    assert.equal(xssEntry!.source, 'hunting:xss_scan');
    assert.ok((xssEntry!.evidenceTrafficIds?.length ?? 0) >= 1);
    assert.ok((xssEntry!.identityFp?.length ?? 0) >= 1);

    // Manual parameter ingestion API and coverage API/detail output.
    const manual = await t.api('POST', `/api/tasks/${task.id}/coverage/parameters`, { endpoint: '/api/manual/{id}', method: 'POST', source: 'manual-test', parameters: [{ name: 'id', location: 'path', required: true }, { name: 'role', location: 'json' }, { name: 'url', location: 'json' }] });
    assert.equal(manual.registered, 3);
    const covApi = await t.api('GET', `/api/tasks/${task.id}/coverage`);
    assert.ok((covApi.summary.parameters?.total ?? 0) >= 8);
    assert.ok(Array.isArray(covApi.parameters) && covApi.parameters.length >= 8);
    assert.ok(Array.isArray(covApi.summary.parameterGaps) && covApi.summary.parameterGaps.length >= 1);
    assert.ok(covApi.entries.some((e: any) => e.parameter === 'q' && e.location === 'query'));
    const detail = await t.api('GET', `/api/tasks/${task.id}`);
    assert.ok(Array.isArray(detail.coverageParameters) && detail.coverageParameters.some((p: any) => p.parameter === 'url' && p.location === 'json'));
    // API rejects closure without evidence unless justified waiver.
    const noEvidence = await t.request('POST', `/api/tasks/${task.id}/coverage`, { endpoint: '/api/manual/{id}', method: 'POST', vulnClass: 'authz', parameter: 'role', location: 'json', status: 'tested' });
    assert.equal(noEvidence.status, 400);
    const waived = await t.api('POST', `/api/tasks/${task.id}/coverage`, { endpoint: '/api/manual/{id}', method: 'POST', vulnClass: 'authz', parameter: 'role', location: 'json', authState: 'authenticated', status: 'tested', waiverReason: 'Role parameter requires a dedicated admin test account not available in this run.' });
    assert.equal(waived.entry.waiverReason.length > 8, true);

    // Report integration includes coverage ledger and parameter gaps.
    const reports = await t.platform.reports.generate({ projectId: project.id, taskId: task.id, title: 'Coverage integration report', formats: ['markdown', 'json'], actor: 'test' });
    const md = reports.find((r) => r.format === 'markdown')!;
    const mdContent = t.platform.reports.read(md.id).content;
    assert.match(mdContent, /Coverage ledger \(parameter \/ location \/ identity \/ auth-state aware\)/);
    assert.match(mdContent, /Parameters: \*\*\d+\/\d+\*\* tested/);
    assert.match(mdContent, /Open parameter-level coverage gaps|Endpoint coverage gaps/);
    const jsonReport = reports.find((r) => r.format === 'json')!;
    const parsed = JSON.parse(t.platform.reports.read(jsonReport.id).content);
    assert.ok(parsed.coverage.ledger && parsed.coverage.ledger.parameterTotal >= 8);
  } finally { await t.close(); await lab.close(); }
});

test('coverage intelligence 0.3.2: v5 test_coverage migration to schema v6 preserves rows and adds location/identity/artifact/waiver dimensions', async () => {
  const dataDir = makeTempDir('drift-coverage-migrate-');
  let projectId = ''; let taskId = ''; let oldCoverageId = '';
  let t = await startTestServer({ dataDir });
  try {
    const project = await t.api('POST', '/api/projects', { name: 'Coverage migration project' });
    projectId = project.id;
    const task = await t.api('POST', '/api/tasks', { projectId, title: 'Coverage migration task', targets: ['http://127.0.0.1:1'], scope: [{ type: 'url', value: 'http://127.0.0.1:1' }], authorized: true, authorizationNote: 'owned migration test', maxTurns: 5 });
    taskId = task.id;
    const entry = t.platform.coverage.upsert({ taskId, endpoint: '/api/preserved', method: 'GET', vulnClass: 'xss', identity: 'alice', parameter: 'q', location: 'query', authState: 'authenticated', status: 'tested', waiverReason: 'migration fixture without captured traffic' });
    oldCoverageId = entry.id;
  } finally { await t.close({ keepFiles: true }); }
  {
    const db = new Database(`${dataDir}/drift.db`);
    db.exec('PRAGMA foreign_keys = OFF;');
    db.exec(`
      CREATE TABLE test_coverage_v5 (id TEXT PRIMARY KEY, task_id TEXT NOT NULL, run_id TEXT, endpoint TEXT NOT NULL, method TEXT NOT NULL DEFAULT 'GET', vuln_class TEXT NOT NULL DEFAULT 'general', identity TEXT NOT NULL DEFAULT 'default', asset TEXT NOT NULL DEFAULT '', parameter TEXT NOT NULL DEFAULT '', auth_state TEXT NOT NULL DEFAULT 'anonymous', role TEXT NOT NULL DEFAULT '', methodology TEXT NOT NULL DEFAULT '', verification_state TEXT NOT NULL DEFAULT 'unverified', status TEXT NOT NULL DEFAULT 'tested', result TEXT NOT NULL DEFAULT 'observed', notes TEXT NOT NULL DEFAULT '', evidence_traffic_ids_json TEXT NOT NULL DEFAULT '[]', created_at TEXT NOT NULL, updated_at TEXT NOT NULL);
      INSERT INTO test_coverage_v5(id, task_id, endpoint, method, vuln_class, identity, parameter, auth_state, status, result, notes, evidence_traffic_ids_json, created_at, updated_at)
        SELECT id, task_id, endpoint, method, vuln_class, identity, parameter, auth_state, status, result, notes, evidence_traffic_ids_json, created_at, updated_at FROM test_coverage;
      DROP TABLE test_coverage;
      ALTER TABLE test_coverage_v5 RENAME TO test_coverage;
      DROP TABLE IF EXISTS endpoint_parameters;
      INSERT INTO schema_meta(key, value) VALUES ('schema_version', '5') ON CONFLICT(key) DO UPDATE SET value = '5';
    `);
    db.close();
  }
  t = await startTestServer({ dataDir });
  try {
    assert.equal(t.platform.db.get<{ value: string }>(`SELECT value FROM schema_meta WHERE key = 'schema_version'`)?.value, '10');
    assert.ok(t.platform.db.columnNames('test_coverage').includes('location'));
    assert.ok(t.platform.db.columnNames('test_coverage').includes('identity_fp'));
    assert.ok(t.platform.db.columnNames('test_coverage').includes('evidence_artifact_ids_json'));
    assert.ok(t.platform.db.columnNames('test_coverage').includes('waiver_reason'));
    assert.ok(t.platform.db.columnNames('endpoint_parameters').includes('metadata_json'));
    const preserved = t.platform.coverage.get(oldCoverageId);
    assert.ok(preserved);
    assert.equal(preserved!.endpoint, '/api/preserved');
    assert.equal(preserved!.parameter, 'q');
    assert.equal(preserved!.location, '');
    // New dimensions work after migration.
    const reg = t.platform.coverage.ingestParameters(taskId, { endpoint: '/api/preserved', method: 'POST', source: 'openapi', parameters: [{ name: 'bodyField', location: 'json' }] });
    assert.equal(reg.registered, 1);
    assert.equal(t.platform.coverage.summary(taskId).parameters?.total, 1);
    // Reopen idempotently.
    await t.close({ keepFiles: true });
    t = await startTestServer({ dataDir });
    assert.equal(t.platform.db.get<{ value: string }>(`SELECT value FROM schema_meta WHERE key = 'schema_version'`)?.value, '10');
    assert.equal(t.platform.coverage.listParameters(taskId).length, 1);
    assert.ok(t.platform.projects.get(projectId));
    assert.ok(t.platform.tasks.get(taskId));
  } finally { await t.close(); }
});
