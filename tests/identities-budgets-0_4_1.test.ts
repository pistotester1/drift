import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import http from 'node:http';
import { startTestServer, makeTempDir, type TestServer } from './helpers/harness.js';
import { createLab } from './helpers/lab.js';
import { createBenchmarkLab } from './helpers/benchmark-lab.js';
import { hashToken, randomToken, nowIso } from '../src/server/crypto.js';
import { sortVerificationQueue, scoreVerificationPriority } from '../src/server/services/verification-priority.js';
import type { Finding, Task } from '../src/shared/types.js';

async function agentTool(t: TestServer, taskId: string, role: string, token: string, name: string, args: Record<string, unknown> = {}): Promise<any> {
  const r = await t.request('POST', `/internal/agent/tools/${name}`, { taskId, role, toolName: name, args }, { token: null, headers: { 'x-agent-token': token } });
  assert.equal(r.status, 200, `${name} HTTP ${r.status}`);
  return r.data;
}

test('0.4.1 first-class encrypted identities: encrypted at rest, API/tool never return secrets, stored refs work in authz/hunting, refresh and restart persistence', { timeout: 60000 }, async () => {
  const dataDir = makeTempDir('drift-identities-041-');
  const lab = createBenchmarkLab(); await lab.start();
  const refreshServer = http.createServer(async (req, res) => {
    let raw = ''; for await (const c of req) raw += c;
    if (req.url === '/token' && req.method === 'POST') {
      res.writeHead(200, { 'content-type': 'application/json' });
      res.end(JSON.stringify({ access_token: 'refreshed-token-secret-xyz', token_type: 'Bearer', echoedBodyBytes: raw.length }));
      return;
    }
    res.writeHead(404); res.end('{}');
  });
  await new Promise<void>((resolve) => refreshServer.listen(0, '127.0.0.1', () => resolve()));
  const refreshPort = (refreshServer.address() as { port: number }).port;
  const refreshUrl = `http://127.0.0.1:${refreshPort}`;
  let t = await startTestServer({ dataDir });
  let taskId = '';
  try {
    const project = await t.api('POST', '/api/projects', { name: 'Identity lifecycle' });
    const task = await t.api('POST', '/api/tasks', { projectId: project.id, title: 'Encrypted identities task', targets: [lab.url], scope: [{ type: 'url', value: lab.url }, { type: 'url', value: refreshUrl }], authorized: true, authorizationNote: 'Owned local lab and refresh fixture', allowStateChanges: true, maxTurns: 30 });
    taskId = task.id;
    t.platform.tasks.update(taskId, { status: 'running', phase: 'testing', startedAt: nowIso() });
    const tok = randomToken(24);
    t.platform.tasks.setAgentAuth(taskId, hashToken(tok), 'assessment');

    const alice = await t.api('POST', `/api/tasks/${taskId}/identities`, { name: 'alice', headers: { Cookie: 'sid=alice', 'X-Custom-Tenant-Key': 'custom-secret-material' }, safe_headers: { 'x-test-client': 'drift' }, auth_state: 'authenticated', auth_role: 'owner', tenant: 'tenant-alpha' });
    const bob = await t.api('POST', `/api/tasks/${taskId}/identities`, { name: 'bob', headers: { Cookie: 'sid=bob' }, auth_state: 'other_identity', auth_role: 'member', tenant: 'tenant-beta' });
    const refresher = await t.api('POST', `/api/tasks/${taskId}/identities`, { name: 'refresher', headers: { Authorization: 'Bearer old-refresh-token-secret' }, refresh: { url: `${refreshUrl}/token`, method: 'POST', headers: { 'content-type': 'application/json' }, body: '{}', responseMap: { header: 'Authorization', path: 'access_token', prefix: 'Bearer ' } } });
    const outsider = await t.api('POST', `/api/tasks/${taskId}/identities`, { name: 'outsider-refresh', headers: { Authorization: 'Bearer outsider-secret' }, refresh: { url: 'http://127.0.0.1:9/token', method: 'GET', responseMap: { header: 'Authorization', path: 'token', prefix: 'Bearer ' } } });
    for (const item of [alice, bob, refresher, outsider]) {
      assert.equal(item.hasSecret, true);
      assert.equal(/(?:sid=|old-refresh-token|refreshed-token|outsider-secret)/.test(JSON.stringify(item)), false, 'public identity API must never return secret values');
      assert.ok(item.secretHint.includes('Cookie') || item.secretHint.includes('Authorization'));
    }
    assert.equal(alice.safeHeaders['x-test-client'], 'drift');
    assert.equal('X-Custom-Tenant-Key' in alice.safeHeaders, false, 'provided request headers are encrypted even when the header name is not on a fixed sensitive-name list');
    assert.equal(alice.role, 'owner');
    assert.equal(alice.tenant, 'tenant-alpha');
    assert.equal(refresher.refreshConfigured, true);

    // Raw database row stores ciphertext, not plaintext.
    const row = t.platform.db.get<{ secret_encrypted: string }>(`SELECT secret_encrypted FROM task_identities WHERE id = ?`, alice.id)!;
    assert.match(row.secret_encrypted, /^v1:/);
    assert.equal(row.secret_encrypted.includes('sid=alice'), false);
    const resolvedAlice = t.platform.identities.resolve(taskId, 'alice')!;
    assert.equal(resolvedAlice.headers.Cookie, 'sid=alice');
    assert.equal(resolvedAlice.headers['X-Custom-Tenant-Key'], 'custom-secret-material');
    assert.equal(resolvedAlice.headers['x-test-client'], 'drift');
    assert.equal(row.secret_encrypted.includes('custom-secret-material'), false);

    // Stored identity refs work through drift_identity tool, drift_http and drift_test authz_matrix; traffic remains redacted.
    const listRes = await agentTool(t, taskId, 'assessment', tok, 'drift_identity', { action: 'list' });
    assert.equal(listRes.ok, true);
    assert.equal(listRes.data.some((x: any) => x.name === 'alice'), true);
    assert.equal(/sid=alice/.test(listRes.text), false);
    // CLI parity: list identities (JSON) never exposes secret values and supports add/remove through the REST API.
    const { execFile } = await import('node:child_process');
    const runCli = (args: string[]): Promise<{ stdout: string; stderr: string }> => new Promise((resolve, reject) => {
      execFile(process.execPath, ['bin/drift.js', '--url', t.baseUrl, '--data-dir', dataDir, '--json', ...args], { cwd: process.cwd(), timeout: 20000 }, (err, stdout, stderr) => err ? reject(new Error(`${(err as Error).message}\n${stderr}`)) : resolve({ stdout, stderr }));
    });
    const cli = await runCli(['identities', 'list', taskId]);
    const cliList = JSON.parse(cli.stdout);
    assert.equal(cliList.some((x: any) => x.name === 'alice' && x.hasSecret), true);
    assert.equal(/sid=alice|custom-secret-material/.test(cli.stdout), false);
    const cliAdded = await runCli(['identities', 'add', taskId, '--name', 'cli-user', '--header', 'Authorization: Bearer cli-secret-token', '--auth-state', 'authenticated', '--auth-role', 'member']);
    assert.equal(/cli-secret-token/.test(cliAdded.stdout), false);
    assert.equal(t.platform.identities.resolve(taskId, 'cli-user')!.headers.Authorization, 'Bearer cli-secret-token');
    await runCli(['identities', 'remove', 'cli-user', '--task', taskId]);
    assert.equal(t.platform.identities.resolve(taskId, 'cli-user'), undefined);
    const cliReadded = await t.api('POST', `/api/tasks/${taskId}/identities`, { name: 'cli-user', headers: { Cookie: 'sid=reused-name' } });
    assert.equal(t.platform.identities.resolve(taskId, 'cli-user')!.headers.Cookie, 'sid=reused-name');
    await t.api('DELETE', `/api/identities/${cliReadded.id}`);
    const httpRes = await agentTool(t, taskId, 'assessment', tok, 'drift_http', { method: 'GET', url: `${lab.url}/api/orders/1`, identity: 'alice' });
    assert.equal(httpRes.ok, true, httpRes.text);
    assert.equal(httpRes.data.status, 200);
    const storedHttp = t.platform.traffic.get(httpRes.data.traffic_id)!;
    assert.equal(storedHttp.requestHeaders.cookie, '[REDACTED]');
    assert.equal(JSON.stringify(storedHttp.requestHeaders).includes('sid=alice'), false);
    assert.equal(JSON.stringify(storedHttp.requestHeaders).includes('custom-secret-material'), false);
    assert.equal(storedHttp.requestHeaders['x-drift-identity-label'], 'alice');
    const authz = await agentTool(t, taskId, 'assessment', tok, 'drift_test', { action: 'authz_matrix', url: lab.url, endpoints: [{ method: 'GET', path: '/api/orders/1' }], identity_refs: ['alice', 'bob'], baseline_identity: 'alice', expect_denied_for: ['bob'] });
    assert.equal(authz.ok, true, authz.text);
    assert.ok(authz.data.observations.some((o: any) => o.status === 'candidate'), JSON.stringify(authz.data.observations));
    for (const id of new Set(authz.data.observations.flatMap((o: any) => o.evidenceTrafficIds ?? []))) {
      const tr = t.platform.traffic.get(String(id));
      if (!tr) continue;
      assert.equal(JSON.stringify(tr.requestHeaders).includes('sid=alice'), false);
      assert.equal(JSON.stringify(tr.requestHeaders).includes('sid=bob'), false);
    }

    // Refresh: in-scope configured URL updates encrypted credentials; out-of-scope refresh is rejected.
    const refreshed = await t.api('POST', `/api/identities/${refresher.id}/refresh`, {});
    assert.equal(refreshed.refreshStatus, 'ok');
    assert.ok(refreshed.lastRefreshAt);
    assert.equal(/refreshed-token-secret-xyz/.test(JSON.stringify(refreshed)), false);
    assert.equal(t.platform.identities.resolve(taskId, 'refresher')!.headers.Authorization, 'Bearer refreshed-token-secret-xyz');
    const badRefresh = await t.request('POST', `/api/identities/${outsider.id}/refresh`, {});
    assert.equal(badRefresh.status, 400);
    assert.match(String(badRefresh.data?.error?.message ?? badRefresh.data?.message ?? JSON.stringify(badRefresh.data)), /outside task scope|scope/i);
    // Tool refresh works for in-scope identity too.
    const toolRefresh = await agentTool(t, taskId, 'assessment', tok, 'drift_identity', { action: 'refresh', name: 'refresher' });
    assert.equal(toolRefresh.ok, true, toolRefresh.text);
    assert.equal(/refreshed-token-secret-xyz/.test(toolRefresh.text), false);

    // Restart: identities decrypt from persisted master key, refresh state persists, budget-like secrets absent from disk.
    await t.close({ keepFiles: true });
    for (const f of fs.readdirSync(dataDir)) {
      const full = path.join(dataDir, f);
      if (!f.startsWith('drift.db')) continue;
      const bytes = fs.readFileSync(full).toString('latin1');
      assert.equal(bytes.includes('sid=alice'), false, `plaintext identity credential leaked in ${f}`);
      assert.equal(bytes.includes('custom-secret-material'), false, `plaintext custom header credential leaked in ${f}`);
      assert.equal(bytes.includes('old-refresh-token-secret'), false, `old refresh secret leaked in ${f}`);
      assert.equal(bytes.includes('refreshed-token-secret-xyz'), false, `new refresh secret leaked in ${f}`);
    }
    t = await startTestServer({ dataDir });
    const after = t.platform.identities.list(taskId);
    assert.ok(after.some((x) => x.name === 'alice' && x.hasSecret));
    assert.equal(t.platform.identities.resolve(taskId, 'alice')!.headers.Cookie, 'sid=alice');
    assert.equal(t.platform.identities.resolve(taskId, 'refresher')!.headers.Authorization, 'Bearer refreshed-token-secret-xyz');
    assert.equal(t.platform.identities.get(refresher.id)!.refreshStatus, 'ok');
    const detail: any = await t.api('GET', `/api/tasks/${taskId}`);
    assert.ok(Array.isArray(detail.identities) && detail.identities.length === 4);
    assert.equal(/sid=alice|refreshed-token-secret/.test(JSON.stringify(detail.identities)), false);
  } finally {
    if (t) await t.close().catch(() => undefined);
    await new Promise<void>((resolve) => refreshServer.close(() => resolve()));
    await lab.close();
  }
});

test('0.4.1 budgets and verification priority: task-wide token/cost/time budgets block active tools, scope reports limits, and verification queue is deterministic risk-prioritized', async () => {
  const lab = createLab(); await lab.start();
  const t = await startTestServer();
  try {
    const project = await t.api('POST', '/api/projects', { name: 'Budgets and priority' });
    const task = await t.api('POST', '/api/tasks', { projectId: project.id, title: 'Budget enforcement task', targets: [lab.url], scope: [{ type: 'url', value: lab.url }], authorized: true, authorizationNote: 'Owned local lab test target', allowStateChanges: true, maxTurns: 20 });
    const taskId = task.id as string;
    t.platform.tasks.update(taskId, { status: 'running', phase: 'testing', startedAt: nowIso() });
    const tok = randomToken(24);
    t.platform.tasks.setAgentAuth(taskId, hashToken(tok), 'assessment');

    const defaults = await t.api('GET', '/api/settings');
    assert.equal(defaults.maxSpecialistTurns, 8);
    assert.equal(defaults.maxSpecialistDepth, 1);
    assert.equal(defaults.taskMaxTokens, 1_000_000);
    assert.equal(defaults.taskMaxCostUsd, 10);
    const saved = await t.api('PUT', '/api/settings', { maxSpecialistTurns: 4, maxSpecialistDepth: 2, taskMaxTokens: 2000, taskMaxCostUsd: 0.5 });
    assert.equal(saved.maxSpecialistTurns, 4);
    assert.equal(saved.maxSpecialistDepth, 2);
    assert.equal(saved.taskMaxTokens, 2000);
    assert.equal(saved.taskMaxCostUsd, 0.5);
    const clamped = await t.api('PUT', '/api/settings', { maxSpecialistTurns: 999, maxSpecialistDepth: 99, taskMaxTokens: 50, taskMaxCostUsd: 999999 });
    assert.equal(clamped.maxSpecialistTurns, 30);
    assert.equal(clamped.maxSpecialistDepth, 3);
    assert.equal(clamped.taskMaxTokens, 1000);
    assert.equal(clamped.taskMaxCostUsd, 10000);
    await t.api('PUT', '/api/settings', { maxSpecialistTurns: 4, maxSpecialistDepth: 1, taskMaxTokens: 1000, taskMaxCostUsd: 0.5 });

    const scope = await agentTool(t, taskId, 'assessment', tok, 'drift_scope', {});
    assert.equal(scope.ok, true);
    assert.equal(scope.data.limits.maxSpecialistTurns, 4);
    assert.equal(scope.data.limits.maxSpecialistDepth, 1);
    assert.equal(scope.data.limits.taskMaxTokens, 1000);
    assert.equal(scope.data.limits.taskMaxCostUsd, 0.5);
    assert.match(scope.text, /tokens 0\/1000/);

    // Token budget blocks active testing but allows passive finish/coverage reads.
    t.platform.tasks.update(taskId, { tokensIn: 600, tokensOut: 400 });
    const blockedHttp = await agentTool(t, taskId, 'assessment', tok, 'drift_http', { method: 'GET', url: `${lab.url}/api/health` });
    assert.equal(blockedHttp.ok, false);
    assert.match(blockedHttp.text, /BUDGET LIMIT: token budget exhausted \(1000\/1000\)/i);
    const passiveScope = await agentTool(t, taskId, 'assessment', tok, 'drift_scope', {});
    assert.equal(passiveScope.ok, true);
    const events = t.platform.tasks.listEvents(taskId, { limit: 100 });
    assert.ok(events.some((e) => e.type === 'task_budget_exhausted' && e.data?.kind === 'tokens'));
    // Cost budget blocks active testing too.
    t.platform.tasks.update(taskId, { tokensIn: 0, tokensOut: 0, cost: 0.75 });
    const blockedCost = await agentTool(t, taskId, 'assessment', tok, 'drift_test', { action: 'xss_scan', url: `${lab.url}/search`, parameter: 'q' });
    assert.equal(blockedCost.ok, false);
    assert.match(blockedCost.text, /USD cost budget exhausted/i);
    // Time budget blocks active tools when task deadline passed.
    t.platform.tasks.update(taskId, { cost: 0, timeoutSeconds: 30, startedAt: new Date(Date.now() - 120_000).toISOString() });
    const blockedTime = await agentTool(t, taskId, 'assessment', tok, 'drift_recon', { action: 'fingerprint', url: `${lab.url}/` });
    assert.equal(blockedTime.ok, false);
    assert.match(blockedTime.text, /time budget exhausted/i);
    t.platform.tasks.update(taskId, { startedAt: nowIso(), timeoutSeconds: 3600 });
    await t.api('PUT', '/api/settings', { taskMaxTokens: 1_000_000, taskMaxCostUsd: 10 });

    // Verification priority queue: deterministic, explainable, risk/category/evidence/triage ordered with duplicate penalty.
    t.platform.tasks.update(taskId, { phase: 'verification' });
    const low = t.platform.findings.create({ taskId, projectId: project.id, title: 'Low hygiene note', category: 'other', severity: 'low', confidence: 'low', description: 'Low-severity hygiene observation without concrete impact.', impact: 'Minimal.', endpoint: `${lab.url}/health`, method: 'GET', parameter: '', reproductionSteps: ['a', 'b'] });
    const high = t.platform.findings.create({ taskId, projectId: project.id, title: 'High BOLA account access', category: 'bola', severity: 'high', confidence: 'high', description: 'Cross-user account data exposure confirmed candidate.', impact: 'Account data exposure.', endpoint: `${lab.url}/api/orders/1`, method: 'GET', parameter: 'id', reproductionSteps: ['a', 'b'] });
    t.platform.findings.update(high.id, { triageDecision: 'proceed', triagePlan: 'Fresh verifier requests owner baseline and attacker identity for the same object with controls.' });
    const medium = t.platform.findings.create({ taskId, projectId: project.id, title: 'Medium reflected XSS', category: 'xss', severity: 'medium', confidence: 'medium', description: 'Reflected XSS candidate on search page.', impact: 'Script execution in origin.', endpoint: `${lab.url}/search`, method: 'GET', parameter: 'q', reproductionSteps: ['a', 'b'] });
    const duplicate = t.platform.findings.create({ taskId, projectId: project.id, title: 'Duplicate BOLA candidate', category: 'bola', severity: 'high', confidence: 'high', description: 'Possible duplicate of the BOLA candidate.', impact: 'Duplicate.', endpoint: `${lab.url}/api/orders/1`, method: 'GET', parameter: 'id', reproductionSteps: ['a', 'b'] });
    t.platform.findings.update(duplicate.id, { duplicateOf: high.id });
    const duplicateRow = t.platform.findings.get(duplicate.id)!;
    const priorityHigh = scoreVerificationPriority(high);
    const priorityLow = scoreVerificationPriority(low);
    assert.ok(priorityHigh.score > priorityLow.score);
    assert.ok(priorityHigh.rationale.some((r) => /category bola impact weight/.test(r)));
    assert.ok(scoreVerificationPriority(duplicateRow).rationale.some((r) => /duplicate penalty/.test(r)));
    const sorted = sortVerificationQueue([low, duplicateRow, medium, high]);
    assert.equal(sorted[0]!.finding.id, high.id);
    assert.equal(sorted[sorted.length - 1]!.finding.id, low.id);
    const queue: any = await t.api('GET', `/api/tasks/${taskId}/verification-queue`);
    assert.equal(queue.total, 4);
    assert.equal(queue.items[0].finding.id, high.id);
    assert.ok(queue.items[0].priority.score > queue.items[1].priority.score);
    assert.ok(queue.items.every((x: any) => typeof x.priority.rationale?.[0] === 'string'));
  } finally { await t.close(); await lab.close(); }
});
