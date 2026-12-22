// DRIFT 0.3.0 independent benchmark suite.
// All metrics are computed from actual execution in this environment and separated by dataset:
//  - huntingNewClasses / hardNegatives: deterministic engine on the 0.2 local lab (12 classes, positives/matched negatives/hard negatives)
//  - chainGrounding: relationship-grounded cross-host/domain/asset/context chains and negative/pruning checks
//  - statefulLifecycle: validator triage, deterministic verification evidence, retest provenance/evidence checks
//  - recovery: planner lease recovery/stale tokens, provider circuit breaker/capability fallback
//  - performance: cached playbook retrieval, large-graph planner cycle, streamed contained artifact hash timings
//  - realAppGroundTruth: optional Olympus Juice Shop Docker ground-truth factual route/status probes + real httpx adapter
//  - liveModel: optional real provider decision/contract benchmark (only when env key supplied; never stored)
//  - competitorComparison: availability probe and optional operator-configured runs; no invented metrics
import fs from 'node:fs';
import path from 'node:path';
import os from 'node:os';
import { spawnSync } from 'node:child_process';
import crypto from 'node:crypto';
import { startTestServer, freePort, type TestServer } from './harness.js';
import { createLab02 } from './lab-0_2.js';
import { hashToken, randomToken, nowIso, sha256 } from '../../src/server/crypto.js';
import { retrievePlaybooks, skillCacheDiagnostics } from '../../src/server/catalog.js';
import { inspectArtifact } from '../../src/server/services/evidence-analysis.js';
import { validateVerificationEvidenceDeterministically, validateRetestEvidenceDeterministically } from '../../src/server/services/evidence-validation.js';
import { runLiveBenchmark03, type LiveBenchmarkReport } from './live-benchmark-0_3.js';
import { runCompetitorComparison03, type CompetitorReport } from './competitor-0_3.js';
import { VERSION, type Finding, type Task } from '../../src/shared/types.js';

type ToolResponse = { ok: boolean; text: string; data?: any };
interface ScenarioResult {
  id: string; title: string; vulnClass: string; class: string; positive: boolean; hardNegative: boolean; predicted: boolean;
  outcome: 'TP' | 'FP' | 'TN' | 'FN'; expected: string; detected: boolean; note: string; durationMs: number;
  evidenceIds: string[]; evidenceValid: boolean; error?: string; observations: Array<{ status: string; summary: string }>;
}
interface CheckResult { id: string; title: string; group: string; vulnClass: string; expected: boolean; predicted: boolean; passed: boolean; detail: string; durationMs: number; }

async function tool(t: TestServer, taskId: string, role: string, token: string, name: string, args: Record<string, unknown> = {}): Promise<ToolResponse> {
  const r = await t.request('POST', `/internal/agent/tools/${name}`, { taskId, role, toolName: name, args }, { token: null, headers: { 'x-agent-token': token } });
  if (r.status !== 200) throw new Error(`${name} HTTP ${r.status}: ${String(r.data?.error ?? r.data?.text ?? '').slice(0, 200)}`);
  return r.data;
}

function wilson(k: number, n: number): { k: number; n: number; rate: number; ci95: [number, number] } {
  const rate = n > 0 ? k / n : 0;
  if (n === 0) return { k, n, rate: 0, ci95: [0, 0] };
  const z = 1.96; const denom = 1 + (z * z) / n;
  const center = (rate + (z * z) / (2 * n)) / denom;
  const margin = (z * Math.sqrt((rate * (1 - rate)) / n + (z * z) / (4 * n * n))) / denom;
  return { k, n, rate: Number(rate.toFixed(4)), ci95: [Number(Math.max(0, center - margin).toFixed(4)), Number(Math.min(1, center + margin).toFixed(4))] };
}

function confusionFromScenarioResults(results: Array<{ positive: boolean; predicted: boolean }>): Record<string, unknown> {
  const tp = results.filter((r) => r.positive && r.predicted).length;
  const fn = results.filter((r) => r.positive && !r.predicted).length;
  const fp = results.filter((r) => !r.positive && r.predicted).length;
  const tn = results.filter((r) => !r.positive && !r.predicted).length;
  const positives = tp + fn; const negatives = tn + fp; const n = results.length;
  const precision = tp + fp > 0 ? tp / (tp + fp) : 0; const recall = positives > 0 ? tp / positives : 0;
  const fpr = negatives > 0 ? fp / negatives : 0; const fnr = positives > 0 ? fn / positives : 0; const accuracy = n > 0 ? (tp + tn) / n : 0;
  return { scenarios: n, positives, negatives, tp, fp, tn, fn, precision: Number(precision.toFixed(4)), recall: Number(recall.toFixed(4)), fpr: Number(fpr.toFixed(4)), fnr: Number(fnr.toFixed(4)), accuracy: Number(accuracy.toFixed(4)), confidenceIntervals: { precision: wilson(tp, tp + fp), recall: wilson(tp, positives), fpr: wilson(fp, negatives), accuracy: wilson(tp + tn, n) } };
}
function confusionFromChecks(results: CheckResult[]): Record<string, unknown> {
  const tp = results.filter((r) => r.expected && r.predicted).length;
  const fn = results.filter((r) => r.expected && !r.predicted).length;
  const fp = results.filter((r) => !r.expected && r.predicted).length;
  const tn = results.filter((r) => !r.expected && !r.predicted).length;
  const positives = tp + fn; const negatives = tn + fp; const n = results.length;
  const precision = tp + fp > 0 ? tp / (tp + fp) : 0; const recall = positives > 0 ? tp / positives : 0;
  const fpr = negatives > 0 ? fp / negatives : 0; const accuracy = n ? (tp + tn) / n : 0;
  return { scenarios: n, positives, negatives, tp, fp, tn, fn, precision: Number(precision.toFixed(4)), recall: Number(recall.toFixed(4)), fpr: Number(fpr.toFixed(4)), fnr: positives ? Number((fn / positives).toFixed(4)) : 0, accuracy: Number(accuracy.toFixed(4)), confidenceIntervals: { precision: wilson(tp, tp + fp), recall: wilson(tp, positives), fpr: wilson(fp, negatives), accuracy: wilson(tp + tn, n) } };
}

function jwtToken(expired: boolean): string {
  const header = Buffer.from(JSON.stringify({ alg: 'HS256', typ: 'JWT' })).toString('base64url');
  const payload = Buffer.from(JSON.stringify({ sub: 'alice', role: 'user', exp: Math.floor(Date.now() / 1000) + (expired ? -3600 : 3600) })).toString('base64url');
  return `${header}.${payload}.${Buffer.from('sig').toString('base64url')}`;
}

interface ScenarioDef {
  id: string; vulnClass: string; positive: boolean; hardNegative?: boolean; note: string;
  args: (labUrl: string) => Record<string, unknown>;
}
const HUNTING_SCENARIOS: ScenarioDef[] = [
  { id: '03-jwt-none-positive', vulnClass: 'jwt_trust', positive: true, note: 'Unsigned alg=none token accepted by vulnerable JWT endpoint (paired token probes).', args: (u) => ({ action: 'jwt_trust', url: `${u}/api/auth/jwt-vuln`, method: 'GET' }) },
  { id: '03-jwt-safe-negative', vulnClass: 'jwt_trust', positive: false, note: 'Safe JWT endpoint rejects expired tokens and tampered claims.', args: (u) => ({ action: 'jwt_trust', url: `${u}/api/auth/jwt-safe`, method: 'GET', token: jwtToken(true) }) },
  { id: '03-oauth-redirect-positive', vulnClass: 'oauth', positive: true, note: 'OAuth authorize accepts attacker-host redirect_uri variants while legit baseline stays on-origin.', args: (u) => ({ action: 'oauth_redirect', url: `${u}/oauth/authorize`, client_id: 'drift-client', redirect_uri: `${u}/callback` }) },
  { id: '03-oauth-safe-negative', vulnClass: 'oauth', positive: false, note: 'Safe authorize enforces exact registered redirect_uri.', args: (u) => ({ action: 'oauth_redirect', url: `${u}/oauth/authorize-safe`, client_id: 'drift-client', redirect_uri: `${u}/callback` }) },
  { id: '03-graphql-authz-positive', vulnClass: 'graphql_authz', positive: true, note: 'GraphQL adminUser field exposes sensitive fields to bob where control denied and baseline me returned less data; batch accepted.', args: (u) => ({ action: 'graphql_authz', url: `${u}/graphql-vuln`, query: '{ adminUser { id email role secret } }', baseline_query: '{ me { id email role } }', baseline_headers: { Cookie: 'sid=alice' }, attack_headers: { Cookie: 'sid=bob' }, batch: true }) },
  { id: '03-graphql-safe-negative', vulnClass: 'graphql_authz', positive: false, note: 'Safe GraphQL enforces field authorization and disables batching.', args: (u) => ({ action: 'graphql_authz', url: `${u}/graphql-safe`, query: '{ adminUser { id email role secret } }', baseline_query: '{ me { id email role } }', baseline_headers: { Cookie: 'sid=alice' }, attack_headers: { Cookie: 'sid=bob' }, batch: true }) },
  { id: '03-upload-positive', vulnClass: 'file_upload', positive: true, note: 'Unsafe upload accepts HTML file and serves active marker with text/html.', args: (u) => ({ action: 'file_upload', url: `${u}/upload-vuln` }) },
  { id: '03-upload-safe-negative', vulnClass: 'file_upload', positive: false, note: 'Safe upload rejects dangerous active/executable file extensions.', args: (u) => ({ action: 'file_upload', url: `${u}/upload-safe` }) },
  { id: '03-download-positive', vulnClass: 'file_download', positive: true, note: 'Authorization flaw allows bob to download sensitive file where anonymous control denied.', args: (u) => ({ action: 'file_download', url: `${u}/download-vuln/secret.txt`, method: 'GET', control_headers: {}, baseline_headers: { Cookie: 'sid=alice' }, attack_headers: { Cookie: 'sid=bob' } }) },
  { id: '03-download-safe-negative', vulnClass: 'file_download', positive: false, note: 'Safe download endpoint denies non-owner bob.', args: (u) => ({ action: 'file_download', url: `${u}/download-safe/secret.txt`, method: 'GET', control_headers: {}, baseline_headers: { Cookie: 'sid=alice' }, attack_headers: { Cookie: 'sid=bob' } }) },
  { id: '03-websocket-positive', vulnClass: 'websocket', positive: true, note: 'WebSocket upgrade allows unauthenticated and cross-origin credentialed handshakes (HTTP 101).', args: (u) => ({ action: 'websocket_authz', url: `${u}/ws-vuln`, baseline_headers: { Cookie: 'sid=alice' }, control_headers: {}, origin: u, attack_origin: 'https://evil.example' }) },
  { id: '03-websocket-safe-negative', vulnClass: 'websocket', positive: false, note: 'Safe WebSocket enforces authentication and same-origin handshake.', args: (u) => ({ action: 'websocket_authz', url: `${u}/ws-safe`, baseline_headers: { Cookie: 'sid=alice' }, control_headers: {}, origin: u, attack_origin: 'https://evil.example' }) },
  { id: '03-api-method-positive', vulnClass: 'api', positive: true, note: 'GET baseline denied but state-changing methods return privileged sensitive data.', args: (u) => ({ action: 'api_methods', url: `${u}/api/method-vuln`, baseline_method: 'GET', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ role: 'admin' }) }) },
  { id: '03-api-method-safe-negative', vulnClass: 'api', positive: false, note: 'Safe API method endpoint returns denied for all methods.', args: (u) => ({ action: 'api_methods', url: `${u}/api/method-safe`, baseline_method: 'GET' }) },
  { id: '03-session-lifecycle-positive', vulnClass: 'session_lifecycle', positive: true, note: 'Logout does not revoke active bearer session.', args: (u) => ({ action: 'session_lifecycle', url: `${u}/api/protected-session`, baseline_headers: { Authorization: 'Bearer sess-active' }, logout_url: `${u}/api/logout-vuln` }) },
  { id: '03-session-lifecycle-safe-negative', vulnClass: 'session_lifecycle', positive: false, note: 'Safe logout revokes active bearer session.', args: (u) => ({ action: 'session_lifecycle', url: `${u}/api/protected-session-safe`, baseline_headers: { Authorization: 'Bearer sess-active-safe' }, logout_url: `${u}/api/logout-safe` }) },
  { id: '03-race-positive', vulnClass: 'race_condition', positive: true, note: 'Concurrent redeem burst produces multiple persisted redemption IDs shown by before/after read-back.', args: (u) => ({ action: 'race', readback_url: `${u}/api/redeem-vuln-state?code=ONCE`, request: { method: 'GET', url: `${u}/api/redeem-vuln?code=ONCE` }, count: 5, expected_success: 1 }) },
  { id: '03-race-safe-negative', vulnClass: 'race_condition', positive: false, note: 'Atomic safe redeem allows one persisted redemption despite concurrent burst.', args: (u) => ({ action: 'race', readback_url: `${u}/api/redeem-safe-state?code=ONCE`, request: { method: 'GET', url: `${u}/api/redeem-safe?code=ONCE` }, count: 5, expected_success: 1 }) },
  { id: '03-cache-positive', vulnClass: 'web_cache_poisoning', positive: true, note: 'Cacheable response stores unkeyed poison header and sequential replay without header returns cached poison.', args: (u) => ({ action: 'cache_probe', url: `${u}/cache-vuln`, method: 'GET' }) },
  { id: '03-cache-safe-negative', vulnClass: 'web_cache_poisoning', positive: false, note: 'Safe cache response does not reflect poison header after replay.', args: (u) => ({ action: 'cache_probe', url: `${u}/cache-safe`, method: 'GET' }) },
  { id: '03-tenant-cross-positive', vulnClass: 'tenant_isolation', positive: true, note: 'Bob session receives Alice tenant-alpha secret/records (true cross-tenant).', args: (u) => ({ action: 'session_compare', url: `${u}/api/tenant-cross`, method: 'GET', baseline_identity: 'alice', attack_identity: 'bob', baseline_headers: { Cookie: 'sid=alice' }, attack_headers: { Cookie: 'sid=bob' }, expect_denied_for: ['bob'] }) },
  { id: '03-tenant-own-safe-negative', vulnClass: 'tenant_isolation', positive: false, note: 'Bob session receives only Bob tenant-beta records (own-tenant response is negative).', args: (u) => ({ action: 'session_compare', url: `${u}/api/tenant-own`, method: 'GET', baseline_identity: 'alice', attack_identity: 'bob', baseline_headers: { Cookie: 'sid=alice' }, attack_headers: { Cookie: 'sid=bob' }, expect_denied_for: ['bob'] }) },
  { id: '03-sqli-bool-positive', vulnClass: 'sqli', positive: true, note: 'Repeated paired true/false controls show stable boolean differential.', args: (u) => ({ action: 'sqli_scan', url: `${u}/api/sqli-bool`, parameter: 'q', repeats: 2 }) },
  { id: '03-sqli-echo-matched-negative', vulnClass: 'sqli', positive: false, note: 'Input reflection echo without error/differential is rejected after echo stripping.', args: (u) => ({ action: 'sqli_scan', url: `${u}/api/sqli-echo`, parameter: 'q', repeats: 2 }) },
  // Hard negatives: tricky response-only / no-store / own-tenant / safely-enforced controls
  { id: '03-hard-sqli-echo-repeats', vulnClass: 'sqli', positive: false, hardNegative: true, note: 'Hard negative: repeated SQLi probes on an echo-only endpoint must stay negative.', args: (u) => ({ action: 'sqli_scan', url: `${u}/api/sqli-echo`, parameter: 'q', repeats: 3 }) },
  { id: '03-hard-race-transient', vulnClass: 'race_condition', positive: false, hardNegative: true, note: 'Hard negative: transient response shows multiple redemptions but persisted read-back state is unchanged (inconclusive, not candidate).', args: (u) => ({ action: 'race', readback_url: `${u}/api/redeem-nostate-state?code=ONCE`, request: { method: 'GET', url: `${u}/api/redeem-nostate?code=ONCE` }, count: 5, expected_success: 1 }) },
  { id: '03-hard-cache-nostore', vulnClass: 'web_cache_poisoning', positive: false, hardNegative: true, note: 'Hard negative: unkeyed reflection with cache-control no-store must not be a cache poisoning candidate.', args: (u) => ({ action: 'cache_probe', url: `${u}/cache-nocache`, method: 'GET' }) },
  { id: '03-hard-tenant-own', vulnClass: 'tenant_isolation', positive: false, hardNegative: true, note: 'Hard negative: attacker receives their own tenant data only; own-tenant marker filter keeps it negative.', args: (u) => ({ action: 'session_compare', url: `${u}/api/tenant-own`, method: 'GET', baseline_identity: 'alice', attack_identity: 'bob', baseline_headers: { Cookie: 'sid=alice' }, attack_headers: { Cookie: 'sid=bob' }, expect_denied_for: ['bob'] }) },
  { id: '03-hard-upload-rejected', vulnClass: 'file_upload', positive: false, hardNegative: true, note: 'Hard negative: active HTML file rejected by safe upload; must not become candidate.', args: (u) => ({ action: 'file_upload', url: `${u}/upload-safe` }) },
  { id: '03-hard-ws-safe', vulnClass: 'websocket', positive: false, hardNegative: true, note: 'Hard negative: safe WebSocket rejects unauthenticated and attacker-origin credentialed upgrades despite valid baseline.', args: (u) => ({ action: 'websocket_authz', url: `${u}/ws-safe`, baseline_headers: { Cookie: 'sid=alice' }, control_headers: {}, origin: u, attack_origin: 'https://evil.example' }) },
];

async function runHuntingSuite(t: TestServer, repeat: number): Promise<{ results: ScenarioResult[]; durationMs: number }> {
  const lab = createLab02(); await lab.start();
  try {
    const project = await t.api('POST', '/api/projects', { name: `0.3 hunting benchmark r${repeat}` });
    const task = await t.api('POST', '/api/tasks', { projectId: project.id, title: `0.3 hunting suite repeat ${repeat}`, targets: [lab.url], scope: [{ type: 'url', value: lab.url }], authorized: true, authorizationNote: 'Owned local benchmark lab', allowStateChanges: true, maxTurns: 50 });
    t.platform.tasks.update(task.id, { status: 'running', phase: 'testing', startedAt: nowIso() });
    const token = randomToken(24); t.platform.tasks.setAgentAuth(task.id, hashToken(token), 'assessment');
    const results: ScenarioResult[] = [];
    const started = Date.now();
    for (const s of HUNTING_SCENARIOS) {
      const sStart = Date.now();
      let res: ToolResponse; let error: string | undefined;
      try { res = await tool(t, task.id, 'assessment', token, 'drift_test', s.args(lab.url)); }
      catch (e) { error = (e as Error).message; res = { ok: false, text: error }; }
      const observations = res.ok ? ((res.data?.observations ?? []) as Array<{ status: string; summary: string; evidenceTrafficIds?: string[] }>) : [];
      const predicted = observations.some((o) => o.status === 'candidate');
      const outcome: ScenarioResult['outcome'] = s.positive ? (predicted ? 'TP' : 'FN') : (predicted ? 'FP' : 'TN');
      const evidenceIds = [...new Set(observations.filter((o) => o.status === 'candidate').flatMap((o) => o.evidenceTrafficIds ?? []))];
      const evidenceValid = evidenceIds.length > 0 ? evidenceIds.every((id) => { const tr = t.platform.traffic.get(id); return Boolean(tr && tr.taskId === task.id); }) : true;
      results.push({ id: `${s.id}-r${repeat}`, title: s.id, vulnClass: s.vulnClass, class: s.vulnClass, positive: s.positive, hardNegative: Boolean(s.hardNegative), predicted, outcome, expected: s.positive ? 'positive' : 'negative control', detected: predicted, note: s.note, durationMs: Date.now() - sStart, evidenceIds, evidenceValid, ...(error ? { error } : {}), observations: observations.map((o) => ({ status: o.status, summary: o.summary.slice(0, 300) })) });
    }
    return { results, durationMs: Date.now() - started };
  } finally { await lab.close(); }
}

async function addPromotedFinding(t: TestServer, task: Task, opts: { title: string; category: string; endpoint: string; description?: string; method?: string; parameter?: string; evidenceNote?: string }): Promise<string> {
  const f = t.platform.findings.create({
    taskId: task.id, projectId: task.projectId, title: opts.title, category: opts.category, severity: 'high', confidence: 'high',
    description: opts.description ?? `Verified ${opts.category} issue on ${opts.endpoint} with reproducible security impact in the authorized lab.`,
    impact: 'Concrete unauthorized data/action impact demonstrated with controls in the authorized lab.', remediation: 'Apply appropriate server-side control.',
    endpoint: opts.endpoint, method: opts.method ?? 'GET', parameter: opts.parameter ?? '', reproductionSteps: ['Baseline request with control', 'Attack request demonstrating concrete impact'],
  });
  const tr = t.platform.traffic.add({ taskId: task.id, role: 'assessment', method: opts.method ?? 'GET', url: opts.endpoint, requestHeaders: {}, requestBody: null, status: 200, responseHeaders: { 'content-type': 'application/json' }, responseBody: opts.evidenceNote ?? '{"email":"owner@example.test","role":"user"}', responseTruncated: false, durationMs: 3, error: null });
  t.platform.findings.addEvidence(f.id, task.id, { kind: 'traffic', title: 'Verified evidence capture', trafficId: tr.id, contentText: opts.evidenceNote ?? 'verified evidence', sha256: sha256(`ev-${f.id}`) });
  t.platform.findings.update(f.id, { verificationStatus: 'confirmed', lifecycle: 'promoted', promotedAt: nowIso(), policyEligible: true, cwe: 'CWE-79' });
  return f.id;
}
async function makeTask(t: TestServer, projectId: string, title: string, target = 'http://127.0.0.1:4100'): Promise<Task> {
  const task = await t.api('POST', '/api/tasks', { projectId, title, targets: [target], scope: [{ type: 'url', value: target }], authorized: true, authorizationNote: 'Owned local benchmark lab', allowStateChanges: true, maxTurns: 40 });
  t.platform.tasks.update(task.id, { status: 'running', phase: 'verification', startedAt: nowIso() });
  return t.platform.tasks.get(task.id)!;
}

async function runChainChecks(t: TestServer): Promise<CheckResult[]> {
  const out: CheckResult[] = [];
  const runOne = async (id: string, expected: boolean, setup: (task: Task, projectId: string) => Promise<{ present: boolean; detail: string }>, title: string) => {
    const start = Date.now();
    const project = await t.api('POST', '/api/projects', { name: `0.3 chain ${id}` });
    const task = await makeTask(t, project.id, `0.3 chain task ${id}`);
    const r = await setup(task, project.id);
    out.push({ id, title, group: 'chainGrounding', vulnClass: 'chain_grounding', expected, predicted: r.present, passed: r.present === expected, detail: r.detail, durationMs: Date.now() - start });
  };
  await runOne('03-chain-same-domain-cross-host', true, async (task) => {
    const leak = await addPromotedFinding(t, task, { title: 'OAuth debug discloses token', category: 'info_disclosure', endpoint: 'http://idp.example.test/oauth/debug', description: 'Leaks an authorization token and callback secret used by downstream API services.' });
    const bola = await addPromotedFinding(t, task, { title: 'BOLA user object API', category: 'bola', endpoint: 'http://api.example.test/api/users/2', parameter: 'id' });
    const chains = t.platform.chainEngine.propose(task);
    const c = chains.find((x) => x.componentFindingIds.includes(leak) && x.componentFindingIds.includes(bola));
    return { present: Boolean(c), detail: c ? `grounded chain ${c.id} relations=${c.relations?.length ?? 0} grounds=${(c.relations?.[0] as any)?.grounds?.map((g: any) => g.kind).join('+')}` : 'no chain proposed' };
  }, 'Same registrable domain + credential context grounds cross-host IdP→API chain');

  await runOne('03-chain-asset-edge-cross-domain', true, async (task, projectId) => {
    const leak = await addPromotedFinding(t, task, { title: 'CDN config leaks service token', category: 'info_disclosure', endpoint: 'http://cdn.thirdparty.test/assets/config', description: 'Configuration leaks a bearer token consumed by the backend service.' });
    const authz = await addPromotedFinding(t, task, { title: 'Broken authorization on accounts API', category: 'authz', endpoint: 'http://backend.other.test/api/accounts/1', parameter: 'id' });
    const a = t.platform.assets.upsert({ projectId, taskId: task.id, type: 'endpoint', value: 'http://cdn.thirdparty.test/assets/config', normalized: 'http://cdn.thirdparty.test/assets/config', source: 'benchmark' });
    const b = t.platform.assets.upsert({ projectId, taskId: task.id, type: 'endpoint', value: 'http://backend.other.test/api/accounts/1', normalized: 'http://backend.other.test/api/accounts/1', source: 'benchmark' });
    t.platform.assets.link(projectId, task.id, a.id, b.id, 'trusts-issuer', { source: 'benchmark' });
    const chains = t.platform.chainEngine.propose(task);
    const c = chains.find((x) => x.componentFindingIds.includes(leak) && x.componentFindingIds.includes(authz));
    return { present: Boolean(c), detail: c ? `asset-edge grounded ${c.id} grounds=${(c.relations?.[0] as any)?.grounds?.map((g: any) => g.kind).join('+')}` : 'no chain proposed' };
  }, 'Attack-surface asset edge grounds a cross-domain chain');

  await runOne('03-chain-unrelated-cross-host-negative', false, async (task) => {
    const leak = await addPromotedFinding(t, task, { title: 'Unrelated public build info', category: 'info_disclosure', endpoint: 'http://unrelated.other.test/status', description: 'Public status page shows build version only; no credentials or tokens are exposed.' });
    const bola = await addPromotedFinding(t, task, { title: 'BOLA on user object API', category: 'bola', endpoint: 'http://api.example.test/api/users/2', parameter: 'id' });
    const chains = t.platform.chainEngine.propose(task);
    const c = chains.find((x) => x.componentFindingIds.includes(leak) && x.componentFindingIds.includes(bola));
    return { present: Boolean(c), detail: c ? `unexpected category-only chain ${c.id}` : 'category-compatible unrelated hosts rejected (no chain)' };
  }, 'Category-compatible findings on unrelated cross-host domains are rejected');

  await runOne('03-chain-rejected-path-pruned-negative', false, async (task, projectId) => {
    const leak = await addPromotedFinding(t, task, { title: 'Reset token leak', category: 'info_disclosure', endpoint: 'http://counter.example.test/api/profile', description: 'Response leaks a password reset token.' });
    const bola = await addPromotedFinding(t, task, { title: 'BOLA account object', category: 'bola', endpoint: 'http://counter.example.test/api/accounts/2', parameter: 'id', description: 'Cross-account access via id parameter.' });
    const prior = t.platform.chains.create({ taskId: task.id, projectId, title: 'Prior rejected leak -> BOLA relation', hypothesis: 'Leaked reset token enables direct BOLA on account object.', severity: 'high', confidence: 'low', combinedImpact: 'Unverified combined impact.', prerequisites: ['Test manually'], testSteps: [{ method: 'GET', url: leak }, { method: 'GET', url: bola }], componentFindingIds: [leak, bola], status: 'rejected', relations: [{ fromFindingId: leak, toFindingId: bola, relation: 'manual-discloses-prerequisite', rule: 'manual-test' }] });
    t.platform.chains.update(prior.id, { status: 'rejected', reasoning: 'Independent chain analyst tested the sequence; the reset token was single-use and could not exercise the BOLA object, so the relation was rejected.', verifiedAt: null });
    const chains = t.platform.chainEngine.propose(task);
    const c = chains.find((x) => x.componentFindingIds.length === 2 && x.componentFindingIds.includes(leak) && x.componentFindingIds.includes(bola));
    return { present: Boolean(c), detail: c ? `rejected pair re-proposed ${c.id}` : 'prior rejected exact pair pruned' };
  }, 'Exact ordered path from a prior rejected chain is pruned');
  return out;
}

async function runStatefulChecks(t: TestServer): Promise<CheckResult[]> {
  const out: CheckResult[] = [];
  const project = await t.api('POST', '/api/projects', { name: '0.3 stateful lifecycle benchmark' });
  const task = await makeTask(t, project.id, '0.3 stateful lifecycle task', 'https://app.example.test');
  const mk = (id: string, title: string, expected: boolean, predicted: boolean, detail: string, vulnClass = 'stateful_lifecycle') => out.push({ id, title, group: 'statefulLifecycle', vulnClass, expected, predicted, passed: expected === predicted, detail, durationMs: 0 });

  // Validator triage gate checks (proceed vs needs_evidence) via real QualityGateService.
  const { QualityGateService } = await import('../../src/server/services/lifecycle.js');
  const qg = new QualityGateService({ findings: t.platform.findings, promotionRetests: t.platform.promotionRetests, lifecycleEvents: t.platform.lifecycleEvents, policies: t.platform.policies, tasks: t.platform.tasks, traffic: t.platform.traffic });
  const baseEvidenceTraffic = t.platform.traffic.add({ taskId: task.id, role: 'assessment', method: 'GET', url: 'https://app.example.test/search?q=hi', requestHeaders: {}, requestBody: null, status: 200, responseHeaders: { 'content-type': 'text/html' }, responseBody: '<html><body>search page</body></html>', responseTruncated: false, durationMs: 2, error: null });
  const mkFinding = (title: string, category = 'xss') => {
    const f = t.platform.findings.create({ taskId: task.id, projectId: project.id, title, category, severity: 'high', confidence: 'high', description: 'Candidate with reproducible security impact in the authorized benchmark scope.', impact: 'Script execution in the origin can perform unauthorized victim actions.', endpoint: 'https://app.example.test/search', method: 'GET', parameter: 'q', reproductionSteps: ['baseline', 'attack'] });
    t.platform.findings.addEvidence(f.id, task.id, { kind: 'traffic', title: 'Assessment capture', trafficId: baseEvidenceTraffic.id, contentText: 'assessment evidence' });
    return f;
  };
  const fProceed = mkFinding('Triage proceed candidate');
  t.platform.findings.update(fProceed.id, { triageDecision: 'proceed', triagePlan: 'Fresh verifier requests baseline and payload; confirm raw executable markup context.' });
  const gateProceed = await qg.evaluate(task, t.platform.findings.get(fProceed.id)!);
  const triageProceedCheck = gateProceed.checks.find((c) => c.id === 'validator_triage');
  mk('03-stateful-triage-proceed', 'Validator proceed with plan passes triage gate check', true, Boolean(triageProceedCheck?.passed), triageProceedCheck?.detail ?? 'missing check');
  const fNeeds = mkFinding('Triage needs_evidence candidate');
  t.platform.findings.update(fNeeds.id, { triageDecision: 'needs_evidence', triagePlan: '' });
  const gateNeeds = await qg.evaluate(task, t.platform.findings.get(fNeeds.id)!);
  const triageNeedsCheck = gateNeeds.checks.find((c) => c.id === 'validator_triage');
  mk('03-stateful-triage-needs-evidence', 'needs_evidence blocks triage gate', false, Boolean(triageNeedsCheck?.passed), triageNeedsCheck?.detail ?? 'missing check');

  // Fresh verification evidence checks.
  const fVerify = mkFinding('Verification provenance candidate');
  const verifyBase = t.platform.traffic.add({ taskId: task.id, role: 'verifier', method: 'GET', url: 'https://app.example.test/search?q=benign', requestHeaders: {}, requestBody: null, status: 200, responseHeaders: { 'content-type': 'text/html' }, responseBody: '<html><body>normal baseline page</body></html>', responseTruncated: false, durationMs: 2, error: null, agentName: 'verifier', sessionId: 'vs1', runId: null, toolName: 'drift_http' });
  const verifyRaw = t.platform.traffic.add({ taskId: task.id, role: 'verifier', method: 'GET', url: 'https://app.example.test/search?q=%3Cscript%3Ealert(1)%3C%2Fscript%3E', requestHeaders: {}, requestBody: null, status: 200, responseHeaders: { 'content-type': 'text/html' }, responseBody: '<html><body>raw <script>alert(1)</script> reflection</body></html>', responseTruncated: false, durationMs: 2, error: null, agentName: 'verifier', sessionId: 'vs1', runId: null, toolName: 'drift_http' });
  const verified = t.platform.findings.update(fVerify.id, { verificationStatus: 'confirmed', lifecycle: 'verified', confidence: 'high', verification: { verdict: 'confirmed', confidence: 'high', reasoning: 'Independent fresh verifier confirmed raw executable script reflection and impact.', sessionId: 'vs1', evidence: { traffic_ids: [verifyBase.id, verifyRaw.id], negative_control: 'Baseline request with benign text did not contain script markup; raw payload differed only in injected context.', impact_assessment: 'Script execution in the victim browser origin enables session/action compromise.', security_relevant: true, reproduced: true, sessionId: 'vs1' } } })!;
  const vChecks = validateVerificationEvidenceDeterministically(task, verified, t.platform.traffic, t.platform.tasks);
  const provOk = vChecks.find((c) => c.id === 'evidence_provenance')?.passed === true && vChecks.find((c) => c.id === 'vulnerability_specific_evidence')?.passed === true;
  mk('03-stateful-fresh-verify-positive', 'Fresh verifier-owned raw XSS evidence with baseline/control passes provenance+vulnerability analyzer', true, provOk, vChecks.find((c) => c.id === 'vulnerability_specific_evidence')?.detail ?? 'missing check');

  const encTraffic = t.platform.traffic.add({ taskId: task.id, role: 'verifier', method: 'GET', url: 'https://app.example.test/search?q=%3Cscript%3Ealert(1)%3C%2Fscript%3E', requestHeaders: {}, requestBody: null, status: 200, responseHeaders: { 'content-type': 'text/html' }, responseBody: '<html><body>&lt;script&gt;alert(1)&lt;/script&gt;</body></html>', responseTruncated: false, durationMs: 2, error: null, agentName: 'verifier', sessionId: 'vs2', runId: null, toolName: 'drift_http' });
  const encFinding = { ...verified, verification: { ...verified.verification, sessionId: 'vs2', evidence: { ...(verified.verification?.evidence as Record<string, unknown>), traffic_ids: [verifyBase.id, encTraffic.id], sessionId: 'vs2' } } } as Finding;
  const encChecks = validateVerificationEvidenceDeterministically(task, encFinding, t.platform.traffic, t.platform.tasks);
  const encVulnCheck = encChecks.find((c) => c.id === 'vulnerability_specific_evidence');
  mk('03-stateful-encoded-xss-rejected', 'Encoded/inert XSS reflection fails class-specific verifier evidence analyzer', false, Boolean(encVulnCheck?.passed), encVulnCheck?.detail ?? 'missing check');
  const reusedFinding = { ...verified, verification: { ...verified.verification, evidence: { ...(verified.verification?.evidence as Record<string, unknown>), traffic_ids: [baseEvidenceTraffic.id] } } } as Finding;
  const reusedProvenance = validateVerificationEvidenceDeterministically(task, reusedFinding, t.platform.traffic, t.platform.tasks).find((c) => c.id === 'evidence_provenance');
  mk('03-stateful-reused-evidence-rejected', 'Reusing assessment evidence in verification fails provenance check', false, Boolean(reusedProvenance?.passed), reusedProvenance?.detail ?? 'missing check');

  // Promotion retest evidence checks.
  const fRetest = mkFinding('Retest provenance candidate');
  t.platform.findings.update(fRetest.id, { verificationStatus: 'confirmed', lifecycle: 'verified' });
  const promo = t.platform.lifecycle.beginPromotionRetest(task, t.platform.findings.get(fRetest.id)!, 'rs1', 'run_bench_retest_rs1');
  const retestBase = t.platform.traffic.add({ taskId: task.id, role: 'retest', method: 'GET', url: 'https://app.example.test/search?q=benign', requestHeaders: {}, requestBody: null, status: 200, responseHeaders: { 'content-type': 'text/html' }, responseBody: '<html><body>normal retest baseline page</body></html>', responseTruncated: false, durationMs: 2, error: null, agentName: 'auto-retester', sessionId: 'rs1', runId: 'run_bench_retest_rs1', toolName: 'drift_http' });
  const retestRaw = t.platform.traffic.add({ taskId: task.id, role: 'retest', method: 'GET', url: 'https://app.example.test/search?q=%3Cscript%3Ealert(1)%3C%2Fscript%3E', requestHeaders: {}, requestBody: null, status: 200, responseHeaders: { 'content-type': 'text/html' }, responseBody: '<html><body>raw <script>alert(1)</script> reflection</body></html>', responseTruncated: false, durationMs: 2, error: null, agentName: 'auto-retester', sessionId: 'rs1', runId: 'run_bench_retest_rs1', toolName: 'drift_http' });
  const goodRetest = validateRetestEvidenceDeterministically(task, t.platform.findings.get(fRetest.id)!, { ...promo, sessionId: 'rs1', evidence: { traffic_ids: [retestBase.id, retestRaw.id], sessionId: 'rs1', runId: 'run_bench_retest_rs1' }, status: 'completed', verdict: 'still_present', summary: 'Vulnerability still reproduces with fresh evidence', reasoning: 'Fresh retest observed raw script reflection with control comparison confirming security impact remains.' } as any, t.platform.traffic, t.platform.tasks);
  const retestOk = goodRetest.find((c) => c.id === 'retest_evidence_provenance')?.passed === true && goodRetest.find((c) => c.id === 'retest_vulnerability_evidence')?.passed === true;
  mk('03-stateful-retest-fresh-positive', 'Fresh retest-owned evidence passes provenance + vulnerability analyzer', true, retestOk, goodRetest.find((c) => c.id === 'retest_vulnerability_evidence')?.detail ?? 'missing check');
  const reusedRetest = validateRetestEvidenceDeterministically(task, t.platform.findings.get(fRetest.id)!, { ...promo, sessionId: 'rs1', evidence: { traffic_ids: [verifyRaw.id], sessionId: 'rs1' }, status: 'completed', verdict: 'still_present', summary: 'Reused evidence should fail', reasoning: 'Reused verification evidence must never prove retest.' } as any, t.platform.traffic, t.platform.tasks).find((c) => c.id === 'retest_evidence_provenance');
  mk('03-stateful-retest-reused-negative', 'Retest reusing verification evidence fails provenance', false, Boolean(reusedRetest?.passed), reusedRetest?.detail ?? 'missing check');
  return out;
}

async function runRecoveryChecks(t: TestServer): Promise<CheckResult[]> {
  const out: CheckResult[] = [];
  const project = await t.api('POST', '/api/projects', { name: '0.3 recovery benchmark' });
  const task = await makeTask(t, project.id, '0.3 recovery task');
  const planner = t.platform.planner;
  const T = new Date('2026-12-21T12:00:00.000Z');
  const n1 = t.platform.exploration.create({ taskId: task.id, kind: 'intent', title: 'Recovery lease node 1', specialist: 'api', maxAttempts: 2 });
  const c1 = planner.claimIntent(task, n1.id, 'worker-a', { leaseMs: 5000, now: T });
  const activeSteal = planner.claimIntent(task, n1.id, 'worker-b', { leaseMs: 5000, now: new Date(T.getTime() + 1000) });
  out.push({ id: '03-recovery-active-lease-protected', title: 'Active planner lease cannot be stolen by another worker', group: 'recovery', vulnClass: 'planner_recovery', expected: true, predicted: Boolean(c1.ok && !activeSteal.ok), passed: Boolean(c1.ok && !activeSteal.ok), detail: `claimA=${c1.ok}; claimB=${activeSteal.ok} (${activeSteal.error ?? ''})`, durationMs: 0 });
  const T2 = new Date(T.getTime() + 7000);
  const c2 = planner.claimIntent(task, n1.id, 'worker-b', { leaseMs: 5000, now: T2 });
  const stale = planner.completeIntent(task, n1.id, { claimToken: c1.node?.claimToken ?? undefined, status: 'done', result: 'stale' });
  const predicted = Boolean(c2.ok && !stale.ok && c2.node?.attempts === 2);
  out.push({ id: '03-recovery-expired-lease-reclaimed-stale-token-rejected', title: 'Expired lease is reclaimed and stale worker token cannot complete', group: 'recovery', vulnClass: 'planner_recovery', expected: true, predicted, passed: predicted, detail: `reclaim=${c2.ok} attempts=${c2.node?.attempts ?? 'n/a'} staleComplete=${stale.ok}`, durationMs: 0 });

  const primary = await t.api('POST', '/api/providers', { name: 'Benchmark Primary Broken', kind: 'openai-compatible', baseUrl: 'http://127.0.0.1:9/v1', apiKey: 'bench-primary-key', defaultModel: 'broken-model', models: [{ id: 'broken-model', capabilities: { toolCalling: true } }], isDefault: true });
  const fallback = await t.api('POST', '/api/providers', { name: 'Benchmark Healthy Fallback', kind: 'openai-compatible', baseUrl: 'http://127.0.0.1:8/v1', apiKey: 'bench-fallback-key', defaultModel: 'fallback-model', models: [{ id: 'fallback-model', capabilities: { toolCalling: true, structuredJson: true, reasoning: true }, pricing: { input: 1, output: 2 } }] });
  await t.api('PUT', '/api/settings', { providerFailureThreshold: 2, providerCooldownSeconds: 30, providerFallbackEnabled: true });
  const taskStub = { providerId: primary.id, model: 'broken-model', verifierProviderId: null, verifierModel: '', thinking: 'medium' } as any;
  t.platform.providers.recordProviderFailure(primary.id, 'benchmark outage 1');
  t.platform.providers.recordProviderFailure(primary.id, 'benchmark outage 2');
  const fbResolved = t.platform.providers.resolveForRole('assessment', taskStub);
  const circuitHealth = await t.api('GET', `/api/providers/${primary.id}/health`);
  const fbOk = filtermatch();
  function filtermatch() { return fbResolved.provider.id === fallback.id && Boolean(fbResolved.fallbackFrom) && circuitHealth.state === 'open'; }
  out.push({ id: '03-recovery-provider-open-circuit-fallback', title: 'Open provider circuit fails over to a healthy capability-compatible provider and records health', group: 'recovery', vulnClass: 'provider_recovery', expected: true, predicted: fbOk, passed: fbOk, detail: `selected=${fbResolved.provider.name}/${fbResolved.model} from=${fbResolved.fallbackFrom?.providerId ?? 'none'} circuit=${circuitHealth.state}`, durationMs: 0 });
  await t.api('PUT', '/api/settings', { providerFallbackEnabled: false });
  let disabledErr: any = null;
  try { t.platform.providers.resolveForRole('assessment', taskStub); } catch (err) { disabledErr = err; }
  const failFastOk = disabledErr?.status === 503 && /circuit is open/i.test(String(disabledErr.message));
  out.push({ id: '03-recovery-provider-fail-fast-disabled-fallback', title: 'Disabled fallback fails fast with 503 when circuit is open', group: 'recovery', vulnClass: 'provider_recovery', expected: true, predicted: failFastOk, passed: failFastOk, detail: `${disabledErr?.status ?? 'no-error'} ${String(disabledErr?.message ?? '').slice(0, 160)}`, durationMs: 0 });
  await t.api('PUT', '/api/settings', { providerFallbackEnabled: true });
  return out;
}

async function runPerformanceSuite(t: TestServer): Promise<Record<string, unknown>> {
  const before = skillCacheDiagnostics();
  const input = { roleId: 'authz', identities: ['alice', 'bob'], roles: ['admin', 'user'], tenants: ['t1', 't2'], endpoints: ['/api/orders/1'] };
  retrievePlaybooks({ ...input, tokenBudget: 16000, maxSkills: 5 });
  const t0 = Date.now();
  for (let i = 0; i < 25; i++) retrievePlaybooks({ ...input, tokenBudget: 16000, maxSkills: 5 });
  const cachedRetrieval25Ms = Date.now() - t0;
  const after = skillCacheDiagnostics();

  const project = await t.api('POST', '/api/projects', { name: '0.3 performance benchmark' });
  const task = await makeTask(t, project.id, '0.3 performance graph task');
  const specs = ['web', 'api', 'auth', 'authz', 'injection', 'business-logic', 'browser', 'recon'];
  for (let i = 0; i < 150; i++) t.platform.exploration.create({ taskId: task.id, kind: i % 4 === 0 ? 'hypothesis' : 'intent', title: `Perf graph node ${i}`, target: `http://127.0.0.1:4100/api/item/${i}`, vulnClass: i % 2 ? 'authz' : 'xss', specialist: specs[i % specs.length], priority: 1 + (i % 3), direction: `perf-03-node-${i}` });
  const taskObj = t.platform.tasks.get(task.id)!;
  const p0 = Date.now();
  const cycle = t.platform.planner.planCycle(taskObj, { trigger: 'manual_perf_check', maxDispatch: 2 });
  const largeGraphPlanMs = Date.now() - p0;

  const content = Buffer.alloc(4 * 1024 * 1024, 0x41);
  const file = path.join(t.platform.paths.evidenceDir, 'benchmark-0_3-stream.bin');
  fs.writeFileSync(file, content);
  const art = t.platform.tasks.addArtifact(task.id, { kind: 'artifact', role: 'assessment', sessionId: 'bench', title: 'stream hash', contentType: 'application/octet-stream', filePath: file, sha256: sha256(content), size: content.length });
  const h0 = Date.now();
  const inspected = inspectArtifact(t.platform.tasks.getArtifactRow(art.id)!);
  const artifactStreamHash4MbMs = Date.now() - h0;
  return {
    title: 'Performance measurements',
    description: 'Local measured timings from this run: cached playbook retrieval, 150-node planner cycle and 4MB contained streamed artifact hash.',
    executed: true,
    metrics: { cachedRetrieval25Ms, skillCacheHits: after.hits - before.hits, largeGraphNodes: 150, largeGraphPlanMs, plannerSelected: cycle.selected.length, artifactStreamHash4MbMs, artifactHashOk: inspected.hashOk },
    thresholds: { cachedRetrieval25MsFast: cachedRetrieval25Ms < 8000, largeGraphPlanMsBounded: largeGraphPlanMs < 5000, artifactHashOk: inspected.hashOk },
    notes: ['Timings are environment-specific and informational; deterministic functional checks are the primary correctness signal.'],
  };
}

const REAL_APP_GROUND_TRUTH = [
  { id: 'juice-root', method: 'GET', path: '/', expectedStatus: 200, bodyPattern: 'OWASP Juice Shop', note: 'Root SPA HTML identifies OWASP Juice Shop.' },
  { id: 'juice-api-products', method: 'GET', path: '/api/Products', expectedStatus: 200, bodyPattern: '"data"', note: 'Public products API returns JSON data array.' },
  { id: 'juice-search-products', method: 'GET', path: '/rest/products/search?q=apple', expectedStatus: 200, bodyPattern: 'Apple Juice', note: 'Product search returns Apple Juice result.' },
  { id: 'juice-login-invalid', method: 'POST', path: '/rest/user/login', expectedStatus: 401, bodyPattern: 'Invalid email or password', note: 'Invalid credentials rejected with 401 and generic error text.', body: { email: 'nobody@example.test', password: 'wrong' } },
  { id: 'juice-users-unauth', method: 'GET', path: '/api/Users', expectedStatus: 401, bodyPattern: 'Authorization', note: 'Users API rejects unauthenticated requests with 401.' },
  { id: 'juice-securitytxt', method: 'GET', path: '/.well-known/security.txt', expectedStatus: 200, bodyPattern: 'Contact:', note: 'security.txt served with contact field.' },
  { id: 'juice-robots', method: 'GET', path: '/robots.txt', expectedStatus: 200, bodyPattern: 'Disallow: /ftp', note: 'robots.txt disallows /ftp path.' },
];

export async function runRealAppGroundTruth(): Promise<Record<string, unknown>> {
  const image = 'bkimminich/juice-shop:latest';
  const probe = spawnSync('docker', ['image', 'inspect', image], { encoding: 'utf8', timeout: 15000 });
  if (probe.status !== 0) {
    return { title: 'Real-app ground truth (OWASP Juice Shop)', description: 'Real OWASP Juice Shop Docker execution with a safe observable-fact ground-truth manifest and real adapter check.', executed: false, unavailableReason: `Docker image ${image} is not available in this environment`, groundTruthCases: REAL_APP_GROUND_TRUTH.map((c) => ({ id: c.id, note: c.note })), metrics: { matched: null, total: REAL_APP_GROUND_TRUTH.length, accuracy: null } };
  }
  const port = await freePort();
  const name = `drift-bench03-juice-${process.pid}`;
  spawnSync('docker', ['rm', '-f', name], { encoding: 'utf8', timeout: 15000 });
  const run = spawnSync('docker', ['run', '-d', '--rm', '--name', name, '-p', `127.0.0.1:${port}:3000`, image], { encoding: 'utf8', timeout: 30000 });
  if (run.status !== 0) {
    return { title: 'Real-app ground truth (OWASP Juice Shop)', description: 'Real OWASP Juice Shop Docker execution with a safe observable-fact ground-truth manifest and real adapter check.', executed: false, unavailableReason: `docker run failed: ${(run.stderr || run.stdout || '').slice(0, 200)}`, groundTruthCases: REAL_APP_GROUND_TRUTH.map((c) => ({ id: c.id, note: c.note })), metrics: { matched: null, total: REAL_APP_GROUND_TRUTH.length, accuracy: null } };
  }
  const baseUrl = `http://127.0.0.1:${port}`;
  let t: TestServer | null = null;
  try {
    let ready = false;
    for (let i = 0; i < 40; i++) {
      try { const res = await fetch(`${baseUrl}/`, { signal: AbortSignal.timeout(1500) }); if (res.status === 200) { ready = true; break; } } catch { /* retry */ }
      await new Promise((r) => setTimeout(r, 500));
    }
    if (!ready) return { title: 'Real-app ground truth (OWASP Juice Shop)', description: 'Real OWASP Juice Shop Docker execution with a safe observable-fact ground-truth manifest and real adapter check.', executed: false, unavailableReason: 'Juice Shop did not become ready within 20s', metrics: { matched: null, total: REAL_APP_GROUND_TRUTH.length, accuracy: null } };
    t = await startTestServer();
    const project = await t.api('POST', '/api/projects', { name: '0.3 real app ground truth' });
    const task = await t.api('POST', '/api/tasks', { projectId: project.id, title: '0.3 Juice Shop ground truth probes', targets: [baseUrl], scope: [{ type: 'url', value: baseUrl }], authorized: true, authorizationNote: 'Owned local Docker OWASP Juice Shop benchmark lab', allowStateChanges: true, maxTurns: 30 });
    t.platform.tasks.update(task.id, { status: 'running', phase: 'testing', startedAt: nowIso() });
    const token = randomToken(24); t.platform.tasks.setAgentAuth(task.id, hashToken(token), 'assessment');
    const cases: Array<Record<string, unknown>> = [];
    for (const gt of REAL_APP_GROUND_TRUTH) {
      const args: Record<string, unknown> = { method: gt.method, url: `${baseUrl}${gt.path}` };
      if (gt.method !== 'GET') args.headers = { 'content-type': 'application/json' };
      if ('body' in gt) args.body = JSON.stringify(gt.body);
      const res = await tool(t, task.id, 'assessment', token, 'drift_http', args);
      const body = String(res.data?.response_body ?? res.data?.body ?? res.text ?? '');
      const status = Number(res.data?.status ?? 0);
      const statusMatched = status === gt.expectedStatus;
      const bodyMatched = body.includes(gt.bodyPattern);
      const independentFetch = await fetch(`${baseUrl}${gt.path}`, { method: gt.method, headers: gt.method === 'GET' ? {} : { 'content-type': 'application/json' }, body: gt.method === 'GET' ? undefined : JSON.stringify(gt.body), signal: AbortSignal.timeout(5000) });
      const independentText = await independentFetch.text();
      const independentMatched = independentFetch.status === gt.expectedStatus && independentText.includes(gt.bodyPattern);
      const matched = Boolean(res.ok && statusMatched && bodyMatched && independentMatched);
      const traffic = res.data?.traffic_id ? t.platform.traffic.get(res.data.traffic_id) : undefined;
      cases.push({ id: gt.id, method: gt.method, path: gt.path, note: gt.note, expectedStatus: gt.expectedStatus, observedStatus: status, bodyMatched, independentFetchStatus: independentFetch.status, independentMatched, matched, trafficId: res.data?.traffic_id ?? null, trafficCaptured: Boolean(traffic) });
    }
    const adapterRes = await tool(t, task.id, 'assessment', token, 'drift_tool', { action: 'run', tool: 'httpx', args: { url: `${baseUrl}/`, tech: true, tls: false, timeoutSeconds: 10, rateLimit: 5, threads: 2 } });
    const matched = cases.filter((c) => c.matched).length;
    const adapterOk = Boolean(adapterRes.ok && adapterRes.data?.status === 'completed' && adapterRes.data?.artifactId);
    const metrics = { matched, total: REAL_APP_GROUND_TRUTH.length, accuracy: Number((matched / REAL_APP_GROUND_TRUTH.length).toFixed(4)), trafficCaptured: cases.every((c) => c.trafficCaptured === true), adapterAttempted: true, adapterOk, adapterStatus: adapterRes.data?.status ?? 'failed', adapterResults: Number(adapterRes.data?.results?.length ?? 0) };
    return { title: 'Real-app ground truth (OWASP Juice Shop)', description: 'Real OWASP Juice Shop Docker execution with a safe observable-fact ground-truth manifest (status/body predicates on 7 public facts) routed through the scope-enforced gateway, plus one real httpx adapter run. Not a full vulnerability precision/recall test.', executed: true, image, cases, metrics, notes: ['Ground truth here is limited to safe observable public facts (routes/status/body text), not exhaustive vulnerability reproduction or exploit ground truth.', 'Independent direct fetch cross-checks the DRIFT gateway response for each fact; no authentication or destructive actions are performed.'] };
  } catch (err) {
    return { title: 'Real-app ground truth (OWASP Juice Shop)', description: 'Real OWASP Juice Shop Docker execution with a safe observable-fact ground-truth manifest.', executed: false, unavailableReason: `real-app benchmark failed: ${(err as Error).message}`, metrics: { matched: null, total: REAL_APP_GROUND_TRUTH.length, accuracy: null } };
  } finally {
    if (t) await t.close().catch(() => undefined);
    spawnSync('docker', ['rm', '-f', name], { encoding: 'utf8', timeout: 15000 });
  }
}

export interface RunBenchmark03Options {
  repeats?: number;
  includeRealApp?: boolean;
  includeLiveLlm?: boolean;
  liveApiKey?: string;
  liveBaseUrl?: string;
  liveModel?: string;
  includeCompetitors?: boolean;
  competitorRunner?: Parameters<typeof runCompetitorComparison03>[0] extends infer O ? O extends { runner?: infer R } ? R : never : never;
}

export async function runBenchmark03(opts: RunBenchmark03Options = {}): Promise<Record<string, any>> {
  const repeats = Math.max(1, Math.min(5, Math.round(opts.repeats ?? 1)));
  const started = Date.now();
  const t = await startTestServer();
  let huntingAll: ScenarioResult[] = []; let huntingMs = 0;
  let chainChecks: CheckResult[] = []; let statefulChecks: CheckResult[] = []; let recoveryChecks: CheckResult[] = []; let performance: Record<string, unknown>;
  try {
    for (let r = 1; r <= repeats; r++) {
      const hunt = await runHuntingSuite(t, r);
      huntingAll.push(...hunt.results); huntingMs += hunt.durationMs;
    }
    chainChecks = await runChainChecks(t);
    statefulChecks = await runStatefulChecks(t);
    recoveryChecks = await runRecoveryChecks(t);
    performance = await runPerformanceSuite(t);
  } finally { await t.close(); }

  const matchedScenarios = huntingAll.filter((r) => !r.hardNegative);
  const hardNegativeScenarios = huntingAll.filter((r) => r.hardNegative);
  const allChecks = [...chainChecks, ...statefulChecks, ...recoveryChecks];
  const combinedConfusion = confusionFromChecks([
    ...huntingAll.map((r) => ({ id: r.id, title: r.title, group: 'hunting', vulnClass: r.vulnClass, expected: r.positive, predicted: r.predicted, passed: r.outcome === 'TP' || r.outcome === 'TN', detail: r.note, durationMs: r.durationMs })),
    ...allChecks,
  ]);

  const realApp = opts.includeRealApp ? await runRealAppGroundTruth() : { title: 'Real-app ground truth (OWASP Juice Shop)', description: 'Real OWASP Juice Shop Docker execution with safe ground-truth facts.', executed: false, unavailableReason: '--real-apps was not requested for this run; no real-app metrics claimed', metrics: { matched: null, total: REAL_APP_GROUND_TRUTH.length, accuracy: null } };
  let liveModel: Record<string, any>;
  if (opts.includeLiveLlm) {
    if (!opts.liveApiKey) {
      liveModel = { title: 'Live model benchmark', description: 'Real provider decision/contract benchmark; requires env API key.', executed: false, liveLlmExecuted: false, unavailableReason: '--live-llm requested but TOKENROUTER_API_KEY/DRIFT_LLM_KEY is not set in the environment; no live-model metrics claimed.', metrics: { accuracy: null, passedChecks: null, totalChecks: null, errors: null } };
    } else {
      try {
        const report: LiveBenchmarkReport = await runLiveBenchmark03({ baseUrl: opts.liveBaseUrl || process.env.DRIFT_LIVE_BASE_URL || 'https://api.tokenrouter.com/v1', apiKey: opts.liveApiKey, model: opts.liveModel || process.env.DRIFT_EVAL_MODEL || '', samples: 1 });
        liveModel = { title: 'Live model benchmark', description: 'Real provider chat-completions decision/contract benchmark on fixed fixtures (env-only key; never stored), scored separately from deterministic and scripted datasets.', executed: true, liveLlmExecuted: true, model: report.model, baseUrl: report.baseUrl, cases: report.cases, metrics: report.aggregate, notes: report.notes, limitations: report.limitations, executedAt: report.executedAt };
      } catch (err) {
        liveModel = { title: 'Live model benchmark', description: 'Real provider decision/contract benchmark.', executed: false, liveLlmExecuted: false, unavailableReason: `live benchmark failed before producing a report: ${(err as Error).message}`, metrics: { accuracy: null, passedChecks: null, totalChecks: null, errors: null } };
      }
    }
  } else {
    liveModel = { title: 'Live model benchmark', description: 'Real provider decision/contract benchmark on fixed fixtures.', executed: false, liveLlmExecuted: false, unavailableReason: '--live-llm was not requested for this run; live model accuracy is not claimed. Run with --live-llm and an env-supplied key.', metrics: { accuracy: null, passedChecks: null, totalChecks: null, errors: null } };
  }

  const competitors: CompetitorReport = await runCompetitorComparison03({ runner: opts.competitorRunner, env: process.env, targetUrl: realApp.executed ? 'local OWASP Juice Shop Docker (http://127.0.0.1 ephemeral port)' : 'authorized local benchmark lab / OWASP Juice Shop' });
  const competitorDataset = { title: 'Competitor comparison (ARTEX / Strix)', description: 'Reproducible availability probe and optional operator-configured command harness. No competitor scores are invented; metrics/reportedFindings are null unless a validated common run/parser is configured.', executed: competitors.executed, method: competitors.method, metrics: { competitorCount: competitors.competitors.length, availableCount: competitors.competitors.filter((c) => c.available).length, scansExecuted: competitors.competitors.filter((c) => c.scanExecuted).length, scoresReported: 0 }, competitors: competitors.competitors, protocol: competitors.protocol, note: competitors.note, limitations: competitors.limitations };

  const matchedMetrics = confusionFromScenarioResults(matchedScenarios);
  const hardMetrics = confusionFromScenarioResults(hardNegativeScenarios);
  const chainMetrics = confusionFromChecks(chainChecks);
  const statefulMetrics = confusionFromChecks(statefulChecks);
  const recoveryMetrics = confusionFromChecks(recoveryChecks);
  const deterministicEngine = {
    title: '0.3 deterministic engine (hunting + hard negatives + chains + stateful + recovery)',
    description: 'Combined deterministic functional checks across the new 0.2 hunting-action lab, tricky hard negatives, relationship-grounded chains, stateful lifecycle/evidence gates and recovery behavior.',
    executed: true,
    metrics: { ...combinedConfusion, scenarioResults: huntingAll.length, chainChecks: chainChecks.length, statefulChecks: statefulChecks.length, recoveryChecks: recoveryChecks.length, evidenceValidRate: huntingAll.length ? Number((huntingAll.filter((r) => r.evidenceValid).length / huntingAll.length).toFixed(4)) : 0, tokensIn: 0, tokensOut: 0, costUsd: 0 },
    confidenceIntervals: combinedConfusion.confidenceIntervals,
    notes: ['Deterministic suites execute the real engine/service/gateway code against local authorized labs; no model is involved and token/cost are zero.'],
  };
  const huntingDataset = { title: 'Hunting new classes (0.2 actions)', description: '12 classes with matched positives/negatives plus hard negatives on the local lab: JWT trust, OAuth redirect_uri, GraphQL authz/batch, upload, download, WebSocket authz/CSWSH, API methods, session lifecycle, race persisted read-back, cache replay, cross-vs-own tenant and SQLi repeated boolean control.', executed: true, metrics: { ...matchedMetrics, byClass: Object.fromEntries([...new Set(matchedScenarios.map((r) => r.vulnClass))].sort().map((c) => [c, matchedScenarios.filter((r) => r.vulnClass === c).reduce((acc, r) => { acc[r.outcome.toLowerCase()] = (acc[r.outcome.toLowerCase()] ?? 0) + 1; return acc; }, {} as Record<string, number>)])), durationMs: huntingMs, tokensIn: 0, costUsd: 0 }, confidenceIntervals: matchedMetrics.confidenceIntervals };
  const hardDataset = { title: 'Hard negatives (tricky false-positive controls)', description: 'Echo-only SQLi, transient-response race with unchanged persisted state, no-store cache reflection, own-tenant data exposure, safe upload rejection and enforced WebSocket auth/origin controls.', executed: true, metrics: { ...hardMetrics, allRejectedAsNegative: hardMetrics.fp === 0 && hardMetrics.tn === hardMetrics.scenarios, tokensIn: 0, costUsd: 0 }, confidenceIntervals: hardMetrics.confidenceIntervals };
  const chainDataset = { title: 'Chain grounding checks', description: 'Cross-host same-domain/credential grounding, asset-edge grounding, category-only unrelated cross-host rejection and prior rejected exact-path pruning.', executed: true, metrics: { ...chainMetrics, tokensIn: 0, costUsd: 0 }, confidenceIntervals: chainMetrics.confidenceIntervals };
  const statefulDataset = { title: 'Stateful lifecycle/evidence checks', description: 'Validator triage gate proceed vs needs_evidence, fresh raw XSS verification vs encoded and reused evidence, fresh retest vs reused verification evidence.', executed: true, metrics: { ...statefulMetrics, tokensIn: 0, costUsd: 0 }, confidenceIntervals: statefulMetrics.confidenceIntervals };
  const recoveryDataset = { title: 'Recovery checks', description: 'Planner active-lease protection, expired-lease reclaim with stale-token rejection, provider open-circuit capability fallback and 503 fail-fast when fallback disabled.', executed: true, metrics: { ...recoveryMetrics, tokensIn: 0, costUsd: 0 }, confidenceIntervals: recoveryMetrics.confidenceIntervals };

  const headline = {
    combinedDeterministicScenarios: Number(combinedConfusion.scenarios),
    combinedDeterministicClasses: new Set([...huntingAll.map((r) => r.vulnClass), ...allChecks.map((c) => c.vulnClass)]).size,
    deterministicAccuracy: combinedConfusion.accuracy,
    deterministicPrecision: combinedConfusion.precision,
    deterministicRecall: combinedConfusion.recall,
    deterministicFpr: combinedConfusion.fpr,
    huntingScenarios: matchedScenarios.length,
    huntingPrecision: matchedMetrics.precision,
    huntingRecall: matchedMetrics.recall,
    huntingFpr: matchedMetrics.fpr,
    hardNegativeScenarios: hardNegativeScenarios.length,
    hardNegativeFalsePositives: hardMetrics.fp,
    chainGroundingAccuracy: chainMetrics.accuracy,
    statefulCheckAccuracy: statefulMetrics.accuracy,
    recoveryCheckAccuracy: recoveryMetrics.accuracy,
    performanceCachedRetrieval25Ms: Number((performance.metrics as any)?.cachedRetrieval25Ms ?? 0),
    performanceLargeGraphPlanMs: Number((performance.metrics as any)?.largeGraphPlanMs ?? 0),
    realAppExecuted: Boolean(realApp.executed),
    realAppGroundTruthMatched: realApp.executed ? Number((realApp.metrics as any)?.matched ?? 0) : null,
    realAppGroundTruthAccuracy: realApp.executed ? Number((realApp.metrics as any)?.accuracy ?? 0) : null,
    liveLlmExecuted: Boolean(liveModel.executed),
    liveModelAccuracy: liveModel.executed ? Number((liveModel.metrics as any)?.accuracy ?? 0) : null,
    competitorScansExecuted: competitorDataset.metrics.scansExecuted,
    competitorScoresReported: 0,
  };

  const scenarios = [
    ...huntingAll.map((r) => ({ id: r.id, title: r.title, class: r.class, expected: r.expected, detected: r.detected, note: `${r.hardNegative ? '[hard-negative] ' : ''}${r.note} (${r.outcome})`, evidenceValid: r.evidenceValid, durationMs: r.durationMs })),
    ...allChecks.map((c) => ({ id: c.id, title: c.title, class: c.vulnClass, expected: c.expected ? 'positive check' : 'negative check', detected: c.predicted, note: `${c.detail} (${c.passed ? 'pass' : 'FAIL'})`, durationMs: c.durationMs })),
  ];

  const result = {
    version: VERSION,
    benchmark: `DRIFT ${VERSION} expanded independent benchmark`,
    generatedAt: new Date().toISOString(),
    environment: { platform: process.platform, arch: process.arch, node: process.version, cpus: os.cpus().length, repeats, durationMs: Date.now() - started },
    headline,
    datasets: {
      deterministicEngine,
      huntingNewClasses: huntingDataset,
      hardNegatives: hardDataset,
      chainGrounding: chainDataset,
      statefulLifecycle: statefulDataset,
      recovery: recoveryDataset,
      performance,
      realAppGroundTruth: realApp,
      liveModel,
      competitorComparison: competitorDataset,
    },
    scenarios,
    limitations: [
      'Deterministic hunting/chain/stateful/recovery suites use synthetic local authorized labs and fixed fixtures; precision/recall and Wilson 95% CIs apply to these finite scenarios and are not general real-world guarantees.',
      'Scripted/mock execution is not included as model intelligence; live-model results are isolated in the liveModel dataset.',
      'Real-app ground truth is limited to safe observable public facts and real adapter execution on local OWASP Juice Shop, not exhaustive vulnerability precision/recall.',
      'Competitor comparison reports availability probes and optional raw command output only; no ARTEX/Strix scores are invented. metrics/reportedFindings remain null without a validated common run and parser.',
      'Performance timings are environment-specific and informational; cached retrieval/graph timings are not independent algorithmic proofs.',
      'Live model results (when executed) use a small fixed fixture set/sample count on the configured provider/model; not a peer-reviewed model-quality benchmark.',
    ],
    protocol: {
      reproducibleCommand: 'npm run build:server && node scripts/benchmark-0_3.mjs --repeats 1 --real-apps --competitors --out docs/BENCHMARK_0_3.json [--live-llm with env key]',
      liveKeyPolicy: 'API keys are read from environment only and never written to benchmark artifacts, docs, logs or commits.',
    },
  };
  return result;
}

export function renderBenchmark03Markdown(r: Record<string, any>): string {
  const h = r.headline;
  const lines: string[] = [];
  lines.push(`# DRIFT ${VERSION} expanded independent benchmark report`);
  lines.push('');
  lines.push(`Generated from \`docs/BENCHMARK_0_3.json\` (product ${r.version}) on ${r.generatedAt} (${r.environment?.platform}/${r.environment?.arch}, Node ${r.environment?.node}). Every number below is computed from actual execution in this run; datasets are separated and never blended into a single inflated score.`);
  lines.push('');
  lines.push('## Headline (separated)');
  lines.push('');
  lines.push('| Dataset / metric | Result |');
  lines.push('| --- | --- |');
  lines.push(`| Combined deterministic checks | ${h.combinedDeterministicScenarios} scenarios / ${h.combinedDeterministicClasses} classes; accuracy ${h.deterministicAccuracy}, precision ${h.deterministicPrecision}, recall ${h.deterministicRecall}, FPR ${h.deterministicFpr} |`);
  lines.push(`| Hunting new classes (12 matched classes) | ${h.huntingScenarios} scenarios; precision ${h.huntingPrecision}, recall ${h.huntingRecall}, FPR ${h.huntingFpr} |`);
  lines.push(`| Hard negatives | ${h.hardNegativeScenarios} scenarios; ${h.hardNegativeFalsePositives} false positives (all expected negative) |`);
  lines.push(`| Chain grounding | accuracy ${h.chainGroundingAccuracy} |`);
  lines.push(`| Stateful lifecycle/evidence | accuracy ${h.statefulCheckAccuracy} |`);
  lines.push(`| Recovery | accuracy ${h.recoveryCheckAccuracy} |`);
  lines.push(`| Performance | cached retrieval x25 ${h.performanceCachedRetrieval25Ms}ms; 150-node planner ${h.performanceLargeGraphPlanMs}ms |`);
  lines.push(`| Real-app ground truth (OWASP Juice Shop) | executed=${h.realAppExecuted}; matched ${h.realAppGroundTruthMatched ?? 'n/a'}/7 (accuracy ${h.realAppGroundTruthAccuracy ?? 'n/a'}) |`);
  lines.push(`| Live model benchmark | executed=${h.liveLlmExecuted}; accuracy ${h.liveModelAccuracy ?? 'n/a'} |`);
  lines.push(`| Competitor comparison | scansExecuted=${h.competitorScansExecuted}; scoresReported=${h.competitorScoresReported} (never invented) |`);
  lines.push('');
  lines.push('## Datasets');
  lines.push('');
  for (const [key, ds] of Object.entries<any>(r.datasets)) {
    lines.push(`### ${ds.title ?? key} (\`${key}\`)`);
    lines.push('');
    lines.push(`- Executed: **${ds.executed === true ? 'yes' : ds.executed === false ? 'not executed' : 'n/a'}**${ds.unavailableReason ? ` — ${ds.unavailableReason}` : ''}`);
    if (ds.description) lines.push(`- ${ds.description}`);
    const metrics = ds.metrics ?? {};
    const scalars = Object.entries(metrics).filter(([, v]) => v === null || ['string', 'number', 'boolean'].includes(typeof v));
    if (scalars.length) lines.push(`- Metrics: ${scalars.map(([k, v]) => `\`${k}=${String(v)}\``).join(', ')}`);
    if (ds.model) lines.push(`- Model: \`${ds.model}\` (baseUrl \`${ds.baseUrl}\`)`);
    if (Array.isArray(ds.cases) && ds.cases.length && (ds.metrics?.total !== undefined || ds.cases[0]?.matched !== undefined)) {
      lines.push('');
      lines.push('| Case | Observed | Expected | Matched |');
      lines.push('| --- | --- | --- | --- |');
      for (const c of ds.cases) lines.push(`| ${c.id} | ${c.observedStatus ?? c.passedChecks ?? '—'} | ${c.expectedStatus ?? c.totalChecks ?? '—'} | ${c.matched === true ? 'yes' : c.matched === false ? 'no' : '—'} |`);
    }
    if (Array.isArray(ds.cases) && ds.cases.length && ds.cases[0]?.score !== undefined) {
      lines.push('');
      lines.push('| Live case | Score | Checks | Errors | Avg latency | Tokens in/out |');
      lines.push('| --- | --- | --- | --- | --- | --- |');
      for (const c of ds.cases) lines.push(`| ${c.id} | ${c.score} | ${c.passedChecks}/${c.totalChecks} | ${c.errors} | ${c.avgLatencyMs}ms | ${c.tokensIn}/${c.tokensOut} |`);
    }
    if (Array.isArray(ds.competitors)) {
      lines.push('');
      lines.push('| Competitor | Available | Scan executed | Reason | Metrics |');
      lines.push('| --- | --- | --- | --- | --- |');
      for (const c of ds.competitors) lines.push(`| ${c.name} | ${c.available ? 'yes' : 'no'} | ${c.scanExecuted ? 'yes' : 'no'} | ${c.scanReason} | ${c.metrics === null ? 'null (not fabricated)' : JSON.stringify(c.metrics)} |`);
    }
    lines.push('');
  }
  lines.push('## Limitations');
  lines.push('');
  for (const l of r.limitations ?? []) lines.push(`- ${l}`);
  lines.push('');
  lines.push('## Reproduce');
  lines.push('');
  lines.push('```bash');
  lines.push(r.protocol?.reproducibleCommand ?? 'node scripts/benchmark-0_3.mjs --out docs/BENCHMARK_0_3.json');
  lines.push('```');
  lines.push('');
  lines.push('Live key policy: ' + (r.protocol?.liveKeyPolicy ?? 'API keys are read from environment only and never persisted.'));
  lines.push('');
  return lines.join('\n');
}
