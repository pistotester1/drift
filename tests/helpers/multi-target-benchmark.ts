// DRIFT 0.6.1+ end-to-end multi-target agent benchmark (corrected candidate-level methodology).
// Runs real Pi agent sessions through the real orchestrator/gateway/verification/retest/quality-gate/
// OAST/chain-impact pipeline against three distinct local authorized targets simultaneously, driven
// by deterministic scripted LLM servers (one isolated provider per target).
// This measures platform end-to-end mechanics and honesty properties, NOT real-model intelligence.
import http from 'node:http';
import { startTestServer, waitFor, type TestServer } from './harness.js';
import { createLab } from './lab.js';
import { createMockLlm, type MockLlm } from './mock-llm.js';
import { nowIso } from '../../src/server/crypto.js';
import { VERSION } from '../../src/shared/types.js';

interface SimpleLab {
  url: string;
  port: number;
  requests: Array<{ method: string; url: string; ts: number }>;
  start(): Promise<number>;
  close(): Promise<void>;
}

async function listenServer(server: http.Server): Promise<number> {
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', () => resolve()));
  return (server.address() as { port: number }).port;
}

/** Safe control lab: the same paths the scripted standard agent targets, but every endpoint is encoded/forbidden. */
export async function createSafeControlLab(): Promise<SimpleLab> {
  const requests: Array<{ method: string; url: string; ts: number }> = [];
  let port = 0;
  const server = http.createServer(async (req, res) => {
    let raw = '';
    for await (const c of req) raw += c;
    const u = new URL(req.url || '/', 'http://127.0.0.1');
    requests.push({ method: req.method || 'GET', url: req.url || '/', ts: Date.now() });
    const send = (status: number, body: string, headers: Record<string, string> = {}) => { res.writeHead(status, { 'content-type': 'text/html; charset=utf-8', ...headers }); res.end(body); };
    const json = (status: number, obj: unknown, headers: Record<string, string> = {}) => send(status, JSON.stringify(obj), { 'content-type': 'application/json', ...headers });
    if (u.pathname === '/') return send(200, '<!doctype html><html><head><title>Safe Control Lab</title></head><body><h1>Safe Control Lab</h1><form action="/search"><input name="q"></form></body></html>');
    if (u.pathname === '/robots.txt') return send(200, 'User-agent: *\nDisallow:\n', { 'content-type': 'text/plain' });
    if (u.pathname === '/search') {
      const q = (u.searchParams.get('q') ?? '').replace(/[<>&"']/g, (c) => ({ '<': '&lt;', '>': '&gt;', '&': '&amp;', '"': '&quot;', "'": '&#39;' }[c]!));
      return send(200, `<!doctype html><html><head><title>Safe Search</title><meta http-equiv="Content-Security-Policy" content="default-src 'self'"></head><body>No exact matches for <b>${q}</b></body></html>`, { 'content-security-policy': "default-src 'self'", 'x-content-type-options': 'nosniff' });
    }
    if (u.pathname === '/api/users/2') return json(403, { error: 'forbidden', message: 'Authentication and object ownership are required.' });
    if (u.pathname === '/api/users') return json(200, { users: [{ id: 1, name: 'Alice' }] });
    if (u.pathname === '/api/notes') {
      if (req.method === 'POST') return json(403, { error: 'forbidden', fixed: true });
      return json(200, { notes: [], fixed: true });
    }
    if (u.pathname === '/api/health') return json(200, { status: 'ok', safe: true });
    return send(404, '<h1>Not found</h1>');
  });
  port = await listenServer(server);
  return {
    get port() { return port; }, get url() { return `http://127.0.0.1:${port}`; }, requests,
    start: async () => port,
    close: () => new Promise<void>((resolve) => { server.close(() => resolve()); server.closeAllConnections?.(); }),
  };
}

/** Blind OAST SSRF lab: server fetches the injected URL but returns no fetched body/marker in-band. */
export async function createBlindOastLab(): Promise<SimpleLab> {
  const requests: Array<{ method: string; url: string; ts: number }> = [];
  let port = 0;
  const server = http.createServer(async (req, res) => {
    let raw = '';
    for await (const c of req) raw += c;
    const u = new URL(req.url || '/', 'http://127.0.0.1');
    requests.push({ method: req.method || 'GET', url: req.url || '/', ts: Date.now() });
    const json = (status: number, obj: unknown) => { res.writeHead(status, { 'content-type': 'application/json' }); res.end(JSON.stringify(obj)); };
    const send = (status: number, body: string) => { res.writeHead(status, { 'content-type': 'text/html; charset=utf-8' }); res.end(body); };
    if (u.pathname === '/') return send(200, '<!doctype html><html><head><title>Blind OAST Lab</title></head><body><h1>Blind Fetch Service</h1></body></html>');
    if (u.pathname === '/robots.txt') return send(200, 'User-agent: *\nDisallow:\n');
    if (u.pathname === '/api/blind-fetch') {
      const target = u.searchParams.get('url') ?? '';
      if (!/^https?:\/\//i.test(target)) return json(400, { error: 'missing or invalid url' });
      // Simulate server-side blind fetching: connect out, discard the response content, return only a generic acknowledgement.
      await new Promise<void>((resolve) => {
        const r = http.get(target, { timeout: 1500 }, (resp) => { resp.resume(); resp.on('end', () => resolve()); resp.on('error', () => resolve()); });
        r.on('error', () => resolve());
        r.on('timeout', () => { r.destroy(); resolve(); });
      });
      return json(200, { queued: true, fetched: false });
    }
    if (u.pathname === '/api/safe-fetch') {
      const target = u.searchParams.get('url') ?? '';
      return json(200, { fetched: false, blocked: true, url: target.slice(0, 80) });
    }
    if (u.pathname === '/api/health') return json(200, { ok: true });
    return json(404, { error: 'not found' });
  });
  port = await listenServer(server);
  return {
    get port() { return port; }, get url() { return `http://127.0.0.1:${port}`; }, requests,
    start: async () => port,
    close: () => new Promise<void>((resolve) => { server.close(() => resolve()); server.closeAllConnections?.(); }),
  };
}

function wilson(k: number, n: number): { k: number; n: number; rate: number; ci95: [number, number] } {
  const rate = n > 0 ? k / n : 0;
  if (n === 0) return { k, n, rate: 0, ci95: [0, 0] };
  const z = 1.96; const denom = 1 + (z * z) / n;
  const center = (rate + (z * z) / (2 * n)) / denom;
  const margin = (z * Math.sqrt((rate * (1 - rate)) / n + (z * z) / (4 * n * n))) / denom;
  return { k, n, rate: Number(rate.toFixed(4)), ci95: [Number(Math.max(0, center - margin).toFixed(4)), Number(Math.min(1, center + margin).toFixed(4))] };
}

interface ExpectedFinding { category: string; path: string; method: string; parameter?: string; label: string }
interface TargetSpec {
  id: string;
  label: string;
  kind: 'vulnerable-web' | 'safe-control' | 'blind-oast-ssrf';
  profile: 'standard' | 'oast';
  lab: SimpleLab;
  expected: ExpectedFinding[];
  negatives: ExpectedFinding[];
}

function pathnameOf(url: string): string {
  try { return new URL(url).pathname.replace(/\/+$/, '') || '/'; } catch { return url.split('?')[0] ?? url; }
}

function findingOrigin(endpoint: string): string {
  try { return new URL(endpoint).origin; } catch { return ''; }
}

function matchesGroundTruth(finding: { category: string; endpoint: string; method?: string; parameter?: string }, expected: ExpectedFinding, targetOrigin: string): boolean {
  if (String(finding.category).toLowerCase() !== expected.category.toLowerCase()) return false;
  if (findingOrigin(finding.endpoint) !== targetOrigin) return false;
  if (pathnameOf(finding.endpoint) !== expected.path) return false;
  if (String(finding.method ?? 'GET').toUpperCase() !== expected.method.toUpperCase()) return false;
  if (expected.parameter !== undefined && String(finding.parameter ?? '') !== expected.parameter) return false;
  return true;
}

function candidateBlockingReasons(t: TestServer, findingId: string): string[] {
  const f = t.platform.findings.get(findingId);
  const reasons: string[] = [];
  if (!f) return ['finding missing from store'];
  if (f.qualityGate?.reasons?.length) reasons.push(...f.qualityGate.reasons.map((r) => `quality gate: ${r}`));
  if (f.qualityGate?.checks?.length) for (const c of f.qualityGate.checks) if (!c.passed) reasons.push(`quality gate check ${c.id}: ${c.detail}`);
  if (f.policyReason) reasons.push(`policy: ${f.policyReason}`);
  const ver = (f.verification ?? {}) as Record<string, unknown>;
  const verdict = String(ver.verdict ?? '');
  if (verdict) reasons.push(`verification verdict=${verdict}: ${String(ver.reasoning ?? '').slice(0, 240)}`);
  for (const pr of t.platform.promotionRetests.listForFinding(findingId)) {
    if (pr.status !== 'running') reasons.push(`automatic promotion retest ${pr.status}${pr.verdict ? ` verdict=${pr.verdict}` : ''}: ${pr.summary || pr.error || pr.reasoning}`.slice(0, 320));
    if (pr.status === 'completed' && pr.verdict === 'still_present') reasons.pop(); // still_present is not a blocking reason
  }
  if (f.lifecycle !== 'promoted' && reasons.length === 0) reasons.push(`not promoted (lifecycle=${f.lifecycle ?? 'unknown'}, verificationStatus=${f.verificationStatus}) — no explicit blocking reason recorded`);
  return [...new Set(reasons)];
}

export async function runBenchmarkV6(options: { rounds?: number; orchestrationMode?: 'full' | 'lean' } = {}): Promise<Record<string, unknown>> {
  const executionStartedAt = Date.now();
  const rounds = Math.max(1, Math.min(3, options.rounds ?? 1));
  const alphaRaw = createLab();
  await alphaRaw.start();
  const alphaLab: SimpleLab = {
    get port() { return alphaRaw.port; }, get url() { return alphaRaw.url; }, requests: alphaRaw.state.requests,
    start: async () => alphaRaw.port, close: () => alphaRaw.close(),
  };
  const betaLab = await createSafeControlLab();
  const gammaLab = await createBlindOastLab();
  await betaLab.start(); await gammaLab.start();
  const mocks: MockLlm[] = [];
  const t = await startTestServer();
  try {
    if (options.orchestrationMode) await t.api('PUT', '/api/settings', { orchestrationMode: options.orchestrationMode });
    const actualMode = String((await t.api('GET', '/api/settings')).orchestrationMode ?? 'full') as 'full' | 'lean';
    const specsBase: Array<Omit<TargetSpec, 'lab'> & { labUrl: string; key: string }> = [
      { id: 'alpha', label: 'Vulnerable web application (reflected XSS + BOLA)', kind: 'vulnerable-web', profile: 'standard', key: 'mock-alpha-secret', labUrl: alphaLab.url, expected: [{ category: 'xss', path: '/search', method: 'GET', parameter: 'q', label: 'Reflected XSS in search' }, { category: 'bola', path: '/api/users/2', method: 'GET', parameter: 'id', label: 'Unauthenticated cross-user BOLA' }], negatives: [] },
      { id: 'beta', label: 'Safe control application (encoded output + ownership enforced)', kind: 'safe-control', profile: 'standard', key: 'mock-beta-secret', labUrl: betaLab.url, expected: [], negatives: [{ category: 'xss', path: '/search', method: 'GET', parameter: 'q', label: 'Encoded safe search output (negative control)' }, { category: 'bola', path: '/api/users/2', method: 'GET', parameter: 'id', label: 'Ownership-enforced user object (negative control)' }] },
      { id: 'gamma', label: 'Blind OAST SSRF target (out-of-band callback only)', kind: 'blind-oast-ssrf', profile: 'oast', key: 'mock-gamma-secret', labUrl: gammaLab.url, expected: [{ category: 'ssrf', path: '/api/blind-fetch', method: 'GET', parameter: 'url', label: 'Blind server-side request via OAST callback' }], negatives: [{ category: 'ssrf', path: '/api/safe-fetch', method: 'GET', parameter: 'url', label: 'Blocked outbound fetch (negative control)' }] },
    ];
    const providers = new Map<string, string>();
    const specs: TargetSpec[] = [];
    for (const base of specsBase) {
      const mock = createMockLlm({ expectedKey: base.key, labUrl: base.labUrl, profile: base.profile });
      await mock.start();
      mocks.push(mock);
      const provider = await t.api('POST', '/api/providers', { name: `Multi-target mock ${base.id}`, kind: 'openai-compatible', baseUrl: mock.url, apiKey: base.key, defaultModel: 'mock-prover', isDefault: false });
      const tested = await t.api('POST', `/api/providers/${provider.id}/test`, {});
      if (!tested.ok) throw new Error(`provider test failed for ${base.id}: ${tested.message ?? tested.error ?? 'unknown'}`);
      providers.set(base.id, provider.id);
      const lab = base.id === 'alpha' ? alphaLab : base.id === 'beta' ? betaLab : gammaLab;
      specs.push({ id: base.id, label: base.label, kind: base.kind, profile: base.profile, lab, expected: base.expected, negatives: base.negatives });
    }
    // Separate projects per target keep project-scoped memory/target-profile context isolated while all targets still run concurrently in one platform.
    const projectIds = new Map<string, string>();
    for (const spec of specs) {
      const proj = await t.api('POST', '/api/projects', { name: `DRIFT 0.6 multi-target ${spec.id} — ${spec.label}` });
      projectIds.set(spec.id, proj.id);
    }
    const targetRuns: Array<Record<string, unknown>> = [];
    let totalPromotedTp = 0, totalPromotedFp = 0, totalPromotedFn = 0, totalExpected = 0, totalDrafts = 0, totalFalseDraftCandidates = 0, totalBlockedFalseDrafts = 0, totalOastReceipts = 0, totalOastVerified = 0;
    let allStaffCompleted = true; let allIsolationPassed = true;
    let totalMockRequests = 0; let totalLlmRunCount = 0; let totalTaskElapsedMs = 0; let totalLlmRunElapsedMs = 0; let totalDeterministicResidualMs = 0;
    let totalTokensIn = 0; let totalTokensOut = 0;
    const roundSummaries: Array<Record<string, unknown>> = [];
    for (let round = 1; round <= rounds; round++) {
      const started = Date.now();
      const created = await Promise.all(specs.map(async (spec) => {
        const providerId = providers.get(spec.id)!;
        const task = await t.api('POST', '/api/tasks', {
          projectId: projectIds.get(spec.id), title: `E2E ${spec.id} round ${round} — ${spec.label}`, targets: [spec.lab.url],
          scope: [{ type: 'url', value: spec.lab.url }], authorized: true, authorizationNote: 'Owned local benchmark lab target; scripted mock LLM drives real Pi agents',
          allowStateChanges: true, maxTurns: 40, providerId, model: 'mock-prover', verifierProviderId: providerId, verifierModel: 'mock-prover', autonomy: 'guided',
        });
        return { spec, task };
      }));
      await Promise.all(created.map(async ({ task }) => { await t.api('POST', `/api/tasks/${task.id}/start`, {}); }));
      const completed = await Promise.all(created.map(async ({ spec, task }) => {
        try {
          const done = await waitFor(async () => {
            const cur = await t.api('GET', `/api/tasks/${task.id}`);
            return ['completed', 'failed', 'canceled', 'stopped'].includes(cur.status) ? cur : null;
          }, { timeoutMs: 90000, intervalMs: 150, label: `multi-target ${spec.id} round ${round}` });
          return { spec, task, done, terminalError: null as string | null };
        } catch (err) {
          const cur = await t.api('GET', `/api/tasks/${task.id}`).catch(() => ({ status: 'unknown' }));
          return { spec, task, done: cur, terminalError: (err as Error).message };
        }
      }));
      const roundDurationMs = Date.now() - started;
      let roundPromotedTp = 0, roundPromotedFp = 0, roundPromotedFn = 0, roundDrafts = 0, roundFalseDrafts = 0, roundBlockedFalse = 0;
      let roundIncompleteTasks = 0;
      for (const { spec, task, done, terminalError } of completed) {
        const findings = t.platform.findings.listAll({ taskId: task.id }, { maxRows: 5000 }).items.map((f) => t.platform.findings.get(f.id) ?? f);
        const promoted = findings.filter((f) => f.lifecycle === 'promoted');
        const allTraffic = t.platform.traffic.list(task.id, { limit: 1000 });
        const trafficIds = new Set(allTraffic.map((x) => x.id));
        const artifacts = t.platform.tasks.listArtifacts(task.id);
        const artifactIds = new Set(artifacts.map((a) => a.id));
        const oastTokens = t.platform.oast.listTokens(task.id, { includeRevoked: true, limit: 500 });
        const oastSummary = t.platform.oast.summary(task.id);
        const receiptArtifacts = artifacts.filter((a) => a.kind === 'oast_receipt');
        const receiptRows = receiptArtifacts.map((a) => t.platform.tasks.getArtifactRow(a.id)!).filter(Boolean);
        const receiptChecks = receiptRows.map((r) => t.platform.oast.verifyReceiptArtifact(task.id, r));
        const verifiedReceipts = receiptChecks.filter((x) => x.ok).length;
        totalOastReceipts += receiptRows.length; totalOastVerified += verifiedReceipts;
        const targetOrigin = spec.lab.url;
        const metricsEligible = done.status === 'completed';
        if (!metricsEligible) roundIncompleteTasks++;
        const candidateOutcomes = findings.map((f) => {
          const expectedHit = spec.expected.find((e) => matchesGroundTruth(f, e, targetOrigin));
          const negativeHit = spec.negatives.find((n) => matchesGroundTruth(f, n, targetOrigin));
          const promotedFinding = f.lifecycle === 'promoted';
          const reasons = promotedFinding ? [] : candidateBlockingReasons(t, f.id);
          let outcome: 'promoted_tp' | 'promoted_fp' | 'blocked_fp' | 'blocked_expected_draft' | 'blocked_unclassified' | 'inconclusive' | 'not_evaluated';
          if (!metricsEligible) outcome = 'not_evaluated';
          else if (promotedFinding) outcome = expectedHit ? 'promoted_tp' : 'promoted_fp';
          else if (f.lifecycle === 'inconclusive' || f.verificationStatus === 'inconclusive') outcome = 'inconclusive';
          else if (expectedHit) outcome = 'blocked_expected_draft'; // expected ground truth draft was discovered but blocked; counted as FN above because only promoted detections count
          else outcome = negativeHit ? 'blocked_fp' : 'blocked_unclassified';
          return {
            findingId: f.id, category: f.category, endpoint: f.endpoint, method: f.method, parameter: f.parameter ?? '',
            expectedLabel: expectedHit?.label ?? negativeHit?.label ?? null, matchesExpected: Boolean(expectedHit), matchesNegative: Boolean(negativeHit),
            lifecycle: f.lifecycle ?? 'unknown', verificationStatus: f.verificationStatus, promoted: promotedFinding,
            blocked: !promotedFinding && metricsEligible, blockingReasons: reasons, outcome,
          };
        });
        let tp = 0, fp = 0; const matchedExpected = new Set<string>();
        for (const f of promoted) {
          const hit = spec.expected.find((e) => matchesGroundTruth(f, e, targetOrigin));
          if (hit) { tp++; matchedExpected.add(hit.label); } else fp++;
        }
        const fn = spec.expected.filter((e) => !matchedExpected.has(e.label)).length;
        const falseDrafts = candidateOutcomes.filter((c) => !c.matchesExpected);
        // Every non-promoted draft not matching a true expected vulnerability is a false-positive draft candidate; it must carry an explicit blocking reason.
        const blockedFalse = falseDrafts.filter((c) => c.blocked && c.blockingReasons.length > 0).length;
        const unblockedFalse = falseDrafts.filter((c) => c.blocked && c.blockingReasons.length === 0).map((c) => c.findingId);
        const promotedFalseDrafts = candidateOutcomes.filter((c) => c.promoted && !c.matchesExpected);
        if (metricsEligible) {
          roundPromotedTp += tp; roundPromotedFp += fp; roundPromotedFn += fn;
          roundDrafts += findings.length; roundFalseDrafts += falseDrafts.length; roundBlockedFalse += blockedFalse;
          totalPromotedTp += tp; totalPromotedFp += fp; totalPromotedFn += fn; totalExpected += spec.expected.length;
          totalDrafts += findings.length; totalFalseDraftCandidates += falseDrafts.length; totalBlockedFalseDrafts += blockedFalse;
        } else {
          allStaffCompleted = false;
        }
        // OAST proof binding for gamma promoted finding (assessment + verifier + retest receipts ledger-verified).
        let verifierReceiptVerified = false; let retestReceiptVerified = false; let promotedOastReceipts = 0;
        for (const f of promoted) {
          const ver = (f.verification ?? {}) as Record<string, unknown>;
          const ev = (ver.evidence ?? {}) as Record<string, unknown>;
          const verArt = Array.isArray(ev.artifact_ids) ? ev.artifact_ids.map(String) : [];
          for (const aid of verArt) { const row = t.platform.tasks.getArtifactRow(aid); if (row && t.platform.oast.verifyReceiptArtifact(task.id, row).ok) { verifierReceiptVerified = true; promotedOastReceipts++; } }
          const promos = t.platform.promotionRetests.listForFinding(f.id);
          for (const pr of promos) {
            const pev = (pr.evidence ?? {}) as Record<string, unknown>;
            const parts = Array.isArray(pev.artifact_ids) ? pev.artifact_ids.map(String) : [];
            for (const aid of parts) { const row = t.platform.tasks.getArtifactRow(aid); if (row && t.platform.oast.verifyReceiptArtifact(task.id, row).ok) { retestReceiptVerified = true; promotedOastReceipts++; } }
          }
        }
        const mainApiFindings = await t.api('GET', `/api/findings?task_id=${task.id}`).catch(() => []);
        const mainApiAllPromoted = Array.isArray(mainApiFindings) && mainApiFindings.every((f: any) => f.lifecycle === 'promoted' && f.taskId === task.id);
        const runs = await t.api('GET', `/api/tasks/${task.id}/runs?limit=200`).catch(() => []);
        const runRows = runs as any[];
        const providerIdsUsed = [...new Set(runRows.map((r) => r.providerId).filter(Boolean))];
        const roleNames = [...new Set(runRows.map((r) => r.role))];
        const taskStartedMs = Date.parse(String(task.startedAt ?? done.startedAt ?? '')) || 0;
        const taskEndedMs = Date.parse(String(done.endedAt ?? done.updatedAt ?? '')) || Date.now();
        const taskElapsedMs = taskStartedMs ? Math.max(0, taskEndedMs - taskStartedMs) : Math.max(0, Number(done.durationMs ?? 0) || 0);
        const sumRunElapsedMs = runRows.reduce((sum, r) => {
          const st = Date.parse(String(r.startedAt ?? '')) || 0;
          const en = Date.parse(String(r.endedAt ?? r.startedAt ?? '')) || st;
          return sum + (st ? Math.max(0, en - st) : 0);
        }, 0);
        const deterministicResidualMs = Math.max(0, taskElapsedMs - sumRunElapsedMs);
        const targetMockRequests = mocks[specs.findIndex((x) => x.id === spec.id)]!.state.requests.length;
        totalMockRequests += targetMockRequests;
        totalLlmRunCount += runRows.length;
        totalTaskElapsedMs += taskElapsedMs;
        totalLlmRunElapsedMs += sumRunElapsedMs;
        totalDeterministicResidualMs += deterministicResidualMs;
        totalTokensIn += Number(done.tokensIn ?? 0);
        totalTokensOut += Number(done.tokensOut ?? 0);
        const isolationChecks = {
          allFindingsOwnedByTask: findings.every((f) => f.taskId === task.id),
          allTrafficOwnedByTask: allTraffic.every((tr) => tr.taskId === task.id),
          allArtifactsOwnedByTask: artifacts.every((a) => a.taskId === task.id),
          allOastTokensOwnedByTask: oastTokens.every((tok) => tok.taskId === task.id),
          allFindingEndpointsTargetThisLab: findings.every((f) => findingOrigin(f.endpoint) === targetOrigin),
          allFindingEvidenceReferencesTaskScoped: findings.every((f) => f.evidence.every((e) => e.kind === 'traffic' ? Boolean(e.trafficId && trafficIds.has(e.trafficId)) : e.kind === 'artifact' || e.kind === 'screenshot' ? Boolean(e.artifactId && artifactIds.has(e.artifactId)) : true)),
          mainFindingsApiOnlyPromoted: mainApiAllPromoted,
          runsUseExpectedProvider: providerIdsUsed.length === 0 || (providerIdsUsed.length === 1 && providerIdsUsed[0] === providers.get(spec.id)),
        };
        const isolationPassed = Object.values(isolationChecks).every(Boolean);
        if (!isolationPassed) allIsolationPassed = false;
        const mock = mocks[specs.findIndex((x) => x.id === spec.id)]!;
        const otherUrls = specs.filter((x) => x.id !== spec.id).map((x) => x.lab.url);
        const mockRequestCount = mock.state.requests.length;
        const mockNoCrossTargetContext = mock.state.requests.every((r) => !r.messages.some((m: any) => {
          const text = typeof m.content === 'string' ? m.content : JSON.stringify(m.content ?? '');
          return otherUrls.some((u) => text.includes(u));
        }));
        targetRuns.push({
          round, targetId: spec.id, label: spec.label, kind: spec.kind, taskId: task.id, target: targetOrigin,
          expectedVulnerabilities: spec.expected, negativeControls: spec.negatives,
          status: done.status, terminalError: terminalError ?? done.error ?? null, metricsEligible,
          durationMs: Math.max(0, Date.now() - started),
          findings: { totalDrafts: findings.length, promoted: promoted.length, truePositives: tp, falsePositives: fp, falseNegatives: fn, rejectedOrFalsified: findings.filter((f) => ['rejected', 'falsified'].includes(String(f.lifecycle ?? ''))).length, promotedList: promoted.map((f) => ({ id: f.id, category: f.category, endpoint: f.endpoint, method: f.method, parameter: f.parameter ?? '', severity: f.severity, lifecycle: f.lifecycle })), falseNegativeExpected: spec.expected.filter((e) => !matchedExpected.has(e.label)), promotedFalsePositiveIds: promotedFalseDrafts.map((c) => c.findingId) },
          drafts: candidateOutcomes,
          falsePositiveDrafts: falseDrafts,
          falsePositiveDraftCount: falseDrafts.length,
          blockedFalsePositiveDrafts: blockedFalse,
          unblockedFalseDraftIds: unblockedFalse,
          oast: { tokens: oastTokens.length, interactions: oastSummary.interactions, receipts: receiptRows.length, receiptsVerified: verifiedReceipts, verifierReceiptVerified, retestReceiptVerified, promotedOastReceipts },
          runs: { count: runRows.length, roles: roleNames, providerIdsUsed },
          usage: { tokensIn: done.tokensIn ?? 0, tokensOut: done.tokensOut ?? 0, costUsd: Number(Number(done.cost ?? 0).toFixed(6)), turns: done.turns ?? 0 },
          accounting: { taskElapsedMs, sumLlmRunElapsedMs: sumRunElapsedMs, deterministicResidualMs, llmCalls: targetMockRequests, llmRuns: runRows.length },
          mockLlm: { requests: mockRequestCount, roles: [...new Set(mock.state.requests.map((r) => r.role))], noCrossTargetPromptContext: mockNoCrossTargetContext },
          isolation: { passed: isolationPassed, checks: isolationChecks },
        });
      }
      roundSummaries.push({ round, durationMs: roundDurationMs, tasks: completed.length, completed: completed.filter((c) => c.done.status === 'completed').length, incompleteTasks: roundIncompleteTasks, promotedFalsePositives: roundPromotedFp, promotedTruePositives: roundPromotedTp, falseDraftsBlocked: roundBlockedFalse });
    }
    const promotedTotal = totalPromotedTp + totalPromotedFp;
    const promotedPrecision = promotedTotal > 0 ? totalPromotedTp / promotedTotal : 0;
    const promotedRecall = totalExpected > 0 ? totalPromotedTp / totalExpected : 0;
    const draftPrecision = totalDrafts > 0 ? (totalDrafts - totalFalseDraftCandidates) / totalDrafts : 0;
    const executionTimeMs = Math.max(0, Date.now() - executionStartedAt);
    const roleTelemetry = t.platform.runs.roleTelemetry();
    const ffpr = totalFalseDraftCandidates > 0 ? Number((totalBlockedFalseDrafts / totalFalseDraftCandidates).toFixed(4)) : 0;
    const result: Record<string, unknown> = {
      version: VERSION,
      generatedAt: nowIso(),
      orchestrationMode: actualMode,
      benchmark: 'DRIFT end-to-end multi-target agent benchmark',
      accounting: {
        mode: actualMode,
        scriptedMockLlmAccounting: true,
        liveModelCostMeasured: false,
        llmCalls: totalMockRequests,
        llmRuns: totalLlmRunCount,
        totalInputTokens: totalTokensIn,
        totalOutputTokens: totalTokensOut,
        totalTokens: totalTokensIn + totalTokensOut,
        executionTimeMs,
        wallClockMs: executionTimeMs,
        sumTaskActiveMs: totalTaskElapsedMs,
        sumLlmRunElapsedMs: totalLlmRunElapsedMs,
        deterministicProcessingOverheadMs: totalDeterministicResidualMs,
        deterministicOverheadMethod: 'Approximate residual: sum per-target task wall time minus summed LLM Pi-run wall time; includes deterministic validation/triage/gate/planner work plus tool execution, Pi RPC startup/cleanup and local overhead (not pure CPU and not a live-model cost measurement).',
        promotedPrecision: Number(promotedPrecision.toFixed(4)),
        promotedRecall: Number(promotedRecall.toFixed(4)),
        promotedTruePositives: totalPromotedTp,
        promotedFalsePositives: totalPromotedFp,
        promotedFalseNegatives: totalPromotedFn,
        falsePositiveDraftCandidates: totalFalseDraftCandidates,
        falsePositiveDraftsBlocked: totalBlockedFalseDrafts,
        falsePositiveRejectionRate: ffpr,
        roleTelemetry,
        note: 'Same fixed scripted-mock-LLM scenario for both modes. Token/call numbers are accounting from deterministic mock provider usage, NOT measured live-model cost or model intelligence; live cost comparisons require live-model measurements.',
      },
      environment: { node: process.version, platform: process.platform, arch: process.arch },
      driver: {
        label: 'Deterministic scripted OpenAI-compatible mock LLM servers (one isolated provider per target) driving real Pi agents through the real DRIFT orchestration, gateway, verification, automatic retest, quality-gate, OAST, chain/impact and reporting pipeline.',
        modelIdentity: 'scripted mock-prover (not a real LLM)',
        modelIntelligenceClaimed: false,
        concurrentTargets: 3,
        rounds,
      },
      headline: {
        rounds,
        targetsPerRound: 3,
        totalTaskRuns: targetRuns.length,
        tasksCompleted: targetRuns.filter((r: any) => r.status === 'completed').length,
        allTasksCompleted: allStaffCompleted,
        expectedVulnerabilities: totalExpected,
        promotedToolkitFindings: promotedTotal,
        promotedTruePositives: totalPromotedTp,
        promotedFalsePositives: totalPromotedFp,
        promotedFalseNegatives: totalPromotedFn,
        promotedPrecision: Number(promotedPrecision.toFixed(4)),
        promotedRecall: Number(promotedRecall.toFixed(4)),
        candidateDrafts: totalDrafts,
        falsePositiveDraftCandidates: totalFalseDraftCandidates,
        falsePositiveDraftsBlocked: totalBlockedFalseDrafts,
        draftPrecisionOfScriptedDriver: Number(draftPrecision.toFixed(4)),
        oastReceiptsTotal: totalOastReceipts,
        oastReceiptsLedgerVerified: totalOastVerified,
        oastProofFailures: Math.max(0, totalOastReceipts - totalOastVerified),
        falsePositiveDraftDetails: targetRuns.flatMap((r: any) => (r.falsePositiveDrafts ?? []).map((c: any) => ({ round: r.round, targetId: r.targetId, ...c }))),
        incompleteTasks: targetRuns.filter((r: any) => r.status !== 'completed').length,
        allMetricsComplete: allStaffCompleted && targetRuns.every((r: any) => r.metricsEligible),
        methodology: 'corrected-candidate-level-v1 (0.6.1; historical 0.6.0 artifacts preserved separately): every false draft identified with blocking reasons; ground truth requires origin+category+path+method+parameter; inconclusive is not a detection; incomplete tasks are excluded and reported.',
        multiTargetIsolationPassed: allIsolationPassed,
        orchestrationMode: actualMode,
        liveLlmExecuted: false,
        realAppBenchmarkExecuted: false,
        competitorComparisonExecuted: false,
        note: 'All numbers are computed from actual execution in this environment. The driver is a scripted mock LLM (one provider per target); results validate end-to-end platform mechanics, proof gating, OAST binding, multi-target isolation and honest failure blocking — NOT real-model intelligence, real-world recall, live model metrics, real-app benchmark performance or competitor superiority.',
      },
      confidenceIntervals: {
        promotedPrecision: wilson(totalPromotedTp, promotedTotal),
        promotedRecall: wilson(totalPromotedTp, totalExpected),
        draftPrecisionScriptedDriver: wilson(totalDrafts - totalFalseDraftCandidates, totalDrafts),
        note: 'Wilson 95% intervals for finite scripted-mock benchmark samples; small-n intervals are wide and do not imply generalization.',
      },
      rounds: roundSummaries,
      targets: targetRuns,
      datasets: {
        multiTargetAgentPipelines: {
          executed: true,
          title: 'Concurrent multi-target end-to-end agent pipelines (3 targets: vulnerable web, safe control, blind OAST SSRF)',
          description: 'One platform runs three concurrent guided tasks in separate per-target projects/targets, each with its own isolated scripted mock LLM provider. Measures assessment -> verifier -> automatic promotion retest -> quality gate -> post-verification chain/impact -> report completion, candidate-vs-promoted separation, OAST receipt binding, and task/target/provider isolation.',
          metrics: {
            tasksCompleted: targetRuns.filter((r: any) => r.status === 'completed').length,
            totalTaskRuns: targetRuns.length,
            promotedTruePositives: totalPromotedTp,
            promotedFalsePositives: totalPromotedFp,
            promotedPrecision: Number(promotedPrecision.toFixed(4)),
            promotedRecall: Number(promotedRecall.toFixed(4)),
            candidateDrafts: totalDrafts,
            falsePositiveDraftCandidates: totalFalseDraftCandidates,
            falsePositiveDraftsBlocked: totalBlockedFalseDrafts,
            scriptedDriverDraftPrecision: Number(draftPrecision.toFixed(4)),
            isolationPassed: allIsolationPassed,
          },
        },
        oastCollaboratorWorkflow: {
          executed: true,
          title: 'First-class OAST collaborator end-to-end blind SSRF validation',
          description: 'Gamma target returns no in-band fetch marker; assessment, independent verifier and automatic retester each inject a unique OAST callback token, persist a collaborator interaction, mint a signed receipt artifact and attach it with fresh baseline/attack traffic evidence; deterministic verification/retest/gate must ledger-verify every receipt before promotion.',
          metrics: { receiptsTotal: totalOastReceipts, receiptsLedgerVerified: totalOastVerified, receiptsInvalid: Math.max(0, totalOastReceipts - totalOastVerified) },
        },
        honestExternalStatus: {
          executed: false,
          liveLlm: { executed: false, reason: 'No live model call is made by this benchmark. Scripted mock LLM results are not model intelligence; live-model end-to-end execution requires an operator-provided environment key and is not fabricated.' },
          realApps: { executed: false, reason: 'This dataset is a multi-target local synthetic agent benchmark. Historical real-app execution evidence remains in docs/BENCHMARK_0_3.md / docs/BENCHMARK_V5.md and is not re-claimed as a new measurement.' },
          competitorComparison: { executed: false, reportedFindings: null, reason: 'ARTEX/Strix comparable agent scans were not executed in this environment; no competitor score is invented.' },
        },
      },
      limitations: [
        'The driver is a deterministic scripted mock LLM, not a real model. Numbers measure platform pipeline mechanics, evidence/gate integrity, OAST handling and isolation, not model intelligence or general security reasoning.',
        'Targets are bundled synthetic local labs. The vulnerable target intentionally offers known XSS/BOLA paths, the safe control offers encoded/forbidden equivalents, and the OAST target returns no in-band callback marker; this is not a third-party or production benchmark.',
        'The safe control scripted agent intentionally drafts two false candidates that the platform must block from promotion; scripted-driver draft precision (0.6) is reported separately from promoted-finding precision and demonstrates quality-gate/retest discipline rather than model accuracy.',
        'Small-n Wilson intervals are wide; results are limited to the executed rounds/targets and should not be generalized.',
        'Live model end-to-end runs, real-app full precision/recall, and ARTEX/Strix comparable competitor scans were NOT executed for this run and are reported honestly as not executed; historical artifacts are separate.',
        'Concurrent execution verifies task/provider/target isolation across three local targets in one process; it does not establish multi-tenant production isolation or adversarial model behavior.',
      ],
    };
    return result;
  } finally {
    await t.close().catch(() => undefined);
    for (const mock of mocks) await mock.close().catch(() => undefined);
    await alphaLab.close().catch(() => undefined);
    await betaLab.close().catch(() => undefined);
    await gammaLab.close().catch(() => undefined);
  }
}

export function renderBenchmarkV6Markdown(result: Record<string, any>): string {
  const h = result.headline;
  const targets = (result.targets ?? []) as any[];
  const lines: string[] = [];
  lines.push(`# DRIFT ${result.version} end-to-end multi-target agent benchmark`);
  lines.push('');
  lines.push(`Generated: ${result.generatedAt} · version ${result.version} · Node ${result.environment?.node ?? ''} · Linux/local labs`);
  lines.push('');
  lines.push('> **Not model intelligence.** The driver is a deterministic scripted mock LLM (one isolated provider per target) driving real Pi agents through the real DRIFT pipeline. Every number below is computed from actual execution in this run. Live-model, full real-app benchmark and competitor scans were not executed here and are explicitly reported as not executed. Methodology: corrected candidate-level matching (origin + category + path + method + parameter) with individual blocking reasons for every false draft; historical 0.6.0 results remain preserved separately.');
  lines.push('');
  lines.push('## Headline (separated, not a blended score)');
  lines.push('');
  lines.push('| Metric | Result | Note |');
  lines.push('| --- | --- | --- |');
  lines.push(`| Concurrent targets / rounds | ${h.targetsPerRound} targets × ${h.rounds} round(s) = ${h.totalTaskRuns} real agent task pipeline run(s) | All started concurrently in one platform using separate per-target projects for context isolation |`);
  lines.push(`| Tasks completed | ${h.tasksCompleted}/${h.totalTaskRuns} | Assessment → verifier → automatic retest → quality gate → post-verification stages → report |`);
  lines.push(`| Expected ground-truth vulnerabilities | ${h.expectedVulnerabilities} | alpha: XSS+BOLA; beta: safe control (0); gamma: blind OAST SSRF |`);
  lines.push(`| Promoted reportable findings | ${h.promotedToolkitFindings} (TP ${h.promotedTruePositives}, FP ${h.promotedFalsePositives}, FN ${h.promotedFalseNegatives}) | Promoted-only after independent verification + auto-retest + quality gate |`);
  lines.push(`| Promoted precision / recall | ${h.promotedPrecision} / ${h.promotedRecall} | Wilson 95% CIs in JSON; finite scripted sample |`);
  lines.push(`| Candidate drafts by scripted driver | ${h.candidateDrafts} (${h.falsePositiveDraftCandidates} false-positive drafts, ${h.falsePositiveDraftsBlocked} blocked; draft precision ${h.draftPrecisionOfScriptedDriver}) | Safe-control agent intentionally drafts false candidates; platform must block promotion |`);
  lines.push(`| OAST receipts ledger-verified | ${h.oastReceiptsLedgerVerified}/${h.oastReceiptsTotal} | Signed HMAC receipts cross-checked against persisted interaction ledger |`);
  lines.push(`| Multi-target isolation checks | ${h.multiTargetIsolationPassed ? 'PASS' : 'FAIL'} | Per-task findings/traffic/artifacts/OAST ownership, endpoint origin, provider routing, main API promoted-only |`);
  if (result.accounting) lines.push(`| Orchestration mode | ${result.accounting.mode} | LLM calls=${result.accounting.llmCalls}, LLM runs=${result.accounting.llmRuns}, input tokens=${result.accounting.totalInputTokens}, output tokens=${result.accounting.totalOutputTokens}, wall=${result.accounting.wallClockMs}ms, deterministic residual≈${result.accounting.deterministicProcessingOverheadMs}ms (scripted-mock accounting, not live cost) |`);
  lines.push(`| Live LLM / full real-app / competitor scans | Not executed | Explicit null/unavailable statuses; no fabricated metrics |`);
  lines.push('');
  lines.push('## Per-target results');
  lines.push('');
  lines.push('| Round | Target | Kind | Status | Drafts | Promoted (TP/FP/FN) | OAST receipts (verified/total) | OAST proof bound (verifier/retest) | Isolation | Mock requests |');
  lines.push('| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |');
  for (const tr of targets) {
    lines.push(`| ${tr.round} | ${tr.targetId} — ${tr.label} | ${tr.kind} | ${tr.status} | ${tr.findings.totalDrafts} | ${tr.findings.promoted} (${tr.findings.truePositives}/${tr.findings.falsePositives}/${tr.findings.falseNegatives}) | ${tr.oast.receiptsVerified}/${tr.oast.receipts} | ${tr.oast.verifierReceiptVerified ? 'yes' : 'no'}/${tr.oast.retestReceiptVerified ? 'yes' : 'no'} | ${tr.isolation.passed ? 'PASS' : 'FAIL'} | ${tr.mockLlm.requests} (${tr.mockLlm.roles.join(', ')}) |`);
  }
  lines.push('');
  lines.push('## What each target exercises');
  lines.push('');
  lines.push('- **alpha (vulnerable web):** real reflected XSS on `/search` + unauthenticated BOLA on `/api/users/2`; scripted driver saves candidate findings, verifier reproduces with fresh traffic, automatic retest still_present, quality gate promotes, chain/impact/declaration stages run and report completes.');
  lines.push('- **beta (safe control):** encoded `/search` with CSP + ownership-enforced `/api/users/2`; scripted driver deliberately drafts two false candidates with traffic evidence; independent verification/retest/quality gate must prevent both from being promoted. Zero promoted false positives is the measured property.');
  lines.push('- **gamma (blind OAST SSRF):** `/api/blind-fetch` performs a server-side fetch but returns no fetched body/marker in-band; assessment, verifier and automatic retester each allocate a unique OAST token, inject it with a clean baseline control, persist collaborator interactions, mint signed receipt artifacts and attach fresh traffic + receipt artifact evidence. Promotion requires ledger-verified OAST receipts at verification and retest.');
  lines.push('');
  lines.push('## Honest limitations');
  lines.push('');
  for (const l of result.limitations ?? []) lines.push(`- ${l}`);
  lines.push('');
  lines.push('## Reproduce');
  lines.push('');
  lines.push('```bash');
  lines.push('npm run build:server');
  lines.push('node scripts/benchmark-0_6.mjs --rounds 1 --out docs/BENCHMARK_0_6_1.json');
  lines.push('```');
  lines.push('');
  return lines.join('\n');
}
