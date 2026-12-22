import test from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import { startTestServer, type TestServer } from './helpers/harness.js';
import { hashToken, nowIso, randomToken } from '../src/server/crypto.js';
import { analyzeDomXss, analyzeVulnerabilityEvidence } from '../src/server/services/evidence-analysis.js';
import { validateVerificationEvidenceDeterministically } from '../src/server/services/evidence-validation.js';
import type { HttpTraffic } from '../src/shared/types.js';

async function agentTool(t: TestServer, taskId: string, role: string, token: string, name: string, args: Record<string, unknown> = {}): Promise<any> {
  const r = await t.request('POST', `/internal/agent/tools/${name}`, { taskId, role, toolName: name, args }, { token: null, headers: { 'x-agent-token': token } });
  assert.equal(r.status, 200, `${name} HTTP ${r.status}`);
  return r.data;
}

interface DomLab { url: string; requests: Array<{ path: string; url: string; method: string }>; start(): Promise<string>; close(): Promise<void>; }

async function createDomLab(): Promise<DomLab> {
  const requests: Array<{ path: string; url: string; method: string }> = [];
  const page = (mode: string): string => {
    const vulnerable = mode !== 'safe' && mode !== 'static';
    const assign = vulnerable ? 'out.innerHTML = v;' : 'out.textContent = v;';
    return `<!doctype html><html><head><title>DOM ${mode}</title></head><body><div id="out">clean-baseline</div><script>
      const PAGE_MODE = '${mode}';
      const out = document.getElementById('out');
      const assign = (v) => { if (typeof v === 'string') { ${assign} } };
      const params = new URLSearchParams(location.search);
      const q = params.get('q');
      if (q) assign(q);
      if (location.hash.length > 1) {
        const raw = location.hash.slice(1);
        let decoded = raw; try { decoded = decodeURIComponent(raw); } catch {}
        if (!q) assign(decoded);
      }
      window.addEventListener('message', (e) => { if (typeof e.data === 'string') assign(e.data); });
      if (PAGE_MODE === 'safe' || PAGE_MODE === 'storage') { const s = localStorage.getItem('drift_dom_xss'); if (s) assign(s); }
      if (PAGE_MODE !== 'safe' || true) { const s2 = localStorage.getItem('drift_dom_xss'); if (s2 && PAGE_MODE !== 'storage') assign(s2); }
      const ref = document.referrer || '';
      if (ref.includes('/drift-dom-referrer')) {
        try { const r = new URL(ref).searchParams.get('q'); if (r) assign(r); } catch {}
      }
      if (PAGE_MODE === 'static') { out.textContent = out.textContent + ' innerHTML sink context only'; }
    </script></body></html>`;
  };
  const server = http.createServer((req, res) => {
    const u = new URL(req.url ?? '/', 'http://127.0.0.1');
    requests.push({ path: u.pathname, url: req.url ?? '/', method: req.method ?? 'GET' });
    if (u.pathname === '/__drift_dom_cb') {
      res.writeHead(200, { 'content-type': 'text/plain' }); res.end('callback-ok'); return;
    }
    const map: Record<string, string> = {
      '/vuln-query': 'query', '/vuln-fragment': 'fragment', '/vuln-postmessage': 'postmessage', '/vuln-storage': 'storage', '/vuln-referrer': 'referrer',
      '/safe': 'safe', '/static': 'static',
    };
    const mode = map[u.pathname];
    if (!mode) { res.writeHead(404, { 'content-type': 'text/plain' }); res.end('not found'); return; }
    res.writeHead(200, { 'content-type': 'text/html; charset=utf-8', 'cache-control': 'no-store' });
    res.end(page(mode));
  });
  return {
    url: '', requests,
    async start() { await new Promise<void>((r) => server.listen(0, '127.0.0.1', () => r())); (this as any).url = `http://127.0.0.1:${(server.address() as any).port}`; return (this as any).url; },
    close: () => new Promise<void>((resolve) => { server.close(() => resolve()); server.closeAllConnections?.(); }),
  };
}

async function setupTask(t: TestServer, projectId: string, target: string, title: string): Promise<{ taskId: string; token: string }> {
  const task = await t.api('POST', '/api/tasks', { projectId, title, targets: [target], scope: [{ type: 'url', value: target }], authorized: true, authorizationNote: 'Owned local DOM XSS lab', allowStateChanges: true, maxTurns: 30 });
  t.platform.tasks.update(task.id, { status: 'running', phase: 'testing', startedAt: nowIso() });
  const token = randomToken(24);
  t.platform.tasks.setAgentAuth(task.id, hashToken(token), 'assessment');
  return { taskId: task.id, token };
}

function mkTraffic(partial: Partial<HttpTraffic> = {}): HttpTraffic {
  return {
    id: partial.id ?? 'trf_domtest', taskId: partial.taskId ?? 'tsk_test', role: partial.role ?? 'verifier', method: partial.method ?? 'GET', url: partial.url ?? 'http://app.test/',
    requestHeaders: {}, requestBody: null, status: 200, responseHeaders: {}, responseBody: '', responseTruncated: false, durationMs: 1, error: null,
    ts: partial.ts ?? nowIso(), agentName: 'verifier', sessionId: 'vs1', runId: 'run1', toolName: 'drift_browser',
  };
}

test('0.7.1 dom_xss_scan: first-class real Chromium execution across query/fragment/postMessage/localStorage/referrer, hardened/static negative rejection, browser-execution proof contract and stale/ambiguous evidence', { timeout: 180000 }, async () => {
  const lab = await createDomLab();
  await lab.start();
  const t = await startTestServer();
  try {
    const project = await t.api('POST', '/api/projects', { name: 'DOM XSS 0.7.1' });
    const { taskId, token } = await setupTask(t, project.id, lab.url, 'DOM XSS lab task');

    if (!t.platform.browser.status().available) {
      // Honest fallback if Chromium is missing: action must degrade without false proof.
      const noBrowser = await agentTool(t, taskId, 'assessment', token, 'drift_test', { action: 'dom_xss_scan', url: `${lab.url}/vuln-query`, parameter: 'q', sources: ['query'] });
      assert.equal(noBrowser.ok, true, noBrowser.text);
      assert.equal(noBrowser.data.observations[0].status, 'inconclusive');
      return;
    }

    // Positive real browser vulnerable pages for each supported source.
    const sourceCases: Array<{ path: string; sources: string[]; extra?: Record<string, unknown> }> = [
      { path: '/vuln-query', sources: ['query'], extra: { parameter: 'q' } },
      { path: '/vuln-fragment', sources: ['fragment'] },
      { path: '/vuln-postmessage', sources: ['postMessage'] },
      { path: '/vuln-storage', sources: ['localStorage'], extra: { local_storage_key: 'drift_dom_xss' } },
      { path: '/vuln-referrer', sources: ['referrer'], extra: { parameter: 'q' } },
    ];
    let queryArtifactId = '';
    let queryMarker = '';
    for (const c of sourceCases) {
      const probe = await agentTool(t, taskId, 'assessment', token, 'drift_test', { action: 'dom_xss_scan', url: `${lab.url}${c.path}`, ...(c.extra ?? {}), sources: c.sources, timeout_ms: 8000 });
      assert.equal(probe.ok, true, `${c.path}: ${probe.text}`);
      const obs = probe.data.observations[0];
      assert.equal(obs.status, 'candidate', `${c.path}: ${JSON.stringify(obs)}`);
      assert.equal(obs.vulnClass, 'dom_xss');
      assert.equal(probe.data.browserCaptured, true);
      assert.ok(probe.data.marker && probe.data.marker.length >= 12);
      assert.ok(probe.data.artifact_id, 'browser execution artifact created');
      assert.ok((probe.data.executions as any[]).length >= 1, `${c.path}: browser captured execution event`);
      assert.ok((probe.data.executions as any[]).some((e) => ['dialog', 'console', 'network'].includes(e.event) && String(e.detail).includes(probe.data.marker)), `${c.path}: event contains unique marker`);
      assert.equal(probe.data.baseline.markerEvents, 0);
      const artifact = t.platform.tasks.getArtifactRow(probe.data.artifact_id)!;
      assert.equal(artifact.kind, 'dom_xss_execution');
      const parsed = JSON.parse(String(artifact.content_text));
      assert.equal(parsed.schema, 'drift.browser.dom_xss_result/v1');
      assert.equal(parsed.marker, probe.data.marker);
      assert.ok(parsed.executions.length >= 1);
      assert.equal(parsed.baseline.markerEvents, 0);
      if (c.path === '/vuln-query') { queryArtifactId = probe.data.artifact_id; queryMarker = probe.data.marker; }
      const analyzed = analyzeVulnerabilityEvidence({ category: 'dom_xss', traffic: (probe.data.trafficIds as string[]).map((id) => t.platform.traffic.get(id)!).filter(Boolean), artifactTexts: [String(artifact.content_text)], stage: 'verification' });
      assert.equal(analyzed.passed, true, `${c.path}: ${analyzed.detail}`);
      assert.match(analyzed.detail, /DOM XSS browser-execution proof/i);
    }
    assert.ok(queryArtifactId && queryMarker);
    // Real browser network callback traffic containing the unique marker is logged when fetch fires.
    const callbackTraffic = t.platform.traffic.list(taskId, { limit: 200 }).filter((r) => r.url.includes('/__drift_dom_cb') && r.url.includes(queryMarker));
    assert.ok(callbackTraffic.length >= 1, 'browser network callback with unique marker captured as traffic');

    // Hardened textContent page: no execution across all sources -> negative and analyzer rejects.
    const safeProbe = await agentTool(t, taskId, 'assessment', token, 'drift_test', { action: 'dom_xss_scan', url: `${lab.url}/safe`, parameter: 'q', sources: ['query', 'fragment', 'postMessage', 'localStorage', 'referrer'], timeout_ms: 8000 });
    assert.equal(safeProbe.ok, true, safeProbe.text);
    assert.equal(safeProbe.data.observations[0].status, 'negative', JSON.stringify(safeProbe.data.observations[0]));
    assert.equal((safeProbe.data.executions as any[]).length, 0);
    assert.equal(safeProbe.data.baseline.markerEvents, 0);
    const safeArtifact = t.platform.tasks.getArtifactRow(safeProbe.data.artifact_id)!;
    assert.equal(analyzeVulnerabilityEvidence({ category: 'dom_xss', traffic: [], artifactTexts: [String(safeArtifact.content_text)], stage: 'verification' }).passed, false);
    assert.match(analyzeVulnerabilityEvidence({ category: 'dom_xss', traffic: [], artifactTexts: [String(safeArtifact.content_text)], stage: 'verification' }).detail, /no browser-captured execution|static/i);

    // Static context / reflection without browser execution is never DOM XSS proof.
    const staticProbe = await agentTool(t, taskId, 'assessment', token, 'drift_test', { action: 'dom_xss_scan', url: `${lab.url}/static`, parameter: 'q', sources: ['query'], timeout_ms: 5000 });
    assert.equal(staticProbe.ok, true, staticProbe.text);
    assert.notEqual(staticProbe.data.observations[0].status, 'candidate');
    const marker = 'driftdomxssabcdef01';
    const staticArtifact = JSON.stringify({ schema: 'drift.browser.dom_xss_result/v1', marker, url: `${lab.url}/static`, executions: [], baseline: { markerEvents: 0 }, sourcesTested: ['query'], staticContext: { sink: 'innerHTML', source: 'location.search', candidate: true } });
    const staticAnalysis = analyzeDomXss([], [staticArtifact]);
    assert.equal(staticAnalysis.passed, false);
    assert.match(staticAnalysis.detail, /static context classification is insufficient/i);
    assert.equal(analyzeVulnerabilityEvidence({ category: 'dom_xss', traffic: [mkTraffic()], artifactTexts: [staticArtifact], stage: 'verification' }).passed, false);

    // Ambiguous/incomplete/browser-capture edge cases.
    const validArtifact = JSON.parse(String(t.platform.tasks.getArtifactRow(queryArtifactId)!.content_text));
    assert.equal(analyzeDomXss([], [JSON.stringify({ ...validArtifact, marker: 'x', executions: [{ event: 'dialog', detail: 'x alert', source: 'query' }] })]).passed, false, 'non-unique/invalid marker rejected');
    assert.equal(analyzeDomXss([], [JSON.stringify({ ...validArtifact, baseline: { markerEvents: 1 } })]).passed, false, 'dirty baseline rejected');
    assert.equal(analyzeDomXss([], [JSON.stringify({ ...validArtifact, executions: validArtifact.executions.map((e: any) => ({ ...e, detail: 'dialog without marker' })) })]).passed, false, 'event without marker rejected');
    assert.equal(analyzeDomXss([mkTraffic({ url: 'http://app.test/no-marker' })], [JSON.stringify({ schema: 'drift.browser.dom_xss_result/v1', marker, baseline: { markerEvents: 0 }, executions: [{ event: 'network', detail: `GET http://app.test/__drift_dom_cb?m=${marker}`, source: 'query', payloadKind: 'html' }] })]).passed, false, 'network proof without matching browser traffic row rejected');
    assert.equal(analyzeDomXss([mkTraffic({ url: `http://app.test/__drift_dom_cb?m=${marker}` })], [JSON.stringify({ schema: 'drift.browser.dom_xss_result/v1', marker, baseline: { markerEvents: 0 }, executions: [{ event: 'network', detail: `GET http://app.test/__drift_dom_cb?m=${marker}`, source: 'query', payloadKind: 'html' }] })]).passed, true);
    assert.equal(analyzeDomXss([], [JSON.stringify({ schema: 'drift.browser.dom_xss_result/v1', marker, baseline: { markerEvents: 0 }, executions: [{ event: 'dialog', detail: `alert('${marker}')`, source: 'query', payloadKind: 'html' }] })]).passed, true);
    // Plain response reflection text without trusted browser artifact rejected.
    assert.equal(analyzeVulnerabilityEvidence({ category: 'dom_xss', traffic: [mkTraffic({ url: `http://app.test/search?q=${marker}`, responseBody: `<img src=x onerror=alert('${marker}')>` })], artifactTexts: [], stage: 'verification' }).passed, false);

    // Stale/foreign assessment browser artifact cannot satisfy verifier provenance.
    const finding = t.platform.findings.create({ taskId, projectId: project.id, title: 'DOM XSS candidate', category: 'dom_xss', severity: 'high', confidence: 'high', description: 'Client-side DOM XSS executes marker injected through URL query in owned local lab.', impact: 'Script execution in origin can act with victim session.', remediation: 'Use safe DOM APIs/textContent and output encoding.', endpoint: `${lab.url}/vuln-query`, method: 'GET', parameter: 'q', reproductionSteps: ['baseline', 'attack'] });
    t.platform.findings.addEvidence(finding.id, taskId, { kind: 'note', title: 'Assessment note', contentText: 'Assessment browser probe executed unique marker in local lab.' });
    const vtok = randomToken(24);
    const vSession = t.platform.tasks.createAgentSession(taskId, 'verifier', hashToken(vtok), 'verifier', { findingId: finding.id, runId: 'run_dom_xss' });
    const staleFinding = t.platform.findings.update(finding.id, { verificationStatus: 'confirmed', lifecycle: 'verified', verification: { verdict: 'confirmed', confidence: 'high', reasoning: 'Reused assessment browser artifact.', sessionId: vSession, runId: 'run_dom_xss', evidence: { traffic_ids: [], artifact_ids: [queryArtifactId], sessionId: vSession, runId: 'run_dom_xss', negative_control: 'Assessment baseline was clean.', impact_assessment: 'DOM XSS script execution in browser.', security_relevant: true, reproduced: true } } })!;
    const staleChecks = validateVerificationEvidenceDeterministically(t.platform.tasks.get(taskId)!, staleFinding, t.platform.traffic, t.platform.tasks, t.platform.oast);
    assert.equal(staleChecks.find((c) => c.id === 'evidence_provenance')?.passed, false);
    assert.equal(staleChecks.find((c) => c.id === 'vulnerability_specific_evidence')?.passed, false);

    // Fresh verifier browser scan reproduces with a new marker/artifact and passes deterministic validation.
    const vProbe = await agentTool(t, taskId, 'verifier', vtok, 'drift_test', { action: 'dom_xss_scan', url: `${lab.url}/vuln-query`, parameter: 'q', sources: ['query'], timeout_ms: 8000 });
    assert.equal(vProbe.ok, true, vProbe.text);
    assert.equal(vProbe.data.observations[0].status, 'candidate', JSON.stringify(vProbe.data.observations[0]));
    assert.notEqual(vProbe.data.marker, queryMarker, 'verifier uses a fresh unique marker');
    const vArtifactId = vProbe.data.artifact_id as string;
    const vArtifact = t.platform.tasks.getArtifactRow(vArtifactId)!;
    assert.equal(vArtifact.role, 'verifier');
    assert.equal(vArtifact.session_id, vSession);
    const freshFinding = t.platform.findings.update(finding.id, { verificationStatus: 'confirmed', lifecycle: 'verified', verification: { verdict: 'confirmed', confidence: 'high', reasoning: 'Fresh verifier browser automation reproduced DOM XSS marker execution with clean baseline control.', sessionId: vSession, runId: 'run_dom_xss', evidence: { traffic_ids: [], artifact_ids: [vArtifactId], sessionId: vSession, runId: 'run_dom_xss', negative_control: 'Fresh clean baseline navigation triggered no marker execution.', impact_assessment: 'Browser-confirmed DOM XSS executes script in origin context.', security_relevant: true, reproduced: true } } })!;
    const freshChecks = validateVerificationEvidenceDeterministically(t.platform.tasks.get(taskId)!, freshFinding, t.platform.traffic, t.platform.tasks, t.platform.oast);
    assert.equal(freshChecks.find((c) => c.id === 'evidence_provenance')?.passed, true, freshChecks.find((c) => c.id === 'evidence_provenance')?.detail);
    assert.equal(freshChecks.find((c) => c.id === 'vulnerability_specific_evidence')?.passed, true, freshChecks.find((c) => c.id === 'vulnerability_specific_evidence')?.detail);
  } finally {
    await t.close();
    await lab.close();
  }
});
