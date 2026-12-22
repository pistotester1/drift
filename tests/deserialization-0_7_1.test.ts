import test from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import dgram from 'node:dgram';
import { startTestServer, type TestServer } from './helpers/harness.js';
import { hashToken, nowIso, randomToken } from '../src/server/crypto.js';
import { analyzeDeserialization, analyzeVulnerabilityEvidence, detectSerializedFormats, timingDifferentialSeparated } from '../src/server/services/evidence-analysis.js';
import { validateVerificationEvidenceDeterministically } from '../src/server/services/evidence-validation.js';
import type { HttpTraffic } from '../src/shared/types.js';

async function agentTool(t: TestServer, taskId: string, role: string, token: string, name: string, args: Record<string, unknown> = {}): Promise<any> {
  const r = await t.request('POST', `/internal/agent/tools/${name}`, { taskId, role, toolName: name, args }, { token: null, headers: { 'x-agent-token': token } });
  assert.equal(r.status, 200, `${name} HTTP ${r.status}`);
  return r.data;
}

function buildDnsQuery(id: number, qname: string, qtype = 1): Buffer {
  const labels = qname.split('.').map((l) => Buffer.concat([Buffer.from([l.length]), Buffer.from(l, 'ascii')]));
  const header = Buffer.alloc(12); header.writeUInt16BE(id, 0); header.writeUInt16BE(0x0100, 2); header.writeUInt16BE(1, 4);
  const tail = Buffer.alloc(4); tail.writeUInt16BE(qtype, 0); tail.writeUInt16BE(1, 2);
  return Buffer.concat([header, ...labels, Buffer.from([0]), tail]);
}

function mkTraffic(partial: Partial<HttpTraffic>): HttpTraffic {
  return {
    id: partial.id ?? `trf_${Math.random().toString(16).slice(2, 18)}`, taskId: partial.taskId ?? 'tsk_test', role: partial.role ?? 'verifier', method: partial.method ?? 'POST',
    url: partial.url ?? 'http://app.test/api/deser', requestHeaders: partial.requestHeaders ?? { 'content-type': 'application/x-www-form-urlencoded' }, requestBody: partial.requestBody ?? '',
    status: partial.status ?? 200, responseHeaders: partial.responseHeaders ?? { 'content-type': 'application/json' }, responseBody: partial.responseBody ?? '{}',
    responseTruncated: false, durationMs: partial.durationMs ?? 10, error: null, ts: partial.ts ?? nowIso(), agentName: partial.agentName ?? 'verifier',
    sessionId: partial.sessionId ?? 'vs1', runId: partial.runId ?? 'run1', toolName: partial.toolName ?? 'drift_test',
  };
}

interface DeserLab { url: string; setDnsPort(p: number): void; requests: Array<{ path: string; body: string; ts: number }>; start(): Promise<string>; close(): Promise<void>; }

async function createDeserLab(): Promise<DeserLab> {
  let dnsPort = 0;
  const requests: Array<{ path: string; body: string; ts: number }> = [];
  const server = http.createServer(async (req, res) => {
    let raw = '';
    for await (const c of req) raw += c;
    const u = new URL(req.url ?? '/', 'http://127.0.0.1');
    requests.push({ path: u.pathname, body: raw, ts: Date.now() });
    const send = (status: number, body: string) => { res.writeHead(status, { 'content-type': 'application/json' }); res.end(body); };
    if (u.pathname === '/api/deser-safe') return send(400, JSON.stringify({ error: 'invalid serialized object rejected', stack: 'java.io.ObjectInputStream.readObject rejected' }));
    const hasSerialized = /(?:^|[^A-Za-z0-9+/=])rO0[A-Za-z0-9+/=%]{2,}|\bO:\d+:"[A-Za-z_\\][A-Za-z0-9_\\]*":\d+:\{|(?:^|[^A-Za-z0-9_])a:\d+:\{|AAEAAAD\/\/\//.test(raw);
    if (!hasSerialized) return send(200, JSON.stringify({ ok: true, note: 'baseline' }));
    if (u.pathname === '/api/deser-fast') return send(200, JSON.stringify({ ok: false, error: 'deserialization error', stack: 'java.io.ObjectInputStream.readObject ObjectInputStream deserialization TypeNameHandling' }));
    if (u.pathname === '/api/oast-only') {
      const urlMatch = raw.match(/https?:\/\/[^\s"'{}]+/);
      const fqdnMatch = raw.match(/oastd_[a-f0-9]{24,64}\.oast\.drift\.local/i);
      if (urlMatch) { try { const r = await fetch(urlMatch[0], { signal: AbortSignal.timeout(1500) }); await r.text(); return send(200, JSON.stringify({ ok: true, callbackTriggered: true, status: r.status })); } catch { /* fall through */ } }
      if (fqdnMatch && dnsPort) {
        const sock = dgram.createSocket('udp4');
        try {
          await new Promise<void>((resolve) => { const timer = setTimeout(resolve, 400); sock.once('message', () => { clearTimeout(timer); resolve(); }); sock.send(buildDnsQuery(0x6161, fqdnMatch[0], 1), dnsPort, '127.0.0.1', () => {}); });
        } finally { sock.close(); }
        return send(200, JSON.stringify({ ok: true, dnsTriggered: true }));
      }
      return send(200, JSON.stringify({ ok: true }));
    }
    if (u.pathname === '/api/timing-only' || u.pathname === '/api/deser') {
      if (/drift_time_probe_|drift-deser-timing/i.test(raw)) {
        await new Promise((r) => setTimeout(r, 360));
        return send(200, JSON.stringify({ ok: true, slow: true }));
      }
      if (u.pathname === '/api/deser') {
        const urlMatch = raw.match(/https?:\/\/[^\s"'{}]+/);
        const fqdnMatch = raw.match(/oastd_[a-f0-9]{24,64}\.oast\.drift\.local/i);
        if (urlMatch) { try { const r = await fetch(urlMatch[0], { signal: AbortSignal.timeout(1500) }); await r.text(); } catch { /* ignore */ } }
        if (fqdnMatch && dnsPort) {
          const sock = dgram.createSocket('udp4');
          try { await new Promise<void>((resolve) => { const timer = setTimeout(resolve, 400); sock.once('message', () => { clearTimeout(timer); resolve(); }); sock.send(buildDnsQuery(0x6162, fqdnMatch[0], 1), dnsPort, '127.0.0.1', () => {}); }); } finally { sock.close(); }
        }
      }
      return send(200, JSON.stringify({ ok: true, stackTraceHint: 'deserialization library stack trace only' }));
    }
    send(200, JSON.stringify({ ok: true, stack: 'java.io.ObjectInputStream deserialization error' }));
  });
  return {
    url: '', requests, setDnsPort(p: number) { dnsPort = p; },
    async start() { await new Promise<void>((r) => server.listen(0, '127.0.0.1', () => r())); (this as any).url = `http://127.0.0.1:${(server.address() as any).port}`; return (this as any).url; },
    close: () => new Promise<void>((resolve) => { server.close(() => resolve()); server.closeAllConnections?.(); }),
  };
}

async function setupTask(t: TestServer, projectId: string, target: string, title: string): Promise<{ taskId: string; token: string }> {
  const task = await t.api('POST', '/api/tasks', { projectId, title, targets: [target], scope: [{ type: 'url', value: target }], authorized: true, authorizationNote: 'Owned local deserialization lab', allowStateChanges: true, maxTurns: 30 });
  t.platform.tasks.update(task.id, { status: 'running', phase: 'testing', startedAt: nowIso() });
  const token = randomToken(24);
  t.platform.tasks.setAgentAuth(task.id, hashToken(token), 'assessment');
  return { taskId: task.id, token };
}

test('0.7.1 deserialization_probe: detection-first serialized indicators, real timing + HTTP/DNS OAST positive lab, hardened/stack-trace-only negative rejection, safety boundary and stale/ambiguous evidence', { timeout: 120000 }, async () => {
  const lab = await createDeserLab();
  await lab.start();
  const t = await startTestServer();
  try {
    await t.api('PUT', '/api/settings', { oastDnsPort: 0, oastDnsHost: '127.0.0.1', oastDnsResolveIp: '127.0.0.1', oastDnsZone: 'oast.drift.local' });
    const project = await t.api('POST', '/api/projects', { name: 'Deserialization 0.7.1' });
    const { taskId, token } = await setupTask(t, project.id, lab.url, 'Deser lab task');
    const setupDns = await agentTool(t, taskId, 'assessment', token, 'drift_oast', { action: 'allocate_dns', vuln_class: 'insecure_deserialization' });
    assert.equal(setupDns.ok, true, setupDns.text);
    lab.setDnsPort(setupDns.data.responder.port);

    // Detection-first: no serialized indicators in a fresh task => no requests sent at all.
    const cleanTask = await setupTask(t, project.id, lab.url, 'Deser detection-first task');
    const beforeRequests = lab.requests.length;
    const noIndicator = await agentTool(t, cleanTask.taskId, 'assessment', cleanTask.token, 'drift_test', { action: 'deserialization_probe', url: `${lab.url}/api/deser`, method: 'POST' });
    assert.equal(noIndicator.ok, true, noIndicator.text);
    assert.equal(noIndicator.data.observations[0].status, 'negative');
    assert.equal(noIndicator.data.detectionFirst, true);
    assert.equal(noIndicator.data.requestsSent, 0);
    assert.equal(lab.requests.length, beforeRequests, 'detection-first path must not send blind requests');
    assert.equal(t.platform.traffic.count(cleanTask.taskId), 0);

    // Seed existing traffic containing a PHP serialized indicator (as a real assessor would observe).
    const seedBody = 'O:8:"stdClass":1:{s:3:"cmd";s:4:"test";}';
    t.platform.traffic.add({ taskId, role: 'assessment', method: 'POST', url: `${lab.url}/api/deser`, requestHeaders: { 'content-type': 'application/x-www-form-urlencoded' }, requestBody: seedBody, status: 200, responseHeaders: { 'content-type': 'application/json' }, responseBody: '{"ok":true}', responseTruncated: false, durationMs: 5, error: null, agentName: 'assessment', sessionId: 'assess1', runId: 'run1', toolName: 'drift_http' });

    // Positive lab: benign timing probe triggers delay and OAST HTTP/DNS sentinel probes trigger real callbacks.
    const probe = await agentTool(t, taskId, 'assessment', token, 'drift_test', { action: 'deserialization_probe', url: `${lab.url}/api/deser`, method: 'POST', baseline_body: 'driftBaselineControl', wait_ms: 1200, repeats: 3 });
    assert.equal(probe.ok, true, probe.text);
    const obs = probe.data.observations[0];
    assert.equal(obs.status, 'candidate', JSON.stringify(obs));
    assert.equal(obs.vulnClass, 'insecure_deserialization');
    assert.equal(probe.data.format, 'php');
    assert.equal(probe.data.timing.separated, true, JSON.stringify(probe.data.timing));
    assert.ok(probe.data.httpInteractions.length >= 1, 'HTTP OAST sentinel callback recorded');
    assert.ok(probe.data.dnsQueries.length >= 1, 'DNS OAST sentinel query recorded');
    assert.match(probe.data.safetyBoundary, /no reverse shells/i);
    const actionTraffic = (probe.data.evidenceTrafficIds as string[]).map((id) => t.platform.traffic.get(id)!).filter(Boolean);
    assert.ok(actionTraffic.length >= 8, 'control x3, timing x3 and HTTP/DNS OAST probes logged as fresh traffic');
    const controlRows = actionTraffic.filter((r) => !detectSerializedFormats(r.requestBody ?? '').length);
    assert.ok(controlRows.length >= 3, 'baseline controls contain no serialized indicator');
    const httpAttackRow = actionTraffic.find((r) => (r.requestBody ?? '').includes(probe.data.httpToken.callbackUrl))!;
    const dnsAttackRow = actionTraffic.find((r) => (r.requestBody ?? '').includes(probe.data.dnsToken.fqdn))!;
    assert.ok(httpAttackRow && dnsAttackRow);
    assert.equal(detectSerializedFormats(httpAttackRow.requestBody ?? '')[0]?.format, 'php');
    const timingAnalysis = analyzeDeserialization(actionTraffic);
    assert.equal(timingAnalysis.passed, true, timingAnalysis.detail);
    assert.match(timingAnalysis.detail, /deserialization timing proof/i);
    assert.equal(analyzeVulnerabilityEvidence({ category: 'insecure_deserialization', traffic: actionTraffic, stage: 'verification' }).passed, true);

    // OAST token allocations use the same vuln class and distinct HTTP/DNS proof contracts.
    const httpReceipt = await agentTool(t, taskId, 'assessment', token, 'drift_oast', { action: 'receipt', token: probe.data.httpToken.id });
    const dnsReceipt = await agentTool(t, taskId, 'assessment', token, 'drift_oast', { action: 'receipt_dns', token: probe.data.dnsToken.id });
    assert.equal(httpReceipt.ok, true, httpReceipt.text);
    assert.equal(dnsReceipt.ok, true, dnsReceipt.text);
    const httpVerified = t.platform.oast.verifyReceiptArtifact(taskId, t.platform.tasks.getArtifactRow(httpReceipt.data.artifactId)!);
    const dnsVerified = t.platform.oast.verifyDnsReceiptArtifact(taskId, t.platform.tasks.getArtifactRow(dnsReceipt.data.artifactId)!);
    assert.equal(httpVerified.ok, true);
    assert.equal(dnsVerified.ok, true);
    if (!httpVerified.ok || !dnsVerified.ok) throw new Error('deserialization OAST receipt verification failed');
    const httpOastProof = analyzeDeserialization({ traffic: [controlRows[0]!, httpAttackRow], oastReceipts: [httpVerified.verified] });
    assert.equal(httpOastProof.passed, true, httpOastProof.detail);
    assert.match(httpOastProof.detail, /deserialization OAST HTTP proof/i);
    const dnsOastProof = analyzeDeserialization({ traffic: [controlRows[0]!, dnsAttackRow], oastDnsReceipts: [dnsVerified.verified] });
    assert.equal(dnsOastProof.passed, true, dnsOastProof.detail);
    assert.match(dnsOastProof.detail, /deserialization OAST DNS proof/i);
    assert.equal(analyzeDeserialization({ traffic: [controlRows[0]!, httpAttackRow], oastReceipts: [dnsVerified.verified as any] }).passed, false);
    assert.equal(analyzeDeserialization({ traffic: [controlRows[0]!, dnsAttackRow], oastDnsReceipts: [httpVerified.verified as any] }).passed, false);
    assert.equal(analyzeDeserialization({ traffic: [controlRows[0]!, httpAttackRow], artifactTexts: [JSON.stringify({ schema: 'drift.oast.receipt/v1', interactions: [{ path: '/oast/callback/oast_' + 'a'.repeat(32) }] })] }).passed, false, 'unsigned/fabricated JSON is not OAST deserialization proof');

    // Timing-only endpoint (no callback): repeatable timing proof still works; no OAST hit.
    const timingTask = await setupTask(t, project.id, lab.url, 'Deser timing-only task');
    t.platform.traffic.add({ taskId: timingTask.taskId, role: 'assessment', method: 'POST', url: `${lab.url}/api/timing-only`, requestHeaders: { 'content-type': 'application/x-www-form-urlencoded' }, requestBody: seedBody, status: 200, responseHeaders: { 'content-type': 'application/json' }, responseBody: '{"ok":true}', responseTruncated: false, durationMs: 5, error: null, agentName: 'assessment', sessionId: 'assess2', runId: 'run2', toolName: 'drift_http' });
    const timingProbe = await agentTool(t, timingTask.taskId, 'assessment', timingTask.token, 'drift_test', { action: 'deserialization_probe', url: `${lab.url}/api/timing-only`, method: 'POST', baseline_body: 'driftBaselineControl', wait_ms: 300, repeats: 3 });
    assert.equal(timingProbe.ok, true, timingProbe.text);
    assert.equal(timingProbe.data.observations[0].status, 'candidate', JSON.stringify(timingProbe.data.observations[0]));
    assert.equal(timingProbe.data.timing.separated, true);
    assert.equal(timingProbe.data.httpInteractions.length, 0);
    assert.equal(timingProbe.data.dnsQueries.length, 0);

    // Hardened endpoint rejects serialized input quickly with stack-trace text but no timing/OAST proof; actions negative and analyzer rejects.
    const safeTask = await setupTask(t, project.id, lab.url, 'Deser hardened task');
    t.platform.traffic.add({ taskId: safeTask.taskId, role: 'assessment', method: 'POST', url: `${lab.url}/api/deser-safe`, requestHeaders: { 'content-type': 'application/x-www-form-urlencoded' }, requestBody: seedBody, status: 400, responseHeaders: { 'content-type': 'application/json' }, responseBody: '{"error":"rejected"}', responseTruncated: false, durationMs: 5, error: null, agentName: 'assessment', sessionId: 'assess3', runId: 'run3', toolName: 'drift_http' });
    const safeProbe = await agentTool(t, safeTask.taskId, 'assessment', safeTask.token, 'drift_test', { action: 'deserialization_probe', url: `${lab.url}/api/deser-safe`, method: 'POST', baseline_body: 'driftBaselineControl', wait_ms: 300, repeats: 3 });
    assert.equal(safeProbe.ok, true, safeProbe.text);
    assert.equal(safeProbe.data.observations[0].status, 'negative');
    assert.equal(safeProbe.data.timing.separated, false);
    assert.equal(safeProbe.data.httpInteractions.length, 0);
    assert.equal(safeProbe.data.dnsQueries.length, 0);
    const safeTraffic = (safeProbe.data.evidenceTrafficIds as string[]).map((id) => t.platform.traffic.get(id)!).filter(Boolean);
    assert.equal(analyzeDeserialization(safeTraffic, ['java.io.ObjectInputStream.readObject deserialization error']).passed, false);
    assert.match(analyzeDeserialization(safeTraffic, ['java.io.ObjectInputStream.readObject deserialization error']).detail, /not proven/i);

    // Stack-trace-only endpoint: response mentions deserialization library but no delay/callback; negative and never accepted.
    const fastTask = await setupTask(t, project.id, lab.url, 'Deser stacktrace-only task');
    t.platform.traffic.add({ taskId: fastTask.taskId, role: 'assessment', method: 'POST', url: `${lab.url}/api/deser-fast`, requestHeaders: { 'content-type': 'application/x-www-form-urlencoded' }, requestBody: seedBody, status: 200, responseHeaders: { 'content-type': 'application/json' }, responseBody: '{"stack":"ObjectInputStream deserialization error"}', responseTruncated: false, durationMs: 5, error: null, agentName: 'assessment', sessionId: 'assess4', runId: 'run4', toolName: 'drift_http' });
    const fastProbe = await agentTool(t, fastTask.taskId, 'assessment', fastTask.token, 'drift_test', { action: 'deserialization_probe', url: `${lab.url}/api/deser-fast`, method: 'POST', baseline_body: 'driftBaselineControl', wait_ms: 300, repeats: 3 });
    assert.equal(fastProbe.ok, true, fastProbe.text);
    assert.equal(fastProbe.data.observations[0].status, 'negative');
    assert.equal(fastProbe.data.stackTraceMentioned, true);
    assert.match(fastProbe.data.observations[0].summary, /stack trace.*rejected/i);
    const fastTraffic = (fastProbe.data.evidenceTrafficIds as string[]).map((id) => t.platform.traffic.get(id)!).filter(Boolean);
    const stackAnalysis = analyzeDeserialization(fastTraffic, [JSON.stringify({ error: 'java.io.ObjectInputStream deserialization error' })]);
    assert.equal(stackAnalysis.passed, false);
    assert.match(stackAnalysis.detail, /stack trace\/library error mention alone is explicitly rejected/i);

    // Safety/detection analyzer edge cases: indicators, timing statistics, insufficient repeats and single-anomaly rejection.
    assert.equal(detectSerializedFormats('rO0ABXQABHRlc3Q=')[0]?.format, 'java');
    assert.equal(detectSerializedFormats('O:8:"stdClass":1:{s:1:"a";s:1:"b";}')[0]?.format, 'php');
    assert.equal(detectSerializedFormats('a:2:{i:0;s:1:"a";}')[0]?.format, 'php');
    assert.equal(detectSerializedFormats('/wEPDwUKMTIzAAEAAAD///+base64')[0]?.format ?? detectSerializedFormats('AAEAAAD/////AQAAAAAAAAAMAg==')[0]?.format, 'dotnet');
    assert.equal(detectSerializedFormats('plain text').length, 0);
    const serializedAttack = 'O:8:"stdClass":1:{s:1:"x";s:4:"test";}';
    const normalControl = mkTraffic({ requestBody: 'driftBaselineControl', durationMs: 20 });
    assert.equal(analyzeDeserialization([normalControl, mkTraffic({ requestBody: serializedAttack, durationMs: 20 })]).passed, false, 'indicator without timing/OAST rejected');
    assert.equal(analyzeDeserialization([
      mkTraffic({ requestBody: serializedAttack, durationMs: 500 }),
      mkTraffic({ requestBody: serializedAttack, durationMs: 520 }),
      normalControl, normalControl, normalControl,
    ]).passed, false, 'fewer than 3 attack repeats rejected');
    assert.equal(analyzeDeserialization([
      mkTraffic({ requestBody: serializedAttack, durationMs: 500 }),
      mkTraffic({ requestBody: serializedAttack, durationMs: 20 }),
      mkTraffic({ requestBody: serializedAttack, durationMs: 20 }),
      normalControl, normalControl, normalControl,
    ]).passed, false, 'single slow anomaly among 3 attacks rejected by median');
    assert.equal(analyzeDeserialization([
      mkTraffic({ requestBody: serializedAttack, durationMs: 500 }),
      mkTraffic({ requestBody: serializedAttack, durationMs: 520 }),
      mkTraffic({ requestBody: serializedAttack, durationMs: 510 }),
      normalControl, normalControl, normalControl,
    ]).passed, true, 'repeatable >=3-sample timing separation accepted');
    assert.equal(timingDifferentialSeparated([500, 20, 20], [20, 20, 20]).separated, false);
    assert.equal(timingDifferentialSeparated([500, 520], [20, 20, 20]).separated, false);
    assert.equal(analyzeDeserialization([mkTraffic({ requestBody: 'plain' })], [JSON.stringify({ error: 'ObjectInputStream deserialization error' })]).passed, false);

    // Stale/foreign evidence cannot satisfy deterministic verifier provenance.
    const finding = t.platform.findings.create({ taskId, projectId: project.id, title: 'Deserialization candidate', category: 'insecure_deserialization', severity: 'high', confidence: 'high', description: 'Serialized object input triggered benign timing/OAST sentinel proof in local lab.', impact: 'Unsafe deserialization may enable code execution or state manipulation.', remediation: 'Use safe serializers and allowlist types.', endpoint: `${lab.url}/api/deser`, method: 'POST', parameter: '', reproductionSteps: ['baseline', 'attack'] });
    t.platform.findings.addEvidence(finding.id, taskId, { kind: 'note', title: 'Assessment note', contentText: 'Assessment observed serialized indicator and benign timing/OAST proof.' });
    const vtok = randomToken(24);
    const vSession = t.platform.tasks.createAgentSession(taskId, 'verifier', hashToken(vtok), 'verifier', { findingId: finding.id, runId: 'run_deser' });
    const staleFinding = t.platform.findings.update(finding.id, { verificationStatus: 'confirmed', lifecycle: 'verified', verification: { verdict: 'confirmed', confidence: 'high', reasoning: 'Reused assessment deserialization evidence.', sessionId: vSession, runId: 'run_deser', evidence: { traffic_ids: [controlRows[0]!.id, httpAttackRow.id], artifact_ids: [httpReceipt.data.artifactId], sessionId: vSession, runId: 'run_deser', negative_control: 'Assessment baseline was fast.', impact_assessment: 'Deserialization proof via assessment OAST.', security_relevant: true, reproduced: true } } })!;
    const staleChecks = validateVerificationEvidenceDeterministically(t.platform.tasks.get(taskId)!, staleFinding, t.platform.traffic, t.platform.tasks, t.platform.oast);
    assert.equal(staleChecks.find((c) => c.id === 'evidence_provenance')?.passed, false);
    assert.equal(staleChecks.find((c) => c.id === 'vulnerability_specific_evidence')?.passed, false);

    // Fresh verifier action reproduces with fresh evidence + fresh signed OAST receipt and passes deterministic validation.
    const vProbe = await agentTool(t, taskId, 'verifier', vtok, 'drift_test', { action: 'deserialization_probe', url: `${lab.url}/api/deser`, method: 'POST', baseline_body: 'driftBaselineControl', wait_ms: 1200, repeats: 3 });
    assert.equal(vProbe.ok, true, vProbe.text);
    assert.equal(vProbe.data.observations[0].status, 'candidate', JSON.stringify(vProbe.data.observations[0]));
    const vReceipt = await agentTool(t, taskId, 'verifier', vtok, 'drift_oast', { action: 'receipt', token: vProbe.data.httpToken.id });
    assert.equal(vReceipt.ok, true, vReceipt.text);
    const vRows = (vProbe.data.evidenceTrafficIds as string[]).map((id) => t.platform.traffic.get(id)!).filter(Boolean);
    const vBaseline = vRows.find((r) => !detectSerializedFormats(r.requestBody ?? '').length)!;
    const vHttpAttack = vRows.find((r) => (r.requestBody ?? '').includes(vProbe.data.httpToken.callbackUrl))!;
    assert.ok(vBaseline && vHttpAttack);
    const freshFinding = t.platform.findings.update(finding.id, { verificationStatus: 'confirmed', lifecycle: 'verified', verification: { verdict: 'confirmed', confidence: 'high', reasoning: 'Fresh verifier deserialization_probe reproduced serialized indicator and ledger-verified OAST sentinel callback with baseline control.', sessionId: vSession, runId: 'run_deser', evidence: { traffic_ids: [vBaseline.id, vHttpAttack.id], artifact_ids: [vReceipt.data.artifactId], sessionId: vSession, runId: 'run_deser', negative_control: 'Fresh baseline request had no serialized indicator and no OAST callback.', impact_assessment: 'Unsafe deserialization of untrusted serialized input triggers server-side network callback.', security_relevant: true, reproduced: true } } })!;
    const freshChecks = validateVerificationEvidenceDeterministically(t.platform.tasks.get(taskId)!, freshFinding, t.platform.traffic, t.platform.tasks, t.platform.oast);
    assert.equal(freshChecks.find((c) => c.id === 'evidence_provenance')?.passed, true, freshChecks.find((c) => c.id === 'evidence_provenance')?.detail);
    assert.equal(freshChecks.find((c) => c.id === 'oast_receipt_authenticity')?.passed, true);
    assert.equal(freshChecks.find((c) => c.id === 'vulnerability_specific_evidence')?.passed, true, freshChecks.find((c) => c.id === 'vulnerability_specific_evidence')?.detail);
  } finally {
    await t.close();
    await lab.close();
  }
});
