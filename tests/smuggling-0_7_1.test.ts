import test from 'node:test';
import assert from 'node:assert/strict';
import net from 'node:net';
import { startTestServer, type TestServer } from './helpers/harness.js';
import { hashToken, nowIso, randomToken } from '../src/server/crypto.js';
import { analyzeSmuggling, analyzeVulnerabilityEvidence, timingDifferentialSeparated } from '../src/server/services/evidence-analysis.js';
import { RawHttpConnection, parseRawHttpResponses } from '../src/server/tools/adapters/raw-http-adapter.js';
import { validateVerificationEvidenceDeterministically } from '../src/server/services/evidence-validation.js';
import type { HttpTraffic } from '../src/shared/types.js';

async function agentTool(t: TestServer, taskId: string, role: string, token: string, name: string, args: Record<string, unknown> = {}): Promise<any> {
  const r = await t.request('POST', `/internal/agent/tools/${name}`, { taskId, role, toolName: name, args }, { token: null, headers: { 'x-agent-token': token } });
  assert.equal(r.status, 200, `${name} HTTP ${r.status}`);
  return r.data;
}

function mkTraffic(partial: Partial<HttpTraffic>): HttpTraffic {
  return {
    id: partial.id ?? `trf_${Math.random().toString(16).slice(2, 18)}`, taskId: partial.taskId ?? 'tsk_test', role: partial.role ?? 'verifier', method: partial.method ?? 'POST',
    url: partial.url ?? 'http://app.test/', requestHeaders: partial.requestHeaders ?? {}, requestBody: partial.requestBody ?? '',
    status: partial.status ?? 200, responseHeaders: partial.responseHeaders ?? {}, responseBody: partial.responseBody ?? '',
    responseTruncated: false, durationMs: partial.durationMs ?? 10, error: null, ts: partial.ts ?? nowIso(), agentName: partial.agentName ?? 'verifier',
    sessionId: partial.sessionId ?? 'vs1', runId: partial.runId ?? 'run1', toolName: partial.toolName ?? 'drift_test',
  };
}

interface RawLab {
  url: string; port: number; requests: Array<{ raw: string; method: string }>; state: { mode: 'vulnerable' | 'hardened' | 'timing' | 'claimed' };
  start(): Promise<string>; close(): Promise<void>;
}

async function createRawLab(mode: 'vulnerable' | 'hardened' | 'timing' | 'claimed'): Promise<RawLab> {
  const requests: Array<{ raw: string; method: string }> = [];
  const state = { mode };
  const server = net.createServer((socket) => {
    let buf = '';
    let handled = false;
    socket.on('error', () => { /* client closed */ });
    socket.on('data', (chunk) => {
      buf += chunk.toString('utf8');
      if (handled) return;
      // Raw requests in this probe are single-shot per connection; wait briefly for full payload.
      if (!buf.includes('\r\n\r\n')) return;
      handled = true;
      const firstLine = buf.split('\r\n')[0] ?? '';
      const method = firstLine.split(' ')[0] ?? '';
      requests.push({ raw: buf, method });
      const headLower = buf.toLowerCase();
      const conflict = /content-length\s*:\s*\d+/i.test(buf) && /transfer-encoding\s*:\s*chunked/i.test(buf);
      const canary = buf.match(/drift-smuggle-[a-f0-9]+/i)?.[0] ?? '';
      const control = !conflict;
      const respond = (statusLine: string, body: string, extraHeaders = '') => {
        const full = `HTTP/1.1 ${statusLine}\r\nContent-Type: text/plain\r\nContent-Length: ${Buffer.byteLength(body)}\r\nConnection: keep-alive\r\n${extraHeaders}\r\n${body}`;
        try { socket.write(full); } catch { /* ignore */ }
      };
      if (state.mode === 'claimed') {
        setTimeout(() => { respond('200 OK', 'claimed by real site'); socket.end(); }, 8);
        return;
      }
      if (state.mode === 'vulnerable' && conflict && canary) {
        setTimeout(() => {
          try {
            respond('200 OK', 'normal-first-response');
            const smuggledBody = `smuggled response for /${canary} (never independently requested)`;
            const second = `HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: ${Buffer.byteLength(smuggledBody)}\r\nConnection: close\r\n\r\n${smuggledBody}`;
            socket.write(second);
            socket.end();
          } catch { /* ignore */ }
        }, 12);
        return;
      }
      if (state.mode === 'timing' && conflict && canary) {
        setTimeout(() => { respond('200 OK', 'delayed-single-response'); socket.end(); }, 360);
        return;
      }
      if (state.mode === 'hardened' && conflict) {
        setTimeout(() => { respond('400 Bad Request', 'rejected conflicting framing'); socket.end(); }, 6);
        return;
      }
      setTimeout(() => {
        respond('200 OK', 'ok');
        if (control) {
          buf = '';
          handled = false;
        } else {
          socket.end();
        }
      }, 8);
      void control;
    });
  });
  return {
    url: '', port: 0, requests, state,
    async start() {
      await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', () => resolve()));
      const port = (server.address() as net.AddressInfo).port;
      (this as any).port = port; (this as any).url = `http://127.0.0.1:${port}`;
      return `http://127.0.0.1:${port}`;
    },
    close: () => new Promise<void>((resolve) => { server.close(() => resolve()); }),
  };
}

async function setupTask(t: TestServer, projectId: string, target: string, title: string): Promise<{ taskId: string; token: string }> {
  const task = await t.api('POST', '/api/tasks', { projectId, title, targets: [target], scope: [{ type: 'url', value: target }], authorized: true, authorizationNote: 'Owned local protocol-level smuggling lab explicitly authorized for bounded testing', allowStateChanges: true, maxTurns: 30 });
  t.platform.tasks.update(task.id, { status: 'running', phase: 'testing', startedAt: nowIso() });
  const token = randomToken(24);
  t.platform.tasks.setAgentAuth(task.id, hashToken(token), 'assessment');
  return { taskId: task.id, token };
}

test('0.7.1 smuggling_probe: real raw-socket CL.TE/TE.CL desync positive lab (second unsolicited canary response), timing-only positive, hardened negative rejection, bounded controls and stale/ambiguous/false-positive evidence', { timeout: 120000 }, async () => {
  const vulnLab = await createRawLab('vulnerable');
  const timingLab = await createRawLab('timing');
  const hardenedLab = await createRawLab('hardened');
  await vulnLab.start(); await timingLab.start(); await hardenedLab.start();
  const t = await startTestServer();
  try {
    const project = await t.api('POST', '/api/projects', { name: 'Smuggling 0.7.1' });
    const { taskId, token } = await setupTask(t, project.id, vulnLab.url, 'Smuggling vulnerable lab');

    // Positive desync lab: a single conflicting CL+TE request produces an unsolicited second canary response.
    const probe = await agentTool(t, taskId, 'assessment', token, 'drift_test', { action: 'smuggling_probe', url: `${vulnLab.url}/checkout`, method: 'POST', repeats: 3, timeout_ms: 1200 });
    assert.equal(probe.ok, true, probe.text);
    const obs = probe.data.observations[0];
    assert.equal(obs.status, 'candidate', JSON.stringify(obs));
    assert.equal(obs.vulnClass, 'request_smuggling');
    assert.equal(probe.data.doubleResponseProof, true, 'unsolicited second response proof detected');
    assert.equal(probe.data.provenBy, 'second-unsolicited-response-canary');
    const canary = probe.data.canary as string;
    assert.match(canary, /^drift-smuggle-[a-f0-9]{8}$/);
    const samples = probe.data.samples as any[];
    assert.equal(samples.length, 9, '3 repeats x (control + CL.TE + TE.CL) fresh connections');
    assert.equal(samples.filter((s) => s.phase === 'control').length, 3);
    assert.equal(samples.filter((s) => s.variant === 'clte').length, 3);
    assert.equal(samples.filter((s) => s.variant === 'tecl').length, 3);
    assert.ok(samples.every((s) => t.platform.traffic.get(s.trafficId)), 'every probe and control repeat is logged as a real traffic row');
    const vulnTraffic = (probe.data.evidenceTrafficIds as string[]).map((id) => t.platform.traffic.get(id)!).filter(Boolean);
    const attackRow = vulnTraffic.find((r) => r.requestHeaders['x-drift-smuggling-phase'] === 'attack' && (r.responseBody ?? '').includes(canary))!;
    const controlRow = vulnTraffic.find((r) => r.requestHeaders['x-drift-smuggling-phase'] === 'control')!;
    assert.ok(attackRow && controlRow);
    assert.match(attackRow.responseBody ?? '', /HTTP\/1\.1 200 OK[\s\S]*HTTP\/1\.1 200 OK/);
    assert.ok((attackRow.responseBody ?? '').includes(`/${canary}`));
    assert.equal((controlRow.responseBody ?? '').includes(canary), false);
    const hdrVal = (name: string) => Object.entries(attackRow.requestHeaders).find(([k]) => k.toLowerCase() === name)?.[1] ?? '';
    assert.ok(hdrVal('content-length').length > 0 && /chunked/i.test(hdrVal('transfer-encoding')));
    assert.ok(vulnLab.requests.length >= 9 && vulnLab.requests.every((r) => r.method === 'POST'));
    const analysis = analyzeVulnerabilityEvidence({ category: 'request_smuggling', traffic: vulnTraffic, stage: 'verification' });
    assert.equal(analysis.passed, true, analysis.detail);
    assert.match(analysis.detail, /response-desync proof/i);
    assert.match(analysis.detail, /unsolicited second response/i);
    const direct = analyzeSmuggling(vulnTraffic);
    assert.equal(direct.passed, true, direct.detail);

    // Positive timing-only lab: real server delay for conflict probes, no double response; repeatable >=3-sample timing differential.
    const timingTask = await setupTask(t, project.id, timingLab.url, 'Smuggling timing-only lab');
    const timingProbe = await agentTool(t, timingTask.taskId, 'assessment', timingTask.token, 'drift_test', { action: 'smuggling_probe', url: `${timingLab.url}/api`, method: 'POST', repeats: 3, timeout_ms: 1200 });
    assert.equal(timingProbe.ok, true, timingProbe.text);
    const tObs = timingProbe.data.observations[0];
    assert.equal(tObs.status, 'candidate', JSON.stringify(tObs));
    assert.equal(timingProbe.data.doubleResponseProof, false);
    assert.match(String(timingProbe.data.timingProofVariant), /^(clte|tecl)$/);
    assert.equal(timingProbe.data.provenBy, `repeatable-timing-differential:${timingProbe.data.timingProofVariant}`);
    const timingTraffic = (timingProbe.data.evidenceTrafficIds as string[]).map((id) => t.platform.traffic.get(id)!).filter(Boolean);
    assert.ok(timingTraffic.length === 9);
    const timingAnalysis = analyzeSmuggling(timingTraffic);
    assert.equal(timingAnalysis.passed, true, timingAnalysis.detail);
    assert.match(timingAnalysis.detail, /repeatable timing differential/i);

    // Hardened lab: rejects conflicting CL+TE framing quickly with one response; no canary second response, no timing separation.
    const hardenedTask = await setupTask(t, project.id, hardenedLab.url, 'Smuggling hardened lab');
    const hardenedProbe = await agentTool(t, hardenedTask.taskId, 'assessment', hardenedTask.token, 'drift_test', { action: 'smuggling_probe', url: `${hardenedLab.url}/api`, method: 'POST', repeats: 3, timeout_ms: 1200 });
    assert.equal(hardenedProbe.ok, true, hardenedProbe.text);
    const hObs = hardenedProbe.data.observations[0];
    assert.notEqual(hObs.status, 'candidate');
    assert.equal(hObs.status, 'negative');
    assert.equal(hardenedProbe.data.doubleResponseProof, false);
    assert.equal(hardenedProbe.data.timingProofVariant, null);
    const hardenedTraffic = (hardenedProbe.data.evidenceTrafficIds as string[]).map((id) => t.platform.traffic.get(id)!).filter(Boolean);
    assert.equal(analyzeSmuggling(hardenedTraffic).passed, false);
    assert.equal(analyzeVulnerabilityEvidence({ category: 'request_smuggling', traffic: hardenedTraffic, stage: 'verification' }).passed, false);
    // Real requests in hardened lab never produced a second response or canary body.
    assert.ok(hardenedLab.requests.length >= 9);

    // Raw transport persistent connection sanity: two sequential requests on one connection both parse.
    const conn = new RawHttpConnection({ host: '127.0.0.1', port: hardenedLab.port, pinnedAddress: '127.0.0.1', timeoutMs: 800 });
    try {
      await conn.connect();
      await conn.send('GET /one HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: keep-alive\r\n\r\n');
      const r1 = await conn.read({ timeoutMs: 500, quietMs: 60 });
      assert.equal(parseRawHttpResponses(r1.data.toString('utf8'))[0]?.status, 200);
      await conn.send('GET /two HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: keep-alive\r\n\r\n');
      const r2 = await conn.read({ timeoutMs: 500, quietMs: 60 });
      assert.equal(parseRawHttpResponses(r2.data.toString('utf8'))[0]?.status, 200);
    } finally { conn.close(); }

    // Ambiguous/incomplete/false-positive analyzer cases.
    const canary2 = 'drift-smuggle-abcdef12';
    const reqBase = { 'x-drift-smuggling-phase': 'attack', 'x-drift-smuggling-canary': canary2, 'content-length': '4', 'transfer-encoding': 'chunked' };
    const attackBody = `0\r\n\r\nPOST /${canary2} HTTP/1.1\r\nHost: app\r\nContent-Length: 0\r\n\r\n`;
    const control = mkTraffic({ requestHeaders: { 'x-drift-smuggling-phase': 'control', 'content-length': '0' }, responseBody: 'HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok', durationMs: 20 });
    // Single anomaly (one slow attack, rest fast) with <3 tapered samples rejected.
    assert.equal(analyzeSmuggling([
      mkTraffic({ requestHeaders: reqBase, requestBody: attackBody, responseBody: 'HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok', durationMs: 500 }),
      control,
    ]).passed, false, 'single anomalous response/slow sample rejected');
    // <3 timing samples vs controls rejected even with large difference.
    assert.equal(analyzeSmuggling([
      mkTraffic({ requestHeaders: reqBase, requestBody: attackBody, responseBody: 'HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok', durationMs: 500 }),
      mkTraffic({ requestHeaders: reqBase, requestBody: attackBody, responseBody: 'HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok', durationMs: 520 }),
      control, control, control,
    ]).passed, false, 'fewer than 3 attack repeats rejected');
    // Conflict request with only one response (even if response echoes canary) is not desync proof.
    assert.equal(analyzeSmuggling([
      mkTraffic({ requestHeaders: reqBase, requestBody: attackBody, responseBody: `HTTP/1.1 200 OK\r\nContent-Length: 40\r\n\r\nreflected ${canary2} single response`, durationMs: 20 }),
      control,
    ]).passed, false, 'single response canary reflection rejected');
    // Two responses but control also contains canary => rejected.
    assert.equal(analyzeSmuggling([
      mkTraffic({ requestHeaders: reqBase, requestBody: attackBody, responseBody: `HTTP/1.1 200 OK\r\n\r\nfirst\r\nHTTP/1.1 200 OK\r\n\r\n/${canary2}`, durationMs: 20 }),
      mkTraffic({ requestHeaders: { 'x-drift-smuggling-phase': 'control', 'content-length': '0' }, responseBody: `HTTP/1.1 200 OK\r\n\r\n${canary2}`, durationMs: 20 }),
    ]).passed, false, 'control containing canary rejected');
    // Two responses but canary appears in first response and second is unrelated -> rejected.
    assert.equal(analyzeSmuggling([
      mkTraffic({ requestHeaders: reqBase, requestBody: attackBody, responseBody: `HTTP/1.1 200 OK\r\n\r\n${canary2}\r\nHTTP/1.1 200 OK\r\n\r\nunrelated`, durationMs: 20 }),
      control,
    ]).passed, false, 'canary only in first response rejected');
    // Request without both CL+TE never counts as attack.
    assert.equal(analyzeSmuggling([
      mkTraffic({ requestHeaders: { 'x-drift-smuggling-phase': 'attack', 'content-length': '0' }, requestBody: attackBody, responseBody: `HTTP/1.1 200 OK\r\n\r\nfirst\r\nHTTP/1.1 200 OK\r\n\r\n/${canary2}`, durationMs: 20 }),
      control,
    ]).passed, false, 'missing Transfer-Encoding header rejected');
    // Timing helper rejects normal noise/single outlier and requires 3+ samples per arm.
    assert.equal(timingDifferentialSeparated([500, 20, 20], [20, 20, 20]).separated, false);
    assert.equal(timingDifferentialSeparated([500, 520], [20, 20, 20]).separated, false);
    assert.equal(timingDifferentialSeparated([500, 520, 510], [20, 25, 18]).separated, true);

    // Stale/foreign evidence cannot satisfy deterministic verifier provenance.
    const finding = t.platform.findings.create({ taskId, projectId: project.id, title: 'Smuggling candidate', category: 'request_smuggling', severity: 'high', confidence: 'high', description: 'Conflicting CL+TE request produced unsolicited second response in local raw lab.', impact: 'Request desynchronization can bypass routing/authorization controls in some proxies.', remediation: 'Reject conflicting framing at the edge.', endpoint: `${vulnLab.url}/checkout`, method: 'POST', parameter: '', reproductionSteps: ['baseline', 'attack'] });
    t.platform.findings.addEvidence(finding.id, taskId, { kind: 'note', title: 'Assessment note', contentText: 'Assessment raw smuggling probe returned second unsolicited canary response with clean control.' });
    const vtok = randomToken(24);
    const vSession = t.platform.tasks.createAgentSession(taskId, 'verifier', hashToken(vtok), 'verifier', { findingId: finding.id, runId: 'run_smuggle_stale' });
    const staleFinding = t.platform.findings.update(finding.id, { verificationStatus: 'confirmed', lifecycle: 'verified', verification: { verdict: 'confirmed', confidence: 'high', reasoning: 'Reused assessment smuggling evidence.', sessionId: vSession, runId: 'run_smuggle_stale', evidence: { traffic_ids: [attackRow.id, controlRow.id], sessionId: vSession, runId: 'run_smuggle_stale', negative_control: 'Assessment control row had one response.', impact_assessment: 'Desync proof.', security_relevant: true, reproduced: true } } })!;
    const staleChecks = validateVerificationEvidenceDeterministically(t.platform.tasks.get(taskId)!, staleFinding, t.platform.traffic, t.platform.tasks, t.platform.oast);
    assert.equal(staleChecks.find((c) => c.id === 'evidence_provenance')?.passed, false);
    assert.equal(staleChecks.find((c) => c.id === 'vulnerability_specific_evidence')?.passed, false);

    // Fresh verifier raw probe reproduces with a fresh canary and passes deterministic validation.
    const vProbe = await agentTool(t, taskId, 'verifier', vtok, 'drift_test', { action: 'smuggling_probe', url: `${vulnLab.url}/checkout`, method: 'POST', repeats: 3, timeout_ms: 1200 });
    assert.equal(vProbe.ok, true, vProbe.text);
    assert.equal(vProbe.data.observations[0].status, 'candidate', JSON.stringify(vProbe.data.observations[0]));
    const vSamples = vProbe.data.samples as any[];
    const vAttack = vSamples.find((s) => s.phase === 'attack' && s.canaryInSecond && s.responses >= 2)!;
    const vControl = vSamples.find((s) => s.phase === 'control')!;
    assert.ok(vAttack && vControl);
    const freshFinding = t.platform.findings.update(finding.id, { verificationStatus: 'confirmed', lifecycle: 'verified', verification: { verdict: 'confirmed', confidence: 'high', reasoning: 'Independent verifier raw-socket smuggling probe reproduced unsolicited second canary response with clean control.', sessionId: vSession, runId: 'run_smuggle_stale', evidence: { traffic_ids: [vAttack.trafficId, vControl.trafficId], sessionId: vSession, runId: 'run_smuggle_stale', negative_control: 'Well-formed control produced a single response without canary.', impact_assessment: 'Request desynchronization proof with concrete second response.', security_relevant: true, reproduced: true } } })!;
    const freshChecks = validateVerificationEvidenceDeterministically(t.platform.tasks.get(taskId)!, freshFinding, t.platform.traffic, t.platform.tasks, t.platform.oast);
    assert.equal(freshChecks.find((c) => c.id === 'evidence_provenance')?.passed, true, freshChecks.find((c) => c.id === 'evidence_provenance')?.detail);
    assert.equal(freshChecks.find((c) => c.id === 'vulnerability_specific_evidence')?.passed, true, freshChecks.find((c) => c.id === 'vulnerability_specific_evidence')?.detail);
  } finally {
    await t.close();
    await vulnLab.close(); await timingLab.close(); await hardenedLab.close();
  }
});
