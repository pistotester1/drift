import test from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import dgram from 'node:dgram';
import { startTestServer, type TestServer } from './helpers/harness.js';
import { hashToken, nowIso, randomToken } from '../src/server/crypto.js';
import { analyzeVulnerabilityEvidence, analyzeXxe } from '../src/server/services/evidence-analysis.js';
import { validateVerificationEvidenceDeterministically } from '../src/server/services/evidence-validation.js';
import type { HttpTraffic, Task } from '../src/shared/types.js';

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
    url: partial.url ?? 'http://app.test/xml', requestHeaders: partial.requestHeaders ?? { 'content-type': 'application/xml' }, requestBody: partial.requestBody ?? null,
    status: partial.status ?? 200, responseHeaders: partial.responseHeaders ?? { 'content-type': 'application/xml' }, responseBody: partial.responseBody ?? '',
    responseTruncated: false, durationMs: partial.durationMs ?? 5, error: null, ts: partial.ts ?? nowIso(), agentName: partial.agentName ?? 'verifier',
    sessionId: partial.sessionId ?? 'vs1', runId: partial.runId ?? 'run1', toolName: partial.toolName ?? 'drift_test',
  };
}

async function createXxeLab(): Promise<{ url: string; setDnsPort(p: number): void; methods: string[]; start(): Promise<string>; close(): Promise<void> }> {
  let dnsPort = 0;
  const methods: string[] = [];
  const state = { claimed: false };
  const server = http.createServer(async (req, res) => {
    methods.push(String(req.method));
    let raw = '';
    for await (const c of req) raw += c;
    const u = new URL(req.url ?? '/', 'http://127.0.0.1');
    const send = (status: number, body: string, ct = 'application/xml') => { res.writeHead(status, { 'content-type': ct }); res.end(body); };
    if (u.pathname === '/api/safe-xml' || u.pathname === '/api/safe-xml-file') return send(200, '<ok>no external entities</ok>');
    if (u.pathname === '/api/xml-error') return send(400, '<error>SAXParseException: DOCTYPE is disallowed; ENTITY declaration rejected</error>');
    if (u.pathname === '/api/xml' || u.pathname === '/api/xml-claimed') {
      if (state.claimed && u.pathname === '/api/xml-claimed') {
        const m = raw.match(/SYSTEM\s+"([^"]+)"/);
        if (m && /^file:\/\//.test(m[1]!)) return send(200, '<result>root:x:0:0:root:/root:/bin/sh</result>');
        return send(200, '<result>ok</result>');
      }
      const m = raw.match(/SYSTEM\s+"([^"]+)"/);
      if (!m) return send(200, '<result>baseline-ok</result>');
      const target = m[1]!;
      if (target === 'file:///etc/passwd') return send(200, '<result>root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin</result>');
      if (/win\.ini$/i.test(target)) return send(200, '<result>[fonts]\n[extensions]\n</result>');
      if (/^https?:\/\//i.test(target)) {
        try {
          const parsed = new URL(target);
          if (/^oastd_[a-f0-9]+\.oast\.drift\.local$/i.test(parsed.hostname) && dnsPort) {
            const sock = dgram.createSocket('udp4');
            try {
              await new Promise<void>((resolve) => {
                const timer = setTimeout(resolve, 400);
                sock.once('message', () => { clearTimeout(timer); resolve(); });
                sock.send(buildDnsQuery(0x5151, parsed.hostname, 1), dnsPort, '127.0.0.1', () => { /* wait response */ });
              });
            } finally { sock.close(); }
            return send(200, '<result>dns-looked-up</result>');
          }
          const r = await fetch(target, { signal: AbortSignal.timeout(1500) });
          await r.text();
          return send(200, `<result>fetched ${r.status}</result>`);
        } catch { return send(200, '<result>fetch-failed</result>'); }
      }
      return send(200, '<result>no-entity-expansion</result>');
    }
    send(404, '<error>not found</error>');
  });
  return {
    url: '', setDnsPort(p: number) { dnsPort = p; }, methods, state,
    async start() { await new Promise<void>((r) => server.listen(0, '127.0.0.1', () => r())); (this as any).url = `http://127.0.0.1:${(server.address() as any).port}`; return (this as any).url; },
    close: () => new Promise<void>((resolve) => { server.close(() => resolve()); server.closeAllConnections?.(); }),
  } as any;
}

async function setupTask(t: TestServer, projectId: string, target: string, title: string): Promise<{ taskId: string; token: string }> {
  const task = await t.api('POST', '/api/tasks', { projectId, title, targets: [target], scope: [{ type: 'url', value: target }], authorized: true, authorizationNote: 'Owned local XXE lab', allowStateChanges: true, maxTurns: 30 });
  t.platform.tasks.update(task.id, { status: 'running', phase: 'testing', startedAt: nowIso() });
  const token = randomToken(24);
  t.platform.tasks.setAgentAuth(task.id, hashToken(token), 'assessment');
  return { taskId: task.id, token };
}

test('0.7.1 xxe_scan: positive in-band + HTTP/DNS OAST lab, hardened/parser-error negative rejection, ambiguous/incomplete/stale evidence and false-positive edges', { timeout: 120000 }, async () => {
  const lab = await createXxeLab();
  await lab.start();
  const t = await startTestServer();
  try {
    await t.api('PUT', '/api/settings', { oastDnsPort: 0, oastDnsHost: '127.0.0.1', oastDnsResolveIp: '127.0.0.1', oastDnsZone: 'oast.drift.local' });
    const project = await t.api('POST', '/api/projects', { name: 'XXE 0.7.1' });
    const { taskId, token } = await setupTask(t, project.id, lab.url, 'XXE lab task');
    const setupDns = await agentTool(t, taskId, 'assessment', token, 'drift_oast', { action: 'allocate_dns', vuln_class: 'xxe' });
    assert.equal(setupDns.ok, true, setupDns.text);
    lab.setDnsPort(setupDns.data.responder.port);

    // Positive: vulnerable XML consumer expands file entities and external HTTP/DNS OAST entities.
    const probe = await agentTool(t, taskId, 'assessment', token, 'drift_test', { action: 'xxe_scan', url: `${lab.url}/api/xml`, method: 'POST', wait_ms: 1200 });
    assert.equal(probe.ok, true, probe.text);
    const obs = probe.data.observations[0];
    assert.equal(obs.status, 'candidate', JSON.stringify(obs));
    assert.equal(obs.vulnClass, 'xxe');
    assert.ok(probe.data.inBandHit);
    assert.equal(probe.data.inBandHit.kind, 'file_etc_passwd');
    assert.ok(probe.data.httpInteractions.length >= 1, 'HTTP OAST external entity callback recorded');
    assert.ok(probe.data.dnsQueries.length >= 1, 'DNS OAST external entity query recorded');
    assert.equal(probe.data.dnsQueries[0].qname, probe.data.dnsToken.fqdn);
    const trafficRows = (probe.data.evidenceTrafficIds as string[]).map((id) => t.platform.traffic.get(id)!).filter(Boolean);
    assert.ok(trafficRows.length >= 5, 'baseline + HTTP/DNS OAST entities + classic file entities logged as traffic');

    // Dedicated analyzer: in-band proof requires fresh attack signature absent from baseline/control.
    const inBand = analyzeXxe(trafficRows);
    assert.equal(inBand.passed, true, inBand.detail);
    assert.match(inBand.detail, /in-band file-read proof/i);
    assert.equal(analyzeVulnerabilityEvidence({ category: 'xxe', traffic: trafficRows, stage: 'verification' }).passed, true);

    // OAST HTTP and DNS proof contracts are separate and accept only ledger-verified receipts.
    const httpReceipt = await agentTool(t, taskId, 'assessment', token, 'drift_oast', { action: 'receipt', token: probe.data.httpToken.id });
    const dnsReceipt = await agentTool(t, taskId, 'assessment', token, 'drift_oast', { action: 'receipt_dns', token: probe.data.dnsToken.id });
    assert.equal(httpReceipt.ok, true, httpReceipt.text);
    assert.equal(dnsReceipt.ok, true, dnsReceipt.text);
    const httpVerified = t.platform.oast.verifyReceiptArtifact(taskId, t.platform.tasks.getArtifactRow(httpReceipt.data.artifactId)!);
    const dnsVerified = t.platform.oast.verifyDnsReceiptArtifact(taskId, t.platform.tasks.getArtifactRow(dnsReceipt.data.artifactId)!);
    assert.equal(httpVerified.ok, true);
    assert.equal(dnsVerified.ok, true);
    if (!httpVerified.ok || !dnsVerified.ok) throw new Error('receipt verification failed');
    const baselineRow0 = trafficRows.find((r) => !/<!ENTITY/.test(r.requestBody ?? ''))!;
    const httpAttackRow = trafficRows.find((r) => (r.requestBody ?? '').includes(probe.data.httpToken.token))!;
    const dnsAttackRow = trafficRows.find((r) => (r.requestBody ?? '').includes(probe.data.dnsToken.fqdn))!;
    assert.ok(baselineRow0 && httpAttackRow && dnsAttackRow);
    const httpProof = analyzeXxe({ traffic: [baselineRow0, httpAttackRow], oastReceipts: [httpVerified.verified] });
    assert.equal(httpProof.passed, true, httpProof.detail);
    assert.match(httpProof.detail, /XXE OAST HTTP proof/i);
    const dnsProof = analyzeXxe({ traffic: [baselineRow0, dnsAttackRow], oastDnsReceipts: [dnsVerified.verified] });
    assert.equal(dnsProof.passed, true, dnsProof.detail);
    assert.match(dnsProof.detail, /XXE OAST DNS proof/i);
    // Cross-channel receipts are not conflated.
    assert.equal(analyzeXxe({ traffic: [baselineRow0, httpAttackRow], oastReceipts: [dnsVerified.verified as any] }).passed, false);
    assert.equal(analyzeXxe({ traffic: [baselineRow0, dnsAttackRow], oastDnsReceipts: [httpVerified.verified as any] }).passed, false);

    // Hardened XML parser: external entities disabled -> no file signature, no callbacks; action negative and analyzer rejects.
    const safeProbe = await agentTool(t, taskId, 'assessment', token, 'drift_test', { action: 'xxe_scan', url: `${lab.url}/api/safe-xml`, method: 'POST', wait_ms: 300 });
    assert.equal(safeProbe.ok, true, safeProbe.text);
    assert.equal(safeProbe.data.observations[0].status, 'negative');
    assert.equal(safeProbe.data.inBandHit, null);
    assert.equal((safeProbe.data.evidenceTrafficIds as string[]).length >= 4, true);
    const safeTraffic = (safeProbe.data.evidenceTrafficIds as string[]).map((id) => t.platform.traffic.get(id)!).filter(Boolean);
    assert.equal(analyzeXxe(safeTraffic).passed, false);
    assert.equal(analyzeVulnerabilityEvidence({ category: 'xxe', traffic: safeTraffic, stage: 'verification' }).passed, false);

    // Parser error mentioning DOCTYPE/ENTITY is an indicator only, never proof.
    const errorProbe = await agentTool(t, taskId, 'assessment', token, 'drift_test', { action: 'xxe_scan', url: `${lab.url}/api/xml-error`, method: 'POST', wait_ms: 250 });
    assert.equal(errorProbe.ok, true, errorProbe.text);
    assert.equal(errorProbe.data.observations[0].status, 'negative');
    assert.equal(errorProbe.data.parserErrorOnly, true);
    assert.match(errorProbe.data.observations[0].summary, /parser error|DOCTYPE/i);
    assert.match(errorProbe.data.observations[0].summary, /never proof/i);
    const errorTraffic = (errorProbe.data.evidenceTrafficIds as string[]).map((id) => t.platform.traffic.get(id)!).filter(Boolean);
    const errorAnalysis = analyzeXxe(errorTraffic);
    assert.equal(errorAnalysis.passed, false);
    assert.match(errorAnalysis.detail, /parser error or DOCTYPE mention is an indicator only/i);

    // Ambiguous/incomplete/false-positive analyzer cases.
    const entityReq = '<?xml version="1.0"?><!DOCTYPE root [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><root>&xxe;</root>';
    const baselineRow = mkTraffic({ requestBody: '<root>clean</root>', responseBody: '<root>clean</root>' });
    const attackRow = mkTraffic({ requestBody: entityReq, responseBody: '<root>root:x:0:0:root:/root:/bin/bash</root>' });
    assert.equal(analyzeXxe([attackRow]).passed, false, 'attack without baseline/control rejected');
    assert.equal(analyzeXxe([baselineRow, mkTraffic({ requestBody: entityReq, responseBody: '<root>SAXParseException DOCTYPE ENTITY declaration rejected</root>' })]).passed, false, 'parser error text rejected');
    assert.equal(analyzeXxe([mkTraffic({ requestBody: '<root>clean</root>', responseBody: '<root>root:x:0:0:root:/root:/bin/bash</root>' }), mkTraffic({ requestBody: entityReq, responseBody: '<root>root:x:0:0:root:/root:/bin/bash</root>' })]).passed, false, 'signature already present in baseline rejected');
    assert.equal(analyzeXxe([baselineRow, mkTraffic({ requestBody: entityReq, responseBody: '<root>&lt;!ENTITY SYSTEM "file:///etc/passwd"&gt;</root>' })]).passed, false, 'reflected entity text/encoded signature rejected');
    assert.equal(analyzeXxe([baselineRow0, httpAttackRow], [JSON.stringify({ schema: 'drift.oast.receipt/v1', interactions: [{ path: '/oast/callback/oast_' + 'a'.repeat(32) }] })]).passed, false, 'unsigned JSON artifact text is not OAST proof');
    assert.equal(analyzeXxe([baselineRow, mkTraffic({ requestBody: '<root>no entity</root>', responseBody: '<root>root:x:0:0:root:/root:/bin/bash</root>' })]).passed, false, 'file signature without XXE declaration rejected');

    // Stale/foreign assessment evidence cannot satisfy verifier provenance.
    const finding = t.platform.findings.create({ taskId, projectId: project.id, title: 'XXE candidate', category: 'xxe', severity: 'high', confidence: 'high', description: 'XML external entity file disclosure observed in local lab.', impact: 'Local file read', remediation: 'Disable external entities', endpoint: `${lab.url}/api/xml`, method: 'POST', parameter: '', reproductionSteps: ['baseline', 'attack'] });
    t.platform.findings.addEvidence(finding.id, taskId, { kind: 'note', title: 'Assessment note', contentText: 'Assessment observed external entity expansion and OAST callbacks.' });
    const vtok = randomToken(24);
    const vSession = t.platform.tasks.createAgentSession(taskId, 'verifier', hashToken(vtok), 'verifier', { findingId: finding.id, runId: 'run_xxe_stale' });
    const trafficId = probe.data.evidenceTrafficIds[0] as string;
    const staleFinding = t.platform.findings.update(finding.id, { verificationStatus: 'confirmed', lifecycle: 'verified', verification: { verdict: 'confirmed', confidence: 'high', reasoning: 'Reused assessment XXE evidence.', sessionId: vSession, runId: 'run_xxe_stale', evidence: { traffic_ids: [trafficId], artifact_ids: [httpReceipt.data.artifactId], sessionId: vSession, runId: 'run_xxe_stale', negative_control: 'Assessment baseline control.', impact_assessment: 'Local file disclosure via XXE.', security_relevant: true, reproduced: true } } })!;
    const staleChecks = validateVerificationEvidenceDeterministically(t.platform.tasks.get(taskId)!, staleFinding, t.platform.traffic, t.platform.tasks, t.platform.oast);
    assert.equal(staleChecks.find((c) => c.id === 'evidence_provenance')?.passed, false);
    assert.equal(staleChecks.find((c) => c.id === 'vulnerability_specific_evidence')?.passed, false);

    // Fresh verifier evidence via the action proves deterministic validation positive path.
    const vProbe = await agentTool(t, taskId, 'verifier', vtok, 'drift_test', { action: 'xxe_scan', url: `${lab.url}/api/xml`, method: 'POST', wait_ms: 1000 });
    assert.equal(vProbe.ok, true, vProbe.text);
    assert.equal(vProbe.data.observations[0].status, 'candidate', JSON.stringify(vProbe.data.observations[0]));
    const vRows = (vProbe.data.evidenceTrafficIds as string[]).map((id) => t.platform.traffic.get(id)!).filter(Boolean);
    const vBaselineRow = vRows.find((r) => !/<!ENTITY/.test(r.requestBody ?? ''))!;
    const vFileAttackRow = vRows.find((r) => /root:x:0:0:/.test(r.responseBody ?? ''))!;
    assert.ok(vBaselineRow && vFileAttackRow);
    const freshIds = [vBaselineRow.id, vFileAttackRow.id];
    const freshFinding = t.platform.findings.update(finding.id, { verificationStatus: 'confirmed', lifecycle: 'verified', verification: { verdict: 'confirmed', confidence: 'high', reasoning: 'Fresh verifier XXE scan reproduced in-band file entity with baseline control.', sessionId: vSession, runId: 'run_xxe_stale', evidence: { traffic_ids: freshIds, artifact_ids: [], sessionId: vSession, runId: 'run_xxe_stale', negative_control: 'Fresh baseline XML request returned no file signature.', impact_assessment: 'Local file disclosure via external entity.', security_relevant: true, reproduced: true } } })!;
    const goodChecks = validateVerificationEvidenceDeterministically(t.platform.tasks.get(taskId)!, freshFinding, t.platform.traffic, t.platform.tasks, t.platform.oast);
    assert.equal(goodChecks.find((c) => c.id === 'evidence_provenance')?.passed, true, goodChecks.find((c) => c.id === 'evidence_provenance')?.detail);
    assert.equal(goodChecks.find((c) => c.id === 'vulnerability_specific_evidence')?.passed, true, goodChecks.find((c) => c.id === 'vulnerability_specific_evidence')?.detail);
  } finally {
    await t.close();
    await lab.close();
  }
});
