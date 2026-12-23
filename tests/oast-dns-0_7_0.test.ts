import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import http from 'node:http';
import dgram from 'node:dgram';
import { execFile } from 'node:child_process';
import { startTestServer, makeTempDir, waitFor, type TestServer } from './helpers/harness.js';
import { hashToken, nowIso, randomToken } from '../src/server/crypto.js';
import { Database } from '../src/server/db.js';
import { analyzeVulnerabilityEvidence } from '../src/server/services/evidence-analysis.js';
import { validateVerificationEvidenceDeterministically, verifyOastReceiptArtifacts } from '../src/server/services/evidence-validation.js';
import type { HttpTraffic } from '../src/shared/types.js';

async function agentTool(t: TestServer, taskId: string, role: string, token: string, name: string, args: Record<string, unknown> = {}): Promise<any> {
  const r = await t.request('POST', `/internal/agent/tools/${name}`, { taskId, role, toolName: name, args }, { token: null, headers: { 'x-agent-token': token } });
  assert.equal(r.status, 200, `${name} HTTP ${r.status}`);
  return r.data;
}

function runCli(t: TestServer, dataDir: string, args: string[]): Promise<{ stdout: string; stderr: string }> {
  return new Promise((resolve, reject) => {
    execFile(process.execPath, ['bin/drift.js', '--url', t.baseUrl, '--data-dir', dataDir, '--json', ...args], { cwd: process.cwd(), timeout: 25000 }, (err, stdout, stderr) => err ? reject(new Error(`${(err as Error).message}\n${stderr}`)) : resolve({ stdout, stderr }));
  });
}

function buildDnsQuery(id: number, qname: string, qtype = 1): Buffer {
  const labels = qname.replace(/\.$/, '').split('.').map((label) => Buffer.concat([Buffer.from([label.length]), Buffer.from(label, 'ascii')]));
  const header = Buffer.alloc(12);
  header.writeUInt16BE(id, 0);
  header.writeUInt16BE(0x0100, 2);
  header.writeUInt16BE(1, 4);
  const tail = Buffer.alloc(4);
  tail.writeUInt16BE(qtype, 0);
  tail.writeUInt16BE(1, 2);
  return Buffer.concat([header, ...labels, Buffer.from([0]), tail]);
}

function parseDnsResponse(buf: Buffer, questionEnd: number): { id: number; flags: number; rcode: number; aa: boolean; qr: boolean; ancount: number; ipv4?: string } {
  const id = buf.readUInt16BE(0);
  const flags = buf.readUInt16BE(2);
  const ancount = buf.readUInt16BE(6);
  let ipv4: string | undefined;
  if (ancount > 0 && buf.length >= questionEnd + 12 + 4) {
    const answer = questionEnd;
    const rdlen = buf.readUInt16BE(answer + 10);
    if (rdlen === 4 && buf.readUInt16BE(answer + 2) === 1) ipv4 = [...buf.subarray(answer + 12, answer + 16)].join('.');
  }
  return { id, flags, rcode: flags & 0x0f, aa: (flags & 0x0400) !== 0, qr: (flags & 0x8000) !== 0, ancount, ipv4 };
}

async function udpExchange(port: number, packet: Buffer): Promise<Buffer> {
  const sock = dgram.createSocket('udp4');
  try {
    return await new Promise<Buffer>((resolve, reject) => {
      const timer = setTimeout(() => reject(new Error('DNS UDP response timeout')), 3000);
      sock.once('error', (err) => { clearTimeout(timer); reject(err); });
      sock.once('message', (msg) => { clearTimeout(timer); resolve(msg); });
      sock.send(packet, port, '127.0.0.1', (err) => { if (err) { clearTimeout(timer); reject(err); } });
    });
  } finally {
    sock.close();
  }
}

async function sendDnsQuery(port: number, qname: string, qtype = 1, id = 0x2222): Promise<{ response: Buffer; parsed: ReturnType<typeof parseDnsResponse>; query: Buffer }> {
  const query = buildDnsQuery(id, qname, qtype);
  const response = await udpExchange(port, query);
  return { response, parsed: parseDnsResponse(response, query.length), query };
}

function sleep(ms: number): Promise<void> { return new Promise((r) => setTimeout(r, ms)); }

async function waitForPidExit(pid: number, timeoutMs = 5000): Promise<void> {
  await waitFor(() => {
    try { process.kill(pid, 0); return false; } catch { return true; }
  }, { timeoutMs, intervalMs: 60, label: `pid ${pid} exit` });
}

function writeExecutable(file: string, content: string): string {
  fs.mkdirSync(path.dirname(file), { recursive: true });
  fs.writeFileSync(file, content, { mode: 0o755 });
  fs.chmodSync(file, 0o755);
  return file;
}

interface DnsLab { url: string; setDnsPort(port: number): void; close(): Promise<void>; }

async function createDnsLab(): Promise<DnsLab> {
  let dnsPort = 0;
  const sendDnsLookup = async (host: string): Promise<number | null> => {
    if (!dnsPort || !host) return null;
    try {
      const query = buildDnsQuery(0x4242, host, 1);
      const resp = await udpExchange(dnsPort, query);
      return parseDnsResponse(resp, query.length).rcode;
    } catch { return null; }
  };
  const server = http.createServer(async (req, res) => {
    let raw = '';
    for await (const chunk of req) raw += chunk;
    const u = new URL(req.url ?? '/', 'http://127.0.0.1');
    const send = (status: number, body: string, ct = 'application/json') => { res.writeHead(status, { 'content-type': ct }); res.end(body); };
    const fetchUrl = async (target: string): Promise<number | null> => {
      if (!/^https?:\/\//i.test(target)) return null;
      try { const r = await fetch(target, { signal: AbortSignal.timeout(2500) }); await r.text(); return r.status; } catch { return null; }
    };
    if (u.pathname === '/api/dns-lookup') {
      const value = u.searchParams.get('host') ?? '';
      if (!value || value === 'driftBaselineControl') return send(400, '{"error":"missing host"}');
      const host = value.trim().split(/\s+/).pop() ?? value;
      const rcode = await sendDnsLookup(host);
      if (rcode === null) return send(502, '{"error":"dns lookup failed"}');
      return send(200, JSON.stringify({ lookedUp: host, rcode }), 'application/json');
    }
    if (u.pathname === '/api/fetch') {
      const target = u.searchParams.get('url') ?? '';
      const status = await fetchUrl(target);
      if (status === null) return send(400, '{"error":"missing url"}');
      return send(200, `FETCHED ${status}`, 'text/plain');
    }
    if (u.pathname === '/api/both') {
      const value = u.searchParams.get('value') ?? '';
      const parts = value.split('|');
      const httpStatus = await fetchUrl(parts[0] ?? '');
      const host = (parts[1] ?? '').trim().split(/\s+/).pop() ?? '';
      const rcode = host ? await sendDnsLookup(host) : null;
      if (httpStatus === null && rcode === null) return send(400, '{"error":"no callback in payload"}');
      return send(200, JSON.stringify({ httpStatus, rcode }), 'application/json');
    }
    if (u.pathname === '/api/safe') return send(400, '{"error":"blocked"}');
    send(404, '{"error":"not found"}');
  });
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', () => resolve()));
  const port = (server.address() as { port: number }).port;
  return {
    url: `http://127.0.0.1:${port}`,
    setDnsPort(portValue: number) { dnsPort = portValue; },
    close: () => new Promise<void>((resolve) => { server.close(() => resolve()); server.closeAllConnections?.(); }),
  };
}

test('0.7.0 DNS collaborator: schema v9 migration, token/FQDN/expiry, UDP responder/query logging, signed DNS receipts/tamper/replay/cross-task isolation, channel-separated proof contracts, API/CLI parity', { timeout: 120000 }, async () => {
  const dataDir = makeTempDir('drift-oast-dns-070-');
  let t = await startTestServer({ dataDir });
  let closed = false;
  try {
    // Fresh schema v9: consolidated additive tables for 0.7.0 (DNS + reachability) and 0.8.0 (FP patterns reserved).
    assert.equal(t.platform.db.get<{ value: string }>(`SELECT value FROM schema_meta WHERE key = 'schema_version'`)?.value, '11');
    for (const table of ['oast_dns_tokens', 'oast_dns_queries', 'oast_dns_receipts', 'task_reachability', 'fp_discovered_patterns']) {
      assert.ok(t.platform.db.columnNames(table).length > 0, `${table} exists in schema v9`);
    }
    t.platform.db.migrate();
    assert.equal(t.platform.db.get<{ value: string }>(`SELECT value FROM schema_meta WHERE key = 'schema_version'`)?.value, '11');

    // Settings validation and normalization.
    assert.equal((await t.request('PUT', '/api/settings', { oastDnsZone: 'bad zone!' })).status, 400);
    assert.equal((await t.request('PUT', '/api/settings', { oastDnsResolveIp: 'not-an-ip' })).status, 400);
    assert.equal((await t.request('PUT', '/api/settings', { oastDnsHost: 'bad host space' })).status, 400);
    const saved = await t.api('PUT', '/api/settings', { oastDnsZone: 'Oast.Drift.Local.', oastDnsPort: 0, oastDnsHost: '127.0.0.1', oastDnsResolveIp: '127.0.0.1', oastDnsEnabled: true, oastAutoTunnel: false });
    assert.equal(saved.oastDnsZone, 'oast.drift.local');
    assert.equal(saved.oastDnsPort, 0);
    assert.equal(saved.oastDnsResolveIp, '127.0.0.1');
    assert.equal(saved.oastAutoTunnel, false);

    const project = await t.api('POST', '/api/projects', { name: 'OAST DNS collaborator' });
    const task = await t.api('POST', '/api/tasks', { projectId: project.id, title: 'DNS OAST workflow', targets: ['http://127.0.0.1:1'], scope: [{ type: 'url', value: 'http://127.0.0.1:1' }], authorized: true, authorizationNote: 'Owned local DNS OAST lab', allowStateChanges: true, maxTurns: 30 });
    const taskId = task.id;
    t.platform.tasks.update(taskId, { status: 'running', phase: 'testing', startedAt: nowIso() });
    const tok = randomToken(24);
    t.platform.tasks.setAgentAuth(taskId, hashToken(tok), 'assessment');

    // Token allocation via tool: token, FQDN, expiry and responder metadata.
    const alloc = await agentTool(t, taskId, 'assessment', tok, 'drift_oast', { action: 'allocate_dns', vuln_class: 'ssrf', endpoint: '/api/fetch', method: 'GET', parameter: 'host', location: 'query', ttl_seconds: 99999999 });
    assert.equal(alloc.ok, true, alloc.text);
    const dnsToken = alloc.data.token;
    assert.match(dnsToken.token, /^oastd_[a-f0-9]{32}$/);
    assert.equal(dnsToken.fqdn, `${dnsToken.token}.oast.drift.local`);
    assert.equal(dnsToken.zone, 'oast.drift.local');
    assert.equal(dnsToken.resolveIp, '127.0.0.1');
    assert.equal(alloc.data.responder.running, true);
    assert.ok(alloc.data.responder.port > 0);
    const ttlMs = Date.parse(dnsToken.expiresAt) - Date.parse(dnsToken.createdAt);
    assert.ok(ttlMs <= 604800 * 1000 + 1500 && ttlMs >= 60 * 1000, `TTL clamped to allowed range (${ttlMs})`);
    const dnsPort = alloc.data.responder.port as number;

    // API summary and token list surface DNS + responder metadata.
    const oastOverview = await t.api('GET', `/api/tasks/${taskId}/oast`);
    assert.equal(oastOverview.summary.dnsTokens, 1);
    assert.equal(oastOverview.summary.dnsResponder.running, true);
    assert.equal(oastOverview.summary.dnsResponder.port, dnsPort);
    assert.ok(Array.isArray(oastOverview.dnsTokens) && oastOverview.dnsTokens.some((x: any) => x.id === dnsToken.id));

    // Real UDP query: A answer returns configured fixed IP; logs qname/qtype/sourceIp/resolvedIp/rcode/token association.
    const aQuery = await sendDnsQuery(dnsPort, dnsToken.fqdn, 1, 0x1234);
    assert.equal(aQuery.parsed.id, 0x1234);
    assert.equal(aQuery.parsed.qr, true);
    assert.equal(aQuery.parsed.aa, true, 'authoritative answer flag set');
    assert.equal(aQuery.parsed.rcode, 0);
    assert.equal(aQuery.parsed.ancount, 1);
    assert.equal(aQuery.parsed.ipv4, '127.0.0.1');
    const queries = t.platform.oast.listDnsQueries(taskId, dnsToken.id);
    assert.equal(queries.length, 1);
    assert.equal(queries[0]!.qname, dnsToken.fqdn);
    assert.equal(queries[0]!.qtype, 'A');
    assert.equal(queries[0]!.sourceIp, '127.0.0.1');
    assert.equal(queries[0]!.resolvedIp, '127.0.0.1');
    assert.equal(queries[0]!.rcode, 0);
    assert.equal(queries[0]!.dnsTokenId, dnsToken.id);
    assert.equal(queries[0]!.taskId, taskId);
    const tokenAfterQuery = t.platform.oast.getDnsToken(taskId, dnsToken.id)!;
    assert.equal(tokenAfterQuery.queryCount, 1);
    assert.ok(tokenAfterQuery.lastQueryAt);

    // qtype recording: AAAA/TXT responses are NOERROR logs; fixed IPv4 is not answered for AAAA/TXT.
    const aaaa = await sendDnsQuery(dnsPort, dnsToken.fqdn, 28, 0x1235);
    assert.equal(aaaa.parsed.rcode, 0);
    assert.equal(aaaa.parsed.ancount, 0);
    const txt = await sendDnsQuery(dnsPort, dnsToken.fqdn, 16, 0x1236);
    assert.equal(txt.parsed.rcode, 0);
    const logAfterTypes = t.platform.oast.listDnsQueries(taskId, dnsToken.id);
    assert.deepEqual(logAfterTypes.slice(1).map((q) => q.qtype), ['AAAA', 'TXT']);
    assert.equal(logAfterTypes[1]!.resolvedIp, '');

    // Malformed / oversized / unexpected packets are handled safely and the responder keeps serving.
    const rawSock = dgram.createSocket('udp4');
    try {
      rawSock.send(Buffer.from([1, 2, 3]), dnsPort, '127.0.0.1');
      rawSock.send(Buffer.alloc(5000, 0x41), dnsPort, '127.0.0.1');
      const badFlags = buildDnsQuery(0x7777, dnsToken.fqdn, 1); badFlags.writeUInt16BE(0x8000, 2);
      rawSock.send(badFlags, dnsPort, '127.0.0.1');
      await sleep(80);
    } finally { rawSock.close(); }
    const afterMalformed = await sendDnsQuery(dnsPort, dnsToken.fqdn, 1, 0x1237);
    assert.equal(afterMalformed.parsed.rcode, 0);
    assert.equal(t.platform.oast.listDnsQueries(taskId, dnsToken.id).length, 4);

    // Unknown/revoked/expired tokens return NXDOMAIN and are not logged.
    const unknown = await sendDnsQuery(dnsPort, `oastd_${'0'.repeat(32)}.oast.drift.local`, 1, 0x1238);
    assert.equal(unknown.parsed.rcode, 3);
    assert.equal(t.platform.oast.listDnsQueries(taskId).length, 4);
    const apiAlloc2 = await t.api('POST', `/api/tasks/${taskId}/oast/dns/tokens`, { vuln_class: 'xxe', endpoint: '/api/xxe', method: 'POST', parameter: 'body', location: 'body' });
    assert.match(apiAlloc2.token.fqdn, /^oastd_[a-f0-9]{32}\.oast\.drift\.local$/);
    assert.equal((await t.api('DELETE', `/api/tasks/${taskId}/oast/dns/tokens/${apiAlloc2.token.id}`)).ok, true);
    const revokedQuery = await sendDnsQuery(dnsPort, apiAlloc2.token.fqdn, 1, 0x1239);
    assert.equal(revokedQuery.parsed.rcode, 3);
    assert.equal(t.platform.oast.listDnsQueries(taskId, apiAlloc2.token.id).length, 0);
    const apiAlloc3 = await t.api('POST', `/api/tasks/${taskId}/oast/dns/tokens`, { vuln_class: 'ssrf' });
    t.platform.db.run(`UPDATE oast_dns_tokens SET expires_at = ? WHERE id = ?`, new Date(Date.now() - 60000).toISOString(), apiAlloc3.token.id);
    const expiredQuery = await sendDnsQuery(dnsPort, apiAlloc3.token.fqdn, 1, 0x123a);
    assert.equal(expiredQuery.parsed.rcode, 3);
    assert.equal(t.platform.oast.listDnsQueries(taskId, apiAlloc3.token.id).length, 0);

    // Signed DNS receipt via tool, artifact binding and verification parity.
    const receiptRes = await agentTool(t, taskId, 'assessment', tok, 'drift_oast', { action: 'receipt_dns', token: dnsToken.id });
    assert.equal(receiptRes.ok, true, receiptRes.text);
    assert.equal(receiptRes.data.receipt.schema, 'drift.oast.dns_receipt/v1');
    assert.equal(receiptRes.data.receipt.queryCount, 4);
    assert.match(receiptRes.data.receipt.digest, /^[a-f0-9]{64}$/);
    assert.match(receiptRes.data.receipt.signature, /^[a-f0-9]{64}$/);
    const dnsArtifactId = receiptRes.data.artifactId as string;
    const dnsRow = t.platform.tasks.getArtifactRow(dnsArtifactId)!;
    assert.equal(dnsRow.kind, 'oast_dns_receipt');
    const verifiedDns = t.platform.oast.verifyDnsReceiptArtifact(taskId, dnsRow);
    assert.equal(verifiedDns.ok, true);
    if (!verifiedDns.ok) throw new Error((verifiedDns as { error?: string }).error);
    assert.equal(verifiedDns.verified.queries.length, 4);
    assert.equal(t.platform.oast.verifyDnsReceiptText(taskId, String(dnsRow.content_text)).ok, true);

    // HTTP receipt remains separately signed/verified and cannot be verified as DNS receipt (or vice versa).
    const httpAlloc = await agentTool(t, taskId, 'assessment', tok, 'drift_oast', { action: 'allocate', vuln_class: 'ssrf', endpoint: '/api/fetch', method: 'GET', parameter: 'url', location: 'query' });
    assert.equal(httpAlloc.ok, true, httpAlloc.text);
    assert.equal((await fetch(httpAlloc.data.token.callbackUrl)).status, 200);
    const httpReceiptRes = await agentTool(t, taskId, 'assessment', tok, 'drift_oast', { action: 'receipt', token: httpAlloc.data.token.id });
    assert.equal(httpReceiptRes.ok, true, httpReceiptRes.text);
    const httpRow = t.platform.tasks.getArtifactRow(httpReceiptRes.data.artifactId)!;
    assert.equal(t.platform.oast.verifyReceiptArtifact(taskId, httpRow).ok, true);
    assert.equal(t.platform.oast.verifyReceiptArtifact(taskId, dnsRow).ok, false, 'DNS receipt must not verify as HTTP receipt');
    assert.equal(t.platform.oast.verifyDnsReceiptArtifact(taskId, httpRow).ok, false, 'HTTP receipt must not verify as DNS receipt');
    assert.equal(t.platform.oast.verifyDnsReceiptText(taskId, String(httpRow.content_text)).ok, false);

    // Tampering: signed field, artifact substitution, ledger query tamper, token metadata tamper, forged JSON.
    const parsedDns = JSON.parse(String(dnsRow.content_text));
    assert.equal(t.platform.oast.verifyDnsReceiptText(taskId, JSON.stringify({ ...parsedDns, queryCount: 2 })).ok, false);
    assert.equal(t.platform.oast.verifyDnsReceiptText(taskId, JSON.stringify({ ...parsedDns, queries: parsedDns.queries.map((q: any) => ({ ...q, qname: 'tampered.oast.drift.local' })) })).ok, false);
    const substituted = t.platform.tasks.addArtifact(taskId, { kind: 'oast_dns_receipt', role: 'assessment', title: 'Substituted DNS receipt artifact', contentType: 'application/json', contentText: String(dnsRow.content_text), sha256: dnsRow.sha256, size: Number(dnsRow.size), sessionId: dnsRow.session_id });
    assert.equal(t.platform.oast.verifyDnsReceiptArtifact(taskId, t.platform.tasks.getArtifactRow(substituted.id)!).ok, false);
    const firstQueryId = queries[0]!.id;
    t.platform.db.run(`UPDATE oast_dns_queries SET qname = ? WHERE id = ?`, 'tampered.oast.drift.local', firstQueryId);
    const ledgerTampered = t.platform.oast.verifyDnsReceiptArtifact(taskId, dnsRow);
    assert.equal(ledgerTampered.ok, false);
    if (!ledgerTampered.ok) assert.match(ledgerTampered.error, /ledger|persisted/i);
    t.platform.db.run(`UPDATE oast_dns_queries SET qname = ? WHERE id = ?`, dnsToken.fqdn, firstQueryId);
    assert.equal(t.platform.oast.verifyDnsReceiptArtifact(taskId, dnsRow).ok, true);
    t.platform.db.run(`UPDATE oast_dns_tokens SET resolve_ip = ? WHERE id = ?`, '10.0.0.1', dnsToken.id);
    assert.equal(t.platform.oast.verifyDnsReceiptArtifact(taskId, dnsRow).ok, false);
    t.platform.db.run(`UPDATE oast_dns_tokens SET resolve_ip = ? WHERE id = ?`, dnsToken.resolveIp, dnsToken.id);
    assert.equal(t.platform.oast.verifyDnsReceiptArtifact(taskId, dnsRow).ok, true);
    assert.equal(t.platform.oast.verifyDnsReceiptText(taskId, JSON.stringify({ ...parsedDns, schema: 'drift.oast.receipt/v1' })).ok, false);
    assert.equal(t.platform.oast.verifyDnsReceiptText(taskId, JSON.stringify({ schema: 'drift.oast.dns_receipt/v1', id: 'forged', taskId, signature: 'x', digest: 'y', queries: [] })).ok, false);

    // Cross-task isolation: task2 token/query/receipt cannot leak into task1 and vice versa.
    const task2 = await t.api('POST', '/api/tasks', { projectId: project.id, title: 'DNS OAST second task', targets: ['http://127.0.0.1:1'], scope: [{ type: 'url', value: 'http://127.0.0.1:1' }], authorized: true, authorizationNote: 'Owned local DNS OAST lab', maxTurns: 10 });
    t.platform.tasks.update(task2.id, { status: 'running', phase: 'testing', startedAt: nowIso() });
    const tok2 = randomToken(24);
    t.platform.tasks.setAgentAuth(task2.id, hashToken(tok2), 'assessment');
    const allocT2 = await agentTool(t, task2.id, 'assessment', tok2, 'drift_oast', { action: 'allocate_dns', vuln_class: 'ssrf' });
    assert.equal(allocT2.ok, true, allocT2.text);
    const q2 = await sendDnsQuery(dnsPort, allocT2.data.token.fqdn, 1, 0x1240);
    assert.equal(q2.parsed.rcode, 0);
    assert.equal(t.platform.oast.listDnsQueries(taskId).some((q) => q.taskId === task2.id), false);
    assert.equal(t.platform.oast.listDnsQueries(task2.id).length, 1);
    assert.equal(t.platform.oast.listDnsQueries(taskId, allocT2.data.token.id).length, 0);
    assert.equal(t.platform.oast.verifyDnsReceiptText(task2.id, String(dnsRow.content_text), dnsArtifactId).ok, false);
    const crossTool = await agentTool(t, taskId, 'assessment', tok, 'drift_oast', { action: 'receipt_dns', token: allocT2.data.token.id });
    assert.equal(crossTool.ok, false);
    const t2Receipt = await agentTool(t, task2.id, 'assessment', tok2, 'drift_oast', { action: 'receipt_dns', token: allocT2.data.token.id });
    assert.equal(t2Receipt.ok, true, t2Receipt.text);
    assert.equal(t.platform.oast.verifyDnsReceiptText(taskId, String(t.platform.tasks.getArtifactRow(t2Receipt.data.artifactId)!.content_text), t2Receipt.data.artifactId).ok, false);

    // Channel-separated proof contracts: fresh verifier DNS evidence passes only DNS contract, never described as HTTP proof.
    const finding = t.platform.findings.create({ taskId, projectId: project.id, title: 'Blind SSRF via DNS resolution', category: 'ssrf', severity: 'high', confidence: 'high', description: 'The host parameter triggers a server-side DNS lookup to an attacker-controlled FQDN observed by the authoritative DRIFT DNS collaborator.', impact: 'Server-side DNS resolution can exfiltrate data and confirm blind SSRF behavior over DNS egress.', remediation: 'Restrict outbound lookups and validate hostnames against an allowlist.', endpoint: 'http://app.dns.test/api/lookup', method: 'GET', parameter: 'host', reproductionSteps: ['baseline', 'attack'] });
    t.platform.findings.addEvidence(finding.id, taskId, { kind: 'note', title: 'Assessment note', contentText: 'Assessment observed DNS query for unique collaborator FQDN with a clean baseline control.' });
    // Replay: assessment-created DNS receipt cannot be reused as fresh verifier evidence.
    const replayFinding = { ...t.platform.findings.get(finding.id)!, verification: { verdict: 'confirmed', confidence: 'high', reasoning: 'Replayed assessment receipt.', sessionId: 'vs-replay', runId: 'run-replay', evidence: { traffic_ids: [], artifact_ids: [dnsArtifactId], negative_control: 'Baseline lookup did not trigger a query.', impact_assessment: 'DNS lookup observed.', security_relevant: true, reproduced: true, sessionId: 'vs-replay', runId: 'run-replay' } } } as any;
    const replayChecks = validateVerificationEvidenceDeterministically(t.platform.tasks.get(taskId)!, replayFinding, t.platform.traffic, t.platform.tasks, t.platform.oast);
    assert.equal(replayChecks.find((c) => c.id === 'evidence_provenance')?.passed, false);
    assert.equal(replayChecks.find((c) => c.id === 'vulnerability_specific_evidence')?.passed, false);

    const vtok = randomToken(24);
    const verifierSessionId = t.platform.tasks.createAgentSession(taskId, 'verifier', hashToken(vtok), 'verifier', { findingId: finding.id, runId: 'run_verify_dns' });
    const vAlloc = await agentTool(t, taskId, 'verifier', vtok, 'drift_oast', { action: 'allocate_dns', vuln_class: 'ssrf', endpoint: '/api/lookup', method: 'GET', parameter: 'host', location: 'query' });
    assert.equal(vAlloc.ok, true, vAlloc.text);
    const vDnsToken = vAlloc.data.token;
    const vQuery = await sendDnsQuery(dnsPort, vDnsToken.fqdn, 1, 0x1241);
    assert.equal(vQuery.parsed.rcode, 0);
    const vReceipt = await agentTool(t, taskId, 'verifier', vtok, 'drift_oast', { action: 'receipt_dns', token: vDnsToken.id });
    assert.equal(vReceipt.ok, true, vReceipt.text);
    const vArtifactId = vReceipt.data.artifactId as string;
    const vBaseline = t.platform.traffic.add({ taskId, role: 'verifier', method: 'GET', url: 'http://app.dns.test/api/lookup?host=driftBaselineControl', requestHeaders: {}, requestBody: null, status: 400, responseHeaders: { 'content-type': 'application/json' }, responseBody: '{"error":"no lookup"}', responseTruncated: false, durationMs: 2, error: null, agentName: 'verifier', sessionId: verifierSessionId, runId: 'run_verify_dns', toolName: 'drift_http', ts: new Date().toISOString() });
    const vAttack = t.platform.traffic.add({ taskId, role: 'verifier', method: 'GET', url: `http://app.dns.test/api/lookup?host=${encodeURIComponent(vDnsToken.fqdn)}`, requestHeaders: {}, requestBody: null, status: 200, responseHeaders: { 'content-type': 'application/json' }, responseBody: '{"lookedUp":true}', responseTruncated: false, durationMs: 2, error: null, agentName: 'verifier', sessionId: verifierSessionId, runId: 'run_verify_dns', toolName: 'drift_http', ts: new Date().toISOString() });
    const updatedFinding = t.platform.findings.update(finding.id, {
      triageDecision: 'proceed', triagePlan: 'Fresh verifier must allocate a new DNS token, inject the unique FQDN with a clean baseline control, capture a persisted DNS query, mint a signed DNS receipt and validate it.', verificationStatus: 'confirmed', confidence: 'high', lifecycle: 'verified',
      verification: { verdict: 'confirmed', confidence: 'high', reasoning: 'Independently reproduced blind DNS resolution with a fresh DNS token, paired baseline control and signed DNS receipt.', sessionId: verifierSessionId, runId: 'run_verify_dns', evidence: { traffic_ids: [vBaseline.id, vAttack.id], artifact_ids: [vArtifactId], sessionId: verifierSessionId, runId: 'run_verify_dns', negative_control: 'Fresh baseline lookup did not trigger any DNS query.', impact_assessment: 'Server-side DNS resolution of attacker-controlled FQDN is blind SSRF/DNS exfiltration proof.', security_relevant: true, reproduced: true } },
    })!;
    const checks = validateVerificationEvidenceDeterministically(t.platform.tasks.get(taskId)!, updatedFinding, t.platform.traffic, t.platform.tasks, t.platform.oast);
    assert.equal(checks.every((c) => c.passed), true, JSON.stringify(checks.filter((c) => !c.passed)));
    assert.equal(checks.find((c) => c.id === 'oast_dns_receipt_authenticity')?.passed, true);
    assert.equal(checks.find((c) => c.id === 'oast_receipt_authenticity')?.passed, true);
    const vulnCheck = checks.find((c) => c.id === 'vulnerability_specific_evidence')!;
    assert.equal(vulnCheck.passed, true);
    assert.match(vulnCheck.detail, /blind OAST DNS ssrf proof/i);
    assert.match(vulnCheck.detail, /NOT an HTTP fetch/i);
    const freshTraffic = [t.platform.traffic.get(vBaseline.id)!, t.platform.traffic.get(vAttack.id)!] as HttpTraffic[];
    const vDnsArtifactRow = t.platform.tasks.getArtifactRow(vArtifactId)!;
    const vDnsVerified = t.platform.oast.verifyDnsReceiptArtifact(taskId, vDnsArtifactRow);
    assert.equal(vDnsVerified.ok, true);
    if (!vDnsVerified.ok) throw new Error((vDnsVerified as { error?: string }).error);
    const httpVerified = t.platform.oast.verifyReceiptArtifact(taskId, httpRow);
    assert.equal(httpVerified.ok, true);
    if (!httpVerified.ok) throw new Error((httpVerified as { error?: string }).error);
    assert.equal(analyzeVulnerabilityEvidence({ category: 'ssrf', traffic: freshTraffic, oastDnsReceipts: [vDnsVerified.verified], stage: 'verification' }).passed, true);
    assert.equal(analyzeVulnerabilityEvidence({ category: 'ssrf', traffic: freshTraffic, oastReceipts: [httpVerified.verified], stage: 'verification' }).passed, false, 'HTTP receipt cannot prove DNS-channel traffic');
    assert.equal(analyzeVulnerabilityEvidence({ category: 'ssrf', traffic: freshTraffic, oastReceipts: [vDnsVerified.verified as any], stage: 'verification' }).passed, false, 'DNS receipt object is rejected by HTTP proof contract');
    assert.equal(analyzeVulnerabilityEvidence({ category: 'ssrf', traffic: freshTraffic, oastDnsReceipts: [httpVerified.verified as any], stage: 'verification' }).passed, false, 'HTTP receipt object is rejected by DNS proof contract');
    assert.equal(analyzeVulnerabilityEvidence({ category: 'xxe', traffic: freshTraffic, oastDnsReceipts: [vDnsVerified.verified], stage: 'verification' }).passed, false);
    const separated = verifyOastReceiptArtifacts(taskId, [dnsRow, httpRow], t.platform.oast);
    assert.equal(separated.problems.length, 0);
    assert.equal(separated.verified.length, 1);
    assert.equal(separated.verifiedDns.length, 1);
    assert.equal(separated.verifiedDns[0]!.artifactId, dnsArtifactId);

    // API parity: task detail lists, token/list/get/interactions/poll/receipt/revoke.
    const detail = await t.api('GET', `/api/tasks/${taskId}`);
    assert.ok(Array.isArray(detail.oastDnsTokens));
    assert.ok(Array.isArray(detail.oastDnsQueries));
    const tokenList = await t.api('GET', `/api/tasks/${taskId}/oast/dns/tokens`);
    assert.ok(tokenList.some((x: any) => x.id === dnsToken.id));
    const tokenGet = await t.api('GET', `/api/tasks/${taskId}/oast/dns/tokens/${dnsToken.id}`);
    assert.equal(tokenGet.fqdn, dnsToken.fqdn);
    const toolListDns = await agentTool(t, taskId, 'assessment', tok, 'drift_oast', { action: 'list_dns' });
    assert.equal(toolListDns.ok, true, toolListDns.text);
    assert.ok(toolListDns.data.dnsTokens.some((x: any) => x.id === dnsToken.id));
    const toolGetDns = await agentTool(t, taskId, 'assessment', tok, 'drift_oast', { action: 'get_dns', token: dnsToken.id });
    assert.equal(toolGetDns.ok, true, toolGetDns.text);
    assert.equal(toolGetDns.data.fqdn, dnsToken.fqdn);
    const apiValidReceipt = await t.api('POST', `/api/tasks/${taskId}/oast/dns/tokens/${dnsToken.id}/receipt`, {});
    assert.equal(t.platform.oast.verifyDnsReceiptArtifact(taskId, t.platform.tasks.getArtifactRow(apiValidReceipt.artifactId)!).ok, true);
    const interactionsRes = await t.api('GET', `/api/tasks/${taskId}/oast/dns/tokens/${dnsToken.id}/interactions`);
    assert.equal(interactionsRes.queries.length, 4);
    const pollRes = await t.api('POST', `/api/tasks/${taskId}/oast/dns/tokens/${dnsToken.id}/poll`, { wait_ms: 10 });
    assert.equal(pollRes.queries.length, 4);
    const noQueryReceipt = await t.request('POST', `/api/tasks/${taskId}/oast/dns/tokens/${apiAlloc3.token.id}/receipt`, {});
    assert.equal(noQueryReceipt.status, 400);

    // CLI parity for DNS commands and settings.
    const cliList = JSON.parse((await runCli(t, dataDir, ['oast', 'list', taskId])).stdout);
    assert.ok(cliList.summary.dnsTokens >= 1);
    const cliAlloc = JSON.parse((await runCli(t, dataDir, ['oast', 'allocate-dns', taskId, '--vuln-class', 'command_injection', '--endpoint', '/api/cmd', '--parameter', 'host', '--location', 'query'])).stdout);
    assert.match(cliAlloc.token.fqdn, /^oastd_[a-f0-9]{32}\.oast\.drift\.local$/);
    const cliQuery = await sendDnsQuery(dnsPort, cliAlloc.token.fqdn, 1, 0x1242);
    assert.equal(cliQuery.parsed.rcode, 0);
    const cliInteractions = JSON.parse((await runCli(t, dataDir, ['oast', 'interactions-dns', taskId, cliAlloc.token.id])).stdout);
    assert.equal(cliInteractions.queries.length, 1);
    const cliPoll = JSON.parse((await runCli(t, dataDir, ['oast', 'poll-dns', taskId, cliAlloc.token.id, '--wait-ms', '10'])).stdout);
    assert.equal(cliPoll.queries.length, 1);
    const cliReceipt = JSON.parse((await runCli(t, dataDir, ['oast', 'receipt-dns', taskId, cliAlloc.token.id])).stdout);
    assert.equal(t.platform.oast.verifyDnsReceiptArtifact(taskId, t.platform.tasks.getArtifactRow(cliReceipt.artifactId)!).ok, true);
    const cliRevoke = JSON.parse((await runCli(t, dataDir, ['oast', 'revoke-dns', taskId, cliAlloc.token.id])).stdout);
    assert.equal(cliRevoke.ok, true);
    const cliSettings = JSON.parse((await runCli(t, dataDir, ['settings', 'set', '--oast-dns-zone', 'oast.cli.local', '--oast-dns-port', '0', '--oast-dns-resolve-ip', '127.0.0.2', '--oast-dns-enabled', 'off', '--oast-auto-tunnel', 'off'])).stdout);
    assert.equal(cliSettings.oastDnsZone, 'oast.cli.local');
    assert.equal(cliSettings.oastDnsPort, 0);
    assert.equal(cliSettings.oastDnsResolveIp, '127.0.0.2');
    assert.equal(cliSettings.oastDnsEnabled, false);
    assert.equal(cliSettings.oastAutoTunnel, false);
    const disabledAlloc = await t.request('POST', `/api/tasks/${taskId}/oast/dns/tokens`, {});
    assert.equal(disabledAlloc.status, 400);
    const cliSettings2 = JSON.parse((await runCli(t, dataDir, ['settings', 'set', '--oast-dns-zone', 'oast.drift.local', '--oast-dns-port', '0', '--oast-dns-resolve-ip', '127.0.0.1', '--oast-dns-enabled', 'on'])).stdout);
    assert.equal(cliSettings2.oastDnsEnabled, true);
    const cliShow = JSON.parse((await runCli(t, dataDir, ['settings', 'show'])).stdout);
    assert.equal(cliShow.oastDnsZone, 'oast.drift.local');

    // v8 -> v9 upgrade path: preserve v8 HTTP OAST data while creating consolidated v9 DNS/reachability/FP tables.
    const httpTokenBefore = t.platform.oast.listTokens(taskId)[0];
    assert.ok(httpTokenBefore);
    await t.close({ keepFiles: true });
    closed = true;
    {
      const db = new Database(path.join(dataDir, 'drift.db'));
      db.exec('PRAGMA foreign_keys = OFF;');
      for (const table of ['oast_dns_queries', 'oast_dns_receipts', 'oast_dns_tokens', 'task_reachability', 'fp_discovered_patterns']) db.exec(`DROP TABLE IF EXISTS ${table};`);
      db.exec(`INSERT INTO schema_meta(key, value) VALUES ('schema_version', '8') ON CONFLICT(key) DO UPDATE SET value = '8';`);
      db.close();
    }
    t = await startTestServer({ dataDir });
    closed = false;
    assert.equal(t.platform.db.get<{ value: string }>(`SELECT value FROM schema_meta WHERE key = 'schema_version'`)?.value, '11');
    for (const table of ['oast_dns_tokens', 'oast_dns_queries', 'oast_dns_receipts', 'task_reachability', 'fp_discovered_patterns']) assert.ok(t.platform.db.columnNames(table).length > 0, `${table} recreated on v8->v9 migration`);
    assert.ok(t.platform.oast.getToken(taskId, httpTokenBefore.id, { includeRevoked: true }), 'v8 HTTP OAST token preserved across v9 migration');
    assert.equal(t.platform.projects.get(project.id)?.name, 'OAST DNS collaborator');
  } finally {
    if (!closed) await t.close();
  }
});

test('0.7.0 oast_probe channels http|dns|both: baseline controls, DNS lookup primitives (nslookup/dig), signed channel artifacts and honest inconclusive results', { timeout: 90000 }, async () => {
  const lab = await createDnsLab();
  const t = await startTestServer();
  try {
    await t.api('PUT', '/api/settings', { oastDnsPort: 0, oastDnsHost: '127.0.0.1', oastDnsResolveIp: '127.0.0.1', oastDnsZone: 'oast.drift.local' });
    const project = await t.api('POST', '/api/projects', { name: 'OAST probe channels' });
    const task = await t.api('POST', '/api/tasks', { projectId: project.id, title: 'Channel matrix task', targets: [lab.url], scope: [{ type: 'url', value: lab.url }], authorized: true, authorizationNote: 'Owned local OAST DNS/HTTP lab', allowStateChanges: true, maxTurns: 30 });
    const taskId = task.id;
    t.platform.tasks.update(taskId, { status: 'running', phase: 'testing', startedAt: nowIso() });
    const tok = randomToken(24);
    t.platform.tasks.setAgentAuth(taskId, hashToken(tok), 'assessment');

    // Start the responder with an initial token so the local lab knows the UDP port to query.
    const setup = await agentTool(t, taskId, 'assessment', tok, 'drift_oast', { action: 'allocate_dns', vuln_class: 'ssrf' });
    assert.equal(setup.ok, true, setup.text);
    const dnsPort = setup.data.responder.port as number;
    lab.setDnsPort(dnsPort);

    // DNS-channel probe with payload template {{DNS_FQDN}}.
    const dnsProbe = await agentTool(t, taskId, 'assessment', tok, 'drift_test', { action: 'oast_probe', channel: 'dns', url: `${lab.url}/api/dns-lookup`, parameter: 'host', location: 'query', payload_template: '{{DNS_FQDN}}', vuln_class: 'ssrf', wait_ms: 1500 });
    assert.equal(dnsProbe.ok, true, dnsProbe.text);
    assert.equal(dnsProbe.data.channel, 'dns');
    const dnsObs = dnsProbe.data.observations[0];
    assert.equal(dnsObs.status, 'candidate', JSON.stringify(dnsObs));
    assert.equal(dnsObs.vulnClass, 'ssrf');
    assert.match(dnsProbe.data.fqdn, /^oastd_[a-f0-9]{32}\.oast\.drift\.local$/);
    assert.equal(dnsProbe.data.dnsQueries.length, 1);
    assert.equal(dnsProbe.data.dnsQueries[0].qname, dnsProbe.data.fqdn);
    assert.equal(dnsProbe.data.dnsQueries[0].qtype, 'A');
    assert.equal(dnsProbe.data.dnsQueries[0].sourceIp, '127.0.0.1');
    assert.equal(dnsProbe.data.dnsQueries[0].resolvedIp, '127.0.0.1');
    assert.equal(dnsProbe.data.interactions.length, 0);
    assert.match(dnsObs.summary, /DNS callback confirmed/i);
    assert.match(dnsObs.summary, /proves DNS resolution\/DNS-channel interaction, NOT an HTTP fetch/i);
    assert.deepEqual(dnsProbe.data.hitChannels, ['dns']);
    const dnsTrafficIds: string[] = [...new Set<string>(dnsObs.evidenceTrafficIds as string[])];
    assert.ok(dnsTrafficIds.length >= 2);
    const dnsAttackTraffic = t.platform.traffic.get(dnsTrafficIds.find((id: string) => decodeURIComponent(t.platform.traffic.get(id)!.url).includes(dnsProbe.data.fqdn))!)!;
    const dnsBaselineTraffic = t.platform.traffic.get(dnsTrafficIds.find((id: string) => !decodeURIComponent(t.platform.traffic.get(id)!.url).includes(dnsProbe.data.fqdn))!)!;
    assert.ok(dnsAttackTraffic && dnsBaselineTraffic);
    const dnsReceipt = await agentTool(t, taskId, 'assessment', tok, 'drift_oast', { action: 'receipt_dns', token: dnsProbe.data.dnsTokenId });
    assert.equal(dnsReceipt.ok, true, dnsReceipt.text);
    const dnsReceiptVerify = t.platform.oast.verifyDnsReceiptArtifact(taskId, t.platform.tasks.getArtifactRow(dnsReceipt.data.artifactId)!);
    assert.equal(dnsReceiptVerify.ok, true);
    if (!dnsReceiptVerify.ok) throw new Error((dnsReceiptVerify as { error?: string }).error);
    assert.equal(analyzeVulnerabilityEvidence({ category: 'ssrf', traffic: [dnsBaselineTraffic, dnsAttackTraffic], oastDnsReceipts: [dnsReceiptVerify.verified], stage: 'verification' }).passed, true);

    // DNS confirmation primitive dig mapped through {{DNS_LOOKUP}}.
    const digProbe = await agentTool(t, taskId, 'assessment', tok, 'drift_test', { action: 'oast_probe', channel: 'dns', url: `${lab.url}/api/dns-lookup`, parameter: 'host', location: 'query', payload_template: '{{DNS_LOOKUP}}', dns_primitive: 'dig', vuln_class: 'command_injection', wait_ms: 1500 });
    assert.equal(digProbe.ok, true, digProbe.text);
    assert.equal(digProbe.data.observations[0].status, 'candidate', JSON.stringify(digProbe.data.observations[0]));
    assert.equal(digProbe.data.dnsQueries.length, 1);
    const digAttackTraffic = t.platform.traffic.get((digProbe.data.observations[0].evidenceTrafficIds as string[]).find((id) => decodeURIComponent(t.platform.traffic.get(id)!.url).includes('dig'))!)!;
    assert.equal(new URL(digAttackTraffic.url).searchParams.get('host'), `dig +short ${digProbe.data.fqdn}`);
    assert.equal(t.platform.oast.listDnsQueries(taskId, digProbe.data.dnsTokenId).length, 1);
    const nslookupProbe = await agentTool(t, taskId, 'assessment', tok, 'drift_test', { action: 'oast_probe', channel: 'dns', url: `${lab.url}/api/dns-lookup`, parameter: 'host', location: 'query', payload_template: '{{DNS_LOOKUP}}', vuln_class: 'command_injection', wait_ms: 1500 });
    assert.equal(nslookupProbe.ok, true, nslookupProbe.text);
    assert.equal(nslookupProbe.data.observations[0].status, 'candidate', JSON.stringify(nslookupProbe.data.observations[0]));
    const nslookupAttackTraffic = t.platform.traffic.get((nslookupProbe.data.observations[0].evidenceTrafficIds as string[]).find((id) => new URL(t.platform.traffic.get(id)!.url).searchParams.get('host')?.startsWith('nslookup '))!)!;
    assert.equal(new URL(nslookupAttackTraffic.url).searchParams.get('host'), `nslookup ${nslookupProbe.data.fqdn}`);
    assert.equal(t.platform.oast.listDnsQueries(taskId, nslookupProbe.data.dnsTokenId).length, 1);
    const tokenPlaceholderProbe = await agentTool(t, taskId, 'assessment', tok, 'drift_test', { action: 'oast_probe', channel: 'dns', url: `${lab.url}/api/dns-lookup`, parameter: 'host', location: 'query', payload_template: '{{DNS_TOKEN}}.oast.drift.local', vuln_class: 'ssrf', wait_ms: 1500 });
    assert.equal(tokenPlaceholderProbe.ok, true, tokenPlaceholderProbe.text);
    assert.equal(tokenPlaceholderProbe.data.observations[0].status, 'candidate', JSON.stringify(tokenPlaceholderProbe.data.observations[0]));
    assert.equal(t.platform.oast.listDnsQueries(taskId, tokenPlaceholderProbe.data.dnsTokenId).length, 1);

    // Negative DNS control: safe endpoint returns no candidate and is honestly inconclusive.
    const dnsSafe = await agentTool(t, taskId, 'assessment', tok, 'drift_test', { action: 'oast_probe', channel: 'dns', url: `${lab.url}/api/safe`, parameter: 'host', location: 'query', payload_template: '{{DNS_FQDN}}', vuln_class: 'ssrf', wait_ms: 250 });
    assert.equal(dnsSafe.ok, true, dnsSafe.text);
    assert.equal(dnsSafe.data.observations[0].status, 'inconclusive');
    assert.equal(dnsSafe.data.dnsQueries.length, 0);
    assert.match(dnsSafe.data.observations[0].summary, /not observed/i);

    // HTTP channel (default) retains existing callback URL, baseline/attack traffic and candidate contract.
    const httpProbe = await agentTool(t, taskId, 'assessment', tok, 'drift_test', { action: 'oast_probe', url: `${lab.url}/api/fetch`, parameter: 'url', location: 'query', vuln_class: 'ssrf', wait_ms: 1500 });
    assert.equal(httpProbe.ok, true, httpProbe.text);
    assert.equal(httpProbe.data.observations[0].status, 'candidate', JSON.stringify(httpProbe.data.observations[0]));
    assert.ok(httpProbe.data.callbackUrl.includes('/oast/callback/oast_'));
    assert.equal(httpProbe.data.interactions.length, 1);
    assert.equal(httpProbe.data.dnsQueries.length, 0);
    assert.deepEqual(httpProbe.data.hitChannels, ['http']);

    // channel=both with both placeholders triggers HTTP interaction and DNS query in one request, minting separate receipts.
    const bothProbe = await agentTool(t, taskId, 'assessment', tok, 'drift_test', { action: 'oast_probe', channel: 'both', url: `${lab.url}/api/both`, parameter: 'value', location: 'query', payload_template: '{{CALLBACK_URL}}|{{DNS_FQDN}}', vuln_class: 'ssrf', wait_ms: 1500 });
    assert.equal(bothProbe.ok, true, bothProbe.text);
    assert.equal(bothProbe.data.observations[0].status, 'candidate', JSON.stringify(bothProbe.data.observations[0]));
    assert.equal(bothProbe.data.interactions.length, 1);
    assert.equal(bothProbe.data.dnsQueries.length, 1);
    assert.deepEqual([...bothProbe.data.hitChannels].sort(), ['dns', 'http']);
    assert.match(bothProbe.data.observations[0].summary, /HTTP and DNS channels/i);
    const bothDnsReceipt = await agentTool(t, taskId, 'assessment', tok, 'drift_oast', { action: 'receipt_dns', token: bothProbe.data.dnsTokenId });
    const bothHttpReceipt = await agentTool(t, taskId, 'assessment', tok, 'drift_oast', { action: 'receipt', token: bothProbe.data.oastTokenId });
    assert.equal(bothDnsReceipt.ok, true, bothDnsReceipt.text);
    assert.equal(bothHttpReceipt.ok, true, bothHttpReceipt.text);
    assert.equal(t.platform.oast.verifyDnsReceiptArtifact(taskId, t.platform.tasks.getArtifactRow(bothDnsReceipt.data.artifactId)!).ok, true);
    assert.equal(t.platform.oast.verifyReceiptArtifact(taskId, t.platform.tasks.getArtifactRow(bothHttpReceipt.data.artifactId)!).ok, true);
    // Safe both endpoint remains inconclusive; invalid channel is rejected.
    const bothSafe = await agentTool(t, taskId, 'assessment', tok, 'drift_test', { action: 'oast_probe', channel: 'both', url: `${lab.url}/api/safe`, parameter: 'value', location: 'query', payload_template: '{{CALLBACK_URL}}|{{DNS_FQDN}}', vuln_class: 'ssrf', wait_ms: 250 });
    assert.equal(bothSafe.ok, true, bothSafe.text);
    assert.equal(bothSafe.data.observations[0].status, 'inconclusive');
    const badChannel = await agentTool(t, taskId, 'assessment', tok, 'drift_test', { action: 'oast_probe', channel: 'smtp', url: `${lab.url}/api/safe`, parameter: 'host', location: 'query', payload_template: '{{DNS_FQDN}}' });
    assert.equal(badChannel.ok, false);
    assert.match(badChannel.text, /channel must be one of/i);
    const missingDnsChannel = await agentTool(t, taskId, 'assessment', tok, 'drift_test', { action: 'oast_probe', channel: 'http', url: `${lab.url}/api/safe`, parameter: 'host', location: 'query', payload_template: '{{DNS_FQDN}}' });
    assert.equal(missingDnsChannel.ok, false);
    assert.match(missingDnsChannel.text, /DNS template placeholder requires/i);
  } finally {
    await t.close();
    await lab.close();
  }
});

test('0.7.0 tunnel provisioner fallback chain: cloudflared, ngrok token, manual fallback, capability_degraded event/report methodology and child-process cleanup', { timeout: 90000 }, async () => {
  const dir = makeTempDir('drift-tunnel-070-');
  const t = await startTestServer();
  let closed = false;
  const envKeys = ['DRIFT_TOOL_CLOUDFLARED_PATH', 'DRIFT_CLOUDFLARED_PATH', 'DRIFT_TOOL_NGROK_PATH', 'DRIFT_NGROK_PATH', 'NGROK_AUTHTOKEN', 'DRIFT_OAST_PUBLIC_URL', 'DRIFT_TUNNEL_TIMEOUT_MS'];
  const savedEnv: Record<string, string | undefined> = {};
  for (const k of envKeys) savedEnv[k] = process.env[k];
  const restoreEnv = () => {
    for (const k of envKeys) {
      if (savedEnv[k] === undefined) delete process.env[k];
      else process.env[k] = savedEnv[k];
    }
  };
  try {
    const project = await t.api('POST', '/api/projects', { name: 'Tunnel reachability' });
    const createTask = async (title: string, target = 'https://example.test'): Promise<string> => {
      const task = await t.api('POST', '/api/tasks', { projectId: project.id, title, targets: [target], scope: [{ type: 'domain', value: 'example.test' }], authorized: true, authorizationNote: 'Owned synthetic reachability test', maxTurns: 5 });
      return task.id as string;
    };
    const cloudArgs = path.join(dir, 'cloudflared-args.json');
    const cloudPid = path.join(dir, 'cloudflared.pid');
    const cloudGood = writeExecutable(path.join(dir, 'bin', 'cloudflared-good'), `#!${process.execPath}\nconst fs=require('fs');\nfs.writeFileSync(${JSON.stringify(cloudArgs)}, JSON.stringify(process.argv.slice(2)));\nfs.writeFileSync(${JSON.stringify(cloudPid)}, String(process.pid));\nconsole.log('starting quick tunnel');\nconsole.log('https://mock-cloudflared.trycloudflare.com');\nsetInterval(()=>{}, 1000);\n`);
    const cloudFail = writeExecutable(path.join(dir, 'bin', 'cloudflared-fail'), `#!${process.execPath}\nconsole.log('simulated cloudflared failure');\nprocess.exit(1);\n`);
    const ngrokArgs = path.join(dir, 'ngrok-args.json');
    const ngrokPid = path.join(dir, 'ngrok.pid');
    const ngrokToken = path.join(dir, 'ngrok-token.txt');
    const ngrokGood = writeExecutable(path.join(dir, 'bin', 'ngrok-good'), `#!${process.execPath}\nconst fs=require('fs');\nfs.writeFileSync(${JSON.stringify(ngrokArgs)}, JSON.stringify(process.argv.slice(2)));\nfs.writeFileSync(${JSON.stringify(ngrokPid)}, String(process.pid));\nfs.writeFileSync(${JSON.stringify(ngrokToken)}, String(process.env.NGROK_AUTHTOKEN || ''));\nconsole.log(JSON.stringify({lvl:'info',msg:'started tunnel',url:'https://mock-ngrok.ngrok-free.app'}));\nsetInterval(()=>{}, 1000);\n`);

    // 1) cloudflared present: fixed argv, parsed trycloudflare URL persisted as task reachability and used for callback base; cleanup kills child.
    process.env.DRIFT_TOOL_CLOUDFLARED_PATH = cloudGood;
    delete process.env.DRIFT_CLOUDFLARED_PATH;
    delete process.env.DRIFT_TOOL_NGROK_PATH;
    delete process.env.DRIFT_NGROK_PATH;
    delete process.env.NGROK_AUTHTOKEN;
    delete process.env.DRIFT_OAST_PUBLIC_URL;
    await t.api('PUT', '/api/settings', { oastPublicUrl: '', oastAutoTunnel: true });
    const task1 = await createTask('Cloudflared ready task');
    const row1 = await t.platform.tunnel.ensureForTask(t.platform.tasks.get(task1)!);
    assert.equal(row1.method, 'cloudflared');
    assert.equal(row1.status, 'ready');
    assert.equal(row1.publicUrl, 'https://mock-cloudflared.trycloudflare.com');
    assert.equal(row1.publicUrlConfigured, true);
    assert.equal(row1.failureReason, '');
    assert.deepEqual(JSON.parse(fs.readFileSync(cloudArgs, 'utf8')), ['tunnel', '--url', `http://localhost:${t.platform.config.port}`]);
    const cloudPidValue = Number(fs.readFileSync(cloudPid, 'utf8'));
    assert.ok(cloudPidValue > 0);
    process.kill(cloudPidValue, 0);
    const detail1 = await t.api('GET', `/api/tasks/${task1}`);
    assert.equal(detail1.reachability.method, 'cloudflared');
    assert.equal(detail1.reachability.status, 'ready');
    assert.equal(detail1.reachability.publicUrl, 'https://mock-cloudflared.trycloudflare.com');
    const summary1 = await t.api('GET', `/api/tasks/${task1}/oast`);
    assert.equal(summary1.summary.publicBaseUrl, 'https://mock-cloudflared.trycloudflare.com');
    assert.equal(summary1.summary.publicUrlConfigured, true);
    const token1 = await t.api('POST', `/api/tasks/${task1}/oast/tokens`, { vuln_class: 'ssrf', endpoint: '/x', method: 'GET', parameter: 'url' });
    assert.ok(token1.token.callbackUrl.startsWith('https://mock-cloudflared.trycloudflare.com/oast/callback/oast_'));
    const events1 = await t.api('GET', `/api/tasks/${task1}/events?limit=100`);
    assert.ok(events1.some((e: any) => e.type === 'tunnel_provisioned' && e.data.method === 'cloudflared'));
    assert.equal(events1.some((e: any) => e.type === 'capability_degraded'), false);
    await t.platform.tunnel.stop(task1);
    await waitForPidExit(cloudPidValue);
    assert.deepEqual(t.platform.tunnel.activeTaskIds(), []);

    // 2) cloudflared fails -> ngrok succeeds with NGROK_AUTHTOKEN; token passed only via env, never logs/argv; cleanup kills child.
    process.env.DRIFT_TOOL_CLOUDFLARED_PATH = cloudFail;
    process.env.DRIFT_TOOL_NGROK_PATH = ngrokGood;
    process.env.NGROK_AUTHTOKEN = 'secret-ngrok-token-123456';
    const task2 = await createTask('Ngrok fallback task');
    const row2 = await t.platform.tunnel.ensureForTask(t.platform.tasks.get(task2)!);
    assert.equal(row2.method, 'ngrok');
    assert.equal(row2.status, 'ready');
    assert.equal(row2.publicUrl, 'https://mock-ngrok.ngrok-free.app');
    assert.deepEqual(JSON.parse(fs.readFileSync(ngrokArgs, 'utf8')), ['http', String(t.platform.config.port), '--log', 'stdout', '--log-format', 'json']);
    assert.equal(fs.readFileSync(ngrokToken, 'utf8'), 'secret-ngrok-token-123456');
    assert.equal(fs.readFileSync(ngrokArgs, 'utf8').includes('secret-ngrok-token-123456'), false);
    const ngrokPidValue = Number(fs.readFileSync(ngrokPid, 'utf8'));
    process.kill(ngrokPidValue, 0);
    const events2 = await t.api('GET', `/api/tasks/${task2}/events?limit=100`);
    const audit2 = await t.api('GET', '/api/audit?limit=200');
    assert.equal(JSON.stringify(events2).includes('secret-ngrok-token-123456'), false, 'ngrok token never appears in task events/logs');
    assert.equal(JSON.stringify(audit2).includes('secret-ngrok-token-123456'), false, 'ngrok token never appears in audit log');
    assert.equal(JSON.stringify(await t.api('GET', `/api/tasks/${task2}/oast`)).includes('secret-ngrok-token-123456'), false);
    await t.platform.tunnel.stop(task2);
    await waitForPidExit(ngrokPidValue);

    // 3) cloudflared absent + no ngrok token + manual oastPublicUrl configured -> manual configured fallback, no degraded event.
    process.env.DRIFT_TOOL_CLOUDFLARED_PATH = path.join(dir, 'does-not-exist-cloudflared');
    delete process.env.DRIFT_TOOL_NGROK_PATH;
    delete process.env.NGROK_AUTHTOKEN;
    await t.api('PUT', '/api/settings', { oastPublicUrl: 'https://manual-oast.example.test/' });
    const task3 = await createTask('Manual configured task');
    const row3 = await t.platform.tunnel.ensureForTask(t.platform.tasks.get(task3)!);
    assert.equal(row3.method, 'manual');
    assert.equal(row3.status, 'configured');
    assert.equal(row3.publicUrl, 'https://manual-oast.example.test');
    assert.equal(row3.publicUrlConfigured, true);
    assert.match(row3.failureReason, /cloudflared unavailable/i);
    assert.match(row3.failureReason, /NGROK_AUTHTOKEN not set/i);
    const events3 = await t.api('GET', `/api/tasks/${task3}/events?limit=100`);
    assert.equal(events3.some((e: any) => e.type === 'capability_degraded'), false);
    const manualToken = await t.api('POST', `/api/tasks/${task3}/oast/tokens`, { vuln_class: 'ssrf' });
    assert.ok(manualToken.token.callbackUrl.startsWith('https://manual-oast.example.test/oast/callback/oast_'));
    const reach3 = await t.api('GET', `/api/tasks/${task3}/reachability`);
    assert.equal(reach3.method, 'manual');
    assert.equal(reach3.status, 'configured');
    process.env.DRIFT_OAST_PUBLIC_URL = 'https://env-manual.example.test';
    await t.api('PUT', '/api/settings', { oastPublicUrl: '' });
    const task3env = await createTask('Environment manual URL task');
    const row3env = await t.platform.tunnel.ensureForTask(t.platform.tasks.get(task3env)!);
    assert.equal(row3env.method, 'manual');
    assert.equal(row3env.status, 'configured');
    assert.equal(row3env.publicUrl, 'https://env-manual.example.test');
    assert.equal(row3env.publicUrlConfigured, true);
    delete process.env.DRIFT_OAST_PUBLIC_URL;
    await t.api('PUT', '/api/settings', { oastPublicUrl: 'https://manual-oast.example.test/' });
    const replayReport = await t.platform.reports.generate({ projectId: project.id, taskId: task3, formats: ['markdown', 'json'], actor: 'test' });
    const manualMd = t.platform.reports.read(replayReport.find((r) => r.format === 'markdown')!.id).content;
    assert.ok(manualMd.includes('Provisioning method: **manual**'));
    assert.ok(manualMd.includes('status: **configured**'));
    assert.ok(manualMd.includes('https://manual-oast.example.test'));
    assert.ok(manualMd.includes('Reachability was configured manually'));

    // 3b) auto-tunnel disabled by settings: no child is spawned; manual fallback/degraded reason explains the setting.
    const hangPidFile = path.join(dir, 'hang.pid');
    const cloudHang = writeExecutable(path.join(dir, 'bin', 'cloudflared-hang'), `#!${process.execPath}\nconst fs=require('fs');\nfs.writeFileSync(${JSON.stringify(hangPidFile)}, String(process.pid));\nsetInterval(()=>{}, 1000);\n`);
    fs.rmSync(cloudArgs, { force: true });
    await t.api('PUT', '/api/settings', { oastPublicUrl: '', oastAutoTunnel: false });
    process.env.DRIFT_TOOL_CLOUDFLARED_PATH = cloudGood;
    const task3b = await createTask('Auto tunnel disabled task');
    const row3b = await t.platform.tunnel.ensureForTask(t.platform.tasks.get(task3b)!);
    assert.equal(row3b.method, 'manual');
    assert.equal(row3b.status, 'degraded');
    assert.match(row3b.failureReason, /automatic tunnel provisioning disabled by settings/i);
    assert.equal(fs.existsSync(cloudArgs), false, 'disabled auto-tunnel must not spawn a tunnel child');
    await t.api('PUT', '/api/settings', { oastAutoTunnel: true });

    // 3c) ngrok token present but ngrok binary unavailable -> honest degraded reason; token not leaked.
    process.env.DRIFT_TOOL_CLOUDFLARED_PATH = path.join(dir, 'does-not-exist-cloudflared');
    process.env.DRIFT_TOOL_NGROK_PATH = path.join(dir, 'does-not-exist-ngrok');
    process.env.NGROK_AUTHTOKEN = 'secret-ngrok-token-987654';
    const task3c = await createTask('Ngrok binary missing task');
    const row3c = await t.platform.tunnel.ensureForTask(t.platform.tasks.get(task3c)!);
    assert.equal(row3c.status, 'degraded');
    assert.match(row3c.failureReason, /NGROK_AUTHTOKEN is set but ngrok binary is unavailable/i);
    assert.equal(row3c.failureReason.includes('secret-ngrok-token-987654'), false);
    const events3c = await t.api('GET', `/api/tasks/${task3c}/events?limit=100`);
    assert.equal(JSON.stringify(events3c).includes('secret-ngrok-token-987654'), false);
    delete process.env.NGROK_AUTHTOKEN;

    // 3d) cloudflared timeout kills child and falls back to configured manual URL with a clear failure reason.
    process.env.DRIFT_TOOL_CLOUDFLARED_PATH = cloudHang;
    process.env.DRIFT_TUNNEL_TIMEOUT_MS = '300';
    await t.api('PUT', '/api/settings', { oastPublicUrl: 'https://manual-timeout.example.test' });
    const task3d = await createTask('Tunnel timeout fallback task');
    const row3d = await t.platform.tunnel.ensureForTask(t.platform.tasks.get(task3d)!);
    assert.equal(row3d.method, 'manual');
    assert.equal(row3d.status, 'configured');
    assert.equal(row3d.publicUrl, 'https://manual-timeout.example.test');
    assert.match(row3d.failureReason, /cloudflared failed: cloudflared did not report a public URL within 300ms/i);
    const hangPid = Number(fs.readFileSync(hangPidFile, 'utf8'));
    await waitForPidExit(hangPid);
    delete process.env.DRIFT_TUNNEL_TIMEOUT_MS;
    delete process.env.DRIFT_TOOL_NGROK_PATH;
    process.env.DRIFT_TOOL_CLOUDFLARED_PATH = path.join(dir, 'does-not-exist-cloudflared');
    await t.api('PUT', '/api/settings', { oastPublicUrl: '' });

    // 4) Neither automatic method nor manual URL -> capability_degraded event + persisted metadata + warning in task status/API/report.
    await t.api('PUT', '/api/settings', { oastPublicUrl: '' });
    const busDegraded: any[] = [];
    const unsub = t.platform.bus.subscribe((ev) => { if (ev.type === 'capability.degraded') busDegraded.push(ev); });
    const task4 = await createTask('Degraded reachability task');
    const row4 = await t.platform.tunnel.ensureForTask(t.platform.tasks.get(task4)!);
    unsub();
    assert.equal(row4.method, 'manual');
    assert.equal(row4.status, 'degraded');
    assert.equal(row4.publicUrl, null);
    assert.equal(row4.publicUrlConfigured, false);
    assert.match(row4.failureReason, /cloudflared unavailable/i);
    assert.match(row4.failureReason, /NGROK_AUTHTOKEN not set/i);
    assert.match(row4.failureReason, /no manual oastPublicUrl/i);
    assert.ok(busDegraded.some((e) => e.data.taskId === task4 && e.data.capability === 'oast_public_reachability'));
    const events4 = await t.api('GET', `/api/tasks/${task4}/events?limit=100`);
    const degradedEv = events4.find((e: any) => e.type === 'capability_degraded');
    assert.ok(degradedEv, 'capability_degraded task event emitted');
    assert.equal(degradedEv.level, 'warn');
    assert.equal(degradedEv.data.capability, 'oast_public_reachability');
    assert.match(degradedEv.message, /may remain inconclusive without a public URL/i);
    assert.ok(Array.isArray(degradedEv.data.affectedClasses) && degradedEv.data.affectedClasses.includes('ssrf'));
    const detail4 = await t.api('GET', `/api/tasks/${task4}`);
    assert.equal(detail4.reachability.status, 'degraded');
    assert.equal(detail4.reachability.publicUrlConfigured, false);
    assert.match(detail4.reachability.failureReason, /cloudflared unavailable/i);
    const overview4 = await t.api('GET', `/api/tasks/${task4}/oast`);
    assert.match(overview4.summary.warning, /reachability is degraded/i);
    const degradedAlloc = await t.api('POST', `/api/tasks/${task4}/oast/tokens`, { vuln_class: 'ssrf' });
    assert.match(degradedAlloc.warning, /degraded/i);
    const reports = await t.platform.reports.generate({ projectId: project.id, taskId: task4, formats: ['markdown', 'html', 'json'], actor: 'test' });
    const md = t.platform.reports.read(reports.find((r) => r.format === 'markdown')!.id).content;
    const html = t.platform.reports.read(reports.find((r) => r.format === 'html')!.id).content;
    const jsonReport = JSON.parse(t.platform.reports.read(reports.find((r) => r.format === 'json')!.id).content);
    assert.match(md, /OAST reachability and blind-channel proof capability/);
    assert.match(md, /Provisioning method: \*\*manual\*\* · status: \*\*degraded\*\*/);
    assert.match(md, /Capability degraded/);
    assert.match(md, /may remain inconclusive without a public URL/);
    assert.match(md, /cloudflared unavailable/);
    assert.match(html, /OAST reachability and blind-channel proof capability/);
    assert.match(html, /Capability degraded/);
    assert.equal(jsonReport.reachability.method, 'manual');
    assert.equal(jsonReport.reachability.status, 'degraded');
    assert.equal(jsonReport.reachability.publicUrlConfigured, false);
    assert.match(jsonReport.reachability.failureReason, /NGROK_AUTHTOKEN not set/i);
    const projectReports = await t.platform.reports.generate({ projectId: project.id, formats: ['json'], actor: 'test' });
    const projectJson = JSON.parse(t.platform.reports.read(projectReports[0]!.id).content);
    assert.ok(Array.isArray(projectJson.tasksReachability));
    assert.ok(projectJson.tasksReachability.some((r: any) => r.taskId === task4 && r.status === 'degraded'));

    // 5) Local target records local reachability without degraded warning.
    const localTaskId = await createTask('Local target task', 'http://127.0.0.1:1');
    const localRow = await t.platform.tunnel.ensureForTask(t.platform.tasks.get(localTaskId)!);
    assert.equal(localRow.method, 'local');
    assert.equal(localRow.status, 'local');
    assert.equal(localRow.publicUrlConfigured, false);
    const localEvents = await t.api('GET', `/api/tasks/${localTaskId}/events?limit=100`);
    assert.equal(localEvents.some((e: any) => e.type === 'capability_degraded'), false);

    // 6) Orchestrator task start invokes provisioning and cleans up child when launch fails (budget-exhausted launch path).
    process.env.DRIFT_TOOL_CLOUDFLARED_PATH = cloudGood;
    delete process.env.NGROK_AUTHTOKEN;
    await t.api('PUT', '/api/settings', { oastAutoTunnel: true });
    await t.api('POST', '/api/providers', { name: 'Reachability mock provider', kind: 'openai-compatible', baseUrl: 'http://127.0.0.1:9/v1', apiKey: 'sk-reachability-test-key', defaultModel: 'mock-model', isDefault: true });
    const startTaskId = await createTask('Start provisioning integration task');
    t.platform.tasks.update(startTaskId, { startedAt: new Date(Date.now() - 60_000).toISOString(), timeoutSeconds: 1 });
    fs.rmSync(cloudPid, { force: true });
    await assert.rejects(t.platform.orchestrator.startTask(startTaskId, 'test'), /Failed to launch Pi agent|budget/i);
    assert.equal(fs.existsSync(cloudArgs), true, 'task start spawned cloudflared with fixed argv');
    const startPid = Number(fs.readFileSync(cloudPid, 'utf8'));
    await waitForPidExit(startPid);
    assert.deepEqual(t.platform.tunnel.activeTaskIds(), []);
    const startEvents = await t.api('GET', `/api/tasks/${startTaskId}/events?limit=100`);
    assert.ok(startEvents.some((e: any) => e.type === 'tunnel_provisioned' && e.data.method === 'cloudflared'));
    assert.ok(startEvents.some((e: any) => e.type === 'task_failed'));
    const startDetail = await t.api('GET', `/api/tasks/${startTaskId}`);
    assert.equal(startDetail.reachability.method, 'cloudflared');
    assert.equal(startDetail.reachability.status, 'ready');

    // 7) Application shutdown kills live tunnel children.
    const task5 = await createTask('Shutdown cleanup task');
    const row5 = await t.platform.tunnel.ensureForTask(t.platform.tasks.get(task5)!);
    assert.equal(row5.status, 'ready');
    const shutdownPid = Number(fs.readFileSync(cloudPid, 'utf8'));
    process.kill(shutdownPid, 0);
    await t.close();
    closed = true;
    await waitForPidExit(shutdownPid);
  } finally {
    restoreEnv();
    if (!closed) await t.close();
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('0.7.0 DNS responder falls back to alternate UDP port when configured port is unavailable and records an explicit warning', { timeout: 60000 }, async () => {
  const t = await startTestServer();
  const blocker = dgram.createSocket('udp4');
  try {
    await new Promise<void>((resolve, reject) => {
      blocker.once('error', reject);
      blocker.bind(0, '127.0.0.1', () => resolve());
    });
    const occupiedPort = (blocker.address() as { port: number }).port;
    await t.api('PUT', '/api/settings', { oastDnsPort: occupiedPort, oastDnsHost: '127.0.0.1', oastDnsResolveIp: '127.0.0.1' });
    const project = await t.api('POST', '/api/projects', { name: 'DNS port fallback' });
    const task = await t.api('POST', '/api/tasks', { projectId: project.id, title: 'Fallback port task', targets: ['http://127.0.0.1:1'], scope: [{ type: 'url', value: 'http://127.0.0.1:1' }], authorized: true, authorizationNote: 'Owned local DNS fallback lab', maxTurns: 5 });
    t.platform.tasks.update(task.id, { status: 'running', phase: 'testing', startedAt: nowIso() });
    const tok = randomToken(24);
    t.platform.tasks.setAgentAuth(task.id, hashToken(tok), 'assessment');
    const alloc = await agentTool(t, task.id, 'assessment', tok, 'drift_oast', { action: 'allocate_dns', vuln_class: 'ssrf' });
    assert.equal(alloc.ok, true, alloc.text);
    assert.equal(alloc.data.responder.running, true);
    assert.notEqual(alloc.data.responder.port, occupiedPort);
    assert.match(alloc.data.warning, new RegExp(`Requested DNS port ${occupiedPort} was unavailable.*alternate UDP port ${alloc.data.responder.port}`));
    const q = await sendDnsQuery(alloc.data.responder.port, alloc.data.token.fqdn, 1, 0x1250);
    assert.equal(q.parsed.rcode, 0);
    assert.equal(q.parsed.ipv4, '127.0.0.1');
    assert.equal(t.platform.oast.listDnsQueries(task.id, alloc.data.token.id).length, 1);
    const overview = await t.api('GET', `/api/tasks/${task.id}/oast`);
    assert.equal(overview.summary.dnsResponder.port, alloc.data.responder.port);
    assert.match(overview.summary.dnsResponder.warning, /Requested DNS port/);
    // IPv6 fixed answer (AAAA) and per-token query cap behavior (SERVFAIL, not logged).
    await t.api('PUT', '/api/settings', { oastDnsResolveIp: '::1', oastMaxInteractionsPerToken: 1 });
    const v6alloc = await t.api('POST', `/api/tasks/${task.id}/oast/dns/tokens`, { vuln_class: 'ssrf' });
    const v6query = buildDnsQuery(0x1251, v6alloc.token.fqdn, 28);
    const v6resp = await udpExchange(v6alloc.responder.port, v6query);
    const v6parsed = parseDnsResponse(v6resp, v6query.length);
    assert.equal(v6parsed.rcode, 0);
    assert.equal(v6parsed.ancount, 1);
    assert.deepEqual([...v6resp.subarray(v6resp.length - 16)], [...Buffer.alloc(15), 1], 'AAAA answer is configured ::1');
    const v6log = t.platform.oast.listDnsQueries(task.id, v6alloc.token.id);
    assert.equal(v6log.length, 1);
    assert.equal(v6log[0]!.resolvedIp, '::1');
    const overCap = await sendDnsQuery(alloc.data.responder.port, v6alloc.token.fqdn, 28, 0x1252);
    assert.equal(overCap.parsed.rcode, 2, 'query cap exceeded returns SERVFAIL');
    assert.equal(t.platform.oast.listDnsQueries(task.id, v6alloc.token.id).length, 1, 'cap-exceeded query is not logged');
    await t.api('PUT', '/api/settings', { oastDnsResolveIp: '127.0.0.1', oastMaxInteractionsPerToken: 50 });
  } finally {
    blocker.close();
    await t.close();
  }
});
