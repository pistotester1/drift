import { ApiClient, type CliOptions } from '../client.js';
import type { CoverageEntry, CoverageSummary, EvidenceManifest, TaskArtifact, TaskRun, ToolExecution } from '../../shared/types.js';
import { fmtDate, pc, printJson, statusColor, table, truncate } from '../render.js';

export async function tasksRuns(client: ApiClient, id: string, opts: CliOptions & { limit?: number }): Promise<void> {
  const runs = await client.get<TaskRun[]>(`/api/tasks/${encodeURIComponent(id)}/runs?limit=${opts.limit ?? 100}`);
  if (opts.json) { printJson(runs); return; }
  if (!runs.length) { process.stdout.write('No execution runs recorded for this task yet.\n'); return; }
  process.stdout.write(table(
    ['ID', 'Role', 'Agent', 'Status', 'Provider / model', 'Turns', 'Tokens in/out', 'Cost', 'Basis', 'Started', 'Error'],
    runs.map((r) => [
      r.id, r.role, truncate(r.specialistType ? `${r.agentName}:${r.specialistType}` : r.agentName, 26), statusColor(r.status),
      truncate(`${r.providerId ?? 'default'} / ${r.model || 'default'}`, 40), r.turns, `${r.tokensIn}/${r.tokensOut}`,
      r.cost.toFixed(4), r.costBasis, fmtDate(r.startedAt), r.error ? truncate(r.error, 40) : '',
    ]), { maxWidth: 44 },
  ) + '\n');
}

export async function tasksTools(client: ApiClient, id: string, opts: CliOptions & { limit?: number }): Promise<void> {
  const list = await client.get<ToolExecution[]>(`/api/tasks/${encodeURIComponent(id)}/tool-executions?limit=${opts.limit ?? 50}`);
  if (opts.json) { printJson(list); return; }
  if (!list.length) { process.stdout.write('No external tool executions recorded for this task.\n'); return; }
  process.stdout.write(table(
    ['ID', 'Tool', 'Action', 'Status', 'Exit', 'Duration', 'By', 'Artifact', 'Error'],
    list.map((e) => [e.id, e.toolName, e.action, statusColor(e.status), e.exitCode ?? '—', `${e.durationMs}ms`, truncate(`${e.createdByRole}/${e.agentName}`, 24), e.artifactId ?? '—', truncate(e.error, 34)]),
    { maxWidth: 44 },
  ) + '\n');
}

export async function tasksCoverage(client: ApiClient, id: string, opts: CliOptions & { record?: boolean; endpoint?: string; method?: string; vulnClass?: string; status?: string; identity?: string; result?: string; notes?: string; traffic?: string; artifacts?: string; asset?: string; parameter?: string; location?: string; identityFp?: string; authState?: string; roleName?: string; methodology?: string; verificationState?: string; waiverReason?: string; source?: string }): Promise<void> {
  if (opts.record) {
    if (!opts.endpoint) throw new Error('--endpoint is required with --record');
    const body: Record<string, unknown> = {
      endpoint: opts.endpoint, method: opts.method ?? 'GET', vulnClass: opts.vulnClass ?? 'general', status: opts.status ?? 'tested',
      identity: opts.identity ?? 'operator', result: opts.result ?? 'operator-recorded', notes: opts.notes ?? '',
      asset: opts.asset ?? '', parameter: opts.parameter ?? '', location: opts.location ?? '', identityFp: opts.identityFp ?? '', authState: opts.authState ?? 'anonymous', roleName: opts.roleName ?? '', methodology: opts.methodology ?? '', verificationState: opts.verificationState ?? 'unverified', waiverReason: opts.waiverReason ?? '', source: opts.source ?? 'cli',
      evidenceTrafficIds: opts.traffic ? opts.traffic.split(',').map((s) => s.trim()).filter(Boolean) : [],
      evidenceArtifactIds: opts.artifacts ? opts.artifacts.split(',').map((s) => s.trim()).filter(Boolean) : [],
    };
    const res = await client.post<{ entry: CoverageEntry; summary: CoverageSummary }>(`/api/tasks/${encodeURIComponent(id)}/coverage`, body);
    if (opts.json) { printJson(res); return; }
    process.stdout.write(`${pc.green('Coverage recorded')}: ${res.entry.id} [${res.entry.status}] ${res.entry.method} ${res.entry.endpoint} — ${res.entry.vulnClass}\n`);
    return;
  }
  const data = await client.get<{ summary: CoverageSummary; entries: CoverageEntry[] }>(`/api/tasks/${encodeURIComponent(id)}/coverage?limit=500`);
  if (opts.json) { printJson(data); return; }
  const s = data.summary;
  process.stdout.write(`\n${pc.bold('Coverage')} — ${s.total} cell(s), ${s.byEndpoint.length} endpoint/method pair(s), ${s.gaps.length} endpoint gap(s), ${s.parameterGaps?.length ?? 0} parameter gap(s)\n`);
  process.stdout.write(`  Status: ${Object.entries(s.byStatus).map(([k, v]) => `${k}=${v}`).join('  ') || '—'}  closed=${s.closedCells ?? 0} waived=${s.waivedCells ?? 0} open=${s.openCells ?? 0}\n`);
  process.stdout.write(`  Classes: ${Object.entries(s.byClass).map(([k, v]) => `${k}=${v}`).join('  ') || '—'}\n`);
  if (s.parameters?.total) process.stdout.write(`  Parameters: ${s.parameters.tested}/${s.parameters.total} tested${s.parameters.untested.length ? ` (untested: ${s.parameters.untested.slice(0, 12).join(', ')}${s.parameters.untested.length > 12 ? ', …' : ''})` : ''}\n`);
  if (s.byLocation && Object.keys(s.byLocation).length) process.stdout.write(`  Locations: ${Object.entries(s.byLocation).map(([k, v]) => `${k}=${v}`).join('  ')}\n`);
  if (s.byAuthState && Object.keys(s.byAuthState).length) process.stdout.write(`  Auth states: ${Object.entries(s.byAuthState).map(([k, v]) => `${k}=${v}`).join('  ')}\n`);
  if (s.byMethodology && Object.keys(s.byMethodology).length) process.stdout.write(`  Methodologies: ${Object.entries(s.byMethodology).map(([k, v]) => `${k}=${v}`).join('  ')}\n`);
  if (data.entries.length) {
    process.stdout.write('\n' + table(
      ['Endpoint', 'Method', 'Class', 'Identity', 'Auth', 'Param@location', 'Source', 'Status', 'Result', 'Evidence', 'Updated'],
      data.entries.map((e) => [truncate(e.endpoint, 36), e.method, e.vulnClass, truncate(e.identity, 16), truncate(`${e.authState ?? ''}${e.role ? '/' + e.role : ''}`, 16), truncate(e.parameter ? `${e.parameter}@${e.location || 'unspecified'}` : (e.location || '—'), 24), truncate(e.source || e.methodology || '—', 18), statusColor(e.status), truncate(e.result + (e.waiverReason ? ` [waiver]` : ''), 24), (e.evidenceTrafficIds.length + (e.evidenceArtifactIds?.length ?? 0)) ? String(e.evidenceTrafficIds.length + (e.evidenceArtifactIds?.length ?? 0)) : '—', fmtDate(e.updatedAt)]),
      { maxWidth: 42 },
    ) + '\n');
  }
  if (s.parameterGaps?.length) {
    process.stdout.write(`\n${pc.yellow('Parameter gaps')} (${s.parameterGaps.length}):\n`);
    for (const g of s.parameterGaps.slice(0, 20)) process.stdout.write(`  ${g.method} ${g.endpoint} ${g.parameter}@${g.location || 'unspecified'} — missing: ${g.missingClasses.join(', ')}${g.missingAuthStates.length ? ` (auth: ${g.missingAuthStates.join(', ')})` : ''}\n`);
  }
  if (s.gaps.length) {
    process.stdout.write(`\n${pc.yellow('Gaps')} (${s.gaps.length}):\n`);
    for (const g of s.gaps.slice(0, 20)) process.stdout.write(`  ${g.method} ${g.endpoint} — missing: ${g.missingClasses.join(', ')}\n`);
  }
  process.stdout.write('\n');
}

export async function tasksTraffic(client: ApiClient, id: string, opts: CliOptions & { limit?: number; search?: string; method?: string; status?: number }): Promise<void> {
  const qs = new URLSearchParams({ limit: String(opts.limit ?? 100) });
  if (opts.search) qs.set('search', opts.search);
  if (opts.method) qs.set('method', opts.method);
  if (opts.status !== undefined) qs.set('status', String(opts.status));
  const rows = await client.get<Array<Record<string, unknown>>>(`/api/tasks/${encodeURIComponent(id)}/traffic?${qs.toString()}`);
  if (opts.json) { printJson(rows); return; }
  if (!rows.length) { process.stdout.write('No HTTP traffic captured for this task.\n'); return; }
  process.stdout.write(table(
    ['ID', 'Role / agent', 'Method', 'URL', 'Status', 'ms', 'Run', 'Tool', 'Time'],
    rows.map((r) => [String(r.id), truncate(`${String(r.role ?? '')}${r.agentName ? '/' + String(r.agentName) : ''}`, 24), String(r.method ?? ''), truncate(String(r.url ?? ''), 64), String(r.status ?? '—'), String(r.durationMs ?? ''), truncate(String(r.runId ?? '—'), 18), truncate(String(r.toolName ?? '—'), 14), String(r.ts ?? '').slice(11, 19)]),
    { maxWidth: 60 },
  ) + '\n');
}

export async function tasksArtifacts(client: ApiClient, id: string, opts: CliOptions): Promise<void> {
  const rows = await client.get<TaskArtifact[]>(`/api/tasks/${encodeURIComponent(id)}/artifacts`);
  if (opts.json) { printJson(rows); return; }
  if (!rows.length) { process.stdout.write('No artifacts recorded for this task.\n'); return; }
  process.stdout.write(table(
    ['ID', 'Kind', 'Title', 'Type', 'Bytes', 'Role', 'Session', 'Run', 'Created'],
    rows.map((a) => [a.id, a.kind, truncate(a.title, 40), truncate(a.contentType, 22), a.size, a.role ?? '—', a.sessionId ?? '—', a.runId ?? '—', fmtDate(a.createdAt)]),
    { maxWidth: 40 },
  ) + '\n');
}

export async function evidenceList(client: ApiClient, taskId: string, opts: CliOptions): Promise<void> {
  const list = await client.get<EvidenceManifest[]>(`/api/tasks/${encodeURIComponent(taskId)}/evidence-manifests`);
  if (opts.json) { printJson(list); return; }
  if (!list.length) { process.stdout.write('No evidence manifests for this task. Create one with: drift evidence create ' + taskId + '\n'); return; }
  process.stdout.write(table(
    ['ID', 'Seq', 'Digest', 'Previous', 'Algorithm', 'By', 'Created'],
    list.map((m) => [m.id, m.seq, m.digest.slice(0, 20) + '…', m.previousDigest ? m.previousDigest.slice(0, 14) + '…' : '—', m.algorithm, m.createdBy, fmtDate(m.createdAt)]),
    { maxWidth: 44 },
  ) + '\n');
  process.stdout.write(pc.dim('\nVerify chain/live state: drift evidence verify <manifest-id> [--live]\n'));
}

export async function evidenceCreate(client: ApiClient, taskId: string, opts: CliOptions): Promise<void> {
  const m = await client.post<EvidenceManifest>(`/api/tasks/${encodeURIComponent(taskId)}/evidence-manifest`, {});
  if (opts.json) { printJson(m); return; }
  process.stdout.write(`${pc.green('Evidence manifest created')}: ${m.id} (seq ${m.seq})\n  digest:   ${m.digest}\n  previous: ${m.previousDigest ?? '—'}\n  signature: ${m.signature}\n`);
}

export async function evidenceVerify(client: ApiClient, manifestId: string, opts: CliOptions & { live?: boolean }): Promise<void> {
  const v = await client.get<{ ok: boolean; signatureValid: boolean; digestValid: boolean; chainValid: boolean; liveValid?: boolean; manifest: EvidenceManifest }>(`/api/evidence-manifests/${encodeURIComponent(manifestId)}/verify${opts.live ? '?live=1' : ''}`);
  if (opts.json) { printJson(v); if (!v.ok) process.exitCode = 1; return; }
  const mark = (b: boolean) => (b ? pc.green('✔') : pc.red('✘'));
  process.stdout.write(`\n${pc.bold('Evidence manifest verification')} ${v.manifest.id} (seq ${v.manifest.seq})\n`);
  process.stdout.write(`  ${mark(v.signatureValid)} signature   ${mark(v.digestValid)} digest   ${mark(v.chainValid)} hash chain${v.liveValid !== undefined ? `   ${mark(v.liveValid)} live evidence` : ''}\n`);
  process.stdout.write(`  digest: ${v.manifest.digest}\n`);
  process.stdout.write(`  ${v.ok ? pc.green('Verification passed') : pc.red('Verification FAILED')}\n\n`);
  if (!v.ok) process.exitCode = 1;
}

export async function evidenceShow(client: ApiClient, manifestId: string, opts: CliOptions): Promise<void> {
  const m = await client.get<EvidenceManifest>(`/api/evidence-manifests/${encodeURIComponent(manifestId)}`);
  if (opts.json) { printJson(m); return; }
  process.stdout.write(`\n${pc.bold('Evidence manifest')} ${m.id} (task ${m.taskId}, seq ${m.seq}, ${fmtDate(m.createdAt)})\n`);
  process.stdout.write(`  digest: ${m.digest}\n  previous: ${m.previousDigest ?? '—'}\n  signature: ${m.signature}\n  algorithm: ${m.algorithm}\n`);
  const payload = m.payload as { findings?: Array<{ id: string; title: string; evidence?: unknown[] }>; traffic?: unknown[]; artifacts?: unknown[] } | undefined;
  if (payload) {
    process.stdout.write(`  payload: ${payload.findings?.length ?? 0} finding(s), ${payload.traffic?.length ?? 0} traffic record(s), ${payload.artifacts?.length ?? 0} artifact(s)\n`);
    for (const f of (payload.findings ?? []).slice(0, 20)) process.stdout.write(`    - ${f.id} ${truncate(f.title, 80)} (${f.evidence?.length ?? 0} evidence)\n`);
  }
  process.stdout.write('\n');
}

export async function adaptersList(client: ApiClient, opts: CliOptions & { probe?: boolean }): Promise<void> {
  const data = await client.get<{ adapters: Array<Record<string, unknown>>; note: string }>(`/api/adapters${opts.probe ? '?probe=1' : ''}`);
  if (opts.json) { printJson(data); return; }
  process.stdout.write(table(
    ['Adapter', 'Available', 'Binary', 'Version', 'Proxied', 'Description'],
    data.adapters.map((a) => [String(a.name), a.available ? pc.green('yes') : pc.yellow('no'), String(a.binary ?? '—'), truncate(String(a.version ?? '—'), 28), a.proxies ? 'yes' : 'no', truncate(String(a.description ?? ''), 64)]),
    { maxWidth: 64 },
  ) + '\n');
  process.stdout.write(pc.dim('\n' + data.note + '\n'));
}

export async function adaptersRun(client: ApiClient, taskId: string, tool: string, opts: CliOptions & { args?: string }): Promise<void> {
  let args: Record<string, unknown> = {};
  if (opts.args) {
    try { args = JSON.parse(opts.args) as Record<string, unknown>; } catch { throw new Error('--args must be valid JSON'); }
  }
  const res = await client.post<{ ok: boolean; text: string; data?: unknown; error?: string | null }>(`/api/tasks/${encodeURIComponent(taskId)}/adapters/run`, { tool, args }, { timeoutMs: 10 * 60 * 1000 });
  if (opts.json) { printJson(res); if (!res.ok) process.exitCode = 1; return; }
  process.stdout.write((res.ok ? pc.green('Adapter completed') : pc.red('Adapter failed')) + `: ${tool}\n`);
  process.stdout.write(res.text + '\n');
  if (!res.ok) process.exitCode = 1;
}

export async function tasksToolRun(client: ApiClient, taskId: string, tool: string, opts: CliOptions & { args?: string }): Promise<void> {
  let args: Record<string, unknown> = {};
  if (opts.args) {
    try { args = JSON.parse(opts.args) as Record<string, unknown>; } catch { throw new Error('--args must be valid JSON'); }
  }
  const res = await client.post<{ ok: boolean; text: string; data?: unknown; error?: string }>(`/api/tasks/${encodeURIComponent(taskId)}/tool`, { tool, args }, { timeoutMs: 10 * 60 * 1000 });
  if (opts.json) { printJson(res); if (!res.ok) process.exitCode = 1; return; }
  process.stdout.write(res.text + '\n');
  if (!res.ok) process.exitCode = 1;
}

export async function tasksTestRun(client: ApiClient, taskId: string, opts: CliOptions & { action?: string; args?: string; url?: string; parameter?: string; method?: string }): Promise<void> {
  const action = opts.action || '';
  if (!action) throw new Error('--action is required (e.g. xss_scan, sqli_scan, xxe_scan, smuggling_probe, deserialization_probe, dom_xss_scan, mcp_trust_probe, csrf_probe, authz_matrix, diff, ssrf_probe, cors ...)');
  let extra: Record<string, unknown> = {};
  if (opts.args) {
    try { extra = JSON.parse(opts.args) as Record<string, unknown>; } catch { throw new Error('--args must be valid JSON'); }
  }
  const body: Record<string, unknown> = { ...extra, action };
  if (opts.url !== undefined) body.url = opts.url;
  if (opts.parameter !== undefined) body.parameter = opts.parameter;
  if (opts.method !== undefined) body.method = opts.method;
  const res = await client.post<{ ok: boolean; text: string; data?: unknown; error?: string }>(`/api/tasks/${encodeURIComponent(taskId)}/tests`, body, { timeoutMs: 10 * 60 * 1000 });
  if (opts.json) { printJson(res); if (!res.ok) process.exitCode = 1; return; }
  process.stdout.write(res.text + '\n');
  if (!res.ok) process.exitCode = 1;
}
