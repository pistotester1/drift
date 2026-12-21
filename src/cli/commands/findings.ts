import fs from 'node:fs';
import { ApiClient, type CliOptions } from '../client.js';
import type { Finding, FindingEvidence, Retest } from '../../shared/types.js';
import { confirm } from '../prompt.js';
import { fmtDate, pc, printJson, severityColor, statusColor, table, timeAgo, truncate, wrapText } from '../render.js';

export async function findingsList(client: ApiClient, opts: CliOptions & { project?: string; task?: string; verification?: string; status?: string; severity?: string; category?: string; retest?: string; search?: string; lifecycle?: string; includeCandidates?: boolean; limit?: number }): Promise<void> {
  const qs = new URLSearchParams();
  if (opts.project) qs.set('project_id', opts.project);
  if (opts.task) qs.set('task_id', opts.task);
  if (opts.verification) qs.set('verification', opts.verification);
  if (opts.status) qs.set('status', opts.status);
  if (opts.severity) qs.set('severity', opts.severity);
  if (opts.category) qs.set('category', opts.category);
  if (opts.retest) qs.set('retest_state', opts.retest);
  if (opts.search) qs.set('search', opts.search);
  if (opts.lifecycle) qs.set('lifecycle', opts.lifecycle);
  if (opts.includeCandidates) qs.set('include_candidates', '1');
  qs.set('limit', String(opts.limit ?? 200));
  const list = await client.get<Finding[]>(`/api/findings?${qs.toString()}`);
  if (opts.json) {
    printJson(list);
    return;
  }
  if (!list.length) {
    process.stdout.write('No findings match. Findings are created by assessment agents with captured evidence and then independently verified.\n');
    return;
  }
  process.stdout.write(
    table(
      ['ID', 'Severity', 'Verification', 'Confidence', 'Retest', 'Endpoint', 'Title'],
      list.map((f) => [f.id, severityColor(f.severity), statusColor(f.verificationStatus), f.confidence, f.retestState === 'none' ? pc.dim('—') : statusColor(f.retestState), truncate(`${f.method} ${f.endpoint}`, 38), f.title + (f.duplicateOf ? pc.yellow(' [dup]') : '') + ((f as any).lifecycle && (f as any).lifecycle !== 'promoted' ? pc.dim(` [${(f as any).lifecycle}]`) : '')]),
      { maxWidth: 50 },
    ) + '\n',
  );
  const counts: Record<string, number> = {};
  for (const f of list) counts[f.verificationStatus] = (counts[f.verificationStatus] ?? 0) + 1;
  if (opts.json) return;
  process.stdout.write(pc.dim(`\n${list.length} finding(s): ${Object.entries(counts).map(([k, v]) => `${k}=${v}`).join('  ')}${opts.includeCandidates || opts.lifecycle ? ' (internal view)' : ' (promoted only)'}\n`));
}

function evidencePreview(e: FindingEvidence, full: boolean): string {
  const lines: string[] = [];
  lines.push(`${pc.bold(e.kind.toUpperCase())} — ${e.title} ${pc.dim(e.id)}${e.trafficId ? pc.dim('  traffic ' + e.trafficId) : ''}${e.artifactId ? pc.dim('  artifact ' + e.artifactId) : ''}`);
  if (e.kind === 'screenshot' && e.artifactId) {
    lines.push(pc.dim(`  Screenshot stored as ${e.artifactId} (view in dashboard or: drift findings evidence ${e.findingId} ${e.id} --out shot.png)`));
    return lines.join('\n');
  }
  if (e.contentText) {
    const max = full ? 12000 : 1400;
    lines.push(wrapText(truncate(e.contentText, max), 108, '  '));
    if (!full && e.contentText.length > max) lines.push(pc.dim(`  … ${e.contentText.length - max} more chars (use --full or the dashboard Evidence viewer)`));
  }
  return lines.join('\n');
}

export async function findingsShow(client: ApiClient, id: string, opts: CliOptions & { full?: boolean }): Promise<void> {
  const f = await client.get<Finding>(`/api/findings/${encodeURIComponent(id)}`);
  if (opts.json) {
    printJson(f);
    return;
  }
  process.stdout.write(`\n${pc.bold(f.title)} ${pc.dim(f.id)}\n`);
  process.stdout.write(`  ${severityColor(f.severity)}  ${statusColor(f.verificationStatus)} verification  ${pc.dim('confidence')} ${f.confidence}  ${pc.dim('status')} ${f.status}  ${pc.dim('retest')} ${f.retestState === 'none' ? '—' : statusColor(f.retestState)}\n`);
  process.stdout.write(`  Project: ${f.projectName ?? ''} ${pc.dim(f.projectId)}   Task: ${f.taskTitle ?? ''} ${pc.dim(f.taskId)}\n`);
  process.stdout.write(`  Endpoint: ${pc.cyan(`${f.method} ${f.endpoint}`)}${f.parameter ? `  parameter: ${f.parameter}` : ''}\n`);
  process.stdout.write(`  Category: ${f.category}${f.cvssScore !== null ? `   CVSS: ${f.cvssScore}${f.cvssVector ? ` (${f.cvssVector})` : ''}` : ''}   Source: ${f.source}\n`);
  if ((f as any).lifecycle) process.stdout.write(`  Lifecycle: ${(f as any).lifecycle}${(f as any).cwe ? `   ${(f as any).cwe}` : ''}${(f as any).qualityGate ? `   quality gate: ${(f as any).qualityGate.decision} (${(f as any).qualityGate.score})` : ''}${(f as any).policyEligible === false ? `   policy-ineligible: ${(f as any).policyReason ?? ''}` : ''}\n`);
  if (f.duplicateOf) process.stdout.write(`  ${pc.yellow('Possible duplicate of')} ${f.duplicateOf}\n`);
  if (f.duplicateCandidates?.length) process.stdout.write(`  Similar findings: ${f.duplicateCandidates.map((d) => `${d.id} (${d.verificationStatus})`).join(', ')}\n`);
  process.stdout.write(`  Created: ${fmtDate(f.createdAt)}   Updated: ${fmtDate(f.updatedAt)}   Verified: ${fmtDate(f.verifiedAt)}\n`);
  process.stdout.write(`  Fingerprint: ${f.fingerprint}\n`);
  process.stdout.write(`\n  ${pc.bold('Description')}\n${wrapText(f.description, 108, '    ')}\n`);
  if (f.impact) process.stdout.write(`\n  ${pc.bold('Security impact')}\n${wrapText(f.impact, 108, '    ')}\n`);
  if (f.remediation) process.stdout.write(`\n  ${pc.bold('Remediation')}\n${wrapText(f.remediation, 108, '    ')}\n`);
  process.stdout.write(`\n  ${pc.bold('Reproduction steps')}\n` + f.reproductionSteps.map((s, i) => `    ${i + 1}. ${wrapText(s, 102, '       ').trimStart()}`).join('\n') + '\n');
  process.stdout.write(`\n  ${pc.bold(`Evidence (${f.evidence.length})`)}\n`);
  for (const e of f.evidence) process.stdout.write('  ' + evidencePreview(e, Boolean(opts.full)).replace(/\n/g, '\n  ') + '\n\n');
  const v = f.verifications?.[0];
  if (v) {
    process.stdout.write(`  ${pc.bold('Independent verification')}\n`);
    process.stdout.write(`    Verdict: ${statusColor(v.verdict)} (${v.kind}, round ${v.round}, ${v.confidence} confidence) — ${fmtDate(v.createdAt)}\n`);
    process.stdout.write(wrapText(v.reasoning, 102, '    ') + '\n');
    const ev = v.evidence as Record<string, unknown>;
    if (ev?.notes) process.stdout.write(`    Notes: ${String(ev.notes)}\n`);
    if (Array.isArray(ev?.traffic_ids) && ev.traffic_ids.length) process.stdout.write(`    Fresh traffic: ${ev.traffic_ids.join(', ')}\n`);
    if (Array.isArray(ev?.artifact_ids) && ev.artifact_ids.length) process.stdout.write(`    Fresh artifacts: ${ev.artifact_ids.join(', ')}\n`);
    process.stdout.write('\n');
  }
  if (f.retests?.length) {
    process.stdout.write(`  ${pc.bold('Retest history')}\n`);
    for (const r of f.retests) {
      process.stdout.write(`    Attempt ${r.attempt} ${pc.dim(r.id)} — ${r.verdict ? statusColor(r.verdict) : statusColor(r.status)} — task ${r.taskId}${r.taskStatus ? ` (${r.taskStatus})` : ''}\n`);
      if (r.summary) process.stdout.write(wrapText(`Summary: ${r.summary}`, 102, '      ') + '\n');
      if (r.reasoning) process.stdout.write(wrapText(`Reasoning: ${r.reasoning}`, 102, '      ') + '\n');
    }
    process.stdout.write('\n');
  }
  process.stdout.write(pc.dim(`  Retest: drift findings retest ${f.id}   Update: drift findings update ${f.id} --status triaged\n`));
  if (v?.verdict === 'confirmed' || v?.verdict === 'potential') process.stdout.write(pc.dim(`  Report: drift reports create --project ${f.projectId} --task ${f.taskId}\n`));
  process.stdout.write('\n');
}

export async function findingsRetest(client: ApiClient, id: string, opts: CliOptions & { notes?: string; noStart?: boolean; provider?: string; model?: string }): Promise<void> {
  const res = await client.post<{ task: import('../../shared/types.js').Task; retest: Retest }>(`/api/findings/${encodeURIComponent(id)}/retest`, {
    notes: opts.notes ?? '',
    start: !opts.noStart,
    providerId: opts.provider,
    model: opts.model,
  });
  if (opts.json) {
    printJson(res);
    return;
  }
  process.stdout.write(`${pc.green('Retest requested')}: ${res.retest.id} (attempt ${res.retest.attempt}) for finding ${res.retest.findingId}\n`);
  process.stdout.write(`  Task: ${res.task.id} — status: ${statusColor(res.task.status)}${res.task.error ? pc.red(' — ' + res.task.error) : ''}\n`);
  if (res.task.status === 'queued') process.stdout.write(`  Start it with: drift tasks start ${res.task.id}\n`);
  else if (res.task.status === 'running') process.stdout.write(`  Monitor it from the terminal: drift tasks watch ${res.task.id}\n  (or pause/resume/stop: drift tasks pause|resume|stop|watch ${res.task.id})\n`);
}

export async function findingsUpdate(client: ApiClient, id: string, opts: CliOptions & { status?: string; verification?: string; confidence?: string; severity?: string; duplicateOf?: string; note?: string; remediation?: string; impact?: string; description?: string }): Promise<void> {
  const body: Record<string, unknown> = {};
  if (opts.status !== undefined) body.status = opts.status;
  if (opts.verification !== undefined) body.verificationStatus = opts.verification;
  if (opts.confidence !== undefined) body.confidence = opts.confidence;
  if (opts.severity !== undefined) body.severity = opts.severity;
  if (opts.duplicateOf !== undefined) body.duplicateOf = opts.duplicateOf === 'none' ? null : opts.duplicateOf;
  if (opts.note !== undefined) body.note = opts.note;
  if (opts.remediation !== undefined) body.remediation = opts.remediation;
  if (opts.impact !== undefined) body.impact = opts.impact;
  if (opts.description !== undefined) body.description = opts.description;
  if (!Object.keys(body).length) {
    process.stderr.write('Nothing to update. Provide --status, --verification, --confidence, --severity, --duplicate-of, --description, --impact, or --remediation.\n');
    process.exitCode = 1;
    return;
  }
  const f = await client.patch<Finding>(`/api/findings/${encodeURIComponent(id)}`, body);
  if (opts.json) {
    printJson(f);
    return;
  }
  process.stdout.write(`${pc.green('Finding updated')}: ${f.id}\n  Verification: ${statusColor(f.verificationStatus)}   Status: ${f.status}   Severity: ${severityColor(f.severity)}   Confidence: ${f.confidence}${f.duplicateOf ? `   Duplicate of: ${f.duplicateOf}` : ''}\n`);
}

export async function findingsDelete(client: ApiClient, id: string, opts: CliOptions & { yes?: boolean }): Promise<void> {
  if (!opts.yes) {
    if (!process.stdin.isTTY) {
      process.stderr.write('Refusing to delete a finding without --yes in non-interactive mode.\n');
      process.exitCode = 1;
      return;
    }
    if (!(await confirm(`Delete finding ${id} and its evidence? This cannot be undone.`))) {
      process.stdout.write('Aborted.\n');
      return;
    }
  }
  await client.delete(`/api/findings/${encodeURIComponent(id)}`);
  if (opts.json) printJson({ ok: true });
  else process.stdout.write(`${pc.green('Finding deleted')}: ${id}\n`);
}

export async function findingsEvidence(client: ApiClient, findingId: string, evidenceId: string | undefined, opts: CliOptions & { out?: string }): Promise<void> {
  const f = await client.get<Finding>(`/api/findings/${encodeURIComponent(findingId)}`);
  if (!evidenceId) {
    if (opts.json) {
      printJson(f.evidence.map((e) => ({ id: e.id, kind: e.kind, title: e.title, contentType: e.contentType, trafficId: e.trafficId, artifactId: e.artifactId, sha256: e.sha256, size: e.size })));
      return;
    }
    process.stdout.write(table(['ID', 'Kind', 'Title', 'Traffic', 'Artifact', 'SHA256', 'Created'], f.evidence.map((e) => [e.id, e.kind, e.title, e.trafficId ?? '—', e.artifactId ?? '—', e.sha256.slice(0, 16) + '…', fmtDate(e.createdAt)])) + '\n');
    return;
  }
  const ev = f.evidence.find((e) => e.id === evidenceId || e.id.startsWith(evidenceId));
  if (!ev) {
    process.stderr.write(`Evidence ${evidenceId} not found on finding ${f.id}\n`);
    process.exitCode = 1;
    return;
  }
  const res = await client.request<Response>('GET', `/api/evidence/${encodeURIComponent(ev.id)}/content`, undefined, { raw: true });
  const buf = Buffer.from(await res.arrayBuffer());
  if (opts.out) {
    fs.writeFileSync(opts.out, buf);
    if (opts.json) printJson({ ok: true, file: opts.out, bytes: buf.length, evidenceId: ev.id });
    else process.stdout.write(`${pc.green('Saved evidence')} ${ev.id} → ${opts.out} (${buf.length} bytes)\n`);
  } else {
    process.stdout.write(buf.toString('utf8') + '\n');
  }
}

export { timeAgo, Finding };

export async function findingsIntegrity(client: ApiClient, id: string, opts: CliOptions): Promise<void> {
  const res = await client.get<{ findingId: string; ok: boolean; noEvidence: boolean; digest: string; checkedAt: string; items: Array<{ id: string; kind: string; title: string; ok: boolean; expectedSha256: string; actualSha256: string; detail: string }> }>(`/api/findings/${encodeURIComponent(id)}/evidence-integrity`);
  if (opts.json) {
    printJson(res);
    if (!res.ok) process.exitCode = 1;
    return;
  }
  process.stdout.write(`\n${res.ok ? pc.green('✔ Evidence integrity verified') : pc.red('✘ Evidence integrity check failed')} for ${res.findingId} — ${res.checkedAt}\n`);
  process.stdout.write(`  Digest: ${res.digest}\n\n`);
  for (const item of res.items) {
    process.stdout.write(`  ${item.ok ? pc.green('✔') : pc.red('✘')} [${item.kind}] ${item.title} ${pc.dim(item.id)}\n      ${pc.dim(item.detail)}\n`);
    if (!item.ok) process.stdout.write(`      ${pc.dim('expected')} ${item.expectedSha256}${item.actualSha256 ? `\n      ${pc.dim('actual  ')} ${item.actualSha256}` : ''}\n`);
  }
  if (!res.items.length) process.stdout.write('  No evidence items attached to this finding.\n');
  process.stdout.write('\n');
  if (!res.ok) process.exitCode = 1;
}
