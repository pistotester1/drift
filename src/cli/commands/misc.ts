import fs from 'node:fs';
import path from 'node:path';
import { ApiClient, type CliOptions } from '../client.js';
import type { Approval, AuditEntry, Report, Retest } from '../../shared/types.js';
import { confirm } from '../prompt.js';
import { fmtDate, pc, printJson, statusColor, table, truncate } from '../render.js';
import { tasksAction } from './tasks.js';

// ---------------- Approvals ----------------

export async function approvalsList(client: ApiClient, opts: CliOptions & { status?: string; task?: string; all?: boolean }): Promise<void> {
  const qs = new URLSearchParams();
  if (opts.status) qs.set('status', opts.status);
  if (opts.task) qs.set('task_id', opts.task);
  let list = await client.get<Approval[]>(`/api/approvals?${qs.toString()}`);
  if (!opts.all && !opts.status) list = list.filter((a) => a.status === 'pending');
  if (opts.json) {
    printJson(list);
    return;
  }
  if (!list.length) {
    process.stdout.write(opts.all || opts.status ? 'No approvals found.\n' : 'No pending approvals. (Use --all to include decided approvals.)\n');
    return;
  }
  process.stdout.write(
    table(
      ['ID', 'Status', 'Task', 'Action', 'Reason', 'Created'],
      list.map((a) => [a.id, statusColor(a.status), a.taskId, truncate(a.action, 48), truncate(a.reason, 56), fmtDate(a.createdAt)]),
      { maxWidth: 46 },
    ) + '\n',
  );
  if (list.some((a) => a.status === 'pending')) {
    process.stdout.write(pc.dim('\nApprove: proofhound approvals approve <id> [--note "..."]   Deny: proofhound approvals deny <id> [--note "..."]\n'));
  }
}

export async function approvalsDecide(client: ApiClient, id: string, decision: 'approve' | 'deny', opts: CliOptions & { note?: string }): Promise<void> {
  const a = await client.post<Approval>(`/api/approvals/${encodeURIComponent(id)}/${decision}`, { note: opts.note ?? '' });
  if (opts.json) {
    printJson(a);
    return;
  }
  process.stdout.write(`${decision === 'approve' ? pc.green('Approved') : pc.red('Denied')} ${a.id}: ${a.action}${a.decisionNote ? pc.dim(' — ' + a.decisionNote) : ''}\n`);
  process.stdout.write(pc.dim(`The agent will continue automatically. Watch: proofhound tasks watch ${a.taskId}\n`));
}

// ---------------- Retests ----------------

export async function retestsList(client: ApiClient, opts: CliOptions & { finding?: string; limit?: number }): Promise<void> {
  const qs = new URLSearchParams();
  if (opts.finding) qs.set('finding_id', opts.finding);
  qs.set('limit', String(opts.limit ?? 100));
  const list = await client.get<Retest[]>(`/api/retests?${qs.toString()}`);
  if (opts.json) {
    printJson(list);
    return;
  }
  if (!list.length) {
    process.stdout.write('No retests. Request one with: proofhound findings retest <finding-id>\n');
    return;
  }
  process.stdout.write(
    table(
      ['ID', 'Finding', 'Attempt', 'Verdict', 'Record', 'Task', 'Task status', 'Summary', 'Created'],
      list.map((r) => [r.id, r.findingId, r.attempt, r.verdict ? statusColor(r.verdict) : pc.dim('—'), statusColor(r.status), r.taskId, r.taskStatus ? statusColor(r.taskStatus) : '—', truncate(r.summary || r.notes || '—', 44), fmtDate(r.createdAt)]),
      { maxWidth: 44 },
    ) + '\n',
  );
}

export async function retestsShow(client: ApiClient, id: string, opts: CliOptions): Promise<void> {
  const r = await client.get<Retest>(`/api/retests/${encodeURIComponent(id)}`);
  const finding = await client.get<import('../../shared/types.js').Finding>(`/api/findings/${encodeURIComponent(r.findingId)}`);
  if (opts.json) {
    printJson({ ...r, finding });
    return;
  }
  process.stdout.write(`\n${pc.bold('Retest ' + r.id)} — attempt ${r.attempt} for finding ${r.findingId}: ${finding.title}\n`);
  process.stdout.write(`  Record status: ${statusColor(r.status)}   Verdict: ${r.verdict ? statusColor(r.verdict) : pc.dim('pending')}\n`);
  process.stdout.write(`  Task: ${r.taskId} — ${r.taskStatus ? statusColor(r.taskStatus) : '—'}${r.taskProgress !== undefined ? ` (${r.taskProgress}%)` : ''}\n`);
  process.stdout.write(`  Requested: ${r.requestedBy} at ${fmtDate(r.createdAt)}   Started: ${fmtDate(r.startedAt)}   Ended: ${fmtDate(r.endedAt)}\n`);
  if (r.notes) process.stdout.write(`  Notes: ${r.notes}\n`);
  if (r.summary) process.stdout.write(`\n  ${pc.bold('Summary')}\n    ${r.summary}\n`);
  if (r.reasoning) process.stdout.write(`\n  ${pc.bold('Reasoning')}\n    ${r.reasoning}\n`);
  const ev = r.evidence as Record<string, unknown>;
  if (Array.isArray(ev?.traffic_ids) && ev.traffic_ids.length) process.stdout.write(`  Fresh retest traffic: ${ev.traffic_ids.join(', ')}\n`);
  if (Array.isArray(ev?.artifact_ids) && ev.artifact_ids.length) process.stdout.write(`  Fresh retest artifacts: ${ev.artifact_ids.join(', ')}\n`);
  if (ev?.notes) process.stdout.write(`  Retest evidence notes: ${String(ev.notes)}\n`);
  if (r.comparison) {
    const c = r.comparison as { original?: Record<string, unknown>; retest?: Record<string, unknown> };
    process.stdout.write(`\n  ${pc.bold('Comparison')}\n    Original: ${JSON.stringify({ verificationStatus: c.original?.verificationStatus, severity: c.original?.severity, verifiedAt: c.original?.verifiedAt })}\n    Retest:   ${JSON.stringify({ verdict: c.retest?.verdict, testedAt: c.retest?.testedAt })}\n`);
  }
  if (r.error) process.stdout.write(pc.red(`  Error: ${r.error}\n`));
  process.stdout.write(pc.dim(`\n  Control retest task: proofhound tasks pause|resume|stop|cancel|show ${r.taskId}\n\n`));
}

export async function retestsAction(client: ApiClient, id: string, action: 'pause' | 'resume' | 'stop' | 'cancel', opts: CliOptions): Promise<void> {
  const r = await client.get<Retest>(`/api/retests/${encodeURIComponent(id)}`);
  await tasksAction(client, r.taskId, action, opts);
}

// ---------------- Reports ----------------

export async function reportsList(client: ApiClient, opts: CliOptions & { project?: string; task?: string; limit?: number }): Promise<void> {
  const qs = new URLSearchParams();
  if (opts.project) qs.set('project_id', opts.project);
  if (opts.task) qs.set('task_id', opts.task);
  if (opts.limit) qs.set('limit', String(opts.limit));
  const list = await client.get<Report[]>(`/api/reports?${qs.toString()}`);
  if (opts.json) {
    printJson(list);
    return;
  }
  if (!list.length) {
    process.stdout.write('No reports yet. Generate one with: proofhound reports create --project <id> --format all\n');
    return;
  }
  process.stdout.write(
    table(
      ['ID', 'Format', 'Title', 'Project', 'Task', 'Findings', 'Created'],
      list.map((r) => [r.id, r.format, truncate(r.title, 48), r.projectName ?? r.projectId, r.taskId ?? '—', r.findingCount, fmtDate(r.createdAt)]),
      { maxWidth: 46 },
    ) + '\n',
  );
}

export async function reportsCreate(client: ApiClient, opts: CliOptions & { project?: string; task?: string; title?: string; format?: string }): Promise<void> {
  if (!opts.project && !opts.task) {
    process.stderr.write('Specify --project <id> or --task <id> (or both).\n');
    process.exitCode = 1;
    return;
  }
  let projectId = opts.project;
  if (!projectId && opts.task) {
    const t = await client.get<import('../../shared/types.js').Task>(`/api/tasks/${encodeURIComponent(opts.task)}`);
    projectId = t.projectId;
  }
  const generated = await client.post<Report[]>('/api/reports', { projectId, taskId: opts.task, title: opts.title, formats: opts.format ?? 'all' });
  if (opts.json) {
    printJson(generated);
    return;
  }
  process.stdout.write(`${pc.green(`Generated ${generated.length} report(s)`)}${opts.task ? ` for task ${opts.task}` : ''}:\n`);
  for (const r of generated) {
    process.stdout.write(`  ${pc.cyan(r.id)}  ${r.format.padEnd(8)} ${r.findingCount} finding(s)  ${pc.dim('sha256 ' + r.sha256.slice(0, 16) + '…')}\n    Download: proofhound reports download ${r.id}\n`);
  }
}

export async function reportsDownload(client: ApiClient, id: string, opts: CliOptions & { out?: string }): Promise<void> {
  const report = await client.get<Report>(`/api/reports/${encodeURIComponent(id)}`);
  const res = await client.request<Response>('GET', `/api/reports/${encodeURIComponent(report.id)}/content`, undefined, { raw: true });
  const buf = Buffer.from(await res.arrayBuffer());
  const ext = report.format === 'markdown' ? 'md' : report.format;
  const out = opts.out || path.resolve(process.cwd(), `${report.id}.${ext}`);
  fs.mkdirSync(path.dirname(out), { recursive: true });
  fs.writeFileSync(out, buf);
  if (opts.json) printJson({ ok: true, file: out, format: report.format, bytes: buf.length, reportId: report.id });
  else process.stdout.write(`${pc.green('Report saved')}: ${out} (${buf.length} bytes, ${report.format})\n`);
}

export async function reportsShow(client: ApiClient, id: string, opts: CliOptions): Promise<void> {
  const report = await client.get<Report>(`/api/reports/${encodeURIComponent(id)}`);
  const res = await client.request<Response>('GET', `/api/reports/${encodeURIComponent(report.id)}/content?inline=1`, undefined, { raw: true });
  const text = await res.text();
  if (opts.json) {
    printJson({ ...report, content: text });
    return;
  }
  process.stdout.write(`\n${pc.bold(report.title)} ${pc.dim(report.id)} (${report.format}, ${report.findingCount} finding(s), ${fmtDate(report.createdAt)})\n\n`);
  if (report.format === 'html') {
    process.stdout.write(pc.dim('HTML report — download it to view in a browser: proofhound reports download ' + report.id + '\n'));
    process.stdout.write(truncate(text.replace(/<[^>]+>/g, ' ').replace(/\s+/g, ' '), 3000) + '\n');
  } else {
    process.stdout.write(truncate(text, 12000) + (text.length > 12000 ? pc.dim('\n… output truncated; use "reports download" for the full file') : '') + '\n');
  }
}

export async function reportsDelete(client: ApiClient, id: string, opts: CliOptions & { yes?: boolean }): Promise<void> {
  if (!opts.yes) {
    if (!process.stdin.isTTY) {
      process.stderr.write('Refusing to delete a report without --yes in non-interactive mode.\n');
      process.exitCode = 1;
      return;
    }
    if (!(await confirm(`Delete report ${id}?`))) {
      process.stdout.write('Aborted.\n');
      return;
    }
  }
  await client.delete(`/api/reports/${encodeURIComponent(id)}`);
  if (opts.json) printJson({ ok: true });
  else process.stdout.write(`${pc.green('Report deleted')}: ${id}\n`);
}

// ---------------- Audit ----------------

export async function auditList(client: ApiClient, opts: CliOptions & { limit?: number; project?: string }): Promise<void> {
  const qs = new URLSearchParams({ limit: String(opts.limit ?? 100) });
  if (opts.project) qs.set('project_id', opts.project);
  const rows = await client.get<AuditEntry[]>(`/api/audit?${qs.toString()}`);
  if (opts.json) {
    printJson(rows);
    return;
  }
  if (!rows.length) {
    process.stdout.write('No audit entries yet.\n');
    return;
  }
  process.stdout.write(
    table(
      ['Time', 'Actor', 'Action', 'Entity', 'ID', 'Detail'],
      rows.map((r) => [fmtDate(r.ts), r.actor, r.action, r.entityType, r.entityId, truncate(r.detail ? JSON.stringify(r.detail) : '—', 60)]),
      { maxWidth: 62 },
    ) + '\n',
  );
}

export { statusColor };
