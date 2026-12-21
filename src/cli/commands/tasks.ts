import fs from 'node:fs';
import { ApiClient, type CliOptions } from '../client.js';
import type { Approval, Finding, Project, Task, TaskEvent } from '../../shared/types.js';
import { confirm, promptLine } from '../prompt.js';
import { fmtDate, pc, printJson, progressBar, statusColor, table, timeAgo, truncate, wrapText } from '../render.js';

interface TaskDetail extends Task {
  checkpoints?: Array<{ id: number; kind: string; state: Record<string, unknown>; createdAt: string }>;
  artifacts?: Array<{ id: string; kind: string; title: string; size: number; contentType: string; createdAt: string }>;
  trafficCount?: number;
}

const TERMINAL = ['completed', 'failed', 'canceled', 'stopped'];

function eventColor(level: string): (s: string) => string {
  switch (level) {
    case 'success':
      return pc.green;
    case 'warn':
      return pc.yellow;
    case 'error':
      return pc.red;
    case 'debug':
      return pc.dim;
    default:
      return pc.white;
  }
}

function eventIcon(level: string): string {
  switch (level) {
    case 'success':
      return '✔';
    case 'warn':
      return '!';
    case 'error':
      return '✘';
    case 'debug':
      return '·';
    default:
      return '•';
  }
}

export function formatEventLine(ev: TaskEvent, showTaskId = false): string {
  const ts = ev.ts.slice(11, 19);
  const c = eventColor(ev.level);
  const src = ev.source.padEnd(10).slice(0, 10);
  const msgLines = String(ev.message ?? '').split(/\r?\n/);
  const head = `${pc.dim(ts)} ${c(eventIcon(ev.level))} ${pc.dim(src)} ${c(truncate(msgLines[0] ?? '', 220))}`;
  if (ev.type === 'tool_call' || ev.type === 'tool_result' || ev.type === 'agent_note') return head;
  if (msgLines.length > 1) return head + '\n' + msgLines.slice(1).map((l) => `            ${l}`).join('\n');
  return head;
}

export async function tasksList(client: ApiClient, opts: CliOptions & { project?: string; status?: string; kind?: string; search?: string; limit?: number }): Promise<void> {
  const qs = new URLSearchParams();
  if (opts.project) qs.set('project_id', opts.project);
  if (opts.status) qs.set('status', opts.status);
  if (opts.kind) qs.set('kind', opts.kind);
  if (opts.search) qs.set('search', opts.search);
  qs.set('limit', String(opts.limit ?? 100));
  const list = await client.get<Task[]>(`/api/tasks?${qs.toString()}`);
  if (opts.json) {
    printJson(list);
    return;
  }
  if (!list.length) {
    process.stdout.write('No tasks found. Create one with: drift tasks create --project <id> --title "..." --target https://... --authorized --authorization-note "..."\n');
    return;
  }
  process.stdout.write(
    table(
      ['ID', 'Title', 'Kind', 'Status', 'Phase', 'Prog', 'Findings', 'Turns', 'Updated'],
      list.map((t) => [
        t.id,
        t.title,
        t.kind,
        statusColor(t.status) + (t.pendingApprovals ? pc.magenta(' ⚑') : ''),
        t.phase,
        `${t.progress}%`,
        `${t.confirmedCount ?? 0}/${t.findingsCount ?? 0}`,
        t.turns,
        timeAgo(t.updatedAt),
      ]),
      { maxWidth: 44 },
    ) + '\n',
  );
  const pending = list.filter((t) => t.status === 'waiting_approval');
  if (pending.length) process.stdout.write(pc.magenta(`\n⚑ ${pending.length} task(s) waiting for operator approval. Use: drift approvals list\n`));
}

export async function tasksCreate(client: ApiClient, opts: CliOptions & { project?: string; title?: string; target?: string[]; goal?: string; instructions?: string; instructionsFile?: string; profile?: string; authorized?: boolean; authorizationNote?: string; allowStateChanges?: boolean; provider?: string; model?: string; verifierProvider?: string; verifierModel?: string; thinking?: string; maxTurns?: number; timeout?: number; autonomy?: string; policyId?: string; conversationId?: string; start?: boolean }): Promise<void> {
  const interactive = Boolean(process.stdin.isTTY) && !opts.json;
  let projectId = opts.project;
  if (!projectId && interactive) {
    const projects = await client.get<Project[]>('/api/projects');
    if (projects.length) {
      process.stdout.write('Projects:\n' + projects.map((p, i) => `  ${i + 1}. ${p.name} ${pc.dim('(' + p.id + ')')}`).join('\n') + '\n');
      const answer = await promptLine('Project id or number: ');
      const idx = Number(answer);
      projectId = Number.isInteger(idx) && idx >= 1 && idx <= projects.length ? projects[idx - 1].id : answer;
    }
  }
  if (!projectId) {
    process.stderr.write('--project <id> is required. List projects with: drift projects list\n');
    process.exitCode = 1;
    return;
  }
  let title = opts.title;
  if (!title && interactive) title = await promptLine('Task title: ');
  if (!title) {
    process.stderr.write('--title is required.\n');
    process.exitCode = 1;
    return;
  }
  const targets = [...(opts.target ?? [])].map((t) => t.trim()).filter(Boolean);
  if (!targets.length && interactive) {
    process.stdout.write('Enter scope targets, one per line (URL, domain, "domain example.com subdomains", IP, CIDR). Empty line to finish:\n');
    while (true) {
      const line = await promptLine('> ');
      if (!line) break;
      targets.push(line);
    }
  }
  if (!targets.length) {
    process.stderr.write('At least one --target is required (e.g. --target https://127.0.0.1:3000 or --target "domain example.com subdomains").\n');
    process.exitCode = 1;
    return;
  }
  let authorized = opts.authorized === true;
  let authNote = opts.authorizationNote;
  if (interactive && (!authorized || !authNote)) {
    process.stdout.write(pc.yellow('\nAuthorization attestation\n') + 'Only test systems you own or are explicitly authorized to test. Scope is enforced server-side, but authorization is your responsibility.\n');
    if (!authNote) authNote = await promptLine('Authorization note (e.g. "Owned lab", "Bug bounty program scope #123"): ');
    if (!authorized) authorized = await confirm('I confirm I am authorized to test the targets above');
  }
  if (!authorized || !authNote) {
    process.stderr.write('Explicit authorization is required: pass --authorized and --authorization-note "..." (only if you are genuinely permitted to test the targets).\n');
    process.exitCode = 1;
    return;
  }
  let instructions = opts.instructions ?? '';
  if (opts.instructionsFile) instructions = fs.readFileSync(opts.instructionsFile, 'utf8');
  const body: Record<string, unknown> = {
    projectId,
    title,
    goal: opts.goal ?? '',
    targets,
    instructions,
    profile: opts.profile ?? undefined,
    authorized: true,
    authorizationNote: authNote,
    allowStateChanges: Boolean(opts.allowStateChanges),
    providerId: opts.provider,
    model: opts.model,
    verifierProviderId: opts.verifierProvider,
    verifierModel: opts.verifierModel,
    thinking: opts.thinking,
    maxTurns: opts.maxTurns,
    timeoutSeconds: opts.timeout,
    start: false,
  };
  let task = await client.post<Task>('/api/tasks', body);
  if (opts.start) {
    task = await client.post<Task>(`/api/tasks/${task.id}/start`, {});
  }
  if (opts.json) {
    printJson(task);
    return;
  }
  process.stdout.write(`${pc.green('Task created')}: ${task.id} — ${task.title}\n`);
  process.stdout.write(`  Status:   ${statusColor(task.status)}${task.status === 'running' ? ' (agent is starting; follow with: drift tasks watch ' + task.id + ')' : ''}\n`);
  process.stdout.write(`  Project:  ${task.projectId}\n  Scope:    ${task.scope.map((s) => `${s.type} ${s.value}${s.allowSubdomains ? ' (subdomains)' : ''}`).join('; ')}\n  Profile:  ${task.profile}\n  Policy:   ${task.allowDestructive ? 'state-changing requests pre-approved' : 'state-changing requests need operator approval'}\n`);
  if (!opts.start) process.stdout.write(`\nStart it with: ${pc.bold(`drift tasks start ${task.id}`)}\n`);
  else process.stdout.write(`\nWatch it with: ${pc.bold(`drift tasks watch ${task.id}`)}\n`);
}

export async function tasksShow(client: ApiClient, id: string, opts: CliOptions): Promise<void> {
  const task = await client.get<TaskDetail>(`/api/tasks/${encodeURIComponent(id)}`);
  const approvals = await client.get<Approval[]>(`/api/approvals?task_id=${encodeURIComponent(task.id)}&limit=20`);
  if (opts.json) {
    printJson({ ...task, approvals });
    return;
  }
  process.stdout.write(`\n${pc.bold(task.title)} ${pc.dim(task.id)}\n`);
  process.stdout.write(`  Status     ${statusColor(task.status)}${task.kind === 'retest' ? pc.magenta('  (retest)') : ''}\n`);
  process.stdout.write(`  Phase      ${task.phase} — ${progressBar(task.progress)}  ${task.progressNote || ''}\n`);
  process.stdout.write(`  Project    ${task.projectName ?? ''} ${pc.dim(task.projectId)}\n`);
  process.stdout.write(`  Target     ${task.target}\n`);
  process.stdout.write(`  Profile    ${task.profile}   Authorization: ${task.authorized ? pc.green('attested') : pc.red('missing')} — ${task.authorizationNote}\n`);
  process.stdout.write(`  Policy     ${task.allowDestructive ? 'state changes pre-approved' : 'state changes require approval'}${task.policyId ? `   Program policy: ${task.policyId}` : ''}   Autonomy: ${task.autonomy ?? 'guided'}   Budget: ${task.maxTurns} turns / ${task.timeoutSeconds}s\n`);
  process.stdout.write(`  Agent      ${task.currentAgent || '—'}   Model: ${task.model || '—'}   Turns: ${task.turns}   Tokens: ${task.tokensIn} in / ${task.tokensOut} out\n`);
  process.stdout.write(`  Findings   ${task.confirmedCount ?? 0} promoted / ${task.findingsCount ?? 0} reportable   Candidates queue: ${task.candidatesCount ?? 0}   Traffic: ${task.trafficCount ?? 0}   Artifacts: ${task.artifacts?.length ?? 0}\n`);
  process.stdout.write(`  Created    ${fmtDate(task.createdAt)}   Started: ${fmtDate(task.startedAt)}   Updated: ${fmtDate(task.updatedAt)}   Ended: ${fmtDate(task.endedAt)}\n`);
  if (task.sessionFile) process.stdout.write(`  Session    ${task.sessionFile}\n`);
  if (task.restartOf) process.stdout.write(`  Restart of ${task.restartOf}\n`);
  if (task.findingId) process.stdout.write(`  Finding    ${task.findingId}   Retest: ${task.retestId ?? '—'}\n`);
  if (task.error) process.stdout.write(pc.red(`  Error      ${task.error}\n`));
  if (task.pauseReason) process.stdout.write(pc.yellow(`  Pause note ${task.pauseReason}\n`));
  if (task.finishSummary) process.stdout.write(`\n  ${pc.bold('Agent summary')}\n${wrapText(task.finishSummary, 110, '    ')}\n`);
  process.stdout.write(`\n  ${pc.bold('Scope')}\n` + task.scope.map((s) => `    - ${s.type} ${s.value}${s.allowSubdomains ? ' (subdomains allowed)' : ''}${s.ports ? ` (ports ${s.ports})` : ''}${s.notes ? ` — ${s.notes}` : ''}`).join('\n') + '\n');
  if (task.instructions) process.stdout.write(`\n  ${pc.bold('Instructions')}\n${wrapText(task.instructions, 110, '    ')}\n`);
  const pending = approvals.filter((a) => a.status === 'pending');
  if (pending.length) {
    process.stdout.write(`\n  ${pc.magenta(pc.bold('Pending approvals'))}\n`);
    for (const a of pending) process.stdout.write(`    ${a.id}  ${a.action}\n      Approve: drift approvals approve ${a.id}   Deny: drift approvals deny ${a.id}\n`);
  }
  if (task.checkpoints?.length) {
    process.stdout.write(`\n  ${pc.bold('Checkpoints')}\n` + task.checkpoints.slice(0, 8).map((c) => `    ${fmtDate(c.createdAt)}  ${c.kind}`).join('\n') + '\n');
  }
  process.stdout.write('\n');
}

export async function tasksAction(client: ApiClient, id: string, action: 'start' | 'pause' | 'resume' | 'stop' | 'cancel', opts: CliOptions & { reason?: string }): Promise<void> {
  const task = await client.post<Task>(`/api/tasks/${encodeURIComponent(id)}/${action}`, action === 'pause' && opts.reason ? { reason: opts.reason } : {});
  if (opts.json) {
    printJson(task);
    return;
  }
  const verbs: Record<string, string> = { start: 'started', pause: 'paused', resume: 'resumed', stop: 'stop requested (graceful)', cancel: 'canceled' };
  process.stdout.write(`${pc.green('Task ' + task.id)} ${verbs[action]} — status: ${statusColor(task.status)}${task.error ? pc.red(' — ' + task.error) : ''}\n`);
  if (action === 'stop') process.stdout.write(pc.dim('The agent will checkpoint and finish; use "cancel" to abort immediately. Watch with: drift tasks watch ' + task.id + '\n'));
  if (task.status === 'paused') process.stdout.write(`Resume with: drift tasks resume ${task.id}\n`);
}

export async function tasksRestart(client: ApiClient, id: string, opts: CliOptions & { noStart?: boolean }): Promise<void> {
  const task = await client.post<Task>(`/api/tasks/${encodeURIComponent(id)}/restart`, { start: !opts.noStart });
  if (opts.json) {
    printJson(task);
    return;
  }
  process.stdout.write(`${pc.green('Task restarted')} as ${task.id} — status: ${statusColor(task.status)}${task.restartOf ? pc.dim(' (restart of ' + task.restartOf + ')') : ''}\n`);
  if (task.error) process.stderr.write(pc.red(`Start failed: ${task.error}\n`));
  if (task.status === 'running') process.stdout.write(`Watch with: drift tasks watch ${task.id}\n`);
}

export async function tasksDelete(client: ApiClient, id: string, opts: CliOptions & { yes?: boolean }): Promise<void> {
  if (!opts.yes) {
    if (!process.stdin.isTTY) {
      process.stderr.write('Refusing to delete a task without --yes in non-interactive mode.\n');
      process.exitCode = 1;
      return;
    }
    const ok = await confirm(`Delete task ${id} and its findings/evidence? This cannot be undone.`);
    if (!ok) {
      process.stdout.write('Aborted.\n');
      return;
    }
  }
  await client.delete(`/api/tasks/${encodeURIComponent(id)}`);
  if (opts.json) printJson({ ok: true });
  else process.stdout.write(`${pc.green('Task deleted')}: ${id}\n`);
}

export async function tasksLogs(client: ApiClient, id: string, opts: CliOptions & { limit?: number; level?: string; types?: string; follow?: boolean }): Promise<void> {
  const task = await client.get<TaskDetail>(`/api/tasks/${encodeURIComponent(id)}`);
  const qs = new URLSearchParams({ limit: String(opts.limit ?? 100), order: 'desc' });
  if (opts.level) qs.set('level', opts.level);
  if (opts.types) qs.set('types', opts.types);
  const events = await client.get<TaskEvent[]>(`/api/tasks/${task.id}/events?${qs.toString()}`);
  const ordered = events.slice().reverse();
  if (opts.json && !opts.follow) {
    printJson(ordered);
    return;
  }
  if (opts.json) for (const e of ordered) process.stdout.write(JSON.stringify(e) + '\n');
  else for (const e of ordered) process.stdout.write(formatEventLine(e) + '\n');
  if (!opts.follow) return;
  const initialTerminal = TERMINAL.includes(task.status);
  if (initialTerminal) return;
  process.stdout.write(pc.dim(`--- following ${task.id} (Ctrl+C to stop watching) ---\n`));
  const controller = new AbortController();
  const onSig = () => controller.abort();
  process.on('SIGINT', onSig);
  process.on('SIGTERM', onSig);
  let lastStatus = task.status;
  try {
    for await (const { event, data } of client.sse(`/api/tasks/${task.id}/stream`, controller.signal)) {
      const d = data as Record<string, unknown>;
      if (event === 'task.event') {
        const ev = d.event as TaskEvent;
        if (opts.level && ev.level !== opts.level) continue;
        if (opts.types && !opts.types.split(',').includes(ev.type)) continue;
        if (opts.json) process.stdout.write(JSON.stringify(ev) + '\n');
        else process.stdout.write(formatEventLine(ev) + '\n');
      } else if (event === 'task.updated') {
        const t = d.task as Task;
        if (t && t.id === task.id) {
          if (t.status !== lastStatus) {
            if (!opts.json) process.stdout.write(pc.dim(`--- status: ${lastStatus} → ${t.status} ---\n`));
            lastStatus = t.status;
          }
          if (TERMINAL.includes(t.status)) {
            await new Promise((r) => setTimeout(r, 350));
            controller.abort();
            break;
          }
        }
      } else if (event === 'task.deleted') {
        break;
      }
    }
  } catch (err) {
    if ((err as Error).name !== 'AbortError') throw err;
  } finally {
    process.off('SIGINT', onSig);
    process.off('SIGTERM', onSig);
  }
}

export async function tasksWatch(client: ApiClient, id: string, opts: CliOptions & { raw?: boolean }): Promise<void> {
  const task = await client.get<TaskDetail>(`/api/tasks/${encodeURIComponent(id)}`);
  if (opts.json) {
    // JSON-lines mode: emit events and task status updates as single-line JSON.
    if (TERMINAL.includes(task.status)) {
      const events = await client.get<TaskEvent[]>(`/api/tasks/${task.id}/events?limit=50&order=asc`);
      for (const e of events) process.stdout.write(JSON.stringify({ kind: 'event', event: e }) + '\n');
      process.stdout.write(JSON.stringify({ kind: 'task', task }) + '\n');
      return;
    }
    process.stdout.write(JSON.stringify({ kind: 'task', task }) + '\n');
    const controller = new AbortController();
    const onSig = () => controller.abort();
    process.on('SIGINT', onSig);
    process.on('SIGTERM', onSig);
    try {
      for await (const { event, data } of client.sse(`/api/tasks/${task.id}/stream`, controller.signal)) {
        if (event === 'task.event') process.stdout.write(JSON.stringify({ kind: 'event', event: (data as Record<string, unknown>).event }) + '\n');
        else if (event === 'task.updated') {
          const t = (data as Record<string, unknown>).task as Task;
          if (t?.id === task.id) {
            process.stdout.write(JSON.stringify({ kind: 'task', task: t }) + '\n');
            if (TERMINAL.includes(t.status)) {
              await new Promise((r) => setTimeout(r, 350));
              controller.abort();
              break;
            }
          }
        } else if (event === 'approval.created' || event === 'approval.updated') process.stdout.write(JSON.stringify({ kind: event, data }) + '\n');
        else if (event === 'task.deleted') break;
      }
    } catch (err) {
      if ((err as Error).name !== 'AbortError') throw err;
    } finally {
      process.off('SIGINT', onSig);
      process.off('SIGTERM', onSig);
    }
    return;
  }
  const printHeader = (t: Task) => {
    process.stdout.write(`\n${pc.bold(t.title)} ${pc.dim(t.id)}\n${statusColor(t.status)} · ${t.phase} · ${progressBar(t.progress)}${t.progressNote ? pc.dim('  ' + truncate(t.progressNote, 80)) : ''}\n`);
  };
  printHeader(task);
  const initial = await client.get<TaskEvent[]>(`/api/tasks/${task.id}/events?limit=12&order=desc`);
  for (const e of initial.reverse()) process.stdout.write(formatEventLine(e) + '\n');
  if (TERMINAL.includes(task.status)) {
    process.stdout.write(pc.dim(`\nTask is ${task.status}. Use "drift tasks show ${task.id}" or "drift findings list --task ${task.id}".\n`));
    return;
  }
  process.stdout.write(pc.dim(`--- live (Ctrl+C to stop watching; the task keeps running) ---\n`));
  const controller = new AbortController();
  const onSig = () => controller.abort();
  process.on('SIGINT', onSig);
  process.on('SIGTERM', onSig);
  let lastStatus = task.status;
  let lastProgress = task.progress;
  let sawActivity = false;
  try {
    for await (const { event, data } of client.sse(`/api/tasks/${task.id}/stream`, controller.signal)) {
      const d = data as Record<string, unknown>;
      if (event === 'task.event') {
        const ev = d.event as TaskEvent;
        process.stdout.write(formatEventLine(ev) + '\n');
        sawActivity = true;
        if (ev.type === 'verification_result' || ev.type === 'retest_result' || ev.type === 'finding_created') {
          process.stdout.write(pc.cyan(`  ↳ drift findings list --task ${task.id}\n`));
        }
      } else if (event === 'task.updated') {
        const t = d.task as Task;
        if (!t || t.id !== task.id) continue;
        if (t.status !== lastStatus || t.progress !== lastProgress) {
          if (t.status !== lastStatus) {
            process.stdout.write(`\n${statusColor(t.status)} · ${t.phase} · ${progressBar(t.progress)}\n`);
            if (t.status === 'waiting_approval') process.stdout.write(pc.magenta(`  ⚑ Operator approval required. Run: drift approvals list  (then approve/deny <id>)\n`));
            if (t.status === 'paused') process.stdout.write(pc.yellow(`  Paused. Resume with: drift tasks resume ${t.id}\n`));
            if (t.status === 'stopping') process.stdout.write(pc.yellow(`  Graceful stop requested; waiting for agent to finish.\n`));
          }
          lastStatus = t.status;
          lastProgress = t.progress;
          sawActivity = true;
        }
        if (TERMINAL.includes(t.status)) {
          await new Promise((r) => setTimeout(r, 400));
          controller.abort();
          break;
        }
      } else if (event === 'approval.created') {
        process.stdout.write(pc.magenta(`\n⚑ Approval requested for task ${task.id}. Run: drift approvals list\n`));
      } else if (event === 'task.deleted') {
        process.stdout.write(pc.yellow('\nTask was deleted.\n'));
        break;
      }
    }
  } catch (err) {
    if ((err as Error).name !== 'AbortError') throw err;
  } finally {
    process.off('SIGINT', onSig);
    process.off('SIGTERM', onSig);
  }
  const final = await client.get<TaskDetail>(`/api/tasks/${task.id}`).catch(() => null);
  if (final) {
    process.stdout.write(`\n${pc.bold('Finished')} — status: ${statusColor(final.status)} · ${final.confirmedCount ?? 0} confirmed / ${final.findingsCount ?? 0} finding(s)${final.error ? pc.red(' — ' + final.error) : ''}\n`);
    process.stdout.write(pc.dim(`  Tasks:    drift tasks show ${final.id}\n  Findings: drift findings list --task ${final.id}\n  Reports:  drift reports list --task ${final.id}\n`));
    if (!sawActivity) process.stdout.write(pc.dim('  (no new events)\n'));
  }
}

export { table, Finding };

export async function tasksSteer(client: ApiClient, id: string, message: string, opts: CliOptions): Promise<void> {
  const task = await client.post<Task>(`/api/tasks/${encodeURIComponent(id)}/steer`, { message });
  if (opts.json) { printJson(task); return; }
  process.stdout.write(`${pc.green('Steer message delivered')} to ${task.id} (${statusColor(task.status)}): ${message.split(/\r?\n/)[0].slice(0, 160)}\n`);
}
