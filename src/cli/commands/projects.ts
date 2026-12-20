import { ApiClient, type CliOptions } from '../client.js';
import type { Project, ScopeEntry, Task, Finding } from '../../shared/types.js';
import { confirm, promptLine } from '../prompt.js';
import { fmtDate, pc, printJson, table } from '../render.js';

export async function projectsList(client: ApiClient, opts: CliOptions): Promise<void> {
  const list = await client.get<Project[]>('/api/projects');
  if (opts.json) {
    printJson(list);
    return;
  }
  if (!list.length) {
    process.stdout.write('No projects yet. Create one with: proofhound projects create "My Project" --client "Acme"\n');
    return;
  }
  process.stdout.write(
    table(
      ['ID', 'Name', 'Client', 'Tasks', 'Findings', 'Confirmed', 'Scopes', 'Updated'],
      list.map((p) => [p.id, p.name, p.client || '—', p.counts?.tasks ?? 0, p.counts?.findings ?? 0, p.counts?.confirmed ?? 0, p.counts?.scopes ?? 0, fmtDate(p.updatedAt)]),
    ) + '\n',
  );
}

export async function projectsCreate(client: ApiClient, name: string, opts: CliOptions & { client?: string; description?: string }): Promise<void> {
  const p = await client.post<Project>('/api/projects', { name, client: opts.client, description: opts.description });
  if (opts.json) {
    printJson(p);
    return;
  }
  process.stdout.write(`${pc.green('Project created')}: ${p.name} ${pc.dim(p.id)}\n`);
  process.stdout.write(`Add authorized scope entries (optional — tasks can also define targets): proofhound projects scope add ${p.id} --type domain --value example.com\n`);
}

export async function projectsShow(client: ApiClient, id: string, opts: CliOptions): Promise<void> {
  const p = await client.get<Project & { scopes: ScopeEntry[] }>(`/api/projects/${encodeURIComponent(id)}`);
  const tasks = await client.get<Task[]>(`/api/tasks?project_id=${encodeURIComponent(p.id)}&limit=20`);
  const findings = await client.get<Finding[]>(`/api/findings?project_id=${encodeURIComponent(p.id)}&limit=50`);
  if (opts.json) {
    printJson({ ...p, tasks, findings });
    return;
  }
  process.stdout.write(`\n${pc.bold(p.name)} ${pc.dim(p.id)}\n`);
  if (p.client) process.stdout.write(`  Client: ${p.client}\n`);
  if (p.description) process.stdout.write(`  Description: ${p.description}\n`);
  process.stdout.write(`  Created: ${fmtDate(p.createdAt)} · Updated: ${fmtDate(p.updatedAt)}\n`);
  process.stdout.write(`\n  Scope entries (${p.scopes.length}):\n`);
  if (!p.scopes.length) process.stdout.write(pc.dim('    (none — tasks define their own targets unless you add project scope)\n'));
  for (const s of p.scopes) process.stdout.write(`    ${pc.dim(s.id!)}  ${s.type} ${s.value}${s.allowSubdomains ? ' (subdomains)' : ''}${s.ports ? ` ports ${s.ports}` : ''}${s.notes ? ` — ${s.notes}` : ''}\n`);
  process.stdout.write(`\n  Recent tasks (${tasks.length}):\n`);
  for (const t of tasks) process.stdout.write(`    ${pc.dim(t.id)}  ${t.status.padEnd(16)} ${t.title}\n`);
  process.stdout.write(`\n  Findings (${findings.length}):\n`);
  for (const f of findings.slice(0, 20)) process.stdout.write(`    ${pc.dim(f.id)}  ${f.severity.toUpperCase().padEnd(8)} ${f.verificationStatus.padEnd(12)} ${f.title}\n`);
  process.stdout.write('\n');
}

export async function projectsUpdate(client: ApiClient, id: string, opts: CliOptions & { name?: string; clientName?: string; description?: string }): Promise<void> {
  const body: Record<string, unknown> = {};
  if (opts.name !== undefined) body.name = opts.name;
  if (opts.clientName !== undefined) body.client = opts.clientName;
  if (opts.description !== undefined) body.description = opts.description;
  const p = await client.patch<Project>(`/api/projects/${encodeURIComponent(id)}`, body);
  if (opts.json) printJson(p);
  else process.stdout.write(`${pc.green('Project updated')}: ${p.name} ${pc.dim(p.id)}\n`);
}

export async function projectsDelete(client: ApiClient, id: string, opts: CliOptions & { yes?: boolean }): Promise<void> {
  const p = await client.get<Project & { scopes: ScopeEntry[] }>(`/api/projects/${encodeURIComponent(id)}`);
  if (!opts.yes) {
    if (!process.stdin.isTTY) {
      process.stderr.write('Refusing to delete a project without --yes in non-interactive mode.\n');
      process.exitCode = 1;
      return;
    }
    const answer = await promptLine(`Delete project "${p.name}" (${p.id})? This only works when it has no tasks. Type the project id to confirm: `);
    if (answer !== p.id) {
      process.stdout.write('Aborted.\n');
      return;
    }
  }
  await client.delete(`/api/projects/${encodeURIComponent(p.id)}`);
  if (opts.json) printJson({ ok: true });
  else process.stdout.write(`${pc.green('Project deleted')}: ${p.name}\n`);
}

export async function scopesList(client: ApiClient, projectId: string, opts: CliOptions): Promise<void> {
  const p = await client.get<Project & { scopes: ScopeEntry[] }>(`/api/projects/${encodeURIComponent(projectId)}`);
  if (opts.json) {
    printJson(p.scopes);
    return;
  }
  if (!p.scopes.length) {
    process.stdout.write('No project scope entries.\n');
    return;
  }
  process.stdout.write(table(['ID', 'Type', 'Value', 'Subdomains', 'Ports', 'Notes'], p.scopes.map((s) => [s.id, s.type, s.value, s.allowSubdomains ? 'yes' : 'no', s.ports || 'any', s.notes || '—'])) + '\n');
}

export async function scopesAdd(client: ApiClient, projectId: string, opts: CliOptions & { type?: string; value?: string; subdomains?: boolean; ports?: string; notes?: string }): Promise<void> {
  if (!opts.value) {
    process.stderr.write('--value is required (e.g. --type domain --value example.com --subdomains)\n');
    process.exitCode = 1;
    return;
  }
  const s = await client.post<ScopeEntry>(`/api/projects/${encodeURIComponent(projectId)}/scopes`, {
    type: opts.type || 'domain',
    value: opts.value,
    allowSubdomains: Boolean(opts.subdomains),
    ports: opts.ports || '',
    notes: opts.notes || '',
  });
  if (opts.json) printJson(s);
  else process.stdout.write(`${pc.green('Scope added')}: ${s.type} ${s.value} ${pc.dim(s.id ?? '')}\n`);
}

export async function scopesRemove(client: ApiClient, projectId: string, scopeId: string, opts: CliOptions): Promise<void> {
  await client.delete(`/api/projects/${encodeURIComponent(projectId)}/scopes/${encodeURIComponent(scopeId)}`);
  if (opts.json) printJson({ ok: true });
  else process.stdout.write(`${pc.green('Scope removed')}: ${scopeId}\n`);
}

export { confirm };
