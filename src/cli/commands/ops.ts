import { ApiClient, type CliOptions } from '../client.js';
import type { Asset, KnowledgeEntry, PlanItem, WebhookPublic } from '../../../src/shared/types.js';
import { fmtDate, pc, printJson, table, truncate } from '../render.js';

export async function assetsSummary(client: ApiClient, opts: CliOptions & { project?: string }): Promise<void> {
  const qs = opts.project ? `?project_id=${encodeURIComponent(opts.project)}` : '';
  const s = await client.get<{ total: number; byType: Record<string, number>; projects?: Array<{ id: string; name: string }> }>(`/api/assets/summary${qs}`);
  if (opts.json) { printJson(s); return; }
  process.stdout.write(`\n${pc.bold('Attack-surface assets')} — ${s.total} total\n`);
  for (const [type, n] of Object.entries(s.byType).sort((a, b) => b[1] - a[1])) process.stdout.write(`  ${type.padEnd(14)} ${n}\n`);
  if (!s.total) process.stdout.write(pc.dim('  No assets recorded yet. They are ingested automatically from task targets, HTTP requests, recon and findings.\n'));
  process.stdout.write('\n');
}

export async function assetsList(client: ApiClient, opts: CliOptions & { project?: string; type?: string; search?: string; limit?: number }): Promise<void> {
  const qs = new URLSearchParams();
  if (opts.project) qs.set('project_id', opts.project);
  if (opts.type) qs.set('type', opts.type);
  if (opts.search) qs.set('search', opts.search);
  if (opts.limit) qs.set('limit', String(opts.limit));
  const list = await client.get<Asset[]>(`/api/assets?${qs.toString()}`);
  if (opts.json) { printJson(list); return; }
  if (!list.length) { process.stdout.write('No assets found.\n'); return; }
  process.stdout.write(table(['ID', 'Type', 'Value', 'Name', 'Source', 'Last seen'], list.map((a) => [a.id, a.type, truncate(a.value, 70), truncate(a.name || '—', 24), a.source || '—', fmtDate(a.lastSeen)]), { maxWidth: 70 }) + '\n');
}

export async function knowledgeList(client: ApiClient, opts: CliOptions & { project?: string; task?: string; category?: string; search?: string; limit?: number }): Promise<void> {
  const qs = new URLSearchParams();
  if (opts.project) qs.set('project_id', opts.project);
  if (opts.task) qs.set('task_id', opts.task);
  if (opts.category) qs.set('category', opts.category);
  if (opts.search) qs.set('search', opts.search);
  if (opts.limit) qs.set('limit', String(opts.limit));
  const list = await client.get<KnowledgeEntry[]>(`/api/knowledge?${qs.toString()}`);
  if (opts.json) { printJson(list); return; }
  if (!list.length) { process.stdout.write('No knowledge entries.\n'); return; }
  process.stdout.write(table(['ID', 'Category', 'Title', 'Content', 'Source', 'Updated'], list.map((k) => [k.id, k.category, truncate(k.title, 40), truncate(k.content.replace(/\s+/g, ' '), 70), k.source, fmtDate(k.updatedAt)]), { maxWidth: 70 }) + '\n');
}

export async function knowledgeAdd(client: ApiClient, opts: CliOptions & { project: string; title: string; content: string; category?: string; key?: string; confidence?: string; tags?: string }): Promise<void> {
  const entry = await client.post<KnowledgeEntry>('/api/knowledge', { projectId: opts.project, title: opts.title, content: opts.content, category: opts.category ?? 'note', key: opts.key, confidence: opts.confidence ?? 'medium', tags: opts.tags ? opts.tags.split(',').map((s) => s.trim()) : [] });
  if (opts.json) { printJson(entry); return; }
  process.stdout.write(`${pc.green('Knowledge stored')}: ${entry.id} [${entry.category}] ${entry.title}\n`);
}

export async function knowledgeDelete(client: ApiClient, id: string, opts: CliOptions): Promise<void> {
  await client.delete(`/api/knowledge/${encodeURIComponent(id)}`);
  if (opts.json) printJson({ ok: true }); else process.stdout.write(`${pc.green('Knowledge deleted')}: ${id}\n`);
}

export async function catalogView(client: ApiClient, kind: 'agents' | 'tools' | 'skills', opts: CliOptions, name?: string): Promise<void> {
  const [cat, settings, providers] = await Promise.all([
    client.get<any>('/api/catalog'),
    client.get<any>('/api/settings'),
    client.get<Array<{ id: string; name: string; hasKey: boolean }>>('/api/providers'),
  ]);
  const pName = (id: string) => providers.find((p) => p.id === id)?.name ?? (id || 'default');
  if (kind === 'skills' && name) {
    if (!cat.skills.some((s: any) => s.name === name)) {
      process.stderr.write(`Skill "${name}" not found. Available: ${cat.skills.map((s: any) => s.name).join(', ')}\n`);
      process.exitCode = 1;
      return;
    }
    const skill = await client.get<any>(`/api/skills/${encodeURIComponent(name)}`);
    if (opts.json) { printJson(skill); return; }
    process.stdout.write(`\n${pc.bold(skill.title)} ${pc.dim('(' + skill.name + ')')}\n  ${skill.description}\n  Tags: ${skill.tags.join(', ')} · Roles: ${skill.roles.join(', ')} · ${skill.bytes} bytes\n\n`);
    process.stdout.write(skill.content + (skill.content.endsWith('\n') ? '' : '\n'));
    return;
  }
  if (opts.json) { printJson({ kind, catalog: cat, settings, providers }); return; }
  if (kind === 'tools') {
    process.stdout.write('\n' + table(['Tool', 'Category', 'Risk', 'Roles', 'Description'], cat.tools.map((t: any) => [t.name, t.category, t.risk, t.roles.join(','), truncate(t.description, 80)]), { maxWidth: 80 }) + '\n');
    if (cat.externalTools?.length) process.stdout.write('\nOptional external binaries (not invoked directly by agents): ' + cat.externalTools.map((x: any) => `${x.name}${x.installed ? ' ✓' : ' —'}`).join('  ') + '\n');
    return;
  }
  if (kind === 'skills') {
    process.stdout.write('\n' + table(['Skill', 'Title', 'Tags', 'Roles', 'Description'], cat.skills.map((s: any) => [s.name, s.title, s.tags.join(','), s.roles.join(','), truncate(s.description, 70)]), { maxWidth: 70 }) + '\n');
    return;
  }
  // agents
  process.stdout.write(`\n${pc.bold('DRIFT agents')}\n`);
  const roles = settings.agentRoles;
  const lines: Array<[string, string, string]> = [
    ['Assessment Lead', 'Pi RPC — plans, delegates, tests, saves candidates, calls finish', `${pName(roles.assessment.providerId)} / ${roles.assessment.model || 'default'} (${roles.assessment.thinking || 'medium'})`],
    ['Independent Verifier', 'Fresh Pi session per finding; fresh verifier-owned evidence required for confirmed', `${pName(roles.verifier.providerId)} / ${roles.verifier.model || 'default'} (${roles.verifier.thinking || 'medium'})`],
    ['Retest Agent', 'Fresh Pi session per retest; still_present/fixed/partial/inconclusive', `${pName(roles.retest.providerId)} / ${roles.retest.model || 'default'} (${roles.retest.thinking || 'medium'})`],
  ];
  for (const sp of cat.specialists) lines.push([sp.title, sp.description, `on-demand specialist (${sp.defaultMaxTurns} turns) · skills: ${sp.skills.join(', ')}`]);
  process.stdout.write(table(['Agent', 'Role', 'Model / preset'], lines, { maxWidth: 80 }) + '\n');
}

export async function integrationsList(client: ApiClient, opts: CliOptions): Promise<void> {
  const hooks = await client.get<WebhookPublic[]>('/api/webhooks');
  if (opts.json) { printJson(hooks); return; }
  if (!hooks.length) { process.stdout.write('No webhooks configured. Add one: drift integrations add --name alerts --endpoint https://… --events task.completed,finding.verified\n'); return; }
  process.stdout.write(table(['ID', 'Name', 'Status', 'Events', 'URL', 'Last delivery'], hooks.map((w) => [w.id, w.name, w.enabled ? 'enabled' : 'disabled', w.events.join(',') || 'all', truncate(w.url, 48), w.lastTriggeredAt ? `${w.lastStatus ?? 'ERR'} ${w.lastMessage}` : 'never']), { maxWidth: 48 }) + '\n');
}

export async function integrationsAdd(client: ApiClient, opts: CliOptions & { name: string; url: string; events?: string; secret?: string; disabled?: boolean }): Promise<void> {
  const events = (opts.events ?? '').split(',').map((s) => s.trim()).filter(Boolean);
  const created = await client.post<WebhookPublic>('/api/webhooks', { name: opts.name, url: opts.url, events, secret: opts.secret, enabled: !opts.disabled });
  if (opts.json) { printJson(created); return; }
  process.stdout.write(`${pc.green('Webhook added')}: ${created.name} ${pc.dim(created.id)} → ${created.url}\n`);
}

export async function integrationsDelete(client: ApiClient, id: string, opts: CliOptions): Promise<void> {
  await client.delete(`/api/webhooks/${encodeURIComponent(id)}`);
  if (opts.json) printJson({ ok: true }); else process.stdout.write(`${pc.green('Webhook deleted')}: ${id}\n`);
}

export async function integrationsTest(client: ApiClient, id: string, opts: CliOptions): Promise<void> {
  const res = await client.post<{ ok: boolean; status: number | null; message: string; webhook: WebhookPublic }>(`/api/webhooks/${encodeURIComponent(id)}/test`, {});
  if (opts.json) { printJson(res); if (!res.ok) process.exitCode = 1; return; }
  process.stdout.write(`${res.ok ? pc.green('✔ Webhook delivered') : pc.red('✘ Webhook failed')} — ${res.message}\n`);
  if (!res.ok) process.exitCode = 1;
}

export async function integrationsToggle(client: ApiClient, id: string, enabled: boolean, opts: CliOptions): Promise<void> {
  const updated = await client.patch<WebhookPublic>(`/api/webhooks/${encodeURIComponent(id)}`, { enabled });
  if (opts.json) printJson(updated); else process.stdout.write(`${pc.green(updated.enabled ? 'Webhook enabled' : 'Webhook disabled')}: ${updated.name}\n`);
}

export async function systemHealth(client: ApiClient, opts: CliOptions): Promise<void> {
  const h = await client.get<any>('/api/system/health');
  if (opts.json) { printJson(h); if (!h.ok) process.exitCode = 1; return; }
  process.stdout.write(`\n${pc.bold('DRIFT system health')} — ${h.ok ? pc.green('operational') : pc.red('attention required')} ${pc.dim(`v${h.version} · ${h.platform}/${h.arch} · Node ${h.node}`)}\n\n`);
  for (const c of h.checks) {
    const mark = c.status === 'ok' ? pc.green('✔') : c.status === 'warn' ? pc.yellow('!') : pc.red('✘');
    process.stdout.write(`  ${mark} ${c.label.padEnd(44)} ${pc.dim(c.detail)}\n`);
  }
  process.stdout.write(`\n  Active runs ${h.counts.activeRuns} · Pending approvals ${h.counts.pendingApprovals} · Assets ${h.counts.assets} · Knowledge ${h.counts.knowledge} · Memory RSS ${Math.round(h.memory.rssBytes / 1024 / 1024)} MB\n`);
  if (h.recentErrors?.length) {
    process.stdout.write(`\n  Recent errors (${h.recentErrors.length}):\n`);
    for (const e of h.recentErrors.slice(0, 5)) process.stdout.write(`    ${fmtDate(e.ts)} ${e.taskId} — ${truncate(e.message, 120)}\n`);
  }
  process.stdout.write('\n');
}

export async function planShow(client: ApiClient, taskId: string, opts: CliOptions): Promise<void> {
  const p = await client.get<{ items: PlanItem[]; counts: any }>(`/api/tasks/${encodeURIComponent(taskId)}/plan`);
  if (opts.json) { printJson(p); return; }
  if (!p.items.length) { process.stdout.write('Plan is empty. Add items with: drift plan add <task> "Title" --phase recon\n'); return; }
  process.stdout.write(`\n${pc.bold('Task plan')} — ${p.counts.done}/${p.counts.total} done, ${p.counts.inProgress} in progress, ${p.counts.pending} pending\n\n`);
  process.stdout.write(table(['ID', 'Status', 'P', 'Phase', 'Title', 'Notes'], p.items.map((i) => [i.id, i.status, i.priority, i.phase, truncate(i.title, 64), truncate(i.notes, 44)]), { maxWidth: 64 }) + '\n');
}

export async function planAdd(client: ApiClient, taskId: string, title: string, opts: CliOptions & { phase?: string; priority?: number; notes?: string }): Promise<void> {
  const res = await client.post<any>(`/api/tasks/${encodeURIComponent(taskId)}/plan`, { title, phase: opts.phase ?? 'testing', priority: opts.priority ?? 2, notes: opts.notes ?? '' });
  if (opts.json) printJson(res); else process.stdout.write(`${pc.green('Plan item added')}: ${res.item.id} — ${res.item.title}\n`);
}

export async function planUpdate(client: ApiClient, taskId: string, itemId: string, opts: CliOptions & { status?: string; notes?: string; title?: string; priority?: number }): Promise<void> {
  const res = await client.patch<any>(`/api/tasks/${encodeURIComponent(taskId)}/plan/${encodeURIComponent(itemId)}`, { status: opts.status, notes: opts.notes, title: opts.title, priority: opts.priority });
  if (opts.json) printJson(res); else process.stdout.write(`${pc.green('Plan item updated')}: ${res.item.id} → ${res.item.status}\n`);
}

export async function knowledgeUpdate(client: ApiClient, id: string, opts: CliOptions & { category?: string; title?: string; content?: string; tags?: string; confidence?: string }): Promise<void> {
  const body: Record<string, unknown> = {};
  if (opts.category !== undefined) body.category = opts.category.toLowerCase();
  if (opts.title !== undefined) body.title = opts.title;
  if (opts.content !== undefined) body.content = opts.content;
  if (opts.tags !== undefined) body.tags = opts.tags.split(',').map((s) => s.trim()).filter(Boolean);
  if (opts.confidence !== undefined) body.confidence = opts.confidence;
  if (!Object.keys(body).length) {
    process.stderr.write('Nothing to update. Provide --title, --content, --category, --tags or --confidence.\n');
    process.exitCode = 1;
    return;
  }
  const entry = await client.patch<KnowledgeEntry>(`/api/knowledge/${encodeURIComponent(id)}`, body);
  if (opts.json) { printJson(entry); return; }
  process.stdout.write(`${pc.green('Knowledge updated')}: ${entry.id} [${entry.category}] ${entry.title}\n`);
}

export async function assetsDelete(client: ApiClient, id: string, opts: CliOptions): Promise<void> {
  await client.delete(`/api/assets/${encodeURIComponent(id)}`);
  if (opts.json) printJson({ ok: true }); else process.stdout.write(`${pc.green('Asset removed')}: ${id}\n`);
}

export async function planDelete(client: ApiClient, taskId: string, itemId: string, opts: CliOptions): Promise<void> {
  const res = await client.delete<{ ok: boolean; counts: Record<string, number> }>(`/api/tasks/${encodeURIComponent(taskId)}/plan/${encodeURIComponent(itemId)}`);
  if (opts.json) { printJson(res); return; }
  process.stdout.write(`${pc.green('Plan item removed')}: ${itemId} (${res.counts?.total ?? 0} remaining)\n`);
}

export async function integrationsUpdate(client: ApiClient, id: string, opts: CliOptions & { name?: string; url?: string; events?: string; secret?: string; clearSecret?: boolean }): Promise<void> {
  const body: Record<string, unknown> = {};
  if (opts.name !== undefined) body.name = opts.name;
  if (opts.url !== undefined) body.url = opts.url;
  if (opts.events !== undefined) body.events = opts.events.split(',').map((s) => s.trim()).filter(Boolean);
  if (opts.clearSecret) body.clearSecret = true;
  else if (opts.secret !== undefined && opts.secret.trim()) body.secret = opts.secret.trim();
  if (!Object.keys(body).length) {
    process.stderr.write('Nothing to update. Provide --name, --url, --events, --secret or --clear-secret.\n');
    process.exitCode = 1;
    return;
  }
  const updated = await client.patch<WebhookPublic>(`/api/webhooks/${encodeURIComponent(id)}`, body);
  if (opts.json) { printJson(updated); return; }
  process.stdout.write(`${pc.green('Webhook updated')}: ${updated.name} → ${updated.url}\n`);
}

export async function assetsEdges(client: ApiClient, opts: CliOptions & { project?: string; relation?: string; limit?: number }): Promise<void> {
  const qs = new URLSearchParams();
  if (opts.project) qs.set('project_id', opts.project);
  if (opts.relation) qs.set('relation', opts.relation);
  if (opts.limit) qs.set('limit', String(opts.limit));
  const edges = await client.get<Array<{ id: string; relation: string; fromType: string; fromValue: string; toType: string; toValue: string; createdAt: string }>>(`/api/assets/edges?${qs.toString()}`);
  if (opts.json) { printJson(edges); return; }
  if (!edges.length) { process.stdout.write('No asset relationships recorded yet.\n'); return; }
  process.stdout.write(table(['Relation', 'From', 'To', 'Created'], edges.map((e) => [e.relation, truncate(`${e.fromType}:${e.fromValue}`, 46), truncate(`${e.toType}:${e.toValue}`, 46), fmtDate(e.createdAt)]), { maxWidth: 46 }) + '\n');
}
