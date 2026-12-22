import { ApiClient, type CliOptions } from '../client.js';
import type { TaskIdentity } from '../../shared/types.js';
import { fmtDate, pc, printJson, table, truncate } from '../render.js';

function parseHeaders(values: string[] | undefined): Record<string, string> {
  const out: Record<string, string> = {};
  for (const raw of values ?? []) {
    const idx = raw.indexOf(':');
    if (idx <= 0) throw new Error(`--header expects "Name: value", got "${raw}"`);
    out[raw.slice(0, idx).trim()] = raw.slice(idx + 1).trim();
  }
  return out;
}

function renderIdentities(items: TaskIdentity[], opts: CliOptions): void {
  if (opts.json) { printJson(items); return; }
  if (!items.length) { process.stdout.write('No stored identities for this task.\n'); return; }
  process.stdout.write(table(
    ['ID', 'Name', 'Kind', 'Auth state', 'Role', 'Tenant', 'Secret keys', 'Refresh', 'Last refresh', 'Updated'],
    items.map((x) => [x.id, x.name, x.kind, x.authState, x.role || '—', x.tenant || '—', x.secretHint || '—', x.refreshConfigured ? x.refreshStatus : 'disabled', x.lastRefreshAt ? fmtDate(x.lastRefreshAt) : '—', fmtDate(x.updatedAt)]),
    { maxWidth: 44 },
  ) + '\n');
}

export async function identitiesList(client: ApiClient, taskId: string, opts: CliOptions): Promise<void> {
  const items = await client.get<TaskIdentity[]>(`/api/tasks/${encodeURIComponent(taskId)}/identities`);
  renderIdentities(items, opts);
}

export async function identitiesAdd(client: ApiClient, taskId: string, opts: CliOptions & {
  name?: string; header?: string[]; safeHeader?: string[]; kind?: string; authState?: string; authRole?: string; tenant?: string; objectScope?: string; notes?: string;
  refreshUrl?: string; refreshMethod?: string; refreshHeader?: string[]; refreshBody?: string; refreshResponseHeader?: string; refreshResponsePath?: string; refreshPrefix?: string;
}): Promise<void> {
  if (!opts.name) throw new Error('--name is required');
  const headers = parseHeaders(opts.header);
  if (!Object.keys(headers).length) throw new Error('at least one --header "Name: value" is required (prefer --header or --refresh-prefix; list values from a file to avoid shell history)');
  const body: Record<string, unknown> = {
    name: opts.name,
    headers,
    kind: opts.kind,
    auth_state: opts.authState,
    auth_role: opts.authRole,
    tenant: opts.tenant,
    object_scope: opts.objectScope,
    notes: opts.notes,
  };
  const safeHeaders = parseHeaders(opts.safeHeader);
  if (Object.keys(safeHeaders).length) body.safe_headers = safeHeaders;
  if (opts.refreshUrl) {
    body.refresh = {
      url: opts.refreshUrl,
      method: opts.refreshMethod ?? 'GET',
      headers: parseHeaders(opts.refreshHeader),
      body: opts.refreshBody,
      responseMap: { header: opts.refreshResponseHeader, path: opts.refreshResponsePath, prefix: opts.refreshPrefix },
    };
  }
  const item = await client.post<TaskIdentity>(`/api/tasks/${encodeURIComponent(taskId)}/identities`, body);
  if (opts.json) { printJson(item); return; }
  process.stdout.write(`${pc.green('Identity stored')}: ${item.id} ${item.name} (${item.kind}, ${item.authState}; encrypted keys: ${item.secretHint || 'none'}${item.refreshConfigured ? ', refresh configured' : ''})\n`);
}

async function resolveIdentity(client: ApiClient, ref: string, taskId?: string): Promise<TaskIdentity> {
  if (taskId) {
    const items = await client.get<TaskIdentity[]>(`/api/tasks/${encodeURIComponent(taskId)}/identities`);
    const found = items.find((x) => x.id === ref || x.id.startsWith(ref) || x.name.toLowerCase() === ref.toLowerCase());
    if (found) return found;
  }
  try {
    return await client.get<TaskIdentity>(`/api/identities/${encodeURIComponent(ref)}`);
  } catch {
    throw new Error(`identity "${ref}" not found${taskId ? ` for task ${taskId}` : ' (use --task <taskId> for name lookup)'}`);
  }
}

export async function identitiesRefresh(client: ApiClient, ref: string, opts: CliOptions & { task?: string }): Promise<void> {
  const item = await resolveIdentity(client, ref, opts.task);
  const refreshed = await client.post<TaskIdentity>(`/api/identities/${encodeURIComponent(item.id)}/refresh`, {});
  if (opts.json) { printJson(refreshed); return; }
  process.stdout.write(`${pc.green('Identity refreshed')}: ${refreshed.name} (${refreshed.id}) status=${refreshed.refreshStatus} at ${refreshed.lastRefreshAt ?? '—'}\n`);
}

export async function identitiesRemove(client: ApiClient, ref: string, opts: CliOptions & { task?: string }): Promise<void> {
  const item = await resolveIdentity(client, ref, opts.task);
  const res = await client.delete<{ ok: boolean; identity: TaskIdentity }>(`/api/identities/${encodeURIComponent(item.id)}`);
  if (opts.json) { printJson(res); return; }
  process.stdout.write(`${pc.green('Identity revoked')}: ${item.name} (${item.id}); encrypted secret material destroyed.\n`);
}
