import { ApiClient, type CliOptions } from '../client.js';
import type { OastInteraction, OastReceipt, OastSummary, OastToken } from '../../shared/types.js';
import { fmtDate, pc, printJson, table, truncate } from '../render.js';

export async function oastList(client: ApiClient, taskId: string, opts: CliOptions): Promise<void> {
  const data = await client.get<{ summary: OastSummary; tokens: OastToken[] }>(`/api/tasks/${encodeURIComponent(taskId)}/oast`);
  if (opts.json) { printJson(data); return; }
  const s = data.summary;
  process.stdout.write(`\n${pc.bold('OAST collaborator')} — ${s.enabled ? 'enabled' : 'disabled'} · callback base ${s.publicBaseUrl}${s.publicUrlConfigured ? ' (public URL configured)' : ' (local fallback; configure oastPublicUrl for remote targets)'}\n`);
  process.stdout.write(`  Tokens: ${s.tokens} total / ${s.activeTokens} active · Interactions: ${s.interactions} · Signed receipts: ${s.receipts}\n`);
  if (data.tokens.length) {
    process.stdout.write('\n' + table(
      ['ID', 'Token', 'Class', 'Endpoint', 'Param@loc', 'Interactions', 'Created', 'Expires', 'Status'],
      data.tokens.map((t) => [t.id, truncate(t.token, 22), t.vulnClass, truncate(`${t.method} ${t.endpoint || '—'}`, 38), t.parameter ? `${t.parameter}@${t.location || 'unspecified'}` : '—', t.interactionCount, fmtDate(t.createdAt), fmtDate(t.expiresAt), t.revokedAt ? 'revoked' : 'active']),
      { maxWidth: 42 },
    ) + '\n');
  } else {
    process.stdout.write('\nNo OAST tokens allocated for this task yet.\n');
  }
}

export async function oastAllocate(client: ApiClient, taskId: string, opts: CliOptions & { vulnClass?: string; endpoint?: string; method?: string; parameter?: string; location?: string; notes?: string }): Promise<void> {
  const res = await client.post<{ token: OastToken; warning?: string }>(`/api/tasks/${encodeURIComponent(taskId)}/oast/tokens`, {
    vuln_class: opts.vulnClass, endpoint: opts.endpoint, method: opts.method, parameter: opts.parameter, location: opts.location, notes: opts.notes,
  });
  if (opts.json) { printJson(res); return; }
  process.stdout.write(`${pc.green('OAST token allocated')}: ${res.token.id}\n  callback: ${res.token.callbackUrl}\n  expires:  ${res.token.expiresAt}\n${res.warning ? pc.yellow('Warning') + ': ' + res.warning + '\n' : ''}`);
}

export async function oastInteractions(client: ApiClient, taskId: string, tokenRef: string, opts: CliOptions): Promise<void> {
  const data = await client.get<{ token: OastToken; interactions: OastInteraction[] }>(`/api/tasks/${encodeURIComponent(taskId)}/oast/tokens/${encodeURIComponent(tokenRef)}/interactions`);
  if (opts.json) { printJson(data); return; }
  if (!data.interactions.length) { process.stdout.write(`No interactions recorded for OAST token ${data.token.id} yet.\n`); return; }
  process.stdout.write(table(['ID', 'Method', 'Path', 'Remote', 'Type', 'Received'], data.interactions.map((i) => [i.id, i.method, truncate(i.path, 48), i.remoteAddress || '—', truncate(i.contentType || '—', 24), fmtDate(i.receivedAt)]), { maxWidth: 44 }) + '\n');
}

export async function oastPoll(client: ApiClient, taskId: string, tokenRef: string, opts: CliOptions & { waitMs?: number; afterId?: string }): Promise<void> {
  const res = await client.post<{ token: OastToken; interactions: OastInteraction[]; waitedMs: number }>(`/api/tasks/${encodeURIComponent(taskId)}/oast/tokens/${encodeURIComponent(tokenRef)}/poll`, { wait_ms: opts.waitMs ?? 0, after_id: opts.afterId });
  if (opts.json) { printJson(res); return; }
  process.stdout.write(`OAST poll ${res.token.id}: ${res.interactions.length} interaction(s) after ${res.waitedMs}ms wait\n`);
  for (const i of res.interactions) process.stdout.write(`  ${i.id} ${i.method} ${truncate(i.path, 80)} @ ${i.receivedAt} (${i.remoteAddress || 'unknown'}${i.userAgent ? `, ${truncate(i.userAgent, 40)}` : ''})\n`);
}

export async function oastReceipt(client: ApiClient, taskId: string, tokenRef: string, opts: CliOptions & { interactions?: string }): Promise<void> {
  const interactionIds = opts.interactions ? opts.interactions.split(',').map((s) => s.trim()).filter(Boolean) : undefined;
  const res = await client.post<{ receipt: OastReceipt; artifactId: string }>(`/api/tasks/${encodeURIComponent(taskId)}/oast/tokens/${encodeURIComponent(tokenRef)}/receipt`, { interaction_ids: interactionIds });
  if (opts.json) { printJson(res); return; }
  process.stdout.write(`${pc.green('Signed OAST receipt created')}: ${res.receipt.id}\n  artifact: ${res.artifactId}\n  interactions: ${res.receipt.interactionCount}\n  token: ${res.receipt.tokenId}\n`);
}

export async function oastRevoke(client: ApiClient, taskId: string, tokenRef: string, opts: CliOptions): Promise<void> {
  const res = await client.delete<{ ok: boolean; token: OastToken }>(`/api/tasks/${encodeURIComponent(taskId)}/oast/tokens/${encodeURIComponent(tokenRef)}`);
  if (opts.json) { printJson(res); return; }
  process.stdout.write(`${pc.green('OAST token revoked')}: ${res.token.id}; new callbacks rejected.\n`);
}
