import { ApiClient, type CliOptions } from '../client.js';
import type { OastDnsQuery, OastDnsReceipt, OastDnsToken, OastInteraction, OastReceipt, OastSummary, OastToken, TaskReachability } from '../../shared/types.js';
import { fmtDate, pc, printJson, table, truncate } from '../render.js';

export async function oastList(client: ApiClient, taskId: string, opts: CliOptions): Promise<void> {
  const data = await client.get<{ summary: OastSummary; tokens: OastToken[]; dnsTokens?: OastDnsToken[]; reachability?: TaskReachability | null }>(`/api/tasks/${encodeURIComponent(taskId)}/oast`);
  if (opts.json) { printJson(data); return; }
  const s = data.summary;
  process.stdout.write(`\n${pc.bold('OAST collaborator')} — ${s.enabled ? 'enabled' : 'disabled'} · callback base ${s.publicBaseUrl}${s.publicUrlConfigured ? ' (public URL configured)' : ' (local fallback; configure oastPublicUrl for remote targets)'}\n`);
  const reach = data.reachability ?? s.reachability;
  if (reach) process.stdout.write(`  Reachability: method=${reach.method} status=${reach.status} publicUrl=${reach.publicUrl ?? 'none'}${reach.failureReason ? ` reason=${reach.failureReason}` : ''}\n`);
  if (s.warning) process.stdout.write(`  ${pc.yellow('Warning')}: ${s.warning}\n`);
  process.stdout.write(`  HTTP tokens: ${s.tokens} total / ${s.activeTokens} active · interactions: ${s.interactions} · signed receipts: ${s.receipts}\n`);
  process.stdout.write(`  DNS tokens: ${s.dnsTokens ?? 0} · queries: ${s.dnsQueries ?? 0} · signed DNS receipts: ${s.dnsReceipts ?? 0}${s.dnsResponder ? ` · responder ${s.dnsResponder.running ? `listening ${s.dnsResponder.host}:${s.dnsResponder.port}` : 'not running'} (zone ${s.dnsResponder.zone}, resolve ${s.dnsResponder.resolveIp})` : ''}\n`);
  if (data.tokens.length) {
    process.stdout.write('\n' + table(
      ['ID', 'Token', 'Class', 'Endpoint', 'Param@loc', 'Interactions', 'Created', 'Expires', 'Status'],
      data.tokens.map((t) => [t.id, truncate(t.token, 22), t.vulnClass, truncate(`${t.method} ${t.endpoint || '—'}`, 38), t.parameter ? `${t.parameter}@${t.location || 'unspecified'}` : '—', t.interactionCount, fmtDate(t.createdAt), fmtDate(t.expiresAt), t.revokedAt ? 'revoked' : 'active']),
      { maxWidth: 42 },
    ) + '\n');
  } else {
    process.stdout.write('\nNo OAST HTTP tokens allocated for this task yet.\n');
  }
  const dnsTokens = data.dnsTokens ?? [];
  if (dnsTokens.length) {
    process.stdout.write('\n' + table(
      ['ID', 'Token', 'FQDN', 'Class', 'Endpoint', 'Queries', 'Created', 'Expires', 'Status'],
      dnsTokens.map((t) => [t.id, truncate(t.token, 22), t.fqdn, t.vulnClass, truncate(`${t.method} ${t.endpoint || '—'}`, 34), t.queryCount, fmtDate(t.createdAt), fmtDate(t.expiresAt), t.revokedAt ? 'revoked' : 'active']),
      { maxWidth: 44 },
    ) + '\n');
  } else {
    process.stdout.write('\nNo OAST DNS tokens allocated for this task yet.\n');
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

export async function oastAllocateDns(client: ApiClient, taskId: string, opts: CliOptions & { vulnClass?: string; endpoint?: string; method?: string; parameter?: string; location?: string; notes?: string; ttl?: number }): Promise<void> {
  const res = await client.post<{ token: OastDnsToken; responder: NonNullable<OastSummary['dnsResponder']>; warning?: string }>(`/api/tasks/${encodeURIComponent(taskId)}/oast/dns/tokens`, {
    vuln_class: opts.vulnClass, endpoint: opts.endpoint, method: opts.method, parameter: opts.parameter, location: opts.location, notes: opts.notes, ttl_seconds: opts.ttl,
  });
  if (opts.json) { printJson(res); return; }
  process.stdout.write(`${pc.green('OAST DNS token allocated')}: ${res.token.id}\n  fqdn:     ${res.token.fqdn}\n  resolves: ${res.token.resolveIp} (configured fixed IP)\n  expires:  ${res.token.expiresAt}\n  responder: ${res.responder.host}:${res.responder.port ?? 'not-listening'} zone=${res.responder.zone} UDP authoritative\n${res.warning ? pc.yellow('Warning') + ': ' + res.warning + '\n' : ''}`);
}

export async function oastInteractionsDns(client: ApiClient, taskId: string, tokenRef: string, opts: CliOptions): Promise<void> {
  const data = await client.get<{ token: OastDnsToken; queries: OastDnsQuery[] }>(`/api/tasks/${encodeURIComponent(taskId)}/oast/dns/tokens/${encodeURIComponent(tokenRef)}/interactions`);
  if (opts.json) { printJson(data); return; }
  if (!data.queries.length) { process.stdout.write(`No DNS queries recorded for OAST DNS token ${data.token.id} (${data.token.fqdn}) yet.\n`); return; }
  process.stdout.write(table(['ID', 'QNAME', 'QTYPE', 'Source', 'Resolved', 'RCODE', 'Received'], data.queries.map((q) => [q.id, truncate(q.qname, 52), q.qtype, q.sourceIp || '—', q.resolvedIp || '—', q.rcode, fmtDate(q.receivedAt)]), { maxWidth: 48 }) + '\n');
}

export async function oastPollDns(client: ApiClient, taskId: string, tokenRef: string, opts: CliOptions & { waitMs?: number; afterId?: string }): Promise<void> {
  const res = await client.post<{ token: OastDnsToken; queries: OastDnsQuery[]; waitedMs: number }>(`/api/tasks/${encodeURIComponent(taskId)}/oast/dns/tokens/${encodeURIComponent(tokenRef)}/poll`, { wait_ms: opts.waitMs ?? 0, after_id: opts.afterId });
  if (opts.json) { printJson(res); return; }
  process.stdout.write(`OAST DNS poll ${res.token.id} (${res.token.fqdn}): ${res.queries.length} query(ies) after ${res.waitedMs}ms wait\n`);
  for (const q of res.queries) process.stdout.write(`  ${q.id} ${q.qtype} ${truncate(q.qname, 80)} @ ${q.receivedAt} (source ${q.sourceIp || 'unknown'}, resolved ${q.resolvedIp || '—'})\n`);
}

export async function oastReceiptDns(client: ApiClient, taskId: string, tokenRef: string, opts: CliOptions & { queries?: string }): Promise<void> {
  const queryIds = opts.queries ? opts.queries.split(',').map((s) => s.trim()).filter(Boolean) : undefined;
  const res = await client.post<{ receipt: OastDnsReceipt; artifactId: string }>(`/api/tasks/${encodeURIComponent(taskId)}/oast/dns/tokens/${encodeURIComponent(tokenRef)}/receipt`, { query_ids: queryIds });
  if (opts.json) { printJson(res); return; }
  process.stdout.write(`${pc.green('Signed OAST DNS receipt created')}: ${res.receipt.id}\n  artifact: ${res.artifactId}\n  queries: ${res.receipt.queryCount}\n  dns token: ${res.receipt.dnsTokenId}\n  fqdn: ${res.receipt.fqdn}\n`);
}

export async function oastRevokeDns(client: ApiClient, taskId: string, tokenRef: string, opts: CliOptions): Promise<void> {
  const res = await client.delete<{ ok: boolean; token: OastDnsToken }>(`/api/tasks/${encodeURIComponent(taskId)}/oast/dns/tokens/${encodeURIComponent(tokenRef)}`);
  if (opts.json) { printJson(res); return; }
  process.stdout.write(`${pc.green('OAST DNS token revoked')}: ${res.token.id} (${res.token.fqdn}); new DNS queries receive NXDOMAIN.\n`);
}
