import { ApiClient, getClient, type CliOptions } from '../client.js';
import type { ProviderPublic, ProviderTestResult } from '../../shared/types.js';
import { fmtDate, pc, printJson, statusColor, table, truncate } from '../render.js';
import { promptHidden, readStdinAll } from '../prompt.js';

async function resolveKey(opts: { key?: string; keyStdin?: boolean }, label = 'API key (leave empty to configure later): '): Promise<string | undefined> {
  if (opts.keyStdin) return await readStdinAll();
  if (opts.key !== undefined) return opts.key;
  if (process.stdin.isTTY) {
    const k = await promptHidden(label);
    return k;
  }
  return undefined;
}

export async function providersList(client: ApiClient, opts: CliOptions): Promise<void> {
  const list = await client.get<ProviderPublic[]>('/api/providers');
  if (opts.json) {
    printJson(list);
    return;
  }
  if (!list.length) {
    process.stdout.write('No providers configured. Add one with: drift providers add --kind tokenrouter\n');
    return;
  }
  process.stdout.write(
    table(
      ['', 'ID', 'Name', 'Kind', 'API', 'Key', 'Models', 'Last test', 'Base URL'],
      list.map((p) => [
        p.isDefault ? pc.cyan('*') : ' ',
        p.id,
        p.name,
        p.kind,
        p.apiType,
        p.hasKey ? pc.green(`set ${p.keyHint}`) : pc.yellow('missing'),
        p.models.length || '—',
        p.lastTestedAt ? `${p.lastTestOk ? pc.green('ok') : pc.red('fail')} ${fmtDate(p.lastTestedAt)}` : pc.dim('never'),
        truncate(p.baseUrl, 44),
      ]),
    ) + '\n',
  );
  process.stdout.write(pc.dim('\n* = default provider. Set a key with: drift providers set-key <id>\n'));
}

export async function providersShow(client: ApiClient, id: string, opts: CliOptions): Promise<void> {
  const p = await client.get<ProviderPublic>(`/api/providers/${encodeURIComponent(id)}`);
  if (opts.json) {
    printJson(p);
    return;
  }
  process.stdout.write(`\n${pc.bold(p.name)} ${pc.dim(p.id)}${p.isDefault ? ' ' + pc.cyan('(default)') : ''}\n`);
  process.stdout.write(`  Kind:        ${p.kind}\n  API type:    ${p.apiType}\n  Base URL:    ${p.baseUrl}\n  API key:     ${p.hasKey ? pc.green('configured ' + p.keyHint) : pc.yellow('not configured')}\n  Default model: ${p.defaultModel || '—'}\n  Last test:   ${p.lastTestedAt ? `${p.lastTestOk ? pc.green('ok') : pc.red('failed')} — ${p.lastTestMessage} (${fmtDate(p.lastTestedAt)})` : 'never'}\n`);
  if (p.models.length) {
    process.stdout.write(`\n  Models (${p.models.length}):\n` + p.models.map((m) => `    - ${m.id}${m.id === p.defaultModel ? pc.cyan(' (default)') : ''}${m.contextWindow ? pc.dim(`  ctx ${m.contextWindow}`) : ''}`).join('\n') + '\n');
  }
  process.stdout.write('\n');
}

export async function providersAdd(client: ApiClient, opts: CliOptions & { name?: string; kind?: string; baseUrl?: string; apiType?: string; key?: string; keyStdin?: boolean; defaultModel?: string; model?: string[]; default?: boolean }): Promise<void> {
  const key = await resolveKey(opts);
  const body: Record<string, unknown> = {
    kind: opts.kind || 'tokenrouter',
    name: opts.name,
    baseUrl: opts.baseUrl,
    apiType: opts.apiType,
    apiKey: key,
    defaultModel: opts.defaultModel,
    models: opts.model?.map((id) => ({ id })),
    isDefault: Boolean(opts.default),
  };
  const created = await client.post<ProviderPublic>('/api/providers', body);
  if (opts.json) {
    printJson(created);
    return;
  }
  process.stdout.write(`${pc.green('Provider created')}: ${created.name} ${pc.dim(created.id)} (${created.kind}, ${created.baseUrl})\n`);
  if (!created.hasKey) process.stdout.write(pc.yellow(`No API key stored yet. Set one with: drift providers set-key ${created.id}\n`));
  process.stdout.write(`Test the connection with: drift providers test ${created.id}\n`);
}

export async function providersUpdate(client: ApiClient, id: string, opts: CliOptions & { name?: string; kind?: string; baseUrl?: string; apiType?: string; key?: string; keyStdin?: boolean; defaultModel?: string; default?: boolean }): Promise<void> {
  const body: Record<string, unknown> = {};
  if (opts.name !== undefined) body.name = opts.name;
  if (opts.kind !== undefined) body.kind = opts.kind;
  if (opts.baseUrl !== undefined) body.baseUrl = opts.baseUrl;
  if (opts.apiType !== undefined) body.apiType = opts.apiType;
  if (opts.defaultModel !== undefined) body.defaultModel = opts.defaultModel;
  if (opts.default) body.isDefault = true;
  const key = await resolveKey(opts, 'New API key (leave empty to keep current): ');
  if (key) body.apiKey = key;
  const updated = await client.patch<ProviderPublic>(`/api/providers/${encodeURIComponent(id)}`, body);
  if (opts.json) {
    printJson(updated);
    return;
  }
  process.stdout.write(`${pc.green('Provider updated')}: ${updated.name} ${pc.dim(updated.id)}\n`);
}

export async function providersSetKey(client: ApiClient, id: string, opts: CliOptions & { key?: string; keyStdin?: boolean }): Promise<void> {
  const key = await resolveKey(opts, 'API key: ');
  if (!key) {
    process.stderr.write('No API key provided. Use --key-stdin, --key, or run interactively.\n');
    process.exitCode = 1;
    return;
  }
  const updated = await client.patch<ProviderPublic>(`/api/providers/${encodeURIComponent(id)}`, { apiKey: key });
  if (opts.json) {
    printJson(updated);
    return;
  }
  process.stdout.write(`${pc.green('API key stored (encrypted at rest)')} for ${updated.name} ${pc.dim(updated.id + ' ' + updated.keyHint)}\n`);
}

export async function providersTest(client: ApiClient, id: string, opts: CliOptions): Promise<void> {
  const result = await client.post<ProviderTestResult>(`/api/providers/${encodeURIComponent(id)}/test`, {}, { timeoutMs: 60000 });
  if (opts.json) {
    printJson(result);
    if (!result.ok) process.exitCode = 1;
    return;
  }
  if (result.ok) {
    process.stdout.write(`${pc.green('✔ Connection OK')} — ${result.message}${result.latencyMs !== undefined ? pc.dim(` (${result.latencyMs}ms)`) : ''}\n`);
    if (result.models?.length) {
      process.stdout.write(pc.dim(`Models refreshed: ${result.models.slice(0, 12).map((m) => m.id).join(', ')}${result.models.length > 12 ? `, … (+${result.models.length - 12})` : ''}\n`));
    }
  } else {
    process.stderr.write(`${pc.red('✘ Connection failed')} — ${result.message}\n`);
    process.exitCode = 1;
  }
}

export async function providersModels(client: ApiClient, id: string, opts: CliOptions): Promise<void> {
  const p = await client.get<ProviderPublic>(`/api/providers/${encodeURIComponent(id)}`);
  if (opts.json) {
    printJson(p.models);
    return;
  }
  if (!p.models.length) {
    process.stdout.write('No models cached. Run: drift providers refresh ' + p.id + '\n');
    return;
  }
  process.stdout.write(`\n${pc.bold(p.name)} models (${p.models.length}) — default: ${p.defaultModel || '—'}\n\n`);
  for (const m of p.models) {
    process.stdout.write(`  ${m.id === p.defaultModel ? pc.cyan('*') : ' '} ${m.id}${m.name ? pc.dim('  ' + m.name) : ''}${m.contextWindow ? pc.dim(`  ctx ${m.contextWindow}`) : ''}${m.source === 'seed' ? pc.dim('  (seed — refresh with key for live catalogue)') : ''}\n`);
  }
  process.stdout.write('\n');
}

export async function providersDefault(client: ApiClient, id: string, opts: CliOptions): Promise<void> {
  const p = await client.post<ProviderPublic>(`/api/providers/${encodeURIComponent(id)}/default`, {});
  if (opts.json) printJson(p);
  else process.stdout.write(`${pc.green('Default provider set')}: ${p.name} ${pc.dim(p.id)}\n`);
}

export async function providersDelete(client: ApiClient, id: string, opts: CliOptions): Promise<void> {
  await client.delete(`/api/providers/${encodeURIComponent(id)}`);
  if (opts.json) printJson({ ok: true });
  else process.stdout.write(`${pc.green('Provider deleted')}: ${id}\n`);
}

export { getClient, statusColor };

export async function providersProbe(client: ApiClient, id: string, opts: CliOptions & { model?: string; thinking?: string }): Promise<void> {
  const result = await client.post<Record<string, any>>(`/api/providers/${encodeURIComponent(id)}/probe`, { model: opts.model, thinking: opts.thinking }, { timeoutMs: 120000 });
  if (opts.json) { printJson(result); if (!result.ok) process.exitCode = 1; return; }
  process.stdout.write(`\n${pc.bold('Model probe')} — ${result.providerName ?? id} / ${result.model ?? '—'} (${result.ok ? pc.green('ready') : pc.red('failed')})\n`);
  if (result.capabilities) {
    const caps = result.capabilities;
    process.stdout.write(`  chat=${caps.chat}  streaming=${caps.streaming}  toolCalling=${caps.toolCalling}  structuredJson=${caps.structuredJson}  reasoningParameter=${caps.reasoningParameter}\n`);
  }
  for (const step of result.steps ?? []) {
    process.stdout.write(`  ${step.ok ? pc.green('✔') : pc.red('✘')} ${String(step.name).padEnd(20)} ${step.latencyMs !== undefined ? `${step.latencyMs}ms` : ''} ${step.status ? `HTTP ${step.status}` : ''} ${step.error ? pc.dim(String(step.error).slice(0, 140)) : ''}\n`);
  }
  process.stdout.write(`  ${result.message ?? ''}\n\n`);
  if (!result.ok) process.exitCode = 1;
}
