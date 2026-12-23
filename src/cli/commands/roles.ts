import { ApiClient, type CliOptions } from '../client.js';
import { pc, printJson, table } from '../render.js';

export async function rolesTelemetry(client: ApiClient, opts: CliOptions & { task?: string }): Promise<void> {
  const qs = opts.task ? `?task_id=${encodeURIComponent(opts.task)}` : '';
  const data = await client.get<any>(`/api/roles/telemetry${qs}`);
  if (opts.json) { printJson(data); return; }
  process.stdout.write(`\n${pc.bold('Per-role token telemetry')} — ${data.source}\n`);
  process.stdout.write(`  totals: runs=${data.totals?.runs ?? 0} turns=${data.totals?.turns ?? 0} tokensIn=${data.totals?.tokensIn ?? 0} tokensOut=${data.totals?.tokensOut ?? 0} total=${data.totals?.totalTokens ?? 0} costUsd=${data.totals?.costUsd ?? 0}\n`);
  if ((data.roles ?? []).length) {
    process.stdout.write('\n' + table(
      ['Prompt role', 'Runtime role', 'Runs', 'Turns', 'Tokens in', 'Tokens out', 'Avg in', 'Avg out', 'Cost USD', 'Basis'],
      data.roles.map((r: any) => [r.promptRole, r.role, r.runs, r.turns, r.tokensIn, r.tokensOut, r.avgTokensIn, r.avgTokensOut, r.costUsd, r.costBasis]),
    ) + '\n');
  } else process.stdout.write('No runs recorded yet.\n');
}

export async function rolesAudit(client: ApiClient, opts: CliOptions): Promise<void> {
  const data = await client.get<any>('/api/roles/audit');
  if (opts.json) { printJson(data); return; }
  process.stdout.write(`\n${pc.bold('Role orchestration audit')} — mode=${data.orchestrationMode} leanLlmRoles=${data.leanLlmRoleCount}/${data.leanLlmRoleCap} (${(data.leanLlmSlots ?? []).join(', ')})\n`);
  process.stdout.write(table(
    ['Role', 'Classification', 'Full', 'Lean', 'Lean slot', 'Est. base prompt tokens'],
    data.roles.map((r: any) => [r.id, r.classification, r.fullModeInvocation, r.leanModeInvocation, r.leanLlmSlot ?? '—', r.estimatedBasePromptTokens]),
    { maxWidth: 40 },
  ) + '\n');
}
