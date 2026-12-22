import fs from 'node:fs';
import { ApiClient, type CliOptions } from '../client.js';
import { fmtDate, pc, printJson, statusColor, table, truncate } from '../render.js';

/* ------------------------------- Chat / conversations ------------------------------- */
export async function conversationsList(client: ApiClient, opts: CliOptions): Promise<void> {
  const list = await client.get<any[]>('/api/conversations');
  if (opts.json) { printJson(list); return; }
  if (!list.length) { process.stdout.write('No conversations. Start one: drift chat new --title "Acme hunt"\n'); return; }
  process.stdout.write(table(['ID', 'Title', 'Status', 'Task', 'Policy', 'Updated'], list.map((c) => [c.id, truncate(c.title, 44), statusColor(c.status), c.taskId ?? '—', c.policyId ?? '—', fmtDate(c.updatedAt)]), { maxWidth: 44 }) + '\n');
}

export async function conversationsCreate(client: ApiClient, opts: CliOptions & { title?: string; project?: string }): Promise<void> {
  const conv = await client.post<any>('/api/conversations', { title: opts.title, projectId: opts.project });
  if (opts.json) { printJson(conv); return; }
  process.stdout.write(`${pc.green('Conversation created')}: ${conv.id}\n  ${conv.title}\n  Send: drift chat send ${conv.id} "Start hunting on https://example.com"\n`);
}

export async function conversationsShow(client: ApiClient, id: string, opts: CliOptions): Promise<void> {
  const detail = await client.get<any>(`/api/conversations/${encodeURIComponent(id)}`);
  if (opts.json) { printJson(detail); return; }
  const c = detail.conversation;
  process.stdout.write(`\n${pc.bold(c.title)} ${pc.dim(c.id)}  ${statusColor(c.status)}\n`);
  if (detail.context?.task) process.stdout.write(`  Task: ${detail.context.task.id} — ${detail.context.task.status} (${detail.context.task.phase}, ${detail.context.task.progress}%)\n`);
  if (detail.context?.policy) process.stdout.write(`  Policy: ${detail.context.policy.id} [${detail.context.policy.status}] ${detail.context.policy.sourceType}\n`);
  if (detail.context?.target) process.stdout.write(`  Target: ${detail.context.target}\n`);
  process.stdout.write('\n');
  for (const m of detail.messages ?? []) {
    const label = m.role === 'user' ? pc.cyan('you') : pc.green('drift');
    process.stdout.write(`${pc.dim(m.createdAt?.slice(11, 19) ?? '')} ${label}: ${m.content}\n\n`);
  }
}

export async function conversationsSend(client: ApiClient, id: string, message: string, opts: CliOptions): Promise<void> {
  const res = await client.post<any>(`/api/conversations/${encodeURIComponent(id)}/messages`, { content: message });
  if (opts.json) { printJson(res); return; }
  process.stdout.write(`\n${pc.green('DRIFT')}: ${res.assistantMessage?.content ?? res.reply ?? ''}\n`);
  if (res.taskId) process.stdout.write(pc.dim(`  task: ${res.taskId}`) + '\n');
  process.stdout.write('\n');
}

export async function conversationsDelete(client: ApiClient, id: string, opts: CliOptions): Promise<void> {
  await client.delete(`/api/conversations/${encodeURIComponent(id)}`);
  if (opts.json) printJson({ ok: true }); else process.stdout.write(`${pc.green('Conversation deleted')}: ${id}\n`);
}

/* ------------------------------- Candidate queue ------------------------------- */
export async function candidatesList(client: ApiClient, opts: CliOptions & { project?: string; task?: string; lifecycle?: string; limit?: number }): Promise<void> {
  const qs = new URLSearchParams();
  if (opts.project) qs.set('project_id', opts.project);
  if (opts.task) qs.set('task_id', opts.task);
  if (opts.limit) qs.set('limit', String(opts.limit));
  if (opts.lifecycle) {
    // direct lifecycle query on findings keeps pagination/filtering simple
    qs.set('lifecycle', opts.lifecycle);
    const rows = await client.get<any[]>(`/api/findings?${qs.toString()}`);
    if (opts.json) { printJson(rows); return; }
    process.stdout.write(table(['ID', 'Lifecycle', 'Verification', 'Severity', 'Title'], rows.map((f) => [f.id, f.lifecycle ?? '—', statusColor(f.verificationStatus), f.severity, truncate(f.title, 64)]), { maxWidth: 64 }) + '\n');
    return;
  }
  const q = await client.get<any>(`/api/candidates?${qs.toString()}`);
  if (opts.json) { printJson(q); return; }
  process.stdout.write(`\n${pc.bold('Candidate verification queue')} — ${q.total} internal candidate(s), NOT reportable\n`);
  process.stdout.write(`  By lifecycle: ${Object.entries(q.byLifecycle ?? {}).map(([k, v]) => `${k}=${v}`).join('  ') || '—'}\n`);
  process.stdout.write(`  By stage:     ${Object.entries(q.byStage ?? {}).map(([k, v]) => `${k}=${v}`).join('  ') || '—'}\n`);
  if ((q.items ?? []).length) {
    process.stdout.write('\n' + table(['ID', 'Lifecycle', 'Verification', 'Severity', 'Gate', 'Title'], q.items.map((f: any) => [f.id, f.lifecycle ?? 'candidate', statusColor(f.verificationStatus), f.severity, f.qualityGate?.decision ?? '—', truncate(f.title, 56)]), { maxWidth: 56 }) + '\n');
  }
  process.stdout.write(pc.dim('\nOnly promoted findings appear in `drift findings list`. Inspect lifecycle: drift candidates show <finding-id>\n'));
}

export async function candidatesShow(client: ApiClient, findingId: string, opts: CliOptions): Promise<void> {
  const d = await client.get<any>(`/api/findings/${encodeURIComponent(findingId)}/lifecycle`);
  if (opts.json) { printJson(d); return; }
  const f = d.finding;
  process.stdout.write(`\n${pc.bold(f.title)} ${pc.dim(f.id)}\n  Lifecycle: ${f.lifecycle}  Verification: ${statusColor(f.verificationStatus)}  Policy eligible: ${f.policyEligible}${f.policyReason ? ` (${f.policyReason})` : ''}\n`);
  if (f.cwe) process.stdout.write(`  CWE: ${f.cwe}  CVSS: ${f.cvssScore ?? '—'} ${f.cvssVector ?? ''}\n`);
  if (f.qualityGate) {
    process.stdout.write(`\n  ${pc.bold('Quality gate')}: ${f.qualityGate.decision} (score ${f.qualityGate.score})\n`);
    for (const c of f.qualityGate.checks) process.stdout.write(`    ${c.passed ? pc.green('✔') : pc.red('✘')} ${c.label} — ${c.detail}\n`);
  }
  if (d.promotionRetests?.length) {
    process.stdout.write(`\n  ${pc.bold('Automatic pre-promotion retests')}\n`);
    for (const r of d.promotionRetests) process.stdout.write(`    attempt ${r.attempt}: ${r.status}/${r.verdict ?? '—'} ${r.summary ?? ''}\n`);
  }
  if (d.events?.length) {
    process.stdout.write(`\n  ${pc.bold('Lifecycle events')}\n`);
    for (const e of d.events) process.stdout.write(`    ${fmtDate(e.createdAt)} ${e.stage} → ${e.decision} (${e.actor})\n`);
  }
  if (d.chains?.length) process.stdout.write(`\n  Chains: ${d.chains.map((c: any) => `${c.id} [${c.status}]`).join(', ')}\n`);
  if (d.impacts?.length) process.stdout.write(`  Impact assessments: ${d.impacts.map((x: any) => `${x.id} [${x.status}]`).join(', ')}\n`);
  process.stdout.write('\n');
}

/* ------------------------------- Chains ------------------------------- */
export async function chainsList(client: ApiClient, opts: CliOptions & { task?: string; project?: string; status?: string }): Promise<void> {
  const qs = new URLSearchParams();
  if (opts.task) qs.set('task_id', opts.task);
  if (opts.project) qs.set('project_id', opts.project);
  if (opts.status) qs.set('status', opts.status);
  const list = await client.get<any[]>(`/api/chains?${qs.toString()}`);
  if (opts.json) { printJson(list); return; }
  if (!list.length) { process.stdout.write('No proposed chains. Chains are derived only from independently verified promoted findings.\n'); return; }
  process.stdout.write(table(['ID', 'Status', 'Severity', 'Confidence', 'Components', 'Title'], list.map((c) => [c.id, statusColor(c.status), c.severity, c.confidence, c.componentFindingIds.join(','), truncate(c.title, 56)]), { maxWidth: 56 }) + '\n');
}

export async function chainsShow(client: ApiClient, id: string, opts: CliOptions): Promise<void> {
  const d = await client.get<any>(`/api/chains/${encodeURIComponent(id)}`);
  if (opts.json) { printJson(d); return; }
  const c = d.chain;
  process.stdout.write(`\n${pc.bold(c.title)} ${pc.dim(c.id)}\n  Status: ${statusColor(c.status)}  Severity: ${c.severity}  Confidence: ${c.confidence}\n  Hypothesis: ${c.hypothesis}\n  Combined impact: ${c.combinedImpact}\n`);
  process.stdout.write(`  Prerequisites:\n${(c.prerequisites ?? []).map((p: string) => `    - ${p}`).join('\n')}\n`);
  process.stdout.write(`  Components:\n${(d.components ?? []).map((x: any) => `    ${x.sequenceOrder + 1}. ${x.findingId} [${x.finding?.severity ?? '?'}] ${x.finding?.title ?? '(deleted)'}`).join('\n')}\n`);
  if (c.reasoning) process.stdout.write(`  Reasoning: ${c.reasoning}\n`);
  if (c.limitations) process.stdout.write(`  Limitations: ${c.limitations}\n`);
  process.stdout.write('\n');
}

export async function chainsPropose(client: ApiClient, taskId: string, opts: CliOptions): Promise<void> {
  const res = await client.post<any>(`/api/tasks/${encodeURIComponent(taskId)}/chains/propose`, {});
  if (opts.json) { printJson(res); return; }
  const st = res.stats ? ` [${res.stats.mode}: pairs ${res.stats.evaluatedPairs}/${res.stats.totalPairs}, capability-rejected ${res.stats.capabilityRejectedPairs}]` : '';
  process.stdout.write(`${pc.green('Chain proposals evaluated')}${st}: ${res.created?.length ?? 0} new proposal(s), ${res.chains?.length ?? 0} total.\n  Chain verification still requires a fresh chain-analyst session with evidence; proposals are not findings.\n`);
}

export async function chainsGraph(client: ApiClient, taskId: string, opts: CliOptions): Promise<void> {
  const res = await client.get<any>(`/api/tasks/${encodeURIComponent(taskId)}/chains`);
  if (opts.json) { printJson(res); return; }
  process.stdout.write(`\n${pc.bold('Finding relationship graph')} — ${res.graph?.nodes?.length ?? 0} node(s), ${res.graph?.edges?.length ?? 0} edge(s)\n`);
  for (const e of res.graph?.edges ?? []) process.stdout.write(`  ${e.from} --[${e.relation}]--> ${e.to}\n`);
  process.stdout.write('\n');
}

/* ------------------------------- Impact assessments ------------------------------- */
export async function impactsList(client: ApiClient, opts: CliOptions & { task?: string; project?: string; status?: string }): Promise<void> {
  const qs = new URLSearchParams();
  if (opts.task) qs.set('task_id', opts.task);
  if (opts.project) qs.set('project_id', opts.project);
  if (opts.status) qs.set('status', opts.status);
  const list = await client.get<any[]>(`/api/impact-assessments?${qs.toString()}`);
  if (opts.json) { printJson(list); return; }
  if (!list.length) { process.stdout.write('No impact assessments. They are proposed from promoted findings and independently tested in controlled scope.\n'); return; }
  process.stdout.write(table(['ID', 'Status', 'Type', 'Finding', 'Additional sev', 'Hypothesis'], list.map((x) => [x.id, statusColor(x.status), x.escalationType, x.findingId, x.additionalSeverity ?? '—', truncate(x.hypothesis, 60)]), { maxWidth: 60 }) + '\n');
}

export async function impactsShow(client: ApiClient, id: string, opts: CliOptions): Promise<void> {
  const item = await client.get<any>(`/api/impact-assessments/${encodeURIComponent(id)}`);
  if (opts.json) { printJson(item); return; }
  process.stdout.write(`\n${pc.bold(item.hypothesis)} ${pc.dim(item.id)}\n  Status: ${statusColor(item.status)}  Type: ${item.escalationType}  Finding: ${item.findingId}\n`);
  if (item.finding) process.stdout.write(`  Finding: ${item.finding.title} [${item.finding.severity}]\n`);
  if (item.demonstratedImpact) process.stdout.write(`  Demonstrated impact: ${item.demonstratedImpact}\n`);
  if (item.additionalSeverity) process.stdout.write(`  Additional severity guidance: ${item.additionalSeverity}\n`);
  if (item.reasoning) process.stdout.write(`  Reasoning: ${item.reasoning}\n`);
  if (item.limitations) process.stdout.write(`  Limitations: ${item.limitations}\n`);
  process.stdout.write('\n');
}

export async function impactsPropose(client: ApiClient, taskId: string, opts: CliOptions): Promise<void> {
  const res = await client.post<any>(`/api/tasks/${encodeURIComponent(taskId)}/impacts/propose`, {});
  if (opts.json) { printJson(res); return; }
  const st = res.stats ? ` [${res.stats.mode}: findings ${res.stats.evaluatedFindings}/${res.stats.totalFindings}]` : '';
  process.stdout.write(`${pc.green('Impact hypotheses evaluated')}${st}: ${res.created?.length ?? 0} new, ${res.assessments?.length ?? 0} total.\n`);
}

/* ------------------------------- Policies ------------------------------- */
export async function policiesList(client: ApiClient, opts: CliOptions & { project?: string; target?: string }): Promise<void> {
  const qs = new URLSearchParams();
  if (opts.project) qs.set('project_id', opts.project);
  if (opts.target) qs.set('target', opts.target);
  const list = await client.get<any[]>(`/api/policies?${qs.toString()}`);
  if (opts.json) { printJson(list); return; }
  if (!list.length) { process.stdout.write('No policies. Create manual policy: drift policies add --target app.example.com --text "In scope: app.example.com"\n'); return; }
  process.stdout.write(table(['ID', 'Target', 'Status', 'Source', 'Version', 'Included', 'Excluded', 'Retrieved'], list.map((p) => [p.id, p.target, statusColor(p.status), p.sourceType, p.version, truncate(p.rules?.includedAssets?.join(',') || '—', 30), truncate(p.rules?.excludedAssets?.join(',') || '—', 24), fmtDate(p.retrievedAt)]), { maxWidth: 40 }) + '\n');
}

export async function policiesShow(client: ApiClient, id: string, opts: CliOptions): Promise<void> {
  const d = await client.get<any>(`/api/policies/${encodeURIComponent(id)}`);
  if (opts.json) { printJson(d); return; }
  process.stdout.write(`\n${pc.bold('Policy ' + d.policy.id)} [${d.policy.status}] ${d.policy.target}\n${d.summary}\n`);
  if (d.policy.citations?.length) process.stdout.write(`\nCitations:\n${d.policy.citations.map((c: any) => `  - ${c.url} (${c.title || 'source'})`).join('\n')}\n`);
  process.stdout.write('\n');
}

export async function policiesAdd(client: ApiClient, opts: CliOptions & { target: string; text?: string; file?: string; project?: string; sourceUrl?: string; title?: string }): Promise<void> {
  let text = opts.text ?? '';
  if (opts.file) text = fs.readFileSync(opts.file, 'utf8');
  const res = await client.post<any>('/api/policies', { target: opts.target, text, projectId: opts.project, sourceUrl: opts.sourceUrl, title: opts.title, mode: 'manual' });
  if (opts.json) { printJson(res); return; }
  process.stdout.write(`${pc.green('Manual policy stored')}: ${res.policy.id} [${res.policy.status}] for ${res.policy.target}\n${res.summary}\n`);
}

export async function policiesDiscover(client: ApiClient, opts: CliOptions & { target: string; project?: string; noPlatforms?: boolean }): Promise<void> {
  const res = await client.post<any>('/api/policies', { target: opts.target, projectId: opts.project, mode: 'discover', lookupPlatforms: !opts.noPlatforms }, { timeoutMs: 60000 });
  if (opts.json) { printJson(res); return; }
  process.stdout.write(`${pc.green('Policy discovery completed')}: ${res.policy.id} [${res.policy.status}] source=${res.policy.sourceType}${res.policy.sourceUrl ? ` (${res.policy.sourceUrl})` : ''}\n${res.summary}\n`);
}

export async function policiesUpdate(client: ApiClient, id: string, opts: CliOptions & { status?: string }): Promise<void> {
  const res = await client.patch<any>(`/api/policies/${encodeURIComponent(id)}`, { status: opts.status });
  if (opts.json) { printJson(res); return; }
  process.stdout.write(`${pc.green('Policy updated')}: ${res.policy.id} status=${res.policy.status}\n`);
}

export async function policiesDelete(client: ApiClient, id: string, opts: CliOptions): Promise<void> {
  await client.delete(`/api/policies/${encodeURIComponent(id)}`);
  if (opts.json) printJson({ ok: true }); else process.stdout.write(`${pc.green('Policy deleted')}: ${id}\n`);
}

/* ------------------------------- Prompts & playbooks ------------------------------- */
export async function promptsList(client: ApiClient, opts: CliOptions): Promise<void> {
  const d = await client.get<any>('/api/prompts');
  if (opts.json) { printJson(d); return; }
  process.stdout.write(`\n${pc.bold('Dual prompt system')} — core ${d.core?.version ?? '—'} + ${d.roles?.length ?? 0} versioned role prompts\n`);
  process.stdout.write(table(['Role', 'Title', 'Base', 'Version', 'Playbooks'], d.roles.map((r: any) => [r.id, r.title, r.baseRole, r.version, (r.defaultSkills ?? []).join(', ')]), { maxWidth: 60 }) + '\n');
  if (d.usage?.length) {
    process.stdout.write(pc.bold('\nRendered prompt usage\n') + table(['Role', 'Renders', 'Versions', 'Last used'], d.usage.map((u: any) => [u.agentRole, u.count, (u.versions ?? []).join(','), fmtDate(u.lastUsedAt)]), { maxWidth: 60 }) + '\n');
  }
}

export async function promptsShow(client: ApiClient, idOrRole: string, opts: CliOptions): Promise<void> {
  const d = await client.get<any>('/api/prompts');
  const role = d.definitions?.find((r: any) => r.id === idOrRole) ?? d.definitions?.find((r: any) => r.title.toLowerCase() === idOrRole.toLowerCase());
  if (role) {
    if (opts.json) { printJson(role); return; }
    process.stdout.write(`\n${pc.bold(role.title)} (${role.id}) — ${role.version} · base=${role.baseRole}\n\n${role.identity}\n\n`);
    process.stdout.write(`Responsibilities:\n${role.responsibilities.map((x: string) => `  - ${x}`).join('\n')}\n`);
    process.stdout.write(`Methodology:\n${role.methodology.map((x: string) => `  - ${x}`).join('\n')}\n`);
    process.stdout.write(`Default playbooks: ${(role.defaultSkills ?? []).join(', ') || '—'}\n`);
    return;
  }
  const pv = await client.get<any>(`/api/prompts/${encodeURIComponent(idOrRole)}`);
  if (opts.json) { printJson(pv); return; }
  process.stdout.write(`\nPrompt version ${pv.id} role=${pv.agentRole} version=${pv.version} hash=${pv.hash} task=${pv.taskId ?? '—'}\n\n${pv.systemPrompt}\n`);
}

export async function promptsHistory(client: ApiClient, opts: CliOptions & { task?: string; role?: string; limit?: number }): Promise<void> {
  const qs = new URLSearchParams();
  if (opts.task) qs.set('task_id', opts.task);
  if (opts.role) qs.set('agent_role', opts.role);
  qs.set('limit', String(opts.limit ?? 100));
  const list = await client.get<any[]>(`/api/prompts/history?${qs.toString()}`);
  if (opts.json) { printJson(list); return; }
  process.stdout.write(table(['ID', 'Task', 'Role', 'Version', 'Hash', 'Chars', 'Created'], list.map((p) => [p.id, p.taskId ?? '—', p.agentRole, p.version, p.hash.slice(0, 12), p.approxChars, fmtDate(p.createdAt)]), { maxWidth: 44 }) + '\n');
}


export async function promptsEval(client: ApiClient, opts: CliOptions & { task?: string; role?: string }): Promise<void> {
  const qs = new URLSearchParams();
  if (opts.task) qs.set('task_id', opts.task);
  if (opts.role) qs.set('agent_role', opts.role);
  const d = await client.get<any>(`/api/prompts/evaluation?${qs.toString()}`);
  if (opts.json) { printJson(d); return; }
  process.stdout.write(`\n${pc.bold('Prompt evaluation')} — ${d.promptsEvaluated} rendered prompt(s), average score ${d.averageScore}/100 (${d.method})\n`);
  if (d.byRole?.length) process.stdout.write(table(['Role', 'Renders', 'Avg score', 'Latest version', 'Playbook coverage'], d.byRole.map((r: any) => [r.agentRole, r.count, r.averageScore, r.latestVersion, r.loadedPlaybookCoverage]), { maxWidth: 60 }) + '\n');
  if (d.lowest?.length) process.stdout.write('\nLowest-scoring prompts:\n' + d.lowest.map((x: any) => `  - ${x.promptId} ${x.agentRole} ${x.score}/100 gaps=${x.gaps.join(', ') || 'none'}`).join('\n') + '\n');
}

export async function promptsAb(client: ApiClient, opts: CliOptions & { role: string; a: string; b: string }): Promise<void> {
  const qs = new URLSearchParams({ agent_role: opts.role, version_a: opts.a, version_b: opts.b });
  const d = await client.get<any>(`/api/prompts/ab?${qs.toString()}`);
  if (opts.json) { printJson(d); return; }
  process.stdout.write(`\n${pc.bold('Prompt A/B evaluation')} role=${d.agentRole}\n`);
  process.stdout.write(`Rubric: A=${d.rubric.a} B=${d.rubric.b} delta=${d.rubric.delta} (prompts compared=${d.promptsCompared})\n`);
  process.stdout.write(`Outcomes A: tasks=${d.outcomes.a.tasks} promoted=${d.outcomes.a.promoted} rejected=${d.outcomes.a.rejected}\n`);
  process.stdout.write(`Outcomes B: tasks=${d.outcomes.b.tasks} promoted=${d.outcomes.b.promoted} rejected=${d.outcomes.b.rejected}\n`);
  process.stdout.write(`${d.conclusion}\n${pc.dim(d.liveNote)}\n`);
}

export async function playbooksList(client: ApiClient, opts: CliOptions & { role?: string; query?: string; budget?: number }): Promise<void> {
  const qs = new URLSearchParams();
  if (opts.role) qs.set('agent_role', opts.role);
  if (opts.query) qs.set('q', opts.query);
  if (opts.budget) qs.set('token_budget', String(opts.budget));
  const d = await client.get<any>(`/api/playbooks?${qs.toString()}`);
  if (opts.json) { printJson(d); return; }
  process.stdout.write(`\n${pc.bold('Playbook library')} — ${d.total} playbooks; retrieval selected ${d.retrieval.selected.length} within ${d.retrieval.tokenBudget} tokens (used ≈${d.retrieval.approxTokens})\n`);
  for (const pb of d.playbooks) process.stdout.write(`  - ${pb.name.padEnd(34)} ${Math.round(pb.bytes / 1024)}KB  ${pb.description}\n`);
  if (d.retrieval.selected.length) process.stdout.write('\nRetrieved for query/role:\n' + d.retrieval.selected.map((x: any) => `  - ${x.name} score=${x.score} tokens≈${x.approxTokens}${x.truncated ? ' truncated' : ''} hash=${x.hash.slice(0, 12)}`).join('\n') + '\n');
  if (d.retrieval.omitted.length) process.stdout.write('\nOmitted/not loaded:\n' + d.retrieval.omitted.map((x: any) => `  - ${x.name}: ${x.reason}`).join('\n') + '\n');
}

/* ------------------------------- Planner / exploration ------------------------------- */
export async function explorationView(client: ApiClient, taskId: string, opts: CliOptions & { action?: string; seed?: boolean; node?: string; status?: string }): Promise<void> {
  if (opts.action === 'seed' || opts.seed) {
    const res = await client.post<any>(`/api/tasks/${encodeURIComponent(taskId)}/exploration`, { action: 'seed' });
    if (opts.json) { printJson(res); return; }
    process.stdout.write(`${pc.green('Planner seed requested')}: ${res.created?.length ?? 0} new hypothesis node(s)\n`);
    return;
  }
  if (opts.action === 'update' && opts.node) {
    const res = await client.patch<any>(`/api/tasks/${encodeURIComponent(taskId)}/exploration/${encodeURIComponent(opts.node)}`, { status: opts.status ?? 'done' });
    if (opts.json) { printJson(res); return; }
    process.stdout.write(`${pc.green('Exploration node updated')}: ${res.id} → ${res.status}\n`);
    return;
  }
  const d = await client.get<any>(`/api/tasks/${encodeURIComponent(taskId)}/exploration`);
  if (opts.json) { printJson(d); return; }
  process.stdout.write(`\n${pc.bold('Exploration graph')} ${taskId} — ${d.summary?.total ?? d.nodes?.length ?? 0} node(s)\n`);
  if (d.summary?.byStatus) process.stdout.write(`  Status: ${Object.entries(d.summary.byStatus).map(([k, v]) => `${k}=${v}`).join('  ')}\n`);
  if ((d.frontier ?? []).length) {
    process.stdout.write('\n' + table(['Node', 'Score', 'Specialist', 'Priority', 'Title'], d.frontier.map((x: any) => [x.node?.id ?? x.id, x.score, x.node?.specialist ?? x.specialist ?? '—', x.node?.priority ?? x.priority ?? '—', truncate(x.node?.title ?? x.title ?? '', 64)]), { maxWidth: 64 }) + '\n');
  }
}

/* ------------------------------- Benchmark ------------------------------- */
export async function benchmarkView(client: ApiClient, opts: CliOptions): Promise<void> {
  const d = await client.get<any>('/api/benchmark');
  if (opts.json) { printJson(d); return; }
  if (!d.latest) { process.stdout.write('No benchmark results generated yet.\n'); return; }
  const data = d.latest.data;
  process.stdout.write(`\n${pc.bold('DRIFT benchmark results')} (${d.latest.file})\n`);
  if (data.version) process.stdout.write(`  Version: ${data.version}\n`);
  if (data.generatedAt) process.stdout.write(`  Generated: ${data.generatedAt}\n`);
  if (data.headline) {
    process.stdout.write(pc.bold('  Headline metrics\n'));
    for (const [k, v] of Object.entries(data.headline)) process.stdout.write(`    ${k}: ${String(v)}\n`);
  }
  if (data.datasets) {
    for (const [key, ds] of Object.entries<any>(data.datasets)) {
      process.stdout.write(`\n  ${pc.bold(ds.title ?? key)} (${key}) — ${ds.executed ? pc.green('executed') : pc.yellow('not executed')}\n`);
      if (ds.description) process.stdout.write(pc.dim(`    ${ds.description.slice(0, 240)}\n`));
      if (ds.unavailableReason) process.stdout.write(pc.yellow(`    ${ds.unavailableReason}\n`));
      const metrics = ds.metrics ?? {};
      const scalars = Object.entries(metrics).filter(([, v]) => v === null || ['string', 'number', 'boolean'].includes(typeof v));
      for (const [k, v] of scalars.slice(0, 40)) process.stdout.write(`    ${k}: ${String(v)}\n`);
      if (ds.confidenceIntervals) {
        for (const [k, ci] of Object.entries<any>(ds.confidenceIntervals)) {
          if (ci && typeof ci === 'object' && ci.rate !== undefined && Array.isArray(ci.ci95)) process.stdout.write(`    CI95 ${k}: ${ci.k}/${ci.n} rate=${ci.rate} interval=[${ci.ci95[0]}, ${ci.ci95[1]}]\n`);
        }
      }
    }
  } else {
    const summary = data.summary ?? data.metrics ?? data;
    for (const [k, v] of Object.entries(summary)) {
      if (v && typeof v === 'object') continue;
      process.stdout.write(`  ${k}: ${String(v)}\n`);
    }
  }
  if (Array.isArray(data.limitations) && data.limitations.length) {
    process.stdout.write('\n  ' + pc.bold('Limitations') + '\n');
    for (const l of data.limitations) process.stdout.write(`    - ${l}\n`);
  }
  process.stdout.write('\n');
}


export async function promptsOutcomes(client: ApiClient, opts: CliOptions & { task?: string; role?: string; version?: string }): Promise<void> {
  const qs = new URLSearchParams();
  if (opts.task) qs.set('task_id', opts.task);
  if (opts.role) qs.set('agent_role', opts.role);
  if (opts.version) qs.set('version', opts.version);
  const d = await client.get<any>(`/api/prompts/outcomes?${qs.toString()}`);
  if (opts.json) { printJson(d); return; }
  process.stdout.write(`\n${pc.bold('Prompt outcome linkage')} — ${d.rows?.length ?? 0} role/version/model group(s)\n`);
  if (d.rows?.length) process.stdout.write(table(['Role', 'Version', 'Model', 'Prompts', 'Tasks', 'Promoted', 'Rejected', 'Precision', 'Evidence', 'ValAcc', 'Tools/task', 'Avg ms', 'Cost'], d.rows.slice(0, 50).map((r: any) => [r.agentRole, truncate(r.version, 28), truncate(r.model, 24), r.prompts, r.tasks, r.promoted, r.rejected, r.precision ?? '—', r.evidenceQuality ?? '—', r.validationAccuracy ?? '—', r.toolCallsPerTask ?? '—', r.avgLatencyMs ?? '—', r.costUsd]), { maxWidth: 44 }) + '\n');
  process.stdout.write(pc.dim(d.note ?? '') + '\n');
}
