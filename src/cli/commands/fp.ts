import { ApiClient, type CliOptions } from '../client.js';
import { fmtDate, pc, printJson, statusColor, table, truncate } from '../render.js';

export async function fpMine(client: ApiClient, opts: CliOptions): Promise<void> {
  const res = await client.post<any>('/api/fp/mine', {});
  if (opts.json) { printJson(res); return; }
  process.stdout.write(`${pc.green('False-positive pattern mining complete')}\n`);
  process.stdout.write(`  findings=${res.analyzedFindings} corpusMembers=${res.corpusMembers} complete=${res.corpusComplete} clusters=${res.clusters}\n`);
  process.stdout.write(`  eligible=${res.eligibleClusters} created=${res.created} updated=${res.updated} skippedCurated=${res.skippedCurated} skippedSmall=${res.skippedSmall} skippedSingleTask=${res.skippedSingleTask}\n`);
  process.stdout.write(pc.dim('  Discovered patterns are PENDING candidates only; confirm with `drift fp confirm <id>` before they influence lessons.\n'));
  if ((res.patterns ?? []).length) {
    process.stdout.write('\n' + table(
      ['ID', 'Status', 'Category', 'Members', 'Tasks', 'Representative'],
      res.patterns.map((p: any) => [p.id, statusColor(p.status), p.category, p.memberCount, p.distinctTasks, truncate(p.representativeText, 72)]),
      { maxWidth: 72 },
    ) + '\n');
  }
}

export async function fpDiscovered(client: ApiClient, opts: CliOptions & { status?: string; category?: string; limit?: number }): Promise<void> {
  const qs = new URLSearchParams();
  if (opts.status) qs.set('status', opts.status);
  if (opts.category) qs.set('category', opts.category);
  if (opts.limit) qs.set('limit', String(opts.limit));
  const data = await client.get<any>(`/api/fp/discovered?${qs.toString()}`);
  if (opts.json) { printJson(data); return; }
  const patterns = data.patterns ?? [];
  process.stdout.write(`\n${pc.bold('Discovered false-positive patterns')} — pending=${data.counts?.pending ?? 0} confirmed=${data.counts?.confirmed ?? 0} dismissed=${data.counts?.dismissed ?? 0}\n`);
  if (!patterns.length) { process.stdout.write('No discovered patterns. Run `drift fp mine` after rejection history accumulates.\n'); return; }
  process.stdout.write('\n' + table(
    ['ID', 'Status', 'Category', 'Members', 'Tasks', 'First seen', 'Last seen', 'Representative'],
    patterns.map((p: any) => [p.id, statusColor(p.status), p.category, p.memberCount, p.distinctTasks, fmtDate(p.firstSeen), fmtDate(p.lastSeen), truncate(p.representativeText, 64)]),
    { maxWidth: 64 },
  ) + '\n');
}

export async function fpConfirm(client: ApiClient, id: string, opts: CliOptions & { note?: string }): Promise<void> {
  const res = await client.post<any>(`/api/fp/discovered/${encodeURIComponent(id)}/confirm`, { note: opts.note });
  if (opts.json) { printJson(res); return; }
  process.stdout.write(`${pc.green('Discovered pattern confirmed')}: ${res.pattern.id} — it will now appear in lessonsFor() tagged [discovered].\n`);
}

export async function fpDismiss(client: ApiClient, id: string, opts: CliOptions & { note?: string }): Promise<void> {
  const res = await client.post<any>(`/api/fp/discovered/${encodeURIComponent(id)}/dismiss`, { note: opts.note });
  if (opts.json) { printJson(res); return; }
  process.stdout.write(`${pc.green('Discovered pattern dismissed')}: ${res.pattern.id} — kept for audit; it will not influence lessonsFor().\n`);
}

export async function fpImpact(client: ApiClient, opts: CliOptions): Promise<void> {
  const data = await client.get<any>('/api/fp/lessons-impact');
  if (opts.json) { printJson(data); return; }
  process.stdout.write(`\n${pc.bold('False-positive lesson impact evaluation')} — rejectedMembers=${data.analyzedRejectedMembers} promoted=${data.analyzedPromotedFindings} confirmedDiscovered=${data.confirmedDiscoveredCount}\n`);
  process.stdout.write(`  confirmed patterns matching rejected corpus=${data.confirmedPatternsMatchedRejected}; potential overreach=${data.confirmedPatternsWithPotentialOverreach}; deterministic detector affected=${data.deterministicDetectorAffected}\n`);
  if ((data.discoveredLessons ?? []).length) {
    process.stdout.write(table(['ID', 'Status', 'Category', 'Members', 'Rejected matches', 'Promoted matches', 'Overreach?'], data.discoveredLessons.map((p: any) => [p.id, p.status, p.category, p.memberCount, p.matchedRejectedMembers, p.promotedFindingsMatched, p.possibleOverreach ? 'YES' : 'no'])) + '\n');
  }
}
export async function fpConflicts(client: ApiClient, opts: CliOptions): Promise<void> {
  const data = await client.get<any>('/api/fp/conflicts');
  if (opts.json) { printJson(data); return; }
  if (!(data.conflicts ?? []).length) { process.stdout.write('No contradictory confirmed/dismissed discovered lessons detected.\n'); return; }
  process.stdout.write(table(['A', 'B', 'Similarity', 'Reason'], data.conflicts.map((c: any) => [c.aId, c.bId, c.similarity, truncate(c.reason, 80)])) + '\n');
}
