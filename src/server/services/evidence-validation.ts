import { sha256 } from '../crypto.js';
import { formatTrafficEvidence } from '../repositories/findings.js';
import type { Finding, HttpTraffic, PromotionRetest, Task } from '../../shared/types.js';
import type { TrafficRepo } from '../repositories/traffic.js';
import type { TaskRepo } from '../repositories/tasks.js';
import type { ArtifactRow } from '../repositories/tasks.js';
import type { OastService, VerifiedOastDnsReceipt, VerifiedOastReceipt } from './oast.js';
import { analyzeVulnerabilityEvidence, inspectArtifact, validateImpactEvidenceDeterministically, type ArtifactInspection, type EvidenceCheck } from './evidence-analysis.js';

export type { EvidenceCheck } from './evidence-analysis.js';
export { analyzeVulnerabilityEvidence, inspectArtifact, validateImpactEvidenceDeterministically } from './evidence-analysis.js';

const PLACEHOLDER_RE = /^(?:n\/?a|none|unknown|not applicable|todo|tbd|test|short|\.+|-+)$/i;

function meaningful(value: unknown, min = 15): boolean {
  const s = String(value ?? '').trim();
  return s.length >= min && !PLACEHOLDER_RE.test(s);
}

export function looksLikeOastDnsReceiptArtifact(row: Pick<ArtifactRow, 'kind' | 'content_text' | 'title'>, text?: string): boolean {
  const body = text ?? row.content_text ?? '';
  return row.kind === 'oast_dns_receipt' || /"schema"\s*:\s*"drift\.oast\.dns_receipt\/v1"/.test(body) || /\bdrift\.oast\.dns_receipt\/v1\b/.test(body) || /^OAST DNS query receipt/i.test(row.title ?? '');
}

export function looksLikeOastReceiptArtifact(row: Pick<ArtifactRow, 'kind' | 'content_text' | 'title'>, text?: string): boolean {
  const body = text ?? row.content_text ?? '';
  return row.kind === 'oast_receipt' || /"schema"\s*:\s*"drift\.oast\.receipt\/v1"/.test(body) || /\bdrift\.oast\.receipt\/v1\b/.test(body) || /^OAST interaction receipt/i.test(row.title ?? '') || looksLikeOastDnsReceiptArtifact(row, text);
}

/** Verify every artifact that claims to be an OAST receipt against the appropriate collaborator ledger/signature (HTTP and DNS channels stay separate). */
export function verifyOastReceiptArtifacts(taskId: string, rows: Array<ArtifactRow | undefined>, oast?: OastService): { verified: VerifiedOastReceipt[]; verifiedDns: VerifiedOastDnsReceipt[]; problems: string[]; httpProblems: string[]; dnsProblems: string[] } {
  const verified: VerifiedOastReceipt[] = [];
  const verifiedDns: VerifiedOastDnsReceipt[] = [];
  const problems: string[] = [];
  const httpProblems: string[] = [];
  const dnsProblems: string[] = [];
  for (const row of rows) {
    if (!row) continue;
    if (!looksLikeOastReceiptArtifact(row)) continue;
    const isDns = looksLikeOastDnsReceiptArtifact(row);
    if (!oast) {
      const msg = `artifact ${row.id} claims to be an OAST ${isDns ? 'DNS ' : ''}receipt but the OAST verifier is unavailable`;
      problems.push(msg);
      (isDns ? dnsProblems : httpProblems).push(msg);
      continue;
    }
    if (isDns) {
      const res = oast.verifyDnsReceiptArtifact(row.task_id, row);
      if (!res.ok) { const msg = `artifact ${row.id} OAST DNS receipt failed verification: ${res.error}`; problems.push(msg); dnsProblems.push(msg); }
      else verifiedDns.push(res.verified);
    } else {
      const res = oast.verifyReceiptArtifact(row.task_id, row);
      if (!res.ok) { const msg = `artifact ${row.id} OAST receipt failed verification: ${res.error}`; problems.push(msg); httpProblems.push(msg); }
      else verified.push(res.verified);
    }
  }
  return { verified, verifiedDns, problems, httpProblems, dnsProblems };
}

function validateFreshEvidenceSet(input: {
  task: Task;
  role: 'verifier' | 'retest';
  sessionId: string;
  runId: string | null;
  trafficIds: string[];
  artifactIds: string[];
  finding: Finding;
  minimumTimestamp: string;
  avoidIds: Set<string>;
  traffic: TrafficRepo;
  tasks: TaskRepo;
  oast?: OastService;
}): { problems: string[]; freshTraffic: HttpTraffic[]; artifactTexts: string[]; verifiedOastReceipts: VerifiedOastReceipt[]; verifiedOastDnsReceipts: VerifiedOastDnsReceipt[]; oastProblems: string[]; oastDnsProblems: string[]; freshCount: number; inspectedArtifacts: ArtifactInspection[]; checked: string[] } {
  const { task, role, sessionId, runId, finding, minimumTimestamp, avoidIds } = input;
  const problems: string[] = [];
  const freshTraffic: HttpTraffic[] = [];
  const artifactTexts: string[] = [];
  const inspectedArtifacts: ArtifactInspection[] = [];
  const verifiedOastReceipts: VerifiedOastReceipt[] = [];
  const verifiedOastDnsReceipts: VerifiedOastDnsReceipt[] = [];
  const oastProblems: string[] = [];
  const oastDnsProblems: string[] = [];
  const checked: string[] = [];
  let freshCount = 0;
  if (!sessionId) problems.push(`no independent ${role} sessionId is recorded on the evidence (session ownership cannot be verified)`);
  for (const id of input.trafficIds) {
    const tr = input.traffic.get(id);
    if (!tr) { problems.push(`traffic ${id} not found`); continue; }
    if (tr.taskId !== task.id) problems.push(`traffic ${id} belongs to another task`);
    if (tr.role !== role) problems.push(`traffic ${id} captured by role ${tr.role}, not ${role}`);
    if (!sessionId) problems.push(`traffic ${id} cannot be bound to a ${role} session because sessionId is missing`);
    else if (tr.sessionId !== sessionId) problems.push(`traffic ${id} session mismatch (expected ${sessionId}, got ${tr.sessionId ?? 'none'})`);
    if (runId && tr.runId !== runId) problems.push(`traffic ${id} run mismatch (expected ${runId}, got ${tr.runId ?? 'none'})`);
    if (tr.ts < finding.createdAt) problems.push(`traffic ${id} predates finding (${tr.ts} < ${finding.createdAt})`);
    if (tr.ts < minimumTimestamp) problems.push(`traffic ${id} predates this ${role} attempt (${tr.ts} < ${minimumTimestamp})`);
    if (avoidIds.has(id)) problems.push(`traffic ${id} reuses evidence captured in an earlier stage`);
    if (tr.role === role && sessionId && tr.sessionId === sessionId && (!runId || tr.runId === runId) && tr.ts >= finding.createdAt && tr.ts >= minimumTimestamp && !avoidIds.has(id)) {
      freshCount++; freshTraffic.push(tr); checked.push(`traffic:${id}`);
    } else if (tr.role === role && tr.sessionId === sessionId) {
      freshTraffic.push(tr);
    }
  }
  for (const id of input.artifactIds) {
    const row = input.tasks.getArtifactRow(id);
    if (!row) { problems.push(`artifact ${id} not found`); continue; }
    if (row.task_id !== task.id) problems.push(`artifact ${id} belongs to another task`);
    if (row.role !== role) problems.push(`artifact ${id} created by role ${row.role}, not ${role}`);
    if (!sessionId) problems.push(`artifact ${id} cannot be bound to a ${role} session because sessionId is missing`);
    else if ((row.session_id ?? null) !== sessionId) problems.push(`artifact ${id} session mismatch (expected ${sessionId}, got ${row.session_id ?? 'none'})`);
    if (runId && (row.run_id ?? null) !== runId) problems.push(`artifact ${id} run mismatch (expected ${runId}, got ${row.run_id ?? 'none'})`);
    if (String(row.created_at ?? '') < finding.createdAt) problems.push(`artifact ${id} predates finding`);
    if (String(row.created_at ?? '') < minimumTimestamp) problems.push(`artifact ${id} predates this ${role} attempt`);
    if (avoidIds.has(id)) problems.push(`artifact ${id} reuses evidence captured in an earlier stage`);
    const inspected = inspectArtifact(row);
    inspectedArtifacts.push(inspected);
    if (!inspected.hashOk) problems.push(`artifact ${id} content integrity failed: ${inspected.detail}`);
    const isFreshArtifact = row.role === role && Boolean(sessionId) && (row.session_id ?? null) === sessionId && (!runId || (row.run_id ?? null) === runId) && String(row.created_at ?? '') >= finding.createdAt && String(row.created_at ?? '') >= minimumTimestamp && !avoidIds.has(id) && inspected.hashOk;
    // Only fresh role/session-owned artifacts may contribute class-specific proof content.
    // Stale/replayed artifacts still go through hash/OAST verification and provenance checks,
    // but their content must never satisfy the vulnerability analyzer.
    if (isFreshArtifact && row.kind !== 'screenshot') artifactTexts.push(inspected.text);
    if (looksLikeOastReceiptArtifact(row, inspected.text)) {
      const isDns = looksLikeOastDnsReceiptArtifact(row, inspected.text);
      if (!input.oast) {
        const msg = `artifact ${id} claims to be an OAST ${isDns ? 'DNS ' : ''}receipt but the OAST verifier is unavailable`;
        problems.push(msg);
        (isDns ? oastDnsProblems : oastProblems).push(msg);
      } else if (isDns) {
        const verified = input.oast.verifyDnsReceiptArtifact(task.id, row);
        if (!verified.ok) { const msg = `artifact ${id} OAST DNS receipt failed verification: ${verified.error}`; problems.push(msg); oastDnsProblems.push(msg); }
        else if (isFreshArtifact) verifiedOastDnsReceipts.push({ ...verified.verified, artifactId: row.id });
      } else {
        const verified = input.oast.verifyReceiptArtifact(task.id, row);
        if (!verified.ok) { const msg = `artifact ${id} OAST receipt failed verification: ${verified.error}`; problems.push(msg); oastProblems.push(msg); }
        else if (isFreshArtifact) verifiedOastReceipts.push({ ...verified.verified, artifactId: row.id });
      }
    }
    if (isFreshArtifact) {
      freshCount++; checked.push(`artifact:${id}`);
    }
  }
  if (!input.trafficIds.length && !input.artifactIds.length) problems.push('no fresh evidence IDs recorded');
  if (freshCount === 0 && (input.trafficIds.length || input.artifactIds.length)) problems.push(`no fresh ${role}-owned evidence captured during this ${role} attempt`);
  return { problems, freshTraffic, artifactTexts, verifiedOastReceipts, verifiedOastDnsReceipts, oastProblems, oastDnsProblems, freshCount, inspectedArtifacts, checked };
}

function validateFindingEvidenceIntegrity(task: Task, finding: Finding, traffic: TrafficRepo, tasks: TaskRepo): string[] {
  const problems: string[] = [];
  if (!finding.evidence.length) problems.push('finding has no evidence items');
  for (const e of finding.evidence) {
    if (!e.sha256) { problems.push(`${e.kind} ${e.id} has no sha256`); continue; }
    if (e.kind === 'traffic') {
      if (!e.trafficId) { problems.push(`traffic evidence ${e.id} has no trafficId`); continue; }
      const tr = traffic.get(e.trafficId);
      if (!tr) { problems.push(`traffic ${e.trafficId} missing for evidence ${e.id}`); continue; }
      if (tr.taskId !== task.id) problems.push(`traffic ${e.trafficId} belongs to another task`);
      const actual = sha256(formatTrafficEvidence(tr));
      if (actual !== e.sha256) problems.push(`traffic ${e.trafficId} sha256 mismatch (evidence ${e.sha256.slice(0, 12)}, recomputed ${actual.slice(0, 12)})`);
    } else if (e.kind === 'artifact' || e.kind === 'screenshot') {
      if (!e.artifactId) { problems.push(`${e.kind} evidence ${e.id} has no artifactId`); continue; }
      const row = tasks.getArtifactRow(e.artifactId);
      if (!row) { problems.push(`artifact ${e.artifactId} missing for evidence ${e.id}`); continue; }
      if (row.task_id !== task.id) problems.push(`artifact ${e.artifactId} belongs to another task`);
      const inspected = inspectArtifact(row, e.sha256);
      if (!inspected.hashOk) problems.push(`artifact ${e.artifactId} integrity failed: ${inspected.detail}`);
    } else if (e.kind === 'note') {
      if (e.contentText === null || e.contentText === undefined) { problems.push(`note evidence ${e.id} has no contentText`); continue; }
      const actual = sha256(e.contentText);
      if (actual !== e.sha256) problems.push(`note ${e.id} sha256 mismatch`);
    } else {
      problems.push(`unsupported evidence kind ${String(e.kind)} for integrity verification`);
    }
  }
  return problems;
}

export function validateRetestEvidenceDeterministically(task: Task, finding: Finding, retest: PromotionRetest | null, traffic: TrafficRepo, tasks: TaskRepo, oast?: OastService): EvidenceCheck[] {
  const checks: EvidenceCheck[] = [];
  const add = (id: string, label: string, passed: boolean, detail: string, blocking = true) => checks.push({ id, label, passed, blocking, detail });
  if (!retest) {
    add('retest_evidence_provenance', 'Automatic retest evidence provenance', false, 'No promotion retest record found');
    return checks;
  }
  const ev = (retest.evidence ?? {}) as Record<string, unknown>;
  const trafficIds = Array.isArray(ev.traffic_ids) ? ev.traffic_ids.map(String) : [];
  const artifactIds = Array.isArray(ev.artifact_ids) ? ev.artifact_ids.map(String) : [];
  const sessionId = typeof ev.sessionId === 'string' ? ev.sessionId : typeof retest.sessionId === 'string' ? retest.sessionId : '';
  const verifyEv = (finding.verification?.evidence ?? {}) as Record<string, unknown>;
  const verifyIds = new Set([...(Array.isArray(verifyEv.traffic_ids) ? verifyEv.traffic_ids.map(String) : []), ...(Array.isArray(verifyEv.artifact_ids) ? verifyEv.artifact_ids.map(String) : [])]);
  const originalIds = new Set(finding.evidence.flatMap((e) => [e.trafficId, e.artifactId].filter(Boolean) as string[]));
  const avoidIds = new Set([...verifyIds, ...originalIds]);
  const minimumTimestamp = retest.createdAt || finding.createdAt;
  const ownershipProblems: string[] = [];
  const retestRunId = typeof retest.runId === 'string' && retest.runId.trim() ? retest.runId.trim() : '';
  const evidenceRunId = typeof ev.runId === 'string' && ev.runId.trim() ? ev.runId.trim() : '';
  if (!retestRunId) ownershipProblems.push(`retest ${retest.id} lacks persisted runId ownership (legacy/interrupted attempt is readable but cannot be promoted automatically; run a fresh retest)`);
  if (!evidenceRunId) ownershipProblems.push('retest evidence lacks runId ownership');
  if (retestRunId && evidenceRunId && retestRunId !== evidenceRunId) ownershipProblems.push(`retest evidence runId mismatch (record ${retestRunId}, evidence ${evidenceRunId})`);
  if (!retest.sessionId) ownershipProblems.push(`retest ${retest.id} lacks persisted sessionId ownership`);
  if (!sessionId) ownershipProblems.push('retest evidence lacks sessionId ownership');
  if (retest.sessionId && sessionId && retest.sessionId !== sessionId) ownershipProblems.push(`retest evidence sessionId mismatch (record ${retest.sessionId}, evidence ${sessionId})`);
  if (!['running', 'completed'].includes(retest.status)) ownershipProblems.push(`retest ${retest.id} is not an active/completed attempt (status=${retest.status}); stale or failed attempt evidence cannot prove provenance`);
  if (retest.taskId !== task.id) ownershipProblems.push(`retest ${retest.id} belongs to task ${retest.taskId}, not ${task.id}`);
  if (retest.findingId !== finding.id) ownershipProblems.push(`retest ${retest.id} belongs to finding ${retest.findingId}, not ${finding.id}`);
  // Require exact run/session binding on every evidence row; pass an explicit sentinel when missing so validateFreshEvidenceSet never skips run checks.
  const strictRunId = retestRunId || '__missing_retest_run_id__';
  const set = validateFreshEvidenceSet({ task, role: 'retest', sessionId, runId: strictRunId, trafficIds, artifactIds, finding, minimumTimestamp, avoidIds, traffic, tasks, oast });
  const overlap = [...trafficIds, ...artifactIds].filter((id) => avoidIds.has(id));
  if (overlap.length) set.problems.push(`retest evidence reuses original/verification evidence: ${overlap.join(', ')}`);
  const problems = [...new Set([...ownershipProblems, ...set.problems])];
  add('retest_evidence_provenance', 'Automatic retest evidence IDs exist, belong to this task/retest session, postdate the finding and retest attempt, not reused from earlier stages, and artifact bytes verify', problems.length === 0 && set.freshCount > 0, problems.length ? problems.slice(0, 4).join('; ') : `${set.freshCount} fresh retest-owned evidence item(s) verified`);
  add('oast_receipt_authenticity', 'Any OAST HTTP receipt artifacts are signed and match persisted collaborator interactions', set.oastProblems.length === 0, set.oastProblems.length ? set.oastProblems.slice(0, 3).join('; ') : set.verifiedOastReceipts.length ? `${set.verifiedOastReceipts.length} signed OAST HTTP receipt(s) verified against collaborator ledger (${set.verifiedOastReceipts.map((r) => `${r.receiptId}:${r.interactions.length}`).join(', ')})` : 'no OAST HTTP receipt artifacts supplied');
  add('oast_dns_receipt_authenticity', 'Any OAST DNS receipt artifacts are signed and match persisted DNS collaborator queries', set.oastDnsProblems.length === 0, set.oastDnsProblems.length ? set.oastDnsProblems.slice(0, 3).join('; ') : set.verifiedOastDnsReceipts.length ? `${set.verifiedOastDnsReceipts.length} signed OAST DNS receipt(s) verified against DNS collaborator ledger (${set.verifiedOastDnsReceipts.map((r) => `${r.receiptId}:${r.queries.length}`).join(', ')})` : 'no OAST DNS receipt artifacts supplied');
  const vcheck = analyzeVulnerabilityEvidence({ category: finding.category, traffic: set.freshTraffic, artifactTexts: set.artifactTexts, oastReceipts: set.verifiedOastReceipts, oastDnsReceipts: set.verifiedOastDnsReceipts, stage: 'retest' });
  add('retest_vulnerability_evidence', 'Fresh retest evidence demonstrates the claimed vulnerability behavior with class-specific observable proof', vcheck.passed, vcheck.detail);
  return checks;
}

/** Backwards-compatible export: delegates to the class-specific evidence analyzer (reasoning is intentionally not accepted as proof). */
export function vulnerabilitySpecificEvidence(category: string, traffic: HttpTraffic[], _hasArtifact: boolean, _reasoning: string, stage: 'verification' | 'retest'): { passed: boolean; detail: string } {
  return analyzeVulnerabilityEvidence({ category, traffic, artifactTexts: [], stage });
}

export function validateVerificationEvidenceDeterministically(task: Task, finding: Finding, traffic: TrafficRepo, tasks: TaskRepo, oast?: OastService): EvidenceCheck[] {
  const checks: EvidenceCheck[] = [];
  const add = (id: string, label: string, passed: boolean, detail: string, blocking = true) => checks.push({ id, label, passed, blocking, detail });
  const ver = (finding.verification ?? {}) as Record<string, unknown>;
  const ev = (ver.evidence ?? {}) as Record<string, unknown>;
  const trafficIds = Array.isArray(ev.traffic_ids) ? ev.traffic_ids.map(String) : [];
  const artifactIds = Array.isArray(ev.artifact_ids) ? ev.artifact_ids.map(String) : [];
  const sessionId = typeof ev.sessionId === 'string' ? ev.sessionId : typeof ver.sessionId === 'string' ? ver.sessionId : '';
  const runId = typeof ev.runId === 'string' && ev.runId ? ev.runId : null;
  const originalIds = new Set(finding.evidence.flatMap((e) => [e.trafficId, e.artifactId].filter(Boolean) as string[]));
  const set = validateFreshEvidenceSet({ task, role: 'verifier', sessionId, runId, trafficIds, artifactIds, finding, minimumTimestamp: finding.createdAt, avoidIds: originalIds, traffic, tasks, oast });
  const problems = [...new Set(set.problems)];
  add('evidence_provenance', 'Verification evidence IDs exist, belong to this task/verifier session/run, postdate the finding, are fresh and not reused from assessment', problems.length === 0 && set.freshCount > 0, problems.length ? problems.slice(0, 5).join('; ') : `${set.freshCount} fresh verifier-owned evidence item(s) verified (${set.checked.slice(0, 5).join(', ')})`);

  const hashProblems = validateFindingEvidenceIntegrity(task, finding, traffic, tasks);
  add('evidence_hash_integrity', 'Referenced evidence traffic content, artifact file bytes and note content recompute to recorded hashes', finding.evidence.length > 0 && hashProblems.length === 0, hashProblems.length ? hashProblems.slice(0, 5).join('; ') : `${finding.evidence.length} evidence item(s) integrity verified from underlying content/files`);

  const flagChecks: Array<[string, string, unknown]> = [['negative_control', 'Negative/baseline control meaningful', ev.negative_control], ['impact_assessment', 'Impact assessment meaningful', ev.impact_assessment], ['security_relevance', 'Security relevance affirmed', ev.security_relevant], ['reproduced', 'Reproduction affirmed', ev.reproduced]];
  for (const [id, label, val] of flagChecks) {
    if (id === 'security_relevance') add(id, label, val === true, `security_relevant=${String(val)}`);
    else if (id === 'reproduced') add(id, label, val !== false, `reproduced=${String(val)}`);
    else add(id, label, meaningful(val, 15), meaningful(val, 15) ? 'Meaningful control/impact recorded' : `Missing or placeholder control/impact: ${String(val ?? '').slice(0, 80)}`);
  }
  add('oast_receipt_authenticity', 'Any OAST HTTP receipt artifacts are signed and match persisted collaborator interactions', set.oastProblems.length === 0, set.oastProblems.length ? set.oastProblems.slice(0, 3).join('; ') : set.verifiedOastReceipts.length ? `${set.verifiedOastReceipts.length} signed OAST HTTP receipt(s) verified against collaborator ledger (${set.verifiedOastReceipts.map((r) => `${r.receiptId}:${r.interactions.length}`).join(', ')})` : 'no OAST HTTP receipt artifacts supplied');
  add('oast_dns_receipt_authenticity', 'Any OAST DNS receipt artifacts are signed and match persisted DNS collaborator queries', set.oastDnsProblems.length === 0, set.oastDnsProblems.length ? set.oastDnsProblems.slice(0, 3).join('; ') : set.verifiedOastDnsReceipts.length ? `${set.verifiedOastDnsReceipts.length} signed OAST DNS receipt(s) verified against DNS collaborator ledger (${set.verifiedOastDnsReceipts.map((r) => `${r.receiptId}:${r.queries.length}`).join(', ')})` : 'no OAST DNS receipt artifacts supplied');
  const v = analyzeVulnerabilityEvidence({ category: finding.category, traffic: set.freshTraffic, artifactTexts: set.artifactTexts, oastReceipts: set.verifiedOastReceipts, oastDnsReceipts: set.verifiedOastDnsReceipts, stage: 'verification' });
  add('vulnerability_specific_evidence', 'Fresh verification evidence demonstrates class-specific observable security behavior (paired controls, persisted/state proof; reasoning alone rejected)', v.passed, v.detail);
  return checks;
}

/** Deterministic check that a finding's evidence rows have not been tampered with (used by gate and integrity API). Recomputes hashes from content and actual artifact files. */
export function recomputeFindingEvidenceIntegrity(finding: Finding, traffic: TrafficRepo, tasks: TaskRepo): Array<{ id: string; kind: string; ok: boolean; detail: string; expected: string; actual: string }> {
  return finding.evidence.map((e) => {
    let actual = '';
    let detail = '';
    let ok = false;
    try {
      if (e.kind === 'traffic' && e.trafficId) {
        const tr = traffic.get(e.trafficId);
        if (tr) {
          actual = sha256(formatTrafficEvidence(tr));
          if (tr.taskId !== finding.taskId) detail = 'Referenced traffic belongs to another task.';
          else { ok = actual === e.sha256; detail = ok ? 'Traffic record present; rendered capture matches recorded hash.' : 'Traffic content changed or hash mismatch.'; }
        } else detail = 'Referenced traffic record is missing.';
      } else if ((e.kind === 'screenshot' || e.kind === 'artifact') && e.artifactId) {
        const row = tasks.getArtifactRow(e.artifactId);
        if (row) {
          const inspected = inspectArtifact(row, e.sha256);
          actual = inspected.actualSha256;
          ok = inspected.hashOk && row.task_id === finding.taskId;
          detail = row.task_id !== finding.taskId ? 'Referenced artifact belongs to another task.' : inspected.detail;
        } else detail = 'Referenced artifact missing.';
      } else if (e.kind === 'note') {
        actual = sha256(e.contentText ?? '');
        ok = actual === e.sha256;
        detail = ok ? 'Note content matches recorded hash.' : 'Note content changed or hash mismatch.';
      } else { actual = e.sha256; ok = false; detail = 'Unsupported or incomplete evidence item cannot be integrity-verified.'; }
    } catch (err) { detail = (err as Error).message; }
    return { id: e.id, kind: e.kind, ok, detail, expected: e.sha256, actual };
  });
}
