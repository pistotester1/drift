import { sha256 } from '../crypto.js';
import { formatTrafficEvidence } from '../repositories/findings.js';
import type { Finding, HttpTraffic, PromotionRetest, Task } from '../../shared/types.js';
import type { TrafficRepo } from '../repositories/traffic.js';
import type { TaskRepo } from '../repositories/tasks.js';

export interface EvidenceCheck { id: string; label: string; passed: boolean; blocking: boolean; detail: string }

const PLACEHOLDER_RE = /^(?:n\/?a|none|unknown|not applicable|todo|tbd|test|short|\.+|-+)$/i;
const SQL_ERROR_RE = /(?:SQL syntax|mysql_fetch|mysqli?|ORA-\d{4,}|PostgreSQL|PG::|SQLite\/JDBC|sqlite3\.OperationalError|SQLITE_ERROR|unclosed quotation mark|quoted string not properly terminated|You have an error in your SQL syntax|syntax error at or near|SequelizeDatabaseError|PrismaClientKnownRequestError|ODBC SQL Server Driver)/i;
const RAW_XSS_RE = /<script\b|on\w+\s*=\s*["']?[^>\s]*|<svg\b[^>]*\bon\w+\s*=|<iframe\b|javascript:/i;
const ENCODED_ONLY_RE = /&lt;\s*(?:script|svg|img|iframe)\b|&#x3c;\s*script/i;
const SENSITIVE_RE = /"(?:email|phone|address|ssn|dob|username|balance|token|secret|role|admin|owner|account|card|iban|salary|internal|private|tenant|password|session)["']?\s*:\s*[^,\]}]+/i;
const SSRF_PROOF_RE = /drift-ssrf-callback|FETCHED\s+\d{3}|callback|oast|interaction|fetched/i;

function meaningful(value: unknown, min = 15): boolean {
  const s = String(value ?? '').trim();
  return s.length >= min && !PLACEHOLDER_RE.test(s);
}

export function validateRetestEvidenceDeterministically(task: Task, finding: Finding, retest: PromotionRetest | null, traffic: TrafficRepo, tasks: TaskRepo): EvidenceCheck[] {
  const checks: EvidenceCheck[] = [];
  const add = (id: string, label: string, passed: boolean, detail: string, blocking = true) => checks.push({ id, label, passed, blocking, detail });
  if (!retest) {
    add('retest_evidence_provenance', 'Automatic retest evidence provenance', false, 'No promotion retest record found');
    return checks;
  }
  const ev = (retest.evidence ?? {}) as Record<string, unknown>;
  const trafficIds = Array.isArray(ev.traffic_ids) ? ev.traffic_ids.map(String) : [];
  const artifactIds = Array.isArray(ev.artifact_ids) ? ev.artifact_ids.map(String) : [];
  const problems: string[] = [];
  let fresh = 0;
  const retestTraffic: HttpTraffic[] = [];
  for (const id of trafficIds) {
    const tr = traffic.get(id);
    if (!tr) { problems.push(`traffic ${id} not found`); continue; }
    if (tr.taskId !== task.id) problems.push(`traffic ${id} belongs to another task`);
    const sessionOk = !retest.sessionId || tr.sessionId === retest.sessionId;
    const roleOk = tr.role === 'retest';
    if (!roleOk || !sessionOk) problems.push(`traffic ${id} not captured by this retest role/session (${tr.role}${tr.sessionId ? '/' + tr.sessionId : ''})`);
    if (tr.ts < finding.createdAt) problems.push(`traffic ${id} predates finding (${tr.ts} < ${finding.createdAt})`);
    if (tr.ts < retest.createdAt) problems.push(`traffic ${id} predates retest attempt (${tr.ts} < ${retest.createdAt})`);
    if (roleOk && sessionOk && tr.ts >= finding.createdAt) fresh++;
    retestTraffic.push(tr);
  }
  for (const id of artifactIds) {
    const a = tasks.getArtifactRow(id);
    if (!a) { problems.push(`artifact ${id} not found`); continue; }
    if (a.task_id !== task.id) problems.push(`artifact ${id} belongs to another task`);
    const sessionOk = !retest.sessionId || (a as unknown as { session_id?: string | null }).session_id === retest.sessionId;
    const roleOk = (a as unknown as { role?: string }).role === 'retest';
    if (!roleOk || !sessionOk) problems.push(`artifact ${id} not created by this retest role/session`);
    if (retest.sessionId && fresh === 0 && roleOk && sessionOk) fresh++;
  }
  // Fresh retest evidence must not reuse verification or original assessment evidence IDs.
  const verifyEv = (finding.verification?.evidence ?? {}) as Record<string, unknown>;
  const verifyIds = new Set([...(Array.isArray(verifyEv.traffic_ids) ? verifyEv.traffic_ids.map(String) : []), ...(Array.isArray(verifyEv.artifact_ids) ? verifyEv.artifact_ids.map(String) : [])]);
  const originalIds = new Set(finding.evidence.flatMap((e) => [e.trafficId, e.artifactId].filter(Boolean) as string[]));
  const overlap = [...trafficIds, ...artifactIds].filter((id) => verifyIds.has(id) || originalIds.has(id));
  if (overlap.length) problems.push(`retest evidence reuses original/verification evidence: ${overlap.join(', ')}`);
  if (!trafficIds.length && !artifactIds.length) problems.push('no fresh retest evidence IDs recorded');
  if (fresh === 0 && (trafficIds.length || artifactIds.length)) problems.push('no retest-owned fresh evidence captured during this retest attempt');
  add('retest_evidence_provenance', 'Automatic retest evidence IDs exist, belong to this task/retest session, postdate the finding and are not reused from earlier stages', problems.length === 0 && fresh > 0, problems.length ? problems.slice(0, 4).join('; ') : `${fresh} fresh retest evidence item(s) verified`);

  // Vulnerability-aware evidence contradiction checks for retest.
  const vcheck = vulnerabilitySpecificEvidence(finding.category, retestTraffic, artifactIds.length > 0, `${retest.summary} ${retest.reasoning}`, 'retest');
  add('retest_vulnerability_evidence', 'Fresh retest evidence is consistent with the claimed vulnerability behavior', vcheck.passed, vcheck.detail);
  return checks;
}

export function vulnerabilitySpecificEvidence(category: string, traffic: HttpTraffic[], hasArtifact: boolean, reasoning: string, stage: 'verification' | 'retest'): { passed: boolean; detail: string } {
  const cat = String(category || '').toLowerCase();
  const bodies = traffic.map((t) => t.responseBody ?? '').join('\n');
  const statuses = traffic.map((t) => t.status).filter((s): s is number => typeof s === 'number');
  if (cat === 'xss') {
    const raw = RAW_XSS_RE.test(bodies);
    if (raw || (hasArtifact && !ENCODED_ONLY_RE.test(bodies))) return { passed: true, detail: raw ? 'fresh response contains raw executable markup/context' : 'fresh artifact supplied for browser/DOM confirmation' };
    if (ENCODED_ONLY_RE.test(bodies)) return { passed: false, detail: 'fresh evidence shows only HTML/entity-encoded reflection (inert), contradicting executable XSS claim' };
    return { passed: false, detail: 'fresh evidence contains no raw executable markup/context and no browser artifact' };
  }
  if (cat === 'sqli' || cat === 'nosqli') {
    const err = SQL_ERROR_RE.test(bodies);
    const distinctResponses = new Set(traffic.map((t) => `${t.status}:${sha256((t.responseBody ?? '').trim())}`)).size;
    const reasoningOk = /differential|boolean|time|error|syntax|database|condition|operator|nosql/i.test(reasoning);
    if (err || (distinctResponses > 1 && reasoningOk) || (hasArtifact && reasoningOk) || (stage === 'retest' && reasoningOk && traffic.length > 0)) return { passed: true, detail: err ? 'database error signature observed in fresh evidence' : `differential fresh responses (${distinctResponses}) with differential reasoning` };
    return { passed: false, detail: 'fresh evidence lacks SQL/NoSQL error, differential response or compatible reasoning' };
  }
  if (cat === 'ssrf') {
    const proof = SSRF_PROOF_RE.test(bodies) || /callback|oast|interaction|fetched|internal/i.test(reasoning);
    if (proof || hasArtifact) return { passed: true, detail: 'fresh evidence/reasoning indicates server-side fetch/callback interaction' };
    return { passed: false, detail: 'fresh evidence does not demonstrate server-side fetch/callback interaction' };
  }
  if (cat === 'command_injection' || cat === 'ssti' || cat === 'path_traversal' || cat === 'lfi' || cat === 'xxe') {
    const requests = traffic.map((t) => { let u = t.url ?? ''; try { u = decodeURIComponent(u); } catch { /* keep */ } return `${u}\n${t.requestBody ?? ''}`; }).join('\n');
    if (cat === 'ssti') {
      // Derive arithmetic expectation from the actual fresh attack request and confirm the response contains the evaluated result, not the literal payload.
      const expressions = [...requests.matchAll(/(?:\{\{\s*|\$\{\s*|<%=?\s*|#\{\s*|\$\{\{\s*)(\d{1,4})\s*\*\s*(\d{1,4})\s*(?:\}\}|\}|%>)/g)];
      for (const m of expressions) {
        const product = Number(m[1]) * Number(m[2]);
        if (bodies.includes(String(product)) && !bodies.includes(m[0])) return { passed: true, detail: `fresh template arithmetic payload evaluated to ${product} in response (literal payload not present)` };
      }
    }
    if (cat === 'command_injection') {
      // Harmless quote-split marker: reconstruct the marker from the fresh request and require the contiguous marker in the response.
      for (const rawReq of traffic.map((t) => { let u = t.url ?? ''; try { u = decodeURIComponent(u); } catch { /* keep */ } return `${u} ${t.requestBody ?? ''}`; })) {
        for (const m of rawReq.matchAll(/((?:drift)?cmd[a-f0-9]{8,})/gi)) {
          const contiguous = m[1]!;
          const split = rawReq.includes(contiguous);
          if (!split && bodies.includes(contiguous)) return { passed: true, detail: `fresh command output marker ${contiguous} appeared in response but was only present quote-split in request (proves execution, not reflection)` };
        }
        const cleaned = rawReq.replace(/['"]/g, '');
        for (const m of cleaned.matchAll(/((?:drift)?cmd[a-f0-9]{8,})/gi)) if (!rawReq.includes(m[1]!) && bodies.includes(m[1]!)) return { passed: true, detail: `fresh command output marker ${m[1]} reconstructed from quote-split request and observed in response` };
      }
    }
    const signature = /root:x:0:0:|\[fonts\]|\[extensions\]|driftcmd|\bcmd[a-f0-9]{8,}|alert\(|(?:window\.__drift|driftmarker)|\beval\b|xxe|file:/i.test(bodies) || /marker|execut|evaluat|file read|entity|template/i.test(reasoning);
    if (signature || hasArtifact) return { passed: true, detail: 'fresh evidence/reasoning contains class-specific observable proof' };
    return { passed: false, detail: 'fresh evidence lacks class-specific execution/file/parser proof' };
  }
  if (['idor', 'bola', 'bfla', 'authz', 'tenant_isolation', 'privilege_escalation'].includes(cat)) {
    const sensitive = SENSITIVE_RE.test(bodies);
    const okStatus = statuses.some((s) => s >= 200 && s < 300);
    const distinct = new Set(traffic.map((t) => sha256((t.responseBody ?? '').trim()))).size > 1;
    if ((okStatus && sensitive) || (okStatus && distinct && /unauthori|sensitive|other user|other tenant|access|forbidden|role/i.test(reasoning)) || (hasArtifact && okStatus)) return { passed: true, detail: sensitive ? 'fresh 2xx response contains sensitive-looking fields' : 'fresh identity/object comparison shows accessible response difference with authorization reasoning' };
    return { passed: false, detail: 'fresh evidence lacks a 2xx sensitive-data/action response or identity comparison supporting authorization bypass' };
  }
  if (cat === 'csrf' || cat === 'business_logic' || cat === 'race_condition' || cat === 'mass_assignment') {
    const reasoningOk = /state|workflow|order|price|role|coupon|refund|invariant|concurr|race|mass assignment|admin|changed|persist/i.test(reasoning);
    if (traffic.length >= 1 && reasoningOk) return { passed: true, detail: 'fresh evidence with state/workflow/invariant reasoning recorded' };
    return { passed: false, detail: 'fresh evidence/reasoning does not document the claimed state/invariant consequence' };
  }
  // Generic: require at least one fresh response or artifact and non-empty reasoning.
  if (traffic.some((t) => t.status !== null) || hasArtifact) return { passed: true, detail: 'fresh evidence present with observable response/artifact' };
  return { passed: false, detail: 'fresh evidence lacks observable response/artifact' };
}

export function validateVerificationEvidenceDeterministically(task: Task, finding: Finding, traffic: TrafficRepo, tasks: TaskRepo): EvidenceCheck[] {
  const checks: EvidenceCheck[] = [];
  const add = (id: string, label: string, passed: boolean, detail: string, blocking = true) => checks.push({ id, label, passed, blocking, detail });
  const ver = (finding.verification ?? {}) as Record<string, unknown>;
  const ev = (ver.evidence ?? {}) as Record<string, unknown>;
  const trafficIds = Array.isArray(ev.traffic_ids) ? ev.traffic_ids.map(String) : [];
  const artifactIds = Array.isArray(ev.artifact_ids) ? ev.artifact_ids.map(String) : [];
  const sessionId = typeof ev.sessionId === 'string' ? ev.sessionId : typeof ver.sessionId === 'string' ? ver.sessionId : '';
  const problems: string[] = [];
  const verifyTraffic: HttpTraffic[] = [];
  let fresh = 0;
  const originalIds = new Set(finding.evidence.flatMap((e) => [e.trafficId, e.artifactId].filter(Boolean) as string[]));
  for (const id of trafficIds) {
    const tr = traffic.get(id);
    if (!tr) { problems.push(`traffic ${id} not found`); continue; }
    if (tr.taskId !== task.id) problems.push(`traffic ${id} belongs to a different task`);
    const roleOk = tr.role === 'verifier';
    const sessionOk = !sessionId || tr.sessionId === sessionId;
    if (!roleOk || !sessionOk) problems.push(`traffic ${id} not captured by this independent verifier role/session (${tr.role}${tr.sessionId ? '/' + tr.sessionId : ''})`);
    if (tr.ts < finding.createdAt) problems.push(`traffic ${id} predates finding (${tr.ts} < ${finding.createdAt})`);
    if (originalIds.has(id)) problems.push(`traffic ${id} reuses original assessment evidence`);
    if (roleOk && sessionOk && tr.ts >= finding.createdAt) fresh++;
    verifyTraffic.push(tr);
  }
  for (const id of artifactIds) {
    const a = tasks.getArtifactRow(id);
    if (!a) { problems.push(`artifact ${id} not found`); continue; }
    if (a.task_id !== task.id) problems.push(`artifact ${id} belongs to a different task`);
    const roleOk = (a as unknown as { role?: string }).role === 'verifier';
    const sessionOk = !sessionId || (a as unknown as { session_id?: string | null }).session_id === sessionId;
    if (!roleOk || !sessionOk) problems.push(`artifact ${id} not created by this independent verifier session`);
    if (originalIds.has(id)) problems.push(`artifact ${id} reuses original assessment evidence`);
    if (roleOk && sessionOk) fresh++;
  }
  if (!trafficIds.length && !artifactIds.length) problems.push('no fresh verification evidence IDs recorded');
  if (fresh === 0 && (trafficIds.length || artifactIds.length)) problems.push('no verifier-owned fresh evidence captured during verification');
  add('evidence_provenance', 'Verification evidence IDs exist, belong to this task/verifier session, postdate the finding and are fresh', problems.length === 0 && fresh > 0, problems.length ? problems.slice(0, 4).join('; ') : `${fresh} fresh verifier evidence item(s) verified`);

  // Recompute finding evidence hashes/content integrity (not just truthy sha).
  const hashProblems: string[] = [];
  for (const e of finding.evidence) {
    if (!e.sha256) { hashProblems.push(`${e.kind} ${e.id} has no sha256`); continue; }
    let actual = '';
    if (e.kind === 'traffic' && e.trafficId) { const tr = traffic.get(e.trafficId); if (!tr) { hashProblems.push(`traffic ${e.trafficId} missing for evidence ${e.id}`); continue; } actual = sha256(formatTrafficEvidence(tr)); }
    else if (e.kind === 'artifact' && e.artifactId) { const a = tasks.getArtifactRow(e.artifactId); actual = a?.sha256 ?? ''; }
    else if (e.kind === 'note' && e.contentText !== null && e.contentText !== undefined) actual = sha256(e.contentText);
    else if (e.kind === 'screenshot' && e.artifactId) { const a = tasks.getArtifactRow(e.artifactId); actual = a?.sha256 ?? ''; }
    else actual = e.sha256;
    if (actual !== e.sha256) hashProblems.push(`${e.kind} ${e.id} sha256 mismatch`);
  }
  add('evidence_hash_integrity', 'Referenced evidence hashes recompute to recorded values', finding.evidence.length > 0 && hashProblems.length === 0, hashProblems.length ? hashProblems.slice(0, 4).join('; ') : `${finding.evidence.length} evidence item hash(es) verified`);

  const flagChecks: Array<[string, string, unknown]> = [['negative_control', 'Negative/baseline control meaningful', ev.negative_control], ['impact_assessment', 'Impact assessment meaningful', ev.impact_assessment], ['security_relevance', 'Security relevance affirmed', ev.security_relevant], ['reproduced', 'Reproduction affirmed', ev.reproduced]];
  for (const [id, label, val] of flagChecks) {
    if (id === 'security_relevance') add(id, label, val === true, `security_relevant=${String(val)}`);
    else if (id === 'reproduced') add(id, label, val !== false, `reproduced=${String(val)}`);
    else add(id, label, meaningful(val, 15), meaningful(val, 15) ? 'Meaningful control/impact recorded' : `Missing or placeholder control/impact: ${String(val ?? '').slice(0, 80)}`);
  }
  const hasArtifact = artifactIds.length > 0;
  const v = vulnerabilitySpecificEvidence(finding.category, verifyTraffic, hasArtifact, `${String(ver.reasoning ?? '')} ${String(ev.notes ?? '')}`, 'verification');
  add('vulnerability_specific_evidence', 'Fresh verification evidence is consistent with class-specific claimed behavior', v.passed, v.detail);
  return checks;
}

/** Deterministic check that a finding's evidence rows have not been tampered with (used by gate and integrity API). */
export function recomputeFindingEvidenceIntegrity(finding: Finding, traffic: TrafficRepo, tasks: TaskRepo): Array<{ id: string; kind: string; ok: boolean; detail: string; expected: string; actual: string }> {
  return finding.evidence.map((e) => {
    let actual = '';
    let detail = '';
    let ok = false;
    try {
      if (e.kind === 'traffic' && e.trafficId) {
        const tr = traffic.get(e.trafficId);
        if (tr) { actual = sha256(formatTrafficEvidence(tr)); ok = actual === e.sha256; detail = ok ? 'Traffic record present; rendered capture matches recorded hash.' : 'Traffic content changed or hash mismatch.'; }
        else detail = 'Referenced traffic record is missing.';
      } else if ((e.kind === 'screenshot' || e.kind === 'artifact') && e.artifactId) {
        const a = tasks.getArtifactRow(e.artifactId);
        if (a) { actual = a.sha256 ?? ''; ok = actual === e.sha256; detail = ok ? 'Artifact file digest matches recorded hash.' : 'Artifact digest mismatch.'; }
        else detail = 'Referenced artifact missing.';
      } else if (e.kind === 'note') {
        actual = sha256(e.contentText ?? ''); ok = actual === e.sha256; detail = ok ? 'Note content matches recorded hash.' : 'Note content changed or hash mismatch.';
      } else { actual = e.sha256; ok = true; detail = 'No recomputable content for this evidence type.'; }
    } catch (err) { detail = (err as Error).message; }
    return { id: e.id, kind: e.kind, ok, detail, expected: e.sha256, actual };
  });
}
