import { Database } from '../db.js';
import { newId, nowIso } from '../crypto.js';
import { safeParse } from './settings.js';
import type { CoverageEntry, CoverageStatus, CoverageSummary } from '../../shared/types.js';

interface CoverageRow {
  id: string;
  task_id: string;
  run_id: string | null;
  endpoint: string;
  method: string;
  vuln_class: string;
  identity: string;
  asset: string;
  parameter: string;
  auth_state: string;
  role: string;
  methodology: string;
  verification_state: string;
  status: CoverageStatus;
  result: string;
  notes: string;
  evidence_traffic_ids_json: string;
  created_at: string;
  updated_at: string;
}

export const DEFAULT_COVERAGE_CLASSES = ['authn', 'authz', 'injection', 'xss', 'ssrf', 'business_logic'];

function map(r: CoverageRow): CoverageEntry {
  return {
    id: r.id,
    taskId: r.task_id,
    runId: r.run_id,
    endpoint: r.endpoint,
    method: r.method,
    vulnClass: r.vuln_class,
    identity: r.identity,
    asset: r.asset ?? '',
    parameter: r.parameter ?? '',
    authState: r.auth_state ?? 'anonymous',
    role: r.role ?? '',
    methodology: r.methodology ?? '',
    verificationState: r.verification_state ?? 'unverified',
    status: r.status,
    result: r.result,
    notes: r.notes,
    evidenceTrafficIds: safeParse<string[]>(r.evidence_traffic_ids_json, []),
    createdAt: r.created_at,
    updatedAt: r.updated_at,
  };
}

export interface CoverageUpsertInput {
  taskId: string; runId?: string | null; endpoint: string; method?: string; vulnClass?: string; identity?: string;
  asset?: string; parameter?: string; authState?: string; role?: string; methodology?: string; verificationState?: string;
  status?: CoverageStatus; result?: string; notes?: string; evidenceTrafficIds?: string[];
}

export class CoverageRepo {
  constructor(private readonly db: Database) {}

  upsert(input: CoverageUpsertInput): CoverageEntry {
    const endpoint = String(input.endpoint || '/').slice(0, 500);
    const method = String(input.method || 'GET').toUpperCase().slice(0, 10);
    const vulnClass = String(input.vulnClass || 'general').toLowerCase().slice(0, 60);
    const identity = String(input.identity || 'default').slice(0, 120);
    const asset = String(input.asset || '').slice(0, 300);
    const parameter = String(input.parameter || '').slice(0, 160);
    const authState = String(input.authState || 'anonymous').slice(0, 80);
    const role = String(input.role || '').slice(0, 80);
    const methodology = String(input.methodology || '').slice(0, 100);
    const verificationState = String(input.verificationState || 'unverified').slice(0, 60);
    const found = this.db.get<CoverageRow>(
      `SELECT * FROM test_coverage WHERE task_id = ? AND endpoint = ? AND method = ? AND vuln_class = ? AND identity = ? AND parameter = ? AND auth_state = ? AND role = ? AND methodology = ?`,
      input.taskId, endpoint, method, vulnClass, identity, parameter, authState, role, methodology,
    );
    const ts = nowIso();
    if (found) {
      this.db.run(
        `UPDATE test_coverage SET run_id = ?, asset = ?, verification_state = ?, status = ?, result = ?, notes = ?, evidence_traffic_ids_json = ?, updated_at = ? WHERE id = ?`,
        input.runId ?? found.run_id, asset || found.asset, verificationState !== 'unverified' ? verificationState : found.verification_state,
        input.status ?? found.status, input.result ?? found.result, input.notes ?? found.notes,
        JSON.stringify(input.evidenceTrafficIds ?? safeParse<string[]>(found.evidence_traffic_ids_json, [])), ts, found.id,
      );
      return this.get(found.id)!;
    }
    const id = newId('cov');
    this.db.run(
      `INSERT INTO test_coverage(id, task_id, run_id, endpoint, method, vuln_class, identity, asset, parameter, auth_state, role, methodology, verification_state, status, result, notes, evidence_traffic_ids_json, created_at, updated_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      id, input.taskId, input.runId ?? null, endpoint, method, vulnClass, identity, asset, parameter, authState, role, methodology, verificationState,
      input.status ?? 'tested', input.result ?? 'observed', input.notes ?? '', JSON.stringify(input.evidenceTrafficIds ?? []), ts, ts,
    );
    return this.get(id)!;
  }

  get(id: string): CoverageEntry | undefined {
    const r = this.db.get<CoverageRow>(`SELECT * FROM test_coverage WHERE id = ?`, id);
    return r ? map(r) : undefined;
  }

  list(taskId: string, filter: { vulnClass?: string; endpoint?: string; status?: string; identity?: string; asset?: string; methodology?: string; verificationState?: string; limit?: number } = {}): CoverageEntry[] {
    const where = ['task_id = ?'];
    const params: (string | number)[] = [taskId];
    if (filter.vulnClass) { where.push('vuln_class = ?'); params.push(filter.vulnClass); }
    if (filter.endpoint) { where.push('endpoint = ?'); params.push(filter.endpoint); }
    if (filter.status) { where.push('status = ?'); params.push(filter.status); }
    if (filter.identity) { where.push('identity = ?'); params.push(filter.identity); }
    if (filter.asset) { where.push('asset = ?'); params.push(filter.asset); }
    if (filter.methodology) { where.push('methodology = ?'); params.push(filter.methodology); }
    if (filter.verificationState) { where.push('verification_state = ?'); params.push(filter.verificationState); }
    return this.db.all<CoverageRow>(`SELECT * FROM test_coverage WHERE ${where.join(' AND ')} ORDER BY updated_at DESC LIMIT ?`, ...params, Math.min(Math.max(filter.limit ?? 500, 1), 2000)).map(map);
  }

  summary(taskId: string, expectedClasses: string[] = DEFAULT_COVERAGE_CLASSES): CoverageSummary {
    const entries = this.list(taskId, { limit: 2000 });
    const byStatus: Record<string, number> = {};
    const byClass: Record<string, number> = {};
    const byIdentity: Record<string, number> = {};
    const byMethodology: Record<string, number> = {};
    const endpointMap = new Map<string, { endpoint: string; method: string; classes: Set<string>; statuses: Set<string> }>();
    for (const e of entries) {
      byStatus[e.status] = (byStatus[e.status] ?? 0) + 1;
      byClass[e.vulnClass] = (byClass[e.vulnClass] ?? 0) + 1;
      byIdentity[e.identity] = (byIdentity[e.identity] ?? 0) + 1;
      if (e.methodology) byMethodology[e.methodology] = (byMethodology[e.methodology] ?? 0) + 1;
      const key = `${e.method} ${e.endpoint}`;
      let cur = endpointMap.get(key);
      if (!cur) { cur = { endpoint: e.endpoint, method: e.method, classes: new Set(), statuses: new Set() }; endpointMap.set(key, cur); }
      cur.classes.add(e.vulnClass);
      cur.statuses.add(e.status);
    }
    const byEndpoint = [...endpointMap.values()].map((x) => ({ endpoint: x.endpoint, method: x.method, classes: [...x.classes], statuses: [...x.statuses] }));
    const gaps = [...endpointMap.values()].map((x) => {
      const missing = expectedClasses.filter((c) => !x.classes.has(c));
      return missing.length ? { endpoint: x.endpoint, method: x.method, missingClasses: missing } : null;
    }).filter((x): x is { endpoint: string; method: string; missingClasses: string[] } => Boolean(x));
    return { total: entries.length, byStatus, byClass, byIdentity, byMethodology, byEndpoint, gaps };
  }

  /** Planner-oriented intelligence: prioritize gaps on high-value endpoints, avoid treating every endpoint/class pair as equal. */
  intelligenceFrontier(taskId: string, expectedClasses: string[] = DEFAULT_COVERAGE_CLASSES): Array<{ endpoint: string; method: string; missingClasses: string[]; testedClasses: string[]; priority: number; reason: string }> {
    const entries = this.list(taskId, { limit: 2000 });
    const byEndpoint = new Map<string, { endpoint: string; method: string; classes: Set<string>; tested: number }>();
    for (const e of entries) {
      const key = `${e.method} ${e.endpoint}`;
      let cur = byEndpoint.get(key);
      if (!cur) { cur = { endpoint: e.endpoint, method: e.method, classes: new Set(), tested: 0 }; byEndpoint.set(key, cur); }
      cur.classes.add(e.vulnClass);
      if (['negative', 'tested', 'candidate', 'verified', 'falsified'].includes(e.status)) cur.tested++;
    }
    const out: Array<{ endpoint: string; method: string; missingClasses: string[]; testedClasses: string[]; priority: number; reason: string }> = [];
    for (const cur of byEndpoint.values()) {
      const missing = expectedClasses.filter((c) => !cur.classes.has(c));
      if (!missing.length) continue;
      const ep = cur.endpoint.toLowerCase();
      let priority = 2;
      let reason = 'untested classes on mapped endpoint';
      if (/\/api\/|graphql|oauth|auth|login|session|token|admin|user|account|order|payment|checkout|tenant|org|invite|role/.test(ep)) { priority = 1; reason = 'high-value authentication/authorization/API/business surface with coverage gaps'; }
      if (cur.method !== 'GET') { priority = Math.max(1, priority - 1); reason += '; state-changing method needs targeted testing'; }
      out.push({ endpoint: cur.endpoint, method: cur.method, missingClasses: missing, testedClasses: [...cur.classes], priority, reason });
    }
    return out.sort((a, b) => a.priority - b.priority || b.missingClasses.length - a.missingClasses.length).slice(0, 60);
  }

  deleteTask(taskId: string): void {
    this.db.run(`DELETE FROM test_coverage WHERE task_id = ?`, taskId);
  }
}
