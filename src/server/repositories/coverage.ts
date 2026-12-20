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
    status: r.status,
    result: r.result,
    notes: r.notes,
    evidenceTrafficIds: safeParse<string[]>(r.evidence_traffic_ids_json, []),
    createdAt: r.created_at,
    updatedAt: r.updated_at,
  };
}

export class CoverageRepo {
  constructor(private readonly db: Database) {}

  upsert(input: { taskId: string; runId?: string | null; endpoint: string; method?: string; vulnClass?: string; identity?: string; status?: CoverageStatus; result?: string; notes?: string; evidenceTrafficIds?: string[] }): CoverageEntry {
    const endpoint = String(input.endpoint || '/').slice(0, 500);
    const method = String(input.method || 'GET').toUpperCase().slice(0, 10);
    const vulnClass = String(input.vulnClass || 'general').toLowerCase().slice(0, 60);
    const identity = String(input.identity || 'default').slice(0, 120);
    const found = this.db.get<CoverageRow>(`SELECT * FROM test_coverage WHERE task_id = ? AND endpoint = ? AND method = ? AND vuln_class = ? AND identity = ?`, input.taskId, endpoint, method, vulnClass, identity);
    const ts = nowIso();
    if (found) {
      this.db.run(
        `UPDATE test_coverage SET run_id = ?, status = ?, result = ?, notes = ?, evidence_traffic_ids_json = ?, updated_at = ? WHERE id = ?`,
        input.runId ?? found.run_id,
        input.status ?? found.status,
        input.result ?? found.result,
        input.notes ?? found.notes,
        JSON.stringify(input.evidenceTrafficIds ?? safeParse<string[]>(found.evidence_traffic_ids_json, [])),
        ts,
        found.id,
      );
      return this.get(found.id)!;
    }
    const id = newId('cov');
    this.db.run(
      `INSERT INTO test_coverage(id, task_id, run_id, endpoint, method, vuln_class, identity, status, result, notes, evidence_traffic_ids_json, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      id, input.taskId, input.runId ?? null, endpoint, method, vulnClass, identity,
      input.status ?? 'tested', input.result ?? 'observed', input.notes ?? '', JSON.stringify(input.evidenceTrafficIds ?? []), ts, ts,
    );
    return this.get(id)!;
  }

  get(id: string): CoverageEntry | undefined {
    const r = this.db.get<CoverageRow>(`SELECT * FROM test_coverage WHERE id = ?`, id);
    return r ? map(r) : undefined;
  }

  list(taskId: string, filter: { vulnClass?: string; endpoint?: string; status?: string; limit?: number } = {}): CoverageEntry[] {
    const where = ['task_id = ?'];
    const params: (string | number)[] = [taskId];
    if (filter.vulnClass) { where.push('vuln_class = ?'); params.push(filter.vulnClass); }
    if (filter.endpoint) { where.push('endpoint = ?'); params.push(filter.endpoint); }
    if (filter.status) { where.push('status = ?'); params.push(filter.status); }
    return this.db.all<CoverageRow>(`SELECT * FROM test_coverage WHERE ${where.join(' AND ')} ORDER BY updated_at DESC LIMIT ?`, ...params, Math.min(Math.max(filter.limit ?? 500, 1), 2000)).map(map);
  }

  summary(taskId: string, expectedClasses: string[] = DEFAULT_COVERAGE_CLASSES): CoverageSummary {
    const entries = this.list(taskId, { limit: 2000 });
    const byStatus: Record<string, number> = {};
    const byClass: Record<string, number> = {};
    const endpointMap = new Map<string, { endpoint: string; method: string; classes: Set<string>; statuses: Set<string> }>();
    for (const e of entries) {
      byStatus[e.status] = (byStatus[e.status] ?? 0) + 1;
      byClass[e.vulnClass] = (byClass[e.vulnClass] ?? 0) + 1;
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
    return { total: entries.length, byStatus, byClass, byEndpoint, gaps };
  }

  deleteTask(taskId: string): void {
    this.db.run(`DELETE FROM test_coverage WHERE task_id = ?`, taskId);
  }
}
