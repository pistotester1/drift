import type { HttpTraffic } from '../../shared/types.js';
import { Database } from '../db.js';
import { newId, nowIso } from '../crypto.js';
import { safeParse } from './settings.js';

export interface TrafficRow {
  id: string;
  task_id: string;
  role: string;
  method: string;
  url: string;
  request_headers_json: string;
  request_body: string | null;
  status: number | null;
  response_headers_json: string;
  response_body: string | null;
  response_truncated: number;
  duration_ms: number;
  error: string | null;
  ts: string;
  agent_name: string;
  session_id: string | null;
  run_id: string | null;
  tool_name: string;
}

export function trafficFromRow(r: TrafficRow): HttpTraffic {
  return {
    id: r.id,
    taskId: r.task_id,
    role: r.role,
    method: r.method,
    url: r.url,
    requestHeaders: safeParse<Record<string, string>>(r.request_headers_json, {}),
    requestBody: r.request_body,
    status: r.status === null ? null : Number(r.status),
    responseHeaders: safeParse<Record<string, string>>(r.response_headers_json, {}),
    responseBody: r.response_body,
    responseTruncated: Boolean(r.response_truncated),
    durationMs: Number(r.duration_ms ?? 0),
    error: r.error,
    ts: r.ts,
    agentName: r.agent_name || r.role,
    sessionId: r.session_id ?? null,
    runId: r.run_id ?? null,
    toolName: r.tool_name || '',
  };
}

export class TrafficRepo {
  constructor(private readonly db: Database) {}

  add(input: Omit<HttpTraffic, 'id' | 'ts'> & { id?: string; ts?: string }): HttpTraffic {
    const id = input.id ?? newId('trf');
    const ts = input.ts ?? nowIso();
    this.db.run(
      `INSERT INTO http_traffic(id, task_id, role, method, url, request_headers_json, request_body, status, response_headers_json, response_body, response_truncated, duration_ms, error, ts, agent_name, session_id, run_id, tool_name)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      id,
      input.taskId,
      input.role,
      input.method,
      input.url,
      JSON.stringify(input.requestHeaders ?? {}),
      input.requestBody,
      input.status,
      JSON.stringify(input.responseHeaders ?? {}),
      input.responseBody,
      input.responseTruncated ? 1 : 0,
      input.durationMs,
      input.error,
      ts,
      input.agentName ?? input.role,
      input.sessionId ?? null,
      input.runId ?? null,
      input.toolName ?? '',
    );
    return { ...input, id, ts, agentName: input.agentName ?? input.role, sessionId: input.sessionId ?? null, runId: input.runId ?? null, toolName: input.toolName ?? '' };
  }

  get(id: string): HttpTraffic | undefined {
    const row = this.db.get<TrafficRow>(`SELECT * FROM http_traffic WHERE id = ?`, id);
    return row ? trafficFromRow(row) : undefined;
  }

  list(taskId: string, opts: { limit?: number; search?: string; method?: string; status?: number; role?: string } = {}): HttpTraffic[] {
    const where = ['task_id = ?'];
    const params: (string | number)[] = [taskId];
    if (opts.method) {
      where.push('method = ?');
      params.push(opts.method.toUpperCase());
    }
    if (opts.status !== undefined) {
      where.push('status = ?');
      params.push(opts.status);
    }
    if (opts.role) {
      where.push('role = ?');
      params.push(opts.role);
    }
    if (opts.search) {
      where.push('(url LIKE ? OR request_body LIKE ? OR response_body LIKE ?)');
      const q = `%${opts.search}%`;
      params.push(q, q, q);
    }
    const limit = Math.min(Math.max(opts.limit ?? 200, 1), 1000);
    return this.db.all<TrafficRow>(`SELECT * FROM http_traffic WHERE ${where.join(' AND ')} ORDER BY ts DESC, id DESC LIMIT ?`, ...params, limit).map(trafficFromRow);
  }

  count(taskId: string): number {
    return Number(this.db.get<{ c: number }>(`SELECT COUNT(*) AS c FROM http_traffic WHERE task_id = ?`, taskId)?.c ?? 0);
  }
}
