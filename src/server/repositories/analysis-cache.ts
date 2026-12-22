import type { Database } from '../db.js';
import { nowIso } from '../crypto.js';

interface CacheRow {
  task_id: string;
  cache_key: string;
  input_hash: string;
  result_json: string;
  updated_at: string;
}

function safeParse<T>(json: string, fallback: T): T {
  try { return JSON.parse(json) as T; } catch { return fallback; }
}

/** Persistent per-task analysis cache used for incremental chain/impact recomputation across runs and restarts. */
export class AnalysisCacheRepo {
  constructor(private readonly db: Database) {}

  get(taskId: string, key: string): { inputHash: string; result: Record<string, unknown>; updatedAt: string } | undefined {
    const row = this.db.get<CacheRow>(`SELECT * FROM analysis_cache WHERE task_id = ? AND cache_key = ?`, taskId, key);
    if (!row) return undefined;
    return { inputHash: row.input_hash, result: safeParse<Record<string, unknown>>(row.result_json, {}), updatedAt: row.updated_at };
  }

  set(taskId: string, key: string, inputHash: string, result: Record<string, unknown>): void {
    this.db.run(`INSERT INTO analysis_cache(task_id, cache_key, input_hash, result_json, updated_at) VALUES (?, ?, ?, ?, ?)
      ON CONFLICT(task_id, cache_key) DO UPDATE SET input_hash = excluded.input_hash, result_json = excluded.result_json, updated_at = excluded.updated_at`,
      taskId, key, inputHash, JSON.stringify(result), nowIso());
  }

  delete(taskId: string, key: string): void {
    this.db.run(`DELETE FROM analysis_cache WHERE task_id = ? AND cache_key = ?`, taskId, key);
  }

  list(taskId: string): Array<{ key: string; inputHash: string; updatedAt: string }> {
    return this.db.all<{ cache_key: string; input_hash: string; updated_at: string }>(`SELECT cache_key, input_hash, updated_at FROM analysis_cache WHERE task_id = ? ORDER BY cache_key`, taskId)
      .map((r) => ({ key: r.cache_key, inputHash: r.input_hash, updatedAt: r.updated_at }));
  }
}
