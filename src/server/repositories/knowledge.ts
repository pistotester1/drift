import { Database } from '../db.js';
import { newId, nowIso } from '../crypto.js';
import type { KnowledgeEntry } from '../../shared/types.js';
import { safeParse } from './settings.js';

export interface KnowledgeInput {
  projectId: string;
  taskId?: string | null;
  category: string;
  key?: string;
  title: string;
  content: string;
  tags?: string[];
  confidence?: 'high' | 'medium' | 'low';
  source?: string;
}

interface KnowledgeRow {
  id: string;
  project_id: string;
  task_id: string | null;
  category: string;
  key: string;
  title: string;
  content: string;
  tags_json: string;
  confidence: 'high' | 'medium' | 'low';
  source: string;
  created_at: string;
  updated_at: string;
}

function mapRow(r: KnowledgeRow): KnowledgeEntry {
  return {
    id: r.id,
    projectId: r.project_id,
    taskId: r.task_id,
    category: r.category,
    key: r.key,
    title: r.title,
    content: r.content,
    tags: safeParse<string[]>(r.tags_json, []),
    confidence: r.confidence,
    source: r.source,
    createdAt: r.created_at,
    updatedAt: r.updated_at,
  };
}

export class KnowledgeRepo {
  constructor(private readonly db: Database) {}

  upsert(input: KnowledgeInput): KnowledgeEntry {
    const ts = nowIso();
    const key = (input.key ?? '').trim().slice(0, 200);
    if (key) {
      const existing = this.db.get<KnowledgeRow>(`SELECT * FROM knowledge_entries WHERE project_id = ? AND category = ? AND key = ?`, input.projectId, input.category, key);
      if (existing) {
        this.db.run(
          `UPDATE knowledge_entries SET task_id = ?, title = ?, content = ?, tags_json = ?, confidence = ?, source = ?, updated_at = ? WHERE id = ?`,
          input.taskId ?? existing.task_id,
          input.title.slice(0, 240),
          input.content,
          JSON.stringify(input.tags ?? []),
          input.confidence ?? 'medium',
          input.source ?? existing.source,
          ts,
          existing.id,
        );
        return this.get(existing.id)!;
      }
    }
    const id = newId('knw');
    this.db.run(
      `INSERT INTO knowledge_entries(id, project_id, task_id, category, key, title, content, tags_json, confidence, source, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      id,
      input.projectId,
      input.taskId ?? null,
      input.category,
      key,
      input.title.slice(0, 240),
      input.content,
      JSON.stringify(input.tags ?? []),
      input.confidence ?? 'medium',
      input.source ?? 'assessment',
      ts,
      ts,
    );
    return this.get(id)!;
  }

  get(id: string): KnowledgeEntry | undefined {
    const r = this.db.get<KnowledgeRow>(`SELECT * FROM knowledge_entries WHERE id = ?`, id);
    return r ? mapRow(r) : undefined;
  }

  update(id: string, patch: { category?: string; title?: string; content?: string; tags?: string[]; confidence?: 'high' | 'medium' | 'low'; source?: string }): KnowledgeEntry | undefined {
    const existing = this.get(id);
    if (!existing) return undefined;
    this.db.run(
      `UPDATE knowledge_entries SET category = ?, title = ?, content = ?, tags_json = ?, confidence = ?, source = ?, updated_at = ? WHERE id = ?`,
      patch.category ?? existing.category,
      (patch.title ?? existing.title).slice(0, 240),
      patch.content ?? existing.content,
      JSON.stringify(patch.tags ?? existing.tags),
      patch.confidence ?? existing.confidence,
      patch.source ?? existing.source,
      nowIso(),
      id,
    );
    return this.get(id);
  }

  getByKey(projectId: string, category: string, key: string): KnowledgeEntry | undefined {
    const r = this.db.get<KnowledgeRow>(`SELECT * FROM knowledge_entries WHERE project_id = ? AND category = ? AND key = ?`, projectId, category, key);
    return r ? mapRow(r) : undefined;
  }

  resolve(idOrPrefix: string): KnowledgeEntry | undefined {
    const exact = this.get(idOrPrefix);
    if (exact) return exact;
    const rows = this.db.all<KnowledgeRow>(`SELECT * FROM knowledge_entries WHERE id LIKE ? LIMIT 2`, `${idOrPrefix}%`);
    return rows.length === 1 ? mapRow(rows[0]) : undefined;
  }

  list(filter: { projectId?: string; taskId?: string; category?: string; search?: string; limit?: number; offset?: number } = {}): KnowledgeEntry[] {
    const where: string[] = [];
    const params: (string | number)[] = [];
    if (filter.projectId) {
      where.push('project_id = ?');
      params.push(filter.projectId);
    }
    if (filter.taskId) {
      where.push('task_id = ?');
      params.push(filter.taskId);
    }
    if (filter.category) {
      where.push('category = ?');
      params.push(filter.category);
    }
    if (filter.search) {
      where.push('(title LIKE ? OR content LIKE ? OR key LIKE ? OR tags_json LIKE ?)');
      const q = `%${filter.search}%`;
      params.push(q, q, q, q);
    }
    const limit = Math.min(Math.max(filter.limit ?? 100, 1), 500);
    const offset = Math.max(filter.offset ?? 0, 0);
    return this.db
      .all<KnowledgeRow>(`SELECT * FROM knowledge_entries ${where.length ? 'WHERE ' + where.join(' AND ') : ''} ORDER BY updated_at DESC, id DESC LIMIT ? OFFSET ?`, ...params, limit, offset)
      .map(mapRow);
  }

  listAll(filter: { projectId?: string; taskId?: string; category?: string; search?: string } = {}, opts: { batchSize?: number; maxRows?: number } = {}): { items: KnowledgeEntry[]; complete: boolean; totalScanned: number } {
    const batchSize = Math.min(Math.max(opts.batchSize ?? 500, 1), 500);
    const maxRows = Math.max(1, opts.maxRows ?? 20000);
    const items: KnowledgeEntry[] = [];
    let offset = 0;
    while (items.length < maxRows) {
      const batch = this.list({ ...filter, limit: batchSize, offset });
      items.push(...batch.slice(0, maxRows - items.length));
      offset += batch.length;
      if (batch.length < batchSize) return { items, complete: true, totalScanned: items.length };
      if (offset >= maxRows) break;
    }
    return { items, complete: false, totalScanned: items.length };
  }

  counts(projectId: string): Record<string, number> {
    const rows = this.db.all<{ category: string; c: number }>(`SELECT category, COUNT(*) AS c FROM knowledge_entries WHERE project_id = ? GROUP BY category`, projectId);
    const out: Record<string, number> = {};
    for (const r of rows) out[r.category] = Number(r.c);
    return out;
  }

  delete(id: string): boolean {
    return this.db.run(`DELETE FROM knowledge_entries WHERE id = ?`, id).changes > 0;
  }

  /** Compact digest injected into agent prompts. Findings can be excluded for independent verifier/retest agents. */
  digest(projectId: string, limit = 14, opts: { excludeCategories?: string[] } = {}): string {
    const exclude = opts.excludeCategories ?? [];
    let entries = this.list({ projectId, limit: 80 });
    if (exclude.length) entries = entries.filter((e) => !exclude.includes(e.category));
    entries = entries.slice(0, limit);
    if (!entries.length) return '';
    return entries.map((e) => `- [${e.category}/${e.confidence}] ${e.title}: ${e.content.replace(/\s+/g, ' ').slice(0, 260)}`).join('\n');
  }
}
