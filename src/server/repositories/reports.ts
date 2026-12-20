import type { Report } from '../../shared/types.js';
import { Database } from '../db.js';
import { newId, nowIso } from '../crypto.js';

interface ReportRow {
  id: string;
  project_id: string;
  project_name?: string;
  task_id: string | null;
  task_title?: string;
  title: string;
  format: 'markdown' | 'html' | 'json' | 'sarif';
  file_path: string;
  sha256: string;
  finding_count: number;
  created_at: string;
}

export class ReportRepo {
  constructor(private readonly db: Database) {}

  private select(): string {
    return `SELECT r.*, p.name AS project_name, t.title AS task_title FROM reports r JOIN projects p ON p.id = r.project_id LEFT JOIN tasks t ON t.id = r.task_id`;
  }

  private map(r: ReportRow): Report {
    return {
      id: r.id,
      projectId: r.project_id,
      projectName: r.project_name,
      taskId: r.task_id,
      taskTitle: r.task_title,
      title: r.title,
      format: r.format,
      sha256: r.sha256,
      findingCount: Number(r.finding_count),
      createdAt: r.created_at,
    };
  }

  create(input: { projectId: string; taskId?: string | null; title: string; format: Report['format']; filePath: string; sha256: string; findingCount: number }): Report {
    const id = newId('rpt');
    this.db.run(
      `INSERT INTO reports(id, project_id, task_id, title, format, file_path, sha256, finding_count, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      id,
      input.projectId,
      input.taskId ?? null,
      input.title,
      input.format,
      input.filePath,
      input.sha256,
      input.findingCount,
      nowIso(),
    );
    return this.get(id)!;
  }

  get(id: string): Report | undefined {
    const row = this.db.get<ReportRow>(`${this.select()} WHERE r.id = ?`, id);
    return row ? this.map(row) : undefined;
  }

  resolve(idOrPrefix: string): Report | undefined {
    const exact = this.get(idOrPrefix);
    if (exact) return exact;
    const rows = this.db.all<{ id: string }>(`SELECT id FROM reports WHERE id LIKE ? LIMIT 2`, `${idOrPrefix}%`);
    return rows.length === 1 ? this.get(rows[0].id) : undefined;
  }

  getRow(id: string): (ReportRow & { file_path: string }) | undefined {
    return this.db.get<ReportRow & { file_path: string }>(`SELECT * FROM reports WHERE id = ?`, id);
  }

  list(limit = 200): Report[] {
    return this.db.all<ReportRow>(`${this.select()} ORDER BY r.created_at DESC LIMIT ?`, Math.min(Math.max(limit, 1), 1000)).map((r) => this.map(r));
  }

  delete(id: string): boolean {
    return this.db.run(`DELETE FROM reports WHERE id = ?`, id).changes > 0;
  }
}
