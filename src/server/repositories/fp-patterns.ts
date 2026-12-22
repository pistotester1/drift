import { Database } from '../db.js';
import { newId, nowIso } from '../crypto.js';
import { safeParse } from './settings.js';

export type FpPatternStatus = 'pending' | 'confirmed' | 'dismissed';

export interface FpPatternRow {
  id: string;
  fingerprint: string;
  representative_text: string;
  member_ids_json: string;
  member_count: number;
  distinct_tasks: number;
  category: string;
  status: FpPatternStatus;
  first_seen: string;
  last_seen: string;
  notes: string;
  reviewed_at: string | null;
  reviewed_by: string;
  review_note: string;
  created_at: string;
  updated_at: string;
}

export interface FpDiscoveredPattern {
  id: string;
  fingerprint: string;
  representativeText: string;
  memberIds: string[];
  memberCount: number;
  distinctTasks: number;
  category: string;
  status: FpPatternStatus;
  firstSeen: string;
  lastSeen: string;
  notes: string;
  reviewedAt: string | null;
  reviewedBy: string;
  reviewNote: string;
  createdAt: string;
  updatedAt: string;
}

export interface FpPatternUpsertInput {
  fingerprint: string;
  representativeText: string;
  memberIds: string[];
  memberCount: number;
  distinctTasks: number;
  category: string;
  firstSeen: string;
  lastSeen: string;
  notes: string;
}

function mapRow(row: FpPatternRow): FpDiscoveredPattern {
  return {
    id: row.id,
    fingerprint: row.fingerprint,
    representativeText: row.representative_text,
    memberIds: safeParse<string[]>(row.member_ids_json, []),
    memberCount: Number(row.member_count ?? 0),
    distinctTasks: Number(row.distinct_tasks ?? 0),
    category: row.category,
    status: row.status,
    firstSeen: row.first_seen,
    lastSeen: row.last_seen,
    notes: row.notes,
    reviewedAt: row.reviewed_at,
    reviewedBy: row.reviewed_by,
    reviewNote: row.review_note,
    createdAt: row.created_at,
    updatedAt: row.updated_at,
  };
}

/** Persistence for operator-reviewed discovered false-positive patterns (table reserved/additive in schema v9). */
export class FpPatternRepo {
  constructor(private readonly db: Database) {}

  get(id: string): FpDiscoveredPattern | undefined {
    const row = this.db.get<FpPatternRow>(`SELECT * FROM fp_discovered_patterns WHERE id = ?`, id);
    return row ? mapRow(row) : undefined;
  }

  findByFingerprint(fingerprint: string): FpDiscoveredPattern | undefined {
    const row = this.db.get<FpPatternRow>(`SELECT * FROM fp_discovered_patterns WHERE fingerprint = ?`, fingerprint);
    return row ? mapRow(row) : undefined;
  }

  list(filter: { status?: string; category?: string; limit?: number } = {}): FpDiscoveredPattern[] {
    const where: string[] = [];
    const params: (string | number)[] = [];
    if (filter.status) { where.push('status = ?'); params.push(String(filter.status)); }
    if (filter.category) { where.push('category = ?'); params.push(String(filter.category)); }
    const limit = Math.min(Math.max(Math.floor(filter.limit ?? 200), 1), 1000);
    const sql = `SELECT * FROM fp_discovered_patterns ${where.length ? 'WHERE ' + where.join(' AND ') : ''}
      ORDER BY CASE status WHEN 'pending' THEN 0 WHEN 'confirmed' THEN 1 ELSE 2 END, member_count DESC, last_seen DESC, id ASC LIMIT ?`;
    return this.db.all<FpPatternRow>(sql, ...params, limit).map(mapRow);
  }

  listAll(limit = 1000): FpDiscoveredPattern[] {
    return this.db.all<FpPatternRow>(`SELECT * FROM fp_discovered_patterns ORDER BY created_at ASC, id ASC LIMIT ?`, Math.min(Math.max(limit, 1), 5000)).map(mapRow);
  }

  counts(): Record<FpPatternStatus | 'total', number> {
    const rows = this.db.all<{ status: FpPatternStatus; n: number }>(`SELECT status, COUNT(*) AS n FROM fp_discovered_patterns GROUP BY status`);
    const out: Record<FpPatternStatus | 'total', number> = { pending: 0, confirmed: 0, dismissed: 0, total: 0 };
    for (const r of rows) { out[r.status] = Number(r.n); out.total += Number(r.n); }
    return out;
  }

  create(input: FpPatternUpsertInput): FpDiscoveredPattern {
    const id = newId('fpp');
    const ts = nowIso();
    this.db.run(
      `INSERT INTO fp_discovered_patterns(id, fingerprint, representative_text, member_ids_json, member_count, distinct_tasks, category, status, first_seen, last_seen, notes, reviewed_at, reviewed_by, review_note, created_at, updated_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, 'pending', ?, ?, ?, NULL, '', '', ?, ?)`,
      id, input.fingerprint, input.representativeText, JSON.stringify(input.memberIds), input.memberCount, input.distinctTasks,
      input.category || 'discovered', input.firstSeen, input.lastSeen, input.notes, ts, ts,
    );
    return this.get(id)!;
  }

  /** Update cluster accounting while preserving human review status/provenance and original identity. */
  updateMining(id: string, input: FpPatternUpsertInput, opts: { updateRepresentative?: boolean } = {}): FpDiscoveredPattern | undefined {
    const existing = this.get(id);
    if (!existing) return undefined;
    const ts = nowIso();
    const firstSeen = existing.firstSeen && existing.firstSeen <= input.firstSeen ? existing.firstSeen : input.firstSeen;
    const lastSeen = existing.lastSeen && existing.lastSeen >= input.lastSeen ? existing.lastSeen : input.lastSeen;
    if (opts.updateRepresentative && existing.status === 'pending') {
      this.db.run(
        `UPDATE fp_discovered_patterns SET representative_text = ?, member_ids_json = ?, member_count = ?, distinct_tasks = ?, category = ?, first_seen = ?, last_seen = ?, notes = ?, updated_at = ? WHERE id = ?`,
        input.representativeText, JSON.stringify(input.memberIds), input.memberCount, input.distinctTasks, input.category || existing.category, firstSeen, lastSeen, input.notes, ts, id,
      );
    } else {
      this.db.run(
        `UPDATE fp_discovered_patterns SET member_ids_json = ?, member_count = ?, distinct_tasks = ?, first_seen = ?, last_seen = ?, notes = ?, updated_at = ? WHERE id = ?`,
        JSON.stringify(input.memberIds), input.memberCount, input.distinctTasks, firstSeen, lastSeen, input.notes, ts, id,
      );
    }
    return this.get(id);
  }

  review(id: string, status: 'confirmed' | 'dismissed', reviewer: string, note: string): FpDiscoveredPattern | undefined {
    const existing = this.get(id);
    if (!existing) return undefined;
    const ts = nowIso();
    this.db.run(
      `UPDATE fp_discovered_patterns SET status = ?, reviewed_at = ?, reviewed_by = ?, review_note = ?, updated_at = ? WHERE id = ?`,
      status, ts, String(reviewer || 'operator').slice(0, 120), String(note ?? '').slice(0, 1000), ts, id,
    );
    return this.get(id);
  }
}
