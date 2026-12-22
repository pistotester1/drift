import type {
  Confidence,
  Finding,
  FindingEvidence,
  FindingStatus,
  FindingVerification,
  HttpTraffic,
  Retest,
  RetestState,
  RetestVerdict,
  Severity,
  VerificationStatus,
} from '../../shared/types.js';
import { Database } from '../db.js';
import { findingFingerprint, newId, normalizeEndpoint, nowIso, sha256 } from '../crypto.js';
import { safeParse } from './settings.js';
import { TrafficRepo, trafficFromRow, type TrafficRow } from './traffic.js';

export interface FindingRow {
  id: string;
  task_id: string;
  project_id: string;
  title: string;
  category: string;
  severity: Severity;
  confidence: Confidence;
  verification_status: VerificationStatus;
  status: FindingStatus;
  retest_state: RetestState;
  description: string;
  impact: string;
  remediation: string;
  endpoint: string;
  method: string;
  parameter: string;
  cvss_vector: string;
  cvss_score: number | null;
  reproduction_steps_json: string;
  evidence_json: string;
  request_json: string | null;
  response_json: string | null;
  verification_json: string | null;
  fingerprint: string;
  duplicate_of: string | null;
  source: string;
  lifecycle?: string;
  cwe?: string;
  quality_gate_json?: string | null;
  policy_eligible?: number;
  policy_reason?: string;
  promoted_at?: string | null;
  chain_ids_json?: string;
  triage_decision?: string;
  triage_plan_json?: string;
  triage_json?: string;
  created_at: string;
  updated_at: string;
  verified_at: string | null;
  task_title?: string;
  project_name?: string;
}

interface EvidenceRow {
  id: string;
  finding_id: string;
  task_id: string;
  kind: FindingEvidence['kind'];
  title: string;
  content_type: string;
  traffic_id: string | null;
  artifact_id: string | null;
  content_text: string | null;
  file_path: string | null;
  sha256: string;
  size: number;
  provenance_json: string;
  created_at: string;
}

interface VerificationRow {
  id: string;
  finding_id: string;
  task_id: string | null;
  round: number;
  kind: string;
  verdict: string;
  confidence: string;
  reasoning: string;
  evidence_json: string;
  traffic_ids_json: string;
  created_at: string;
}

interface RetestRow {
  id: string;
  finding_id: string;
  task_id: string;
  attempt: number;
  status: string;
  verdict: RetestVerdict | null;
  summary: string;
  reasoning: string;
  evidence_json: string;
  comparison_json: string | null;
  requested_by: string;
  notes: string;
  error: string;
  created_at: string;
  started_at: string | null;
  ended_at: string | null;
  task_status?: string;
  task_progress?: number;
  task_phase?: string;
}

export interface FindingCreate {
  taskId: string;
  projectId: string;
  title: string;
  category: string;
  severity: Severity;
  confidence?: Confidence;
  description: string;
  impact?: string;
  remediation?: string;
  endpoint?: string;
  method?: string;
  parameter?: string;
  cvssVector?: string;
  cvssScore?: number | null;
  reproductionSteps?: string[];
  request?: Record<string, unknown> | null;
  response?: Record<string, unknown> | null;
  source?: string;
}

export interface FindingUpdate {
  title?: string;
  category?: string;
  severity?: Severity;
  confidence?: Confidence;
  verificationStatus?: VerificationStatus;
  status?: FindingStatus;
  retestState?: RetestState;
  description?: string;
  impact?: string;
  remediation?: string;
  endpoint?: string;
  method?: string;
  parameter?: string;
  cvssVector?: string;
  cvssScore?: number | null;
  reproductionSteps?: string[];
  request?: Record<string, unknown> | null;
  response?: Record<string, unknown> | null;
  verification?: Record<string, unknown> | null;
  fingerprint?: string;
  duplicateOf?: string | null;
  verifiedAt?: string | null;
  source?: string;
  lifecycle?: string;
  cwe?: string;
  qualityGate?: unknown;
  policyEligible?: boolean;
  policyReason?: string;
  promotedAt?: string | null;
  chainIds?: string[];
  triageDecision?: string;
  triagePlan?: string;
  triage?: Record<string, unknown> | null;
}

export interface FindingListFilter {
  projectId?: string;
  taskId?: string;
  verificationStatus?: string;
  status?: string;
  severity?: string;
  category?: string;
  retestState?: string;
  lifecycle?: string;
  promotedOnly?: boolean;
  includeCandidates?: boolean;
  search?: string;
  limit?: number;
  offset?: number;
}

export interface EvidenceInput {
  kind: FindingEvidence['kind'];
  title: string;
  contentType?: string;
  trafficId?: string | null;
  artifactId?: string | null;
  contentText?: string | null;
  filePath?: string | null;
  sha256?: string;
  size?: number;
  provenance?: Record<string, unknown>;
}

const FINDING_UPDATE_COLUMNS: Record<string, { col: string; kind: 'plain' | 'json' | 'bool' }> = {
  title: { col: 'title', kind: 'plain' },
  category: { col: 'category', kind: 'plain' },
  severity: { col: 'severity', kind: 'plain' },
  confidence: { col: 'confidence', kind: 'plain' },
  verificationStatus: { col: 'verification_status', kind: 'plain' },
  status: { col: 'status', kind: 'plain' },
  retestState: { col: 'retest_state', kind: 'plain' },
  description: { col: 'description', kind: 'plain' },
  impact: { col: 'impact', kind: 'plain' },
  remediation: { col: 'remediation', kind: 'plain' },
  endpoint: { col: 'endpoint', kind: 'plain' },
  method: { col: 'method', kind: 'plain' },
  parameter: { col: 'parameter', kind: 'plain' },
  cvssVector: { col: 'cvss_vector', kind: 'plain' },
  cvssScore: { col: 'cvss_score', kind: 'plain' },
  reproductionSteps: { col: 'reproduction_steps_json', kind: 'json' },
  request: { col: 'request_json', kind: 'json' },
  response: { col: 'response_json', kind: 'json' },
  verification: { col: 'verification_json', kind: 'json' },
  fingerprint: { col: 'fingerprint', kind: 'plain' },
  duplicateOf: { col: 'duplicate_of', kind: 'plain' },
  verifiedAt: { col: 'verified_at', kind: 'plain' },
  source: { col: 'source', kind: 'plain' },
  lifecycle: { col: 'lifecycle', kind: 'plain' },
  cwe: { col: 'cwe', kind: 'plain' },
  qualityGate: { col: 'quality_gate_json', kind: 'json' },
  policyEligible: { col: 'policy_eligible', kind: 'bool' },
  policyReason: { col: 'policy_reason', kind: 'plain' },
  promotedAt: { col: 'promoted_at', kind: 'plain' },
  chainIds: { col: 'chain_ids_json', kind: 'json' },
  triageDecision: { col: 'triage_decision', kind: 'plain' },
  triagePlan: { col: 'triage_plan_json', kind: 'json' },
  triage: { col: 'triage_json', kind: 'json' },
};

export class FindingRepo {
  private readonly traffic: TrafficRepo;

  constructor(private readonly db: Database) {
    this.traffic = new TrafficRepo(db);
  }

  private baseSelect(): string {
    return `SELECT f.*, t.title AS task_title, p.name AS project_name FROM findings f
      JOIN tasks t ON t.id = f.task_id JOIN projects p ON p.id = f.project_id`;
  }

  create(input: FindingCreate): Finding {
    const id = newId('fnd');
    const ts = nowIso();
    const fingerprint = findingFingerprint({ category: input.category, method: input.method ?? 'GET', endpoint: input.endpoint ?? '', parameter: input.parameter ?? '' });
    this.db.run(
      `INSERT INTO findings(id, task_id, project_id, title, category, severity, confidence, verification_status, status, retest_state,
        description, impact, remediation, endpoint, method, parameter, cvss_vector, cvss_score, reproduction_steps_json, evidence_json,
        request_json, response_json, verification_json, fingerprint, duplicate_of, source, created_at, updated_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, 'pending', 'new', 'none', ?, ?, ?, ?, ?, ?, ?, ?, ?, '[]', ?, ?, NULL, ?, NULL, ?, ?, ?)`,
      id,
      input.taskId,
      input.projectId,
      input.title,
      input.category,
      input.severity,
      input.confidence ?? 'medium',
      input.description,
      input.impact ?? '',
      input.remediation ?? '',
      input.endpoint ?? '',
      (input.method ?? 'GET').toUpperCase(),
      input.parameter ?? '',
      input.cvssVector ?? '',
      input.cvssScore ?? null,
      JSON.stringify(input.reproductionSteps ?? []),
      input.request ? JSON.stringify(input.request) : null,
      input.response ? JSON.stringify(input.response) : null,
      fingerprint,
      input.source ?? 'agent',
      ts,
      ts,
    );
    return this.get(id)!;
  }

  private mapRow(r: FindingRow, hydrate: boolean): Finding {
    const finding: Finding = {
      id: r.id,
      taskId: r.task_id,
      taskTitle: r.task_title,
      projectId: r.project_id,
      projectName: r.project_name,
      title: r.title,
      category: r.category,
      severity: r.severity,
      confidence: r.confidence,
      verificationStatus: r.verification_status,
      status: r.status,
      retestState: r.retest_state,
      description: r.description,
      impact: r.impact,
      remediation: r.remediation,
      endpoint: r.endpoint,
      method: r.method,
      parameter: r.parameter,
      cvssVector: r.cvss_vector,
      cvssScore: r.cvss_score === null ? null : Number(r.cvss_score),
      reproductionSteps: safeParse<string[]>(r.reproduction_steps_json, []),
      evidence: [],
      request: safeParse<Record<string, unknown> | null>(r.request_json, null),
      response: safeParse<Record<string, unknown> | null>(r.response_json, null),
      verification: safeParse<Record<string, unknown> | null>(r.verification_json, null),
      fingerprint: r.fingerprint,
      duplicateOf: r.duplicate_of,
      source: r.source,
      lifecycle: (r.lifecycle as Finding['lifecycle']) ?? (r.verification_status === 'pending' ? 'candidate' : r.verification_status === 'confirmed' ? 'verified' : r.verification_status),
      cwe: r.cwe ?? '',
      policyEligible: r.policy_eligible === undefined ? true : Boolean(r.policy_eligible),
      policyReason: r.policy_reason ?? '',
      qualityGate: safeParse<Finding['qualityGate']>(r.quality_gate_json, null),
      promotedAt: r.promoted_at ?? null,
      chainIds: safeParse<string[]>(r.chain_ids_json ?? '[]', []),
      triageDecision: (r.triage_decision as Finding['triageDecision']) ?? '',
      triagePlan: r.triage_plan_json ? String(safeParse(r.triage_plan_json, r.triage_plan_json)) : '',
      triage: r.triage_json ? safeParse<Record<string, unknown> | null>(r.triage_json, null) : null,
      createdAt: r.created_at,
      updatedAt: r.updated_at,
      verifiedAt: r.verified_at,
    };
    if (hydrate) {
      finding.evidence = this.listEvidence(r.id, true);
      finding.verifications = this.listVerifications(r.id);
      finding.retests = this.listRetestsForFinding(r.id);
      finding.duplicateCandidates = this.duplicateCandidates(r).map((c) => ({
        id: c.id,
        title: c.title,
        verificationStatus: c.verification_status,
        severity: c.severity,
        endpoint: c.endpoint,
      }));
    }
    return finding;
  }

  get(id: string, hydrate = true): Finding | undefined {
    const row = this.db.get<FindingRow>(`${this.baseSelect()} WHERE f.id = ?`, id);
    return row ? this.mapRow(row, hydrate) : undefined;
  }

  getRow(id: string): FindingRow | undefined {
    return this.db.get<FindingRow>(`SELECT f.* FROM findings f WHERE f.id = ?`, id);
  }

  resolve(idOrPrefix: string, hydrate = true): Finding | undefined {
    const exact = this.get(idOrPrefix, hydrate);
    if (exact) return exact;
    const rows = this.db.all<{ id: string }>(`SELECT id FROM findings WHERE id LIKE ? LIMIT 2`, `${idOrPrefix}%`);
    return rows.length === 1 ? this.get(rows[0].id, hydrate) : undefined;
  }

  list(filter: FindingListFilter = {}): Finding[] {
    const where: string[] = [];
    const params: (string | number)[] = [];
    if (filter.projectId) {
      where.push('f.project_id = ?');
      params.push(filter.projectId);
    }
    if (filter.taskId) {
      where.push('f.task_id = ?');
      params.push(filter.taskId);
    }
    if (filter.promotedOnly) where.push("f.lifecycle = 'promoted'");
    if (filter.lifecycle) {
      const values = String(filter.lifecycle).split(',').map((v) => v.trim()).filter(Boolean);
      if (values.length) { where.push(`f.lifecycle IN (${values.map(() => '?').join(',')})`); params.push(...values); }
    }
    for (const [key, col] of [
      ['verificationStatus', 'f.verification_status'],
      ['status', 'f.status'],
      ['severity', 'f.severity'],
      ['category', 'f.category'],
      ['retestState', 'f.retest_state'],
    ] as const) {
      const val = filter[key];
      if (val) {
        const values = String(val).split(',').map((v) => v.trim()).filter(Boolean);
        if (values.length) {
          where.push(`${col} IN (${values.map(() => '?').join(',')})`);
          params.push(...values);
        }
      }
    }
    if (filter.search) {
      where.push('(f.title LIKE ? OR f.description LIKE ? OR f.endpoint LIKE ? OR f.category LIKE ?)');
      const q = `%${filter.search}%`;
      params.push(q, q, q, q);
    }
    const limit = Math.min(Math.max(filter.limit ?? 200, 1), 1000);
    const offset = Math.max(filter.offset ?? 0, 0);
    const sql = `${this.baseSelect()} ${where.length ? 'WHERE ' + where.join(' AND ') : ''}
      ORDER BY CASE f.severity WHEN 'critical' THEN 0 WHEN 'high' THEN 1 WHEN 'medium' THEN 2 WHEN 'low' THEN 3 ELSE 4 END, f.created_at DESC, f.id DESC LIMIT ? OFFSET ?`;
    return this.db.all<FindingRow>(sql, ...params, limit, offset).map((r) => this.mapRow(r, false));
  }

  /** Deterministic paginated full scan for analysis pipelines; explicit maxRows prevents unbounded memory growth. */
  listAll(filter: FindingListFilter = {}, opts: { batchSize?: number; maxRows?: number } = {}): { items: Finding[]; complete: boolean; totalScanned: number } {
    const batchSize = Math.min(Math.max(opts.batchSize ?? 1000, 1), 1000);
    const maxRows = Math.max(1, opts.maxRows ?? 20000);
    const items: Finding[] = [];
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

  update(id: string, patch: FindingUpdate): Finding | undefined {
    const sets: string[] = [];
    const vals: (string | number | null)[] = [];
    for (const [key, val] of Object.entries(patch)) {
      const def = FINDING_UPDATE_COLUMNS[key];
      if (!def || val === undefined) continue;
      sets.push(`${def.col} = ?`);
      if (def.kind === 'json') vals.push(val === null ? null : JSON.stringify(val));
      else if (def.kind === 'bool') vals.push(val ? 1 : 0);
      else vals.push(val as string | number | null);
    }
    sets.push('updated_at = ?');
    vals.push(nowIso(), id);
    this.db.run(`UPDATE findings SET ${sets.join(', ')} WHERE id = ?`, ...vals);
    return this.get(id);
  }

  recomputeFingerprint(id: string): Finding | undefined {
    const f = this.get(id, false);
    if (!f) return undefined;
    return this.update(id, { fingerprint: findingFingerprint({ category: f.category, method: f.method, endpoint: f.endpoint, parameter: f.parameter }) });
  }

  delete(id: string): boolean {
    return this.db.run(`DELETE FROM findings WHERE id = ?`, id).changes > 0;
  }

  addEvidence(findingId: string, taskId: string, input: EvidenceInput): FindingEvidence {
    const id = newId('evd');
    this.db.run(
      `INSERT INTO finding_evidence(id, finding_id, task_id, kind, title, content_type, traffic_id, artifact_id, content_text, file_path, sha256, size, provenance_json, created_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      id,
      findingId,
      taskId,
      input.kind,
      input.title,
      input.contentType ?? 'text/plain',
      input.trafficId ?? null,
      input.artifactId ?? null,
      input.contentText ?? null,
      input.filePath ?? null,
      input.sha256 ?? (input.contentText ? sha256(input.contentText) : ''),
      input.size ?? (input.contentText ? Buffer.byteLength(input.contentText) : 0),
      JSON.stringify(input.provenance ?? {}),
      nowIso(),
    );
    return this.getEvidence(id)!;
  }

  getEvidenceRow(id: string): EvidenceRow | undefined {
    return this.db.get<EvidenceRow>(`SELECT * FROM finding_evidence WHERE id = ?`, id);
  }

  getEvidence(id: string): FindingEvidence | undefined {
    const r = this.getEvidenceRow(id);
    return r ? this.mapEvidence(r, true) : undefined;
  }

  listEvidence(findingId: string, withTraffic = false): FindingEvidence[] {
    const rows = this.db.all<EvidenceRow>(`SELECT * FROM finding_evidence WHERE finding_id = ? ORDER BY created_at ASC`, findingId);
    return rows.map((r) => this.mapEvidence(r, withTraffic));
  }

  private mapEvidence(r: EvidenceRow, withTraffic: boolean): FindingEvidence {
    let content = r.content_text;
    if (r.kind === 'traffic' && r.traffic_id) {
      const tr = this.db.get<TrafficRow>(`SELECT * FROM http_traffic WHERE id = ?`, r.traffic_id);
      if (tr) {
        const t = trafficFromRow(tr);
        content = formatTrafficEvidence(t);
      }
    }
    let traffic: HttpTraffic | null = null;
    if (withTraffic && r.traffic_id) {
      const tr = this.db.get<TrafficRow>(`SELECT * FROM http_traffic WHERE id = ?`, r.traffic_id);
      if (tr) traffic = trafficFromRow(tr);
    }
    return {
      id: r.id,
      findingId: r.finding_id,
      taskId: r.task_id,
      kind: r.kind,
      title: r.title,
      contentType: r.content_type,
      contentText: content,
      trafficId: r.traffic_id,
      artifactId: r.artifact_id,
      sha256: r.sha256,
      size: Number(r.size ?? 0),
      provenance: safeParse<Record<string, unknown>>(r.provenance_json, {}),
      createdAt: r.created_at,
      traffic,
    };
  }

  addVerification(input: { findingId: string; taskId?: string | null; round: number; kind?: string; verdict: string; confidence?: string; reasoning?: string; evidence?: Record<string, unknown>; trafficIds?: string[] }): FindingVerification {
    const id = newId('ver');
    this.db.run(
      `INSERT INTO finding_verifications(id, finding_id, task_id, round, kind, verdict, confidence, reasoning, evidence_json, traffic_ids_json, created_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      id,
      input.findingId,
      input.taskId ?? null,
      input.round,
      input.kind ?? 'initial',
      input.verdict,
      input.confidence ?? 'medium',
      input.reasoning ?? '',
      JSON.stringify(input.evidence ?? {}),
      JSON.stringify(input.trafficIds ?? []),
      nowIso(),
    );
    return {
      id,
      findingId: input.findingId,
      taskId: input.taskId ?? null,
      round: input.round,
      kind: input.kind ?? 'initial',
      verdict: input.verdict,
      confidence: input.confidence ?? 'medium',
      reasoning: input.reasoning ?? '',
      evidence: input.evidence ?? {},
      trafficIds: input.trafficIds ?? [],
      createdAt: nowIso(),
    };
  }

  listVerifications(findingId: string): FindingVerification[] {
    const rows = this.db.all<VerificationRow>(`SELECT * FROM finding_verifications WHERE finding_id = ? ORDER BY round DESC, created_at DESC`, findingId);
    return rows.map((r) => ({
      id: r.id,
      findingId: r.finding_id,
      taskId: r.task_id,
      round: Number(r.round),
      kind: r.kind,
      verdict: r.verdict,
      confidence: r.confidence,
      reasoning: r.reasoning,
      evidence: safeParse<Record<string, unknown>>(r.evidence_json, {}),
      trafficIds: safeParse<string[]>(r.traffic_ids_json, []),
      createdAt: r.created_at,
    }));
  }

  nextVerificationRound(findingId: string, kind?: string): number {
    const r = kind
      ? this.db.get<{ m: number | null }>(`SELECT MAX(round) AS m FROM finding_verifications WHERE finding_id = ? AND kind = ?`, findingId, kind)
      : this.db.get<{ m: number | null }>(`SELECT MAX(round) AS m FROM finding_verifications WHERE finding_id = ? AND kind = 'initial'`, findingId);
    return Number(r?.m ?? 0) + 1;
  }

  duplicateCandidates(row: FindingRow): FindingRow[] {
    const norm = normalizeEndpoint(row.endpoint);
    const rows = this.db.all<FindingRow>(
      `${this.baseSelect()} WHERE f.project_id = ? AND f.id != ? AND f.verification_status != 'falsified' ORDER BY f.created_at ASC`,
      row.project_id,
      row.id,
    );
    const scored = rows
      .map((r) => {
        let score = 0;
        if (r.fingerprint === row.fingerprint) score += 100;
        if (r.category === row.category) score += 20;
        if (r.method === row.method) score += 5;
        if (normalizeEndpoint(r.endpoint) === norm) score += 30;
        if (row.parameter && r.parameter && row.parameter.toLowerCase() === r.parameter.toLowerCase()) score += 15;
        const t1 = new Set(row.title.toLowerCase().split(/[^a-z0-9]+/).filter((w) => w.length > 2));
        const t2 = r.title.toLowerCase().split(/[^a-z0-9]+/).filter((w) => w.length > 2);
        const overlap = t2.filter((w) => t1.has(w)).length;
        if (overlap >= 2) score += Math.min(overlap * 4, 16);
        return { r, score };
      })
      .filter((x) => x.score >= 60)
      .sort((a, b) => b.score - a.score)
      .slice(0, 5);
    return scored.map((x) => x.r);
  }

  findExactDuplicate(row: FindingRow): FindingRow | undefined {
    return this.db.get<FindingRow>(
      `SELECT f.* FROM findings f WHERE f.project_id = ? AND f.id != ? AND f.fingerprint = ? AND f.verification_status != 'falsified' ORDER BY CASE WHEN f.verification_status = 'confirmed' THEN 0 ELSE 1 END, f.created_at ASC LIMIT 1`,
      row.project_id,
      row.id,
      row.fingerprint,
    );
  }

  counts(projectId?: string): { total: number; byVerification: Record<string, number>; bySeverity: Record<string, number>; byStatus: Record<string, number> } {
    const where = projectId ? 'WHERE project_id = ?' : '';
    const params = projectId ? [projectId] : [];
    const total = Number(this.db.get<{ c: number }>(`SELECT COUNT(*) AS c FROM findings ${where}`, ...params)?.c ?? 0);
    const group = (col: string) => {
      const rows = this.db.all<{ k: string; c: number }>(`SELECT ${col} AS k, COUNT(*) AS c FROM findings ${where} GROUP BY ${col}`, ...params);
      const out: Record<string, number> = {};
      for (const r of rows) out[r.k] = Number(r.c);
      return out;
    };
    return { total, byVerification: group('verification_status'), bySeverity: group('severity'), byStatus: group('status') };
  }

  // ---- Retests ----
  private retestSelect(): string {
    return `SELECT r.*, t.status AS task_status, t.progress AS task_progress, t.phase AS task_phase
            FROM retests r LEFT JOIN tasks t ON t.id = r.task_id`;
  }

  private mapRetest(r: RetestRow): Retest {
    return {
      id: r.id,
      findingId: r.finding_id,
      taskId: r.task_id,
      attempt: Number(r.attempt),
      status: r.status,
      verdict: r.verdict,
      summary: r.summary,
      reasoning: r.reasoning,
      evidence: safeParse<Record<string, unknown>>(r.evidence_json, {}),
      comparison: safeParse<Record<string, unknown> | null>(r.comparison_json, null),
      requestedBy: r.requested_by,
      notes: r.notes,
      error: r.error,
      createdAt: r.created_at,
      startedAt: r.started_at,
      endedAt: r.ended_at,
      taskStatus: r.task_status as Retest['taskStatus'],
      taskProgress: r.task_progress === undefined ? undefined : Number(r.task_progress),
      taskPhase: r.task_phase,
    };
  }

  createRetest(input: { findingId: string; taskId: string; requestedBy?: string; notes?: string }): Retest {
    const id = newId('rts');
    const attempt = Number(this.db.get<{ m: number | null }>(`SELECT MAX(attempt) AS m FROM retests WHERE finding_id = ?`, input.findingId)?.m ?? 0) + 1;
    this.db.run(
      `INSERT INTO retests(id, finding_id, task_id, attempt, status, requested_by, notes, created_at) VALUES (?, ?, ?, ?, 'queued', ?, ?, ?)`,
      id,
      input.findingId,
      input.taskId,
      attempt,
      input.requestedBy ?? 'operator',
      input.notes ?? '',
      nowIso(),
    );
    this.updateFindingRetestState(input.findingId, 'requested');
    return this.getRetest(id)!;
  }

  getRetest(id: string): Retest | undefined {
    const r = this.db.get<RetestRow>(`${this.retestSelect()} WHERE r.id = ?`, id);
    return r ? this.mapRetest(r) : undefined;
  }

  resolveRetest(idOrPrefix: string): Retest | undefined {
    const exact = this.getRetest(idOrPrefix);
    if (exact) return exact;
    const rows = this.db.all<{ id: string }>(`SELECT id FROM retests WHERE id LIKE ? LIMIT 2`, `${idOrPrefix}%`);
    return rows.length === 1 ? this.getRetest(rows[0].id) : undefined;
  }

  getRetestByTask(taskId: string): Retest | undefined {
    const r = this.db.get<RetestRow>(`${this.retestSelect()} WHERE r.task_id = ?`, taskId);
    return r ? this.mapRetest(r) : undefined;
  }

  listRetestsForFinding(findingId: string): Retest[] {
    return this.db.all<RetestRow>(`${this.retestSelect()} WHERE r.finding_id = ? ORDER BY r.attempt DESC`, findingId).map((r) => this.mapRetest(r));
  }

  listRetests(limit = 200): Retest[] {
    return this.db.all<RetestRow>(`${this.retestSelect()} ORDER BY r.created_at DESC LIMIT ?`, Math.min(Math.max(limit, 1), 1000)).map((r) => this.mapRetest(r));
  }

  updateRetest(id: string, patch: Partial<{ status: string; verdict: RetestVerdict | null; summary: string; reasoning: string; evidence: Record<string, unknown>; comparison: Record<string, unknown> | null; error: string; startedAt: string | null; endedAt: string | null }>, opts: { nulls?: string[] } = {}): Retest | undefined {
    const map: Record<string, string> = {
      status: 'status',
      verdict: 'verdict',
      summary: 'summary',
      reasoning: 'reasoning',
      evidence: 'evidence_json',
      comparison: 'comparison_json',
      error: 'error',
      startedAt: 'started_at',
      endedAt: 'ended_at',
    };
    const sets: string[] = [];
    const vals: (string | number | null)[] = [];
    for (const [k, col] of Object.entries(map)) {
      const value = (patch as Record<string, unknown>)[k];
      if (value === undefined) continue;
      if ((value === null || value === '') && opts.nulls && !opts.nulls.includes(k)) continue;
      sets.push(`${col} = ?`);
      vals.push(k === 'evidence' || k === 'comparison' ? (value === null ? null : JSON.stringify(value)) : (value as string | null));
    }
    if (!sets.length) return this.getRetest(id);
    vals.push(id);
    this.db.run(`UPDATE retests SET ${sets.join(', ')} WHERE id = ?`, ...vals);
    return this.getRetest(id);
  }

  maxRetestAttempt(findingId: string): number {
    return Number(this.db.get<{ m: number | null }>(`SELECT MAX(attempt) AS m FROM retests WHERE finding_id = ?`, findingId)?.m ?? 0);
  }

  activeRetestForFinding(findingId: string): Retest | undefined {
    const r = this.db.get<RetestRow>(
      `${this.retestSelect()} WHERE r.finding_id = ? AND t.status IN ('queued','running','paused','waiting_approval','stopping') ORDER BY r.created_at DESC LIMIT 1`,
      findingId,
    );
    return r ? this.mapRetest(r) : undefined;
  }

  updateFindingRetestState(findingId: string, state: RetestState): void {
    this.db.run(`UPDATE findings SET retest_state = ?, updated_at = ? WHERE id = ?`, state, nowIso(), findingId);
  }
}

export function formatTrafficEvidence(t: HttpTraffic): string {
  const lines: string[] = [];
  lines.push(`${t.method} ${t.url}`);
  lines.push(`Traffic ID: ${t.id}  Time: ${t.ts}`);
  if (t.error) lines.push(`Error: ${t.error}`);
  if (t.status !== null) lines.push(`Status: ${t.status}  Duration: ${t.durationMs}ms`);
  lines.push('', '--- Request headers ---');
  for (const [k, v] of Object.entries(t.requestHeaders)) lines.push(`${k}: ${v}`);
  if (t.requestBody) {
    lines.push('', '--- Request body ---', t.requestBody);
  }
  lines.push('', '--- Response headers ---');
  for (const [k, v] of Object.entries(t.responseHeaders)) lines.push(`${k}: ${v}`);
  if (t.responseBody) {
    lines.push('', `--- Response body${t.responseTruncated ? ' (truncated)' : ''} ---`, t.responseBody);
  }
  return lines.join('\n');
}
