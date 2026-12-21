import fs from 'node:fs';
import path from 'node:path';
import { createHmac } from 'node:crypto';
import { Database } from '../db.js';
import { newId, nowIso, sha256, redactText } from '../crypto.js';
import { TaskRepo } from '../repositories/tasks.js';
import { TrafficRepo } from '../repositories/traffic.js';
import { FindingRepo, formatTrafficEvidence } from '../repositories/findings.js';
import { AuditRepo } from '../repositories/settings.js';
import { EventBus } from '../events.js';
import { safeParse } from '../repositories/settings.js';
import type { EvidenceManifest, Task } from '../../shared/types.js';
import { sha256ContainedFile } from './evidence-analysis.js';

interface ManifestRow {
  id: string;
  task_id: string;
  project_id: string;
  seq: number;
  digest: string;
  previous_digest: string | null;
  algorithm: string;
  signature: string;
  created_by: string;
  created_at: string;
  payload_json: string;
}

function mapManifest(r: ManifestRow, includePayload = false): EvidenceManifest {
  return {
    id: r.id,
    taskId: r.task_id,
    projectId: r.project_id,
    seq: Number(r.seq),
    digest: r.digest,
    previousDigest: r.previous_digest,
    algorithm: r.algorithm,
    signature: r.signature,
    createdBy: r.created_by,
    createdAt: r.created_at,
    ...(includePayload ? { payload: safeParse<Record<string, unknown>>(r.payload_json, {}) } : {}),
  };
}

/**
 * Builds immutable, signed, hash-chained evidence manifests. The HMAC signing key is derived from
 * the local master key; manifests can be anchored externally (publish/print the digest) so DB or file
 * tampering after the fact is detectable beyond the local trust boundary.
 */
export class EvidenceService {
  private readonly key: Buffer;

  constructor(
    private readonly db: Database,
    masterKeyHex: string,
    private readonly tasks: TaskRepo,
    private readonly traffic: TrafficRepo,
    private readonly findings: FindingRepo,
    private readonly audit: AuditRepo,
    private readonly bus: EventBus,
    private readonly evidenceDir: string,
  ) {
    this.key = createHmac('sha256', masterKeyHex).update('drift-evidence-manifest-v1').digest();
  }

  private sign(payloadJson: string): string {
    return createHmac('sha256', this.key).update(payloadJson).digest('hex');
  }

  private snapshot(task: Task): Record<string, unknown> {
    const traffic = this.traffic.list(task.id, { limit: 1000 }).slice().reverse().map((t) => ({
      id: t.id,
      method: t.method,
      url: t.url,
      status: t.status,
      durationMs: t.durationMs,
      ts: t.ts,
      role: t.role,
      agentName: t.agentName ?? t.role,
      sessionId: t.sessionId ?? null,
      runId: t.runId ?? null,
      toolName: t.toolName ?? '',
      error: t.error,
      sha256: sha256(formatTrafficEvidence(t)),
    }));
    const artifacts = this.tasks.listArtifacts(task.id).slice().reverse().map((a) => {
      const row = this.tasks.getArtifactRow(a.id);
      let fileSha: string | null = null;
      if (row?.file_path) {
        const hashed = sha256ContainedFile(row.file_path, [this.evidenceDir]);
        fileSha = hashed.ok ? hashed.sha256 : null;
      }
      return {
        id: a.id,
        kind: a.kind,
        title: redactText(a.title),
        role: a.role ?? row?.role,
        agentName: a.agentName ?? row?.agent_name ?? '',
        sessionId: a.sessionId ?? row?.session_id ?? null,
        runId: a.runId ?? row?.run_id ?? null,
        sha256: a.sha256,
        fileSha256: fileSha,
        size: a.size,
        createdAt: a.createdAt,
      };
    });
    const findings = this.findings.list({ taskId: task.id, limit: 1000 }).map((f) => {
      const detail = this.findings.get(f.id) ?? f;
      const liveEvidenceHash = (e: { kind: string; trafficId: string | null; artifactId: string | null; contentText: string | null; sha256: string }): string => {
        try {
          if (e.kind === 'note') return sha256(e.contentText ?? '');
          if (e.kind === 'traffic' && e.trafficId) {
            const tr = this.traffic.get(e.trafficId);
            if (tr) return sha256(formatTrafficEvidence(tr));
          }
          if ((e.kind === 'screenshot' || e.kind === 'artifact') && e.artifactId) {
            const row = this.tasks.getArtifactRow(e.artifactId);
            if (row?.file_path) {
              const hashed = sha256ContainedFile(row.file_path, [this.evidenceDir]);
              if (hashed.ok) return hashed.sha256;
            }
            if (row?.content_text !== null && row?.content_text !== undefined) return sha256(row.content_text);
          }
        } catch { /* fall through */ }
        return e.sha256;
      };
      return {
        id: detail.id,
        title: redactText(detail.title),
        category: detail.category,
        severity: detail.severity,
        confidence: detail.confidence,
        verificationStatus: detail.verificationStatus,
        status: detail.status,
        retestState: detail.retestState,
        fingerprint: detail.fingerprint,
        source: detail.source,
        duplicateOf: detail.duplicateOf,
        createdAt: detail.createdAt,
        verifiedAt: detail.verifiedAt,
        evidence: detail.evidence.map((e) => ({
          id: e.id,
          kind: e.kind,
          title: redactText(e.title),
          sha256: e.sha256,
          currentSha256: liveEvidenceHash(e),
          size: e.size,
          trafficId: e.trafficId,
          artifactId: e.artifactId,
          provenance: e.provenance ?? {},
          createdAt: e.createdAt,
        })),
        verifications: (detail.verifications ?? []).map((v) => ({ id: v.id, round: v.round, kind: v.kind, verdict: v.verdict, confidence: v.confidence, createdAt: v.createdAt, trafficIds: v.trafficIds })),
        retests: (detail.retests ?? []).map((r) => ({ id: r.id, attempt: r.attempt, status: r.status, verdict: r.verdict, createdAt: r.createdAt, endedAt: r.endedAt, taskId: r.taskId })),
      };
    });
    return {
      schema: 'drift.evidence.manifest/v1',
      task: {
        id: task.id,
        projectId: task.projectId,
        title: redactText(task.title),
        kind: task.kind,
        profile: task.profile,
        target: redactText(task.target),
        scope: task.scope,
        authorizationNote: redactText(task.authorizationNote),
        createdAt: task.createdAt,
        status: task.status,
      },
      capturedAt: nowIso(),
      findings,
      traffic,
      artifacts,
    };
  }

  createManifest(taskIdOrPrefix: string, actor = 'operator'): EvidenceManifest {
    const task = this.tasks.resolve(taskIdOrPrefix);
    if (!task) throw new Error('Task not found');
    const prev = this.db.get<ManifestRow>(`SELECT * FROM evidence_manifests WHERE task_id = ? ORDER BY seq DESC LIMIT 1`, task.id);
    const seq = prev ? Number(prev.seq) + 1 : 1;
    const payload = this.snapshot(task);
    const payloadJson = JSON.stringify(payload);
    const digest = sha256(payloadJson);
    const signature = this.sign(payloadJson);
    const id = newId('mft');
    const ts = nowIso();
    this.db.run(
      `INSERT INTO evidence_manifests(id, task_id, project_id, seq, digest, previous_digest, algorithm, signature, created_by, created_at, payload_json) VALUES (?, ?, ?, ?, ?, ?, 'sha256+hmac-sha256', ?, ?, ?, ?)`,
      id, task.id, task.projectId, seq, digest, prev?.digest ?? null, signature, actor, ts, payloadJson,
    );
    this.audit.add(actor, 'evidence.manifest_created', 'task', task.id, { manifestId: id, seq, digest, previousDigest: prev?.digest ?? null });
    this.bus.emit('evidence.manifest', { taskId: task.id, manifestId: id, digest });
    return this.get(id)!;
  }

  get(idOrPrefix: string): EvidenceManifest | undefined {
    const exact = this.db.get<ManifestRow>(`SELECT * FROM evidence_manifests WHERE id = ?`, idOrPrefix);
    if (exact) return mapManifest(exact, true);
    if (idOrPrefix.startsWith('mft_')) return undefined;
    const rows = this.db.all<ManifestRow>(`SELECT * FROM evidence_manifests WHERE id LIKE ? LIMIT 2`, `${idOrPrefix}%`);
    return rows.length === 1 ? mapManifest(rows[0], true) : undefined;
  }

  list(taskIdOrPrefix: string): EvidenceManifest[] {
    const task = this.tasks.resolve(taskIdOrPrefix);
    if (!task) return [];
    return this.db.all<ManifestRow>(`SELECT * FROM evidence_manifests WHERE task_id = ? ORDER BY seq ASC`, task.id).map((r) => mapManifest(r, false));
  }

  verify(idOrPrefix: string, opts: { live?: boolean } = {}): { ok: boolean; manifest: EvidenceManifest; signatureValid: boolean; digestValid: boolean; chainValid: boolean; liveValid?: boolean; liveDiff?: { expectedDigest: string; currentDigest: string } } | undefined {
    const manifest = this.get(idOrPrefix);
    if (!manifest) return undefined;
    const row = this.db.get<ManifestRow>(`SELECT * FROM evidence_manifests WHERE id = ?`, manifest.id)!;
    const payloadJson = row.payload_json;
    const digestValid = sha256(payloadJson) === row.digest;
    const signatureValid = this.sign(payloadJson) === row.signature;
    let chainValid = true;
    if (Number(row.seq) > 1) {
      const prev = this.db.get<ManifestRow>(`SELECT * FROM evidence_manifests WHERE task_id = ? AND seq = ?`, row.task_id, Number(row.seq) - 1);
      chainValid = Boolean(prev && prev.digest === row.previous_digest);
    }
    let liveValid: boolean | undefined;
    let liveDiff: { expectedDigest: string; currentDigest: string } | undefined;
    if (opts.live) {
      const task = this.tasks.get(row.task_id);
      if (task) {
        const current = this.snapshot(task);
        // capturedAt naturally changes; compare meaningful content without capturedAt.
        const strip = (p: Record<string, unknown>) => { const { capturedAt: _c, ...rest } = p; return rest; };
        const stored = safeParse<Record<string, unknown>>(payloadJson, {});
        const curDigest = sha256(JSON.stringify(strip(current)));
        const expDigest = sha256(JSON.stringify(strip(stored)));
        liveValid = curDigest === expDigest;
        if (!liveValid) liveDiff = { expectedDigest: expDigest, currentDigest: curDigest };
      }
    }
    return { ok: digestValid && signatureValid && chainValid && (liveValid ?? true), manifest, signatureValid, digestValid, chainValid, liveValid, liveDiff };
  }
}
