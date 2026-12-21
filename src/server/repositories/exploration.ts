import { Database } from '../db.js';
import { newId, nowIso } from '../crypto.js';
import { safeParse } from './settings.js';
import type { ExplorationEdge, ExplorationNode } from '../../shared/types.js';

interface NodeRow { id: string; task_id: string; kind: string; title: string; description: string; status: ExplorationNode['status']; priority: number; parent_id: string | null; target: string; vuln_class: string; specialist: string; skill_names_json: string; expected_evidence: string; metadata_json: string; created_by: string; assigned_to: string; created_at: string; updated_at: string;
  direction?: string; claimed_by?: string; claim_token?: string | null; claimed_at?: string | null; last_heartbeat_at?: string | null; lease_expires_at?: string | null; attempts?: number; max_attempts?: number; result?: string; close_reason?: string; reopen_reason?: string; parent_ids_json?: string; }
function mapNode(r: NodeRow): ExplorationNode {
  return { id: r.id, taskId: r.task_id, kind: r.kind, title: r.title, description: r.description, status: r.status, priority: Number(r.priority), parentId: r.parent_id, target: r.target, vulnClass: r.vuln_class, specialist: r.specialist, skillNames: safeParse<string[]>(r.skill_names_json, []), expectedEvidence: r.expected_evidence, metadata: safeParse<Record<string, unknown>>(r.metadata_json, {}), createdBy: r.created_by, assignedTo: r.assigned_to, createdAt: r.created_at, updatedAt: r.updated_at,
    direction: r.direction ?? '', claimedBy: r.claimed_by ?? '', claimToken: r.claim_token ?? null, claimedAt: r.claimed_at ?? null, lastHeartbeatAt: r.last_heartbeat_at ?? null, leaseExpiresAt: r.lease_expires_at ?? null, attempts: Number(r.attempts ?? 0), maxAttempts: Number(r.max_attempts ?? 2), result: r.result ?? '', closeReason: r.close_reason ?? '', reopenReason: r.reopen_reason ?? '', parentIds: safeParse<string[]>(r.parent_ids_json ?? '[]', []) };
}

export interface ExplorationNodeInput {
  taskId: string; kind?: string; title: string; description?: string; status?: ExplorationNode['status']; priority?: number; parentId?: string | null;
  target?: string; vulnClass?: string; specialist?: string; skillNames?: string[]; expectedEvidence?: string; metadata?: Record<string, unknown>; createdBy?: string; assignedTo?: string;
  direction?: string; claimedBy?: string; claimToken?: string | null; claimedAt?: string | null; lastHeartbeatAt?: string | null; leaseExpiresAt?: string | null; attempts?: number; maxAttempts?: number; result?: string; closeReason?: string; reopenReason?: string; parentIds?: string[];
}

export class ExplorationRepo {
  constructor(private readonly db: Database) {}
  create(input: ExplorationNodeInput): ExplorationNode {
    const id = newId('xpl'); const ts = nowIso();
    this.db.run(
      `INSERT INTO exploration_nodes(id, task_id, kind, title, description, status, priority, parent_id, target, vuln_class, specialist, skill_names_json, expected_evidence, metadata_json, created_by, assigned_to, created_at, updated_at,
        direction, claimed_by, claim_token, claimed_at, last_heartbeat_at, lease_expires_at, attempts, max_attempts, result, close_reason, reopen_reason, parent_ids_json)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      id, input.taskId, input.kind ?? 'hypothesis', input.title.slice(0, 300), (input.description ?? '').slice(0, 4000), input.status ?? 'open', Math.min(3, Math.max(1, Math.round(input.priority ?? 2))), input.parentId ?? null, (input.target ?? '').slice(0, 1000), (input.vulnClass ?? '').slice(0, 80), (input.specialist ?? '').slice(0, 80), JSON.stringify(input.skillNames ?? []), (input.expectedEvidence ?? '').slice(0, 1000), JSON.stringify(input.metadata ?? {}).slice(0, 8000), input.createdBy ?? 'planner', input.assignedTo ?? '', ts, ts,
      (input.direction ?? '').slice(0, 300), input.claimedBy ?? '', input.claimToken ?? null, input.claimedAt ?? null, input.lastHeartbeatAt ?? null, input.leaseExpiresAt ?? null, Math.max(0, input.attempts ?? 0), Math.max(1, input.maxAttempts ?? 2), (input.result ?? '').slice(0, 6000), (input.closeReason ?? '').slice(0, 1000), (input.reopenReason ?? '').slice(0, 1000), JSON.stringify(input.parentIds ?? []),
    );
    return this.get(id)!;
  }
  get(id: string): ExplorationNode | undefined { const r = this.db.get<NodeRow>(`SELECT * FROM exploration_nodes WHERE id = ?`, id); return r ? mapNode(r) : undefined; }
  resolve(taskId: string, idOrPrefix: string): ExplorationNode | undefined {
    const exact = this.db.get<NodeRow>(`SELECT * FROM exploration_nodes WHERE id = ? AND task_id = ?`, idOrPrefix, taskId);
    if (exact) return mapNode(exact);
    const rows = this.db.all<NodeRow>(`SELECT * FROM exploration_nodes WHERE task_id = ? AND id LIKE ? LIMIT 2`, taskId, `${idOrPrefix}%`);
    return rows.length === 1 ? mapNode(rows[0]) : undefined;
  }
  update(taskId: string, id: string, patch: Partial<Pick<ExplorationNode, 'title' | 'description' | 'status' | 'priority' | 'parentId' | 'target' | 'vulnClass' | 'specialist' | 'skillNames' | 'expectedEvidence' | 'metadata' | 'assignedTo' | 'direction' | 'claimedBy' | 'claimToken' | 'claimedAt' | 'lastHeartbeatAt' | 'leaseExpiresAt' | 'attempts' | 'maxAttempts' | 'result' | 'closeReason' | 'reopenReason' | 'parentIds'>>): ExplorationNode | undefined {
    const cur = this.get(id); if (!cur || cur.taskId !== taskId) return undefined;
    const merged: ExplorationNode = { ...cur };
    for (const [k, v] of Object.entries(patch)) if (v !== undefined) (merged as unknown as Record<string, unknown>)[k] = v;
    const n: ExplorationNode = { ...merged, metadata: patch.metadata ? { ...cur.metadata, ...patch.metadata } : cur.metadata };
    this.db.run(`UPDATE exploration_nodes SET title = ?, description = ?, status = ?, priority = ?, parent_id = ?, target = ?, vuln_class = ?, specialist = ?, skill_names_json = ?, expected_evidence = ?, metadata_json = ?, assigned_to = ?,
      direction = ?, claimed_by = ?, claim_token = ?, claimed_at = ?, last_heartbeat_at = ?, lease_expires_at = ?, attempts = ?, max_attempts = ?, result = ?, close_reason = ?, reopen_reason = ?, parent_ids_json = ?, updated_at = ? WHERE id = ?`,
      n.title.slice(0, 300), n.description.slice(0, 4000), n.status, Math.min(3, Math.max(1, n.priority)), n.parentId, n.target.slice(0, 1000), n.vulnClass.slice(0, 80), n.specialist.slice(0, 80), JSON.stringify(n.skillNames ?? []), n.expectedEvidence.slice(0, 1000), JSON.stringify(n.metadata ?? {}).slice(0, 8000), n.assignedTo,
      (n.direction ?? '').slice(0, 300), n.claimedBy ?? '', n.claimToken ?? null, n.claimedAt ?? null, n.lastHeartbeatAt ?? null, n.leaseExpiresAt ?? null, Number(n.attempts ?? 0), Number(n.maxAttempts ?? 2), (n.result ?? '').slice(0, 6000), (n.closeReason ?? '').slice(0, 1000), (n.reopenReason ?? '').slice(0, 1000), JSON.stringify(n.parentIds ?? []), nowIso(), id);
    return this.get(id);
  }
  list(taskId: string, filter: { status?: string; kind?: string; specialist?: string; limit?: number } = {}): ExplorationNode[] {
    const where = ['task_id = ?']; const params: (string | number)[] = [taskId];
    if (filter.status) { const vals = filter.status.split(','); where.push(`status IN (${vals.map(() => '?').join(',')})`); params.push(...vals); }
    if (filter.kind) { where.push('kind = ?'); params.push(filter.kind); }
    if (filter.specialist) { where.push('specialist = ?'); params.push(filter.specialist); }
    return this.db.all<NodeRow>(`SELECT * FROM exploration_nodes WHERE ${where.join(' AND ')} ORDER BY CASE status WHEN 'in_progress' THEN 0 WHEN 'open' THEN 1 ELSE 2 END, priority ASC, updated_at DESC LIMIT ?`, ...params, Math.min(Math.max(filter.limit ?? 300, 1), 1000)).map(mapNode);
  }
  frontier(taskId: string, limit = 20): ExplorationNode[] {
    return this.list(taskId, { status: 'open,claimed,in_progress', limit }).filter((n) => n.status === 'open' || n.status === 'claimed' || n.status === 'in_progress').slice(0, limit);
  }
  activeLeases(taskId: string): ExplorationNode[] {
    return this.list(taskId, { status: 'claimed,in_progress', limit: 1000 }).filter((n) => n.status === 'claimed' || n.status === 'in_progress');
  }
  findOpenByDirection(taskId: string, direction: string): ExplorationNode | undefined {
    if (!direction) return undefined;
    return this.list(taskId, { status: 'open,claimed,in_progress', limit: 1000 }).find((n) => (n.direction ?? '').toLowerCase() === direction.toLowerCase());
  }
  addEdge(taskId: string, fromNodeId: string, toNodeId: string, relation = 'depends_on'): ExplorationEdge {
    const id = newId('xpe'); const ts = nowIso();
    this.db.run(`INSERT INTO exploration_edges(id, task_id, from_node_id, to_node_id, relation, created_at) VALUES (?, ?, ?, ?, ?, ?) ON CONFLICT(task_id, from_node_id, to_node_id, relation) DO NOTHING`, id, taskId, fromNodeId, toNodeId, relation, ts);
    const r = this.db.get<{ id: string; task_id: string; from_node_id: string; to_node_id: string; relation: string; created_at: string }>(`SELECT * FROM exploration_edges WHERE task_id = ? AND from_node_id = ? AND to_node_id = ? AND relation = ?`, taskId, fromNodeId, toNodeId, relation)!;
    return { id: r.id, taskId: r.task_id, fromNodeId: r.from_node_id, toNodeId: r.to_node_id, relation: r.relation, createdAt: r.created_at };
  }
  edges(taskId: string): ExplorationEdge[] {
    return this.db.all<{ id: string; task_id: string; from_node_id: string; to_node_id: string; relation: string; created_at: string }>(`SELECT * FROM exploration_edges WHERE task_id = ? ORDER BY created_at DESC LIMIT 500`, taskId).map((r) => ({ id: r.id, taskId: r.task_id, fromNodeId: r.from_node_id, toNodeId: r.to_node_id, relation: r.relation, createdAt: r.created_at }));
  }
  graph(taskId: string): { nodes: ExplorationNode[]; edges: ExplorationEdge[] } { return { nodes: this.list(taskId, { limit: 1000 }), edges: this.edges(taskId) }; }
  summary(taskId: string): string {
    const nodes = this.list(taskId, { status: 'open,in_progress', limit: 20 });
    if (!nodes.length) return 'No open exploration nodes. Use drift_planner(action=seed/frontier) or add hypotheses.';
    return nodes.map((n) => `- ${n.id} [P${n.priority}/${n.status}/${n.kind}] ${n.title}${n.target ? ` @ ${n.target}` : ''}${n.vulnClass ? ` (${n.vulnClass})` : ''}${n.specialist ? ` → ${n.specialist}` : ''}`).join('\n');
  }
}
