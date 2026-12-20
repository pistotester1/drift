import type { Project, ScopeEntry, ScopeInput, ScopeType } from '../../shared/types.js';
import { SCOPE_TYPES } from '../../shared/types.js';
import { Database } from '../db.js';
import { newId, nowIso } from '../crypto.js';

interface ProjectRow {
  id: string;
  name: string;
  description: string;
  client: string;
  created_at: string;
  updated_at: string;
  task_count?: number;
  finding_count?: number;
  confirmed_count?: number;
  scope_count?: number;
}

interface ScopeRow {
  id: string;
  project_id: string;
  type: string;
  value: string;
  allow_subdomains: number;
  ports: string;
  notes: string;
  created_at: string;
}

export class ProjectRepo {
  constructor(private readonly db: Database) {}

  private mapProject(r: ProjectRow): Project {
    return {
      id: r.id,
      name: r.name,
      description: r.description,
      client: r.client,
      createdAt: r.created_at,
      updatedAt: r.updated_at,
      counts: {
        tasks: Number(r.task_count ?? 0),
        findings: Number(r.finding_count ?? 0),
        confirmed: Number(r.confirmed_count ?? 0),
        scopes: Number(r.scope_count ?? 0),
      },
    };
  }

  list(): Project[] {
    const rows = this.db.all<ProjectRow>(`
      SELECT p.*,
        (SELECT COUNT(*) FROM tasks t WHERE t.project_id = p.id) AS task_count,
        (SELECT COUNT(*) FROM findings f WHERE f.project_id = p.id) AS finding_count,
        (SELECT COUNT(*) FROM findings f WHERE f.project_id = p.id AND f.verification_status = 'confirmed') AS confirmed_count,
        (SELECT COUNT(*) FROM scopes s WHERE s.project_id = p.id) AS scope_count
      FROM projects p ORDER BY p.updated_at DESC
    `);
    return rows.map((r) => this.mapProject(r));
  }

  get(id: string): Project | undefined {
    const row = this.db.get<ProjectRow>(
      `SELECT p.*,
        (SELECT COUNT(*) FROM tasks t WHERE t.project_id = p.id) AS task_count,
        (SELECT COUNT(*) FROM findings f WHERE f.project_id = p.id) AS finding_count,
        (SELECT COUNT(*) FROM findings f WHERE f.project_id = p.id AND f.verification_status = 'confirmed') AS confirmed_count,
        (SELECT COUNT(*) FROM scopes s WHERE s.project_id = p.id) AS scope_count
       FROM projects p WHERE p.id = ?`,
      id,
    );
    if (!row) return undefined;
    const project = this.mapProject(row);
    project.counts!.scopes = this.listScopes(id).length;
    return project;
  }

  resolve(idOrPrefix: string): Project | undefined {
    const exact = this.get(idOrPrefix);
    if (exact) return exact;
    const rows = this.db.all<{ id: string }>(`SELECT id FROM projects WHERE id LIKE ? LIMIT 2`, `${idOrPrefix}%`);
    return rows.length === 1 ? this.get(rows[0].id) : undefined;
  }

  create(input: { name: string; description?: string; client?: string }): Project {
    const id = newId('prj');
    const ts = nowIso();
    this.db.run(`INSERT INTO projects(id, name, description, client, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?)`, id, input.name, input.description ?? '', input.client ?? '', ts, ts);
    return this.get(id)!;
  }

  update(id: string, patch: { name?: string; description?: string; client?: string }): Project | undefined {
    const current = this.get(id);
    if (!current) return undefined;
    this.db.run(
      `UPDATE projects SET name = ?, description = ?, client = ?, updated_at = ? WHERE id = ?`,
      patch.name ?? current.name,
      patch.description ?? current.description,
      patch.client ?? current.client,
      nowIso(),
      id,
    );
    return this.get(id);
  }

  delete(id: string): { ok: boolean; reason?: string } {
    const tasks = this.db.get<{ c: number }>(`SELECT COUNT(*) AS c FROM tasks WHERE project_id = ?`, id);
    if (Number(tasks?.c ?? 0) > 0) {
      return { ok: false, reason: 'Project still has tasks. Delete its tasks first before deleting the project.' };
    }
    this.db.run(`DELETE FROM projects WHERE id = ?`, id);
    return { ok: true };
  }

  listScopes(projectId: string): ScopeEntry[] {
    const rows = this.db.all<ScopeRow>(`SELECT * FROM scopes WHERE project_id = ? ORDER BY created_at ASC`, projectId);
    return rows.map((r) => ({
      id: r.id,
      type: r.type as ScopeType,
      value: r.value,
      allowSubdomains: Boolean(r.allow_subdomains),
      ports: r.ports,
      notes: r.notes,
    }));
  }

  addScope(projectId: string, input: ScopeEntry): ScopeEntry {
    const id = newId('scp');
    this.db.run(
      `INSERT INTO scopes(id, project_id, type, value, allow_subdomains, ports, notes, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
      id,
      projectId,
      input.type,
      input.value,
      input.allowSubdomains ? 1 : 0,
      input.ports ?? '',
      input.notes ?? '',
      nowIso(),
    );
    this.db.run(`UPDATE projects SET updated_at = ? WHERE id = ?`, nowIso(), projectId);
    return { ...input, id };
  }

  removeScope(projectId: string, scopeId: string): boolean {
    const r = this.db.run(`DELETE FROM scopes WHERE id = ? AND project_id = ?`, scopeId, projectId);
    return r.changes > 0;
  }
}

export function normalizeScopeEntry(input: ScopeInput): ScopeEntry {
  const rawType = String(input.type ?? 'domain').toLowerCase();
  if (!SCOPE_TYPES.includes(rawType as ScopeType)) throw new Error(`Unsupported scope type: ${rawType}`);
  let value = String(input.value ?? '').trim();
  if (!value) throw new Error('Scope value is required');
  // Remove trailing slash from domain values; strip scheme only for domain type.
  if (rawType === 'domain') {
    value = value.toLowerCase().replace(/^https?:\/\//, '').replace(/\/.*$/, '').replace(/^\*\./, '').replace(/\.$/, '');
    if (!/^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)*$/.test(value)) throw new Error(`Invalid domain scope: ${value}`);
  } else if (rawType === 'url') {
    let u: URL;
    try {
      u = new URL(value);
    } catch {
      throw new Error(`Invalid URL scope: ${value}`);
    }
    if (!['http:', 'https:'].includes(u.protocol)) throw new Error('Only http:// and https:// URL scopes are supported');
    if (u.username || u.password) throw new Error('Scope URLs must not include credentials');
    u.hash = '';
    value = u.toString();
  } else if (rawType === 'ip') {
    value = value.replace(/^\[|\]$/g, '').trim();
    if (!isIp(value)) throw new Error(`Invalid IP scope: ${value}`);
  } else if (rawType === 'cidr') {
    if (!isCidr(value)) throw new Error(`Invalid CIDR scope: ${value}`);
  }
  const ports = String(input.ports ?? '')
    .trim()
    .split(/[,\s]+/)
    .filter(Boolean);
  for (const p of ports) {
    const n = Number(p);
    if (!Number.isInteger(n) || n < 1 || n > 65535) throw new Error(`Invalid port in scope: ${p}`);
  }
  const sortedPorts = [...new Set(ports.map((p) => String(Number(p))))].sort((a, b) => Number(a) - Number(b)).join(',');
  return {
    type: rawType as ScopeType,
    value,
    allowSubdomains: Boolean(input.allowSubdomains ?? input.allow_subdomains),
    ports: sortedPorts,
    notes: String(input.notes ?? ''),
  };
}

export function isIp(value: string): boolean {
  if (value.includes(':')) {
    // Basic IPv6 validation: only hex digits, colons and optional embedded IPv4.
    return /^[0-9a-fA-F:]+$/.test(value) && value.split('::').length <= 2 && value.split(':').length >= 3;
  }
  const parts = value.split('.');
  return parts.length === 4 && parts.every((p) => /^\d{1,3}$/.test(p) && Number(p) <= 255);
}

export function isCidr(value: string): boolean {
  const idx = value.lastIndexOf('/');
  if (idx <= 0) return false;
  const ip = value.slice(0, idx);
  const prefixStr = value.slice(idx + 1);
  if (!/^\d{1,3}$/.test(prefixStr)) return false;
  const prefix = Number(prefixStr);
  if (!isIp(ip)) return false;
  return ip.includes(':') ? prefix >= 0 && prefix <= 128 : prefix >= 0 && prefix <= 32;
}
