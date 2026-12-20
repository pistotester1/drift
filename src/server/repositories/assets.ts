import { Database } from '../db.js';
import { newId, nowIso } from '../crypto.js';
import type { Asset } from '../../shared/types.js';
import { safeParse } from './settings.js';

interface AssetRow {
  id: string;
  project_id: string;
  type: string;
  value: string;
  normalized: string;
  name: string;
  source: string;
  metadata_json: string;
  first_task_id: string | null;
  last_task_id: string | null;
  first_seen: string;
  last_seen: string;
}

function mapRow(r: AssetRow): Asset {
  return {
    id: r.id,
    projectId: r.project_id,
    type: r.type,
    value: r.value,
    normalized: r.normalized,
    name: r.name,
    source: r.source,
    metadata: safeParse<Record<string, unknown>>(r.metadata_json, {}),
    firstTaskId: r.first_task_id,
    lastTaskId: r.last_task_id,
    firstSeen: r.first_seen,
    lastSeen: r.last_seen,
  };
}

function isIp(host: string): boolean {
  return /^\d{1,3}(\.\d{1,3}){3}$/.test(host) || host.includes(':');
}

export class AssetRepo {
  constructor(private readonly db: Database) {}

  upsert(input: { projectId: string; taskId?: string | null; type: string; value: string; normalized?: string; name?: string; source?: string; metadata?: Record<string, unknown> }): Asset {
    const ts = nowIso();
    const value = String(input.value).trim().slice(0, 1000);
    const normalized = (input.normalized ?? value).toLowerCase().slice(0, 1000);
    const existing = this.db.get<AssetRow>(`SELECT * FROM assets WHERE project_id = ? AND type = ? AND normalized = ?`, input.projectId, input.type, normalized);
    if (existing) {
      const merged = { ...safeParse<Record<string, unknown>>(existing.metadata_json, {}), ...(input.metadata ?? {}) };
      this.db.run(
        `UPDATE assets SET value = ?, name = CASE WHEN ? != '' THEN ? ELSE name END, source = CASE WHEN ? != '' THEN ? ELSE source END, metadata_json = ?, last_task_id = COALESCE(?, last_task_id), last_seen = ? WHERE id = ?`,
        value,
        input.name ?? '',
        input.name ?? '',
        input.source ?? '',
        input.source ?? '',
        JSON.stringify(merged).slice(0, 8000),
        input.taskId ?? null,
        ts,
        existing.id,
      );
      return this.get(existing.id)!;
    }
    const id = newId('ast');
    this.db.run(
      `INSERT INTO assets(id, project_id, type, value, normalized, name, source, metadata_json, first_task_id, last_task_id, first_seen, last_seen) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      id,
      input.projectId,
      input.type,
      value,
      normalized,
      (input.name ?? '').slice(0, 240),
      input.source ?? '',
      JSON.stringify(input.metadata ?? {}).slice(0, 8000),
      input.taskId ?? null,
      input.taskId ?? null,
      ts,
      ts,
    );
    return this.get(id)!;
  }

  get(id: string): Asset | undefined {
    const r = this.db.get<AssetRow>(`SELECT * FROM assets WHERE id = ?`, id);
    return r ? mapRow(r) : undefined;
  }

  resolve(idOrPrefix: string): Asset | undefined {
    const exact = this.get(idOrPrefix);
    if (exact) return exact;
    const rows = this.db.all<AssetRow>(`SELECT * FROM assets WHERE id LIKE ? LIMIT 2`, `${idOrPrefix}%`);
    return rows.length === 1 ? mapRow(rows[0]) : undefined;
  }

  list(filter: { projectId?: string; type?: string; search?: string; limit?: number } = {}): Asset[] {
    const where: string[] = [];
    const params: (string | number)[] = [];
    if (filter.projectId) {
      where.push('project_id = ?');
      params.push(filter.projectId);
    }
    if (filter.type) {
      where.push('type = ?');
      params.push(filter.type);
    }
    if (filter.search) {
      where.push('(value LIKE ? OR name LIKE ? OR metadata_json LIKE ?)');
      const q = `%${filter.search}%`;
      params.push(q, q, q);
    }
    return this.db.all<AssetRow>(`SELECT * FROM assets ${where.length ? 'WHERE ' + where.join(' AND ') : ''} ORDER BY last_seen DESC LIMIT ?`, ...params, Math.min(Math.max(filter.limit ?? 300, 1), 2000)).map(mapRow);
  }

  summary(projectId?: string): { total: number; byType: Record<string, number> } {
    const rows = projectId
      ? this.db.all<{ type: string; c: number }>(`SELECT type, COUNT(*) AS c FROM assets WHERE project_id = ? GROUP BY type`, projectId)
      : this.db.all<{ type: string; c: number }>(`SELECT type, COUNT(*) AS c FROM assets GROUP BY type`);
    const byType: Record<string, number> = {};
    let total = 0;
    for (const r of rows) {
      byType[r.type] = Number(r.c);
      total += Number(r.c);
    }
    return { total, byType };
  }

  delete(id: string): boolean {
    return this.db.run(`DELETE FROM assets WHERE id = ?`, id).changes > 0;
  }

  /** Ingest a URL and its host/endpoint/query parameters automatically. */
  ingestUrl(projectId: string, taskId: string | null, rawUrl: string, source = 'http', metadata: Record<string, unknown> = {}): void {
    let u: URL;
    try {
      u = new URL(rawUrl);
    } catch {
      return;
    }
    if (!['http:', 'https:'].includes(u.protocol)) return;
    const host = u.hostname.toLowerCase();
    try {
      this.upsert({ projectId, taskId, type: isIp(host) ? 'ip' : 'domain', value: host, name: host, source });
      const endpoint = `${u.origin}${u.pathname}`;
      this.upsert({ projectId, taskId, type: 'endpoint', value: endpoint, normalized: endpoint.toLowerCase().replace(/\/+$/, '') || endpoint, source, metadata: { ...metadata, host } });
      for (const key of u.searchParams.keys()) {
        const value = `${endpoint}?${key}`;
        this.upsert({ projectId, taskId, type: 'parameter', value, normalized: value.toLowerCase(), source, metadata: { parameter: key, host, endpoint } });
      }
    } catch {
      /* ignore malformed */
    }
  }

  /** Ingest structured recon results into the project's attack-surface graph. */
  ingestRecon(projectId: string, taskId: string | null, action: string, args: Record<string, unknown>, data: Record<string, any>, source: string): void {
    try {
      const at = (type: string, value: string, name = '', metadata: Record<string, unknown> = {}) => value && this.upsert({ projectId, taskId, type, value, name, source, metadata });
      if (action === 'dns') {
        const host = String(data.host ?? args.host ?? '');
        if (host) at(isIp(host) ? 'ip' : 'domain', host, host, { records: data.records });
        const records = data.records ?? {};
        for (const ip of [...(records.A ?? []), ...(records.AAAA ?? [])]) at('ip', String(ip), String(ip), { host });
        for (const cname of records.CNAME ?? []) at('domain', String(cname), String(cname), { cnameOf: host });
      } else if (action === 'tls') {
        const host = String(data.host ?? '');
        if (host) at(isIp(host) ? 'ip' : 'domain', host, host, {});
        at('certificate', `${host}:${data.port ?? 443}`, String(data.subject?.CN ?? host), { issuer: data.issuer, validTo: data.validTo, subjectAltName: data.subjectAltName, protocol: data.protocol });
      } else if (action === 'ports') {
        const host = String(data.host ?? args.host ?? '');
        if (host && host !== '127.0.0.1') at(isIp(host) ? 'ip' : 'domain', host, host, {});
        for (const open of data.open ?? []) at('service', `${host}:${open.port}`, open.service ?? '', { port: open.port, service: open.service, transport: 'tcp' });
      } else if (action === 'subdomains') {
        const root = String(data.domain ?? '');
        if (root) at('domain', root, root, {});
        for (const f of data.found ?? []) {
          at('domain', f.host, f.host, { root });
          for (const ip of f.ips ?? []) at('ip', ip, ip, { host: f.host });
        }
      } else if (action === 'fingerprint') {
        const url = String(data.url ?? args.url ?? '');
        if (url) this.ingestUrl(projectId, taskId, url, source, { title: data.title, status: data.status });
        for (const tech of data.technologies ?? []) at('technology', String(tech), String(tech), { seenAt: url });
        let origin = '';
        try { origin = new URL(url).origin; } catch { /* ignore */ }
        for (const link of data.html?.links ?? []) {
          try {
            const resolved = new URL(String(link), url).toString();
            if (origin && new URL(resolved).origin === origin) this.ingestUrl(projectId, taskId, resolved, source);
          } catch { /* ignore */ }
        }
      } else if (action === 'robots') {
        for (const u of data.discoveredUrls ?? []) this.ingestUrl(projectId, taskId, String(u), source);
      } else if (action === 'sensitive_paths') {
        for (const r of data.results ?? []) {
          if (r.classification === 'exposed' || r.classification === 'protected' || r.classification === 'redirect') {
            at('endpoint', `${data.origin}${r.path}`, r.path, { status: r.status, classification: r.classification, contentType: r.contentType });
          }
        }
      } else if (action === 'crawl') {
        for (const page of data.pages ?? []) {
          if (page.url) this.ingestUrl(projectId, taskId, String(page.url), source, { title: page.title, status: page.status });
          for (const form of page.forms ?? []) {
            for (const input of form.inputs ?? []) {
              if (input.name && page.url) {
                const base = String(page.url).split('?')[0];
                at('parameter', `${base}?${input.name}`, input.name, { method: form.method, source: 'form' });
              }
            }
          }
        }
        for (const ep of data.jsEndpoints ?? []) {
          if (ep.endpoint) {
            try { this.ingestUrl(projectId, taskId, new URL(ep.endpoint, data.url || args.url).toString(), source, { source: 'javascript', methods: ep.methods }); } catch { /* ignore */ }
          }
        }
        for (const script of data.scripts ?? []) {
          try { this.ingestUrl(projectId, taskId, new URL(script, data.url || args.url).toString(), source, { source: 'script' }); } catch { /* ignore */ }
        }
      } else if (action === 'js_analysis') {
        const base = String(data.scriptsScanned?.find((s: any) => s.url)?.url || args.url || '');
        for (const ep of data.endpoints ?? []) {
          try { this.ingestUrl(projectId, taskId, new URL(String(ep.endpoint), base).toString(), source, { source: 'javascript', methods: ep.methods }); } catch { /* ignore */ }
        }
        for (const sm of data.sourceMaps ?? []) { try { this.ingestUrl(projectId, taskId, String(sm), source, { source: 'sourcemap' }); } catch { /* ignore */ } }
      } else if (action === 'graphql') {
        if (data.found && data.endpoint) {
          this.ingestUrl(projectId, taskId, String(data.endpoint), source, { graphql: true, introspectionEnabled: data.introspectionEnabled });
          const base = String(data.endpoint);
          for (const q of [...(data.queries ?? []), ...(data.mutations ?? [])]) {
            for (const a of q.args ?? []) at('parameter', `${base}?${q.name}.${a}`, a, { field: q.name, source: 'graphql' });
          }
        }
      } else if (action === 'openapi') {
        for (const ep of data.endpoints ?? []) {
          const base = String(data.baseUrl || args.url || '');
          let full = ep.path || '/';
          try { full = new URL(String(ep.path || '/'), base).toString(); } catch { /* keep */ }
          for (const method of ep.methods ?? ['GET']) {
            this.ingestUrl(projectId, taskId, full, source, { method, source: 'openapi', summary: ep.summary });
            for (const p of ep.parameters ?? []) {
              at('parameter', `${full.split('?')[0]}?${p}`, String(p), { method, source: 'openapi' });
            }
          }
        }
      } else if (action === 'playbook') {
        // runPlaybook results aggregate actions; ingest key sub-results
        if (data.fingerprint) this.ingestRecon(projectId, taskId, 'fingerprint', args, data.fingerprint, source);
        if (data.robots) this.ingestRecon(projectId, taskId, 'robots', args, data.robots, source);
        if (data.sensitive_paths) this.ingestRecon(projectId, taskId, 'sensitive_paths', args, data.sensitive_paths, source);
      }
    } catch {
      /* asset ingestion must never break a tool call */
    }
  }
}
