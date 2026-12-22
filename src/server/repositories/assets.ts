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

  list(filter: { projectId?: string; type?: string; search?: string; limit?: number; offset?: number } = {}): Asset[] {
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
    const limit = Math.min(Math.max(filter.limit ?? 300, 1), 2000);
    const offset = Math.max(filter.offset ?? 0, 0);
    return this.db.all<AssetRow>(`SELECT * FROM assets ${where.length ? 'WHERE ' + where.join(' AND ') : ''} ORDER BY last_seen DESC, id DESC LIMIT ? OFFSET ?`, ...params, limit, offset).map(mapRow);
  }

  listAll(filter: { projectId?: string; type?: string; search?: string } = {}, opts: { batchSize?: number; maxRows?: number } = {}): { items: Asset[]; complete: boolean; totalScanned: number } {
    const batchSize = Math.min(Math.max(opts.batchSize ?? 1000, 1), 2000);
    const maxRows = Math.max(1, opts.maxRows ?? 50000);
    const items: Asset[] = [];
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
    this.deleteEdgesForAsset(id);
    return this.db.run(`DELETE FROM assets WHERE id = ?`, id).changes > 0;
  }

  /** Ingest a URL and its host/endpoint/query parameters automatically. Returns the upserted assets for graph linking. */
  ingestUrl(projectId: string, taskId: string | null, rawUrl: string, source = 'http', metadata: Record<string, unknown> = {}): { host?: Asset; endpoint?: Asset; parameters: Asset[] } {
    const result: { host?: Asset; endpoint?: Asset; parameters: Asset[] } = { parameters: [] };
    let u: URL;
    try {
      u = new URL(rawUrl);
    } catch {
      return result;
    }
    if (!['http:', 'https:'].includes(u.protocol)) return result;
    const host = u.hostname.toLowerCase();
    try {
      result.host = this.upsert({ projectId, taskId, type: isIp(host) ? 'ip' : 'domain', value: host, name: host, source });
      const endpoint = `${u.origin}${u.pathname}`;
      result.endpoint = this.upsert({ projectId, taskId, type: 'endpoint', value: endpoint, normalized: endpoint.toLowerCase().replace(/\/+$/, '') || endpoint, source, metadata: { ...metadata, host } });
      for (const key of u.searchParams.keys()) {
        const value = `${endpoint}?${key}`;
        result.parameters.push(this.upsert({ projectId, taskId, type: 'parameter', value, normalized: value.toLowerCase(), source, metadata: { parameter: key, host, endpoint } }));
      }
    } catch {
      /* ignore malformed */
    }
    return result;
  }

  link(projectId: string, taskId: string | null, fromAssetId: string, toAssetId: string, relation: string, metadata: Record<string, unknown> = {}): void {
    if (!fromAssetId || !toAssetId || fromAssetId === toAssetId) return;
    try {
      this.db.run(
        `INSERT INTO asset_edges(id, project_id, from_asset_id, to_asset_id, relation, task_id, metadata_json, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?) ON CONFLICT(project_id, from_asset_id, to_asset_id, relation) DO UPDATE SET metadata_json = excluded.metadata_json`,
        newId('edg'), projectId, fromAssetId, toAssetId, relation.slice(0, 80), taskId, JSON.stringify(metadata).slice(0, 4000), nowIso(),
      );
    } catch { /* ignore dangling endpoints */ }
  }

  edges(projectId?: string, relation?: string, limit = 500): Array<{ id: string; projectId: string; fromAssetId: string; toAssetId: string; relation: string; fromValue: string; fromType: string; toValue: string; toType: string; taskId: string | null; metadata: Record<string, unknown>; createdAt: string }> {
    const where: string[] = [];
    const params: (string | number)[] = [];
    if (projectId) { where.push('e.project_id = ?'); params.push(projectId); }
    if (relation) { where.push('e.relation = ?'); params.push(relation); }
    const rows = this.db.all<Record<string, unknown>>(
      `SELECT e.*, f.value AS from_value, f.type AS from_type, t.value AS to_value, t.type AS to_type FROM asset_edges e JOIN assets f ON f.id = e.from_asset_id JOIN assets t ON t.id = e.to_asset_id ${where.length ? 'WHERE ' + where.join(' AND ') : ''} ORDER BY e.created_at DESC LIMIT ?`,
      ...params, Math.min(Math.max(limit, 1), 2000),
    );
    return rows.map((r) => ({
      id: String(r.id), projectId: String(r.project_id), fromAssetId: String(r.from_asset_id), toAssetId: String(r.to_asset_id), relation: String(r.relation),
      fromValue: String(r.from_value), fromType: String(r.from_type), toValue: String(r.to_value), toType: String(r.to_type), taskId: r.task_id ? String(r.task_id) : null,
      metadata: safeParse<Record<string, unknown>>(String(r.metadata_json ?? '{}'), {}), createdAt: String(r.created_at),
    }));
  }

  deleteEdgesForAsset(assetId: string): void {
    this.db.run(`DELETE FROM asset_edges WHERE from_asset_id = ? OR to_asset_id = ?`, assetId, assetId);
  }

  /** Ingest structured recon results into the project's attack-surface graph. */
  ingestRecon(projectId: string, taskId: string | null, action: string, args: Record<string, unknown>, data: Record<string, any>, source: string): void {
    try {
      const at = (type: string, value: string, name = '', metadata: Record<string, unknown> = {}) => value ? this.upsert({ projectId, taskId, type, value, name, source, metadata }) : undefined;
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
          at('domain', f.host, f.host, { root, wildcard: Boolean(f.wildcard), cname: f.cname ?? [], takeover: f.takeoverCandidate ?? null });
          for (const ip of f.ips ?? []) at('ip', ip, ip, { host: f.host });
          for (const cn of f.cname ?? []) at('domain', String(cn), String(cn), { cnameOf: f.host });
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
          const pageIngest = page.url ? this.ingestUrl(projectId, taskId, String(page.url), source, { title: page.title, status: page.status }) : { parameters: [] as Asset[] };
          const pageAsset = pageIngest.endpoint;
          for (const form of page.forms ?? []) {
            const formTarget = form.action ? this.ingestUrl(projectId, taskId, String(form.action), source, { form: true, method: form.method }).endpoint : undefined;
            if (pageAsset && formTarget) this.link(projectId, taskId, pageAsset.id, formTarget.id, 'form-submits-to', { method: form.method, hasPassword: form.hasPassword, hasCsrfToken: form.hasCsrfToken });
            for (const input of form.inputs ?? []) {
              if (input.name && page.url) {
                const base = String(page.url).split('?')[0];
                const pa = at('parameter', `${base}?${input.name}`, input.name, { method: form.method, source: 'form' });
                if (pageAsset && pa) this.link(projectId, taskId, pageAsset.id, pa.id, 'accepts-parameter', { source: 'form' });
              }
            }
          }
          for (const linkHref of page.links ?? []) {
            const target = this.ingestUrl(projectId, taskId, String(linkHref), source, { link: true }).endpoint;
            if (pageAsset && target) this.link(projectId, taskId, pageAsset.id, target.id, 'links-to', {});
          }
          for (const script of page.scripts ?? []) {
            const target = this.ingestUrl(projectId, taskId, new URL(String(script), String(page.url || args.url)).toString(), source, { script: true }).endpoint;
            if (pageAsset && target) this.link(projectId, taskId, pageAsset.id, target.id, 'loads-script', {});
          }
        }
        for (const ep of data.endpoints ?? []) {
          if (ep.endpoint) {
            try { this.ingestUrl(projectId, taskId, new URL(ep.endpoint, data.url || args.url).toString(), source, { source: ep.source ?? 'crawl', methods: ep.methods }); } catch { /* ignore */ }
          }
        }
        for (const param of data.parameters ?? []) {
          if (param.name) {
            const base = String(data.url || args.url || '');
            at('parameter', `${base.split('?')[0]}?${param.name}`, param.name, { source: param.source, kind: param.kind });
          }
        }
        for (const sm of data.sourceMaps ?? []) { try { this.ingestUrl(projectId, taskId, String(sm), source, { source: 'sourcemap' }); } catch { /* ignore */ } }
        for (const script of data.scripts ?? []) {
          try { this.ingestUrl(projectId, taskId, new URL(script, data.url || args.url).toString(), source, { source: 'script' }); } catch { /* ignore */ }
        }
      } else if (action === 'js_analysis') {
        const base = String(data.scriptsScanned?.find((s: any) => s.url)?.url || args.url || '');
        const scriptIngest = base ? this.ingestUrl(projectId, taskId, base, source, { source: 'javascript' }) : undefined;
        for (const ep of data.endpoints ?? []) {
          try {
            const target = this.ingestUrl(projectId, taskId, new URL(String(ep.endpoint), base).toString(), source, { source: 'javascript', methods: ep.methods });
            if (scriptIngest?.endpoint && target.endpoint) this.link(projectId, taskId, scriptIngest.endpoint.id, target.endpoint.id, 'references-endpoint', { kind: ep.kind, methods: ep.methods });
          } catch { /* ignore */ }
        }
        for (const sm of data.sourceMaps ?? []) { try { this.ingestUrl(projectId, taskId, String(sm), source, { source: 'sourcemap' }); } catch { /* ignore */ } }
        for (const sma of data.sourceMapAnalysis ?? []) {
          for (const ep of sma.endpoints ?? []) { try { this.ingestUrl(projectId, taskId, new URL(String(ep.endpoint), sma.url || args.url).toString(), source, { source: 'sourcemap-js', methods: ep.methods }); } catch { /* ignore */ } }
          for (const tech of [sma.valid ? 'JavaScript source map' : null].filter(Boolean)) at('technology', String(tech), String(tech), { url: sma.url });
        }
      } else if (action === 'parameters') {
        const base = String(data.url || args.url || '');
        for (const p of data.parameters ?? []) if (p.name) at('parameter', `${base.split('?')[0]}?${p.name}`, p.name, { source: p.source, kind: p.kind, endpoint: p.endpoint });
      } else if (action === 'auth_surface') {
        if (data.url) this.ingestUrl(projectId, taskId, String(data.url), source, { authSurface: true });
        for (const f of [...(data.loginForms ?? []), ...(data.passwordForms ?? [])]) if (f.action) this.ingestUrl(projectId, taskId, String(f.action), source, { authForm: true, method: f.method, csrf: f.hasCsrfToken });
        for (const c of data.candidateAuthEndpoints ?? []) if (c.authHint) { try { this.ingestUrl(projectId, taskId, String(c.url), source, { authEndpoint: true, status: c.status, authHint: c.authHint }); } catch { /* ignore */ } }
        for (const m of data.authMechanisms ?? []) at('technology', `auth:${m}`, String(m), { seenAt: data.url });
        for (const p of data.oauthProviders ?? []) at('technology', `oauth:${p}`, `OAuth ${p}`, { seenAt: data.url });
      } else if (action === 'api_inventory') {
        const baseAsset = data.url ? this.ingestUrl(projectId, taskId, String(data.url), source, { apiRoot: true }) : undefined;
        for (const ep of data.endpoints ?? []) {
          const full = (() => { try { return new URL(String(ep.endpoint), data.url || args.url || '').toString(); } catch { return String(ep.endpoint); } })();
          const epIngest = this.ingestUrl(projectId, taskId, full, source, { method: (ep.methods ?? ['GET'])[0], source: 'api_inventory', kind: ep.kind, authHints: ep.authHints });
          if (baseAsset?.endpoint && epIngest.endpoint) this.link(projectId, taskId, baseAsset.endpoint.id, epIngest.endpoint.id, 'exposes-endpoint', { methods: ep.methods, kind: ep.kind });
          for (const method of (ep.methods?.length ? ep.methods : ['GET'])) this.ingestUrl(projectId, taskId, full, source, { method, source: 'api_inventory', kind: ep.kind, authHints: ep.authHints });
          for (const p of ep.parameters ?? []) {
            const pa = at('parameter', `${full.split('?')[0]}?${p}`, String(p), { method: (ep.methods ?? ['GET'])[0], source: 'api_inventory', endpoint: ep.endpoint });
            if (epIngest.endpoint && pa) this.link(projectId, taskId, epIngest.endpoint.id, pa.id, 'accepts-parameter', { source: 'api_inventory' });
          }
        }
        for (const rel of data.relationships ?? []) {
          try {
            const from = this.ingestUrl(projectId, taskId, new URL(String(rel.from), data.url || args.url || '').toString(), source, { relationshipSource: true }).endpoint;
            const to = data.url && rel.type === 'loads-script'
              ? this.ingestUrl(projectId, taskId, new URL(String(rel.to), data.url).toString(), source, { script: true }).endpoint
              : this.ingestUrl(projectId, taskId, new URL(String(rel.to), data.url || args.url || '').toString(), source, { relationshipTarget: true }).endpoint;
            if (from && to) this.link(projectId, taskId, from.id, to.id, String(rel.type ?? 'related-to'), typeof rel.metadata === 'object' && rel.metadata ? rel.metadata as Record<string, unknown> : {});
          } catch { /* ignore malformed relationship */ }
        }
        for (const tech of data.technologies ?? []) at('technology', String(tech), String(tech), { seenAt: data.url });
        if (data.openapi?.specUrl) this.ingestRecon(projectId, taskId, 'openapi', args, { endpoints: data.openapi.endpoints ?? [] }, source);
      } else if (action === 'graphql') {
        if (data.found && data.endpoint) {
          this.ingestUrl(projectId, taskId, String(data.endpoint), source, { graphql: true, introspectionEnabled: data.introspectionEnabled });
          const base = String(data.endpoint);
          for (const q of [...(data.queries ?? []), ...(data.mutations ?? [])]) {
            for (const a of q.args ?? []) {
              const argName = typeof a === 'string' ? a : String(a?.name ?? '');
              if (argName) at('parameter', `${base}?${q.name}.${argName}`, argName, { field: q.name, source: 'graphql' });
            }
          }
          for (const m of data.sensitiveMutations ?? []) at('technology', `graphql-mutation:${m.name}`, m.name, { tags: m.args, sensitive: true });
          for (const lead of data.parameterLeads ?? []) at('parameter', `${base}?graphql:${String(lead)}`, String(lead), { source: 'graphql' });
        }
      } else if (action === 'openapi') {
        for (const op of data.operations ?? []) {
          const base = String(data.baseUrl || args.url || '');
          let full = String(op.path || '/');
          try { full = new URL(full, base.endsWith('/') ? base : `${base}/`).toString(); } catch { /* keep */ }
          this.ingestUrl(projectId, taskId, full, source, { method: op.method, source: 'openapi', operationId: op.operationId, summary: op.summary, tags: op.tags, requestBodyFields: op.requestBodyFields });
          for (const prm of [...(op.parameters ?? []).map((x: any) => x?.name), ...(op.requestBodyFields ?? [])].filter(Boolean)) at('parameter', `${full.split('?')[0]}?${prm}`, String(prm), { method: op.method, source: 'openapi', location: (op.parameters ?? []).find((x: any) => x?.name === prm)?.in });
        }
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
        for (const scheme of data.securitySchemes ?? []) at('technology', `auth-scheme:${scheme.name}`, `${scheme.name} (${scheme.type ?? 'auth'}${scheme.scheme ? ':' + scheme.scheme : ''})`, { scheme: scheme.scheme, source: 'openapi' });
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
