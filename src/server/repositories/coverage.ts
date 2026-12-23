import { Database } from '../db.js';
import { newId, nowIso } from '../crypto.js';
import { safeParse } from './settings.js';
import type { CoverageEntry, CoverageParameter, CoverageParameterGap, CoverageStatus, CoverageSummary } from '../../shared/types.js';

interface CoverageRow {
  id: string;
  task_id: string;
  run_id: string | null;
  endpoint: string;
  method: string;
  vuln_class: string;
  identity: string;
  identity_fp: string | null;
  asset: string;
  parameter: string;
  location: string | null;
  auth_state: string;
  role: string;
  methodology: string;
  verification_state: string;
  status: CoverageStatus;
  result: string;
  notes: string;
  waiver_reason: string | null;
  source: string | null;
  evidence_traffic_ids_json: string;
  evidence_artifact_ids_json: string | null;
  created_at: string;
  updated_at: string;
}

interface ParameterRow {
  id: string;
  task_id: string;
  endpoint: string;
  method: string;
  parameter: string;
  location: string;
  source: string;
  required: number;
  notes: string;
  metadata_json: string;
  created_at: string;
  updated_at: string;
}

export const DEFAULT_COVERAGE_CLASSES = ['authn', 'authz', 'injection', 'xss', 'ssrf', 'business_logic'];
export const CLOSED_COVERAGE_STATUSES: CoverageStatus[] = ['tested', 'negative', 'candidate', 'verified', 'falsified'];
export const CLOSED_NEEDS_EVIDENCE_STATUSES: CoverageStatus[] = ['candidate', 'verified', 'falsified'];

export function normalizeCoverageLocation(raw: unknown): string {
  const v = String(raw ?? '').trim().toLowerCase();
  if (!v) return '';
  const map: Record<string, string> = {
    query: 'query', querystring: 'query', 'query-string': 'query',
    path: 'path', route: 'path', template: 'path', pathparam: 'path', 'path-param': 'path',
    body: 'json', json: 'json', 'json-body': 'json', payload: 'json', requestbody: 'json', 'request-body': 'json',
    form: 'form', formdata: 'form', 'form-data': 'form', multipart: 'form', urlencoded: 'form', 'form-urlencoded': 'form', 'x-www-form-urlencoded': 'form',
    header: 'header', headers: 'header',
    cookie: 'cookie', cookies: 'cookie',
    graphql: 'graphql', gql: 'graphql',
    url: 'url', uri: 'url', fullurl: 'url', 'full-url': 'url',
    host: 'host', hostname: 'host',
    fragment: 'fragment', hash: 'fragment',
    unspecified: '',
  };
  return map[v] ?? v.replace(/[^a-z0-9_-]/g, '').slice(0, 30);
}

export function normalizeCoverageMethod(raw: unknown): string {
  const m = String(raw ?? 'GET').trim().toUpperCase();
  return m || 'GET';
}

/** Coarse class family used for parameter-cell closure matching. */
export function coverageClassFamily(raw: string): string {
  const c = String(raw ?? '').trim().toLowerCase().replace(/[^a-z0-9_]/g, '_');
  if (!c) return '';
  if (['idor', 'bola', 'bfla', 'authz', 'access_control', 'authorization', 'privilege_escalation', 'tenant_isolation', 'tenant', 'graphql_authz'].includes(c)) return 'authz';
  if (['sqli', 'sql', 'nosqli', 'nosql', 'ssti', 'command_injection', 'xxe', 'xxe_scan', 'request_smuggling', 'smuggling_probe', 'insecure_deserialization', 'deserialization_probe', 'path_traversal', 'lfi', 'hpp', 'prototype_pollution', 'injection', 'api'].includes(c)) return 'injection';
  if (['business_logic', 'logic', 'race', 'race_condition', 'race_conditions', 'mass_assignment', 'workflow'].includes(c)) return 'business_logic';
  if (['auth', 'authn', 'authentication', 'session', 'jwt', 'oauth', 'login', 'password'].includes(c)) return 'authn';
  if (['ssrf', 'ssrf_probe'].includes(c)) return 'ssrf';
  if (['xss', 'xss_scan', 'dom_xss', 'dom_xss_scan'].includes(c)) return 'xss';
  if (['cache_poisoning', 'cache_deception', 'host_header'].includes(c)) return 'cache';
  if (['file_upload', 'file_download', 'path_traversal', 'lfi', 'xxe'].includes(c)) return 'file';
  if (c.startsWith('mcp_') || c === 'agentic_trust_boundary') return 'agentic';
  return c;
}

/** Semantic inference of relevant vulnerability classes for a specific parameter/location. */
export function inferCoverageClasses(parameter: string, location: string, endpoint = '', method = 'GET'): string[] {
  const rawP = String(parameter ?? '').trim();
  if (!rawP) return DEFAULT_COVERAGE_CLASSES.slice();
  const p = rawP.toLowerCase();
  const loc = normalizeCoverageLocation(location);
  const out: string[] = [];
  const add = (...items: string[]) => { for (const x of items) if (!out.includes(x)) out.push(x); };
  if (loc === 'header') {
    if (/^origin$/i.test(p)) add('cors');
    if (/^(?:host|x-forwarded-host|x-forwarded-server|forwarded|x-original-host)$/i.test(p)) add('host_header', 'cache_poisoning');
    if (/^(?:content-type|accept|x-http-method-override)$/i.test(p)) add('api', 'injection');
    if (/^(?:authorization|cookie|x-api-key|api-key|x-csrf-token)$/i.test(p)) add('authn', 'authz');
  }
  if (/(?:redirect|redirect_uri|next|return|returnurl|continue|dest|destination|target|to|callback)/i.test(p)) add('open_redirect', 'ssrf');
  if (/(?:url|uri|webhook|feed|image|avatar|proxy|hostname|domain|endpoint)/i.test(p)) add('ssrf');
  if (/(?:file|filename|filepath|file_path|path|dir|folder|download|upload|document|attachment)/i.test(p)) {
    if (/^(?:POST|PUT|PATCH)$/i.test(String(method ?? 'GET'))) add('file_upload', 'injection');
    else add('file_download', 'injection');
  }
  if (loc === 'header' && /^(?:method|x-http-method-override)$/i.test(p)) add('api');
  if (/(?:token|jwt|session|password|passwd|otp|mfa|api[_-]?key|secret|auth|login|reset|code|remember)/i.test(p)) add('authn', 'authz');
  if (/(?:role|roles|admin|permission|owner|tenant|org|organization|account|user|uid|member|group|invoice|order|record|object|project|workspace|team|id|uuid)/i.test(p)) add('authz');
  if (/(?:price|amount|discount|coupon|quantity|qty|credits?|balance|plan|tier|total|refund|approved|status|limit|quota|trial|invite)/i.test(p)) add('business_logic', 'injection');
  if (/(?:^|_)(?:q|query|search|name|comment|title|description|message|bio|note|text|html|content|sort|filter|where|order|by|page|cursor|offset|format|template|email|username)(?:$|_)/i.test(p) || /^(?:q|query|search|name|comment|title|description|message|bio|note|text|html|content|sort|filter|where|order|by|page|cursor|offset|format|template|email|username)$/i.test(p)) add('xss', 'injection');
  if (!out.length) {
    if (['query', 'form', 'json'].includes(loc)) add('injection', 'xss');
    else if (['path', 'graphql', 'url', 'host', 'cookie'].includes(loc)) add('injection');
    else add(...DEFAULT_COVERAGE_CLASSES.slice(0, 2));
  }
  // State-changing methods benefit from business-logic coverage for business-related inputs.
  if (!/^GET|HEAD|OPTIONS$/i.test(String(method ?? 'GET').toUpperCase()) && /(?:role|price|amount|discount|quantity|status|plan|approved|refund)/i.test(p)) add('business_logic');
  return out.slice(0, 5);
}

export function requiredAuthStatesFor(vulnClass: string, endpoint: string, method = 'GET', parameter = ''): string[] {
  const family = coverageClassFamily(vulnClass);
  const ep = String(endpoint ?? '').toLowerCase();
  const p = String(parameter ?? '').toLowerCase();
  if (family === 'authn') return ['anonymous', 'authenticated'];
  if (family === 'authz') return ['authenticated', 'other_identity'];
  const stateChanging = !/^(?:GET|HEAD|OPTIONS)$/i.test(normalizeCoverageMethod(method));
  const sensitive = /admin|account|user|order|profile|tenant|org|session|token|checkout|payment|cart|coupon|role|billing|invite|refund|transfer|graphql|\/api\//.test(ep) ||
    /(?:role|tenant|owner|account|user|admin|price|amount|discount|credits?|balance)/.test(p);
  if (family === 'business_logic') return sensitive || stateChanging ? ['authenticated'] : ['anonymous'];
  if (stateChanging || sensitive) return ['authenticated'];
  return ['anonymous'];
}

export function coverageGapHandle(gap: { method: string; endpoint: string; parameter?: string; location?: string }): string {
  const base = `coverage:${normalizeCoverageMethod(gap.method)} ${gap.endpoint}`;
  if (!gap.parameter) return base;
  return `${base} ${gap.parameter}@${normalizeCoverageLocation(gap.location) || 'unspecified'}`;
}

function map(r: CoverageRow): CoverageEntry {
  return {
    id: r.id,
    taskId: r.task_id,
    runId: r.run_id,
    endpoint: r.endpoint,
    method: r.method,
    vulnClass: r.vuln_class,
    identity: r.identity,
    identityFp: r.identity_fp ?? '',
    asset: r.asset ?? '',
    parameter: r.parameter ?? '',
    location: normalizeCoverageLocation(r.location ?? ''),
    authState: r.auth_state ?? 'anonymous',
    role: r.role ?? '',
    methodology: r.methodology ?? '',
    verificationState: r.verification_state ?? 'unverified',
    status: r.status,
    result: r.result,
    notes: r.notes,
    waiverReason: r.waiver_reason ?? '',
    source: r.source ?? '',
    evidenceTrafficIds: safeParse<string[]>(r.evidence_traffic_ids_json, []),
    evidenceArtifactIds: safeParse<string[]>(r.evidence_artifact_ids_json ?? '[]', []),
    createdAt: r.created_at,
    updatedAt: r.updated_at,
  };
}

function mapParameter(r: ParameterRow): CoverageParameter {
  const mapped: CoverageParameter = {
    id: r.id,
    taskId: r.task_id,
    endpoint: r.endpoint,
    method: r.method,
    parameter: r.parameter,
    location: normalizeCoverageLocation(r.location),
    source: r.source,
    required: Boolean(r.required),
    notes: r.notes,
    metadata: safeParse<Record<string, unknown>>(r.metadata_json, {}),
    createdAt: r.created_at,
    updatedAt: r.updated_at,
  };
  mapped.inferredClasses = inferCoverageClasses(mapped.parameter, mapped.location, mapped.endpoint, mapped.method);
  return mapped;
}

function observationAuthState(e: Pick<CoverageEntry, 'authState' | 'identity'>): string {
  const raw = String(e.authState ?? '').trim().toLowerCase();
  if (['other_identity', 'second_identity', 'cross_identity', 'secondary_identity'].includes(raw)) return 'other_identity';
  if (raw === 'authenticated' || raw === 'auth') return 'authenticated';
  if (raw === 'anonymous' || raw === 'unauth' || raw === 'unauthenticated' || raw === '') {
    const ident = String(e.identity ?? '').trim().toLowerCase();
    if (ident && !['anonymous', 'default', 'assessment', 'verifier', 'retest', 'chain_analyst', 'impact_escalation', 'specialist'].includes(ident) && !ident.startsWith('specialist:')) return 'authenticated';
    return 'anonymous';
  }
  return raw;
}

function coversRequiredAuthState(required: string, observed: string): boolean {
  if (required === 'authenticated') return observed === 'authenticated' || observed === 'other_identity';
  return required === observed;
}

export function isCoverageEntryClosed(e: Pick<CoverageEntry, 'status' | 'evidenceTrafficIds' | 'evidenceArtifactIds' | 'waiverReason'>): boolean {
  if (!CLOSED_COVERAGE_STATUSES.includes(e.status)) return false;
  const hasEvidence = (e.evidenceTrafficIds?.length ?? 0) > 0 || (e.evidenceArtifactIds?.length ?? 0) > 0;
  if (hasEvidence) return true;
  if (CLOSED_NEEDS_EVIDENCE_STATUSES.includes(e.status)) return false;
  return String(e.waiverReason ?? '').trim().length >= 8;
}

export interface CoverageUpsertInput {
  taskId: string; runId?: string | null; endpoint: string; method?: string; vulnClass?: string; identity?: string; identityFp?: string;
  asset?: string; parameter?: string; location?: string; authState?: string; role?: string; methodology?: string; verificationState?: string;
  status?: CoverageStatus; result?: string; notes?: string; waiverReason?: string; source?: string; evidenceTrafficIds?: string[]; evidenceArtifactIds?: string[];
}

export class CoverageRepo {
  constructor(private readonly db: Database) {}

  private existingRow(input: { taskId: string; endpoint: string; method: string; vulnClass: string; identity: string; identityFp: string; parameter: string; location: string; authState: string; role: string; methodology: string }): CoverageRow | undefined {
    return this.db.get<CoverageRow>(
      `SELECT * FROM test_coverage WHERE task_id = ? AND endpoint = ? AND method = ? AND vuln_class = ? AND identity = ? AND identity_fp = ? AND parameter = ? AND location = ? AND auth_state = ? AND role = ? AND methodology = ?`,
      input.taskId, input.endpoint, input.method, input.vulnClass, input.identity, input.identityFp, input.parameter, input.location, input.authState, input.role, input.methodology,
    );
  }

  upsert(input: CoverageUpsertInput): CoverageEntry {
    const endpoint = String(input.endpoint || '/').trim().slice(0, 500) || '/';
    const method = normalizeCoverageMethod(input.method);
    const vulnClass = String(input.vulnClass || 'general').trim().toLowerCase().slice(0, 60) || 'general';
    const identity = String(input.identity || 'default').slice(0, 120);
    const identityFp = String(input.identityFp || '').slice(0, 120);
    const asset = String(input.asset || '').slice(0, 300);
    const parameter = String(input.parameter || '').trim().slice(0, 160);
    const location = normalizeCoverageLocation(input.location);
    const authState = String(input.authState || 'anonymous').slice(0, 80) || 'anonymous';
    const role = String(input.role || '').slice(0, 80);
    const methodology = String(input.methodology || '').slice(0, 100);
    const verificationState = String(input.verificationState || 'unverified').slice(0, 60);
    const status = (input.status ?? 'tested') as CoverageStatus;
    const evidenceTrafficIds = input.evidenceTrafficIds ?? [];
    const evidenceArtifactIds = input.evidenceArtifactIds ?? [];
    const waiverReason = String(input.waiverReason ?? '').trim().slice(0, 1000);
    const hasEvidence = evidenceTrafficIds.length > 0 || evidenceArtifactIds.length > 0;
    if (CLOSED_COVERAGE_STATUSES.includes(status)) {
      if (CLOSED_NEEDS_EVIDENCE_STATUSES.includes(status) && !hasEvidence) {
        throw new Error(`coverage status "${status}" requires at least one evidence traffic or artifact ID`);
      }
      if (!hasEvidence && waiverReason.length < 8) {
        throw new Error(`closing coverage cell as "${status}" requires evidence traffic/artifact IDs or a justified waiver reason (>= 8 characters)`);
      }
    }
    const source = String(input.source || 'agent').slice(0, 80);
    const found = this.existingRow({ taskId: input.taskId, endpoint, method, vulnClass, identity, identityFp, parameter, location, authState, role, methodology });
    const ts = nowIso();
    if (found) {
      this.db.run(
        `UPDATE test_coverage SET run_id = ?, asset = ?, verification_state = ?, status = ?, result = ?, notes = ?, waiver_reason = ?, source = ?, evidence_traffic_ids_json = ?, evidence_artifact_ids_json = ?, updated_at = ? WHERE id = ?`,
        input.runId ?? found.run_id, asset || found.asset, verificationState !== 'unverified' ? verificationState : found.verification_state,
        status, input.result ?? found.result, input.notes ?? found.notes,
        input.waiverReason !== undefined ? waiverReason : (found.waiver_reason ?? ''),
        input.source ? source : (found.source ?? source),
        JSON.stringify(input.evidenceTrafficIds ?? safeParse<string[]>(found.evidence_traffic_ids_json, [])),
        JSON.stringify(input.evidenceArtifactIds ?? safeParse<string[]>(found.evidence_artifact_ids_json ?? '[]', [])),
        ts, found.id,
      );
      const entry = this.get(found.id)!;
      if (parameter) this.registerParameter({ taskId: input.taskId, endpoint, method, parameter, location, source: input.source ? source : 'coverage' });
      return entry;
    }
    const id = newId('cov');
    this.db.run(
      `INSERT INTO test_coverage(id, task_id, run_id, endpoint, method, vuln_class, identity, identity_fp, asset, parameter, location, auth_state, role, methodology, verification_state, status, result, notes, waiver_reason, source, evidence_traffic_ids_json, evidence_artifact_ids_json, created_at, updated_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      id, input.taskId, input.runId ?? null, endpoint, method, vulnClass, identity, identityFp, asset, parameter, location, authState, role, methodology, verificationState,
      status, input.result ?? 'observed', input.notes ?? '', waiverReason, source, JSON.stringify(evidenceTrafficIds), JSON.stringify(evidenceArtifactIds), ts, ts,
    );
    if (parameter) this.registerParameter({ taskId: input.taskId, endpoint, method, parameter, location, source: input.source ? source : 'coverage' });
    return this.get(id)!;
  }

  registerParameter(input: { taskId: string; endpoint: string; method?: string; parameter: string; location?: string; source?: string; required?: boolean; notes?: string; metadata?: Record<string, unknown> }): CoverageParameter | undefined {
    const parameter = String(input.parameter ?? '').trim().slice(0, 160);
    if (!parameter) return undefined;
    const endpoint = String(input.endpoint ?? '/').trim().slice(0, 500) || '/';
    const method = normalizeCoverageMethod(input.method);
    const location = normalizeCoverageLocation(input.location);
    const source = String(input.source || 'manual').slice(0, 80);
    const found = this.db.get<ParameterRow>(
      `SELECT * FROM endpoint_parameters WHERE task_id = ? AND endpoint = ? AND method = ? AND parameter = ? AND location = ?`,
      input.taskId, endpoint, method, parameter, location,
    );
    const ts = nowIso();
    const required = input.required ? 1 : 0;
    const notes = String(input.notes ?? '').slice(0, 1000);
    const metadata = JSON.stringify(input.metadata ?? {});
    if (found) {
      const mergedMeta = { ...safeParse<Record<string, unknown>>(found.metadata_json, {}), ...(input.metadata ?? {}) };
      this.db.run(
        `UPDATE endpoint_parameters SET source = ?, required = ?, notes = ?, metadata_json = ?, updated_at = ? WHERE id = ?`,
        found.source || source, found.required || required, notes || found.notes, JSON.stringify(mergedMeta), ts, found.id,
      );
      return this.getParameter(found.id);
    }
    const id = newId('prm');
    this.db.run(
      `INSERT INTO endpoint_parameters(id, task_id, endpoint, method, parameter, location, source, required, notes, metadata_json, created_at, updated_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      id, input.taskId, endpoint, method, parameter, location, source, required, notes, metadata, ts, ts,
    );
    return this.getParameter(id);
  }

  ingestParameters(taskId: string, input: { endpoint: string; method?: string; parameters: Array<string | { name: string; location?: string; required?: boolean; notes?: string; metadata?: Record<string, unknown> }>; source?: string }): { registered: number; total: number; parameters: CoverageParameter[] } {
    const out: CoverageParameter[] = [];
    let registered = 0;
    for (const raw of (input.parameters ?? []).slice(0, 1000)) {
      const p = typeof raw === 'string' ? { name: raw } : raw;
      const name = String(p?.name ?? '').trim();
      if (!name) continue;
      const before = this.getParameterByKey(taskId, input.endpoint, input.method ?? 'GET', name, p.location ?? '');
      const param = this.registerParameter({ taskId, endpoint: input.endpoint, method: input.method ?? 'GET', parameter: name, location: p.location, source: input.source ?? 'manual', required: p.required, notes: p.notes, metadata: p.metadata });
      if (param) { if (!before) registered++; out.push(param); }
    }
    return { registered, total: out.length, parameters: out };
  }

  private getParameter(id: string): CoverageParameter | undefined {
    const r = this.db.get<ParameterRow>(`SELECT * FROM endpoint_parameters WHERE id = ?`, id);
    return r ? mapParameter(r) : undefined;
  }

  private getParameterByKey(taskId: string, endpoint: string, method: string, parameter: string, location: string): CoverageParameter | undefined {
    const r = this.db.get<ParameterRow>(`SELECT * FROM endpoint_parameters WHERE task_id = ? AND endpoint = ? AND method = ? AND parameter = ? AND location = ?`, taskId, String(endpoint || '/').trim(), normalizeCoverageMethod(method), String(parameter).trim(), normalizeCoverageLocation(location));
    return r ? mapParameter(r) : undefined;
  }

  get(id: string): CoverageEntry | undefined {
    const r = this.db.get<CoverageRow>(`SELECT * FROM test_coverage WHERE id = ?`, id);
    return r ? map(r) : undefined;
  }

  list(taskId: string, filter: { vulnClass?: string; endpoint?: string; status?: string; identity?: string; asset?: string; parameter?: string; location?: string; authState?: string; methodology?: string; verificationState?: string; source?: string; limit?: number; offset?: number } = {}): CoverageEntry[] {
    const where = ['task_id = ?'];
    const params: (string | number)[] = [taskId];
    if (filter.vulnClass) { where.push('vuln_class = ?'); params.push(filter.vulnClass); }
    if (filter.endpoint) { where.push('endpoint = ?'); params.push(filter.endpoint); }
    if (filter.status) { where.push('status = ?'); params.push(filter.status); }
    if (filter.identity) { where.push('identity = ?'); params.push(filter.identity); }
    if (filter.asset) { where.push('asset = ?'); params.push(filter.asset); }
    if (filter.parameter) { where.push('parameter = ?'); params.push(filter.parameter); }
    if (filter.location) { where.push('location = ?'); params.push(normalizeCoverageLocation(filter.location)); }
    if (filter.authState) { where.push('auth_state = ?'); params.push(filter.authState); }
    if (filter.methodology) { where.push('methodology = ?'); params.push(filter.methodology); }
    if (filter.verificationState) { where.push('verification_state = ?'); params.push(filter.verificationState); }
    if (filter.source) { where.push('source = ?'); params.push(filter.source); }
    const limit = Math.min(Math.max(filter.limit ?? 500, 1), 4000);
    const offset = Math.max(filter.offset ?? 0, 0);
    return this.db.all<CoverageRow>(`SELECT * FROM test_coverage WHERE ${where.join(' AND ')} ORDER BY updated_at DESC, id DESC LIMIT ? OFFSET ?`, ...params, limit, offset).map(map);
  }

  listAll(taskId: string, filter: { status?: string; vulnClass?: string; identity?: string; authState?: string; parameter?: string; location?: string } = {}, opts: { batchSize?: number; maxRows?: number } = {}): { items: CoverageEntry[]; complete: boolean; totalScanned: number } {
    const batchSize = Math.min(Math.max(opts.batchSize ?? 2000, 1), 4000);
    const maxRows = Math.max(1, opts.maxRows ?? 40000);
    const items: CoverageEntry[] = [];
    let offset = 0;
    while (items.length < maxRows) {
      const batch = this.list(taskId, { ...filter, limit: batchSize, offset });
      items.push(...batch.slice(0, maxRows - items.length));
      offset += batch.length;
      if (batch.length < batchSize) return { items, complete: true, totalScanned: items.length };
      if (offset >= maxRows) break;
    }
    return { items, complete: false, totalScanned: items.length };
  }

  listParameters(taskId: string, filter: { endpoint?: string; method?: string; parameter?: string; location?: string; source?: string; limit?: number } = {}): CoverageParameter[] {
    const where = ['task_id = ?'];
    const params: (string | number)[] = [taskId];
    if (filter.endpoint) { where.push('endpoint = ?'); params.push(filter.endpoint); }
    if (filter.method) { where.push('method = ?'); params.push(normalizeCoverageMethod(filter.method)); }
    if (filter.parameter) { where.push('parameter = ?'); params.push(filter.parameter); }
    if (filter.location) { where.push('location = ?'); params.push(normalizeCoverageLocation(filter.location)); }
    if (filter.source) { where.push('source = ?'); params.push(filter.source); }
    return this.db.all<ParameterRow>(`SELECT * FROM endpoint_parameters WHERE ${where.join(' AND ')} ORDER BY endpoint, method, location, parameter LIMIT ?`, ...params, Math.min(Math.max(filter.limit ?? 2000, 1), 5000)).map(mapParameter);
  }

  private parameterGaps(taskId: string, parameters: CoverageParameter[], entries: CoverageEntry[]): CoverageParameterGap[] {
    const closedEntries = entries.filter(isCoverageEntryClosed);
    const out: CoverageParameterGap[] = [];
    for (const p of parameters) {
      const classes = p.inferredClasses?.length ? p.inferredClasses : inferCoverageClasses(p.parameter, p.location, p.endpoint, p.method);
      const matching = closedEntries.filter((e) => e.endpoint === p.endpoint && normalizeCoverageMethod(e.method) === normalizeCoverageMethod(p.method) && String(e.parameter ?? '').toLowerCase() === p.parameter.toLowerCase() && (!p.location || normalizeCoverageLocation(e.location) === p.location));
      const missingClasses: string[] = [];
      const missingAuthStates = new Set<string>();
      const requiredAuthStates = new Set<string>();
      const observedAuthStates = new Set<string>();
      const testedClasses: string[] = [];
      for (const cls of classes) {
        const fam = coverageClassFamily(cls);
        const classEntries = matching.filter((e) => coverageClassFamily(e.vulnClass) === fam);
        const observed = new Set(classEntries.map((e) => observationAuthState(e)));
        observed.forEach((x) => observedAuthStates.add(x));
        const required = requiredAuthStatesFor(cls, p.endpoint, p.method, p.parameter);
        required.forEach((x) => requiredAuthStates.add(x));
        const missingAuth = required.filter((r) => ![...observed].some((o) => coversRequiredAuthState(r, o)));
        if (classEntries.length > 0) testedClasses.push(cls);
        if (!classEntries.length || missingAuth.length > 0) {
          missingClasses.push(cls);
          missingAuth.forEach((x) => missingAuthStates.add(x));
        }
      }
      if (!missingClasses.length && !missingAuthStates.size) continue;
      const ep = p.endpoint.toLowerCase();
      let priority = 2;
      let reason = `parameter "${p.parameter}" (${p.location || 'location unspecified'}) has untested classes/auth states: ${missingClasses.join(', ')}${missingAuthStates.size ? `; missing auth states: ${[...missingAuthStates].join(', ')}` : ''}`;
      if (/\/api\/|graphql|oauth|auth|login|session|token|admin|user|account|order|payment|checkout|tenant|org|invite|role/.test(ep)) { priority = 1; reason = `high-value surface ${reason}`; }
      if (!/^(?:GET|HEAD|OPTIONS)$/i.test(p.method)) { priority = Math.max(1, priority - 1); reason += '; state-changing method requires authenticated coverage'; }
      if (missingAuthStates.has('other_identity')) reason += '; cross-identity control coverage missing';
      out.push({ endpoint: p.endpoint, method: p.method, parameter: p.parameter, location: p.location, missingClasses, missingAuthStates: [...missingAuthStates], requiredAuthStates: [...requiredAuthStates], observedAuthStates: [...observedAuthStates], testedClasses, priority, reason });
    }
    return out.sort((a, b) => a.priority - b.priority || b.missingClasses.length - a.missingClasses.length || a.endpoint.localeCompare(b.endpoint) || a.parameter.localeCompare(b.parameter));
  }

  summary(taskId: string, expectedClasses: string[] = DEFAULT_COVERAGE_CLASSES): CoverageSummary {
    const entries = this.list(taskId, { limit: 4000 });
    const parameters = this.listParameters(taskId, { limit: 5000 });
    const byStatus: Record<string, number> = {};
    const byClass: Record<string, number> = {};
    const byIdentity: Record<string, number> = {};
    const byMethodology: Record<string, number> = {};
    const byLocation: Record<string, number> = {};
    const byAuthState: Record<string, number> = {};
    const bySource: Record<string, number> = {};
    const endpointMap = new Map<string, { endpoint: string; method: string; classes: Set<string>; statuses: Set<string>; closedEntries: CoverageEntry[] }>();
    let closedCells = 0; let waivedCells = 0;
    for (const e of entries) {
      byStatus[e.status] = (byStatus[e.status] ?? 0) + 1;
      byClass[e.vulnClass] = (byClass[e.vulnClass] ?? 0) + 1;
      byIdentity[e.identity] = (byIdentity[e.identity] ?? 0) + 1;
      if (e.methodology) byMethodology[e.methodology] = (byMethodology[e.methodology] ?? 0) + 1;
      if (e.location) byLocation[e.location] = (byLocation[e.location] ?? 0) + 1;
      if (e.authState) byAuthState[e.authState] = (byAuthState[e.authState] ?? 0) + 1;
      if (e.source) bySource[e.source] = (bySource[e.source] ?? 0) + 1;
      const closed = isCoverageEntryClosed(e);
      if (closed) {
        closedCells++;
        if (!e.evidenceTrafficIds.length && !e.evidenceArtifactIds?.length && (e.waiverReason ?? '').trim().length >= 8) waivedCells++;
      }
      const key = `${e.method} ${e.endpoint}`;
      let cur = endpointMap.get(key);
      if (!cur) { cur = { endpoint: e.endpoint, method: e.method, classes: new Set(), statuses: new Set(), closedEntries: [] }; endpointMap.set(key, cur); }
      cur.classes.add(e.vulnClass);
      cur.statuses.add(e.status);
      if (closed) cur.closedEntries.push(e);
    }
    const parameterGaps = this.parameterGaps(taskId, parameters, entries);
    const paramsByEndpoint = new Map<string, CoverageParameter[]>();
    for (const p of parameters) {
      const key = `${p.method} ${p.endpoint}`;
      const arr = paramsByEndpoint.get(key) ?? []; arr.push(p); paramsByEndpoint.set(key, arr);
      if (!endpointMap.has(key)) endpointMap.set(key, { endpoint: p.endpoint, method: p.method, classes: new Set(), statuses: new Set(), closedEntries: [] });
    }
    const gaps: CoverageSummary['gaps'] = [];
    const parameterGapsByEndpoint = new Map<string, CoverageParameterGap[]>();
    for (const g of parameterGaps) {
      const key = `${g.method} ${g.endpoint}`;
      const arr = parameterGapsByEndpoint.get(key) ?? []; arr.push(g); parameterGapsByEndpoint.set(key, arr);
    }
    for (const [key, x] of endpointMap) {
      const gapItems = parameterGapsByEndpoint.get(key) ?? [];
      const paramList = paramsByEndpoint.get(key) ?? [];
      if (paramList.length > 0) {
        if (gapItems.length) {
          const missingClasses = [...new Set(gapItems.flatMap((g) => g.missingClasses))];
          const missingParameters = [...new Set(gapItems.map((g) => g.parameter))];
          gaps.push({ endpoint: x.endpoint, method: x.method, missingClasses, missingParameters, reason: `${gapItems.length} parameter/location cell(s) open across ${missingParameters.length} parameter(s); missing auth states: ${[...new Set(gapItems.flatMap((g) => g.missingAuthStates))].join(', ') || 'none'}` });
        }
      } else {
        const coveredFamilies = new Set(x.closedEntries.map((e) => coverageClassFamily(e.vulnClass)));
        const missing = expectedClasses.filter((c) => !coveredFamilies.has(coverageClassFamily(c)));
        if (missing.length) gaps.push({ endpoint: x.endpoint, method: x.method, missingClasses: missing, reason: 'untested classes on mapped endpoint' });
      }
    }
    const byEndpoint = [...endpointMap.entries()].map(([key, x]) => {
      const paramList = paramsByEndpoint.get(key) ?? [];
      const gapItems = parameterGapsByEndpoint.get(key) ?? [];
      return {
        endpoint: x.endpoint, method: x.method, classes: [...x.classes], statuses: [...x.statuses],
        parameterCount: paramList.length,
        testedParameters: [...new Set(x.closedEntries.map((e) => String(e.parameter ?? '')).filter(Boolean))],
        openCells: gapItems.reduce((sum, g) => sum + g.missingClasses.length * Math.max(1, g.missingAuthStates.length), 0),
      };
    });
    const testedParamKeys = new Set(entries.filter((e) => e.parameter && isCoverageEntryClosed(e)).map((e) => `${e.method} ${e.endpoint} ${String(e.parameter).toLowerCase()}@${normalizeCoverageLocation(e.location)}`));
    const untested = parameters.filter((p) => !testedParamKeys.has(`${p.method} ${p.endpoint} ${p.parameter.toLowerCase()}@${p.location}`));
    const paramsByLoc: Record<string, number> = {};
    for (const p of parameters) { const loc = p.location || 'unspecified'; paramsByLoc[loc] = (paramsByLoc[loc] ?? 0) + 1; }
    const openCells = parameterGaps.reduce((sum, g) => sum + g.missingClasses.length * Math.max(1, g.missingAuthStates.length), 0) +
      gaps.filter((g) => !g.missingParameters?.length).reduce((sum, g) => sum + g.missingClasses.length, 0);
    return {
      total: entries.length, byStatus, byClass, byIdentity, byMethodology, byLocation, byAuthState, bySource,
      parameters: { total: parameters.length, tested: parameters.length - untested.length, untested: untested.map((p) => p.parameter), byLocation: paramsByLoc },
      closedCells, waivedCells, openCells, byEndpoint, gaps, parameterGaps,
    };
  }

  /** Planner-oriented intelligence: prioritize parameter/location/auth-state-aware gaps on high-value surfaces. */
  intelligenceFrontier(taskId: string, expectedClasses: string[] = DEFAULT_COVERAGE_CLASSES): Array<CoverageParameterGap & { testedClasses: string[]; priority: number; reason: string }> {
    const entries = this.list(taskId, { limit: 4000 });
    const parameters = this.listParameters(taskId, { limit: 5000 });
    const out: CoverageParameterGap[] = this.parameterGaps(taskId, parameters, entries);
    const paramEndpoints = new Set(parameters.map((p) => `${p.method} ${p.endpoint}`));
    // Legacy endpoint-level coverage entries without parameter inventory still produce endpoint-level gaps.
    const endpointGroups = new Map<string, { endpoint: string; method: string; closedEntries: CoverageEntry[] }>();
    for (const e of entries) {
      const key = `${normalizeCoverageMethod(e.method)} ${e.endpoint}`;
      let cur = endpointGroups.get(key);
      if (!cur) { cur = { endpoint: e.endpoint, method: normalizeCoverageMethod(e.method), closedEntries: [] }; endpointGroups.set(key, cur); }
      if (isCoverageEntryClosed(e)) cur.closedEntries.push(e);
    }
    for (const [key, x] of endpointGroups) {
      if (paramEndpoints.has(key)) continue;
      const coveredFamilies = new Set(x.closedEntries.map((e) => coverageClassFamily(e.vulnClass)));
      const missing = expectedClasses.filter((c) => !coveredFamilies.has(coverageClassFamily(c)));
      if (!missing.length) continue;
      const ep = x.endpoint.toLowerCase();
      let priority = 2;
      let reason = 'untested classes on mapped endpoint';
      if (/\/api\/|graphql|oauth|auth|login|session|token|admin|user|account|order|payment|checkout|tenant|org|invite|role/.test(ep)) { priority = 1; reason = 'high-value authentication/authorization/API/business surface with coverage gaps'; }
      if (x.method !== 'GET') { priority = Math.max(1, priority - 1); reason += '; state-changing method needs targeted testing'; }
      out.push({ endpoint: x.endpoint, method: x.method, parameter: '', location: '', missingClasses: missing, missingAuthStates: [], requiredAuthStates: [], observedAuthStates: [], testedClasses: [...new Set(x.closedEntries.map((e) => e.vulnClass))], priority, reason });
    }
    return out.sort((a, b) => a.priority - b.priority || b.missingClasses.length - a.missingClasses.length || a.endpoint.localeCompare(b.endpoint) || a.parameter.localeCompare(b.parameter)).slice(0, 120);
  }

  deleteTask(taskId: string): void {
    this.db.run(`DELETE FROM test_coverage WHERE task_id = ?`, taskId);
    this.db.run(`DELETE FROM endpoint_parameters WHERE task_id = ?`, taskId);
  }
}
