import http from 'node:http';
import crypto from 'node:crypto';
import { URL } from 'node:url';
import { executeHttpTool, type HttpToolContext, type HttpToolParams, type HttpToolResult } from '../tools/http.js';
import { parseHtmlDocument } from '../tools/recon-intel.js';
import { redactUrl, sha256 } from '../crypto.js';
import { classifyXssContext, extractDangerousXssPayloads } from '../services/evidence-analysis.js';

export interface TestObservation {
  status: 'candidate' | 'negative' | 'inconclusive' | 'blocked';
  vulnClass: string;
  endpoint: string;
  method: string;
  parameter?: string;
  identity?: string;
  confidence: 'high' | 'medium' | 'low';
  summary: string;
  details: Record<string, unknown>;
  evidenceTrafficIds: string[];
  negativeControl?: Record<string, unknown>;
}

export interface TestActionOutput {
  ok: boolean;
  action: string;
  observations: TestObservation[];
  data: Record<string, unknown>;
  text: string;
  coverage?: Array<{ endpoint: string; method: string; vulnClass: string; identity?: string; status: 'tested' | 'negative' | 'candidate' | 'verified' | 'falsified' | 'blocked' | 'skipped'; result: string; notes?: string; evidenceTrafficIds?: string[] }>;
}

function canary(prefix = 'drift'): string {
  return `${prefix}${crypto.randomBytes(5).toString('hex')}`;
}

function responseSummary(res: HttpToolResult): Record<string, unknown> {
  const body = res.body ?? '';
  const headers = res.headers ?? {};
  let jsonKeys: string[] = [];
  try {
    const parsed = JSON.parse(body);
    if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) jsonKeys = Object.keys(parsed).slice(0, 50);
    if (Array.isArray(parsed)) jsonKeys = ['[array]'];
  } catch { /* not json */ }
  const contentType = String(headers['content-type'] ?? '');
  const title = /html/i.test(contentType) ? (body.match(/<title[^>]*>([\s\S]*?)<\/title>/i)?.[1] ?? '').replace(/\s+/g, ' ').trim().slice(0, 160) : '';
  return {
    status: res.status ?? null,
    contentType,
    title,
    bytes: res.body_bytes ?? body.length,
    wireBytes: res.wire_bytes ?? body.length,
    bodyHash: sha256(body),
    normalizedBodyHash: sha256(body.replace(/\s+/g, ' ').trim()),
    jsonKeys,
    location: headers.location ?? null,
    cache: { cacheControl: headers['cache-control'] ?? null, age: headers.age ?? null, xCache: headers['x-cache'] ?? null, cfCacheStatus: headers['cf-cache-status'] ?? null },
    headersSelected: { server: headers.server ?? null, poweredBy: headers['x-powered-by'] ?? null, acao: headers['access-control-allow-origin'] ?? null, acac: headers['access-control-allow-credentials'] ?? null, csp: headers['content-security-policy'] ?? null, xFrameOptions: headers['x-frame-options'] ?? null },
    trafficId: res.traffic_id ?? null,
    error: res.error ?? null,
  };
}

/** Extract configurable value from response body: "json:path.to.field", "header:name", "regex:pattern", "status". */
function extractValue(res: HttpToolResult, spec: string): unknown {
  const body = res.body ?? '';
  if (spec === 'status') return res.status ?? null;
  if (spec.startsWith('header:')) return res.headers?.[spec.slice(7).toLowerCase()] ?? null;
  if (spec.startsWith('regex:')) {
    const m = body.match(new RegExp(spec.slice(6)));
    return m ? (m[1] ?? m[0]) : null;
  }
  if (spec.startsWith('json:')) {
    try {
      let cur: any = JSON.parse(body);
      for (const part of spec.slice(5).split('.')) {
        const m = part.match(/^([^\[\]]+)\[(\d+)\]$/);
        if (m) cur = cur?.[m[1]!]?.[Number(m[2])];
        else cur = cur?.[part];
      }
      return cur === undefined ? null : cur;
    } catch { return null; }
  }
  return null;
}

function interpolate(input: unknown, vars: Record<string, unknown>): unknown {
  if (typeof input === 'string') {
    return input.replace(/\{\{\s*([a-zA-Z0-9_.:-]+)\s*\}\}/g, (_m, k: string) => {
      const v = vars[k];
      return v === undefined || v === null ? '' : String(v);
    });
  }
  if (Array.isArray(input)) return input.map((x) => interpolate(x, vars));
  if (input && typeof input === 'object') {
    const out: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(input)) out[k] = interpolate(v, vars);
    return out;
  }
  return input;
}

function mutateRequest(base: HttpToolParams, param: string, location: string, value: string): HttpToolParams {
  const out: HttpToolParams = { ...base, headers: { ...(base.headers ?? {}) }, body: base.body ?? undefined };
  const loc = location.toLowerCase();
  if (loc === 'query') {
    const u = new URL(base.url);
    u.searchParams.set(param, value);
    out.url = u.toString();
  } else if (loc === 'path') {
    out.url = base.url.replace(`{${param}}`, encodeURIComponent(value));
  } else if (loc === 'header') {
    out.headers = { ...(out.headers ?? {}), [param]: value };
  } else if (loc === 'json') {
    let obj: Record<string, unknown> = {};
    try { obj = base.body ? JSON.parse(base.body) as Record<string, unknown> : {}; } catch { obj = {}; }
    obj[param] = value;
    out.body = JSON.stringify(obj);
    out.headers = { ...(out.headers ?? {}), 'content-type': 'application/json' };
  } else {
    // form body
    out.body = `${param}=${encodeURIComponent(value)}`;
    out.headers = { ...(out.headers ?? {}), 'content-type': 'application/x-www-form-urlencoded' };
  }
  return out;
}

function pathOf(url: string): string {
  try { return new URL(url).pathname; } catch { return url; }
}

async function send(ctx: HttpToolContext, params: HttpToolParams): Promise<HttpToolResult> {
  return executeHttpTool(params, ctx);
}

function rawEvidence(res: HttpToolResult): string[] {
  return res.traffic_ids?.length ? res.traffic_ids : res.traffic_id ? [res.traffic_id] : [];
}

const SQL_ERROR_RE = /(?:SQL syntax|mysql_fetch|mysqli?|ORA-\d{4,}|PostgreSQL|PG::|SQLite\/JDBC|sqlite3\.OperationalError|SQLITE_ERROR|unclosed quotation mark|quoted string not properly terminated|You have an error in your SQL syntax|syntax error at or near|SequelizeDatabaseError|PrismaClientKnownRequestError|ODBC SQL Server Driver)/i;

const XSS_CANARY_PAYLOADS = (c: string) => [
  `<svg/onload=window.__driftXss_${c}=1>`,
  `"><img src=x onerror="window.__driftXss_${c}=1">`,
  `'><script>window.__driftXss_${c}=1</script>`,
  `javascript:window.__driftXss_${c}=1`,
];

async function xssScan(url: string, args: Record<string, unknown>, ctx: HttpToolContext): Promise<TestActionOutput> {
  const method = String(args.method ?? 'GET').toUpperCase();
  const param = String(args.parameter ?? '').trim();
  const locations = param ? [String(args.location ?? 'query')] : (Array.isArray(args.parameters) ? [] : ['query']);
  const params = param ? [{ name: param, location: locations[0]! }] : Array.isArray(args.parameters) ? (args.parameters as Array<Record<string, string>>).map((p) => ({ name: String(p.name), location: String(p.location ?? 'query') })) : [];
  if (!params.length) {
    const baseRes = await send(ctx, { method: 'GET', url });
    const parsed = parseHtmlDocument(baseRes.body ?? '', baseRes.final_url ?? url);
    for (const p of parsed.parameters.slice(0, 30)) params.push({ name: p.name, location: p.kind === 'form' ? 'body' : 'query' });
    if (!params.length) params.push({ name: 'q', location: 'query' });
  }
  const baseURL = new URL(url);
  if (!param) for (const p of params) if (p.location === 'query') baseURL.searchParams.set(p.name, 'driftBaseline');
  const baseReq: HttpToolParams = { method, url: baseURL.toString(), body: args.body as string | undefined, headers: args.headers as Record<string, string> | undefined, session: args.session as string | undefined, follow_redirects: false };
  const observations: TestObservation[] = [];
  const coverage: NonNullable<TestActionOutput['coverage']> = [];
  for (const p of params.slice(0, 12)) {
    const baselineValue = `driftBase${canary('b')}`;
    const baselineReq = mutateRequest(baseReq, p.name, p.location, baselineValue);
    const baseline = await send(ctx, baselineReq);
    const baselineText = baseline.body ?? '';
    const safePayloads = XSS_CANARY_PAYLOADS(canary('x'));
    let candidate: TestObservation | null = null;
    let reflectedEncoded: string | null = null;
    let inertReason: string | null = null;
    for (const payload of safePayloads) {
      const attackReq = mutateRequest(baseReq, p.name, p.location, payload);
      const res = await send(ctx, attackReq);
      const body = res.body ?? '';
      const ctype = String(res.headers?.['content-type'] ?? '').toLowerCase();
      const csp = String(res.headers?.['content-security-policy'] ?? '');
      const marker = payload.match(/__driftXss_[a-z0-9]+/)?.[0] ?? '';
      const markerInBody = Boolean(marker && body.includes(marker));
      const idx = markerInBody ? body.indexOf(marker) : -1;
      const around = idx >= 0 ? body.slice(Math.max(0, idx - 180), idx + marker.length + 80) : '';
      const payloadIsMarkup = /<[a-z!]|on\w+\s*=/i.test(payload);
      const rawDangerous = Boolean(marker && markerInBody && payloadIsMarkup && body.includes(payload));
      if (rawDangerous) {
        if (ctype && !ctype.includes('text/html') && !ctype.includes('application/xhtml+xml')) { inertReason = `reflected raw markup in non-HTML content-type ${ctype}`; continue; }
        const exact = extractDangerousXssPayloads(payload).find((x) => body.includes(x)) ?? payload;
        const pidx = body.indexOf(exact);
        const ctx = classifyXssContext(body, pidx, exact);
        if (!ctx.active) { inertReason = `reflected payload is inert (${ctx.context}: ${ctx.reason})`; continue; }
        const cspDirective = csp.match(/(?:script-src|default-src)[^;]*/i)?.[0]?.toLowerCase() ?? '';
        if (cspDirective && !cspDirective.includes("'unsafe-inline'") && !cspDirective.includes("'unsafe-eval'")) { inertReason = `raw markup reflected but CSP blocks inline script execution (${cspDirective.slice(0, 90)})`; continue; }
        candidate = {
          status: 'candidate', vulnClass: 'xss', endpoint: baseURL.origin + baseURL.pathname, method, parameter: p.name,
          confidence: ctx.context === 'script-tag' || ctx.context === 'html-event-handler' ? 'high' : 'medium',
          summary: `Unencoded HTML/JS payload reflected in active ${ctx.context} context for parameter "${p.name}".`,
          details: { context: ctx.context, contextReason: ctx.reason, payloadSent: payload, marker, reflectedSnippet: around.slice(0, 500), baselineStatus: baseline.status, attackStatus: res.status, baselineBytes: baseline.body_bytes, attackBytes: res.body_bytes, csp: csp || null },
          evidenceTrafficIds: [...rawEvidence(baseline), ...rawEvidence(res)],
          negativeControl: { baselineStatus: baseline.status, baselineBytes: baseline.body_bytes, markerPresentWithBaseline: baselineText.includes(marker), encodedComparison: body.includes('&lt;svg') || body.includes('&lt;img') },
        };
        break;
      }
      if (markerInBody) reflectedEncoded = body.includes('&lt;') || body.includes('&#') ? 'html-encoded' : 'reflected-without-script-execution';
    }
    if (!candidate) {
      observations.push({
        status: 'negative', vulnClass: 'xss', endpoint: baseURL.origin + baseURL.pathname, method, parameter: p.name, confidence: 'medium',
        summary: inertReason ? `Parameter "${p.name}": ${inertReason}; not executable XSS.` : reflectedEncoded ? `Parameter "${p.name}" reflects marker (${reflectedEncoded}) but executable HTML/event payload was not observed raw.` : `No reflection of XSS canary payloads for parameter "${p.name}".`,
        details: { testedPayloads: safePayloads.length, reflection: reflectedEncoded, inertReason, baselineStatus: baseline.status },
        evidenceTrafficIds: rawEvidence(baseline), negativeControl: { baselineStatus: baseline.status, baselineBytes: baseline.body_bytes },
      });
    } else observations.push(candidate);
    coverage.push({ endpoint: baseURL.origin + baseURL.pathname, method, vulnClass: 'xss', identity: String(args.session ?? 'default'), status: candidate ? 'candidate' : 'negative', result: candidate ? 'reflected-raw' : 'no-raw-reflection', notes: `parameter=${p.name}`, evidenceTrafficIds: candidate?.evidenceTrafficIds.slice(-1) ?? rawEvidence(baseline) });
  }
  const cands = observations.filter((o) => o.status === 'candidate');
  return { ok: true, action: 'xss_scan', observations, coverage, data: { url, testedParameters: params.length, candidates: cands.length, results: observations.map((o) => ({ parameter: o.parameter, status: o.status, summary: o.summary, evidenceTrafficIds: o.evidenceTrafficIds })) }, text: `XSS scan tested ${params.length} parameter(s) on ${url}: ${cands.length} candidate(s), ${observations.length - cands.length} negative. Use drift_save_finding with the cited traffic IDs after manual/browser confirmation.` };
}

async function injectionScan(action: string, url: string, args: Record<string, unknown>, ctx: HttpToolContext): Promise<TestActionOutput> {
  const method = String(args.method ?? 'GET').toUpperCase();
  const param = String(args.parameter ?? '').trim();
  if (!param) throw new Error('parameter is required');
  const location = String(args.location ?? 'query');
  if (location === 'body' || location === 'json') {
    if (!args.body && method === 'GET') throw new Error(`method POST (or body) is required for ${location} parameter testing`);
  }
  const base: HttpToolParams = { method, url, body: args.body as string | undefined, headers: args.headers as Record<string, string> | undefined, session: args.session as string | undefined, follow_redirects: false };
  const baselines = ['driftBaseline1', 'driftBaseline2'];
  const baselineResults: HttpToolResult[] = [];
  for (const b of baselines) baselineResults.push(await send(ctx, mutateRequest(base, param, location, b)));
  const base0 = baselineResults[0]!;
  const baseText = base0.body ?? '';
  const endpoint = pathOf(base0.final_url ?? url);
  const observations: TestObservation[] = [];
  const coverage: NonNullable<TestActionOutput['coverage']> = [];
  let vulnClass = 'injection';
  let payloads: string[] = [];
  let check: (res: HttpToolResult, payload: string) => { hit: boolean; confidence: 'high' | 'medium' | 'low'; detail: string; extra?: Record<string, unknown> } = () => ({ hit: false, confidence: 'low', detail: '' });
  let summaryPrefix = '';
  const c = canary('inj');
  if (action === 'sqli_scan') {
    vulnClass = 'sqli';
    payloads = [`'`, `"`, `')`, `'||(SELECT '1')||'`, `' UNION SELECT NULL--`];
    check = (res, payload) => {
      const body = res.body ?? '';
      const err = body.match(SQL_ERROR_RE)?.[0];
      if (err && !baseText.includes(err) && baselineResults.every((b) => !(b.body ?? '').includes(err))) return { hit: true, confidence: 'high', detail: `Database error signature "${err}" appeared only after SQLi payload (absent from all baselines).`, extra: { errorSignature: err } };
      return { hit: false, confidence: 'low', detail: '' };
    };
    summaryPrefix = 'SQL injection';
  } else if (action === 'ssti_scan') {
    vulnClass = 'ssti';
    const a = 123 + Math.floor(Math.random() * 700);
    const b = 43 + Math.floor(Math.random() * 60);
    const product = a * b;
    payloads = ['{{' + a + '*' + b + '}}', '${' + a + '*' + b + '}', '<%= ' + a + '*' + b + ' %>', '#{' + a + '*' + b + '}', '${' + '{' + a + '*' + b + '}}', '{{=' + a + '*' + b + '}}'];
    check = (res, payload) => {
      const body = res.body ?? '';
      if (body.includes(String(product)) && !body.includes(payload) && !baseText.includes(String(product))) {
        return { hit: true, confidence: 'high', detail: `Template arithmetic payload evaluated: response contains ${product} (${a}*${b}) and not the literal payload.`, extra: { expected: product, payload } };
      }
      return { hit: false, confidence: 'low', detail: '' };
    };
    summaryPrefix = 'Server-side template injection';
  } else if (action === 'command_injection') {
    vulnClass = 'command_injection';
    const marker = canary('cmd');
    // Quote-split marker: the shell concatenates adjacent quoted strings into the contiguous marker, while a reflected/sanitized
    // copy of the payload still contains the quote characters and therefore does not contain the marker verbatim.
    const splitMarker = `${marker.slice(0, 3)}''${marker.slice(3)}`;
    payloads = [`; echo ${splitMarker}; #`, `| echo ${splitMarker} |`, `$(echo ${splitMarker})`, '`echo ' + splitMarker + '`', `& echo ${splitMarker} &`];
    check = (res, payload) => {
      const body = res.body ?? '';
      // The marker never appears literally in the request (it is quote-split), so its contiguous presence in the response
      // proves shell execution rather than reflection/sanitization of the input.
      if (!payload.includes(marker) && body.includes(marker) && !baseText.includes(marker)) {
        return { hit: true, confidence: 'high', detail: `Harmless command output marker ${marker} appeared in response after shell metacharacter payload; the literal marker was not present in the request (quote-split), proving execution rather than reflection.`, extra: { marker } };
      }
      return { hit: false, confidence: 'low', detail: '' };
    };
    summaryPrefix = 'Command injection';
  } else if (action === 'path_traversal') {
    vulnClass = 'path_traversal';
    payloads = ['../../../../etc/passwd', '....//....//....//....//etc/passwd', '..%2f..%2f..%2f..%2fetc%2fpasswd', '..\\..\\..\\..\\windows\\win.ini', '/etc/passwd'];
    check = (res, payload) => {
      const body = res.body ?? '';
      if (!baseText.includes('root:x:0:0:') && (body.includes('root:x:0:0:') || body.includes('[fonts]') || body.includes('[extensions]'))) {
        return { hit: true, confidence: 'high', detail: `Sensitive local file signature appeared in response for traversal payload "${payload}" (response was not present in baseline).`, extra: { payload, signature: body.includes('root:x:0:0:') ? '/etc/passwd' : 'win.ini' } };
      }
      return { hit: false, confidence: 'low', detail: '' };
    };
    summaryPrefix = 'Path traversal';
  } else if (action === 'nosqli_scan') {
    vulnClass = 'nosqli';
    payloads = ['{"$ne":null}', '{"$gt":""}', "' || '1'=='1", "' || sleep(1000) || '", '[$ne]=1', '{"$regex":".*"}'];
    check = (res, payload) => {
      const body = res.body ?? '';
      const baseStatus = base0.status;
      const statusDiff = res.status !== baseStatus && res.status !== undefined && res.status !== null;
      const json = (() => { try { return JSON.parse(body); } catch { return null; } })();
      const baseJson = (() => { try { return JSON.parse(baseText); } catch { return null; } })();
      const dataChange = json && baseJson && JSON.stringify(json) !== JSON.stringify(baseJson);
      if (statusDiff && res.status === 200 && baseStatus && baseStatus >= 400) return { hit: true, confidence: 'medium', detail: `NoSQL operator payload changed HTTP ${baseStatus} → 200; verify auth bypass/data exposure impact.`, extra: { payload } };
      if (dataChange && payload.includes('$ne') && json && (Array.isArray(json) ? json.length : Object.keys(json).length) > 0 && baseStatus && baseStatus >= 400) return { hit: true, confidence: 'medium', detail: 'NoSQL operator payload returned JSON data where baseline errored.', extra: { payload } };
      return { hit: false, confidence: 'low', detail: '' };
    };
    summaryPrefix = 'NoSQL injection';
  } else throw new Error(`Unsupported injection action: ${action}`);
  for (const payload of payloads) {
    let req = mutateRequest(base, param, location, payload);
    // For JSON bodies, NoSQL operator payloads (e.g. {"$ne":null}) must be sent as structured JSON values, not strings.
    if (action === 'nosqli_scan' && (location === 'json' || location === 'body') && /^\s*[\[{]/.test(payload)) {
      try {
        const parsedVal = JSON.parse(payload) as unknown;
        let obj: Record<string, unknown> = {};
        try { obj = base.body ? JSON.parse(base.body) as Record<string, unknown> : {}; } catch { obj = {}; }
        if (location === 'json') obj[param] = parsedVal;
        else if (location === 'body') { obj = { [param]: parsedVal }; }
        req = { ...base, body: JSON.stringify(obj), headers: { ...(base.headers ?? {}), 'content-type': 'application/json' } };
      } catch { /* keep string payload */ }
    }
    const res = await send(ctx, req);
    const verdict = check(res, payload);
    if (verdict.hit) {
      observations.push({
        status: 'candidate', vulnClass, endpoint, method, parameter: param, confidence: verdict.confidence,
        summary: `${summaryPrefix} candidate for "${param}": ${verdict.detail}`,
        details: { payload, ...(verdict.extra ?? {}), baselineStatus: base0.status, attackStatus: res.status, baselineBytes: base0.body_bytes, attackBytes: res.body_bytes },
        evidenceTrafficIds: [...rawEvidence(base0), ...rawEvidence(res)],
        negativeControl: { baselineStatus: base0.status, baselineBodyHash: responseSummary(base0).bodyHash, attackStatus: res.status, attackBodyHash: responseSummary(res).bodyHash },
      });
      coverage.push({ endpoint, method, vulnClass, identity: String(args.session ?? 'default'), status: 'candidate', result: verdict.detail.slice(0, 180), notes: `parameter=${param}`, evidenceTrafficIds: rawEvidence(res) });
      break;
    }
  }
  // Boolean-based differential for SQLi: compare true/false variants statistically.
  if (action === 'sqli_scan' && !observations.some((o) => o.status === 'candidate')) {
    const pairs: Array<[string, string, string]> = [
      [`' AND '1'='1`, `' AND '1'='2`, 'quote boolean pair'],
      [`1 AND 1=1`, `1 AND 1=2`, 'numeric boolean pair'],
    ];
    for (const [tPayload, fPayload, label] of pairs) {
      const tRes = await send(ctx, mutateRequest(base, param, location, tPayload));
      const fRes = await send(ctx, mutateRequest(base, param, location, fPayload));
      const tSum = responseSummary(tRes); const fSum = responseSummary(fRes);
      const baseline2 = baselineResults[1] ?? base0;
      const bSum = responseSummary(baseline2);
      const stable = JSON.stringify(bSum.bodyHash) === JSON.stringify(responseSummary(base0).bodyHash) || (base0.body_bytes === baseline2.body_bytes && base0.status === baseline2.status);
      const divergence = tSum.status === fSum.status && (tSum.bodyHash !== fSum.bodyHash) && (Math.abs(Number(tSum.bytes) - Number(fSum.bytes)) > 10 || tSum.status !== base0.status);
      const tooNoisy = responseSummary(base0).bodyHash !== responseSummary(baseline2).bodyHash && Math.abs(Number(base0.body_bytes) - Number(baseline2.body_bytes)) > 5;
      if (stable && !tooNoisy && divergence && tSum.bodyHash === bSum.bodyHash) {
        observations.push({
          status: 'candidate', vulnClass: 'sqli', endpoint, method, parameter: param, confidence: 'medium',
          summary: `SQL boolean differential (${label}): true-condition response matches baseline (${tSum.bytes} bytes) while false-condition differs (${fSum.bytes} bytes).`,
          details: { truePayload: tPayload, falsePayload: fPayload, trueSummary: tSum, falseSummary: fSum, baselineSummary: bSum },
          evidenceTrafficIds: [...rawEvidence(base0), ...rawEvidence(tRes), ...rawEvidence(fRes)],
          negativeControl: { baselineStatus: base0.status, baselineStable: stable, baseline1Bytes: base0.body_bytes, baseline2Bytes: baseline2.body_bytes },
        });
        coverage.push({ endpoint, method, vulnClass, identity: String(args.session ?? 'default'), status: 'candidate', result: 'boolean-differential', notes: `parameter=${param}`, evidenceTrafficIds: [...rawEvidence(tRes), ...rawEvidence(fRes)] });
        break;
      }
    }
  }
  if (!observations.length) {
    observations.push({
      status: 'negative', vulnClass, endpoint, method, parameter: param, confidence: 'medium',
      summary: `No ${summaryPrefix.toLowerCase()} indicators observed for "${param}" across ${payloads.length} controlled payloads (baseline control matched).`,
      details: { testedPayloads: payloads.length, baselineStatus: base0.status, baselineBytes: base0.body_bytes },
      evidenceTrafficIds: rawEvidence(base0),
      negativeControl: { baselineStatus: base0.status, baselineBodyHash: responseSummary(base0).bodyHash },
    });
    coverage.push({ endpoint, method, vulnClass, identity: String(args.session ?? 'default'), status: 'negative', result: 'no-indicator', notes: `parameter=${param}`, evidenceTrafficIds: rawEvidence(base0) });
  }
  const cands = observations.filter((o) => o.status === 'candidate');
  return { ok: true, action, observations, coverage, data: { url, endpoint, parameter: param, method, location, testedPayloads: payloads.length, candidates: cands.length, baseline: responseSummary(base0), results: observations.map((o) => ({ status: o.status, confidence: o.confidence, summary: o.summary, payload: o.details.payload, evidenceTrafficIds: o.evidenceTrafficIds })) }, text: `${action} on ${url} parameter "${param}": ${cands.length} candidate(s), ${observations.length - cands.length} negative.` };
}

async function genericScan(action: string, url: string, args: Record<string, unknown>, ctx: HttpToolContext): Promise<TestActionOutput> {
  const method = String(args.method ?? 'GET').toUpperCase();
  const baseReq: HttpToolParams = { method, url, body: args.body as string | undefined, headers: args.headers as Record<string, string> | undefined, session: args.session as string | undefined, follow_redirects: false };
  const observations: TestObservation[] = [];
  const coverage: NonNullable<TestActionOutput['coverage']> = [];
  const endpoint = pathOf(url);
  if (action === 'open_redirect') {
    const params = Array.isArray(args.parameters) ? (args.parameters as string[]) : args.parameter ? [String(args.parameter)] : ['next', 'redirect', 'url', 'return', 'returnUrl', 'redirect_uri', 'continue', 'dest', 'target', 'to', 'callback'];
    const c = canary('rd');
    const attackUrl = `https://${c}.example/redirect-proof`;
    for (const param of params.slice(0, 12)) {
      const baseRes = await send(ctx, mutateRequest(baseReq, param, String(args.location ?? 'query'), '/'));
      const res = await send(ctx, mutateRequest(baseReq, param, String(args.location ?? 'query'), attackUrl));
      const loc = String(res.headers?.location ?? '');
      const body = res.body ?? '';
      const baseLoc = String(baseRes.headers?.location ?? '');
      const redirected = loc.includes(`${c}.example`) && [301, 302, 303, 307, 308].includes(res.status ?? 0);
      const metaOrJs = !redirected && body.includes(`${c}.example`) && /(?:location\s*=|location\.href|http-equiv=["']refresh)/i.test(body);
      const baselineSafe = !String(baseRes.headers?.location ?? '').includes(`${c}.example`) && !(baseRes.body ?? '').includes(`${c}.example`);
      if ((redirected || metaOrJs) && baselineSafe) {
        observations.push({ status: 'candidate', vulnClass: 'open_redirect', endpoint, method, parameter: param, confidence: redirected ? 'high' : 'medium', summary: `${redirected ? 'HTTP redirect' : 'Client-side redirect'} to attacker-controlled host via "${param}" (baseline control with local target did not redirect externally).`, details: { payload: attackUrl, status: res.status, location: loc || null, baselineStatus: baseRes.status, baselineLocation: baseLoc || null, evidenceSnippet: metaOrJs ? body.slice(0, 300) : undefined }, evidenceTrafficIds: [...rawEvidence(baseRes), ...rawEvidence(res)], negativeControl: { sameSiteLocation: !redirected, baselineSafe } });
        coverage.push({ endpoint, method, vulnClass: 'open_redirect', status: 'candidate', result: 'external-redirect', notes: `parameter=${param}`, evidenceTrafficIds: rawEvidence(res) });
        break;
      }
    }
  } else if (action === 'cors') {
    const origins = Array.isArray(args.origins) ? (args.origins as string[]) : [`https://${canary('cors')}.example`, 'null'];
    const corsBaseline = await send(ctx, baseReq);
    for (const origin of origins) {
      const res = await send(ctx, { ...baseReq, headers: { ...(baseReq.headers ?? {}), Origin: origin } });
      const acao = res.headers?.['access-control-allow-origin'] ?? '';
      const acac = String(res.headers?.['access-control-allow-credentials'] ?? '').toLowerCase();
      const reflected = acao === origin;
      const wildcardCreds = acao === '*' && acac === 'true';
      if ((reflected && acac === 'true') || wildcardCreds) {
        observations.push({ status: 'candidate', vulnClass: 'cors', endpoint, method, confidence: 'high', summary: `CORS reflects ${origin === 'null' ? 'null' : 'arbitrary'} origin with credentials enabled. Validate whether authenticated sensitive data is readable cross-origin.`, details: { origin, acao, acac, status: res.status, baselineAcao: corsBaseline.headers?.['access-control-allow-origin'] ?? null }, evidenceTrafficIds: [...rawEvidence(corsBaseline), ...rawEvidence(res)] });
        coverage.push({ endpoint, method, vulnClass: 'cors', status: 'candidate', result: 'reflected-origin-with-credentials', evidenceTrafficIds: rawEvidence(res) });
        break;
      }
    }
    if (!observations.length) {
      observations.push({ status: 'negative', vulnClass: 'cors', endpoint, method, confidence: 'medium', summary: 'No arbitrary-origin reflection with credentials observed.', details: { originsTested: origins }, evidenceTrafficIds: [], negativeControl: { origins } });
      coverage.push({ endpoint, method, vulnClass: 'cors', status: 'negative', result: 'no-reflected-credentials', evidenceTrafficIds: [] });
    }
  } else if (action === 'host_header') {
    const c = canary('hh');
    const payloadHost = `${c}.example`;
    const headerSets: Array<Record<string, string>> = [{ Host: payloadHost }, { 'X-Forwarded-Host': payloadHost }, { 'X-Forwarded-Server': payloadHost }, { Forwarded: `host=${payloadHost};proto=https` }, { 'X-Original-Host': payloadHost }];
    const hostBaseline = await send(ctx, baseReq);
    for (const hdrs of headerSets) {
      const res = await send(ctx, { ...baseReq, headers: { ...(baseReq.headers ?? {}), ...hdrs } });
      const body = res.body ?? '';
      const loc = String(res.headers?.location ?? '');
      const baselineHas = (hostBaseline.body ?? '').includes(payloadHost) || String(hostBaseline.headers?.location ?? '').includes(payloadHost);
      if (!baselineHas && (body.includes(payloadHost) || loc.includes(payloadHost))) {
        observations.push({ status: 'candidate', vulnClass: 'host_header', endpoint, method, confidence: 'medium', summary: `Injected host header (${Object.keys(hdrs)[0]}) was reflected in the response and absent from baseline control; assess cache poisoning, password-reset or absolute-URL impact.`, details: { header: hdrs, reflectedIn: loc.includes(payloadHost) ? 'location' : 'body', status: res.status }, evidenceTrafficIds: [...rawEvidence(hostBaseline), ...rawEvidence(res)] });
        coverage.push({ endpoint, method, vulnClass: 'host_header', status: 'candidate', result: 'host-header-reflected', evidenceTrafficIds: rawEvidence(res) });
        break;
      }
    }
  } else if (action === 'cache_probe') {
    const c = canary('cache');
    const poisonHeaders = [`X-Forwarded-Host: ${c}.example`, `X-Forwarded-Scheme: http`, `X-Original-URL: /${c}`, `X-Rewrite-URL: /${c}`];
    const baseline = await send(ctx, baseReq);
    for (const rawHeader of poisonHeaders) {
      const idx = rawHeader.indexOf(':');
      const hdr = { [rawHeader.slice(0, idx).trim()]: rawHeader.slice(idx + 1).trim() };
      const res = await send(ctx, { ...baseReq, headers: { ...(baseReq.headers ?? {}), ...hdr } });
      const body = res.body ?? '';
      const reflected = body.includes(c) || String(res.headers?.location ?? '').includes(c);
      if (reflected && res.status === 200) {
        observations.push({ status: 'candidate', vulnClass: 'cache_poisoning', endpoint, method, confidence: 'medium', summary: `Unkeyed header ${Object.keys(hdr)[0]} reflected in a 200 response; test shared-cache poisoning with a cache-buster and sequential requests.`, details: { header: hdr, status: res.status, cacheHeaders: { age: res.headers?.age, xCache: res.headers?.['x-cache'], cfCacheStatus: res.headers?.['cf-cache-status'] } }, evidenceTrafficIds: [...rawEvidence(baseline), ...rawEvidence(res)] });
        coverage.push({ endpoint, method, vulnClass: 'cache_poisoning', status: 'candidate', result: 'unkeyed-header-reflected', evidenceTrafficIds: rawEvidence(res) });
        break;
      }
    }
    // Cache deception: compare authenticated path vs path with static extension under same session (if provided).
    if (args.deception_paths && Array.isArray(args.deception_paths)) {
      for (const p of (args.deception_paths as string[]).slice(0, 5)) {
        const target = new URL(p, url).toString();
        const res = await send(ctx, { ...baseReq, url: target });
        const body = res.body ?? '';
        if (res.status === 200 && /text\/html/.test(String(res.headers?.['content-type'] ?? '')) && body.length > 500) {
          observations.push({ status: 'candidate', vulnClass: 'cache_deception', endpoint: target, method, confidence: 'low', summary: `Path ${p} returned a 200 HTML body with sensitive-looking content and static extension — verify cacheability and authenticated data exposure.`, details: { path: p, bytes: res.body_bytes, cacheHeaders: { cacheControl: res.headers?.['cache-control'], xCache: res.headers?.['x-cache'] } }, evidenceTrafficIds: rawEvidence(res) });
          coverage.push({ endpoint: target, method, vulnClass: 'cache_deception', status: 'candidate', result: 'static-extension-html', evidenceTrafficIds: rawEvidence(res) });
        }
      }
    }
    if (!observations.length) {
      observations.push({ status: 'negative', vulnClass: 'cache_poisoning', endpoint, method, confidence: 'low', summary: 'No unkeyed header reflection observed in single-request probe. Shared-cache testing requires production-like cache behavior and cache-busting controls.', details: { poisonHeadersTested: poisonHeaders.length }, evidenceTrafficIds: rawEvidence(baseline) });
      coverage.push({ endpoint, method, vulnClass: 'cache_poisoning', status: 'negative', result: 'no-single-request-reflection', evidenceTrafficIds: rawEvidence(baseline) });
    }
  } else if (action === 'hpp') {
    const param = String(args.parameter ?? '').trim();
    if (!param) throw new Error('parameter is required for hpp');
    const a = `driftA${canary('a')}`; const b = `driftB${canary('b')}`;
    const single = await send(ctx, mutateRequest(baseReq, param, String(args.location ?? 'query'), a));
    const u = new URL(url); u.searchParams.append(param, a); u.searchParams.append(param, b);
    const dup = await send(ctx, { ...baseReq, url: u.toString() });
    const singleBody = single.body ?? ''; const dupBody = dup.body ?? '';
    if (singleBody !== dupBody && (dupBody.includes(b) || dupBody.includes(a) && !singleBody.includes(b))) {
      observations.push({ status: 'candidate', vulnClass: 'hpp', endpoint, method, parameter: param, confidence: 'low', summary: `Duplicate parameter handling differs (single vs repeated "${param}"); review whether second value overrides authorization or validates inconsistently.`, details: { singleStatus: single.status, duplicateStatus: dup.status, singleBytes: single.body_bytes, duplicateBytes: dup.body_bytes, containsSecondValue: dupBody.includes(b) }, evidenceTrafficIds: [...rawEvidence(single), ...rawEvidence(dup)] });
      coverage.push({ endpoint, method, vulnClass: 'hpp', status: 'candidate', result: 'parameter-differential', notes: `parameter=${param}`, evidenceTrafficIds: rawEvidence(dup) });
    } else {
      observations.push({ status: 'negative', vulnClass: 'hpp', endpoint, method, parameter: param, confidence: 'medium', summary: 'No observable duplicate-parameter differential for the tested value.', details: {}, evidenceTrafficIds: [...rawEvidence(single), ...rawEvidence(dup)] });
      coverage.push({ endpoint, method, vulnClass: 'hpp', status: 'negative', result: 'no-differential', notes: `parameter=${param}`, evidenceTrafficIds: rawEvidence(dup) });
    }
  } else if (action === 'prototype_pollution') {
    const c = canary('pp');
    const payloads = [`__proto__[${c}]=1`, `constructor[prototype][${c}]=1`, `__proto__.${c}=1`];
    const baseline = await send(ctx, baseReq);
    let hit = false;
    for (const payload of payloads) {
      const loc = String(args.location ?? 'query');
      const res = await send(ctx, mutateRequest(baseReq, payload.split('=')[0]!, loc, payload.split('=')[1] ?? '1'));
      const body = res.body ?? '';
      const json = (() => { try { return JSON.parse(body); } catch { return null; } })();
      const polluted = body.includes(`"${c}"`) || (json && JSON.stringify(json).includes(c)) || (res.status !== baseline.status && res.status === 500);
      if (polluted) {
        hit = true;
        observations.push({ status: 'candidate', vulnClass: 'prototype_pollution', endpoint, method, confidence: 'low', summary: `Prototype-pollution-shaped payload "${payload}" changed response/status; verify with side-effect or reflection control.`, details: { payload, status: res.status, baselineStatus: baseline.status }, evidenceTrafficIds: [...rawEvidence(baseline), ...rawEvidence(res)] });
        coverage.push({ endpoint, method, vulnClass: 'prototype_pollution', status: 'candidate', result: 'suspicious-response-change', evidenceTrafficIds: rawEvidence(res) });
        break;
      }
    }
    if (!hit) {
      observations.push({ status: 'negative', vulnClass: 'prototype_pollution', endpoint, method, confidence: 'low', summary: 'No observable prototype pollution effect for harmless marker payloads.', details: { payloadsTested: payloads.length }, evidenceTrafficIds: rawEvidence(baseline) });
      coverage.push({ endpoint, method, vulnClass: 'prototype_pollution', status: 'negative', result: 'no-effect', evidenceTrafficIds: rawEvidence(baseline) });
    }
  }
  if (!observations.length) {
    const vc = action === 'open_redirect' ? 'open_redirect' : action === 'host_header' ? 'host_header' : action;
    observations.push({ status: 'negative', vulnClass: vc, endpoint, method, confidence: 'medium', summary: `No ${action.replace(/_/g, ' ')} indicator observed for the controlled payloads.`, details: { action }, evidenceTrafficIds: [], negativeControl: { controlledPayloads: true } });
    coverage.push({ endpoint, method, vulnClass: vc, status: 'negative', result: 'no-indicator', evidenceTrafficIds: [] });
  }
  const cands = observations.filter((o) => o.status === 'candidate');
  return { ok: true, action, observations, coverage, data: { url, candidates: cands.length, results: observations.map((o) => ({ status: o.status, vulnClass: o.vulnClass, confidence: o.confidence, summary: o.summary, evidenceTrafficIds: o.evidenceTrafficIds })) }, text: `${action} on ${url}: ${cands.length} candidate(s), ${observations.length - cands.length} negative.` };
}

async function authzMatrix(args: Record<string, unknown>, ctx: HttpToolContext): Promise<TestActionOutput> {
  const baseUrl = String(args.url ?? '').trim();
  if (!baseUrl) throw new Error('url is required for authz_matrix');
  const identities = Array.isArray(args.identities) ? (args.identities as Array<Record<string, unknown>>) : [{ name: 'anonymous' }];
  const endpoints = Array.isArray(args.endpoints) ? (args.endpoints as Array<Record<string, unknown>>) : [{ method: 'GET', path: '' }];
  const restricted = new Set((Array.isArray(args.expect_denied_for) ? (args.expect_denied_for as unknown[]) : []).map(String));
  const baselineIdentity = String(args.baseline_identity ?? identities[0]?.name ?? 'anonymous');
  const observations: TestObservation[] = [];
  const coverage: NonNullable<TestActionOutput['coverage']> = [];
  const matrix: Array<Record<string, unknown>> = [];
  const cellByEndpoint = new Map<string, Array<{ identity: string; res: HttpToolResult; summary: Record<string, unknown> }>>();
  for (const ep of endpoints.slice(0, 25)) {
    const method = String(ep.method ?? args.method ?? 'GET').toUpperCase();
    const path = String(ep.path ?? ep.url ?? '');
    let endpointUrl: string;
    try { endpointUrl = new URL(path, baseUrl).toString(); } catch { endpointUrl = baseUrl; }
    const epPath = pathOf(endpointUrl);
    const cells: Array<{ identity: string; res: HttpToolResult; summary: Record<string, unknown> }> = [];
    for (const ident of identities.slice(0, 8)) {
      const name = String(ident.name ?? 'identity');
      const headers: Record<string, string> = { ...((args.headers as Record<string, string>) ?? {}), ...((ep.headers as Record<string, string>) ?? {}), ...((ident.headers as Record<string, string>) ?? {}) };
      const body = (ep.body ?? args.body ?? ident.body) as string | undefined;
      const res = await send(ctx, { method, url: endpointUrl, headers, body, session: ident.session ? String(ident.session) : undefined, follow_redirects: false });
      const sum = responseSummary(res);
      cells.push({ identity: name, res, summary: sum });
      matrix.push({ endpoint: epPath, method, identity: name, status: sum.status, bytes: sum.bytes, bodyHash: sum.bodyHash, title: sum.title, jsonKeys: sum.jsonKeys, contentType: sum.contentType, trafficId: sum.trafficId });
    }
    cellByEndpoint.set(`${method} ${epPath}`, cells);
    const baseline = cells.find((c) => c.identity === baselineIdentity) ?? cells[0]!;
    const baselineBody = baseline.res.body ?? '';
    const sensitiveKeyRe = /"(?:email|phone|address|ssn|dob|name|username|balance|token|secret|role|admin|owner|account|card|iban|salary|internal|private)/i;
    for (const cell of cells) {
      if (cell.identity === baseline.identity) continue;
      const c = cell;
      const sum = c.summary as Record<string, unknown>;
      const baselineSum = baseline.summary as Record<string, unknown>;
      if (sum.error || !sum.status) {
        coverage.push({ endpoint: epPath, method, vulnClass: 'authz', identity: c.identity, status: 'blocked', result: String(sum.error ?? 'no response'), evidenceTrafficIds: rawEvidence(c.res) });
        continue;
      }
      const sameData = sum.status === baselineSum.status && sum.status === 200 && sum.normalizedBodyHash === baselineSum.normalizedBodyHash && Number(sum.bytes) > 2;
      const hasSensitive = c.res.body ? sensitiveKeyRe.test(c.res.body.slice(0, 20_000)) : false;
      const shouldBeDenied = restricted.has(c.identity);
      const bodyChanged = sum.status !== baselineSum.status || sum.normalizedBodyHash !== baselineSum.normalizedBodyHash;
      let candidate = false;
      let summaryText = '';
      if (shouldBeDenied && sameData && Number(sum.bytes) > 20) {
        candidate = true;
        summaryText = `Authorization boundary anomaly (${baseline.identity} vs ${c.identity}): restricted identity ${c.identity} received HTTP 200 with the same data (${sum.bytes} bytes) as baseline, not just a status-code difference.`;
      } else if (shouldBeDenied && sum.status === 200 && hasSensitive && bodyChanged && Number(sum.bytes) > 50) {
        candidate = true;
        summaryText = `Authorization boundary anomaly (${baseline.identity} vs ${c.identity}): restricted identity ${c.identity} received HTTP 200 with sensitive-looking JSON fields (${sum.bytes} bytes).`;
      } else if (shouldBeDenied && sum.status === 200 && hasSensitive) {
        candidate = true;
        summaryText = `Authorization boundary anomaly (${baseline.identity} vs ${c.identity}): restricted identity ${c.identity} received HTTP 200 with sensitive data fields.`;
      }
      const obs: TestObservation = candidate ? {
        status: 'candidate', vulnClass: 'authz', endpoint: epPath, method, identity: c.identity, confidence: (sameData || (baseline.res.body ?? '').length > 0) ? 'high' : 'medium',
        summary: summaryText,
        details: {
          baselineIdentity: baseline.identity, testedIdentity: c.identity,
          baseline: { status: baselineSum.status, bytes: baselineSum.bytes, bodyHash: baselineSum.bodyHash, jsonKeys: baselineSum.jsonKeys, trafficId: baselineSum.trafficId },
          tested: { status: sum.status, bytes: sum.bytes, bodyHash: sum.bodyHash, jsonKeys: sum.jsonKeys, trafficId: sum.trafficId },
          comparison: { sameBody: sameData, hasSensitiveFields: hasSensitive, statusEqual: sum.status === baselineSum.status, bytesDelta: Number(sum.bytes) - Number(baselineSum.bytes) },
        },
        evidenceTrafficIds: [...rawEvidence(baseline.res), ...rawEvidence(c.res)],
        negativeControl: { baselineStatus: baselineSum.status, baselineBytes: baselineSum.bytes, testedStatus: sum.status, testedBytes: sum.bytes, responseCompared: true },
      } : {
        status: 'negative', vulnClass: 'authz', endpoint: epPath, method, identity: c.identity, confidence: 'medium',
        summary: shouldBeDenied ? `Restricted identity ${c.identity} did not receive baseline-equivalent accessible data (HTTP ${sum.status}, ${sum.bytes} bytes).` : `Compared ${c.identity} against ${baseline.identity}: HTTP ${sum.status}, ${sum.bytes} bytes.`,
        details: { baselineIdentity: baseline.identity, comparison: { sameBody: sameData, hasSensitiveFields: hasSensitive, statusEqual: sum.status === baselineSum.status } },
        evidenceTrafficIds: [...rawEvidence(baseline.res), ...rawEvidence(c.res)],
        negativeControl: { baselineStatus: baselineSum.status, testedStatus: sum.status },
      };
      observations.push(obs);
      coverage.push({ endpoint: epPath, method, vulnClass: 'authz', identity: c.identity, status: candidate ? 'candidate' : 'negative', result: candidate ? 'cross-identity-access' : `http-${sum.status}`, notes: truncText(summaryText || obs.summary, 300), evidenceTrafficIds: rawEvidence(c.res) });
    }
  }
  const cands = observations.filter((o) => o.status === 'candidate');
  return {
    ok: true, action: 'authz_matrix', observations, coverage,
    data: { baseUrl, baselineIdentity, matrix, anomalies: cands, results: observations.map((o) => ({ status: o.status, endpoint: o.endpoint, method: o.method, identity: o.identity, confidence: o.confidence, summary: o.summary, evidenceTrafficIds: o.evidenceTrafficIds })) },
    text: `Authorization matrix tested ${endpoints.length} endpoint(s) × ${identities.length} identity/identities: ${cands.length} anomaly candidate(s). Comparisons use status, response size, normalized body hash, JSON keys and sensitive-field presence — never status codes alone.`,
  };
}

const SENSITIVE_FIELD_RE = /"(?:email|phone|address|ssn|dob|username|balance|token|secret|role|admin|owner|account|card|iban|salary|internal|private|tenant|password|session|api[_-]?key|is[_-]?admin|permissions|credits?)[\"']?\s*:\s*([^,\]}]+)/i;

async function massAssignment(args: Record<string, unknown>, ctx: HttpToolContext): Promise<TestActionOutput> {
  const url = String(args.url ?? '').trim();
  if (!url) throw new Error('url is required for mass_assignment');
  const method = String(args.method ?? 'POST').toUpperCase();
  if (!['POST', 'PUT', 'PATCH'].includes(method)) throw new Error('mass_assignment requires POST, PUT or PATCH');
  const session = args.session ? String(args.session) : undefined;
  const headers = { ...((args.headers as Record<string, string>) ?? {}) };
  const location = String(args.location ?? 'json').toLowerCase();
  if (location !== 'json') throw new Error('mass_assignment expects location=json with a JSON body object');
  const readbackUrl = args.readback_url ? String(args.readback_url) : url;
  let baselineBody: Record<string, unknown> = {};
  try {
    if (args.body) baselineBody = typeof args.body === 'string' ? JSON.parse(args.body) as Record<string, unknown> : { ...(args.body as Record<string, unknown>) };
  } catch { baselineBody = {}; }
  const c = canary('ma');
  const requested = Array.isArray(args.fields) ? (args.fields as string[]) : null;
  const defaults: Array<[string, unknown]> = [
    ['role', 'admin'], ['isAdmin', true], ['is_admin', true], ['admin', true], ['verified', true], ['email_verified', true],
    ['tenantId', `tenant-${c}`], ['tenant_id', `tenant-${c}`], ['ownerId', `user-${c}`], ['owner_id', `user-${c}`], ['permissions', ['admin', 'write']],
    ['balance', 99999], ['credits', 99999], ['price', 0], ['status', 'approved'], [`_drift_${c}`, true],
  ];
  const probeFields: Array<[string, unknown]> = [];
  for (const [k, v] of defaults) if (!requested || requested.includes(k)) probeFields.push([k, v]);
  if (requested) for (const k of requested) if (!probeFields.some(([x]) => x === k)) probeFields.push([k, true]);
  const endpoint = pathOf(url);
  const observations: TestObservation[] = [];
  const coverage: NonNullable<TestActionOutput['coverage']> = [];
  // Baseline mutation with caller-provided default body, then baseline read-back (control state).
  const basePost = await send(ctx, { method, url, headers: { ...headers, 'content-type': 'application/json' }, body: JSON.stringify(baselineBody), session, follow_redirects: false });
  const baselineGet = await send(ctx, { method: 'GET', url: readbackUrl, headers, session, follow_redirects: false });
  const baseGetBody = baselineGet.body ?? '';
  let inconclusiveDetail = '';
  let lastReflected: Record<string, unknown> | null = null;
  const extractField = (body: string, field: string): { present: boolean; value?: unknown } => {
    try {
      const j = JSON.parse(body) as unknown;
      const walk = (v: unknown): { found: boolean; value?: unknown } => {
        if (!v || typeof v !== 'object') return { found: false };
        if (Array.isArray(v)) { for (const x of v) { const r = walk(x); if (r.found) return r; } return { found: false }; }
        for (const [k, val] of Object.entries(v as Record<string, unknown>)) {
          if (k.toLowerCase() === field.toLowerCase()) return { found: true, value: val };
          if (val && typeof val === 'object') { const r = walk(val); if (r.found) return r; }
        }
        return { found: false };
      };
      const r = walk(j);
      return { present: r.found, value: r.value };
    } catch {
      const m = body.match(new RegExp(`"${field.replace(/[^a-z0-9_]/gi, '')}"\\s*:\\s*("?[^",}]+"?)`, 'i'));
      return { present: Boolean(m), value: m?.[1] };
    }
  };
  const sameVal = (a: unknown, b: unknown): boolean => {
    if (typeof a === 'object' || typeof b === 'object') return JSON.stringify(a) === JSON.stringify(b);
    return String(a ?? '').toLowerCase() === String(b ?? '').toLowerCase();
  };
  for (const [field, value] of probeFields.slice(0, 14)) {
    const attackBody = { ...baselineBody, [field]: value };
    const res = await send(ctx, { method, url, headers: { ...headers, 'content-type': 'application/json' }, body: JSON.stringify(attackBody), session, follow_redirects: false });
    const attackText = res.body ?? '';
    // The mutating response alone is NOT accepted as proof; always perform a follow-up read-back.
    const readback = await send(ctx, { method: 'GET', url: readbackUrl, headers, session, follow_redirects: false });
    const readbackText = readback.body ?? '';
    const accepted = [200, 201, 204].includes(res.status ?? 0);
    const baselineField = extractField(baseGetBody, field);
    const readbackField = extractField(readbackText, field);
    const attackField = extractField(attackText, field);
    const persisted = [200, 201].includes(readback.status ?? 0) && readbackField.present && sameVal(readbackField.value, value);
    const changedFromBaseline = !baselineField.present || !sameVal(baselineField.value, readbackField.value);
    const reflectedInResponse = attackField.present && sameVal(attackField.value, value);
    if (accepted && persisted && changedFromBaseline) {
      observations.push({
        status: 'candidate', vulnClass: 'mass_assignment', endpoint, method, parameter: field, confidence: 'high',
        summary: `Mass-assignment proven by persisted read-back: over-posted field "${field}"=${JSON.stringify(value)} was accepted by ${method} and returned by subsequent GET ${readbackUrl} (baseline readback ${baselineField.present ? `${field}=${JSON.stringify(baselineField.value)}` : 'did not contain the field'}).`,
        details: { field, value, baselineBody, attackBody, baselineStatus: basePost.status, attackStatus: res.status, responseSnippet: truncText(attackText, 500), readbackStatus: readback.status, readbackField, baselineField, readbackSnippet: truncText(readbackText, 500), baselineReadbackSnippet: truncText(baseGetBody, 300), persisted: true, readbackTrafficId: readback.traffic_id ?? null },
        evidenceTrafficIds: [...rawEvidence(baselineGet), ...rawEvidence(basePost), ...rawEvidence(res), ...rawEvidence(readback)],
        negativeControl: { baselineStatus: basePost.status, baselineReadbackStatus: baselineGet.status, baselineField, readbackField },
      });
      coverage.push({ endpoint, method, vulnClass: 'mass_assignment', identity: String(session ?? 'default'), status: 'candidate', result: `persisted-field:${field}`, notes: `parameter=${field}`, evidenceTrafficIds: rawEvidence(readback) });
      break;
    }
    if (accepted && reflectedInResponse && !persisted) {
      inconclusiveDetail = `field "${field}" reflected in ${res.status} response but not confirmed in follow-up GET read-back (status ${readback.status}); response echo alone is not proof of persisted privilege change`;
      lastReflected = { field, value, responseSnippet: truncText(attackText, 300), readbackStatus: readback.status, readbackSnippet: truncText(readbackText, 300), baselineReadbackSnippet: truncText(baseGetBody, 300) };
    }
  }
  if (!observations.length) {
    if (inconclusiveDetail) {
      observations.push({ status: 'inconclusive', vulnClass: 'mass_assignment', endpoint, method, confidence: 'low', summary: `Mass-assignment inconclusive: ${inconclusiveDetail}.`, details: { ...(lastReflected ?? {}), testedFields: probeFields.map(([f]) => f), baselineReadbackStatus: baselineGet.status, baselineReadbackSnippet: truncText(baseGetBody, 300) }, evidenceTrafficIds: [...rawEvidence(baselineGet), ...rawEvidence(basePost)], negativeControl: { baselineStatus: basePost.status, baselineReadbackStatus: baselineGet.status } });
      coverage.push({ endpoint, method, vulnClass: 'mass_assignment', identity: String(session ?? 'default'), status: 'tested', result: 'response-echo-not-persisted', evidenceTrafficIds: rawEvidence(baselineGet) });
    } else {
      observations.push({ status: 'negative', vulnClass: 'mass_assignment', endpoint, method, confidence: 'medium', summary: `No privileged over-posted field was persisted across ${probeFields.length} tested field(s) (baseline read-back HTTP ${baselineGet.status}, mutation HTTP ${basePost.status}).`, details: { testedFields: probeFields.map(([f]) => f), baselineStatus: basePost.status, baselineReadbackStatus: baselineGet.status }, evidenceTrafficIds: [...rawEvidence(baselineGet), ...rawEvidence(basePost)], negativeControl: { baselineStatus: basePost.status, baselineReadbackStatus: baselineGet.status } });
      coverage.push({ endpoint, method, vulnClass: 'mass_assignment', identity: String(session ?? 'default'), status: 'negative', result: 'no-persisted-privileged-fields', evidenceTrafficIds: rawEvidence(baselineGet) });
    }
  }
  const cands = observations.filter((o) => o.status === 'candidate');
  return { ok: true, action: 'mass_assignment', observations, coverage, data: { url, readbackUrl, testedFields: probeFields.map(([f]) => f), candidates: cands.length, results: observations.map((o) => ({ status: o.status, parameter: o.parameter, confidence: o.confidence, summary: o.summary, evidenceTrafficIds: o.evidenceTrafficIds })) }, text: `Mass assignment probe on ${method} ${redactUrl(url)} with read-back ${redactUrl(readbackUrl)}: ${cands.length} candidate(s) across ${probeFields.length} field(s).` };
}

async function idorScan(args: Record<string, unknown>, ctx: HttpToolContext): Promise<TestActionOutput> {
  const url = String(args.url ?? '').trim();
  if (!url) throw new Error('url is required for idor_scan');
  const method = String(args.method ?? 'GET').toUpperCase();
  const ownerSession = args.baseline_session ? String(args.baseline_session) : args.session ? String(args.session) : undefined;
  const attackerSession = args.attack_session !== undefined ? (args.attack_session ? String(args.attack_session) : undefined) : ownerSession ? 'attacker-no-session' : undefined;
  const headers = (args.headers as Record<string, string>) ?? {};
  const attackerHeaders = { ...headers, ...((args.attack_headers as Record<string, string>) ?? {}) };
  const ownerHeaders = { ...headers, ...((args.baseline_headers as Record<string, string>) ?? {}) };
  let ids: string[] = [];
  if (Array.isArray(args.ids)) ids = (args.ids as unknown[]).map(String);
  else if (args.id !== undefined) ids = [String(args.id)];
  else {
    const m = url.match(/\{id\}/) || url.match(/\/(\d+)(?=\/?(?:\?|$))/);
    const baseId = m ? Number(m[1] ?? '1') : 1;
    ids = [String(baseId), String(baseId + 1), String(baseId + 2)];
  }
  const objects = Array.isArray(args.objects) ? (args.objects as Array<Record<string, unknown>>) : null;
  const substitutions: Array<Record<string, unknown>> = objects ?? ids.map((id) => ({ id } as Record<string, unknown>));
  const endpointTemplate = url.replace(/\/\d+(?=\/?(?:\?|$))/, '/{id}');
  const endpoint = pathOf(url);
  const observations: TestObservation[] = [];
  const coverage: NonNullable<TestActionOutput['coverage']> = [];
  const results: Array<Record<string, unknown>> = [];
  let ownerBaseline: HttpToolResult | null = null;
  let ownerSummary: Record<string, unknown> | null = null;
  for (let i = 0; i < substitutions.length && i < 6; i++) {
    const obj = substitutions[i]!;
    let targetUrl = url;
    if (url.includes('{id}')) targetUrl = url.replace(/\{id\}/g, encodeURIComponent(String(obj.id ?? ids[i] ?? i + 1)));
    else if (i > 0 && /\/(\d+)(?=\/?(?:\?|$))/.test(url)) targetUrl = url.replace(/\/(\d+)(?=\/?(?:\?|$))/, `/${encodeURIComponent(String(obj.id ?? Number((url.match(/\/(\d+)(?=\/?(?:\?|$))/) ?? [])[1] ?? 1) + i))}`);
    else if (obj.path) { try { targetUrl = new URL(String(obj.path), url).toString(); } catch { /* keep */ } }
    if (i === 0) {
      ownerBaseline = await send(ctx, { method, url: targetUrl, headers: ownerHeaders, body: args.body as string | undefined, session: ownerSession, follow_redirects: false });
      ownerSummary = responseSummary(ownerBaseline);
      results.push({ role: 'owner-baseline', url: redactUrl(targetUrl), status: ownerSummary.status, bytes: ownerSummary.bytes, bodyHash: ownerSummary.bodyHash, trafficId: ownerSummary.trafficId, hasSensitive: SENSITIVE_FIELD_RE.test(ownerBaseline.body ?? '') });
      continue;
    }
    const attack = await send(ctx, { method, url: targetUrl, headers: attackerHeaders, body: args.body as string | undefined, session: attackerSession && attackerSession !== 'attacker-no-session' ? attackerSession : undefined, follow_redirects: false });
    const sum = responseSummary(attack);
    const body = attack.body ?? '';
    const hasSensitive = SENSITIVE_FIELD_RE.test(body.slice(0, 30000));
    const ok = [200, 201, 206, 207].includes(attack.status ?? 0);
    // Baseline for attacker identity on own/known object if session exists else response must expose sensitive record data distinct from owner baseline.
    const distinctFromOwner = !ownerSummary || sum.bodyHash !== ownerSummary.bodyHash;
    const candidate = ok && hasSensitive && distinctFromOwner && body.length > 30;
    results.push({ role: 'attacker', url: redactUrl(targetUrl), status: sum.status, bytes: sum.bytes, bodyHash: sum.bodyHash, trafficId: sum.trafficId, hasSensitive, distinctFromOwner });
    if (candidate) {
      observations.push({
        status: 'candidate', vulnClass: 'idor', endpoint, method, parameter: obj.id !== undefined ? 'id' : 'object-id', identity: attackerSession ?? 'attacker-no-session', confidence: ownerSession && attackerSession ? 'high' : 'medium',
        summary: `Object-level access candidate: attacker identity obtained HTTP ${attack.status} with sensitive fields for another object (${sum.bytes} bytes) different from owner baseline; verify cross-user/tenant authorization impact.`,
        details: { template: endpointTemplate, ownerBaseline: ownerSummary, attacker: sum, attackUrl: redactUrl(targetUrl), sensitiveFieldsPreview: (body.match(SENSITIVE_FIELD_RE) ?? []).slice(0, 8), ownerSessionLabel: ownerSession ?? 'anonymous', attackerSessionLabel: attackerSession ?? 'anonymous' },
        evidenceTrafficIds: [...(ownerBaseline ? rawEvidence(ownerBaseline) : []), ...rawEvidence(attack)],
        negativeControl: { ownerBaselineStatus: ownerSummary?.status, ownerBaselineBytes: ownerSummary?.bytes, attackerStatus: sum.status, attackerBytes: sum.bytes, sameBodyAsOwner: !distinctFromOwner },
      });
      coverage.push({ endpoint, method, vulnClass: 'idor', identity: attackerSession ?? 'attacker-no-session', status: 'candidate', result: 'cross-object-sensitive-access', notes: `id=${String(obj.id ?? ids[i])}`, evidenceTrafficIds: rawEvidence(attack) });
      break;
    }
  }
  if (!observations.length) {
    observations.push({ status: 'negative', vulnClass: 'idor', endpoint, method, confidence: 'medium', summary: `No cross-object sensitive-data access observed across ${Math.max(0, substitutions.length - 1)} alternate object(s) compared with owner/control baseline.`, details: { results, endpointTemplate }, evidenceTrafficIds: results.map((r) => String(r.trafficId ?? '')).filter(Boolean), negativeControl: { ownerBaseline: ownerSummary } });
    coverage.push({ endpoint, method, vulnClass: 'idor', identity: attackerSession ?? 'attacker-no-session', status: 'negative', result: 'no-cross-object-sensitive-access', evidenceTrafficIds: results.map((r) => String(r.trafficId ?? '')).filter(Boolean) });
  }
  const cands = observations.filter((o) => o.status === 'candidate');
  return { ok: true, action: 'idor_scan', observations, coverage, data: { url, endpointTemplate, ownerSession: ownerSession ?? 'anonymous', attackerSession: attackerSession ?? 'anonymous', results, candidates: cands.length }, text: `IDOR scan on ${method} ${redactUrl(url)}: ${cands.length} candidate(s) across ${Math.max(0, substitutions.length - 1)} alternate object(s). Uses owner baseline vs attacker response content, not status alone.` };
}

async function sessionCompare(args: Record<string, unknown>, ctx: HttpToolContext): Promise<TestActionOutput> {
  // Focused session/tenant comparison over one or more endpoints using the authz matrix engine.
  const baseUrl = String(args.url ?? '').trim();
  if (!baseUrl) throw new Error('url is required for session_compare');
  const endpoints = Array.isArray(args.endpoints) && args.endpoints.length
    ? args.endpoints as Array<Record<string, unknown>>
    : [{ method: String(args.method ?? 'GET').toUpperCase(), path: String(args.path ?? '') }];
  const baselineName = String(args.baseline_identity ?? args.baseline_name ?? 'baseline-session');
  const attackName = String(args.attack_identity ?? args.attack_name ?? 'attack-session');
  const identities: Array<Record<string, unknown>> = [];
  if (args.baseline_session || args.baseline_headers) identities.push({ name: baselineName, session: args.baseline_session ? String(args.baseline_session) : undefined, headers: (args.baseline_headers as Record<string, string>) ?? {} });
  else identities.push({ name: baselineName, headers: (args.baseline_headers as Record<string, string>) ?? {} });
  if (args.attack_session || args.attack_headers || args.attack_session === '') identities.push({ name: attackName, session: args.attack_session ? String(args.attack_session) : undefined, headers: (args.attack_headers as Record<string, string>) ?? {} });
  else if (Array.isArray(args.identities)) identities.push(...(args.identities as Array<Record<string, unknown>>));
  if (identities.length < 2 && Array.isArray(args.identities)) for (const ident of args.identities as Array<Record<string, unknown>>) if (!identities.some((x) => x.name === ident.name)) identities.push(ident);
  if (identities.length < 2) throw new Error('session_compare requires two sessions/identities: baseline_session/attack_session, baseline_headers/attack_headers, or identities array');
  const matrix = await authzMatrix({ ...args, url: baseUrl, endpoints, identities, baseline_identity: baselineName, expect_denied_for: args.expect_denied_for ?? [attackName] }, ctx);
  // Reframe candidates as tenant/session comparison observations.
  const obs = matrix.observations.map((o) => ({ ...o, vulnClass: o.status === 'candidate' ? String(args.vuln_class ?? 'tenant_isolation') : o.vulnClass, summary: o.status === 'candidate' ? `Tenant/session comparison anomaly: ${o.summary}` : o.summary }));
  const cands = obs.filter((o) => o.status === 'candidate');
  return { ...matrix, action: 'session_compare', observations: obs, data: { ...(matrix.data ?? {}), baselineIdentity: baselineName, attackIdentity: attackName, sessionsCompared: identities.map((x) => ({ name: x.name, hasSession: Boolean(x.session), hasHeaders: Boolean(x.headers && Object.keys(x.headers as Record<string, unknown>).length) })) }, text: `Session/tenant comparison across ${endpoints.length} endpoint(s): ${cands.length} anomaly candidate(s).` };
}

function truncText(s: string, max: number): string { return s.length > max ? s.slice(0, max - 1) + '…' : s; }

async function workflowRun(args: Record<string, unknown>, ctx: HttpToolContext): Promise<TestActionOutput> {
  const steps = Array.isArray(args.steps) ? (args.steps as Array<Record<string, unknown>>) : [];
  if (!steps.length) throw new Error('steps array is required for workflow');
  if (steps.length > 20) throw new Error('workflow is limited to 20 steps');
  const vars: Record<string, unknown> = { ...((args.variables as Record<string, unknown>) ?? {}) };
  const results: Array<Record<string, unknown>> = [];
  const observations: TestObservation[] = [];
  const coverage: NonNullable<TestActionOutput['coverage']> = [];
  let failedStep = false;
  for (let i = 0; i < steps.length; i++) {
    const rawStep = steps[i]!;
    const step = interpolate(rawStep, vars) as Record<string, unknown>;
    const name = String(step.name ?? `step-${i + 1}`);
    const method = String(step.method ?? 'GET').toUpperCase();
    let url = String(step.url ?? '');
    if (!url) throw new Error(`step "${name}" requires url`);
    if (!/^https?:\/\//i.test(url)) { try { url = new URL(url, String(args.base_url ?? args.url ?? '')).toString(); } catch { /* scope check will reject invalid URL */ } }
    const res = await send(ctx, { method, url, headers: step.headers as Record<string, string> | undefined, body: step.body !== undefined ? (typeof step.body === 'string' ? step.body : JSON.stringify(step.body)) : undefined, session: step.session as string | undefined, follow_redirects: step.follow_redirects !== false });
    const sum = responseSummary(res);
    const extracted: Record<string, unknown> = {};
    if (step.extract && typeof step.extract === 'object') {
      for (const [k, spec] of Object.entries(step.extract as Record<string, string>)) {
        const val = extractValue(res, String(spec));
        vars[k] = val;
        vars[`${name}.${k}`] = val;
        extracted[k] = val;
      }
    }
    const expectedStatus = step.expect_status !== undefined ? (Array.isArray(step.expect_status) ? step.expect_status.map(Number) : [Number(step.expect_status)]) : null;
    const expectationMet = !expectedStatus || expectedStatus.includes(Number(res.status));
    results.push({ step: i + 1, name, method, url: redactUrl(url), status: res.status ?? null, expectationMet, expectedStatus, bytes: sum.bytes, jsonKeys: sum.jsonKeys, extracted, trafficId: res.traffic_id });
    coverage.push({ endpoint: pathOf(url), method, vulnClass: String(step.vuln_class ?? args.vuln_class ?? 'business_logic'), identity: String(step.session ?? args.session ?? 'default'), status: expectationMet ? 'tested' : 'candidate', result: expectationMet ? `http-${res.status}` : `unexpected-http-${res.status}`, notes: name, evidenceTrafficIds: rawEvidence(res) });
    if (!expectationMet) {
      failedStep = true;
      if (step.expectation_failure_is_finding !== false) {
        observations.push({ status: 'candidate', vulnClass: 'business_logic', endpoint: pathOf(url), method, confidence: 'medium', summary: `Workflow step "${name}" returned HTTP ${res.status}; expected ${expectedStatus?.join('/')}. Verify whether this is a security-relevant state transition or parameter tampering issue.`, details: { step: name, stepIndex: i + 1, expectedStatus, observed: sum, extracted, previousSteps: results.slice(0, -1) }, evidenceTrafficIds: results.map((r) => String(r.trafficId ?? '')).filter(Boolean) });
      }
    }
    if (step.stop_if_status !== undefined && Number(res.status) === Number(step.stop_if_status)) break;
  }
  if (!observations.length) {
    for (const cov of coverage) {
      if (cov.status === 'tested') { cov.status = 'negative'; cov.result = `control-passed:${cov.result}`; }
    }
    const last = results[results.length - 1];
    const evidenceTrafficIds = results.map((r) => String(r.trafficId ?? '')).filter(Boolean);
    observations.push({
      status: 'negative', vulnClass: String(args.vuln_class ?? 'business_logic'), endpoint: pathOf(String(last?.url ?? args.base_url ?? args.url ?? '/')),
      method: String(last?.method ?? 'GET'), confidence: 'medium',
      summary: `Workflow executed ${results.length} step(s) and all explicit status expectations were met; no workflow/state anomaly observed under this control flow.`,
      details: { stepsExecuted: results.length, expectationsMet: results.every((r) => r.expectationMet === true), results }, evidenceTrafficIds, negativeControl: { explicitExpectationsMet: true },
    });
  }
  return { ok: true, action: 'workflow', observations, coverage, data: { stepsExecuted: results.length, failedStep, variables: vars, results }, text: `Workflow executed ${results.length}/${steps.length} step(s): ${failedStep ? 'at least one expectation failed (see observations)' : 'all explicit expectations met'}.` };
}

async function raceTest(args: Record<string, unknown>, ctx: HttpToolContext): Promise<TestActionOutput> {
  const count = Math.min(10, Math.max(2, Number(args.count ?? 5) || 5));
  const request = (args.request && typeof args.request === 'object' ? args.request : args) as Record<string, unknown>;
  const method = String(request.method ?? 'POST').toUpperCase();
  const url = String(request.url ?? '').trim();
  if (!url) throw new Error('url is required for race');
  const headers = request.headers as Record<string, string> | undefined;
  const body = request.body !== undefined ? (typeof request.body === 'string' ? request.body : JSON.stringify(request.body)) : undefined;
  const session = request.session ? String(request.session) : undefined;
  const results = await Promise.all(Array.from({ length: count }, () => send(ctx, { method, url, headers, body, session, follow_redirects: false })));
  const summaries = results.map((r) => responseSummary(r));
  const byStatus: Record<string, number> = {};
  for (const s of summaries) byStatus[String(s.status)] = (byStatus[String(s.status)] ?? 0) + 1;
  const distinctHashes = new Set(summaries.map((s) => s.bodyHash)).size;
  const successCount = summaries.filter((s) => Number(s.status) >= 200 && Number(s.status) < 300).length;
  const expectedSuccess = Math.min(count, Math.max(0, Number(args.expected_success ?? 1)));
  const candidate = successCount > expectedSuccess && distinctHashes > 1;
  const endpoint = pathOf(url);
  const obs: TestObservation = candidate ? {
    status: 'candidate', vulnClass: 'race_condition', endpoint, method, confidence: 'medium',
    summary: `Concurrent requests (${count}) produced ${successCount} successful responses (expected ≤${expectedSuccess}) with ${distinctHashes} distinct response bodies — possible race condition / limit bypass. Verify domain effect (e.g., duplicate redemption, balance, duplicate record).`,
    details: { count, expectedSuccess, byStatus, distinctBodyHashes: distinctHashes, statuses: summaries.map((s) => ({ status: s.status, bytes: s.bytes, bodyHash: s.bodyHash, trafficId: s.trafficId })) },
    evidenceTrafficIds: results.flatMap(rawEvidence),
    negativeControl: { expectedSuccess, successCount },
  } : {
    status: 'negative', vulnClass: 'race_condition', endpoint, method, confidence: 'low',
    summary: `Concurrent burst (${count}) observed ${successCount} 2xx response(s), expected ≤${expectedSuccess}; no distinct-success anomaly seen at response level.`, details: { count, expectedSuccess, byStatus, distinctBodyHashes: distinctHashes }, evidenceTrafficIds: results.flatMap(rawEvidence), negativeControl: { expectedSuccess, successCount },
  };
  return { ok: true, action: 'race', observations: [obs], coverage: [{ endpoint, method, vulnClass: 'race_condition', status: candidate ? 'candidate' : 'negative', result: `${successCount} successes / ${distinctHashes} bodies`, evidenceTrafficIds: results.flatMap(rawEvidence) }], data: { url, count, expectedSuccess, successCount, byStatus, distinctBodyHashes: distinctHashes, results: summaries.map((s) => ({ status: s.status, bytes: s.bytes, bodyHash: s.bodyHash, trafficId: s.trafficId })) }, text: `Race probe (${count} concurrent ${method} ${redactUrl(url)}): ${successCount} 2xx responses, ${distinctHashes} distinct body hashes — ${candidate ? 'candidate anomaly' : 'no anomaly'}.` };
}

async function ssrfProbe(url: string, args: Record<string, unknown>, ctx: HttpToolContext): Promise<TestActionOutput> {
  const param = String(args.parameter ?? '').trim();
  if (!param) throw new Error('parameter is required for ssrf_probe');
  const location = String(args.location ?? 'query');
  const method = String(args.method ?? 'GET').toUpperCase();
  const base: HttpToolParams = { method, url, body: args.body as string | undefined, headers: args.headers as Record<string, string> | undefined, session: args.session as string | undefined, follow_redirects: false };
  const c = canary('ssrf');
  let listenHost = '127.0.0.1';
  let listenPort = 0;
  const hits: Array<{ path: string; method: string; ua: string; ts: string }> = [];
  const targetIsLocal = (() => { try { const h = new URL(url).hostname; return ['127.0.0.1', 'localhost', '::1'].includes(h); } catch { return false; } })();
  if (args.callback_url) {
    // Explicit callback URL (e.g. authorized OAST collaborator) is injected as-is.
    const callback = String(args.callback_url);
    const res = await send(ctx, mutateRequest(base, param, location, callback));
    const sum = responseSummary(res);
    return { ok: true, action: 'ssrf_probe', observations: [{ status: 'inconclusive', vulnClass: 'ssrf', endpoint: pathOf(url), method, parameter: param, confidence: 'low', summary: 'Callback URL injected; inspect your authorized callback/OAST receiver for interactions to confirm blind SSRF.', details: { callback, attackStatus: sum.status, bytes: sum.bytes }, evidenceTrafficIds: rawEvidence(res) }], coverage: [{ endpoint: pathOf(url), method, vulnClass: 'ssrf', status: 'tested', result: 'callback-injected', notes: `parameter=${param}`, evidenceTrafficIds: rawEvidence(res) }], data: { callback, results: [sum] }, text: 'SSRF callback payload sent. Check the authorized callback receiver for inbound interaction; response alone is inconclusive.' };
  }
  const server = http.createServer((req, res) => {
    hits.push({ path: req.url ?? '/', method: req.method ?? 'GET', ua: String(req.headers['user-agent'] ?? ''), ts: new Date().toISOString() });
    res.writeHead(200, { 'content-type': 'text/plain' }); res.end('drift-ssrf-callback');
  });
  if (targetIsLocal) {
    await new Promise<void>((resolve) => server.listen(0, listenHost, () => resolve()));
    listenPort = (server.address() as { port: number }).port;
  }
  const callbackUrl = listenPort ? `http://${listenHost}:${listenPort}/${c}` : `https://${c}.drift-oast.invalid/`;
  let res: HttpToolResult;
  const ssrfBaseline = await send(ctx, mutateRequest(base, param, location, 'driftBaselineNotAUrl'));
  try {
    res = await send(ctx, mutateRequest(base, param, location, callbackUrl));
    if (listenPort) await new Promise((r) => setTimeout(r, 900));
  } finally {
    await new Promise<void>((resolve) => server.close(() => resolve()));
  }
  const hit = hits.length > 0;
  const sum = responseSummary(res);
  const obs: TestObservation = hit ? {
    status: 'candidate', vulnClass: 'ssrf', endpoint: pathOf(url), method, parameter: param, confidence: 'high',
    summary: `SSRF confirmed: injected URL ${callbackUrl} caused the target to connect back to the DRIFT loopback listener (${hits.length} interaction(s)) — concrete server-side request forgery proof with a harmless callback.`,
    details: { callbackUrl, hits, attackStatus: sum.status, attackBytes: sum.bytes },
    evidenceTrafficIds: [...rawEvidence(ssrfBaseline), ...rawEvidence(res)],
    negativeControl: { callbackHitWithoutInjection: false, callbackUrl, baselineStatus: ssrfBaseline.status, baselineTrafficId: ssrfBaseline.traffic_id },
  } : {
    status: 'negative', vulnClass: 'ssrf', endpoint: pathOf(url), method, parameter: param, confidence: 'low',
    summary: listenPort ? `No callback interaction observed on the DRIFT loopback listener after injecting ${callbackUrl}; in-band response was HTTP ${sum.status}. Blind SSRF via other protocols/out-of-band channels is not ruled out.` : 'Target is remote; loopback callback cannot reach this DRIFT instance. Provide callback_url (authorized OAST endpoint) for blind SSRF confirmation or test in-band response differences.',
    details: { callbackUrl, hits, attackStatus: sum.status, attackBytes: sum.bytes, targetIsLocal }, evidenceTrafficIds: [...rawEvidence(ssrfBaseline), ...rawEvidence(res)], negativeControl: { callbackHits: 0, baselineStatus: ssrfBaseline.status },
  };
  return { ok: true, action: 'ssrf_probe', observations: [obs], coverage: [{ endpoint: pathOf(url), method, vulnClass: 'ssrf', status: hit ? 'candidate' : 'negative', result: hit ? 'callback-hit' : 'no-callback', notes: `parameter=${param}`, evidenceTrafficIds: rawEvidence(res) }], data: { callbackUrl, hits, attackSummary: sum }, text: hit ? `SSRF candidate: callback listener received ${hits.length} request(s) from target after injecting ${callbackUrl}.` : `SSRF probe for parameter "${param}": no loopback callback observed (HTTP ${sum.status}).` };
}

async function diffAction(args: Record<string, unknown>, ctx: HttpToolContext): Promise<TestActionOutput> {
  const url = String(args.url ?? '').trim();
  if (!url) throw new Error('url is required for diff');
  const method = String(args.method ?? 'GET').toUpperCase();
  const base: HttpToolParams = { method, url, body: args.body as string | undefined, headers: args.headers as Record<string, string> | undefined, session: args.session as string | undefined, follow_redirects: false };
  let baselineReq = base; let attackReq = base;
  if (args.parameter) {
    const loc = String(args.location ?? 'query');
    const bv = String(args.baseline_value ?? `driftBaseline${canary('b')}`);
    const av = String(args.attack_value ?? '');
    if (!av) throw new Error('attack_value is required when parameter is provided');
    baselineReq = mutateRequest(base, String(args.parameter), loc, bv);
    attackReq = mutateRequest(base, String(args.parameter), loc, av);
  } else {
    if (args.baseline_url || args.baseline_body || args.baseline_headers) baselineReq = { method: String(args.baseline_method ?? method).toUpperCase(), url: String(args.baseline_url ?? url), body: (args.baseline_body ?? args.body) as string | undefined, headers: (args.baseline_headers ?? args.headers) as Record<string, string> | undefined, session: args.baseline_session ? String(args.baseline_session) : (args.session as string | undefined), follow_redirects: false };
    if (args.attack_url || args.attack_body || args.attack_headers) attackReq = { method: String(args.attack_method ?? method).toUpperCase(), url: String(args.attack_url ?? url), body: (args.attack_body ?? args.body) as string | undefined, headers: (args.attack_headers ?? args.headers) as Record<string, string> | undefined, session: args.attack_session ? String(args.attack_session) : (args.session as string | undefined), follow_redirects: false };
  }
  const bRes = await send(ctx, baselineReq);
  const aRes = await send(ctx, attackReq);
  // Optional reproduction count to measure stability / noise.
  const repeats = Math.min(5, Math.max(0, Number(args.repeats ?? 0) || 0));
  const repeatHashes: string[] = [];
  for (let i = 0; i < repeats; i++) repeatHashes.push(String(responseSummary(await send(ctx, baselineReq)).bodyHash));
  const b = responseSummary(bRes); const a = responseSummary(aRes);
  const differences: Record<string, unknown> = {};
  for (const key of ['status', 'bytes', 'contentType', 'title', 'bodyHash', 'normalizedBodyHash', 'location', 'jsonKeys']) {
    if (JSON.stringify(b[key]) !== JSON.stringify(a[key])) differences[key] = { baseline: b[key], attack: a[key] };
  }
  const stableBaseline = repeatHashes.length ? repeatHashes.every((h) => h === b.bodyHash) : true;
  const meaningful = Boolean(differences.status || differences.bodyHash || differences.bytes || differences.location);
  const endpoint = pathOf(bRes.final_url ?? url);
  const obs: TestObservation = {
    status: meaningful ? 'candidate' : 'negative', vulnClass: String(args.vuln_class ?? 'differential'), endpoint, method, parameter: args.parameter ? String(args.parameter) : undefined,
    confidence: meaningful && stableBaseline ? 'medium' : meaningful ? 'low' : 'medium',
    summary: meaningful ? `Differential response detected (${Object.keys(differences).join(', ')}) between control and attack requests${args.parameter ? ` for parameter "${String(args.parameter)}"` : ''}.${stableBaseline ? '' : ' Control response was not perfectly stable across repeats; treat as low confidence.'}` : 'No meaningful response difference between baseline and attack request.',
    details: { baseline: b, attack: a, differences, stableBaseline, repeatHashes, baselineRequest: redactReq(baselineReq), attackRequest: redactReq(attackReq) },
    evidenceTrafficIds: [...rawEvidence(bRes), ...rawEvidence(aRes)],
    negativeControl: { baseline: b, repeats, stableBaseline },
  };
  return { ok: true, action: 'diff', observations: [obs], coverage: [{ endpoint, method, vulnClass: String(args.vuln_class ?? 'differential'), identity: String(args.attack_session ?? args.session ?? 'default'), status: meaningful ? 'candidate' : 'negative', result: meaningful ? Object.keys(differences).join(',') : 'no-difference', notes: args.parameter ? `parameter=${String(args.parameter)}` : undefined, evidenceTrafficIds: [...rawEvidence(bRes), ...rawEvidence(aRes)] }], data: { baseline: b, attack: a, differences, stableBaseline, repeats }, text: obs.summary };
}

function redactReq(req: HttpToolParams): Record<string, unknown> {
  return { method: req.method ?? 'GET', url: redactUrl(req.url), headers: req.headers ? Object.fromEntries(Object.entries(req.headers).map(([k, v]) => [/authorization|cookie|api-key|token|secret/i.test(k) ? k : k, /authorization|cookie|api-key|token|secret/i.test(k) ? '[REDACTED]' : v])) : undefined, bodyPreview: req.body ? String(req.body).slice(0, 300) : undefined };
}

export async function runHuntingAction(action: string, args: Record<string, unknown>, ctx: HttpToolContext): Promise<TestActionOutput> {
  const url = String(args.url ?? '').trim();
  if (['diff'].includes(action)) return diffAction(args, ctx);
  if (['xss_scan'].includes(action)) { if (!url) throw new Error('url is required'); return xssScan(url, args, ctx); }
  if (['sqli_scan', 'nosqli_scan', 'ssti_scan', 'command_injection', 'path_traversal'].includes(action)) { if (!url) throw new Error('url is required'); return injectionScan(action, url, args, ctx); }
  if (['open_redirect', 'cors', 'host_header', 'cache_probe', 'hpp', 'prototype_pollution'].includes(action)) { if (!url) throw new Error('url is required'); return genericScan(action, url, args, ctx); }
  if (action === 'ssrf_probe') { if (!url) throw new Error('url is required'); return ssrfProbe(url, args, ctx); }
  if (action === 'authz_matrix') return authzMatrix(args, ctx);
  if (action === 'mass_assignment') return massAssignment(args, ctx);
  if (action === 'idor_scan') return idorScan(args, ctx);
  if (action === 'session_compare' || action === 'tenant_compare') return sessionCompare(args, ctx);
  if (action === 'workflow') return workflowRun(args, ctx);
  if (action === 'race') return raceTest(args, ctx);
  throw new Error(`Unknown test action "${action}". Supported: diff, xss_scan, sqli_scan, nosqli_scan, ssti_scan, command_injection, path_traversal, open_redirect, cors, host_header, cache_probe, hpp, prototype_pollution, ssrf_probe, authz_matrix, idor_scan, session_compare, tenant_compare, mass_assignment, workflow, race.`);
}
