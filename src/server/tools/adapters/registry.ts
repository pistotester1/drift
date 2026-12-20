import { URL } from 'node:url';
import type { AdapterBuildContext, AdapterBuildResult, AdapterDefinition, AdapterParsed, AdapterRawObservation } from './types.js';

function strList(v: unknown): string[] {
  if (Array.isArray(v)) return v.map(String).map((s) => s.trim()).filter(Boolean);
  if (typeof v === 'string') return v.split(/[\s,]+/).map((s) => s.trim()).filter(Boolean);
  return [];
}
function clampInt(v: unknown, min: number, max: number, fallback: number): number {
  const n = Number(v);
  return Number.isFinite(n) ? Math.min(max, Math.max(min, Math.round(n))) : fallback;
}
function baseTargetUrl(input: Record<string, unknown>): string {
  const url = String(input.url ?? '').trim();
  if (!url) throw new Error('url is required');
  let u: URL;
  try { u = new URL(url); } catch { throw new Error('url must be a valid absolute URL'); }
  if (!['http:', 'https:'].includes(u.protocol)) throw new Error('url must be http(s)');
  return u.toString();
}
function parseJsonLines(text: string): { rows: Record<string, unknown>[]; badLines: number } {
  const rows: Record<string, unknown>[] = [];
  let badLines = 0;
  for (const line of text.split(/\r?\n/)) {
    const trimmed = line.trim();
    if (!trimmed || trimmed.startsWith('[') || trimmed.startsWith('{') && trimmed.endsWith(']')) continue;
    if (!trimmed.startsWith('{')) continue;
    try {
      const parsed = JSON.parse(trimmed);
      if (Array.isArray(parsed)) {
        for (const p of parsed) if (p && typeof p === 'object') rows.push(p as Record<string, unknown>);
      } else if (parsed && typeof parsed === 'object') {
        rows.push(parsed as unknown as Record<string, unknown>);
      }
    } catch { badLines++; }
  }
  if (!rows.length) {
    try {
      const parsed = JSON.parse(text);
      if (Array.isArray(parsed)) return { rows: parsed.filter((x) => x && typeof x === 'object') as unknown as Record<string, unknown>[], badLines };
      if (parsed && typeof parsed === 'object') {
        const obj = parsed as Record<string, unknown>;
        if (Array.isArray(obj.results)) return { rows: obj.results.filter((x: unknown) => x && typeof x === 'object') as Record<string, unknown>[], badLines };
        return { rows: [obj], badLines };
      }
    } catch { /* not json */ }
  }
  return { rows, badLines };
}

function emptyParsed(format: AdapterParsed['format']): AdapterParsed {
  return { format, observations: [], assets: [], results: [], stats: {}, warnings: [] };
}

const nuclei: AdapterDefinition = {
  name: 'nuclei', title: 'nuclei', binary: 'nuclei', versionArgs: ['-version'],
  description: 'Template-based HTTP checks using an operator-installed local template directory (no cloud upload, no interactsh, no code/DAST templates).',
  license: 'MIT', capabilities: ['template-checks', 'http-cve', 'misconfig', 'exposure-templates'], proxies: true,
  allowedInputKeys: ['url', 'severity', 'templates', 'tags', 'excludeTags', 'rateLimit', 'threads', 'timeoutSeconds', 'maxTemplates', 'headers'],
  build(ctx) {
    const url = baseTargetUrl(ctx.input);
    const templates = String(ctx.input.templates ?? '').trim();
    if (!templates) throw new Error('templates directory is required (operator-configured local template directory; pass templates or set DRIFT_NUCLEI_TEMPLATES_DIR)');
    if (!ctx.proxyUrl) throw new Error('egress proxy unavailable');
    const argv = ['-u', url, '-t', templates, '-jsonl', '-silent', '-nc', '-ni', '-duc', '-proxy', ctx.proxyUrl, '-rl', String(clampInt(ctx.input.rateLimit, 1, Math.max(1, ctx.limits.requestsPerSecond), Math.min(25, ctx.limits.requestsPerSecond))), '-c', String(clampInt(ctx.input.threads, 1, ctx.limits.maxConcurrentPerHost, 4)), '-timeout', String(clampInt(ctx.input.timeoutSeconds, 2, 60, 10)), '-retries', '0', '-or', '-ot'];
    const sev = strList(ctx.input.severity);
    if (sev.length) argv.push('-severity', sev.join(','));
    const tags = strList(ctx.input.tags);
    if (tags.length) argv.push('-tags', tags.join(','));
    const ex = strList(ctx.input.excludeTags);
    if (ex.length) argv.push('-etags', ex.join(','));
    if (ctx.input.headers && typeof ctx.input.headers === 'object') {
      for (const [k, v] of Object.entries(ctx.input.headers as Record<string, string>).slice(0, 10)) {
        if (!/^[A-Za-z0-9-]+$/.test(k)) continue;
        if (/authorization|cookie|proxy/i.test(k)) throw new Error(`header ${k} is not allowed in nuclei adapter input; use drift_http for authenticated replay`);
        argv.push('-H', `${k}: ${String(v).replace(/[\r\n]/g, '')}`);
      }
    }
    return { argv, scopeTargets: [{ kind: 'url', value: url }], proxies: true, summary: `nuclei template scan of ${url}` };
  },
  parse(stdout) {
    const out = emptyParsed('jsonl');
    const { rows, badLines } = parseJsonLines(stdout);
    out.stats.records = rows.length; out.stats.badLines = badLines;
    if (badLines) out.warnings.push(`${badLines} malformed nuclei JSON line(s) ignored`);
    for (const row of rows) {
      const info = (row.info ?? {}) as Record<string, unknown>;
      const matched = String(row['matched-at'] ?? row.host ?? row.url ?? '');
      if (!matched) continue;
      const sevRaw = String(info.severity ?? row.severity ?? 'info').toLowerCase();
      const severity = ['critical', 'high', 'medium', 'low', 'info'].includes(sevRaw) ? sevRaw as AdapterRawObservation['severity'] : 'info';
      const templateId = String(row['template-id'] ?? row.templateID ?? row['template-id'] ?? 'unknown');
      const name = String(info.name ?? templateId);
      const extracted = Array.isArray(row['extracted-results']) ? (row['extracted-results'] as unknown[]).map(String) : [];
      const obs: AdapterRawObservation = {
        title: `${name} (${templateId})`, vulnClass: String((info.tags as unknown[] | undefined)?.map(String).find((t) => ['xss', 'sqli', 'ssrf', 'cve', 'cors', 'exposure', 'misconfiguration', 'default-login', 'takeover'].includes(t)) ?? 'nuclei_template').replace(/-/g, '_'),
        severity, confidence: severity === 'critical' || severity === 'high' ? 'medium' : 'low',
        endpoint: matched.split('?')[0] ?? matched, method: String(row['type'] ?? 'GET').toUpperCase() === 'HTTP' ? 'GET' : 'GET',
        summary: `External nuclei template match "${templateId}": ${String(info.description ?? info.name ?? '').replace(/\s+/g, ' ').slice(0, 500)}${extracted.length ? ` Extracted: ${extracted.join(', ').slice(0, 300)}` : ''} (lead only — independently validate with fresh evidence before saving/confirming).`,
        details: { templateId, templatePath: row['template-path'] ?? null, matchedAt: matched, extractedResults: extracted.slice(0, 20), tags: info.tags ?? [], references: info.reference ?? [], classification: info.classification ?? null, curlCommandStoredInArtifact: Boolean(row['curl-command']) },
        status: 'candidate',
      };
      out.observations.push(obs);
      out.results.push({ templateId, severity, matchedAt: matched, extractedResults: extracted.slice(0, 20) });
    }
    return out;
  },
};

const httpx: AdapterDefinition = {
  name: 'httpx', title: 'httpx', binary: 'httpx', versionArgs: ['-version'],
  description: 'HTTP probing, tech detection and TLS metadata via ProjectDiscovery httpx routed through the DRIFT egress proxy.',
  license: 'MIT', capabilities: ['http-probe', 'tech-detect', 'tls-metadata', 'status-codes'], proxies: true,
  allowedInputKeys: ['url', 'urls', 'followRedirects', 'tech', 'tls', 'headers', 'rateLimit', 'threads', 'timeoutSeconds'],
  build(ctx) {
    const urls = [...new Set([baseTargetUrl(ctx.input), ...strList(ctx.input.urls)])].slice(0, 20);
    for (const u of urls) { try { const p = new URL(u); if (!['http:', 'https:'].includes(p.protocol)) throw new Error('bad'); } catch { throw new Error(`invalid target URL: ${u}`); } }
    if (!ctx.proxyUrl) throw new Error('egress proxy unavailable');
    const file = 'httpx-targets.txt';
    const argv = ['-l', file, '-json', '-silent', '-nc', '-duc', '-proxy', ctx.proxyUrl, '-timeout', String(clampInt(ctx.input.timeoutSeconds, 2, 60, 10)), '-retries', '0', '-rl', String(clampInt(ctx.input.rateLimit, 1, Math.max(1, ctx.limits.requestsPerSecond), Math.min(20, ctx.limits.requestsPerSecond))), '-c', String(clampInt(ctx.input.threads, 1, ctx.limits.maxConcurrentPerHost, 4)), '-sc', '-title', '-td', '-server', '-ip', '-cname', '-cdn', '-tls-grab', '-silent'];
    if (ctx.input.followRedirects) argv.push('-fr');
    if (ctx.input.headers && typeof ctx.input.headers === 'object') for (const [k, v] of Object.entries(ctx.input.headers as Record<string, string>).slice(0, 10)) if (/^[A-Za-z0-9-]+$/.test(k) && !/authorization|cookie|proxy/i.test(k)) argv.push('-H', `${k}: ${String(v).replace(/[\r\n]/g, '')}`);
    return { argv, files: { [file]: urls.join('\n') + '\n' }, scopeTargets: urls.map((u) => ({ kind: 'url' as const, value: u })), proxies: true, summary: `httpx probe of ${urls.length} URL(s)` };
  },
  parse(stdout) {
    const out = emptyParsed('jsonl');
    const { rows, badLines } = parseJsonLines(stdout);
    out.stats.records = rows.length; out.stats.badLines = badLines;
    const seen = new Set<string>();
    for (const row of rows) {
      const url = String(row.url ?? row.input ?? '');
      if (!url) continue;
      let host = String(row.host ?? row.input ?? '');
      try { host = new URL(url).hostname; } catch { /* keep */ }
      if (host) out.assets.push({ type: /^\d+\.\d+\.\d+\.\d+$/.test(host) || host.includes(':') ? 'ip' : 'domain', value: host, name: host });
      try { const u = new URL(url); out.assets.push({ type: 'endpoint', value: `${u.origin}${u.pathname}`, name: `${row.method ?? 'GET'} ${u.pathname}`, metadata: { status: row.status_code ?? null, title: row.title ?? '', tech: row.tech ?? [], webserver: row.webserver ?? null } }); } catch { /* ignore */ }
      for (const tech of Array.isArray(row.tech) ? row.tech : []) out.assets.push({ type: 'technology', value: String(tech), name: String(tech), metadata: { url } });
      if (row.tls && typeof row.tls === 'object') out.assets.push({ type: 'certificate', value: `${host}:${row.port ?? 443}`, name: String((row.tls as Record<string, unknown>).subject_cn ?? host), metadata: row.tls as Record<string, unknown> });
      const key = `${url}|${row.status_code ?? ''}`;
      if (seen.has(key)) continue; seen.add(key);
      out.results.push({ url, input: row.input ?? null, status: row.status_code ?? null, title: row.title ?? null, tech: row.tech ?? [], webserver: row.webserver ?? null, contentType: row.content_type ?? null, contentLength: row.content_length ?? null, host, port: row.port ?? null, scheme: row.scheme ?? null, tls: row.tls ? { subject_cn: (row.tls as any).subject_cn ?? null, issuer_cn: (row.tls as any).issuer_cn ?? null, not_after: (row.tls as any).not_after ?? null } : null, cdn: row.cdn ?? null, hash: row.hash ?? null, failed: Boolean(row.failed) });
    }
    out.stats.hosts = out.results.length;
    return out;
  },
};

const subfinder: AdapterDefinition = {
  name: 'subfinder', title: 'subfinder', binary: 'subfinder', versionArgs: ['-version'],
  description: 'Passive subdomain discovery (third-party OSINT sources; requires explicit allow_passive_osint and results are never auto-added to scope).',
  license: 'MIT', capabilities: ['passive-subdomains'], proxies: false, passiveOptIn: true,
  allowedInputKeys: ['domain', 'url', 'allow_passive_osint', 'sources', 'timeoutSeconds', 'maxTimeSeconds'],
  build(ctx) {
    if (ctx.input.allow_passive_osint !== true) throw new Error('subfinder queries third-party passive sources and requires explicit allow_passive_osint=true (operator opt-in).');
    let domain = String(ctx.input.domain ?? '').trim().toLowerCase();
    if (!domain && ctx.input.url) { try { domain = new URL(String(ctx.input.url)).hostname.toLowerCase(); } catch { /* ignore */ } }
    if (!domain || !/^[a-z0-9.-]+$/.test(domain)) throw new Error('valid domain is required');
    const argv = ['-d', domain, '-json', '-silent', '-max-time', String(clampInt(ctx.input.maxTimeSeconds, 5, 120, 30))];
    const sources = strList(ctx.input.sources);
    if (sources.length) argv.push('-s', sources.join(','));
    return { argv, scopeTargets: [{ kind: 'dns', value: domain }], proxies: false, summary: `subfinder passive discovery for ${domain}` };
  },
  parse(stdout) {
    const out = emptyParsed('jsonl');
    const { rows, badLines } = parseJsonLines(stdout);
    out.stats.records = rows.length; out.stats.badLines = badLines;
    for (const row of rows) {
      const host = String(row.host ?? row.input ?? row.domain ?? '').toLowerCase();
      if (!host) continue;
      out.assets.push({ type: 'domain', value: host, name: host, metadata: { source: row.source ?? null, input: row.input ?? null, passive: true } });
      out.results.push({ host, source: row.source ?? null, input: row.input ?? null });
    }
    return out;
  },
};

const katana: AdapterDefinition = {
  name: 'katana', title: 'katana', binary: 'katana', versionArgs: ['-version'],
  description: 'JS-aware crawling and endpoint/form extraction via katana routed through the DRIFT egress proxy (no headless mode, raw bodies omitted).',
  license: 'MIT', capabilities: ['crawl', 'js-crawl', 'form-extraction', 'endpoint-discovery'], proxies: true,
  allowedInputKeys: ['url', 'depth', 'jsCrawl', 'forms', 'knownFiles', 'rateLimit', 'threads', 'timeoutSeconds', 'maxDurationSeconds'],
  build(ctx) {
    const url = baseTargetUrl(ctx.input);
    if (!ctx.proxyUrl) throw new Error('egress proxy unavailable');
    const argv = ['-u', url, '-jsonl', '-silent', '-nc', '-or', '-ob', '-proxy', ctx.proxyUrl, '-d', String(clampInt(ctx.input.depth, 0, 3, 2)), '-timeout', String(clampInt(ctx.input.timeoutSeconds, 2, 60, 10)), '-rl', String(clampInt(ctx.input.rateLimit, 1, Math.max(1, ctx.limits.requestsPerSecond), Math.min(20, ctx.limits.requestsPerSecond))), '-c', String(clampInt(ctx.input.threads, 1, ctx.limits.maxConcurrentPerHost, 3))];
    if (ctx.input.jsCrawl !== false) argv.push('-jc');
    if (ctx.input.forms !== false) argv.push('-fx');
    if (ctx.input.knownFiles) argv.push('-kf', 'all');
    return { argv, scopeTargets: [{ kind: 'url', value: url }], proxies: true, summary: `katana crawl of ${url} (depth ${clampInt(ctx.input.depth, 0, 3, 2)})` };
  },
  parse(stdout) {
    const out = emptyParsed('jsonl');
    const { rows, badLines } = parseJsonLines(stdout);
    out.stats.records = rows.length; out.stats.badLines = badLines;
    const seen = new Set<string>();
    for (const row of rows) {
      const reqObj = row.request as Record<string, unknown> | undefined;
      const endpoint = String(row.endpoint ?? row.url ?? reqObj?.endpoint ?? reqObj?.url ?? '');
      if (!endpoint || seen.has(endpoint)) continue; seen.add(endpoint);
      let path = endpoint;
      try { const u = new URL(endpoint); path = u.pathname + u.search; out.assets.push({ type: 'endpoint', value: `${u.origin}${u.pathname}`, name: path, metadata: { source: 'katana', method: (row.request as Record<string, unknown> | undefined)?.method ?? row.method ?? null, tag: row.tag ?? null } }); } catch { /* ignore */ }
      out.results.push({ endpoint: path.length > 400 ? path.slice(0, 400) : path, method: String((row.request as Record<string, unknown> | undefined)?.method ?? row.method ?? 'GET').toUpperCase(), source: row.source ?? null, tag: row.tag ?? null });
    }
    return out;
  },
};

const naabu: AdapterDefinition = {
  name: 'naabu', title: 'naabu', binary: 'naabu', versionArgs: ['-version'],
  description: 'TCP connect port discovery via naabu (forced -scan-type c, no passive Shodan, no nmap-cli; inputs/outputs scope-filtered).',
  license: 'MIT', capabilities: ['port-discovery'], proxies: false,
  allowedInputKeys: ['host', 'url', 'ports', 'rateLimit', 'threads', 'timeoutSeconds', 'topPorts'],
  build(ctx) {
    let host = String(ctx.input.host ?? '').trim();
    if (!host && ctx.input.url) { try { host = new URL(String(ctx.input.url)).hostname; } catch { /* ignore */ } }
    if (!host || /[^a-zA-Z0-9:.\-\[\]]/.test(host)) throw new Error('valid host is required');
    const ports = ctx.input.ports ? strList(ctx.input.ports).join(',') : '';
    if (!ports) throw new Error('explicit ports are required (e.g. "80,443" or "8000-8010") so every probed port can be scope-validated');
    if (!/^[0-9,\-]+$/.test(ports)) throw new Error('ports must be comma-separated numbers/ranges');
    const argv = ['-host', host, '-p', ports, '-scan-type', 'c', '-json', '-silent', '-rate', String(clampInt(ctx.input.rateLimit, 1, 100, 25)), '-c', String(clampInt(ctx.input.threads, 1, 25, 5)), '-timeout', String(clampInt(ctx.input.timeoutSeconds, 1, 30, 5)), '-retries', '0', '-warm-up-time', '1'];
    return { argv, scopeTargets: [{ kind: 'host', value: host }], proxies: false, summary: `naabu TCP connect scan of ${host} ports ${ports}` };
  },
  parse(stdout) {
    const out = emptyParsed('jsonl');
    const { rows, badLines } = parseJsonLines(stdout);
    out.stats.records = rows.length; out.stats.badLines = badLines;
    for (const row of rows) {
      const ip = String(row.ip ?? row.host ?? '');
      const port = Number(row.port ?? 0);
      if (!ip || !Number.isInteger(port) || port < 1 || port > 65535) continue;
      out.assets.push({ type: /^\d+\.\d+\.\d+\.\d+$/.test(ip) || ip.includes(':') ? 'ip' : 'domain', value: ip, name: ip });
      out.assets.push({ type: 'service', value: `${ip}:${port}`, name: String(row.service ?? ''), metadata: { port, host: row.host ?? ip, source: 'naabu' } });
      out.results.push({ host: row.host ?? ip, ip, port, service: row.service ?? null });
    }
    return out;
  },
};

const dnsx: AdapterDefinition = {
  name: 'dnsx', title: 'dnsx', binary: 'dnsx', versionArgs: ['-version'],
  description: 'DNS record resolution and wildcard checks via dnsx (raw DNS packets omitted, answers scope-filtered).',
  license: 'MIT', capabilities: ['dns-records', 'wildcard-check'], proxies: false,
  allowedInputKeys: ['domain', 'domains', 'url', 'recordTypes', 'rateLimit', 'threads', 'timeoutSeconds', 'wildcard'],
  build(ctx) {
    let domains = [...new Set([String(ctx.input.domain ?? '').trim(), ...strList(ctx.input.domains)].filter(Boolean))];
    if (!domains.length && ctx.input.url) { try { domains.push(new URL(String(ctx.input.url)).hostname); } catch { /* ignore */ } }
    if (!domains.length) throw new Error('domain is required');
    if (domains.some((d) => !/^[a-z0-9._-]+$/i.test(d))) throw new Error('invalid domain');
    const file = 'dnsx-domains.txt';
    const types = strList(ctx.input.recordTypes).map((t) => t.toLowerCase()).filter((t) => ['a', 'aaaa', 'cname', 'mx', 'ns', 'txt', 'soa', 'caa', 'ptr', 'srv', 'any'].includes(t));
    const argv = ['-l', file, '-json', '-silent', '-omit-raw', '-rl', String(clampInt(ctx.input.rateLimit, 1, 100, 25)), '-c', String(clampInt(ctx.input.threads, 1, 25, 5)), '-retries', '0'];
    for (const t of types.length ? types : ['a', 'aaaa', 'cname', 'mx', 'ns', 'txt', 'soa', 'caa']) argv.push(`-${t}`);
    if (ctx.input.wildcard) argv.push('-wd', domains[0]!);
    return { argv, files: { [file]: domains.join('\n') + '\n' }, scopeTargets: domains.map((d) => ({ kind: 'dns' as const, value: d })), proxies: false, summary: `dnsx records for ${domains.length} domain(s)` };
  },
  parse(stdout) {
    const out = emptyParsed('jsonl');
    const { rows, badLines } = parseJsonLines(stdout);
    out.stats.records = rows.length; out.stats.badLines = badLines;
    for (const row of rows) {
      const host = String(row.host ?? '');
      if (!host) continue;
      out.assets.push({ type: /^\d+\.\d+\.\d+\.\d+$/.test(host) || host.includes(':') ? 'ip' : 'domain', value: host, name: host });
      for (const key of ['a', 'aaaa']) for (const ip of strList(row[key])) out.assets.push({ type: 'ip', value: ip, name: ip, metadata: { host } });
      for (const key of ['cname', 'mx', 'ns', 'txt', 'soa', 'caa', 'srv']) if (row[key] !== undefined && row[key] !== null) out.results.push({ host, type: key.toUpperCase(), values: Array.isArray(row[key]) ? row[key] : [row[key]], statusCode: row.status_code ?? null, resolver: row.resolver ?? null });
      out.results.push({ host, a: row.a ?? [], aaaa: row.aaaa ?? [], cname: row.cname ?? [], statusCode: row.status_code ?? null });
    }
    // Deduplicate host summary rows.
    out.results = out.results.filter((r, i, arr) => arr.findIndex((x) => JSON.stringify(x) === JSON.stringify(r)) === i).slice(0, 500);
    return out;
  },
};

const ffuf: AdapterDefinition = {
  name: 'ffuf', title: 'ffuf', binary: 'ffuf', versionArgs: ['-V'],
  description: 'Content/parameter fuzzing with ffuf (no --input-cmd, single-wordlist path/query FUZZ only, autocalibration, proxy-pinned).',
  license: 'MIT', capabilities: ['content-fuzzing', 'parameter-fuzzing'], proxies: true,
  allowedInputKeys: ['url', 'wordlist', 'words', 'method', 'headers', 'body', 'rateLimit', 'threads', 'timeoutSeconds', 'autoCalibration', 'matchCodes', 'filterCodes', 'followRedirects', 'maxTimeSeconds'],
  build(ctx) {
    const raw = baseTargetUrl(ctx.input);
    const method = String(ctx.input.method ?? 'GET').toUpperCase();
    if (!['GET', 'POST', 'PUT', 'PATCH', 'DELETE', 'HEAD', 'OPTIONS'].includes(method)) throw new Error('unsupported method');
    if (!raw.includes('FUZZ')) throw new Error('url must contain the FUZZ placeholder in path or query (host/scheme fuzzing is not allowed)');
    let templ: URL;
    try { templ = new URL(raw.replace(/FUZZ/g, 'driftprobe')); } catch { throw new Error('invalid FUZZ URL template'); }
    const parsedOriginal = new URL(raw);
    if (parsedOriginal.hostname.includes('FUZZ') || parsedOriginal.protocol.includes('FUZZ')) throw new Error('FUZZ may only appear in path, query or headers — not host/scheme/port');
    if (!ctx.proxyUrl) throw new Error('egress proxy unavailable');
    let words = Array.isArray(ctx.input.words) ? (ctx.input.words as unknown[]).map(String).filter(Boolean) : String(ctx.input.wordlist ?? '').split(/\r?\n/).map((s) => s.trim()).filter(Boolean);
    if (!words.length) throw new Error('words array or wordlist is required (curated wordlist, max 2000 entries)');
    words = [...new Set(words)].slice(0, 2000);
    if (words.some((w) => /[\r\n]/.test(w))) throw new Error('wordlist entries must be single-line');
    const file = 'ffuf-wordlist.txt';
    const argv = ['-u', raw, '-w', file, '-X', method, '-json', '-noninteractive', '-s', '-x', ctx.proxyUrl, '-rate', String(clampInt(ctx.input.rateLimit, 1, Math.max(1, ctx.limits.requestsPerSecond), Math.min(40, ctx.limits.requestsPerSecond))), '-t', String(clampInt(ctx.input.threads, 1, ctx.limits.maxConcurrentPerHost, 5)), '-timeout', String(clampInt(ctx.input.timeoutSeconds, 2, 60, 10)), '-maxtime', String(clampInt(ctx.input.maxTimeSeconds, 10, 600, 120))];
    if (ctx.input.autoCalibration !== false) argv.push('-ac');
    if (ctx.input.followRedirects) argv.push('-r');
    if (ctx.input.matchCodes) argv.push('-mc', strList(ctx.input.matchCodes).join(','));
    if (ctx.input.filterCodes) argv.push('-fc', strList(ctx.input.filterCodes).join(','));
    if (ctx.input.headers && typeof ctx.input.headers === 'object') for (const [k, v] of Object.entries(ctx.input.headers as Record<string, string>).slice(0, 10)) if (/^[A-Za-z0-9-]+$/.test(k) && !/authorization|cookie|proxy/i.test(k)) argv.push('-H', `${k}: ${String(v).replace(/[\r\n]/g, '')}`);
    if (method !== 'GET' && ctx.input.body !== undefined) argv.push('-d', String(ctx.input.body));
    return { argv, files: { [file]: words.join('\n') + '\n' }, scopeTargets: [{ kind: 'url', value: templ.toString() }], proxies: true, summary: `ffuf ${method} fuzz of ${raw} (${words.length} words)` };
  },
  parse(stdout) {
    const out = emptyParsed('jsonl');
    const { rows, badLines } = parseJsonLines(stdout);
    out.stats.records = rows.length; out.stats.badLines = badLines;
    for (const row of rows) {
      const url = String(row.url ?? '');
      if (!url) continue;
      const status = Number(row.status ?? 0);
      const classification = status === 401 || status === 403 ? 'protected' : [301, 302, 307, 308].includes(status) ? 'redirect' : status === 200 ? 'found' : status > 0 ? 'interesting' : 'unknown';
      out.results.push({ url, input: row.input ?? null, position: row.position ?? null, status, length: row.length ?? null, words: row.words ?? null, lines: row.lines ?? null, contentType: row['content-type'] ?? null, redirectLocation: row.redirectlocation ?? null, durationMs: row.duration ?? null, classification, host: row.host ?? null });
      try { const u = new URL(url); out.assets.push({ type: 'endpoint', value: `${u.origin}${u.pathname}`, name: u.pathname + u.search, metadata: { source: 'ffuf', status, bytes: row.length ?? null } }); } catch { /* ignore */ }
      if (classification === 'found' || classification === 'redirect' || classification === 'protected') {
        out.observations.push({ title: `ffuf discovered ${url} (HTTP ${status})`, vulnClass: 'content_discovery', severity: 'info', confidence: 'low', endpoint: url.split('?')[0] ?? url, method: 'GET', summary: `ffuf found HTTP ${status} (${row.length ?? '?'} bytes) for fuzzed URL; validate whether content is sensitive or actionable before saving a finding.`, details: { input: row.input, status, length: row.length, contentType: row['content-type'] ?? null, redirectLocation: row.redirectlocation ?? null }, status: 'inconclusive' });
      }
    }
    return out;
  },
};

const semgrep: AdapterDefinition = {
  name: 'semgrep', title: 'semgrep', binary: 'semgrep', versionArgs: ['--version'],
  description: 'Local source SAST using semgrep OSS with local rule config only (no registry/auto, metrics off, code_path confined to task workspace).',
  license: 'LGPL-2.1 (external process only)', capabilities: ['sast', 'source-review'], proxies: false,
  allowedInputKeys: ['codePath', 'config', 'severity', 'maxTargetBytes', 'timeoutSeconds', 'exclude'],
  build(ctx) {
    const codePath = String(ctx.input.codePath ?? '').trim();
    const config = String(ctx.input.config ?? '').trim();
    if (!codePath) throw new Error('codePath is required (directory relative to the task workspace containing source code)');
    if (!config) throw new Error('config is required (local semgrep rule YAML file relative to the task workspace; registry/auto configs are not allowed)');
    if (/^p\//.test(config) || /auto/i.test(config) || /^https?:/i.test(config)) throw new Error('only local rule config files are allowed (no registry/auto/URL configs)');
    if (pathTraversalRisk(codePath) || pathTraversalRisk(config)) throw new Error('codePath/config must be relative paths inside the task workspace');
    const argv = ['scan', '--config', config, '--json', '--metrics=off', '--oss-only', '--timeout', String(clampInt(ctx.input.timeoutSeconds, 5, 120, 30)), '--max-target-bytes', String(clampInt(ctx.input.maxTargetBytes, 100_000, 5_000_000, 1_000_000)), '--jobs', '1'];
    const sev = strList(ctx.input.severity).map((x) => x.toUpperCase()).filter((x) => ['ERROR', 'WARNING', 'INFO'].includes(x));
    if (sev.length) argv.push('--severity', sev.join(','));
    for (const ex of strList(ctx.input.exclude).slice(0, 10)) argv.push('--exclude', ex);
    argv.push(codePath);
    return { argv, scopeTargets: [], proxies: false, summary: `semgrep local scan of ${codePath} using ${config}` };
  },
  parse(stdout) {
    const out = emptyParsed('json');
    try {
      const data = JSON.parse(stdout) as Record<string, unknown>;
      const results = Array.isArray(data.results) ? (data.results as Array<Record<string, unknown>>) : [];
      const errors = Array.isArray(data.errors) ? data.errors : [];
      out.stats.records = results.length; out.stats.errors = errors.length; out.stats.pathsScanned = (data.paths as { scanned?: unknown[] } | undefined)?.scanned?.length ?? null;
      for (const r of results.slice(0, 500)) {
        const extra = (r.extra ?? {}) as Record<string, unknown>;
        const severityRaw = String(extra.severity ?? 'WARNING').toLowerCase();
        const severity = severityRaw === 'error' ? 'high' : severityRaw === 'warning' ? 'medium' : 'low';
        const pathStr = String(r.path ?? '');
        const start = (r.start as Record<string, unknown> | undefined)?.line ?? null;
        out.observations.push({ title: `Semgrep: ${String(extra.message ?? r.check_id ?? 'rule match').slice(0, 120)}`, vulnClass: String((extra.metadata as Record<string, unknown> | undefined)?.category ?? 'sast').toString().toLowerCase().replace(/[^a-z0-9_]/g, '_').slice(0, 40) || 'sast', severity: severity as AdapterRawObservation['severity'], confidence: 'medium', endpoint: `${pathStr}${start ? `:${start}` : ''}`, method: 'SOURCE', summary: `Static analysis match ${String(r.check_id ?? '')} at ${pathStr}:${start ?? '?'} (${severityRaw}). ${String(extra.message ?? '').slice(0, 500)}`, details: { checkId: r.check_id ?? null, path: pathStr, startLine: start, endLine: (r.end as Record<string, unknown> | undefined)?.line ?? null, lines: String(extra.lines ?? '').slice(0, 1000), metadata: extra.metadata ?? {}, fingerprint: extra.fingerprint ?? null }, status: 'candidate' });
        out.results.push({ checkId: r.check_id ?? null, path: pathStr, line: start, severity, message: String(extra.message ?? '').slice(0, 300), fingerprint: extra.fingerprint ?? null });
      }
    } catch { out.warnings.push('semgrep output was not valid JSON'); }
    return out;
  },
};

const zap: AdapterDefinition = {
  name: 'zap', title: 'ZAP baseline', binary: 'zap-baseline.py', binaryAliases: ['zap-baseline', 'zap.sh'], versionArgs: ['--version'],
  description: 'OWASP ZAP baseline passive scan wrapper (JSON report parser; requires operator-configured ZAP install and egress proxy configuration in ZAP).',
  license: 'Apache-2.0', capabilities: ['passive-scan', 'baseline'], proxies: true,
  allowedInputKeys: ['url', 'minutes', 'level', 'configFile'],
  build(ctx) {
    const url = baseTargetUrl(ctx.input);
    const report = 'zap-report.json';
    const argv = ['-t', url, '-J', report, '-I', '-m', String(clampInt(ctx.input.minutes, 1, 10, 2)), '-T', '180', '-l', ['PASS', 'IGNORE', 'WARN', 'FAIL'].includes(String(ctx.input.level).toUpperCase()) ? String(ctx.input.level).toUpperCase() : 'WARN'];
    return { argv, scopeTargets: [{ kind: 'url', value: url }], proxies: true, summary: `ZAP baseline passive scan of ${url}` };
  },
  parse(stdout) {
    // ZAP baseline writes the JSON report to a file; service merges that file into stdout when present.
    const out = emptyParsed('json');
    let data: Record<string, unknown>;
    try { data = JSON.parse(stdout) as Record<string, unknown>; } catch { out.warnings.push('ZAP baseline JSON report not found/invalid; check proxy configuration and report path.'); return out; }
    const sites = Array.isArray(data.site) ? (data.site as Array<Record<string, unknown>>) : [];
    for (const site of sites) {
      for (const alert of Array.isArray(site.alerts) ? (site.alerts as Array<Record<string, unknown>>) : []) {
        const risk = String(alert.riskcode ?? alert.riskdesc ?? '0');
        const severity = risk === '3' || /high/i.test(risk) ? 'high' : risk === '2' || /medium/i.test(risk) ? 'medium' : risk === '1' || /low/i.test(risk) ? 'low' : 'info';
        const name = String(alert.alert ?? alert.name ?? 'ZAP alert');
        const instances = Array.isArray(alert.instances) ? (alert.instances as Array<Record<string, unknown>>) : [];
        for (const inst of instances.slice(0, 20)) {
          const uri = String(inst.uri ?? site['@name'] ?? '');
          if (!uri) continue;
          out.observations.push({ title: `ZAP: ${name}`, vulnClass: String(name).toLowerCase().includes('cors') ? 'cors' : /header|policy|cookie/i.test(name) ? 'security_misconfiguration' : String(name).toLowerCase().replace(/[^a-z0-9]+/g, '_').slice(0, 40) || 'zap', severity: severity as AdapterRawObservation['severity'], confidence: String(alert.confidence ?? '').toLowerCase() === 'high' ? 'medium' : 'low', endpoint: uri.split('?')[0] ?? uri, method: String(inst.method ?? 'GET').toUpperCase(), parameter: inst.param ? String(inst.param) : undefined, summary: `ZAP passive baseline alert "${name}" on ${uri} (${String(alert.confidence ?? 'unknown')} confidence). ${String(alert.desc ?? '').replace(/<[^>]+>/g, ' ').replace(/\s+/g, ' ').slice(0, 500)}`, details: { pluginId: alert.pluginid ?? null, alertRef: alert.alertRef ?? null, risk: alert.riskdesc ?? null, evidence: String(inst.evidence ?? '').slice(0, 500), solution: String(alert.solution ?? '').replace(/<[^>]+>/g, ' ').slice(0, 300), cweId: alert.cweid ?? null }, status: 'candidate' });
          out.results.push({ alert: name, pluginId: alert.pluginid ?? null, risk: alert.riskdesc ?? null, confidence: alert.confidence ?? null, uri, method: inst.method ?? 'GET', param: inst.param ?? null });
        }
      }
    }
    out.stats.records = out.results.length;
    return out;
  },
};

function pathTraversalRisk(p: string): boolean {
  if (!p || p.startsWith('/') || /^[a-zA-Z]:/.test(p)) return true;
  return p.split(/[\\/]/).includes('..');
}

export const ADAPTERS: AdapterDefinition[] = [nuclei, httpx, subfinder, katana, naabu, dnsx, ffuf, semgrep, zap];

export function getAdapter(name: string): AdapterDefinition | undefined {
  return ADAPTERS.find((a) => a.name === name.toLowerCase());
}
