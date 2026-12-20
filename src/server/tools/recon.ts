import dns from 'node:dns/promises';
import net from 'node:net';
import tls from 'node:tls';
import { URL } from 'node:url';
import { executeHttpTool, type HttpToolContext, type HttpToolParams, type HttpToolResult } from './http.js';

export interface ReconContext extends HttpToolContext {}

async function runHttp(ctx: ReconContext, params: HttpToolParams): Promise<HttpToolResult> {
  return executeHttpTool(params, ctx);
}

function normalizeHost(h: string): string {
  return h.trim().toLowerCase().replace(/^\[|\]$/g, '').replace(/\.$/, '');
}

function hostFromInput(hostOrUrl: string): string {
  const raw = hostOrUrl.trim();
  if (/^https?:\/\//i.test(raw)) return normalizeHost(new URL(raw).hostname);
  return normalizeHost(raw);
}

export async function dnsLookup(hostOrUrl: string, types?: string[]): Promise<Record<string, unknown>> {
  const host = hostFromInput(hostOrUrl);
  if (!host) throw new Error('host is required');
  const wanted = (types?.length ? types : ['A', 'AAAA', 'CNAME', 'MX', 'TXT', 'NS', 'CAA']).map((t) => t.toUpperCase());
  const out: Record<string, unknown> = { host, records: {} };
  const records: Record<string, unknown> = {};
  for (const type of wanted) {
    try {
      if (type === 'A') records.A = await dns.resolve4(host);
      else if (type === 'AAAA') records.AAAA = await dns.resolve6(host);
      else if (type === 'CNAME') records.CNAME = await dns.resolveCname(host);
      else if (type === 'MX') records.MX = await dns.resolveMx(host);
      else if (type === 'TXT') records.TXT = (await dns.resolveTxt(host)).map((chunks) => chunks.join(''));
      else if (type === 'NS') records.NS = await dns.resolveNs(host);
      else if (type === 'CAA') records.CAA = await dns.resolveCaa(host);
      else records[type] = `Unsupported record type: ${type}`;
    } catch (err) {
      const code = (err as NodeJS.ErrnoException).code;
      if (code === 'ENODATA' || code === 'ENOTFOUND' || code === 'ENODOMAIN' || code === 'ESERVFAIL') continue;
      records[type] = `error: ${(err as Error).message}`;
    }
  }
  try {
    records.lookup = await dns.lookup(host, { all: true });
  } catch {
    /* ignore */
  }
  out.records = records;
  return out;
}

export async function tlsInfo(hostOrUrl: string, port = 443, timeoutMs = 8000): Promise<Record<string, unknown>> {
  const host = hostFromInput(hostOrUrl);
  return new Promise((resolve, reject) => {
    const socket = tls.connect(
      {
        host,
        port,
        servername: net.isIP(host) ? undefined : host,
        rejectUnauthorized: false,
        timeout: timeoutMs,
      },
      () => {
        try {
          const cert = socket.getPeerCertificate(true);
          const cipher = socket.getCipher();
          const protocol = socket.getProtocol();
          const result: Record<string, unknown> = {
            host,
            port,
            authorized: socket.authorized,
            authorizationError: socket.authorizationError ? String(socket.authorizationError) : null,
            protocol,
            cipher: cipher ? { name: cipher.name, version: cipher.version } : null,
            alpnProtocol: socket.alpnProtocol || null,
            subject: cert.subject ?? null,
            issuer: cert.issuer ?? null,
            subjectAltName: cert.subjectaltname ?? null,
            validFrom: cert.valid_from ?? null,
            validTo: cert.valid_to ?? null,
            serialNumber: cert.serialNumber ?? null,
            fingerprint256: cert.fingerprint256 ?? null,
            bits: cert.bits ?? null,
            weakProtocol: protocol ? /TLSv1(\.[01])?$/.test(protocol) : false,
            daysUntilExpiry: cert.valid_to ? Math.floor((new Date(cert.valid_to).getTime() - Date.now()) / 86400000) : null,
            selfSigned: cert.issuer && cert.subject ? cert.issuer.CN === cert.subject.CN && cert.issuer.O === cert.subject.O : null,
          };
          socket.end();
          resolve(result);
        } catch (err) {
          socket.destroy();
          reject(err);
        }
      },
    );
    socket.on('timeout', () => {
      socket.destroy();
      reject(new Error(`TLS connection timed out after ${timeoutMs}ms`));
    });
    socket.on('error', (err) => reject(err));
  });
}

export const COMMON_PORTS = [21, 22, 23, 25, 53, 80, 110, 143, 443, 445, 1433, 2375, 3000, 3306, 3389, 5000, 5432, 6379, 8000, 8080, 8443, 8888, 9000, 9200, 11211, 27017];

function probePort(host: string, port: number, timeoutMs: number): Promise<{ port: number; open: boolean; service: string }> {
  const service = knownService(port);
  return new Promise((resolve) => {
    const socket = new net.Socket();
    let settled = false;
    const done = (open: boolean) => {
      if (settled) return;
      settled = true;
      socket.destroy();
      resolve({ port, open, service });
    };
    socket.setTimeout(timeoutMs);
    socket.once('connect', () => done(true));
    socket.once('timeout', () => done(false));
    socket.once('error', () => done(false));
    socket.connect(port, host);
  });
}

function knownService(port: number): string {
  const map: Record<number, string> = { 21: 'ftp', 22: 'ssh', 23: 'telnet', 25: 'smtp', 53: 'dns', 80: 'http', 110: 'pop3', 143: 'imap', 443: 'https', 445: 'smb', 1433: 'mssql', 2375: 'docker', 3000: 'http-dev', 3306: 'mysql', 3389: 'rdp', 5000: 'http-dev', 5432: 'postgres', 6379: 'redis', 8000: 'http-dev', 8080: 'http-alt', 8443: 'https-alt', 8888: 'http-alt', 9000: 'http-alt', 9200: 'elasticsearch', 11211: 'memcached', 27017: 'mongodb' };
  return map[port] ?? 'unknown';
}

export async function portScan(host: string, portsInput: number[] | string | undefined, ctx: ReconContext, timeoutMs = 800): Promise<Record<string, unknown>> {
  const hostName = normalizeHost(host);
  let ports: number[];
  if (Array.isArray(portsInput)) ports = portsInput.map(Number);
  else if (typeof portsInput === 'string' && portsInput.trim()) {
    ports = portsInput
      .split(/[,\s]+/)
      .flatMap((part) => {
        const m = part.match(/^(\d+)-(\d+)$/);
        if (m) {
          const a = Number(m[1]);
          const b = Number(m[2]);
          return b >= a && b - a < 100 ? Array.from({ length: b - a + 1 }, (_, i) => a + i) : [];
        }
        return [Number(part)];
      });
  } else {
    ports = [...COMMON_PORTS];
  }
  ports = [...new Set(ports.filter((p) => Number.isInteger(p) && p >= 1 && p <= 65535))].slice(0, 100);
  if (!ports.length) throw new Error('No valid ports specified');
  const allowed: number[] = [];
  const blocked: Array<{ port: number; reason: string }> = [];
  for (const port of ports) {
    const check = await ctx.scope.checkHostPort(hostName, port);
    if (check.allowed) allowed.push(port);
    else blocked.push({ port, reason: check.reason });
  }
  if (!allowed.length) return { host: hostName, error: blocked[0]?.reason ?? 'Target out of scope', blocked };
  const results: Array<{ port: number; open: boolean; service: string }> = [];
  const concurrency = 20;
  let idx = 0;
  async function worker() {
    while (idx < allowed.length) {
      const p = allowed[idx++];
      results.push(await probePort(hostName, p, timeoutMs));
    }
  }
  await Promise.all(Array.from({ length: Math.min(concurrency, allowed.length) }, () => worker()));
  results.sort((a, b) => a.port - b.port);
  return {
    host: hostName,
    scanned: allowed.length,
    open: results.filter((r) => r.open),
    closedCount: results.filter((r) => !r.open).length,
    blocked,
    note: 'Scope-filtered TCP connect scan. Only explicitly in-scope host/ports were probed.',
  };
}

function extractTitle(html: string): string {
  const m = html.match(/<title[^>]*>([\s\S]*?)<\/title>/i);
  return m ? m[1].replace(/\s+/g, ' ').trim().slice(0, 200) : '';
}

function analyzeHtml(body: string): Record<string, unknown> {
  const scripts = [...body.matchAll(/<script[^>]*?(?:src=["']([^"']+)["'])?[^>]*>/gi)].map((m) => m[1] ?? '(inline)');
  const links = [...body.matchAll(/<a[^>]+href=["']([^"']+)["']/gi)].map((m) => m[1]).slice(0, 50);
  const forms = [...body.matchAll(/<form[^>]*>([\s\S]*?)<\/form>/gi)].map((m) => {
    const tag = m[0].match(/<form[^>]*>/i)?.[0] ?? '';
    const action = tag.match(/action=["']([^"']*)["']/i)?.[1] ?? '';
    const method = (tag.match(/method=["']([^"']*)["']/i)?.[1] ?? 'GET').toUpperCase();
    const inputs = [...m[1].matchAll(/<(?:input|textarea|select)[^>]*>/gi)].map((i) => {
      const t = i[0];
      return { name: t.match(/name=["']([^"']*)["']/i)?.[1] ?? '', type: t.match(/type=["']([^"']*)["']/i)?.[1] ?? 'text' };
    });
    return { action, method, inputs };
  });
  const generator = body.match(/<meta[^>]+name=["']generator["'][^>]+content=["']([^"']+)["']/i)?.[1] ?? '';
  return { scripts: scripts.slice(0, 30), links, forms, generator, htmlBytes: Buffer.byteLength(body) };
}

function guessTech(headers: Record<string, string>, body: string, generator: string): string[] {
  const tech = new Set<string>();
  const server = (headers.server ?? '').toLowerCase();
  const powered = (headers['x-powered-by'] ?? '').toLowerCase();
  const cookies = headers['set-cookie'] ?? '';
  const hay = `${server} ${powered} ${cookies} ${body.slice(0, 20000).toLowerCase()}`;
  const checks: Array<[RegExp, string]> = [
    [/nginx/, 'nginx'], [/apache/, 'Apache HTTP Server'], [/express/, 'Express'], [/php/, 'PHP'], [/asp\.net/, 'ASP.NET'],
    [/wp-content|wordpress/, 'WordPress'], [/drupal/, 'Drupal'], [/joomla/, 'Joomla'], [/react/, 'React'], [/next\.js|__next_data__/, 'Next.js'],
    [/vue\.js|__vue/, 'Vue.js'], [/angular/, 'Angular'], [/django/, 'Django'], [/flask/, 'Flask'], [/laravel/, 'Laravel'],
    [/spring/, 'Spring'], [/rails|_rails_session/, 'Ruby on Rails'], [/drupal/, 'Drupal'], [/graphql/, 'GraphQL'], [/swagger|openapi/, 'OpenAPI/Swagger'],
    [/cloudflare/, 'Cloudflare'], [/jsessionid/, 'Java servlet container'],
  ];
  for (const [re, name] of checks) if (re.test(hay)) tech.add(name);
  if (generator) tech.add(generator);
  return [...tech];
}

export interface ProbeFinding {
  id: string;
  status: 'ok' | 'missing' | 'weak' | 'info' | 'error';
  title: string;
  detail: string;
  evidence?: string;
}

export function analyzeSecurityHeaders(res: HttpToolResult, requestUrl: string): ProbeFinding[] {
  const out: ProbeFinding[] = [];
  const h = res.headers ?? {};
  const isHttps = requestUrl.startsWith('https://');
  const csp = h['content-security-policy'];
  const add = (id: string, status: ProbeFinding['status'], title: string, detail: string) => out.push({ id, status, title, detail });
  if (isHttps) add('hsts', h['strict-transport-security'] ? 'ok' : 'missing', 'Strict-Transport-Security', h['strict-transport-security'] ?? 'Missing HSTS header on an HTTPS response.');
  add('csp', csp ? (/unsafe-inline|unsafe-eval/.test(csp) ? 'weak' : 'ok') : 'missing', 'Content-Security-Policy', csp ?? 'No Content-Security-Policy header.');
  const xfo = h['x-frame-options'];
  const frameAncestors = csp && /frame-ancestors/i.test(csp);
  add('frame', xfo || frameAncestors ? 'ok' : 'missing', 'Clickjacking protection', xfo ?? (frameAncestors ? 'CSP frame-ancestors present' : 'No X-Frame-Options or CSP frame-ancestors.'));
  add('xcto', h['x-content-type-options']?.toLowerCase().includes('nosniff') ? 'ok' : 'missing', 'X-Content-Type-Options', h['x-content-type-options'] ?? 'Missing nosniff.');
  add('referrer', h['referrer-policy'] ? 'ok' : 'missing', 'Referrer-Policy', h['referrer-policy'] ?? 'Missing Referrer-Policy.');
  add('permissions', h['permissions-policy'] ? 'ok' : 'missing', 'Permissions-Policy', h['permissions-policy'] ?? 'Missing Permissions-Policy.');
  const setCookie = h['set-cookie'];
  if (setCookie) {
    for (const line of setCookie.split('\n')) {
      const name = line.split('=')[0]?.trim() || 'cookie';
      const flags: string[] = [];
      if (!/;\s*secure\b/i.test(line)) flags.push('Secure');
      if (!/;\s*httponly\b/i.test(line)) flags.push('HttpOnly');
      if (!/;\s*samesite=/i.test(line)) flags.push('SameSite');
      add(`cookie:${name}`, flags.length ? 'weak' : 'ok', `Cookie ${name}`, flags.length ? `Missing attribute(s): ${flags.join(', ')}` : 'Secure, HttpOnly and SameSite present.');
    }
  }
  const disclosure: string[] = [];
  for (const k of ['server', 'x-powered-by', 'x-aspnet-version', 'x-aspnetmvc-version', 'x-generator', 'x-drupal-cache', 'via', 'x-debug-token', 'x-debug-token-link']) {
    if (h[k]) disclosure.push(`${k}: ${h[k]}`);
  }
  if (disclosure.length) add('disclosure', 'info', 'Information disclosure headers', disclosure.join('; '));
  return out;
}

export async function reconAction(action: string, args: Record<string, unknown>, ctx: ReconContext): Promise<Record<string, unknown>> {
  const rawUrl = typeof args.url === 'string' ? args.url : '';
  switch (action) {
    case 'dns': {
      const host = String(args.host ?? rawUrl ?? '');
      const check = await ctx.scope.checkHost(hostFromInput(host));
      if (!check.allowed) throw new ScopeViolation(check.reason);
      return dnsLookup(host, Array.isArray(args.types) ? (args.types as string[]) : undefined);
    }
    case 'tls': {
      const host = hostFromInput(rawUrl);
      const port = Number(args.port ?? (rawUrl.startsWith('http://') ? 80 : 443));
      const check = await ctx.scope.checkHostPort(host, port);
      if (!check.allowed) throw new ScopeViolation(check.reason);
      return tlsInfo(host, port);
    }
    case 'ports': {
      const host = normalizeHost(String(args.host ?? hostFromInput(rawUrl)));
      const check = await ctx.scope.checkHost(host);
      if (!check.allowed) throw new ScopeViolation(check.reason);
      return portScan(host, args.ports as number[] | string | undefined, ctx, Number(args.timeout_ms ?? 800));
    }
    case 'subdomains': {
      const root = normalizeHost(String(args.domain ?? hostFromInput(rawUrl)).replace(/^\*\./, ''));
      const check = await ctx.scope.checkHost(root);
      if (!check.allowed) throw new ScopeViolation(check.reason);
      const words = ['www', 'api', 'app', 'admin', 'portal', 'auth', 'login', 'dev', 'staging', 'stage', 'test', 'testing', 'uat', 'qa', 'beta', 'demo', 'internal', 'intranet', 'vpn', 'mail', 'webmail', 'smtp', 'ns1', 'ns2', 'cdn', 'static', 'assets', 'media', 'files', 'docs', 'status', 'monitor', 'grafana', 'kibana', 'jenkins', 'ci', 'git', 'gitlab', 'jira', 'confluence', 'vault', 'sso', 'oauth', 'id', 'identity', 'accounts', 'billing', 'pay', 'payments', 'checkout', 'graphql', 'ws', 'socket', 'mobile', 'm', 'support', 'help', 'blog', 'shop', 'store', 'backup', 'db', 'redis', 'metrics'];
      const custom = Array.isArray(args.wordlist) ? (args.wordlist as string[]) : [];
      const candidates = [...new Set([...custom, ...words].map((w) => w.toLowerCase().replace(/[^a-z0-9-]/g, '')).filter(Boolean))].slice(0, 120);
      const found: Array<{ host: string; ips: string[] }> = [];
      let idx = 0;
      async function worker() {
        while (idx < candidates.length) {
          const label = candidates[idx++];
          const fqdn = `${label}.${root}`;
          const allowed = await ctx.scope.checkHost(fqdn);
          if (!allowed.allowed) continue;
          try {
            const ips = await dns.lookup(fqdn, { all: true });
            if (ips.length) found.push({ host: fqdn, ips: ips.map((i) => i.address) });
          } catch {
            /* NXDOMAIN */
          }
        }
      }
      await Promise.all(Array.from({ length: 10 }, () => worker()));
      found.sort((a, b) => a.host.localeCompare(b.host));
      return { domain: root, wordlistSize: candidates.length, found, note: 'DNS-only enumeration; only subdomains covered by scope are queried.' };
    }
    case 'fingerprint': {
      if (!rawUrl) throw new Error('url is required');
      const res = await runHttp(ctx, { method: 'GET', url: rawUrl, follow_redirects: true });
      if (!res.ok) return { ...res, error: res.error };
      const body = res.body ?? '';
      const html = analyzeHtml(body);
      const headers = res.headers ?? {};
      const tech = guessTech(headers, body, String(html.generator ?? ''));
      const cookies = (headers['set-cookie'] ?? '').split('\n').filter(Boolean).map((line) => {
        const first = line.split(';')[0] ?? '';
        return { name: first.split('=')[0]?.trim() || 'cookie', secure: /;\s*secure\b/i.test(line), httpOnly: /;\s*httponly\b/i.test(line), sameSite: line.match(/samesite=([^;]+)/i)?.[1] ?? 'absent' };
      });
      return {
        ok: true,
        url: res.final_url ?? rawUrl,
        status: res.status,
        title: extractTitle(body),
        server: headers.server ?? null,
        poweredBy: headers['x-powered-by'] ?? null,
        contentType: headers['content-type'] ?? null,
        technologies: tech,
        cookies,
        html,
        bodyPreview: body.slice(0, 4000),
        body_truncated: res.body_truncated ?? false,
        traffic_id: res.traffic_id,
        traffic_ids: res.traffic_ids,
        securityHeaders: analyzeSecurityHeaders(res, rawUrl),
      };
    }
    case 'robots': {
      const u = new URL(rawUrl);
      const origin = u.origin;
      const robots = await runHttp(ctx, { method: 'GET', url: `${origin}/robots.txt`, follow_redirects: true });
      const sitemap = await runHttp(ctx, { method: 'GET', url: `${origin}/sitemap.xml`, follow_redirects: true });
      const robotsBody = robots.body ?? '';
      const disallow = [...robotsBody.matchAll(/^\s*Disallow:\s*(\S*)/gim)].map((m) => m[1]).filter(Boolean);
      const allow = [...robotsBody.matchAll(/^\s*Allow:\s*(\S*)/gim)].map((m) => m[1]).filter(Boolean);
      const sitemapsFromRobots = [...robotsBody.matchAll(/^\s*Sitemap:\s*(\S+)/gim)].map((m) => m[1]);
      const sitemapBody = sitemap.body ?? '';
      const locs = [...sitemapBody.matchAll(/<loc>\s*([^<]+?)\s*<\/loc>/gi)].map((m) => m[1]).slice(0, 200);
      const urls = new Set<string>([...locs, ...allow, ...disallow].filter(Boolean).map((p) => {
        try {
          return new URL(p, origin + '/').toString();
        } catch {
          return '';
        }
      }).filter(Boolean));
      return {
        origin,
        robots: { status: robots.status ?? null, found: (robots.status ?? 0) === 200, disallow, allow, sitemaps: sitemapsFromRobots, preview: robotsBody.slice(0, 2000), traffic_id: robots.traffic_id },
        sitemap: { status: sitemap.status ?? null, found: (sitemap.status ?? 0) === 200 && locs.length > 0, urlCount: locs.length, urls: locs.slice(0, 100), traffic_id: sitemap.traffic_id },
        discoveredUrls: [...urls].slice(0, 200),
        note: 'URLs discovered from robots.txt and sitemap.xml are untrusted input; every request is still scope-checked.',
      };
    }
    case 'security_headers': {
      const res = await runHttp(ctx, { method: 'GET', url: rawUrl, follow_redirects: true });
      if (!res.ok && !res.status) return { ...res, error: res.error };
      return { ok: true, url: res.final_url ?? rawUrl, status: res.status, checks: analyzeSecurityHeaders(res, res.final_url ?? rawUrl), traffic_id: res.traffic_id, traffic_ids: res.traffic_ids };
    }
    case 'cors': {
      const probeOrigin = typeof args.origin === 'string' && args.origin ? args.origin : 'https://proofhound.invalid';
      const res = await runHttp(ctx, { method: 'GET', url: rawUrl, headers: { Origin: probeOrigin }, follow_redirects: false });
      const h = res.headers ?? {};
      const acao = h['access-control-allow-origin'] ?? null;
      const acac = h['access-control-allow-credentials'] ?? null;
      const reflected = acao === probeOrigin;
      const wildcard = acao === '*';
      const credentials = String(acac ?? '').toLowerCase() === 'true';
      const issues: string[] = [];
      if (reflected && credentials) issues.push('Arbitrary origin is reflected with Access-Control-Allow-Credentials: true — cross-origin credentialed reads may be possible.');
      else if (reflected) issues.push('Arbitrary origin is reflected in Access-Control-Allow-Origin.');
      else if (wildcard && credentials) issues.push('Wildcard origin with credentials is invalid/risky.');
      else if (wildcard) issues.push('Wildcard Access-Control-Allow-Origin present (only an issue for sensitive unauthenticated data).');
      let preflight: Record<string, unknown> | null = null;
      if (args.preflight !== false) {
        const pre = await runHttp(ctx, { method: 'OPTIONS', url: rawUrl, headers: { Origin: probeOrigin, 'Access-Control-Request-Method': 'GET', 'Access-Control-Request-Headers': 'authorization, content-type' }, follow_redirects: false });
        preflight = { status: pre.status ?? null, headers: { 'access-control-allow-origin': pre.headers?.['access-control-allow-origin'] ?? null, 'access-control-allow-credentials': pre.headers?.['access-control-allow-credentials'] ?? null, 'access-control-allow-methods': pre.headers?.['access-control-allow-methods'] ?? null, 'access-control-allow-headers': pre.headers?.['access-control-allow-headers'] ?? null }, traffic_id: pre.traffic_id };
      }
      return { url: rawUrl, probeOrigin, status: res.status ?? null, accessControlAllowOrigin: acao, accessControlAllowCredentials: acac, reflected, wildcard, credentials, issues, preflight, traffic_id: res.traffic_id };
    }
    case 'methods': {
      const res = await runHttp(ctx, { method: 'OPTIONS', url: rawUrl, follow_redirects: false });
      return { url: rawUrl, status: res.status ?? null, allow: res.headers?.allow ?? null, public: res.headers?.public ?? null, bodyPreview: (res.body ?? '').slice(0, 500), traffic_id: res.traffic_id };
    }
    case 'sensitive_paths': {
      const u = new URL(rawUrl);
      const custom = Array.isArray(args.paths) ? (args.paths as unknown[]).map(String) : [];
      const defaultPaths = ['/.git/HEAD', '/.env', '/.env.local', '/.git/config', '/server-status', '/actuator/health', '/actuator/env', '/swagger.json', '/openapi.json', '/api-docs', '/v3/api-docs', '/.DS_Store', '/backup.zip', '/config.json', '/.well-known/security.txt'];
      const paths = [...new Set([...custom, ...defaultPaths].map((p) => (p.startsWith('/') ? p : '/' + p)))].slice(0, 30);
      // Baseline for soft-404 detection
      const baselinePath = `/__proofhound_missing_${Math.random().toString(36).slice(2, 10)}__`;
      const baseline = await runHttp(ctx, { method: 'GET', url: `${u.origin}${baselinePath}`, follow_redirects: false });
      const baselineBody = (baseline.body ?? '').trim();
      const results: Array<Record<string, unknown>> = [];
      for (const p of paths) {
        const target = `${u.origin}${p}`;
        const res = await runHttp(ctx, { method: 'GET', url: target, follow_redirects: false });
        const body = res.body ?? '';
        const trimmed = body.trim();
        const soft404 = res.status === 200 && baseline.status === 200 && trimmed === baselineBody && trimmed.length > 0;
        const substantive = res.status === 200 && !soft404 && trimmed.length > 0;
        let classification = 'not-found';
        if (res.status === 401 || res.status === 403) classification = 'protected';
        else if (res.status === 301 || res.status === 302 || res.status === 307 || res.status === 308) classification = 'redirect';
        else if (res.status === 200 && soft404) classification = 'soft-404';
        else if (substantive) classification = 'exposed';
        else if (res.status === 200) classification = 'empty-200';
        results.push({
          path: p,
          status: res.status ?? null,
          size: res.body_bytes ?? body.length,
          classification,
          contentType: res.headers?.['content-type'] ?? null,
          preview: classification === 'exposed' ? body.slice(0, 500) : undefined,
          traffic_id: res.traffic_id,
        });
      }
      return { origin: u.origin, baseline: { path: baselinePath, status: baseline.status ?? null }, results, exposed: results.filter((r) => r.classification === 'exposed').map((r) => r.path), note: 'GET-only checks. "exposed" means a non-baseline 200 response; validate actual sensitivity manually.' };
    }
    default:
      throw new Error(`Unknown recon action "${action}". Supported: dns, tls, ports, subdomains, fingerprint, robots, security_headers, cors, methods, sensitive_paths, playbook.`);
  }
}

export class ScopeViolation extends Error {
  readonly scopeViolation = true;
}

export async function runPlaybook(name: string, args: Record<string, unknown>, ctx: ReconContext): Promise<Record<string, unknown>> {
  const url = typeof args.url === 'string' ? args.url : '';
  if (!url) throw new Error('url is required');
  if (name === 'web-recon' || name === 'api-recon') {
    const result: Record<string, unknown> = { playbook: name, url };
    result.fingerprint = await reconAction('fingerprint', { url }, ctx);
    result.robots = await reconAction('robots', { url }, ctx);
    result.security_headers = await reconAction('security_headers', { url }, ctx);
    result.cors = await reconAction('cors', { url }, ctx);
    result.methods = await reconAction('methods', { url }, ctx);
    if (name === 'api-recon') {
      result.sensitive_paths = await reconAction('sensitive_paths', { url, paths: ['/openapi.json', '/swagger.json', '/api-docs', '/v3/api-docs', '/graphql', '/api', '/health', '/actuator/health'] }, ctx);
    } else {
      result.sensitive_paths = await reconAction('sensitive_paths', { url, paths: Array.isArray(args.extra_paths) ? args.extra_paths : [] }, ctx);
    }
    result.summary = 'Playbook completed. Treat every observation as a lead: report only vulnerabilities with demonstrated security impact and captured evidence.';
    return result;
  }
  if (name === 'tls-audit') {
    const u = new URL(url);
    const host = u.hostname;
    const port = Number(args.port ?? (u.port ? Number(u.port) : u.protocol === 'https:' ? 443 : 80));
    const dnsResult = await reconAction('dns', { host }, ctx);
    let tlsResult: unknown;
    try {
      tlsResult = await reconAction('tls', { url: `https://${host}:${port}`, port }, ctx);
    } catch (err) {
      tlsResult = { error: (err as Error).message };
    }
    return { playbook: name, url, dns: dnsResult, tls: tlsResult };
  }
  throw new Error(`Unknown playbook "${name}". Supported: web-recon, api-recon, tls-audit.`);
}
