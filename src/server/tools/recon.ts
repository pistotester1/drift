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

function extractEndpointsFromJs(js: string, scriptUrl: string): Array<{ endpoint: string; source: string; methods: string[] }> {
  const found = new Map<string, { endpoint: string; source: string; methods: string[] }>();
  const patterns = [
    /["'`]((?:\/|https?:\/\/)[A-Za-z0-9_\-./{}:?=&%]{2,140})["'`]/g,
    /(?:fetch|axios(?:\.(?:get|post|put|patch|delete))?|\.open)\(\s*["'`]([^"'`]{2,140})["'`]/g,
  ];
  for (const re of patterns) {
    for (const m of js.matchAll(re)) {
      let ep = m[1];
      if (!ep) continue;
      if (/\.(?:png|jpe?g|gif|svg|ico|css|woff2?|ttf|eot|map|mp4|webp)(?:\?|$)/i.test(ep)) continue;
      if (/^\/(?:static|assets|images|img|fonts|css|js)\//i.test(ep) && !/api|graphql|v\d/i.test(ep)) continue;
      if (ep.length < 2) continue;
      const clean = ep.split('#')[0];
      const key = clean.toLowerCase();
      if (found.has(key)) continue;
      // Try to infer nearby HTTP method hint
      const idx = m.index ?? 0;
      const around = js.slice(Math.max(0, idx - 80), idx + clean.length + 80).toLowerCase();
      const methods: string[] = [];
      for (const method of ['get', 'post', 'put', 'patch', 'delete']) if (new RegExp(`\\.${method}\\(|method["']?\\s*[:=]\\s*["']${method}`, 'i').test(around)) methods.push(method.toUpperCase());
      found.set(key, { endpoint: clean.slice(0, 160), source: scriptUrl, methods });
      if (found.size >= 200) return [...found.values()];
    }
  }
  return [...found.values()];
}

function extractJsSecrets(js: string, scriptUrl: string): Array<Record<string, string>> {
  const out: Array<Record<string, string>> = [];
  const rules: Array<{ type: string; re: RegExp; note: string }> = [
    { type: 'aws_access_key_id', re: /AKIA[0-9A-Z]{16}/g, note: 'AWS access key id pattern' },
    { type: 'google_api_key', re: /AIza[0-9A-Za-z_-]{35}/g, note: 'Google API key pattern' },
    { type: 'stripe_secret_key', re: /sk_live_[0-9a-zA-Z]{16,}/g, note: 'Stripe live secret key pattern' },
    { type: 'private_key', re: /-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----/g, note: 'Private key block' },
    { type: 'slack_token', re: /xox[baprs]-[0-9A-Za-z-]{10,}/g, note: 'Slack token pattern' },
    { type: 'github_token', re: /gh[pousr]_[A-Za-z0-9]{20,}/g, note: 'GitHub token pattern' },
  ];
  for (const rule of rules) {
    for (const m of js.matchAll(rule.re)) {
      const val = m[0];
      out.push({ type: rule.type, url: scriptUrl, note: rule.note, redacted: val.slice(0, 6) + '…[redacted]' });
      if (out.length >= 25) return out;
    }
  }
  const assignRe = /(?:api[_-]?key|client[_-]?secret|secret[_-]?key|access[_-]?token|auth[_-]?token|password)\s*["']?\s*[:=]\s*["']([^"'\s]{10,})["']/gi;
  for (const m of js.matchAll(assignRe)) {
    const context = js.slice(Math.max(0, (m.index ?? 0) - 40), (m.index ?? 0) + 30).replace(/\s+/g, ' ').slice(0, 80);
    out.push({ type: 'hardcoded_credential', url: scriptUrl, note: 'Hardcoded secret-like assignment', redacted: context.replace(/["'][^"']{10,}["']/g, '"…[redacted]"') });
    if (out.length >= 30) return out;
  }
  return out;
}

export const CONTENT_WORDLIST = ['api', 'api/v1', 'api/v2', 'admin', 'admin/login', 'login', 'signin', 'signup', 'register', 'dashboard', 'account', 'profile', 'settings', 'users', 'api/users', 'api/health', 'health', 'healthz', 'status', 'metrics', 'debug', 'console', 'internal', 'private', 'backup', 'backups', 'backup.zip', 'db.sql', 'dump.sql', 'config', 'config.json', 'swagger', 'swagger-ui', 'swagger-ui.html', 'api-docs', 'v2/api-docs', 'graphql', 'graphiql', 'uploads', 'files', 'download', 'export', 'search', 'upload', 'webhook', 'webhooks', 'actuator', 'actuator/env', 'actuator/health', 'actuator/metrics', 'phpinfo.php', 'info.php', 'test', 'dev', 'staging', '.git/HEAD', '.env', 'server-status', 'crossdomain.xml', 'clientaccesspolicy.xml', '.well-known/openid-configuration'];

async function crawlSite(startUrl: string, args: Record<string, unknown>, ctx: ReconContext): Promise<Record<string, unknown>> {
  const start = new URL(startUrl);
  const maxPages = Math.min(Math.max(Number(args.max_pages ?? 12) || 12, 1), 25);
  const maxDepth = Math.min(Math.max(Number(args.depth ?? 2) || 2, 0), 3);
  const queue: Array<{ url: string; depth: number }> = [{ url: start.toString(), depth: 0 }];
  const seen = new Set<string>([start.toString()]);
  const pages: Array<Record<string, unknown>> = [];
  const scripts = new Set<string>();
  const forms: Array<Record<string, unknown>> = [];
  const errors: Array<{ url: string; error: string }> = [];
  const skipExt = /\.(?:png|jpe?g|gif|svg|ico|css|woff2?|ttf|eot|map|mp4|webm|pdf|zip|tar|gz|rar|7z|exe|dmg|apk|docx?|xlsx?|pptx?)(?:\?|$)/i;
  while (queue.length && pages.length < maxPages) {
    const { url, depth } = queue.shift()!;
    const res = await runHttp(ctx, { method: 'GET', url, follow_redirects: true });
    if (!res.ok || !res.status) {
      errors.push({ url, error: res.error || 'request failed' });
      continue;
    }
    const ct = String(res.headers?.['content-type'] ?? '');
    const body = res.body ?? '';
    if (!/html|xml|text\/plain/i.test(ct) && body.length > 0) {
      pages.push({ url: res.final_url ?? url, status: res.status, contentType: ct, title: '', skipped: 'non-html' });
      continue;
    }
    const finalUrl = res.final_url ?? url;
    const title = extractTitle(body);
    const links = [...body.matchAll(/<a[^>]+href=["']([^"']+)["']/gi)].map((m) => m[1]);
    const pageScripts = [...body.matchAll(/<script[^>]+src=["']([^"']+)["']/gi)].map((m) => m[1]);
    const pageForms = [...body.matchAll(/<form[^>]*>([\s\S]*?)<\/form>/gi)].map((m) => {
      const tag = m[0].match(/<form[^>]*>/i)?.[0] ?? '';
      const action = tag.match(/action=["']([^"']*)["']/i)?.[1] ?? '';
      return {
        action: action ? new URL(action, finalUrl).toString() : finalUrl,
        method: (tag.match(/method=["']([^"']*)["']/i)?.[1] ?? 'GET').toUpperCase(),
        inputs: [...m[1].matchAll(/<(?:input|textarea|select)[^>]*>/gi)].map((i) => ({ name: i[0].match(/name=["']([^"']*)["']/i)?.[1] ?? '', type: i[0].match(/type=["']([^"']*)["']/i)?.[1] ?? 'text' })),
      };
    });
    forms.push(...pageForms);
    for (const s of pageScripts) {
      try {
        const abs = new URL(s, finalUrl).toString();
        if (new URL(abs).origin === start.origin) scripts.add(abs);
      } catch { /* ignore */ }
    }
    const resolvedLinks: string[] = [];
    for (const link of links.slice(0, 150)) {
      if (!link || /^(?:javascript:|mailto:|tel:|#)/i.test(link)) continue;
      let abs: URL;
      try { abs = new URL(link, finalUrl); } catch { continue; }
      if (abs.origin !== start.origin) continue;
      abs.hash = '';
      const clean = abs.toString();
      resolvedLinks.push(clean);
      if (skipExt.test(abs.pathname)) continue;
      const scopeCheck = await ctx.scope.checkUrl(clean);
      if (!scopeCheck.allowed) continue;
      if (depth + 1 <= maxDepth && !seen.has(clean) && queue.length < 100) {
        seen.add(clean);
        queue.push({ url: clean, depth: depth + 1 });
      }
    }
    pages.push({ url: finalUrl, depth, status: res.status, title, forms: pageForms, links: resolvedLinks.slice(0, 80), scripts: pageScripts.slice(0, 30), traffic_id: res.traffic_id });
  }
  return { url: startUrl, pagesVisited: pages.length, maxPages, maxDepth, pages, scripts: [...scripts], forms, errors, note: 'GET-only same-origin crawl; only in-scope URLs are fetched. Links to other hosts are not followed.' };
}

/** Added v2 reconnaissance capabilities (crawl, JS analysis, OpenAPI, GraphQL, JWT, content discovery). */
async function reconActionV2(action: string, args: Record<string, unknown>, ctx: ReconContext): Promise<Record<string, unknown> | null> {
  const rawUrl = typeof args.url === 'string' ? args.url : '';
  switch (action) {
    case 'crawl': {
      if (!rawUrl) throw new Error('url is required');
      return crawlSite(rawUrl, args, ctx);
    }
    case 'js_analysis': {
      const urls: string[] = [];
      if (rawUrl) urls.push(rawUrl);
      if (Array.isArray(args.urls)) urls.push(...(args.urls as unknown[]).map(String));
      if (!urls.length) throw new Error('url or urls is required');
      const scripts = [...new Set(urls)].slice(0, 8);
      const endpoints = new Map<string, { endpoint: string; source: string; methods: string[] }>();
      const secrets: Array<Record<string, string>> = [];
      const sourceMaps = new Set<string>();
      const scanned: Array<Record<string, unknown>> = [];
      for (const scriptUrl of scripts) {
        const res = await runHttp(ctx, { method: 'GET', url: scriptUrl, follow_redirects: true });
        if (!res.ok) { scanned.push({ url: scriptUrl, error: res.error, status: res.status ?? null }); continue; }
        const js = res.body ?? '';
        const base = res.final_url ?? scriptUrl;
        const eps = extractEndpointsFromJs(js, base);
        for (const ep of eps) if (!endpoints.has(ep.endpoint.toLowerCase())) endpoints.set(ep.endpoint.toLowerCase(), ep);
        for (const s of extractJsSecrets(js, base)) if (secrets.length < 30) secrets.push(s);
        for (const m of js.matchAll(/sourceMappingURL=([^\s*]+)/g)) {
          try { sourceMaps.add(new URL(m[1], base).toString()); } catch { /* ignore */ }
        }
        scanned.push({ url: base, status: res.status, bytes: res.body_bytes ?? js.length, endpointsFound: eps.length, traffic_id: res.traffic_id });
      }
      return { scriptsScanned: scanned, endpoints: [...endpoints.values()], secrets, sourceMaps: [...sourceMaps], note: 'Endpoint paths and secret-like patterns are extracted from untrusted JavaScript. Secrets are shown redacted; validate any real exposure before reporting.' };
    }
    case 'openapi': {
      if (!rawUrl) throw new Error('url is required');
      const u = new URL(rawUrl);
      const origin = u.origin;
      const candidates = /\.(?:json|yaml|yml)(?:\?|$)/i.test(u.pathname)
        ? [rawUrl]
        : [...new Set([rawUrl, `${origin}/openapi.json`, `${origin}/swagger.json`, `${origin}/api-docs`, `${origin}/v3/api-docs`, `${origin}/api/openapi.json`, `${origin}/swagger/v1/swagger.json`, `${origin}/api/swagger.json`, `${origin}/openapi.yaml`])];
      const tried: Array<{ url: string; status: number | null; note: string }> = [];
      let found: Record<string, unknown> | null = null;
      for (const candidate of candidates.slice(0, 10)) {
        const check = await ctx.scope.checkUrl(candidate);
        if (!check.allowed) { tried.push({ url: candidate, status: null, note: check.reason }); continue; }
        const res = await runHttp(ctx, { method: 'GET', url: candidate, follow_redirects: true });
        if (!res.ok || !res.status || res.status !== 200 || !res.body) { tried.push({ url: candidate, status: res.status ?? null, note: res.error || 'not a valid response' }); continue; }
        let spec: Record<string, any>;
        try {
          if (/\.ya?ml(?:\?|$)/i.test(candidate) || !/^\s*[{[]/.test(res.body)) {
            const YAML = await import('yaml');
            spec = YAML.parse(res.body) as Record<string, any>;
          } else spec = JSON.parse(res.body) as Record<string, any>;
        } catch { tried.push({ url: candidate, status: res.status, note: 'not valid JSON/YAML' }); continue; }
        if (!spec || typeof spec !== 'object' || !spec.paths || typeof spec.paths !== 'object') { tried.push({ url: candidate, status: res.status, note: 'no OpenAPI paths object' }); continue; }
        let baseUrl = origin;
        if (Array.isArray(spec.servers) && spec.servers[0]?.url) {
          try { baseUrl = new URL(spec.servers[0].url, origin).toString().replace(/\/+$/, ''); } catch { /* keep origin */ }
        } else if (spec.host) baseUrl = `${(spec.schemes?.[0] || u.protocol.replace(':', ''))}://${spec.host}${spec.basePath || ''}`;
        const endpoints: Array<Record<string, unknown>> = [];
        const httpMethods = ['get', 'post', 'put', 'patch', 'delete', 'head', 'options'];
        for (const [p, item] of Object.entries(spec.paths)) {
          if (!item || typeof item !== 'object') continue;
          const methods = httpMethods.filter((m) => Boolean((item as Record<string, unknown>)[m]));
          const params = new Set<string>();
          for (const m of methods) {
            const op = (item as Record<string, any>)[m] ?? {};
            for (const prm of [...(op.parameters ?? []), ...(((item as Record<string, any>).parameters) ?? [])]) if (prm?.name) params.add(String(prm.name));
            for (const match of String(p).matchAll(/\{([^}]+)\}/g)) params.add(match[1]);
          }
          endpoints.push({ path: baseUrl + (String(p).startsWith('/') ? String(p) : '/' + String(p)), rawPath: p, methods: methods.map((m) => m.toUpperCase()), parameters: [...params], summary: String((item as Record<string, any>).get?.summary ?? (item as Record<string, any>).post?.summary ?? '').slice(0, 160) });
          if (endpoints.length >= 300) break;
        }
        const schemes = spec.components?.securitySchemes ?? spec.securityDefinitions ?? {};
        found = { found: true, specUrl: candidate, title: String(spec.info?.title ?? ''), version: String(spec.info?.version ?? ''), specVersion: String(spec.openapi ?? spec.swagger ?? ''), baseUrl, endpointCount: endpoints.length, endpoints, authSchemes: Object.keys(schemes), traffic_id: res.traffic_id };
        break;
      }
      return found ?? { found: false, tried, note: 'No OpenAPI/Swagger specification found at common locations. Try other paths with drift_http.' };
    }
    case 'graphql': {
      if (!rawUrl) throw new Error('url is required');
      const u = new URL(rawUrl);
      const candidates = [...new Set([rawUrl, `${u.origin}/graphql`, `${u.origin}/api/graphql`, `${u.origin}/v1/graphql`])].slice(0, 4);
      const tried: Array<Record<string, unknown>> = [];
      for (const endpoint of candidates) {
        const probe = await runHttp(ctx, { method: 'GET', url: `${endpoint}${endpoint.includes('?') ? '&' : '?'}query=${encodeURIComponent('{__typename}')}`, follow_redirects: false });
        if (!probe.ok || probe.status !== 200) { tried.push({ endpoint, status: probe.status ?? null, note: probe.status === 405 ? 'GET not allowed (POST required — use drift_http POST, approval-gated)' : 'no GraphQL response' }); continue; }
        let parsed: any; try { parsed = JSON.parse(probe.body ?? ''); } catch { tried.push({ endpoint, status: probe.status, note: 'non-JSON response' }); continue; }
        if (!parsed?.data?.__typename) { tried.push({ endpoint, status: probe.status, note: 'no GraphQL data.__typename' }); continue; }
        const introQuery = '{__schema{queryType{name fields{name args{name}} type{name kind ofType{name kind}}} mutationType{name fields{name args{name}} type{name kind ofType{name kind}}} types{name kind fields{name}}}}';
        const intro = await runHttp(ctx, { method: 'GET', url: `${endpoint}${endpoint.includes('?') ? '&' : '?'}query=${encodeURIComponent(introQuery)}`, follow_redirects: false });
        let schema: any = null; try { schema = JSON.parse(intro.body ?? ''); } catch { /* ignore */ }
        const s = schema?.data?.__schema;
        return {
          found: true, endpoint, typename: parsed.data.__typename, introspectionEnabled: Boolean(s),
          queryType: s?.queryType?.name ?? null, mutationType: s?.mutationType?.name ?? null,
          queries: (s?.queryType?.fields ?? []).slice(0, 100).map((f: any) => ({ name: f.name, args: (f.args ?? []).map((a: any) => a.name) })),
          mutations: (s?.mutationType?.fields ?? []).slice(0, 100).map((f: any) => ({ name: f.name, args: (f.args ?? []).map((a: any) => a.name) })),
          typeCount: s?.types?.length ?? 0, traffic_id: intro.traffic_id ?? probe.traffic_id,
        };
      }
      return { found: false, tried, note: 'No GET-introspectable GraphQL endpoint found. If a POST-only endpoint exists, use drift_http POST (requires approval).' };
    }
    case 'jwt_analyze': {
      const token = String(args.token ?? '').trim().replace(/^Bearer\s+/i, '');
      if (!token) throw new Error('token is required (pass the JWT string without the Bearer prefix)');
      const parts = token.split('.');
      if (parts.length < 2) throw new Error('Not a JWT (expected header.payload.signature)');
      const decode = (p: string) => JSON.parse(Buffer.from(p.replace(/-/g, '+').replace(/_/g, '/'), 'base64').toString('utf8'));
      let header: Record<string, any>; let payload: Record<string, any>;
      try { header = decode(parts[0]); payload = decode(parts[1]); } catch { throw new Error('JWT header or payload is not valid base64url JSON'); }
      const findings: Array<{ issue: string; severity: 'info' | 'low' | 'medium' | 'high'; detail: string }> = [];
      const alg = String(header.alg ?? '');
      if (/^none$/i.test(alg)) findings.push({ issue: 'alg_none', severity: 'high', detail: 'JWT declares alg=none. If the server accepts unsigned tokens, authentication can be bypassed.' });
      if (/^HS/i.test(alg)) findings.push({ issue: 'hmac_algorithm', severity: 'info', detail: `Symmetric ${alg} JWT: test whether a weak secret allows forgery, but only within authorized testing limits.` });
      if (parts.length === 2 || !parts[2]) findings.push({ issue: 'missing_signature', severity: 'high', detail: 'JWT has no signature segment.' });
      const now = Math.floor(Date.now() / 1000);
      if (typeof payload.exp !== 'number') findings.push({ issue: 'no_expiry', severity: 'medium', detail: 'No exp claim; tokens may remain valid indefinitely.' });
      else if (payload.exp < now) findings.push({ issue: 'expired', severity: 'info', detail: `Token expired at ${new Date(payload.exp * 1000).toISOString()}. If accepted, expiry is not enforced.` });
      if (payload.role || payload.roles || payload.is_admin || payload.admin || payload.scope || payload.scopes) findings.push({ issue: 'privileged_claims', severity: 'info', detail: 'Token carries authorization claims: ' + JSON.stringify({ role: payload.role, roles: payload.roles, admin: payload.admin ?? payload.is_admin, scope: payload.scope ?? payload.scopes }) });
      await Promise.resolve();
      return { header, payload, signaturePresent: Boolean(parts[2]), findings, note: 'Offline decode only — signature was NOT verified. Use the claims to design authz / expiry / tampering tests.' };
    }
    case 'content_discovery': {
      if (!rawUrl) throw new Error('url is required');
      const u = new URL(rawUrl);
      const custom = Array.isArray(args.paths) ? (args.paths as unknown[]).map(String) : [];
      const words = [...new Set([...custom, ...CONTENT_WORDLIST].map((p) => p.replace(/^\/+/, '')))].slice(0, 100);
      const baselinePath = `__drift_missing_${Math.random().toString(36).slice(2, 10)}__`;
      const baseline = await runHttp(ctx, { method: 'GET', url: `${u.origin}/${baselinePath}`, follow_redirects: false });
      const baselineBody = (baseline.body ?? '').trim();
      const results: Array<Record<string, unknown>> = [];
      let index = 0;
      async function worker() {
        while (index < words.length) {
          const word = words[index++];
          const target = `${u.origin}/${word}`;
          const res = await runHttp(ctx, { method: 'GET', url: target, follow_redirects: false });
          const body = (res.body ?? '').trim();
          const soft404 = res.status === 200 && baseline.status === 200 && body === baselineBody && body.length > 0;
          const classification = res.status === 401 || res.status === 403 ? 'protected' : [301, 302, 307, 308].includes(res.status ?? 0) ? 'redirect' : soft404 ? 'soft-404' : res.status === 200 && body.length > 0 ? 'found' : res.status === 200 ? 'empty-200' : 'not-found';
          if (classification !== 'not-found' && classification !== 'soft-404') results.push({ path: `/${word}`, status: res.status ?? null, classification, size: res.body_bytes ?? body.length, contentType: res.headers?.['content-type'] ?? null, location: res.headers?.location ?? null, traffic_id: res.traffic_id });
        }
      }
      await Promise.all(Array.from({ length: 5 }, () => worker()));
      results.sort((a, b) => String(a.path).localeCompare(String(b.path)));
      return { origin: u.origin, tested: words.length, results, found: results.filter((r) => r.classification === 'found' || r.classification === 'redirect' || r.classification === 'protected'), note: 'GET-only content discovery with soft-404 baseline. "found" requires validation of sensitivity; treat redirects/protected resources as leads.' };
    }
    default:
      return null;
  }
}

export async function reconAction(action: string, args: Record<string, unknown>, ctx: ReconContext): Promise<Record<string, unknown>> {
  const v2 = await reconActionV2(action, args, ctx);
  if (v2) return v2;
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
      const probeOrigin = typeof args.origin === 'string' && args.origin ? args.origin : 'https://drift.invalid';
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
      const baselinePath = `/__drift_missing_${Math.random().toString(36).slice(2, 10)}__`;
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
