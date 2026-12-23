import dns from 'node:dns/promises';
import net from 'node:net';
import tls from 'node:tls';
import { URL } from 'node:url';
import { executeHttpTool, type HttpToolContext, type HttpToolParams, type HttpToolResult } from './http.js';
import { analyzeJsSource, analyzeSourceMap, extractSecretsFromText, parseHtmlDocument, type DiscoveredForm, type JsEndpoint, type ParsedHtml } from './recon-intel.js';
import { classifyIpAddress } from '../security/network.js';
import { sha256 } from '../crypto.js';
import { matchTakeoverCname, matchTakeoverResponse, SUBDOMAIN_TAKEOVER_FINGERPRINTS } from './subdomain-fingerprints.js';
export { matchTakeoverCname, matchTakeoverResponse, SUBDOMAIN_TAKEOVER_FINGERPRINTS } from './subdomain-fingerprints.js';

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
  const wanted = (types?.length ? types : ['A', 'AAAA', 'CNAME', 'MX', 'TXT', 'NS', 'CAA', 'SOA']).map((t) => t.toUpperCase());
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
      else if (type === 'SOA') records.SOA = await dns.resolveSoa(host);
      else records[type] = `Unsupported record type: ${type}`;
    } catch (err) {
      const code = (err as NodeJS.ErrnoException).code;
      if (code === 'ENODATA' || code === 'ENOTFOUND' || code === 'ENODOMAIN' || code === 'ESERVFAIL') continue;
      records[type] = `error: ${(err as Error).message}`;
    }
  }
  try {
    const lookup = await dns.lookup(host, { all: true });
    records.lookup = lookup;
    records.classifiedAddresses = lookup.map((l) => ({ address: l.address, family: l.family, ...classifyIpAddress(l.address) }));
    const txt = (records.TXT as string[] | undefined) ?? [];
    const spf = txt.filter((t) => /^v=spf1/i.test(t));
    records.emailSecurity = {
      spf: spf.length ? spf : null,
      spfPolicy: spf.length ? (/-all\b/i.test(spf[0]!) ? 'strict' : /~all\b/i.test(spf[0]!) ? 'softfail' : /\?all\b/i.test(spf[0]!) ? 'neutral' : /\+all\b/i.test(spf[0]!) ? 'permissive' : 'other') : 'missing',
    };
    try {
      const dmarc = (await dns.resolveTxt(`_dmarc.${host}`)).map((chunks) => chunks.join(''));
      records.dmarc = dmarc;
      (records.emailSecurity as Record<string, unknown>).dmarc = dmarc.length ? dmarc : null;
    } catch { (records.emailSecurity as Record<string, unknown>).dmarc = null; }
  } catch {
    /* ignore */
  }
  out.records = records;
  return out;
}

export async function tlsInfo(hostOrUrl: string, port = 443, timeoutMs = 8000, pinnedAddress?: string): Promise<Record<string, unknown>> {
  const host = hostFromInput(hostOrUrl);
  return new Promise((resolve, reject) => {
    const connectHost = pinnedAddress || host;
    const socket = tls.connect(
      {
        host: connectHost,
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
          let hostnameValid: boolean | null = null;
          let hostnameReason: string | null = null;
          try {
            const ident = tls.checkServerIdentity(host, cert);
            hostnameValid = !ident;
            hostnameReason = ident ? ident.message : null;
          } catch (err) {
            hostnameValid = false;
            hostnameReason = (err as Error).message;
          }
          const san = String(cert.subjectaltname ?? '').split(/,\s*/).filter(Boolean).slice(0, 100);
          const chain: Array<Record<string, unknown>> = [];
          let cur: tls.PeerCertificate | undefined = cert;
          const seen = new Set<string>();
          while (cur && chain.length < 10 && !seen.has(cur.fingerprint256 ?? cur.fingerprint)) {
            seen.add(cur.fingerprint256 ?? cur.fingerprint);
            chain.push({ subject: cur.subject ?? null, issuer: cur.issuer ?? null, validFrom: cur.valid_from ?? null, validTo: cur.valid_to ?? null, fingerprint256: cur.fingerprint256 ?? null, selfSigned: cur.issuer && cur.subject ? cur.issuer.CN === cur.subject.CN && cur.issuer.O === cur.subject.O : null });
            const next: tls.PeerCertificate | undefined = (cur as unknown as { issuerCertificate?: tls.PeerCertificate }).issuerCertificate;
            if (!next || next === cur || next.fingerprint === cur.fingerprint) break;
            cur = next;
          }
          const result: Record<string, unknown> = {
            host,
            port,
            pinnedAddress: connectHost,
            authorized: socket.authorized,
            authorizationError: socket.authorizationError ? String(socket.authorizationError) : null,
            hostnameValid,
            hostnameReason,
            protocol,
            cipher: cipher ? { name: cipher.name, version: cipher.version } : null,
            alpnProtocol: socket.alpnProtocol || null,
            subject: cert.subject ?? null,
            issuer: cert.issuer ?? null,
            subjectAltName: cert.subjectaltname ?? null,
            san,
            validFrom: cert.valid_from ?? null,
            validTo: cert.valid_to ?? null,
            serialNumber: cert.serialNumber ?? null,
            fingerprint256: cert.fingerprint256 ?? null,
            bits: cert.bits ?? null,
            weakProtocol: protocol ? /TLSv1(\.[01])?$/.test(protocol) : false,
            daysUntilExpiry: cert.valid_to ? Math.floor((new Date(cert.valid_to).getTime() - Date.now()) / 86400000) : null,
            selfSigned: cert.issuer && cert.subject ? cert.issuer.CN === cert.subject.CN && cert.issuer.O === cert.subject.O : null,
            chain,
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

function probePort(host: string, port: number, timeoutMs: number, pinnedAddress?: string): Promise<{ port: number; open: boolean; service: string; address?: string }> {
  const service = knownService(port);
  return new Promise((resolve) => {
    const socket = new net.Socket();
    let settled = false;
    const done = (open: boolean) => {
      if (settled) return;
      settled = true;
      socket.destroy();
      resolve({ port, open, service, address: pinnedAddress || host });
    };
    socket.setTimeout(timeoutMs);
    socket.once('connect', () => done(true));
    socket.once('timeout', () => done(false));
    socket.once('error', () => done(false));
    socket.connect(port, pinnedAddress || host);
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
  const allowed: Array<{ port: number; pinnedAddress: string }> = [];
  const blocked: Array<{ port: number; reason: string }> = [];
  for (const port of ports) {
    const check = await ctx.scope.checkHostPort(hostName, port);
    if (check.allowed && check.pinnedAddress) allowed.push({ port, pinnedAddress: check.pinnedAddress });
    else blocked.push({ port, reason: check.reason });
  }
  if (!allowed.length) return { host: hostName, error: blocked[0]?.reason ?? 'Target out of scope', blocked };
  const results: Array<{ port: number; open: boolean; service: string; address?: string }> = [];
  const concurrency = Math.min(12, Math.max(1, ctx.governor?.limits().maxConcurrentPerHost ?? 12));
  let idx = 0;
  async function worker() {
    while (idx < allowed.length) {
      const item = allowed[idx++];
      let release: (() => void) | undefined;
      try {
        if (ctx.governor) release = await ctx.governor.acquireRequest(ctx.taskId, hostName, ctx.signal);
        results.push(await probePort(hostName, item.port, timeoutMs, item.pinnedAddress));
      } catch (err) {
        blocked.push({ port: item.port, reason: (err as Error).message });
      } finally {
        release?.();
      }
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

function analyzeHtml(body: string, baseUrl = 'http://127.0.0.1/'): Record<string, unknown> {
  const p = parseHtmlDocument(body, baseUrl);
  return {
    title: p.title,
    scripts: p.scripts.slice(0, 40),
    inlineScriptCount: p.inlineScripts.length,
    stylesheets: p.stylesheets,
    links: p.links.map((l) => l.href).slice(0, 80),
    forms: p.forms,
    generator: p.generator,
    meta: p.meta,
    comments: p.comments.slice(0, 20),
    sourceMaps: p.sourceMaps,
    endpoints: p.endpoints,
    parameters: p.parameters,
    htmlBytes: Buffer.byteLength(body),
  };
}

function guessTech(headers: Record<string, string>, body: string, generator: string, html?: ParsedHtml): string[] {
  const tech = new Set<string>();
  const server = (headers.server ?? '').toLowerCase();
  const powered = (headers['x-powered-by'] ?? '').toLowerCase();
  const cookies = headers['set-cookie'] ?? '';
  const meta = JSON.stringify(html?.meta ?? {}).toLowerCase();
  const scriptSrcs = (html?.scripts ?? []).join(' ').toLowerCase();
  const headerHay = `${server} ${powered} ${cookies}`;
  const checks: Array<[RegExp, string, string]> = [
    [/nginx/, 'nginx', 'header'], [/apache/, 'Apache HTTP Server', 'header'], [/express/, 'Express', 'header'],
    [/php/, 'PHP', 'header'], [/asp\.net/, 'ASP.NET', 'header'], [/jsessionid/, 'Java servlet container', 'header'],
    [/wp-content|wordpress/, 'WordPress', 'body'], [/drupal/, 'Drupal', 'body'], [/joomla/, 'Joomla', 'body'],
    [/__next_data__|\/_next\//, 'Next.js', 'body'], [/react(?:-dom)?[\.\-/]|data-reactroot/, 'React', 'body'],
    [/vue(?:\.min)?\.js|__vue/, 'Vue.js', 'body'], [/angular(?:\.min)?\.js|ng-version/, 'Angular', 'body'],
    [/django/, 'Django', 'body'], [/flask/, 'Flask', 'body'], [/laravel/, 'Laravel', 'body'], [/spring/, 'Spring', 'body'],
    [/ruby on rails|_rails_session/, 'Ruby on Rails', 'body'], [/graphql/, 'GraphQL', 'body'],
    [/swagger-ui|openapi/, 'OpenAPI/Swagger', 'body'], [/cloudflare/, 'Cloudflare', 'header'],
  ];
  for (const [re, name, where] of checks) {
    const hay = where === 'header' ? headerHay : where === 'meta' ? meta : `${body.slice(0, 6000).toLowerCase()} ${scriptSrcs}`;
    if (re.test(hay)) tech.add(name);
  }
  // Generator meta, x-powered-by product token and CMS/tech hints from meta/script sources (no arbitrary body-word matches).
  if (generator) tech.add(generator);
  const poweredProduct = (headers['x-powered-by'] ?? '').split(/[\s/]/)[0];
  if (poweredProduct) tech.add(poweredProduct);
  for (const s of html?.scripts ?? []) {
    if (/\/wp-(?:content|includes)\//.test(s)) tech.add('WordPress');
    if (/\/_next\/static\//.test(s)) tech.add('Next.js');
    if (/\/static\/js\/main\.[a-f0-9]+\.js/.test(s) && /react/i.test(meta)) tech.add('React');
    if (/cdn\.jsdelivr|unpkg\.com/i.test(s)) tech.add('Public CDN asset');
  }
  if (/drift/i.test(generator) || /drift/i.test(headers['x-powered-by'] ?? '')) tech.add('DRIFT Lab');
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

const EXPANDED_WORDLIST = ['api', 'api/v1', 'api/v2', 'api/v3', 'admin', 'admin/login', 'administrator', 'login', 'logout', 'signin', 'signout', 'signup', 'register', 'dashboard', 'account', 'accounts', 'profile', 'settings', 'preferences', 'users', 'api/users', 'api/health', 'health', 'healthz', 'ready', 'live', 'status', 'metrics', 'debug', 'console', 'internal', 'private', 'backup', 'backups', 'backup.zip', 'backup.sql', 'db.sql', 'dump.sql', 'config', 'config.json', 'config.yml', 'configuration', 'swagger', 'swagger-ui', 'swagger-ui.html', 'swagger.json', 'openapi.json', 'api-docs', 'v2/api-docs', 'v3/api-docs', 'graphql', 'graphiql', 'api/graphql', 'uploads', 'files', 'download', 'export', 'search', 'upload', 'webhook', 'webhooks', 'actuator', 'actuator/env', 'actuator/health', 'actuator/metrics', 'actuator/beans', 'actuator/mappings', 'phpinfo.php', 'info.php', 'test', 'dev', 'staging', 'demo', 'portal', 'auth', 'auth/login', 'oauth', 'oauth2', 'oauth/token', '.well-known/openid-configuration', '.well-known/security.txt', '.git/HEAD', '.git/config', '.env', '.env.local', '.env.production', '.svn/entries', 'server-status', 'crossdomain.xml', 'clientaccesspolicy.xml', 'robots.txt', 'sitemap.xml', 'trace', 'server-info', 'jolokia', 'jolokia/list', 'api/swagger.json', 'api/openapi.json', 'rest', 'rest/api', 'internal/api', 'private/api', 'manage', 'management', 'manage/health', 'adminer', 'pma', 'phpmyadmin', 'cgi-bin/', 'console/login', 'monitoring', 'prometheus', 'kibana', 'grafana', 'api/docs', 'docs', 'api-version', 'version', 'about', 'contact', 'support'];

function baseDirUrl(u: URL): string {
  if (u.pathname.endsWith('/')) return u.href;
  const dir = u.pathname.slice(0, u.pathname.lastIndexOf('/') + 1) || '/';
  return `${u.origin}${dir}`;
}

function normalizeSoftBody(body: string): string {
  return body
    .replace(/[0-9a-f]{8}-[0-9a-f-]{27,}/gi, '<uuid>')
    .replace(/[0-9a-f]{16,}/gi, '<hex>')
    .replace(/\b\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?/g, '<ts>')
    .replace(/\b\d+\b/g, '<n>')
    .replace(/\s+/g, ' ')
    .trim()
    .slice(0, 60_000);
}

function looksSoft404(baseline: { status: number | null; norm: string; length: number }, res: { status?: number; body?: string | null; body_bytes?: number }): boolean {
  if (res.status !== baseline.status) return false;
  const body = res.body ?? '';
  if (!body) return false;
  const norm = normalizeSoftBody(body);
  if (norm && norm === baseline.norm) return true;
  const len = res.body_bytes ?? body.length;
  if (baseline.length > 200 && Math.abs(len - baseline.length) / baseline.length < 0.03) {
    // Similar length + same status + shared title/boilerplate is likely a dynamic 404 template.
    const baseHead = baseline.norm.slice(0, 120);
    if (baseHead.length > 30 && norm.slice(0, 120) === baseHead) return true;
  }
  return false;
}

async function crawlSite(startUrl: string, args: Record<string, unknown>, ctx: ReconContext): Promise<Record<string, unknown>> {
  const checkStart = await ctx.scope.checkUrl(startUrl);
  if (!checkStart.allowed) throw new ScopeViolation(checkStart.reason);
  const start = new URL(startUrl);
  const maxPages = Math.min(Math.max(Number(args.max_pages ?? 12) || 12, 1), 50);
  const maxDepth = Math.min(Math.max(Number(args.depth ?? 2) || 2, 0), 4);
  const queue: Array<{ url: string; depth: number }> = [{ url: start.toString(), depth: 0 }];
  const seen = new Set<string>([start.toString()]);
  const startOrigin = start.origin;
  const pages: Array<Record<string, unknown>> = [];
  const scripts = new Set<string>();
  const forms: Array<DiscoveredForm> = [];
  const sourceMaps = new Set<string>();
  const webSocketEndpoints = new Set<string>();
  const spaRoutes = new Set<string>();
  const apiVersionEndpoints = new Set<string>();
  const hiddenInputs: Array<{ name: string; value?: string; formAction: string }> = [];
  const endpoints = new Map<string, { endpoint: string; source: string; methods: string[]; context?: string }>();
  const parameters = new Map<string, { name: string; source: string; kind: string; endpoint?: string }>();
  const errors: Array<{ url: string; error: string }> = [];
  const skipExt = /\.(?:png|jpe?g|gif|svg|ico|css|woff2?|ttf|eot|map|mp4|webm|pdf|zip|tar|gz|rar|7z|exe|dmg|apk|docx?|xlsx?|pptx?)(?:\?|$)/i;
  const addParam = (name: string, source: string, kind: string, endpoint?: string) => {
    if (!name || name.length > 80 || parameters.has(`${name}|${source}|${kind}`)) return;
    parameters.set(`${name}|${source}|${kind}`, { name, source, kind, endpoint });
  };
  const addEndpoint = (ep: string, source: string, methods: string[] = [], context?: string) => {
    if (!ep || endpoints.size >= 300) return;
    const key = ep.toLowerCase();
    const cur = endpoints.get(key);
    if (cur) { for (const m of methods) if (!cur.methods.includes(m)) cur.methods.push(m); return; }
    endpoints.set(key, { endpoint: ep.slice(0, 240), source, methods, context });
  };
  while (queue.length && pages.length < maxPages) {
    const { url, depth } = queue.shift()!;
    const res = await runHttp(ctx, { method: 'GET', url, follow_redirects: true });
    if (!res.status) { errors.push({ url, error: res.error || 'request failed' }); continue; }
    const finalUrl = res.final_url ?? url;
    const ct = String(res.headers?.['content-type'] ?? '');
    const body = res.body ?? '';
    if (!/html|xml|text\/plain/i.test(ct) && body.length > 0) {
      pages.push({ url: finalUrl, depth, status: res.status, contentType: ct, title: '', skipped: 'non-html', traffic_id: res.traffic_id });
      continue;
    }
    const parsed = parseHtmlDocument(body, finalUrl);
    for (const s of parsed.scripts) if (new URL(s).origin === startOrigin) scripts.add(s);
    for (const sm of parsed.sourceMaps) if (new URL(sm).origin === startOrigin) sourceMaps.add(sm);
    for (const f of parsed.forms) forms.push(f);
    for (const ep of parsed.endpoints) { addEndpoint(ep.endpoint, ep.source, [], ep.context); if (/(?:^|\/)v\d+(?:\/|\?|$)|\/api\/v\d+/i.test(ep.endpoint)) apiVersionEndpoints.add(ep.endpoint); }
    for (const p of parsed.parameters) addParam(p.name, p.source, p.kind, p.endpoint);
    for (const h of parsed.hiddenInputs) hiddenInputs.push(h);
    for (const ws of parsed.webSocketEndpoints) {
      try { const wu = new URL(ws); const httpOrigin = wu.origin.replace(/^ws/, 'http'); if (httpOrigin !== startOrigin) continue; webSocketEndpoints.add(ws); addEndpoint(wu.pathname, ws, ['GET'], 'websocket endpoint discovered in HTML/inline script'); } catch { /* ignore */ }
    }
    for (const spa of parsed.spaRoutes) {
      if (!spa.startsWith('/')) continue;
      spaRoutes.add(spa);
      const cleanPath = spa.split('?')[0] ?? spa;
      addEndpoint(cleanPath.startsWith('/#/') ? cleanPath.slice(1) : cleanPath, finalUrl, ['GET'], 'SPA route discovered in HTML/script');
    }
    for (const l of parsed.links) {
      try {
        const u = new URL(l.href);
        for (const k of u.searchParams.keys()) addParam(k, l.href, 'query', u.pathname);
      } catch { /* ignore */ }
    }
    for (const f of parsed.forms) {
      const actionPath = (() => { try { return new URL(f.action).pathname; } catch { return f.action; } })();
      if (/api|graphql|form|search|submit|login|auth/i.test(f.action)) addEndpoint(actionPath, finalUrl, [f.method]);
    }
    const resolvedLinks: string[] = [];
    for (const l of parsed.links.slice(0, 250)) {
      let abs: URL;
      try { abs = new URL(l.href); } catch { continue; }
      if (abs.origin !== startOrigin) continue;
      abs.hash = '';
      const clean = abs.toString();
      resolvedLinks.push(clean);
      if (skipExt.test(abs.pathname)) continue;
      const scopeCheck = await ctx.scope.checkUrl(clean);
      if (!scopeCheck.allowed) continue;
      if (depth + 1 <= maxDepth && !seen.has(clean) && queue.length < 200) {
        seen.add(clean);
        queue.push({ url: clean, depth: depth + 1 });
      }
    }
    pages.push({
      url: finalUrl, depth, status: res.status, title: parsed.title,
      forms: parsed.forms, links: resolvedLinks.slice(0, 100), scripts: parsed.scripts.slice(0, 40),
      sourceMaps: parsed.sourceMaps, endpoints: parsed.endpoints.slice(0, 80), parameters: parsed.parameters.slice(0, 80),
      meta: parsed.meta, comments: parsed.comments.slice(0, 10), traffic_id: res.traffic_id,
    });
  }
  // Fetch a bounded set of discovered same-origin scripts to find source maps and endpoint literals.
  for (const scriptUrl of [...scripts].slice(0, 8)) {
    try {
      const check = await ctx.scope.checkUrl(scriptUrl);
      if (!check.allowed) continue;
      const js = await runHttp(ctx, { method: 'GET', url: scriptUrl, follow_redirects: true });
      if (!js.status || !js.body) continue;
      for (const m of js.body.matchAll(/sourceMappingURL=([^\s*]+)/g)) {
        try {
          const sm = new URL(m[1] ?? '', js.final_url ?? scriptUrl).toString();
          if (new URL(sm).origin === startOrigin) sourceMaps.add(sm);
        } catch { /* ignore invalid source map URL */ }
      }
      const analyzed = analyzeJsSource(js.body, js.final_url ?? scriptUrl);
      for (const ep of analyzed.endpoints) { addEndpoint(ep.endpoint, ep.source, ep.methods, ep.context); if (/(?:^|\/)v\d+(?:\/|\?|$)|\/api\/v\d+/i.test(ep.endpoint)) apiVersionEndpoints.add(ep.endpoint); }
      for (const ws of analyzed.webSocketEndpoints) {
        try { const wu = new URL(ws); const httpOrigin = wu.origin.replace(/^ws/, 'http'); if (httpOrigin !== startOrigin) continue; webSocketEndpoints.add(ws); addEndpoint(wu.pathname, ws, ['GET'], 'websocket endpoint discovered in JS'); } catch { /* ignore */ }
      }
      for (const spa of analyzed.spaRoutes) { if (!spa.startsWith('/')) continue; spaRoutes.add(spa); addEndpoint(spa.startsWith('/#/') ? spa.slice(1) : spa.split('?')[0] || spa, js.final_url ?? scriptUrl, ['GET'], 'SPA route discovered in JS'); }
    } catch { /* ignore individual script failures */ }
  }
  return {
    url: startUrl, pagesVisited: pages.length, maxPages, maxDepth,
    pages, scripts: [...scripts], forms, sourceMaps: [...sourceMaps],
    webSocketEndpoints: [...webSocketEndpoints], spaRoutes: [...spaRoutes], apiVersionEndpoints: [...apiVersionEndpoints],
    hiddenInputs: hiddenInputs.slice(0, 300),
    endpoints: [...endpoints.values()], parameters: [...parameters.values()],
    errors,
    note: 'GET-only same-origin crawl using an HTML parser; forms, links, scripts, source maps and parameters are extracted and scope-checked. Links to other hosts are not followed.',
  };
}

async function jsAnalysis(args: Record<string, unknown>, ctx: ReconContext): Promise<Record<string, unknown>> {
  const rawUrl = typeof args.url === 'string' ? args.url : '';
  const urls: string[] = [];
  if (rawUrl) urls.push(rawUrl);
  if (Array.isArray(args.urls)) urls.push(...(args.urls as unknown[]).map(String));
  if (!urls.length) throw new Error('url or urls is required');
  const scripts = [...new Set(urls)].slice(0, 12);
  const endpoints = new Map<string, JsEndpoint>();
  const secrets: Array<Record<string, string>> = [];
  const sourceMaps = new Set<string>();
  const webSocketEndpoints = new Set<string>();
  const spaRoutes = new Set<string>();
  const apiVersionEndpoints = new Set<string>();
  const scanned: Array<Record<string, unknown>> = [];
  const sourceMapAnalysis: Array<Record<string, unknown>> = [];
  const dynamicChunks = new Set<string>();
  const graphqlOperations: Array<{ name: string; type: string }> = [];
  const comments: string[] = [];
  const addEndpoints = (list: JsEndpoint[]) => { for (const e of list) if (!endpoints.has(e.endpoint.toLowerCase()) && endpoints.size < 400) endpoints.set(e.endpoint.toLowerCase(), e); };
  for (const scriptUrl of scripts) {
    const check = await ctx.scope.checkUrl(scriptUrl);
    if (!check.allowed) { scanned.push({ url: scriptUrl, error: check.reason }); continue; }
    const res = await runHttp(ctx, { method: 'GET', url: scriptUrl, follow_redirects: true });
    if (!res.status) { scanned.push({ url: scriptUrl, error: res.error, status: null }); continue; }
    const js = res.body ?? '';
    const base = res.final_url ?? scriptUrl;
    const analysis = analyzeJsSource(js, base);
    addEndpoints(analysis.endpoints);
    for (const s of analysis.secrets) if (secrets.length < 40) secrets.push(s);
    for (const sm of analysis.sourceMaps) sourceMaps.add(sm);
    for (const ws of analysis.webSocketEndpoints) {
      webSocketEndpoints.add(ws);
      try { const u = new URL(ws); addEndpoints([{ endpoint: u.pathname, source: base, methods: ['GET'], kind: 'websocket', confidence: 'medium', context: 'websocket endpoint discovered in JS' }]); } catch { /* ignore */ }
    }
    for (const spa of analysis.spaRoutes) { spaRoutes.add(spa); if (spa.startsWith('/')) addEndpoints([{ endpoint: spa.startsWith('/#/') ? spa.slice(1) : spa.split('?')[0] || spa, source: base, methods: ['GET'], kind: 'spa', confidence: 'low', context: 'SPA route discovered in JS' }]); }
    for (const v of analysis.apiVersionEndpoints) apiVersionEndpoints.add(v);
    for (const ch of analysis.dynamicChunks) dynamicChunks.add(ch);
    for (const g of analysis.graphqlOperations) graphqlOperations.push(g);
    for (const c of analysis.comments.slice(0, 10)) comments.push(`${base}: ${c}`);
    scanned.push({ url: base, status: res.status, bytes: res.body_bytes ?? js.length, parsed: analysis.parsed, parseError: analysis.parseError, endpointsFound: analysis.endpoints.length, secretsFound: analysis.secrets.length, sourceMaps: analysis.sourceMaps, traffic_id: res.traffic_id });
    // Fetch and analyze source maps within scope (bounded).
    if (args.fetch_source_maps !== false) {
      for (const sm of analysis.sourceMaps.slice(0, 3)) {
        if (sourceMapAnalysis.length >= 5) break;
        const smCheck = await ctx.scope.checkUrl(sm);
        if (!smCheck.allowed) continue;
        const smRes = await runHttp(ctx, { method: 'GET', url: sm, follow_redirects: true });
        if (!smRes.status || smRes.status !== 200 || !smRes.body) { sourceMapAnalysis.push({ url: sm, valid: false, status: smRes.status ?? null, error: smRes.error || 'not available' }); continue; }
        const parsedMap = analyzeSourceMap(smRes.body, sm);
        sourceMapAnalysis.push({ ...parsedMap, status: smRes.status, traffic_id: smRes.traffic_id });
        for (const e of (parsedMap.endpoints as JsEndpoint[] | undefined) ?? []) { if (!endpoints.has(e.endpoint.toLowerCase()) && endpoints.size < 400) endpoints.set(e.endpoint.toLowerCase(), e); }
        for (const sec of (parsedMap.secrets as Array<Record<string, string>> | undefined) ?? []) if (secrets.length < 40) secrets.push(sec);
      }
    }
  }
  return {
    scriptsScanned: scanned,
    endpoints: [...endpoints.values()],
    secrets,
    sourceMaps: [...sourceMaps],
    webSocketEndpoints: [...webSocketEndpoints],
    spaRoutes: [...spaRoutes],
    apiVersionEndpoints: [...apiVersionEndpoints],
    sourceMapAnalysis,
    dynamicChunks: [...dynamicChunks].slice(0, 80),
    graphqlOperations: [...new Map(graphqlOperations.map((g) => [`${g.type}:${g.name}`, g])).values()],
    comments: comments.slice(0, 20),
    note: 'AST-based JavaScript analysis (acorn) with regex fallback. Endpoint paths, methods, parameters, source maps, chunks and GraphQL operations are extracted; secret-like values are shown redacted. Validate real exposure before reporting.',
  };
}

function resolveLocalRef(spec: Record<string, any>, obj: Record<string, any>): Record<string, any> {
  if (!obj || typeof obj !== 'object' || typeof obj.$ref !== 'string') return obj;
  const ref = obj.$ref;
  if (!ref.startsWith('#/')) return obj;
  let cur: any = spec;
  for (const part of ref.slice(2).split('/')) {
    cur = cur?.[part.replace(/~1/g, '/').replace(/~0/g, '~')];
    if (cur === undefined) return obj;
  }
  return cur && typeof cur === 'object' ? cur : obj;
}

async function openapiAnalysis(rawUrl: string, ctx: ReconContext): Promise<Record<string, unknown>> {
  const u = new URL(rawUrl);
  const origin = u.origin;
  const baseDir = baseDirUrl(u);
  const candidates = /\.(?:json|yaml|yml)(?:\?|$)/i.test(u.pathname)
    ? [rawUrl]
    : [...new Set([rawUrl, `${baseDir}openapi.json`, `${baseDir}swagger.json`, `${baseDir}openapi.yaml`, `${baseDir}api-docs`, `${baseDir}v3/api-docs`, `${baseDir}api/openapi.json`, `${baseDir}swagger/v1/swagger.json`, `${baseDir}api/swagger.json`, `${baseDir}api-docs/swagger.json`, `${origin}/openapi.json`, `${origin}/swagger.json`, `${origin}/v3/api-docs`])];
  const tried: Array<{ url: string; status: number | null; note: string }> = [];
  let found: Record<string, unknown> | null = null;
  for (const candidate of candidates.slice(0, 16)) {
    const check = await ctx.scope.checkUrl(candidate);
    if (!check.allowed) { tried.push({ url: candidate, status: null, note: check.reason }); continue; }
    const res = await runHttp(ctx, { method: 'GET', url: candidate, follow_redirects: true });
    if (!res.status || res.status !== 200 || !res.body) { tried.push({ url: candidate, status: res.status ?? null, note: res.error || 'not a valid response' }); continue; }
    let spec: Record<string, any>;
    try {
      if (/\.ya?ml(?:\?|$)/i.test(candidate) || !/^\s*[{[]/.test(res.body)) {
        const YAML = await import('yaml');
        spec = YAML.parse(res.body) as Record<string, any>;
      } else spec = JSON.parse(res.body) as Record<string, any>;
    } catch { tried.push({ url: candidate, status: res.status, note: 'not valid JSON/YAML' }); continue; }
    if (!spec || typeof spec !== 'object' || !spec.paths || typeof spec.paths !== 'object') { tried.push({ url: candidate, status: res.status, note: 'no OpenAPI paths object' }); continue; }
    let baseUrl = `${origin}${baseDirUrl(new URL(candidate)).slice(origin.length)}`;
    if (Array.isArray(spec.servers) && spec.servers[0]?.url) {
      try { baseUrl = new URL(spec.servers[0].url, origin).toString().replace(/\/+$/, ''); } catch { /* keep origin */ }
    } else if (spec.host) baseUrl = `${(spec.schemes?.[0] || u.protocol.replace(':', ''))}://${spec.host}${spec.basePath || ''}`;
    const endpoints: Array<Record<string, unknown>> = [];
    const operations: Array<Record<string, unknown>> = [];
    const httpMethods = ['get', 'post', 'put', 'patch', 'delete', 'head', 'options', 'trace'];
    const globalSecurity = Array.isArray(spec.security) ? spec.security : null;
    for (const [p, itemRaw] of Object.entries(spec.paths)) {
      if (!itemRaw || typeof itemRaw !== 'object') continue;
      const item = itemRaw as Record<string, any>;
      const methods = httpMethods.filter((m) => Boolean(item[m]));
      const params = new Set<string>();
      const pathParams = (Array.isArray(item.parameters) ? item.parameters : []).map((x: any) => resolveLocalRef(spec, x)).map((x: any) => x?.name).filter(Boolean);
      for (const m of methods) {
        const op = item[m] ?? {};
        const opParams = [...(Array.isArray(item.parameters) ? item.parameters : []), ...(Array.isArray(op.parameters) ? op.parameters : [])].map((x: any) => resolveLocalRef(spec, x));
        const paramDetails = opParams.filter((x: any) => x?.name).map((x: any) => ({ name: String(x.name), in: String(x.in ?? 'query'), required: Boolean(x.required), schema: x.schema?.type ?? x.type ?? null }));
        for (const prm of [...paramDetails.map((x) => x.name), ...pathParams, ...[...String(p).matchAll(/\{([^}]+)\}/g)].map((mm) => mm[1])]) params.add(prm);
        if (baseUrl && spec.basePath && baseUrl.endsWith(String(spec.basePath).replace(/\/+$/, ''))) {
          // Swagger 2 basePath already included in baseUrl
        }
        const rbRaw = op.requestBody ? resolveLocalRef(spec, op.requestBody) : null;
        const rbContentMap = rbRaw?.content && typeof rbRaw.content === 'object' ? (rbRaw.content as Record<string, any>) : null;
        const rbContent = rbContentMap ? Object.keys(rbContentMap) : [];
        const rbSchemaRef = rbContent.length && rbContentMap ? (rbContentMap[rbContent[0]!]?.schema as any) : null;
        const rbSchema = rbSchemaRef ? resolveLocalRef(spec, rbSchemaRef) : null;
        const rbFields = rbSchema?.properties && typeof rbSchema.properties === 'object' ? Object.keys(rbSchema.properties) : [];
        for (const f of rbFields) params.add(f);
        const security = Array.isArray(op.security) ? op.security : globalSecurity;
        const responses = op.responses && typeof op.responses === 'object' ? Object.keys(op.responses) : [];
        operations.push({ path: String(p), method: m.toUpperCase(), operationId: op.operationId ?? null, summary: String(op.summary ?? '').slice(0, 200), tags: Array.isArray(op.tags) ? op.tags : [], parameters: paramDetails, requestBodyContentTypes: rbContent, requestBodyFields: rbFields, security: security ?? [], responses });
      }
      endpoints.push({
        path: baseUrl + (String(p).startsWith('/') ? String(p) : '/' + String(p)),
        rawPath: p, methods: methods.map((m) => m.toUpperCase()), parameters: [...params],
        summary: String(item.get?.summary ?? item.post?.summary ?? '').slice(0, 160),
      });
      if (endpoints.length >= 500) break;
    }
    const schemes = spec.components?.securitySchemes ?? spec.securityDefinitions ?? {};
    const authSchemes = Object.entries(schemes).map(([name, v]: [string, any]) => ({ name, type: v?.type ?? null, scheme: v?.scheme ?? null, bearerFormat: v?.bearerFormat ?? null, flows: v?.flows ? Object.keys(v.flows) : undefined }));
    found = {
      found: true, specUrl: candidate, title: String(spec.info?.title ?? ''), version: String(spec.info?.version ?? ''), specVersion: String(spec.openapi ?? spec.swagger ?? ''),
      servers: Array.isArray(spec.servers) ? spec.servers.map((s: any) => s?.url).filter(Boolean) : [], baseUrl,
      endpointCount: endpoints.length, operationCount: operations.length, endpoints, operations,
      authSchemes: Object.keys(schemes), securitySchemes: authSchemes, tags: Array.isArray(spec.tags) ? spec.tags.map((t: any) => t?.name).filter(Boolean) : [],
      traffic_id: res.traffic_id,
    };
    break;
  }
  return found ?? { found: false, tried, note: 'No OpenAPI/Swagger specification found at common locations. Try other paths with drift_http or provide a spec URL.' };
}

async function graphqlAnalysis(rawUrl: string, args: Record<string, unknown>, ctx: ReconContext): Promise<Record<string, unknown>> {
  const u = new URL(rawUrl);
  const baseDir = baseDirUrl(u);
  const candidates = [...new Set([rawUrl, `${baseDir}graphql`, `${baseDir}api/graphql`, `${baseDir}v1/graphql`, `${u.origin}/graphql`, `${u.origin}/api/graphql`])].slice(0, 6);
  const tried: Array<Record<string, unknown>> = [];
  for (const endpoint of candidates) {
    const check = await ctx.scope.checkUrl(endpoint);
    if (!check.allowed) { tried.push({ endpoint, status: null, note: check.reason }); continue; }
    const probe = await runHttp(ctx, { method: 'GET', url: `${endpoint}${endpoint.includes('?') ? '&' : '?'}query=${encodeURIComponent('{__typename}')}`, follow_redirects: false });
    if (!probe.status || probe.status !== 200) {
      tried.push({ endpoint, status: probe.status ?? null, note: probe.status === 405 ? 'GET not allowed (POST required — use drift_http POST, approval-gated)' : 'no GraphQL response' });
      continue;
    }
    let parsed: any; try { parsed = JSON.parse(probe.body ?? ''); } catch { tried.push({ endpoint, status: probe.status, note: 'non-JSON response' }); continue; }
    if (!parsed?.data?.__typename) { tried.push({ endpoint, status: probe.status, note: 'no GraphQL data.__typename' }); continue; }
    const introQuery = '{__schema{queryType{name fields{name args{name type{name kind ofType{name kind ofType{name kind}}}} type{name kind ofType{name kind}} isDeprecated}} mutationType{name fields{name args{name type{name kind ofType{name kind ofType{name kind}}}} type{name kind ofType{name kind}} isDeprecated}} subscriptionType{name fields{name args{name}}} types{name kind fields{name args{name}} inputFields{name} enumValues{name}} directives{name locations}}}';
    const intro = await runHttp(ctx, { method: 'GET', url: `${endpoint}${endpoint.includes('?') ? '&' : '?'}query=${encodeURIComponent(introQuery)}`, follow_redirects: false });
    let schema: any = null; try { schema = JSON.parse(intro.body ?? ''); } catch { /* ignore */ }
    const sc = schema?.data?.__schema;
    const argTypeName = (a: any) => a?.type?.name ?? a?.type?.ofType?.name ?? a?.type?.kind ?? 'unknown';
    const mapField = (f: any) => ({
      name: f.name,
      args: (f.args ?? []).map((a: any) => String(a.name)),
      argTypes: (f.args ?? []).map((a: any) => ({ name: a.name, type: argTypeName(a) })),
      returnType: f.type?.name ?? f.type?.ofType?.name ?? f.type?.kind ?? 'unknown',
    });
    const rawQueries = (sc?.queryType?.fields ?? []).slice(0, 150);
    const rawMutations = (sc?.mutationType?.fields ?? []).slice(0, 150);
    const rawSubscriptions = (sc?.subscriptionType?.fields ?? []).slice(0, 50);
    const queries = rawQueries.map(mapField);
    const mutations = rawMutations.map(mapField);
    const subscriptions = rawSubscriptions.map(mapField);
    const sensitiveMutations = rawMutations.filter((m: any) => /delete|remove|destroy|update|create|admin|role|permission|password|token|invite|transfer|approve/i.test(m.name) || (m.args ?? []).some((a: any) => /admin|role|owner|userId|accountId|orgId|tenantId/i.test(a.name))).map((m: any) => ({ name: m.name, args: (m.args ?? []).map((a: any) => String(a.name)) }));
    const parameterLeads = [...new Set([...rawQueries, ...rawMutations].flatMap((f: any) => (f.args ?? []).filter((a: any) => /^id$|Id$|uuid|email|username|token|role|admin|owner|tenant/i.test(a.name)).map((a: any) => `${f.name}(${a.name}: ${argTypeName(a)})`)))].slice(0, 100);
    const extra = { queries, mutations, subscriptions, sensitiveMutations, parameterLeads, fieldCount: queries.length + mutations.length, typeCount: sc?.types?.length ?? 0, types: (sc?.types ?? []).map((t: any) => ({ name: t.name, kind: t.kind })).slice(0, 100), directives: (sc?.directives ?? []).map((d: any) => d.name).slice(0, 50) };
    return {
      found: true, endpoint, typename: parsed.data.__typename, introspectionEnabled: Boolean(sc),
      queryType: sc?.queryType?.name ?? null, mutationType: sc?.mutationType?.name ?? null,
      ...extra, traffic_id: intro.traffic_id ?? probe.traffic_id,
    };
  }
  return { found: false, tried, note: 'No GET-introspectable GraphQL endpoint found. If a POST-only endpoint exists, use drift_http POST (requires approval) with an introspection query.' };
}

function jwtAnalyze(args: Record<string, unknown>): Record<string, unknown> {
  const token = String(args.token ?? '').trim().replace(/^Bearer\s+/i, '');
  if (!token) throw new Error('token is required (pass the JWT string without the Bearer prefix)');
  const parts = token.split('.');
  if (parts.length < 2) throw new Error('Not a JWT (expected header.payload.signature)');
  const decode = (p: string) => JSON.parse(Buffer.from(p.replace(/-/g, '+').replace(/_/g, '/'), 'base64').toString('utf8'));
  let header: Record<string, any>; let payload: Record<string, any>;
  try { header = decode(parts[0]!); payload = decode(parts[1]!); } catch { throw new Error('JWT header or payload is not valid base64url JSON'); }
  const findings: Array<{ issue: string; severity: 'info' | 'low' | 'medium' | 'high'; detail: string }> = [];
  const attackIdeas: Array<{ idea: string; safe_test: string }> = [];
  const alg = String(header.alg ?? '');
  if (/^none$/i.test(alg)) {
    findings.push({ issue: 'alg_none', severity: 'high', detail: 'JWT declares alg=none. Test whether the server accepts an unsigned token (remove signature) using an authorized request.' });
    attackIdeas.push({ idea: 'alg=none acceptance', safe_test: 'Replay the same token with signature removed / alg none and compare protected endpoint response with the valid token.' });
  }
  if (/^HS/i.test(alg)) {
    findings.push({ issue: 'hmac_algorithm', severity: 'info', detail: `Symmetric ${alg} JWT: assess whether a weak secret allows forgery within authorized limits; never attempt credential cracking outside scope.` });
    attackIdeas.push({ idea: 'algorithm confusion (RS256 -> HS256)', safe_test: 'If the service also exposes an RSA public key, test whether a token signed with the public key as HMAC secret is accepted.' });
  }
  if (/^RS|^ES|^PS/i.test(alg)) {
    findings.push({ issue: 'asymmetric_algorithm', severity: 'info', detail: `Asymmetric ${alg} JWT: verify key discovery (jku/x5u) is pinned; test alg confusion only with authorization.` });
  }
  if (parts.length === 2 || !parts[2]) findings.push({ issue: 'missing_signature', severity: 'high', detail: 'JWT has no signature segment; if accepted this is an authentication bypass.' });
  if (header.jku || header.x5u) findings.push({ issue: 'remote_key_reference', severity: 'medium', detail: `Header references remote key material (${header.jku ? 'jku' : 'x5u'}); verify the server allows only trusted key URLs.` });
  if (typeof header.kid === 'string' && /[./\\]|\.\.|http/i.test(header.kid)) findings.push({ issue: 'suspicious_kid', severity: 'medium', detail: `kid header contains path/URL-like characters (${header.kid.slice(0, 80)}); test path traversal/key injection server-side with approval.` });
  const now = Math.floor(Date.now() / 1000);
  if (typeof payload.exp !== 'number') findings.push({ issue: 'no_expiry', severity: 'medium', detail: 'No exp claim; tokens may remain valid indefinitely.' });
  else if (payload.exp < now) findings.push({ issue: 'expired', severity: 'info', detail: `Token expired at ${new Date(payload.exp * 1000).toISOString()}. If accepted, expiry is not enforced.` });
  if (typeof payload.nbf === 'number' && payload.nbf > now + 60) findings.push({ issue: 'not_before_in_future', severity: 'low', detail: 'nbf is in the future; check clock/validation handling.' });
  if (payload.role || payload.roles || payload.is_admin || payload.admin || payload.scope || payload.scopes || payload.permissions) findings.push({ issue: 'privileged_claims', severity: 'info', detail: 'Token carries authorization claims: ' + JSON.stringify({ role: payload.role, roles: payload.roles, admin: payload.admin ?? payload.is_admin, scope: payload.scope ?? payload.scopes, permissions: payload.permissions }) });
  if (payload.sub || payload.userId || payload.uid) attackIdeas.push({ idea: 'claim tampering / privilege comparison', safe_test: 'Query object endpoints with this token and a second authorized identity; compare accessible object IDs/permissions.' });
  return { header, payload, signaturePresent: Boolean(parts[2]), findings, attackIdeas, note: 'Offline decode only — signature was NOT verified and no request was sent. Use the claims and attack ideas to design authorized auth tests.' };
}

async function contentDiscovery(rawUrl: string, args: Record<string, unknown>, ctx: ReconContext): Promise<Record<string, unknown>> {
  const u = new URL(rawUrl);
  const checkStart = await ctx.scope.checkUrl(rawUrl);
  if (!checkStart.allowed) throw new ScopeViolation(checkStart.reason);
  const baseDir = baseDirUrl(u);
  const custom = Array.isArray(args.paths) ? (args.paths as unknown[]).map(String) : [];
  const words = [...new Set([...custom, ...EXPANDED_WORDLIST].map((p) => p.replace(/^\/+/, '')))].slice(0, Math.min(Number(args.limit ?? 160) || 160, 400));
  const baselinePath = `__drift_missing_${Math.random().toString(36).slice(2, 10)}__`;
  const baselineUrl = new URL(baselinePath, baseDir).toString();
  const baseline = await runHttp(ctx, { method: 'GET', url: baselineUrl, follow_redirects: false });
  const baselineNorm = normalizeSoftBody(baseline.body ?? '');
  const baselineInfo = { status: baseline.status ?? null, norm: baselineNorm, length: (baseline.body ?? '').length };
  const results: Array<Record<string, unknown>> = [];
  let index = 0;
  const concurrency = Math.max(1, Math.min(6, ctx.governor?.limits().maxConcurrentPerHost ?? 5));
  async function worker() {
    while (index < words.length) {
      const word = words[index++]!;
      const target = new URL(word, baseDir).toString();
      if (!(await ctx.scope.checkUrl(target)).allowed) continue;
      const res = await runHttp(ctx, { method: 'GET', url: target, follow_redirects: false });
      const body = (res.body ?? '').trim();
      const soft404 = looksSoft404(baselineInfo, { status: res.status, body, body_bytes: res.body_bytes });
      const classification = res.status === 401 || res.status === 403 ? 'protected' : [301, 302, 307, 308].includes(res.status ?? 0) ? 'redirect' : soft404 ? 'soft-404' : res.status === 200 && body.length > 0 ? 'found' : res.status === 200 ? 'empty-200' : 'not-found';
      if (classification !== 'not-found' && classification !== 'soft-404') {
        results.push({ path: word.startsWith('/') ? word : `/${word}`, url: target, status: res.status ?? null, classification, size: res.body_bytes ?? body.length, contentType: res.headers?.['content-type'] ?? null, location: res.headers?.location ? redactUrlLocal(String(res.headers.location)) : null, title: extractTitle(body), traffic_id: res.traffic_id });
      }
    }
  }
  await Promise.all(Array.from({ length: Math.min(concurrency, words.length) }, () => worker()));
  results.sort((a, b) => String(a.path).localeCompare(String(b.path)));
  return { origin: u.origin, baseUrl: baseDir, tested: words.length, baseline: { status: baselineInfo.status, url: baselineUrl }, results, found: results.filter((r) => r.classification === 'found' || r.classification === 'redirect' || r.classification === 'protected'), note: 'GET-only content discovery with dynamic soft-404 baseline. "found" requires validation of sensitivity; treat redirects/protected resources as leads.' };
}

function redactUrlLocal(raw: string): string {
  try { const u = new URL(raw); return u.origin + u.pathname; } catch { return raw; }
}

async function parameterDiscovery(rawUrl: string, args: Record<string, unknown>, ctx: ReconContext): Promise<Record<string, unknown>> {
  const check = await ctx.scope.checkUrl(rawUrl);
  if (!check.allowed) throw new ScopeViolation(check.reason);
  const res = await runHttp(ctx, { method: 'GET', url: rawUrl, follow_redirects: true });
  const parsed = parseHtmlDocument(res.body ?? '', res.final_url ?? rawUrl);
  const params = new Map<string, { name: string; source: string; kind: string; endpoint?: string; example?: string }>();
  const add = (name: string, source: string, kind: string, endpoint?: string) => { if (name && name.length <= 80 && !/[{}]/.test(name) && !params.has(`${name}|${source}|${kind}`)) params.set(`${name}|${source}|${kind}`, { name, source, kind, endpoint }); };
  for (const p of parsed.parameters) add(p.name, p.source, p.kind, p.endpoint);
  const scriptUrls = parsed.scripts.slice(0, 6);
  for (const s of scriptUrls) {
    if (!(await ctx.scope.checkUrl(s)).allowed) continue;
    const jsRes = await runHttp(ctx, { method: 'GET', url: s, follow_redirects: true });
    if (!jsRes.body) continue;
    const a = analyzeJsSource(jsRes.body, jsRes.final_url ?? s);
    for (const ep of a.endpoints) {
      try { const u = new URL(ep.endpoint, s); for (const k of u.searchParams.keys()) add(k, s, 'query', ep.endpoint); } catch { /* ignore */ }
      for (const h of ep.parameterHints ?? []) add(h, s, 'template', ep.endpoint);
    }
  }
  const list = [...params.values()];
  return { url: res.final_url ?? rawUrl, parameterCount: list.length, parameters: list.slice(0, 400), groups: { query: list.filter((p) => p.kind === 'query'), form: list.filter((p) => p.kind === 'form'), hidden: list.filter((p) => p.kind === 'hidden'), template: list.filter((p) => p.kind === 'template'), other: list.filter((p) => !['query', 'form', 'hidden', 'template'].includes(p.kind)) }, traffic_id: res.traffic_id, note: 'Parameters discovered from HTML forms, links, inline scripts and in-scope JavaScript templates. Validate each within scope.' };
}

async function authSurfaceDiscovery(rawUrl: string, ctx: ReconContext): Promise<Record<string, unknown>> {
  const check = await ctx.scope.checkUrl(rawUrl);
  if (!check.allowed) throw new ScopeViolation(check.reason);
  const res = await runHttp(ctx, { method: 'GET', url: rawUrl, follow_redirects: true });
  const finalUrl = res.final_url ?? rawUrl;
  const parsed = parseHtmlDocument(res.body ?? '', finalUrl);
  const baseDir = baseDirUrl(new URL(finalUrl));
  const loginForms = parsed.forms.filter((f) => f.hasPassword || /login|signin|auth/i.test(f.action) || f.inputs.some((i) => /user|email|login/i.test(i.name) && i.type !== 'hidden'));
  const authLinkRe = /login|signin|sign-in|signup|sign-up|register|oauth|sso|saml|forgot|reset-password|password\/reset|auth\//i;
  const authLinks = parsed.links.filter((l) => authLinkRe.test(l.href) || authLinkRe.test(l.text)).slice(0, 60);
  const oauthProviders = [...new Set([...parsed.links.map((l) => `${l.href} ${l.text}`), ...parsed.scripts].flatMap((text) => {
    const found: string[] = [];
    for (const p of ['google', 'github', 'facebook', 'microsoft', 'apple', 'okta', 'auth0', 'keycloak', 'azure', 'gitlab']) if (new RegExp(`(?:oauth|sso|auth)[^\\s"']*${p}|${p}[^\\s"']*(?:oauth|sso|login)`, 'i').test(text)) found.push(p);
    return found;
  }))];
  const inline = [...parsed.inlineScripts, ...parsed.comments].join('\n');
  const tokenStorageHints = [...new Set([...inline.matchAll(/localStorage\.(?:getItem|setItem)\(\s*["']([^"']+)["']/g)].map((m) => m[1]!).filter(Boolean))].slice(0, 20);
  const jwtHints = /eyJ[A-Za-z0-9_-]{10,}\./.test(inline) || /Bearer\s/i.test(inline);
  const cookieNames = String(res.headers?.['set-cookie'] ?? '').split('\n').filter(Boolean).map((l) => l.split('=')[0]?.trim()).filter(Boolean);
  const candidates = ['/login', '/signin', '/api/auth/login', '/api/login', '/auth/login', '/api/auth/session', '/api/me', '/me', '/.well-known/openid-configuration'];
  const probed: Array<Record<string, unknown>> = [];
  for (const p of candidates.slice(0, 8)) {
    const target = new URL(p.replace(/^\//, ''), baseDir).toString();
    if (!(await ctx.scope.checkUrl(target)).allowed) continue;
    const r = await runHttp(ctx, { method: 'GET', url: target, follow_redirects: false });
    if (r.status && r.status !== 404) probed.push({ path: p, url: target, status: r.status, contentType: r.headers?.['content-type'] ?? null, authHint: r.status === 401 ? 'requires-auth' : r.status === 200 ? 'reachable' : r.status === 403 ? 'forbidden' : null, traffic_id: r.traffic_id });
  }
  return {
    url: finalUrl,
    authMechanisms: [...new Set([...(cookieNames.length ? ['cookie-session'] : []), ...(jwtHints ? ['jwt/bearer-hint'] : []), ...(oauthProviders.length ? ['oauth/sso'] : []), ...(parsed.forms.some((f) => f.hasPassword) ? ['password-form'] : [])])],
    loginForms,
    passwordForms: parsed.forms.filter((f) => f.hasPassword),
    authLinks,
    oauthProviders,
    candidateAuthEndpoints: probed,
    cookies: cookieNames,
    tokenStorageKeys: tokenStorageHints,
    csrfProtectedForms: parsed.forms.filter((f) => f.hasCsrfToken).length,
    jwtOrBearerHintsInClient: jwtHints,
    note: 'Authentication surface mapped from HTML forms/links/scripts and GET probes of common auth endpoints. POST login attempts are state-changing and should be performed via drift_http with operator approval using dedicated test accounts.',
  };
}

async function apiInventory(rawUrl: string, args: Record<string, unknown>, ctx: ReconContext): Promise<Record<string, unknown>> {
  const check = await ctx.scope.checkUrl(rawUrl);
  if (!check.allowed) throw new ScopeViolation(check.reason);
  const res = await runHttp(ctx, { method: 'GET', url: rawUrl, follow_redirects: true });
  const finalUrl = res.final_url ?? rawUrl;
  const parsed = parseHtmlDocument(res.body ?? '', finalUrl);
  const inventory = new Map<string, { endpoint: string; methods: string[]; parameters: string[]; source: string[]; authHints: string[]; kind: string }>();
  const add = (ep: string, method: string | null, params: string[], source: string, kind: string) => {
    let path = ep;
    try { if (/^https?:\/\//i.test(ep)) { const u = new URL(ep); path = u.pathname + u.search; } } catch { /* ignore */ }
    if (!path || path.length > 300 || /\.(?:png|jpe?g|css|woff2?|svg|ico)(?:\?|$)/i.test(path)) return;
    const key = path.toLowerCase();
    let cur = inventory.get(key);
    if (!cur) { cur = { endpoint: path, methods: [], parameters: [], source: [], authHints: [], kind }; inventory.set(key, cur); }
    if (method && !cur.methods.includes(method.toUpperCase())) cur.methods.push(method.toUpperCase());
    for (const p of params) if (p && !cur.parameters.includes(p)) cur.parameters.push(p);
    if (!cur.source.includes(source)) cur.source.push(source);
    if (!/^(?:GET|HEAD)$/.test(method ?? 'GET')) cur.authHints.push('state-changing');
  };
  for (const f of parsed.forms) {
    let path = f.action; try { path = new URL(f.action).pathname; } catch { /* ignore */ }
    add(path, f.method, f.inputs.map((i) => i.name).filter(Boolean), finalUrl, 'html-form');
    if (f.hasCsrfToken) inventory.get(path.toLowerCase())?.authHints.push('csrf-token');
  }
  for (const ep of parsed.endpoints) add(ep.endpoint, null, [], ep.source, 'html-inline');
  const relationships: Array<{ from: string; to: string; type: string; label?: string }> = [{ from: 'page', to: finalUrl, type: 'document' }];
  for (const s of parsed.scripts.slice(0, 5)) {
    if (!(await ctx.scope.checkUrl(s)).allowed) continue;
    const jsRes = await runHttp(ctx, { method: 'GET', url: s, follow_redirects: true });
    if (!jsRes.body) continue;
    const a = analyzeJsSource(jsRes.body, jsRes.final_url ?? s);
    relationships.push({ from: finalUrl, to: s, type: 'loads-script' });
    for (const ep of a.endpoints) {
      add(ep.endpoint, ep.methods[0] ?? null, ep.parameterHints ?? [], s, 'javascript');
      relationships.push({ from: s, to: ep.endpoint, type: 'references-endpoint', label: ep.methods.join(',') || undefined });
    }
    for (const e of a.endpoints) for (const p of e.parameterHints ?? []) relationships.push({ from: e.endpoint, to: p, type: 'has-parameter' });
  }
  let spec: Record<string, unknown> | null = null;
  if (args.include_openapi !== false) {
    const oa = await openapiAnalysis(finalUrl, ctx);
    if (oa.found) {
      spec = { specUrl: oa.specUrl, title: oa.title, version: oa.version, endpointCount: oa.endpointCount, authSchemes: oa.authSchemes };
      for (const ep of (oa.endpoints as Array<Record<string, unknown>>) ?? []) {
        add(String(ep.path), ((ep.methods as string[]) ?? [])[0] ?? null, (ep.parameters as string[]) ?? [], String(oa.specUrl), 'openapi');
        for (const m of (ep.methods as string[]) ?? []) add(String(ep.path), m, (ep.parameters as string[]) ?? [], String(oa.specUrl), 'openapi');
      }
      relationships.push({ from: 'openapi', to: String(oa.specUrl), type: 'specification' });
    }
  }
  let gql: Record<string, unknown> | null = null;
  if (args.include_graphql !== false) {
    const g = await graphqlAnalysis(finalUrl, args, ctx);
    if (g.found) {
      gql = { endpoint: g.endpoint, introspectionEnabled: g.introspectionEnabled, queries: (g.queries as unknown[] | undefined)?.length ?? 0, mutations: (g.mutations as unknown[] | undefined)?.length ?? 0, sensitiveMutations: g.sensitiveMutations };
      add(String(g.endpoint), null, [], 'graphql', 'graphql');
      relationships.push({ from: finalUrl, to: String(g.endpoint), type: 'graphql-endpoint' });
    }
  }
  const apiEndpoints = [...inventory.values()].filter((e) => /api|graphql|auth|login|admin|v\d|webhook|upload|export|user|order|account|profile|search|form/i.test(e.endpoint) || e.kind === 'openapi' || e.kind === 'graphql');
  return {
    url: finalUrl,
    endpointCount: apiEndpoints.length,
    endpoints: apiEndpoints.slice(0, 300),
    parameters: [...new Set(apiEndpoints.flatMap((e) => e.parameters))].slice(0, 200),
    authSchemes: spec?.authSchemes ?? [],
    openapi: spec,
    graphql: gql,
    relationships: relationships.slice(0, 400),
    technologies: guessTech(res.headers ?? {}, res.body ?? '', parsed.generator, parsed),
    traffic_id: res.traffic_id,
    note: 'API inventory built from HTML forms, in-scope JavaScript AST analysis, OpenAPI/Swagger discovery and GraphQL introspection with endpoint/parameter/document relationships. Leads still require manual/differential validation.',
  };
}

/** Enhanced reconnaissance actions (crawl, JS/AST, API specs, GraphQL, JWT, content/parameter/auth discovery, API inventory). */
async function reconActionV2(action: string, args: Record<string, unknown>, ctx: ReconContext): Promise<Record<string, unknown> | null> {
  const rawUrl = typeof args.url === 'string' ? args.url : '';
  switch (action) {
    case 'crawl': {
      if (!rawUrl) throw new Error('url is required');
      return crawlSite(rawUrl, args, ctx);
    }
    case 'js_analysis':
      return jsAnalysis(args, ctx);
    case 'openapi': {
      if (!rawUrl) throw new Error('url is required');
      return openapiAnalysis(rawUrl, ctx);
    }
    case 'graphql': {
      if (!rawUrl) throw new Error('url is required');
      return graphqlAnalysis(rawUrl, args, ctx);
    }
    case 'jwt_analyze':
      return jwtAnalyze(args);
    case 'content_discovery': {
      if (!rawUrl) throw new Error('url is required');
      return contentDiscovery(rawUrl, args, ctx);
    }
    case 'parameters': {
      if (!rawUrl) throw new Error('url is required');
      return parameterDiscovery(rawUrl, args, ctx);
    }
    case 'auth_surface': {
      if (!rawUrl) throw new Error('url is required');
      return authSurfaceDiscovery(rawUrl, ctx);
    }
    case 'api_inventory': {
      if (!rawUrl) throw new Error('url is required');
      return apiInventory(rawUrl, args, ctx);
    }
    default:
      return null;
  }
}

export interface SubdomainTakeoverCheckResult {
  host: string;
  cname: string | null;
  provider: string | null;
  candidate: boolean;
  status: 'verified' | 'no_cname' | 'no_provider_match' | 'no_signature_match' | 'fetch_failed';
  reason: string;
  proof?: Record<string, unknown>;
  trafficIds?: string[];
  artifactId?: string;
}

/**
 * Non-destructive subdomain takeover check. Requires BOTH:
 *  1) a live CNAME target matching a static provider fingerprint, and
 *  2) a fresh scoped HTTP response containing that provider's specific unclaimed/not-found signature.
 * CNAME existence alone, cached responses and generic 404s never produce a candidate.
 */
export async function checkSubdomainTakeover(
  input: { host: string; cname?: string | string[]; url?: string; scheme?: string },
  opts: {
    ctx?: ReconContext;
    resolveCname?: (host: string) => Promise<string[]>;
    fetch?: (url: string) => Promise<{ status: number; body: string; headers?: Record<string, string>; trafficIds?: string[] }>;
  } = {},
): Promise<SubdomainTakeoverCheckResult> {
  const host = normalizeHost(input.host);
  if (!host) return { host: '', cname: null, provider: null, candidate: false, status: 'no_cname', reason: 'host is required' };
  let cnames: string[] = [];
  if (typeof input.cname === 'string' && input.cname.trim()) cnames = [input.cname.trim()];
  else if (Array.isArray(input.cname)) cnames = input.cname.map((c) => String(c).trim()).filter(Boolean);
  if (!cnames.length) {
    try {
      if (opts.resolveCname) cnames = await opts.resolveCname(host);
      else cnames = await dns.resolveCname(host);
    } catch (err) {
      return { host, cname: null, provider: null, candidate: false, status: 'no_cname', reason: `CNAME lookup failed (${(err as NodeJS.ErrnoException).code || (err as Error).message}); CNAME existence is required` };
    }
  }
  const cname = cnames.map((c) => String(c).toLowerCase().replace(/\.+$/, '')).find(Boolean) ?? null;
  if (!cname) return { host, cname: null, provider: null, candidate: false, status: 'no_cname', reason: 'no CNAME record found; takeover requires a live CNAME to a third-party service' };
  const fp = matchTakeoverCname(cname);
  if (!fp) return { host, cname, provider: null, candidate: false, status: 'no_provider_match', reason: `CNAME ${cname} does not match a maintained third-party takeover fingerprint` };
  const url = input.url || `${input.scheme ?? 'https'}://${host}/`;
  const headers = { 'cache-control': 'no-cache, no-store', pragma: 'no-cache', accept: '*/*' };
  let status = 0; let body = ''; let trafficIds: string[] = [];
  try {
    if (opts.fetch) {
      const r = await opts.fetch(url);
      status = Number(r.status) || 0; body = String(r.body ?? ''); trafficIds = r.trafficIds ?? [];
    } else {
      let ctx = opts.ctx;
      if (!ctx) {
        // Direct callers without a context still fetches non-destructively but cannot enforce DRIFT scope; reconAction always supplies ctx.
        const r = await fetch(url, { headers, redirect: 'manual', signal: AbortSignal.timeout(8000) });
        status = r.status; body = await r.text();
      } else {
        const check = await ctx.scope.checkUrl(url);
        if (!check.allowed) throw new ScopeViolation(check.reason);
        const res = await executeHttpTool({ method: 'GET', url, headers, follow_redirects: false, timeout_ms: 8000 }, ctx);
        if (!res.ok && !res.status) {
          return { host, cname, provider: fp.provider, candidate: false, status: 'fetch_failed', reason: `fresh HTTP check failed: ${res.error ?? 'no response'}`, trafficIds: res.traffic_ids ?? (res.traffic_id ? [res.traffic_id] : []) };
        }
        status = Number(res.status ?? 0); body = String(res.body ?? '');
        trafficIds = res.traffic_ids?.length ? res.traffic_ids : res.traffic_id ? [res.traffic_id] : [];
      }
    }
  } catch (err) {
    if (err instanceof ScopeViolation) throw err;
    return { host, cname, provider: fp.provider, candidate: false, status: 'fetch_failed', reason: `fresh HTTP check failed: ${(err as Error).message}` };
  }
  if (!body) body = '';
  const match = matchTakeoverResponse(fp, body);
  const checkedAt = new Date().toISOString();
  const generic404 = (status === 404 || status === 403) && /not found|404|forbidden|does not exist/i.test(body) && !match;
  if (!match) {
    return {
      host, cname, provider: fp.provider, candidate: false, status: 'no_signature_match',
      reason: `CNAME points to ${fp.label} (${fp.provider}) but fresh HTTP ${status} response did not contain a provider-specific unclaimed/not-found signature${generic404 ? ' (generic 404 rejected)' : ''}`,
      trafficIds,
      proof: {
        schema: 'drift.subdomain_takeover_proof/v1', host, cname, provider: fp.provider, providerLabel: fp.label,
        candidate: false, cnameMatched: true, matchedSignature: '', reference: fp.reference,
        freshResponse: { url, status, bodyPreview: body.slice(0, 1200), bodySha256: sha256(body), matchedSignature: '', trafficId: trafficIds[0] ?? null, checkedAt },
      },
    };
  }
  const proof: Record<string, unknown> = {
    schema: 'drift.subdomain_takeover_proof/v1', host, cname, provider: fp.provider, providerLabel: fp.label,
    candidate: true, cnameMatched: true, matchedSignature: match.matchedSignature, reference: fp.reference,
    freshResponse: { url, status, bodyPreview: body.slice(0, 1200), bodySha256: sha256(body), matchedSignature: match.matchedSignature, trafficId: trafficIds[0] ?? null, checkedAt },
  };
  return {
    host, cname, provider: fp.provider, candidate: true, status: 'verified',
    reason: `CNAME ${cname} still points to ${fp.label} and fresh HTTP ${status} response contains provider-specific unclaimed signature "${match.matchedSignature}"`,
    proof, trafficIds,
  };
}

async function mcpDiscover(rawUrl: string, args: Record<string, unknown>, ctx: ReconContext): Promise<Record<string, unknown>> {
  let base: URL;
  try { base = new URL(rawUrl); } catch { throw new Error('mcp_discover requires a valid absolute http(s) URL'); }
  const origin = base.origin;
  const candidates: string[] = [];
  const add = (u: string) => { if (!candidates.includes(u)) candidates.push(u); };
  const pathLower = base.pathname.toLowerCase();
  if (pathLower.includes('/mcp') || pathLower.includes('.well-known')) add(rawUrl);
  if (typeof args.manifest_url === 'string' && args.manifest_url.trim()) add(new URL(args.manifest_url.trim(), origin).toString());
  if (Array.isArray(args.manifest_urls)) for (const u of (args.manifest_urls as unknown[]).slice(0, 10)) if (typeof u === 'string' && u.trim()) add(new URL(u.trim(), origin).toString());
  // Only MCP/agentic-specific well-known paths are checked (never unrelated API/application endpoints).
  add(`${origin}/mcp`);
  add(`${origin}/.well-known/mcp`);
  add(`${origin}/.well-known/agentic-service`);
  const scanned: Array<Record<string, unknown>> = [];
  const endpoints: Array<Record<string, unknown>> = [];
  const manifests: Array<Record<string, unknown>> = [];
  const toolNames = new Set<string>();
  for (const candidate of candidates.slice(0, 6)) {
    const check = await ctx.scope.checkUrl(candidate);
    if (!check.allowed) {
      scanned.push({ url: candidate, skipped: true, reason: check.reason });
      continue;
    }
    const res = await runHttp(ctx, { method: 'GET', url: candidate, headers: { accept: 'application/json, text/plain;q=0.5', 'cache-control': 'no-cache' }, follow_redirects: false, timeout_ms: 6000 });
    if (!res.ok && !res.status) {
      scanned.push({ url: candidate, status: null, detected: false, reason: res.error ?? 'request failed' });
      continue;
    }
    const status = Number(res.status ?? 0);
    const contentType = String(res.headers?.['content-type'] ?? '');
    const body = String(res.body ?? '');
    let parsed: Record<string, unknown> | null = null;
    try { const j = JSON.parse(body); if (j && typeof j === 'object' && !Array.isArray(j)) parsed = j as Record<string, unknown>; } catch { /* not json */ }
    const toolsRaw = parsed && Array.isArray(parsed.tools) ? parsed.tools as Array<Record<string, unknown>> : (parsed && parsed.manifest && typeof parsed.manifest === 'object' && Array.isArray((parsed.manifest as Record<string, unknown>).tools) ? (parsed.manifest as Record<string, unknown>).tools as Array<Record<string, unknown>> : null);
    const toolNamesHere = toolsRaw ? toolsRaw.map((t) => String(t?.name ?? '')).filter(Boolean) : [];
    for (const n of toolNamesHere) toolNames.add(n);
    const mentionsMcp = /\bmcp\b|model context protocol|jsonrpc/i.test(body) || Boolean(parsed && (parsed.mcp || parsed.capabilities || parsed.serverInfo || parsed.tools));
    const pathIsMcp = /(?:^|\/)mcp\/?$/i.test(new URL(candidate).pathname) || new URL(candidate).pathname.toLowerCase().includes('/.well-known/mcp');
    const detectedManifest = Boolean(parsed && (toolsRaw !== null || Array.isArray(parsed.tools))) && /json/i.test(contentType || 'application/json') || Boolean(parsed && parsed.schema && /manifest/i.test(String(parsed.schema)));
    const detectedEndpoint = (pathIsMcp && (status === 200 || status === 400 || status === 401 || status === 403 || status === 405) && (parsed !== null || /jsonrpc|mcp/i.test(contentType) || /mcp/i.test(String(res.headers?.allow ?? '')) || mentionsMcp)) || (status === 200 && parsed !== null && (Array.isArray(parsed.tools) || parsed.serverInfo || parsed.capabilities));
    if (pathIsMcp && status === 405 && !parsed) {
      scanned.push({ url: candidate, status, contentType, detected: false, reason: 'HTTP 405 without MCP JSON-RPC/manifest indicator; not enough to declare MCP endpoint' });
      continue;
    }
    if (detectedManifest || detectedEndpoint) {
      endpoints.push({ url: candidate, protocol: /\.well-known|manifest/i.test(new URL(candidate).pathname) || toolsRaw ? 'manifest-http-and-jsonrpc' : 'jsonrpc-http', status, tools: toolNamesHere.slice(0, 50) });
      if (toolsRaw) manifests.push({ url: candidate, tools: toolNamesHere.slice(0, 50), toolCount: toolNamesHere.length, schema: parsed?.schema ?? null, serverInfo: parsed?.serverInfo ?? null });
      scanned.push({ url: candidate, status, contentType, detected: true, tools: toolNamesHere.slice(0, 50) });
    } else {
      scanned.push({ url: candidate, status, contentType, detected: false, reason: status === 404 ? 'not found' : 'no MCP/agentic manifest or JSON-RPC indicator' });
    }
  }
  const detected = endpoints.length > 0;
  return {
    action: 'mcp_discover', url: rawUrl, origin, target_type: detected ? 'agentic-service' : null, detected,
    endpoints, manifests, tools: [...toolNames].slice(0, 100), scanned,
    note: detected
      ? 'MCP/agentic endpoint(s) detected through bounded GET reconnaissance only. Use drift_test action=mcp_trust_probe with the discovered endpoint and explicit controlled probe configs (manifest/chain/injection) only on authorized targets.'
      : 'No MCP/agentic endpoint detected at MCP-specific paths. mcp_trust_probe refuses to probe unrelated HTTP endpoints unless the target is declared as agentic-service with an MCP URL/manifest.',
  };
}

export async function reconAction(action: string, args: Record<string, unknown>, ctx: ReconContext): Promise<Record<string, unknown>> {
  const v2 = await reconActionV2(action, args, ctx);
  if (v2) return v2;
  const rawUrl = typeof args.url === 'string' ? args.url : '';
  if (rawUrl && ['fingerprint', 'robots', 'security_headers', 'cors', 'methods', 'sensitive_paths'].includes(action)) {
    const pre = await ctx.scope.checkUrl(rawUrl);
    if (!pre.allowed) throw new ScopeViolation(pre.reason);
  }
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
      if (!check.allowed || !check.pinnedAddress) throw new ScopeViolation(check.reason);
      return tlsInfo(host, port, 8000, check.pinnedAddress);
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
      const wildcardIps = new Set<string>();
      try {
        const wild = await dns.lookup(`__drift_wildcard_${Math.random().toString(36).slice(2, 10)}.${root}`, { all: true });
        for (const w of wild) wildcardIps.add(w.address);
      } catch { /* no wildcard */ }
      const found: Array<{ host: string; ips: string[]; cname?: string[]; wildcard?: boolean; cnameServiceLead?: { provider: string; label: string; reference: string }; verifiedTakeover?: Record<string, unknown> }> = [];
      let idx = 0;
      async function worker() {
        while (idx < candidates.length) {
          const label = candidates[idx++];
          const fqdn = `${label}.${root}`;
          const allowed = await ctx.scope.checkHost(fqdn);
          if (!allowed.allowed) continue;
          try {
            const ips = await dns.lookup(fqdn, { all: true });
            if (ips.length) {
              const item: { host: string; ips: string[]; cname?: string[]; wildcard?: boolean; cnameServiceLead?: { provider: string; label: string; reference: string }; verifiedTakeover?: Record<string, unknown> } = { host: fqdn, ips: ips.map((i) => i.address) };
              if (wildcardIps.size && item.ips.every((ip) => wildcardIps.has(ip))) item.wildcard = true;
              try { item.cname = await dns.resolveCname(fqdn); } catch { /* not CNAME */ }
              const cname = item.cname?.[0]?.toLowerCase();
              if (cname) {
                const fp = matchTakeoverCname(cname);
                if (fp) {
                  item.cnameServiceLead = { provider: fp.provider, label: fp.label, reference: fp.reference };
                  try {
                    const checkResult = await checkSubdomainTakeover({ host: fqdn, cname }, { ctx });
                    if (checkResult.candidate) item.verifiedTakeover = { ...(checkResult.proof ?? {}), trafficIds: checkResult.trafficIds, artifactId: (() => { if (!ctx.tasks) return undefined; try { const text = JSON.stringify(checkResult.proof); const art = ctx.tasks.addArtifact(ctx.taskId, { kind: 'subdomain_takeover_proof', role: ctx.role, agentName: ctx.agentName ?? ctx.role, sessionId: ctx.sessionId ?? null, runId: ctx.runId ?? null, title: `Subdomain takeover proof — ${fqdn} -> ${fp.provider}`.slice(0, 200), contentType: 'application/json', contentText: text, sha256: sha256(text), size: Buffer.byteLength(text) }); return art.id; } catch { return undefined; } })() };
                  } catch { /* scope/fetch lead only; never promote CNAME existence alone */ }
                }
              }
              found.push(item);
            }
          } catch {
            /* NXDOMAIN */
          }
        }
      }
      await Promise.all(Array.from({ length: 10 }, () => worker()));
      found.sort((a, b) => a.host.localeCompare(b.host));
      return {
        domain: root, wordlistSize: candidates.length, wildcardIps: [...wildcardIps], found,
        takeoverCandidates: found.filter((f) => f.verifiedTakeover).map((f) => ({ host: f.host, ...(f.verifiedTakeover ?? {}) })),
        cnameLeads: found.filter((f) => f.cnameServiceLead && !f.verifiedTakeover).map((f) => ({ host: f.host, cname: f.cname, ...(f.cnameServiceLead ?? {}) })),
        note: 'DNS enumeration within scope. CNAMEs matching a static provider fingerprint are listed as unverified cnameLeads; only entries with BOTH a provider CNAME and a fresh provider-specific unclaimed HTTP response appear in takeoverCandidates (never CNAME existence alone or generic 404).',
      };
    }
    case 'fingerprint': {
      if (!rawUrl) throw new Error('url is required');
      const res = await runHttp(ctx, { method: 'GET', url: rawUrl, follow_redirects: true });
      if (!res.ok) return { ...res, error: res.error };
      const body = res.body ?? '';
      const parsedHtml = parseHtmlDocument(body, res.final_url ?? rawUrl);
      const html = analyzeHtml(body, res.final_url ?? rawUrl);
      const headers = res.headers ?? {};
      const tech = guessTech(headers, body, parsedHtml.generator, parsedHtml);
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
        securityHeaders: analyzeSecurityHeaders(res, res.final_url ?? rawUrl),
        meta: parsedHtml.meta,
        forms: parsedHtml.forms,
        endpoints: parsedHtml.endpoints,
        parameters: parsedHtml.parameters,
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
      const baseDir = baseDirUrl(u);
      const custom = Array.isArray(args.paths) ? (args.paths as unknown[]).map(String) : [];
      const defaultPaths = ['/.git/HEAD', '/.env', '/.env.local', '/.env.production', '/.git/config', '/server-status', '/actuator/health', '/actuator/env', '/actuator/metrics', '/swagger.json', '/openapi.json', '/api-docs', '/v3/api-docs', '/.DS_Store', '/backup.zip', '/config.json', '/.well-known/security.txt', '/phpinfo.php', '/server-info', '/jolokia/list'];
      const paths = [...new Set([...custom, ...defaultPaths].map((p) => (p.startsWith('/') ? p : '/' + p)))].slice(0, 60);
      const baselinePath = `/__drift_missing_${Math.random().toString(36).slice(2, 10)}__`;
      const baselineUrl = new URL(baselinePath.replace(/^\//, ''), baseDir).toString();
      const baseline = await runHttp(ctx, { method: 'GET', url: baselineUrl, follow_redirects: false });
      const baselineInfo = { status: baseline.status ?? null, norm: normalizeSoftBody(baseline.body ?? ''), length: (baseline.body ?? '').length };
      const results: Array<Record<string, unknown>> = [];
      for (const p of paths) {
        const target = new URL(p.replace(/^\//, ''), baseDir).toString();
        if (!(await ctx.scope.checkUrl(target)).allowed) continue;
        const res = await runHttp(ctx, { method: 'GET', url: target, follow_redirects: false });
        const body = res.body ?? '';
        const trimmed = body.trim();
        const soft404 = looksSoft404(baselineInfo, { status: res.status, body, body_bytes: res.body_bytes });
        const substantive = res.status === 200 && !soft404 && trimmed.length > 0;
        let classification = 'not-found';
        if (res.status === 401 || res.status === 403) classification = 'protected';
        else if (res.status === 301 || res.status === 302 || res.status === 307 || res.status === 308) classification = 'redirect';
        else if (res.status === 200 && soft404) classification = 'soft-404';
        else if (substantive) classification = 'exposed';
        else if (res.status === 200) classification = 'empty-200';
        results.push({
          path: p, url: target, status: res.status ?? null, size: res.body_bytes ?? body.length,
          classification, contentType: res.headers?.['content-type'] ?? null,
          preview: classification === 'exposed' ? trimmed.slice(0, 500) : undefined,
          severityHint: classification === 'exposed' && /\.git\/HEAD|\.env|backup|sql|phpinfo|server-status|actuator\/env/i.test(p) ? 'review-sensitive-content' : undefined,
          traffic_id: res.traffic_id,
        });
      }
      return { origin: u.origin, baseUrl: baseDir, baseline: { path: baselinePath, status: baseline.status ?? null }, results, exposed: results.filter((r) => r.classification === 'exposed').map((r) => r.path), note: 'GET-only checks with dynamic soft-404 baseline. "exposed" means a non-baseline 200 response; validate actual sensitivity against captured evidence.' };
    }
    case 'mcp_discover': {
      const rawUrl = typeof args.url === 'string' ? args.url : '';
      if (!rawUrl) throw new Error('url is required for mcp_discover');
      const pre = await ctx.scope.checkUrl(rawUrl);
      if (!pre.allowed) throw new ScopeViolation(pre.reason);
      return mcpDiscover(rawUrl, args, ctx);
    }
    case 'subdomain_takeover': {
      const rawItems = Array.isArray(args.subdomains) ? args.subdomains as unknown[] : Array.isArray(args.hosts) ? args.hosts as unknown[] : [];
      if (!rawItems.length) throw new Error('subdomains array is required for subdomain_takeover (each item: host or {host, cname?, url?}); discovery should run during reconnaissance first');
      const items = rawItems.slice(0, 50).map((raw) => typeof raw === 'string' ? { host: raw } : (raw && typeof raw === 'object' ? raw as Record<string, unknown> : null)).filter(Boolean) as Array<Record<string, unknown>>;
      const results: SubdomainTakeoverCheckResult[] = [];
      for (const item of items) {
        const host = normalizeHost(String(item.host ?? item.fqdn ?? item.subdomain ?? ''));
        if (!host) continue;
        const targetUrl = item.url ? String(item.url) : `${String(args.scheme ?? 'https')}://${host}/`;
        // Scope check before fresh HTTP fetch (checkSubdomainTakeover with ctx enforces again).
        const pre = await ctx.scope.checkUrl(targetUrl);
        if (!pre.allowed) throw new ScopeViolation(pre.reason);
        const cname = item.cname ?? item.cnames;
        const result = await checkSubdomainTakeover({ host, cname: Array.isArray(cname) ? cname.map(String) : typeof cname === 'string' ? cname : undefined, url: targetUrl }, { ctx });
        if (result.candidate && result.proof && ctx.tasks) {
          try {
            const text = JSON.stringify(result.proof);
            const artifact = ctx.tasks.addArtifact(ctx.taskId, {
              kind: 'subdomain_takeover_proof', role: ctx.role, agentName: ctx.agentName ?? ctx.role,
              sessionId: ctx.sessionId ?? null, runId: ctx.runId ?? null,
              title: `Subdomain takeover proof — ${host} -> ${String(result.provider ?? 'provider')}`.slice(0, 200),
              contentType: 'application/json', contentText: text, sha256: sha256(text), size: Buffer.byteLength(text),
            });
            result.artifactId = artifact.id;
            result.proof = { ...result.proof, artifactId: artifact.id };
          } catch { /* artifact best effort; proof result still returned */ }
        }
        results.push(result);
      }
      const candidates = results.filter((r) => r.candidate);
      return {
        action: 'subdomain_takeover',
        checked: results.length,
        candidates,
        results,
        cnameLeads: results.filter((r) => r.status === 'no_signature_match').map((r) => ({ host: r.host, cname: r.cname, provider: r.provider, reason: r.reason })),
        note: 'Non-destructive checks only. Proof requires BOTH a live CNAME matching a static provider fingerprint AND a fresh scoped HTTP response containing the provider-specific unclaimed/not-found signature. CNAME existence alone and generic 404s are never takeover proof; DRIFT never registers or claims third-party resources.',
      };
    }
    default:
      throw new Error(`Unknown recon action "${action}". Supported: dns, tls, ports, subdomains, subdomain_takeover, mcp_discover, fingerprint, robots, security_headers, cors, methods, sensitive_paths, crawl, js_analysis, openapi, graphql, jwt_analyze, content_discovery, parameters, auth_surface, api_inventory, playbook.`);
  }
}

export class ScopeViolation extends Error {
  readonly scopeViolation = true;
}

export async function runPlaybook(name: string, args: Record<string, unknown>, ctx: ReconContext): Promise<Record<string, unknown>> {
  const url = typeof args.url === 'string' ? args.url : '';
  if (!url) throw new Error('url is required');
  const pre = await ctx.scope.checkUrl(url);
  if (!pre.allowed) throw new ScopeViolation(pre.reason);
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
