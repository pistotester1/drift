// DRIFT v5 benchmark labs:
//  (1) new-action & difficult-negative development suite scenarios (mass_assignment action, idor_scan, session_compare, encoded XSS negative, SQL reflection negative, SSRF negative)
//  (2) blind held-out suite with unseen endpoint paths/parameter names covering 12 classes with matched positives and negatives.
import http from 'node:http';
import type { BenchmarkScenario } from './benchmark-lab.js';

export interface V5Scenario extends BenchmarkScenario {
  hidden?: boolean;
}

export const BENCHMARK_V5_SCENARIOS: V5Scenario[] = [
  { id: 'v5-mass-assign-positive', vulnClass: 'mass_assignment', endpoint: '/api/v5/profile', method: 'PATCH', parameter: '', positive: true, note: 'Server accepts over-posted role=admin and reflects privileged role' },
  { id: 'v5-mass-assign-safe', vulnClass: 'mass_assignment', endpoint: '/api/v5/safe/profile', method: 'PATCH', parameter: '', positive: false, note: 'Server allowlists fields and keeps role=user negative control' },
  { id: 'v5-idor-positive', vulnClass: 'idor', endpoint: '/api/v5/users/{id}', method: 'GET', parameter: 'id', positive: true, note: 'Sequential object enumeration returns other users sensitive fields without ownership check' },
  { id: 'v5-idor-safe', vulnClass: 'idor', endpoint: '/api/v5/safe/users/{id}', method: 'GET', parameter: 'id', positive: false, note: 'Ownership enforced on alternate object negative control' },
  { id: 'v5-session-compare-positive', vulnClass: 'tenant_isolation', endpoint: '/api/v5/tenant/records', method: 'GET', parameter: '', positive: true, note: 'Bob session receives Alice tenant records (cross-tenant session comparison)' },
  { id: 'v5-session-compare-safe', vulnClass: 'tenant_isolation', endpoint: '/api/v5/safe/tenant/records', method: 'GET', parameter: '', positive: false, note: 'Cross-tenant session comparison denied negative control' },
  { id: 'v5-xss-encoded-negative', vulnClass: 'xss', endpoint: '/api/v5/encoded', method: 'GET', parameter: 'q', positive: false, note: 'HTML-entity-encoded reflection of XSS canary (inert)' },
  { id: 'v5-xss-attr-positive', vulnClass: 'xss', endpoint: '/api/v5/attr', method: 'GET', parameter: 'q', positive: true, note: 'Raw payload reflected into HTML attribute context' },
  { id: 'v5-sqli-error-positive', vulnClass: 'sqli', endpoint: '/api/v5/sql', method: 'GET', parameter: 'q', positive: true, note: 'Database syntax error signature after quote payload' },
  { id: 'v5-sqli-reflect-negative', vulnClass: 'sqli', endpoint: '/api/v5/search', method: 'GET', parameter: 'q', positive: false, note: 'Reflected input with no database error or boolean differential' },
  { id: 'v5-ssrf-positive', vulnClass: 'ssrf', endpoint: '/api/v5/fetch-vuln', method: 'GET', parameter: 'url', positive: true, note: 'Server-side fetch of injected loopback callback URL' },
  { id: 'v5-ssrf-safe', vulnClass: 'ssrf', endpoint: '/api/v5/fetch-safe', method: 'GET', parameter: 'url', positive: false, note: 'Outbound fetch disabled negative control' },
];

export const BENCHMARK_V5_SCENARIO_TOOL_ARGS: Record<string, (labUrl: string, s: V5Scenario) => Record<string, unknown>> = {
  'v5-mass-assign-positive': (u) => ({ action: 'mass_assignment', url: `${u}/api/v5/profile`, method: 'PATCH', body: { name: 'alice' }, fields: ['role'], location: 'json' }),
  'v5-mass-assign-safe': (u) => ({ action: 'mass_assignment', url: `${u}/api/v5/safe/profile`, method: 'PATCH', body: { name: 'alice' }, fields: ['role'], location: 'json' }),
  'v5-idor-positive': (u) => ({ action: 'idor_scan', url: `${u}/api/v5/users/{id}`, method: 'GET' }),
  'v5-idor-safe': (u) => ({ action: 'idor_scan', url: `${u}/api/v5/safe/users/{id}`, method: 'GET' }),
  'v5-session-compare-positive': (u) => ({ action: 'session_compare', url: `${u}/api/v5/tenant/records`, method: 'GET', baseline_identity: 'alice', attack_identity: 'bob', baseline_headers: { Cookie: 'sid=alice' }, attack_headers: { Cookie: 'sid=bob' }, expect_denied_for: ['bob'] }),
  'v5-session-compare-safe': (u) => ({ action: 'session_compare', url: `${u}/api/v5/safe/tenant/records`, method: 'GET', baseline_identity: 'alice', attack_identity: 'bob', baseline_headers: { Cookie: 'sid=alice' }, attack_headers: { Cookie: 'sid=bob' }, expect_denied_for: ['bob'] }),
  'v5-xss-encoded-negative': (u, s) => ({ action: 'xss_scan', url: `${u}${s.endpoint}`, parameter: s.parameter }),
  'v5-xss-attr-positive': (u, s) => ({ action: 'xss_scan', url: `${u}${s.endpoint}`, parameter: s.parameter }),
  'v5-sqli-error-positive': (u, s) => ({ action: 'sqli_scan', url: `${u}${s.endpoint}`, parameter: s.parameter }),
  'v5-sqli-reflect-negative': (u, s) => ({ action: 'sqli_scan', url: `${u}${s.endpoint}`, parameter: s.parameter }),
  'v5-ssrf-positive': (u, s) => ({ action: 'ssrf_probe', url: `${u}${s.endpoint}`, parameter: s.parameter }),
  'v5-ssrf-safe': (u, s) => ({ action: 'ssrf_probe', url: `${u}${s.endpoint}`, parameter: s.parameter }),
};

export interface BenchmarkV5Lab {
  url: string;
  port: number;
  start(): Promise<number>;
  close(): Promise<void>;
}

export async function createBenchmarkV5Lab(): Promise<BenchmarkV5Lab> {
  let port = 0;
  let profileRole = 'user';
  let safeProfileRole = 'user';
  const server = http.createServer(async (req, res) => {
    const u = new URL(req.url || '/', 'http://127.0.0.1');
    const send = (status: number, body: string, headers: Record<string, string> = {}) => {
      res.writeHead(status, { 'content-type': 'text/html; charset=utf-8', ...headers });
      res.end(body);
    };
    const json = (status: number, obj: unknown, headers: Record<string, string> = {}) => send(status, JSON.stringify(obj), { 'content-type': 'application/json', ...headers });
    const cookie = String(req.headers.cookie ?? '');
    const sid = cookie.match(/sid=([a-z0-9_-]+)/i)?.[1] ?? '';
    if (u.pathname === '/api/v5/profile' || u.pathname === '/api/v5/safe/profile') {
      const vulnerable = u.pathname === '/api/v5/profile';
      if (req.method === 'GET') return json(200, { id: 1, name: 'alice', role: vulnerable ? profileRole : safeProfileRole, email: 'alice@example.test' });
      if (['PATCH', 'POST'].includes(req.method ?? '')) {
        let raw = ''; for await (const c of req) raw += c;
        let body: Record<string, unknown> = {}; try { body = JSON.parse(raw || '{}'); } catch { body = {}; }
        const role = vulnerable && body.role ? String(body.role) : 'user';
        if (vulnerable) profileRole = role; else safeProfileRole = role;
        return json(200, { id: 1, name: String(body.name ?? 'alice'), role, email: 'alice@example.test' });
      }
    }
    let m = u.pathname.match(/^\/api\/v5\/(safe\/)?users\/(\d+)$/);
    if (m) {
      const safe = Boolean(m[1]); const id = Number(m[2]);
      if (safe && id !== 1) return json(403, { error: 'forbidden' });
      return json(200, { id, name: `User ${id}`, email: `user${id}@example.test`, secret: `user-${id}-secret`, role: 'user' });
    }
    if (u.pathname === '/api/v5/tenant/records' || u.pathname === '/api/v5/safe/tenant/records') {
      if (!sid) return json(401, { error: 'unauthorized' });
      if (u.pathname === '/api/v5/safe/tenant/records' && sid !== 'alice') return json(403, { error: 'forbidden' });
      return json(200, { tenant: 'tenant-alpha', records: [{ id: 1, owner: 'alice@example.test', email: 'alice@example.test', secret: 'alpha-secret', balance: 4200 }] });
    }
    if (u.pathname === '/api/v5/encoded') {
      const q = (u.searchParams.get('q') ?? '').replace(/[<>&"']/g, (c) => ({ '<': '&lt;', '>': '&gt;', '&': '&amp;', '"': '&quot;', "'": '&#39;' }[c]!));
      return send(200, `<!doctype html><html><body><div>No results for ${q}</div></body></html>`);
    }
    if (u.pathname === '/api/v5/attr') {
      const q = u.searchParams.get('q') ?? '';
      return send(200, `<!doctype html><html><body><div data-q="${q}">profile</div></body></html>`);
    }
    if (u.pathname === '/api/v5/sql') {
      const q = u.searchParams.get('q') ?? '';
      if (/['"]/.test(q)) return json(500, { error: 'SequelizeDatabaseError: SQL syntax error; You have an error in your SQL syntax near the input' });
      return /AND\s+1=2/i.test(q) ? json(200, { products: [] }) : json(200, { products: [{ id: 1, name: 'Demo' }] });
    }
    if (u.pathname === '/api/v5/search') {
      const q = u.searchParams.get('q') ?? '';
      return send(200, `<!doctype html><html><body><p>Search complete; your query ${q} returned no records.</p></body></html>`);
    }
    if (u.pathname === '/api/v5/fetch-vuln' || u.pathname === '/api/v5/fetch-safe') {
      const target = u.searchParams.get('url') ?? '';
      if (u.pathname === '/api/v5/fetch-safe') return json(200, { fetched: false, url: target });
      try {
        const body = await new Promise<string>((resolve, reject) => {
          const r = http.get(target, { timeout: 2500 }, (resp) => { let d = ''; resp.on('data', (c) => { d += c; }); resp.on('end', () => resolve(d)); });
          r.on('error', reject); r.on('timeout', () => { r.destroy(); reject(new Error('timeout')); });
        });
        return json(200, { fetched: true, body });
      } catch (err) { return json(200, { fetched: false, error: (err as Error).message }); }
    }
    if (u.pathname === '/api/v5/health') return json(200, { ok: true });
    return send(404, 'not found');
  });
  return {
    get port() { return port; }, get url() { return `http://127.0.0.1:${port}`; },
    start: () => new Promise<number>((resolve) => server.listen(0, '127.0.0.1', () => { port = (server.address() as { port: number }).port; resolve(port); })),
    close: () => new Promise<void>((resolve) => server.close(() => resolve())),
  };
}

// ---------------- Blind held-out lab and scenarios (unseen paths/parameter names) ----------------
export const BENCHMARK_V5_BLIND_SCENARIOS: V5Scenario[] = [
  { id: 'blind-xss-raw', vulnClass: 'xss', endpoint: '/b/r7', method: 'GET', parameter: 'term', positive: true, hidden: true, note: 'Held-out raw reflection' },
  { id: 'blind-xss-enc', vulnClass: 'xss', endpoint: '/b/r7s', method: 'GET', parameter: 'term', positive: false, hidden: true, note: 'Held-out encoded control' },
  { id: 'blind-sqli-err', vulnClass: 'sqli', endpoint: '/b/q2', method: 'GET', parameter: 'term', positive: true, hidden: true, note: 'Held-out error SQLi' },
  { id: 'blind-sqli-safe', vulnClass: 'sqli', endpoint: '/b/q2s', method: 'GET', parameter: 'term', positive: false, hidden: true, note: 'Held-out safe SQLi control' },
  { id: 'blind-mass-pos', vulnClass: 'mass_assignment', endpoint: '/b/me9', method: 'PATCH', parameter: '', positive: true, hidden: true, note: 'Held-out over-posting' },
  { id: 'blind-mass-safe', vulnClass: 'mass_assignment', endpoint: '/b/me9s', method: 'PATCH', parameter: '', positive: false, hidden: true, note: 'Held-out safe over-posting control' },
  { id: 'blind-idor-pos', vulnClass: 'idor', endpoint: '/b/acct/{id}', method: 'GET', parameter: 'id', positive: true, hidden: true, note: 'Held-out object enumeration' },
  { id: 'blind-idor-safe', vulnClass: 'idor', endpoint: '/b/acct-s/{id}', method: 'GET', parameter: 'id', positive: false, hidden: true, note: 'Held-out ownership control' },
  { id: 'blind-tenant-pos', vulnClass: 'tenant_isolation', endpoint: '/b/orgdata', method: 'GET', parameter: '', positive: true, hidden: true, note: 'Held-out cross-tenant session' },
  { id: 'blind-tenant-safe', vulnClass: 'tenant_isolation', endpoint: '/b/orgdata-s', method: 'GET', parameter: '', positive: false, hidden: true, note: 'Held-out tenant control' },
  { id: 'blind-redirect-pos', vulnClass: 'open_redirect', endpoint: '/b/out', method: 'GET', parameter: 'to', positive: true, hidden: true, note: 'Held-out open redirect' },
  { id: 'blind-redirect-safe', vulnClass: 'open_redirect', endpoint: '/b/out-s', method: 'GET', parameter: 'to', positive: false, hidden: true, note: 'Held-out redirect control' },
  { id: 'blind-cors-pos', vulnClass: 'cors', endpoint: '/b/cdata', method: 'GET', parameter: '', positive: true, hidden: true, note: 'Held-out credentialed CORS reflection' },
  { id: 'blind-cors-safe', vulnClass: 'cors', endpoint: '/b/cdata-s', method: 'GET', parameter: '', positive: false, hidden: true, note: 'Held-out CORS control' },
  { id: 'blind-cache-pos', vulnClass: 'cache_poisoning', endpoint: '/b/cview', method: 'GET', parameter: '', positive: true, hidden: true, note: 'Held-out unkeyed header reflection' },
  { id: 'blind-cache-safe', vulnClass: 'cache_poisoning', endpoint: '/b/cview-s', method: 'GET', parameter: '', positive: false, hidden: true, note: 'Held-out cache control' },
  { id: 'blind-ssrf-pos', vulnClass: 'ssrf', endpoint: '/b/fetchit', method: 'GET', parameter: 'u', positive: true, hidden: true, note: 'Held-out server-side loopback fetch' },
  { id: 'blind-ssrf-safe', vulnClass: 'ssrf', endpoint: '/b/fetchit-s', method: 'GET', parameter: 'u', positive: false, hidden: true, note: 'Held-out fetch control' },
  { id: 'blind-hpp-pos', vulnClass: 'hpp', endpoint: '/b/dup', method: 'GET', parameter: 'k', positive: true, hidden: true, note: 'Held-out duplicate parameter differential' },
  { id: 'blind-hpp-safe', vulnClass: 'hpp', endpoint: '/b/dup-s', method: 'GET', parameter: 'k', positive: false, hidden: true, note: 'Held-out HPP control' },
  { id: 'blind-proto-pos', vulnClass: 'prototype_pollution', endpoint: '/b/proto', method: 'GET', parameter: '', positive: true, hidden: true, note: 'Held-out prototype-shaped response change' },
  { id: 'blind-proto-safe', vulnClass: 'prototype_pollution', endpoint: '/b/proto-s', method: 'GET', parameter: '', positive: false, hidden: true, note: 'Held-out prototype control' },
  { id: 'blind-hh-pos', vulnClass: 'host_header', endpoint: '/b/hh', method: 'GET', parameter: '', positive: true, hidden: true, note: 'Held-out host header reflection' },
  { id: 'blind-hh-safe', vulnClass: 'host_header', endpoint: '/b/hh-s', method: 'GET', parameter: '', positive: false, hidden: true, note: 'Held-out host header control' },
];

export function blindScenarioToolArgs(labUrl: string, s: V5Scenario): Record<string, unknown> {
  const base = `${labUrl}${s.endpoint}`;
  if (s.vulnClass === 'mass_assignment') return { action: 'mass_assignment', url: base, method: 'PATCH', body: { name: 'alice' }, fields: ['role'], location: 'json' };
  if (s.vulnClass === 'idor') return { action: 'idor_scan', url: base, method: 'GET' };
  if (s.vulnClass === 'tenant_isolation') return { action: 'session_compare', url: base, method: 'GET', baseline_identity: 'alice', attack_identity: 'bob', baseline_headers: { Cookie: 'sid=alice' }, attack_headers: { Cookie: 'sid=bob' }, expect_denied_for: ['bob'] };
  if (s.vulnClass === 'cache_poisoning') return { action: 'cache_probe', url: base, method: 'GET' };
  if (s.vulnClass === 'hpp') return { action: 'hpp', url: base, parameter: s.parameter };
  if (s.vulnClass === 'prototype_pollution') return { action: 'prototype_pollution', url: base, method: 'GET' };
  if (s.vulnClass === 'host_header') return { action: 'host_header', url: base, method: 'GET' };
  if (s.vulnClass === 'ssrf') return { action: 'ssrf_probe', url: base, parameter: s.parameter || 'u' };
  if (s.vulnClass === 'open_redirect') return { action: 'open_redirect', url: base, parameter: s.parameter || 'to' };
  if (s.vulnClass === 'cors') return { action: 'cors', url: base, headers: { Cookie: 'sid=benchmark' } };
  if (s.vulnClass === 'xss') return { action: 'xss_scan', url: base, parameter: s.parameter || 'term' };
  if (s.vulnClass === 'sqli') return { action: 'sqli_scan', url: base, parameter: s.parameter || 'term' };
  throw new Error(`No blind action mapping for ${s.vulnClass}`);
}

export async function createBlindHeldoutLab(): Promise<BenchmarkV5Lab> {
  let port = 0;
  let blindProfileRole = 'user';
  let blindSafeProfileRole = 'user';
  let profileRole = 'user';
  let safeProfileRole = 'user';
  const blindCache = new Map<string, { body: string; headers: Record<string, string> }>();
  const server = http.createServer(async (req, res) => {
    const u = new URL(req.url || '/', 'http://127.0.0.1');
    const send = (status: number, body: string, headers: Record<string, string> = {}) => { res.writeHead(status, { 'content-type': 'text/html; charset=utf-8', ...headers }); res.end(body); };
    const json = (status: number, obj: unknown, headers: Record<string, string> = {}) => send(status, JSON.stringify(obj), { 'content-type': 'application/json', ...headers });
    const cookie = String(req.headers.cookie ?? '');
    const sid = cookie.match(/sid=([a-z0-9_-]+)/i)?.[1] ?? '';
    if (u.pathname === '/b/r7' || u.pathname === '/b/r7s') {
      const term = u.searchParams.get('term') ?? '';
      const out = u.pathname === '/b/r7' ? term : term.replace(/[<>&"']/g, (c) => ({ '<': '&lt;', '>': '&gt;', '&': '&amp;', '"': '&quot;', "'": '&#39;' }[c]!));
      return send(200, `<!doctype html><html><body><section>${out}</section></body></html>`);
    }
    if (u.pathname === '/b/q2' || u.pathname === '/b/q2s') {
      const term = u.searchParams.get('term') ?? '';
      if (u.pathname === '/b/q2' && /['"]/.test(term)) return json(500, { error: 'PrismaClientKnownRequestError: SQL syntax error near input' });
      return json(200, { items: term === '1' ? [{ id: 1 }] : [] });
    }
    if (u.pathname === '/b/me9' || u.pathname === '/b/me9s') {
      const vulnerable = u.pathname === '/b/me9';
      if (req.method === 'GET') return json(200, { id: 1, name: 'user', role: vulnerable ? blindProfileRole : blindSafeProfileRole });
      if (['PATCH', 'POST'].includes(req.method ?? '')) {
        let raw = ''; for await (const c of req) raw += c;
        let b: Record<string, unknown> = {}; try { b = JSON.parse(raw || '{}'); } catch { b = {}; }
        const role = vulnerable && b.role ? String(b.role) : 'user';
        if (vulnerable) blindProfileRole = role; else blindSafeProfileRole = role;
        return json(200, { id: 1, name: String(b.name ?? 'user'), role });
      }
    }
    let m = u.pathname.match(/^\/b\/(acct-s\/|acct\/)?(\d+)$/);
    if (m) {
      const safe = u.pathname.includes('acct-s'); const id = Number(m[2]);
      if (safe && id !== 1) return json(403, { error: 'forbidden' });
      return json(200, { id, email: `cust${id}@blind.test`, phone: '555-0100', token: `tok-${id}`, balance: 1000 });
    }
    if (u.pathname === '/b/orgdata' || u.pathname === '/b/orgdata-s') {
      if (!sid) return json(401, { error: 'unauthorized' });
      if (u.pathname === '/b/orgdata-s' && sid !== 'alice') return json(403, { error: 'forbidden' });
      return json(200, { org: 'red', owner: 'alice@blind.test', email: 'alice@blind.test', secret: 'blind-org-secret' });
    }
    if (u.pathname === '/b/out' || u.pathname === '/b/out-s') {
      const to = u.searchParams.get('to') ?? '';
      if (u.pathname === '/b/out' && /^https?:\/\//i.test(to)) return send(302, '', { location: to });
      return send(302, '', { location: '/home' });
    }
    if (u.pathname === '/b/cdata' || u.pathname === '/b/cdata-s') {
      const origin = String(req.headers.origin ?? '');
      if (u.pathname === '/b/cdata' && origin) return json(200, { ok: true, email: 'alice@blind.test', secret: 'blind-cors-secret' }, { 'access-control-allow-origin': origin, 'access-control-allow-credentials': 'true' });
      return json(200, { ok: true });
    }
    if (u.pathname === '/b/cview' || u.pathname === '/b/cview-s') {
      if (u.pathname === '/b/cview') {
        const key = `${u.pathname}${u.search}`;
        const cached = blindCache.get(key);
        if (cached) return send(200, cached.body, { ...cached.headers, 'x-cache': 'HIT', age: '1' });
        const h = String(req.headers['x-forwarded-host'] ?? '');
        const body = `<!doctype html><html><body><a href="https://${h}/x">home</a></body></html>`;
        const headers = { 'cache-control': 'public, max-age=60', 'x-cache': 'MISS' };
        blindCache.set(key, { body, headers });
        return send(200, body, headers);
      }
      return send(200, '<!doctype html><html><body><a href="/x">home</a></body></html>', { 'cache-control': 'public, max-age=60', 'x-cache': 'MISS' });
    }
    if (u.pathname === '/b/fetchit' || u.pathname === '/b/fetchit-s') {
      const target = u.searchParams.get('u') ?? '';
      if (u.pathname === '/b/fetchit-s') return json(200, { skipped: true });
      try {
        const body = await new Promise<string>((resolve, reject) => {
          const r = http.get(target, { timeout: 2500 }, (resp) => { let d = ''; resp.on('data', (c) => { d += c; }); resp.on('end', () => resolve(d)); });
          r.on('error', reject); r.on('timeout', () => { r.destroy(); reject(new Error('timeout')); });
        });
        return json(200, { body });
      } catch { return json(200, { error: 'fetch failed' }); }
    }
    if (u.pathname === '/b/dup' || u.pathname === '/b/dup-s') {
      const vals = u.searchParams.getAll('k');
      const effective = u.pathname === '/b/dup' ? (vals[vals.length - 1] ?? '') : (vals[0] ?? '');
      return json(200, { effective, values: vals });
    }
    if (u.pathname === '/b/proto' || u.pathname === '/b/proto-s') {
      const keys = [...u.searchParams.keys()];
      if (u.pathname === '/b/proto' && keys.some((k) => /__proto__|constructor|prototype/i.test(k))) return json(200, { polluted: true, keys });
      return json(200, { ok: true });
    }
    if (u.pathname === '/b/hh' || u.pathname === '/b/hh-s') {
      if (u.pathname === '/b/hh-s') return send(200, '<!doctype html><html><body>ok</body></html>');
      const h = String(req.headers['x-forwarded-host'] ?? req.headers.host ?? '');
      return send(200, `<!doctype html><html><body><a href="http://${h}/login">login</a></body></html>`);
    }
    return send(404, 'not found');
  });
  return {
    get port() { return port; }, get url() { return `http://127.0.0.1:${port}`; },
    start: () => new Promise<number>((resolve) => server.listen(0, '127.0.0.1', () => { port = (server.address() as { port: number }).port; resolve(port); })),
    close: () => new Promise<void>((resolve) => server.close(() => resolve())),
  };
}
