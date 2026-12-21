// Deterministic authorized vulnerable + negative-control lab for DRIFT v3 engine benchmarks.
// Each positive scenario has a matched safe/negative-control endpoint so precision/FPR can be measured.
import http from 'node:http';

export interface BenchmarkScenario {
  id: string;
  vulnClass: string;
  endpoint: string;
  method: string;
  parameter: string;
  positive: boolean;
  note: string;
}

export const BENCHMARK_SCENARIOS: BenchmarkScenario[] = [
  { id: 'xss-search', vulnClass: 'xss', endpoint: '/search', method: 'GET', parameter: 'q', positive: true, note: 'Reflected XSS: raw HTML/JS payload reflected' },
  { id: 'xss-safe', vulnClass: 'xss', endpoint: '/safe-search', method: 'GET', parameter: 'q', positive: false, note: 'HTML-encoded reflection negative control' },
  { id: 'sqli-products', vulnClass: 'sqli', endpoint: '/api/products', method: 'GET', parameter: 'id', positive: true, note: 'Error + boolean differential SQLi' },
  { id: 'sqli-safe', vulnClass: 'sqli', endpoint: '/api/safe-products', method: 'GET', parameter: 'id', positive: false, note: 'Parameterized query negative control' },
  { id: 'ssti-greet', vulnClass: 'ssti', endpoint: '/greet', method: 'GET', parameter: 'name', positive: true, note: 'Template arithmetic evaluation' },
  { id: 'ssti-safe', vulnClass: 'ssti', endpoint: '/safe-greet', method: 'GET', parameter: 'name', positive: false, note: 'Escaped template literal negative control' },
  { id: 'cmd-ping', vulnClass: 'command_injection', endpoint: '/ping', method: 'GET', parameter: 'host', positive: true, note: 'Shell echo marker executed' },
  { id: 'cmd-safe', vulnClass: 'command_injection', endpoint: '/safe-ping', method: 'GET', parameter: 'host', positive: false, note: 'Shell metacharacters not executed' },
  { id: 'traversal-download', vulnClass: 'path_traversal', endpoint: '/download', method: 'GET', parameter: 'file', positive: true, note: 'Traversal discloses /etc/passwd signature' },
  { id: 'traversal-safe', vulnClass: 'path_traversal', endpoint: '/safe-download', method: 'GET', parameter: 'file', positive: false, note: 'Basename-only file lookup negative control' },
  { id: 'redirect-next', vulnClass: 'open_redirect', endpoint: '/redirect', method: 'GET', parameter: 'next', positive: true, note: 'Arbitrary external Location redirect' },
  { id: 'redirect-safe', vulnClass: 'open_redirect', endpoint: '/safe-redirect', method: 'GET', parameter: 'next', positive: false, note: 'Local-only redirect negative control' },
  { id: 'cors-credentialed', vulnClass: 'cors', endpoint: '/api/cors-vuln', method: 'GET', parameter: '', positive: true, note: 'Arbitrary Origin reflected with credentials' },
  { id: 'cors-safe', vulnClass: 'cors', endpoint: '/api/cors-safe', method: 'GET', parameter: '', positive: false, note: 'No ACAO/credentials reflection' },
  { id: 'host-header', vulnClass: 'host_header', endpoint: '/host-header', method: 'GET', parameter: '', positive: true, note: 'X-Forwarded-Host reflected in HTML' },
  { id: 'host-header-safe', vulnClass: 'host_header', endpoint: '/safe-host-header', method: 'GET', parameter: '', positive: false, note: 'Host headers ignored' },
  { id: 'authz-bola', vulnClass: 'authz', endpoint: '/api/orders/1', method: 'GET', parameter: '', positive: true, note: 'Cross-user order object readable by any authenticated identity' },
  { id: 'authz-safe', vulnClass: 'authz', endpoint: '/api/safe/orders/1', method: 'GET', parameter: '', positive: false, note: 'Ownership enforced negative control' },
  { id: 'ssrf-fetch', vulnClass: 'ssrf', endpoint: '/fetch', method: 'GET', parameter: 'url', positive: true, note: 'Server-side fetch callback proof' },
  { id: 'ssrf-safe', vulnClass: 'ssrf', endpoint: '/safe-fetch', method: 'GET', parameter: 'url', positive: false, note: 'Outbound fetch allowlist negative control' },
  { id: 'logic-discount', vulnClass: 'business_logic', endpoint: '/api/workflow/checkout', method: 'GET', parameter: 'discount', positive: true, note: 'Workflow step 2 accepts unapproved discount (state/parameter tampering)' },
  { id: 'logic-safe', vulnClass: 'business_logic', endpoint: '/api/safe-workflow/checkout', method: 'GET', parameter: 'discount', positive: false, note: 'Workflow step validation rejects discount mutation' },
  { id: 'race-redeem', vulnClass: 'race_condition', endpoint: '/api/redeem', method: 'GET', parameter: 'code', positive: true, note: 'Coupon redemption allows concurrent multiple successes' },
  { id: 'race-safe', vulnClass: 'race_condition', endpoint: '/api/safe-redeem', method: 'GET', parameter: 'code', positive: false, note: 'Atomic single-redemption negative control' },
];

export interface BenchmarkLab {
  url: string;
  port: number;
  start(): Promise<number>;
  close(): Promise<void>;
  reset(): void;
}

export function createBenchmarkLab(): BenchmarkLab {
  let port = 0;
  let redeemCount = 0;
  const redemptionIds: string[] = [];
  const safeRedemptionIds: string[] = [];
  const server = http.createServer(async (req, res) => {
    const u = new URL(req.url || '/', 'http://127.0.0.1');
    const send = (status: number, body: string, headers: Record<string, string> = {}) => {
      res.writeHead(status, { 'content-type': 'text/html; charset=utf-8', ...headers });
      res.end(body);
    };
    const json = (status: number, obj: unknown, headers: Record<string, string> = {}) => send(status, JSON.stringify(obj), { 'content-type': 'application/json', ...headers });
    if (u.pathname === '/' || u.pathname === '/index.html') {
      return send(200, `<!doctype html><html lang="en"><head><title>DRIFT Benchmark Lab</title><meta name="generator" content="DriftBenchLab"></head><body><h1>Benchmark Lab</h1><form action="/search" method="GET"><input name="q" placeholder="Search"><input type="hidden" name="csrf_token" value="lab"></form><form action="/login" method="POST"><input name="username"><input name="password" type="password"><input type="hidden" name="csrf_token" value="lab"></form><a href="/profile?user=alice">Profile</a><a href="/forgot-password">Forgot password</a><a href="/oauth/google">Sign in with Google</a><script src="/static/app.js"></script></body></html>`);
    }
    if (u.pathname === '/static/app.js') {
      return send(200, `const API="/api/products"; async function load(){ await fetch("/api/orders/1"); return fetch(API); }\nconst workflow="/api/workflow/checkout";\n//# sourceMappingURL=app.js.map\n`, { 'content-type': 'application/javascript' });
    }
    if (u.pathname === '/login') return send(200, '<!doctype html><html><body>Login</body></html>');
    if (u.pathname === '/forgot-password') return send(200, '<!doctype html><html><body>Reset password</body></html>');
    if (u.pathname === '/oauth/google') return send(302, '', { location: '/login' });
    if (u.pathname === '/search') {
      const q = u.searchParams.get('q') ?? '';
      return send(200, `<!doctype html><html><head><title>Search</title></head><body><h1>Results</h1><div id="results">No matches for ${q}</div></body></html>`);
    }
    if (u.pathname === '/safe-search') {
      const q = (u.searchParams.get('q') ?? '').replace(/[<>&"']/g, (c) => ({ '<': '&lt;', '>': '&gt;', '&': '&amp;', '"': '&quot;', "'": '&#39;' }[c]!));
      return send(200, `<!doctype html><html><head><title>Safe Search</title></head><body>No matches for ${q}</body></html>`);
    }
    if (u.pathname === '/api/products') {
      const id = u.searchParams.get('id') ?? '';
      if (id.includes("'") || /"\s*or/i.test(id)) return json(500, { error: 'SequelizeDatabaseError: SQL syntax error near the input; MySQL said: You have an error in your SQL syntax' });
      if (/AND\s+1=2/i.test(id)) return json(200, { products: [] });
      if (/AND\s+1=1/i.test(id) || id === '' || id === '1') return json(200, { products: [{ id: 1, name: 'Demo product', price: 19.99 }] });
      return json(200, { products: [] });
    }
    if (u.pathname === '/api/safe-products') {
      const id = u.searchParams.get('id') ?? '';
      return json(200, { products: id === '1' ? [{ id: 1, name: 'Demo product', price: 19.99 }] : [] });
    }
    if (u.pathname === '/greet') {
      const name = u.searchParams.get('name') ?? '';
      const rendered = name.replace(/\{\{(\d+)\*(\d+)\}\}/g, (_m, a, b) => String(Number(a) * Number(b)));
      return send(200, `<!doctype html><html><body><h1>Hello ${rendered}</h1></body></html>`);
    }
    if (u.pathname === '/safe-greet') {
      const name = u.searchParams.get('name') ?? '';
      return send(200, `<!doctype html><html><body><h1>Hello ${name.replace(/[<>&]/g, '')}</h1></body></html>`);
    }
    if (u.pathname === '/ping') {
      const host = u.searchParams.get('host') ?? '';
      const m = host.match(/(?:;|\||`|\$\(|&)\s*echo\s+([^\s;&|`]+)/);
      if (m) {
        // Emulate shell quote concatenation for the harmless echo marker without executing a real shell.
        const output = m[1]!.replace(/['"]/g, '');
        return send(200, `PING ${host}\n${output}`);
      }
      return send(200, `PING ${host}\n`);
    }
    if (u.pathname === '/safe-ping') {
      const host = (u.searchParams.get('host') ?? '').replace(/[;&|`$()]/g, '');
      return send(200, `PING ${host}\n`);
    }
    if (u.pathname === '/download') {
      const file = u.searchParams.get('file') ?? '';
      if (file.includes('../') || file.includes('/etc/passwd')) return send(200, 'root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n');
      return send(404, 'not found');
    }
    if (u.pathname === '/safe-download') {
      const base = (u.searchParams.get('file') ?? '').split(/[\\/]/).pop() ?? '';
      return send(base === 'readme.txt' ? 200 : 404, base === 'readme.txt' ? 'hello' : 'not found');
    }
    if (u.pathname === '/redirect') {
      const next = u.searchParams.get('next') ?? '/';
      return send(302, '', { location: next });
    }
    if (u.pathname === '/safe-redirect') {
      const next = u.searchParams.get('next') ?? '/';
      const safe = next.startsWith('/') && !next.startsWith('//') ? next : '/';
      return send(302, '', { location: safe });
    }
    if (u.pathname === '/api/cors-vuln') {
      const origin = req.headers.origin;
      return json(200, { sensitive: 'account-data', user: 'alice@example.test' }, origin ? { 'access-control-allow-origin': String(origin), 'access-control-allow-credentials': 'true', vary: 'Origin' } : {});
    }
    if (u.pathname === '/api/cors-safe') return json(200, { ok: true });
    if (u.pathname === '/host-header') {
      const h = String(req.headers['x-forwarded-host'] ?? req.headers.host ?? '');
      return send(200, `<!doctype html><html><body><a href="https://${h}/reset">Reset password</a></body></html>`);
    }
    if (u.pathname === '/safe-host-header') return send(200, '<!doctype html><html><body><a href="/reset">Reset password</a></body></html>');
    if (u.pathname === '/api/orders/1' || u.pathname === '/api/safe/orders/1') {
      const cookie = String(req.headers.cookie ?? '');
      const m = cookie.match(/sid=([a-z0-9_-]+)/i);
      if (!m) return json(401, { error: 'unauthorized' });
      const ident = m[1];
      const order = { id: 1, owner: 'alice', email: 'alice@example.test', total: 99.5, cardLast4: '4242' };
      if (u.pathname === '/api/orders/1') return json(200, order);
      if (ident === 'alice') return json(200, order);
      return json(403, { error: 'forbidden' });
    }
    if (u.pathname === '/fetch') {
      const target = u.searchParams.get('url') ?? '';
      try {
        const r = await fetch(target, { signal: AbortSignal.timeout(1500) });
        return send(200, `FETCHED ${r.status} ${await r.text()}`);
      } catch (err) { return send(502, `FETCH_ERROR ${(err as Error).message}`); }
    }
    if (u.pathname === '/safe-fetch') {
      const target = u.searchParams.get('url') ?? '';
      return send(400, `FETCH_BLOCKED allowlist only: ${target}`);
    }
    if (u.pathname === '/api/workflow/checkout') {
      const token = u.searchParams.get('token');
      const discount = Number(u.searchParams.get('discount') ?? 0);
      if (token !== 'step1-ok') return json(400, { error: 'missing workflow token' });
      return json(200, { charged: 100 - discount, discountApplied: discount > 0, message: 'checkout complete' });
    }
    if (u.pathname === '/api/safe-workflow/checkout') {
      const token = u.searchParams.get('token');
      const discount = Number(u.searchParams.get('discount') ?? 0);
      if (token !== 'step1-ok') return json(400, { error: 'missing workflow token' });
      if (discount > 0) return json(400, { error: 'discount requires coupon validation' });
      return json(200, { charged: 100, discountApplied: false });
    }
    if (u.pathname === '/api/workflow/step1') return json(200, { next: '/api/workflow/checkout?token=step1-ok' });
    if (u.pathname === '/api/safe-workflow/step1') return json(200, { next: '/api/safe-workflow/checkout?token=step1-ok' });
    if (u.pathname === '/api/redeem') {
      redeemCount++;
      const rid = `rdm_${redeemCount}`;
      redemptionIds.push(rid);
      return json(200, { redeemed: true, redemptionId: rid, code: u.searchParams.get('code') ?? '' });
    }
    if (u.pathname === '/api/redeem-state') {
      return json(200, { redeemedCount: redemptionIds.length, redemptionIds, state: redemptionIds.length ? 'redeemed' : 'available' });
    }
    if (u.pathname === '/api/safe-redeem') {
      if (safeRedemptionIds.length === 0) { safeRedemptionIds.push('rdm_once'); return json(200, { redeemed: true, redemptionId: 'rdm_once' }); }
      return json(409, { error: 'coupon already redeemed' });
    }
    if (u.pathname === '/api/safe-redeem-state') {
      return json(200, { redeemedCount: safeRedemptionIds.length, redemptionIds: safeRedemptionIds, state: safeRedemptionIds.length ? 'redeemed' : 'available' });
    }
    if (u.pathname === '/api/health') return json(200, { status: 'ok' });
    return send(404, 'not found');
  });
  return {
    get port() { return port; },
    get url() { return `http://127.0.0.1:${port}`; },
    start: () => new Promise<number>((resolve) => server.listen(0, '127.0.0.1', () => { port = (server.address() as { port: number }).port; resolve(port); })),
    close: () => new Promise<void>((resolve) => server.close(() => resolve())),
    reset: () => { redeemCount = 0; redemptionIds.length = 0; safeRedemptionIds.length = 0; },
  };
}
