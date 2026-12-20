// Local authorized vulnerable application used by tests (HTTP gateway, recon, Pi E2E, browser, retests).
import http from 'node:http';

export interface LabState {
  fixed: boolean;
  requests: Array<{ method: string; url: string; ts: number }>;
}

export interface Lab {
  state: LabState;
  port: number;
  url: string;
  start(): Promise<number>;
  close(): Promise<void>;
}

export function createLab(): Lab {
  const state: LabState = { fixed: false, requests: [] };
  let boundPort = 0;
  // Port 9 is closed; an image pointing there must be blocked by the browser scope filter before any network attempt.
  const closedBlockedPort = 9;
  const htmlEscape = (s: string) => String(s).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;').replace(/'/g, '&#39;');
  const users: Record<number, Record<string, unknown>> = {
    1: { id: 1, name: 'Alice Test', email: 'alice@lab.example', role: 'user' },
    2: { id: 2, name: 'Bob Victim', email: 'bob@lab.example', role: 'user', secret: 'lab-bob-private' },
  };
  const server = http.createServer(async (req, res) => {
    let raw = '';
    for await (const c of req) raw += c;
    const u = new URL(req.url || '/', 'http://127.0.0.1');
    state.requests.push({ method: req.method || 'GET', url: req.url || '/', ts: Date.now() });
    const send = (status: number, body: string, headers: Record<string, string> = {}) => {
      res.writeHead(status, { 'x-powered-by': 'ProofHoundLab/1.0', 'content-type': 'text/html; charset=utf-8', ...headers });
      res.end(body);
    };
    if (u.pathname === '/') {
      return send(200, `<!doctype html><html><head><title>ProofHound Vulnerable Lab</title><meta name="generator" content="ProofHoundLab"></head><body><h1>Vulnerable Lab</h1><form action="/search" method="GET"><input name="q" placeholder="Search"><button type="submit">Search</button></form><a href="/api/users">API users</a><img src="http://127.0.0.1:${closedBlockedPort}/blocked-tracker.png" alt=""><script src="/app.js"></script></body></html>`);
    }
    if (u.pathname === '/robots.txt') return send(200, 'User-agent: *\nDisallow: /admin\nDisallow: /internal\nSitemap: http://127.0.0.1/sitemap.xml\n', { 'content-type': 'text/plain' });
    if (u.pathname === '/app.js') return send(200, 'console.log("lab app");', { 'content-type': 'application/javascript' });
    if (u.pathname === '/search') {
      const q = u.searchParams.get('q') || '';
      const shown = state.fixed ? htmlEscape(q) : q;
      const extra: Record<string, string> = state.fixed ? { 'x-frame-options': 'DENY', 'x-content-type-options': 'nosniff', 'content-security-policy': "default-src 'self'" } : {};
      return send(200, `<!doctype html><html><head><title>Search: ${state.fixed ? htmlEscape(q) : q}</title></head><body><h1>Search results</h1><div class="results">No exact matches for <b>${shown}</b></div><div id="q">${shown}</div></body></html>`, extra);
    }
    if (u.pathname === '/api/health') return send(200, JSON.stringify({ status: 'ok', fixed: state.fixed }), { 'content-type': 'application/json' });
    if (u.pathname === '/api/cookie') {
      return send(200, JSON.stringify({ set: true }), { 'content-type': 'application/json', 'set-cookie': 'sid=lab-session-cookie; Path=/; HttpOnly; Secure; SameSite=Strict' });
    }
    if (u.pathname === '/api/whoami') {
      return send(200, JSON.stringify({ cookieHeader: req.headers.cookie || '' }), { 'content-type': 'application/json' });
    }
    if (u.pathname === '/api/notes' && req.method === 'POST') {
      let parsed: Record<string, unknown> = {};
      try { parsed = JSON.parse(raw || '{}'); } catch { /* ignore */ }
      return send(201, JSON.stringify({ created: true, note: parsed.note || '', fixed: state.fixed }), { 'content-type': 'application/json' });
    }
    if (u.pathname === '/api/users') {
      return send(200, JSON.stringify({ users: Object.values(users).map((x) => ({ id: x.id, name: x.name })) }), { 'content-type': 'application/json' });
    }
    const m = u.pathname.match(/^\/api\/users\/(\d+)$/);
    if (m) {
      if (state.fixed) return send(401, JSON.stringify({ error: 'unauthorized', message: 'Authentication required' }), { 'content-type': 'application/json' });
      const user = users[Number(m[1])];
      if (!user) return send(404, JSON.stringify({ error: 'not_found' }), { 'content-type': 'application/json' });
      return send(200, JSON.stringify(user), { 'content-type': 'application/json' });
    }
    if (u.pathname === '/redirect') {
      const to = u.searchParams.get('to') || '/';
      const allowed = state.fixed ? to.startsWith('/') && !to.startsWith('//') : false;
      if (!allowed) return send(302, '', { location: to });
      return send(200, 'redirect blocked');
    }
    if (u.pathname === '/.env') {
      if (state.fixed) return send(404, 'Not found');
      return send(200, 'APP_ENV=lab\nDATABASE_URL=postgres://lab:lab@db.internal/lab\nAPP_KEY=lab-not-a-real-secret\n', { 'content-type': 'text/plain' });
    }
    return send(404, '<h1>Not found</h1>');
  });
  return {
    state,
    get port() { return boundPort; },
    get url() { return `http://127.0.0.1:${boundPort}`; },
    start: () => new Promise<number>((resolve) => server.listen(0, '127.0.0.1', () => { boundPort = (server.address() as { port: number }).port; resolve(boundPort); })),
    close: () => new Promise<void>((resolve) => server.close(() => resolve())),
  };
}
