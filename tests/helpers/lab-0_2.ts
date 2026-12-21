// Authorized local lab for Milestone 0.2.0 hunting-action tests:
// SQLi boolean stats/reflection, race readback, cache replay, JWT trust, OAuth redirect_uri,
// GraphQL field authorization/batching, file upload/download, WebSocket handshake auth/CSWSH,
// API method/content-type inconsistencies and session lifecycle revocation/fixation.
import http from 'node:http';
import crypto from 'node:crypto';

export interface Lab02 {
  url: string;
  port: number;
  start(): Promise<number>;
  close(): Promise<void>;
}

function jwtParts(token: string): { header: Record<string, any>; payload: Record<string, any> } | null {
  const clean = String(token || '').replace(/^Bearer\s+/i, '').trim();
  const parts = clean.split('.');
  if (parts.length < 2) return null;
  try {
    const dec = (s: string) => JSON.parse(Buffer.from(s.replace(/-/g, '+').replace(/_/g, '/'), 'base64').toString('utf8'));
    return { header: dec(parts[0]!), payload: dec(parts[1]!) };
  } catch { return null; }
}

export function createLab02(): Lab02 {
  let port = 0;
  let redeemCount = 0; const redeemIds: string[] = [];
  let safeRedeemCount = 0; const safeRedeemIds: string[] = [];
  let transientCounter = 0;
  const cacheStore = new Map<string, { body: string; headers: Record<string, string> }>();
  const uploads = new Map<string, { body: string; contentType: string }>();
  const activeTokens = new Set<string>(['sess-active-safe']);
  const server = http.createServer(async (req, res) => {
    let raw = '';
    for await (const c of req) raw += c;
    const u = new URL(req.url || '/', 'http://127.0.0.1');
    const send = (status: number, body: string, headers: Record<string, string> = {}) => { res.writeHead(status, { 'content-type': 'text/html; charset=utf-8', ...headers }); res.end(body); };
    const json = (status: number, obj: unknown, headers: Record<string, string> = {}) => send(status, JSON.stringify(obj), { 'content-type': 'application/json', ...headers });
    const cookie = String(req.headers.cookie ?? '');
    const sid = cookie.match(/sid=([a-z0-9_-]+)/i)?.[1] ?? '';
    const auth = String(req.headers.authorization ?? '');
    const bearer = auth.replace(/^Bearer\s+/i, '').trim();

    // SQLi boolean + reflection controls
    if (u.pathname === '/api/sqli-bool') {
      const q = u.searchParams.get('q') ?? '';
      if (/' AND '1'='2|AND\s+1=2/i.test(q)) return json(200, { products: [] });
      if (/' AND '1'='1|AND\s+1=1/i.test(q) || /driftBaseline/i.test(q)) return json(200, { products: [{ id: 1, name: 'Demo product', price: 19.99 }] });
      return json(200, { products: [{ id: 1, name: 'Demo product', price: 19.99 }] });
    }
    if (u.pathname === '/api/sqli-report') {
      const q = u.searchParams.get('q') ?? '';
      if (/driftBaseline/i.test(q)) return json(200, { page: 1, items: [{ id: 1 }], queryEcho: q });
      if (/' AND '1'='2|AND\s+1=2/i.test(q)) return json(200, { page: 1, items: [], queryEcho: q });
      return json(200, { page: 1, items: [{ id: 1 }], queryEcho: q });
    }
    if (u.pathname === '/api/sqli-echo') {
      const q = u.searchParams.get('q') ?? '';
      return json(200, { page: 1, items: [{ id: 1, name: 'Demo product' }], queryEcho: q });
    }
    if (u.pathname === '/api/tenant-own' || u.pathname === '/api/tenant-cross') {
      const ident = sid || 'anonymous';
      if (!sid) return json(401, { error: 'unauthorized' });
      if (u.pathname === '/api/tenant-own') {
        return json(200, ident === 'alice'
          ? { tenant: 'tenant-alpha', owner: 'alice@lab.test', secret: 'alpha-only-secret', records: [{ id: 1, owner: 'alice@lab.test' }] }
          : { tenant: 'tenant-beta', owner: 'bob@lab.test', secret: 'beta-only-secret', records: [{ id: 2, owner: 'bob@lab.test' }] });
      }
      return json(200, { tenant: 'tenant-alpha', owner: 'alice@lab.test', secret: 'alpha-only-secret', records: [{ id: 1, owner: 'alice@lab.test' }] });
    }
    // Race read-back
    if (u.pathname === '/api/redeem-vuln') {
      {
        redeemCount++;
        const id = `rdm_${redeemCount}`;
        redeemIds.push(id);
        return json(200, { redeemed: true, redemptionId: id, code: u.searchParams.get('code') ?? '' });
      }
    }
    if (u.pathname === '/api/redeem-vuln-state') return json(200, { redeemedCount: redeemIds.length, redemptionIds: redeemIds, state: redeemIds.length ? 'redeemed' : 'available' });
    if (u.pathname === '/api/redeem-nostate') {
      transientCounter++;
      return json(200, { redeemed: true, redemptionId: `rdm_transient_${transientCounter}`, transient: true });
    }
    if (u.pathname === '/api/redeem-nostate-state') return json(200, { redeemedCount: 0, redemptionIds: [], state: 'unchanged' });
    if (u.pathname === '/api/redeem-safe') {
      if (safeRedeemCount === 0) { safeRedeemCount++; safeRedeemIds.push('rdm_once'); return json(200, { redeemed: true, redemptionId: 'rdm_once' }); }
      return json(409, { error: 'coupon already redeemed' });
    }
    if (u.pathname === '/api/redeem-safe-state') return json(200, { redeemedCount: safeRedeemIds.length, redemptionIds: safeRedeemIds, state: safeRedeemIds.length ? 'redeemed' : 'available' });
    // Cache replay controls
    if (u.pathname === '/cache-vuln' || u.pathname === '/cache-safe' || u.pathname === '/cache-nocache') {
      const key = `${u.pathname}${u.search}`;
      if (u.pathname === '/cache-vuln') {
        const cached = cacheStore.get(key);
        if (cached) return send(200, cached.body, { ...cached.headers, 'x-cache': 'HIT', age: '1' });
        const h = String(req.headers['x-forwarded-host'] ?? '');
        const body = `<!doctype html><html><head><title>Cache</title></head><body><a href="https://${h}/account">Account</a></body></html>`;
        const headers = { 'cache-control': 'public, max-age=60', 'x-cache': 'MISS' };
        cacheStore.set(key, { body, headers });
        return send(200, body, headers);
      }
      if (u.pathname === '/cache-safe') return send(200, '<!doctype html><html><body><a href="/account">Account</a></body></html>', { 'cache-control': 'public, max-age=60', 'x-cache': 'MISS' });
      const h = String(req.headers['x-forwarded-host'] ?? '');
      return send(200, `<!doctype html><html><body><a href="https://${h}/account">Account</a></body></html>`, { 'cache-control': 'no-store' });
    }
    // JWT trust
    if (u.pathname === '/api/auth/jwt-vuln' || u.pathname === '/api/auth/jwt-safe') {
      if (!bearer || bearer === 'invalid.jwt.control') return json(401, { error: 'unauthorized' });
      const parsed = jwtParts(bearer);
      if (!parsed) return json(401, { error: 'malformed token' });
      const alg = String(parsed.header.alg ?? '').toLowerCase();
      const exp = Number(parsed.payload.exp ?? 0);
      const expired = exp > 0 && exp * 1000 < Date.now();
      const adminClaims = parsed.payload.role === 'admin' || parsed.payload.isAdmin === true || parsed.payload.sub === 'admin';
      if (u.pathname === '/api/auth/jwt-vuln') {
        if (alg === 'none' || expired || adminClaims) return json(200, { admin: true, role: 'admin', email: 'admin@lab.test', secret: 'jwt-admin-secret' });
        return json(200, { id: 1, email: 'user@lab.test', role: 'user' });
      }
      // safe: only properly signed HS256 tokens with role=user and not expired; unsigned/expired/admin/tampered rejected.
      const parts = bearer.split('.');
      if (alg !== 'hs256' || parts.length !== 3 || expired || adminClaims) return json(403, { error: 'forbidden token claims/alg' });
      const expected = crypto.createHmac('sha256', 'lab-safe-secret').update(`${parts[0]}.${parts[1]}`).digest('base64url');
      if (parts[2] !== expected) return json(403, { error: 'bad signature' });
      return json(200, { id: 2, email: 'user@lab.test', role: 'user' });
    }
    // OAuth redirect_uri
    if (u.pathname === '/oauth/authorize' || u.pathname === '/oauth/authorize-safe') {
      const redirectUri = u.searchParams.get('redirect_uri') ?? '';
      const state = u.searchParams.get('state') ?? '';
      let ru: URL | null = null;
      try { ru = new URL(redirectUri); } catch { ru = null; }
      if (!ru) return json(400, { error: 'invalid redirect_uri' });
      if (u.pathname === '/oauth/authorize-safe') {
        const allowed = `${new URL(u.pathname, `http://${req.headers.host}`).origin}/callback`;
        if (redirectUri !== allowed) return json(400, { error: 'redirect_uri mismatch' });
      }
      const dest = new URL(redirectUri);
      dest.searchParams.set('code', 'lab-oauth-code');
      if (state) dest.searchParams.set('state', state);
      return send(302, '', { location: dest.toString() });
    }
    // GraphQL authorization + batching
    if (u.pathname === '/graphql-vuln' || u.pathname === '/graphql-safe') {
      if (req.method !== 'POST') return json(405, { error: 'POST required' });
      let body: any = null;
      try { body = JSON.parse(raw); } catch { return json(400, { error: 'bad json' }); }
      const authed = Boolean(sid || bearer);
      if (!authed) return json(401, { errors: [{ message: 'unauthorized' }] });
      const answerOne = (op: any): Record<string, unknown> => {
        const q = String(op?.query ?? '');
        if (u.pathname === '/graphql-safe') {
          if (Array.isArray(body) || /adminUser|secret|mutation/i.test(q) || sid !== 'alice') return { errors: [{ message: 'forbidden' }] };
          return { data: { me: { id: 1, email: 'alice@lab.test', role: 'user' } } };
        }
        if (/adminUser/i.test(q)) return { data: { adminUser: { id: 1, email: 'admin@lab.test', role: 'admin', secret: 'graphql-admin-secret', token: 'gql_admin_token' } } };
        if (/me\b/i.test(q)) return { data: { me: { id: sid === 'bob' ? 2 : 1, email: sid === 'bob' ? 'bob@lab.test' : 'alice@lab.test', role: 'user' } } };
        return { data: { ok: true } };
      };
      if (Array.isArray(body)) {
        if (u.pathname === '/graphql-safe') return json(403, { errors: [{ message: 'batching disabled' }] });
        return json(200, body.map((op) => answerOne(op)));
      }
      const out = answerOne(body);
      if (u.pathname === '/graphql-safe' && (out as any).errors) return json(403, out);
      return json(200, out);
    }
    // File upload + retrieval
    if (u.pathname === '/upload-vuln' || u.pathname === '/upload-safe') {
      if (req.method !== 'POST') return json(405, { error: 'POST required' });
      const ct = String(req.headers['content-type'] ?? '');
      const boundary = ct.match(/boundary=([^;]+)/i)?.[1] ?? '';
      const filename = raw.match(/filename="([^"]+)"/i)?.[1] ?? '';
      const partCt = raw.match(/Content-Type:\s*([^\r\n]+)/i)?.[1]?.trim() ?? 'application/octet-stream';
      if (!filename) return json(400, { error: 'missing filename' });
      const safeName = filename.split(/[\\/]/).pop() ?? filename;
      const content = raw.split(/\r?\n\r?\n/).slice(1).join('\r\n\r\n').split(`--${boundary}`)[0]!.replace(/\r?\n$/, '');
      if (u.pathname === '/upload-safe' && /\.(?:html?|svg|php|jsp|asp|exe|js)$/i.test(safeName)) return json(415, { error: 'file type rejected' });
      uploads.set(safeName, { body: content, contentType: partCt });
      return json(200, { ok: true, url: `/uploads/${encodeURIComponent(safeName)}`, filename: safeName });
    }
    if (u.pathname.startsWith('/uploads/')) {
      const name = decodeURIComponent(u.pathname.slice('/uploads/'.length));
      const file = uploads.get(name);
      if (!file) return json(404, { error: 'not found' });
      return send(200, file.body, { 'content-type': file.contentType, 'content-disposition': `inline; filename="${name}"` });
    }
    // File download
    if (u.pathname === '/download-vuln/secret.txt' || u.pathname === '/download-safe/secret.txt') {
      if (u.pathname === '/download-vuln/secret.txt') {
        if (!sid && !bearer) return json(401, { error: 'unauthorized' });
        return send(200, 'DB_PASSWORD=lab-db-password\nAPI_KEY=lab-secret-token\nroot:x:0:0:root:/root:/bin/sh\n', { 'content-type': 'text/plain', 'content-disposition': 'attachment; filename="secret.txt"' });
      }
      if (sid !== 'alice') return json(403, { error: 'forbidden' });
      return send(200, 'public report\n', { 'content-type': 'text/plain', 'content-disposition': 'attachment; filename="secret.txt"' });
    }
    // WebSocket HTTP controls (upgrade handled below)
    if (u.pathname === '/ws-vuln' || u.pathname === '/ws-safe') return json(401, { error: 'upgrade required' });
    // API method / content-type inconsistencies
    if (u.pathname === '/api/method-vuln') {
      if (req.method === 'GET') return json(403, { error: 'forbidden' });
      if (['PUT', 'PATCH', 'POST', 'DELETE'].includes(req.method ?? '')) return json(200, { updated: true, role: 'admin', email: 'admin@lab.test', secret: 'method-secret' });
      return json(405, { error: 'method not allowed' });
    }
    if (u.pathname === '/api/method-safe') return json(403, { error: 'forbidden' });
    if (u.pathname === '/api/ctype-vuln') {
      if (req.method !== 'POST') return json(405, { error: 'method' });
      if (/application\/json/i.test(String(req.headers['content-type'] ?? ''))) return json(415, { error: 'unsupported media type application/json' });
      if (/text\/plain/i.test(String(req.headers['content-type'] ?? ''))) return json(200, { updated: true, role: 'admin', secret: 'ctype-secret' });
      return json(415, { error: 'unsupported media type' });
    }
    // Session lifecycle
    if (u.pathname === '/api/protected-session' || u.pathname === '/api/protected-session-safe') {
      if (u.pathname === '/api/protected-session') {
        if (bearer !== 'sess-active') return json(401, { error: 'unauthorized' });
        return json(200, { email: 'alice@lab.test', role: 'admin', secret: 'session-secret' });
      }
      if (!activeTokens.has(bearer)) return json(401, { error: 'unauthorized or revoked' });
      return json(200, { email: 'alice@lab.test', role: 'admin', secret: 'session-safe-secret' });
    }
    if (u.pathname === '/api/logout-vuln') return json(200, { ok: true, loggedOut: true });
    if (u.pathname === '/api/logout-safe') { if (bearer) activeTokens.delete(bearer); return json(200, { ok: true, loggedOut: true }); }
    if (u.pathname === '/api/login-vuln' || u.pathname === '/api/login-safe') {
      if (req.method !== 'POST') return json(405, { error: 'method' });
      const pre = bearer || sid || 'sessfix';
      if (u.pathname === '/api/login-vuln') return json(200, { ok: true, token: pre }, { 'set-cookie': `sid=${pre}; Path=/; HttpOnly` });
      const fresh = `sess-new-${crypto.randomBytes(4).toString('hex')}`;
      return json(200, { ok: true, token: fresh }, { 'set-cookie': `sid=${fresh}; Path=/; HttpOnly` });
    }
    return json(404, { error: 'not found' });
  });

  server.on('upgrade', (req, socket) => {
    const u = new URL(req.url || '/', 'http://127.0.0.1');
    const cookie = String(req.headers.cookie ?? '');
    const sid = cookie.match(/sid=([a-z0-9_-]+)/i)?.[1] ?? '';
    const origin = String(req.headers.origin ?? '');
    const expectedOrigin = `http://127.0.0.1:${port}`;
    if (u.pathname === '/ws-vuln' || (u.pathname === '/ws-safe' && sid === 'alice' && origin === expectedOrigin)) {
      const accept = crypto.createHash('sha1').update(`${String(req.headers['sec-websocket-key'] ?? '')}258EAFA5-E914-47DA-95CA-C5AB0DC85B11`).digest('base64');
      socket.write(`HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: ${accept}\r\n\r\n`);
    } else {
      socket.write('HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n');
    }
    socket.destroy();
  });

  return {
    get port() { return port; },
    get url() { return `http://127.0.0.1:${port}`; },
    start: () => new Promise<number>((resolve) => server.listen(0, '127.0.0.1', () => { port = (server.address() as { port: number }).port; resolve(port); })),
    close: () => new Promise<void>((resolve) => server.close(() => resolve())),
  };
}
