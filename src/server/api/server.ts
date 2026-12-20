import http from 'node:http';
import fs from 'node:fs';
import path from 'node:path';
import { createHmac } from 'node:crypto';
import type { AddressInfo } from 'node:net';
import type { Platform } from '../platform.js';
import { VERSION, TASK_PROFILES, SEVERITIES, VERIFICATION_STATUSES, FINDING_STATUSES, CONFIDENCES, THINKING_LEVELS, PROVIDER_KINDS, API_TYPES, RETEST_VERDICTS } from '../../shared/types.js';
import type { CreateTaskInput, Finding, ProviderKind, ApiType, ThinkingLevel, TaskProfile, Severity, VerificationStatus, FindingStatus, Confidence } from '../../shared/types.js';
import { HttpError } from '../repositories/approvals.js';
import { normalizeScopeEntry } from '../repositories/projects.js';
import { webDistDir } from '../config.js';
import { constantTimeEqual, nowIso, redactText } from '../crypto.js';
import { formatTrafficEvidence } from '../repositories/findings.js';

const COOKIE_NAME = 'ph_session';

function sessionCookieValue(apiToken: string): string {
  return createHmac('sha256', apiToken).update('proofhound-session-v1').digest('hex');
}

function parseCookies(header: string | undefined): Record<string, string> {
  const out: Record<string, string> = {};
  if (!header) return out;
  for (const part of header.split(';')) {
    const idx = part.indexOf('=');
    if (idx <= 0) continue;
    out[part.slice(0, idx).trim()] = decodeURIComponent(part.slice(idx + 1).trim());
  }
  return out;
}

function isLoopbackAddress(addr: string | undefined): boolean {
  if (!addr) return false;
  return addr === '127.0.0.1' || addr === '::1' || addr === '::ffff:127.0.0.1';
}

function hostHeaderAllowed(hostHeader: string | undefined, loopbackServer: boolean, configuredHost: string): boolean {
  if (!hostHeader) return false;
  let hostname: string;
  try {
    hostname = new URL(`http://${hostHeader}`).hostname.toLowerCase();
  } catch {
    return false;
  }
  if (!loopbackServer) return true; // explicitly bound to a non-loopback interface; token auth still required
  const h = hostname.replace(/^\[|\]$/g, '');
  return h === '127.0.0.1' || h === 'localhost' || h === '::1' || h === configuredHost.toLowerCase();
}

function securityHeaders(extra: Record<string, string> = {}): Record<string, string> {
  return {
    'x-content-type-options': 'nosniff',
    'referrer-policy': 'no-referrer',
    'x-frame-options': 'DENY',
    ...extra,
  };
}

function sendJson(res: http.ServerResponse, status: number, payload: unknown, extra: Record<string, string> = {}): void {
  if (res.writableEnded) return;
  const body = payload === undefined ? '' : JSON.stringify(payload);
  res.writeHead(status, securityHeaders({ 'content-type': 'application/json; charset=utf-8', 'cache-control': 'no-store', ...extra }));
  res.end(body);
}

function sendError(res: http.ServerResponse, status: number, message: string, code = 'error', details?: unknown): void {
  sendJson(res, status, { error: { code, message, ...(details !== undefined ? { details } : {}) } });
}

function sendText(res: http.ServerResponse, status: number, text: string, contentType = 'text/plain; charset=utf-8', extra: Record<string, string> = {}): void {
  res.writeHead(status, securityHeaders({ 'content-type': contentType, 'cache-control': 'no-store', ...extra }));
  res.end(text);
}

async function readBody(req: http.IncomingMessage, limitBytes = 2 * 1024 * 1024): Promise<unknown> {
  const chunks: Buffer[] = [];
  let total = 0;
  for await (const chunk of req) {
    const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
    total += buf.length;
    if (total > limitBytes) {
      const err = new HttpError(413, 'Request body too large');
      throw err;
    }
    chunks.push(buf);
  }
  if (!total) return {};
  const text = Buffer.concat(chunks).toString('utf8');
  try {
    return JSON.parse(text);
  } catch {
    throw new HttpError(400, 'Request body must be valid JSON');
  }
}

function asObject(body: unknown): Record<string, unknown> {
  if (!body || typeof body !== 'object' || Array.isArray(body)) throw new HttpError(400, 'JSON object expected');
  return body as Record<string, unknown>;
}

function queryOne(url: URL, key: string): string | undefined {
  const v = url.searchParams.get(key);
  return v === null || v === '' ? undefined : v;
}

function toInt(value: string | undefined, fallback: number): number {
  if (value === undefined) return fallback;
  const n = Number(value);
  return Number.isFinite(n) ? Math.round(n) : fallback;
}

function contentTypeFor(file: string): string {
  const ext = path.extname(file).toLowerCase();
  const map: Record<string, string> = { '.html': 'text/html; charset=utf-8', '.js': 'text/javascript; charset=utf-8', '.mjs': 'text/javascript; charset=utf-8', '.css': 'text/css; charset=utf-8', '.json': 'application/json; charset=utf-8', '.svg': 'image/svg+xml', '.png': 'image/png', '.jpg': 'image/jpeg', '.jpeg': 'image/jpeg', '.ico': 'image/x-icon', '.woff2': 'font/woff2', '.woff': 'font/woff', '.map': 'application/json' };
  return map[ext] ?? 'application/octet-stream';
}

function pathInside(parent: string, child: string): boolean {
  const rel = path.relative(path.resolve(parent), path.resolve(child));
  return rel !== '' && !rel.startsWith('..') && !path.isAbsolute(rel);
}

export interface StartServerOptions {
  host: string;
  port: number;
  onShutdownRequested?: () => void;
}

export interface RunningServer {
  server: http.Server;
  port: number;
  url: string;
  close(): Promise<void>;
}

export async function startServer(platform: Platform, opts: StartServerOptions): Promise<RunningServer> {
  const handler = createRequestHandler(platform, opts);
  const server = http.createServer((req, res) => {
    handler(req, res).catch((err) => {
      if (!res.headersSent) {
        if (err instanceof HttpError) sendError(res, err.status, redactText(err.message), err.code, err.details);
        else {
          console.error('[proofhound] unhandled request error:', redactText((err as Error)?.stack || String(err)));
          sendError(res, 500, 'Internal server error');
        }
      } else if (!res.writableEnded) {
        try {
          res.end();
        } catch {
          /* ignore */
        }
      }
    });
  });
  server.requestTimeout = 0;
  server.headersTimeout = 60000;
  server.keepAliveTimeout = 65000;
  server.timeout = 0;
  await new Promise<void>((resolve, reject) => {
    server.once('error', reject);
    server.listen(opts.port, opts.host, () => {
      server.off('error', reject);
      resolve();
    });
  });
  const addr = server.address() as AddressInfo;
  const actualPort = addr.port;
  const displayHost = opts.host === '0.0.0.0' || opts.host === '::' ? '127.0.0.1' : opts.host;
  const url = `http://${displayHost.includes(':') ? `[${displayHost}]` : displayHost}:${actualPort}`;
  platform.config.port = actualPort;
  platform.config.baseUrl = url;
  try {
    fs.writeFileSync(platform.paths.pidFile, `${process.pid}\n`, { mode: 0o600 });
    fs.writeFileSync(platform.paths.serverInfoFile, JSON.stringify({ pid: process.pid, host: opts.host, port: actualPort, url, startedAt: nowIso(), version: VERSION }, null, 2), { mode: 0o600 });
  } catch {
    /* pid files are best-effort */
  }
  return {
    server,
    port: actualPort,
    url,
    async close() {
      await new Promise<void>((resolve) => {
        server.close(() => resolve());
        server.closeAllConnections?.();
        setTimeout(() => resolve(), 2000).unref?.();
      });
      try {
        fs.rmSync(platform.paths.pidFile, { force: true });
        fs.rmSync(platform.paths.serverInfoFile, { force: true });
      } catch {
        /* ignore */
      }
    },
  };
}

function createRequestHandler(platform: Platform, opts: StartServerOptions): (req: http.IncomingMessage, res: http.ServerResponse) => Promise<void> {
  const { bus, tasks, findings, projects, traffic, approvals, providers, settings, reports, orchestrator, audit, browser, reportsRepo, gateway, paths, config } = platform;
  const webDist = webDistDir();
  const sessionExpected = sessionCookieValue(platform.apiToken);

  function setSessionCookie(res: http.ServerResponse, clear = false): void {
    const attrs = [`${COOKIE_NAME}=${clear ? '' : sessionExpected}`, 'Path=/', 'HttpOnly', 'SameSite=Strict', `Max-Age=${clear ? 0 : 30 * 86400}`];
    res.setHeader('set-cookie', attrs.join('; '));
  }

  function getAuth(req: http.IncomingMessage): { ok: boolean; method?: 'bearer' | 'cookie'; actor?: string } {
    const auth = req.headers.authorization;
    if (auth && /^Bearer\s+/i.test(auth)) {
      const token = auth.replace(/^Bearer\s+/i, '').trim();
      if (constantTimeEqual(token, platform.apiToken)) return { ok: true, method: 'bearer', actor: 'operator' };
      return { ok: false };
    }
    const cookies = parseCookies(req.headers.cookie);
    if (cookies[COOKIE_NAME] && constantTimeEqual(cookies[COOKIE_NAME], sessionExpected)) return { ok: true, method: 'cookie', actor: 'operator' };
    return { ok: false };
  }

  function checkCsrf(req: http.IncomingMessage, authMethod: string | undefined): void {
    if (authMethod !== 'cookie') return;
    const method = (req.method ?? 'GET').toUpperCase();
    if (['GET', 'HEAD', 'OPTIONS'].includes(method)) return;
    const xrw = String(req.headers['x-requested-with'] ?? '');
    if (xrw !== 'ProofHound') throw new HttpError(403, 'Missing CSRF header X-Requested-With: ProofHound', 'csrf');
    const origin = req.headers.origin;
    if (origin) {
      let originHost = '';
      try {
        originHost = new URL(origin).host.toLowerCase();
      } catch {
        throw new HttpError(403, 'Invalid Origin header', 'csrf');
      }
      if (originHost !== String(req.headers.host ?? '').toLowerCase()) throw new HttpError(403, 'Cross-origin request rejected', 'csrf');
    }
  }

  function sse(req: http.IncomingMessage, res: http.ServerResponse, taskId?: string): void {
    res.writeHead(200, securityHeaders({ 'content-type': 'text/event-stream; charset=utf-8', 'cache-control': 'no-cache, no-transform', connection: 'keep-alive', 'x-accel-buffering': 'no' }));
    res.write(`event: hello\ndata: ${JSON.stringify({ ts: nowIso(), version: VERSION, taskId: taskId ?? null })}\n\n`);
    const match = (event: { type: string; data: Record<string, unknown> }): boolean => {
      if (!taskId) return true;
      const d = event.data ?? {};
      if (d.taskId === taskId) return true;
      if (event.type === 'task.updated' && (d.task as { id?: string } | undefined)?.id === taskId) return true;
      return false;
    };
    const unsubscribe = bus.subscribe((event) => {
      if (res.writableEnded) return;
      if (!match(event)) return;
      try {
        res.write(`event: ${event.type}\ndata: ${JSON.stringify({ ts: event.ts, ...event.data })}\n\n`);
      } catch {
        /* client disconnected */
      }
    });
    const ping = setInterval(() => {
      if (!res.writableEnded) {
        try {
          res.write(': ping\n\n');
        } catch {
          /* ignore */
        }
      }
    }, 15000);
    ping.unref?.();
    const cleanup = () => {
      clearInterval(ping);
      unsubscribe();
    };
    req.on('close', cleanup);
    res.on('close', cleanup);
  }

  function serveStatic(req: http.IncomingMessage, res: http.ServerResponse, pathname: string): void {
    if (req.method !== 'GET' && req.method !== 'HEAD') {
      sendError(res, 405, 'Method not allowed');
      return;
    }
    const indexFile = path.join(webDist, 'index.html');
    if (pathname === '/' || pathname === '/index.html') {
      if (isLoopbackAddress(req.socket.remoteAddress) && config.isLoopbackHost) setSessionCookie(res);
      if (!fs.existsSync(indexFile)) {
        sendText(res, 503, 'ProofHound dashboard is not built yet. Run "npm run build" and restart the server, or use the CLI.', 'text/plain; charset=utf-8');
        return;
      }
      const html = fs.readFileSync(indexFile, 'utf8');
      res.writeHead(200, securityHeaders({ 'content-type': 'text/html; charset=utf-8', 'cache-control': 'no-cache', 'content-security-policy': "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data: blob:; connect-src 'self'; font-src 'self' data:; object-src 'none'; base-uri 'none'; frame-ancestors 'none'" }));
      res.end(req.method === 'HEAD' ? undefined : html);
      return;
    }
    // Static asset lookup with traversal protection.
    let rel: string;
    try {
      rel = decodeURIComponent(pathname);
    } catch {
      sendError(res, 400, 'Invalid path');
      return;
    }
    const candidate = path.resolve(webDist, '.' + rel);
    if (!pathInside(webDist, candidate)) {
      sendText(res, 404, 'Not found');
      return;
    }
    if (!fs.existsSync(candidate) || !fs.statSync(candidate).isFile()) {
      sendText(res, 404, 'Not found');
      return;
    }
    const data = fs.readFileSync(candidate);
    const immutable = rel.startsWith('/assets/');
    res.writeHead(200, securityHeaders({ 'content-type': contentTypeFor(candidate), 'cache-control': immutable ? 'public, max-age=31536000, immutable' : 'no-cache' }));
    res.end(req.method === 'HEAD' ? undefined : data);
  }

  return async function handle(req: http.IncomingMessage, res: http.ServerResponse): Promise<void> {
    const method = (req.method ?? 'GET').toUpperCase();
    let url: URL;
    try {
      url = new URL(req.url ?? '/', `http://${req.headers.host ?? '127.0.0.1'}`);
    } catch {
      sendError(res, 400, 'Malformed request URL');
      return;
    }
    const pathname = url.pathname;

    // Host validation defeats DNS-rebinding against the local API/dashboard.
    if (config.isLoopbackHost && !hostHeaderAllowed(req.headers.host, config.isLoopbackHost, config.host)) {
      sendError(res, 403, 'Invalid Host header. Use 127.0.0.1 or localhost to access ProofHound.');
      return;
    }

    // ---- Internal agent tool gateway ----
    if (pathname.startsWith('/internal/agent/')) {
      if (req.method !== 'POST') {
        sendError(res, 405, 'Method not allowed');
        return;
      }
      if (!pathname.startsWith('/internal/agent/tools/')) {
        sendError(res, 404, 'Not found');
        return;
      }
      const token = String(req.headers['x-agent-token'] ?? '');
      if (!token) {
        sendError(res, 401, 'Missing agent token');
        return;
      }
      const toolFromPath = decodeURIComponent(pathname.slice('/internal/agent/tools/'.length));
      let body: Record<string, unknown>;
      try {
        body = asObject(await readBody(req, 4 * 1024 * 1024));
      } catch (err) {
        sendError(res, err instanceof HttpError ? err.status : 400, (err as Error).message);
        return;
      }
      const controller = new AbortController();
      res.on('close', () => {
        if (!res.writableEnded) controller.abort();
      });
      const result = await gateway.executeForAgent({
        taskId: String(body.taskId ?? req.headers['x-proofhound-task'] ?? ''),
        role: String(body.role ?? req.headers['x-agent-role'] ?? '') as 'assessment' | 'verifier' | 'retest',
        token,
        toolName: toolFromPath,
        args: body.args && typeof body.args === 'object' ? (body.args as Record<string, unknown>) : {},
        signal: controller.signal,
      });
      sendJson(res, 200, result);
      return;
    }

    // ---- Public health ----
    if (pathname === '/api/health' && method === 'GET') {
      sendJson(res, 200, { status: 'ok', version: VERSION, pid: process.pid, time: nowIso() });
      return;
    }
    if (pathname === '/api/auth/login' && method === 'POST') {
      const body = asObject(await readBody(req));
      const token = String(body.token ?? '').trim();
      if (!token || !constantTimeEqual(token, platform.apiToken)) {
        sendError(res, 401, 'Invalid API token');
        return;
      }
      setSessionCookie(res);
      sendJson(res, 200, { authenticated: true });
      return;
    }
    if (pathname === '/api/auth/logout' && method === 'POST') {
      setSessionCookie(res, true);
      sendJson(res, 200, { authenticated: false });
      return;
    }

    if (pathname.startsWith('/api/')) {
      const auth = getAuth(req);
      if (!auth.ok) {
        sendError(res, 401, 'Authentication required. Use the API token (CLI) or open the dashboard from 127.0.0.1.', 'unauthorized');
        return;
      }
      try {
        checkCsrf(req, auth.method);
      } catch (err) {
        sendError(res, (err as HttpError).status ?? 403, (err as Error).message, 'csrf');
        return;
      }
      const actor = auth.actor ?? 'operator';

      // ---- Auth/system ----
      if (pathname === '/api/events' && method === 'GET') {
        sse(req, res);
        return;
      }
      if (pathname === '/api/auth/session' && method === 'GET') {
        sendJson(res, 200, { authenticated: true, method: auth.method, actor, baseUrl: config.baseUrl, version: VERSION });
        return;
      }
      if (pathname === '/api/system/status' && method === 'GET') {
        let piVersion = 'unknown';
        try {
          const pkg = JSON.parse(fs.readFileSync(path.join(path.dirname(config.piCliPath), '..', '..', 'package.json'), 'utf8')) as { version?: string };
          piVersion = pkg.version ?? 'unknown';
        } catch {
          /* ignore */
        }
        const counts = providers.count();
        sendJson(res, 200, {
          version: VERSION,
          platform: process.platform,
          arch: process.arch,
          node: process.version,
          uptimeSeconds: Math.round(process.uptime()),
          host: config.host,
          port: config.port,
          baseUrl: config.baseUrl,
          dataDir: paths.dataDir,
          apiTokenFile: paths.apiTokenFile,
          piVersion,
          piCliPath: config.piCliPath,
          extensionPath: config.extensionPath,
          browser: browser.status(),
          activeRuns: orchestrator.activeRunCount(),
          providers: counts,
          tasks: tasks.countByStatus(),
          pendingApprovals: approvals.pendingCount(),
        });
        return;
      }
      if (pathname === '/api/system/shutdown' && method === 'POST') {
        sendJson(res, 200, { ok: true, message: 'Server shutting down; active tasks are being checkpointed and paused.' });
        setTimeout(() => {
          try {
            opts.onShutdownRequested?.();
          } catch {
            /* ignore */
          }
        }, 100).unref?.();
        return;
      }
      if (pathname === '/api/dashboard' && method === 'GET') {
        const fcounts = findings.counts();
        const taskCounts = tasks.countByStatus();
        let totalTasks = 0;
        for (const n of Object.values(taskCounts)) totalTasks += n;
        sendJson(res, 200, {
          projects: projects.list().length,
          tasks: taskCounts,
          tasksTotal: totalTasks,
          findings: fcounts,
          pendingApprovals: approvals.pendingCount(),
          recentTasks: tasks.list({ limit: 6 }),
          recentFindings: findings.list({ limit: 8 }),
          providers: providers.count(),
          reports: reportsRepo.list(1000).length,
        });
        return;
      }
      if (pathname === '/api/audit' && method === 'GET') {
        const limit = toInt(queryOne(url, 'limit'), 200);
        const rows = audit.list(limit);
        const projectId = queryOne(url, 'project_id');
        const filtered = projectId ? rows.filter((r) => JSON.stringify(r.detail ?? {}).includes(projectId) || r.entityId === projectId) : rows;
        sendJson(res, 200, filtered);
        return;
      }

      // ---- Settings ----
      if (pathname === '/api/settings' && method === 'GET') {
        sendJson(res, 200, settings.get());
        return;
      }
      if (pathname === '/api/settings' && method === 'PUT') {
        const body = asObject(await readBody(req));
        const current = settings.get();
        const patch: Record<string, unknown> = {};
        const numFields: Array<[string, number, number]> = [
          ['defaultMaxTurns', 1, 500],
          ['defaultTimeoutSeconds', 30, 86400],
          ['approvalTimeoutSeconds', 5, 3600],
          ['stopGraceSeconds', 5, 600],
        ];
        for (const [key, min, max] of numFields) {
          if (body[key] !== undefined) {
            const n = Number(body[key]);
            if (!Number.isFinite(n)) throw new HttpError(400, `${key} must be a number`);
            patch[key] = Math.min(max, Math.max(min, Math.round(n)));
          }
        }
        for (const key of ['autoVerify', 'autoReportOnComplete', 'requireApprovalForStateChanges', 'browserEnabled', 'defaultAllowStateChanges']) {
          if (body[key] !== undefined) patch[key] = Boolean(body[key]);
        }
        if (body.defaultProfile !== undefined) {
          if (!TASK_PROFILES.includes(body.defaultProfile as TaskProfile)) throw new HttpError(400, 'Invalid default profile');
          patch.defaultProfile = body.defaultProfile;
        }
        if (body.agentRoles && typeof body.agentRoles === 'object') {
          const roles: Record<string, { providerId: string; model: string; thinking?: ThinkingLevel }> = {};
          for (const role of ['assessment', 'verifier', 'retest'] as const) {
            const raw = (body.agentRoles as Record<string, unknown>)[role] as Record<string, unknown> | undefined;
            if (!raw) continue;
            const providerId = String(raw.providerId ?? '').trim();
            if (providerId) {
              try { providers.resolveRow(providerId); } catch { throw new HttpError(400, `Unknown provider id in settings: ${providerId}`); }
            }
            const thinking = raw.thinking !== undefined ? String(raw.thinking) : current.agentRoles[role].thinking;
            if (thinking && !THINKING_LEVELS.includes(thinking as ThinkingLevel)) throw new HttpError(400, 'Invalid thinking level');
            roles[role] = { providerId, model: String(raw.model ?? '').trim(), thinking: (thinking || 'medium') as ThinkingLevel };
          }
          patch.agentRoles = { ...current.agentRoles, ...roles };
        }
        const saved = settings.save(patch);
        audit.add(actor, 'settings.updated', 'settings', 'app', { fields: Object.keys(body) });
        bus.emit('settings.updated', {});
        sendJson(res, 200, saved);
        return;
      }

      // ---- Providers ----
      if (pathname === '/api/providers' && method === 'GET') {
        sendJson(res, 200, providers.list());
        return;
      }
      if (pathname === '/api/providers' && method === 'POST') {
        const body = asObject(await readBody(req));
        const publicP = providers.create(
          {
            name: body.name as string | undefined,
            kind: body.kind as ProviderKind | undefined,
            baseUrl: body.baseUrl as string | undefined,
            apiType: body.apiType as ApiType | undefined,
            apiKey: body.apiKey as string | undefined,
            models: Array.isArray(body.models) ? body.models : undefined,
            defaultModel: body.defaultModel as string | undefined,
            isDefault: Boolean(body.isDefault),
          },
          actor,
        );
        sendJson(res, 201, publicP);
        return;
      }
      let m = pathname.match(/^\/api\/providers\/([^/]+)$/);
      if (m) {
        const id = decodeURIComponent(m[1]);
        if (method === 'GET') {
          sendJson(res, 200, providers.getPublic(id));
          return;
        }
        if (method === 'PATCH') {
          const body = asObject(await readBody(req));
          const updated = providers.update(
            id,
            {
              name: body.name as string | undefined,
              kind: body.kind as ProviderKind | undefined,
              baseUrl: body.baseUrl as string | undefined,
              apiType: body.apiType as ApiType | undefined,
              apiKey: body.apiKey as string | undefined,
              clearKey: Boolean(body.clearKey),
              defaultModel: body.defaultModel as string | undefined,
              models: Array.isArray(body.models) ? body.models : undefined,
              isDefault: body.isDefault !== undefined ? Boolean(body.isDefault) : undefined,
            },
            actor,
          );
          sendJson(res, 200, updated);
          return;
        }
        if (method === 'DELETE') {
          providers.delete(id, actor);
          sendJson(res, 200, { ok: true });
          return;
        }
      }
      m = pathname.match(/^\/api\/providers\/([^/]+)\/(test|refresh-models|default|models)$/);
      if (m) {
        const id = decodeURIComponent(m[1]);
        const action = m[2];
        if (action === 'test' || action === 'refresh-models') {
          if (method !== 'POST') throw new HttpError(405, 'Method not allowed');
          const result = await providers.test(id);
          sendJson(res, 200, result);
          return;
        }
        if (action === 'default' && method === 'POST') {
          sendJson(res, 200, providers.setDefault(id));
          return;
        }
        if (action === 'models' && method === 'GET') {
          sendJson(res, 200, providers.getPublic(id).models);
          return;
        }
      }

      // ---- Projects ----
      if (pathname === '/api/projects' && method === 'GET') {
        sendJson(res, 200, projects.list());
        return;
      }
      if (pathname === '/api/projects' && method === 'POST') {
        const body = asObject(await readBody(req));
        const name = String(body.name ?? '').trim();
        if (!name) throw new HttpError(400, 'Project name is required');
        const project = projects.create({ name: name.slice(0, 120), description: String(body.description ?? '').trim(), client: String(body.client ?? '').trim() });
        audit.add(actor, 'project.created', 'project', project.id, { name: project.name });
        bus.emit('project.updated', { projectId: project.id });
        sendJson(res, 201, { ...project, scopes: [] });
        return;
      }
      m = pathname.match(/^\/api\/projects\/([^/]+)$/);
      if (m) {
        const project = projects.resolve(decodeURIComponent(m[1]));
        if (!project) throw new HttpError(404, 'Project not found');
        if (method === 'GET') {
          sendJson(res, 200, { ...project, scopes: projects.listScopes(project.id) });
          return;
        }
        if (method === 'PATCH') {
          const body = asObject(await readBody(req));
          const name = body.name !== undefined ? String(body.name).trim() : undefined;
          if (name !== undefined && !name) throw new HttpError(400, 'Project name cannot be empty');
          const updated = projects.update(project.id, { name: name?.slice(0, 120), description: body.description !== undefined ? String(body.description).trim() : undefined, client: body.client !== undefined ? String(body.client).trim() : undefined });
          audit.add(actor, 'project.updated', 'project', project.id, { fields: Object.keys(body) });
          bus.emit('project.updated', { projectId: project.id });
          sendJson(res, 200, { ...updated, scopes: projects.listScopes(project.id) });
          return;
        }
        if (method === 'DELETE') {
          const result = projects.delete(project.id);
          if (!result.ok) throw new HttpError(409, result.reason ?? 'Project could not be deleted');
          audit.add(actor, 'project.deleted', 'project', project.id, { name: project.name });
          bus.emit('project.updated', { projectId: project.id, deleted: true });
          sendJson(res, 200, { ok: true });
          return;
        }
      }
      m = pathname.match(/^\/api\/projects\/([^/]+)\/scopes$/);
      if (m && method === 'POST') {
        const project = projects.resolve(decodeURIComponent(m[1]));
        if (!project) throw new HttpError(404, 'Project not found');
        const body = asObject(await readBody(req));
        let entry: ReturnType<typeof normalizeScopeEntry>;
        try {
          entry = normalizeScopeEntry({ type: body.type as string, value: String(body.value ?? ''), allowSubdomains: Boolean(body.allowSubdomains ?? body.allow_subdomains), ports: body.ports !== undefined ? String(body.ports) : '', notes: String(body.notes ?? '') });
        } catch (err) {
          throw new HttpError(400, (err as Error).message);
        }
        const saved = projects.addScope(project.id, entry);
        bus.emit('project.updated', { projectId: project.id });
        sendJson(res, 201, saved);
        return;
      }
      m = pathname.match(/^\/api\/projects\/([^/]+)\/scopes\/([^/]+)$/);
      if (m && method === 'DELETE') {
        const project = projects.resolve(decodeURIComponent(m[1]));
        if (!project) throw new HttpError(404, 'Project not found');
        const ok = projects.removeScope(project.id, decodeURIComponent(m[2]));
        if (!ok) throw new HttpError(404, 'Scope entry not found');
        bus.emit('project.updated', { projectId: project.id });
        sendJson(res, 200, { ok: true });
        return;
      }

      // ---- Tasks ----
      if (pathname === '/api/tasks' && method === 'GET') {
        const projectId = queryOne(url, 'project_id');
        const resolvedProject = projectId ? projects.resolve(projectId) : undefined;
        if (projectId && !resolvedProject) {
          sendJson(res, 200, []);
          return;
        }
        const list = tasks.list({
          projectId: resolvedProject?.id,
          status: queryOne(url, 'status'),
          kind: queryOne(url, 'kind'),
          findingId: queryOne(url, 'finding_id'),
          restartOf: queryOne(url, 'restart_of'),
          search: queryOne(url, 'search'),
          limit: toInt(queryOne(url, 'limit'), 200),
          offset: toInt(queryOne(url, 'offset'), 0),
        });
        sendJson(res, 200, list);
        return;
      }
      if (pathname === '/api/tasks' && method === 'POST') {
        const body = asObject(await readBody(req));
        const input: CreateTaskInput = {
          projectId: String(body.projectId ?? body.project_id ?? ''),
          title: String(body.title ?? ''),
          goal: body.goal !== undefined ? String(body.goal) : '',
          targets: Array.isArray(body.targets) ? body.targets.map(String) : typeof body.target === 'string' && body.target.trim() ? [body.target.trim()] : [],
          scope: Array.isArray(body.scope) ? (body.scope as CreateTaskInput['scope']) : undefined,
          instructions: body.instructions !== undefined ? String(body.instructions) : '',
          profile: (body.profile as TaskProfile | undefined) ?? undefined,
          authorized: body.authorized === true,
          authorizationNote: String(body.authorizationNote ?? body.authorization_note ?? ''),
          allowStateChanges: body.allowStateChanges !== undefined ? Boolean(body.allowStateChanges) : body.allow_destructive !== undefined ? Boolean(body.allow_destructive) : false,
          providerId: body.providerId ? String(body.providerId) : body.provider_id ? String(body.provider_id) : undefined,
          model: body.model ? String(body.model) : undefined,
          verifierProviderId: body.verifierProviderId ? String(body.verifierProviderId) : undefined,
          verifierModel: body.verifierModel ? String(body.verifierModel) : undefined,
          thinking: body.thinking as ThinkingLevel | undefined,
          maxTurns: body.maxTurns !== undefined ? Number(body.maxTurns) : body.max_turns !== undefined ? Number(body.max_turns) : undefined,
          timeoutSeconds: body.timeoutSeconds !== undefined ? Number(body.timeoutSeconds) : body.timeout_seconds !== undefined ? Number(body.timeout_seconds) : undefined,
          start: Boolean(body.start),
        };
        const task = await orchestrator.createTask(input, actor);
        sendJson(res, 201, task);
        return;
      }
      m = pathname.match(/^\/api\/tasks\/([^/]+)$/);
      if (m) {
        const id = decodeURIComponent(m[1]);
        if (method === 'GET') {
          const task = orchestrator.resolveTask(id);
          const detail = tasks.get(task.id)!;
          sendJson(res, 200, { ...detail, checkpoints: tasks.listCheckpoints(task.id, 50), artifacts: tasks.listArtifacts(task.id), trafficCount: traffic.count(task.id) });
          return;
        }
        if (method === 'PATCH') {
          const body = asObject(await readBody(req));
          const updated = await orchestrator.updateQueuedTask(id, body as Parameters<typeof orchestrator.updateQueuedTask>[1]);
          sendJson(res, 200, updated);
          return;
        }
        if (method === 'DELETE') {
          await orchestrator.deleteTask(id, actor);
          sendJson(res, 200, { ok: true });
          return;
        }
      }
      m = pathname.match(/^\/api\/tasks\/([^/]+)\/events$/);
      if (m && method === 'GET') {
        const task = orchestrator.resolveTask(decodeURIComponent(m[1]));
        const limit = toInt(queryOne(url, 'limit'), 300);
        const order = queryOne(url, 'order') === 'asc' ? 'asc' : 'desc';
        const types = queryOne(url, 'types')?.split(',').map((s) => s.trim()).filter(Boolean);
        const events = tasks.listEvents(task.id, { afterId: queryOne(url, 'after') !== undefined ? toInt(queryOne(url, 'after'), 0) : undefined, limit, order, types, level: queryOne(url, 'level') });
        sendJson(res, 200, events);
        return;
      }
      m = pathname.match(/^\/api\/tasks\/([^/]+)\/stream$/);
      if (m && method === 'GET') {
        const task = orchestrator.resolveTask(decodeURIComponent(m[1]));
        sse(req, res, task.id);
        return;
      }
      m = pathname.match(/^\/api\/tasks\/([^/]+)\/traffic$/);
      if (m && method === 'GET') {
        const task = orchestrator.resolveTask(decodeURIComponent(m[1]));
        const rows = traffic.list(task.id, { limit: toInt(queryOne(url, 'limit'), 300), search: queryOne(url, 'search'), method: queryOne(url, 'method'), status: queryOne(url, 'status') !== undefined ? toInt(queryOne(url, 'status'), 0) : undefined });
        sendJson(
          res,
          200,
          rows.map((t) => ({ id: t.id, taskId: t.taskId, role: t.role, method: t.method, url: t.url, status: t.status, durationMs: t.durationMs, error: t.error, ts: t.ts, hasRequestBody: Boolean(t.requestBody), hasResponseBody: Boolean(t.responseBody), responseTruncated: t.responseTruncated })),
        );
        return;
      }
      m = pathname.match(/^\/api\/tasks\/([^/]+)\/artifacts$/);
      if (m && method === 'GET') {
        const task = orchestrator.resolveTask(decodeURIComponent(m[1]));
        sendJson(res, 200, tasks.listArtifacts(task.id));
        return;
      }
      m = pathname.match(/^\/api\/tasks\/([^/]+)\/(start|pause|resume|stop|cancel|restart|report)$/);
      if (m && method === 'POST') {
        const id = decodeURIComponent(m[1]);
        const action = m[2];
        const body = await readBody(req).then(asObject).catch(() => ({} as Record<string, unknown>));
        if (action === 'start') {
          sendJson(res, 200, await orchestrator.startTask(id, actor));
          return;
        }
        if (action === 'resume') {
          sendJson(res, 200, await orchestrator.resumeTask(id, actor));
          return;
        }
        if (action === 'pause') {
          const reason = typeof body.reason === 'string' && body.reason.trim() ? body.reason.trim().slice(0, 200) : 'Paused by operator';
          sendJson(res, 200, await orchestrator.pauseTask(id, actor, reason));
          return;
        }
        if (action === 'stop') {
          sendJson(res, 200, await orchestrator.stopTask(id, actor));
          return;
        }
        if (action === 'cancel') {
          sendJson(res, 200, await orchestrator.cancelTask(id, actor));
          return;
        }
        if (action === 'restart') {
          sendJson(res, 201, await orchestrator.restartTask(id, { start: body.start !== false }, actor));
          return;
        }
        if (action === 'report') {
          const task = orchestrator.resolveTask(id);
          const formats = parseFormats(body.formats);
          const generated = await reports.generate({ projectId: task.projectId, taskId: task.id, title: typeof body.title === 'string' ? body.title : undefined, formats, actor });
          sendJson(res, 201, generated);
          return;
        }
      }

      // ---- Traffic detail ----
      m = pathname.match(/^\/api\/traffic\/([^/]+)$/);
      if (m && method === 'GET') {
        const t = traffic.get(decodeURIComponent(m[1]));
        if (!t) throw new HttpError(404, 'Traffic record not found');
        sendJson(res, 200, t);
        return;
      }

      // ---- Findings ----
      if (pathname === '/api/findings/counts' && method === 'GET') {
        const projectId = queryOne(url, 'project_id');
        const resolved = projectId ? projects.resolve(projectId) : undefined;
        if (projectId && !resolved) {
          sendJson(res, 200, { total: 0, byVerification: {}, bySeverity: {}, byStatus: {} });
          return;
        }
        sendJson(res, 200, findings.counts(resolved?.id));
        return;
      }
      if (pathname === '/api/findings' && method === 'GET') {
        const projectId = queryOne(url, 'project_id');
        const taskId = queryOne(url, 'task_id');
        const resolvedProject = projectId ? projects.resolve(projectId) : undefined;
        const resolvedTask = taskId ? tasks.resolve(taskId) : undefined;
        if ((projectId && !resolvedProject) || (taskId && !resolvedTask)) {
          sendJson(res, 200, []);
          return;
        }
        sendJson(
          res,
          200,
          findings.list({
            projectId: resolvedProject?.id,
            taskId: resolvedTask?.id,
            verificationStatus: queryOne(url, 'verification') ?? queryOne(url, 'verification_status'),
            status: queryOne(url, 'status'),
            severity: queryOne(url, 'severity'),
            category: queryOne(url, 'category'),
            retestState: queryOne(url, 'retest_state'),
            search: queryOne(url, 'search'),
            limit: toInt(queryOne(url, 'limit'), 300),
            offset: toInt(queryOne(url, 'offset'), 0),
          }),
        );
        return;
      }
      m = pathname.match(/^\/api\/findings\/([^/]+)$/);
      if (m) {
        const id = decodeURIComponent(m[1]);
        const finding = findings.resolve(id);
        if (!finding) throw new HttpError(404, 'Finding not found');
        if (method === 'GET') {
          sendJson(res, 200, finding);
          return;
        }
        if (method === 'PATCH') {
          const body = asObject(await readBody(req));
          const patch: Parameters<typeof findings.update>[1] = {};
          if (body.status !== undefined) {
            if (!FINDING_STATUSES.includes(body.status as FindingStatus)) throw new HttpError(400, `Invalid status. Use one of: ${FINDING_STATUSES.join(', ')}`);
            patch.status = body.status as FindingStatus;
          }
          if (body.severity !== undefined) {
            if (!SEVERITIES.includes(body.severity as Severity)) throw new HttpError(400, `Invalid severity. Use one of: ${SEVERITIES.join(', ')}`);
            patch.severity = body.severity as Severity;
          }
          if (body.description !== undefined) patch.description = String(body.description);
          if (body.impact !== undefined) patch.impact = String(body.impact);
          if (body.remediation !== undefined) patch.remediation = String(body.remediation);
          if (body.duplicateOf !== undefined || body.duplicate_of !== undefined) {
            const dup = body.duplicateOf ?? body.duplicate_of;
            if (dup === null || dup === '') patch.duplicateOf = null;
            else {
              const targetFinding = findings.resolve(String(dup));
              if (!targetFinding) throw new HttpError(400, 'Duplicate target finding not found');
              if (targetFinding.id === finding.id) throw new HttpError(400, 'A finding cannot duplicate itself');
              patch.duplicateOf = targetFinding.id;
            }
          }
          if (patch.status === 'duplicate' && !(patch.duplicateOf ?? finding.duplicateOf)) throw new HttpError(400, 'Marking a finding as duplicate requires duplicateOf (the canonical finding id)');
          let manualVerification = false;
          if (body.verificationStatus !== undefined || body.verification_status !== undefined) {
            const vs = (body.verificationStatus ?? body.verification_status) as VerificationStatus;
            if (!VERIFICATION_STATUSES.includes(vs)) throw new HttpError(400, `Invalid verification status. Use one of: ${VERIFICATION_STATUSES.join(', ')}`);
            if (vs !== finding.verificationStatus) {
              const confidence = body.confidence !== undefined ? (body.confidence as Confidence) : finding.confidence;
              if (!CONFIDENCES.includes(confidence)) throw new HttpError(400, 'Invalid confidence. Use high, medium or low');
              const reasoning = String(body.note ?? body.reasoning ?? '').trim() || `Manually set to ${vs} by operator`;
              const ts = nowIso();
              const round = findings.nextVerificationRound(finding.id, 'manual');
              findings.addVerification({ findingId: finding.id, taskId: null, round, kind: 'manual', verdict: vs, confidence, reasoning, evidence: { manual: true, actor }, trafficIds: [] });
              patch.verificationStatus = vs;
              patch.confidence = confidence;
              patch.verifiedAt = vs === 'pending' ? null : ts;
              patch.verification = { verdict: vs, confidence, reasoning, evidence: { manual: true, actor }, role: 'operator', submittedAt: ts };
              manualVerification = true;
            }
          } else if (body.confidence !== undefined) {
            if (!CONFIDENCES.includes(body.confidence as Confidence)) throw new HttpError(400, 'Invalid confidence');
            patch.confidence = body.confidence as Confidence;
          }
          if (body.parameter !== undefined) patch.parameter = String(body.parameter);
          if (body.reproductionSteps !== undefined && Array.isArray(body.reproductionSteps)) patch.reproductionSteps = body.reproductionSteps.map(String);
          const updated = findings.update(finding.id, patch)!;
          if (patch.duplicateOf === null && finding.status === 'duplicate' && patch.status === undefined) findings.update(finding.id, { status: 'triaged' });
          audit.add(actor, manualVerification ? 'finding.manual_verification' : 'finding.updated', 'finding', finding.id, { fields: Object.keys(body), verificationStatus: updated.verificationStatus, status: updated.status, note: typeof body.note === 'string' ? redactText(body.note).slice(0, 500) : undefined });
          const ev = tasks.addEvent(finding.taskId, { type: manualVerification ? 'finding_manual_verification' : 'finding_triaged', level: 'info', source: actor, message: `Operator updated finding ${finding.id}: ${manualVerification ? 'verification=' + updated.verificationStatus : Object.keys(patch).join(', ')}`, data: { findingId: finding.id, verificationStatus: updated.verificationStatus, status: updated.status } });
          bus.emit('task.event', { taskId: finding.taskId, event: ev });
          bus.emit('finding.updated', { findingId: finding.id, taskId: finding.taskId, projectId: finding.projectId });
          sendJson(res, 200, findings.get(finding.id));
          return;
        }
        if (method === 'DELETE') {
          const active = findings.activeRetestForFinding(finding.id);
          if (active) throw new HttpError(409, 'Finding has an active retest task. Cancel/finish it before deleting the finding.');
          findings.delete(finding.id);
          audit.add(actor, 'finding.deleted', 'finding', finding.id, { title: finding.title });
          bus.emit('finding.deleted', { findingId: finding.id, taskId: finding.taskId, projectId: finding.projectId });
          sendJson(res, 200, { ok: true });
          return;
        }
      }
      m = pathname.match(/^\/api\/findings\/([^/]+)\/retest$/);
      if (m && method === 'POST') {
        const body = await readBody(req).then(asObject).catch(() => ({} as Record<string, unknown>));
        const result = await orchestrator.requestRetest(decodeURIComponent(m[1]), {
          notes: typeof body.notes === 'string' ? body.notes : '',
          start: body.start !== false,
          providerId: typeof body.providerId === 'string' && body.providerId ? body.providerId : undefined,
          model: typeof body.model === 'string' && body.model ? body.model : undefined,
          requestedBy: actor,
        });
        sendJson(res, 201, result);
        return;
      }
      m = pathname.match(/^\/api\/findings\/([^/]+)\/retests$/);
      if (m && method === 'GET') {
        const finding = findings.resolve(decodeURIComponent(m[1]));
        if (!finding) throw new HttpError(404, 'Finding not found');
        sendJson(res, 200, findings.listRetestsForFinding(finding.id));
        return;
      }

      // ---- Evidence / artifacts ----
      m = pathname.match(/^\/api\/evidence\/([^/]+)\/content$/);
      if (m && method === 'GET') {
        const row = findings.getEvidenceRow(decodeURIComponent(m[1]));
        if (!row) throw new HttpError(404, 'Evidence not found');
        if ((row.kind === 'screenshot' || row.kind === 'artifact') && row.content_type.startsWith('image/')) {
          const artifact = row.artifact_id ? tasks.getArtifactRow(row.artifact_id) : undefined;
          const file = row.file_path || artifact?.file_path || '';
          if (!file || !fs.existsSync(file) || !(pathInside(paths.evidenceDir, file) || pathInside(paths.dataDir, file))) throw new HttpError(404, 'Evidence file not found');
          res.writeHead(200, securityHeaders({ 'content-type': row.content_type || 'image/png', 'cache-control': 'private, max-age=300' }));
          res.end(fs.readFileSync(file));
          return;
        }
        let content = row.content_text ?? '';
        if (row.kind === 'traffic' && row.traffic_id) {
          const t = traffic.get(row.traffic_id);
          if (t) content = formatTrafficEvidence(t);
        }
        sendText(res, 200, content, 'text/plain; charset=utf-8');
        return;
      }
      m = pathname.match(/^\/api\/artifacts\/([^/]+)\/content$/);
      if (m && method === 'GET') {
        const a = tasks.getArtifactRow(decodeURIComponent(m[1]));
        if (!a) throw new HttpError(404, 'Artifact not found');
        if (a.file_path && fs.existsSync(a.file_path) && pathInside(paths.evidenceDir, a.file_path)) {
          res.writeHead(200, securityHeaders({ 'content-type': a.content_type, 'cache-control': 'private, max-age=300' }));
          res.end(fs.readFileSync(a.file_path));
          return;
        }
        sendText(res, 200, a.content_text ?? '', a.content_type || 'text/plain; charset=utf-8');
        return;
      }

      // ---- Retests ----
      if (pathname === '/api/retests' && method === 'GET') {
        const findingId = queryOne(url, 'finding_id');
        if (findingId) {
          const f = findings.resolve(findingId);
          if (!f) throw new HttpError(404, 'Finding not found');
          sendJson(res, 200, findings.listRetestsForFinding(f.id));
          return;
        }
        sendJson(res, 200, findings.listRetests(toInt(queryOne(url, 'limit'), 200)));
        return;
      }
      m = pathname.match(/^\/api\/retests\/([^/]+)$/);
      if (m && method === 'GET') {
        const r = findings.resolveRetest(decodeURIComponent(m[1]));
        if (!r) throw new HttpError(404, 'Retest not found');
        sendJson(res, 200, r);
        return;
      }

      // ---- Approvals ----
      if (pathname === '/api/approvals' && method === 'GET') {
        sendJson(res, 200, approvals.list({ status: queryOne(url, 'status'), taskId: queryOne(url, 'task_id') ? tasks.resolve(queryOne(url, 'task_id')!)?.id : undefined, limit: toInt(queryOne(url, 'limit'), 200) }));
        return;
      }
      m = pathname.match(/^\/api\/approvals\/([^/]+)\/(approve|deny)$/);
      if (m && method === 'POST') {
        const body = await readBody(req).then(asObject).catch(() => ({} as Record<string, unknown>));
        const note = typeof body.note === 'string' ? body.note.slice(0, 500) : '';
        const updated = approvals.decide(decodeURIComponent(m[1]), m[2] === 'approve' ? 'approve' : 'deny', note, actor);
        sendJson(res, 200, updated);
        return;
      }

      // ---- Reports ----
      if (pathname === '/api/reports' && method === 'GET') {
        const projectId = queryOne(url, 'project_id');
        const taskId = queryOne(url, 'task_id');
        const resolvedProject = projectId ? projects.resolve(projectId) : undefined;
        const resolvedTask = taskId ? tasks.resolve(taskId) : undefined;
        let list = reportsRepo.list(toInt(queryOne(url, 'limit'), 300));
        if (projectId) list = list.filter((r) => r.projectId === resolvedProject?.id);
        if (taskId) list = list.filter((r) => r.taskId === resolvedTask?.id);
        sendJson(res, 200, list);
        return;
      }
      if (pathname === '/api/reports' && method === 'POST') {
        const body = asObject(await readBody(req));
        const projectId = String(body.projectId ?? body.project_id ?? taskIdToProject(body.taskId ?? body.task_id));
        if (!projectId) throw new HttpError(400, 'projectId is required');
        const project = projects.resolve(projectId);
        if (!project) throw new HttpError(404, 'Project not found');
        const taskId = body.taskId ?? body.task_id;
        const generated = await reports.generate({ projectId: project.id, taskId: taskId ? String(taskId) : null, title: typeof body.title === 'string' ? body.title : undefined, formats: parseFormats(body.formats ?? body.format), actor });
        sendJson(res, 201, generated);
        return;
      }
      m = pathname.match(/^\/api\/reports\/([^/]+)\/content$/);
      if (m && method === 'GET') {
        let payload: ReturnType<typeof reports.read>;
        try {
          payload = reports.read(decodeURIComponent(m[1]));
        } catch (err) {
          throw new HttpError(404, (err as Error).message);
        }
        const inline = queryOne(url, 'inline') === '1' || queryOne(url, 'inline') === 'true';
        const ext = payload.report.format === 'markdown' ? 'md' : payload.report.format;
        const ctype = payload.report.format === 'html' ? 'text/html; charset=utf-8' : payload.report.format === 'json' ? 'application/json; charset=utf-8' : 'text/markdown; charset=utf-8';
        const headers: Record<string, string> = { 'content-type': ctype, 'cache-control': 'no-store', 'content-disposition': `${inline ? 'inline' : 'attachment'}; filename="${payload.report.id}.${ext}"` };
        if (payload.report.format === 'html') {
          headers['content-security-policy'] = "default-src 'none'; style-src 'unsafe-inline'; img-src data:; base-uri 'none'; form-action 'none'";
          headers['x-frame-options'] = 'SAMEORIGIN';
        }
        res.writeHead(200, headers);
        res.end(payload.content);
        return;
      }
      m = pathname.match(/^\/api\/reports\/([^/]+)$/);
      if (m) {
        const id = decodeURIComponent(m[1]);
        if (method === 'GET') {
          const report = reportsRepo.resolve(id);
          if (!report) throw new HttpError(404, 'Report not found');
          sendJson(res, 200, report);
          return;
        }
        if (method === 'DELETE') {
          try {
            reports.delete(id, actor);
          } catch (err) {
            throw new HttpError(404, (err as Error).message);
          }
          sendJson(res, 200, { ok: true });
          return;
        }
      }

      sendError(res, 404, 'Endpoint not found', 'not_found');
      return;
    }

    // ---- Static dashboard ----
    if (method === 'GET' || method === 'HEAD') {
      serveStatic(req, res, pathname);
      return;
    }
    sendError(res, 405, 'Method not allowed');
  };

  function taskIdToProject(taskId: unknown): string | undefined {
    if (!taskId) return undefined;
    return tasks.resolve(String(taskId))?.projectId;
  }
}

function parseFormats(input: unknown): ('markdown' | 'html' | 'json')[] | undefined {
  if (input === undefined) return undefined;
  const raw = Array.isArray(input) ? input.map(String) : String(input).split(',').map((s) => s.trim()).filter(Boolean);
  const map: Record<string, 'markdown' | 'html' | 'json'> = { md: 'markdown', markdown: 'markdown', html: 'html', json: 'json' };
  const out: ('markdown' | 'html' | 'json')[] = [];
  for (const r of raw) {
    if (r === 'all') {
      out.push('markdown', 'html', 'json');
      continue;
    }
    const f = map[r.toLowerCase()];
    if (!f) throw new HttpError(400, `Unsupported report format "${r}". Use markdown/md, html, json, or all.`);
    out.push(f);
  }
  return [...new Set(out)];
}

export { RETEST_VERDICTS };
