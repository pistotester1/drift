import http from 'node:http';
import fs from 'node:fs';
import path from 'node:path';
import { createHmac } from 'node:crypto';
import type { AddressInfo } from 'node:net';
import net from 'node:net';
import type { Platform } from '../platform.js';
import { VERSION, TASK_PROFILES, SEVERITIES, VERIFICATION_STATUSES, FINDING_STATUSES, CONFIDENCES, THINKING_LEVELS, PROVIDER_KINDS, API_TYPES, RETEST_VERDICTS, AGENT_ROLES, AUTONOMY_MODES } from '../../shared/types.js';
import type { CreateTaskInput, Finding, ProviderKind, ApiType, ThinkingLevel, TaskProfile, Severity, VerificationStatus, FindingStatus, Confidence, PolicyRecord } from '../../shared/types.js';
import { HttpError } from '../repositories/approvals.js';
import { normalizeScopeEntry } from '../repositories/projects.js';
import { webDistDir, packageRoot } from '../config.js';
import { constantTimeEqual, nowIso, redactText, sha256, maskKeyHint } from '../crypto.js';
import { formatTrafficEvidence } from '../repositories/findings.js';
import { detectExternalTools, listSkills, retrievePlaybooks, SPECIALISTS, TOOL_CATALOG } from '../catalog.js';
import { CORE_PROMPT_VERSION } from '../agent/prompting/core.js';
import { WEBHOOK_EVENTS } from '../repositories/webhooks.js';
import { NotificationService } from '../services/notifications.js';
import { rolePromptMeta, getAgentPromptRole } from '../agent/prompting/composer.js';
import { policySummary as policySummaryString } from '../services/policy.js';
import { AGENT_PROMPT_ROLES } from '../agent/prompting/roles.js';
import { sortVerificationQueue } from '../services/verification-priority.js';
import { OastError, isValidDnsZone, normalizeDnsZone } from '../services/oast.js';
import { capabilitySummary } from '../services/capabilities.js';
import { FpPatternReviewError } from '../services/fp-pattern-mining.js';
import { LEAN_LLM_SLOTS, leanLlmRoleCount, roleAuditSnapshot } from '../services/role-audit.js';


function enrichFinding(f: Finding & Record<string, any>): Finding {
  return { ...f, lifecycle: f.lifecycle ?? (f.verificationStatus === 'pending' ? 'candidate' : f.verificationStatus === 'confirmed' ? 'verified' : f.verificationStatus), cwe: f.cwe ?? '', policyEligible: f.policyEligible !== false, chainIds: f.chainIds ?? [] };
}

const COOKIE_NAME = 'drift_session';

function sessionCookieValue(apiToken: string): string {
  return createHmac('sha256', apiToken).update('drift-session-v1').digest('hex');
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
          console.error('[drift] unhandled request error:', redactText((err as Error)?.stack || String(err)));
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
  const { bus, tasks, findings, projects, traffic, approvals, providers, settings, reports, orchestrator, audit, browser, reportsRepo, gateway, paths, config, assets, knowledge, plans, webhooks, notifications, db, governor, runs, coverage, identities, oast, reachability, analysisCache, toolExecutions, evidence, adapters, prompts, exploration, collab, chains, impact, conversations, policies, lifecycle, planner, chainEngine, impactEngine, policyDiscovery, chat, promotionRetests, lifecycleEvents, promptEval, plannerCycles, playbookLoads, falsePositive, fpMining } = platform;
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
    if (xrw !== 'DRIFT') throw new HttpError(403, 'Missing CSRF header X-Requested-With: DRIFT', 'csrf');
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
        sendText(res, 503, 'DRIFT dashboard is not built yet. Run "npm run build" and restart the server, or use the CLI.', 'text/plain; charset=utf-8');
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

    // ---- OAST collaborator callback (capability token in path; no API auth, strict token/body limits) ----
    if (pathname.startsWith('/oast/callback/')) {
      if (!['GET', 'POST', 'PUT', 'PATCH', 'DELETE', 'HEAD', 'OPTIONS'].includes(method)) { sendText(res, 405, 'Method not allowed'); return; }
      const rawToken = pathname.slice('/oast/callback/'.length).split('/')[0] ?? '';
      let token = '';
      try { token = decodeURIComponent(rawToken); } catch { sendText(res, 400, 'Invalid token'); return; }
      const chunks: Buffer[] = [];
      let total = 0;
      let tooLarge = false;
      if (method !== 'GET' && method !== 'HEAD' && method !== 'OPTIONS') {
        for await (const chunk of req) {
          const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
          total += buf.length;
          if (total > 16 * 1024) { tooLarge = true; break; }
          chunks.push(buf);
        }
      }
      if (tooLarge) { sendText(res, 413, 'Callback body too large'); return; }
      const body = Buffer.concat(chunks).toString('utf8');
      try {
        const result = oast.recordInteraction(token, {
          method,
          path: pathname.slice(0, 500),
          query: url.search ? url.search.slice(1, 1000) : '',
          headers: req.headers as Record<string, string | string[] | undefined>,
          body,
          remoteAddress: req.socket.remoteAddress ?? '',
        });
        sendText(res, 200, 'OK', 'text/plain; charset=utf-8');
        void result;
      } catch (err) {
        if (err instanceof OastError) sendText(res, err.status, err.message);
        else sendText(res, 500, 'Callback processing failed');
      }
      return;
    }

    // Host validation defeats DNS-rebinding against the local API/dashboard.
    if (config.isLoopbackHost && !hostHeaderAllowed(req.headers.host, config.isLoopbackHost, config.host)) {
      sendError(res, 403, 'Invalid Host header. Use 127.0.0.1 or localhost to access DRIFT.');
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
        taskId: String(body.taskId ?? req.headers['x-drift-task'] ?? ''),
        role: String(body.role ?? req.headers['x-agent-role'] ?? '') as 'assessment' | 'specialist' | 'verifier' | 'retest',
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
          assetsTotal: assets.summary().total,
          knowledgeTotal: Number(db.get<{ c: number }>(`SELECT COUNT(*) AS c FROM knowledge_entries`)?.c ?? 0),
          webhooks: webhooks.list().length,
          verifiedCount: fcounts.byVerification.confirmed ?? 0,
        });
        return;
      }
      if (pathname === '/api/catalog' && method === 'GET') {
        sendJson(res, 200, {
          app: { name: 'DRIFT', version: VERSION },
          tools: TOOL_CATALOG,
          skills: listSkills().map((sk) => ({ name: sk.name, title: sk.title, description: sk.description, tags: sk.tags, roles: sk.roles, bytes: sk.bytes })),
          specialists: SPECIALISTS,
          roles: ['assessment', 'specialist', 'verifier', 'retest', 'planner', 'validator', 'chain_analyst', 'impact_escalation', 'reporter'],
          promptRoles: rolePromptMeta(),
          promptCoreVersion: CORE_PROMPT_VERSION,
          autonomyModes: AUTONOMY_MODES,
          externalTools: detectExternalTools(Boolean(url.searchParams.get('refresh'))),
          webhookEvents: WEBHOOK_EVENTS,
          reportFormats: ['markdown', 'html', 'json', 'sarif'],
        });
        return;
      }
      if (pathname === '/api/benchmark' && method === 'GET') {
        const dir = path.join(packageRoot(), 'docs');
        const pick = (name: string) => { try { return JSON.parse(fs.readFileSync(path.join(dir, name), 'utf8')); } catch { return null; } };
        const v5 = pick('BENCHMARK_V5.json');
        const v4 = pick('BENCHMARK_V4.json');
        const v3 = pick('BENCHMARK_V3.json');
        // Prefer explicitly versioned pre-1.0 artifacts when present, then v5, v4, v3.
        const candidates = ['BENCHMARK_0_3.json', 'BENCHMARK_0_2.json', 'BENCHMARK_0_1.json'].map((file) => ({ file: `docs/${file}`, data: pick(file) }));
        const primary = candidates.find((c) => c.data) ?? (v5 ? { file: 'docs/BENCHMARK_V5.json', data: v5 } : v4 ? { file: 'docs/BENCHMARK_V4.json', data: v4 } : v3 ? { file: 'docs/BENCHMARK_V3.json', data: v3 } : null);
        sendJson(res, 200, { latest: primary, v5, v4, v3, available: [...candidates.filter((c) => c.data).map((c) => c.file), ...(v5 ? ['docs/BENCHMARK_V5.json'] : []), ...(v4 ? ['docs/BENCHMARK_V4.json'] : []), ...(v3 ? ['docs/BENCHMARK_V3.json'] : [])] });
        return;
      }
      const skillMatch = pathname.match(/^\/api\/skills\/([^/]+)$/);
      if (skillMatch && method === 'GET') {
        const skill = listSkills().find((sk) => sk.name === decodeURIComponent(skillMatch[1]));
        if (!skill) throw new HttpError(404, 'Skill not found');
        sendJson(res, 200, { name: skill.name, title: skill.title, description: skill.description, tags: skill.tags, roles: skill.roles, bytes: skill.bytes, content: skill.content });
        return;
      }
      if (pathname === '/api/system/health' && method === 'GET') {
        const checks: Array<{ id: string; label: string; status: 'ok' | 'warn' | 'fail'; detail: string; optional?: boolean }> = [];
        let integrity = 'unknown';
        try {
          const row = db.raw.prepare('PRAGMA quick_check').get() as Record<string, unknown> | undefined;
          integrity = String(Object.values(row ?? {})[0] ?? 'unknown');
        } catch (err) { integrity = (err as Error).message; }
        checks.push({ id: 'database', label: 'SQLite database integrity', status: integrity === 'ok' ? 'ok' : 'fail', detail: integrity === 'ok' ? `PRAGMA quick_check = ok · ${paths.dbFile}` : integrity });
        checks.push({ id: 'pi', label: 'Pi agent harness bundle', status: fs.existsSync(config.piCliPath) ? 'ok' : 'fail', detail: config.piCliPath });
        checks.push({ id: 'extension', label: 'DRIFT gateway extension', status: fs.existsSync(config.extensionPath) ? 'ok' : 'fail', detail: config.extensionPath });
        const providerCounts = providers.count();
        const cfgProviders = providers.list().filter((p) => p.hasKey && !p.lastTestOk && p.lastTestedAt);
        checks.push({ id: 'providers', label: 'AI providers configured', status: providerCounts.configured > 0 ? (cfgProviders.length === providerCounts.configured && providerCounts.configured > 0 ? 'warn' : 'ok') : 'warn', detail: `${providerCounts.configured}/${providerCounts.total} providers with stored keys${cfgProviders.length ? `; failing connection test: ${cfgProviders.map((p) => p.name).join(', ')}` : ''}`, optional: true });
        const b = browser.status();
        checks.push({ id: 'browser', label: 'Browser runtime (Chromium/Chrome/Edge)', status: b.available ? 'ok' : 'warn', detail: b.available ? `${b.executable}${b.enabled ? '' : ' (browser tools disabled in settings)'}` : 'Not found — set DRIFT_BROWSER_PATH; browser tools unavailable', optional: true });
        const webhookList = webhooks.list();
        const failedHooks = webhookList.filter((w) => w.enabled && w.lastStatus !== null && (w.lastStatus < 200 || w.lastStatus >= 300));
        checks.push({ id: 'webhooks', label: 'Notification webhooks', status: failedHooks.length ? 'warn' : 'ok', detail: webhookList.length ? `${webhookList.length} configured${failedHooks.length ? `, ${failedHooks.length} last delivery failed` : ''}` : 'None configured (optional)', optional: true });
        let storage: Record<string, unknown> = { dataDir: paths.dataDir };
        try {
          const st: any = fs.statfsSync(paths.dataDir);
          const totalBytes = Number(st.blocks) * Number(st.bsize);
          const freeBytes = Number(st.bavail) * Number(st.bsize);
          const pctUsed = totalBytes > 0 ? Math.round(((totalBytes - freeBytes) / totalBytes) * 100) : 0;
          storage = { ...storage, totalBytes, freeBytes, usedPercent: pctUsed, dbBytes: fs.existsSync(paths.dbFile) ? fs.statSync(paths.dbFile).size : 0, walBytes: fs.existsSync(paths.dbFile + '-wal') ? fs.statSync(paths.dbFile + '-wal').size : 0 };
          checks.push({ id: 'storage', label: 'Data directory storage', status: pctUsed >= 95 ? 'fail' : pctUsed >= 85 ? 'warn' : 'ok', detail: `${Math.round(freeBytes / 1024 / 1024)} MB free of ${Math.round(totalBytes / 1024 / 1024)} MB (${pctUsed}% used) · DB ${Math.round(Number((storage as any).dbBytes) / 1024)} KB` });
        } catch { checks.push({ id: 'storage', label: 'Data directory storage', status: 'warn', detail: paths.dataDir }); }
        const recentErrors = db.all<{ id: number; task_id: string; ts: string; message: string }>(`SELECT id, task_id, ts, message FROM task_events WHERE level = 'error' ORDER BY id DESC LIMIT 12`).map((e) => ({ id: Number(e.id), taskId: e.task_id, ts: e.ts, message: e.message }));
        const mem = process.memoryUsage();
        sendJson(res, 200, {
          ok: checks.every((c) => c.status !== 'fail'),
          timestamp: nowIso(), version: VERSION, platform: process.platform, arch: process.arch, node: process.version, pid: process.pid, uptimeSeconds: Math.round(process.uptime()),
          memory: { rssBytes: mem.rss, heapUsedBytes: mem.heapUsed, heapTotalBytes: mem.heapTotal },
          storage, checks, recentErrors,
          counts: {
            activeRuns: orchestrator.activeRunCount(), tasks: tasks.countByStatus(), pendingApprovals: approvals.pendingCount(), providers: providerCounts, webhooks: webhookList.length,
            assets: assets.summary().total, knowledge: Number(db.get<{ c: number }>(`SELECT COUNT(*) AS c FROM knowledge_entries`)?.c ?? 0),
            toolExecutions: Number(db.get<{ c: number }>(`SELECT COUNT(*) AS c FROM tool_executions`)?.c ?? 0),
            evidenceManifests: Number(db.get<{ c: number }>(`SELECT COUNT(*) AS c FROM evidence_manifests`)?.c ?? 0),
            coverageCells: Number(db.get<{ c: number }>(`SELECT COUNT(*) AS c FROM test_coverage`)?.c ?? 0),
            activeRequests: governor.stats().activeRequests,
            candidates: lifecycle.candidateQueue({ limit: 5000 }).total, promotedFindings: findings.list({ lifecycle: 'promoted', limit: 5000 }).length,
            chains: chains.list({ limit: 5000 }).length, verifiedChains: chains.list({ status: 'verified', limit: 5000 }).length,
            impactAssessments: impact.list({ limit: 5000 }).length, conversations: conversations.list(1000).length, policies: policies.list({ limit: 5000 }).length,
            promptVersions: prompts.stats().reduce((n, r) => n + r.count, 0),
          },
          governor: governor.stats(),
          limits: settings.get().limits,
          adapters: (await adapters.list(false) as { adapters?: unknown[] }).adapters ?? [],
          externalTools: detectExternalTools(false).filter((x) => x.installed).map((x) => ({ name: x.name, version: x.version })),
        });
        return;
      }

      // ---- Assets (attack surface graph) ----
      if (pathname === '/api/assets' && method === 'GET') {
        const projectId = queryOne(url, 'project_id');
        const resolved = projectId ? projects.resolve(projectId) : undefined;
        if (projectId && !resolved) { sendJson(res, 200, []); return; }
        sendJson(res, 200, assets.list({ projectId: resolved?.id, type: queryOne(url, 'type'), search: queryOne(url, 'search'), limit: toInt(queryOne(url, 'limit'), 400) }));
        return;
      }
      if (pathname === '/api/assets/edges' && method === 'GET') {
        const projectId = queryOne(url, 'project_id');
        const resolved = projectId ? projects.resolve(projectId) : undefined;
        if (projectId && !resolved) { sendJson(res, 200, []); return; }
        sendJson(res, 200, assets.edges(resolved?.id, queryOne(url, 'relation'), toInt(queryOne(url, 'limit'), 500)));
        return;
      }
      if (pathname === '/api/assets/summary' && method === 'GET') {
        const projectId = queryOne(url, 'project_id');
        const resolved = projectId ? projects.resolve(projectId) : undefined;
        if (projectId && !resolved) { sendJson(res, 200, { total: 0, byType: {} }); return; }
        sendJson(res, 200, { ...assets.summary(resolved?.id), knowledge: resolved ? knowledge.counts(resolved.id) : {}, projects: projects.list().map((p) => ({ id: p.id, name: p.name })) });
        return;
      }
      const assetMatch = pathname.match(/^\/api\/assets\/([^/]+)$/);
      if (assetMatch && method === 'DELETE') {
        const asset = assets.resolve(decodeURIComponent(assetMatch[1]));
        if (!asset) throw new HttpError(404, 'Asset not found');
        assets.delete(asset.id);
        audit.add(actor, 'asset.deleted', 'asset', asset.id, { value: asset.value });
        bus.emit('asset.updated', { projectId: asset.projectId });
        sendJson(res, 200, { ok: true });
        return;
      }

      // ---- Knowledge / agent memory ----
      if (pathname === '/api/knowledge' && method === 'GET') {
        const projectId = queryOne(url, 'project_id');
        const resolved = projectId ? projects.resolve(projectId) : undefined;
        if (projectId && !resolved) { sendJson(res, 200, []); return; }
        const taskId = queryOne(url, 'task_id') ? tasks.resolve(queryOne(url, 'task_id')!)?.id : undefined;
        sendJson(res, 200, knowledge.list({ projectId: resolved?.id, taskId, category: queryOne(url, 'category'), search: queryOne(url, 'search'), limit: toInt(queryOne(url, 'limit'), 200) }));
        return;
      }
      if (pathname === '/api/knowledge' && method === 'POST') {
        const body = asObject(await readBody(req));
        const project = projects.resolve(String(body.projectId ?? body.project_id ?? ''));
        if (!project) throw new HttpError(404, 'Project not found');
        const title = String(body.title ?? '').trim();
        const content = String(body.content ?? '').trim();
        const category = String(body.category ?? 'note').toLowerCase().slice(0, 40);
        if (title.length < 3) throw new HttpError(400, 'Title must be at least 3 characters');
        if (content.length < 3) throw new HttpError(400, 'Content is required');
        const tags = Array.isArray(body.tags) ? body.tags.map(String).slice(0, 10) : [];
        const confidence = ['high', 'medium', 'low'].includes(String(body.confidence)) ? (String(body.confidence) as 'high' | 'medium' | 'low') : 'medium';
        const entry = knowledge.upsert({ projectId: project.id, taskId: body.taskId ? tasks.resolve(String(body.taskId))?.id ?? null : null, category, key: body.key ? String(body.key) : '', title, content, tags, confidence, source: actor });
        audit.add(actor, 'knowledge.created', 'knowledge', entry.id, { projectId: project.id, category });
        bus.emit('knowledge.updated', { projectId: project.id, knowledgeId: entry.id });
        sendJson(res, 201, entry);
        return;
      }
      const kwMatch = pathname.match(/^\/api\/knowledge\/([^/]+)$/);
      if (kwMatch) {
        const entry = knowledge.resolve(decodeURIComponent(kwMatch[1]));
        if (!entry) throw new HttpError(404, 'Knowledge entry not found');
        if (method === 'GET') { sendJson(res, 200, entry); return; }
        if (method === 'PATCH') {
          const body = asObject(await readBody(req));
          const updated = knowledge.update(entry.id, { category: body.category ? String(body.category).toLowerCase().slice(0, 40) : entry.category, title: body.title !== undefined ? String(body.title) : entry.title, content: body.content !== undefined ? String(body.content) : entry.content, tags: Array.isArray(body.tags) ? body.tags.map(String).slice(0, 10) : entry.tags, confidence: ['high', 'medium', 'low'].includes(String(body.confidence)) ? (String(body.confidence) as 'high' | 'medium' | 'low') : entry.confidence, source: body.source ? String(body.source) : entry.source })!;
          audit.add(actor, 'knowledge.updated', 'knowledge', entry.id);
          bus.emit('knowledge.updated', { projectId: entry.projectId, knowledgeId: entry.id });
          sendJson(res, 200, updated);
          return;
        }
        if (method === 'DELETE') {
          knowledge.delete(entry.id);
          audit.add(actor, 'knowledge.deleted', 'knowledge', entry.id, { title: entry.title });
          bus.emit('knowledge.updated', { projectId: entry.projectId, knowledgeId: entry.id });
          sendJson(res, 200, { ok: true });
          return;
        }
      }

      // ---- Notification webhooks / integrations ----
      if (pathname === '/api/webhooks' && method === 'GET') {
        sendJson(res, 200, webhooks.list());
        return;
      }
      if (pathname === '/api/webhooks' && method === 'POST') {
        const body = asObject(await readBody(req));
        const name = String(body.name ?? '').trim();
        const hookUrl = String(body.url ?? '').trim();
        if (name.length < 2) throw new HttpError(400, 'Webhook name is required');
        let parsedHook: URL;
        try { parsedHook = new URL(hookUrl); } catch { throw new HttpError(400, 'Webhook URL is not valid'); }
        if (!['http:', 'https:'].includes(parsedHook.protocol) || parsedHook.username || parsedHook.password) throw new HttpError(400, 'Webhook URL must be http(s) without embedded credentials');
        const events = NotificationService.validEvents(body.events);
        const secret = String(body.secret ?? '').trim();
        const created = webhooks.create({ name: name.slice(0, 100), url: hookUrl, events, enabled: body.enabled !== false, secretEncrypted: secret ? platform.secretBox.encrypt(secret) : null, secretHint: secret ? `••••${secret.slice(-4)}` : '' });
        audit.add(actor, 'webhook.created', 'webhook', created.id, { name, url: hookUrl, events });
        bus.emit('integration.updated', { webhookId: created.id });
        sendJson(res, 201, created);
        return;
      }
      const whMatch = pathname.match(/^\/api\/webhooks\/([^/]+)(?:\/(test))?$/);
      if (whMatch) {
        const row = webhooks.resolve(decodeURIComponent(whMatch[1]));
        if (!row) throw new HttpError(404, 'Webhook not found');
        if (whMatch[2] === 'test' && method === 'POST') {
          const result = await notifications.send(row.id, 'webhook.test', { message: 'DRIFT webhook test event', triggeredBy: actor });
          audit.add(actor, 'webhook.tested', 'webhook', row.id, { ok: result.ok, status: result.status });
          sendJson(res, 200, { ...result, webhook: webhooks.toPublic(webhooks.getRow(row.id)!) });
          return;
        }
        if (method === 'PATCH') {
          const body = asObject(await readBody(req));
          const patch: Parameters<typeof webhooks.update>[1] = {};
          if (body.name !== undefined) patch.name = String(body.name).trim().slice(0, 100);
          if (body.url !== undefined) {
            let parsedHook: URL;
            try { parsedHook = new URL(String(body.url)); } catch { throw new HttpError(400, 'Webhook URL is not valid'); }
            if (!['http:', 'https:'].includes(parsedHook.protocol) || parsedHook.username || parsedHook.password) throw new HttpError(400, 'Webhook URL must be http(s) without embedded credentials');
            patch.url = String(body.url);
          }
          if (body.events !== undefined) patch.events = NotificationService.validEvents(body.events);
          if (body.enabled !== undefined) patch.enabled = Boolean(body.enabled);
          if (body.clearSecret) { patch.secretEncrypted = null; patch.secretHint = ''; }
          else if (typeof body.secret === 'string' && body.secret.trim()) { patch.secretEncrypted = platform.secretBox.encrypt(body.secret.trim()); patch.secretHint = `••••${body.secret.trim().slice(-4)}`; }
          const updated = webhooks.update(row.id, patch);
          audit.add(actor, 'webhook.updated', 'webhook', row.id, { fields: Object.keys(body).filter((k) => k !== 'secret') });
          bus.emit('integration.updated', { webhookId: row.id });
          sendJson(res, 200, updated);
          return;
        }
        if (method === 'DELETE') {
          webhooks.delete(row.id);
          audit.add(actor, 'webhook.deleted', 'webhook', row.id, { name: row.name });
          bus.emit('integration.updated', { webhookId: row.id });
          sendJson(res, 200, { ok: true });
          return;
        }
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
          ['plannerMaxCycles', 0, 500],
          ['maxParallelSpecialists', 1, 6],
          ['discoveryMaxRequests', 1, 10000],
          ['discoveryMaxDepth', 1, 4],
          ['maxSpecialistTurns', 2, 30],
          ['maxSpecialistDepth', 1, 3],
          ['taskMaxTokens', 1000, 100000000],
          ['taskMaxCostUsd', 0.01, 10000],
          ['oastTokenTtlSeconds', 60, 604800],
          ['oastMaxTokensPerTask', 1, 1000],
          ['oastMaxInteractionsPerToken', 1, 500],
          ['oastDnsPort', 0, 65535],
          ['promptTokenBudget', 4000, 160000],
          ['providerFailureThreshold', 1, 20],
          ['providerCooldownSeconds', 1, 3600],
        ];
        for (const [key, min, max] of numFields) {
          if (body[key] !== undefined) {
            const n = Number(body[key]);
            if (!Number.isFinite(n)) throw new HttpError(400, `${key} must be a number`);
            patch[key] = key === 'taskMaxCostUsd' ? Math.min(max, Math.max(min, Math.round(n * 100) / 100)) : Math.min(max, Math.max(min, Math.round(n)));
          }
        }
        for (const key of ['autoVerify', 'autoReportOnComplete', 'requireApprovalForStateChanges', 'browserEnabled', 'defaultAllowStateChanges', 'autonomousPlanning', 'plannerUseLlm', 'validatorMandatory', 'providerFallbackEnabled', 'oastEnabled', 'oastDnsEnabled', 'oastAutoTunnel']) {
          if (body[key] !== undefined) patch[key] = Boolean(body[key]);
        }
        if (body.oastPublicUrl !== undefined) {
          const raw = String(body.oastPublicUrl ?? '').trim();
          if (raw) {
            let parsed: URL;
            try { parsed = new URL(raw); } catch { throw new HttpError(400, 'oastPublicUrl must be a valid http(s) URL'); }
            if (!['http:', 'https:'].includes(parsed.protocol) || parsed.username || parsed.password) throw new HttpError(400, 'oastPublicUrl must be an http(s) URL without embedded credentials');
            patch.oastPublicUrl = raw.replace(/\/+$/, '').slice(0, 500);
          } else {
            patch.oastPublicUrl = '';
          }
        }
        if (body.oastDnsZone !== undefined) {
          const zone = normalizeDnsZone(String(body.oastDnsZone ?? ''));
          if (!isValidDnsZone(zone)) throw new HttpError(400, 'oastDnsZone must be a valid DNS zone name (lowercase labels, no leading/trailing dot)');
          patch.oastDnsZone = zone;
        }
        if (body.oastDnsHost !== undefined) {
          const host = String(body.oastDnsHost ?? '').trim();
          if (!host || host.length > 253 || !/^[A-Za-z0-9.:-]+$/.test(host)) throw new HttpError(400, 'oastDnsHost must be a valid IP address or hostname without spaces/credentials');
          patch.oastDnsHost = host;
        }
        if (body.oastDnsResolveIp !== undefined) {
          const ip = String(body.oastDnsResolveIp ?? '').trim();
          if (!net.isIP(ip)) throw new HttpError(400, 'oastDnsResolveIp must be a valid IPv4 or IPv6 address');
          patch.oastDnsResolveIp = ip;
        }
        if (body.defaultAutonomy !== undefined) {
          if (!AUTONOMY_MODES.includes(body.defaultAutonomy as never)) throw new HttpError(400, `defaultAutonomy must be one of: ${AUTONOMY_MODES.join(', ')}`);
          patch.defaultAutonomy = body.defaultAutonomy;
        }
        if (body.orchestrationMode !== undefined) {
          const mode = String(body.orchestrationMode ?? '').trim().toLowerCase();
          if (!['full', 'lean'].includes(mode)) throw new HttpError(400, 'orchestrationMode must be full or lean');
          patch.orchestrationMode = mode as 'full' | 'lean';
        }
        if (body.defaultProfile !== undefined) {
          if (!TASK_PROFILES.includes(body.defaultProfile as TaskProfile)) throw new HttpError(400, 'Invalid default profile');
          patch.defaultProfile = body.defaultProfile;
        }
        if (body.limits && typeof body.limits === 'object') {
          const rawLimits = body.limits as Record<string, unknown>;
          const currentLimits = current.limits;
          const bounds: Record<keyof typeof currentLimits, [number, number]> = {
            maxRequestsPerTask: [10, 100000], maxRequestsPerHost: [5, 50000], maxConcurrentPerHost: [1, 64], requestsPerSecond: [1, 500], burstRequests: [1, 500],
            maxResponseBytes: [1024, 64 * 1024 * 1024], maxDecompressedBytes: [1024, 128 * 1024 * 1024], maxToolCalls: [10, 100000], maxExternalToolRuns: [0, 500],
            externalToolTimeoutSeconds: [5, 900],
          };
          const nextLimits = { ...currentLimits };
          for (const [key, [min, max]] of Object.entries(bounds) as Array<[keyof typeof currentLimits, [number, number]]>) {
            if (rawLimits[key] !== undefined) {
              const n = Number(rawLimits[key]);
              if (!Number.isFinite(n)) throw new HttpError(400, `limits.${key} must be a number`);
              nextLimits[key] = Math.min(max, Math.max(min, Math.round(n)));
            }
          }
          patch.limits = nextLimits;
        }
        if (body.agentRoles && typeof body.agentRoles === 'object') {
          const roles: Record<string, { providerId: string; model: string; thinking?: ThinkingLevel }> = {};
          for (const role of AGENT_ROLES) {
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
      if (pathname === '/api/providers/health' && method === 'GET') {
        sendJson(res, 200, providers.healthSummary());
        return;
      }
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
      m = pathname.match(/^\/api\/providers\/([^/]+)\/(test|refresh-models|default|models|probe|health|reset-circuit)$/);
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
          audit.add(actor, 'provider.default_set', 'provider', id);
          sendJson(res, 200, providers.setDefault(id));
          return;
        }
        if (action === 'probe') {
          if (method !== 'POST') throw new HttpError(405, 'Method not allowed');
          const body = asObject(await readBody(req));
          const result = await providers.probe(id, { model: body.model ? String(body.model) : undefined, thinking: body.thinking ? String(body.thinking) : undefined });
          sendJson(res, 200, result);
          return;
        }
        if (action === 'models' && method === 'GET') {
          sendJson(res, 200, providers.getPublic(id).models);
          return;
        }
        if (action === 'health' && method === 'GET') {
          sendJson(res, 200, providers.getProviderHealth(id));
          return;
        }
        if (action === 'reset-circuit' && method === 'POST') {
          const health = providers.resetProviderCircuit(id);
          audit.add(actor, 'provider.circuit_reset', 'provider', id, {});
          sendJson(res, 200, health);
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
          allowStateChanges: body.allowStateChanges !== undefined ? Boolean(body.allowStateChanges) : body.allow_destructive !== undefined ? Boolean(body.allow_destructive) : settings.get().defaultAllowStateChanges,
          providerId: body.providerId ? String(body.providerId) : body.provider_id ? String(body.provider_id) : undefined,
          model: body.model ? String(body.model) : undefined,
          verifierProviderId: body.verifierProviderId ? String(body.verifierProviderId) : undefined,
          verifierModel: body.verifierModel ? String(body.verifierModel) : undefined,
          thinking: body.thinking as ThinkingLevel | undefined,
          maxTurns: body.maxTurns !== undefined ? Number(body.maxTurns) : body.max_turns !== undefined ? Number(body.max_turns) : undefined,
          timeoutSeconds: body.timeoutSeconds !== undefined ? Number(body.timeoutSeconds) : body.timeout_seconds !== undefined ? Number(body.timeout_seconds) : undefined,
          start: Boolean(body.start),
          autonomy: body.autonomy !== undefined ? String(body.autonomy) as CreateTaskInput['autonomy'] : undefined,
          policyId: body.policyId ? String(body.policyId) : body.policy_id ? String(body.policy_id) : undefined,
          conversationId: body.conversationId ? String(body.conversationId) : body.conversation_id ? String(body.conversation_id) : undefined,
        };
        if (input.autonomy !== undefined && !AUTONOMY_MODES.includes(input.autonomy as never)) throw new HttpError(400, `autonomy must be one of: ${AUTONOMY_MODES.join(', ')}`);
        if (input.policyId) { const pol = policies.resolve(input.policyId); if (!pol) throw new HttpError(400, `Policy ${input.policyId} not found`); input.policyId = pol.id; }
        if (input.thinking && !(THINKING_LEVELS as readonly string[]).includes(input.thinking)) throw new HttpError(400, `Invalid thinking level: ${input.thinking}`);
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
          sendJson(res, 200, { ...detail, checkpoints: tasks.listCheckpoints(task.id, 50), artifacts: tasks.listArtifacts(task.id), trafficCount: traffic.count(task.id), plan: plans.list(task.id), planCounts: plans.counts(task.id), runs: runs.list(task.id, 100), coverage: coverage.summary(task.id), coverageEntries: coverage.list(task.id, { limit: 500 }), coverageParameters: coverage.listParameters(task.id, { limit: 1000 }), lifecycleState: planner.lifecycleState(task), identities: identities.list(task.id), oast: oast.summary(task.id), oastDnsTokens: oast.listDnsTokens(task.id), oastDnsQueries: oast.listDnsQueries(task.id, undefined, { limit: 100 }), reachability: reachability.get(task.id), toolExecutions: toolExecutions.list(task.id, 50), resource: governor.stats(task.id), candidates: lifecycle.candidateQueue({ taskId: task.id, limit: 500 }), chains: chains.list({ taskId: task.id, limit: 100 }), impacts: impact.list({ taskId: task.id, limit: 200 }), exploration: exploration.graph(task.id), promptVersions: prompts.list({ taskId: task.id, limit: 30 }).map((p) => ({ id: p.id, agentRole: p.agentRole, version: p.version, hash: p.hash, runId: p.runId, createdAt: p.createdAt })), plannerCycles: plannerCycles.list(task.id, 50), playbookLoads: playbookLoads.summary(task.id) });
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
      const planMatch = pathname.match(/^\/api\/tasks\/([^/]+)\/plan(?:\/([^/]+))?$/);
      if (planMatch) {
        const task = orchestrator.resolveTask(decodeURIComponent(planMatch[1]));
        const itemId = planMatch[2] ? decodeURIComponent(planMatch[2]) : '';
        if (!itemId && method === 'GET') {
          sendJson(res, 200, { items: plans.list(task.id), counts: plans.counts(task.id) });
          return;
        }
        if (!itemId && method === 'POST') {
          const body = asObject(await readBody(req));
          const title = String(body.title ?? '').trim();
          if (title.length < 3) throw new HttpError(400, 'Plan item title must be at least 3 characters');
          const item = plans.add(task.id, { title, phase: body.phase ? String(body.phase) : 'testing', priority: body.priority !== undefined ? Number(body.priority) : 2, notes: body.notes ? String(body.notes) : '' });
          const ev = tasks.addEvent(task.id, { type: 'plan_updated', level: 'info', source: actor, message: `Plan item added: ${item.title}`, data: { planItemId: item.id, action: 'add' } });
          bus.emit('task.event', { taskId: task.id, event: ev });
          bus.emit('plan.updated', { taskId: task.id });
          sendJson(res, 201, { item, counts: plans.counts(task.id) });
          return;
        }
        if (itemId && method === 'PATCH') {
          const body = asObject(await readBody(req));
          let item;
          try {
            item = plans.update(task.id, itemId, { title: body.title !== undefined ? String(body.title) : undefined, phase: body.phase !== undefined ? String(body.phase) : undefined, status: body.status !== undefined ? String(body.status) : undefined, priority: body.priority !== undefined ? Number(body.priority) : undefined, notes: body.notes !== undefined ? String(body.notes) : undefined });
          } catch (err) { throw new HttpError(400, (err as Error).message); }
          if (!item) throw new HttpError(404, 'Plan item not found');
          const ev = tasks.addEvent(task.id, { type: 'plan_updated', level: 'info', source: actor, message: `Plan item ${item.id} → ${item.status}: ${item.title}`, data: { planItemId: item.id, action: 'update', status: item.status } });
          bus.emit('task.event', { taskId: task.id, event: ev });
          bus.emit('plan.updated', { taskId: task.id });
          sendJson(res, 200, { item, counts: plans.counts(task.id) });
          return;
        }
        if (itemId && method === 'DELETE') {
          if (!plans.delete(task.id, itemId)) throw new HttpError(404, 'Plan item not found');
          bus.emit('plan.updated', { taskId: task.id });
          sendJson(res, 200, { ok: true, counts: plans.counts(task.id) });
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
          rows.map((t) => ({ id: t.id, taskId: t.taskId, role: t.role, agentName: t.agentName, sessionId: t.sessionId, runId: t.runId, toolName: t.toolName, method: t.method, url: t.url, status: t.status, durationMs: t.durationMs, error: t.error, ts: t.ts, hasRequestBody: Boolean(t.requestBody), hasResponseBody: Boolean(t.responseBody), responseTruncated: t.responseTruncated })),
        );
        return;
      }
      m = pathname.match(/^\/api\/tasks\/([^/]+)\/artifacts$/);
      if (m && method === 'GET') {
        const task = orchestrator.resolveTask(decodeURIComponent(m[1]));
        sendJson(res, 200, tasks.listArtifacts(task.id));
        return;
      }
      m = pathname.match(/^\/api\/tasks\/([^/]+)\/(start|pause|resume|stop|cancel|restart|report|steer)$/);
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
        if (action === 'steer') {
          const message = String(body.message ?? body.content ?? body.text ?? '').trim();
          if (message.length < 2) throw new HttpError(400, 'message is required');
          const steered = await orchestrator.steerTask(id, message.slice(0, 4000), actor);
          sendJson(res, 200, steered);
          return;
        }
      }

      // ---- Traffic detail ----
      // ---- v3: runs, coverage, tool executions, evidence manifests, resources, adapters ----
      const runsMatch = pathname.match(/^\/api\/tasks\/([^/]+)\/runs$/);
      if (runsMatch && method === 'GET') {
        const task = orchestrator.resolveTask(decodeURIComponent(runsMatch[1]));
        sendJson(res, 200, runs.list(task.id, toInt(queryOne(url, 'limit'), 100)));
        return;
      }
      const reachabilityTaskMatch = pathname.match(/^\/api\/tasks\/([^/]+)\/reachability$/);
      if (reachabilityTaskMatch && method === 'GET') {
        const task = orchestrator.resolveTask(decodeURIComponent(reachabilityTaskMatch[1]));
        sendJson(res, 200, reachability.get(task.id));
        return;
      }
      const oastTaskMatch = pathname.match(/^\/api\/tasks\/([^/]+)\/oast(?:\/(.*))?$/);
      if (oastTaskMatch) {
        const task = orchestrator.resolveTask(decodeURIComponent(oastTaskMatch[1]));
        const sub = oastTaskMatch[2] ?? '';
        if (sub === '' && method === 'GET') {
          const summary = oast.summary(task.id);
          sendJson(res, 200, { summary, tokens: oast.listTokens(task.id), interactions: oast.listInteractions(task.id, undefined, { limit: 200 }), dnsTokens: oast.listDnsTokens(task.id), dnsQueries: oast.listDnsQueries(task.id, undefined, { limit: 200 }), reachability: reachability.get(task.id) });
          return;
        }
        if (sub === 'reachability' && method === 'GET') { sendJson(res, 200, reachability.get(task.id)); return; }
        if (sub === 'tokens' && method === 'GET') { sendJson(res, 200, oast.listTokens(task.id)); return; }
        if (sub === 'tokens' && method === 'POST') {
          const body = asObject(await readBody(req));
          try {
            const result = oast.allocate(task.id, {
              vulnClass: body.vuln_class ? String(body.vuln_class) : body.vulnClass ? String(body.vulnClass) : undefined,
              endpoint: body.endpoint ? String(body.endpoint) : undefined,
              method: body.method ? String(body.method) : undefined,
              parameter: body.parameter ? String(body.parameter) : undefined,
              location: body.location ? String(body.location) : undefined,
              notes: body.notes ? String(body.notes) : undefined,
              createdByRole: 'operator', createdBySession: '',
            });
            audit.add(actor, 'oast.token_allocated', 'task', task.id, { tokenId: result.token.id, vulnClass: result.token.vulnClass, endpoint: result.token.endpoint, method: result.token.method, parameter: result.token.parameter });
            sendJson(res, 200, result);
          } catch (err) { if (err instanceof OastError) throw new HttpError(err.status, err.message); throw err; }
          return;
        }
        if (sub === 'dns' && method === 'GET') {
          const summary = oast.summary(task.id);
          sendJson(res, 200, { summary, dnsResponder: summary.dnsResponder, tokens: oast.listDnsTokens(task.id), queries: oast.listDnsQueries(task.id, undefined, { limit: 200 }) });
          return;
        }
        if (sub === 'dns/tokens' && method === 'GET') { sendJson(res, 200, oast.listDnsTokens(task.id)); return; }
        if (sub === 'dns/tokens' && method === 'POST') {
          const body = asObject(await readBody(req));
          try {
            const result = await oast.allocateDns(task.id, {
              vulnClass: body.vuln_class ? String(body.vuln_class) : body.vulnClass ? String(body.vulnClass) : undefined,
              endpoint: body.endpoint ? String(body.endpoint) : undefined,
              method: body.method ? String(body.method) : undefined,
              parameter: body.parameter ? String(body.parameter) : undefined,
              location: body.location ? String(body.location) : undefined,
              notes: body.notes ? String(body.notes) : undefined,
              ttlSeconds: body.ttl_seconds !== undefined ? Number(body.ttl_seconds) : undefined,
              createdByRole: 'operator', createdBySession: '',
            });
            audit.add(actor, 'oast.dns_token_allocated', 'task', task.id, { dnsTokenId: result.token.id, fqdn: result.token.fqdn, vulnClass: result.token.vulnClass, resolveIp: result.token.resolveIp });
            sendJson(res, 200, result);
          } catch (err) { if (err instanceof OastError) throw new HttpError(err.status, err.message); throw err; }
          return;
        }
        const dnsTokenSub = sub.match(/^dns\/tokens\/([^/]+)(?:\/(interactions|poll|receipt))?$/);
        if (dnsTokenSub) {
          const ref = decodeURIComponent(dnsTokenSub[1]!);
          const action = dnsTokenSub[2] ?? '';
          if (action === '' && method === 'GET') {
            const token = oast.getDnsToken(task.id, ref, { includeRevoked: true });
            if (!token) throw new HttpError(404, 'OAST DNS token not found');
            sendJson(res, 200, token);
            return;
          }
          if (action === '' && method === 'DELETE') {
            try {
              const token = oast.revokeDnsToken(task.id, ref);
              audit.add(actor, 'oast.dns_token_revoked', 'task', task.id, { dnsTokenId: token.id, fqdn: token.fqdn });
              sendJson(res, 200, { ok: true, token });
            } catch (err) { if (err instanceof OastError) throw new HttpError(err.status, err.message); throw err; }
            return;
          }
          if (action === 'interactions' && method === 'GET') {
            const token = oast.getDnsToken(task.id, ref, { includeRevoked: true });
            if (!token) throw new HttpError(404, 'OAST DNS token not found');
            sendJson(res, 200, { token, queries: oast.listDnsQueries(task.id, token.id, { limit: toInt(queryOne(url, 'limit'), 200) }) });
            return;
          }
          if (action === 'poll' && method === 'POST') {
            const body = await readBody(req).then(asObject).catch(() => ({} as Record<string, unknown>));
            try {
              const result = await oast.waitForDnsQueries(task.id, ref, { afterQueryId: body.after_id ? String(body.after_id) : undefined, timeoutMs: body.wait_ms !== undefined ? Number(body.wait_ms) : 0 });
              sendJson(res, 200, result);
            } catch (err) { if (err instanceof OastError) throw new HttpError(err.status, err.message); throw err; }
            return;
          }
          if (action === 'receipt' && method === 'POST') {
            const body = await readBody(req).then(asObject).catch(() => ({} as Record<string, unknown>));
            try {
              const queryIds = Array.isArray(body.query_ids) ? body.query_ids.map(String) : Array.isArray(body.interaction_ids) ? body.interaction_ids.map(String) : undefined;
              const made = oast.createDnsReceipt(task.id, ref, { role: 'assessment', sessionId: null, runId: null, agentName: 'operator', queryIds });
              audit.add(actor, 'oast.dns_receipt_created', 'task', task.id, { receiptId: made.receipt.id, dnsTokenId: made.receipt.dnsTokenId, artifactId: made.artifactId, queryCount: made.receipt.queryCount });
              sendJson(res, 200, made);
            } catch (err) { if (err instanceof OastError) throw new HttpError(err.status, err.message); throw err; }
            return;
          }
        }
        const tokenSub = sub.match(/^tokens\/([^/]+)(?:\/(interactions|poll|receipt))?$/);
        if (tokenSub) {
          const ref = decodeURIComponent(tokenSub[1]!);
          const action = tokenSub[2] ?? '';
          if (action === '' && method === 'GET') {
            const token = oast.getToken(task.id, ref, { includeRevoked: true });
            if (!token) throw new HttpError(404, 'OAST token not found');
            sendJson(res, 200, token);
            return;
          }
          if (action === '' && method === 'DELETE') {
            try {
              const token = oast.revokeToken(task.id, ref);
              audit.add(actor, 'oast.token_revoked', 'task', task.id, { tokenId: token.id });
              sendJson(res, 200, { ok: true, token });
            } catch (err) { if (err instanceof OastError) throw new HttpError(err.status, err.message); throw err; }
            return;
          }
          if (action === 'interactions' && method === 'GET') {
            const token = oast.getToken(task.id, ref, { includeRevoked: true });
            if (!token) throw new HttpError(404, 'OAST token not found');
            sendJson(res, 200, { token, interactions: oast.listInteractions(task.id, token.id, { limit: toInt(queryOne(url, 'limit'), 200) }) });
            return;
          }
          if (action === 'poll' && method === 'POST') {
            const body = await readBody(req).then(asObject).catch(() => ({} as Record<string, unknown>));
            try {
              const result = await oast.waitForInteractions(task.id, ref, { afterInteractionId: body.after_id ? String(body.after_id) : undefined, timeoutMs: body.wait_ms !== undefined ? Number(body.wait_ms) : 0 });
              sendJson(res, 200, result);
            } catch (err) { if (err instanceof OastError) throw new HttpError(err.status, err.message); throw err; }
            return;
          }
          if (action === 'receipt' && method === 'POST') {
            const body = await readBody(req).then(asObject).catch(() => ({} as Record<string, unknown>));
            try {
              const interactionIds = Array.isArray(body.interaction_ids) ? body.interaction_ids.map(String) : undefined;
              const made = oast.createReceipt(task.id, ref, { role: 'assessment', sessionId: null, runId: null, agentName: 'operator', interactionIds });
              audit.add(actor, 'oast.receipt_created', 'task', task.id, { receiptId: made.receipt.id, tokenId: made.receipt.tokenId, artifactId: made.artifactId, interactionCount: made.receipt.interactionCount });
              sendJson(res, 200, made);
            } catch (err) { if (err instanceof OastError) throw new HttpError(err.status, err.message); throw err; }
            return;
          }
        }
        throw new HttpError(404, 'Not found');
      }
      const verificationQueueMatch = pathname.match(/^\/api\/tasks\/([^/]+)\/verification-queue$/);
      if (verificationQueueMatch && method === 'GET') {
        const task = orchestrator.resolveTask(decodeURIComponent(verificationQueueMatch[1]));
        const pending = findings.list({ taskId: task.id, verificationStatus: 'pending', limit: 1000 });
        const ordered = sortVerificationQueue(pending, { now: Date.now() });
        sendJson(res, 200, { taskId: task.id, total: ordered.length, items: ordered.map((x) => ({ finding: x.finding, priority: x.priority })) });
        return;
      }
      const identitiesTaskMatch = pathname.match(/^\/api\/tasks\/([^/]+)\/identities$/);
      if (identitiesTaskMatch) {
        const task = orchestrator.resolveTask(decodeURIComponent(identitiesTaskMatch[1]));
        if (method === 'GET') { sendJson(res, 200, identities.list(task.id)); return; }
        if (method === 'POST') {
          const body = asObject(await readBody(req));
          try {
            const item = identities.upsert(task.id, {
              name: String(body.name ?? '').trim(),
              kind: body.kind ? String(body.kind) : undefined,
              headers: body.headers && typeof body.headers === 'object' ? body.headers as Record<string, unknown> : undefined,
              safeHeaders: (body.safe_headers ?? body.safeHeaders) && typeof (body.safe_headers ?? body.safeHeaders) === 'object' ? (body.safe_headers ?? body.safeHeaders) as Record<string, unknown> : undefined,
              credentials: body.credentials && typeof body.credentials === 'object' ? body.credentials as Record<string, unknown> : undefined,
              authState: body.auth_state ? String(body.auth_state) : body.authState ? String(body.authState) : undefined,
              role: body.auth_role ? String(body.auth_role) : body.role_name ? String(body.role_name) : undefined,
              tenant: body.tenant ? String(body.tenant) : undefined,
              objectScope: body.object_scope ? String(body.object_scope) : body.objectScope ? String(body.objectScope) : undefined,
              notes: body.notes ? String(body.notes) : undefined,
              refresh: body.refresh && typeof body.refresh === 'object' ? body.refresh as { url: string; method?: string; headers?: Record<string, string>; body?: string; responseMap?: { header: string; path: string; prefix?: string } } : undefined,
            });
            audit.add(actor, 'identity.upserted', 'task', task.id, { identityId: item.id, name: item.name, kind: item.kind, authState: item.authState, secretKeys: item.secretHint, refreshConfigured: item.refreshConfigured });
            bus.emit('task.updated', { task: tasks.get(task.id) });
            sendJson(res, 200, item);
          } catch (err) { throw new HttpError(400, (err as Error).message); }
          return;
        }
      }
      const identityMatch = pathname.match(/^\/api\/identities\/([^/]+)$/);
      if (identityMatch) {
        const id = decodeURIComponent(identityMatch[1]);
        const item = identities.get(id);
        if (!item) throw new HttpError(404, 'Identity not found');
        if (method === 'GET') { sendJson(res, 200, item); return; }
        if (method === 'DELETE') {
          identities.revoke(item.taskId, item.id);
          audit.add(actor, 'identity.revoked', 'identity', item.id, { taskId: item.taskId, name: item.name });
          sendJson(res, 200, { ok: true, identity: identities.get(item.id) });
          return;
        }
      }
      const identityRefreshMatch = pathname.match(/^\/api\/identities\/([^/]+)\/refresh$/);
      if (identityRefreshMatch && method === 'POST') {
        const id = decodeURIComponent(identityRefreshMatch[1]);
        const item = identities.get(id);
        if (!item) throw new HttpError(404, 'Identity not found');
        const task = tasks.get(item.taskId);
        if (!task) throw new HttpError(404, 'Task not found');
        const target = identities.refreshTarget(task.id, item.id);
        if (!target) throw new HttpError(400, 'Identity has no refresh configuration');
        const allowed = await gateway.scopeForTask(task).checkUrl(target.url);
        if (!allowed.allowed) throw new HttpError(400, `Identity refresh URL is outside task scope: ${allowed.reason}`);
        try {
          const refreshed = await identities.refresh(task.id, item.id);
          audit.add(actor, 'identity.refreshed', 'identity', item.id, { taskId: task.id, name: refreshed.name, refreshStatus: refreshed.refreshStatus });
          sendJson(res, 200, refreshed);
        } catch (err) { throw new HttpError(400, (err as Error).message); }
        return;
      }
      const coverageParamsMatch = pathname.match(/^\/api\/tasks\/([^/]+)\/coverage\/parameters$/);
      if (coverageParamsMatch) {
        const task = orchestrator.resolveTask(decodeURIComponent(coverageParamsMatch[1]));
        if (method === 'GET') {
          const parameters = coverage.listParameters(task.id, { endpoint: queryOne(url, 'endpoint') || undefined, method: queryOne(url, 'method') || undefined, parameter: queryOne(url, 'parameter') || undefined, location: queryOne(url, 'location') || undefined, source: queryOne(url, 'source') || undefined, limit: toInt(queryOne(url, 'limit'), 2000) });
          sendJson(res, 200, { parameters, summary: coverage.summary(task.id) });
          return;
        }
        if (method === 'POST') {
          const body = asObject(await readBody(req));
          const endpoint = String(body.endpoint ?? '').trim();
          if (!endpoint) throw new HttpError(400, 'endpoint is required');
          const rawParams = Array.isArray(body.parameters) ? body.parameters : [];
          if (!rawParams.length) throw new HttpError(400, 'parameters array is required');
          const result = coverage.ingestParameters(task.id, { endpoint, method: body.method ? String(body.method).toUpperCase() : 'GET', source: String(body.source ?? 'operator'), parameters: rawParams.map((x: any) => typeof x === 'string' ? { name: x } : { name: String(x?.name ?? ''), location: x?.location !== undefined ? String(x.location) : undefined, required: Boolean(x?.required), notes: x?.notes ? String(x.notes) : '', metadata: x?.metadata && typeof x.metadata === 'object' ? x.metadata : undefined }) });
          audit.add(actor, 'coverage.parameters_ingested', 'task', task.id, { endpoint, method: body.method ?? 'GET', registered: result.registered, total: result.total, source: body.source ?? 'operator' });
          sendJson(res, 200, { ...result, entries: result.parameters, summary: coverage.summary(task.id) });
          return;
        }
      }
      const coverageMatch = pathname.match(/^\/api\/tasks\/([^/]+)\/coverage$/);
      if (coverageMatch) {
        const task = orchestrator.resolveTask(decodeURIComponent(coverageMatch[1]));
        if (method === 'GET') { sendJson(res, 200, { summary: coverage.summary(task.id), entries: coverage.list(task.id, { limit: toInt(queryOne(url, 'limit'), 500), parameter: queryOne(url, 'parameter') || undefined, location: queryOne(url, 'location') || undefined, authState: queryOne(url, 'auth_state') || undefined }), parameters: coverage.listParameters(task.id, { limit: 2000 }) }); return; }
        if (method === 'POST') {
          const body = asObject(await readBody(req));
          const endpoint = String(body.endpoint ?? '').trim();
          if (!endpoint) throw new HttpError(400, 'endpoint is required');
          const statuses = ['planned', 'testing', 'tested', 'negative', 'candidate', 'verified', 'falsified', 'blocked', 'skipped'];
          const status = String(body.status ?? 'tested').toLowerCase();
          if (!statuses.includes(status)) throw new HttpError(400, `status must be one of ${statuses.join(', ')}`);
          const evidenceIds = Array.isArray(body.evidenceTrafficIds) ? body.evidenceTrafficIds.map(String) : Array.isArray(body.evidence_traffic_ids) ? body.evidence_traffic_ids.map(String) : [];
          for (const tid of evidenceIds) { const t = traffic.get(tid); if (!t || t.taskId !== task.id) throw new HttpError(400, `traffic ${tid} does not belong to task`); }
          const artifactIds = Array.isArray(body.evidenceArtifactIds) ? body.evidenceArtifactIds.map(String) : Array.isArray(body.evidence_artifact_ids) ? body.evidence_artifact_ids.map(String) : [];
          for (const aid of artifactIds) { const a = tasks.getArtifactRow(aid); if (!a || a.task_id !== task.id) throw new HttpError(400, `artifact ${aid} does not belong to task`); }
          let entry;
          try {
            entry = coverage.upsert({
              taskId: task.id, endpoint, method: body.method ? String(body.method).toUpperCase() : 'GET', vulnClass: String(body.vulnClass ?? body.vuln_class ?? 'general'), identity: String(body.identity ?? actor), identityFp: String(body.identityFp ?? body.identity_fp ?? ''), status: status as Parameters<typeof coverage.upsert>[0]['status'], result: String(body.result ?? 'operator-recorded'), notes: String(body.notes ?? '').slice(0, 1000), waiverReason: String(body.waiverReason ?? body.waiver_reason ?? body.waiver ?? '').slice(0, 1000), source: String(body.source ?? 'operator'), evidenceTrafficIds: evidenceIds, evidenceArtifactIds: artifactIds,
              asset: String(body.asset ?? ''), parameter: String(body.parameter ?? '').trim(), location: String(body.location ?? body.parameterLocation ?? ''), authState: String(body.authState ?? body.auth_state ?? 'anonymous'), role: String(body.roleName ?? body.role_name ?? body.authRole ?? ''), methodology: String(body.methodology ?? ''), verificationState: String(body.verificationState ?? body.verification_state ?? 'unverified'),
            });
          } catch (err) { throw new HttpError(400, (err as Error).message); }
          audit.add(actor, 'coverage.updated', 'task', task.id, { coverageId: entry.id, endpoint, parameter: entry.parameter, location: entry.location, vulnClass: entry.vulnClass, status });
          sendJson(res, 200, { entry, summary: coverage.summary(task.id) });
          return;
        }
      }
      const toolExecMatch = pathname.match(/^\/api\/tasks\/([^/]+)\/tool-executions$/);
      if (toolExecMatch && method === 'GET') {
        const task = orchestrator.resolveTask(decodeURIComponent(toolExecMatch[1]));
        sendJson(res, 200, toolExecutions.list(task.id, toInt(queryOne(url, 'limit'), 50)));
        return;
      }
      const manifestListMatch = pathname.match(/^\/api\/tasks\/([^/]+)\/evidence-manifests$/);
      if (manifestListMatch) {
        const task = orchestrator.resolveTask(decodeURIComponent(manifestListMatch[1]));
        if (method === 'GET') { sendJson(res, 200, evidence.list(task.id)); return; }
        if (method === 'POST') {
          const manifest = evidence.createManifest(task.id, actor);
          sendJson(res, 201, manifest);
          return;
        }
      }
      const manifestCreateMatch = pathname.match(/^\/api\/tasks\/([^/]+)\/evidence-manifest$/);
      if (manifestCreateMatch && method === 'POST') {
        const task = orchestrator.resolveTask(decodeURIComponent(manifestCreateMatch[1]));
        sendJson(res, 201, evidence.createManifest(task.id, actor));
        return;
      }
      const manifestMatch = pathname.match(/^\/api\/evidence-manifests\/([^/]+)(?:\/(verify))?$/);
      if (manifestMatch) {
        const id = decodeURIComponent(manifestMatch[1]);
        if (manifestMatch[2] === 'verify' && method === 'GET') {
          const verifyRes = evidence.verify(id, { live: queryOne(url, 'live') === '1' });
          if (!verifyRes) throw new HttpError(404, 'Evidence manifest not found');
          sendJson(res, 200, verifyRes);
          return;
        }
        if (method === 'GET') {
          const m = evidence.get(id);
          if (!m) throw new HttpError(404, 'Evidence manifest not found');
          sendJson(res, 200, m);
          return;
        }
      }
      if (pathname === '/api/resources' && method === 'GET') {
        sendJson(res, 200, governor.stats());
        return;
      }
      if (pathname === '/api/adapters' && method === 'GET') {
        sendJson(res, 200, await adapters.list(queryOne(url, 'probe') === '1'));
        return;
      }
      const adapterRunMatch = pathname.match(/^\/api\/tasks\/([^/]+)\/adapters\/run$/);
      if (pathname === '/api/adapters/run' || (adapterRunMatch && method === 'POST')) {
        if (method !== 'POST') throw new HttpError(405, 'Method not allowed');
        const body = asObject(await readBody(req));
        const task = adapterRunMatch ? orchestrator.resolveTask(decodeURIComponent(adapterRunMatch[1])) : orchestrator.resolveTask(String(body.taskId ?? body.task_id ?? ''));
        const tool = String(body.tool ?? '').trim();
        if (!tool) throw new HttpError(400, 'tool is required');
        const args = body.args && typeof body.args === 'object' ? body.args as Record<string, unknown> : {};
        const controller = new AbortController();
        res.on('close', () => { if (!res.writableEnded) controller.abort(); });
        const result = await adapters.run(task, { role: 'assessment', session: { id: 'operator', role: 'assessment', name: 'operator', runId: null, findingId: null } }, { action: 'run', tool, args }, controller.signal);
        audit.add(actor, 'adapter.operator_run', 'task', task.id, { tool, ok: result.ok });
        sendJson(res, 200, { ok: result.ok, text: result.text, data: result.data ?? null, error: result.error ?? null });
        return;
      }
      const operatorToolMatch = pathname.match(/^\/api\/tasks\/([^/]+)\/tool$/);
      if (operatorToolMatch && method === 'POST') {
        const task = orchestrator.resolveTask(decodeURIComponent(operatorToolMatch[1]));
        const body = asObject(await readBody(req));
        const toolName = String(body.tool ?? body.toolName ?? '').trim();
        if (!toolName) throw new HttpError(400, 'tool is required');
        const args = body.args && typeof body.args === 'object' ? body.args as Record<string, unknown> : {};
        const controller = new AbortController();
        res.on('close', () => { if (!res.writableEnded) controller.abort(); });
        const result = await gateway.executeOperatorTool({ taskId: task.id, toolName, args, signal: controller.signal });
        audit.add(actor, 'tool.operator_run', 'task', task.id, { tool: toolName, ok: result.ok });
        sendJson(res, 200, result);
        return;
      }
      const testsMatch = pathname.match(/^\/api\/tasks\/([^/]+)\/tests$/);
      if (testsMatch && method === 'POST') {
        const task = orchestrator.resolveTask(decodeURIComponent(testsMatch[1]));
        const body = asObject(await readBody(req));
        const actionName = String(body.action ?? '').trim();
        if (!actionName) throw new HttpError(400, 'action is required');
        const args = { ...body, action: actionName };
        const controller = new AbortController();
        res.on('close', () => { if (!res.writableEnded) controller.abort(); });
        const result = await gateway.executeOperatorTool({ taskId: task.id, toolName: 'drift_test', args, signal: controller.signal });
        audit.add(actor, 'test.operator_run', 'task', task.id, { action: actionName, ok: result.ok });
        sendJson(res, 200, result);
        return;
      }
      // ---- v4: prompts, exploration graph, collaboration, chains, impact, policies, chat ----
      if (pathname === '/api/prompts' && method === 'GET') {
        sendJson(res, 200, {
          core: { version: CORE_PROMPT_VERSION },
          roles: rolePromptMeta(),
          definitions: Object.values(AGENT_PROMPT_ROLES).map((r) => ({ id: r.id, title: r.title, baseRole: r.baseRole, version: r.version, identity: r.identity, responsibilities: r.responsibilities, permissions: r.permissions, inputs: r.inputs, failureConditions: r.failureConditions, methodology: r.methodology, knowledge: r.knowledge, tools: r.tools, workflow: r.workflow, evidence: r.evidence, output: r.output, quality: r.quality, completion: r.completion, defaultSkills: r.defaultSkills })),
          usage: prompts.stats(),
          note: 'Dynamic prompts compose global core + specialized role + target/phase/coverage/findings/policy/playbook/model context. Every rendered prompt is versioned/hashed and persisted per run.',
        });
        return;
      }
      if (pathname === '/api/prompts/outcomes' && method === 'GET') {
        const taskRef = queryOne(url, 'task_id');
        const task = taskRef ? orchestrator.resolveTask(taskRef) : undefined;
        sendJson(res, 200, promptEval.outcomeTable({ taskId: task?.id, agentRole: queryOne(url, 'agent_role'), version: queryOne(url, 'version'), limit: toInt(queryOne(url, 'limit'), 500) }));
        return;
      }
      if (pathname === '/api/prompts/evaluation' && method === 'GET') {
        const taskRef = queryOne(url, 'task_id');
        const task = taskRef ? orchestrator.resolveTask(taskRef) : undefined;
        sendJson(res, 200, promptEval.summary({ taskId: task?.id, agentRole: queryOne(url, 'agent_role'), limit: toInt(queryOne(url, 'limit'), 200) }));
        return;
      }
      if (pathname === '/api/prompts/ab' && method === 'GET') {
        const role = queryOne(url, 'agent_role') ?? 'lead';
        const a = queryOne(url, 'version_a') ?? '';
        const b = queryOne(url, 'version_b') ?? '';
        if (!a || !b) throw new HttpError(400, 'version_a and version_b are required');
        sendJson(res, 200, promptEval.ab(role, a, b));
        return;
      }
      if (pathname === '/api/prompts/history' && method === 'GET') {
        const taskRef = queryOne(url, 'task_id');
        const task = taskRef ? orchestrator.resolveTask(taskRef) : undefined;
        sendJson(res, 200, prompts.list({ taskId: task?.id, agentRole: queryOne(url, 'agent_role'), limit: toInt(queryOne(url, 'limit'), 100) }).map((p) => ({ id: p.id, taskId: p.taskId, runId: p.runId, agentRole: p.agentRole, version: p.version, hash: p.hash, createdAt: p.createdAt, approxChars: p.systemPrompt.length })));
        return;
      }
      const promptMatch = pathname.match(/^\/api\/prompts\/([^/]+)$/);
      if (promptMatch && method === 'GET') {
        const pr = prompts.resolve(decodeURIComponent(promptMatch[1]));
        if (!pr) throw new HttpError(404, 'Prompt version not found');
        const role = getAgentPromptRole(pr.agentRole);
        sendJson(res, 200, { ...pr, role: role ? { id: role.id, title: role.title, version: role.version } : null });
        return;
      }
      m = pathname.match(/^\/api\/tasks\/([^/]+)\/prompts$/);
      if (m && method === 'GET') {
        const task = orchestrator.resolveTask(decodeURIComponent(m[1]));
        sendJson(res, 200, prompts.list({ taskId: task.id, limit: toInt(queryOne(url, 'limit'), 100) }).map((p) => ({ id: p.id, runId: p.runId, agentRole: p.agentRole, version: p.version, hash: p.hash, createdAt: p.createdAt, approxChars: p.systemPrompt.length })));
        return;
      }
      if (pathname === '/api/playbooks' && method === 'GET') {
        const roleId = queryOne(url, 'agent_role') ?? 'lead';
        const query = queryOne(url, 'q') ?? queryOne(url, 'query') ?? '';
        const budget = toInt(queryOne(url, 'token_budget'), Number(settings.get().promptTokenBudget ?? 12000));
        const retrieval = retrievePlaybooks({ roleId, query, keywords: query ? [query] : [], tokenBudget: budget, maxSkills: toInt(queryOne(url, 'max_skills'), 5) });
        sendJson(res, 200, { total: listSkills().length, playbooks: listSkills().map((sk) => ({ name: sk.name, title: sk.title, description: sk.description, tags: sk.tags, roles: sk.roles, bytes: sk.bytes })), retrieval: { selected: retrieval.selected.map((x) => ({ name: x.name, title: x.title, hash: x.hash, score: x.score, reasons: x.reasons, approxTokens: x.approxTokens, truncated: x.truncated })), omitted: retrieval.omitted, approxTokens: retrieval.approxTokens, tokenBudget: retrieval.tokenBudget } });
        return;
      }
      if (pathname === '/api/playbook-loads' && method === 'GET') {
        const taskRef = queryOne(url, 'task_id');
        const task = taskRef ? orchestrator.resolveTask(taskRef) : undefined;
        sendJson(res, 200, { loads: playbookLoads.list({ taskId: task?.id, role: queryOne(url, 'role'), skillName: queryOne(url, 'skill'), limit: toInt(queryOne(url, 'limit'), 100) }), summary: task ? playbookLoads.summary(task.id) : [] });
        return;
      }
      if (pathname === '/api/planner-cycles' && method === 'GET') {
        const taskRef = queryOne(url, 'task_id');
        const task = taskRef ? orchestrator.resolveTask(taskRef) : undefined;
        sendJson(res, 200, task ? plannerCycles.list(task.id, toInt(queryOne(url, 'limit'), 50)) : []);
        return;
      }
      if (pathname === '/api/false-positive-intelligence' && method === 'GET') {
        sendJson(res, 200, falsePositive.summary());
        return;
      }
      if (pathname === '/api/roles/telemetry' && method === 'GET') {
        const taskRef = queryOne(url, 'task_id');
        const task = taskRef ? orchestrator.resolveTask(taskRef) : undefined;
        if (taskRef && !task) throw new HttpError(404, 'Task not found');
        const roles = runs.roleTelemetry({ taskId: task?.id });
        const totals = roles.reduce((acc, r) => ({ runs: acc.runs + r.runs, turns: acc.turns + r.turns, tokensIn: acc.tokensIn + r.tokensIn, tokensOut: acc.tokensOut + r.tokensOut, totalTokens: acc.totalTokens + r.totalTokens, costUsd: Number((acc.costUsd + r.costUsd).toFixed(6)) }), { runs: 0, turns: 0, tokensIn: 0, tokensOut: 0, totalTokens: 0, costUsd: 0 });
        sendJson(res, 200, { generatedAt: nowIso(), source: 'task_runs ledger (measured provider/Pi usage; scripted-mock benchmark runs are not live model measurements)', taskId: task?.id ?? null, roles, totals });
        return;
      }
      if (pathname === '/api/roles/audit' && method === 'GET') {
        const telemetry = runs.roleTelemetry();
        sendJson(res, 200, {
          generatedAt: nowIso(), orchestrationMode: settings.get().orchestrationMode ?? 'full',
          leanLlmRoleCap: 4, leanLlmRoleCount: leanLlmRoleCount(), leanLlmSlots: LEAN_LLM_SLOTS,
          roles: roleAuditSnapshot(telemetry as unknown as Array<Record<string, unknown>>),
        });
        return;
      }
      if (pathname === '/api/fp/discovered' && method === 'GET') {
        const status = queryOne(url, 'status') ?? '';
        const category = queryOne(url, 'category') ?? '';
        try {
          const patterns = fpMining.list({ status: status || undefined, category: category || undefined, limit: toInt(queryOne(url, 'limit'), 200) });
          sendJson(res, 200, {
            patterns, counts: fpMining.counts(), total: patterns.length,
            filters: { status: status || null, category: category || null },
            conflicts: fpMining.conflicts(),
            note: 'Discovered patterns are candidates only. Pending and dismissed patterns never influence lessonsFor() until an operator explicitly confirms them; decisions are auditable and final.',
          });
        } catch (err) {
          if (err instanceof FpPatternReviewError) throw new HttpError(err.status, err.message);
          throw err;
        }
        return;
      }
      if (pathname === '/api/fp/lessons-impact' && method === 'GET') {
        sendJson(res, 200, falsePositive.evaluateLessonImpact());
        return;
      }
      if (pathname === '/api/fp/conflicts' && method === 'GET') {
        sendJson(res, 200, { conflicts: fpMining.conflicts(), note: 'Conflicting confirmed/dismissed similar patterns require operator resolution; human confirmation remains mandatory.' });
        return;
      }
      const fpTraceMatch = pathname.match(/^\/api\/fp\/discovered\/([^/]+)\/trace$/);
      if (fpTraceMatch && method === 'GET') {
        const trace = fpMining.traceability(decodeURIComponent(fpTraceMatch[1]));
        if (!trace) throw new HttpError(404, 'Discovered false-positive pattern not found');
        sendJson(res, 200, trace);
        return;
      }
      if (pathname === '/api/fp/mine' && method === 'POST') {
        await readBody(req);
        const mined = fpMining.mine();
        audit.add(actor, 'fp.patterns_mined', 'fp_discovered_pattern', 'global', { created: mined.created, updated: mined.updated, eligibleClusters: mined.eligibleClusters, skippedCurated: mined.skippedCurated, skippedSmall: mined.skippedSmall, skippedSingleTask: mined.skippedSingleTask });
        sendJson(res, 200, { ...mined, counts: fpMining.counts() });
        return;
      }
      const fpReviewMatch = pathname.match(/^\/api\/fp\/discovered\/([^/]+)\/(confirm|dismiss)$/);
      if (fpReviewMatch && method === 'POST') {
        const body = asObject(await readBody(req));
        const id = decodeURIComponent(fpReviewMatch[1]);
        const note = String(body.note ?? body.review_note ?? '').slice(0, 1000);
        try {
          const updated = fpReviewMatch[2] === 'confirm'
            ? fpMining.confirm(id, { reviewer: actor, note })
            : fpMining.dismiss(id, { reviewer: actor, note });
          audit.add(actor, fpReviewMatch[2] === 'confirm' ? 'fp.pattern_confirmed' : 'fp.pattern_dismissed', 'fp_discovered_pattern', id, { note: note.slice(0, 200) });
          bus.emit('fp.pattern_reviewed', { id, status: updated.status, reviewedBy: updated.reviewedBy });
          sendJson(res, 200, { pattern: updated });
        } catch (err) {
          if (err instanceof FpPatternReviewError) throw new HttpError(err.status, err.message);
          throw err;
        }
        return;
      }
      const fpPatternMatch = pathname.match(/^\/api\/fp\/discovered\/([^/]+)$/);
      if (fpPatternMatch && method === 'GET') {
        const id = decodeURIComponent(fpPatternMatch[1]);
        const pattern = fpMining.get(id);
        if (!pattern) throw new HttpError(404, 'Discovered false-positive pattern not found');
        sendJson(res, 200, { pattern });
        return;
      }
      m = pathname.match(/^\/api\/tasks\/([^/]+)\/exploration(?:\/([^/]+))?$/);
      if (m) {
        const task = orchestrator.resolveTask(decodeURIComponent(m[1]));
        const nodeId = m[2] ? decodeURIComponent(m[2]) : '';
        if (method === 'GET' && !nodeId) {
          sendJson(res, 200, { ...exploration.graph(task.id), frontier: planner.frontier(task).slice(0, 20), summary: planner.graphSummary(task), targetProfile: planner.targetProfile(task) });
          return;
        }
        if (method === 'POST' && !nodeId) {
          const body = asObject(await readBody(req));
          if (String(body.action ?? '') === 'seed') {
            const created = planner.seed(task);
            audit.add(actor, 'exploration.seeded', 'task', task.id, { count: created.length });
            bus.emit('exploration.updated', { taskId: task.id });
            sendJson(res, 201, { created, graph: exploration.graph(task.id), frontier: planner.frontier(task).slice(0, 20), summary: planner.graphSummary(task) });
            return;
          }
          const title = String(body.title ?? '').trim();
          if (title.length < 4) throw new HttpError(400, 'title must be at least 4 characters');
          const node = exploration.create({ taskId: task.id, kind: String(body.kind ?? 'hypothesis'), title, description: String(body.description ?? ''), priority: body.priority !== undefined ? Number(body.priority) : 2, target: String(body.target ?? task.target), vulnClass: String(body.vulnClass ?? body.vuln_class ?? ''), specialist: String(body.specialist ?? ''), skillNames: Array.isArray(body.skillNames) ? body.skillNames.map(String) : [], expectedEvidence: String(body.expectedEvidence ?? ''), metadata: (body.metadata && typeof body.metadata === 'object' ? body.metadata : {}) as Record<string, unknown>, createdBy: actor });
          audit.add(actor, 'exploration.node_created', 'task', task.id, { nodeId: node.id, title: node.title });
          bus.emit('exploration.updated', { taskId: task.id, nodeId: node.id });
          sendJson(res, 201, node);
          return;
        }
        if (method === 'PATCH' && nodeId) {
          const body = asObject(await readBody(req));
          const updated = exploration.update(task.id, nodeId, { title: body.title !== undefined ? String(body.title) : undefined, description: body.description !== undefined ? String(body.description) : undefined, status: body.status as never, priority: body.priority !== undefined ? Number(body.priority) : undefined, specialist: body.specialist !== undefined ? String(body.specialist) : undefined, assignedTo: body.assignedTo !== undefined ? String(body.assignedTo) : undefined, metadata: body.metadata && typeof body.metadata === 'object' ? body.metadata as Record<string, unknown> : undefined });
          if (!updated) throw new HttpError(404, 'Exploration node not found');
          audit.add(actor, 'exploration.node_updated', 'task', task.id, { nodeId: updated.id, status: updated.status });
          bus.emit('exploration.updated', { taskId: task.id, nodeId: updated.id });
          sendJson(res, 200, updated);
          return;
        }
      }
      m = pathname.match(/^\/api\/tasks\/([^/]+)\/collab$/);
      if (m) {
        const task = orchestrator.resolveTask(decodeURIComponent(m[1]));
        if (method === 'GET') { sendJson(res, 200, collab.list(task.id, { limit: toInt(queryOne(url, 'limit'), 100) })); return; }
        if (method === 'POST') {
          const body = asObject(await readBody(req));
          const content = String(body.content ?? '').trim();
          if (content.length < 2) throw new HttpError(400, 'content is required');
          const msg = collab.add(task.id, { fromAgent: `operator:${actor}`, toAgent: String(body.toAgent ?? body.to_agent ?? 'all'), kind: String(body.kind ?? 'request'), content, refs: (body.refs && typeof body.refs === 'object' ? body.refs : {}) as Record<string, unknown> });
          bus.emit('collab.message', { taskId: task.id, message: msg });
          sendJson(res, 201, msg);
          return;
        }
      }
      m = pathname.match(/^\/api\/tasks\/([^/]+)\/chains(?:\/(propose))?$/);
      if (m) {
        const task = orchestrator.resolveTask(decodeURIComponent(m[1]));
        if (m[2] === 'propose' && method === 'POST') {
          const body = await readBody(req).then(asObject).catch(() => ({} as Record<string, unknown>));
          const result = chainEngine.analyze(task, { incremental: body.incremental !== false, force: body.force === true });
          audit.add(actor, 'chain.proposed', 'task', task.id, { count: result.created.length, mode: result.stats.mode, evaluatedPairs: result.stats.evaluatedPairs, totalPairs: result.stats.totalPairs });
          sendJson(res, 200, { created: result.created, chains: chains.list({ taskId: task.id, limit: 100 }), stats: result.stats, capabilities: result.capabilities });
          return;
        }
        if (method === 'GET') { sendJson(res, 200, { chains: chains.list({ taskId: task.id, limit: 200 }), graph: chainEngine.graph(task.id), stats: chainEngine.lastAnalysis(task.id) }); return; }
      }
      m = pathname.match(/^\/api\/tasks\/([^/]+)\/impacts(?:\/(propose))?$/);
      if (m) {
        const task = orchestrator.resolveTask(decodeURIComponent(m[1]));
        if (m[2] === 'propose' && method === 'POST') {
          const body = await readBody(req).then(asObject).catch(() => ({} as Record<string, unknown>));
          const result = impactEngine.analyze(task, { incremental: body.incremental !== false, force: body.force === true });
          audit.add(actor, 'impact.proposed', 'task', task.id, { count: result.created.length, mode: result.stats.mode, evaluatedFindings: result.stats.evaluatedFindings });
          sendJson(res, 200, { created: result.created, assessments: impact.list({ taskId: task.id, limit: 200 }), stats: result.stats, capabilities: result.capabilities });
          return;
        }
        if (method === 'GET') { sendJson(res, 200, impact.list({ taskId: task.id, limit: toInt(queryOne(url, 'limit'), 200) })); return; }
      }
      const capabilityTaskMatch = pathname.match(/^\/api\/tasks\/([^/]+)\/capabilities$/);
      if (capabilityTaskMatch && method === 'GET') {
        const task = orchestrator.resolveTask(decodeURIComponent(capabilityTaskMatch[1]));
        const promoted = findings.list({ taskId: task.id, lifecycle: 'promoted', limit: 200 }).map((f) => findings.get(f.id) ?? f);
        sendJson(res, 200, {
          taskId: task.id,
          capabilities: capabilitySummary(promoted),
          chains: { lastAnalysis: chainEngine.lastAnalysis(task.id), total: chains.list({ taskId: task.id, limit: 500 }).length },
          impacts: { lastAnalysis: impactEngine.lastAnalysis(task.id), total: impact.list({ taskId: task.id, limit: 1000 }).length },
          cacheEntries: analysisCache.list(task.id),
        });
        return;
      }
      m = pathname.match(/^\/api\/chains\/([^/]+)$/);
      if (m && method === 'GET') {
        const chain = chains.resolve('', decodeURIComponent(m[1]));
        if (!chain) throw new HttpError(404, 'Chain not found');
        sendJson(res, 200, { chain, components: chains.componentsDetailed(chain.id).map((c) => ({ ...c, finding: findings.get(c.findingId) })) });
        return;
      }
      m = pathname.match(/^\/api\/impact-assessments\/([^/]+)\/apply-upgrade$/);
      if (m && method === 'POST') {
        const item = impact.get(decodeURIComponent(m[1])) ?? impact.resolve('', decodeURIComponent(m[1]));
        if (!item) throw new HttpError(404, 'Impact assessment not found');
        const task = tasks.get(item.taskId);
        if (!task) throw new HttpError(404, 'Task not found');
        const before = findings.get(item.findingId);
        const upgrade = impactEngine.applyDemonstratedUpgrade(task, item.findingId, item.id);
        if (!upgrade.ok || !upgrade.finding) throw new HttpError(400, upgrade.error ?? 'Severity upgrade not allowed');
        audit.add(actor, 'impact.severity_upgrade_applied', 'finding', upgrade.finding.id, { assessmentId: item.id, fromSeverity: before?.severity ?? null, toSeverity: upgrade.finding.severity });
        lifecycleEvents.add({ findingId: upgrade.finding.id, taskId: task.id, stage: 'impact_severity_upgrade', decision: 'applied', details: { assessmentId: item.id, demonstratedImpact: item.demonstratedImpact.slice(0, 1000), toSeverity: upgrade.finding.severity }, actor });
        bus.emit('finding.updated', { findingId: upgrade.finding.id, taskId: task.id, projectId: upgrade.finding.projectId, severity: upgrade.finding.severity });
        sendJson(res, 200, { finding: upgrade.finding, assessment: upgrade.assessment });
        return;
      }
      m = pathname.match(/^\/api\/impact-assessments\/([^/]+)$/);
      if (m && method === 'GET') {
        const item = impact.get(decodeURIComponent(m[1])) ?? impact.resolve('', decodeURIComponent(m[1]));
        if (!item) throw new HttpError(404, 'Impact assessment not found');
        sendJson(res, 200, { ...item, finding: findings.get(item.findingId) });
        return;
      }
      if (pathname === '/api/chains' && method === 'GET') {
        const taskRef = queryOne(url, 'task_id'); const projRef = queryOne(url, 'project_id');
        const task = taskRef ? tasks.resolve(taskRef) : undefined; const proj = projRef ? projects.resolve(projRef) : undefined;
        sendJson(res, 200, chains.list({ taskId: task?.id, projectId: proj?.id, status: queryOne(url, 'status'), limit: toInt(queryOne(url, 'limit'), 300) }));
        return;
      }
      if (pathname === '/api/impact-assessments' && method === 'GET') {
        const taskRef = queryOne(url, 'task_id'); const projRef = queryOne(url, 'project_id'); const findingRef = queryOne(url, 'finding_id');
        const task = taskRef ? tasks.resolve(taskRef) : undefined; const proj = projRef ? projects.resolve(projRef) : undefined; const finding = findingRef ? findings.resolve(findingRef) : undefined;
        sendJson(res, 200, impact.list({ taskId: task?.id, projectId: proj?.id, findingId: finding?.id, status: queryOne(url, 'status'), limit: toInt(queryOne(url, 'limit'), 300) }));
        return;
      }
      if (pathname === '/api/impacts' && method === 'GET') {
        const taskRef = queryOne(url, 'task_id'); const projRef = queryOne(url, 'project_id');
        const task = taskRef ? tasks.resolve(taskRef) : undefined; const proj = projRef ? projects.resolve(projRef) : undefined;
        sendJson(res, 200, impact.list({ taskId: task?.id, projectId: proj?.id, status: queryOne(url, 'status'), limit: toInt(queryOne(url, 'limit'), 300) }));
        return;
      }
      if (pathname === '/api/policies' && method === 'GET') {
        const projectRef = queryOne(url, 'project_id');
        const project = projectRef ? projects.resolve(projectRef) : undefined;
        sendJson(res, 200, policies.list({ projectId: project?.id, target: queryOne(url, 'target'), limit: toInt(queryOne(url, 'limit'), 100) }));
        return;
      }
      if (pathname === '/api/policies' && method === 'POST') {
        const body = asObject(await readBody(req));
        const target = String(body.target ?? '').trim();
        if (!target) throw new HttpError(400, 'target is required');
        const project = body.projectId ? projects.resolve(String(body.projectId)) : undefined;
        const mode = String(body.mode ?? (body.text ? 'manual' : 'discover')).toLowerCase();
        const policy = mode === 'discover' || mode === 'auto'
          ? await policyDiscovery.discover({ target, projectId: project?.id ?? null, lookupPlatforms: body.lookupPlatforms !== false })
          : policyDiscovery.createManual({ projectId: project?.id ?? null, target, text: String(body.text ?? body.policy ?? ''), sourceUrl: body.sourceUrl ? String(body.sourceUrl) : undefined, title: body.title ? String(body.title) : undefined });
        audit.add(actor, 'policy.created', 'policy', policy.id, { target, sourceType: policy.sourceType, status: policy.status, version: policy.version });
        bus.emit('policy.updated', { policyId: policy.id });
        sendJson(res, 201, { policy, summary: policySummaryString(policy) });
        return;
      }
      m = pathname.match(/^\/api\/policies\/([^/]+)$/);
      if (m) {
        const id = decodeURIComponent(m[1]);
        if (method === 'GET') { const p = policies.resolve(id); if (!p) throw new HttpError(404, 'Policy not found'); sendJson(res, 200, { policy: p, summary: policySummaryString(p), authorizedTargets: p.rules.includedAssets }); return; }
        if (method === 'PATCH') {
          const p = policies.resolve(id); if (!p) throw new HttpError(404, 'Policy not found');
          const body = asObject(await readBody(req));
          const status = body.status !== undefined ? String(body.status) : undefined;
          if (status && !['verified', 'partial', 'unverified'].includes(status)) throw new HttpError(400, 'status must be verified, partial or unverified');
          const updated = policies.update(p.id, { ...(status ? { status: status as PolicyRecord['status'] } : {}), ...(body.rules && typeof body.rules === 'object' ? { rules: { ...p.rules, ...(body.rules as object) } } : {}) });
          audit.add(actor, 'policy.updated', 'policy', p.id, { status: updated?.status });
          bus.emit('policy.updated', { policyId: p.id });
          sendJson(res, 200, { policy: updated, summary: policySummaryString(updated!) });
          return;
        }
        if (method === 'DELETE') { const p = policies.resolve(id); if (!p) throw new HttpError(404, 'Policy not found'); policies.delete(p.id); audit.add(actor, 'policy.deleted', 'policy', p.id); sendJson(res, 200, { ok: true }); return; }
      }
      if (pathname === '/api/conversations' && method === 'GET') { sendJson(res, 200, chat.list(toInt(queryOne(url, 'limit'), 100))); return; }
      if (pathname === '/api/conversations' && method === 'POST') {
        const body = asObject(await readBody(req));
        const conv = chat.create({ title: body.title ? String(body.title) : undefined, projectId: body.projectId ? String(body.projectId) : null });
        audit.add(actor, 'conversation.created', 'conversation', conv.id, {});
        bus.emit('conversation.updated', { conversationId: conv.id });
        sendJson(res, 201, conv);
        return;
      }
      m = pathname.match(/^\/api\/conversations\/([^/]+)(?:\/(messages|actions))?$/);
      if (m) {
        const id = decodeURIComponent(m[1]);
        if (m[2] === 'messages' || m[2] === 'actions') {
          if (method !== 'POST') throw new HttpError(405, 'Method not allowed');
          const body = asObject(await readBody(req));
          const content = String(body.content ?? body.message ?? '').trim();
          if (!content) throw new HttpError(400, 'content is required');
          const result = await chat.handleMessage(id, content, actor) as Record<string, any>;
          audit.add(actor, 'conversation.message', 'conversation', String(result.conversation?.id ?? id), { taskId: result.conversation?.taskId, intent: result.status });
          sendJson(res, 200, result);
          return;
        }
        const conv = conversations.resolve(id);
        if (!conv) throw new HttpError(404, 'Conversation not found');
        if (method === 'GET') { sendJson(res, 200, chat.detail(conv.id)); return; }
        if (method === 'PATCH') { const body = asObject(await readBody(req)); const updated = conversations.update(conv.id, { title: body.title ? String(body.title).slice(0, 200) : undefined }); sendJson(res, 200, updated); return; }
        if (method === 'DELETE') { chat.delete(conv.id); audit.add(actor, 'conversation.deleted', 'conversation', conv.id); bus.emit('conversation.updated', { conversationId: conv.id }); sendJson(res, 200, { ok: true }); return; }
      }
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
        const promoted = findings.list({ projectId: resolved?.id, lifecycle: 'promoted', limit: 1000 });
        const byVerification: Record<string, number> = {}; const bySeverity: Record<string, number> = {}; const byStatus: Record<string, number> = {};
        for (const f of promoted) { byVerification[f.verificationStatus] = (byVerification[f.verificationStatus] ?? 0) + 1; bySeverity[f.severity] = (bySeverity[f.severity] ?? 0) + 1; byStatus[f.status] = (byStatus[f.status] ?? 0) + 1; }
        sendJson(res, 200, { total: promoted.length, byVerification, bySeverity, byStatus, candidates: lifecycle.candidateQueue({ projectId: resolved?.id, limit: 1000 }).total });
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
        const includeCandidates = queryOne(url, 'include_candidates') === '1' || queryOne(url, 'view') === 'all';
        const lifecycleFilter = queryOne(url, 'lifecycle');
        const rows = findings.list({
          projectId: resolvedProject?.id,
          taskId: resolvedTask?.id,
          verificationStatus: queryOne(url, 'verification') ?? queryOne(url, 'verification_status'),
          status: queryOne(url, 'status'),
          severity: queryOne(url, 'severity'),
          category: queryOne(url, 'category'),
          retestState: queryOne(url, 'retest_state'),
          lifecycle: lifecycleFilter ?? undefined,
          promotedOnly: !includeCandidates && !lifecycleFilter,
          search: queryOne(url, 'search'),
          limit: toInt(queryOne(url, 'limit'), 300),
          offset: toInt(queryOne(url, 'offset'), 0),
        });
        sendJson(res, 200, includeCandidates ? rows.map((f) => enrichFinding(f)) : rows);
        return;
      }
      if (pathname === '/api/candidates' && method === 'GET') {
        const projectId = queryOne(url, 'project_id');
        const taskId = queryOne(url, 'task_id');
        const resolvedProject = projectId ? projects.resolve(projectId) : undefined;
        const resolvedTask = taskId ? tasks.resolve(taskId) : undefined;
        if ((projectId && !resolvedProject) || (taskId && !resolvedTask)) { sendJson(res, 200, { total: 0, byLifecycle: {}, byStage: {}, floors: { verification: 0, promotionRetest: 0, qualityGate: 0, rejected: 0 }, items: [] }); return; }
        const queue = lifecycle.candidateQueue({ projectId: resolvedProject?.id, taskId: resolvedTask?.id, limit: toInt(queryOne(url, 'limit'), 500) });
        sendJson(res, 200, { ...queue, items: queue.items.map((f) => enrichFinding(f)) });
        return;
      }
      const candidateDetail = pathname.match(/^\/api\/findings\/([^/]+)\/lifecycle$/);
      if (candidateDetail && method === 'GET') {
        const f = findings.resolve(decodeURIComponent(candidateDetail[1]));
        if (!f) throw new HttpError(404, 'Finding not found');
        sendJson(res, 200, { finding: enrichFinding(f), events: lifecycleEvents.list(f.id, 200), promotionRetests: promotionRetests.listForFinding(f.id), impacts: impact.list({ findingId: f.id, limit: 100 }), chains: chains.list({ projectId: f.projectId, limit: 200 }).filter((c) => c.componentFindingIds.includes(f.id)) });
        return;
      }
      m = pathname.match(/^\/api\/findings\/([^/]+)$/);
      if (m) {
        const id = decodeURIComponent(m[1]);
        const finding = findings.resolve(id);
        if (!finding) throw new HttpError(404, 'Finding not found');
        if (method === 'GET') {
          sendJson(res, 200, { ...enrichFinding(finding), lifecycleEvents: lifecycleEvents.list(finding.id, 100), promotionRetests: promotionRetests.listForFinding(finding.id), impacts: impact.list({ findingId: finding.id, limit: 100 }), chains: chains.list({ projectId: finding.projectId, limit: 200 }).filter((c) => c.componentFindingIds.includes(finding.id)) });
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
      const integrityMatch = pathname.match(/^\/api\/findings\/([^/]+)\/evidence-integrity$/);
      if (integrityMatch && method === 'GET') {
        const finding = findings.resolve(decodeURIComponent(integrityMatch[1]));
        if (!finding) throw new HttpError(404, 'Finding not found');
        const items = finding.evidence.map((e) => {
          let actual = '';
          let detail = '';
          let ok = false;
          try {
            if (e.kind === 'traffic' && e.trafficId) {
              const tr = traffic.get(e.trafficId);
              if (tr) { actual = sha256(formatTrafficEvidence(tr)); ok = actual === e.sha256; detail = ok ? 'Traffic record present; rendered capture matches recorded hash.' : 'Traffic content changed or hash mismatch.'; }
              else { detail = 'Referenced traffic record is missing.'; }
            } else if ((e.kind === 'screenshot' || e.kind === 'artifact') && e.artifactId) {
              const row = findings.getEvidenceRow(e.id);
              const artifact = tasks.getArtifactRow(e.artifactId);
              const file = row?.file_path || artifact?.file_path || '';
              if (artifact) {
                if (file && fs.existsSync(file)) { actual = sha256(fs.readFileSync(file)); ok = actual === e.sha256 || actual === artifact.sha256; detail = ok ? 'Artifact file present; file SHA-256 matches recorded hash.' : 'Artifact file hash mismatch.'; }
                else if (artifact.content_text !== null) { actual = sha256(artifact.content_text); ok = actual === e.sha256; detail = ok ? 'Inline artifact content matches hash.' : 'Inline artifact hash mismatch.'; }
                else detail = 'Artifact file missing from disk.';
              } else detail = 'Referenced artifact record is missing.';
            } else if (e.kind === 'note') {
              actual = sha256(e.contentText ?? ''); ok = actual === e.sha256; detail = ok ? 'Note content matches recorded hash.' : 'Note content changed or hash mismatch.';
            } else { detail = 'Unsupported evidence kind.'; }
          } catch (err) { detail = `Verification error: ${(err as Error).message}`; }
          return { id: e.id, kind: e.kind, title: e.title, ok, expectedSha256: e.sha256, actualSha256: actual, detail };
        });
        const digest = sha256(items.map((i) => `${i.id}:${i.expectedSha256}:${i.actualSha256}:${i.ok ? 'ok' : 'fail'}`).sort().join('|'));
        const ok = items.length > 0 && items.every((i) => i.ok);
        audit.add(actor, 'finding.evidence_integrity_checked', 'finding', finding.id, { ok, items: items.length });
        sendJson(res, 200, { findingId: finding.id, ok, noEvidence: items.length === 0, digest, checkedAt: nowIso(), items });
        return;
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
        const ext = payload.report.format === 'markdown' ? 'md' : payload.report.format === 'sarif' ? 'sarif' : payload.report.format;
        const ctype = payload.report.format === 'html' ? 'text/html; charset=utf-8' : payload.report.format === 'json' ? 'application/json; charset=utf-8' : payload.report.format === 'sarif' ? 'application/sarif+json; charset=utf-8' : 'text/markdown; charset=utf-8';
        const headers: Record<string, string> = { 'content-type': ctype, 'cache-control': 'no-store', 'content-disposition': `${inline ? 'inline' : 'attachment'}; filename="${payload.report.id}.${ext}"` };
        if (payload.report.format === 'html') {
          headers['content-security-policy'] = "default-src 'none'; style-src 'unsafe-inline'; img-src data:; base-uri 'none'; form-action 'none'";
          headers['x-frame-options'] = 'SAMEORIGIN';
        }
        res.writeHead(200, securityHeaders(headers));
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

type ReportFormat = 'markdown' | 'html' | 'json' | 'sarif';

function parseFormats(input: unknown): ReportFormat[] | undefined {
  if (input === undefined) return undefined;
  const raw = Array.isArray(input) ? input.map(String) : String(input).split(',').map((s) => s.trim()).filter(Boolean);
  const map: Record<string, ReportFormat> = { md: 'markdown', markdown: 'markdown', html: 'html', json: 'json', sarif: 'sarif' };
  const out: ReportFormat[] = [];
  for (const r of raw) {
    if (r === 'all') {
      out.push('markdown', 'html', 'json', 'sarif');
      continue;
    }
    const f = map[r.toLowerCase()];
    if (!f) throw new HttpError(400, `Unsupported report format "${r}". Use markdown/md, html, json, sarif, or all.`);
    out.push(f);
  }
  return [...new Set(out)];
}

export { RETEST_VERDICTS };
