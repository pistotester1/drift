import fs from 'node:fs';
import path from 'node:path';
import { chromium, type BrowserContext, type Page } from 'playwright-core';
import { newId, sha256 } from '../crypto.js';
import type { TaskRepo } from '../repositories/tasks.js';
import type { TrafficRepo } from '../repositories/traffic.js';
import type { ResourceGovernor } from '../services/governor.js';
import { BrowserEgressProxy } from './browser-proxy.js';
import type { ScopeEngine } from '../scope.js';
import type { TaskArtifact } from '../../shared/types.js';

export interface BrowserCandidate {
  path: string;
  source: string;
}

export function browserCandidates(env: NodeJS.ProcessEnv = process.env, platform: NodeJS.Platform = process.platform): string[] {
  const out: string[] = [];
  if (env.DRIFT_BROWSER_PATH) out.push(env.DRIFT_BROWSER_PATH);
  try {
    const bundled = chromium.executablePath();
    if (bundled) out.push(bundled);
  } catch {
    /* ignore */
  }
  if (platform === 'win32') {
    const pf = env.PROGRAMFILES || 'C:\\Program Files';
    const pf86 = env['PROGRAMFILES(X86)'] || 'C:\\Program Files (x86)';
    const local = env.LOCALAPPDATA || '';
    out.push(
      path.join(pf, 'Google', 'Chrome', 'Application', 'chrome.exe'),
      path.join(pf86, 'Google', 'Chrome', 'Application', 'chrome.exe'),
      local ? path.join(local, 'Google', 'Chrome', 'Application', 'chrome.exe') : '',
      path.join(pf86, 'Microsoft', 'Edge', 'Application', 'msedge.exe'),
      path.join(pf, 'Microsoft', 'Edge', 'Application', 'msedge.exe'),
      path.join(pf, 'Chromium', 'Application', 'chrome.exe'),
    );
  } else if (platform === 'darwin') {
    out.push(
      '/Applications/Google Chrome.app/Contents/MacOS/Google Chrome',
      '/Applications/Chromium.app/Contents/MacOS/Chromium',
      '/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge',
    );
  } else {
    out.push(
      '/usr/bin/chromium',
      '/usr/bin/chromium-browser',
      '/usr/bin/google-chrome',
      '/usr/bin/google-chrome-stable',
      '/usr/bin/microsoft-edge',
      '/snap/bin/chromium',
      '/usr/local/bin/chromium',
    );
  }
  return [...new Set(out.filter(Boolean))];
}

export function findBrowserExecutable(): string | null {
  for (const p of browserCandidates()) {
    try {
      if (fs.existsSync(p)) return p;
    } catch {
      /* ignore */
    }
  }
  return null;
}

interface Session {
  context: BrowserContext;
  blocked: Array<{ url: string; reason: string; ts: string }>;
  extraHeaders: Record<string, string>;
  closing?: boolean;
  closed?: boolean;
  proxy?: BrowserEgressProxy;
  onBlocked?: (url: string, reason: string) => void;
  sandboxDisabled: boolean;
}

export interface BrowserHooks {
  onBlocked?: (url: string, reason: string) => void;
  agentName?: string;
  sessionId?: string | null;
  runId?: string | null;
}

export interface BrowserResult {
  ok: boolean;
  action: string;
  error?: string;
  data?: Record<string, unknown>;
  artifact?: TaskArtifact;
}

export class BrowserManager {
  private readonly sessions = new Map<string, Session>();

  constructor(
    private readonly profileDir: string,
    private readonly tasks: TaskRepo,
    private readonly evidenceDir: string,
    private readonly enabled: () => boolean,
    private readonly traffic?: TrafficRepo,
    private readonly governor?: ResourceGovernor,
  ) {}

  private lastSandboxDisabled = false;

  status(): { available: boolean; executable: string | null; enabled: boolean; sandboxDisabled: boolean; tlsVerificationDisabled: boolean } {
    return {
      available: Boolean(findBrowserExecutable()),
      executable: findBrowserExecutable(),
      enabled: this.enabled(),
      sandboxDisabled: this.lastSandboxDisabled,
      tlsVerificationDisabled: process.env.DRIFT_BROWSER_IGNORE_TLS === '1',
    };
  }

  private key(taskId: string, role: string): string {
    return `${taskId}:${role}`;
  }

  private profileDirFor(taskId: string, role: string): string {
    // Preserve full role provenance (e.g. specialist:web, verifier-<run>) in a filesystem-safe segment so
    // specialists never share cookies/storage with the lead or with each other.
    const safeRole = String(role || 'assessment').replace(/[^a-zA-Z0-9._-]/g, '_').slice(0, 80) || 'assessment';
    return path.join(this.profileDir, taskId, safeRole);
  }

  private async getSession(taskId: string, role: string, scope: ScopeEngine, hooks: BrowserHooks = {}): Promise<Session> {
    const key = this.key(taskId, role);
    const existing = this.sessions.get(key);
    if (existing) {
      let alive = !existing.closed && !existing.closing;
      if (alive) {
        try { existing.context.pages(); } catch { alive = false; }
      }
      if (alive) {
        existing.onBlocked = hooks.onBlocked;
        return existing;
      }
      this.sessions.delete(key);
      await existing.proxy?.close().catch(() => undefined);
    }
    const exe = findBrowserExecutable();
    if (!exe) throw new Error('No Chromium/Chrome/Edge browser found. Install one or set DRIFT_BROWSER_PATH.');
    const userDataDir = this.profileDirFor(taskId, role);
    fs.mkdirSync(userDataDir, { recursive: true });
    const headless = process.env.DRIFT_BROWSER_HEADED !== '1';
    const proxy = new BrowserEgressProxy({
      taskId,
      role,
      scope,
      traffic: this.traffic,
      governor: this.governor,
      agentName: hooks.agentName ?? role,
      sessionId: hooks.sessionId ?? null,
      runId: hooks.runId ?? null,
      onBlocked: (url, reason) => { this.sessions.get(key)?.onBlocked?.(url, reason); },
    });
    const proxyPort = await proxy.start();
    const baseArgs = [
      '--disable-dev-shm-usage',
      '--disable-gpu',
      '--disable-background-networking',
      '--disable-component-update',
      '--disable-sync',
      '--mute-audio',
      '--no-first-run',
      '--metrics-recording-only',
      '--disable-features=Translate,MediaRouter',
      `--proxy-server=http://127.0.0.1:${proxyPort}`,
      // '-' disables Chromium's implicit bypass for loopback so even local targets traverse the scope-checking proxy.
      '--proxy-bypass-list=<-loopback>',
    ];
    const ignoreTls = process.env.DRIFT_BROWSER_IGNORE_TLS === '1';
    const launch = async (args: string[]) => chromium.launchPersistentContext(userDataDir, {
      executablePath: exe,
      headless,
      ignoreHTTPSErrors: ignoreTls,
      viewport: { width: 1366, height: 900 },
      serviceWorkers: 'block',
      args,
    });
    let context: BrowserContext;
    let sandboxDisabled = false;
    try {
      // Prefer Chromium's OS sandbox when the host permits it; fall back only on sandbox startup failure (recorded).
      context = await launch(baseArgs);
    } catch (err) {
      const msg = (err as Error).message;
      if (!/sandbox|zygote|setuid|SUID|namespace/i.test(msg)) {
        await proxy.close().catch(() => undefined);
        throw err;
      }
      if (process.env.DRIFT_BROWSER_NO_SANDBOX === '0') {
        await proxy.close().catch(() => undefined);
        throw new Error(`Chromium sandbox could not start and DRIFT_BROWSER_NO_SANDBOX=0: ${msg.split('\n')[0]}`);
      }
      sandboxDisabled = true;
      this.lastSandboxDisabled = true;
      try {
        context = await launch([...baseArgs, '--no-sandbox']);
      } catch (retryErr) {
        await proxy.close().catch(() => undefined);
        throw retryErr;
      }
    }
    // Defense in depth: Playwright's serviceWorkers:'block' plus an init-script deny and proxy-level
    // Service-Worker script rejection prevent registration and scope bypass.
    await context.addInitScript(() => {
      try {
        const sw = (navigator as unknown as { serviceWorker?: { register?: unknown } }).serviceWorker;
        if (!sw) return;
        const reject = () => Promise.reject(new DOMException('Service workers are blocked by DRIFT browser policy', 'SecurityError'));
        try { Object.defineProperty(sw, 'register', { value: reject, configurable: true }); } catch { /* ignore */ }
        try {
          const proto = (globalThis as unknown as { ServiceWorkerContainer?: { prototype: { register?: unknown } } }).ServiceWorkerContainer?.prototype;
          if (proto) Object.defineProperty(proto, 'register', { value: reject, configurable: true });
        } catch { /* ignore */ }
      } catch { /* ignore */ }
    }).catch(() => undefined);
    const session: Session = { context, blocked: [], extraHeaders: {}, proxy, onBlocked: hooks.onBlocked, sandboxDisabled };
    context.on('close', () => {
      session.closed = true;
      if (this.sessions.get(key) === session) this.sessions.delete(key);
      void proxy.close().catch(() => undefined);
    });
    await context.route('**/*', async (route) => {
      const reqUrl = route.request().url();
      if (/^(data|blob|about|chrome-error):/i.test(reqUrl)) {
        await route.continue().catch(() => {});
        return;
      }
      const check = await scope.checkUrl(reqUrl);
      if (!check.allowed) {
        if (session.blocked.length < 200) session.blocked.push({ url: reqUrl, reason: check.reason, ts: new Date().toISOString() });
        session.onBlocked?.(reqUrl, check.reason);
        await route.abort('blockedbyclient').catch(() => {});
        return;
      }
      await route.continue().catch(() => {});
    });
    this.sessions.set(key, session);
    return session;
  }

  private async ensurePage(session: Session): Promise<Page> {
    const pages = session.context.pages();
    if (pages.length) return pages[pages.length - 1];
    const page = await session.context.newPage();
    await page.goto('about:blank').catch(() => undefined);
    return page;
  }

  private async checkFinalUrl(session: Session, page: Page, scope: ScopeEngine, action: string, headers: boolean): Promise<BrowserResult | null> {
    const url = page.url();
    if (!url || url === 'about:blank') return null;
    const check = await scope.checkUrl(url);
    if (!check.allowed) {
      session.onBlocked?.(url, check.reason);
      return { ok: false, action, error: headers ? `Scope violation after ${action}: ${check.reason}` : `Scope violation: ${check.reason}`, data: { url, blocked: session.blocked.slice(-5) } };
    }
    return null;
  }

  async execute(taskId: string, role: string, scope: ScopeEngine, params: Record<string, unknown>, hooks: BrowserHooks = {}): Promise<BrowserResult> {
    if (!this.enabled()) return { ok: false, action: String(params.action ?? ''), error: 'Browser tools are disabled in settings.' };
    const action = String(params.action ?? '').trim();
    try {
      if (action === 'close') {
        await this.closeRole(taskId, role);
        return { ok: true, action, data: { closed: true } };
      }
      const session = await this.getSession(taskId, role, scope, hooks);
      let page = await this.ensurePage(session);
      const timeout = Math.min(Math.max(Number(params.timeout_ms ?? 20000) || 20000, 1000), 60000);
      switch (action) {
        case 'navigate': {
          const url = String(params.url ?? '');
          if (!url) throw new Error('url is required');
          const check = await scope.checkUrl(url);
          if (!check.allowed) {
            session.onBlocked?.(url, check.reason);
            return { ok: false, action, error: `Scope violation: ${check.reason}` };
          }
          let response;
          try {
            response = await page.goto(url, { waitUntil: 'domcontentloaded', timeout });
          } catch (err) {
            // Chromium reports blocked out-of-scope redirects as navigation errors.
            const blocked = session.blocked[session.blocked.length - 1];
            return { ok: false, action, error: `Navigation failed: ${(err as Error).message.split('\n')[0]}${blocked ? ` (blocked request: ${blocked.url} — ${blocked.reason})` : ''}`, data: { url: page.url(), blocked: session.blocked.slice(-5) } };
          }
          try {
            await page.waitForLoadState('networkidle', { timeout: 2500 });
          } catch {
            /* networkidle is best effort */
          }
          const finalUrl = page.url();
          const finalCheck = await scope.checkUrl(finalUrl);
          if (!finalCheck.allowed) return { ok: false, action, error: `Scope violation after redirect: ${finalCheck.reason}`, data: { url: finalUrl } };
          return { ok: true, action, data: { url: finalUrl, title: await page.title().catch(() => ''), status: response?.status() ?? null, blockedRequests: session.blocked.slice(-10) } };
        }
        case 'snapshot': {
          const snap = await page.evaluate(() => {
            const clean = (s: string | null | undefined, max = 600) => (s ?? '').replace(/\s+/g, ' ').trim().slice(0, max);
            const visible = (el: Element) => {
              const r = (el as HTMLElement).getBoundingClientRect();
              const style = window.getComputedStyle(el);
              return r.width > 0 && r.height > 0 && style.visibility !== 'hidden' && style.display !== 'none';
            };
            const cssPath = (el: Element): string => {
              if (el.id) return `#${CSS.escape(el.id)}`;
              const name = el.getAttribute('name');
              const tag = el.tagName.toLowerCase();
              if (name) return `${tag}[name="${CSS.escape(name)}"]`;
              const testId = el.getAttribute('data-testid');
              if (testId) return `[data-testid="${CSS.escape(testId)}"]`;
              const type = el.getAttribute('type');
              if (tag === 'input' && type) return `input[type="${CSS.escape(type)}"]`;
              let path = '';
              let cur: Element | null = el;
              let depth = 0;
              while (cur && depth < 5 && cur !== document.body) {
                let part = cur.tagName.toLowerCase();
                const parent: Element | null = cur.parentElement;
                if (parent) {
                  const sibs = Array.from(parent.children).filter((c) => c.tagName === cur!.tagName);
                  if (sibs.length > 1) part += `:nth-of-type(${sibs.indexOf(cur) + 1})`;
                }
                path = path ? `${part} > ${path}` : part;
                cur = parent;
                depth++;
              }
              return path || tag;
            };
            const forms = Array.from(document.querySelectorAll('form')).filter(visible).map((f) => ({
              action: f.getAttribute('action') || location.href,
              method: (f.getAttribute('method') || 'GET').toUpperCase(),
              selector: cssPath(f),
              inputs: Array.from(f.querySelectorAll('input, textarea, select')).map((i) => ({
                name: i.getAttribute('name') || '', type: i.getAttribute('type') || i.tagName.toLowerCase(), placeholder: i.getAttribute('placeholder') || '', selector: cssPath(i), required: i.hasAttribute('required'),
              })),
            }));
            const buttons = Array.from(document.querySelectorAll('button, input[type=submit], input[type=button], [role=button]')).filter(visible).slice(0, 60).map((b) => ({
              text: clean(b.textContent || (b as HTMLInputElement).value, 80), type: b.getAttribute('type') || '', selector: cssPath(b), href: b.getAttribute('onclick') ? undefined : undefined,
            }));
            const links = Array.from(document.querySelectorAll('a[href]')).filter(visible).slice(0, 80).map((a) => ({ text: clean(a.textContent, 80), href: (a as HTMLAnchorElement).href }));
            const inputs = Array.from(document.querySelectorAll('input:not([type=hidden]), textarea, select')).filter(visible).slice(0, 80).map((i) => ({ name: i.getAttribute('name') || '', type: i.getAttribute('type') || i.tagName.toLowerCase(), placeholder: i.getAttribute('placeholder') || '', selector: cssPath(i) }));
            const scripts = Array.from(document.querySelectorAll('script[src]')).slice(0, 30).map((s) => (s as HTMLScriptElement).src);
            return {
              url: location.href, title: document.title, text: clean(document.body?.innerText, 12000), htmlLength: document.documentElement.outerHTML.length,
              forms, buttons, links, inputs, scripts,
              cookies: document.cookie ? document.cookie.split(';').map((c) => c.trim().split('=')[0]) : [],
              localStorageKeys: Object.keys(localStorage).slice(0, 30), sessionStorageKeys: Object.keys(sessionStorage).slice(0, 30),
            };
          });
          return { ok: true, action, data: snap as Record<string, unknown> };
        }
        case 'click': {
          const selector = String(params.selector ?? '');
          if (!selector) throw new Error('selector is required');
          await page.click(selector, { timeout });
          await page.waitForTimeout(500);
          try {
            await page.waitForLoadState('domcontentloaded', { timeout: 3000 });
          } catch {
            /* ignore */
          }
          page = await this.ensurePage(session);
          const blockedAfter = await this.checkFinalUrl(session, page, scope, 'click', true);
          if (blockedAfter) return blockedAfter;
          const url = page.url();
          return { ok: true, action, data: { url, title: await page.title().catch(() => ''), blockedRequests: session.blocked.slice(-5), note: 'A click may have triggered a state change. Inspect the snapshot.' } };
        }
        case 'fill': {
          const selector = String(params.selector ?? '');
          if (!selector) throw new Error('selector is required');
          await page.fill(selector, String(params.value ?? ''), { timeout });
          return { ok: true, action, data: { filled: selector } };
        }
        case 'press': {
          const selector = params.selector ? String(params.selector) : undefined;
          const key = String(params.key ?? 'Enter');
          if (selector) await page.press(selector, key, { timeout });
          else await page.keyboard.press(key);
          await page.waitForTimeout(400);
          try { await page.waitForLoadState('domcontentloaded', { timeout: 2500 }); } catch { /* best effort */ }
          page = await this.ensurePage(session);
          const blockedAfter = await this.checkFinalUrl(session, page, scope, 'press', true);
          if (blockedAfter) return blockedAfter;
          return { ok: true, action, data: { url: page.url(), title: await page.title().catch(() => '') } };
        }
        case 'evaluate_js': {
          const script = String(params.script ?? '');
          if (!script) throw new Error('script is required');
          const result = await page.evaluate(async (code) => {
            try {
              // eslint-disable-next-line no-eval
              const value = await (0, eval)(code);
              try {
                return JSON.parse(JSON.stringify(value));
              } catch {
                return String(value);
              }
            } catch (err) {
              return { __error: (err as Error).message };
            }
          }, script).catch((err) => ({ __error: (err as Error).message }));
          const text = JSON.stringify(result);
          return { ok: !(result && typeof result === 'object' && '__error' in (result as object)), action, data: { result: text && text.length > 8000 ? text.slice(0, 8000) + '…[truncated]' : result } };
        }
        case 'screenshot': {
          const buf = await page.screenshot({ fullPage: Boolean(params.full_page), type: 'png', timeout });
          const id = newId('art');
          fs.mkdirSync(this.evidenceDir, { recursive: true });
          const file = path.join(this.evidenceDir, `${id}.png`);
          fs.writeFileSync(file, buf);
          const artifact = this.tasks.addArtifact(taskId, {
            kind: 'screenshot',
            role,
            agentName: hooks.agentName ?? role,
            sessionId: hooks.sessionId ?? null,
            runId: hooks.runId ?? null,
            title: String(params.title ?? `Screenshot — ${await page.title().catch(() => page.url())}`).slice(0, 200),
            contentType: 'image/png',
            filePath: file,
            sha256: sha256(buf),
            size: buf.length,
          });
          return { ok: true, action, data: { artifact_id: artifact.id, url: page.url(), title: await page.title().catch(() => ''), bytes: buf.length, sha256: artifact.sha256 }, artifact };
        }
        case 'cookies': {
          const cookies = await session.context.cookies();
          return { ok: true, action, data: { cookies: cookies.map((c) => ({ name: c.name, domain: c.domain, path: c.path, httpOnly: c.httpOnly, secure: c.secure, sameSite: c.sameSite, expires: c.expires, valuePresent: Boolean(c.value) })) } };
        }
        case 'storage': {
          const data = await page.evaluate(() => {
            const dump = (s: Storage) => Object.fromEntries(Object.keys(s).slice(0, 50).map((k) => [k, String(s.getItem(k) ?? '').slice(0, 300)]));
            return { localStorage: dump(localStorage), sessionStorage: dump(sessionStorage) };
          });
          return { ok: true, action, data };
        }
        case 'set_headers': {
          const headers: Record<string, string> = {};
          if (params.headers && typeof params.headers === 'object') for (const [k, v] of Object.entries(params.headers as Record<string, unknown>)) headers[k] = String(v);
          session.extraHeaders = { ...session.extraHeaders, ...headers };
          await session.context.setExtraHTTPHeaders(session.extraHeaders);
          return { ok: true, action, data: { headers: Object.keys(session.extraHeaders) } };
        }
        case 'clear_cookies': {
          await session.context.clearCookies();
          return { ok: true, action, data: { cleared: true } };
        }
        case 'back': {
          await page.goBack({ timeout, waitUntil: 'domcontentloaded' }).catch(() => null);
          page = await this.ensurePage(session);
          const blockedBack = await this.checkFinalUrl(session, page, scope, 'back', true);
          if (blockedBack) return blockedBack;
          return { ok: true, action, data: { url: page.url(), title: await page.title().catch(() => '') } };
        }
        case 'reload': {
          await page.reload({ timeout, waitUntil: 'domcontentloaded' });
          const blockedReload = await this.checkFinalUrl(session, page, scope, 'reload', true);
          if (blockedReload) return blockedReload;
          return { ok: true, action, data: { url: page.url(), title: await page.title().catch(() => '') } };
        }
        case 'wait': {
          if (params.selector) await page.waitForSelector(String(params.selector), { timeout });
          else await page.waitForTimeout(Math.min(Number(params.ms ?? 1000) || 1000, 10000));
          return { ok: true, action, data: { url: page.url() } };
        }
        case 'close': {
          await this.closeRole(taskId, role);
          return { ok: true, action, data: { closed: true } };
        }
        default:
          return { ok: false, action, error: `Unknown browser action "${action}". Supported: navigate, snapshot, click, fill, press, evaluate_js, screenshot, cookies, storage, set_headers, clear_cookies, back, reload, wait, close.` };
      }
    } catch (err) {
      const msg = (err as Error).message.split('\n')[0] ?? '';
      if (/closed|disconnected|crash|detached|target page/i.test(msg)) {
        await this.closeRole(taskId, role, { wipeProfile: false }).catch(() => undefined);
      }
      return { ok: false, action, error: msg };
    }
  }

  recentBlocked(taskId: string, role: string): Array<{ url: string; reason: string; ts: string }> {
    return this.sessions.get(this.key(taskId, role))?.blocked.slice(-50) ?? [];
  }

  /** Close one role's browser session. Verifier profiles are deleted for independence; other roles keep their profile on disk. */
  async closeRole(taskId: string, role: string, opts: { wipeProfile?: boolean } = {}): Promise<void> {
    const key = this.key(taskId, role);
    const s = this.sessions.get(key);
    if (s) {
      s.closing = true;
      this.sessions.delete(key);
      try {
        await s.context.close();
      } catch {
        /* ignore */
      }
      s.closed = true;
      await s.proxy?.close().catch(() => undefined);
    }
    const wipe = opts.wipeProfile ?? role === 'verifier';
    if (wipe) {
      try {
        fs.rmSync(this.profileDirFor(taskId, role), { recursive: true, force: true });
      } catch {
        /* ignore */
      }
    }
  }

  /** Close every browser role belonging to a task, including specialists, and optionally wipe all profiles. */
  async closeTask(taskId: string, opts: { wipeProfiles?: boolean } = {}): Promise<void> {
    const keys = [...this.sessions.keys()].filter((k) => k.startsWith(`${taskId}:`));
    const roles = new Set<string>(keys.map((k) => k.slice(taskId.length + 1)));
    for (const r of ['assessment', 'retest', 'verifier']) roles.add(r);
    for (const role of roles) {
      const wipe = opts.wipeProfiles ? true : role === 'verifier' || role.startsWith('specialist');
      await this.closeRole(taskId, role, { wipeProfile: wipe });
    }
    if (opts.wipeProfiles) {
      try { fs.rmSync(path.join(this.profileDir, taskId), { recursive: true, force: true }); } catch { /* ignore */ }
    }
  }

  async closeAll(): Promise<void> {
    const keys = [...this.sessions.keys()];
    await Promise.allSettled(
      keys.map(async (key) => {
        const idx = key.indexOf(':');
        const taskId = key.slice(0, idx);
        const role = key.slice(idx + 1);
        await this.closeRole(taskId, role);
      }),
    );
  }
}
