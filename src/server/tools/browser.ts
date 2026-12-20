import fs from 'node:fs';
import path from 'node:path';
import { chromium, type BrowserContext, type Page } from 'playwright-core';
import { newId, sha256 } from '../crypto.js';
import type { TaskRepo } from '../repositories/tasks.js';
import type { ScopeEngine } from '../scope.js';
import type { TaskArtifact } from '../../shared/types.js';

export interface BrowserCandidate {
  path: string;
  source: string;
}

export function browserCandidates(env: NodeJS.ProcessEnv = process.env, platform: NodeJS.Platform = process.platform): string[] {
  const out: string[] = [];
  if (env.PROOFHOUND_BROWSER_PATH) out.push(env.PROOFHOUND_BROWSER_PATH);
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
  ) {}

  status(): { available: boolean; executable: string | null; enabled: boolean } {
    return { available: Boolean(findBrowserExecutable()), executable: findBrowserExecutable(), enabled: this.enabled() };
  }

  private key(taskId: string, role: string): string {
    return `${taskId}:${role}`;
  }

  private profileDirFor(taskId: string, role: string): string {
    const safeRole = ['assessment', 'verifier', 'retest'].includes(role) ? role : 'assessment';
    return path.join(this.profileDir, taskId, safeRole);
  }

  private async getSession(taskId: string, role: string, scope: ScopeEngine, onBlocked?: (url: string, reason: string) => void): Promise<Session> {
    const key = this.key(taskId, role);
    const existing = this.sessions.get(key);
    if (existing) return existing;
    const exe = findBrowserExecutable();
    if (!exe) throw new Error('No Chromium/Chrome/Edge browser found. Install one or set PROOFHOUND_BROWSER_PATH.');
    const userDataDir = this.profileDirFor(taskId, role);
    fs.mkdirSync(userDataDir, { recursive: true });
    const headless = process.env.PROOFHOUND_BROWSER_HEADED !== '1';
    const context = await chromium.launchPersistentContext(userDataDir, {
      executablePath: exe,
      headless,
      ignoreHTTPSErrors: true,
      viewport: { width: 1366, height: 900 },
      args: ['--no-sandbox', '--disable-dev-shm-usage', '--disable-gpu', '--disable-background-networking'],
    });
    const session: Session = { context, blocked: [], extraHeaders: {} };
    await context.route('**/*', async (route) => {
      const reqUrl = route.request().url();
      if (/^(data|blob|about|chrome-error):/i.test(reqUrl)) {
        await route.continue().catch(() => {});
        return;
      }
      const check = await scope.checkUrl(reqUrl);
      if (!check.allowed) {
        session.blocked.push({ url: reqUrl, reason: check.reason, ts: new Date().toISOString() });
        onBlocked?.(reqUrl, check.reason);
        await route.abort('blockedbyclient').catch(() => {});
        return;
      }
      await route.continue().catch(() => {});
    });
    this.sessions.set(key, session);
    return session;
  }

  private activePage(session: Session): Page {
    const pages = session.context.pages();
    return pages.length ? pages[pages.length - 1] : null as unknown as Page;
  }

  async execute(taskId: string, role: string, scope: ScopeEngine, params: Record<string, unknown>, hooks: { onBlocked?: (url: string, reason: string) => void } = {}): Promise<BrowserResult> {
    if (!this.enabled()) return { ok: false, action: String(params.action ?? ''), error: 'Browser tools are disabled in settings.' };
    const action = String(params.action ?? '').trim();
    try {
      if (action === 'close') {
        await this.closeRole(taskId, role);
        return { ok: true, action, data: { closed: true } };
      }
      const session = await this.getSession(taskId, role, scope, hooks.onBlocked);
      let page = this.activePage(session);
      if (!page) {
        page = await session.context.newPage();
        await page.goto('about:blank').catch(() => {});
      }
      const timeout = Math.min(Math.max(Number(params.timeout_ms ?? 20000) || 20000, 1000), 60000);
      switch (action) {
        case 'navigate': {
          const url = String(params.url ?? '');
          if (!url) throw new Error('url is required');
          const check = await scope.checkUrl(url);
          if (!check.allowed) return { ok: false, action, error: `Scope violation: ${check.reason}` };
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
          page = this.activePage(session);
          const url = page.url();
          const check = await scope.checkUrl(url);
          if (!check.allowed) return { ok: false, action, error: `Scope violation after click: ${check.reason}`, data: { url, blocked: session.blocked.slice(-5) } };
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
          page = this.activePage(session);
          return { ok: true, action, data: { url: page.url(), title: await page.title().catch(() => '') } };
        }
        case 'evaluate_js': {
          const script = String(params.script ?? '');
          if (!script) throw new Error('script is required');
          const result = await page.evaluate((code) => {
            // eslint-disable-next-line no-eval
            const value = (0, eval)(code);
            try {
              return JSON.parse(JSON.stringify(value));
            } catch {
              return String(value);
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
          return { ok: true, action, data: { url: page.url(), title: await page.title().catch(() => '') } };
        }
        case 'reload': {
          await page.reload({ timeout, waitUntil: 'domcontentloaded' });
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
      return { ok: false, action, error: (err as Error).message.split('\n')[0] };
    }
  }

  recentBlocked(taskId: string, role: string): Array<{ url: string; reason: string; ts: string }> {
    return this.sessions.get(this.key(taskId, role))?.blocked.slice(-20) ?? [];
  }

  /** Close one role's browser session. Verifier profiles are deleted for independence; other roles keep their profile on disk. */
  async closeRole(taskId: string, role: string, opts: { wipeProfile?: boolean } = {}): Promise<void> {
    const key = this.key(taskId, role);
    const s = this.sessions.get(key);
    if (s) {
      this.sessions.delete(key);
      try {
        await s.context.close();
      } catch {
        /* ignore */
      }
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

  async closeTask(taskId: string, opts: { wipeProfiles?: boolean } = {}): Promise<void> {
    for (const role of ['assessment', 'retest', 'verifier']) {
      await this.closeRole(taskId, role, { wipeProfile: opts.wipeProfiles ? true : role === 'verifier' });
    }
  }

  async closeAll(): Promise<void> {
    const keys = [...this.sessions.keys()];
    await Promise.allSettled(
      keys.map(async (key) => {
        const [taskId, role] = key.split(':');
        await this.closeRole(taskId, role);
      }),
    );
  }
}
