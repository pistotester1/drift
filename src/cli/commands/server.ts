import fs from 'node:fs';
import path from 'node:path';
import { createPlatform } from '../../server/platform.js';
import { startServer, type RunningServer } from '../../server/api/server.js';
import { defaultDataDir, extensionPath, piCliPath, runtimePaths, webDistDir } from '../../server/config.js';
import { findBrowserExecutable } from '../../server/tools/browser.js';
import { VERSION } from '../../shared/types.js';
import { ApiClient, readToken, resolveDataDir, resolveUrl, startDaemon, stopDaemon, tailFile, waitForHealth, type CliOptions } from '../client.js';
import { pc, printJson, section, table, fmtDate, statusColor } from '../render.js';

export async function runServe(opts: CliOptions & { quiet?: boolean }): Promise<void> {
  const dataDir = resolveDataDir(opts);
  const host = opts.host || '127.0.0.1';
  const port = opts.port ?? Number(process.env.PROOFHOUND_PORT || 4310);
  const platform = createPlatform({ dataDir, host, port });
  const recovered = platform.orchestrator.recoverAfterRestart();
  let running: RunningServer | undefined;
  let stopping = false;
  const shutdown = async (code = 0): Promise<void> => {
    if (stopping) return;
    stopping = true;
    try {
      await platform.orchestrator.interruptAll('Server shutting down');
      await platform.browser.closeAll();
      if (running) await running.close();
      await platform.close();
    } catch (err) {
      console.error('shutdown error:', (err as Error).message);
    }
    process.exit(code);
  };
  running = await startServer(platform, {
    host,
    port,
    onShutdownRequested: () => {
      void shutdown(0);
    },
  });
  process.on('SIGINT', () => {
    if (!opts.quiet) process.stdout.write('\nShutting down ProofHound…\n');
    void shutdown(0);
  });
  process.on('SIGTERM', () => void shutdown(0));
  process.on('uncaughtException', (err) => {
    console.error('[proofhound] uncaught exception:', (err as Error)?.stack || err);
  });
  process.on('unhandledRejection', (err) => {
    console.error('[proofhound] unhandled rejection:', (err as Error)?.stack || String(err));
  });
  if (!opts.quiet) {
    const lines = [
      '',
      pc.bold(pc.cyan('  ProofHound')) + pc.dim(` v${VERSION}`) + ' — AI penetration testing with independent verification',
      '',
      `  ${pc.dim('Dashboard')}   ${pc.cyan(running.url)}`,
      `  ${pc.dim('API')}         ${pc.cyan(running.url + '/api')}`,
      `  ${pc.dim('Data dir')}    ${dataDir}`,
      `  ${pc.dim('API token')}   ${platform.paths.apiTokenFile} ${pc.dim('(used automatically by the CLI)')}`,
      `  ${pc.dim('Providers')}   ${platform.providers.list().map((p) => `${p.name}${p.hasKey ? ' (key set)' : ' (no key)'}`).join(', ')}`,
      ...(recovered ? [`  ${pc.yellow(`Recovered ${recovered} interrupted task(s) as paused — resume them from the dashboard or CLI.`)}`] : []),
      '',
      `  ${pc.dim('Press Ctrl+C to stop. Active tasks are safely paused and can be resumed after restart.')}`,
      '',
    ];
    process.stdout.write(lines.join('\n') + '\n');
  }
}

export async function runStart(opts: CliOptions): Promise<void> {
  const dataDir = resolveDataDir(opts);
  const url = resolveUrl(opts, dataDir);
  const result = await startDaemon({ dataDir, url, host: opts.host, port: opts.port });
  const paths = runtimePaths(dataDir);
  if (opts.json) {
    printJson({ running: true, alreadyRunning: result.alreadyRunning, url, dataDir, apiTokenFile: paths.apiTokenFile, logFile: result.logFile, pid: result.pid });
    return;
  }
  if (result.alreadyRunning) {
    process.stdout.write(`ProofHound server is already running at ${url}\n`);
    return;
  }
  process.stdout.write(`${pc.green('ProofHound server started')} at ${pc.cyan(url)}\n`);
  process.stdout.write(`  Data dir:  ${dataDir}\n  API token: ${paths.apiTokenFile}\n  Log file:  ${result.logFile}\n`);
  process.stdout.write(`\nOpen the dashboard in a browser, or try: ${pc.bold('proofhound doctor')} / ${pc.bold('proofhound providers list')}\n`);
}

export async function runStop(opts: CliOptions): Promise<void> {
  const dataDir = resolveDataDir(opts);
  const url = resolveUrl(opts, dataDir);
  const token = readToken(dataDir);
  if (!token) {
    if (opts.json) printJson({ running: false, stopped: false, message: 'No API token found; server is probably not running.' });
    else process.stdout.write('ProofHound server is not running (no API token found).\n');
    return;
  }
  try {
    const res = await fetch(`${url}/api/health`, { signal: AbortSignal.timeout(1200) });
    if (!res.ok) throw new Error('unhealthy');
  } catch {
    if (opts.json) printJson({ running: false, stopped: false });
    else process.stdout.write('ProofHound server is not running.\n');
    return;
  }
  const stopped = await stopDaemon(url, token);
  if (opts.json) {
    printJson({ running: !stopped, stopped });
    return;
  }
  process.stdout.write(stopped ? `${pc.green('ProofHound server stopped')} (active tasks were paused and checkpointed).\n` : `${pc.red('Server did not stop within 15s.')} Check ${path.join(runtimePaths(dataDir).logsDir, 'server.log')}.\n`);
}

export async function runRestart(opts: CliOptions): Promise<void> {
  await runStop({ ...opts, json: false });
  await new Promise((r) => setTimeout(r, 300));
  await runStart(opts);
}

export async function runStatus(opts: CliOptions): Promise<void> {
  const dataDir = resolveDataDir(opts);
  const url = resolveUrl(opts, dataDir);
  const token = readToken(dataDir);
  let health: { status: string; version: string; pid: number } | null = null;
  try {
    const res = await fetch(`${url}/api/health`, { signal: AbortSignal.timeout(1500) });
    if (res.ok) health = (await res.json()) as { status: string; version: string; pid: number };
  } catch {
    health = null;
  }
  if (!health) {
    if (opts.json) {
      printJson({ running: false, url, dataDir });
    } else {
      process.stdout.write(`${pc.yellow('ProofHound server is not running')} at ${url}\nStart it with: ${pc.bold('proofhound start')}\n`);
    }
    return;
  }
  if (!token) {
    if (opts.json) printJson({ running: true, url, health });
    else process.stdout.write(`ProofHound server is running at ${url} (pid ${health.pid}), but no API token was found for ${dataDir}.\n`);
    return;
  }
  const client = new ApiClient({ dataDir, url, token });
  const [status, dash] = await Promise.all([client.get<Record<string, unknown>>('/api/system/status'), client.get<Record<string, unknown>>('/api/dashboard')]);
  if (opts.json) {
    printJson({ running: true, ...status, dashboard: dash });
    return;
  }
  const tasks = (dash.tasks ?? {}) as Record<string, number>;
  const findings = (dash.findings ?? {}) as { total: number; byVerification: Record<string, number> };
  const providers = (status.providers ?? {}) as { total: number; configured: number };
  process.stdout.write(`\n${pc.bold(pc.cyan('ProofHound'))} ${pc.dim('v' + String(status.version))} ${pc.green('● running')}\n`);
  process.stdout.write(`  URL        ${pc.cyan(url)}  ${pc.dim('(pid ' + String(status.pid ?? health.pid) + ', up ' + String(status.uptimeSeconds) + 's)')}\n`);
  process.stdout.write(`  Data dir   ${String(status.dataDir)}\n`);
  process.stdout.write(`  Platform   ${String(status.platform)}/${String(status.arch)} · Node ${String(status.node)} · Pi ${String(status.piVersion)}\n`);
  const browser = status.browser as { available: boolean; enabled: boolean; executable: string | null };
  process.stdout.write(`  Browser    ${browser.available && browser.enabled ? pc.green('available') : pc.yellow('unavailable')} ${pc.dim(browser.executable ?? 'set PROOFHOUND_BROWSER_PATH')}\n`);
  process.stdout.write(`  Providers  ${providers.configured}/${providers.total} configured\n`);
  process.stdout.write(`  Projects   ${String(dash.projects)}\n`);
  const taskSummary = Object.entries(tasks).map(([k, v]) => `${k}=${v}`).join('  ') || 'none';
  process.stdout.write(`  Tasks      ${taskSummary}\n`);
  process.stdout.write(`  Findings   ${findings.total} total  ${Object.entries(findings.byVerification ?? {}).map(([k, v]) => `${k}=${v}`).join('  ') || ''}\n`);
  process.stdout.write(`  Approvals  ${String(dash.pendingApprovals)} pending\n`);
  process.stdout.write(`  Reports    ${String(dash.reports)}\n\n`);
}

export async function runDoctor(opts: CliOptions): Promise<void> {
  const dataDir = resolveDataDir(opts);
  const paths = runtimePaths(dataDir);
  const checks: Array<{ name: string; ok: boolean; required: boolean; detail: string }> = [];
  const nodeMajor = Number(process.versions.node.split('.')[0]);
  checks.push({ name: 'Node.js >= 22.19', ok: nodeMajor > 22 || (nodeMajor === 22 && Number(process.versions.node.split('.')[1]) >= 19), required: true, detail: process.version });
  try {
    fs.mkdirSync(paths.dataDir, { recursive: true });
    const probe = path.join(paths.dataDir, `.doctor-${process.pid}`);
    fs.writeFileSync(probe, 'ok');
    fs.rmSync(probe, { force: true });
    checks.push({ name: 'Data directory writable', ok: true, required: true, detail: paths.dataDir });
  } catch (err) {
    checks.push({ name: 'Data directory writable', ok: false, required: true, detail: (err as Error).message });
  }
  const pi = piCliPath();
  checks.push({ name: 'Pi agent bundle (MIT)', ok: fs.existsSync(pi), required: true, detail: pi });
  const ext = extensionPath();
  checks.push({ name: 'ProofHound Pi gateway extension', ok: fs.existsSync(ext), required: true, detail: ext });
  const webIndex = path.join(webDistDir(), 'index.html');
  checks.push({ name: 'Dashboard build', ok: fs.existsSync(webIndex), required: false, detail: webIndex });
  const browser = findBrowserExecutable();
  checks.push({ name: 'Chromium/Chrome/Edge for browser testing', ok: Boolean(browser), required: false, detail: browser ?? 'not found — set PROOFHOUND_BROWSER_PATH (browser tools optional)' });
  let online = false;
  let serverDetail = 'not running (start with "proofhound start")';
  const url = resolveUrl(opts, dataDir);
  try {
    const res = await fetch(`${url}/api/health`, { signal: AbortSignal.timeout(1500) });
    if (res.ok) {
      const j = (await res.json()) as { version: string; pid: number };
      online = true;
      serverDetail = `${url} (pid ${j.pid}, v${j.version})`;
    }
  } catch {
    /* offline */
  }
  checks.push({ name: 'ProofHound server reachable', ok: online, required: false, detail: serverDetail });
  const token = readToken(dataDir);
  checks.push({ name: 'API token available', ok: Boolean(token), required: false, detail: token ? paths.apiTokenFile : 'start the server once to generate it' });
  const ok = checks.every((c) => c.ok || !c.required);
  if (opts.json) {
    printJson({ ok, platform: process.platform, arch: process.arch, dataDir, checks });
  } else {
    process.stdout.write(`\n${pc.bold('ProofHound doctor')} ${pc.dim(`(${process.platform}/${process.arch})`)}\n\n`);
    for (const c of checks) {
      const mark = c.ok ? pc.green('✔') : c.required ? pc.red('✘') : pc.yellow('!');
      process.stdout.write(`  ${mark} ${c.name.padEnd(38)} ${pc.dim(c.detail)}\n`);
    }
    process.stdout.write(`\n${ok ? pc.green('Core requirements satisfied.') : pc.red('Required checks failed.')}\n\n`);
  }
  if (!ok) process.exitCode = 1;
}

export async function runLogs(opts: CliOptions & { lines?: number; follow?: boolean }): Promise<void> {
  const dataDir = resolveDataDir(opts);
  const logFile = path.join(runtimePaths(dataDir).logsDir, 'server.log');
  if (!fs.existsSync(logFile)) {
    process.stdout.write(`No server log found at ${logFile}\n`);
    return;
  }
  const lines = opts.lines ?? 80;
  process.stdout.write(tailFile(logFile, lines) + '\n');
  if (!opts.follow) return;
  let size = fs.statSync(logFile).size;
  const timer = setInterval(() => {
    try {
      const st = fs.statSync(logFile);
      if (st.size < size) size = 0;
      if (st.size > size) {
        const fd = fs.openSync(logFile, 'r');
        const buf = Buffer.alloc(st.size - size);
        fs.readSync(fd, buf, 0, buf.length, size);
        fs.closeSync(fd);
        process.stdout.write(buf.toString('utf8'));
        size = st.size;
      }
    } catch {
      /* ignore */
    }
  }, 500);
  await new Promise<void>((resolve) => {
    process.on('SIGINT', () => {
      clearInterval(timer);
      resolve();
    });
    process.on('SIGTERM', () => {
      clearInterval(timer);
      resolve();
    });
  });
}

export { section, table, fmtDate, statusColor, waitForHealth };
