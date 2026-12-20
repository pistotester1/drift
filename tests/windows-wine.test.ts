// Real win32 runtime validation using Windows Node.js under Wine (Linux compatibility layer).
// Skipped unless PH_WINE_TEST=1 and the Wine/Windows Node paths are provided. See docs/WINDOWS_TESTING.md.
import test from 'node:test';
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { createMockLlm, type MockLlm } from './helpers/mock-llm.js';
import { createLab, type Lab } from './helpers/lab.js';
import { freePort, waitFor } from './helpers/harness.js';

const enabled = process.env.PH_WINE_TEST === '1' && Boolean(process.env.PH_WINE_PREFIX) && Boolean(process.env.PH_WIN_NODE);
const wineBin = process.env.PH_WINE_BIN || '/usr/lib/wine/wine64';
const winNode = process.env.PH_WIN_NODE || '';
const winePrefix = process.env.PH_WINE_PREFIX || '';
const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..', '..');

function toWin(p: string): string {
  return 'Z:' + path.resolve(p).replace(/\//g, '\\');
}

test('Windows (win32 Node under Wine): daemon, providers, project, Pi task, verification, retest, pause/resume, reports, stop', { skip: !enabled ? 'Set PH_WINE_TEST=1, PH_WINE_PREFIX and PH_WIN_NODE to run' : false, timeout: 260000 }, async () => {
  let lab: Lab | undefined;
  let mock: MockLlm | undefined;
  const dataLin = `/var/tmp/ph-wine-test-${process.pid}`;
  fs.rmSync(dataLin, { recursive: true, force: true });
  fs.mkdirSync(dataLin, { recursive: true });
  const winData = toWin(dataLin);
  const winBin = toWin(path.join(root, 'bin', 'proofhound.js'));
  const port = await freePort();
  const baseUrl = `http://127.0.0.1:${port}`;
  const ioDir = `/var/tmp/ph-wine-io-${process.pid}`;
  fs.mkdirSync(ioDir, { recursive: true });
  let calls = 0;

  const run = async (args: string[], timeoutMs = 45000): Promise<{ code: number | null; stdout: string; stderr: string }> => {
    const outFile = path.join(ioDir, `out-${++calls}.txt`);
    const errFile = path.join(ioDir, `err-${++calls}.txt`);
    const outFd = fs.openSync(outFile, 'w');
    const errFd = fs.openSync(errFile, 'w');
    const code = await new Promise<number | null>((resolve, reject) => {
      const child = spawn(wineBin, [winNode, winBin, ...args, '--data-dir', winData, '--port', String(port)], {
        env: { ...process.env, WINEPREFIX: winePrefix, WINEDEBUG: '-all', WINEDLLOVERRIDES: 'mscoree,mshtml=' },
        stdio: ['ignore', outFd, errFd],
        cwd: ioDir,
      });
      const timer = setTimeout(() => { child.kill('SIGKILL'); reject(new Error(`wine CLI timeout: ${args.join(' ')}`)); }, timeoutMs);
      child.on('error', (err) => { clearTimeout(timer); reject(err); });
      child.on('exit', (c) => { clearTimeout(timer); resolve(c); });
    });
    fs.closeSync(outFd);
    fs.closeSync(errFd);
    return { code, stdout: fs.readFileSync(outFile, 'utf8'), stderr: fs.readFileSync(errFile, 'utf8') };
  };
  const json = async (args: string[], timeoutMs?: number): Promise<any> => {
    const res = await run([...args, '--json'], timeoutMs);
    assert.equal(res.code, 0, `wine proofhound ${args.join(' ')} failed (${res.code}):\n${res.stderr.slice(0, 500)}\n${res.stdout.slice(0, 500)}`);
    return JSON.parse(res.stdout);
  };
  const health = async (): Promise<boolean> => {
    try {
      return (await fetch(`${baseUrl}/api/health`, { signal: AbortSignal.timeout(900) })).ok;
    } catch {
      return false;
    }
  };

  try {
    lab = createLab();
    await lab.start();
    mock = createMockLlm({ expectedKey: 'mock-secret-key', labUrl: lab.url });
    await mock.start();

    const doctor = await json(['doctor']);
    assert.equal(doctor.platform, 'win32');
    assert.equal(doctor.ok, true);
    assert.equal(doctor.checks.find((c: any) => c.name.includes('Pi agent bundle')).ok, true);

    const started = await json(['start']);
    assert.equal(started.running, true);
    assert.equal(await health(), true);
    const status = await json(['status']);
    assert.equal(status.running, true);
    assert.equal(status.platform, 'win32');
    assert.equal(status.node, process.env.PH_WIN_NODE_VERSION || 'v22.23.3');

    const provider = await json(['providers', 'add', '--kind', 'openai-compatible', '--name', 'Win Mock', '--base-url', mock.url, '--key', 'mock-secret-key', '--default-model', 'mock-prover', '--default']);
    assert.equal(provider.hasKey, true);
    assert.ok(!JSON.stringify(provider).includes('mock-secret-key'));
    const tested = await json(['providers', 'test', provider.id]);
    assert.equal(tested.ok, true);
    assert.equal(tested.modelCount, 2);
    const project = await json(['projects', 'create', 'Windows Wine Lab']);

    // Full assessment + independent verification with real Pi child processes on Windows Node.
    const task = await json(['tasks', 'create', '--project', project.id, '--title', 'Windows assessment', '--target', lab.url, '--authorized', '--authorization-note', 'Owned Windows Wine test lab', '--allow-state-changes', '--start'], 60000);
    assert.ok(['running', 'completed'].includes(task.status));
    const watch = await run(['tasks', 'watch', task.id, '--json'], 60000);
    assert.equal(watch.code, 0, watch.stderr);
    const watchLines = watch.stdout.trim().split('\n').filter(Boolean).map((l) => JSON.parse(l));
    const final = [...watchLines].reverse().find((x) => x.kind === 'task' && ['completed', 'failed', 'canceled', 'stopped'].includes(x.task.status))?.task;
    assert.equal(final?.status, 'completed', `task failed: ${final?.error}`);
    const findings = await json(['findings', 'list', '--task', task.id]);
    assert.equal(findings.length, 2);
    assert.ok(findings.every((f: any) => f.verificationStatus === 'confirmed'));
    // Reports exist on Windows filesystem layout
    const reports = await json(['reports', 'list', '--task', task.id]);
    assert.deepEqual(reports.map((r: any) => r.format).sort(), ['html', 'json', 'markdown']);
    const md = reports.find((r: any) => r.format === 'markdown');
    const mdOutLinux = path.join(ioDir, 'win-report.md');
    const dl = await json(['reports', 'download', md.id, '--out', toWin(mdOutLinux)]);
    assert.equal(dl.ok, true);
    assert.match(fs.readFileSync(mdOutLinux, 'utf8'), /Reflected XSS in search query parameter/);

    // Retest after fix, observed from the Windows terminal.
    const xss = findings.find((f: any) => f.category === 'xss');
    lab.state.fixed = true;
    const retest = await json(['findings', 'retest', xss.id, '--notes', 'Fixed build verified on Windows']);
    const rtw = await run(['tasks', 'watch', retest.task.id, '--json'], 60000);
    assert.equal(rtw.code, 0, rtw.stderr);
    const rtwLines = rtw.stdout.trim().split('\n').filter(Boolean).map((l) => JSON.parse(l));
    assert.ok(rtwLines.some((x) => x.kind === 'event' && x.event.type === 'retest_result' && /FIXED/.test(x.event.message)));
    const retests = await json(['retests', 'list', '--finding', xss.id]);
    assert.equal(retests[0].verdict, 'fixed');
    assert.equal(retests[0].taskStatus, 'completed');

    // Pause/resume on Windows (Pi session persisted, child process aborted/killed/restarted).
    lab.state.fixed = false;
    mock.state.delayMs = 450;
    const ptask = await json(['tasks', 'create', '--project', project.id, '--title', 'Windows pause-resume', '--target', lab.url, '--authorized', '--authorization-note', 'Owned Windows lab', '--allow-state-changes', '--start'], 60000);
    await waitFor(async () => {
      const t = await json(['tasks', 'show', ptask.id]);
      return t.turns >= 1 ? t : null;
    }, { timeoutMs: 20000, intervalMs: 500, label: 'windows task first turn' });
    const paused = await json(['tasks', 'pause', ptask.id]);
    assert.equal(paused.status, 'paused');
    mock.state.delayMs = 0;
    const resumed = await json(['tasks', 'resume', ptask.id]);
    assert.ok(['running', 'completed'].includes(resumed.status));
    const pw = await run(['tasks', 'watch', ptask.id, '--json'], 60000);
    const pLines = pw.stdout.trim().split('\n').filter(Boolean).map((l) => JSON.parse(l));
    const pFinal = [...pLines].reverse().find((x) => x.kind === 'task' && ['completed', 'failed', 'canceled', 'stopped'].includes(x.task.status))?.task;
    assert.equal(pFinal?.status, 'completed', `windows pause/resume task failed: ${pFinal?.error}`);
    assert.equal(pFinal?.confirmedCount, 2);

    // Graceful stop returns to running loop after daemon restart (token & DB persistence).
    const stopped = await json(['stop']);
    assert.equal(stopped.stopped, true);
    assert.equal(await health(), false);
    const started2 = await json(['start']);
    assert.equal(started2.running, true);
    const afterRestart = await json(['tasks', 'show', task.id]);
    assert.equal(afterRestart.status, 'completed');
    assert.equal((await json(['providers', 'list'])).some((p: any) => p.id === provider.id && p.hasKey), true);
    await json(['stop']);
    assert.equal(await health(), false);
  } finally {
    if (await health()) await run(['stop'], 20000).catch(() => undefined);
    await mock?.close();
    await lab?.close();
    // Allow Wine server file handles to settle before cleanup; keep files when PH_WINE_KEEP=1 for inspection.
    if (process.env.PH_WINE_KEEP !== '1') {
      try { fs.rmSync(dataLin, { recursive: true, force: true }); } catch { /* ignore */ }
      try { fs.rmSync(ioDir, { recursive: true, force: true }); } catch { /* ignore */ }
    }
  }
});
