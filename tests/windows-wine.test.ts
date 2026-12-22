// Real win32 runtime validation using Windows Node.js under Wine (Linux compatibility layer).
// Skipped unless DRIFT_WINE_TEST=1 and the Wine/Windows Node paths are provided. See docs/WINDOWS_TESTING.md.
import test from 'node:test';
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { createMockLlm, type MockLlm } from './helpers/mock-llm.js';
import { createLab, type Lab } from './helpers/lab.js';
import { freePort, waitFor } from './helpers/harness.js';

const enabled = process.env.DRIFT_WINE_TEST === '1' && Boolean(process.env.DRIFT_WINE_PREFIX) && Boolean(process.env.DRIFT_WIN_NODE);
const wineBin = process.env.DRIFT_WINE_BIN || '/usr/lib/wine/wine64';
const winNode = process.env.DRIFT_WIN_NODE || '';
const winePrefix = process.env.DRIFT_WINE_PREFIX || '';
const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..', '..');

function toWin(p: string): string {
  return 'Z:' + path.resolve(p).replace(/\//g, '\\');
}

test('Windows (win32 Node under Wine): daemon, providers, project, Pi task, verification, retest, v2 CLI parity, pause/resume, reports, stop', { skip: !enabled ? 'Set DRIFT_WINE_TEST=1, DRIFT_WINE_PREFIX and DRIFT_WIN_NODE to run' : false, timeout: 320000 }, async () => {
  let lab: Lab | undefined;
  let mock: MockLlm | undefined;
  const dataLin = `/var/tmp/drift-wine-test-${process.pid}`;
  fs.rmSync(dataLin, { recursive: true, force: true });
  fs.mkdirSync(dataLin, { recursive: true });
  const winData = toWin(dataLin);
  const winBin = toWin(path.join(root, 'bin', 'drift.js'));
  const port = await freePort();
  const baseUrl = `http://127.0.0.1:${port}`;
  const ioDir = `/var/tmp/drift-wine-io-${process.pid}`;
  fs.mkdirSync(ioDir, { recursive: true });
  let calls = 0;

  const run = async (args: string[], timeoutMs = 60000): Promise<{ code: number | null; stdout: string; stderr: string }> => {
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
    assert.equal(res.code, 0, `wine drift ${args.join(' ')} failed (${res.code}):\n${res.stderr.slice(0, 500)}\n${res.stdout.slice(0, 500)}`);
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
    assert.equal(status.node, process.env.DRIFT_WIN_NODE_VERSION || 'v22.23.3');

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
    const watch = await run(['tasks', 'watch', task.id, '--json'], 90000);
    assert.equal(watch.code, 0, watch.stderr);
    const watchLines = watch.stdout.trim().split('\n').filter(Boolean).map((l) => JSON.parse(l));
    const final = [...watchLines].reverse().find((x) => x.kind === 'task' && ['completed', 'failed', 'canceled', 'stopped'].includes(x.task.status))?.task;
    assert.equal(final?.status, 'completed', `task failed: ${final?.error}`);
    const findings = await json(['findings', 'list', '--task', task.id]);
    assert.equal(findings.length, 2);
    assert.ok(findings.every((f: any) => f.verificationStatus === 'confirmed'));
    // Reports exist on Windows filesystem layout
    const reports = await json(['reports', 'list', '--task', task.id]);
    assert.deepEqual(reports.map((r: any) => r.format).sort(), ['html', 'json', 'markdown', 'sarif']);
    const md = reports.find((r: any) => r.format === 'markdown');
    const mdOutLinux = path.join(ioDir, 'win-report.md');
    const dl = await json(['reports', 'download', md.id, '--out', toWin(mdOutLinux)]);
    assert.equal(dl.ok, true);
    assert.match(fs.readFileSync(mdOutLinux, 'utf8'), /Reflected XSS in search query parameter/);

    // Retest after fix, observed from the Windows terminal.
    const xss = findings.find((f: any) => f.category === 'xss');
    lab.state.fixed = true;
    const retest = await json(['findings', 'retest', xss.id, '--notes', 'Fixed build verified on Windows']);
    const rtw = await run(['tasks', 'watch', retest.task.id, '--json'], 90000);
    assert.equal(rtw.code, 0, rtw.stderr);
    const rtwLines = rtw.stdout.trim().split('\n').filter(Boolean).map((l) => JSON.parse(l));
    assert.ok(rtwLines.some((x) => x.kind === 'event' && x.event.type === 'retest_result' && /FIXED/.test(x.event.message)));
    const retests = await json(['retests', 'list', '--finding', xss.id]);
    assert.equal(retests[0].verdict, 'fixed');
    assert.equal(retests[0].taskStatus, 'completed');

    // v2 capability checks on the win32 runtime: catalog, playbooks, assets, knowledge, plan, integrity, SARIF.
    const agents = await json(['agents']);
    assert.equal(agents.catalog.specialists.length, 14);
    const tools = await json(['tools']);
    assert.ok(tools.catalog.tools.some((t: any) => t.name === 'drift_delegate'));
    const skill = await json(['skills', 'show', 'authz-testing']);
    assert.match(skill.content, /access matrix/i);
    const assetsSummary = await json(['assets', 'summary', '--project', project.id]);
    assert.ok(assetsSummary.total >= 1);
    const assetsList = await json(['assets', 'list', '--project', project.id, '--type', 'endpoint']);
    assert.ok(assetsList.length >= 1);
    const kAdd = await json(['knowledge', 'add', '--project', project.id, '--title', 'Windows memory', '--content', 'Stored under win32 Node.', '--category', 'technology', '--key', 'win-stack']);
    const kUpd = await json(['knowledge', 'update', kAdd.id, '--content', 'Updated under win32 Node.', '--confidence', 'high']);
    assert.equal(kUpd.confidence, 'high');
    assert.match(kUpd.content, /Updated under win32 Node/);
    assert.equal((await json(['knowledge', 'delete', kAdd.id])).ok, true);
    const planAdd = await json(['plan', 'add', task.id, 'Windows plan item', '--phase', 'testing', '--priority', '1']);
    const planUpd = await json(['plan', 'update', task.id, planAdd.item.id, '--status', 'done']);
    assert.equal(planUpd.item.status, 'done');
    assert.equal((await json(['plan', 'delete', task.id, planAdd.item.id])).ok, true);
    const integrity = await json(['findings', 'integrity', xss.id]);
    assert.equal(integrity.ok, true);
    assert.ok(integrity.items.length >= 2);
    const sarifCreated = await json(['reports', 'create', '--task', task.id, '--format', 'sarif']);
    assert.equal(sarifCreated.length, 1);
    const sarifShown = await json(['reports', 'show', sarifCreated[0].id]);
    assert.equal(JSON.parse(sarifShown.content).runs[0].tool.driver.name, 'DRIFT');
    const sarifOutLinux = path.join(ioDir, 'win-report.sarif');
    const sarifDl = await json(['reports', 'download', sarifCreated[0].id, '--out', toWin(sarifOutLinux)]);
    assert.equal(sarifDl.format, 'sarif');
    assert.equal(JSON.parse(fs.readFileSync(sarifOutLinux, 'utf8')).version, '2.1.0');

    // v3 capability checks on win32 runtime: limits, coverage/runs/traffic, evidence manifests, adapters, health.
    const settingsWin = await json(['settings', 'set', '--max-requests-per-task', '900', '--max-tool-calls', '900']);
    assert.equal(settingsWin.limits.maxRequestsPerTask, 900);
    assert.equal(settingsWin.limits.maxToolCalls, 900);
    const runsWin = await json(['tasks', 'runs', task.id]);
    assert.ok(runsWin.length >= 3);
    assert.ok(runsWin.some((r: any) => r.role === 'verifier' && r.status === 'completed'));
    const trafficWin = await json(['tasks', 'traffic', task.id, '--limit', '30']);
    assert.ok(trafficWin.length >= 1);
    assert.ok(trafficWin.some((r: any) => r.toolName));
    const coverageWin = await json(['tasks', 'coverage', task.id]);
    assert.ok(coverageWin.summary.total >= 1);
    const manifestWin = await json(['evidence', 'create', task.id]);
    assert.match(manifestWin.digest, /^[a-f0-9]{64}$/);
    assert.match(manifestWin.signature, /^[a-f0-9]{64}$/);
    const manifestsWin = await json(['evidence', 'list', task.id]);
    assert.equal(manifestsWin.length, 1);
    const verifyWin = await json(['evidence', 'verify', manifestWin.id, '--live']);
    assert.equal(verifyWin.ok, true);
    assert.equal(verifyWin.liveValid, true);
    const adaptersWin = await json(['adapters', 'list']);
    assert.equal(adaptersWin.adapters.length, 9);
    const healthWin = await json(['system', 'health']);
    assert.equal(healthWin.version, '0.6.0');
    assert.ok(healthWin.governor && healthWin.governor.limits);
    assert.ok(Array.isArray(healthWin.adapters) && healthWin.adapters.length === 9);
    assert.ok(Number.isFinite(healthWin.counts.toolExecutions));
    const edgesWin = await json(['assets', 'edges', '--project', project.id]);
    assert.ok(Array.isArray(edgesWin));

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
    const pw = await run(['tasks', 'watch', ptask.id, '--json'], 90000);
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
    // Allow Wine server file handles to settle before cleanup; keep files when DRIFT_WINE_KEEP=1 for inspection.
    if (process.env.DRIFT_WINE_KEEP !== '1') {
      try { fs.rmSync(dataLin, { recursive: true, force: true }); } catch { /* ignore */ }
      try { fs.rmSync(ioDir, { recursive: true, force: true }); } catch { /* ignore */ }
    }
  }
});
