// Reproducible competitor comparison harness (ARTEX / Strix) for Milestone 0.3.0.
// This harness never invents competitor precision/recall/cost metrics. It records availability probes,
// explicit execution status and bounded/redacted raw output. Scores remain null unless a validated parser
// and common run are configured by the operator.
import { spawn } from 'node:child_process';

export interface CommandResult {
  ok: boolean;
  exitCode: number | null;
  stdout: string;
  stderr: string;
  durationMs: number;
  error?: string;
  timedOut?: boolean;
}
export type CommandRunner = (argv: string[], opts?: { timeoutMs?: number; env?: NodeJS.ProcessEnv }) => Promise<CommandResult>;

export interface CompetitorProbeOptions {
  runner?: CommandRunner;
  env?: NodeJS.ProcessEnv;
  targetUrl?: string;
  timeoutMs?: number;
}

export interface CompetitorResult {
  id: string;
  name: string;
  available: boolean;
  versionOrImage: string;
  availabilityProbe: { argv: string[]; ok: boolean; exitCode: number | null; durationMs: number; stdoutPreview: string; stderrPreview: string; error?: string };
  scanExecuted: boolean;
  scanReason: string;
  scan?: { argvPreview: string[]; ok: boolean; exitCode: number | null; durationMs: number; stdoutPreview: string; stderrPreview: string; timedOut?: boolean };
  metrics: null;
  reportedFindings: null;
  limitations: string[];
}

export interface CompetitorReport {
  executed: boolean;
  method: 'availability-probe-and-optional-operator-command';
  targetUrl: string;
  protocol: {
    intendedComparison: string;
    metricsDefinition: string[];
    fairnessRequirements: string[];
  };
  competitors: CompetitorResult[];
  note: string;
  limitations: string[];
  generatedAt: string;
}

const SECRET_PATTERNS: RegExp[] = [/sk-[A-Za-z0-9_-]{8,}/g, /Bearer\s+[A-Za-z0-9._-]{8,}/gi];

export function redactCompetitorText(value: string, max = 600): string {
  let out = String(value ?? '');
  for (const re of SECRET_PATTERNS) out = out.replace(re, '[REDACTED]');
  return out.replace(/\s+/g, ' ').trim().slice(0, max);
}

export function defaultCommandRunner(): CommandRunner {
  return (argv, opts = {}) => new Promise((resolve) => {
    const started = Date.now();
    if (!argv.length) { resolve({ ok: false, exitCode: null, stdout: '', stderr: '', durationMs: 0, error: 'empty command' }); return; }
    let stdout = ''; let stderr = ''; let timedOut = false; let settled = false;
    let child: ReturnType<typeof spawn>;
    try {
      child = spawn(argv[0]!, argv.slice(1), { shell: false, env: opts.env ?? process.env, stdio: ['ignore', 'pipe', 'pipe'], windowsHide: true });
    } catch (err) {
      resolve({ ok: false, exitCode: null, stdout: '', stderr: '', durationMs: Date.now() - started, error: (err as Error).message });
      return;
    }
    const finish = (exitCode: number | null, error?: string) => {
      if (settled) return; settled = true;
      clearTimeout(timer);
      resolve({ ok: !error && !timedOut && exitCode === 0, exitCode, stdout: stdout.slice(0, 16384), stderr: stderr.slice(0, 16384), durationMs: Date.now() - started, error: error ?? (timedOut ? 'timed out' : undefined), ...(timedOut ? { timedOut: true } : {}) });
    };
    const timer = setTimeout(() => { timedOut = true; try { child.kill('SIGKILL'); } catch { /* ignore */ } finish(null, 'timed out'); }, Math.max(1000, Math.min(120000, opts.timeoutMs ?? 20000)));
    timer.unref?.();
    child.stdout?.on('data', (c: Buffer) => { if (stdout.length < 16384) stdout += c.toString('utf8'); });
    child.stderr?.on('data', (c: Buffer) => { if (stderr.length < 16384) stderr += c.toString('utf8'); });
    child.on('error', (err) => finish(null, err.message));
    child.on('close', (code) => finish(code));
  });
}

function parseOperatorArgv(env: NodeJS.ProcessEnv, key: string): string[] | null {
  const raw = String(env[key] ?? '').trim();
  if (!raw) return null;
  try {
    const parsed = JSON.parse(raw) as unknown;
    if (Array.isArray(parsed) && parsed.length > 0 && parsed.every((x) => typeof x === 'string' && x.length > 0)) return parsed as string[];
  } catch { /* fall through */ }
  return null;
}

export async function runCompetitorComparison03(opts: CompetitorProbeOptions = {}): Promise<CompetitorReport> {
  const runner = opts.runner ?? defaultCommandRunner();
  const env = opts.env ?? process.env;
  const targetUrl = opts.targetUrl || 'http://127.0.0.1:3000 (authorized local OWASP Juice Shop / benchmark lab)';
  const timeoutMs = opts.timeoutMs ?? 20000;
  const competitors: CompetitorResult[] = [];

  // ARTEX: image present in some environments; probe --help only. No scan without explicit operator argv.
  {
    const argv = ['docker', 'run', '--rm', 'ghcr.io/baarai/artex:0.7.2', '--help'];
    const probe = await runner(argv, { timeoutMs, env });
    const available = probe.ok && /Usage of .*artex/i.test(`${probe.stdout}\n${probe.stderr}`);
    const runArgv = parseOperatorArgv(env, 'ARTEX_RUN_ARGV_JSON');
    let scan: CompetitorResult['scan'];
    if (runArgv) {
      const res = await runner(runArgv, { timeoutMs: Math.max(timeoutMs, 120000), env });
      scan = { argvPreview: [runArgv[0]!, ...runArgv.slice(1).map((a) => redactCompetitorText(a, 120))].slice(0, 8), ok: res.ok, exitCode: res.exitCode, durationMs: res.durationMs, stdoutPreview: redactCompetitorText(res.stdout), stderrPreview: redactCompetitorText(res.stderr), ...(res.timedOut ? { timedOut: true } : {}) };
    }
    competitors.push({
      id: 'artex',
      name: 'ARTEX',
      available,
      versionOrImage: 'ghcr.io/baarai/artex:0.7.2',
      availabilityProbe: { argv, ok: probe.ok, exitCode: probe.exitCode, durationMs: probe.durationMs, stdoutPreview: redactCompetitorText(probe.stdout, 300), stderrPreview: redactCompetitorText(probe.stderr, 300), ...(probe.error ? { error: redactCompetitorText(probe.error, 200) } : {}) },
      scanExecuted: Boolean(scan?.ok),
      scanReason: scan ? (scan.ok ? 'operator-configured ARTEX_RUN_ARGV_JSON executed; raw output recorded; no standardized metrics parsed' : 'operator-configured ARTEX_RUN_ARGV_JSON failed or timed out; no metrics reported') : (available ? 'ARTEX availability probe succeeded, but no scan was executed because ARTEX_RUN_ARGV_JSON is not configured (requires provider/config and authorized target command)' : `ARTEX unavailable: ${probe.error ?? `probe exit ${probe.exitCode}`}`),
      ...(scan ? { scan } : {}),
      metrics: null,
      reportedFindings: null,
      limitations: ['Availability probe is not a scan score. No competitor precision/recall/cost metric is fabricated.', 'A fair run requires the same authorized target scope, budget, model/provider configuration and validated finding parser; configure ARTEX_RUN_ARGV_JSON and review raw output.'],
    });
  }

  // Strix: probe installed CLI if present; otherwise report unavailable honestly.
  {
    const argv = ['strix', '--version'];
    const probe = await runner(argv, { timeoutMs: Math.min(timeoutMs, 8000), env });
    const available = probe.ok && `${probe.stdout}${probe.stderr}`.trim().length > 0;
    const runArgv = parseOperatorArgv(env, 'STRIX_RUN_ARGV_JSON');
    let scan: CompetitorResult['scan'];
    if (runArgv) {
      const res = await runner(runArgv, { timeoutMs: Math.max(timeoutMs, 120000), env });
      scan = { argvPreview: [runArgv[0]!, ...runArgv.slice(1).map((a) => redactCompetitorText(a, 120))].slice(0, 8), ok: res.ok, exitCode: res.exitCode, durationMs: res.durationMs, stdoutPreview: redactCompetitorText(res.stdout), stderrPreview: redactCompetitorText(res.stderr), ...(res.timedOut ? { timedOut: true } : {}) };
    }
    competitors.push({
      id: 'strix',
      name: 'Strix',
      available,
      versionOrImage: available ? redactCompetitorText(probe.stdout || probe.stderr, 120) : 'not installed',
      availabilityProbe: { argv, ok: probe.ok, exitCode: probe.exitCode, durationMs: probe.durationMs, stdoutPreview: redactCompetitorText(probe.stdout, 300), stderrPreview: redactCompetitorText(probe.stderr, 300), ...(probe.error ? { error: redactCompetitorText(probe.error, 200) } : {}) },
      scanExecuted: Boolean(scan?.ok),
      scanReason: scan ? (scan.ok ? 'operator-configured STRIX_RUN_ARGV_JSON executed; raw output recorded; no standardized metrics parsed' : 'operator-configured STRIX_RUN_ARGV_JSON failed or timed out; no metrics reported') : (available ? 'Strix CLI detected, but no scan was executed because STRIX_RUN_ARGV_JSON is not configured' : `Strix unavailable: ${probe.error ?? `probe exit ${probe.exitCode ?? 'n/a'}`}`),
      ...(scan ? { scan } : {}),
      metrics: null,
      reportedFindings: null,
      limitations: ['No Strix scores are reported because no configured scan/parser executed.', 'Operator can supply STRIX_RUN_ARGV_JSON for a reproducible authorized comparison; raw output only until a validated parser exists.'],
    });
  }

  return {
    executed: competitors.some((c) => c.scanExecuted),
    method: 'availability-probe-and-optional-operator-command',
    targetUrl,
    protocol: {
      intendedComparison: 'Same authorized local target (OWASP Juice Shop or deterministic benchmark lab), same scope/budget/time window, separate deterministic and live datasets, raw artifacts retained; never blend competitor and DRIFT metrics.',
      metricsDefinition: ['precision', 'recall', 'false-positive rate', 'evidence/verification validity', 'runtime and request/token cost', 'reproducibility'],
      fairnessRequirements: ['identical target state and scope', 'same time/request/turn budget', 'same identity/test accounts', 'raw output validation with a reviewed parser', 'no invented/missing scores'],
    },
    competitors,
    note: 'This report contains availability probes and optional raw operator-configurable command output only. No ARTEX/Strix precision/recall/cost score is computed or invented; metrics and reportedFindings are explicitly null.',
    limitations: ['Competitor scans require operator-provided commands/configuration and a validated shared parser; unavailable competitors are reported honestly as not executed.', 'Availability of a container/CLI is not evidence of comparative performance.'],
    generatedAt: new Date().toISOString(),
  };
}
