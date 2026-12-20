import { useCallback, useEffect, useState } from 'react';
import { errorMessage, get } from '../api';
import { Link } from '../router';
import { Icon } from '../components/Icon';
import { ErrorBanner, InfoBanner, LoadingBlock } from '../components/ui';
import { useLiveState } from '../live';
import { fmtDate, timeAgo, titleCase, truncate } from '../format';

interface HealthCheck { id: string; label: string; status: 'ok' | 'warn' | 'fail'; detail: string; optional?: boolean }
interface Health {
  ok: boolean;
  timestamp: string;
  version: string;
  platform: string;
  arch: string;
  node: string;
  pid: number;
  uptimeSeconds: number;
  memory: { rssBytes: number; heapUsedBytes: number; heapTotalBytes: number };
  storage: { dataDir?: string; totalBytes?: number; freeBytes?: number; usedPercent?: number; dbBytes?: number; walBytes?: number };
  checks: HealthCheck[];
  recentErrors: Array<{ id: number; taskId: string; ts: string; message: string }>;
  counts: { activeRuns: number; tasks: Record<string, number>; pendingApprovals: number; providers: { total: number; configured: number }; webhooks: number; assets: number; knowledge: number };
  externalTools: Array<{ name: string; version: string }>;
}

function fmtBytes(n: number | undefined): string {
  if (n === undefined || Number.isNaN(n)) return '—';
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(0)} KB`;
  if (n < 1024 * 1024 * 1024) return `${(n / 1024 / 1024).toFixed(1)} MB`;
  return `${(n / 1024 / 1024 / 1024).toFixed(2)} GB`;
}

function fmtUptime(s: number): string {
  const d = Math.floor(s / 86400);
  const h = Math.floor((s % 86400) / 3600);
  const m = Math.floor((s % 3600) / 60);
  if (d) return `${d}d ${h}h ${m}m`;
  if (h) return `${h}h ${m}m`;
  return `${m}m ${s % 60}s`;
}

export function SystemHealthPage() {
  const [health, setHealth] = useState<Health | null>(null);
  const [error, setError] = useState('');
  const [busy, setBusy] = useState(false);
  const { subscribe } = useLiveState();

  const load = useCallback((quiet = false) => {
    if (!quiet) setBusy(true);
    get<Health>('/api/system/health').then((h) => { setHealth(h); setError(''); }).catch((e) => { if (!quiet) setError(errorMessage(e)); }).finally(() => setBusy(false));
  }, []);
  useEffect(() => {
    load(true);
    const timer = window.setInterval(() => load(true), 15000);
    return () => window.clearInterval(timer);
  }, [load]);
  useEffect(() => {
    return subscribe((ev) => {
      if (['task.completed', 'task.failed', 'approval.created', 'knowledge.updated', 'asset.updated'].includes(ev.type)) {
        const t = window.setTimeout(() => load(true), 1000);
        return () => window.clearTimeout(t);
      }
    });
  }, [subscribe, load]);

  if (error && !health) return <div className="page"><ErrorBanner message={error} onRetry={() => load()} /></div>;
  if (!health) return <div className="page"><LoadingBlock label="Running diagnostics…" /></div>;

  const fails = health.checks.filter((c) => c.status === 'fail');
  const warns = health.checks.filter((c) => c.status === 'warn');
  const used = health.storage.usedPercent ?? 0;
  const taskTotal = Object.values(health.counts.tasks ?? {}).reduce((a, b) => a + Number(b), 0);

  return (
    <div className="page">
      <div className="page-header">
        <div>
          <h1 className="page-title"><Icon name="health" size={23} /> System health</h1>
          <p className="page-sub">Live diagnostics for the local DRIFT runtime: database integrity, agent harness, browser, providers, storage, webhooks and recent errors. No telemetry leaves this machine.</p>
        </div>
        <div className="header-actions">
          <Link to="/settings" className="btn btn-secondary"><Icon name="settings" size={15} />Settings</Link>
          <button className="btn btn-primary" onClick={() => load()} disabled={busy}>{busy ? <span className="spinner" /> : <Icon name="refresh" size={15} />}Run checks</button>
        </div>
      </div>
      {error && <ErrorBanner message={error} onRetry={() => load()} />}

      <div className={`health-hero ${health.ok ? (warns.length ? 'warn' : 'ok') : 'fail'}`}>
        <div className="health-hero-icon"><Icon name={health.ok ? (warns.length ? 'alert' : 'shield') : 'alert'} size={26} /></div>
        <div className="grow">
          <div className="health-hero-title">{health.ok ? (warns.length ? 'Operational with warnings' : 'All primary systems operational') : 'Attention required'}</div>
          <div className="health-hero-sub">DRIFT v{health.version} · {health.platform}/{health.arch} · Node {health.node} · PID {health.pid} · up {fmtUptime(health.uptimeSeconds)} · last checked {timeAgo(health.timestamp)}</div>
        </div>
        <div className="health-hero-counts">
          <span><b>{health.counts.activeRuns}</b> active runs</span>
          <span><b>{health.counts.pendingApprovals}</b> pending approvals</span>
          <span><b>{health.recentErrors.length}</b> recent errors</span>
        </div>
      </div>

      <div className="health-grid">
        <div className="stack">
          <div className="card">
            <div className="card-header"><div className="card-title"><Icon name="shield" size={16} /> Diagnostics</div><span className="small muted">{health.checks.filter((c) => c.status === 'ok').length}/{health.checks.length} passing</span></div>
            <div className="health-checks">
              {health.checks.map((c) => (
                <div className={`health-check status-${c.status}`} key={c.id}>
                  <span className="health-check-mark">{c.status === 'ok' ? <Icon name="check" size={15} /> : c.status === 'warn' ? <Icon name="alert" size={15} /> : <Icon name="x" size={15} />}</span>
                  <div className="grow">
                    <div className="row wrap"><b>{c.label}</b>{c.optional && <span className="badge badge-outline">optional</span>}<span className={`badge badge-${c.status === 'ok' ? 'confirmed' : c.status === 'warn' ? 'potential' : 'failed'}`}>{titleCase(c.status)}</span></div>
                    <div className="small muted mono break mt-4">{c.detail}</div>
                  </div>
                </div>
              ))}
            </div>
          </div>

          <div className="card">
            <div className="card-header"><div className="card-title"><Icon name="alert" size={16} /> Recent task errors</div><span className="small muted">latest 12 across all tasks</span></div>
            {health.recentErrors.length === 0 ? <div className="card-body small muted">No error-level task events recorded. Failed runs and tool failures will surface here for triage.</div> : (
              <div className="table-wrap">
                <table className="table">
                  <thead><tr><th>Time</th><th>Task</th><th>Error</th></tr></thead>
                  <tbody>
                    {health.recentErrors.map((e) => (
                      <tr key={e.id}>
                        <td className="small muted mono nowrap">{fmtDate(e.ts, true)}</td>
                        <td><Link to={`/tasks/${e.taskId}`} className="mono small">{e.taskId}</Link></td>
                        <td className="small" style={{ color: 'var(--red)' }}>{truncate(e.message, 160)}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </div>
        </div>

        <div className="stack">
          <div className="card card-pad">
            <div className="section-title"><Icon name="cpu" size={14} /> Runtime counts</div>
            <div className="health-stat-grid">
              <div><span className="n">{taskTotal}</span><span className="l">Tasks</span></div>
              <div><span className="n">{health.counts.assets}</span><span className="l">Assets</span></div>
              <div><span className="n">{health.counts.knowledge}</span><span className="l">Memory entries</span></div>
              <div><span className="n">{health.counts.webhooks}</span><span className="l">Webhooks</span></div>
              <div><span className="n">{health.counts.providers.configured}/{health.counts.providers.total}</span><span className="l">Providers ready</span></div>
              <div><span className="n">{health.counts.activeRuns}</span><span className="l">Active agents</span></div>
            </div>
          </div>

          <div className="card card-pad">
            <div className="section-title"><Icon name="history" size={14} /> Storage</div>
            <div className="storage-bar"><span style={{ width: `${Math.min(100, used)}%`, background: used >= 95 ? 'var(--red)' : used >= 85 ? 'var(--yellow)' : 'var(--accent)' }} /></div>
            <div className="between small mt-8"><span><b>{used}%</b> used</span><span className="muted">{fmtBytes(health.storage.freeBytes)} free of {fmtBytes(health.storage.totalBytes)}</span></div>
            <dl className="kv mt-12">
              <dt>Data directory</dt><dd className="mono tiny break">{health.storage.dataDir ?? '—'}</dd>
              <dt>SQLite database</dt><dd>{fmtBytes(health.storage.dbBytes)}</dd>
              <dt>WAL journal</dt><dd>{fmtBytes(health.storage.walBytes)}</dd>
            </dl>
            {used >= 90 && <div className="mt-12"><InfoBanner kind="warn">The data disk is nearly full. Free space before launching large assessments; automatic reports and evidence artifacts need room to write.</InfoBanner></div>}
          </div>

          <div className="card card-pad">
            <div className="section-title"><Icon name="activity" size={14} /> Process memory</div>
            <dl className="kv">
              <dt>Resident set (RSS)</dt><dd>{fmtBytes(health.memory.rssBytes)}</dd>
              <dt>Heap used / total</dt><dd>{fmtBytes(health.memory.heapUsedBytes)} / {fmtBytes(health.memory.heapTotalBytes)}</dd>
              <dt>Uptime</dt><dd>{fmtUptime(health.uptimeSeconds)}</dd>
              <dt>Last check</dt><dd>{fmtDate(health.timestamp, true)}</dd>
            </dl>
          </div>

          <div className="card card-pad">
            <div className="section-title"><Icon name="tools" size={14} /> Optional binaries detected</div>
            {health.externalTools.length === 0 ? <div className="small muted">No optional security binaries detected on PATH. DRIFT's built-in tools work without them.</div> : (
              <div className="tag-row">{health.externalTools.map((t) => <span className="chip" key={t.name}>{t.name}{t.version ? ` ${t.version}` : ''}</span>)}</div>
            )}
            <div className="row wrap mt-12"><Link to="/tools" className="btn btn-secondary btn-sm"><Icon name="tools" size={14} />Tool catalog</Link><Link to="/audit" className="btn btn-ghost btn-sm"><Icon name="audit" size={14} />Audit log</Link></div>
          </div>
        </div>
      </div>
    </div>
  );
}
