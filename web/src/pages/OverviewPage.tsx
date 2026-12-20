import { useEffect, useMemo, useRef, useState } from 'react';
import { get, errorMessage } from '../api';
import type { DashboardSummary, Finding, Task, TaskEvent } from '../../../src/shared/types';
import { Link } from '../router';
import { Icon } from '../components/Icon';
import { EmptyState, ErrorBanner, KindBadge, LoadingBlock, ProgressBar, RetestBadge, SeverityBadge, StatusBadge, VerificationBadge } from '../components/ui';
import { useLiveState, type LiveEvent } from '../live';
import { clock, fmtDate, timeAgo, truncate } from '../format';

const VERIF_ORDER = ['confirmed', 'potential', 'inconclusive', 'falsified', 'pending'];
const VERIF_COLORS: Record<string, string> = { confirmed: 'var(--green)', potential: 'var(--accent)', inconclusive: 'var(--purple)', falsified: 'var(--red)', pending: 'var(--muted)' };
const SEV_ORDER = ['critical', 'high', 'medium', 'low', 'info'];
const SEV_COLORS: Record<string, string> = { critical: 'var(--red-strong)', high: '#ff8a55', medium: 'var(--accent)', low: 'var(--blue)', info: 'var(--muted)' };

function activityText(ev: LiveEvent): { text: string; cls: string } {
  const d = ev.data as Record<string, unknown>;
  if (ev.type === 'task.event') {
    const inner = d.event as TaskEvent | undefined;
    const t = String(inner?.type ?? '');
    const cls = t.startsWith('approval') ? 'approval' : t.startsWith('retest') ? 'retest' : t.startsWith('finding') ? 'finding' : t.startsWith('verification') ? 'finding' : t.startsWith('delegation') || t.startsWith('specialist') ? 'retest' : 'task';
    return { text: `${truncate(String(inner?.source ?? 'task'), 12)} · ${truncate(String(inner?.message ?? ''), 150)}`, cls };
  }
  switch (ev.type) {
    case 'task.created': return { text: `Task created — ${d.taskId}`, cls: 'task' };
    case 'task.completed': return { text: `Task completed — ${d.taskId}`, cls: 'task' };
    case 'task.failed': return { text: `Task failed — ${d.taskId}${d.error ? ': ' + truncate(String(d.error), 90) : ''}`, cls: 'task' };
    case 'task.stopped': return { text: `Task stopped — ${d.taskId}`, cls: 'task' };
    case 'task.deleted': return { text: `Task deleted — ${d.taskId}`, cls: 'task' };
    case 'task.updated': { const t = d.task as Task | undefined; return { text: `Task ${t?.title ?? ''} → ${t?.status ?? ''} (${t?.progress ?? 0}%)`, cls: 'task' }; }
    case 'finding.created': return { text: `Candidate finding saved — ${d.findingId}`, cls: 'finding' };
    case 'finding.updated': return { text: `Finding updated — ${d.findingId}`, cls: 'finding' };
    case 'finding.verified': return { text: `Finding verdict ${String(d.verdict ?? 'recorded')} — ${d.findingId}`, cls: 'finding' };
    case 'asset.updated': return { text: `Attack surface updated — project ${d.projectId ?? ''}`, cls: 'task' };
    case 'knowledge.updated': return { text: `Project memory updated — ${d.knowledgeId ?? ''}`, cls: 'task' };
    case 'plan.updated': return { text: `Engagement plan updated — task ${d.taskId ?? ''}`, cls: 'task' };
    case 'integration.updated': return { text: `Integrations updated — ${d.webhookId ?? ''}`, cls: 'report' };
    case 'approval.created': return { text: `Operator approval requested — ${d.taskId}`, cls: 'approval' };
    case 'approval.updated': return { text: `Approval ${String(d.status ?? 'updated')} — ${d.taskId ?? ''}`, cls: 'approval' };
    case 'retest.created': return { text: `Retest requested — ${d.taskId} (finding ${d.findingId})`, cls: 'retest' };
    case 'retest.updated': return { text: `Retest ${d.status ?? d.verdict ?? 'updated'} — ${d.retestId}`, cls: 'retest' };
    case 'report.created': return { text: `Report generated — ${d.reportId}`, cls: 'report' };
    case 'report.deleted': return { text: `Report deleted — ${d.reportId}`, cls: 'report' };
    case 'provider.updated': return { text: `Provider updated — ${d.providerId}`, cls: 'task' };
    case 'project.updated': return { text: `Project updated — ${d.projectId}`, cls: 'task' };
    default: return { text: `${ev.type}`, cls: 'task' };
  }
}

export function OverviewPage() {
  const [data, setData] = useState<DashboardSummary | null>(null);
  const [error, setError] = useState('');
  const { subscribe, recentEvents } = useLiveState();
  const timerRef = useRef<number | undefined>(undefined);

  const load = () => {
    setError('');
    get<DashboardSummary>('/api/dashboard').then(setData).catch((e) => setError(errorMessage(e)));
  };
  useEffect(() => {
    load();
    const timer = window.setInterval(load, 30000);
    return () => window.clearInterval(timer);
  }, []);
  useEffect(() => {
    return subscribe((ev) => {
      if (ev.type === 'agent.delta' || ev.type === 'task.updated' && false) return;
      window.clearTimeout(timerRef.current);
      timerRef.current = window.setTimeout(load, 450);
    });
  }, [subscribe]);

  const activeTasks = useMemo(() => {
    if (!data) return 0;
    return (data.tasks.running ?? 0) + (data.tasks.waiting_approval ?? 0) + (data.tasks.stopping ?? 0);
  }, [data]);
  const activities = useMemo(() => [...recentEvents].reverse().slice(0, 16), [recentEvents]);

  if (error && !data) return <div className="page"><ErrorBanner message={error} onRetry={load} /></div>;
  if (!data) return <div className="page"><LoadingBlock label="Loading operations overview…" /></div>;

  const totalFindings = data.findings.total || 0;
  const maxSev = Math.max(1, ...SEV_ORDER.map((s) => data.findings.bySeverity[s] ?? 0));
  const maxVer = Math.max(1, ...VERIF_ORDER.map((s) => data.findings.byVerification[s] ?? 0));
  const pendingVer = data.findings.byVerification.pending ?? 0;

  return (
    <div className="page">
      <div className="hero-strip">
        <div className="hero-copy">
          <div className="eyebrow">DRIFT OPERATIONS CONSOLE</div>
          <h2>Proof over noise.</h2>
          <p>Authorized multi-agent assessments with hard scope enforcement, independent verification and operator control in real time.</p>
        </div>
        <div className="flow-steps" aria-label="Workflow">
          <span className="flow-step"><b>01</b> Scope</span><span className="flow-arrow">→</span>
          <span className="flow-step"><b>02</b> Lead + specialists</span><span className="flow-arrow">→</span>
          <span className="flow-step"><b>03</b> Independent verify</span><span className="flow-arrow">→</span>
          <span className="flow-step"><b>04</b> Retest &amp; report</span>
        </div>
      </div>

      <div className="stat-grid">
        <Link to="/tasks" className="stat-card" style={{ ['--stat-color' as string]: 'var(--cyan)', color: 'inherit' }}>
          <div className="stat-top"><span>Active tasks</span><span className="stat-icon"><Icon name="activity" size={16} /></span></div>
          <div className="stat-value">{activeTasks}</div>
          <div className="stat-meta">{data.tasks.paused ?? 0} paused · {data.tasksTotal} total tasks</div>
        </Link>
        <Link to="/findings?verification=confirmed" className="stat-card" style={{ ['--stat-color' as string]: 'var(--green)', color: 'inherit' }}>
          <div className="stat-top"><span>Confirmed findings</span><span className="stat-icon"><Icon name="shield" size={16} /></span></div>
          <div className="stat-value">{data.findings.byVerification.confirmed ?? 0}</div>
          <div className="stat-meta">{totalFindings} total findings recorded</div>
        </Link>
        <Link to="/findings?verification=pending" className="stat-card" style={{ ['--stat-color' as string]: 'var(--accent)', color: 'inherit' }}>
          <div className="stat-top"><span>Awaiting verification</span><span className="stat-icon"><Icon name="clock" size={16} /></span></div>
          <div className="stat-value">{pendingVer}</div>
          <div className="stat-meta">{data.findings.byVerification.potential ?? 0} potential · {data.findings.byVerification.falsified ?? 0} falsified</div>
        </Link>
        <Link to="/approvals" className="stat-card" style={{ ['--stat-color' as string]: 'var(--purple)', color: 'inherit' }}>
          <div className="stat-top"><span>Pending approvals</span><span className="stat-icon"><Icon name="lock" size={16} /></span></div>
          <div className="stat-value">{data.pendingApprovals}</div>
          <div className="stat-meta">{data.providers.configured}/{data.providers.total} providers configured</div>
        </Link>
      </div>

      <div className="overview-signals mb-20" aria-label="Platform intelligence">
        <Link to="/assets" className="signal-card"><span className="signal-icon"><Icon name="assets" size={16} /></span><div><span className="signal-n">{data.assetsTotal ?? 0}</span><span className="signal-l">Attack-surface assets</span></div><Icon name="chevronRight" size={14} /></Link>
        <Link to="/knowledge" className="signal-card"><span className="signal-icon"><Icon name="knowledge" size={16} /></span><div><span className="signal-n">{data.knowledgeTotal ?? 0}</span><span className="signal-l">Project memory entries</span></div><Icon name="chevronRight" size={14} /></Link>
        <Link to="/integrations" className="signal-card"><span className="signal-icon"><Icon name="integrations" size={16} /></span><div><span className="signal-n">{data.webhooks ?? 0}</span><span className="signal-l">Notification webhooks</span></div><Icon name="chevronRight" size={14} /></Link>
        <Link to="/reports" className="signal-card"><span className="signal-icon"><Icon name="reports" size={16} /></span><div><span className="signal-n">{data.reports}</span><span className="signal-l">Report files (incl. SARIF)</span></div><Icon name="chevronRight" size={14} /></Link>
      </div>

      <div className="overview-grid mb-20">
        <div className="card">
          <div className="card-header">
            <div><div className="card-title"><Icon name="tasks" size={16} /> Recent tasks</div></div>
            <Link to="/tasks" className="btn btn-ghost btn-sm">All tasks <Icon name="chevronRight" size={13} /></Link>
          </div>
          {data.recentTasks.length === 0 ? (
            <EmptyState icon="tasks" title="No tasks yet" description="Create a project, configure TokenRouter, then launch an authorized assessment." action={<Link to="/tasks/new" className="btn btn-primary btn-sm"><Icon name="plus" size={14} />Create first task</Link>} />
          ) : (
            <div className="table-wrap">
              <table className="table">
                <thead><tr><th>Task</th><th>Status</th><th>Progress</th><th>Findings</th><th>Updated</th></tr></thead>
                <tbody>
                  {data.recentTasks.map((t) => (
                    <tr key={t.id} className="clickable" onClick={() => { window.location.hash = `#/tasks/${t.id}`; }}>
                      <td><div className="cell-title">{t.title}</div><div className="cell-sub"><span className="id">{t.id}</span> · {t.projectName} {t.kind === 'retest' && <KindBadge kind="retest" />}</div></td>
                      <td><StatusBadge status={t.status} /></td>
                      <td style={{ minWidth: 110 }}><div className="row"><div style={{ width: 66 }}><ProgressBar value={t.progress} status={t.status} /></div><span className="small muted mono">{t.progress}%</span></div></td>
                      <td><span className="mono small">{t.confirmedCount ?? 0}/{t.findingsCount ?? 0}</span></td>
                      <td className="small muted nowrap">{timeAgo(t.updatedAt)}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </div>

        <div className="stack">
          <div className="card card-pad">
            <div className="between mb-12"><div className="card-title"><Icon name="findings" size={16} /> Verification breakdown</div><Link to="/findings" className="small">View all</Link></div>
            <div className="bar-list">
              {VERIF_ORDER.map((k) => (
                <Link key={k} to={`/findings?verification=${k}`} className="bar-row" style={{ color: 'inherit' }}>
                  <span className="bar-label">{k === 'pending' ? 'Pending' : k[0].toUpperCase() + k.slice(1)}</span>
                  <span className="bar-track"><span className="bar-fill" style={{ width: `${Math.round(((data.findings.byVerification[k] ?? 0) / maxVer) * 100)}%`, ['--bar-color' as string]: VERIF_COLORS[k] }} /></span>
                  <span className="bar-value">{data.findings.byVerification[k] ?? 0}</span>
                </Link>
              ))}
            </div>
            {totalFindings === 0 && <div className="small muted mt-12">No findings yet. Candidates are saved by agents with captured evidence; an independent verifier decides each verdict.</div>}
          </div>
          <div className="card card-pad">
            <div className="between mb-12"><div className="card-title"><Icon name="alert" size={16} /> Severity distribution</div><span className="small muted">{totalFindings} total</span></div>
            <div className="bar-list">
              {SEV_ORDER.map((k) => (
                <Link key={k} to={`/findings?severity=${k}`} className="bar-row" style={{ color: 'inherit' }}>
                  <span className="bar-label">{k[0].toUpperCase() + k.slice(1)}</span>
                  <span className="bar-track"><span className="bar-fill" style={{ width: `${Math.round(((data.findings.bySeverity[k] ?? 0) / maxSev) * 100)}%`, ['--bar-color' as string]: SEV_COLORS[k] }} /></span>
                  <span className="bar-value">{data.findings.bySeverity[k] ?? 0}</span>
                </Link>
              ))}
            </div>
          </div>
        </div>
      </div>

      <div className="overview-grid">
        <div className="card">
          <div className="card-header">
            <div className="card-title"><Icon name="shield" size={16} /> Latest findings</div>
            <Link to="/findings" className="btn btn-ghost btn-sm">All findings <Icon name="chevronRight" size={13} /></Link>
          </div>
          {data.recentFindings.length === 0 ? (
            <EmptyState icon="findings" title="No findings recorded" description="Findings appear here after an agent saves a candidate with evidence. Only independently verified issues are marked confirmed." />
          ) : (
            <div className="table-wrap">
              <table className="table">
                <thead><tr><th>Finding</th><th>Severity</th><th>Verification</th><th>Retest</th></tr></thead>
                <tbody>
                  {data.recentFindings.map((f: Finding) => (
                    <tr key={f.id} className="clickable" onClick={() => { window.location.hash = `#/findings/${f.id}`; }}>
                      <td><div className="cell-title">{truncate(f.title, 72)}</div><div className="cell-sub">{f.method} {truncate(f.endpoint, 58)}</div></td>
                      <td><SeverityBadge severity={f.severity} /></td>
                      <td><VerificationBadge status={f.verificationStatus} /></td>
                      <td>{f.retestState !== 'none' ? <RetestBadge state={f.retestState} /> : <span className="faint">—</span>}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </div>
        <div className="card">
          <div className="card-header"><div className="card-title"><Icon name="activity" size={16} /> Live activity</div><span className="small muted">this session</span></div>
          <div className="card-body" style={{ paddingTop: 6, paddingBottom: 8 }}>
            {activities.length === 0 ? (
              <div className="small muted" style={{ padding: '12px 0 14px' }}>Real-time events will stream here: tool calls, verification verdicts, approvals and findings.</div>
            ) : (
              <div className="activity-feed">
                {activities.map((ev) => {
                  const a = activityText(ev);
                  return (
                    <div className="activity-item" key={ev._key ?? `${ev.type}-${ev.ts}`}>
                      <span className={`activity-dot ${a.cls}`} />
                      <div className="activity-text">{a.text}</div>
                      <span className="activity-time">{clock(ev.ts ?? new Date().toISOString())}</span>
                    </div>
                  );
                })}
              </div>
            )}
          </div>
        </div>
      </div>
      <div className="small faint mt-16" style={{ textAlign: 'right' }}>Last refreshed {fmtDate(new Date().toISOString(), true)}</div>
    </div>
  );
}
