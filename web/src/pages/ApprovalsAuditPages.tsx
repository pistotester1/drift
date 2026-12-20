import { useEffect, useRef, useState } from 'react';
import { errorMessage, get, post } from '../api';
import type { Approval, AuditEntry } from '../../../src/shared/types';
import { Link } from '../router';
import { Icon } from '../components/Icon';
import { EmptyState, ErrorBanner, LoadingBlock } from '../components/ui';
import { useLiveState, useToast } from '../live';
import { fmtDate, timeAgo, titleCase, truncate } from '../format';

export function ApprovalsPage() {
  const toast = useToast();
  const { subscribe } = useLiveState();
  const [approvals, setApprovals] = useState<Approval[] | null>(null);
  const [error, setError] = useState('');
  const [filter, setFilter] = useState('');
  const [notes, setNotes] = useState<Record<string, string>>({});
  const [busy, setBusy] = useState('');
  const timer = useRef<number | undefined>(undefined);

  const load = () => {
    const qs = new URLSearchParams({ limit: '300' });
    if (filter) qs.set('status', filter);
    get<Approval[]>(`/api/approvals?${qs.toString()}`).then((a) => { setApprovals(a); setError(''); }).catch((e) => setError(errorMessage(e)));
  };
  useEffect(() => {
    load();
    const off = subscribe((ev) => {
      const d = ev.data as Record<string, unknown>;
      const inner = (d.event as { type?: string } | undefined)?.type;
      if (ev.type.startsWith('approval.') || ev.type === 'task.completed' || ev.type === 'task.failed' || ev.type === 'task.canceled' || (ev.type === 'task.event' && ['approval_requested', 'task_paused', 'task_canceled', 'approval_timeout'].includes(String(inner)))) {
        window.clearTimeout(timer.current);
        timer.current = window.setTimeout(load, 300);
      }
    });
    return () => { off(); window.clearTimeout(timer.current); };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [filter, subscribe]);

  const decide = async (a: Approval, decision: 'approve' | 'deny') => {
    setBusy(a.id);
    try {
      await post(`/api/approvals/${encodeURIComponent(a.id)}/${decision}`, { note: notes[a.id] ?? '' });
      toast.push(decision === 'approve' ? `Approved: ${a.action}` : `Denied: ${a.action}`, decision === 'approve' ? 'success' : 'info');
      setNotes((p) => ({ ...p, [a.id]: '' }));
      load();
    } catch (e) { toast.push(errorMessage(e), 'error'); load(); } finally { setBusy(''); }
  };

  const pending = approvals?.filter((a) => a.status === 'pending') ?? [];
  const resolved = approvals?.filter((a) => a.status !== 'pending') ?? [];

  return (
    <div className="page" style={{ maxWidth: 1120 }}>
      <div className="page-header">
        <div>
          <h1 className="page-title"><Icon name="approvals" size={23} /> Approvals</h1>
          <p className="page-sub">State-changing actions requested by agents wait here until an operator decides. Approvals can also be handled from the task view or terminal (<span className="mono">drift approvals list</span>).</p>
        </div>
      </div>
      {error && <ErrorBanner message={error} onRetry={load} />}
      <div className="filter-bar">
        {['', 'pending', 'approved', 'denied'].map((f) => <button key={f} className={`btn btn-sm ${filter === f ? 'btn-secondary' : 'btn-ghost'}`} onClick={() => setFilter(f)}>{f === '' ? 'All' : titleCase(f)}</button>)}
        <span className="small muted" style={{ marginLeft: 'auto' }}>{pending.length} pending · {resolved.length} decided</span>
      </div>
      {!approvals ? <LoadingBlock label="Loading approvals…" /> : (
        <>
          {pending.length > 0 && (
            <div className="mb-20">
              {pending.map((a) => (
                <div className="approval-card" key={a.id}>
                  <div className="between wrap">
                    <div style={{ minWidth: 0 }}>
                      <div className="approval-title"><Icon name="lock" size={15} style={{ verticalAlign: -2, marginRight: 6 }} />{a.action}</div>
                      <div className="approval-reason">{a.reason}</div>
                      <div className="small muted mt-4">Task: <Link to={`/tasks/${a.taskId}`}>{a.taskTitle ?? a.taskId}</Link> · <span className="mono">{a.taskId}</span> · requested {timeAgo(a.createdAt)} · <span className="mono">{a.id}</span></div>
                    </div>
                    <div className="row wrap" style={{ gap: 6 }}>{a.risk && <span className={`badge badge-${a.risk.level === 'high' ? 'high' : a.risk.level === 'medium' ? 'medium' : 'low'}`}>Risk {a.risk.level} · {a.risk.score}/100</span>}<span className="badge badge-waiting-approval">Awaiting decision</span></div>
                  </div>
                  {a.details && Object.keys(a.details).length > 0 && (
                    <details className="event-detail mt-12">
                      <summary>Inspect request details (headers redacted, body preview)</summary>
                      <pre>{JSON.stringify(a.details, null, 2)}</pre>
                    </details>
                  )}
                  <div className="approval-actions">
                    <input className="input input-sm" placeholder="Optional decision note (stored in audit log & task events)…" value={notes[a.id] ?? ''} onChange={(e) => setNotes((p) => ({ ...p, [a.id]: e.target.value }))} />
                    <button className="btn btn-success btn-sm" onClick={() => decide(a, 'approve')} disabled={busy === a.id}><Icon name="check" size={14} />Approve</button>
                    <button className="btn btn-danger btn-sm" onClick={() => decide(a, 'deny')} disabled={busy === a.id}><Icon name="x" size={14} />Deny</button>
                    <Link to={`/tasks/${a.taskId}`} className="btn btn-ghost btn-sm">Open task</Link>
                  </div>
                </div>
              ))}
            </div>
          )}
          {pending.length === 0 && filter !== 'approved' && filter !== 'denied' && (
            <div className="card mb-20"><EmptyState icon="approvals" title="No pending approvals" description="When an agent attempts a state-changing request without task-level pre-approval, it pauses here for your decision." /></div>
          )}
          {resolved.length > 0 && (
            <div className="card">
              <div className="card-header"><div className="card-title"><Icon name="history" size={16} /> Decision history</div></div>
              <div className="table-wrap">
                <table className="table">
                  <thead><tr><th>Action</th><th>Task</th><th>Decision</th><th>Note</th><th>Decided</th></tr></thead>
                  <tbody>
                    {resolved.map((a) => (
                      <tr key={a.id}>
                        <td style={{ maxWidth: 360 }}><div className="cell-title" style={{ fontSize: 13 }}>{truncate(a.action, 64)}</div><div className="cell-sub mono">{a.id}</div></td>
                        <td><Link to={`/tasks/${a.taskId}`}>{truncate(a.taskTitle ?? a.taskId, 38)}</Link></td>
                        <td><span className={`badge badge-${a.status === 'approved' ? 'confirmed' : 'denied'}`}>{titleCase(a.status)}</span></td>
                        <td className="small muted">{a.decisionNote || '—'}</td>
                        <td className="small muted nowrap">{fmtDate(a.decidedAt)}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>
          )}
        </>
      )}
    </div>
  );
}

export function AuditPage() {
  const [entries, setEntries] = useState<AuditEntry[] | null>(null);
  const [error, setError] = useState('');
  const [search, setSearch] = useState('');
  const { subscribe } = useLiveState();
  const timer = useRef<number | undefined>(undefined);
  const load = () => get<AuditEntry[]>('/api/audit?limit=400').then((e) => { setEntries(e); setError(''); }).catch((e) => setError(errorMessage(e)));
  useEffect(() => {
    load();
    const off = subscribe((ev) => {
      if (ev.type === 'agent.delta' || ev.type === 'task.event' || ev.type === 'task.updated') return;
      window.clearTimeout(timer.current);
      timer.current = window.setTimeout(load, 900);
    });
    return () => { off(); window.clearTimeout(timer.current); };
  }, [subscribe]);
  const filtered = (entries ?? []).filter((e) => !search || `${e.actor} ${e.action} ${e.entityType} ${e.entityId} ${JSON.stringify(e.detail ?? {})}`.toLowerCase().includes(search.toLowerCase()));

  return (
    <div className="page">
      <div className="page-header">
        <div>
          <h1 className="page-title"><Icon name="audit" size={23} /> Audit log</h1>
          <p className="page-sub">Operator and system actions: task lifecycle, approvals, provider changes, finding triage, manual verification overrides, retests and reports. Secret material is never written to the audit log.</p>
        </div>
        <div className="header-actions"><button className="btn btn-secondary" onClick={load}><Icon name="refresh" size={15} />Refresh</button></div>
      </div>
      {error && <ErrorBanner message={error} onRetry={load} />}
      <div className="filter-bar"><div className="search-box"><span className="search-icon"><Icon name="search" size={15} /></span><input className="input" placeholder="Filter actor, action, entity, detail…" value={search} onChange={(e) => setSearch(e.target.value)} /></div><span className="small muted" style={{ marginLeft: 'auto' }}>{filtered.length} of {entries?.length ?? 0} entries</span></div>
      <div className="card">
        {!entries ? <LoadingBlock label="Loading audit log…" /> : filtered.length === 0 ? <EmptyState icon="audit" title="No audit entries match" description="Operator actions will be recorded here with timestamps and details." /> : (
          <div className="table-wrap">
            <table className="table">
              <thead><tr><th>Time</th><th>Actor</th><th>Action</th><th>Entity</th><th>Details</th></tr></thead>
              <tbody>
                {filtered.map((e) => (
                  <tr key={e.id}>
                    <td className="small muted nowrap mono">{fmtDate(e.ts, true)}</td>
                    <td><span className="badge badge-neutral">{e.actor}</span></td>
                    <td><span className="mono small">{e.action}</span></td>
                    <td><div className="small">{e.entityType}</div><div className="tiny mono faint">{e.entityId}</div></td>
                    <td style={{ maxWidth: 480 }}><span className="small muted break">{e.detail ? truncate(JSON.stringify(e.detail), 180) : '—'}</span></td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </div>
  );
}
