import { useCallback, useEffect, useState } from 'react';
import { errorMessage, get, post } from '../api';
import { Link } from '../router';
import { Icon } from '../components/Icon';
import { EmptyState, ErrorBanner, InfoBanner, LoadingBlock, SeverityBadge } from '../components/ui';
import { useLiveState, useToast } from '../live';
import { fmtDate, timeAgo, titleCase, truncate } from '../format';

const STATUS_COLOR: Record<string, string> = { proposed: 'neutral', testing: 'running', demonstrated: 'confirmed', not_demonstrated: 'neutral', inconclusive: 'medium', blocked: 'high' };

export function ImpactsPage() {
  const toast = useToast();
  const { subscribe } = useLiveState();
  const [items, setItems] = useState<any[] | null>(null);
  const [tasks, setTasks] = useState<any[]>([]);
  const [selected, setSelected] = useState<any | null>(null);
  const [status, setStatus] = useState('');
  const [proposeTask, setProposeTask] = useState('');
  const [busy, setBusy] = useState('');
  const [error, setError] = useState('');

  const load = useCallback(() => {
    const qs = new URLSearchParams();
    if (status) qs.set('status', status);
    get<any[]>(`/api/impact-assessments?${qs.toString()}`).then(setItems).catch((e) => setError(errorMessage(e)));
  }, [status]);
  useEffect(() => { load(); }, [load]);
  useEffect(() => { get<any[]>('/api/tasks?limit=100').then(setTasks).catch(() => undefined); }, []);
  useEffect(() => {
    let timer: number | undefined;
    const off = subscribe((ev) => {
      if (!ev.type.startsWith('impact.')) return;
      window.clearTimeout(timer);
      timer = window.setTimeout(load, 500);
    });
    return () => { off(); window.clearTimeout(timer); };
  }, [subscribe, load]);

  const open = async (id: string) => {
    try { setSelected(await get<any>(`/api/impact-assessments/${encodeURIComponent(id)}`)); setError(''); }
    catch (e) { setError(errorMessage(e)); }
  };
  const propose = async () => {
    if (!proposeTask) return;
    setBusy('propose');
    try {
      const res = await post<any>(`/api/tasks/${encodeURIComponent(proposeTask)}/impacts/propose`, {});
      toast.push(`Impact hypotheses evaluated: ${res.created?.length ?? 0} new`, 'success');
      await load();
    } catch (e) { toast.push(errorMessage(e), 'error'); } finally { setBusy(''); }
  };

  return (
    <div className="page">
      <div className="page-header">
        <div>
          <h1 className="page-title"><Icon name="impact" size={23} /> Impact &amp; escalation assessments</h1>
          <p className="page-sub">After a finding is promoted, ranked escalation hypotheses are proposed using available target context — coverage identities/roles/tenants, asset technologies, observed controls (HttpOnly/CSP/CSRF/rate limits), workflow/object/sensitivity hints and related verified findings/chains. A dedicated impact-escalation specialist explores only controlled, authorized escalation paths; severity is increased only when fresh relevant session-owned evidence demonstrates the applicable impact with a consistent higher advisory severity; otherwise the assessment records not_demonstrated/inconclusive/blocked and limitations honestly. State-changing steps follow approval policy.</p>
        </div>
        <div className="header-actions"><button className="btn btn-secondary" onClick={load}><Icon name="refresh" size={15} />Refresh</button></div>
      </div>
      {error && <ErrorBanner message={error} onRetry={load} />}

      <div className="card card-pad mb-16">
        <div className="row wrap" style={{ gap: 8 }}>
          <select className="input" value={status} onChange={(e) => setStatus(e.target.value)} aria-label="Impact status"><option value="">Any status</option>{['proposed', 'testing', 'demonstrated', 'not_demonstrated', 'inconclusive', 'blocked'].map((s) => <option key={s} value={s}>{titleCase(s)}</option>)}</select>
          <select className="input grow" value={proposeTask} onChange={(e) => setProposeTask(e.target.value)} aria-label="Task for impact proposal"><option value="">Select an engagement task to propose impact hypotheses…</option>{tasks.map((t) => <option key={t.id} value={t.id}>{truncate(t.title, 46)} ({t.id})</option>)}</select>
          <button className="btn btn-secondary" onClick={propose} disabled={!proposeTask || busy === 'propose'}>{busy === 'propose' ? <span className="spinner" /> : <Icon name="zap" size={14} />}Propose from promoted findings</button>
        </div>
      </div>

      <div className="grid grid-2" style={{ alignItems: 'start' }}>
        <div className="stack">
          {!items ? <LoadingBlock label="Loading impact assessments…" /> : items.length === 0 ? (
            <div className="card"><EmptyState icon="impact" title="No impact assessments" description="Impact hypotheses are proposed only for promoted, independently verified findings. The impact-escalation specialist tests controlled paths with fresh evidence and never inflates severity for hypothetical escalation." /></div>
          ) : items.map((x) => (
            <button key={x.id} className={`card card-pad chain-card ${selected?.id === x.id ? 'active' : ''}`} onClick={() => open(x.id)} style={{ textAlign: 'left', color: 'inherit', cursor: 'pointer' }}>
              <div className="between wrap" style={{ gap: 6 }}>
                <div className="row wrap" style={{ gap: 6 }}>
                  <span className={`badge badge-${STATUS_COLOR[x.status] ?? 'neutral'}`}>{titleCase(x.status)}</span>
                  {x.additionalSeverity && <span className="badge badge-outline">suggested: {x.additionalSeverity}</span>}
                  <span className="badge badge-kind">{x.escalationType}</span>
                  {x.rankScore !== undefined && <span className="badge badge-outline">rank {x.rankScore}</span>}
                </div>
                <span className="tiny muted">{timeAgo(x.updatedAt)}</span>
              </div>
              <div className="small mt-8">{truncate(x.hypothesis, 220)}</div>
              <div className="tiny mono muted mt-8">{x.id} · finding {x.findingId}</div>
            </button>
          ))}
        </div>
        <div className="card card-pad" style={{ position: 'sticky', top: 12 }}>
          {!selected ? (
            <EmptyState icon="impact" title="Select an assessment" description="Inspect the controlled test path, demonstrated impact, reasoning, limitations and evidence IDs. Additional severity is advisory and only shown for demonstrated impact." />
          ) : (
            <>
              <div className="between wrap" style={{ gap: 8 }}>
                <h2 style={{ margin: 0, fontSize: 17 }}>{selected.escalationType}</h2>
                <button className="btn btn-ghost btn-sm" onClick={() => setSelected(null)}>Close</button>
              </div>
              <div className="row wrap mt-8" style={{ gap: 6 }}>
                <span className={`badge badge-${STATUS_COLOR[selected.status] ?? 'neutral'}`}>{selected.status}</span>
                {selected.additionalSeverity && <SeverityBadge severity={selected.additionalSeverity} />}
                <span className="tiny mono muted">{selected.id}</span>
              </div>
              <div className="section-title mt-16"><Icon name="findings" size={14} /> Promoted finding</div>
              {selected.finding ? <div className="small"><Link to={`/findings/${selected.finding.id}`}>{selected.finding.title}</Link> <SeverityBadge severity={selected.finding.severity} /></div> : <div className="small muted">{selected.findingId}</div>}
              {selected.rankScore !== undefined && <div className="small muted mt-8">Rank score <b>{selected.rankScore}</b> — {truncate((selected.rationale ?? []).join(' · '), 260)}</div>}
              <div className="section-title mt-16"><Icon name="search" size={14} /> Hypothesis</div>
              <div className="small">{selected.hypothesis}</div>
              <div className="section-title mt-16"><Icon name="plan" size={14} /> Suggested controlled steps</div>
              <ul className="small" style={{ paddingLeft: 18 }}>{(selected.suggestedSteps ?? []).map((s: string, i: number) => <li key={i}>{s}</li>)}</ul>
              {selected.demonstratedImpact && <><div className="section-title mt-16"><Icon name="zap" size={14} /> Demonstrated impact</div><div className="small">{selected.demonstratedImpact}</div></>}
              {selected.reasoning && <><div className="section-title mt-16"><Icon name="check" size={14} /> Reasoning</div><div className="small pre">{selected.reasoning}</div></>}
              {selected.limitations && <><div className="section-title mt-16"><Icon name="alert" size={14} /> Limitations</div><div className="small muted">{selected.limitations}</div></>}
              {Object.keys(selected.evidence ?? {}).length > 0 && <><div className="section-title mt-16"><Icon name="file" size={14} /> Evidence IDs</div><pre className="http-pre">{JSON.stringify(selected.evidence, null, 2)}</pre></>}
              {selected.status === 'demonstrated' && selected.additionalSeverity && (
                <div className="mt-12">
                  <button className="btn btn-secondary btn-sm" disabled={busy === 'upgrade'} onClick={async () => {
                    setBusy('upgrade');
                    try { const r = await post<any>(`/api/impact-assessments/${encodeURIComponent(selected.id)}/apply-upgrade`, {}); toast.push(`Applied demonstrated upgrade → finding severity ${r.finding?.severity}`, 'success'); await open(selected.id); load(); }
                    catch (e) { toast.push(errorMessage(e), 'error'); } finally { setBusy(''); }
                  }}><Icon name="zap" size={13} />Apply demonstrated-only severity upgrade</button>
                  <div className="tiny muted mt-4">Only available for completed demonstrated assessments with fresh evidence; hypothetical/not_demonstrated assessments cannot upgrade finding severity.</div>
                </div>
              )}
              <div className="tiny muted mt-12">Updated {fmtDate(selected.updatedAt, true)}</div>
            </>
          )}
        </div>
      </div>
      <div className="mt-16"><InfoBanner kind="info">CLI: <span className="mono">drift impacts list|show|propose</span>. Impact assessments never alter finding severity automatically; they provide evidence-backed advisory guidance and limitations.</InfoBanner></div>
    </div>
  );
}
