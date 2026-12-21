import { useCallback, useEffect, useState } from 'react';
import { errorMessage, get } from '../api';
import { Link } from '../router';
import { Icon } from '../components/Icon';
import { EmptyState, ErrorBanner, InfoBanner, LoadingBlock, Modal, SeverityBadge, VerificationBadge } from '../components/ui';
import { useLiveState } from '../live';
import { fmtDate, timeAgo, titleCase, truncate } from '../format';

const LIFECYCLE_COLORS: Record<string, string> = {
  candidate: 'neutral', verified: 'medium', retest_pending: 'running', retested: 'medium', promoted: 'confirmed',
  rejected: 'high', falsified: 'high', potential: 'medium', inconclusive: 'purple', duplicate: 'neutral',
};

export function CandidatesPage() {
  const { subscribe } = useLiveState();
  const [queue, setQueue] = useState<any | null>(null);
  const [projects, setProjects] = useState<any[]>([]);
  const [tasks, setTasks] = useState<any[]>([]);
  const [project, setProject] = useState('');
  const [task, setTask] = useState('');
  const [lifecycle, setLifecycle] = useState('');
  const [error, setError] = useState('');
  const [detail, setDetail] = useState<any | null>(null);
  const [detailLoading, setDetailLoading] = useState(false);

  const load = useCallback(() => {
    const qs = new URLSearchParams({ limit: '500' });
    if (project) qs.set('project_id', project);
    if (task) qs.set('task_id', task);
    get<any>(`/api/candidates?${qs.toString()}`).then((q) => { setQueue(q); setError(''); }).catch((e) => setError(errorMessage(e)));
  }, [project, task]);

  useEffect(() => {
    Promise.all([get<any[]>('/api/projects'), get<any[]>('/api/tasks?limit=100')]).then(([p, t]) => { setProjects(p); setTasks(t); }).catch(() => undefined);
  }, []);
  useEffect(() => {
    load();
    let timer: number | undefined;
    const off = subscribe((ev) => {
      if (!['candidate.updated', 'finding.promoted', 'finding.rejected', 'finding.updated', 'task.event'].includes(ev.type)) return;
      window.clearTimeout(timer);
      timer = window.setTimeout(load, 600);
    });
    return () => { off(); window.clearTimeout(timer); };
  }, [load, subscribe]);

  const inspect = async (id: string) => {
    setDetailLoading(true); setDetail(null);
    try { setDetail(await get<any>(`/api/findings/${encodeURIComponent(id)}/lifecycle`)); setError(''); }
    catch (e) { setError(errorMessage(e)); } finally { setDetailLoading(false); }
  };

  const items = (queue?.items ?? []).filter((f: any) => !lifecycle || f.lifecycle === lifecycle);
  const byStage = queue?.byStage ?? {};
  const stages = [
    { key: 'verification_queue', label: 'Verification queue', icon: 'shield' },
    { key: 'promotion_pipeline', label: 'Promotion pipeline', icon: 'retest' },
    { key: 'needs_investigation', label: 'Needs investigation', icon: 'search' },
    { key: 'excluded', label: 'Excluded / falsified / duplicates', icon: 'x' },
  ];

  return (
    <div className="page">
      <div className="page-header">
        <div>
          <h1 className="page-title"><Icon name="shield" size={23} /> Candidate verification queue</h1>
          <p className="page-sub">Internal lifecycle queue. Candidates are promoted to reportable findings only after independent verification with fresh evidence, mandatory fresh-evidence automatic retest, and the deterministic quality gate (scope, policy, duplicate, report completeness, CWE/CVSS consistency). Nothing here appears in the main findings list or reports until promoted.</p>
        </div>
        <div className="header-actions">
          <button className="btn btn-secondary" onClick={load}><Icon name="refresh" size={15} />Refresh</button>
          <Link to="/findings" className="btn btn-primary"><Icon name="findings" size={15} />Promoted findings</Link>
        </div>
      </div>
      {error && <ErrorBanner message={error} onRetry={load} />}

      <div className="summary-tiles summary-tiles-4">
        <div className="summary-tile"><div className="n">{queue?.total ?? '—'}</div><div className="l">Internal candidates</div></div>
        {stages.map((s) => (
          <button key={s.key} className="summary-tile" onClick={() => setLifecycle('')}>
            <div className="n">{byStage[s.key] ?? 0}</div><div className="l">{s.label}</div>
          </button>
        ))}
      </div>

      {queue && (
        <div className="row wrap mb-12" style={{ gap: 6 }}>
          {Object.entries(queue.byLifecycle ?? {}).map(([lc, n]) => (
            <button key={lc} className={`chip ${lifecycle === lc ? 'active' : ''}`} onClick={() => setLifecycle(lifecycle === lc ? '' : lc)}>
              {titleCase(lc)} · {String(n)}
            </button>
          ))}
          {lifecycle && <button className="btn btn-ghost btn-sm" onClick={() => setLifecycle('')}>Clear lifecycle filter</button>}
        </div>
      )}

      <div className="filter-bar">
        <select className="input" value={project} onChange={(e) => { setProject(e.target.value); setTask(''); }} aria-label="Project"><option value="">All projects</option>{projects.map((p) => <option key={p.id} value={p.id}>{p.name}</option>)}</select>
        <select className="input" value={task} onChange={(e) => setTask(e.target.value)} aria-label="Task"><option value="">All tasks</option>{tasks.filter((t) => !project || t.projectId === project).map((t) => <option key={t.id} value={t.id}>{truncate(t.title, 40)} ({t.id})</option>)}</select>
        <select className="input" value={lifecycle} onChange={(e) => setLifecycle(e.target.value)} aria-label="Lifecycle">
          <option value="">Any lifecycle</option>
          {['candidate', 'verified', 'retest_pending', 'retested', 'rejected', 'potential', 'inconclusive', 'falsified', 'duplicate'].map((lc) => <option key={lc} value={lc}>{titleCase(lc)}</option>)}
        </select>
        <span className="small muted" style={{ marginLeft: 'auto' }}>{items.length} item(s) shown</span>
      </div>

      {!queue ? <LoadingBlock label="Loading candidate queue…" /> : items.length === 0 ? (
        <div className="card"><EmptyState icon="shield" title="Candidate queue is empty" description="Unverified, rejected, falsified, duplicate and policy-ineligible candidates stay here instead of appearing as reportable findings." /></div>
      ) : (
        <div className="card">
          <div className="table-wrap">
            <table className="table">
              <thead><tr><th>Candidate</th><th>Lifecycle</th><th>Verification</th><th>Policy</th><th>Quality gate</th><th>Updated</th><th></th></tr></thead>
              <tbody>
                {items.map((f: any) => (
                  <tr key={f.id}>
                    <td>
                      <div className="cell-title"><SeverityBadge severity={f.severity} /> {truncate(f.title, 72)}</div>
                      <div className="cell-sub mono">{f.id} · {f.category} · {f.method} {truncate(f.endpoint, 44)}</div>
                    </td>
                    <td><span className={`badge badge-${LIFECYCLE_COLORS[f.lifecycle] ?? 'neutral'}`}>{titleCase(f.lifecycle ?? 'candidate')}</span></td>
                    <td><VerificationBadge status={f.verificationStatus} /></td>
                    <td className="small">{f.policyEligible === false ? <span className="badge badge-high">ineligible</span> : <span className="badge badge-confirmed">eligible</span>}{f.policyReason && <div className="tiny muted">{truncate(f.policyReason, 44)}</div>}</td>
                    <td className="small">{f.qualityGate ? <><span className={`badge badge-${f.qualityGate.decision === 'promote' ? 'confirmed' : 'high'}`}>{f.qualityGate.decision}</span> <span className="tiny muted">score {f.qualityGate.score}</span>{f.qualityGate.reasons?.length ? <div className="tiny muted">{truncate(f.qualityGate.reasons[0], 54)}</div> : null}</> : <span className="faint">—</span>}</td>
                    <td className="tiny muted nowrap">{timeAgo(f.updatedAt)}</td>
                    <td><button className="btn btn-secondary btn-sm" onClick={() => inspect(f.id)}>Inspect</button></td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}
      <div className="mt-16"><InfoBanner kind="info">Quality gate checks: independent confirmation, negative control, security relevance &amp; impact, machine evidence with hashes, fresh verification/retest evidence, mandatory automatic pre-promotion retest with verdict <span className="mono">still_present</span>, scope &amp; policy eligibility, report completeness, concrete impact, duplicate freedom and CWE/CVSS consistency. CLI: <span className="mono">drift candidates list|show</span>.</InfoBanner></div>

      {(detail || detailLoading) && (
        <Modal title={detail ? `Candidate lifecycle — ${detail.finding.id}` : 'Loading lifecycle…'} onClose={() => { setDetail(null); setDetailLoading(false); }} size="modal-lg" footer={<button className="btn btn-primary" onClick={() => setDetail(null)}>Close</button>}>
          {detailLoading || !detail ? <LoadingBlock label="Loading lifecycle record…" /> : (
            <div className="stack">
              <div>
                <h3 style={{ marginTop: 0 }}>{detail.finding.title}</h3>
                <div className="row wrap" style={{ gap: 6 }}>
                  <SeverityBadge severity={detail.finding.severity} />
                  <span className={`badge badge-${LIFECYCLE_COLORS[detail.finding.lifecycle] ?? 'neutral'}`}>{detail.finding.lifecycle}</span>
                  <VerificationBadge status={detail.finding.verificationStatus} />
                  {detail.finding.cwe && <span className="badge badge-outline">{detail.finding.cwe}</span>}
                  {detail.finding.cvssScore != null && <span className="badge badge-outline">CVSS {detail.finding.cvssScore}</span>}
                  <Link to={`/findings/${detail.finding.id}`} className="badge badge-neutral">Open finding page →</Link>
                </div>
                <div className="small muted mt-8">{detail.finding.description}</div>
                {detail.finding.policyEligible === false && <div className="mt-8"><InfoBanner kind="warn"><b>Policy ineligible:</b> {detail.finding.policyReason}</InfoBanner></div>}
              </div>
              {detail.finding.qualityGate && (
                <div className="card card-pad">
                  <div className="section-title"><Icon name="shield" size={14} /> Quality gate — {detail.finding.qualityGate.decision} ({detail.finding.qualityGate.score}/100)</div>
                  <div className="table-wrap">
                    <table className="table">
                      <thead><tr><th>Check</th><th>Result</th><th>Detail</th></tr></thead>
                      <tbody>
                        {(detail.finding.qualityGate.checks ?? []).map((c: any) => (
                          <tr key={c.id}><td className="small">{c.label}</td><td>{c.passed ? <span className="badge badge-confirmed">pass</span> : <span className={`badge badge-${c.blocking ? 'high' : 'medium'}`}>{c.blocking ? 'fail (blocking)' : 'fail'}</span>}</td><td className="small muted">{c.detail}</td></tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                  <div className="tiny muted mt-8">Evaluated {fmtDate(detail.finding.qualityGate.evaluatedAt, true)} by {detail.finding.qualityGate.evaluator}</div>
                </div>
              )}
              {(detail.promotionRetests ?? []).length > 0 && (
                <div className="card card-pad">
                  <div className="section-title"><Icon name="retest" size={14} /> Automatic pre-promotion retests</div>
                  {detail.promotionRetests.map((r: any) => (
                    <div key={r.id} className="mb-8">
                      <div className="row wrap" style={{ gap: 6 }}><span className="badge badge-neutral">attempt {r.attempt}</span><span className={`badge badge-${r.verdict === 'still_present' ? 'confirmed' : 'high'}`}>{r.verdict ?? r.status}</span><span className="tiny mono muted">{r.id}</span></div>
                      {r.summary && <div className="small" style={{ marginTop: 4 }}>{r.summary}</div>}
                      {r.reasoning && <div className="small muted">{r.reasoning}</div>}
                    </div>
                  ))}
                </div>
              )}
              {(detail.events ?? []).length > 0 && (
                <div className="card card-pad">
                  <div className="section-title"><Icon name="history" size={14} /> Lifecycle timeline</div>
                  <div className="timeline">
                    {detail.events.map((e: any) => (
                      <div className="timeline-item" key={e.id}>
                        <div className="timeline-head"><b className="small">{titleCase(e.stage)} → {e.decision}</b><span className="tiny muted">{fmtDate(e.createdAt, true)} · {e.actor}</span></div>
                        {e.details?.reasons?.length ? <div className="tiny muted">{e.details.reasons.join(' · ')}</div> : null}
                      </div>
                    ))}
                  </div>
                </div>
              )}
              <div className="row wrap" style={{ gap: 8 }}>
                {(detail.chains ?? []).length > 0 && (detail.chains ?? []).map((c: any) => <Link key={c.id} to="/chains" className="chip">chain {c.id} [{c.status}]</Link>)}
                {(detail.impacts ?? []).length > 0 && (detail.impacts ?? []).map((x: any) => <Link key={x.id} to="/impacts" className="chip">impact {x.id} [{x.status}]</Link>)}
              </div>
            </div>
          )}
        </Modal>
      )}
    </div>
  );
}
