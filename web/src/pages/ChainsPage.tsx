import { useCallback, useEffect, useState } from 'react';
import { errorMessage, get, post } from '../api';
import { Link, useRoute } from '../router';
import { Icon } from '../components/Icon';
import { EmptyState, ErrorBanner, InfoBanner, LoadingBlock, SeverityBadge } from '../components/ui';
import { useLiveState, useToast } from '../live';
import { fmtDate, timeAgo, titleCase, truncate } from '../format';

const STATUS_COLOR: Record<string, string> = { proposed: 'neutral', verifying: 'running', verified: 'confirmed', rejected: 'high', inconclusive: 'medium' };

export function ChainsPage() {
  const route = useRoute();
  const toast = useToast();
  const { subscribe } = useLiveState();
  const [chains, setChains] = useState<any[] | null>(null);
  const [tasks, setTasks] = useState<any[]>([]);
  const [selected, setSelected] = useState<any | null>(null);
  const [status, setStatus] = useState(route.query.get('status') ?? '');
  const [proposeTask, setProposeTask] = useState('');
  const [busy, setBusy] = useState('');
  const [error, setError] = useState('');

  const load = useCallback(() => {
    const qs = new URLSearchParams();
    if (status) qs.set('status', status);
    get<any[]>(`/api/chains?${qs.toString()}`).then(setChains).catch((e) => setError(errorMessage(e)));
  }, [status]);
  useEffect(() => { load(); }, [load]);
  useEffect(() => { get<any[]>('/api/tasks?limit=100').then(setTasks).catch(() => undefined); }, []);
  useEffect(() => {
    let timer: number | undefined;
    const off = subscribe((ev) => {
      if (!ev.type.startsWith('chain.')) return;
      window.clearTimeout(timer);
      timer = window.setTimeout(() => { load(); if (selected?.chain?.id) open(selected.chain.id); }, 500);
    });
    return () => { off(); window.clearTimeout(timer); };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [subscribe, load, selected?.chain?.id]);

  const open = async (id: string) => {
    setBusy('open');
    try { setSelected(await get<any>(`/api/chains/${encodeURIComponent(id)}`)); setError(''); }
    catch (e) { setError(errorMessage(e)); } finally { setBusy(''); }
  };
  const propose = async () => {
    if (!proposeTask) return;
    setBusy('propose');
    try {
      const res = await post<any>(`/api/tasks/${encodeURIComponent(proposeTask)}/chains/propose`, {});
      toast.push(`Chain proposals evaluated: ${res.created?.length ?? 0} new`, 'success');
      await load();
    } catch (e) { toast.push(errorMessage(e), 'error'); } finally { setBusy(''); }
  };

  return (
    <div className="page">
      <div className="page-header">
        <div>
          <h1 className="page-title"><Icon name="chain" size={23} /> Vulnerability chains</h1>
          <p className="page-sub">Chains link independently verified, promoted findings only. Proposals require concrete relationship grounding (shared origin/application area, attack-surface asset edge, explicit cross-reference, shared domain/trust boundary, or shared object/workflow/identity/role/tenant context) — category compatibility alone is never enough, including across hosts. Chains remain hypotheses, never findings: a fresh chain-analyst session must cover every test step (method+URL) in order with fresh session-owned traffic/artifact evidence before a chain can become verified. Unrelated or unsupported proposals are rejected or inconclusive, and combined impact is never fabricated.</p>
        </div>
        <div className="header-actions"><button className="btn btn-secondary" onClick={load}><Icon name="refresh" size={15} />Refresh</button></div>
      </div>
      {error && <ErrorBanner message={error} onRetry={load} />}

      <div className="card card-pad mb-16">
        <div className="row wrap" style={{ gap: 8 }}>
          <select className="input" value={status} onChange={(e) => setStatus(e.target.value)} aria-label="Chain status"><option value="">Any status</option>{['proposed', 'verifying', 'verified', 'rejected', 'inconclusive'].map((s) => <option key={s} value={s}>{titleCase(s)}</option>)}</select>
          <select className="input grow" value={proposeTask} onChange={(e) => setProposeTask(e.target.value)} aria-label="Task for chain proposal"><option value="">Select an engagement task to propose chains…</option>{tasks.map((t) => <option key={t.id} value={t.id}>{truncate(t.title, 46)} ({t.id})</option>)}</select>
          <button className="btn btn-secondary" onClick={propose} disabled={!proposeTask || busy === 'propose'}>{busy === 'propose' ? <span className="spinner" /> : <Icon name="zap" size={14} />}Propose from promoted findings</button>
        </div>
      </div>

      <div className="grid grid-2" style={{ alignItems: 'start' }}>
        <div className="stack">
          {!chains ? <LoadingBlock label="Loading chains…" /> : chains.length === 0 ? (
            <div className="card"><EmptyState icon="chain" title="No chains proposed" description="Chains require at least two independently verified, promoted findings on the same engagement with a concrete grounded relationship (asset/domain/reference or shared application/object/workflow/identity context). Use drift chains propose <task> or the button above." /></div>
          ) : chains.map((c) => (
            <button key={c.id} className={`card card-pad chain-card ${selected?.chain?.id === c.id ? 'active' : ''}`} onClick={() => open(c.id)} style={{ textAlign: 'left', color: 'inherit', cursor: 'pointer' }}>
              <div className="between wrap" style={{ gap: 6 }}>
                <div className="row wrap" style={{ gap: 6 }}>
                  <span className={`badge badge-${STATUS_COLOR[c.status] ?? 'neutral'}`}>{titleCase(c.status)}</span>
                  <SeverityBadge severity={c.severity} />
                  <span className="badge badge-outline">confidence {c.confidence}</span>
                  {c.rankScore !== undefined && <span className="badge badge-outline">rank {c.rankScore}</span>}
                </div>
                <span className="tiny muted">{timeAgo(c.updatedAt)}</span>
              </div>
              <h3 style={{ margin: '8px 0 4px', fontSize: 15 }}>{c.title}</h3>
              <div className="tiny mono muted">{c.id} · components {c.componentFindingIds.join(' + ')}</div>
              <div className="small muted mt-8">{truncate(c.hypothesis, 180)}</div>
            </button>
          ))}
        </div>
        <div className="card card-pad chain-detail" style={{ position: 'sticky', top: 12 }}>
          {!selected ? (
            <EmptyState icon="chain" title="Select a chain" description="Inspect hypothesis, prerequisites, component findings, verification reasoning and evidence IDs. Verified chains remain distinct from promoted findings and are labeled honestly in reports." />
          ) : (
            <>
              <div className="between wrap" style={{ gap: 8 }}>
                <h2 style={{ margin: 0, fontSize: 17 }}>{selected.chain.title}</h2>
                <button className="btn btn-ghost btn-sm" onClick={() => setSelected(null)}>Close</button>
              </div>
              <div className="row wrap mt-8" style={{ gap: 6 }}>
                <span className={`badge badge-${STATUS_COLOR[selected.chain.status] ?? 'neutral'}`}>{selected.chain.status}</span>
                <SeverityBadge severity={selected.chain.severity} />
                <span className="badge badge-outline">confidence {selected.chain.confidence}</span>
                <span className="tiny mono muted">{selected.chain.id}</span>
              </div>
              {selected.chain.rankScore !== undefined && <div className="small muted mt-8">Rank score <b>{selected.chain.rankScore}</b> — {truncate((selected.chain.rationale ?? []).join(' · '), 260)}</div>}
              {(selected.chain.relations ?? []).length > 0 && <><div className="section-title mt-16"><Icon name="chain" size={14} /> Relationship path</div><div className="stack">{(selected.chain.relations ?? []).map((r: any, i: number) => <div key={i} className="small"><span className="badge badge-kind">{r.relation}</span> <span className="badge badge-outline">{r.relationClass}</span> {r.crossService && <span className="badge badge-outline">cross-service</span>} <span className="tiny mono muted">{r.fromFindingId} → {r.toFindingId}</span><div className="tiny muted mt-4">{r.rationale}</div>{(r.grounds ?? []).length > 0 && <div className="row wrap mt-4">{(r.grounds ?? []).map((g: any, gi: number) => <span key={gi} className="badge badge-outline" title={g.detail}>{g.kind}</span>)}</div>}</div>)}</div></>}
              <div className="section-title mt-16"><Icon name="info" size={14} /> Hypothesis</div>
              <div className="small">{selected.chain.hypothesis}</div>
              <div className="section-title mt-16"><Icon name="target" size={14} /> Combined impact</div>
              <div className="small">{selected.chain.combinedImpact || '—'}</div>
              <div className="section-title mt-16"><Icon name="plan" size={14} /> Prerequisites</div>
              <ul className="small" style={{ paddingLeft: 18 }}>{(selected.chain.prerequisites ?? []).map((p: string, i: number) => <li key={i}>{p}</li>)}</ul>
              <div className="section-title mt-16"><Icon name="findings" size={14} /> Component findings</div>
              <div className="stack" style={{ gap: 8 }}>
                {(selected.components ?? []).map((c: any) => (
                  <div key={c.findingId} className="card card-pad" style={{ padding: 10 }}>
                    <div className="row wrap" style={{ gap: 6 }}><span className="badge badge-neutral">step {c.sequenceOrder + 1}</span>{c.finding && <SeverityBadge severity={c.finding.severity} />}<span className="tiny mono muted">{c.findingId}</span></div>
                    <div className="small" style={{ marginTop: 4 }}>{c.finding ? <Link to={`/findings/${c.findingId}`}>{c.finding.title}</Link> : '(finding deleted)'}</div>
                  </div>
                ))}
              </div>
              <div className="section-title mt-16"><Icon name="link" size={14} /> Test sequence</div>
              <div className="stack" style={{ gap: 5 }}>
                {(selected.chain.testSteps ?? []).map((s: any, i: number) => <div key={i} className="small"><span className="badge badge-outline">{s.method || 'GET'} step {i + 1}</span> <span className="mono tiny break">{s.url}</span>{s.note ? <div className="tiny muted">{s.note}</div> : null}</div>)}
              </div>
              {Array.isArray(selected.chain.evidence?.step_coverage) && selected.chain.evidence.step_coverage.length > 0 && <><div className="section-title mt-16"><Icon name="check" size={14} /> Per-step fresh proof</div><div className="stack">{(selected.chain.evidence.step_coverage as any[]).map((st: any) => <div key={st.stepIndex} className="small"><span className={`badge badge-${st.covered ? 'confirmed' : 'high'}`}>{st.covered ? 'covered' : 'missing'}</span> step {Number(st.stepIndex) + 1}: <span className="mono tiny">{st.method} {st.url}</span>{st.evidenceId ? <span className="tiny mono muted"> · {st.evidenceKind} {st.evidenceId}</span> : null}</div>)}</div></>}
              {selected.chain.reasoning && <><div className="section-title mt-16"><Icon name="check" size={14} /> Independent chain verification reasoning</div><div className="small pre">{selected.chain.reasoning}</div></>}
              {selected.chain.limitations && <><div className="section-title mt-16"><Icon name="alert" size={14} /> Limitations</div><div className="small muted">{selected.chain.limitations}</div></>}
              {Object.keys(selected.chain.evidence ?? {}).length > 0 && <><div className="section-title mt-16"><Icon name="file" size={14} /> Evidence IDs</div><pre className="http-pre">{JSON.stringify(selected.chain.evidence, null, 2)}</pre></>}
              <div className="tiny muted mt-12">Created {fmtDate(selected.chain.createdAt, true)}{selected.chain.verifiedAt ? ` · verified ${fmtDate(selected.chain.verifiedAt, true)}` : ''}</div>
            </>
          )}
        </div>
      </div>
      <div className="mt-16"><InfoBanner kind="info">Chain analysis runs automatically after promotion when multiple component findings exist. CLI: <span className="mono">drift chains list|show|propose|graph</span>. In chat: <span className="mono">"Check whether findings fnd_… and fnd_… can be chained"</span>.</InfoBanner></div>
    </div>
  );
}
