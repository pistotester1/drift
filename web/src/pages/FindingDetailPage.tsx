import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { errorMessage, get, patch, post } from '../api';
import type { Finding, FindingEvidence, FindingStatus, ProviderPublic, Retest, Task, VerificationStatus } from '../../../src/shared/types';
import { CONFIDENCES, FINDING_STATUSES, VERIFICATION_STATUSES } from '../../../src/shared/types';
import { Link, navigate } from '../router';
import { Icon } from '../components/Icon';
import { ConfirmDialog, EmptyState, ErrorBanner, InfoBanner, LoadingBlock, MethodBadge, Modal, ProgressBar, RetestBadge, SeverityBadge, StatusBadge, VerificationBadge } from '../components/ui';
import { useLiveState, useToast } from '../live';
import { fmtDate, timeAgo, titleCase, truncate, tryPrettyJson } from '../format';

const ACTIVE_RETEST: Task['status'][] = ['queued', 'running', 'paused', 'waiting_approval', 'stopping'];

function HttpEvidence({ e }: { e: FindingEvidence }) {
  const t = e.traffic;
  if (!t) return <pre className="http-pre">{e.contentText || 'Traffic capture is no longer available.'}</pre>;
  const statusCls = t.error ? 'status-err' : !t.status ? 'status-err' : t.status < 300 ? 'status-2' : t.status < 400 ? 'status-3' : t.status < 500 ? 'status-4' : 'status-5';
  return (
    <div style={{ padding: 12 }}>
      <div className="row wrap" style={{ gap: 8, marginBottom: 10 }}>
        <MethodBadge method={t.method} />
        <span className="mono small break grow">{t.url}</span>
        {t.error ? <span className="status-code status-err">{t.error}</span> : <span className={`status-code ${statusCls}`}>HTTP {t.status}</span>}
        <span className="tiny muted mono">{t.durationMs}ms</span>
      </div>
      <div className="http-card" style={{ marginBottom: 10 }}>
        <div className="http-card-head"><b>Request</b><span className="tiny muted mono">{t.id}</span></div>
        <div className="http-sub">Headers</div>
        <pre className="http-pre">{Object.entries(t.requestHeaders).map(([k, v]) => `${k}: ${v}`).join('\n') || '(none)'}</pre>
        {t.requestBody && <><div className="http-sub">Body</div><pre className="http-pre">{tryPrettyJson(t.requestBody)}</pre></>}
      </div>
      <div className="http-card" style={{ marginBottom: 0 }}>
        <div className="http-card-head"><b>Response</b>{t.responseTruncated && <span className="tiny muted">capture truncated at 512 KB</span>}</div>
        <div className="http-sub">Headers</div>
        <pre className="http-pre">{Object.entries(t.responseHeaders).map(([k, v]) => `${k}: ${v}`).join('\n') || '(none)'}</pre>
        {t.responseBody !== null && <><div className="http-sub">Body</div><pre className="http-pre">{tryPrettyJson(t.responseBody)}</pre></>}
      </div>
    </div>
  );
}

function EvidenceCard({ e }: { e: FindingEvidence }) {
  const [imgError, setImgError] = useState(false);
  const isImage = (e.kind === 'screenshot' || e.contentType.startsWith('image/')) && e.artifactId;
  return (
    <div className="evidence-card">
      <div className="evidence-head">
        <div className="et">
          <span className="badge badge-neutral">{e.kind === 'traffic' ? 'HTTP capture' : e.kind === 'note' ? 'Analyst note' : e.kind === 'screenshot' ? 'Screenshot' : titleCase(e.kind)}</span>
          <span>{e.title}</span>
        </div>
        <div className="row" style={{ gap: 6 }}>
          {e.trafficId && <span className="chip">{e.trafficId}</span>}
          {e.artifactId && <span className="chip">{e.artifactId}</span>}
          <span className="tiny faint mono" title={`SHA-256: ${e.sha256}`}>{e.sha256 ? e.sha256.slice(0, 10) + '…' : ''}</span>
        </div>
      </div>
      <div className="evidence-body">
        {isImage ? (
          imgError ? <a href={`/api/evidence/${e.id}/content`} target="_blank" rel="noreferrer" className="btn btn-secondary btn-sm"><Icon name="eye" size={14} />Open screenshot</a> : <img src={`/api/evidence/${e.id}/content`} alt={e.title} onError={() => setImgError(true)} />
        ) : e.kind === 'traffic' ? <HttpEvidence e={e} /> : (
          <pre className="http-pre" style={{ maxHeight: 380 }}>{e.contentText || '(empty)'}</pre>
        )}
      </div>
    </div>
  );
}

function RetestCard({ r, findingId }: { r: Retest; findingId: string }) {
  const ev = r.evidence as Record<string, unknown>;
  const comp = r.comparison as { original?: Record<string, unknown>; retest?: Record<string, unknown> } | null;
  const cls = r.verdict === 'fixed' ? 'good' : r.verdict === 'still_present' ? 'bad' : r.verdict === 'partial' ? 'warn' : '';
  return (
    <div className={`timeline-item ${cls}`}>
      <div className="timeline-head">
        <b>Attempt {r.attempt}</b>
        {r.verdict ? <StatusBadge status={r.verdict} /> : <StatusBadge status={r.taskStatus ?? r.status} />}
        <span className="tiny muted">{fmtDate(r.createdAt, true)}</span>
        <Link to={`/tasks/${r.taskId}`} className="tiny">retest task {r.taskId} <Icon name="external" size={11} /></Link>
      </div>
      <div className="small" style={{ fontWeight: 600, marginBottom: 3 }}>{r.summary || (r.status === 'running' || r.status === 'queued' ? 'Retest in progress…' : r.error || 'No verdict yet')}</div>
      {r.reasoning && <div className="small muted pre" style={{ marginBottom: 6 }}>{r.reasoning}</div>}
      {r.notes && <div className="small muted" style={{ marginBottom: 4 }}><b>Operator notes:</b> {r.notes}</div>}
      {ev?.notes ? <div className="small muted" style={{ marginBottom: 4 }}><b>Retest evidence notes:</b> {String(ev.notes)}</div> : null}
      {(Array.isArray(ev?.traffic_ids) && ev.traffic_ids.length > 0 || Array.isArray(ev?.artifact_ids) && ev.artifact_ids.length > 0) && (
        <div className="evidence-ids">{Array.isArray(ev?.traffic_ids) && (ev.traffic_ids as string[]).map((x) => <span className="chip" key={x}>{x}</span>)}{(Array.isArray(ev?.artifact_ids) ? (ev.artifact_ids as string[]) : []).map((x) => <span className="chip" key={x}>{x}</span>)}</div>
      )}
      {comp && (
        <div className="compare-grid mt-12">
          <div className="compare-box"><h4>Original</h4><div><b>Verification:</b> {String(comp.original?.verificationStatus ?? '—')}</div><div><b>Severity:</b> {String(comp.original?.severity ?? '—')}</div><div className="muted tiny mt-4">Verified {fmtDate(String(comp.original?.verifiedAt ?? ''))} · task {String(comp.original?.originalTaskId ?? '')}</div></div>
          <div className="compare-box"><h4>Retest</h4><div><b>Verdict:</b> {String(comp.retest?.verdict ?? '—')}</div><div className="muted tiny" style={{ marginTop: 3 }}>{truncate(String(comp.retest?.summary ?? ''), 120)}</div><div className="muted tiny mt-4">Tested {fmtDate(String(comp.retest?.testedAt ?? ''))} · attempt {String(comp.retest?.attempt ?? r.attempt)}</div></div>
        </div>
      )}
      {r.error && r.status !== 'completed' && <div className="small mt-8" style={{ color: 'var(--red)' }}>Error: {r.error}</div>}
      <div className="small mt-8"><Link to={`/tasks/${r.taskId}`}>Open retest task & evidence →</Link></div>
    </div>
  );
}

export function FindingDetailPage({ id }: { id: string }) {
  const toast = useToast();
  const { subscribe } = useLiveState();
  const [finding, setFinding] = useState<Finding | null>(null);
  const [providers, setProviders] = useState<ProviderPublic[]>([]);
  const [activeTask, setActiveTask] = useState<Task | null>(null);
  const [integrity, setIntegrity] = useState<{ ok: boolean; noEvidence: boolean; digest: string; checkedAt: string; items: Array<{ id: string; kind: string; title: string; ok: boolean; expectedSha256: string; actualSha256: string; detail: string }> } | null>(null);
  const [integrityBusy, setIntegrityBusy] = useState(false);
  const [error, setError] = useState('');
  const [busy, setBusy] = useState('');
  const [triageStatus, setTriageStatus] = useState<FindingStatus>('new');
  const [dupValue, setDupValue] = useState('');
  const [overrideOpen, setOverrideOpen] = useState(false);
  const [overrideStatus, setOverrideStatus] = useState<VerificationStatus>('pending');
  const [overrideConfidence, setOverrideConfidence] = useState('medium');
  const [overrideNote, setOverrideNote] = useState('');
  const [retestOpen, setRetestOpen] = useState(false);
  const [retestNotes, setRetestNotes] = useState('');
  const [retestProvider, setRetestProvider] = useState('');
  const [retestModel, setRetestModel] = useState('');
  const [retestStart, setRetestStart] = useState(true);
  const [retestBusy, setRetestBusy] = useState(false);
  const [confirm, setConfirm] = useState<null | 'stop' | 'cancel'>(null);
  const [confirmBusy, setConfirmBusy] = useState(false);
  const reloadTimer = useRef<number | undefined>(undefined);
  const activeRetestRef = useRef<Retest | null>(null);

  const loadFinding = useCallback(async (silent = false) => {
    try {
      const f = await get<Finding>(`/api/findings/${encodeURIComponent(id)}`);
      setFinding(f);
      setError('');
      const active = (f.retests ?? []).find((r) => r.taskStatus && ACTIVE_RETEST.includes(r.taskStatus)) ?? null;
      activeRetestRef.current = active;
      if (active) {
        try { setActiveTask(await get<Task>(`/api/tasks/${encodeURIComponent(active.taskId)}`)); } catch { setActiveTask(null); }
      } else {
        setActiveTask(null);
      }
    } catch (e) {
      if (!silent) setError(errorMessage(e));
    }
  }, [id]);

  useEffect(() => {
    setFinding(null); setActiveTask(null); setIntegrity(null); activeRetestRef.current = null;
    loadFinding();
    get<ProviderPublic[]>('/api/providers').then(setProviders).catch(() => undefined);
  }, [id, loadFinding]);

  useEffect(() => {
    if (!finding) return;
    setTriageStatus(finding.status);
    setDupValue(finding.duplicateOf ?? '');
    setOverrideStatus(finding.verificationStatus);
    setOverrideConfidence(finding.confidence);
  }, [finding?.id, finding?.status, finding?.duplicateOf, finding?.verificationStatus, finding?.confidence]);

  useEffect(() => {
    return subscribe((ev) => {
      const d = ev.data as Record<string, unknown>;
      const active = activeRetestRef.current;
      const schedule = (ms = 350) => {
        window.clearTimeout(reloadTimer.current);
        reloadTimer.current = window.setTimeout(() => { void loadFinding(true); }, ms);
      };
      if (ev.type === 'agent.delta') return;
      if (ev.type === 'finding.updated' && d.findingId === id) { schedule(); return; }
      if ((ev.type === 'retest.updated' || ev.type === 'retest.created') && d.findingId === id) { schedule(); return; }
      if (ev.type === 'task.updated') {
        const t = d.task as Task | undefined;
        if (t && active && t.id === active.taskId) {
          setActiveTask(t);
          if (['completed', 'failed', 'canceled', 'stopped'].includes(t.status)) schedule(500);
        }
        if (t && t.findingId === id) schedule(700);
        return;
      }
      if (ev.type === 'task.event') {
        const inner = d.event as { type?: string } | undefined;
        if (d.taskId && active && d.taskId === active.taskId && ['retest_result', 'task_completed', 'task_failed', 'task_canceled', 'task_paused'].includes(String(inner?.type))) schedule(400);
      }
    });
  }, [id, subscribe, loadFinding]);

  if (error && !finding) return <div className="page"><Link to="/findings" className="back-link"><Icon name="arrowLeft" size={14} />Back to findings</Link><ErrorBanner message={error} onRetry={() => loadFinding()} /></div>;
  if (!finding) return <div className="page"><LoadingBlock label="Loading finding…" /></div>;

  const activeRetest = (finding.retests ?? []).find((r) => r.taskStatus && ACTIVE_RETEST.includes(r.taskStatus)) ?? null;
  const initialVerifications = (finding.verifications ?? []).filter((v) => v.kind !== 'retest');
  const latestVerification = initialVerifications[0] ?? finding.verifications?.[0];
  const otherVerifications = (finding.verifications ?? []).filter((v) => v.id !== latestVerification?.id);
  const candidateDups = (finding.duplicateCandidates ?? []).filter((c) => c.id !== finding.duplicateOf);
  const retestModels = providers.find((p) => p.id === retestProvider)?.models ?? [];

  const verifyIntegrity = async () => {
    setIntegrityBusy(true);
    try {
      const res = await get<typeof integrity>(`/api/findings/${encodeURIComponent(finding.id)}/evidence-integrity`);
      setIntegrity(res);
      toast.push(res?.ok ? 'Evidence integrity verified — all hashes match' : res?.noEvidence ? 'No evidence to verify' : 'Evidence integrity check found mismatches', res?.ok ? 'success' : 'error');
    } catch (e) { toast.push(errorMessage(e), 'error'); } finally { setIntegrityBusy(false); }
  };
  const saveTriage = async () => {
    setBusy('triage');
    try {
      await patch(`/api/findings/${finding.id}`, { status: triageStatus });
      toast.push(`Triage status set to ${titleCase(triageStatus)}`, 'success');
      await loadFinding(true);
    } catch (e) { toast.push(errorMessage(e), 'error'); } finally { setBusy(''); }
  };
  const saveDuplicate = async (value: string | null) => {
    setBusy('duplicate');
    try {
      await patch(`/api/findings/${finding.id}`, { duplicateOf: value });
      toast.push(value ? 'Finding linked as duplicate' : 'Duplicate link removed', 'success');
      await loadFinding(true);
    } catch (e) { toast.push(errorMessage(e), 'error'); } finally { setBusy(''); }
  };
  const applyOverride = async () => {
    setBusy('override');
    try {
      await patch(`/api/findings/${finding.id}`, { verificationStatus: overrideStatus, confidence: overrideConfidence, note: overrideNote.trim() || undefined });
      toast.push('Manual verification override recorded', 'success');
      setOverrideNote('');
      await loadFinding(true);
    } catch (e) { toast.push(errorMessage(e), 'error'); } finally { setBusy(''); }
  };
  const submitRetest = async () => {
    setRetestBusy(true);
    try {
      const res = await post<{ task: Task; retest: Retest }>(`/api/findings/${finding.id}/retest`, { notes: retestNotes.trim(), start: retestStart, providerId: retestProvider || undefined, model: retestProvider ? retestModel || undefined : undefined });
      setRetestOpen(false); setRetestNotes(''); setRetestProvider(''); setRetestModel('');
      toast.push(res.task.status === 'running' ? 'Independent retest started' : 'Retest queued', 'success');
      await loadFinding(true);
    } catch (e) { toast.push(errorMessage(e), 'error'); } finally { setRetestBusy(false); }
  };
  const retestAction = async (action: 'pause' | 'resume' | 'stop' | 'cancel') => {
    if (!activeRetest) return;
    setBusy('retest-' + action);
    setConfirmBusy(true);
    try {
      const t = await post<Task>(`/api/tasks/${encodeURIComponent(activeRetest.taskId)}/${action}`, {});
      setActiveTask(t);
      toast.push(action === 'pause' ? 'Retest paused' : action === 'resume' ? 'Retest resumed' : action === 'stop' ? 'Graceful stop requested for retest' : 'Retest canceled', action === 'cancel' ? 'info' : 'success');
      setConfirm(null);
      await loadFinding(true);
    } catch (e) { toast.push(errorMessage(e), 'error'); } finally { setBusy(''); setConfirmBusy(false); }
  };

  return (
    <div className="page">
      <Link to="/findings" className="back-link"><Icon name="arrowLeft" size={14} />Back to findings</Link>
      <div className="page-header" style={{ marginBottom: 16 }}>
        <div style={{ minWidth: 0, flex: 1 }}>
          <div className="meta-row mb-8">
            <SeverityBadge severity={finding.severity} />
            <VerificationBadge status={finding.verificationStatus} />
            <RetestBadge state={finding.retestState} />
            <span className="badge badge-outline">Triage: {titleCase(finding.status)}</span>
            <span className="badge badge-outline">Confidence: {finding.confidence}</span>
            {finding.duplicateOf && <span className="badge badge-duplicate"><Icon name="link" size={11} /> Duplicate of {finding.duplicateOf}</span>}
          </div>
          <h1 className="page-title" style={{ fontSize: 23 }}>{finding.title}</h1>
          <div className="small muted mt-8"><span className="mono">{finding.id}</span> · <Link to={`/projects/${finding.projectId}`}>{finding.projectName}</Link> · task <Link to={`/tasks/${finding.taskId}`}>{finding.taskTitle ?? finding.taskId}</Link> · category {finding.category}</div>
        </div>
        <div className="header-actions">
          {activeRetest ? <Link to={`/tasks/${activeRetest.taskId}`} className="btn btn-secondary"><Icon name="activity" size={15} />View retest task</Link> : <button className="btn btn-primary" onClick={() => setRetestOpen(true)} disabled={busy !== ''}><Icon name="retest" size={15} />Retest finding</button>}
        </div>
      </div>

      <div className="finding-layout">
        <div className="stack">
          <div className="card card-pad">
            <div className="section-title">Description</div>
            <div className="pre" style={{ fontSize: 14, lineHeight: 1.65, color: 'var(--text-2)' }}>{finding.description}</div>
            {finding.impact && <><div className="section-title mt-20">Security impact</div><div className="pre" style={{ fontSize: 14, lineHeight: 1.65, color: 'var(--text-2)' }}>{finding.impact}</div></>}
            {finding.remediation && <><div className="section-title mt-20">Remediation</div><div className="pre" style={{ fontSize: 14, lineHeight: 1.65, color: 'var(--text-2)' }}>{finding.remediation}</div></>}
          </div>

          <div className="card card-pad">
            <div className="section-title">Reproduction steps</div>
            {finding.reproductionSteps.length === 0 ? <div className="small muted">No reproduction steps recorded.</div> : (
              <ol className="repro-steps">{finding.reproductionSteps.map((s, i) => <li key={i}><span className="pre grow">{s}</span></li>)}</ol>
            )}
          </div>

          <div className="card card-pad">
            <div className="between wrap mb-12">
              <div className="section-title" style={{ margin: 0 }}>Evidence <span className="tab-count">{finding.evidence.length}</span></div>
              <div className="row wrap" style={{ gap: 8 }}>
                <span className="small muted">Sensitive header values are redacted in stored captures.</span>
                <button className="btn btn-secondary btn-sm" onClick={verifyIntegrity} disabled={integrityBusy || finding.evidence.length === 0}>{integrityBusy ? <span className="spinner" /> : <Icon name="shield" size={14} />}Verify integrity</button>
              </div>
            </div>
            {integrity && (
              <div className={`integrity-box ${integrity.ok ? 'ok' : 'bad'}`}>
                <div className="between wrap">
                  <div className="row"><Icon name={integrity.ok ? 'shield' : 'alert'} size={16} /><b>{integrity.ok ? 'Evidence integrity verified' : integrity.noEvidence ? 'No evidence items' : 'Integrity mismatch detected'}</b><span className="tiny muted">{fmtDate(integrity.checkedAt, true)}</span></div>
                  <button className="btn btn-ghost btn-icon btn-sm" onClick={() => setIntegrity(null)} aria-label="Dismiss integrity result"><Icon name="x" size={14} /></button>
                </div>
                <div className="small muted mt-8">Digest <span className="mono break">{integrity.digest}</span></div>
                <div className="integrity-items">
                  {integrity.items.map((item) => (
                    <div className={`integrity-item ${item.ok ? 'ok' : 'bad'}`} key={item.id}>
                      <span className="integrity-mark"><Icon name={item.ok ? 'check' : 'x'} size={13} /></span>
                      <div className="grow"><div className="small"><b>{item.title}</b> <span className="chip">{item.kind}</span></div><div className="tiny muted mt-4">{item.detail}</div><div className="tiny mono faint break mt-4">expected {item.expectedSha256.slice(0, 20)}…{item.actualSha256 && item.actualSha256 !== item.expectedSha256 ? ` · actual ${item.actualSha256.slice(0, 20)}…` : ''}</div></div>
                    </div>
                  ))}
                </div>
              </div>
            )}
            {finding.evidence.length === 0 ? <EmptyState icon="file" title="No evidence captured" description="Findings require evidence before they are saved. This finding may have been created manually." /> : finding.evidence.map((e) => <EvidenceCard e={e} key={e.id} />)}
          </div>

          <div className="card card-pad">
            <div className="section-title"><Icon name="shield" size={14} /> Independent verification</div>
            {!latestVerification ? (
              <InfoBanner kind="info">This finding is <b>pending independent verification</b>. A fresh verifier agent must reproduce the issue and attach evidence from its own run before it can be confirmed.</InfoBanner>
            ) : (
              <>
                <div className={`verdict-box ${latestVerification.verdict}`}>
                  <div className="meta-row mb-8">
                    <StatusBadge status={latestVerification.verdict} />
                    <span className="badge badge-outline">confidence {latestVerification.confidence}</span>
                    <span className="badge badge-neutral">{latestVerification.kind === 'manual' ? 'manual operator override' : latestVerification.kind === 'retest' ? 'retest verdict' : 'independent verifier'}</span>
                    <span className="small muted">round {latestVerification.round} · {fmtDate(latestVerification.createdAt, true)}</span>
                  </div>
                  <div className="pre" style={{ fontSize: 13.5, color: 'var(--text-2)', lineHeight: 1.65 }}>{latestVerification.reasoning}</div>
                  {(() => {
                    const ev = latestVerification.evidence as Record<string, unknown>;
                    return (
                      <>
                        {ev?.notes ? <div className="small muted mt-12"><b>Verifier notes:</b> {String(ev.notes)}</div> : null}
                        {(Array.isArray(ev?.traffic_ids) && ev.traffic_ids.length > 0) || (Array.isArray(ev?.artifact_ids) && ev.artifact_ids.length > 0) ? (
                          <div className="evidence-ids">{Array.isArray(ev?.traffic_ids) && (ev.traffic_ids as string[]).map((x) => <span className="chip" key={x}>{x}</span>)}{(Array.isArray(ev?.artifact_ids) ? (ev.artifact_ids as string[]) : []).map((x) => <span className="chip" key={x}>{x}</span>)}</div>
                        ) : null}
                      </>
                    );
                  })()}
                </div>
                {otherVerifications.length > 0 && (
                  <details className="mt-12"><summary className="small muted" style={{ cursor: 'pointer' }}>Verification &amp; retest history ({otherVerifications.length} earlier record(s))</summary>
                    <div className="timeline mt-12">
                      {otherVerifications.map((v) => (
                        <div className={`timeline-item ${v.verdict === 'confirmed' ? 'good' : v.verdict === 'falsified' ? 'bad' : 'warn'}`} key={v.id}>
                          <div className="timeline-head"><StatusBadge status={v.verdict} /><span className="badge badge-neutral">{v.kind}</span><span className="small muted">round {v.round} · {fmtDate(v.createdAt, true)}</span></div>
                          <div className="small muted pre">{v.reasoning}</div>
                        </div>
                      ))}
                    </div>
                  </details>
                )}
              </>
            )}
          </div>

          <div className="card card-pad">
            <div className="between wrap mb-12">
              <div className="section-title" style={{ margin: 0 }}><Icon name="retest" size={14} /> Retests <span className="tab-count">{finding.retests?.length ?? 0}</span></div>
              {activeRetest ? <span className="small muted">Attempt {activeRetest.attempt} in progress</span> : <button className="btn btn-sm btn-secondary" onClick={() => setRetestOpen(true)}><Icon name="retest" size={14} />Request retest</button>}
            </div>
            {activeRetest && (
              <div className="active-retest">
                <div className="between wrap">
                  <div><b>Retest attempt {activeRetest.attempt} is {activeTask?.status ? titleCase(activeTask.status) : activeRetest.status}</b><div className="small muted">Retest task <Link to={`/tasks/${activeRetest.taskId}`} className="mono">{activeRetest.taskId}</Link>{activeRetest.notes ? ` · ${activeRetest.notes}` : ''}</div></div>
                  <div className="row wrap" style={{ gap: 6 }}>
                    {(activeTask?.status === 'running' || activeTask?.status === 'waiting_approval') && <button className="btn btn-sm btn-secondary" onClick={() => retestAction('pause')} disabled={busy !== ''}><Icon name="pause" size={13} />Pause</button>}
                    {activeTask?.status === 'paused' && <button className="btn btn-sm btn-primary" onClick={() => retestAction('resume')} disabled={busy !== ''}><Icon name="play" size={13} />Resume</button>}
                    {(activeTask?.status === 'running' || activeTask?.status === 'waiting_approval') && <button className="btn btn-sm btn-secondary" onClick={() => setConfirm('stop')} disabled={busy !== ''}><Icon name="stop" size={13} />Stop</button>}
                    {activeTask && activeTask.status !== 'stopping' && <button className="btn btn-sm btn-danger" onClick={() => setConfirm('cancel')} disabled={busy !== ''}><Icon name="x" size={13} />Cancel</button>}
                  </div>
                </div>
                <div className="progress-row"><ProgressBar value={activeTask?.progress ?? 0} status={activeTask?.status} /><span className="progress-value">{activeTask?.progress ?? 0}%</span></div>
                {activeTask?.progressNote && <div className="small muted mt-8">{activeTask.progressNote}</div>}
                {activeTask?.error && <div className="small mt-8" style={{ color: 'var(--red)' }}>{activeTask.error}</div>}
                <div className="small muted mt-8">Control this retest from the terminal too: <span className="mono">drift tasks pause|resume|stop|cancel|watch {activeRetest.taskId}</span></div>
              </div>
            )}
            {(finding.retests?.length ?? 0) === 0 ? (
              <div className="small muted">No retests yet. A retest launches a fresh independent agent with the original scope and reproduction steps to check whether the issue is still present, fixed, partially fixed, or inconclusive.</div>
            ) : <div className="timeline">{finding.retests!.map((r) => <RetestCard r={r} findingId={finding.id} key={r.id} />)}</div>}
          </div>
        </div>

        <div className="stack">
          <div className="card card-pad">
            <div className="section-title">Affected asset</div>
            <dl className="kv">
              <dt>Endpoint</dt><dd><div className="row" style={{ gap: 6, alignItems: 'flex-start' }}><MethodBadge method={finding.method} /><span className="mono small break">{finding.endpoint}</span></div></dd>
              {finding.parameter && <><dt>Parameter</dt><dd className="mono">{finding.parameter}</dd></>}
              <dt>Category</dt><dd>{finding.category}</dd>
              <dt>CVSS</dt><dd>{finding.cvssScore !== null ? `${finding.cvssScore}${finding.cvssVector ? ' · ' + finding.cvssVector : ''}` : '—'}</dd>
              <dt>Confidence</dt><dd>{finding.confidence}</dd>
              <dt>Retest state</dt><dd>{finding.retestState === 'none' ? 'Never retested' : titleCase(finding.retestState)}</dd>
              <dt>Verified</dt><dd>{finding.verifiedAt ? fmtDate(finding.verifiedAt, true) : '—'}</dd>
              <dt>Created</dt><dd>{fmtDate(finding.createdAt, true)}</dd>
              <dt>Updated</dt><dd>{timeAgo(finding.updatedAt)}</dd>
              <dt>Fingerprint</dt><dd className="mono tiny break">{finding.fingerprint}</dd>
            </dl>
            <div className="row wrap mt-12"><Link to={`/tasks/${finding.taskId}`} className="btn btn-secondary btn-sm"><Icon name="tasks" size={14} />Source task</Link><Link to={`/reports?project=${finding.projectId}&task=${finding.taskId}`} className="btn btn-ghost btn-sm"><Icon name="reports" size={14} />Reports</Link></div>
          </div>

          <div className="card card-pad">
            <div className="section-title">Triage</div>
            <div className="field mb-12"><label>Workflow status</label><div className="row"><select className="input" value={triageStatus} onChange={(e) => setTriageStatus(e.target.value as FindingStatus)}>{FINDING_STATUSES.map((s) => <option key={s} value={s}>{titleCase(s)}</option>)}</select><button className="btn btn-primary btn-sm" onClick={saveTriage} disabled={busy === 'triage' || triageStatus === finding.status}>{busy === 'triage' ? <span className="spinner" /> : null}Save</button></div><span className="field-hint">Triage status is separate from the verification verdict. Manual statuses never overwrite the verifier's evidence.</span></div>
            <div className="divider" />
            <div className="field">
              <label>Duplicate detection</label>
              {finding.duplicateOf ? (
                <div className="banner banner-warn mb-8"><Icon name="link" size={15} style={{ flex: '0 0 15px', marginTop: 2 }} /><div className="grow">Linked as duplicate of <Link to={`/findings/${finding.duplicateOf}`} className="mono">{finding.duplicateOf}</Link>.<div className="mt-8"><button className="btn btn-sm btn-secondary" onClick={() => saveDuplicate(null)} disabled={busy === 'duplicate'}>Unlink duplicate</button></div></div></div>
              ) : candidateDups.length > 0 ? (
                <><select className="input input-sm mb-8" value={dupValue} onChange={(e) => setDupValue(e.target.value)}><option value="">Select similar finding…</option>{candidateDups.map((c) => <option key={c.id} value={c.id}>{c.id} — {truncate(c.title, 44)} ({c.verificationStatus})</option>)}</select><button className="btn btn-secondary btn-sm" onClick={() => dupValue && saveDuplicate(dupValue)} disabled={!dupValue || busy === 'duplicate'}>Link as duplicate</button></>
              ) : <span className="field-hint">No potential duplicates detected in this project by endpoint/category/parameter fingerprint.</span>}
            </div>
          </div>

          <div className="card card-pad">
            <div className="section-title">Manual verification override</div>
            {!overrideOpen ? (
              <><div className="small muted mb-8">The default workflow is automatic independent verification. Operators can override the verdict with a recorded reason; overrides are logged as <span className="mono">kind=manual</span> in the verification history and audit log.</div><button className="btn btn-ghost btn-sm" onClick={() => setOverrideOpen(true)}><Icon name="edit" size={14} />Open override controls</button></>
            ) : (
              <div className="stack" style={{ gap: 10 }}>
                <div className="field"><label>Verification verdict</label><select className="input input-sm" value={overrideStatus} onChange={(e) => setOverrideStatus(e.target.value as VerificationStatus)}>{VERIFICATION_STATUSES.map((s) => <option key={s} value={s}>{titleCase(s)}</option>)}</select></div>
                <div className="field"><label>Confidence</label><select className="input input-sm" value={overrideConfidence} onChange={(e) => setOverrideConfidence(e.target.value)}>{CONFIDENCES.map((c) => <option key={c} value={c}>{c}</option>)}</select></div>
                <div className="field"><label>Reason / note</label><textarea className="input input-sm" rows={2} value={overrideNote} onChange={(e) => setOverrideNote(e.target.value)} placeholder="Why are you overriding the verifier?" /></div>
                <div className="row"><button className="btn btn-primary btn-sm" onClick={applyOverride} disabled={busy === 'override' || (overrideStatus === finding.verificationStatus && overrideConfidence === finding.confidence)}>{busy === 'override' ? <span className="spinner" /> : null}Apply override</button><button className="btn btn-ghost btn-sm" onClick={() => setOverrideOpen(false)}>Close</button></div>
              </div>
            )}
          </div>
          <div className="card card-pad">
            <div className="section-title">Terminal shortcuts</div>
            <div className="code-block">drift findings show {finding.id}{'\n'}drift findings retest {finding.id}{'\n'}drift approvals list</div>
            <div className="small muted mt-8">Both interfaces share the same database, events and control state.</div>
          </div>
        </div>
      </div>

      {retestOpen && (
        <Modal title="Request independent retest" onClose={() => !retestBusy && setRetestOpen(false)} footer={<><button className="btn btn-ghost" onClick={() => setRetestOpen(false)} disabled={retestBusy}>Cancel</button><button className="btn btn-primary" onClick={submitRetest} disabled={retestBusy}>{retestBusy ? <span className="spinner" /> : <Icon name="retest" size={15} />}Launch retest</button></>}>
          <div className="banner banner-info mb-16"><Icon name="info" size={16} style={{ flex: '0 0 16px', marginTop: 2 }} /><div>A retest creates a new <b>independent retest agent</b> with fresh context, the original scope/authorization and fresh evidence requirements. It never reuses the original agent's session or browser profile. No external reports are submitted.</div></div>
          <div className="stack">
            <div className="field"><label>Operator notes for the retest agent</label><textarea className="input" rows={3} value={retestNotes} onChange={(e) => setRetestNotes(e.target.value)} placeholder="e.g. Output encoding was deployed in build 2.4.1; verify whether /search and equivalent paths are fixed." /></div>
            <div className="form-grid">
              <div className="field"><label>Retest model provider (optional)</label><select className="input" value={retestProvider} onChange={(e) => { const pid = e.target.value; setRetestProvider(pid); const p = providers.find((x) => x.id === pid); setRetestModel(p ? p.defaultModel || p.models[0]?.id || '' : ''); }}><option value="">Use retest / assessment default</option>{providers.map((p) => <option key={p.id} value={p.id}>{p.name}{p.hasKey ? '' : ' (no key)'}</option>)}</select></div>
              <div className="field"><label>Model {retestProvider ? '' : '(default)'}</label>{!retestProvider ? <input className="input" value="" disabled placeholder="Default retest model" /> : retestModels.length ? <select className="input" value={retestModel} onChange={(e) => setRetestModel(e.target.value)}><option value="">Provider default</option>{retestModels.map((m) => <option key={m.id} value={m.id}>{m.id}</option>)}</select> : <input className="input input-mono" value={retestModel} onChange={(e) => setRetestModel(e.target.value)} placeholder="Model id" />}</div>
            </div>
            <label className="checkbox"><input type="checkbox" checked={retestStart} onChange={(e) => setRetestStart(e.target.checked)} /><span><b>Start the retest immediately.</b> Leave unchecked to queue it and start later from the task page or terminal.</span></label>
            <div className="small muted">Scope inherited from the original task: {finding.endpoint}{providers.length === 0 ? ' · No providers found — configure one first.' : ''}</div>
          </div>
        </Modal>
      )}
      <ConfirmDialog open={confirm === 'stop'} title="Gracefully stop the retest?" confirmLabel="Request stop" busy={confirmBusy} message="The retest agent will be asked to wrap up. If no verdict is submitted, the retest is recorded as stopped/canceled and the previous retest state is restored." onCancel={() => setConfirm(null)} onConfirm={() => retestAction('stop')} />
      <ConfirmDialog open={confirm === 'cancel'} title="Cancel the retest?" danger confirmLabel="Cancel retest" busy={confirmBusy} message="The retest agent stops immediately with no verdict. The finding's retest state reverts to its last completed retest result. Partial logs and evidence remain in the retest task." onCancel={() => setConfirm(null)} onConfirm={() => retestAction('cancel')} />
    </div>
  );
}
