import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { del, errorMessage, get, patch, post } from '../api';
import type { Approval, CoverageEntry, CoverageParameter, CoverageSummary, EvidenceManifest, Finding, HttpTraffic, OastDnsQuery, OastDnsToken, PlanItem, Report, ResourceStats, Retest, Task, TaskArtifact, TaskEvent, TaskRun, TaskStatus, TaskReachability, ToolExecution } from '../../../src/shared/types';
import { Link, navigate } from '../router';
import { Icon } from '../components/Icon';
import { ConfirmDialog, EmptyState, ErrorBanner, InfoBanner, KindBadge, LoadingBlock, MethodBadge, ProgressBar, RetestBadge, SeverityBadge, StatusBadge, VerificationBadge } from '../components/ui';
import { useLiveState, useToast } from '../live';
import { bytes, clock, fmtDate, formatDuration, timeAgo, titleCase, truncate, tryPrettyJson } from '../format';

interface Checkpoint { id: number; kind: string; state: Record<string, unknown>; createdAt: string }
interface TaskDetail extends Task { checkpoints?: Checkpoint[]; artifacts?: TaskArtifact[]; trafficCount?: number; plan?: PlanItem[]; planCounts?: { total: number; pending: number; inProgress: number; done: number; skipped: number }; runs?: TaskRun[]; coverage?: CoverageSummary; coverageEntries?: CoverageEntry[]; coverageParameters?: CoverageParameter[]; lifecycleState?: { stage: string; stages: Array<{ stage: string; status: string; summary: string; recommendations: string[] }>; discoveryBudget: { used: number; max: number | null; remaining: number | null } }; toolExecutions?: ToolExecution[]; resource?: ResourceStats; candidates?: { total: number; byLifecycle: Record<string, number>; items: Finding[] }; chains?: any[]; impacts?: any[]; exploration?: { nodes: any[]; edges: any[] }; promptVersions?: Array<{ id: string; agentRole: string; version: string; hash: string; runId: string | null; createdAt: string }>; plannerCycles?: Array<{ id: string; round: number; trigger: string; mode: string; summary: string; selected: any[]; scores: any[]; decisions: any[]; durationMs: number; createdAt: string }>; playbookLoads?: Array<{ skillName: string; count: number; sessions: number; bytes: number; lastLoadedAt: string }>; oast?: { enabled: boolean; publicBaseUrl: string; publicUrlConfigured: boolean; tokens: number; activeTokens: number; interactions: number; receipts: number; recentTokens: Array<{ id: string; token: string; callbackUrl: string; vulnClass: string; endpoint: string; method: string; parameter: string; location: string; interactionCount: number; expiresAt: string; revokedAt: string | null }>; dnsTokens?: number; dnsQueries?: number; dnsReceipts?: number; dnsResponder?: { running: boolean; host: string; port: number | null; zone: string; resolveIp: string; warning?: string }; reachability?: TaskReachability | null; warning?: string }; oastDnsTokens?: OastDnsToken[]; oastDnsQueries?: OastDnsQuery[]; reachability?: TaskReachability | null }
interface TrafficSummary { id: string; taskId: string; role: string; agentName?: string; sessionId?: string | null; runId?: string | null; toolName?: string; method: string; url: string; status: number | null; durationMs: number; error: string | null; ts: string; hasRequestBody: boolean; hasResponseBody: boolean; responseTruncated: boolean }

const TERMINAL: TaskStatus[] = ['completed', 'failed', 'canceled', 'stopped'];
const ACTIVE_RETEST: TaskStatus[] = ['queued', 'running', 'paused', 'waiting_approval', 'stopping'];

const EVENT_ICONS: Record<string, string> = { success: '✔', warn: '!', error: '✘', debug: '·', info: '•' };

type ActivityFilter = 'all' | 'agent' | 'tools' | 'verify' | 'warnings';

function eventMatches(ev: TaskEvent, filter: ActivityFilter): boolean {
  if (filter === 'all') return true;
  if (filter === 'warnings') return ev.level === 'warn' || ev.level === 'error';
  if (filter === 'tools') return ['tool_call', 'tool_result', 'tool_denied', 'approval_requested', 'approval_approved', 'approval_denied'].includes(ev.type);
  if (filter === 'verify') return ev.type.startsWith('verification') || ev.type.startsWith('retest') || ev.type.startsWith('verifier_') || ['finish_reminder', 'finish_missing', 'finish'].includes(ev.type);
  if (filter === 'agent') return ['agent_message', 'agent_started', 'agent_note', 'agent_finished', 'context_compaction', 'provider_retry', 'provider_retry_exhausted'].includes(ev.type);
  return true;
}

function eventIcon(ev: TaskEvent): string {
  if (ev.type === 'agent_message') return '▸';
  if (ev.type === 'tool_call') return '⚙';
  if (ev.type === 'tool_result') return '↳';
  if (ev.type === 'verification_result') return '✓';
  if (ev.type === 'finding_created') return '★';
  if (ev.type === 'approval_requested') return '⚑';
  if (ev.type === 'scope_violation') return '⛔';
  if (ev.type === 'delegation_started') return '⇉';
  if (ev.type === 'delegation_completed') return '⇇';
  if (ev.type === 'specialist_started') return '◈';
  if (ev.type === 'plan_updated') return '☰';
  return EVENT_ICONS[ev.level] ?? '•';
}

function TrafficDrawer({ id, onClose }: { id: string; onClose: () => void }) {
  const [t, setT] = useState<HttpTraffic | null>(null);
  const [err, setErr] = useState('');
  useEffect(() => {
    setT(null);
    get<HttpTraffic>(`/api/traffic/${encodeURIComponent(id)}`).then(setT).catch((e) => setErr(errorMessage(e)));
  }, [id]);
  const statusCls = !t ? '' : t.error || !t.status ? 'status-err' : `status-${String(t.status)[0]}`;
  return (
    <div className="drawer-backdrop" onMouseDown={(e) => { if (e.target === e.currentTarget) onClose(); }}>
      <div className="drawer">
        <div className="drawer-header">
          <div><div className="card-title"><Icon name="activity" size={16} /> HTTP traffic</div><div className="tiny mono muted">{id}</div></div>
          <button className="btn btn-ghost btn-icon" onClick={onClose} aria-label="Close"><Icon name="x" /></button>
        </div>
        <div className="drawer-body">
          {err && <ErrorBanner message={err} />}
          {!t ? <LoadingBlock label="Loading traffic…" /> : (
            <>
              <div className="http-card">
                <div className="http-card-head"><MethodBadge method={t.method} /><span className="break grow">{t.url}</span>{t.error ? <span className="status-code status-err">ERROR</span> : <span className={`status-code ${statusCls}`}>{t.status ?? '—'}</span>}</div>
                <div className="small muted" style={{ padding: '8px 13px 0' }}>Captured {fmtDate(t.ts, true)} · {t.durationMs}ms · role: {t.role}{t.agentName ? ` / ${t.agentName}` : ''}{t.toolName ? ` · tool: ${t.toolName}` : ''}{t.runId ? ` · run: ${t.runId}` : ''} · headers redacted for storage</div>
              </div>
              <div className="http-card">
                <div className="http-card-head"><b>Request</b></div>
                <div className="http-sub">Headers</div>
                <pre className="http-pre">{Object.entries(t.requestHeaders).map(([k, v]) => `${k}: ${v}`).join('\n') || '(none)'}</pre>
                {t.requestBody && <><div className="http-sub">Body</div><pre className="http-pre">{tryPrettyJson(t.requestBody)}</pre></>}
              </div>
              <div className="http-card">
                <div className="http-card-head"><b>Response</b>{t.error && <span className="status-code status-err">{t.error}</span>}</div>
                <div className="http-sub">Headers</div>
                <pre className="http-pre">{Object.entries(t.responseHeaders).map(([k, v]) => `${k}: ${v}`).join('\n') || '(none)'}</pre>
                {t.responseBody !== null && <><div className="http-sub">Body {t.responseTruncated ? '(capture truncated at 512 KB)' : ''}</div><pre className="http-pre">{tryPrettyJson(t.responseBody)}</pre></>}
              </div>
            </>
          )}
        </div>
      </div>
    </div>
  );
}

function RetestSummaryCard({ retest, findingId, activeTaskId }: { retest: Retest; findingId: string; activeTaskId?: string }) {
  const ev = retest.evidence as Record<string, unknown>;
  return (
    <div className="card card-pad mb-16" style={{ borderColor: retest.verdict === 'fixed' ? 'rgba(69,214,155,.35)' : retest.verdict === 'still_present' ? 'rgba(255,92,92,.3)' : undefined }}>
      <div className="between wrap mb-8">
        <div className="row wrap"><span className="badge badge-kind">Retest attempt {retest.attempt}</span>{retest.verdict ? <StatusBadge status={retest.verdict} /> : <StatusBadge status={retest.status} />}{retest.taskStatus && ACTIVE_RETEST.includes(retest.taskStatus) && <span className="small muted">task is {titleCase(retest.taskStatus)}</span>}</div>
        {activeTaskId === retest.taskId && <Link to={`/findings/${findingId}`} className="small">Open finding <Icon name="chevronRight" size={12} /></Link>}
      </div>
      {retest.summary && <div style={{ fontWeight: 600, marginBottom: 4 }}>{retest.summary}</div>}
      {retest.reasoning && <div className="small muted pre" style={{ marginBottom: 8 }}>{retest.reasoning}</div>}
      {ev?.notes ? <div className="small muted">Evidence notes: {String(ev.notes)}</div> : null}
      <div className="evidence-ids">
        {Array.isArray(ev?.traffic_ids) && (ev.traffic_ids as string[]).map((id) => <span className="chip" key={id}>{id}</span>)}
        {Array.isArray(ev?.artifact_ids) && (ev.artifact_ids as string[]).map((id) => <span className="chip" key={id}>{id}</span>)}
      </div>
      {retest.error && <div className="small" style={{ color: 'var(--red)', marginTop: 8 }}>Error: {retest.error}</div>}
    </div>
  );
}

export function TaskDetailPage({ id }: { id: string }) {
  const toast = useToast();
  const { subscribe } = useLiveState();
  const [task, setTask] = useState<TaskDetail | null>(null);
  const [approvals, setApprovals] = useState<Approval[]>([]);
  const [events, setEvents] = useState<TaskEvent[]>([]);
  const [findings, setFindings] = useState<Finding[]>([]);
  const [traffic, setTraffic] = useState<TrafficSummary[]>([]);
  const [reports, setReports] = useState<Report[]>([]);
  const [manifests, setManifests] = useState<EvidenceManifest[]>([]);
  const [manifestVerify, setManifestVerify] = useState<Record<string, { ok: boolean; signatureValid: boolean; digestValid: boolean; chainValid: boolean; liveValid?: boolean }>>({});
  const [planTitle, setPlanTitle] = useState('');
  const [planPhase, setPlanPhase] = useState('testing');
  const [planPriority, setPlanPriority] = useState('2');
  const [retest, setRetest] = useState<Retest | null>(null);
  const [retestFindingId, setRetestFindingId] = useState('');
  const [steerText, setSteerText] = useState('');
  const [error, setError] = useState('');
  const [tab, setTab] = useState('activity');
  const [eventFilter, setEventFilter] = useState<ActivityFilter>('all');
  const [liveDelta, setLiveDelta] = useState<{ role: string; text: string } | null>(null);
  const [approvalNotes, setApprovalNotes] = useState<Record<string, string>>({});
  const [busy, setBusy] = useState('');
  const [confirm, setConfirm] = useState<null | 'stop' | 'cancel' | 'restart' | 'delete'>(null);
  const [confirmBusy, setConfirmBusy] = useState(false);
  const [trafficId, setTrafficId] = useState<string | null>(null);
  const [artifactPreview, setArtifactPreview] = useState<TaskArtifact | null>(null);
  const logRef = useRef<HTMLDivElement | null>(null);
  const autoScrollRef = useRef(true);
  const reloadTimer = useRef<number | undefined>(undefined);

  const loadAll = useCallback(async (opts: { silent?: boolean } = {}) => {
    try {
      const t = await get<TaskDetail>(`/api/tasks/${encodeURIComponent(id)}`);
      setTask(t);
      const [ap, ev, fi, tr, rp, mf] = await Promise.all([
        get<Approval[]>(`/api/approvals?task_id=${encodeURIComponent(t.id)}&limit=100`),
        get<TaskEvent[]>(`/api/tasks/${encodeURIComponent(t.id)}/events?limit=400&order=desc`),
        get<Finding[]>(`/api/findings?task_id=${encodeURIComponent(t.id)}&limit=200`),
        get<TrafficSummary[]>(`/api/tasks/${encodeURIComponent(t.id)}/traffic?limit=300`),
        get<Report[]>(`/api/reports?task_id=${encodeURIComponent(t.id)}&limit=100`),
        get<EvidenceManifest[]>(`/api/tasks/${encodeURIComponent(t.id)}/evidence-manifests`),
      ]);
      setApprovals(ap); setEvents(ev.slice().reverse()); setFindings(fi); setTraffic(tr); setReports(rp); setManifests(mf);
      if (t.kind === 'retest' && t.findingId) {
        setRetestFindingId(t.findingId);
        try {
          const f = await get<Finding>(`/api/findings/${encodeURIComponent(t.findingId)}`);
          setRetest((f.retests ?? []).find((r) => r.taskId === t.id) ?? null);
        } catch { setRetest(null); }
      }
      setError('');
    } catch (e) {
      if (!opts.silent) setError(errorMessage(e));
    }
  }, [id]);

  const refreshTask = useCallback(async () => {
    try {
      const t = await get<TaskDetail>(`/api/tasks/${encodeURIComponent(id)}`);
      setTask((prev) => ({ ...(prev ?? {}), ...t }));
    } catch { /* task may have been deleted */ }
  }, [id]);

  useEffect(() => {
    setTask(null); setEvents([]); setLiveDelta(null); setTab('activity');
    loadAll();
  }, [id, loadAll]);

  const scheduleReload = useCallback(() => {
    window.clearTimeout(reloadTimer.current);
    reloadTimer.current = window.setTimeout(() => { void loadAll({ silent: true }); }, 700);
  }, [loadAll]);

  useEffect(() => {
    return subscribe((ev) => {
      const d = ev.data as Record<string, unknown>;
      if (ev.type === 'agent.delta') {
        if (d.taskId === id && typeof d.delta === 'string') {
          setLiveDelta((prev) => ({ role: String(d.role ?? 'agent'), text: ((prev?.text ?? '') + d.delta).slice(-8000) }));
        }
        return;
      }
      if (ev.type === 'task.updated') {
        const t = d.task as Task | undefined;
        if (t && t.id === id) {
          setTask((prev) => (prev ? { ...prev, ...t, checkpoints: prev.checkpoints, artifacts: prev.artifacts, trafficCount: prev.trafficCount } : prev));
          if (TERMINAL.includes(t.status)) scheduleReload();
        }
        return;
      }
      if (ev.type === 'task.event') {
        if (d.taskId !== id) return;
        const inner = d.event as TaskEvent | undefined;
        if (!inner) return;
        setEvents((prev) => (prev.some((e) => e.id === inner.id) ? prev : [...prev.slice(-1499), inner]));
        if (inner.type === 'agent_message') setLiveDelta(null);
        if (['finding_created', 'verification_result', 'retest_result', 'agent_finished', 'task_completed', 'task_failed', 'task_stopped'].includes(inner.type) || /^(finding_|verification_|promotion_|quality_gate|candidate_|chain_|impact_|autonomous_plan|exploration_)/.test(inner.type)) scheduleReload();
        return;
      }
      if (ev.type === 'approval.created' || ev.type === 'approval.updated') {
        if (d.taskId === id) {
          get<Approval[]>(`/api/approvals?task_id=${encodeURIComponent(id)}&limit=100`).then(setApprovals).catch(() => undefined);
          if (ev.type === 'approval.updated') refreshTask();
        }
        return;
      }
      if (ev.type === 'finding.created' || ev.type === 'finding.updated' || ev.type === 'finding.deleted') {
        if (d.taskId === id) scheduleReload();
        return;
      }
      if (ev.type === 'retest.updated') {
        if (d.taskId === id) scheduleReload();
        return;
      }
      if (ev.type === 'report.created' || ev.type === 'report.deleted') {
        if (d.taskId === id) scheduleReload();
        return;
      }
      if (ev.type === 'plan.updated') {
        if (d.taskId === id) scheduleReload();
        return;
      }
      if (ev.type === 'task.deleted' && d.taskId === id) {
        toast.push('This task was deleted', 'info');
        navigate('/tasks');
      }
    });
  }, [id, subscribe, scheduleReload, refreshTask, toast]);

  const visibleEvents = useMemo(() => events.filter((e) => eventMatches(e, eventFilter)), [events, eventFilter]);

  useEffect(() => {
    const el = logRef.current;
    if (el && autoScrollRef.current) el.scrollTop = el.scrollHeight;
  }, [visibleEvents.length, liveDelta?.text, tab, eventFilter]);

  const onLogScroll = () => {
    const el = logRef.current;
    if (!el) return;
    autoScrollRef.current = el.scrollHeight - el.scrollTop - el.clientHeight < 140;
  };

  const act = async (action: 'start' | 'resume' | 'pause' | 'stop' | 'cancel', success: string) => {
    setBusy(action);
    try {
      const t = await post<Task>(`/api/tasks/${encodeURIComponent(id)}/${action}`, {});
      setTask((prev) => (prev ? { ...prev, ...t } : prev));
      toast.push(success, 'success');
      setConfirm(null);
      void loadAll({ silent: true });
    } catch (e) {
      toast.push(errorMessage(e), 'error');
    } finally {
      setBusy('');
    }
  };

  const confirmAction = async () => {
    if (!confirm) return;
    if (confirm === 'stop') return act('stop', 'Graceful stop requested');
    if (confirm === 'cancel') return act('cancel', 'Task canceled');
    setConfirmBusy(true);
    try {
      if (confirm === 'restart') {
        const created = await post<Task>(`/api/tasks/${encodeURIComponent(id)}/restart`, { start: true });
        toast.push(created.status === 'running' ? 'Restarted as a new task' : `Restart created (${created.status})`, created.error ? 'error' : 'success');
        navigate(`/tasks/${created.id}`);
      } else if (confirm === 'delete') {
        await del(`/api/tasks/${encodeURIComponent(id)}`);
        toast.push('Task deleted', 'success');
        navigate('/tasks');
      }
    } catch (e) {
      toast.push(errorMessage(e), 'error');
    } finally {
      setConfirmBusy(false);
      setConfirm(null);
    }
  };

  const decide = async (approvalId: string, decision: 'approve' | 'deny') => {
    setBusy(approvalId);
    try {
      await post(`/api/approvals/${encodeURIComponent(approvalId)}/${decision}`, { note: approvalNotes[approvalId] ?? '' });
      toast.push(decision === 'approve' ? 'Action approved — agent continues' : 'Action denied', decision === 'approve' ? 'success' : 'info');
      setApprovalNotes((p) => ({ ...p, [approvalId]: '' }));
      await loadAll({ silent: true });
    } catch (e) {
      toast.push(errorMessage(e), 'error');
    } finally {
      setBusy('');
    }
  };

  const generateReport = async () => {
    setBusy('report');
    try {
      const generated = await post<Report[]>(`/api/tasks/${encodeURIComponent(id)}/report`, { formats: 'all' });
      toast.push(`Generated ${generated.length} report file(s)`, 'success');
      const rp = await get<Report[]>(`/api/reports?task_id=${encodeURIComponent(id)}&limit=100`);
      setReports(rp);
    } catch (e) {
      toast.push(errorMessage(e), 'error');
    } finally {
      setBusy('');
    }
  };

  const createManifest = async () => {
    setBusy('manifest');
    try {
      const m = await post<EvidenceManifest>(`/api/tasks/${encodeURIComponent(id)}/evidence-manifest`, {});
      toast.push(`Evidence manifest #${m.seq} created (${m.id})`, 'success');
      setManifests((prev) => [m, ...prev]);
    } catch (e) { toast.push(errorMessage(e), 'error'); } finally { setBusy(''); }
  };
  const verifyManifest = async (manifestId: string, live: boolean) => {
    setBusy(`verify-${manifestId}`);
    try {
      const v = await get<{ ok: boolean; signatureValid: boolean; digestValid: boolean; chainValid: boolean; liveValid?: boolean }>(`/api/evidence-manifests/${encodeURIComponent(manifestId)}/verify${live ? '?live=1' : ''}`);
      setManifestVerify((prev) => ({ ...prev, [manifestId]: v }));
      toast.push(v.ok ? 'Manifest verification passed' : 'Manifest verification FAILED', v.ok ? 'success' : 'error');
    } catch (e) { toast.push(errorMessage(e), 'error'); } finally { setBusy(''); }
  };

  const submitSteer = async () => {
    if (steerText.trim().length < 2) { toast.push('Enter a steering instruction', 'error'); return; }
    setBusy('steer');
    try {
      await post(`/api/tasks/${encodeURIComponent(id)}/steer`, { message: steerText.trim() });
      setSteerText('');
      toast.push('Steer instruction delivered to task', 'success');
      await loadAll({ silent: true });
    } catch (e) { toast.push(errorMessage(e), 'error'); } finally { setBusy(''); }
  };
  const addPlanItem = async () => {
    if (planTitle.trim().length < 3) { toast.push('Plan item title must be at least 3 characters', 'error'); return; }
    setBusy('plan');
    try {
      await post(`/api/tasks/${encodeURIComponent(id)}/plan`, { title: planTitle.trim(), phase: planPhase, priority: Number(planPriority) || 2 });
      setPlanTitle('');
      toast.push('Plan item added', 'success');
      await loadAll({ silent: true });
    } catch (e) { toast.push(errorMessage(e), 'error'); } finally { setBusy(''); }
  };
  const updatePlanItem = async (itemId: string, body: Record<string, unknown>) => {
    setBusy('plan-' + itemId);
    try {
      await patch(`/api/tasks/${encodeURIComponent(id)}/plan/${encodeURIComponent(itemId)}`, body);
      await loadAll({ silent: true });
    } catch (e) { toast.push(errorMessage(e), 'error'); } finally { setBusy(''); }
  };
  const deletePlanItem = async (itemId: string) => {
    setBusy('plan-' + itemId);
    try {
      await del(`/api/tasks/${encodeURIComponent(id)}/plan/${encodeURIComponent(itemId)}`);
      toast.push('Plan item removed', 'success');
      await loadAll({ silent: true });
    } catch (e) { toast.push(errorMessage(e), 'error'); } finally { setBusy(''); }
  };

  if (error && !task) return <div className="page"><Link to="/tasks" className="back-link"><Icon name="arrowLeft" size={14} />Back to tasks</Link><ErrorBanner message={error} onRetry={() => loadAll()} /></div>;
  if (!task) return <div className="page"><LoadingBlock label="Loading task…" /></div>;

  const pendingApprovals = approvals.filter((a) => a.status === 'pending');
  const isTerminal = TERMINAL.includes(task.status);
  const retestActive = task.kind === 'retest' && ACTIVE_RETEST.includes(task.status);
  const planItems = task.plan ?? [];
  const planCounts = task.planCounts ?? { total: planItems.length, pending: planItems.filter((i) => i.status === 'pending').length, inProgress: planItems.filter((i) => i.status === 'in_progress').length, done: planItems.filter((i) => i.status === 'done').length, skipped: planItems.filter((i) => i.status === 'skipped').length };
  const tabs: Array<{ id: string; label: string; count?: number; icon: string }> = [
    { id: 'activity', label: 'Activity', icon: 'activity' },
    { id: 'plan', label: 'Plan', count: planItems.length, icon: 'plan' },
    { id: 'findings', label: 'Findings', count: findings.length, icon: 'findings' },
    { id: 'traffic', label: 'Traffic', count: traffic.length, icon: 'link' },
    { id: 'artifacts', label: 'Artifacts', count: task.artifacts?.length ?? 0, icon: 'eye' },
    { id: 'coverage', label: 'Coverage', count: task.coverage?.total ?? 0, icon: 'shield' },
    { id: 'candidates', label: 'Candidates', count: task.candidates?.total ?? 0, icon: 'shield' },
    { id: 'exploration', label: 'Exploration', count: task.exploration?.nodes?.length ?? 0, icon: 'target' },
    { id: 'chains', label: 'Chains', count: task.chains?.length ?? 0, icon: 'chain' },
    { id: 'impacts', label: 'Impacts', count: task.impacts?.length ?? 0, icon: 'impact' },
    { id: 'prompts', label: 'Prompts', count: task.promptVersions?.length ?? 0, icon: 'prompts' },
    { id: 'runs', label: 'Runs & tools', count: (task.runs?.length ?? 0) + (task.toolExecutions?.length ?? 0), icon: 'activity' },
    { id: 'details', label: 'Details & checkpoints', icon: 'info' },
  ];
  if (task.kind === 'assessment') tabs.push({ id: 'reports', label: 'Reports', count: reports.length, icon: 'reports' });
  if (task.kind === 'retest') tabs.unshift({ id: 'retest', label: 'Retest result', icon: 'retest' });

  return (
    <div className="page">
      <Link to={task.projectId ? `/projects/${task.projectId}` : '/tasks'} className="back-link"><Icon name="arrowLeft" size={14} />{task.projectName ?? 'Back'}</Link>

      <div className="card task-hero">
        <div className="task-title-row">
          <div style={{ minWidth: 0 }}>
            <div className="row wrap" style={{ gap: 7 }}>
              <StatusBadge status={task.status} />
              <KindBadge kind={task.kind} />
              <span className="badge badge-outline">{titleCase(task.phase)}</span>
              {task.restartOf && <Link to={`/tasks/${task.restartOf}`} className="badge badge-neutral">↻ restart of {task.restartOf}</Link>}
              {task.findingId && <Link to={`/findings/${task.findingId}`} className="badge badge-neutral"><Icon name="shield" size={11} /> finding {task.findingId}</Link>}
            </div>
            <h1>{task.title}</h1>
            <div className="tiny mono muted" style={{ marginTop: 5 }}>{task.id}</div>
          </div>
          <div className="task-actions">
            {task.status === 'queued' && <button className="btn btn-primary" onClick={() => act('start', 'Task started')} disabled={busy !== ''}>{busy === 'start' ? <span className="spinner" /> : <Icon name="play" size={15} />}Start</button>}
            {(task.status === 'running' || task.status === 'waiting_approval') && <button className="btn btn-secondary" onClick={() => act('pause', 'Task paused and checkpointed')} disabled={busy !== ''}>{busy === 'pause' ? <span className="spinner" /> : <Icon name="pause" size={15} />}Pause</button>}
            {task.status === 'paused' && <button className="btn btn-primary" onClick={() => act('resume', 'Task resumed')} disabled={busy !== ''}>{busy === 'resume' ? <span className="spinner" /> : <Icon name="play" size={15} />}Resume</button>}
            {(task.status === 'running' || task.status === 'waiting_approval') && <button className="btn btn-secondary" onClick={() => setConfirm('stop')} disabled={busy !== ''}><Icon name="stop" size={14} />Stop</button>}
            {!isTerminal && task.status !== 'stopping' && <button className="btn btn-danger" onClick={() => setConfirm('cancel')} disabled={busy !== ''}><Icon name="x" size={14} />Cancel</button>}
            {isTerminal && task.kind === 'assessment' && <button className="btn btn-primary" onClick={() => setConfirm('restart')} disabled={busy !== ''}><Icon name="rotate" size={15} />Restart</button>}
            {task.status === 'queued' && <button className="btn btn-danger" onClick={() => setConfirm('delete')} disabled={busy !== ''}><Icon name="trash" size={14} />Delete</button>}
            {isTerminal && <button className="btn btn-ghost" onClick={() => setConfirm('delete')} disabled={busy !== ''}><Icon name="trash" size={14} />Delete</button>}
          </div>
        </div>

        <div className="progress-row">
          <ProgressBar value={task.progress} status={task.status} />
          <span className="progress-value">{task.progress}%</span>
        </div>
        <div className="task-meta-strip">
          <span><b>Agent</b> {task.currentAgent || '—'}</span>
          <span><b>Model</b> <span className="mono">{task.model || 'default'}</span></span>
          <span><b>Turns</b> {task.turns}</span>
          <span><b>Tokens</b> {task.tokensIn.toLocaleString()} in / {task.tokensOut.toLocaleString()} out</span>
          {task.cost > 0 && <span><b>Cost</b> ${task.cost.toFixed(4)}</span>}
          <span><b>Elapsed</b> {formatDuration(task.startedAt, task.endedAt)}</span>
          <span><b>Updated</b> {timeAgo(task.updatedAt)}</span>
        </div>
        {task.progressNote && <div className="small muted mt-8">{task.progressNote}</div>}
        {task.error && <div className="mt-12"><InfoBanner kind="error"><b>Task error:</b> {task.error}</InfoBanner></div>}
        {task.pauseReason && task.status === 'paused' && <div className="mt-12"><InfoBanner kind="warn"><b>Paused:</b> {task.pauseReason}. Resume continues the saved Pi session where possible; cookie jars reset, browser profile persists.</InfoBanner></div>}
        {task.status === 'stopping' && <div className="mt-12"><InfoBanner kind="warn">Graceful stop requested. The agent is finishing its current turn and checkpointing. Use Cancel to abort immediately.</InfoBanner></div>}
      </div>

      {pendingApprovals.length > 0 && (
        <div className="mb-16">
          {pendingApprovals.map((a) => (
            <div className="approval-card" key={a.id}>
              <div className="between wrap">
                <div><div className="approval-title"><Icon name="lock" size={14} style={{ verticalAlign: -2, marginRight: 5 }} />Operator approval required: {a.action}</div><div className="approval-reason">{a.reason} · requested {timeAgo(a.createdAt)} · <span className="mono">{a.id}</span></div></div>
                <span className="badge badge-waiting-approval">Task waiting</span>
              </div>
              {a.risk && <div className="row wrap mt-8" style={{ gap: 6 }}><span className={`badge badge-${a.risk.level === 'high' ? 'high' : a.risk.level === 'medium' ? 'medium' : 'low'}`}>Risk {a.risk.level} · {a.risk.score}/100</span>{a.risk.reasons.map((r) => <span key={r} className="tiny muted">{r}</span>)}</div>}
              {a.details && Object.keys(a.details).length > 0 && <details className="event-detail mt-8"><summary>Request details</summary><pre>{JSON.stringify(a.details, null, 2)}</pre></details>}
              <div className="approval-actions">
                <input className="input input-sm" placeholder="Optional note for the audit log…" value={approvalNotes[a.id] ?? ''} onChange={(e) => setApprovalNotes((p) => ({ ...p, [a.id]: e.target.value }))} />
                <button className="btn btn-success btn-sm" onClick={() => decide(a.id, 'approve')} disabled={busy === a.id}><Icon name="check" size={14} />Approve action</button>
                <button className="btn btn-danger btn-sm" onClick={() => decide(a.id, 'deny')} disabled={busy === a.id}><Icon name="x" size={14} />Deny</button>
              </div>
            </div>
          ))}
        </div>
      )}

      <div className="card">
        <div className="card-body" style={{ paddingBottom: 0 }}>
          <div className="tabs">
            {tabs.map((t) => <button key={t.id} className={`tab ${tab === t.id ? 'active' : ''}`} onClick={() => setTab(t.id)}><Icon name={t.icon} size={14} />{t.label}{t.count !== undefined && <span className="tab-count">{t.count}</span>}</button>)}
          </div>
        </div>
        <div className="card-body" style={{ paddingTop: 4 }}>
          {tab === 'activity' && (
            <>
              <div className="between wrap mb-12">
                <div className="row wrap" style={{ gap: 6 }}>
                  {(['all', 'agent', 'tools', 'verify', 'warnings'] as ActivityFilter[]).map((f) => <button key={f} className={`btn btn-sm ${eventFilter === f ? 'btn-secondary' : 'btn-ghost'}`} onClick={() => setEventFilter(f)}>{titleCase(f === 'verify' ? 'verification' : f)}</button>)}
                </div>
                <div className="row small muted"><span className={`live-pill ${['running', 'waiting_approval', 'stopping'].includes(task.status) ? 'on' : ''}`} style={{ padding: '2px 9px' }}><span className="dot" />{isTerminal ? 'Run finished' : 'Live stream'}</span><span>{events.length} events</span></div>
              </div>
              {!isTerminal && (
                <div className="row wrap mb-12" style={{ gap: 6 }}>
                  <input className="input input-sm grow" placeholder="Steer the active agent (persisted + delivered; e.g. 'Focus on API authorization on /api/orders')" value={steerText} onChange={(e) => setSteerText(e.target.value)} onKeyDown={(e) => { if (e.key === 'Enter') void submitSteer(); }} />
                  <button className="btn btn-secondary btn-sm" onClick={submitSteer} disabled={busy === 'steer' || !steerText.trim()}>{busy === 'steer' ? <span className="spinner" /> : <Icon name="zap" size={13} />}Steer</button>
                </div>
              )}
              <div className="event-log" ref={logRef} onScroll={onLogScroll}>
                {visibleEvents.length === 0 && !liveDelta ? <div className="table-empty">No events in this view yet.</div> : visibleEvents.map((ev) => (
                  <div className={`event-row level-${ev.level}`} key={ev.id}>
                    <span className="event-time">{clock(ev.ts)}</span>
                    <span className="event-icon">{eventIcon(ev)}</span>
                    <span className={`event-source ${ev.source}`}>{ev.source}</span>
                    <div className="event-body">
                      {ev.message}
                      {ev.data && ['tool_call', 'tool_result', 'approval_requested', 'verification_result', 'retest_result'].includes(ev.type) && (
                        <details className="event-detail">
                          <summary>{ev.type === 'tool_call' ? 'tool args' : 'event data'}</summary>
                          <pre>{JSON.stringify(ev.type === 'tool_result' ? { ok: ev.data.ok, durationMs: ev.data.durationMs, summary: ev.data.summary } : ev.data, null, 2)}</pre>
                        </details>
                      )}
                    </div>
                  </div>
                ))}
                {liveDelta?.text && <div className="live-bubble"><span className="live-role">{liveDelta.role} · streaming</span>{liveDelta.text}</div>}
              </div>
              <div className="small faint mt-8">Activity updates live over SSE. Redacted tool arguments and full task events are preserved in the database.</div>
            </>
          )}

          {tab === 'plan' && (
            <div className="plan-panel">
              <div className="plan-overview">
                <div className="plan-progress-copy">
                  <div className="section-title" style={{ marginBottom: 6 }}><Icon name="plan" size={14} /> Engagement plan &amp; coverage</div>
                  <div className="small muted">The lead agent creates a short plan early, updates statuses as work completes, and specialists add their own workstreams. You can curate it here or with <span className="mono">drift plan</span>.</div>
                </div>
                <div className="plan-counts">
                  <span><b>{planCounts.done}</b> done</span>
                  <span><b>{planCounts.inProgress}</b> active</span>
                  <span><b>{planCounts.pending}</b> pending</span>
                  <span><b>{planCounts.skipped}</b> skipped</span>
                </div>
                <div className="progress-row" style={{ marginTop: 10 }}><ProgressBar value={planCounts.total ? Math.round((planCounts.done / planCounts.total) * 100) : 0} /><span className="progress-value">{planCounts.total ? Math.round((planCounts.done / planCounts.total) * 100) : 0}%</span></div>
              </div>
              <div className="plan-add-row">
                <input className="input grow" placeholder="Add a plan item, e.g. Test IDOR on /api/orders/:id…" value={planTitle} onChange={(e) => setPlanTitle(e.target.value)} onKeyDown={(e) => { if (e.key === 'Enter') void addPlanItem(); }} />
                <select className="input" value={planPhase} onChange={(e) => setPlanPhase(e.target.value)} aria-label="Plan phase">{['planning', 'recon', 'enumeration', 'testing', 'verification', 'reporting'].map((p) => <option key={p} value={p}>{p}</option>)}</select>
                <select className="input" value={planPriority} onChange={(e) => setPlanPriority(e.target.value)} aria-label="Plan priority"><option value="1">P1 high</option><option value="2">P2 normal</option><option value="3">P3 low</option></select>
                <button className="btn btn-secondary" onClick={addPlanItem} disabled={busy !== ''}><Icon name="plus" size={14} />Add item</button>
              </div>
              {planItems.length === 0 ? <EmptyState icon="plan" title="No plan items yet" description="Ask the agent to plan with drift_plan, or add the first coverage item above so progress is tracked explicitly." /> : (
                <div className="plan-list">
                  {planItems.map((item) => (
                    <div className={`plan-item status-${item.status}`} key={item.id}>
                      <button type="button" className={`plan-check ${item.status === 'done' ? 'done' : ''}`} title={item.status === 'done' ? 'Mark pending' : 'Mark done'} onClick={() => updatePlanItem(item.id, { status: item.status === 'done' ? 'pending' : 'done' })} disabled={busy !== ''}><Icon name="check" size={13} /></button>
                      <div className="grow">
                        <div className={`plan-title ${item.status === 'done' ? 'struck' : ''}`}>{item.title}</div>
                        <div className="plan-meta"><span className={`badge badge-outline prio-${item.priority}`}>P{item.priority}</span><span className="chip">{item.phase}</span><span className="tiny mono faint">{item.id}</span>{item.notes && <span className="small muted">· {truncate(item.notes, 90)}</span>}</div>
                      </div>
                      <select className="input input-sm plan-status-select" value={item.status} onChange={(e) => updatePlanItem(item.id, { status: e.target.value })} disabled={busy !== ''} aria-label="Plan item status">{['pending', 'in_progress', 'done', 'skipped'].map((st) => <option key={st} value={st}>{titleCase(st)}</option>)}</select>
                      <button className="btn btn-ghost btn-icon btn-sm" title="Delete plan item" onClick={() => deletePlanItem(item.id)} disabled={busy !== ''}><Icon name="trash" size={14} /></button>
                    </div>
                  ))}
                </div>
              )}
            </div>
          )}

          {tab === 'findings' && (
            findings.length === 0 ? <EmptyState icon="findings" title="No findings for this task" description={task.kind === 'retest' ? 'Retest tasks evaluate one existing finding; see the Retest result tab.' : 'Findings saved by the assessment agent appear here as candidates, then an independent verifier assigns confirmed / potential / inconclusive / falsified.'} /> : (
              <div className="finding-list">
                {findings.map((f) => (
                  <Link to={`/findings/${f.id}`} className="finding-row" key={f.id} style={{ paddingLeft: 0 }}>
                    <span className={`sev-bar ${f.severity}`} />
                    <div>
                      <div className="meta-row"><SeverityBadge severity={f.severity} /><VerificationBadge status={f.verificationStatus} /><RetestBadge state={f.retestState} />{f.duplicateOf && <span className="badge badge-duplicate">duplicate of {f.duplicateOf}</span>}</div>
                      <h3>{f.title}</h3>
                      <div className="endpoint">{f.method} {f.endpoint}{f.parameter ? ` · ${f.parameter}` : ''}</div>
                    </div>
                    <div className="finding-side"><span className="small muted">confidence {f.confidence}</span><span className="tiny mono faint">{f.id}</span><Icon name="chevronRight" size={16} /></div>
                  </Link>
                ))}
              </div>
            )
          )}

          {tab === 'traffic' && (
            traffic.length === 0 ? <EmptyState icon="activity" title="No HTTP traffic captured" description="Every HTTP request sent by assessment, verifier and retest agents through the drift_http gateway is captured with redacted headers." /> : (
              <div className="table-wrap">
                <table className="table">
                  <thead><tr><th>Time</th><th>Method</th><th>URL</th><th>Status</th><th>Duration</th><th>Agent</th><th>ID</th></tr></thead>
                  <tbody>
                    {traffic.slice().reverse().map((t) => (
                      <tr key={t.id} className="clickable" onClick={() => setTrafficId(t.id)}>
                        <td className="small muted nowrap">{fmtDate(t.ts, true)}</td>
                        <td><MethodBadge method={t.method} /></td>
                        <td><span className="traffic-url" title={t.url}>{t.url}</span></td>
                        <td>{t.error ? <span className="status-code status-err">ERROR</span> : <span className={`status-code ${t.status && t.status < 300 ? 'status-2' : t.status && t.status < 400 ? 'status-3' : t.status && t.status < 500 ? 'status-4' : 'status-5'}`}>{t.status ?? '—'}</span>}</td>
                        <td className="small muted mono">{t.durationMs}ms</td>
                        <td className="small">{t.role}{t.agentName && t.agentName !== t.role ? ` / ${t.agentName}` : ''}{t.toolName ? <div className="tiny faint mono">{t.toolName}{t.runId ? ` · ${t.runId}` : ''}</div> : null}</td>
                        <td className="tiny mono faint">{t.id}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )
          )}

          {tab === 'artifacts' && (
            (task.artifacts?.length ?? 0) === 0 ? <EmptyState icon="eye" title="No browser artifacts" description="Screenshots captured with the browser tool (drift_browser action=screenshot) are stored here and can be attached to findings as evidence." /> : (
              <div className="grid grid-3">
                {task.artifacts!.map((a) => (
                  <button key={a.id} className="card" style={{ padding: 0, overflow: 'hidden', textAlign: 'left', color: 'inherit' }} onClick={() => setArtifactPreview(a)}>
                    {a.contentType.startsWith('image/') ? <img src={`/api/artifacts/${a.id}/content`} alt={a.title} style={{ width: '100%', height: 150, objectFit: 'cover', display: 'block', background: '#070b10' }} /> : <div style={{ height: 150, display: 'grid', placeItems: 'center', color: 'var(--faint)' }}><Icon name="file" size={30} /></div>}
                    <div style={{ padding: '10px 12px' }}><div className="small" style={{ fontWeight: 600 }}>{truncate(a.title, 50)}</div><div className="tiny muted mono">{a.id} · {bytes(a.size)}</div></div>
                  </button>
                ))}
              </div>
            )
          )}

          {tab === 'coverage' && (
            <div className="stack">
              <div className="card card-pad">
                <div className="section-title"><Icon name="shield" size={14} /> Coverage ledger</div>
                {task.lifecycleState && <div className="banner banner-info small mb-12"><Icon name="plan" size={15} style={{ flex: '0 0 15px', marginTop: 2 }} /><div><b>Lifecycle stage: {task.lifecycleState.stage}</b> · discovery budget {task.lifecycleState.discoveryBudget.used}/{task.lifecycleState.discoveryBudget.max ?? 'unbounded'}{task.lifecycleState.stages.find((x) => x.stage === task.lifecycleState!.stage)?.summary ? ` · ${task.lifecycleState.stages.find((x) => x.stage === task.lifecycleState!.stage)!.summary}` : ''}{task.lifecycleState.stages.find((x) => x.stage === task.lifecycleState!.stage)?.recommendations?.[0] ? ` · Next: ${task.lifecycleState.stages.find((x) => x.stage === task.lifecycleState!.stage)!.recommendations[0]}` : ''}</div></div>}
                {!task.coverage || (task.coverage.total === 0 && (task.coverage.parameters?.total ?? 0) === 0) ? <div className="small muted">No coverage cells recorded yet. Controlled tests (drift_test) and findings record coverage automatically; agents and operators can also record cells and ingest OpenAPI/GraphQL/parameter inventory.</div> : (
                  <>
                    <div className="row wrap mb-12" style={{ gap: 8 }}>
                      <span className="badge badge-neutral">{task.coverage.total} cells</span>
                      <span className="badge badge-outline">closed: {task.coverage.closedCells ?? 0}</span>
                      <span className="badge badge-outline">waived: {task.coverage.waivedCells ?? 0}</span>
                      <span className="badge badge-outline">open obligations: {task.coverage.openCells ?? 0}</span>
                      {(task.coverage.parameters?.total ?? 0) > 0 && <span className="badge badge-outline">params: {task.coverage.parameters?.tested ?? 0}/{task.coverage.parameters?.total ?? 0} tested</span>}
                      {Object.entries(task.coverage.byStatus).map(([st, n]) => <span key={st} className="badge badge-outline">{st}: {n}</span>)}
                      {(task.coverage.parameterGaps?.length ?? 0) > 0 ? <span className="badge badge-medium">{task.coverage.parameterGaps!.length} parameter cell gap(s)</span> : null}
                      {task.coverage.gaps.length > 0 ? <span className="badge badge-medium">{task.coverage.gaps.length} endpoint(s) with gaps</span> : <span className="badge badge-confirmed">no endpoint gaps</span>}
                    </div>
                    {Object.keys(task.coverage.byLocation ?? {}).length > 0 && <div className="row wrap mb-12" style={{ gap: 6 }}>{Object.entries(task.coverage.byLocation ?? {}).map(([loc, n]) => <span key={loc} className="badge badge-neutral">location {loc}: {n}</span>)}{Object.entries(task.coverage.byAuthState ?? {}).map(([st, n]) => <span key={st} className="badge badge-neutral">auth {st}: {n}</span>)}</div>}
                    {(task.coverage.parameterGaps?.length ?? 0) > 0 && <div className="banner banner-warn small mb-12"><Icon name="alert" size={15} style={{ flex: '0 0 15px', marginTop: 2 }} /><div>Parameter-level gaps: {task.coverage.parameterGaps!.slice(0, 8).map((g) => `${g.method} ${g.endpoint} ${g.parameter}@${g.location || 'unspecified'} → ${g.missingClasses.join(', ')}${g.missingAuthStates.length ? ` (auth: ${g.missingAuthStates.join(', ')})` : ''}`).join(' · ')}{task.coverage.parameterGaps!.length > 8 ? ` · +${task.coverage.parameterGaps!.length - 8} more` : ''}</div></div>}
                    {task.coverage.gaps.length > 0 && (task.coverage.parameterGaps?.length ?? 0) === 0 && <div className="banner banner-warn small mb-12"><Icon name="alert" size={15} style={{ flex: '0 0 15px', marginTop: 2 }} /><div>{task.coverage.gaps.slice(0, 8).map((g) => `${g.method} ${g.endpoint} — missing ${g.missingClasses.join(', ')}`).join(' · ')}{task.coverage.gaps.length > 8 ? ` · +${task.coverage.gaps.length - 8} more` : ''}</div></div>}
                    <div className="table-wrap">
                      <table className="table">
                        <thead><tr><th>Endpoint</th><th>Method</th><th>Class</th><th>Identity</th><th>Auth / role</th><th>Parameter @ location</th><th>Methodology / source</th><th>Verification</th><th>Status</th><th>Result / waiver</th><th>Updated</th></tr></thead>
                        <tbody>
                          {(task.coverageEntries ?? []).map((c) => (
                            <tr key={c.id}>
                              <td><span className="mono small break">{c.endpoint}</span></td>
                              <td><MethodBadge method={c.method} /></td>
                              <td className="small">{c.vulnClass}</td>
                              <td className="small muted">{c.identity}{c.identityFp ? <span className="tiny mono muted"> · {c.identityFp.slice(0, 8)}</span> : null}</td>
                              <td className="small muted">{c.authState ?? 'anonymous'}{c.role ? ` / ${c.role}` : ''}</td>
                              <td className="tiny mono muted">{c.parameter ? `${c.parameter} @ ${c.location || 'unspecified'}` : (c.location ? `— @ ${c.location}` : '—')}</td>
                              <td className="small muted">{c.methodology || '—'}{c.source ? <span className="tiny muted"> · {c.source}</span> : null}</td>
                              <td className="tiny muted">{c.verificationState ?? 'unverified'}</td>
                              <td><span className={`badge badge-${c.status === 'candidate' || c.status === 'verified' ? 'high' : c.status === 'negative' || c.status === 'falsified' ? 'confirmed' : 'neutral'}`}>{c.status}</span></td>
                              <td className="small muted">{truncate(c.result, 34)}{c.waiverReason ? <div className="tiny muted">waiver: {truncate(c.waiverReason, 60)}</div> : null}</td>
                              <td className="tiny muted nowrap">{fmtDate(c.updatedAt, true)}</td>
                            </tr>
                          ))}
                        </tbody>
                      </table>
                    </div>
                    {(task.coverageParameters?.length ?? 0) > 0 && <><div className="section-title mt-16"><Icon name="shield" size={14} /> Parameter inventory ({task.coverageParameters!.length})</div><div className="table-wrap"><table className="table"><thead><tr><th>Endpoint</th><th>Method</th><th>Parameter</th><th>Location</th><th>Inferred classes</th><th>Source</th><th>Required</th></tr></thead><tbody>{task.coverageParameters!.slice(0, 200).map((p) => <tr key={p.id}><td className="mono small break">{p.endpoint}</td><td><MethodBadge method={p.method} /></td><td className="mono tiny">{p.parameter}</td><td className="tiny muted">{p.location || 'unspecified'}</td><td className="tiny muted">{p.inferredClasses?.join(', ') || '—'}</td><td className="tiny muted">{p.source || '—'}</td><td className="tiny muted">{p.required ? 'yes' : '—'}</td></tr>)}</tbody></table></div></>}
                    {task.oast && <><div className="section-title mt-16"><Icon name="activity" size={14} /> OAST collaborator, reachability &amp; signed receipts ({task.oast.interactions} HTTP interaction(s), {task.oast.receipts} HTTP receipt(s), {task.oast.dnsQueries ?? 0} DNS query(ies), {task.oast.dnsReceipts ?? 0} DNS receipt(s))</div>{(() => { const reach = task.reachability ?? task.oast?.reachability; if (!reach) return null; return <div className="row wrap mb-8" style={{ gap: 6 }}><span className="badge badge-outline">reachability: {reach.method} / {reach.status}</span><span className="badge badge-outline">public URL: {reach.publicUrl ?? 'none'}</span>{reach.publicUrlConfigured ? <span className="badge badge-confirmed">public reachable</span> : reach.status === 'local' ? <span className="badge badge-neutral">local target</span> : <span className="badge badge-medium">blind channels may be inconclusive</span>}<span className="tiny muted">updated {fmtDate(reach.updatedAt, true)}</span>{reach.failureReason && <span className="tiny muted break">reason: {reach.failureReason}</span>}</div>; })()}{(task.oast.warning || (task.reachability ?? task.oast.reachability)?.status === 'degraded') && <div className="banner banner-warn small mb-12"><Icon name="alert" size={15} style={{ flex: '0 0 15px', marginTop: 2 }} /><div><b>Capability degraded:</b> {task.oast.warning || (task.reachability ?? task.oast.reachability)?.failureReason}. Blind-channel vulnerability classes may remain inconclusive without a public URL; configure oastPublicUrl / DRIFT_OAST_PUBLIC_URL, install cloudflared, or provide NGROK_AUTHTOKEN with the ngrok CLI.</div></div>}<div className="row wrap mb-12" style={{ gap: 6 }}><span className="badge badge-neutral">{task.oast.enabled ? 'enabled' : 'disabled'}</span><span className="badge badge-outline">{task.oast.tokens} HTTP token(s), {task.oast.activeTokens} active</span><span className="badge badge-outline">callback base: {task.oast.publicBaseUrl}{task.oast.publicUrlConfigured ? ' (public)' : ' (local)'}</span><span className="badge badge-outline">{task.oast.dnsTokens ?? 0} DNS token(s), {task.oast.dnsQueries ?? 0} query(ies)</span>{task.oast.dnsResponder && <span className="badge badge-outline">DNS responder: {task.oast.dnsResponder.running ? `${task.oast.dnsResponder.host}:${task.oast.dnsResponder.port} UDP` : 'not running'} · zone {task.oast.dnsResponder.zone} → {task.oast.dnsResponder.resolveIp}</span>}{!task.oast.publicUrlConfigured && <span className="badge badge-medium">configure oastPublicUrl for remote targets</span>}</div>{(task.oast.recentTokens?.length ?? 0) > 0 ? <div className="table-wrap"><table className="table"><thead><tr><th>HTTP Token ID</th><th>Class</th><th>Endpoint</th><th>Param@loc</th><th>Callback URL</th><th>Interactions</th><th>Expires</th></tr></thead><tbody>{task.oast.recentTokens.map((t) => <tr key={t.id}><td className="mono tiny">{t.id}</td><td className="tiny">{t.vulnClass}</td><td className="tiny break">{t.method} {t.endpoint || '—'}</td><td className="tiny">{t.parameter ? `${t.parameter}@${t.location || 'unspecified'}` : '—'}</td><td className="mono tiny break">{t.callbackUrl}</td><td>{t.interactionCount}</td><td className="tiny muted">{fmtDate(t.expiresAt)}</td></tr>)}</tbody></table></div> : <div className="small muted">No OAST HTTP tokens allocated yet. Use the drift_oast tool or CLI to allocate callback tokens for blind SSRF/XXE/XSS validation and mint signed receipt artifacts.</div>}{(task.oastDnsTokens?.length ?? 0) > 0 ? <><div className="section-title mt-16"><Icon name="activity" size={14} /> OAST DNS collaborator tokens ({(task.oastDnsTokens ?? []).length})</div><div className="table-wrap"><table className="table"><thead><tr><th>DNS Token ID</th><th>Class</th><th>Endpoint</th><th>FQDN</th><th>Resolved IP</th><th>Queries</th><th>Expires</th></tr></thead><tbody>{(task.oastDnsTokens ?? []).slice(0, 50).map((t) => <tr key={t.id}><td className="mono tiny">{t.id}</td><td className="tiny">{t.vulnClass}</td><td className="tiny break">{t.method} {t.endpoint || '—'}</td><td className="mono tiny break">{t.fqdn}</td><td className="mono tiny">{t.resolveIp}</td><td>{t.queryCount}</td><td className="tiny muted">{fmtDate(t.expiresAt)}</td></tr>)}</tbody></table></div></> : <div className="small muted mt-8">No OAST DNS tokens allocated yet. Use drift_oast action=allocate_dns or drift_test action=oast_probe channel=dns/both.</div>}{(task.oastDnsQueries?.length ?? 0) > 0 && <><div className="section-title mt-16"><Icon name="activity" size={14} /> OAST DNS queries ({(task.oastDnsQueries ?? []).length})</div><div className="table-wrap"><table className="table"><thead><tr><th>Query ID</th><th>QNAME</th><th>QTYPE</th><th>Source</th><th>Resolved</th><th>RCODE</th><th>Received</th></tr></thead><tbody>{(task.oastDnsQueries ?? []).slice(0, 50).map((q) => <tr key={q.id}><td className="mono tiny">{q.id}</td><td className="mono tiny break">{q.qname}</td><td className="tiny">{q.qtype}</td><td className="mono tiny">{q.sourceIp || '—'}</td><td className="mono tiny">{q.resolvedIp || '—'}</td><td className="tiny">{q.rcode}</td><td className="tiny muted">{fmtDate(q.receivedAt, true)}</td></tr>)}</tbody></table></div></>}</>}
                  </>
                )}
              </div>
            </div>
          )}

          {tab === 'candidates' && (
            <div className="stack">
              <div className="row wrap" style={{ gap: 8 }}>
                <span className="badge badge-neutral">{task.candidates?.total ?? 0} internal candidate(s) — not reportable until promoted</span>
                {Object.entries(task.candidates?.byLifecycle ?? {}).map(([k, v]) => <span key={k} className="badge badge-outline">{titleCase(k)}: {v}</span>)}
                <Link to="/candidates" className="btn btn-ghost btn-sm">Open full candidate queue →</Link>
              </div>
              {(task.candidates?.items?.length ?? 0) === 0 ? <EmptyState icon="shield" title="No internal candidates" description="Candidates appear here while awaiting verification, automatic retest, quality gate, or after rejection/falsification/duplicate/policy exclusion." /> : (
                <div className="table-wrap">
                  <table className="table">
                    <thead><tr><th>Candidate</th><th>Lifecycle</th><th>Verification</th><th>Gate / reason</th><th>Updated</th></tr></thead>
                    <tbody>
                      {(task.candidates!.items).map((f: any) => (
                        <tr key={f.id}>
                          <td><div className="cell-title"><SeverityBadge severity={f.severity} /> {truncate(f.title, 58)}</div><div className="cell-sub mono">{f.id}</div></td>
                          <td><span className="badge badge-neutral">{f.lifecycle ?? 'candidate'}</span></td>
                          <td><VerificationBadge status={f.verificationStatus} /></td>
                          <td className="small">{f.qualityGate ? <><span className={`badge badge-${f.qualityGate.decision === 'promote' ? 'confirmed' : 'high'}`}>{f.qualityGate.decision}</span> <span className="tiny muted">{truncate(f.qualityGate.reasons?.[0] ?? f.policyReason ?? '', 60)}</span></> : <span className="tiny muted">{f.policyReason ?? 'Awaiting pipeline'}</span>}</td>
                          <td className="tiny muted">{timeAgo(f.updatedAt)}</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              )}
            </div>
          )}

          {tab === 'exploration' && (
            <div className="stack">
              <div className="between wrap">
                <div className="section-title" style={{ margin: 0 }}><Icon name="target" size={14} /> Exploration graph — {task.exploration?.nodes?.length ?? 0} node(s), {task.exploration?.edges?.length ?? 0} edge(s)</div>
                <button className="btn btn-secondary btn-sm" onClick={async () => { setBusy('seed'); try { const r = await post<any>(`/api/tasks/${encodeURIComponent(id)}/exploration`, { action: 'seed' }); toast.push(`Planner seeded ${r.created?.length ?? 0} node(s)`, 'success'); await loadAll({ silent: true }); } catch (e) { toast.push(errorMessage(e), 'error'); } finally { setBusy(''); } }} disabled={busy === 'seed'}>{busy === 'seed' ? <span className="spinner" /> : <Icon name="zap" size={13} />}Seed from coverage gaps</button>
              </div>
              {(task.plannerCycles?.length ?? 0) > 0 && (
                <div className="card card-pad">
                  <div className="section-title" style={{ marginTop: 0 }}><Icon name="activity" size={14} /> Planner cycles &amp; rationale ({task.plannerCycles!.length})</div>
                  <div className="stack">
                    {task.plannerCycles!.slice(0, 6).map((c) => (
                      <div key={c.id} className="small">
                        <span className="badge badge-outline">round {c.round}</span> <span className="badge badge-neutral">{c.mode}</span> <span className="mono tiny muted">trigger={c.trigger} · {c.durationMs}ms</span>
                        <div className="mt-4">{c.summary}</div>
                        {(c.selected ?? []).length > 0 && <div className="tiny muted mt-4">Selected: {(c.selected as any[]).map((s) => `${s.specialist || 'lead'}:${truncate(String(s.title ?? s.nodeId ?? ''), 42)}`).join(' · ')}</div>}
                      </div>
                    ))}
                  </div>
                </div>
              )}
              {(task.exploration?.nodes?.length ?? 0) === 0 ? <EmptyState icon="target" title="No exploration nodes yet" description="Planner nodes are seeded after the lead finishes or via drift_planner/seed. Each node captures hypothesis, target, specialist assignment, priority, status and expected evidence." /> : (
                <div className="table-wrap">
                  <table className="table">
                    <thead><tr><th>Node</th><th>Status / lease</th><th>Priority</th><th>Specialist</th><th>Target</th><th>Vuln class</th></tr></thead>
                    <tbody>
                      {(task.exploration?.nodes ?? []).map((n: any) => (
                        <tr key={n.id}>
                          <td><div className="cell-title small">{truncate(n.title, 62)}</div><div className="cell-sub mono">{n.id} · {n.kind}{n.claimedBy ? ` · claimed ${n.claimedBy}` : ''}{n.attempts ? ` · attempts ${n.attempts}/${n.maxAttempts}` : ''}</div></td>
                          <td><span className={`badge badge-${n.status === 'done' ? 'confirmed' : n.status === 'blocked' || n.status === 'dead' || n.status === 'failed' ? 'high' : n.status === 'in_progress' || n.status === 'claimed' ? 'running' : 'neutral'}`}>{n.status}</span>{n.leaseExpiresAt && <div className="tiny muted mono mt-4">lease {fmtDate(n.leaseExpiresAt, true)}</div>}{n.closeReason && <div className="tiny muted mt-4">closed: {truncate(n.closeReason, 50)}</div>}</td>
                          <td className="mono small">P{n.priority}</td>
                          <td className="small">{n.specialist || 'lead'}</td>
                          <td className="tiny mono break">{truncate(n.target || '—', 40)}</td>
                          <td className="small">{n.vulnClass || '—'}</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              )}
            </div>
          )}

          {tab === 'chains' && (
            <div className="stack">
              <div className="between wrap">
                <div className="section-title" style={{ margin: 0 }}><Icon name="chain" size={14} /> Proposed / verified chains ({task.chains?.length ?? 0})</div>
                <div className="row" style={{ gap: 6 }}>
                  <button className="btn btn-secondary btn-sm" onClick={async () => { setBusy('chain'); try { const r = await post<any>(`/api/tasks/${encodeURIComponent(id)}/chains/propose`, {}); toast.push(`Chain proposals: ${r.created?.length ?? 0} new`, 'success'); await loadAll({ silent: true }); } catch (e) { toast.push(errorMessage(e), 'error'); } finally { setBusy(''); } }} disabled={busy === 'chain'}>Propose chains</button>
                  <Link to="/chains" className="btn btn-ghost btn-sm">Open chains →</Link>
                </div>
              </div>
              {(task.chains?.length ?? 0) === 0 ? <EmptyState icon="chain" title="No chains proposed" description="When multiple promoted findings exist, the chain engine derives plausible hypotheses; only a fresh chain-analyst session with fresh evidence can mark a chain verified." /> : (
                <div className="stack" style={{ gap: 8 }}>
                  {(task.chains ?? []).map((c: any) => (
                    <div key={c.id} className="card card-pad" style={{ padding: 12 }}>
                      <div className="row wrap" style={{ gap: 6 }}><span className={`badge badge-${c.status === 'verified' ? 'confirmed' : c.status === 'rejected' ? 'high' : 'neutral'}`}>{c.status}</span><SeverityBadge severity={c.severity} /><span className="badge badge-outline">confidence {c.confidence}</span><span className="tiny mono muted">{c.id}</span></div>
                      <div className="small" style={{ fontWeight: 600, marginTop: 6 }}>{c.title}</div>
                      <div className="tiny muted">{truncate(c.combinedImpact || c.hypothesis, 180)}</div>
                    </div>
                  ))}
                </div>
              )}
            </div>
          )}

          {tab === 'impacts' && (
            <div className="stack">
              <div className="between wrap">
                <div className="section-title" style={{ margin: 0 }}><Icon name="impact" size={14} /> Impact &amp; escalation assessments ({task.impacts?.length ?? 0})</div>
                <div className="row" style={{ gap: 6 }}>
                  <button className="btn btn-secondary btn-sm" onClick={async () => { setBusy('impact'); try { const r = await post<any>(`/api/tasks/${encodeURIComponent(id)}/impacts/propose`, {}); toast.push(`Impact hypotheses: ${r.created?.length ?? 0} new`, 'success'); await loadAll({ silent: true }); } catch (e) { toast.push(errorMessage(e), 'error'); } finally { setBusy(''); } }} disabled={busy === 'impact'}>Propose impact hypotheses</button>
                  <Link to="/impacts" className="btn btn-ghost btn-sm">Open impacts →</Link>
                </div>
              </div>
              {(task.impacts?.length ?? 0) === 0 ? <EmptyState icon="impact" title="No impact assessments" description="Impact/escalation hypotheses are proposed for promoted findings and tested only within controlled authorized paths; severity is not inflated without demonstrated impact." /> : (
                <div className="table-wrap">
                  <table className="table">
                    <thead><tr><th>Assessment</th><th>Status</th><th>Type</th><th>Finding</th><th>Additional severity</th><th>Limitations</th></tr></thead>
                    <tbody>
                      {(task.impacts ?? []).map((x: any) => (
                        <tr key={x.id}>
                          <td><div className="cell-title small">{truncate(x.hypothesis, 62)}</div><div className="cell-sub mono">{x.id}</div></td>
                          <td><span className={`badge badge-${x.status === 'demonstrated' ? 'confirmed' : x.status === 'blocked' ? 'high' : 'neutral'}`}>{x.status}</span></td>
                          <td className="small">{x.escalationType}</td>
                          <td className="tiny mono">{x.findingId}</td>
                          <td className="small">{x.additionalSeverity ?? '—'}</td>
                          <td className="tiny muted">{truncate(x.limitations || '—', 44)}</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              )}
            </div>
          )}

          {tab === 'prompts' && (
            <div className="stack">
              <div className="between wrap">
                <div className="section-title" style={{ margin: 0 }}><Icon name="prompts" size={14} /> Rendered prompt versions ({task.promptVersions?.length ?? 0})</div>
                <Link to="/prompts" className="btn btn-ghost btn-sm">Prompt system overview →</Link>
              </div>
              {(task.playbookLoads?.length ?? 0) > 0 && (
                <div className="card card-pad">
                  <div className="section-title" style={{ marginTop: 0 }}><Icon name="knowledge" size={14} /> Playbook load ledger ({task.playbookLoads!.length})</div>
                  <div className="row wrap" style={{ gap: 6 }}>{task.playbookLoads!.map((p) => <span key={p.skillName} className="badge badge-outline mono">{p.skillName} · {p.count}× · {p.sessions} session(s)</span>)}</div>
                  <div className="tiny muted mt-8">Includes both prompt-injected retrieved content and explicit drift_skill loads, with hashes recorded per load.</div>
                </div>
              )}
              {(task.promptVersions?.length ?? 0) === 0 ? <EmptyState icon="prompts" title="No prompt versions recorded" description="Every lead, specialist, planner, validator, verifier, automatic retest, chain analyst, impact escalation and reporter run records its rendered system prompt version/hash here." /> : (
                <div className="table-wrap">
                  <table className="table">
                    <thead><tr><th>Role</th><th>Version</th><th>Hash</th><th>Run</th><th>Created</th></tr></thead>
                    <tbody>
                      {task.promptVersions!.map((pv) => (
                        <tr key={pv.id}><td className="mono small">{pv.agentRole}</td><td className="mono tiny">{pv.version}</td><td className="tiny mono">{pv.hash.slice(0, 12)}…</td><td className="tiny mono">{pv.runId ?? '—'}</td><td className="tiny muted nowrap">{fmtDate(pv.createdAt, true)}</td></tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              )}
            </div>
          )}

          {tab === 'runs' && (
            <div className="stack">
              <div className="card card-pad">
                <div className="section-title"><Icon name="activity" size={14} /> Execution ledger ({(task.runs ?? []).length})</div>
                {(task.runs ?? []).length === 0 ? <div className="small muted">No agent runs recorded for this task yet.</div> : (
                  <div className="table-wrap">
                    <table className="table">
                      <thead><tr><th>Role / agent</th><th>Status</th><th>Provider / model</th><th>Turns</th><th>Tokens in / out</th><th>Cost</th><th>Basis</th><th>Error</th></tr></thead>
                      <tbody>
                        {task.runs!.map((r) => (
                          <tr key={r.id}>
                            <td><div className="cell-title">{r.role}{r.specialistType ? ` · ${r.specialistType}` : ''}</div><div className="cell-sub mono">{r.agentName} · {r.id}</div></td>
                            <td><span className={`badge badge-${r.status === 'completed' ? 'confirmed' : r.status === 'running' ? 'running' : r.status === 'aborted' || r.status === 'failed' ? 'high' : 'neutral'}`}>{r.status}</span></td>
                            <td className="small mono break">{r.providerId ?? 'default'} / {r.model || 'default'}</td>
                            <td className="mono small">{r.turns}</td>
                            <td className="mono small">{r.tokensIn.toLocaleString()} / {r.tokensOut.toLocaleString()}</td>
                            <td className="mono small">${r.cost.toFixed(4)}</td>
                            <td className="small muted">{r.costBasis}</td>
                            <td className="small" style={{ color: r.error ? 'var(--red)' : undefined }}>{truncate(r.error, 40)}</td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                )}
              </div>
              <div className="card card-pad">
                <div className="section-title"><Icon name="externalTool" size={14} /> External tool executions ({(task.toolExecutions ?? []).length})</div>
                {(task.toolExecutions ?? []).length === 0 ? <div className="small muted">No external adapter executions. Agents can use confined adapters (nuclei, httpx, subfinder, katana, naabu, dnsx, ffuf, semgrep, zap) through drift_tool when installed.</div> : (
                  <div className="table-wrap">
                    <table className="table">
                      <thead><tr><th>Tool</th><th>Status</th><th>Exit</th><th>Duration</th><th>By</th><th>Artifact</th><th>Error</th></tr></thead>
                      <tbody>
                        {task.toolExecutions!.map((e) => (
                          <tr key={e.id}>
                            <td><div className="cell-title">{e.toolName}</div><div className="cell-sub mono">{e.id}</div></td>
                            <td><span className={`badge badge-${e.status === 'completed' ? 'confirmed' : e.status === 'running' ? 'running' : 'high'}`}>{e.status}</span></td>
                            <td className="mono small">{e.exitCode ?? '—'}</td>
                            <td className="mono small">{e.durationMs}ms</td>
                            <td className="small muted">{e.createdByRole} / {e.agentName}</td>
                            <td className="tiny mono">{e.artifactId ?? '—'}</td>
                            <td className="small" style={{ color: e.error ? 'var(--red)' : undefined }}>{truncate(e.error, 50)}</td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                )}
                {task.resource && (
                  <div className="small muted mt-12">Resource usage: {task.resource.requests}/{task.resource.limits.maxRequestsPerTask} requests · {task.resource.toolCalls}/{task.resource.limits.maxToolCalls} tool calls · {task.resource.externalToolRuns}/{task.resource.limits.maxExternalToolRuns} external runs · active {task.resource.activeRequests}</div>
                )}
              </div>
              <div className="card card-pad">
                <div className="between wrap mb-12">
                  <div className="section-title" style={{ margin: 0 }}><Icon name="file" size={14} /> Signed evidence manifests ({manifests.length})</div>
                  <button className="btn btn-primary btn-sm" onClick={createManifest} disabled={busy === 'manifest'}>{busy === 'manifest' ? <span className="spinner" /> : <Icon name="shield" size={14} />}Create manifest snapshot</button>
                </div>
                <div className="small muted mb-12">Snapshots include findings, evidence, traffic and artifact digests in a signed, hash-chained manifest. Verify later to detect DB/file tampering; publish the digest externally to anchor beyond this host.</div>
                {manifests.length === 0 ? <div className="small muted">No evidence manifests yet.</div> : (
                  <div className="table-wrap">
                    <table className="table">
                      <thead><tr><th>Seq</th><th>Manifest</th><th>Digest</th><th>Created</th><th>Verification</th></tr></thead>
                      <tbody>
                        {manifests.map((m) => {
                          const v = manifestVerify[m.id];
                          return (
                            <tr key={m.id}>
                              <td className="mono">#{m.seq}</td>
                              <td><div className="cell-title mono small">{m.id}</div><div className="cell-sub">prev {m.previousDigest ? m.previousDigest.slice(0, 16) + '…' : 'genesis'}</div></td>
                              <td className="mono tiny break">{m.digest.slice(0, 24)}…</td>
                              <td className="small muted nowrap">{fmtDate(m.createdAt, true)}</td>
                              <td>
                                <div className="row wrap" style={{ gap: 6 }}>
                                  <button className="btn btn-secondary btn-sm" onClick={() => verifyManifest(m.id, false)} disabled={busy === `verify-${m.id}`}>Verify</button>
                                  <button className="btn btn-ghost btn-sm" onClick={() => verifyManifest(m.id, true)} disabled={busy === `verify-${m.id}`}>Verify + live</button>
                                  {v && <span className={`badge badge-${v.ok ? 'confirmed' : 'high'}`}>{v.ok ? 'valid' : 'INVALID'}{v.liveValid === false ? ' · live mismatch' : ''}</span>}
                                </div>
                              </td>
                            </tr>
                          );
                        })}
                      </tbody>
                    </table>
                  </div>
                )}
              </div>
            </div>
          )}

          {tab === 'details' && (
            <div className="grid grid-2" style={{ alignItems: 'start' }}>
              <div className="stack">
                <div className="card card-pad">
                  <div className="section-title">Scope snapshot</div>
                  {task.scope.map((s, i) => <div className="scope-row" key={i}><span className="badge badge-neutral">{s.type}</span><span className="mono break grow">{s.value}{s.allowSubdomains ? ' (subdomains allowed)' : ''}{s.ports ? ` ports ${s.ports}` : ''}</span></div>)}
                  <div className="small muted mt-12"><b>Authorization:</b> {task.authorized ? 'attested' : 'missing'} — {task.authorizationNote}</div>
                  <div className="small muted mt-4"><b>State-changing actions:</b> {task.allowDestructive ? 'pre-approved for this task' : 'require per-action operator approval'}</div>
                </div>
                {task.goal && <div className="card card-pad"><div className="section-title">Goal</div><div className="pre" style={{ fontSize: 13.5 }}>{task.goal}</div></div>}
                <div className="card card-pad"><div className="section-title">Operator instructions</div><div className="pre small" style={{ color: 'var(--text-2)' }}>{task.instructions || 'No additional instructions provided.'}</div></div>
                {task.finishSummary && <div className="card card-pad"><div className="section-title">Agent completion summary</div><div className="pre" style={{ fontSize: 13.5 }}>{task.finishSummary}</div></div>}
                {retest && task.kind === 'retest' && <div className="card card-pad"><div className="section-title">Retest notes</div><div className="small">{retest.notes || 'No operator notes provided.'}</div></div>}
              </div>
              <div className="stack">
                <div className="card card-pad">
                  <div className="section-title">Execution details</div>
                  <dl className="kv">
                    <dt>Project</dt><dd><Link to={`/projects/${task.projectId}`}>{task.projectName}</Link> <span className="mono faint small">{task.projectId}</span></dd>
                    <dt>Profile</dt><dd>{task.profile}</dd>
                    <dt>Autonomy</dt><dd>{task.autonomy ?? 'guided'}</dd>
                    <dt>Program policy</dt><dd className="mono small">{task.policyId ?? 'none'}</dd>
                    <dt>Provider / model</dt><dd className="mono small">{task.providerId ?? 'default'} / {task.model || 'default'}</dd>
                    <dt>Verifier</dt><dd className="mono small">{task.verifierProviderId || 'default'} / {task.verifierModel || 'default'}</dd>
                    <dt>Thinking level</dt><dd>{task.thinking}</dd>
                    <dt>Budget</dt><dd>{task.maxTurns} turns · {task.timeoutSeconds}s timeout</dd>
                    <dt>Created</dt><dd>{fmtDate(task.createdAt, true)}</dd>
                    <dt>Started</dt><dd>{fmtDate(task.startedAt, true)}</dd>
                    <dt>Ended</dt><dd>{fmtDate(task.endedAt, true)}</dd>
                    <dt>Last heartbeat</dt><dd>{fmtDate(task.lastHeartbeat, true)}</dd>
                    {task.restartOf && <><dt>Restart of</dt><dd><Link to={`/tasks/${task.restartOf}`}>{task.restartOf}</Link></dd></>}
                    {task.findingId && <><dt>Finding</dt><dd><Link to={`/findings/${task.findingId}`}>{task.findingId}</Link></dd></>}
                    {task.sessionFile && <><dt>Pi session file</dt><dd className="mono tiny break">{task.sessionFile}</dd></>}
                    <dt>Traffic captured</dt><dd>{task.trafficCount ?? 0} request(s)</dd>
                  </dl>
                </div>
                <div className="card card-pad">
                  <div className="section-title">Checkpoints ({task.checkpoints?.length ?? 0})</div>
                  {(task.checkpoints?.length ?? 0) === 0 ? <div className="small muted">No checkpoints recorded yet.</div> : (
                    <div className="timeline">
                      {task.checkpoints!.map((c) => (
                        <div className="timeline-item" key={c.id}>
                          <div className="timeline-head"><b className="small">{titleCase(c.kind)}</b><span className="tiny muted">{fmtDate(c.createdAt, true)}</span></div>
                          {c.kind === 'finish' && c.state.summary ? <div className="small muted pre">{truncate(String(c.state.summary), 260)}</div> : null}
                          {c.kind === 'pause' && c.state.reason ? <div className="small muted">{String(c.state.reason)}</div> : null}
                          {c.kind === 'verification_verdict' && <div className="small muted">Finding {String(c.state.findingId)} → {String(c.state.verdict)}</div>}
                          {c.kind === 'retest_verdict' && <div className="small muted">Finding {String(c.state.findingId)} → {String(c.state.verdict)}</div>}
                        </div>
                      ))}
                    </div>
                  )}
                </div>
              </div>
            </div>
          )}

          {tab === 'reports' && (
            <>
              <div className="between wrap mb-12">
                <div className="small muted">Reports are generated locally from verified findings, evidence, verification reasoning, retests and scope. Nothing is submitted externally.</div>
                <button className="btn btn-primary btn-sm" onClick={generateReport} disabled={busy === 'report'}>{busy === 'report' ? <span className="spinner" /> : <Icon name="reports" size={14} />}Generate report (Markdown + HTML + JSON + SARIF)</button>
              </div>
              {reports.length === 0 ? <EmptyState icon="reports" title="No reports generated for this task yet" description="Generate a professional report from the current findings and evidence, or wait for the automatic post-completion report." action={<button className="btn btn-primary btn-sm" onClick={generateReport} disabled={busy === 'report'}><Icon name="reports" size={14} />Generate report</button>} /> : (
                <div className="table-wrap">
                  <table className="table">
                    <thead><tr><th>Report</th><th>Format</th><th>Findings</th><th>Created</th><th></th></tr></thead>
                    <tbody>
                      {reports.map((r) => (
                        <tr key={r.id}>
                          <td><div className="cell-title">{r.title}</div><div className="cell-sub mono">{r.id} · sha256 {r.sha256.slice(0, 14)}…</div></td>
                          <td><span className="badge badge-neutral">{r.format}</span></td>
                          <td className="mono small">{r.findingCount}</td>
                          <td className="small muted nowrap">{fmtDate(r.createdAt, true)}</td>
                          <td><div className="row" style={{ justifyContent: 'flex-end', gap: 6 }}><a className="btn btn-ghost btn-sm" href={`/api/reports/${r.id}/content?inline=1`} target="_blank" rel="noreferrer"><Icon name="eye" size={14} />View</a><a className="btn btn-secondary btn-sm" href={`/api/reports/${r.id}/content`}><Icon name="download" size={14} />Download</a></div></td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              )}
            </>
          )}

          {tab === 'retest' && task.kind === 'retest' && (
            retest ? (
              <>
                <RetestSummaryCard retest={retest} findingId={retestFindingId} activeTaskId={id} />
                {retest.comparison && (
                  <div className="compare-grid mb-16">
                    <div className="compare-box"><h4>Original finding</h4><pre className="pre small" style={{ margin: 0, color: 'var(--text-2)' }}>{JSON.stringify((retest.comparison as { original?: unknown }).original ?? {}, null, 2)}</pre></div>
                    <div className="compare-box"><h4>Retest outcome</h4><pre className="pre small" style={{ margin: 0, color: 'var(--text-2)' }}>{JSON.stringify((retest.comparison as { retest?: unknown }).retest ?? {}, null, 2)}</pre></div>
                  </div>
                )}
                <div className="row wrap"><Link to={`/findings/${retestFindingId}`} className="btn btn-primary btn-sm"><Icon name="shield" size={14} />Open finding {retestFindingId}</Link><Link to={`/tasks/${retest.taskId}`} className="btn btn-secondary btn-sm">Retest task {retest.taskId}</Link></div>
              </>
            ) : <EmptyState icon="retest" title="No retest record" description="This retest task has no matching retest record (it may have been removed with the finding)." />
          )}
        </div>
      </div>

      <ConfirmDialog open={confirm === 'stop'} title="Gracefully stop this task?" confirmLabel="Request stop" busy={busy === 'stop'} message={<>The agent will be asked to stop testing, call <span className="mono">drift_finish</span> with what it has covered, and then exit. Findings already saved are preserved. If it does not finish within the grace period it is aborted. Use <b>Cancel</b> for an immediate stop.</>} onCancel={() => setConfirm(null)} onConfirm={confirmAction} />
      <ConfirmDialog open={confirm === 'cancel'} title="Cancel this task?" danger confirmLabel="Cancel task" busy={busy === 'cancel'} message={<>The task will stop immediately. Partial work, logs, traffic and saved findings are preserved, but the agent will not finish or run verification. This cannot be undone (you can restart finished/canceled tasks separately).</>} onCancel={() => setConfirm(null)} onConfirm={confirmAction} />
      <ConfirmDialog open={confirm === 'restart'} title="Restart task?" confirmLabel="Restart & launch" busy={confirmBusy} message={<>A <b>new task</b> will be created with the same scope, instructions, authorization and model settings and launched immediately. The current task and its history stay intact and are linked via <span className="mono">restartOf</span>.</>} onCancel={() => setConfirm(null)} onConfirm={confirmAction} />
      <ConfirmDialog open={confirm === 'delete'} title="Delete task?" danger confirmLabel="Delete permanently" busy={confirmBusy} message={<>Delete <b>{task.title}</b> ({task.id}), its events, traffic, artifacts and any findings/retests owned by this task? Only queued or finished tasks can be deleted. This cannot be undone.</>} onCancel={() => setConfirm(null)} onConfirm={confirmAction} />

      {trafficId && <TrafficDrawer id={trafficId} onClose={() => setTrafficId(null)} />}
      {artifactPreview && (
        <div className="modal-backdrop" onMouseDown={(e) => { if (e.target === e.currentTarget) setArtifactPreview(null); }}>
          <div className="modal modal-lg">
            <div className="modal-header"><h3>{artifactPreview.title}</h3><button className="modal-close" onClick={() => setArtifactPreview(null)}>×</button></div>
            <div className="modal-body">
              {artifactPreview.contentType.startsWith('image/') ? <img src={`/api/artifacts/${artifactPreview.id}/content`} alt={artifactPreview.title} style={{ maxWidth: '100%', borderRadius: 10, border: '1px solid var(--line)' }} /> : <pre className="http-pre">{artifactPreview.contentType}</pre>}
              <div className="small muted mt-12 mono">{artifactPreview.id} · {artifactPreview.contentType} · {bytes(artifactPreview.size)} · sha256 {artifactPreview.sha256.slice(0, 20)}…</div>
            </div>
            <div className="modal-footer"><a className="btn btn-secondary" href={`/api/artifacts/${artifactPreview.id}/content`} download><Icon name="download" size={14} />Download</a><button className="btn btn-primary" onClick={() => setArtifactPreview(null)}>Close</button></div>
          </div>
        </div>
      )}
      {task.kind === 'retest' && retest && tab !== 'retest' && <div className="small muted mt-12">Retest verdict: {retest.verdict ? <b>{titleCase(retest.verdict)}</b> : retest.status} · <button className="link-btn" onClick={() => setTab('retest')}>open retest result</button> · <Link to={`/findings/${retestFindingId}`}>open finding</Link></div>}
    </div>
  );
}
