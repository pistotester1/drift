import { useEffect, useMemo, useRef, useState } from 'react';
import { errorMessage, get, post } from '../api';
import type { AppSettings, Project, ProviderPublic, Task } from '../../../src/shared/types';
import { TASK_PROFILES } from '../../../src/shared/types';
import { Link, navigate, useRoute } from '../router';
import { Icon } from '../components/Icon';
import { EmptyState, ErrorBanner, InfoBanner, KindBadge, LoadingBlock, ProgressBar, StatusBadge } from '../components/ui';
import { useLiveState, useToast } from '../live';
import { timeAgo, truncate } from '../format';

export function TasksPage() {
  const [tasks, setTasks] = useState<Task[] | null>(null);
  const [projects, setProjects] = useState<Project[]>([]);
  const [error, setError] = useState('');
  const [project, setProject] = useState('');
  const [status, setStatus] = useState('');
  const [kind, setKind] = useState('');
  const [search, setSearch] = useState('');
  const [debouncedSearch, setDebouncedSearch] = useState('');
  const { subscribe } = useLiveState();
  const timer = useRef<number | undefined>(undefined);

  useEffect(() => {
    get<Project[]>('/api/projects').then(setProjects).catch(() => undefined);
  }, []);
  useEffect(() => {
    const t = window.setTimeout(() => setDebouncedSearch(search), 250);
    return () => window.clearTimeout(t);
  }, [search]);

  const load = () => {
    const qs = new URLSearchParams();
    if (project) qs.set('project_id', project);
    if (status) qs.set('status', status);
    if (kind) qs.set('kind', kind);
    if (debouncedSearch) qs.set('search', debouncedSearch);
    qs.set('limit', '200');
    get<Task[]>(`/api/tasks?${qs.toString()}`).then((t) => { setTasks(t); setError(''); }).catch((e) => setError(errorMessage(e)));
  };
  useEffect(() => {
    load();
    const off = subscribe((ev) => {
      if (ev.type === 'agent.delta') return;
      window.clearTimeout(timer.current);
      timer.current = window.setTimeout(load, 450);
    });
    return () => { off(); window.clearTimeout(timer.current); };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [project, status, kind, debouncedSearch, subscribe]);

  const activeCount = tasks?.filter((t) => ['running', 'waiting_approval', 'stopping'].includes(t.status)).length ?? 0;

  return (
    <div className="page">
      <div className="page-header">
        <div>
          <h1 className="page-title"><Icon name="tasks" size={23} /> Tasks</h1>
          <p className="page-sub">Launch and control authorized assessments. Agents run in Pi with a controlled tool gateway; pause, resume, stop or cancel them at any time from here or the terminal.</p>
        </div>
        <div className="header-actions"><Link to="/tasks/new" className="btn btn-primary"><Icon name="plus" size={15} />New task</Link></div>
      </div>
      {error && <ErrorBanner message={error} onRetry={load} />}
      <div className="filter-bar">
        <div className="search-box"><span className="search-icon"><Icon name="search" size={15} /></span><input className="input" placeholder="Search title, goal or target…" value={search} onChange={(e) => setSearch(e.target.value)} /></div>
        <select className="input" value={project} onChange={(e) => setProject(e.target.value)} aria-label="Filter by project"><option value="">All projects</option>{projects.map((p) => <option key={p.id} value={p.id}>{p.name}</option>)}</select>
        <select className="input" value={status} onChange={(e) => setStatus(e.target.value)} aria-label="Filter by status">
          <option value="">All statuses</option><option value="running">Running</option><option value="waiting_approval">Waiting approval</option><option value="paused">Paused</option><option value="queued">Queued</option><option value="stopping">Stopping</option><option value="completed">Completed</option><option value="stopped">Stopped</option><option value="failed">Failed</option><option value="canceled">Canceled</option>
        </select>
        <select className="input" value={kind} onChange={(e) => setKind(e.target.value)} aria-label="Filter by kind"><option value="">All kinds</option><option value="assessment">Assessment</option><option value="retest">Retest</option></select>
        <span className="small muted" style={{ marginLeft: 'auto' }}>{tasks ? `${tasks.length} task(s)` : ''}{activeCount > 0 ? ` · ${activeCount} active` : ''}</span>
      </div>

      <div className="card">
        {!tasks ? <LoadingBlock label="Loading tasks…" /> : tasks.length === 0 ? (
          <EmptyState icon="tasks" title="No tasks match" description="Create a task with explicit scope and authorization, or adjust the filters above." action={<Link to="/tasks/new" className="btn btn-primary btn-sm"><Icon name="plus" size={14} />New task</Link>} />
        ) : (
          <div className="table-wrap">
            <table className="table">
              <thead><tr><th>Task</th><th>Kind</th><th>Status</th><th>Phase</th><th>Progress</th><th>Findings</th><th>Agent / model</th><th>Updated</th></tr></thead>
              <tbody>
                {tasks.map((t) => (
                  <tr key={t.id} className="clickable" onClick={() => navigate(`/tasks/${t.id}`)}>
                    <td style={{ maxWidth: 360 }}><div className="cell-title">{truncate(t.title, 64)}</div><div className="cell-sub"><span className="id">{t.id}</span> · {t.projectName}</div></td>
                    <td>{t.kind === 'retest' ? <KindBadge kind="retest" /> : <span className="small muted">assessment</span>}</td>
                    <td><div className="row" style={{ gap: 6, flexWrap: 'wrap' }}><StatusBadge status={t.status} />{t.pendingApprovals ? <span className="badge badge-waiting-approval">{t.pendingApprovals} approval</span> : null}</div></td>
                    <td className="small muted">{t.phase}</td>
                    <td style={{ minWidth: 120 }}><div className="row"><div style={{ width: 72 }}><ProgressBar value={t.progress} status={t.status} /></div><span className="mono small muted">{t.progress}%</span></div></td>
                    <td><span className="mono small">{t.confirmedCount ?? 0}/{t.findingsCount ?? 0}</span></td>
                    <td className="small"><div>{t.currentAgent || <span className="faint">—</span>}</div><div className="tiny muted mono">{t.model || 'default model'}</div></td>
                    <td className="small muted nowrap">{timeAgo(t.updatedAt)}</td>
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

function RolePicker({ label, hint, providers, providerId, model, onChange, allowDefault, defaultLabel }: { label: string; hint?: string; providers: ProviderPublic[]; providerId: string; model: string; onChange: (providerId: string, model: string) => void; allowDefault?: boolean; defaultLabel?: string }) {
  const selected = providers.find((p) => p.id === providerId);
  const models = selected?.models ?? [];
  return (
    <div className="field">
      <label>{label}</label>
      <div className="row" style={{ alignItems: 'stretch' }}>
        <select className="input" value={providerId} onChange={(e) => {
          const pid = e.target.value;
          const p = providers.find((x) => x.id === pid);
          onChange(pid, p ? (p.defaultModel || p.models[0]?.id || '') : '');
        }}>
          {allowDefault && <option value="">{defaultLabel ?? 'Use default'}</option>}
          {providers.map((p) => <option key={p.id} value={p.id}>{p.name}{p.hasKey ? '' : ' (no key)'}</option>)}
        </select>
        {!providerId && allowDefault ? (
          <select className="input" value={model} onChange={(e) => onChange(providerId, e.target.value)}><option value="">{defaultLabel ?? 'Use default'}</option></select>
        ) : models.length > 0 ? (
          <select className="input" value={model} onChange={(e) => onChange(providerId, e.target.value)}>
            <option value="">Provider default{selected?.defaultModel ? ` (${selected.defaultModel})` : ''}</option>
            {models.map((m) => <option key={m.id} value={m.id}>{m.id}</option>)}
            {model && !models.some((m) => m.id === model) && <option value={model}>{model}</option>}
          </select>
        ) : (
          <input className="input input-mono" placeholder="Enter model id" value={model} onChange={(e) => onChange(providerId, e.target.value)} />
        )}
      </div>
      {hint && <span className="field-hint">{hint}</span>}
    </div>
  );
}

export function TaskCreatePage() {
  const route = useRoute();
  const toast = useToast();
  const initialProject = route.query.get('project') ?? '';
  const [projects, setProjects] = useState<Project[] | null>(null);
  const [providers, setProviders] = useState<ProviderPublic[]>([]);
  const [settings, setSettings] = useState<AppSettings | null>(null);
  const [loadError, setLoadError] = useState('');
  const [projectId, setProjectId] = useState(initialProject);
  const [title, setTitle] = useState('');
  const [goal, setGoal] = useState('');
  const [targets, setTargets] = useState('');
  const [profile, setProfile] = useState('full');
  const [instructions, setInstructions] = useState('');
  const [authorized, setAuthorized] = useState(false);
  const [authNote, setAuthNote] = useState('');
  const [allowState, setAllowState] = useState(false);
  const [providerId, setProviderId] = useState('');
  const [model, setModel] = useState('');
  const [verifierProviderId, setVerifierProviderId] = useState('');
  const [verifierModel, setVerifierModel] = useState('');
  const [thinking, setThinking] = useState('medium');
  const [maxTurns, setMaxTurns] = useState('50');
  const [timeoutSeconds, setTimeoutSeconds] = useState('3600');
  const [busy, setBusy] = useState<'queue' | 'launch' | null>(null);
  const [formError, setFormError] = useState('');

  useEffect(() => {
    Promise.all([get<Project[]>('/api/projects'), get<ProviderPublic[]>('/api/providers'), get<AppSettings>('/api/settings')])
      .then(([p, pr, s]) => {
        setProjects(p); setProviders(pr); setSettings(s);
        if (!initialProject && p.length === 1) setProjectId(p[0].id);
        setProfile(s.defaultProfile); setMaxTurns(String(s.defaultMaxTurns)); setTimeoutSeconds(String(s.defaultTimeoutSeconds));
        setAllowState(s.defaultAllowStateChanges);
        const a = s.agentRoles.assessment;
        if (a.providerId && pr.some((x) => x.id === a.providerId)) { setProviderId(a.providerId); setModel(a.model || ''); setThinking(a.thinking || 'medium'); } else {
          const def = pr.find((x) => x.isDefault) ?? pr[0];
          if (def) { setProviderId(def.id); setModel(def.defaultModel || def.models[0]?.id || ''); }
        }
        const v = s.agentRoles.verifier;
        if (v.providerId && pr.some((x) => x.id === v.providerId)) { setVerifierProviderId(v.providerId); setVerifierModel(v.model || ''); }
      })
      .catch((e) => setLoadError(errorMessage(e)));
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  const project = useMemo(() => projects?.find((p) => p.id === projectId), [projects, projectId]);
  const configured = providers.filter((p) => p.hasKey).length;

  const submit = async (launch: boolean) => {
    setFormError('');
    if (!projectId) { setFormError('Select a project.'); return; }
    if (title.trim().length < 3) { setFormError('Task title must be at least 3 characters.'); return; }
    const targetLines = targets.split(/\r?\n/).map((s) => s.trim()).filter(Boolean);
    if (!targetLines.length && !project?.counts?.scopes) { setFormError('Provide at least one target (or configure project scope first).'); return; }
    if (!authorized) { setFormError('You must attest that you are authorized to test these targets.'); return; }
    if (authNote.trim().length < 5) { setFormError('Provide an authorization note (ownership, engagement or bug bounty scope).'); return; }
    setBusy(launch ? 'launch' : 'queue');
    try {
      const created = await post<Task>('/api/tasks', {
        projectId, title: title.trim(), goal: goal.trim(), targets: targetLines, instructions: instructions.trim(), profile,
        authorized: true, authorizationNote: authNote.trim(), allowStateChanges: allowState,
        providerId: providerId || undefined, model: providerId ? model || undefined : undefined,
        verifierProviderId: verifierProviderId || undefined, verifierModel: verifierProviderId ? verifierModel || undefined : undefined,
        thinking, maxTurns: Number(maxTurns) || undefined, timeoutSeconds: Number(timeoutSeconds) || undefined, start: false,
      });
      if (launch) {
        try {
          await post<Task>(`/api/tasks/${created.id}/start`, {});
          toast.push('Task created and launched', 'success');
        } catch (e) {
          toast.push(`Task created but could not start: ${errorMessage(e)}`, 'error');
        }
      } else {
        toast.push('Task created (queued)', 'success');
      }
      navigate(`/tasks/${created.id}`);
    } catch (e) {
      setFormError(errorMessage(e));
    } finally {
      setBusy(null);
    }
  };

  if (loadError) return <div className="page"><Link to="/tasks" className="back-link"><Icon name="arrowLeft" size={14} />Back to tasks</Link><ErrorBanner message={loadError} /></div>;
  if (!projects || !settings) return <div className="page"><LoadingBlock label="Preparing task form…" /></div>;
  if (!projects.length) {
    return (
      <div className="page">
        <Link to="/tasks" className="back-link"><Icon name="arrowLeft" size={14} />Back to tasks</Link>
        <div className="card"><EmptyState icon="projects" title="Create a project first" description="Tasks belong to projects so findings and reports stay organized. Create a project, add authorized scope, then come back to launch a task." action={<Link to="/projects" className="btn btn-primary"><Icon name="plus" size={14} />Go to projects</Link>} /></div>
      </div>
    );
  }

  return (
    <div className="page" style={{ maxWidth: 1120 }}>
      <Link to="/tasks" className="back-link"><Icon name="arrowLeft" size={14} />Back to tasks</Link>
      <div className="page-header">
        <div>
          <h1 className="page-title">New testing task</h1>
          <p className="page-sub">Define the authorized scope, objective and agent models. ProofHound enforces scope and state-changing approvals on every request the agent makes.</p>
        </div>
      </div>
      {configured === 0 && <div className="mb-16"><InfoBanner kind="warn">No AI provider has an API key configured yet. <Link to="/providers">Add your TokenRouter key</Link> before launching a task.</InfoBanner></div>}
      {formError && <div className="mb-16"><InfoBanner kind="error">{formError}</InfoBanner></div>}

      <div className="card card-pad">
        <div className="form-section">
          <div className="form-section-title"><span>01</span> Target &amp; objective</div>
          <div className="form-grid">
            <div className="field"><label>Project <span className="req">*</span></label><select className="input" value={projectId} onChange={(e) => setProjectId(e.target.value)}><option value="">Select a project…</option>{projects.map((p) => <option key={p.id} value={p.id}>{p.name}{p.client ? ` — ${p.client}` : ''}</option>)}</select></div>
            <div className="field"><label>Task title <span className="req">*</span></label><input className="input" value={title} onChange={(e) => setTitle(e.target.value)} placeholder="e.g. Customer portal — web & API assessment" /></div>
            <div className="field span-2"><label>Testing goal</label><input className="input" value={goal} onChange={(e) => setGoal(e.target.value)} placeholder="What should the agent focus on? e.g. Find exploitable authz and injection issues in the customer portal" /></div>
            <div className="field"><label>Profile</label><select className="input" value={profile} onChange={(e) => setProfile(e.target.value)}>{TASK_PROFILES.map((p) => <option key={p} value={p}>{p}</option>)}</select><span className="field-hint">{profile === 'full' ? 'End-to-end web + API assessment across OWASP-style classes.' : profile === 'web' ? 'Browser and web application focused: authz, auth, logic, XSS, CSRF, injection.' : profile === 'api' ? 'API focused: BOLA/BFLA, tokens, mass assignment, injection, API docs.' : profile === 'recon' ? 'Attack-surface discovery and safe validation; no heavy exploitation.' : 'Follow custom operator instructions closely.'}</span></div>
            <div className="field"><label>Turn budget</label><input className="input" type="number" min={1} max={500} value={maxTurns} onChange={(e) => setMaxTurns(e.target.value)} /><span className="field-hint">Maximum agent turns before automatic stop (default {settings.defaultMaxTurns}).</span></div>
            <div className="field span-2">
              <label>Targets / scope {project?.counts?.scopes ? <span className="muted">(optional — inherits {project.counts.scopes} project scope entr{project.counts.scopes === 1 ? 'y' : 'ies'} if blank)</span> : <span className="req">*</span>}</label>
              <textarea className="input input-mono" rows={3} value={targets} onChange={(e) => setTargets(e.target.value)} placeholder={'https://app.example.com\napi.example.com\n*.staging.example.com\ndomain example.com subdomains ports 80,443\n192.168.56.10'} />
              <span className="field-hint">One target per line. Accepted: absolute URLs, domains (prefix <span className="mono">*.</span> to allow subdomains), <span className="mono">domain example.com subdomains</span>, IPs, CIDRs. Every agent network action is checked against this scope.</span>
            </div>
            <div className="field span-2"><label>Operator instructions</label><textarea className="input" rows={5} value={instructions} onChange={(e) => setInstructions(e.target.value)} placeholder="Optional: test accounts, rules of engagement, areas to prioritise or avoid, required research headers for bug bounty programs…" /><span className="field-hint">These instructions are given to the assessment agent. Never include third-party secrets; use dedicated test accounts only.</span></div>
          </div>
        </div>

        <div className="form-section">
          <div className="form-section-title"><span>02</span> Authorization &amp; action policy</div>
          <div className="grid grid-2">
            <div className="stack" style={{ gap: 10 }}>
              <label className="checkbox"><input type="checkbox" checked={authorized} onChange={(e) => setAuthorized(e.target.checked)} /><span><b>I confirm I own these targets or have explicit permission to test them.</b> Testing systems without authorization may be illegal. ProofHound enforces scope technically but cannot verify your legal permission.</span></label>
              <div className="field"><label>Authorization note <span className="req">*</span></label><input className="input" value={authNote} onChange={(e) => setAuthNote(e.target.value)} placeholder='e.g. "Owned local lab", "HackerOne Acme program scope", "Signed SOW #2026-14"' /><span className="field-hint">Stored with the task and included in audit records and reports.</span></div>
            </div>
            <div className="stack" style={{ gap: 10 }}>
              <label className="checkbox"><input type="checkbox" checked={allowState} onChange={(e) => setAllowState(e.target.checked)} /><span><b>Pre-approve state-changing actions for this task.</b> Allows POST/PUT/PATCH/DELETE requests and browser click/press/JS actions without per-action prompts. Leave unchecked for read-only-first testing; each state-changing action will then pause the task and wait for your approve/deny decision.</span></label>
              <div className="banner banner-info small"><Icon name="lock" size={15} style={{ flex: '0 0 15px', marginTop: 2 }} /><div>Recommended default: unchecked. Approvals can be handled from the dashboard, terminal (<span className="mono">proofhound approvals</span>) or task view.</div></div>
            </div>
          </div>
        </div>

        <div className="form-section">
          <div className="form-section-title"><span>03</span> Agent &amp; model assignment</div>
          <div className="grid grid-2">
            <RolePicker label="Assessment agent model" hint="Runs reconnaissance, testing and saves candidate findings. Defaults to Settings → Assessment role." providers={providers} providerId={providerId} model={model} onChange={(p, m) => { setProviderId(p); setModel(m); }} />
            <div className="field"><label>Thinking level</label><select className="input" value={thinking} onChange={(e) => setThinking(e.target.value)}>{['off', 'minimal', 'low', 'medium', 'high', 'xhigh', 'max'].map((t) => <option key={t} value={t}>{t}</option>)}</select><span className="field-hint">Reasoning effort passed to Pi. Only effective for models that support reasoning.</span></div>
            <RolePicker label="Independent verifier model" hint="Fresh-context agent that independently reproduces each candidate. Defaults to Settings → Verifier or the assessment model. Use a different model for stronger independence." providers={providers} providerId={verifierProviderId} model={verifierModel} onChange={(p, m) => { setVerifierProviderId(p); setVerifierModel(m); }} allowDefault defaultLabel="Use verifier/task default" />
            <div className="field"><label>Task timeout (seconds)</label><input className="input" type="number" min={30} max={86400} value={timeoutSeconds} onChange={(e) => setTimeoutSeconds(e.target.value)} /><span className="field-hint">Wall-clock limit for the assessment and verification pipeline (default {settings.defaultTimeoutSeconds}s).</span></div>
          </div>
          {providers.length > 0 && <div className="small muted mt-12">Tip: configure multiple providers or models under <Link to="/providers">Providers</Link> and assign the verifier a different model for independent cross-model verification.</div>}
        </div>

        <div className="divider" />
        <div className="row between wrap">
          <Link to="/tasks" className="btn btn-ghost">Cancel</Link>
          <div className="row wrap">
            <button className="btn btn-secondary" onClick={() => submit(false)} disabled={busy !== null}>{busy === 'queue' ? <span className="spinner" /> : <Icon name="clock" size={15} />}Create task (queued)</button>
            <button className="btn btn-primary btn-lg" onClick={() => submit(true)} disabled={busy !== null}>{busy === 'launch' ? <span className="spinner" /> : <Icon name="play" size={15} />}Create &amp; launch</button>
          </div>
        </div>
      </div>
    </div>
  );
}
