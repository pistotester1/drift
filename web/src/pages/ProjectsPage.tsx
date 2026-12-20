import { useEffect, useRef, useState } from 'react';
import { del, errorMessage, get, patch, post } from '../api';
import type { Finding, Project, ScopeEntry, Task } from '../../../src/shared/types';
import { Link, navigate } from '../router';
import { Icon } from '../components/Icon';
import { ConfirmDialog, EmptyState, ErrorBanner, InfoBanner, KindBadge, LoadingBlock, Modal, ProgressBar, RetestBadge, SeverityBadge, StatusBadge, VerificationBadge } from '../components/ui';
import { useLiveState, useToast } from '../live';
import { fmtDate, timeAgo, truncate } from '../format';

interface ProjectWithScopes extends Project {
  scopes: ScopeEntry[];
}

function ProjectFormModal({ project, onClose, onSaved }: { project?: ProjectWithScopes; onClose: () => void; onSaved: (p: ProjectWithScopes) => void }) {
  const toast = useToast();
  const [name, setName] = useState(project?.name ?? '');
  const [client, setClient] = useState(project?.client ?? '');
  const [description, setDescription] = useState(project?.description ?? '');
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState('');
  const submit = async () => {
    if (!name.trim()) { setErr('Project name is required.'); return; }
    setBusy(true); setErr('');
    try {
      const saved = project
        ? await patch<ProjectWithScopes>(`/api/projects/${project.id}`, { name: name.trim(), client: client.trim(), description: description.trim() })
        : await post<ProjectWithScopes>('/api/projects', { name: name.trim(), client: client.trim(), description: description.trim() });
      toast.push(project ? 'Project updated' : 'Project created', 'success');
      onSaved(saved);
    } catch (e) {
      setErr(errorMessage(e));
    } finally {
      setBusy(false);
    }
  };
  return (
    <Modal title={project ? 'Edit project' : 'New project'} onClose={onClose} footer={<><button className="btn btn-ghost" onClick={onClose} disabled={busy}>Cancel</button><button className="btn btn-primary" onClick={submit} disabled={busy}>{busy && <span className="spinner" />}{project ? 'Save changes' : 'Create project'}</button></>}>
      {err && <InfoBanner kind="error">{err}</InfoBanner>}
      <div className="form-grid">
        <div className="field span-2"><label>Project name <span className="req">*</span></label><input className="input" value={name} onChange={(e) => setName(e.target.value)} placeholder="e.g. Acme Web Application — Q1 2027" autoFocus /></div>
        <div className="field"><label>Client / program</label><input className="input" value={client} onChange={(e) => setClient(e.target.value)} placeholder="e.g. Acme Corp or HackerOne program" /></div>
        <div className="field span-2"><label>Description</label><textarea className="input" value={description} onChange={(e) => setDescription(e.target.value)} placeholder="Engagement context, rules of engagement, contacts…" /></div>
      </div>
    </Modal>
  );
}

export function ProjectsPage() {
  const [projects, setProjects] = useState<Project[] | null>(null);
  const [error, setError] = useState('');
  const [showNew, setShowNew] = useState(false);
  const { subscribe } = useLiveState();
  const timer = useRef<number | undefined>(undefined);
  const load = () => { get<Project[]>('/api/projects').then((p) => { setProjects(p); setError(''); }).catch((e) => setError(errorMessage(e))); };
  useEffect(() => {
    load();
    const off = subscribe((ev) => {
      if (ev.type === 'project.updated' || ev.type === 'task.created' || ev.type === 'task.deleted' || ev.type === 'finding.created' || ev.type === 'finding.updated' || ev.type === 'finding.deleted') {
        window.clearTimeout(timer.current);
        timer.current = window.setTimeout(load, 500);
      }
    });
    return () => { off(); window.clearTimeout(timer.current); };
  }, [subscribe]);

  return (
    <div className="page">
      <div className="page-header">
        <div>
          <h1 className="page-title"><Icon name="projects" size={23} /> Projects</h1>
          <p className="page-sub">Organize assessments by client or program. Project scope entries can be reused by tasks, and all findings roll up here.</p>
        </div>
        <div className="header-actions"><button className="btn btn-primary" onClick={() => setShowNew(true)}><Icon name="plus" size={15} />New project</button></div>
      </div>
      {error && <ErrorBanner message={error} onRetry={load} />}
      {!projects ? <LoadingBlock label="Loading projects…" /> : projects.length === 0 ? (
        <div className="card"><EmptyState icon="projects" title="No projects yet" description="Create a project for each client, application or bug bounty program. Tasks and findings are grouped under projects." action={<button className="btn btn-primary" onClick={() => setShowNew(true)}><Icon name="plus" size={15} />Create project</button>} /></div>
      ) : (
        <div className="project-grid">
          {projects.map((p) => (
            <Link key={p.id} to={`/projects/${p.id}`} className="project-card">
              <div className="between" style={{ alignItems: 'flex-start' }}>
                <div>
                  {p.client && <div className="project-client">{p.client}</div>}
                  <h3>{p.name}</h3>
                </div>
                <span className="badge badge-neutral">{p.counts?.confirmed ?? 0} confirmed</span>
              </div>
              <div className="project-desc">{p.description || 'No description provided.'}</div>
              <div className="project-stats">
                <span><b>{p.counts?.tasks ?? 0}</b>tasks</span>
                <span><b>{p.counts?.findings ?? 0}</b>findings</span>
                <span><b>{p.counts?.scopes ?? 0}</b>scope entries</span>
                <span style={{ marginLeft: 'auto' }}>{timeAgo(p.updatedAt)}</span>
              </div>
            </Link>
          ))}
        </div>
      )}
      {showNew && <ProjectFormModal onClose={() => setShowNew(false)} onSaved={(p) => { setShowNew(false); navigate(`/projects/${p.id}`); }} />}
    </div>
  );
}

export function ProjectDetailPage({ id }: { id: string }) {
  const toast = useToast();
  const { subscribe } = useLiveState();
  const [project, setProject] = useState<ProjectWithScopes | null>(null);
  const [tasks, setTasks] = useState<Task[]>([]);
  const [findings, setFindings] = useState<Finding[]>([]);
  const [error, setError] = useState('');
  const [editOpen, setEditOpen] = useState(false);
  const [deleteOpen, setDeleteOpen] = useState(false);
  const [deleting, setDeleting] = useState(false);
  const [scopeType, setScopeType] = useState('domain');
  const [scopeValue, setScopeValue] = useState('');
  const [scopeSubs, setScopeSubs] = useState(false);
  const [scopePorts, setScopePorts] = useState('');
  const [scopeNotes, setScopeNotes] = useState('');
  const [scopeBusy, setScopeBusy] = useState(false);
  const timer = useRef<number | undefined>(undefined);

  const load = () => {
    Promise.all([get<ProjectWithScopes>(`/api/projects/${encodeURIComponent(id)}`), get<Task[]>(`/api/tasks?project_id=${encodeURIComponent(id)}&limit=100`), get<Finding[]>(`/api/findings?project_id=${encodeURIComponent(id)}&limit=200`)])
      .then(([p, t, f]) => { setProject(p); setTasks(t); setFindings(f); setError(''); })
      .catch((e) => setError(errorMessage(e)));
  };
  useEffect(() => {
    load();
    const off = subscribe((ev) => {
      const d = ev.data as Record<string, unknown>;
      const relevant = d.projectId === id || ev.type === 'project.updated' || (ev.type === 'task.updated' && (d.task as Task | undefined)?.projectId === id) || (ev.type === 'task.event' && d.taskId && tasks.some((t) => t.id === d.taskId));
      if (relevant) {
        window.clearTimeout(timer.current);
        timer.current = window.setTimeout(load, 500);
      }
    });
    return () => { off(); window.clearTimeout(timer.current); };
  }, [id, subscribe]);

  if (error && !project) return <div className="page"><Link to="/projects" className="back-link"><Icon name="arrowLeft" size={14} />Back to projects</Link><ErrorBanner message={error} onRetry={load} /></div>;
  if (!project) return <div className="page"><LoadingBlock label="Loading project…" /></div>;

  const addScope = async () => {
    if (!scopeValue.trim()) { toast.push('Scope value is required', 'error'); return; }
    setScopeBusy(true);
    try {
      await post(`/api/projects/${project.id}/scopes`, { type: scopeType, value: scopeValue.trim(), allowSubdomains: scopeSubs, ports: scopePorts.trim(), notes: scopeNotes.trim() });
      setScopeValue(''); setScopePorts(''); setScopeNotes(''); setScopeSubs(false);
      toast.push('Scope entry added', 'success');
      load();
    } catch (e) {
      toast.push(errorMessage(e), 'error');
    } finally {
      setScopeBusy(false);
    }
  };
  const removeScope = async (scopeId: string) => {
    try {
      await del(`/api/projects/${project.id}/scopes/${scopeId}`);
      toast.push('Scope entry removed', 'success');
      load();
    } catch (e) {
      toast.push(errorMessage(e), 'error');
    }
  };
  const deleteProject = async () => {
    setDeleting(true);
    try {
      await del(`/api/projects/${project.id}`);
      toast.push('Project deleted', 'success');
      navigate('/projects');
    } catch (e) {
      toast.push(errorMessage(e), 'error');
      setDeleteOpen(false);
    } finally {
      setDeleting(false);
    }
  };
  const confirmed = findings.filter((f) => f.verificationStatus === 'confirmed').length;

  return (
    <div className="page">
      <Link to="/projects" className="back-link"><Icon name="arrowLeft" size={14} />Back to projects</Link>
      <div className="page-header">
        <div>
          {project.client && <div className="project-client">{project.client}</div>}
          <h1 className="page-title">{project.name}</h1>
          <p className="page-sub">{project.description || 'No description provided.'}</p>
          <div className="meta-row small muted mt-8"><span className="mono">{project.id}</span><span>·</span><span>Created {fmtDate(project.createdAt)}</span><span>·</span><span>{tasks.length} task(s)</span><span>·</span><span>{findings.length} finding(s), {confirmed} confirmed</span></div>
        </div>
        <div className="header-actions">
          <button className="btn btn-secondary" onClick={() => setEditOpen(true)}><Icon name="edit" size={15} />Edit</button>
          <button className="btn btn-danger" onClick={() => setDeleteOpen(true)} disabled={(project.counts?.tasks ?? 0) > 0} title={(project.counts?.tasks ?? 0) > 0 ? 'Delete or move its tasks first' : 'Delete project'}><Icon name="trash" size={15} />Delete</button>
          <Link to={`/tasks/new?project=${project.id}`} className="btn btn-primary"><Icon name="plus" size={15} />New task</Link>
        </div>
      </div>

      <div className="grid grid-2 mb-20" style={{ alignItems: 'start' }}>
        <div className="card">
          <div className="card-header"><div><div className="card-title"><Icon name="target" size={16} /> Authorized scope library</div><div className="card-sub">Optional defaults inherited by tasks that do not define their own targets. Every task still snapshots its scope at creation.</div></div></div>
          <div className="card-body">
            {project.scopes.length === 0 ? <div className="small muted mb-12">No project scope entries yet. Add domains, URLs, IPs or CIDRs below, or define targets directly on each task.</div> : (
              <div className="mb-12">
                {project.scopes.map((s) => (
                  <div className="scope-row" key={s.id}>
                    <span className="badge badge-neutral">{s.type}</span>
                    <span className="mono break grow">{s.value}{s.allowSubdomains ? ' +subdomains' : ''}{s.ports ? ` :${s.ports}` : ''}</span>
                    {s.notes && <span className="small muted">{truncate(s.notes, 30)}</span>}
                    <button className="btn btn-ghost btn-icon btn-sm" onClick={() => removeScope(s.id!)} title="Remove scope entry"><Icon name="trash" size={14} /></button>
                  </div>
                ))}
              </div>
            )}
            <div className="form-section" style={{ marginTop: 14, paddingTop: 14 }}>
              <div className="form-section-title">Add scope entry</div>
              <div className="form-grid">
                <div className="field"><label>Type</label><select className="input" value={scopeType} onChange={(e) => setScopeType(e.target.value)}><option value="domain">domain</option><option value="url">url</option><option value="ip">ip</option><option value="cidr">cidr</option></select></div>
                <div className="field"><label>Value</label><input className="input input-mono" value={scopeValue} onChange={(e) => setScopeValue(e.target.value)} placeholder={scopeType === 'domain' ? 'example.com' : scopeType === 'url' ? 'https://app.example.com' : scopeType === 'cidr' ? '10.0.0.0/24' : '192.168.1.10'} /></div>
                <div className="field"><label>Ports (optional)</label><input className="input input-mono" value={scopePorts} onChange={(e) => setScopePorts(e.target.value)} placeholder="any, or 80,443" /></div>
                <div className="field"><label>Notes (optional)</label><input className="input" value={scopeNotes} onChange={(e) => setScopeNotes(e.target.value)} placeholder="Scope reference" /></div>
                {scopeType === 'domain' && <label className="checkbox span-2"><input type="checkbox" checked={scopeSubs} onChange={(e) => setScopeSubs(e.target.checked)} /><span>Allow subdomains of this domain</span></label>}
                <div className="span-2"><button className="btn btn-secondary" onClick={addScope} disabled={scopeBusy}>{scopeBusy && <span className="spinner" />}<Icon name="plus" size={14} />Add to scope library</button></div>
              </div>
            </div>
          </div>
        </div>

        <div className="card">
          <div className="card-header"><div className="card-title"><Icon name="shield" size={16} /> Findings overview</div><Link to={`/findings?project=${project.id}`} className="btn btn-ghost btn-sm">Open findings <Icon name="chevronRight" size={13} /></Link></div>
          <div className="card-body">
            <div className="summary-tiles" style={{ gridTemplateColumns: 'repeat(3, minmax(0, 1fr))', marginBottom: 10 }}>
              <div className="summary-tile" style={{ cursor: 'default' }}><div className="n">{findings.length}</div><div className="l">Total</div></div>
              <div className="summary-tile" style={{ cursor: 'default' }}><div className="n" style={{ color: 'var(--green)' }}>{confirmed}</div><div className="l">Confirmed</div></div>
              <div className="summary-tile" style={{ cursor: 'default' }}><div className="n" style={{ color: 'var(--accent)' }}>{findings.filter((f) => f.verificationStatus === 'pending').length}</div><div className="l">Pending</div></div>
            </div>
            {findings.slice(0, 4).map((f) => (
              <Link key={f.id} to={`/findings/${f.id}`} className="between" style={{ padding: '8px 0', borderBottom: '1px solid var(--line-soft)', color: 'inherit' }}>
                <div className="grow"><div className="small" style={{ fontWeight: 600 }}>{truncate(f.title, 56)}</div><div className="tiny muted mono">{f.method} {truncate(f.endpoint, 44)}</div></div>
                <div className="row" style={{ gap: 6 }}><SeverityBadge severity={f.severity} /><VerificationBadge status={f.verificationStatus} /></div>
              </Link>
            ))}
            {findings.length === 0 && <div className="small muted">No findings recorded for this project yet.</div>}
          </div>
        </div>
      </div>

      <div className="card">
        <div className="card-header"><div className="card-title"><Icon name="tasks" size={16} /> Tasks in this project</div><Link to={`/tasks/new?project=${project.id}`} className="btn btn-sm btn-secondary"><Icon name="plus" size={14} />New task</Link></div>
        {tasks.length === 0 ? <EmptyState icon="tasks" title="No tasks yet" description="Create an authorized testing task to start reconnaissance and vulnerability assessment." action={<Link to={`/tasks/new?project=${project.id}`} className="btn btn-primary btn-sm"><Icon name="plus" size={14} />Create task</Link>} /> : (
          <div className="table-wrap">
            <table className="table">
              <thead><tr><th>Task</th><th>Kind</th><th>Status</th><th>Progress</th><th>Findings</th><th>Created</th></tr></thead>
              <tbody>
                {tasks.map((t) => (
                  <tr key={t.id} className="clickable" onClick={() => navigate(`/tasks/${t.id}`)}>
                    <td><div className="cell-title">{t.title}</div><div className="cell-sub mono">{t.id}</div></td>
                    <td>{t.kind === 'retest' ? <KindBadge kind="retest" /> : <span className="small muted">assessment</span>}</td>
                    <td><StatusBadge status={t.status} /></td>
                    <td style={{ minWidth: 120 }}><div className="row"><div style={{ width: 70 }}><ProgressBar value={t.progress} status={t.status} /></div><span className="mono small muted">{t.progress}%</span></div></td>
                    <td className="mono small">{t.confirmedCount ?? 0}/{t.findingsCount ?? 0}</td>
                    <td className="small muted nowrap">{timeAgo(t.createdAt)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>

      {editOpen && <ProjectFormModal project={project} onClose={() => setEditOpen(false)} onSaved={() => { setEditOpen(false); load(); }} />}
      <ConfirmDialog open={deleteOpen} title="Delete project?" danger confirmLabel="Delete project" busy={deleting} message={<>Delete <b>{project.name}</b>? This only succeeds when the project has no tasks. This action cannot be undone.</>} onCancel={() => setDeleteOpen(false)} onConfirm={deleteProject} />
    </div>
  );
}
