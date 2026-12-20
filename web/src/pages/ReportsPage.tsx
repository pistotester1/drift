import { useEffect, useRef, useState } from 'react';
import { del, errorMessage, get, post } from '../api';
import type { Project, Report, Task } from '../../../src/shared/types';
import { Link, useRoute } from '../router';
import { Icon } from '../components/Icon';
import { ConfirmDialog, EmptyState, ErrorBanner, InfoBanner, LoadingBlock, Modal } from '../components/ui';
import { useLiveState, useToast } from '../live';
import { fmtDate, truncate } from '../format';

export function ReportsPage() {
  const route = useRoute();
  const toast = useToast();
  const { subscribe } = useLiveState();
  const [reports, setReports] = useState<Report[] | null>(null);
  const [projects, setProjects] = useState<Project[]>([]);
  const [tasks, setTasks] = useState<Task[]>([]);
  const [error, setError] = useState('');
  const [filterProject, setFilterProject] = useState(route.query.get('project') ?? '');
  const [filterTask, setFilterTask] = useState(route.query.get('task') ?? '');
  const [showCreate, setShowCreate] = useState(false);
  const [genProject, setGenProject] = useState(route.query.get('project') ?? '');
  const [genTask, setGenTask] = useState(route.query.get('task') ?? '');
  const [genTitle, setGenTitle] = useState('');
  const [formats, setFormats] = useState<Record<string, boolean>>({ markdown: true, html: true, json: true, sarif: true });
  const [genBusy, setGenBusy] = useState(false);
  const [genError, setGenError] = useState('');
  const [deleteTarget, setDeleteTarget] = useState<Report | null>(null);
  const [deleting, setDeleting] = useState(false);
  const timer = useRef<number | undefined>(undefined);

  useEffect(() => {
    Promise.all([get<Project[]>('/api/projects'), get<Task[]>('/api/tasks?limit=500')]).then(([p, t]) => { setProjects(p); setTasks(t); if (!route.query.get('project') && p.length === 1) setGenProject(p[0].id); }).catch(() => undefined);
  }, []);
  const load = () => {
    const qs = new URLSearchParams();
    if (filterProject) qs.set('project_id', filterProject);
    if (filterTask) qs.set('task_id', filterTask);
    get<Report[]>(`/api/reports?${qs.toString()}`).then((r) => { setReports(r); setError(''); }).catch((e) => setError(errorMessage(e)));
  };
  useEffect(() => {
    load();
    const off = subscribe((ev) => {
      if (ev.type === 'report.created' || ev.type === 'report.deleted') {
        window.clearTimeout(timer.current);
        timer.current = window.setTimeout(load, 350);
      }
    });
    return () => { off(); window.clearTimeout(timer.current); };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [filterProject, filterTask, subscribe]);

  const openCreate = () => {
    setGenError('');
    setShowCreate(true);
  };
  const submitGenerate = async () => {
    setGenError('');
    if (!genProject) { setGenError('Select a project.'); return; }
    const chosen = Object.entries(formats).filter(([, v]) => v).map(([k]) => k);
    if (!chosen.length) { setGenError('Select at least one format.'); return; }
    setGenBusy(true);
    try {
      const generated = await post<Report[]>('/api/reports', { projectId: genProject, taskId: genTask || undefined, title: genTitle.trim() || undefined, formats: chosen });
      toast.push(`Generated ${generated.length} report file(s)`, 'success');
      setShowCreate(false); setGenTitle('');
      load();
    } catch (e) {
      setGenError(errorMessage(e));
    } finally {
      setGenBusy(false);
    }
  };
  const deleteReport = async () => {
    if (!deleteTarget) return;
    setDeleting(true);
    try {
      await del(`/api/reports/${deleteTarget.id}`);
      toast.push('Report deleted', 'success');
      setDeleteTarget(null);
      load();
    } catch (e) { toast.push(errorMessage(e), 'error'); } finally { setDeleting(false); }
  };

  const genTasks = tasks.filter((t) => t.projectId === genProject);
  const filterTasks = tasks.filter((t) => !filterProject || t.projectId === filterProject);

  return (
    <div className="page">
      <div className="page-header">
        <div>
          <h1 className="page-title"><Icon name="reports" size={23} /> Reports</h1>
          <p className="page-sub">Professional Markdown, HTML, JSON and SARIF 2.1.0 reports generated locally from evidence, verifier reasoning and retest history. DRIFT never submits to external platforms.</p>
        </div>
        <div className="header-actions"><button className="btn btn-primary" onClick={openCreate}><Icon name="plus" size={15} />Generate report</button></div>
      </div>
      {error && <ErrorBanner message={error} onRetry={load} />}
      <div className="filter-bar">
        <select className="input" value={filterProject} onChange={(e) => { setFilterProject(e.target.value); setFilterTask(''); }} aria-label="Filter by project"><option value="">All projects</option>{projects.map((p) => <option key={p.id} value={p.id}>{p.name}</option>)}</select>
        <select className="input" value={filterTask} onChange={(e) => setFilterTask(e.target.value)} aria-label="Filter by task"><option value="">All tasks</option>{filterTasks.map((t) => <option key={t.id} value={t.id}>{truncate(t.title, 50)} ({t.id})</option>)}</select>
        {(filterProject || filterTask) && <button className="btn btn-ghost btn-sm" onClick={() => { setFilterProject(''); setFilterTask(''); }}>Clear filters</button>}
        <span className="small muted" style={{ marginLeft: 'auto' }}>{reports ? `${reports.length} report file(s)` : ''}</span>
      </div>
      <div className="card">
        {!reports ? <LoadingBlock label="Loading reports…" /> : reports.length === 0 ? (
          <EmptyState icon="reports" title="No reports yet" description="Completed assessments automatically generate Markdown, HTML, JSON and SARIF reports (when auto-report is enabled). You can also generate a report at any time for a project or task." action={<button className="btn btn-primary btn-sm" onClick={openCreate}><Icon name="plus" size={14} />Generate report</button>} />
        ) : (
          <div className="table-wrap">
            <table className="table">
              <thead><tr><th>Report</th><th>Format</th><th>Project / task</th><th>Findings</th><th>Created</th><th></th></tr></thead>
              <tbody>
                {reports.map((r) => (
                  <tr key={r.id}>
                    <td style={{ maxWidth: 360 }}><div className="cell-title">{r.title}</div><div className="cell-sub mono">{r.id} · sha256 {r.sha256.slice(0, 14)}…</div></td>
                    <td><span className={`badge report-fmt-${r.format} ${r.format === 'html' ? 'badge-running' : r.format === 'json' ? 'badge-inconclusive' : r.format === 'sarif' ? 'badge-confirmed' : 'badge-neutral'}`}>{r.format}</span></td>
                    <td><div className="small">{r.projectName ?? r.projectId}</div><div className="tiny muted">{r.taskId ? <Link to={`/tasks/${r.taskId}`}>{r.taskTitle ?? r.taskId}</Link> : 'project-wide report'}</div></td>
                    <td className="mono small">{r.findingCount}</td>
                    <td className="small muted nowrap">{fmtDate(r.createdAt, true)}</td>
                    <td>
                      <div className="row" style={{ gap: 5, justifyContent: 'flex-end' }}>
                        <a className="btn btn-ghost btn-sm" href={`/api/reports/${r.id}/content?inline=1`} target="_blank" rel="noreferrer"><Icon name="eye" size={14} />View</a>
                        <a className="btn btn-secondary btn-sm" href={`/api/reports/${r.id}/content`}><Icon name="download" size={14} />Download</a>
                        <button className="btn btn-ghost btn-icon btn-sm" onClick={() => setDeleteTarget(r)} title="Delete report"><Icon name="trash" size={14} /></button>
                      </div>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>
      <div className="banner banner-info mt-16"><Icon name="lock" size={16} style={{ flex: '0 0 16px', marginTop: 2 }} /><div>Reports redact sensitive HTTP headers and pass free-text fields through best-effort secret redaction. They are stored under the DRIFT data directory and only served to authenticated local API clients.</div></div>

      {showCreate && (
        <Modal title="Generate security report" onClose={() => !genBusy && setShowCreate(false)} footer={<><button className="btn btn-ghost" onClick={() => setShowCreate(false)} disabled={genBusy}>Cancel</button><button className="btn btn-primary" onClick={submitGenerate} disabled={genBusy}>{genBusy ? <span className="spinner" /> : <Icon name="reports" size={15} />}Generate report</button></>}>
          {genError && <div className="mb-12"><InfoBanner kind="error">{genError}</InfoBanner></div>}
          <div className="form-grid">
            <div className="field"><label>Project <span className="req">*</span></label><select className="input" value={genProject} onChange={(e) => { setGenProject(e.target.value); setGenTask(''); }}><option value="">Select a project…</option>{projects.map((p) => <option key={p.id} value={p.id}>{p.name}</option>)}</select></div>
            <div className="field"><label>Task (optional)</label><select className="input" value={genTask} onChange={(e) => setGenTask(e.target.value)} disabled={!genProject}><option value="">Project-wide (all tasks &amp; findings)</option>{genTasks.map((t) => <option key={t.id} value={t.id}>{truncate(t.title, 48)} ({t.id})</option>)}</select><span className="field-hint">Choose a task for a focused assessment report; leave blank to roll up the whole project.</span></div>
            <div className="field span-2"><label>Report title (optional)</label><input className="input" value={genTitle} onChange={(e) => setGenTitle(e.target.value)} placeholder="Defaults to “Project — Task” or “Project — Security Assessment Report”" /></div>
            <div className="field span-2">
              <label>Formats</label>
              <div className="radio-row">
                {[['markdown', 'Markdown (.md)'], ['html', 'Standalone HTML (printable)'], ['json', 'JSON (structured)'], ['sarif', 'SARIF 2.1.0 (code scanning)']].map(([k, label]) => (
                  <label key={k}><input type="checkbox" checked={formats[k]} onChange={(e) => setFormats((p) => ({ ...p, [k]: e.target.checked }))} />{label}</label>
                ))}
              </div>
              <span className="field-hint">HTML reports embed screenshots and are self-contained with a strict CSP. SARIF 2.1.0 excludes falsified candidates and includes fingerprints, verification status and CVSS properties. Falsified candidates remain in the HTML/JSON appendix for transparency.</span>
            </div>
          </div>
        </Modal>
      )}
      <ConfirmDialog open={Boolean(deleteTarget)} title="Delete report?" danger confirmLabel="Delete report" busy={deleting} message={<>Delete <b>{deleteTarget?.title}</b> ({deleteTarget?.format})? The generated file will be removed from disk. This does not affect findings or tasks.</>} onCancel={() => setDeleteTarget(null)} onConfirm={deleteReport} />
    </div>
  );
}
