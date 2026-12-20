import { useEffect, useMemo, useRef, useState } from 'react';
import { del, errorMessage, get, patch, post } from '../api';
import type { KnowledgeEntry, Project } from '../../../src/shared/types';
import { Link } from '../router';
import { Icon } from '../components/Icon';
import { ConfirmDialog, EmptyState, ErrorBanner, InfoBanner, LoadingBlock, Modal } from '../components/ui';
import { useLiveState, useToast } from '../live';
import { fmtDate, timeAgo, titleCase, truncate } from '../format';

const CATEGORIES = ['finding', 'target', 'technology', 'endpoint', 'behavior', 'dead_end', 'note', 'credential_hint', 'auth', 'role'];
const CONFIDENCES = ['high', 'medium', 'low'] as const;

interface KnowledgeForm {
  id?: string;
  projectId: string;
  category: string;
  title: string;
  content: string;
  tags: string;
  confidence: 'high' | 'medium' | 'low';
  key: string;
}

function emptyForm(projectId: string): KnowledgeForm {
  return { projectId, category: 'note', title: '', content: '', tags: '', confidence: 'medium', key: '' };
}

export function KnowledgePage() {
  const toast = useToast();
  const { subscribe } = useLiveState();
  const [projects, setProjects] = useState<Project[]>([]);
  const [entries, setEntries] = useState<KnowledgeEntry[] | null>(null);
  const [error, setError] = useState('');
  const [project, setProject] = useState('');
  const [category, setCategory] = useState('');
  const [search, setSearch] = useState('');
  const [debounced, setDebounced] = useState('');
  const [modal, setModal] = useState<KnowledgeForm | null>(null);
  const [saving, setSaving] = useState(false);
  const [formError, setFormError] = useState('');
  const [deleteTarget, setDeleteTarget] = useState<KnowledgeEntry | null>(null);
  const [deleting, setDeleting] = useState(false);
  const timer = useRef<number | undefined>(undefined);

  useEffect(() => { get<Project[]>('/api/projects').then(setProjects).catch(() => undefined); }, []);
  useEffect(() => { const t = window.setTimeout(() => setDebounced(search), 220); return () => window.clearTimeout(t); }, [search]);

  const load = () => {
    const qs = new URLSearchParams();
    if (project) qs.set('project_id', project);
    if (category) qs.set('category', category);
    if (debounced) qs.set('search', debounced);
    qs.set('limit', '300');
    get<KnowledgeEntry[]>(`/api/knowledge?${qs.toString()}`).then((k) => { setEntries(k); setError(''); }).catch((e) => setError(errorMessage(e)));
  };
  useEffect(() => {
    load();
    const off = subscribe((ev) => {
      if (ev.type === 'knowledge.updated' || ev.type === 'project.updated') {
        window.clearTimeout(timer.current);
        timer.current = window.setTimeout(load, 350);
      }
    });
    return () => { off(); window.clearTimeout(timer.current); };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [project, category, debounced, subscribe]);

  const openCreate = () => { setFormError(''); setModal(emptyForm(project || projects[0]?.id || '')); };
  const openEdit = (k: KnowledgeEntry) => { setFormError(''); setModal({ id: k.id, projectId: k.projectId, category: k.category, title: k.title, content: k.content, tags: (k.tags ?? []).join(', '), confidence: k.confidence, key: k.key || '' }); };

  const save = async () => {
    if (!modal) return;
    setFormError('');
    if (!modal.projectId) { setFormError('Select a project.'); return; }
    if (modal.title.trim().length < 3) { setFormError('Title must be at least 3 characters.'); return; }
    if (modal.content.trim().length < 3) { setFormError('Content is required.'); return; }
    setSaving(true);
    try {
      const tags = modal.tags.split(',').map((t) => t.trim()).filter(Boolean).slice(0, 10);
      if (modal.id) {
        await patch<KnowledgeEntry>(`/api/knowledge/${encodeURIComponent(modal.id)}`, { category: modal.category, title: modal.title.trim(), content: modal.content.trim(), tags, confidence: modal.confidence });
        toast.push('Knowledge entry updated', 'success');
      } else {
        await post<KnowledgeEntry>('/api/knowledge', { projectId: modal.projectId, category: modal.category, title: modal.title.trim(), content: modal.content.trim(), tags, confidence: modal.confidence, key: modal.key.trim() || undefined });
        toast.push('Knowledge entry stored', 'success');
      }
      setModal(null);
      load();
    } catch (e) { setFormError(errorMessage(e)); } finally { setSaving(false); }
  };

  const remove = async () => {
    if (!deleteTarget) return;
    setDeleting(true);
    try {
      await del(`/api/knowledge/${encodeURIComponent(deleteTarget.id)}`);
      toast.push('Knowledge entry deleted', 'success');
      setDeleteTarget(null);
      load();
    } catch (e) { toast.push(errorMessage(e), 'error'); } finally { setDeleting(false); }
  };

  const categoryCounts = useMemo(() => {
    const out: Record<string, number> = {};
    for (const e of entries ?? []) out[e.category] = (out[e.category] ?? 0) + 1;
    return out;
  }, [entries]);

  const projectName = (id: string) => projects.find((p) => p.id === id)?.name ?? id;

  return (
    <div className="page">
      <div className="page-header">
        <div>
          <h1 className="page-title"><Icon name="knowledge" size={23} /> Memory &amp; knowledge</h1>
          <p className="page-sub">Durable project memory shared across tasks and agents: technologies, endpoints, auth behavior, dead ends and verified findings. Agents read and write it with <span className="mono">drift_memory</span>; you can curate it here or from the CLI.</p>
        </div>
        <div className="header-actions">
          <button className="btn btn-primary" onClick={openCreate} disabled={projects.length === 0}><Icon name="plus" size={15} />Add memory</button>
        </div>
      </div>
      {error && <ErrorBanner message={error} onRetry={load} />}
      {projects.length === 0 && <div className="mb-16"><InfoBanner kind="warn">Create a <Link to="/projects">project</Link> first — knowledge entries belong to projects so every task in the engagement can reuse them.</InfoBanner></div>}

      <div className="filter-bar">
        <div className="search-box"><span className="search-icon"><Icon name="search" size={15} /></span><input className="input" placeholder="Search titles, content, keys or tags…" value={search} onChange={(e) => setSearch(e.target.value)} /></div>
        <select className="input" value={project} onChange={(e) => setProject(e.target.value)} aria-label="Filter by project"><option value="">All projects</option>{projects.map((p) => <option key={p.id} value={p.id}>{p.name}</option>)}</select>
        <select className="input" value={category} onChange={(e) => setCategory(e.target.value)} aria-label="Filter by category"><option value="">All categories</option>{CATEGORIES.map((c) => <option key={c} value={c}>{titleCase(c)}</option>)}</select>
        {(project || category || search) && <button className="btn btn-ghost btn-sm" onClick={() => { setProject(''); setCategory(''); setSearch(''); }}>Clear filters</button>}
        <span className="small muted" style={{ marginLeft: 'auto' }}>{entries ? `${entries.length} entr${entries.length === 1 ? 'y' : 'ies'}` : ''}</span>
      </div>

      <div className="knowledge-summary">
        {CATEGORIES.filter((c) => categoryCounts[c]).map((c) => (
          <button type="button" key={c} className={`knowledge-pill ${category === c ? 'active' : ''}`} onClick={() => setCategory(category === c ? '' : c)}>
            <span>{titleCase(c)}</span><b>{categoryCounts[c]}</b>
          </button>
        ))}
      </div>

      {!entries ? <LoadingBlock label="Loading project memory…" /> : entries.length === 0 ? (
        <div className="card"><EmptyState icon="knowledge" title="No knowledge entries match" description={projects.length ? 'Agents record technologies, endpoint behavior and dead ends automatically during assessments. You can also add context up front, such as test accounts or architecture notes.' : 'Create a project to start recording knowledge.'} action={projects.length > 0 ? <button className="btn btn-primary btn-sm" onClick={openCreate}><Icon name="plus" size={14} />Add memory</button> : undefined} /></div>
      ) : (
        <div className="knowledge-grid">
          {entries.map((k) => (
            <article className="card knowledge-card" key={k.id}>
              <div className="knowledge-card-head">
                <span className={`knowledge-cat cat-${k.category}`}>{titleCase(k.category)}</span>
                <span className={`badge badge-outline conf-${k.confidence}`}>{k.confidence} confidence</span>
                <span className="tiny muted" style={{ marginLeft: 'auto' }} title={fmtDate(k.updatedAt, true)}>{timeAgo(k.updatedAt)}</span>
              </div>
              <h3>{k.title}</h3>
              <div className="knowledge-content pre">{truncate(k.content, 420)}</div>
              {k.tags.length > 0 && <div className="tag-row">{k.tags.map((t) => <span className="chip" key={t}>{t}</span>)}</div>}
              <div className="knowledge-card-foot">
                <span className="tiny muted">Project <Link to={`/projects/${k.projectId}`}>{truncate(projectName(k.projectId), 26)}</Link> · source <span className="mono">{k.source}</span>{k.key ? <> · key <span className="mono">{k.key}</span></> : null}</span>
                <div className="row" style={{ gap: 4 }}>
                  <button className="btn btn-ghost btn-icon btn-sm" title="Edit entry" onClick={() => openEdit(k)}><Icon name="edit" size={14} /></button>
                  <button className="btn btn-ghost btn-icon btn-sm" title="Delete entry" onClick={() => setDeleteTarget(k)}><Icon name="trash" size={14} /></button>
                </div>
              </div>
            </article>
          ))}
        </div>
      )}

      <div className="small faint mt-16">Verifier and retest agents receive memory with finding claims excluded so they are not anchored by the candidate narrative; they can still search the full project memory when needed.</div>

      {modal && (
        <Modal title={modal.id ? 'Edit knowledge entry' : 'Add project memory'} onClose={() => !saving && setModal(null)} footer={<><button className="btn btn-ghost" onClick={() => setModal(null)} disabled={saving}>Cancel</button><button className="btn btn-primary" onClick={save} disabled={saving}>{saving ? <span className="spinner" /> : <Icon name="check" size={15} />}{modal.id ? 'Save changes' : 'Store memory'}</button></>}>
          {formError && <div className="mb-12"><InfoBanner kind="error">{formError}</InfoBanner></div>}
          <div className="form-grid">
            <div className="field"><label>Project <span className="req">*</span></label>{modal.id ? <input className="input" value={projectName(modal.projectId)} disabled /> : <select className="input" value={modal.projectId} onChange={(e) => setModal({ ...modal, projectId: e.target.value })}><option value="">Select a project…</option>{projects.map((p) => <option key={p.id} value={p.id}>{p.name}</option>)}</select>}</div>
            <div className="field"><label>Category</label><select className="input" value={modal.category} onChange={(e) => setModal({ ...modal, category: e.target.value })}>{CATEGORIES.map((c) => <option key={c} value={c}>{titleCase(c)}</option>)}</select></div>
            <div className="field span-2"><label>Title <span className="req">*</span></label><input className="input" value={modal.title} onChange={(e) => setModal({ ...modal, title: e.target.value })} placeholder="e.g. Admin API uses stateless bearer tokens" autoFocus /></div>
            <div className="field span-2"><label>Content <span className="req">*</span></label><textarea className="input" rows={6} value={modal.content} onChange={(e) => setModal({ ...modal, content: e.target.value })} placeholder="Facts, observations, dead ends, reproduction notes or architectural context…" /></div>
            <div className="field"><label>Tags (comma-separated)</label><input className="input" value={modal.tags} onChange={(e) => setModal({ ...modal, tags: e.target.value })} placeholder="auth, jwt, admin" /></div>
            <div className="field"><label>Confidence</label><select className="input" value={modal.confidence} onChange={(e) => setModal({ ...modal, confidence: e.target.value as KnowledgeForm['confidence'] })}>{CONFIDENCES.map((c) => <option key={c} value={c}>{c}</option>)}</select></div>
            {!modal.id && <div className="field span-2"><label>Upsert key (optional)</label><input className="input input-mono" value={modal.key} onChange={(e) => setModal({ ...modal, key: e.target.value })} placeholder="e.g. auth-model — re-writing the same key updates the entry" /><span className="field-hint">Keys let agents update a durable fact in place across tasks, such as <span className="mono">finding:&lt;id&gt;</span> or <span className="mono">stack</span>.</span></div>}
          </div>
        </Modal>
      )}
      <ConfirmDialog open={Boolean(deleteTarget)} title="Delete knowledge entry?" danger confirmLabel="Delete entry" busy={deleting} message={<>Delete <b>{deleteTarget?.title}</b>? Agents will no longer see this memory in future prompts. This cannot be undone.</>} onCancel={() => setDeleteTarget(null)} onConfirm={remove} />
    </div>
  );
}
