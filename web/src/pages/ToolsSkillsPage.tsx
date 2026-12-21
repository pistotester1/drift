import { useEffect, useMemo, useState } from 'react';
import { errorMessage, get } from '../api';
import { useRoute } from '../router';
import { Icon } from '../components/Icon';
import { EmptyState, ErrorBanner, InfoBanner, LoadingBlock, Modal } from '../components/ui';
import { titleCase } from '../format';

interface Tool { name: string; label: string; category: string; risk: string; description: string; roles: string[] }
interface SkillMeta { name: string; title: string; description: string; tags: string[]; roles: string[]; bytes: number }
interface ExternalTool { name: string; description: string; installed: boolean; path: string; version: string }
interface Catalog { app: { name: string; version: string }; tools: Tool[]; skills: SkillMeta[]; specialists: Array<{ id: string; title: string }>; roles: string[]; promptRoles?: Array<{ id: string; title: string }>; externalTools: ExternalTool[] }

const RISK_COPY: Record<string, string> = { read: 'Read-only', network: 'Network egress', state_changing: 'State-changing', orchestration: 'Orchestration', internal: 'Internal' };

export function ToolsSkillsPage() {
  const route = useRoute();
  const [catalog, setCatalog] = useState<Catalog | null>(null);
  const [error, setError] = useState('');
  const [tab, setTab] = useState<'tools' | 'skills' | 'external'>('tools');
  const [search, setSearch] = useState('');
  const [category, setCategory] = useState('');
  const [role, setRole] = useState('');
  const [skill, setSkill] = useState<{ name: string; title: string; description: string; tags: string[]; roles: string[]; bytes: number; content: string } | null>(null);
  const [skillLoading, setSkillLoading] = useState('');
  const [refreshing, setRefreshing] = useState(false);

  const load = (refresh = false) => {
    if (refresh) setRefreshing(true);
    get<Catalog>(`/api/catalog${refresh ? '?refresh=1' : ''}`)
      .then((c) => { setCatalog(c); setError(''); })
      .catch((e) => setError(errorMessage(e)))
      .finally(() => setRefreshing(false));
  };
  useEffect(() => { load(); }, []);

  const openSkill = async (name: string) => {
    setSkillLoading(name);
    try {
      const full = await get<{ name: string; title: string; description: string; tags: string[]; roles: string[]; bytes: number; content: string }>(`/api/skills/${encodeURIComponent(name)}`);
      setSkill(full);
    } catch (e) { setError(errorMessage(e)); } finally { setSkillLoading(''); }
  };

  useEffect(() => {
    if (!catalog) return;
    const wanted = route.query.get('skill');
    if (wanted) {
      setTab('skills');
      if (!skill || skill.name !== wanted) void openSkill(wanted);
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [catalog, route.hash]);

  const categories = useMemo(() => [...new Set((catalog?.tools ?? []).map((t) => t.category))].sort(), [catalog]);
  const q = search.trim().toLowerCase();
  const tools = (catalog?.tools ?? []).filter((t) => {
    if (category && t.category !== category) return false;
    if (role && !t.roles.includes(role)) return false;
    if (q && !`${t.name} ${t.label} ${t.description} ${t.category} ${t.roles.join(' ')}`.toLowerCase().includes(q)) return false;
    return true;
  });
  const skills = (catalog?.skills ?? []).filter((s) => {
    if (role && !s.roles.includes(role)) return false;
    if (q && !`${s.name} ${s.title} ${s.description} ${s.tags.join(' ')}`.toLowerCase().includes(q)) return false;
    return true;
  });
  const external = (catalog?.externalTools ?? []).filter((x) => !q || `${x.name} ${x.description}`.toLowerCase().includes(q));

  return (
    <div className="page">
      <div className="page-header">
        <div>
          <h1 className="page-title"><Icon name="tools" size={23} /> Tools &amp; skills</h1>
          <p className="page-sub">Every capability an agent can invoke is mediated by the DRIFT gateway extension — no shell, no arbitrary binaries, strict role access and scope enforcement. Built-in playbooks load domain methodology on demand.</p>
        </div>
        <div className="header-actions">
          <button className="btn btn-secondary" onClick={() => load(true)} disabled={refreshing}>{refreshing ? <span className="spinner" /> : <Icon name="refresh" size={15} />}Refresh / probe binaries</button>
        </div>
      </div>
      {error && <ErrorBanner message={error} onRetry={() => load()} />}

      {!catalog ? <LoadingBlock label="Loading tool catalog…" /> : (
        <>
          <div className="catalog-stats">
            <div className="catalog-stat"><span className="n">{catalog.tools.length}</span><span className="l">Gateway tools</span></div>
            <div className="catalog-stat"><span className="n">{catalog.skills.length}</span><span className="l">Playbooks</span></div>
            <div className="catalog-stat"><span className="n">{catalog.specialists.length}</span><span className="l">Specialists</span></div>
            <div className="catalog-stat"><span className="n">{catalog.promptRoles?.length ?? 17}</span><span className="l">Prompt roles</span></div>
            <div className="catalog-stat"><span className="n">{catalog.externalTools.filter((x) => x.installed).length}/{catalog.externalTools.length}</span><span className="l">Optional binaries detected</span></div>
          </div>

          <div className="card">
            <div className="card-body" style={{ paddingBottom: 0 }}>
              <div className="tabs">
                <button className={`tab ${tab === 'tools' ? 'active' : ''}`} onClick={() => setTab('tools')}><Icon name="tools" size={14} />Tools<span className="tab-count">{catalog.tools.length}</span></button>
                <button className={`tab ${tab === 'skills' ? 'active' : ''}`} onClick={() => setTab('skills')}><Icon name="knowledge" size={14} />Playbooks<span className="tab-count">{catalog.skills.length}</span></button>
                <button className={`tab ${tab === 'external' ? 'active' : ''}`} onClick={() => setTab('external')}><Icon name="cpu" size={14} />Environment binaries<span className="tab-count">{catalog.externalTools.length}</span></button>
              </div>
            </div>
            <div className="card-body" style={{ paddingTop: 4 }}>
              <div className="filter-bar">
                <div className="search-box"><span className="search-icon"><Icon name="search" size={15} /></span><input className="input" placeholder={tab === 'tools' ? 'Search tools…' : tab === 'skills' ? 'Search playbooks…' : 'Search binaries…'} value={search} onChange={(e) => setSearch(e.target.value)} /></div>
                {tab === 'tools' && <select className="input" value={category} onChange={(e) => setCategory(e.target.value)} aria-label="Category"><option value="">All categories</option>{categories.map((c) => <option key={c} value={c}>{c}</option>)}</select>}
                {tab !== 'external' && <select className="input" value={role} onChange={(e) => setRole(e.target.value)} aria-label="Role"><option value="">All roles</option>{catalog.roles.map((r) => <option key={r} value={r}>{titleCase(r)}</option>)}</select>}
                {(search || category || role) && <button className="btn btn-ghost btn-sm" onClick={() => { setSearch(''); setCategory(''); setRole(''); }}>Clear</button>}
                <span className="small muted" style={{ marginLeft: 'auto' }}>{tab === 'tools' ? `${tools.length} tool(s)` : tab === 'skills' ? `${skills.length} playbook(s)` : `${external.length} binary/binaries`}</span>
              </div>

              {tab === 'tools' && (
                tools.length === 0 ? <EmptyState icon="tools" title="No tools match" description="Adjust the search, category or role filter." /> : (
                  <div className="table-wrap">
                    <table className="table">
                      <thead><tr><th>Tool</th><th>Category</th><th>Risk class</th><th>Allowed roles</th><th>Description</th></tr></thead>
                      <tbody>
                        {tools.map((t) => (
                          <tr key={t.name}>
                            <td><div className="cell-title mono">{t.name}</div><div className="cell-sub">{t.label}</div></td>
                            <td><span className="badge badge-neutral">{t.category}</span></td>
                            <td><span className={`risk-pill risk-${t.risk}`}>{RISK_COPY[t.risk] ?? t.risk}</span></td>
                            <td><div className="role-chips">{t.roles.map((r) => <span className="chip" key={r}>{r}</span>)}</div></td>
                            <td className="small muted" style={{ maxWidth: 440 }}>{t.description}</td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                )
              )}

              {tab === 'skills' && (
                skills.length === 0 ? <EmptyState icon="knowledge" title="No playbooks match" description="Adjust the search or role filter." /> : (
                  <div className="skill-grid">
                    {skills.map((s) => (
                      <article className="skill-card" key={s.name}>
                        <div className="between" style={{ alignItems: 'flex-start' }}>
                          <div>
                            <div className="skill-name mono">{s.name}</div>
                            <h3>{s.title}</h3>
                          </div>
                          <span className="badge badge-neutral">{(s.bytes / 1024).toFixed(1)} KB</span>
                        </div>
                        <p>{s.description}</p>
                        <div className="tag-row">{s.tags.map((t) => <span className="chip" key={t}>{t}</span>)}</div>
                        <div className="skill-foot">
                          <span className="tiny muted">Roles: {s.roles.join(', ')}</span>
                          <button className="btn btn-secondary btn-sm" onClick={() => openSkill(s.name)} disabled={skillLoading === s.name}>{skillLoading === s.name ? <span className="spinner" /> : <Icon name="eye" size={14} />}Read playbook</button>
                        </div>
                      </article>
                    ))}
                  </div>
                )
              )}

              {tab === 'external' && (
                <>
                  <InfoBanner kind="info">Optional external security binaries are detected on the host for situational awareness. DRIFT agents do not invoke them directly — all network actions flow through the scope-enforcing gateway tools above. You can install these to complement your own manual workflow.</InfoBanner>
                  <div className="external-list mt-12">
                    {external.length === 0 ? <EmptyState icon="cpu" title="No binaries match" description="Adjust the search filter." /> : external.map((x) => (
                      <div className="external-row" key={x.name}>
                        <span className={`external-status ${x.installed ? 'on' : 'off'}`}><Icon name={x.installed ? 'check' : 'x'} size={13} /></span>
                        <div className="grow">
                          <div className="row"><b className="mono">{x.name}</b>{x.installed ? <span className="badge badge-confirmed">detected</span> : <span className="badge badge-pending">not installed</span>}</div>
                          <div className="small muted mt-4">{x.description}</div>
                          {x.installed && <div className="tiny mono faint mt-4">{x.path}{x.version ? ` · ${x.version}` : ''}</div>}
                        </div>
                      </div>
                    ))}
                  </div>
                </>
              )}
            </div>
          </div>
        </>
      )}

      {skill && (
        <Modal title={<span className="row"><Icon name="knowledge" size={17} />{skill.title}</span>} onClose={() => setSkill(null)} size="modal-lg" footer={<><span className="tiny muted mono" style={{ marginRight: 'auto' }}>{skill.name} · {skill.bytes} bytes · roles: {skill.roles.join(', ')}</span><button className="btn btn-primary" onClick={() => setSkill(null)}>Close</button></>}>
          <div className="tag-row mb-12">{skill.tags.map((t) => <span className="chip" key={t}>{t}</span>)}</div>
          <div className="small muted mb-12">{skill.description}</div>
          {(() => { const m = skill.content.match(/## Related playbooks\s*\n([^#]*)/i); const related = m ? m[1]!.split(/[,\n]/).map((x) => x.trim().replace(/^[-*]\s*/, '')).filter((x) => catalog?.skills.some((sk) => sk.name === x)) : []; return related.length ? <div className="row wrap mb-12" style={{ gap: 6 }}><span className="tiny muted">Related playbooks:</span>{related.map((r) => <button key={r} className="chip" onClick={() => openSkill(r)}>{r}</button>)}</div> : null; })()}
          <pre className="playbook-content">{skill.content}</pre>
        </Modal>
      )}
    </div>
  );
}
