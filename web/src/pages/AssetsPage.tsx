import { useEffect, useMemo, useRef, useState } from 'react';
import { del, errorMessage, get } from '../api';
import type { Asset, Project } from '../../../src/shared/types';
import { Link } from '../router';
import { Icon } from '../components/Icon';
import { ConfirmDialog, EmptyState, ErrorBanner, InfoBanner, LoadingBlock } from '../components/ui';
import { useLiveState, useToast } from '../live';
import { fmtDate, timeAgo, titleCase, truncate } from '../format';

interface AssetSummary { total: number; byType: Record<string, number> }

const TYPE_META: Record<string, { icon: string; label: string }> = {
  domain: { icon: 'target', label: 'Domains' },
  ip: { icon: 'cpu', label: 'IP addresses' },
  endpoint: { icon: 'link', label: 'Endpoints' },
  service: { icon: 'activity', label: 'Services' },
  technology: { icon: 'cpu', label: 'Technologies' },
  parameter: { icon: 'sliders', label: 'Parameters' },
  certificate: { icon: 'shield', label: 'Certificates' },
};

export function AssetsPage() {
  const toast = useToast();
  const { subscribe } = useLiveState();
  const [projects, setProjects] = useState<Project[]>([]);
  const [summary, setSummary] = useState<AssetSummary | null>(null);
  const [assets, setAssets] = useState<Asset[] | null>(null);
  const [project, setProject] = useState('');
  const [type, setType] = useState('');
  const [search, setSearch] = useState('');
  const [debounced, setDebounced] = useState('');
  const [error, setError] = useState('');
  const [deleteTarget, setDeleteTarget] = useState<Asset | null>(null);
  const [deleting, setDeleting] = useState(false);
  const timer = useRef<number | undefined>(undefined);

  useEffect(() => { get<Project[]>('/api/projects').then(setProjects).catch(() => undefined); }, []);
  useEffect(() => { const t = window.setTimeout(() => setDebounced(search), 220); return () => window.clearTimeout(t); }, [search]);

  const load = () => {
    const qs = new URLSearchParams();
    if (project) qs.set('project_id', project);
    if (type) qs.set('type', type);
    if (debounced) qs.set('search', debounced);
    qs.set('limit', '500');
    const sqs = project ? `?project_id=${encodeURIComponent(project)}` : '';
    Promise.all([get<Asset[]>(`/api/assets?${qs.toString()}`), get<AssetSummary>(`/api/assets/summary${sqs}`)])
      .then(([list, sum]) => { setAssets(list); setSummary(sum); setError(''); })
      .catch((e) => setError(errorMessage(e)));
  };
  useEffect(() => {
    load();
    const off = subscribe((ev) => {
      if (ev.type === 'asset.updated' || ev.type === 'finding.created' || ev.type === 'finding.updated' || (ev.type === 'task.event' && ['finding_created', 'tool_call', 'specialist_started'].includes(String((ev.data.event as { type?: string } | undefined)?.type)))) {
        window.clearTimeout(timer.current);
        timer.current = window.setTimeout(load, 500);
      }
    });
    return () => { off(); window.clearTimeout(timer.current); };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [project, type, debounced, subscribe]);

  const types = useMemo(() => Object.entries(summary?.byType ?? {}).sort((a, b) => b[1] - a[1]), [summary]);

  const remove = async () => {
    if (!deleteTarget) return;
    setDeleting(true);
    try {
      await del(`/api/assets/${encodeURIComponent(deleteTarget.id)}`);
      toast.push('Asset removed from graph', 'success');
      setDeleteTarget(null);
      load();
    } catch (e) { toast.push(errorMessage(e), 'error'); } finally { setDeleting(false); }
  };

  return (
    <div className="page">
      <div className="page-header">
        <div>
          <h1 className="page-title"><Icon name="assets" size={23} /> Attack surface</h1>
          <p className="page-sub">A living graph of what DRIFT has observed: domains, IPs, services, endpoints, parameters and technologies are ingested automatically from targets, HTTP traffic, recon actions and findings.</p>
        </div>
        <div className="header-actions">
          <button className="btn btn-secondary" onClick={load}><Icon name="refresh" size={15} />Refresh</button>
        </div>
      </div>
      {error && <ErrorBanner message={error} onRetry={load} />}

      <div className="asset-type-grid">
        <button type="button" className={`asset-type-tile ${type === '' ? 'active' : ''}`} onClick={() => setType('')}>
          <span className="asset-type-icon"><Icon name="radar" size={17} /></span>
          <span className="asset-type-count">{summary?.total ?? 0}</span>
          <span className="asset-type-label">All assets</span>
        </button>
        {types.map(([k, n]) => (
          <button type="button" key={k} className={`asset-type-tile ${type === k ? 'active' : ''}`} onClick={() => setType(type === k ? '' : k)}>
            <span className="asset-type-icon"><Icon name={TYPE_META[k]?.icon ?? 'file'} size={17} /></span>
            <span className="asset-type-count">{n}</span>
            <span className="asset-type-label">{TYPE_META[k]?.label ?? titleCase(k)}</span>
          </button>
        ))}
      </div>

      {!summary?.total && assets?.length === 0 && (
        <div className="mb-16"><InfoBanner kind="info">No assets recorded yet. Launch an assessment or run <span className="mono">drift_recon</span> actions such as <span className="mono">crawl</span>, <span className="mono">js_analysis</span>, <span className="mono">openapi</span> or <span className="mono">graphql</span> to populate the graph automatically.</InfoBanner></div>
      )}

      <div className="filter-bar">
        <div className="search-box"><span className="search-icon"><Icon name="search" size={15} /></span><input className="input" placeholder="Search asset value, name, metadata…" value={search} onChange={(e) => setSearch(e.target.value)} /></div>
        <select className="input" value={project} onChange={(e) => setProject(e.target.value)} aria-label="Filter by project"><option value="">All projects</option>{projects.map((p) => <option key={p.id} value={p.id}>{p.name}</option>)}</select>
        <select className="input" value={type} onChange={(e) => setType(e.target.value)} aria-label="Filter by type"><option value="">All types</option>{Object.keys(TYPE_META).map((t) => <option key={t} value={t}>{titleCase(t)}</option>)}</select>
        {(project || type || search) && <button className="btn btn-ghost btn-sm" onClick={() => { setProject(''); setType(''); setSearch(''); }}>Clear filters</button>}
        <span className="small muted" style={{ marginLeft: 'auto' }}>{assets ? `${assets.length} asset(s)` : ''}</span>
      </div>

      <div className="card">
        {!assets ? <LoadingBlock label="Loading attack surface…" /> : assets.length === 0 ? (
          <EmptyState icon="assets" title="No assets match" description={summary?.total ? 'Adjust the project, type or search filters to see more of the graph.' : 'Assets appear as soon as an agent sends a request, runs recon or saves a finding.'} />
        ) : (
          <div className="table-wrap">
            <table className="table">
              <thead><tr><th>Type</th><th>Value</th><th>Name / metadata</th><th>Source</th><th>Last seen</th><th></th></tr></thead>
              <tbody>
                {assets.map((a) => (
                  <tr key={a.id}>
                    <td><span className={`asset-badge asset-${a.type}`}><Icon name={TYPE_META[a.type]?.icon ?? 'file'} size={12} />{a.type}</span></td>
                    <td style={{ maxWidth: 420 }}><div className="mono small break">{a.value}</div><div className="tiny mono faint">{a.id}</div></td>
                    <td style={{ maxWidth: 300 }}>
                      {a.name && <div className="small">{a.name}</div>}
                      {Object.keys(a.metadata ?? {}).length > 0 && <div className="tiny muted mono break">{truncate(JSON.stringify(a.metadata), 120)}</div>}
                      {!a.name && Object.keys(a.metadata ?? {}).length === 0 && <span className="faint">—</span>}
                    </td>
                    <td className="small muted">{a.source || '—'}</td>
                    <td className="small muted nowrap" title={fmtDate(a.lastSeen, true)}>{timeAgo(a.lastSeen)}</td>
                    <td><div className="row" style={{ justifyContent: 'flex-end' }}><button className="btn btn-ghost btn-icon btn-sm" title="Remove asset" onClick={() => setDeleteTarget(a)}><Icon name="trash" size={14} /></button></div></td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>

      <div className="small faint mt-12">Assets are scoped to projects and deduplicated by type + normalized value. Agents can query them live with <span className="mono">drift_assets</span>; the CLI exposes <span className="mono">drift assets list</span>.</div>
      <ConfirmDialog open={Boolean(deleteTarget)} title="Remove asset?" danger confirmLabel="Remove asset" busy={deleting} message={<>Remove <b>{deleteTarget?.value}</b> from the project graph? If the same asset is observed again by a future request or scan it will be re-added.</>} onCancel={() => setDeleteTarget(null)} onConfirm={remove} />
    </div>
  );
}
