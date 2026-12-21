import { useEffect, useRef, useState } from 'react';
import { errorMessage, get } from '../api';
import type { Finding, Project } from '../../../src/shared/types';
import { FINDING_STATUSES, VERIFICATION_STATUSES } from '../../../src/shared/types';
import { Link, useRoute } from '../router';
import { Icon } from '../components/Icon';
import { EmptyState, ErrorBanner, LoadingBlock, RetestBadge, SeverityBadge, VerificationBadge } from '../components/ui';
import { useLiveState } from '../live';
import { timeAgo, titleCase, truncate } from '../format';

const VERIF_TILES = [
  { key: '', label: 'All findings' },
  { key: 'pending', label: 'Pending' },
  { key: 'confirmed', label: 'Confirmed' },
  { key: 'potential', label: 'Potential' },
  { key: 'inconclusive', label: 'Inconclusive' },
  { key: 'falsified', label: 'Falsified' },
];

export function FindingsPage() {
  const route = useRoute();
  const [findings, setFindings] = useState<Finding[] | null>(null);
  const [projects, setProjects] = useState<Project[]>([]);
  const [counts, setCounts] = useState<{ total: number; byVerification: Record<string, number>; bySeverity: Record<string, number>; candidates?: number }>({ total: 0, byVerification: {}, bySeverity: {} });
  const [error, setError] = useState('');
  const [project, setProject] = useState(route.query.get('project') ?? '');
  const [verification, setVerification] = useState(route.query.get('verification') ?? '');
  const [severity, setSeverity] = useState(route.query.get('severity') ?? '');
  const [status, setStatus] = useState(route.query.get('status') ?? '');
  const [retestState, setRetestState] = useState('');
  const [search, setSearch] = useState(route.query.get('search') ?? '');
  const [debouncedSearch, setDebouncedSearch] = useState(search);
  const { subscribe } = useLiveState();
  const timer = useRef<number | undefined>(undefined);

  useEffect(() => { get<Project[]>('/api/projects').then(setProjects).catch(() => undefined); }, []);
  useEffect(() => {
    const t = window.setTimeout(() => setDebouncedSearch(search), 250);
    return () => window.clearTimeout(t);
  }, [search]);

  const load = () => {
    const qs = new URLSearchParams();
    if (project) qs.set('project_id', project);
    if (verification) qs.set('verification', verification);
    if (severity) qs.set('severity', severity);
    if (status) qs.set('status', status);
    if (retestState) qs.set('retest_state', retestState);
    if (debouncedSearch) qs.set('search', debouncedSearch);
    qs.set('limit', '300');
    const cqs = project ? `?project_id=${encodeURIComponent(project)}` : '';
    Promise.all([get<Finding[]>(`/api/findings?${qs.toString()}`), get<{ total: number; byVerification: Record<string, number>; bySeverity: Record<string, number>; candidates?: number }>(`/api/findings/counts${cqs}`)])
      .then(([f, c]) => { setFindings(f); setCounts(c); setError(''); })
      .catch((e) => setError(errorMessage(e)));
  };
  useEffect(() => {
    if (!projects.length) { get<Project[]>('/api/projects').then(setProjects).catch(() => undefined); }
  }, [projects.length]);
  useEffect(() => {
    load();
    const off = subscribe((ev) => {
      if (ev.type === 'agent.delta' || ev.type === 'task.updated' && false) return;
      if (ev.type === 'finding.created' || ev.type === 'finding.updated' || ev.type === 'finding.deleted' || ev.type === 'retest.updated' || ev.type === 'retest.created' || ev.type === 'task.event' && ['verification_result', 'retest_result', 'finding_created', 'finding_manual_verification'].includes(String((ev.data.event as { type?: string } | undefined)?.type))) {
        window.clearTimeout(timer.current);
        timer.current = window.setTimeout(load, 450);
      }
    });
    return () => { off(); window.clearTimeout(timer.current); };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [project, verification, severity, status, retestState, debouncedSearch, subscribe]);

  const tileCount = (key: string) => (key === '' ? counts.total : counts.byVerification[key] ?? 0);

  return (
    <div className="page">
      <div className="page-header">
        <div>
          <h1 className="page-title"><Icon name="findings" size={23} /> Findings</h1>
          <p className="page-sub">Reportable findings only: every item here passed independent fresh-evidence verification, mandatory automatic pre-promotion retest, scope/policy eligibility and the quality gate. Unverified candidates, potential/inconclusive/falsified findings, duplicates and policy-ineligible items stay in the internal <Link to="/candidates">candidate queue</Link>.</p>
        </div>
        <div className="header-actions"><Link to="/candidates" className="btn btn-secondary"><Icon name="shield" size={15} />Candidates{counts.candidates ? ` (${counts.candidates})` : ''}</Link><Link to="/reports" className="btn btn-secondary"><Icon name="reports" size={15} />Reports</Link></div>
      </div>
      {error && <ErrorBanner message={error} onRetry={load} />}

      <div className="summary-tiles summary-tiles-6">
        {VERIF_TILES.map((t) => (
          <button key={t.key} className={`summary-tile ${verification === t.key ? 'active' : ''}`} onClick={() => setVerification(t.key)}>
            <div className="n" style={{ color: t.key === 'confirmed' ? 'var(--green)' : t.key === 'falsified' ? 'var(--red)' : t.key === 'potential' ? 'var(--accent)' : t.key === 'inconclusive' ? 'var(--purple)' : undefined }}>{tileCount(t.key)}</div>
            <div className="l">{t.label}</div>
          </button>
        ))}
      </div>

      <div className="filter-bar">
        <div className="search-box"><span className="search-icon"><Icon name="search" size={15} /></span><input className="input" placeholder="Search title, description, endpoint…" value={search} onChange={(e) => setSearch(e.target.value)} /></div>
        <select className="input" value={project} onChange={(e) => setProject(e.target.value)} aria-label="Project"><option value="">All projects</option>{projects.map((p) => <option key={p.id} value={p.id}>{p.name}</option>)}</select>
        <select className="input" value={verification} onChange={(e) => setVerification(e.target.value)} aria-label="Verification status"><option value="">Any verification</option>{VERIFICATION_STATUSES.map((s) => <option key={s} value={s}>{titleCase(s)}</option>)}</select>
        <select className="input" value={severity} onChange={(e) => setSeverity(e.target.value)} aria-label="Severity"><option value="">Any severity</option>{['critical', 'high', 'medium', 'low', 'info'].map((s) => <option key={s} value={s}>{s.toUpperCase()}</option>)}</select>
        <select className="input" value={status} onChange={(e) => setStatus(e.target.value)} aria-label="Triage status"><option value="">Any triage status</option>{FINDING_STATUSES.map((s) => <option key={s} value={s}>{titleCase(s)}</option>)}</select>
        <select className="input" value={retestState} onChange={(e) => setRetestState(e.target.value)} aria-label="Retest state"><option value="">Any retest state</option>{['none', 'requested', 'running', 'still_present', 'fixed', 'partial', 'inconclusive'].map((s) => <option key={s} value={s}>{titleCase(s)}</option>)}</select>
        {(project || verification || severity || status || retestState || search) && <button className="btn btn-ghost btn-sm" onClick={() => { setProject(''); setVerification(''); setSeverity(''); setStatus(''); setRetestState(''); setSearch(''); }}>Clear filters</button>}
      </div>

      {!findings ? <LoadingBlock label="Loading findings…" /> : findings.length === 0 ? (
        <div className="card"><EmptyState icon="findings" title="No findings match" description={counts.total === 0 ? 'No promoted findings yet. Candidates stay in the internal verification queue until they pass verification, automatic retest and the quality gate.' : 'No promoted findings match the current filters. Clear some filters to see more.'} action={<Link to="/tasks/new" className="btn btn-primary btn-sm"><Icon name="plus" size={14} />Launch assessment</Link>} /></div>
      ) : (
        <div className="finding-list">
          {findings.map((f) => (
            <Link to={`/findings/${f.id}`} className="finding-row" key={f.id} style={{ paddingLeft: 0 }}>
              <span className={`sev-bar ${f.severity}`} />
              <div style={{ minWidth: 0 }}>
                <div className="meta-row"><SeverityBadge severity={f.severity} /><VerificationBadge status={f.verificationStatus} /><RetestBadge state={f.retestState} /><span className="badge badge-confirmed">promoted</span><span className="badge badge-outline">status: {f.status}</span>{f.duplicateOf && <span className="badge badge-duplicate"><Icon name="link" size={11} /> duplicate of {f.duplicateOf}</span>}</div>
                <h3>{f.title}</h3>
                <div className="endpoint">{f.method} {f.endpoint}{f.parameter ? ` · parameter: ${f.parameter}` : ''}</div>
                <div className="small muted mt-8" style={{ display: 'flex', gap: 12, flexWrap: 'wrap' }}><span>{f.projectName}</span><span>·</span><span>confidence {f.confidence}</span><span>·</span><span>updated {timeAgo(f.updatedAt)}</span><span>·</span><span className="mono faint">{f.id}</span></div>
              </div>
              <div className="finding-side">
                <span className="small muted">{truncate(f.category, 22)}</span>
                {f.cvssScore !== null && <span className="badge badge-outline">CVSS {f.cvssScore}</span>}
                <Icon name="chevronRight" size={17} />
              </div>
            </Link>
          ))}
        </div>
      )}
    </div>
  );
}
