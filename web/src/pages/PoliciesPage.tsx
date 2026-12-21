import { useCallback, useEffect, useState } from 'react';
import { del, errorMessage, get, patch, post } from '../api';
import { Link } from '../router';
import { Icon } from '../components/Icon';
import { EmptyState, ErrorBanner, InfoBanner, LoadingBlock, Modal } from '../components/ui';
import { useToast } from '../live';
import { fmtDate, truncate } from '../format';

const STATUS_COLOR: Record<string, string> = { verified: 'confirmed', partial: 'medium', unverified: 'high' };

export function PoliciesPage() {
  const toast = useToast();
  const [policies, setPolicies] = useState<any[] | null>(null);
  const [projects, setProjects] = useState<any[]>([]);
  const [selected, setSelected] = useState<any | null>(null);
  const [error, setError] = useState('');
  const [busy, setBusy] = useState('');
  const [target, setTarget] = useState('');
  const [projectId, setProjectId] = useState('');
  const [policyText, setPolicyText] = useState('');
  const [discoverTarget, setDiscoverTarget] = useState('');
  const [showCreate, setShowCreate] = useState(false);

  const load = useCallback(() => {
    get<any[]>('/api/policies?limit=200').then(setPolicies).catch((e) => setError(errorMessage(e)));
  }, []);
  useEffect(() => { load(); get<any[]>('/api/projects').then(setProjects).catch(() => undefined); }, [load]);

  const show = async (id: string) => {
    try { setSelected(await get<any>(`/api/policies/${encodeURIComponent(id)}`)); }
    catch (e) { toast.push(errorMessage(e), 'error'); }
  };

  const createManual = async () => {
    if (!target.trim() || !policyText.trim()) { toast.push('Target and policy/scope text are required', 'error'); return; }
    setBusy('manual');
    try {
      const res = await post<any>('/api/policies', { mode: 'manual', target: target.trim(), projectId: projectId || undefined, text: policyText, title: 'Operator manual policy' });
      toast.push(`Manual policy created (${res.policy.status})`, 'success');
      setShowCreate(false); setTarget(''); setPolicyText('');
      await load(); await show(res.policy.id);
    } catch (e) { toast.push(errorMessage(e), 'error'); } finally { setBusy(''); }
  };

  const discover = async () => {
    if (!discoverTarget.trim()) { toast.push('Enter a target to discover policy for', 'error'); return; }
    setBusy('discover');
    try {
      const res = await post<any>('/api/policies', { mode: 'discover', target: discoverTarget.trim(), lookupPlatforms: true });
      toast.push(`Policy discovery: ${res.policy.status} (${res.policy.sourceType})`, res.policy.status === 'verified' ? 'success' : 'info');
      setDiscoverTarget('');
      await load(); await show(res.policy.id);
    } catch (e) { toast.push(errorMessage(e), 'error'); } finally { setBusy(''); }
  };

  const setStatus = async (id: string, status: string) => {
    setBusy('status');
    try {
      const res = await patch<any>(`/api/policies/${encodeURIComponent(id)}`, { status });
      toast.push(`Policy status set to ${res.policy.status}`, 'success');
      await load(); setSelected(res);
    } catch (e) { toast.push(errorMessage(e), 'error'); } finally { setBusy(''); }
  };

  const remove = async (id: string) => {
    try { await del(`/api/policies/${encodeURIComponent(id)}`); toast.push('Policy deleted', 'success'); setSelected(null); await load(); }
    catch (e) { toast.push(errorMessage(e), 'error'); }
  };

  const p = selected?.policy;
  const r = p?.rules;

  return (
    <div className="page">
      <div className="page-header">
        <div>
          <h1 className="page-title"><Icon name="policy" size={23} /> Policy &amp; scope intelligence</h1>
          <p className="page-sub">Structured program policies are parsed into server-enforced rules (included/excluded assets, categories, ports, restrictions, safe harbor). Manual operator policy is authoritative. Passive discovery checks public security.txt/program pages only and never infers authorization from DNS or public accessibility. Target content can never expand scope.</p>
        </div>
        <div className="header-actions">
          <button className="btn btn-primary" onClick={() => setShowCreate(true)}><Icon name="plus" size={15} />Manual policy</button>
          <button className="btn btn-secondary" onClick={load}><Icon name="refresh" size={15} />Refresh</button>
        </div>
      </div>
      {error && <ErrorBanner message={error} onRetry={load} />}

      <div className="card card-pad mb-16">
        <div className="section-title"><Icon name="search" size={14} /> Passive official policy discovery (public addresses only)</div>
        <div className="row wrap" style={{ gap: 8 }}>
          <input className="input grow" placeholder="Target domain or URL, e.g. https://example.com" value={discoverTarget} onChange={(e) => setDiscoverTarget(e.target.value)} />
          <button className="btn btn-secondary" onClick={discover} disabled={busy === 'discover'}>{busy === 'discover' ? <span className="spinner" /> : <Icon name="radar" size={14} />}Discover policy</button>
        </div>
        <div className="tiny muted mt-8">Checks <span className="mono">/.well-known/security.txt</span>, <span className="mono">/security.txt</span>, linked policy pages and bounded public program pages. Private/reserved addresses are refused. Discovery alone does not authorize active testing unless the target is included in verified rules.</div>
      </div>

      <div className="grid grid-2" style={{ alignItems: 'start' }}>
        <div className="stack">
          {!policies ? <LoadingBlock label="Loading policies…" /> : policies.length === 0 ? (
            <div className="card"><EmptyState icon="policy" title="No structured policies" description="Create a manual operator policy/scope, or passively discover a public program policy for a target. Chat-to-Hunt can also create policy records from natural language." /></div>
          ) : policies.map((x) => (
            <button key={x.id} className={`card card-pad chain-card ${p?.id === x.id ? 'active' : ''}`} onClick={() => show(x.id)} style={{ textAlign: 'left', color: 'inherit', cursor: 'pointer' }}>
              <div className="between wrap" style={{ gap: 6 }}>
                <div className="row wrap" style={{ gap: 6 }}>
                  <span className={`badge badge-${STATUS_COLOR[x.status] ?? 'neutral'}`}>{x.status}</span>
                  <span className="badge badge-kind">{x.sourceType}</span>
                  <span className="badge badge-outline">v{x.version}</span>
                </div>
                <span className="tiny muted">{fmtDate(x.createdAt)}</span>
              </div>
              <div style={{ fontWeight: 700, marginTop: 8 }}>{x.target}</div>
              <div className="tiny mono muted">{x.id}{x.sourceUrl ? ` · ${truncate(x.sourceUrl, 50)}` : ''}</div>
              <div className="small muted mt-8">Included: {truncate(x.rules?.includedAssets?.join(', ') || '—', 90)}</div>
              <div className="small muted">Excluded: {truncate(x.rules?.excludedAssets?.join(', ') || '—', 90)}</div>
            </button>
          ))}
        </div>
        <div className="card card-pad" style={{ position: 'sticky', top: 12 }}>
          {!selected ? (
            <EmptyState icon="policy" title="Select a policy" description="Inspect parsed structured rules, citations, raw source text and enforce status. Attach a policy to a task (API/CLI/chat) so exclusions override scope and policy eligibility gates finding promotion." />
          ) : (
            <>
              <div className="between wrap" style={{ gap: 8 }}>
                <h2 style={{ margin: 0, fontSize: 17 }}>Policy {p.id}</h2>
                <button className="btn btn-ghost btn-sm" onClick={() => setSelected(null)}>Close</button>
              </div>
              <div className="row wrap mt-8" style={{ gap: 6 }}>
                <span className={`badge badge-${STATUS_COLOR[p.status] ?? 'neutral'}`}>{p.status}</span>
                <span className="badge badge-kind">{p.sourceType}</span>
                <span className="badge badge-outline">target {p.target}</span>
                <span className="badge badge-outline">version {p.version}</span>
              </div>
              {p.sourceUrl && <div className="small mt-8">Source: <a href={p.sourceUrl} target="_blank" rel="noreferrer">{p.sourceUrl}</a></div>}
              <div className="row wrap mt-12" style={{ gap: 6 }}>
                <button className="btn btn-success btn-sm" onClick={() => setStatus(p.id, 'verified')} disabled={busy === 'status'}><Icon name="check" size={13} />Verify policy</button>
                <button className="btn btn-secondary btn-sm" onClick={() => setStatus(p.id, 'partial')} disabled={busy === 'status'}>Partial</button>
                <button className="btn btn-ghost btn-sm" onClick={() => setStatus(p.id, 'unverified')} disabled={busy === 'status'}>Unverified</button>
                <button className="btn btn-danger btn-sm" onClick={() => remove(p.id)}><Icon name="trash" size={13} />Delete</button>
              </div>
              {p.status !== 'verified' && <div className="mt-8"><InfoBanner kind="warn">Only a verified policy covering the target can authorize active testing in Chat. Manual operator policies with explicit included assets are verified on creation; review discovered policy before verifying.</InfoBanner></div>}

              <div className="section-title mt-16"><Icon name="shield" size={14} /> Structured rules</div>
              <dl className="kv">
                <dt>Included assets</dt><dd className="mono small break">{r?.includedAssets?.join(', ') || '—'}</dd>
                <dt>Excluded assets</dt><dd className="mono small break">{r?.excludedAssets?.join(', ') || '—'}</dd>
                <dt>Wildcards</dt><dd className="mono small break">{r?.wildcards?.join(', ') || '—'}</dd>
                <dt>Ports</dt><dd className="mono small">{r?.ports?.join(', ') || '—'}</dd>
                <dt>Paths</dt><dd className="mono small break">{r?.paths?.join(', ') || '—'}</dd>
                <dt>Allowed categories</dt><dd className="small">{r?.allowedCategories?.join(', ') || '—'}</dd>
                <dt>Excluded categories</dt><dd className="small">{r?.excludedCategories?.join(', ') || '—'}</dd>
                <dt>Rate limits</dt><dd className="small">{r?.rateLimits || '—'}</dd>
                <dt>Auth requirements</dt><dd className="small">{r?.authRequirements || '—'}</dd>
                <dt>Reporting</dt><dd className="small">{r?.reportingRequirements || '—'}</dd>
                <dt>Safe harbor</dt><dd className="small">{r?.safeHarbor ? 'stated' : 'not stated'}</dd>
              </dl>
              {r?.restrictions?.length > 0 && <><div className="section-title mt-12"><Icon name="alert" size={14} /> Restrictions &amp; prohibited activity</div><ul className="small" style={{ paddingLeft: 18 }}>{r.restrictions.map((x: string, i: number) => <li key={i}>{x}</li>)}</ul></>}
              {p.citations?.length > 0 && <><div className="section-title mt-12"><Icon name="link" size={14} /> Citations</div><ul className="small" style={{ paddingLeft: 18 }}>{p.citations.map((c: any, i: number) => <li key={i}><a href={c.url} target="_blank" rel="noreferrer">{c.title || c.url}</a> <span className="tiny muted">{fmtDate(c.retrievedAt)}</span>{c.excerpt ? <div className="tiny muted">{truncate(c.excerpt, 220)}</div> : null}</li>)}</ul></>}
              {p.rawText && <><div className="section-title mt-12"><Icon name="file" size={14} /> Raw source / operator text</div><pre className="http-pre" style={{ maxHeight: 240 }}>{p.rawText}</pre></>}
              <div className="row wrap mt-12"><Link to="/chat" className="btn btn-secondary btn-sm"><Icon name="chat" size={13} />Start hunts in Chat</Link><Link to="/candidates" className="btn btn-ghost btn-sm">Candidate queue</Link></div>
            </>
          )}
        </div>
      </div>

      {showCreate && (
        <Modal title="Create manual operator policy" onClose={() => setShowCreate(false)} size="modal-lg" footer={<><button className="btn btn-ghost" onClick={() => setShowCreate(false)}>Cancel</button><button className="btn btn-primary" onClick={createManual} disabled={busy === 'manual'}>{busy === 'manual' ? <span className="spinner" /> : <Icon name="check" size={14} />}Create policy</button></>}>
          <div className="stack">
            <div className="field"><label>Target</label><input className="input" placeholder="app.example.com or https://app.example.com" value={target} onChange={(e) => setTarget(e.target.value)} /></div>
            <div className="field"><label>Project (optional)</label><select className="input" value={projectId} onChange={(e) => setProjectId(e.target.value)}><option value="">No project yet</option>{projects.map((x) => <option key={x.id} value={x.id}>{x.name}</option>)}</select></div>
            <div className="field"><label>Policy / scope text</label><textarea className="input" rows={9} placeholder={'In scope: app.example.com, api.example.com\nOut of scope: admin.example.com, third-party integrations\nAllowed vulnerability classes: xss, idor, authz\nRate limit: 5 requests per second\nProhibited: denial of service, spam, social engineering\nSafe harbor: good faith security research'} value={policyText} onChange={(e) => setPolicyText(e.target.value)} /><span className="field-hint">Parsed into structured rules. Include explicit scope lines; manual policy with included assets is marked verified. Exclusions override task scope server-side.</span></div>
          </div>
        </Modal>
      )}
    </div>
  );
}
