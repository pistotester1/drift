import { useEffect, useState } from 'react';
import { errorMessage, get } from '../api';
import { Link } from '../router';
import { Icon } from '../components/Icon';
import { EmptyState, ErrorBanner, InfoBanner, LoadingBlock, Modal } from '../components/ui';
import { fmtDate, timeAgo, titleCase, truncate } from '../format';

export function PromptsPage() {
  const [data, setData] = useState<any | null>(null);
  const [history, setHistory] = useState<any[]>([]);
  const [evaluation, setEvaluation] = useState<any | null>(null);
  const [outcomes, setOutcomes] = useState<any | null>(null);
  const [playbookLoads, setPlaybookLoads] = useState<any | null>(null);
  const [error, setError] = useState('');
  const [roleDetail, setRoleDetail] = useState<any | null>(null);
  const [promptDetail, setPromptDetail] = useState<any | null>(null);
  const [busy, setBusy] = useState('');

  const load = () => {
    Promise.all([get<any>('/api/prompts'), get<any[]>('/api/prompts/history?limit=100'), get<any>('/api/prompts/evaluation?limit=200').catch(() => null), get<any>('/api/playbook-loads?limit=100').catch(() => null), get<any>('/api/prompts/outcomes?limit=200').catch(() => null)])
      .then(([d, h, ev, pl, oc]) => { setData(d); setHistory(h); setEvaluation(ev); setPlaybookLoads(pl); setOutcomes(oc); setError(''); })
      .catch((e) => setError(errorMessage(e)));
  };
  useEffect(() => { load(); }, []);

  const openPrompt = async (id: string) => {
    setBusy(id);
    try { setPromptDetail(await get<any>(`/api/prompts/${encodeURIComponent(id)}`)); }
    catch (e) { setError(errorMessage(e)); } finally { setBusy(''); }
  };

  const roles = data?.definitions ?? [];
  const usage = data?.usage ?? [];
  const baseCounts = roles.reduce((acc: Record<string, number>, r: any) => { acc[r.baseRole] = (acc[r.baseRole] ?? 0) + 1; return acc; }, {});

  return (
    <div className="page">
      <div className="page-header">
        <div>
          <h1 className="page-title"><Icon name="prompts" size={23} /> Prompt system</h1>
          <p className="page-sub">Dual prompt architecture: a shared global core prompt (scope, evidence, honesty, policy) composed dynamically with 17 versioned specialized role prompts plus live engagement context (target profile, phase, coverage, existing findings, plan, memory, selected playbooks, policy, model capabilities). Every rendered system prompt is versioned, hashed and persisted per run for traceability.</p>
        </div>
        <div className="header-actions">
          <Link to="/tools" className="btn btn-secondary"><Icon name="knowledge" size={15} />38 playbooks</Link>
          <button className="btn btn-secondary" onClick={load}><Icon name="refresh" size={15} />Refresh</button>
        </div>
      </div>
      {error && <ErrorBanner message={error} onRetry={load} />}
      {!data ? <LoadingBlock label="Loading prompt system…" /> : (
        <>
          <div className="summary-tiles summary-tiles-4">
            <div className="summary-tile"><div className="n">{data.roles?.length ?? 0}</div><div className="l">Versioned role prompts</div></div>
            <div className="summary-tile"><div className="n">{data.usage?.reduce((n: number, u: any) => n + u.count, 0) ?? 0}</div><div className="l">Rendered prompts recorded</div></div>
            <div className="summary-tile"><div className="n">{Object.keys(baseCounts).length}</div><div className="l">Base session roles</div></div>
            <div className="summary-tile"><div className="n" style={{ fontSize: 15 }}><span className="mono">{data.core?.version ?? 'core-v4'}</span></div><div className="l">Core prompt version</div></div>
          </div>

          <div className="card card-pad mb-16">
            <div className="section-title"><Icon name="info" size={14} /> Composition layers</div>
            <div className="small muted">Global core → specialized role identity/responsibilities/methodology/knowledge/evidence/quality criteria → engagement context (scope, policy, approval policy, budget) → target intelligence (technologies, auth, endpoints, identities) → plan/exploration frontier/coverage gaps/existing candidates/worker handoffs → durable project memory (with independence exclusions for verifier/retester) → selected playbooks and guidance → focused finding/chain/impact block when applicable → model capabilities. The verifier and retester receive no prior finding claims, and chain/impact specialists operate only on promoted findings.</div>
          </div>

          <div className="card mb-16">
            <div className="card-body" style={{ paddingBottom: 8 }}>
              <div className="between wrap">
                <div className="section-title" style={{ margin: 0 }}><Icon name="agents" size={14} /> Role prompt catalogue ({roles.length})</div>
                <div className="row wrap" style={{ gap: 6 }}>{Object.entries(baseCounts).map(([b, n]) => <span key={b} className="badge badge-outline">{b}: {String(n)}</span>)}</div>
              </div>
            </div>
            <div className="table-wrap">
              <table className="table">
                <thead><tr><th>Role</th><th>Base</th><th>Prompt version</th><th>Default playbooks</th><th></th></tr></thead>
                <tbody>
                  {roles.map((r: any) => (
                    <tr key={r.id}>
                      <td><div className="cell-title">{r.title}</div><div className="cell-sub mono">{r.id}</div></td>
                      <td><span className="badge badge-neutral">{r.baseRole}</span></td>
                      <td className="mono tiny">{r.version}</td>
                      <td className="small muted">{truncate((r.defaultSkills ?? []).join(', ') || '—', 60)}</td>
                      <td><button className="btn btn-secondary btn-sm" onClick={() => setRoleDetail(r)}>Inspect</button></td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>

          {evaluation && (
            <div className="card card-pad mb-16">
              <div className="between wrap">
                <div className="section-title" style={{ margin: 0 }}><Icon name="activity" size={14} /> Prompt evaluation &amp; playbook-load trace</div>
                <span className="badge badge-outline">deterministic rubric v5 · avg {evaluation.averageScore}/100 ({evaluation.promptsEvaluated} rendered)</span>
              </div>
              <div className="small muted mt-8">{evaluation.method}</div>
              <div className="grid grid-2 mt-12" style={{ alignItems: 'start' }}>
                <div>
                  <div className="tiny muted mb-8">By role (latest rendered prompts)</div>
                  {(evaluation.byRole ?? []).length === 0 ? <div className="small muted">No rendered prompts evaluated yet.</div> : (
                    <div className="table-wrap"><table className="table"><thead><tr><th>Role</th><th>Renders</th><th>Avg</th><th>Playbook coverage</th></tr></thead><tbody>
                      {evaluation.byRole.slice(0, 10).map((r: any) => <tr key={r.agentRole}><td className="mono small">{r.agentRole}</td><td className="mono">{r.count}</td><td className="mono">{r.averageScore}</td><td className="tiny muted">{Math.round((r.loadedPlaybookCoverage ?? 0) * 100)}%</td></tr>)}
                    </tbody></table></div>
                  )}
                </div>
                <div>
                  <div className="tiny muted mb-8">Playbooks actually injected/loaded ({(playbookLoads?.loads ?? []).length} trace entries, {(playbookLoads?.summary ?? []).length} unique playbooks)</div>
                  {(playbookLoads?.summary ?? []).length === 0 ? <div className="small muted">No playbook load entries recorded yet.</div> : (
                    <div className="row wrap" style={{ gap: 6 }}>{playbookLoads.summary.slice(0, 12).map((x: any) => <span key={x.skillName} className="badge badge-outline mono">{x.skillName} · {x.count}× · {x.bytes}B</span>)}</div>
                  )}
                  {(evaluation.lowest ?? []).length > 0 && <div className="tiny muted mt-12">Lowest rubric prompts: {evaluation.lowest.slice(0, 3).map((x: any) => `${x.agentRole}:${x.score}`).join(' · ')}</div>}
                </div>
              </div>
            </div>
          )}

          {outcomes && (outcomes.rows ?? []).length > 0 && (
            <div className="card card-pad mb-16">
              <div className="between wrap">
                <div className="section-title" style={{ margin: 0 }}><Icon name="activity" size={14} /> Outcome-linked prompt telemetry</div>
                <span className="badge badge-outline">{outcomes.rows.length} role/version/model group(s) · observational joins</span>
              </div>
              <div className="small muted mt-8">{outcomes.note}</div>
              <div className="table-wrap mt-12" style={{ maxHeight: 320, overflowY: 'auto' }}>
                <table className="table">
                  <thead><tr><th>Role / version / model</th><th>Prompts</th><th>Tasks</th><th>Promoted / Rejected</th><th>Precision</th><th>Evidence</th><th>Validation</th><th>Tools/task</th><th>Latency</th><th>Cost</th></tr></thead>
                  <tbody>
                    {outcomes.rows.slice(0, 60).map((r: any, i: number) => (
                      <tr key={`${r.agentRole}-${r.version}-${r.model}-${i}`}>
                        <td><div className="mono small">{r.agentRole}</div><div className="tiny muted">{r.version} · {r.model}</div></td>
                        <td className="mono">{r.prompts}</td><td className="mono">{r.tasks}</td><td className="mono">{r.promoted} / {r.rejected}</td>
                        <td className="mono">{r.precision ?? '—'}</td><td className="mono">{r.evidenceQuality ?? '—'}</td><td className="mono">{r.validationAccuracy ?? '—'}</td>
                        <td className="mono">{r.toolCallsPerTask ?? '—'}</td><td className="mono">{r.avgLatencyMs ? `${r.avgLatencyMs}ms` : '—'}</td><td className="mono">${Number(r.costUsd ?? 0).toFixed(4)}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>
          )}

          <div className="grid grid-2" style={{ alignItems: 'start' }}>
            <div className="card card-pad">
              <div className="section-title"><Icon name="activity" size={14} /> Usage by role</div>
              {usage.length === 0 ? <div className="small muted">No prompts rendered yet. Launch an assessment and specialist/verifier/retest/chain/impact stage prompts will be recorded here.</div> : (
                <div className="table-wrap">
                  <table className="table">
                    <thead><tr><th>Role</th><th>Renders</th><th>Versions</th><th>Last used</th></tr></thead>
                    <tbody>
                      {usage.map((u: any) => (
                        <tr key={u.agentRole}><td className="mono small">{u.agentRole}</td><td className="mono">{u.count}</td><td className="tiny muted">{truncate((u.versions ?? []).join(', '), 40)}</td><td className="tiny muted">{timeAgo(u.lastUsedAt)}</td></tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              )}
            </div>
            <div className="card card-pad">
              <div className="section-title"><Icon name="history" size={14} /> Rendered prompt trace ({history.length})</div>
              {history.length === 0 ? <EmptyState icon="history" title="No rendered prompt versions" description="Each agent/stage launch persists its rendered prompt, version, hash and context metadata for audit." /> : (
                <div className="table-wrap" style={{ maxHeight: 360, overflowY: 'auto' }}>
                  <table className="table">
                    <thead><tr><th>Role / version</th><th>Task</th><th>Hash</th><th>Created</th></tr></thead>
                    <tbody>
                      {history.slice(0, 50).map((h: any) => (
                        <tr key={h.id} className="clickable" onClick={() => openPrompt(h.id)}>
                          <td><div className="cell-title mono small">{h.agentRole}</div><div className="cell-sub tiny">{h.version} · {h.approxChars} chars</div></td>
                          <td>{h.taskId ? <Link to={`/tasks/${h.taskId}`} className="tiny mono">{h.taskId}</Link> : <span className="faint">—</span>}</td>
                          <td className="tiny mono">{h.hash?.slice(0, 10)}</td>
                          <td className="tiny muted nowrap">{busy === h.id ? 'Loading…' : fmtDate(h.createdAt)}</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              )}
            </div>
          </div>
          <div className="mt-16"><InfoBanner kind="info">CLI: <span className="mono">drift prompts list|show &lt;role|versionId&gt;|history</span>. Prompt renders include the dynamic context hash and selected playbooks for reproducibility; test coverage in <span className="mono">tests/v4-prompts.test.ts</span>.</InfoBanner></div>
        </>
      )}

      {roleDetail && (
        <Modal title={`${roleDetail.title} (${roleDetail.id})`} onClose={() => setRoleDetail(null)} size="modal-lg" footer={<button className="btn btn-primary" onClick={() => setRoleDetail(null)}>Close</button>}>
          <div className="stack">
            <div className="row wrap" style={{ gap: 6 }}><span className="badge badge-kind">{roleDetail.baseRole}</span><span className="badge badge-outline mono">{roleDetail.version}</span>{(roleDetail.defaultSkills ?? []).map((s: string) => <Link key={s} to={`/tools?skill=${encodeURIComponent(s)}`} className="chip">{s}</Link>)}</div>
            <div className="small pre">{roleDetail.identity}</div>
            {[['Responsibilities', roleDetail.responsibilities], ['Explicit permissions/restrictions', roleDetail.permissions], ['Required inputs', roleDetail.inputs], ['Failure conditions', roleDetail.failureConditions], ['Methodology', roleDetail.methodology], ['Required knowledge', roleDetail.knowledge], ['Evidence requirements', roleDetail.evidence], ['Output structure', roleDetail.output], ['Quality criteria', roleDetail.quality], ['Completion conditions', roleDetail.completion], ['Workflow', roleDetail.workflow]].map(([title, arr]: any) => (
              arr?.length ? <div key={title}><div className="section-title">{title}</div><ul className="small" style={{ paddingLeft: 18 }}>{arr.map((x: string, i: number) => <li key={i}>{x}</li>)}</ul></div> : null
            ))}
          </div>
        </Modal>
      )}
      {promptDetail && (
        <Modal title={`Rendered prompt — ${promptDetail.agentRole} (${promptDetail.version})`} onClose={() => setPromptDetail(null)} size="modal-lg" footer={<button className="btn btn-primary" onClick={() => setPromptDetail(null)}>Close</button>}>
          <div className="stack">
            <div className="row wrap" style={{ gap: 6 }}>
              <span className="badge badge-outline mono">{promptDetail.id}</span>
              <span className="badge badge-neutral mono">hash {promptDetail.hash?.slice(0, 16)}…</span>
              {promptDetail.taskId && <Link to={`/tasks/${promptDetail.taskId}`} className="badge badge-kind">{promptDetail.taskId}</Link>}
              <span className="tiny muted">{fmtDate(promptDetail.createdAt, true)}</span>
            </div>
            {promptDetail.context && <details><summary className="small muted">Dynamic context metadata</summary><pre className="http-pre">{JSON.stringify(promptDetail.context, null, 2)}</pre></details>}
            <pre className="http-pre" style={{ maxHeight: 460 }}>{promptDetail.systemPrompt}</pre>
            {promptDetail.userPrompt && <details><summary className="small muted">User prompt / assignment</summary><pre className="http-pre" style={{ maxHeight: 220 }}>{promptDetail.userPrompt}</pre></details>}
          </div>
        </Modal>
      )}
    </div>
  );
}
