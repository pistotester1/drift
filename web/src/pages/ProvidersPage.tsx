import { useEffect, useState } from 'react';
import { del, errorMessage, get, patch, post } from '../api';
import type { ProviderHealthSummary, ProviderPublic, ProviderRuntimeHealth, ProviderTestResult } from '../../../src/shared/types';

interface ProbeStep { name: string; ok: boolean; status?: number | null; latencyMs?: number; attempts?: number; chunks?: number; error?: string | null; contentPreview?: string }
interface ProbeResult { ok: boolean; message?: string; model?: string; capabilities?: { chat: boolean; streaming: boolean; toolCalling: boolean; structuredJson: boolean; reasoningParameter: boolean | null }; steps?: ProbeStep[]; usage?: Record<string, unknown> | null; latencyMs?: number }
import { API_TYPES, PROVIDER_KINDS } from '../../../src/shared/types';
import { Link } from '../router';
import { Icon } from '../components/Icon';
import { ConfirmDialog, EmptyState, ErrorBanner, InfoBanner, LoadingBlock, Modal } from '../components/ui';
import { useLiveState, useToast } from '../live';
import { fmtDate, timeAgo, truncate } from '../format';

const KIND_DEFAULTS: Record<string, { name: string; baseUrl: string; apiType: string; hint: string }> = {
  tokenrouter: { name: 'TokenRouter', baseUrl: 'https://api.tokenrouter.com/v1', apiType: 'openai-completions', hint: 'Unified gateway. Base URL https://api.tokenrouter.com/v1 and an sk-… key from tokenrouter.com.' },
  'openai-compatible': { name: 'OpenAI-compatible', baseUrl: '', apiType: 'openai-completions', hint: 'Any endpoint implementing /v1/chat/completions, /v1/responses or another supported wire API. Must expose GET {baseUrl}/models.' },
  openai: { name: 'OpenAI', baseUrl: 'https://api.openai.com/v1', apiType: 'openai-completions', hint: 'Official OpenAI API.' },
  anthropic: { name: 'Anthropic', baseUrl: 'https://api.anthropic.com/v1', apiType: 'anthropic-messages', hint: 'Official Anthropic Messages API (x-api-key auth).' },
  google: { name: 'Google Gemini', baseUrl: 'https://generativelanguage.googleapis.com/v1beta', apiType: 'google-generative-ai', hint: 'Google Generative Language API.' },
  openrouter: { name: 'OpenRouter', baseUrl: 'https://openrouter.ai/api/v1', apiType: 'openai-completions', hint: 'OpenRouter OpenAI-compatible gateway.' },
};

function ProviderModal({ mode, provider, onClose, onSaved }: { mode: 'add' | 'edit'; provider?: ProviderPublic; onClose: () => void; onSaved: () => void }) {
  const toast = useToast();
  const [name, setName] = useState(provider?.name ?? '');
  const [kind, setKind] = useState<string>(provider?.kind ?? 'tokenrouter');
  const [baseUrl, setBaseUrl] = useState(provider?.baseUrl ?? 'https://api.tokenrouter.com/v1');
  const [apiType, setApiType] = useState<string>(provider?.apiType ?? 'openai-completions');
  const [apiKey, setApiKey] = useState('');
  const [defaultModel, setDefaultModel] = useState(provider?.defaultModel ?? '');
  const [modelsText, setModelsText] = useState((provider?.models ?? []).filter((m) => m.source !== 'live').map((m) => m.id).join('\n'));
  const [isDefault, setIsDefault] = useState(provider?.isDefault ?? false);
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState('');
  const [showKey, setShowKey] = useState(false);

  const changeKind = (k: string) => {
    setKind(k);
    if (mode === 'add') {
      const d = KIND_DEFAULTS[k];
      setName(d.name); setBaseUrl(d.baseUrl); setApiType(d.apiType);
    }
  };
  const submit = async () => {
    setErr('');
    if (!name.trim()) { setErr('Provider name is required.'); return; }
    if (!baseUrl.trim()) { setErr('Base URL is required.'); return; }
    setBusy(true);
    try {
      if (mode === 'add') {
        const seeded = modelsText.split(/[\n,]+/).map((s) => s.trim()).filter(Boolean);
        await post('/api/providers', { name: name.trim(), kind, baseUrl: baseUrl.trim(), apiType, apiKey: apiKey.trim() || undefined, defaultModel: defaultModel.trim() || undefined, models: seeded.map((id) => ({ id })), isDefault });
        toast.push('Provider added', 'success');
      } else if (provider) {
        const body: Record<string, unknown> = { name: name.trim(), baseUrl: baseUrl.trim(), apiType, isDefault };
        if (apiKey.trim()) body.apiKey = apiKey.trim();
        if (defaultModel.trim() && defaultModel.trim() !== provider.defaultModel) body.defaultModel = defaultModel.trim();
        await patch(`/api/providers/${provider.id}`, body);
        toast.push('Provider updated', 'success');
      }
      onSaved();
    } catch (e) {
      setErr(errorMessage(e));
    } finally {
      setBusy(false);
    }
  };
  const d = KIND_DEFAULTS[kind] ?? KIND_DEFAULTS['openai-compatible'];
  return (
    <Modal title={mode === 'add' ? 'Add AI provider' : `Edit ${provider?.name ?? 'provider'}`} onClose={() => !busy && onClose()} size="modal-lg" footer={<><button className="btn btn-ghost" onClick={onClose} disabled={busy}>Cancel</button><button className="btn btn-primary" onClick={submit} disabled={busy}>{busy ? <span className="spinner" /> : null}{mode === 'add' ? 'Add provider' : 'Save changes'}</button></>}>
      {err && <div className="mb-12"><InfoBanner kind="error">{err}</InfoBanner></div>}
      <div className="form-grid">
        <div className="field"><label>Provider kind</label><select className="input" value={kind} onChange={(e) => changeKind(e.target.value)} disabled={mode === 'edit'}>{PROVIDER_KINDS.map((k) => <option key={k} value={k}>{k === 'tokenrouter' ? 'TokenRouter' : k === 'openai-compatible' ? 'OpenAI-compatible endpoint' : k === 'openai' ? 'OpenAI' : k === 'anthropic' ? 'Anthropic' : k === 'google' ? 'Google Gemini' : 'OpenRouter'}</option>)}</select><span className="field-hint">{d.hint}</span></div>
        <div className="field"><label>Display name <span className="req">*</span></label><input className="input" value={name} onChange={(e) => setName(e.target.value)} placeholder="e.g. TokenRouter" /></div>
        <div className="field span-2"><label>API base URL <span className="req">*</span></label><input className="input input-mono" value={baseUrl} onChange={(e) => setBaseUrl(e.target.value)} placeholder="https://api.tokenrouter.com/v1" /><span className="field-hint">Must include the API version path (usually <span className="mono">/v1</span>). DRIFT appends <span className="mono">/models</span> for connection tests and Pi appends the chat/responses path.</span></div>
        <div className="field"><label>Wire API type</label><select className="input" value={apiType} onChange={(e) => setApiType(e.target.value)}>{API_TYPES.map((a) => <option key={a} value={a}>{a}</option>)}</select></div>
        <div className="field"><label>Default model</label><input className="input input-mono" value={defaultModel} onChange={(e) => setDefaultModel(e.target.value)} placeholder="e.g. anthropic/claude-sonnet-4.6" /><span className="field-hint">Pick from refreshed models after testing; can be changed later.</span></div>
        <div className="field span-2">
          <label>API key {mode === 'edit' && <span className="muted">(leave blank to keep {provider?.hasKey ? 'current key ' + provider.keyHint : 'unset'})</span>}</label>
          <div className="row">
            <input className="input input-mono grow" type={showKey ? 'text' : 'password'} value={apiKey} onChange={(e) => setApiKey(e.target.value)} placeholder={provider?.hasKey ? '•••••••• (unchanged)' : 'sk-…'} autoComplete="off" spellCheck={false} />
            <button type="button" className="btn btn-secondary" onClick={() => setShowKey((v) => !v)}><Icon name="eye" size={15} />{showKey ? 'Hide' : 'Show'}</button>
          </div>
          <span className="field-hint">Encrypted at rest with AES-256-GCM using the local master key. Keys are never returned by the API, written to logs or embedded in reports.</span>
        </div>
        {mode === 'add' && (
          <div className="field span-2"><label>Seed model IDs (optional, one per line)</label><textarea className="input input-mono" rows={3} value={modelsText} onChange={(e) => setModelsText(e.target.value)} placeholder="Leave blank for TokenRouter defaults; or enter model IDs if /models is unavailable" /><span className="field-hint">After saving, use “Test &amp; refresh models” to validate the key and fetch the live catalogue.</span></div>
        )}
        <label className="checkbox span-2"><input type="checkbox" checked={isDefault} onChange={(e) => setIsDefault(e.target.checked)} /><span>Use as default provider for agents that do not specify one</span></label>
      </div>
    </Modal>
  );
}

export function ProvidersPage() {
  const toast = useToast();
  const { subscribe } = useLiveState();
  const [providers, setProviders] = useState<ProviderPublic[] | null>(null);
  const [health, setHealth] = useState<ProviderHealthSummary | null>(null);
  const [error, setError] = useState('');
  const [modal, setModal] = useState<null | { mode: 'add' | 'edit'; provider?: ProviderPublic }>(null);
  const [deleteTarget, setDeleteTarget] = useState<ProviderPublic | null>(null);
  const [deleting, setDeleting] = useState(false);
  const [busyId, setBusyId] = useState('');
  const [probes, setProbes] = useState<Record<string, ProbeResult>>({});

  const load = () => Promise.all([get<ProviderPublic[]>('/api/providers'), get<ProviderHealthSummary>('/api/providers/health')])
    .then(([p, h]) => { setProviders(p); setHealth(h); setError(''); })
    .catch((e) => setError(errorMessage(e)));
  useEffect(() => {
    load();
    const off = subscribe((ev) => { if (ev.type === 'provider.updated' || ev.type === 'provider.health' || ev.type === 'provider.fallback') load(); });
    return off;
  }, [subscribe]);

  const resetCircuit = async (p: ProviderPublic) => {
    setBusyId(p.id);
    try {
      const h = await post<ProviderRuntimeHealth>(`/api/providers/${p.id}/reset-circuit`, {});
      toast.push(`${p.name} circuit reset (${h.state})`, 'success');
      await load();
    } catch (e) { toast.push(errorMessage(e), 'error'); } finally { setBusyId(''); }
  };
  const testProvider = async (p: ProviderPublic) => {
    setBusyId(p.id);
    try {
      const r = await post<ProviderTestResult>(`/api/providers/${p.id}/test`, {});
      toast.push(r.ok ? `${p.name}: ${r.message}` : `${p.name}: ${r.message}`, r.ok ? 'success' : 'error');
      await load();
    } catch (e) { toast.push(errorMessage(e), 'error'); } finally { setBusyId(''); }
  };
  const probeProvider = async (p: ProviderPublic) => {
    setBusyId(p.id);
    try {
      const r = await post<ProbeResult>(`/api/providers/${encodeURIComponent(p.id)}/probe`, { model: p.defaultModel || undefined });
      setProbes((prev) => ({ ...prev, [p.id]: r }));
      toast.push(r.ok ? `${p.name}: ${r.message ?? 'model probe ready'}` : `${p.name}: ${r.message ?? 'model probe failed'}`, r.ok ? 'success' : 'error');
    } catch (e) { toast.push(errorMessage(e), 'error'); } finally { setBusyId(''); }
  };
  const setDefault = async (p: ProviderPublic) => {
    setBusyId(p.id);
    try { await post(`/api/providers/${p.id}/default`, {}); toast.push(`${p.name} is now the default provider`, 'success'); await load(); } catch (e) { toast.push(errorMessage(e), 'error'); } finally { setBusyId(''); }
  };
  const remove = async () => {
    if (!deleteTarget) return;
    setDeleting(true);
    try { await del(`/api/providers/${deleteTarget.id}`); toast.push('Provider deleted', 'success'); setDeleteTarget(null); await load(); } catch (e) { toast.push(errorMessage(e), 'error'); setDeleteTarget(null); } finally { setDeleting(false); }
  };

  const tr = providers?.find((p) => p.kind === 'tokenrouter');
  const configured = providers?.filter((p) => p.hasKey).length ?? 0;

  return (
    <div className="page">
      <div className="page-header">
        <div>
          <h1 className="page-title"><Icon name="providers" size={23} /> AI Providers</h1>
          <p className="page-sub">TokenRouter is first-class; add any OpenAI-compatible, Anthropic, Gemini or OpenRouter endpoint. Assign different providers and models to assessment, verifier and retest agents.</p>
        </div>
        <div className="header-actions"><button className="btn btn-primary" onClick={() => setModal({ mode: 'add' })}><Icon name="plus" size={15} />Add provider</button></div>
      </div>
      {error && <ErrorBanner message={error} onRetry={load} />}
      {tr && !tr.hasKey && (
        <div className="mb-16">
          <InfoBanner kind="warn">
            <b>Connect TokenRouter in three steps:</b> create an API key at <a href="https://www.tokenrouter.com" target="_blank" rel="noreferrer">tokenrouter.com</a> → edit the TokenRouter provider below and paste the key (or run <span className="mono">drift providers set-key {tr.id}</span>) → click <b>Test &amp; refresh models</b>. Base URL is preconfigured to <span className="mono">https://api.tokenrouter.com/v1</span>.
          </InfoBanner>
        </div>
      )}
      {!providers ? <LoadingBlock label="Loading providers…" /> : providers.length === 0 ? (
        <div className="card"><EmptyState icon="providers" title="No providers configured" description="Add TokenRouter or another compatible provider to give agents a model." action={<button className="btn btn-primary" onClick={() => setModal({ mode: 'add' })}><Icon name="plus" size={14} />Add provider</button>} /></div>
      ) : (
        <div className="provider-grid">
          {providers.map((p) => (
            <div className={`provider-card ${p.kind === 'tokenrouter' ? 'featured' : ''}`} key={p.id}>
              <div className="provider-head">
                <div>
                  <h3>{p.name} {p.isDefault && <span className="badge badge-medium">Default</span>} {p.kind === 'tokenrouter' && <span className="badge badge-running">TokenRouter</span>}</h3>
                  <div className="small muted mt-4"><span className="mono">{p.id}</span> · {p.kind} · <span className="mono">{p.apiType}</span></div>
                </div>
                <span className={`badge ${p.hasKey ? 'badge-confirmed' : 'badge-pending'}`}><Icon name="key" size={11} />{p.hasKey ? `Key ${p.keyHint}` : 'No API key'}</span>
              </div>
              <div className="code-block">{p.baseUrl}</div>
              <div className="small">
                {p.lastTestedAt ? (
                  <span style={{ color: p.lastTestOk ? 'var(--green)' : 'var(--red)' }}>{p.lastTestOk ? '✔' : '✘'} {p.lastTestMessage || (p.lastTestOk ? 'Connected' : 'Connection failed')} <span className="muted">· {timeAgo(p.lastTestedAt)}</span></span>
                ) : <span className="muted">Connection not tested yet.</span>}
              </div>
              {health?.providers.find((h) => h.providerId === p.id) && (() => {
                const h = health.providers.find((x) => x.providerId === p.id)!;
                return (
                  <div className="small">
                    <span className="muted">Runtime circuit: </span>
                    <span style={{ color: h.state === 'closed' ? 'var(--green)' : h.state === 'open' ? 'var(--red)' : 'var(--yellow, orange)' }}>{h.state}</span>
                    <span className="muted"> · {h.consecutiveFailures}/{h.failureThreshold} consecutive failures · {h.totalSuccesses} success(es) · {h.fallbackCount} fallback(s){h.lastError ? ` · last error: ${truncate(h.lastError, 90)}` : ''}</span>
                    {h.state !== 'closed' && <button className="btn btn-ghost btn-sm" style={{ marginLeft: 8 }} onClick={() => resetCircuit(p)} disabled={busyId === p.id}>Reset circuit</button>}
                  </div>
                );
              })()}
              <div>
                <div className="small muted mb-8">Models <span className="mono">({p.models.length})</span>{p.defaultModel && <> · default <span className="mono" style={{ color: 'var(--accent-strong)' }}>{p.defaultModel}</span></>}</div>
                {p.models.length === 0 ? <div className="small muted">No models cached. Test the connection to refresh the catalogue, or edit the provider to add models.</div> : (
                  <div className="model-chips">
                    {p.models.slice(0, 14).map((m) => <span key={m.id} className={`model-chip ${m.id === p.defaultModel ? 'default' : ''}`} title={m.free ? 'Free model (zero cost)' : m.pricing ? `$${m.pricing.input}/M in · $${m.pricing.output}/M out` : 'Pricing not reported'}>{m.id}{(m.free || m.pricing?.input === 0 && m.pricing?.output === 0) ? ' · free' : ''}</span>)}
                    {p.models.length > 14 && <span className="model-chip">+{p.models.length - 14} more</span>}
                  </div>
                )}
              </div>
              {p.models.some((m) => m.source === 'seed') && <div className="tiny muted">Some models are seed examples — run Test &amp; refresh models with a valid key to load your live TokenRouter catalogue.</div>}
              {probes[p.id] && (
                <div className="card card-pad" style={{ padding: '10px 12px', background: 'var(--bg-inset, rgba(255,255,255,.02))' }}>
                  <div className="row wrap" style={{ gap: 6, marginBottom: 6 }}>
                    <span className={`badge badge-${probes[p.id].ok ? 'confirmed' : 'high'}`}>{probes[p.id].ok ? 'Model probe ready' : 'Model probe failed'}</span>
                    {probes[p.id].model && <span className="tiny mono muted">{probes[p.id].model}</span>}
                    {probes[p.id].latencyMs !== undefined && <span className="tiny muted">{probes[p.id].latencyMs}ms</span>}
                  </div>
                  {probes[p.id].capabilities && (
                    <div className="row wrap" style={{ gap: 5, marginBottom: 6 }}>
                      {Object.entries(probes[p.id].capabilities!).map(([k, v]) => <span key={k} className={`badge badge-${v === true ? 'confirmed' : v === false ? 'neutral' : 'outline'}`}>{k}: {v === null ? 'n/a' : String(v)}</span>)}
                    </div>
                  )}
                  {(probes[p.id].steps ?? []).map((st) => <div key={st.name} className="tiny muted"><span style={{ color: st.ok ? 'var(--green)' : 'var(--red)' }}>{st.ok ? '✔' : '✘'}</span> {st.name}{st.latencyMs !== undefined ? ` · ${st.latencyMs}ms` : ''}{st.attempts && st.attempts > 1 ? ` · ${st.attempts} attempts` : ''}{st.error ? ` · ${truncate(st.error, 120)}` : ''}</div>)}
                </div>
              )}
              <div className="provider-actions">
                <button className="btn btn-secondary btn-sm" onClick={() => testProvider(p)} disabled={busyId === p.id || !p.hasKey} title={!p.hasKey ? 'Set an API key first' : 'Test connectivity and refresh models'}>{busyId === p.id ? <span className="spinner" /> : <Icon name="refresh" size={14} />}Test &amp; refresh models</button>
                <button className="btn btn-secondary btn-sm" onClick={() => probeProvider(p)} disabled={busyId === p.id || !p.hasKey} title={!p.hasKey ? 'Set an API key first' : 'Live probe: streaming, tool calling, structured JSON, reasoning parameter and usage'}>{busyId === p.id ? <span className="spinner" /> : <Icon name="zap" size={14} />}Probe model</button>
                <button className="btn btn-secondary btn-sm" onClick={() => setModal({ mode: 'edit', provider: p })}><Icon name="edit" size={14} />Edit {p.hasKey ? '/ key' : '& key'}</button>
                {!p.isDefault && <button className="btn btn-ghost btn-sm" onClick={() => setDefault(p)} disabled={busyId === p.id}><Icon name="check" size={14} />Set default</button>}
                <button className="btn btn-ghost btn-icon btn-sm" onClick={() => setDeleteTarget(p)} title="Delete provider"><Icon name="trash" size={14} /></button>
              </div>
            </div>
          ))}
        </div>
      )}
      <div className="small muted mt-16">{configured} of {providers?.length ?? 0} provider(s) have stored keys. Provider credentials are encrypted at rest and are never exposed to agents, logs, the dashboard API or generated reports. Pi receives a per-task environment variable only for the duration of an agent process.</div>
      {modal && <ProviderModal mode={modal.mode} provider={modal.provider} onClose={() => setModal(null)} onSaved={() => { setModal(null); load(); }} />}
      <ConfirmDialog open={Boolean(deleteTarget)} title="Delete provider?" danger confirmLabel="Delete provider" busy={deleting} message={<>Delete <b>{deleteTarget?.name}</b> ({deleteTarget?.id}) and its stored API key? This fails if the provider is used by an active task. Generated reports and historical task records keep the provider name only.</>} onCancel={() => setDeleteTarget(null)} onConfirm={remove} />
    </div>
  );
}
