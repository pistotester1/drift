import { useEffect, useRef, useState } from 'react';
import { del, errorMessage, get, patch, post } from '../api';
import type { WebhookPublic } from '../../../src/shared/types';
import { Icon } from '../components/Icon';
import { ConfirmDialog, EmptyState, ErrorBanner, InfoBanner, LoadingBlock, Modal, Toggle } from '../components/ui';
import { useLiveState, useToast } from '../live';
import { fmtDate, timeAgo, titleCase, truncate } from '../format';

const EVENT_COPY: Record<string, string> = {
  'task.completed': 'Assessment completed',
  'task.failed': 'Assessment failed',
  'approval.requested': 'Operator approval requested',
  'finding.verified': 'Finding verdict recorded (any verdict)',
  'retest.completed': 'Retest completed with verdict',
  'webhook.test': 'Manual test event',
};

interface WebhookForm {
  id?: string;
  name: string;
  url: string;
  events: string[];
  secret: string;
  hasSecret: boolean;
  clearSecret: boolean;
  enabled: boolean;
}

export function IntegrationsPage() {
  const toast = useToast();
  const { subscribe } = useLiveState();
  const [hooks, setHooks] = useState<WebhookPublic[] | null>(null);
  const [events, setEvents] = useState<string[]>(Object.keys(EVENT_COPY));
  const [error, setError] = useState('');
  const [modal, setModal] = useState<WebhookForm | null>(null);
  const [formError, setFormError] = useState('');
  const [saving, setSaving] = useState(false);
  const [busyId, setBusyId] = useState('');
  const [deleteTarget, setDeleteTarget] = useState<WebhookPublic | null>(null);
  const [deleting, setDeleting] = useState(false);
  const timer = useRef<number | undefined>(undefined);

  const load = () => {
    get<WebhookPublic[]>('/api/webhooks').then((list) => { setHooks(list); setError(''); }).catch((e) => setError(errorMessage(e)));
  };
  useEffect(() => {
    load();
    get<{ webhookEvents?: string[] }>('/api/catalog').then((c) => { if (c.webhookEvents?.length) setEvents(c.webhookEvents); }).catch(() => undefined);
    const off = subscribe((ev) => {
      if (ev.type === 'integration.updated' || ev.type === 'task.completed' || ev.type === 'finding.verified' || ev.type === 'retest.updated' || ev.type === 'approval.created') {
        window.clearTimeout(timer.current);
        timer.current = window.setTimeout(load, 600);
      }
    });
    return () => { off(); window.clearTimeout(timer.current); };
  }, [subscribe]);

  const openCreate = () => {
    setFormError('');
    setModal({ name: '', url: '', events: [], secret: '', hasSecret: false, clearSecret: false, enabled: true });
  };
  const openEdit = (w: WebhookPublic) => {
    setFormError('');
    setModal({ id: w.id, name: w.name, url: w.url, events: [...w.events], secret: '', hasSecret: w.hasSecret, clearSecret: false, enabled: w.enabled });
  };

  const toggleEvent = (ev: string) => {
    setModal((prev) => prev ? { ...prev, events: prev.events.includes(ev) ? prev.events.filter((x) => x !== ev) : [...prev.events, ev] } : prev);
  };

  const save = async () => {
    if (!modal) return;
    setFormError('');
    if (modal.name.trim().length < 2) { setFormError('Webhook name is required.'); return; }
    try {
      const parsed = new URL(modal.url.trim());
      if (!['http:', 'https:'].includes(parsed.protocol)) throw new Error('not http');
    } catch { setFormError('Enter a valid http(s) webhook URL (no embedded credentials).'); return; }
    if (!modal.events.length && modal.id) {
      // empty event list means all events; explicitly allowed
    }
    setSaving(true);
    try {
      if (modal.id) {
        const body: Record<string, unknown> = { name: modal.name.trim(), url: modal.url.trim(), events: modal.events, enabled: modal.enabled };
        if (modal.clearSecret) body.clearSecret = true;
        else if (modal.secret.trim()) body.secret = modal.secret.trim();
        await patch<WebhookPublic>(`/api/webhooks/${encodeURIComponent(modal.id)}`, body);
        toast.push('Webhook updated', 'success');
      } else {
        await post<WebhookPublic>('/api/webhooks', { name: modal.name.trim(), url: modal.url.trim(), events: modal.events, enabled: modal.enabled, secret: modal.secret.trim() || undefined });
        toast.push('Webhook added', 'success');
      }
      setModal(null);
      load();
    } catch (e) { setFormError(errorMessage(e)); } finally { setSaving(false); }
  };

  const test = async (w: WebhookPublic) => {
    setBusyId(w.id);
    try {
      const res = await post<{ ok: boolean; status: number | null; message: string }>(`/api/webhooks/${encodeURIComponent(w.id)}/test`, {});
      toast.push(res.ok ? `${w.name}: ${res.message}` : `${w.name}: ${res.message}`, res.ok ? 'success' : 'error');
      load();
    } catch (e) { toast.push(errorMessage(e), 'error'); } finally { setBusyId(''); }
  };
  const toggle = async (w: WebhookPublic, enabled: boolean) => {
    setBusyId(w.id);
    try {
      await patch<WebhookPublic>(`/api/webhooks/${encodeURIComponent(w.id)}`, { enabled });
      toast.push(enabled ? 'Webhook enabled' : 'Webhook disabled', 'success');
      load();
    } catch (e) { toast.push(errorMessage(e), 'error'); } finally { setBusyId(''); }
  };
  const remove = async () => {
    if (!deleteTarget) return;
    setDeleting(true);
    try {
      await del(`/api/webhooks/${encodeURIComponent(deleteTarget.id)}`);
      toast.push('Webhook deleted', 'success');
      setDeleteTarget(null);
      load();
    } catch (e) { toast.push(errorMessage(e), 'error'); } finally { setDeleting(false); }
  };

  return (
    <div className="page">
      <div className="page-header">
        <div>
          <h1 className="page-title"><Icon name="integrations" size={23} /> Integrations</h1>
          <p className="page-sub">Outbound webhook notifications for completed assessments, verified findings, retests and pending approvals. Payloads are JSON compatible with Slack, Discord and generic automation endpoints, optionally signed with HMAC-SHA256.</p>
        </div>
        <div className="header-actions">
          <button className="btn btn-secondary" onClick={load}><Icon name="refresh" size={15} />Refresh</button>
          <button className="btn btn-primary" onClick={openCreate}><Icon name="plus" size={15} />Add webhook</button>
        </div>
      </div>
      {error && <ErrorBanner message={error} onRetry={load} />}

      <div className="integration-layout">
        <div>
          {!hooks ? <LoadingBlock label="Loading webhooks…" /> : hooks.length === 0 ? (
            <div className="card"><EmptyState icon="integrations" title="No webhooks configured" description="Add an endpoint to receive event notifications. You can restrict delivery to specific events or leave the selection empty to receive everything." action={<button className="btn btn-primary btn-sm" onClick={openCreate}><Icon name="plus" size={14} />Add webhook</button>} /></div>
          ) : (
            <div className="stack">
              {hooks.map((w) => {
                const lastOk = w.lastStatus !== null && w.lastStatus >= 200 && w.lastStatus < 300;
                const failed = w.lastTriggeredAt && !lastOk;
                return (
                  <article className="card webhook-card" key={w.id}>
                    <div className="webhook-head">
                      <div style={{ minWidth: 0 }}>
                        <div className="row wrap"><h3>{w.name}</h3><span className={`badge ${w.enabled ? 'badge-confirmed' : 'badge-paused'}`}>{w.enabled ? 'Enabled' : 'Disabled'}</span>{w.hasSecret && <span className="badge badge-neutral"><Icon name="key" size={11} />Signed {w.secretHint}</span>}</div>
                        <div className="mono small break muted mt-4">{w.url}</div>
                      </div>
                      <Toggle checked={w.enabled} onChange={(v) => toggle(w, v)} label={`Enable ${w.name}`} />
                    </div>
                    <div className="webhook-events">
                      {w.events.length === 0 ? <span className="chip">all events</span> : w.events.map((e) => <span className="chip" key={e}>{e}</span>)}
                    </div>
                    <div className="webhook-delivery">
                      <div>
                        <span className="tiny mono muted">LAST DELIVERY</span>
                        {w.lastTriggeredAt ? (
                          <div className={`small ${failed ? 'delivery-fail' : 'delivery-ok'}`}>
                            <b>{w.lastStatus ?? 'ERR'}</b> · {w.lastMessage} <span className="muted">· {timeAgo(w.lastTriggeredAt)}</span>
                          </div>
                        ) : <div className="small muted">Never triggered yet</div>}
                      </div>
                      <div className="tiny mono faint">{w.id} · created {fmtDate(w.createdAt)}</div>
                    </div>
                    <div className="webhook-actions">
                      <button className="btn btn-secondary btn-sm" onClick={() => test(w)} disabled={busyId === w.id}>{busyId === w.id ? <span className="spinner" /> : <Icon name="zap" size={14} />}Send test event</button>
                      <button className="btn btn-secondary btn-sm" onClick={() => openEdit(w)}><Icon name="edit" size={14} />Edit</button>
                      <button className="btn btn-ghost btn-sm" onClick={() => setDeleteTarget(w)}><Icon name="trash" size={14} />Remove</button>
                    </div>
                  </article>
                );
              })}
            </div>
          )}
        </div>
        <aside className="stack">
          <div className="card card-pad">
            <div className="section-title"><Icon name="webhook" size={14} /> Payload contract</div>
            <div className="code-block">{`POST <your-url>\nContent-Type: application/json\nUser-Agent: DRIFT/4.0.0\nX-DRIFT-Event: finding.verified\nX-DRIFT-Delivery: <webhook-id>-<ts>\nX-DRIFT-Signature-256: sha256=<hmac>\n\n{\n  "event": "finding.verified",\n  "timestamp": "2026-…Z",\n  "data": { … }\n}`}</div>
            <div className="small muted mt-12">When a signing secret is set, the signature is <span className="mono">HMAC-SHA256(secret, rawBody)</span>. Delivery has an 8 second timeout and never blocks agent execution.</div>
          </div>
          <div className="card card-pad">
            <div className="section-title"><Icon name="info" size={14} /> Events</div>
            <div className="event-ref-list">
              {events.map((ev) => <div className="event-ref" key={ev}><span className="mono small">{ev}</span><span className="tiny muted">{EVENT_COPY[ev] ?? titleCase(ev)}</span></div>)}
            </div>
            <div className="small muted mt-12">Selecting no events on a webhook subscribes it to every event above.</div>
          </div>
          <div className="card card-pad">
            <div className="section-title"><Icon name="terminal" size={14} /> CLI equivalent</div>
            <div className="code-block">drift integrations list{'\n'}drift integrations add --name alerts \</div>
            <div className="code-block">  --url https://hooks.example.com/x \</div>
            <div className="code-block">  --events task.completed,finding.verified</div>
            <div className="small muted mt-8">The terminal exposes list, add, remove, enable, disable and test.</div>
          </div>
        </aside>
      </div>

      {modal && (
        <Modal title={modal.id ? 'Edit webhook' : 'Add notification webhook'} onClose={() => !saving && setModal(null)} footer={<><button className="btn btn-ghost" onClick={() => setModal(null)} disabled={saving}>Cancel</button><button className="btn btn-primary" onClick={save} disabled={saving}>{saving ? <span className="spinner" /> : <Icon name="check" size={15} />}{modal.id ? 'Save changes' : 'Add webhook'}</button></>}>
          {formError && <div className="mb-12"><InfoBanner kind="error">{formError}</InfoBanner></div>}
          <div className="form-grid">
            <div className="field"><label>Name <span className="req">*</span></label><input className="input" value={modal.name} onChange={(e) => setModal({ ...modal, name: e.target.value })} placeholder="e.g. SOC alerts channel" autoFocus /></div>
            <div className="field"><label>URL <span className="req">*</span></label><input className="input input-mono" value={modal.url} onChange={(e) => setModal({ ...modal, url: e.target.value })} placeholder="https://hooks.example.com/services/…" /></div>
            <div className="field span-2">
              <label>Events <span className="muted">(leave empty for all events)</span></label>
              <div className="event-check-grid">
                {events.map((ev) => (
                  <label className="checkbox" key={ev}>
                    <input type="checkbox" checked={modal.events.includes(ev)} onChange={() => toggleEvent(ev)} />
                    <span><b className="mono small">{ev}</b><span className="tiny muted" style={{ display: 'block' }}>{EVENT_COPY[ev] ?? titleCase(ev)}</span></span>
                  </label>
                ))}
              </div>
            </div>
            <div className="field span-2">
              <label>Signing secret {modal.hasSecret && <span className="muted">(stored {modal.hasSecret ? '— leave blank to keep' : ''})</span>}</label>
              <input className="input input-mono" type="password" value={modal.secret} onChange={(e) => setModal({ ...modal, secret: e.target.value, clearSecret: false })} placeholder={modal.hasSecret ? '•••••••• (unchanged)' : 'Optional HMAC-SHA256 secret'} autoComplete="off" />
              <span className="field-hint">Secrets are encrypted at rest with AES-256-GCM and never returned by the API.</span>
            </div>
            {modal.hasSecret && <label className="checkbox span-2"><input type="checkbox" checked={modal.clearSecret} onChange={(e) => setModal({ ...modal, clearSecret: e.target.checked, secret: e.target.checked ? '' : modal.secret })} /><span>Remove the stored signing secret</span></label>}
            <label className="checkbox span-2"><input type="checkbox" checked={modal.enabled} onChange={(e) => setModal({ ...modal, enabled: e.target.checked })} /><span>Enabled — deliver matching events automatically</span></label>
          </div>
        </Modal>
      )}
      <ConfirmDialog open={Boolean(deleteTarget)} title="Remove webhook?" danger confirmLabel="Remove webhook" busy={deleting} message={<>Remove <b>{deleteTarget?.name}</b> ({truncate(deleteTarget?.url ?? '', 60)})? Future events will no longer be delivered to this endpoint.</>} onCancel={() => setDeleteTarget(null)} onConfirm={remove} />
    </div>
  );
}
