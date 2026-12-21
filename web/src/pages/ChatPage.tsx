import { useCallback, useEffect, useRef, useState } from 'react';
import { errorMessage, get, post, del } from '../api';
import { Link, navigate, useRoute } from '../router';
import { Icon } from '../components/Icon';
import { EmptyState, ErrorBanner, InfoBanner, LoadingBlock, StatusBadge } from '../components/ui';
import { useLiveState, useToast } from '../live';
import { fmtDate, timeAgo, truncate } from '../format';

interface ChatDetail {
  conversation: any;
  messages: Array<{ id: string; role: string; content: string; data?: any; createdAt: string; taskId?: string | null }>;
  context: any;
}

const SUGGESTIONS = [
  'Status',
  'Focus more on API authorization and tenant isolation',
  'Check whether my verified findings can be chained',
  'Pause',
  'Continue where you stopped',
];

export function ChatPage() {
  const route = useRoute();
  const toast = useToast();
  const { subscribe } = useLiveState();
  const routeId = route.parts[1] ? decodeURIComponent(route.parts[1]) : '';
  const [conversations, setConversations] = useState<any[] | null>(null);
  const [detail, setDetail] = useState<ChatDetail | null>(null);
  const [input, setInput] = useState('');
  const [error, setError] = useState('');
  const [sending, setSending] = useState(false);
  const [creating, setCreating] = useState(false);
  const [title, setTitle] = useState('');
  const endRef = useRef<HTMLDivElement | null>(null);

  const loadList = useCallback(() => {
    get<any[]>('/api/conversations?limit=100').then(setConversations).catch((e) => setError(errorMessage(e)));
  }, []);
  const loadDetail = useCallback((id: string) => {
    if (!id) { setDetail(null); return; }
    get<ChatDetail>(`/api/conversations/${encodeURIComponent(id)}`).then((d) => { setDetail(d); setError(''); }).catch((e) => { setError(errorMessage(e)); setDetail(null); });
  }, []);

  useEffect(() => { loadList(); }, [loadList]);
  useEffect(() => { loadDetail(routeId); }, [routeId, loadDetail]);
  useEffect(() => {
    let timer: number | undefined;
    const off = subscribe((ev) => {
      if (!['conversation.updated', 'conversation.message', 'task.updated', 'task.event', 'finding.promoted', 'chain.updated'].includes(ev.type)) return;
      window.clearTimeout(timer);
      timer = window.setTimeout(() => { loadList(); if (routeId) loadDetail(routeId); }, 500);
    });
    return () => { off(); window.clearTimeout(timer); };
  }, [subscribe, loadList, loadDetail, routeId]);
  useEffect(() => {
    if (!routeId && conversations?.length) {
      // Do not auto-navigate; show conversation list plus a start panel.
      setDetail(null);
    }
  }, [routeId, conversations]);
  useEffect(() => { endRef.current?.scrollIntoView({ block: 'nearest' }); }, [detail?.messages?.length]);

  const createConversation = async () => {
    setCreating(true);
    try {
      const conv = await post<any>('/api/conversations', { title: title.trim() || undefined });
      setTitle('');
      toast.push('Conversation created', 'success');
      await loadList();
      navigate(`/chat/${conv.id}`);
    } catch (e) { setError(errorMessage(e)); } finally { setCreating(false); }
  };

  const sendMessage = async (text: string) => {
    const content = text.trim();
    if (!content || sending) return;
    setSending(true); setError('');
    try {
      let convId = routeId;
      let titleForNew = '';
      if (!convId) {
        titleForNew = content.slice(0, 80);
        const conv = await post<any>('/api/conversations', { title: titleForNew });
        convId = conv.id;
        navigate(`/chat/${convId}`);
      }
      const res = await post<any>(`/api/conversations/${encodeURIComponent(convId)}/messages`, { content });
      setInput('');
      if (res?.conversation) {
        setDetail({ conversation: res.conversation, messages: res.messages ?? [res.userMessage, res.assistantMessage].filter(Boolean), context: res.context ?? {} });
      } else {
        loadDetail(convId);
      }
      loadList();
      if (res?.status === 'task_start_failed' && res?.startError) toast.push(`Task created but start failed: ${res.startError}`, 'error');
      else if (res?.status === 'awaiting_authorization') toast.push('Authorization / scope required before active testing', 'info');
      else if (res?.taskId) toast.push(`Engagement linked: ${res.taskId}`, 'success');
    } catch (e) { setError(errorMessage(e)); } finally { setSending(false); }
  };

  const deleteConversation = async (id: string, e: React.MouseEvent) => {
    e.preventDefault(); e.stopPropagation();
    try {
      await del(`/api/conversations/${encodeURIComponent(id)}`);
      toast.push('Conversation deleted', 'success');
      if (routeId === id) navigate('/chat');
      await loadList();
    } catch (err) { setError(errorMessage(err)); }
  };

  const submit = (e: React.FormEvent) => { e.preventDefault(); void sendMessage(input); };

  const ctx = detail?.context;
  const task = ctx?.task;
  const policy = ctx?.policy;
  const convo = detail?.conversation;

  return (
    <div className="page">
      <div className="page-header">
        <div>
          <h1 className="page-title"><Icon name="chat" size={23} /> Chat workspace</h1>
          <p className="page-sub">Chat-to-Hunt: describe what to assess in natural language. DRIFT discovers official policy/security.txt passively when possible, asks for scope and authorization when it cannot verify them, then creates and steers an autonomous engagement. Conversation memory, linked task state and verified findings stay in context.</p>
        </div>
        <div className="header-actions">
          <Link to="/policies" className="btn btn-secondary"><Icon name="policy" size={15} />Policies</Link>
          <Link to="/candidates" className="btn btn-secondary"><Icon name="shield" size={15} />Candidates</Link>
        </div>
      </div>
      {error && <ErrorBanner message={error} onRetry={() => { loadList(); if (routeId) loadDetail(routeId); }} />}

      <div className="chat-layout">
        <aside className="card chat-sidebar">
          <div className="card-pad" style={{ borderBottom: '1px solid var(--line)' }}>
            <div className="section-title" style={{ marginBottom: 8 }}><Icon name="chat" size={14} /> Conversations</div>
            <div className="row" style={{ gap: 6 }}>
              <input className="input input-sm grow" placeholder="New conversation title…" value={title} onChange={(e) => setTitle(e.target.value)} onKeyDown={(e) => { if (e.key === 'Enter') void createConversation(); }} />
              <button className="btn btn-primary btn-sm" onClick={createConversation} disabled={creating} title="New conversation" aria-label="New conversation"><Icon name="plus" size={14} /></button>
            </div>
          </div>
          <div className="chat-conv-list">
            {!conversations ? <LoadingBlock label="Loading conversations…" /> : conversations.length === 0 ? (
              <div className="small muted" style={{ padding: 14 }}>No conversations yet. Create one, then describe your target and authorization.</div>
            ) : conversations.map((c) => (
              <Link key={c.id} to={`/chat/${c.id}`} className={`chat-conv-item ${routeId === c.id ? 'active' : ''}`}>
                <div className="between" style={{ gap: 6 }}>
                  <b className="small">{truncate(c.title, 34)}</b>
                  <button className="btn btn-ghost btn-icon btn-sm" title="Delete conversation" onClick={(e) => deleteConversation(c.id, e)}><Icon name="trash" size={12} /></button>
                </div>
                <div className="row wrap tiny muted" style={{ gap: 6, marginTop: 5 }}>
                  <span className={`badge badge-${String(c.status || '').replace(/_/g, '-')}`}>{c.status}</span>
                  <span>{timeAgo(c.lastMessageAt || c.updatedAt)}</span>
                </div>
                {c.taskId && <div className="tiny mono faint" style={{ marginTop: 4 }}>{c.taskId}</div>}
              </Link>
            ))}
          </div>
        </aside>

        <section className="card chat-main">
          {!detail && !routeId ? (
            <div className="chat-empty">
              <EmptyState icon="chat" title="Start a policy-aware hunt" description={<>Tell DRIFT what you want to assess, for example: <span className="mono">Start hunting on https://app.example.com</span>. If official authorization/scope cannot be established from a verified policy, DRIFT asks you for manual scope/authorization and will not begin active testing without it. You can also use <span className="mono">drift chat new</span> from the CLI.</>} />
              <div className="chat-suggestions">
                {['Start hunting on https://app.example.com', 'Status of my engagement', 'Check whether my findings can be chained'].map((s) => <button key={s} className="chip" onClick={() => { setInput(s); }}>{s}</button>)}
              </div>
              <form className="chat-composer" onSubmit={submit}>
                <textarea className="input grow" rows={2} placeholder="Describe the target, scope and authorization (e.g. Start hunting on https://… with scope: …)" value={input} onChange={(e) => setInput(e.target.value)} onKeyDown={(e) => { if (e.key === 'Enter' && !e.shiftKey) { e.preventDefault(); void sendMessage(input); } }} />
                <button className="btn btn-primary" type="submit" disabled={sending || !input.trim()}>{sending ? <span className="spinner" /> : <Icon name="arrowRight" size={15} />}Send</button>
              </form>
            </div>
          ) : !detail ? <LoadingBlock label="Loading conversation…" /> : (
            <>
              <div className="chat-header">
                <div>
                  <b>{convo?.title}</b>
                  <div className="tiny mono muted">{convo?.id}{ctx?.target ? ` · target ${ctx.target}` : ''}</div>
                </div>
                <div className="row wrap" style={{ gap: 6 }}>
                  {task && <StatusBadge status={task.status} />}
                  {policy && <span className={`badge badge-${policy.status === 'verified' ? 'confirmed' : policy.status === 'partial' ? 'medium' : 'high'}`}>policy: {policy.status}</span>}
                  {task && <Link to={`/tasks/${task.id}`} className="btn btn-secondary btn-sm"><Icon name="tasks" size={13} />Open task</Link>}
                </div>
              </div>

              {(task || policy) && (
                <div className="chat-context">
                  {task && (
                    <div className="chat-context-card">
                      <div className="tiny muted mono">LINKED ENGAGEMENT</div>
                      <div className="small"><b>{task.id}</b> · {task.status} · {task.phase} · {task.progress}%</div>
                      <div className="progress" style={{ marginTop: 6 }}><div className="progress-fill" style={{ width: `${task.progress || 0}%` }} /></div>
                      {task.progressNote && <div className="tiny muted" style={{ marginTop: 4 }}>{task.progressNote}</div>}
                      <div className="row wrap tiny" style={{ gap: 8, marginTop: 6 }}>
                        <span><b>{task.findingCount ?? 0}</b> promoted finding(s)</span>
                        <span><b>{task.candidateCount ?? 0}</b> internal candidate(s)</span>
                        <span>autonomy: <b>{task.autonomy}</b></span>
                      </div>
                    </div>
                  )}
                  {policy && (
                    <div className="chat-context-card">
                      <div className="tiny muted mono">POLICY / SCOPE</div>
                      <div className="small"><b>{policy.status}</b> · {policy.sourceType}{policy.version ? ` · v${policy.version}` : ''}</div>
                      {policy.sourceUrl && <div className="tiny break"><a href={policy.sourceUrl} target="_blank" rel="noreferrer">{truncate(policy.sourceUrl, 46)}</a></div>}
                      <div className="tiny muted" style={{ marginTop: 4 }}>Included: {truncate((policy.rules?.includedAssets ?? []).join(', ') || '—', 52)}</div>
                      <div className="tiny muted">Excluded: {truncate((policy.rules?.excludedAssets ?? []).join(', ') || '—', 52)}</div>
                      <Link to="/policies" className="tiny">Inspect structured policy →</Link>
                    </div>
                  )}
                </div>
              )}

              <div className="chat-messages">
                {(detail.messages ?? []).map((m) => (
                  <div key={m.id} className={`chat-msg ${m.role === 'user' ? 'user' : 'assistant'}`}>
                    <div className="chat-msg-meta"><span>{m.role === 'user' ? 'You' : 'DRIFT'}</span><span>{fmtDate(m.createdAt, true)}</span>{m.taskId && <span className="mono">{m.taskId}</span>}</div>
                    <div className="chat-bubble">{m.content}</div>
                    {m.data?.status === 'awaiting_authorization' && <div className="tiny muted" style={{ marginTop: 4 }}>Reply with explicit scope and authorization, for example: <span className="mono">Target {ctx?.target || 'https://app.example.com'}. Scope includes {ctx?.target || 'https://app.example.com'}. This is my authorized lab; out of scope: none. Allow state changes: no.</span></div>}
                  </div>
                ))}
                <div ref={endRef} />
              </div>

              {task && (
                <div className="chat-controls">
                  {['Status', 'Pause', 'Continue where you stopped', 'Stop this assessment', 'Cancel this assessment'].map((cmd) => (
                    <button key={cmd} className="btn btn-ghost btn-sm" onClick={() => sendMessage(cmd)} disabled={sending}>{cmd}</button>
                  ))}
                </div>
              )}
              <div className="chat-suggestions">
                {SUGGESTIONS.map((s) => <button key={s} className="chip" onClick={() => setInput(s)}>{s}</button>)}
              </div>
              <form className="chat-composer" onSubmit={submit}>
                <textarea className="input grow" rows={2} placeholder={task ? 'Ask for status, steer focus, check chains, request retest, pause/resume/stop…' : 'Describe the target, scope and authorization (e.g. Start hunting on https://… with scope: …)'} value={input} onChange={(e) => setInput(e.target.value)} onKeyDown={(e) => { if (e.key === 'Enter' && !e.shiftKey) { e.preventDefault(); void sendMessage(input); } }} />
                <button className="btn btn-primary" type="submit" disabled={sending || !input.trim()}>{sending ? <span className="spinner" /> : <Icon name="arrowRight" size={15} />}Send</button>
              </form>
              <div className="tiny muted" style={{ padding: '0 14px 12px' }}>DRIFT never infers authorization from DNS or public accessibility. State-changing actions remain governed by approval policy; chain/impact claims require fresh independent evidence.</div>
            </>
          )}
        </section>
      </div>
      <div className="mt-16"><InfoBanner kind="info">Chat messages are persisted per conversation (isolated memory). Active testing requires a verified policy covering the target or explicit operator-provided scope/authorization. CLI parity: <span className="mono">drift chat list|new|send|show</span>.</InfoBanner></div>
    </div>
  );
}
