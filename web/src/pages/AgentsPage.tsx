import { useEffect, useState } from 'react';
import { errorMessage, get } from '../api';
import type { AppSettings, ProviderPublic } from '../../../src/shared/types';
import { Link } from '../router';
import { Icon } from '../components/Icon';
import { ErrorBanner, InfoBanner, LoadingBlock } from '../components/ui';

interface Specialist { id: string; title: string; description: string; focus: string; skills: string[]; defaultMaxTurns: number }
interface Catalog { tools: Array<{ name: string; roles: string[] }>; skills: Array<{ name: string; title: string; roles: string[] }>; specialists: Specialist[]; roles: string[]; promptRoles?: Array<{ id: string; title: string; baseRole: string; version: string }> }

const ROLE_COPY: Record<'assessment' | 'verifier' | 'retest', { title: string; subtitle: string; icon: string; bullets: string[] }> = {
  assessment: {
    title: 'Assessment Lead',
    subtitle: 'Pi RPC session · plans, delegates, tests, records candidates',
    icon: 'radar',
    bullets: ['Maintains the engagement plan and project memory', 'Delegates focused workstreams to specialist Pi sessions', 'Captures evidence-backed candidate findings and calls finish'],
  },
  verifier: {
    title: 'Independent Verifier',
    subtitle: 'Fresh Pi session per finding · adversarial reproduction',
    icon: 'shield',
    bullets: ['Receives only scope, memory without candidate claims and the finding record', 'Must capture fresh verifier-owned evidence to confirm', 'Verdicts: confirmed, potential, inconclusive, falsified'],
  },
  retest: {
    title: 'Retest Agent',
    subtitle: 'Fresh Pi session per retest attempt · regression check',
    icon: 'retest',
    bullets: ['Reuses only original scope and reproduction context', 'Compares fresh response against original evidence', 'Verdicts: still_present, fixed, partial, inconclusive'],
  },
};

export function AgentsPage() {
  const [catalog, setCatalog] = useState<Catalog | null>(null);
  const [settings, setSettings] = useState<AppSettings | null>(null);
  const [providers, setProviders] = useState<ProviderPublic[]>([]);
  const [error, setError] = useState('');

  const load = () => {
    Promise.all([get<Catalog>('/api/catalog'), get<AppSettings>('/api/settings'), get<ProviderPublic[]>('/api/providers')])
      .then(([c, s, p]) => { setCatalog(c); setSettings(s); setProviders(p); setError(''); })
      .catch((e) => setError(errorMessage(e)));
  };
  useEffect(() => { load(); }, []);

  if (error && !catalog) return <div className="page"><ErrorBanner message={error} onRetry={load} /></div>;
  if (!catalog || !settings) return <div className="page"><LoadingBlock label="Loading agent fleet…" /></div>;

  const providerName = (id: string) => providers.find((p) => p.id === id)?.name ?? (id || 'Default provider');
  const modelFor = (role: 'assessment' | 'verifier' | 'retest') => {
    const cfg = settings.agentRoles[role];
    return { provider: cfg.providerId ? providerName(cfg.providerId) : role === 'retest' ? 'Inherited default' : 'Default provider', model: cfg.model || 'Provider default', thinking: cfg.thinking || 'medium', configured: Boolean(cfg.providerId) };
  };

  return (
    <div className="page">
      <div className="page-header">
        <div>
          <h1 className="page-title"><Icon name="agents" size={23} /> Agents</h1>
          <p className="page-sub">DRIFT is built on Pi as its agent harness. A lead assessment agent can delegate to 14 specialized roles (including planner, validator, browser, chain analyst, impact escalation and reporter), then independent verifier and retest sessions challenge every claim with fresh context and fresh evidence. 17 versioned role prompts are composed dynamically with engagement context and playbooks.</p>
        </div>
        <div className="header-actions">
          <button className="btn btn-secondary" onClick={load}><Icon name="refresh" size={15} />Refresh</button>
          <Link to="/settings" className="btn btn-primary"><Icon name="settings" size={15} />Configure models</Link>
        </div>
      </div>
      {error && <ErrorBanner message={error} onRetry={load} />}

      <div className="agent-flow card card-pad mb-16" aria-label="Agent workflow">
        <div className="agent-flow-step"><span className="step-no">01</span><div><b>Lead assessment</b><small>Plans · recon · testing · candidate findings</small></div></div>
        <span className="flow-connector" />
        <div className="agent-flow-step accent"><span className="step-no">02</span><div><b>Specialist sessions</b><small>On-demand parallel workstreams via <span className="mono">drift_delegate</span></small></div></div>
        <span className="flow-connector" />
        <div className="agent-flow-step"><span className="step-no">03</span><div><b>Independent verifier</b><small>Fresh context · fresh evidence requirement</small></div></div>
        <span className="flow-connector" />
        <div className="agent-flow-step"><span className="step-no">04</span><div><b>Retest &amp; report</b><small>Regression checks · SARIF / HTML / JSON / MD</small></div></div>
      </div>

      <div className="agent-role-grid mb-20">
        {(['assessment', 'verifier', 'retest'] as const).map((role) => {
          const meta = ROLE_COPY[role];
          const m = modelFor(role);
          return (
            <div className={`card card-pad agent-role-card role-${role}`} key={role}>
              <div className="between" style={{ alignItems: 'flex-start' }}>
                <div className="row" style={{ alignItems: 'flex-start', gap: 11 }}>
                  <span className="agent-role-icon"><Icon name={meta.icon} size={19} /></span>
                  <div><h3>{meta.title}</h3><div className="small muted mt-4">{meta.subtitle}</div></div>
                </div>
                <span className="badge badge-outline mono">{role}</span>
              </div>
              <ul className="agent-bullets">{meta.bullets.map((b) => <li key={b}>{b}</li>)}</ul>
              <div className="agent-model-box">
                <div><span className="tiny muted mono">PROVIDER</span><b>{m.provider}</b></div>
                <div><span className="tiny muted mono">MODEL</span><b className="mono">{m.model}</b></div>
                <div><span className="tiny muted mono">THINKING</span><b>{m.thinking}</b></div>
              </div>
              <div className="tiny muted">Tool access is enforced server-side by the gateway for this role. Changing the model in Settings applies to new sessions.</div>
            </div>
          );
        })}
      </div>

      <div className="between wrap mb-12">
        <div>
          <h2 className="section-heading">Specialist agents</h2>
          <div className="small muted mt-4">The assessment lead launches focused Pi sessions with <span className="mono">drift_delegate</span>; autonomous mode lets the planner seed and dispatch high-value hypotheses. Specialists share task scope, project memory, exploration graph and plan, save findings tagged <span className="mono">specialist:&lt;name&gt;</span>, and return a structured summary. They cannot delegate further or call <span className="mono">drift_finish</span>. See <Link to="/prompts">Prompt system</Link> for the 17 versioned role prompts.</div>
        </div>
        <Link to="/tools" className="btn btn-secondary btn-sm"><Icon name="tools" size={14} />Browse tools &amp; playbooks</Link>
      </div>
      {catalog.promptRoles?.length ? <div className="row wrap mb-12" style={{ gap: 6 }}><span className="badge badge-neutral">{catalog.promptRoles.length} prompt roles</span>{catalog.promptRoles.map((r) => <Link key={r.id} to="/prompts" className="chip">{r.id}</Link>)}</div> : null}
      <div className="specialist-grid">
        {catalog.specialists.map((sp) => (
          <article className="card specialist-card" key={sp.id}>
            <div className="between" style={{ alignItems: 'flex-start' }}>
              <div>
                <div className="specialist-id mono">{sp.id}</div>
                <h3>{sp.title}</h3>
              </div>
              <span className="badge badge-neutral">{sp.defaultMaxTurns} turns</span>
            </div>
            <p className="specialist-desc">{sp.focus || sp.description}</p>
            <div className="specialist-skills">
              {sp.skills.map((sk) => <Link key={sk} to={`/tools?skill=${encodeURIComponent(sk)}`} className="chip skill-chip"><Icon name="knowledge" size={11} />{sk}</Link>)}
            </div>
            <div className="specialist-foot">Launched by lead · same task scope · max 300s wall clock</div>
          </article>
        ))}
      </div>

      <div className="mt-20"><InfoBanner kind="info">Session tokens are stored hashed in SQLite, scoped to a task and role, and revoked as soon as the Pi process exits. The gateway rejects out-of-role tool calls even if an agent attempts them.</InfoBanner></div>
    </div>
  );
}
