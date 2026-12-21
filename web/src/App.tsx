import { useEffect, useState, type FormEvent } from 'react';
import { ApiError, errorMessage, get, post } from './api';
import { Link, useRoute } from './router';
import { Icon, LogoMark } from './components/Icon';
import { Layout } from './components/Layout';
import { InfoBanner } from './components/ui';
import { LiveProvider, ToastProvider, useLiveState } from './live';
import { OverviewPage } from './pages/OverviewPage';
import { ProjectDetailPage, ProjectsPage } from './pages/ProjectsPage';
import { TaskCreatePage, TasksPage } from './pages/TasksPage';
import { TaskDetailPage } from './pages/TaskDetailPage';
import { FindingsPage } from './pages/FindingsPage';
import { FindingDetailPage } from './pages/FindingDetailPage';
import { ReportsPage } from './pages/ReportsPage';
import { ProvidersPage } from './pages/ProvidersPage';
import { SettingsPage } from './pages/SettingsPage';
import { ApprovalsPage, AuditPage } from './pages/ApprovalsAuditPages';
import { AssetsPage } from './pages/AssetsPage';
import { KnowledgePage } from './pages/KnowledgePage';
import { AgentsPage } from './pages/AgentsPage';
import { ToolsSkillsPage } from './pages/ToolsSkillsPage';
import { IntegrationsPage } from './pages/IntegrationsPage';
import { SystemHealthPage } from './pages/SystemHealthPage';
import { ChatPage } from './pages/ChatPage';
import { CandidatesPage } from './pages/CandidatesPage';
import { ChainsPage } from './pages/ChainsPage';
import { ImpactsPage } from './pages/ImpactsPage';
import { PoliciesPage } from './pages/PoliciesPage';
import { PromptsPage } from './pages/PromptsPage';
import { BenchmarksPage } from './pages/BenchmarksPage';
import { VERSION } from '../../src/shared/types';

function LoginPage({ onLoggedIn }: { onLoggedIn: () => void }) {
  const [token, setToken] = useState('');
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState('');
  const submit = async (e: FormEvent) => {
    e.preventDefault();
    if (!token.trim()) { setErr('Enter the API token.'); return; }
    setBusy(true); setErr('');
    try {
      await post('/api/auth/login', { token: token.trim() });
      onLoggedIn();
    } catch (ex) {
      setErr(errorMessage(ex));
    } finally {
      setBusy(false);
    }
  };
  return (
    <div className="login-wrap">
      <div className="login-shell">
        <div className="login-visual">
          <div className="login-brand"><span className="brand-mark"><LogoMark size={40} /></span><div><div className="brand-name">DRIFT</div><div className="brand-sub">Offensive security platform</div></div></div>
          <div className="login-tagline">
            <div className="eyebrow">AI PENETRATION TESTING · INDEPENDENT VERIFICATION</div>
            <h2>Proof over noise.</h2>
            <p>Multi-agent assessments on the Pi harness, hard scope enforcement on every request, fresh-evidence verification, and evidence-backed reports — all local-first.</p>
          </div>
          <div className="login-capabilities">
            <div><Icon name="radar" size={16} /><span><b>Lead + specialist agents</b>Plan, delegate and test in parallel workstreams.</span></div>
            <div><Icon name="shield" size={16} /><span><b>Independent verification</b>A fresh verifier must reproduce every claim.</span></div>
            <div><Icon name="assets" size={16} /><span><b>Attack-surface graph</b>Domains, endpoints, parameters and technologies in one place.</span></div>
            <div><Icon name="reports" size={16} /><span><b>SARIF &amp; board reports</b>Export for code scanning or client delivery.</span></div>
          </div>
          <div className="login-visual-foot">DRIFT v{VERSION} · local API · <span className="mono">drift repl</span></div>
        </div>
        <div className="card login-card">
          <div className="login-card-eyebrow">LOCAL SESSION</div>
          <h1>Authenticate</h1>
          <p>When you open DRIFT on <span className="mono">127.0.0.1</span> or <span className="mono">localhost</span>, the session cookie is set automatically. This screen appears when the server is bound to a non-loopback address or the session expired.</p>
          {err && <div className="mb-12"><InfoBanner kind="error">{err}</InfoBanner></div>}
          <form onSubmit={submit} style={{ display: 'flex', flexDirection: 'column', gap: 11 }}>
            <div className="field"><label>API token</label><input className="input input-mono" type="password" value={token} onChange={(e) => setToken(e.target.value)} placeholder="Token from <dataDir>/api-token" autoFocus autoComplete="off" /><span className="field-hint">The token is stored in the server's data directory as <span className="mono">api-token</span>. The CLI reads it automatically.</span></div>
            <button className="btn btn-primary btn-lg" type="submit" disabled={busy}>{busy ? <span className="spinner" /> : <Icon name="lock" size={15} />}Sign in</button>
          </form>
          <div className="login-card-foot"><span><Icon name="terminal" size={13} /> drift status</span><span><Icon name="terminal" size={13} /> drift repl</span></div>
        </div>
      </div>
    </div>
  );
}

function NotFound() {
  return (
    <div className="page">
      <div className="card"><div className="empty"><div className="empty-icon"><Icon name="search" size={22} /></div><h3>Page not found</h3><p>The route you requested does not exist in DRIFT.</p><Link to="/" className="btn btn-primary btn-sm">Back to overview</Link></div></div>
    </div>
  );
}

function Routes() {
  const route = useRoute();
  const p = route.parts;
  if (!p.length) return <OverviewPage />;
  if (p[0] === 'projects') return p[1] ? <ProjectDetailPage id={decodeURIComponent(p[1])} /> : <ProjectsPage />;
  if (p[0] === 'tasks') {
    if (p[1] === 'new') return <TaskCreatePage />;
    return p[1] ? <TaskDetailPage id={decodeURIComponent(p[1])} /> : <TasksPage />;
  }
  if (p[0] === 'findings') return p[1] ? <FindingDetailPage id={decodeURIComponent(p[1])} /> : <FindingsPage />;
  if (p[0] === 'chat') return <ChatPage />;
  if (p[0] === 'candidates') return <CandidatesPage />;
  if (p[0] === 'chains') return <ChainsPage />;
  if (p[0] === 'impacts') return <ImpactsPage />;
  if (p[0] === 'policies') return <PoliciesPage />;
  if (p[0] === 'prompts') return <PromptsPage />;
  if (p[0] === 'benchmarks') return <BenchmarksPage />;
  if (p[0] === 'reports') return <ReportsPage />;
  if (p[0] === 'approvals') return <ApprovalsPage />;
  if (p[0] === 'assets') return <AssetsPage />;
  if (p[0] === 'knowledge') return <KnowledgePage />;
  if (p[0] === 'agents') return <AgentsPage />;
  if (p[0] === 'tools') return <ToolsSkillsPage />;
  if (p[0] === 'integrations') return <IntegrationsPage />;
  if (p[0] === 'providers') return <ProvidersPage />;
  if (p[0] === 'system') return <SystemHealthPage />;
  if (p[0] === 'settings') return <SettingsPage />;
  if (p[0] === 'audit') return <AuditPage />;
  return <NotFound />;
}

function AuthedApp() {
  const route = useRoute();
  const { connected } = useLiveState();
  return (
    <Layout route={route} connected={connected}>
      <Routes />
    </Layout>
  );
}

export default function App() {
  const [auth, setAuth] = useState<'loading' | 'ok' | 'login' | 'error'>('loading');
  const [error, setError] = useState('');
  useEffect(() => {
    get('/api/auth/session')
      .then(() => setAuth('ok'))
      .catch((err) => {
        if (err instanceof ApiError && err.status === 401) setAuth('login');
        else { setError(errorMessage(err)); setAuth('error'); }
      });
  }, []);
  if (auth === 'loading') return <div className="login-wrap"><div className="login-boot"><span className="spinner lg" /><span>Connecting to DRIFT…</span></div></div>;
  if (auth === 'login') return <LoginPage onLoggedIn={() => window.location.reload()} />;
  if (auth === 'error') return <div className="login-wrap"><div className="login-boot"><div className="card login-card"><div className="row"><span className="brand-mark"><LogoMark size={30} /></span><div className="brand-name">DRIFT</div></div><h1>Cannot reach DRIFT</h1><p>{error}</p><button className="btn btn-primary" onClick={() => window.location.reload()}>Retry</button></div></div></div>;
  return (
    <ToastProvider>
      <LiveProvider>
        <AuthedApp />
      </LiveProvider>
    </ToastProvider>
  );
}
