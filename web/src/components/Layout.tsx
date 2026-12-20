import { useEffect, useState, type ReactNode } from 'react';
import { Link, type RouteInfo } from '../router';
import { Icon, LogoMark } from './Icon';
import { useLiveState } from '../live';
import { get } from '../api';
import type { Approval } from '../../../src/shared/types';
import { VERSION } from '../../../src/shared/types';

const NAV = [
  { group: 'Operations', items: [
    { to: '/', label: 'Overview', icon: 'overview', match: (p: string[]) => p.length === 0 },
    { to: '/projects', label: 'Projects', icon: 'projects', match: (p: string[]) => p[0] === 'projects' },
    { to: '/tasks', label: 'Tasks', icon: 'tasks', match: (p: string[]) => p[0] === 'tasks' },
    { to: '/findings', label: 'Findings', icon: 'findings', match: (p: string[]) => p[0] === 'findings' },
    { to: '/reports', label: 'Reports', icon: 'reports', match: (p: string[]) => p[0] === 'reports' },
    { to: '/approvals', label: 'Approvals', icon: 'approvals', match: (p: string[]) => p[0] === 'approvals', approvals: true },
  ] },
  { group: 'System', items: [
    { to: '/providers', label: 'Providers', icon: 'providers', match: (p: string[]) => p[0] === 'providers' },
    { to: '/settings', label: 'Settings', icon: 'settings', match: (p: string[]) => p[0] === 'settings' },
    { to: '/audit', label: 'Audit log', icon: 'audit', match: (p: string[]) => p[0] === 'audit' },
  ] },
];

function crumb(route: RouteInfo): string {
  const p = route.parts;
  if (!p.length) return 'Overview';
  if (p[0] === 'projects') return p[1] ? 'Project details' : 'Projects';
  if (p[0] === 'tasks') return p[1] === 'new' ? 'New task' : p[1] ? 'Task control' : 'Tasks';
  if (p[0] === 'findings') return p[1] ? 'Finding details' : 'Findings';
  if (p[0] === 'reports') return 'Reports';
  if (p[0] === 'approvals') return 'Approvals';
  if (p[0] === 'providers') return 'Providers';
  if (p[0] === 'settings') return 'Settings';
  if (p[0] === 'audit') return 'Audit log';
  return 'Not found';
}

export function Layout({ route, connected, children }: { route: RouteInfo; connected: boolean; children: ReactNode }) {
  const [sidebarOpen, setSidebarOpen] = useState(false);
  const [pending, setPending] = useState(0);
  const { subscribe } = useLiveState();

  const refreshPending = () => {
    get<Approval[]>('/api/approvals?status=pending&limit=200')
      .then((list) => setPending(list.length))
      .catch(() => undefined);
  };

  useEffect(() => {
    refreshPending();
    const timer = window.setInterval(refreshPending, 25000);
    return () => window.clearInterval(timer);
  }, []);

  useEffect(() => {
    return subscribe((ev) => {
      if (ev.type.startsWith('approval.') || ev.type === 'task.completed' || ev.type === 'task.failed' || ev.type === 'task.canceled' || ev.type === 'task.deleted' || ev.type === 'task.event') {
        const d = ev.data as Record<string, unknown>;
        const inner = (d.event as { type?: string } | undefined)?.type;
        if (ev.type.startsWith('approval.') || ev.type !== 'task.event' || inner === 'approval_requested' || inner === 'approval_approved' || inner === 'approval_denied' || inner === 'approval_timeout' || inner === 'task_paused' || inner === 'task_canceled') refreshPending();
      }
    });
  }, [subscribe]);

  useEffect(() => {
    setSidebarOpen(false);
  }, [route.hash]);

  return (
    <div className="app-shell">
      {sidebarOpen && <div className="sidebar-backdrop" onClick={() => setSidebarOpen(false)} />}
      <aside className={`sidebar ${sidebarOpen ? 'open' : ''}`}>
        <Link to="/" className="brand">
          <span className="brand-mark"><LogoMark size={23} /></span>
          <span>
            <div className="brand-name">Proof<span>Hound</span></div>
            <div className="brand-sub">Security Operations</div>
          </span>
        </Link>
        {NAV.map((g) => (
          <div className="nav-group" key={g.group}>
            <div className="nav-label">{g.group}</div>
            {g.items.map((item) => (
              <Link key={item.to} to={item.to} className={`nav-link ${item.match(route.parts) ? 'active' : ''}`}>
                <span className="nav-icon"><Icon name={item.icon} size={17} /></span>
                <span className="nav-text">{item.label}</span>
                {'approvals' in item && pending > 0 && <span className="nav-badge alert">{pending}</span>}
              </Link>
            ))}
          </div>
        ))}
        <div className="sidebar-footer">
          <div className="conn"><span className={`conn-dot ${connected ? 'on' : 'off'}`} /> {connected ? 'Live updates connected' : 'Reconnecting to updates…'}</div>
          <div className="version"><span>ProofHound v{VERSION}</span><span>local</span></div>
          <div className="terminal-hint"><Icon name="terminal" size={13} /> proofhound repl</div>
        </div>
      </aside>
      <div className="main">
        <header className="topbar">
          <div className="topbar-left">
            <button className="btn btn-ghost btn-icon menu-btn" onClick={() => setSidebarOpen(true)} aria-label="Open navigation"><Icon name="menu" /></button>
            <div className="topbar-crumb"><span className="muted">ProofHound / </span><b>{crumb(route)}</b></div>
          </div>
          <div className="topbar-actions">
            <span className={`live-pill ${connected ? 'on' : 'off'}`} title={connected ? 'Real-time updates are streaming from the server' : 'Attempting to reconnect'}><span className="dot" />{connected ? 'Live' : 'Offline'}</span>
            <Link to="/tasks/new" className="btn btn-primary btn-sm"><Icon name="plus" size={15} />New task</Link>
          </div>
        </header>
        <main className="main-scroll">{children}</main>
      </div>
    </div>
  );
}
