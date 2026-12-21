import { useEffect, useMemo, useRef, useState, type ReactNode, type KeyboardEvent as ReactKeyboardEvent } from 'react';
import { Link, navigate, type RouteInfo } from '../router';
import { Icon, LogoMark } from './Icon';
import { useLiveState } from '../live';
import { get } from '../api';
import type { Approval, Finding, Project, Task } from '../../../src/shared/types';
import { VERSION } from '../../../src/shared/types';

const NAV = [
  { group: 'Operations', items: [
    { to: '/', label: 'Overview', icon: 'overview', match: (p: string[]) => p.length === 0 },
    { to: '/chat', label: 'Chat workspace', icon: 'chat', match: (p: string[]) => p[0] === 'chat' },
    { to: '/projects', label: 'Projects', icon: 'projects', match: (p: string[]) => p[0] === 'projects' },
    { to: '/tasks', label: 'Tasks', icon: 'tasks', match: (p: string[]) => p[0] === 'tasks' },
    { to: '/findings', label: 'Findings', icon: 'findings', match: (p: string[]) => p[0] === 'findings' },
    { to: '/candidates', label: 'Candidates', icon: 'shield', match: (p: string[]) => p[0] === 'candidates' },
    { to: '/reports', label: 'Reports', icon: 'reports', match: (p: string[]) => p[0] === 'reports' },
    { to: '/approvals', label: 'Approvals', icon: 'approvals', match: (p: string[]) => p[0] === 'approvals', approvals: true },
  ] },
  { group: 'Intelligence', items: [
    { to: '/assets', label: 'Attack surface', icon: 'assets', match: (p: string[]) => p[0] === 'assets' },
    { to: '/knowledge', label: 'Memory & knowledge', icon: 'knowledge', match: (p: string[]) => p[0] === 'knowledge' },
    { to: '/agents', label: 'Agents', icon: 'agents', match: (p: string[]) => p[0] === 'agents' },
    { to: '/chains', label: 'Chains', icon: 'chain', match: (p: string[]) => p[0] === 'chains' },
    { to: '/impacts', label: 'Impact', icon: 'impact', match: (p: string[]) => p[0] === 'impacts' },
    { to: '/policies', label: 'Policies & scope', icon: 'policy', match: (p: string[]) => p[0] === 'policies' },
  ] },
  { group: 'Platform', items: [
    { to: '/tools', label: 'Tools & skills', icon: 'tools', match: (p: string[]) => p[0] === 'tools' },
    { to: '/prompts', label: 'Prompts', icon: 'prompts', match: (p: string[]) => p[0] === 'prompts' },
    { to: '/benchmarks', label: 'Benchmarks', icon: 'benchmark', match: (p: string[]) => p[0] === 'benchmarks' },
    { to: '/integrations', label: 'Integrations', icon: 'integrations', match: (p: string[]) => p[0] === 'integrations' },
    { to: '/providers', label: 'Providers', icon: 'providers', match: (p: string[]) => p[0] === 'providers' },
    { to: '/system', label: 'System health', icon: 'health', match: (p: string[]) => p[0] === 'system' },
    { to: '/settings', label: 'Settings', icon: 'settings', match: (p: string[]) => p[0] === 'settings' },
    { to: '/audit', label: 'Audit log', icon: 'audit', match: (p: string[]) => p[0] === 'audit' },
  ] },
];

const CRUMBS: Record<string, string> = {
  projects: 'Projects', tasks: 'Tasks', findings: 'Findings', reports: 'Reports', approvals: 'Approvals',
  chat: 'Chat workspace', candidates: 'Candidate queue', chains: 'Chains', impacts: 'Impact assessments', policies: 'Policies & scope', prompts: 'Prompt system', benchmarks: 'Benchmarks',
  assets: 'Attack surface', knowledge: 'Memory & knowledge', agents: 'Agents', tools: 'Tools & skills',
  integrations: 'Integrations', providers: 'Providers', system: 'System health', settings: 'Settings', audit: 'Audit log',
};

function crumb(route: RouteInfo): string {
  const p = route.parts;
  if (!p.length) return 'Overview';
  if (p[0] === 'projects') return p[1] ? 'Project workspace' : 'Projects';
  if (p[0] === 'tasks') return p[1] === 'new' ? 'New task' : p[1] ? 'Task control' : 'Tasks';
  if (p[0] === 'findings') return p[1] ? 'Finding evidence' : 'Findings';
  return CRUMBS[p[0]] ?? 'Not found';
}

interface CommandItem {
  id: string;
  label: string;
  hint?: string;
  section: string;
  icon: string;
  to: string;
  keywords?: string;
}

const STATIC_COMMANDS: CommandItem[] = [
  { id: 'nav-overview', label: 'Overview', section: 'Navigate', icon: 'overview', to: '/', keywords: 'home dashboard operators' },
  { id: 'nav-projects', label: 'Projects', section: 'Navigate', icon: 'projects', to: '/projects', keywords: 'clients scope programs' },
  { id: 'nav-chat', label: 'Chat workspace', section: 'Navigate', icon: 'chat', to: '/chat', keywords: 'conversation chat hunt policy scope steer' },
  { id: 'nav-tasks', label: 'Tasks', section: 'Navigate', icon: 'tasks', to: '/tasks', keywords: 'assessments runs agents' },
  { id: 'nav-candidates', label: 'Candidate queue', section: 'Navigate', icon: 'shield', to: '/candidates', keywords: 'candidate verification retest quality gate lifecycle queue' },
  { id: 'nav-chains', label: 'Vulnerability chains', section: 'Navigate', icon: 'chain', to: '/chains', keywords: 'chain exploit combine graph' },
  { id: 'nav-impacts', label: 'Impact assessments', section: 'Navigate', icon: 'impact', to: '/impacts', keywords: 'impact escalation severity' },
  { id: 'nav-policies', label: 'Policies & scope', section: 'Navigate', icon: 'policy', to: '/policies', keywords: 'policy security.txt bug bounty scope rules' },
  { id: 'nav-prompts', label: 'Prompt system', section: 'Navigate', icon: 'prompts', to: '/prompts', keywords: 'prompts roles versions trace' },
  { id: 'nav-benchmarks', label: 'Benchmark results', section: 'Navigate', icon: 'benchmark', to: '/benchmarks', keywords: 'benchmark deterministic mock live results' },
  { id: 'nav-tasks-new', label: 'New assessment task', section: 'Actions', icon: 'plus', to: '/tasks/new', keywords: 'create launch start scope' },
  { id: 'nav-findings', label: 'Findings', section: 'Navigate', icon: 'findings', to: '/findings', keywords: 'vulnerabilities verification confirmed' },
  { id: 'nav-reports', label: 'Reports', section: 'Navigate', icon: 'reports', to: '/reports', keywords: 'sarif html markdown json export' },
  { id: 'nav-approvals', label: 'Approvals', section: 'Navigate', icon: 'approvals', to: '/approvals', keywords: 'pending state changing gate' },
  { id: 'nav-assets', label: 'Attack surface', section: 'Navigate', icon: 'assets', to: '/assets', keywords: 'assets endpoints domains graph' },
  { id: 'nav-knowledge', label: 'Memory & knowledge', section: 'Navigate', icon: 'knowledge', to: '/knowledge', keywords: 'project memory dead ends tech stack' },
  { id: 'nav-agents', label: 'Agents', section: 'Navigate', icon: 'agents', to: '/agents', keywords: 'specialists lead verifier retest models' },
  { id: 'nav-tools', label: 'Tools & skills', section: 'Navigate', icon: 'tools', to: '/tools', keywords: 'playbooks tools catalog binaries capability' },
  { id: 'nav-integrations', label: 'Integrations', section: 'Navigate', icon: 'integrations', to: '/integrations', keywords: 'webhooks notifications slack discord' },
  { id: 'nav-providers', label: 'Providers', section: 'Navigate', icon: 'providers', to: '/providers', keywords: 'tokenrouter api keys models llm' },
  { id: 'nav-system', label: 'System health', section: 'Navigate', icon: 'health', to: '/system', keywords: 'health diagnostics database storage browser' },
  { id: 'nav-settings', label: 'Settings', section: 'Navigate', icon: 'settings', to: '/settings', keywords: 'configuration agent roles defaults' },
  { id: 'nav-audit', label: 'Audit log', section: 'Navigate', icon: 'audit', to: '/audit', keywords: 'history operator actions' },
];

function CommandPalette({ open, onClose }: { open: boolean; onClose: () => void }) {
  const [query, setQuery] = useState('');
  const [active, setActive] = useState(0);
  const [dynamic, setDynamic] = useState<CommandItem[]>([]);
  const inputRef = useRef<HTMLInputElement | null>(null);

  useEffect(() => {
    if (!open) return;
    setQuery('');
    setActive(0);
    const t = window.setTimeout(() => inputRef.current?.focus(), 20);
    const onWindowKey = (e: KeyboardEvent) => { if (e.key === 'Escape') onClose(); };
    window.addEventListener('keydown', onWindowKey);
    Promise.all([
      get<Task[]>('/api/tasks?limit=60').catch(() => [] as Task[]),
      get<Finding[]>('/api/findings?limit=60').catch(() => [] as Finding[]),
      get<Project[]>('/api/projects').catch(() => [] as Project[]),
    ]).then(([tasks, findings, projects]) => {
      const items: CommandItem[] = [];
      for (const p of projects.slice(0, 12)) items.push({ id: `prj-${p.id}`, label: p.name, hint: p.client || p.id, section: 'Projects', icon: 'projects', to: `/projects/${p.id}`, keywords: `${p.id} ${p.client ?? ''}` });
      for (const tk of tasks.slice(0, 14)) items.push({ id: `tsk-${tk.id}`, label: tk.title, hint: `${tk.status} · ${tk.id}`, section: 'Tasks', icon: 'tasks', to: `/tasks/${tk.id}`, keywords: `${tk.id} ${tk.status} ${tk.projectName ?? ''}` });
      for (const f of findings.slice(0, 14)) items.push({ id: `fnd-${f.id}`, label: f.title, hint: `${f.severity.toUpperCase()} · ${f.verificationStatus} · ${f.id}`, section: 'Findings', icon: 'findings', to: `/findings/${f.id}`, keywords: `${f.id} ${f.severity} ${f.verificationStatus} ${f.endpoint}` });
      setDynamic(items);
    }).catch(() => undefined);
    return () => { window.clearTimeout(t); window.removeEventListener('keydown', onWindowKey); };
  }, [open, onClose]);

  const all = useMemo(() => [...STATIC_COMMANDS, ...dynamic], [dynamic]);
  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase();
    if (!q) return all.slice(0, 16);
    const terms = q.split(/\s+/);
    return all.filter((item) => {
      const hay = `${item.label} ${item.hint ?? ''} ${item.section} ${item.keywords ?? ''}`.toLowerCase();
      return terms.every((t) => hay.includes(t));
    }).slice(0, 24);
  }, [all, query]);

  useEffect(() => { setActive(0); }, [query]);

  if (!open) return null;
  const go = (item: CommandItem | undefined) => {
    if (!item) return;
    onClose();
    navigate(item.to);
  };
  const onKeyDown = (e: ReactKeyboardEvent) => {
    if (e.key === 'Escape') { e.preventDefault(); onClose(); return; }
    if (e.key === 'ArrowDown') { e.preventDefault(); setActive((i) => filtered.length ? (i + 1) % filtered.length : 0); return; }
    if (e.key === 'ArrowUp') { e.preventDefault(); setActive((i) => filtered.length ? (i - 1 + filtered.length) % filtered.length : 0); return; }
    if (e.key === 'Enter') { e.preventDefault(); go(filtered[active]); }
  };

  let lastSection = '';
  return (
    <div className="cmd-backdrop" onMouseDown={(e) => { if (e.target === e.currentTarget) onClose(); }}>
      <div className="cmd-palette" role="dialog" aria-modal="true" aria-label="Command palette" onKeyDown={onKeyDown}>
        <div className="cmd-input-row">
          <Icon name="search" size={17} />
          <input
            ref={inputRef}
            className="cmd-input"
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            placeholder="Search pages, projects, tasks and findings…"
            aria-label="Command palette search"
            autoComplete="off"
            spellCheck={false}
          />
          <kbd className="cmd-kbd">ESC</kbd>
        </div>
        <div className="cmd-results" role="listbox">
          {filtered.length === 0 ? (
            <div className="cmd-empty">No matches for “{query}”. Try a task ID, fragile keyword or page name.</div>
          ) : filtered.map((item, idx) => {
            const showSection = item.section !== lastSection;
            lastSection = item.section;
            return (
              <div key={item.id}>
                {showSection && <div className="cmd-section">{item.section}</div>}
                <button
                  type="button"
                  role="option"
                  aria-selected={idx === active}
                  className={`cmd-item ${idx === active ? 'active' : ''}`}
                  onMouseEnter={() => setActive(idx)}
                  onClick={() => go(item)}
                >
                  <span className="cmd-item-icon"><Icon name={item.icon} size={15} /></span>
                  <span className="cmd-item-main"><span className="cmd-item-label">{item.label}</span>{item.hint && <span className="cmd-item-hint">{item.hint}</span>}</span>
                  <Icon name="arrowRight" size={13} />
                </button>
              </div>
            );
          })}
        </div>
        <div className="cmd-footer">
          <span><kbd className="cmd-kbd">↑</kbd><kbd className="cmd-kbd">↓</kbd> navigate</span>
          <span><kbd className="cmd-kbd">↵</kbd> open</span>
          <span className="cmd-footer-brand"><LogoMark size={14} /> DRIFT command</span>
        </div>
      </div>
    </div>
  );
}

export function Layout({ route, connected, children }: { route: RouteInfo; connected: boolean; children: ReactNode }) {
  const [sidebarOpen, setSidebarOpen] = useState(false);
  const [paletteOpen, setPaletteOpen] = useState(false);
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
    setPaletteOpen(false);
  }, [route.hash]);

  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === 'k') {
        e.preventDefault();
        setPaletteOpen((v) => !v);
      }
    };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, []);

  const pendingCount = pending;

  return (
    <div className="app-shell">
      <a href="#main-content" className="skip-link" onClick={(e) => { e.preventDefault(); document.getElementById('main-content')?.focus(); }}>Skip to main content</a>
      {sidebarOpen && <div className="sidebar-backdrop" onClick={() => setSidebarOpen(false)} />}
      <aside className={`sidebar ${sidebarOpen ? 'open' : ''}`}>
        <Link to="/" className="brand">
          <span className="brand-mark"><LogoMark size={34} /></span>
          <span>
            <div className="brand-name">DRIFT</div>
            <div className="brand-sub">Offensive security</div>
          </span>
        </Link>
        <nav className="nav-scroll" aria-label="Primary navigation">
          {NAV.map((g) => (
            <div className="nav-group" key={g.group}>
              <div className="nav-label">{g.group}</div>
              {g.items.map((item) => (
                <Link key={item.to} to={item.to} className={`nav-link ${item.match(route.parts) ? 'active' : ''}`} aria-current={item.match(route.parts) ? 'page' : undefined}>
                  <span className="nav-icon"><Icon name={item.icon} size={17} /></span>
                  <span className="nav-text">{item.label}</span>
                  {'approvals' in item && pendingCount > 0 && <span className="nav-badge alert">{pendingCount}</span>}
                </Link>
              ))}
            </div>
          ))}
        </nav>
        <div className="sidebar-footer">
          <button type="button" className="sidebar-cmd" onClick={() => setPaletteOpen(true)}>
            <Icon name="search" size={13} /><span>Jump anywhere</span><kbd>⌘K</kbd>
          </button>
          <div className="conn"><span className={`conn-dot ${connected ? 'on' : 'off'}`} /> {connected ? 'Event stream live' : 'Reconnecting to stream…'}</div>
          <div className="version"><span>DRIFT v{VERSION}</span><span>local-first</span></div>
          <div className="terminal-hint"><Icon name="terminal" size={13} /> drift repl</div>
        </div>
      </aside>
      <div className="main">
        <header className="topbar">
          <div className="topbar-left">
            <button className="btn btn-ghost btn-icon menu-btn" onClick={() => setSidebarOpen(true)} aria-label="Open navigation"><Icon name="menu" /></button>
            <div className="topbar-crumb"><span className="crumb-root">DRIFT</span><span className="crumb-sep">/</span><b>{crumb(route)}</b></div>
          </div>
          <div className="topbar-actions">
            <button type="button" className="cmd-trigger" onClick={() => setPaletteOpen(true)} aria-label="Open command palette">
              <Icon name="search" size={14} /><span className="cmd-trigger-label">Search or jump to…</span><kbd>⌘K</kbd>
            </button>
            <span className={`live-pill ${connected ? 'on' : 'off'}`} title={connected ? 'Real-time updates are streaming from the server' : 'Attempting to reconnect'}><span className="dot" />{connected ? 'Live' : 'Offline'}</span>
            <Link to="/tasks/new" className="btn btn-primary btn-sm"><Icon name="plus" size={15} />New task</Link>
          </div>
        </header>
        <main id="main-content" className="main-scroll" tabIndex={-1}>{children}</main>
      </div>
      <CommandPalette open={paletteOpen} onClose={() => setPaletteOpen(false)} />
    </div>
  );
}
