import { useEffect, useState } from 'react';
import { errorMessage, get, put } from '../api';
import type { AppSettings, AgentModelConfig, ProviderPublic } from '../../../src/shared/types';
import { TASK_PROFILES, THINKING_LEVELS } from '../../../src/shared/types';
import { Link } from '../router';
import { Icon } from '../components/Icon';
import { CopyButton, ErrorBanner, InfoBanner, LoadingBlock, Toggle } from '../components/ui';
import { useToast } from '../live';
import { titleCase } from '../format';

interface SystemStatus { version: string; platform: string; arch: string; node: string; uptimeSeconds: number; host: string; port: number; baseUrl: string; dataDir: string; apiTokenFile: string; piVersion: string; activeRuns: number; pendingApprovals: number; browser: { available: boolean; enabled: boolean; executable: string | null }; providers: { total: number; configured: number } }

type RoleKey = keyof AppSettings['agentRoles'];
const ROLE_INFO: Array<{ key: RoleKey; label: string; hint: string }> = [
  { key: 'assessment', label: 'Assessment', hint: 'Lead agent: recon, planning, testing, delegation and candidate findings.' },
  { key: 'verifier', label: 'Verifier', hint: 'Fresh-context agent that independently reproduces or falsifies every candidate.' },
  { key: 'retest', label: 'Retest', hint: 'Independent regression retester (operator retests and automatic pre-promotion retests).' },
  { key: 'planner', label: 'Planner', hint: 'Autonomous exploration-graph/coverage-frontier planning and specialist dispatch.' },
  { key: 'validator', label: 'Validator', hint: 'Pre-verification triage: evidence sufficiency, scope/policy/duplicates and validation plan.' },
  { key: 'chain_analyst', label: 'Chain analyst', hint: 'Independent fresh-evidence verification of proposed multi-finding chains.' },
  { key: 'impact_escalation', label: 'Impact escalation', hint: 'Controlled impact/escalation exploration for promoted findings; honest severity guidance.' },
  { key: 'reporter', label: 'Reporter', hint: 'Optional report-narrative specialist for promoted findings and chain/impact results.' },
];

export function SettingsPage() {
  const toast = useToast();
  const [settings, setSettings] = useState<AppSettings | null>(null);
  const [providers, setProviders] = useState<ProviderPublic[]>([]);
  const [system, setSystem] = useState<SystemStatus | null>(null);
  const [error, setError] = useState('');
  const [saving, setSaving] = useState(false);

  useEffect(() => {
    Promise.all([get<AppSettings>('/api/settings'), get<ProviderPublic[]>('/api/providers'), get<SystemStatus>('/api/system/status')])
      .then(([s, p, sys]) => { setSettings(s); setProviders(p); setSystem(sys); })
      .catch((e) => setError(errorMessage(e)));
  }, []);

  if (error && !settings) return <div className="page"><ErrorBanner message={error} /></div>;
  if (!settings) return <div className="page"><LoadingBlock label="Loading settings…" /></div>;

  const patchRole = (role: RoleKey, patch: Partial<AgentModelConfig>) => {
    setSettings((prev) => prev ? { ...prev, agentRoles: { ...prev.agentRoles, [role]: { ...prev.agentRoles[role], ...patch } } } : prev);
  };
  const setValue = <K extends keyof AppSettings>(key: K, value: AppSettings[K]) => setSettings((prev) => (prev ? { ...prev, [key]: value } : prev));
  const setLimit = (key: keyof AppSettings['limits'], value: number) => setSettings((prev) => (prev ? { ...prev, limits: { ...prev.limits, [key]: value } } : prev));

  const save = async () => {
    setSaving(true);
    try {
      const saved = await put<AppSettings>('/api/settings', settings);
      setSettings(saved);
      toast.push('Settings saved', 'success');
    } catch (e) { toast.push(errorMessage(e), 'error'); } finally { setSaving(false); }
  };

  return (
    <div className="page">
      <div className="page-header">
        <div>
          <h1 className="page-title"><Icon name="settings" size={23} /> Settings</h1>
          <p className="page-sub">Configure default agent models, verification workflow, approval gates and limits. Per-task overrides can be set when creating a task.</p>
        </div>
        <div className="header-actions"><button className="btn btn-primary" onClick={save} disabled={saving}>{saving ? <span className="spinner" /> : <Icon name="check" size={15} />}Save settings</button></div>
      </div>

      <div className="settings-grid">
        <div className="stack">
          <div className="card card-pad">
            <div className="section-title"><Icon name="cpu" size={14} /> Default agent models</div>
            <div className="role-row" style={{ color: 'var(--faint)', fontSize: 11, textTransform: 'uppercase', letterSpacing: '.07em', fontWeight: 700, marginBottom: 6 }}><span>Role</span><span>Provider</span><span>Model</span><span>Thinking</span></div>
            {ROLE_INFO.map((r) => {
              const cfg = settings.agentRoles[r.key] ?? { providerId: '', model: '', thinking: 'medium' };
              const prov = providers.find((p) => p.id === cfg.providerId);
              const models = prov?.models ?? [];
              return (
                <div key={r.key}>
                  <div className="role-row">
                    <div><b>{r.label}</b></div>
                    <select className="input" value={cfg.providerId} onChange={(e) => { const pid = e.target.value; const p = providers.find((x) => x.id === pid); patchRole(r.key, { providerId: pid, model: p ? p.defaultModel || p.models[0]?.id || '' : '' }); }} aria-label={`${r.label} provider`}>
                      <option value="">{['retest', 'planner', 'validator', 'chain_analyst', 'impact_escalation', 'reporter'].includes(r.key) ? 'Inherited default (assessment/default)' : 'Default provider'}</option>
                      {providers.map((p) => <option key={p.id} value={p.id}>{p.name}{p.hasKey ? '' : ' (no key)'}</option>)}
                    </select>
                    {prov ? (
                      models.length ? (
                        <select className="input" value={cfg.model} onChange={(e) => patchRole(r.key, { model: e.target.value })} aria-label={`${r.label} model`}>
                          <option value="">Provider default{prov.defaultModel ? ` (${prov.defaultModel})` : ''}</option>
                          {models.map((m) => <option key={m.id} value={m.id}>{m.id}</option>)}
                          {cfg.model && !models.some((m) => m.id === cfg.model) && <option value={cfg.model}>{cfg.model}</option>}
                        </select>
                      ) : <input className="input input-mono" value={cfg.model} onChange={(e) => patchRole(r.key, { model: e.target.value })} placeholder="Model id" aria-label={`${r.label} model`} />
                    ) : <input className="input" value="" disabled placeholder="Resolved from default provider" />}
                    <select className="input" value={cfg.thinking ?? 'medium'} onChange={(e) => patchRole(r.key, { thinking: e.target.value as AppSettings['agentRoles']['assessment']['thinking'] })} aria-label={`${r.label} thinking`}>{THINKING_LEVELS.map((t) => <option key={t} value={t}>{t}</option>)}</select>
                  </div>
                  <div className="tiny muted" style={{ marginTop: -5, marginBottom: 10 }}>{r.hint}</div>
                </div>
              );
            })}
            <div className="banner banner-info small mt-8"><Icon name="info" size={15} style={{ flex: '0 0 15px', marginTop: 2 }} /><div>For strongest verification independence, set the <b>Verifier</b> role to a different model (or provider) than Assessment. If left on default, verification still runs in a fresh Pi session with fresh context and a fresh browser profile.</div></div>
          </div>

          <div className="card card-pad">
            <div className="section-title"><Icon name="shield" size={14} /> Workflow, approvals &amp; safety gates</div>
            <div className="toggle-row"><div><div className="t-label">Automatically verify candidate findings</div><div className="t-hint">Run an independent verifier agent for every pending finding before completing an assessment. Strongly recommended.</div></div><Toggle checked={settings.autoVerify} onChange={(v) => setValue('autoVerify', v)} label="Auto verify" /></div>
            <div className="toggle-row"><div><div className="t-label">Auto-generate reports on completion</div><div className="t-hint">Create Markdown, HTML and JSON reports automatically when an assessment completes.</div></div><Toggle checked={settings.autoReportOnComplete} onChange={(v) => setValue('autoReportOnComplete', v)} label="Auto report" /></div>
            <div className="toggle-row"><div><div className="t-label">Require operator approval for state-changing actions</div><div className="t-hint">When enabled (recommended), POST/PUT/PATCH/DELETE requests and browser click/press/JS actions pause the task until an operator approves or denies each action — unless the task explicitly pre-approves state changes.</div></div><Toggle checked={settings.requireApprovalForStateChanges} onChange={(v) => setValue('requireApprovalForStateChanges', v)} label="Require approvals" /></div>
            <div className="toggle-row"><div><div className="t-label">Pre-approve state changes by default on new tasks</div><div className="t-hint">Only for tightly controlled labs. Leave off so each state-changing action needs explicit approval.</div></div><Toggle checked={settings.defaultAllowStateChanges} onChange={(v) => setValue('defaultAllowStateChanges', v)} label="Default allow state changes" /></div>
            <div className="toggle-row"><div><div className="t-label">Enable browser testing tools</div><div className="t-hint">Allow agents to launch headless Chromium/Chrome/Edge through Playwright for SPA, DOM XSS and UI flows. All browser requests are scope-filtered.</div></div><Toggle checked={settings.browserEnabled} onChange={(v) => setValue('browserEnabled', v)} label="Browser tools" /></div>
            <div className="toggle-row"><div><div className="t-label">Autonomous planning (continuous exploration-graph dispatch)</div><div className="t-hint">After the lead finishes, autonomous tasks run continuous bounded planner cycles driven by coverage gaps, assets and gateway/orchestrator events. Each cycle can dispatch up to the parallel-specialist limit; operator settings and task turn budgets cap the loop. Manual task creation defaults can stay guided.</div></div><Toggle checked={settings.autonomousPlanning ?? true} onChange={(v) => setValue('autonomousPlanning', v)} label="Autonomous planning" /></div>
            <div className="toggle-row"><div><div className="t-label">Hybrid planner model reasoning per cycle</div><div className="t-hint">Run the planner role model once per cycle to inspect the graph and propose validated goals/hypotheses/intents before deterministic scoring. Model proposals are scope/specialist/budget/dedupe validated; token/cost/model metrics are recorded in the planner-cycle ledger. Disable for deterministic-only planning.</div></div><Toggle checked={settings.plannerUseLlm ?? true} onChange={(v) => setValue('plannerUseLlm', v)} label="Planner model reasoning" /></div>
            <div className="toggle-row"><div><div className="t-label">Provider fallback when a circuit is open</div><div className="t-hint">If an agent provider reaches the failure threshold, its runtime circuit opens and new runs fail fast or use another configured healthy provider with a capability-compatible model. Task provider preferences are preserved and pricing/free/unknown cost basis is carried through.</div></div><Toggle checked={settings.providerFallbackEnabled ?? true} onChange={(v) => setValue('providerFallbackEnabled', v)} label="Provider fallback" /></div>
            <div className="form-grid mt-16">
              <div className="field"><label>Provider failure threshold</label><input className="input" type="number" min={1} max={20} value={settings.providerFailureThreshold ?? 2} onChange={(e) => setValue('providerFailureThreshold', Number(e.target.value))} /><span className="field-hint">Consecutive failed agent runs before a provider circuit opens (1-20).</span></div>
              <div className="field"><label>Provider circuit cooldown (seconds)</label><input className="input" type="number" min={1} max={3600} value={settings.providerCooldownSeconds ?? 30} onChange={(e) => setValue('providerCooldownSeconds', Number(e.target.value))} /><span className="field-hint">Open circuit fail-fast period before a half-open health probe is permitted.</span></div>
              <div className="field"><label>Maximum planner cycles per task</label><input className="input" type="number" min={0} max={500} value={settings.plannerMaxCycles ?? 24} onChange={(e) => setValue('plannerMaxCycles', Number(e.target.value))} /><span className="field-hint">Hard cap on planner cycles recorded for a task (0 = unlimited while actionable work and task budget remain).</span></div>
              <div className="field"><label>Bounded parallel specialists</label><input className="input" type="number" min={1} max={6} value={settings.maxParallelSpecialists ?? 2} onChange={(e) => setValue('maxParallelSpecialists', Number(e.target.value))} /><span className="field-hint">Maximum concurrent specialist Pi sessions per task. Same-specialist invocations serialize while different specialists can run in parallel.</span></div>
              <div className="field"><label>Approval timeout (seconds)</label><input className="input" type="number" min={5} max={3600} value={settings.approvalTimeoutSeconds} onChange={(e) => setValue('approvalTimeoutSeconds', Number(e.target.value))} /><span className="field-hint">Unanswered approval requests are denied after this period (default 900s).</span></div>
              <div className="field"><label>Graceful stop grace period (seconds)</label><input className="input" type="number" min={5} max={600} value={settings.stopGraceSeconds} onChange={(e) => setValue('stopGraceSeconds', Number(e.target.value))} /><span className="field-hint">How long an agent has to finish and checkpoint after Stop before being aborted.</span></div>
              <div className="field"><label>Specialist turn budget cap</label><input className="input" type="number" min={2} max={30} value={settings.maxSpecialistTurns ?? 8} onChange={(e) => setValue('maxSpecialistTurns', Number(e.target.value))} /><span className="field-hint">Maximum turns per specialist delegation including planner-dispatched work.</span></div>
              <div className="field"><label>Task-wide token budget</label><input className="input" type="number" min={1000} max={100000000} value={settings.taskMaxTokens ?? 1000000} onChange={(e) => setValue('taskMaxTokens', Number(e.target.value))} /><span className="field-hint">Blocks active tool calls and new agent launches when an agent task consumes this many tokens.</span></div>
              <div className="field"><label>Task-wide USD cost budget</label><input className="input" type="number" min={0.01} max={10000} step={0.01} value={settings.taskMaxCostUsd ?? 10} onChange={(e) => setValue('taskMaxCostUsd', Number(e.target.value))} /><span className="field-hint">Conservative task cost ceiling based on recorded provider/model rates.</span></div>
              <div className="field"><label>OAST callback base URL (optional)</label><input className="input" type="text" placeholder="https://oast.example.test" value={settings.oastPublicUrl ?? ''} onChange={(e) => setValue('oastPublicUrl', e.target.value)} /><span className="field-hint">Public/proxied base URL that forwards /oast/callback/* to DRIFT for remote targets. Empty uses the local server URL.</span></div>
              <div className="field"><label>OAST token TTL (seconds)</label><input className="input" type="number" min={60} max={604800} value={settings.oastTokenTtlSeconds ?? 86400} onChange={(e) => setValue('oastTokenTtlSeconds', Number(e.target.value))} /><span className="field-hint">New OAST HTTP/DNS tokens expire after this period (60s to 7 days).</span></div>
              <div className="field"><label>OAST DNS zone (authoritative)</label><input className="input" type="text" placeholder="oast.drift.local" value={settings.oastDnsZone ?? 'oast.drift.local'} onChange={(e) => setValue('oastDnsZone', e.target.value)} /><span className="field-hint">Zone served by the built-in authoritative UDP responder. Public DNS delegation to this DRIFT host/port is required for external targets to resolve token FQDNs.</span></div>
              <div className="field"><label>OAST DNS responder bind host</label><input className="input" type="text" placeholder="127.0.0.1" value={settings.oastDnsHost ?? '127.0.0.1'} onChange={(e) => setValue('oastDnsHost', e.target.value)} /><span className="field-hint">Use 0.0.0.0 to listen on all interfaces (operator must firewall/delegate intentionally).</span></div>
              <div className="field"><label>OAST DNS UDP port</label><input className="input" type="number" min={0} max={65535} value={settings.oastDnsPort ?? 53} onChange={(e) => setValue('oastDnsPort', Number(e.target.value))} /><span className="field-hint">Default 53; when unavailable/unprivileged the responder falls back to UDP 5353 or an ephemeral port and records a warning. Zone delegation must target the actual port.</span></div>
              <div className="field"><label>OAST DNS fixed answer IP</label><input className="input" type="text" placeholder="127.0.0.1" value={settings.oastDnsResolveIp ?? '127.0.0.1'} onChange={(e) => setValue('oastDnsResolveIp', e.target.value)} /><span className="field-hint">Fixed IPv4/IPv6 address returned for matching token A/AAAA queries. The responder never acts as a redirector to target-controlled addresses.</span></div>
            </div>
            <div className="toggle-row mt-16"><div><div className="t-label">Automatically provision public OAST reachability for non-local targets</div><div className="t-hint">On task start, try cloudflared quick tunnel, then ngrok when NGROK_AUTHTOKEN is set, then manual oastPublicUrl fallback. If none is available, a capability_degraded event/warning is recorded because blind-channel classes may remain inconclusive.</div></div><Toggle checked={settings.oastAutoTunnel ?? true} onChange={(v) => setValue('oastAutoTunnel', v)} label="Auto tunnel" /></div>
            <div className="toggle-row"><div><div className="t-label">Enable authoritative DNS collaborator</div><div className="t-hint">Allows drift_oast action=allocate_dns and drift_test channel=dns/both with signed DNS receipts verified against the DNS ledger (separate from HTTP proof).</div></div><Toggle checked={settings.oastDnsEnabled ?? true} onChange={(v) => setValue('oastDnsEnabled', v)} label="DNS collaborator" /></div>
          </div>

          <div className="card card-pad">
            <div className="section-title"><Icon name="activity" size={14} /> Resource limits &amp; blast-radius controls</div>
            <div className="small muted mb-12">Server-enforced per-task budgets for HTTP requests, rate/concurrency, response/decompression size, tool calls and external adapter executions. Requests beyond a limit are rejected and logged; DNS answers are pinned and private/reserved addresses are blocked unless explicitly scoped.</div>
            <div className="form-grid">
              <div className="field"><label>Max requests per task</label><input className="input" type="number" min={10} max={100000} value={settings.limits.maxRequestsPerTask} onChange={(e) => setLimit('maxRequestsPerTask', Number(e.target.value))} /><span className="field-hint">Total scoped HTTP requests (agent + browser proxy + adapters).</span></div>
              <div className="field"><label>Max requests per host</label><input className="input" type="number" min={5} max={50000} value={settings.limits.maxRequestsPerHost} onChange={(e) => setLimit('maxRequestsPerHost', Number(e.target.value))} /></div>
              <div className="field"><label>Max concurrent requests per host</label><input className="input" type="number" min={1} max={64} value={settings.limits.maxConcurrentPerHost} onChange={(e) => setLimit('maxConcurrentPerHost', Number(e.target.value))} /></div>
              <div className="field"><label>Requests per second (per task)</label><input className="input" type="number" min={1} max={500} value={settings.limits.requestsPerSecond} onChange={(e) => setLimit('requestsPerSecond', Number(e.target.value))} /><span className="field-hint">Token-bucket sustained rate; burst allowance below.</span></div>
              <div className="field"><label>Burst requests</label><input className="input" type="number" min={1} max={500} value={settings.limits.burstRequests} onChange={(e) => setLimit('burstRequests', Number(e.target.value))} /></div>
              <div className="field"><label>Max raw response bytes</label><input className="input" type="number" min={1024} max={67108864} value={settings.limits.maxResponseBytes} onChange={(e) => setLimit('maxResponseBytes', Number(e.target.value))} /><span className="field-hint">Hard cap while reading response bytes (~{Math.round(settings.limits.maxResponseBytes / 1024 / 1024 * 10) / 10} MB).</span></div>
              <div className="field"><label>Max decompressed bytes</label><input className="input" type="number" min={1024} max={134217728} value={settings.limits.maxDecompressedBytes} onChange={(e) => setLimit('maxDecompressedBytes', Number(e.target.value))} /><span className="field-hint">Bounds gzip/deflate/br decompression bombs (~{Math.round(settings.limits.maxDecompressedBytes / 1024 / 1024 * 10) / 10} MB).</span></div>
              <div className="field"><label>Max tool calls per task</label><input className="input" type="number" min={10} max={100000} value={settings.limits.maxToolCalls} onChange={(e) => setLimit('maxToolCalls', Number(e.target.value))} /></div>
              <div className="field"><label>Max external tool runs</label><input className="input" type="number" min={0} max={500} value={settings.limits.maxExternalToolRuns} onChange={(e) => setLimit('maxExternalToolRuns', Number(e.target.value))} /><span className="field-hint">Total confined adapter executions (nuclei, ffuf, semgrep, ...).</span></div>
              <div className="field"><label>External tool timeout (seconds)</label><input className="input" type="number" min={5} max={900} value={settings.limits.externalToolTimeoutSeconds} onChange={(e) => setLimit('externalToolTimeoutSeconds', Number(e.target.value))} /></div>
            </div>
          </div>

          <div className="card card-pad">
            <div className="section-title"><Icon name="sliders" size={14} /> Defaults for new tasks</div>
            <div className="form-grid">
              <div className="field"><label>Default profile</label><select className="input" value={settings.defaultProfile} onChange={(e) => setValue('defaultProfile', e.target.value as AppSettings['defaultProfile'])}>{TASK_PROFILES.map((p) => <option key={p} value={p}>{p}</option>)}</select></div>
              <div className="field"><label>Default max turns</label><input className="input" type="number" min={1} max={500} value={settings.defaultMaxTurns} onChange={(e) => setValue('defaultMaxTurns', Number(e.target.value))} /></div>
              <div className="field"><label>Default timeout (seconds)</label><input className="input" type="number" min={30} max={86400} value={settings.defaultTimeoutSeconds} onChange={(e) => setValue('defaultTimeoutSeconds', Number(e.target.value))} /></div>
              <div className="field"><label>Default autonomy</label><select className="input" value={settings.defaultAutonomy ?? 'guided'} onChange={(e) => setValue('defaultAutonomy', e.target.value as AppSettings['defaultAutonomy'])}><option value="guided">guided</option><option value="autonomous">autonomous</option></select><span className="field-hint">Chat-created hunts always use autonomous unless the operator asks for guided mode.</span></div>
            </div>
            <div className="row mt-16"><button className="btn btn-primary" onClick={save} disabled={saving}>{saving ? <span className="spinner" /> : <Icon name="check" size={15} />}Save settings</button></div>
          </div>
        </div>

        <div className="stack">
          <div className="card card-pad">
            <div className="section-title"><Icon name="info" size={14} /> Server &amp; runtime</div>
            {system ? (
              <dl className="kv">
                <dt>Version</dt><dd>DRIFT v{system.version}</dd>
                <dt>Server URL</dt><dd className="mono small break">{system.baseUrl}</dd>
                <dt>Platform</dt><dd>{system.platform}/{system.arch} · Node {system.node}</dd>
                <dt>Pi harness</dt><dd>v{system.piVersion} (MIT) — spawned per agent role</dd>
                <dt>Data directory</dt><dd className="mono tiny break">{system.dataDir}</dd>
                <dt>Browser</dt><dd>{system.browser.available ? <span style={{ color: 'var(--green)' }}>available</span> : <span style={{ color: 'var(--accent)' }}>not found</span>}<div className="mono tiny break muted">{system.browser.executable ?? 'Install Chromium/Chrome/Edge or set DRIFT_BROWSER_PATH'}</div></dd>
                <dt>Providers</dt><dd>{system.providers.configured}/{system.providers.total} configured</dd>
                <dt>Active agents</dt><dd>{system.activeRuns}</dd>
                <dt>Pending approvals</dt><dd>{system.pendingApprovals}</dd>
                <dt>Uptime</dt><dd>{Math.floor(system.uptimeSeconds / 60)}m {system.uptimeSeconds % 60}s</dd>
              </dl>
            ) : <LoadingBlock />}
            <div className="divider" />
            <div className="small muted">API token file (CLI reads it automatically; never exposed to agents or reports):</div>
            <div className="code-block mt-8">{system?.apiTokenFile ?? '—'}</div>
            <div className="row wrap mt-12"><Link to="/providers" className="btn btn-secondary btn-sm"><Icon name="providers" size={14} />Manage providers</Link><Link to="/audit" className="btn btn-ghost btn-sm"><Icon name="audit" size={14} />Audit log</Link></div>
          </div>
          <div className="card card-pad">
            <div className="section-title"><Icon name="terminal" size={14} /> CLI equivalents</div>
            <div className="code-block">drift providers set-key &lt;id&gt;{'\n'}drift providers test &lt;id&gt;{'\n'}drift doctor{'\n'}drift status</div>
            <div className="small muted mt-8">Settings, provider keys, tasks and findings are shared instantly between this dashboard and the terminal.</div>
          </div>
          <div className="card card-pad">
            <div className="section-title"><Icon name="lock" size={14} /> Security posture</div>
            <ul className="small muted" style={{ paddingLeft: 18, display: 'flex', flexDirection: 'column', gap: 6 }}>
              <li>Server binds to {system?.host ?? '127.0.0.1'} by default; API requires a bearer token or same-site session cookie plus CSRF header.</li>
              <li>Provider keys are encrypted with AES-256-GCM; the master key lives in the private data directory.</li>
              <li>Agents never receive a shell; all network access runs through the scope-enforcing gateway.</li>
              <li>Reports are never auto-submitted to external platforms.</li>
            </ul>
          </div>
        </div>
      </div>
    </div>
  );
}
