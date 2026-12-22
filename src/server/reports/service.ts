import fs from 'node:fs';
import path from 'node:path';
import { createHash } from 'node:crypto';
import type { CoverageSummary, Finding, FindingEvidence, Project, Report, Task, TaskReachability } from '../../shared/types.js';
import { VERSION } from '../../shared/types.js';
import { newId, nowIso, redactText, redactUrl, sha256 } from '../crypto.js';
import type { RuntimePaths } from '../config.js';
import type { EventBus } from '../events.js';
import { FindingRepo } from '../repositories/findings.js';
import { ProjectRepo } from '../repositories/projects.js';
import { ReportRepo } from '../repositories/reports.js';
import { AuditRepo } from '../repositories/settings.js';
import type { CoverageRepo } from '../repositories/coverage.js';
import { TaskRepo } from '../repositories/tasks.js';
import { ScopeEngine } from '../scope.js';
import { checkArtifactPathContained } from '../services/evidence-analysis.js';

export interface ReportServiceDeps {
  paths: RuntimePaths;
  reports: ReportRepo;
  projects: ProjectRepo;
  tasks: TaskRepo;
  findings: FindingRepo;
  bus: EventBus;
  audit: AuditRepo;
  coverage?: CoverageRepo;
  reachability?: { get(taskId: string): TaskReachability | null };
}

export interface EvidenceModel {
  id: string;
  kind: string;
  title: string;
  content: string;
  artifactId: string | null;
  trafficId: string | null;
  imageDataUri: string | null;
  sha256: string;
}

export interface FindingModel extends Omit<Finding, 'evidence'> {
  evidence: EvidenceModel[];
}

export interface ReportModel {
  title: string;
  generatedAt: string;
  platform: { name: string; version: string };
  project: Pick<Project, 'id' | 'name' | 'client' | 'description'>;
  task: Task | null;
  scopeLines: string[];
  authorizationNote: string;
  authorized: boolean;
  goal: string;
  profile: string;
  instructions: string;
  summary: {
    total: number;
    byVerification: Record<string, number>;
    bySeverity: Record<string, number>;
    confirmedOrPotential: number;
  };
  coverage: { summary: string; tests: string[]; unresolved: string[]; ledger?: { totalCells: number; closedCells: number; waivedCells: number; openCells: number; parameterTotal: number; parameterTested: number; parameterUntested: string[]; byLocation: Record<string, number>; byAuthState: Record<string, number>; parameterGaps: Array<{ endpoint: string; method: string; parameter: string; location: string; missingClasses: string[]; missingAuthStates: string[]; reason: string }>; gaps: Array<{ endpoint: string; method: string; missingClasses: string[]; missingParameters?: string[] }> } };
  tasksSummary: Array<{ id: string; title: string; kind: string; status: string; model: string; turns: number; findings: number }>;
  reachability?: TaskReachability | null;
  tasksReachability?: Array<{ taskId: string; title: string; method: string; status: string; publicUrl: string | null; publicUrlConfigured: boolean; failureReason: string; createdAt: string; updatedAt: string }>;
  findings: FindingModel[];
  falsified: FindingModel[];
}

function safeRedact(input: string, max = 8000): string {
  const redacted = redactText(input ?? '');
  return redacted.length > max ? redacted.slice(0, max) + `\n…[truncated ${redacted.length - max} chars]` : redacted;
}

function slugify(s: string): string {
  return s.toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-+|-+$/g, '').slice(0, 50) || 'report';
}

function esc(s: unknown): string {
  return String(s ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

function codeBlock(text: string, lang = ''): string {
  const fence = text.includes('```') ? '~~~~' : '```';
  return `${fence}${lang}\n${text}\n${fence}`;
}

function redactDeep(value: unknown, maxString = 4000, depth = 0): unknown {
  if (depth > 6) return '[depth]';
  if (typeof value === 'string') return safeRedact(value, maxString);
  if (Array.isArray(value)) return value.slice(0, 100).map((v) => redactDeep(v, maxString, depth + 1));
  if (value && typeof value === 'object') {
    const out: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(value as Record<string, unknown>)) out[k] = /password|secret|token|api_?key|authorization|cookie/i.test(k) ? '[REDACTED]' : redactDeep(v, maxString, depth + 1);
    return out;
  }
  return value;
}

export function buildReportModel(input: { project: Project; task: Task | null; findings: Finding[]; tasks: Task[]; findingRepo: FindingRepo; taskRepo: TaskRepo; title: string; artifactRoot?: string; coverageSummary?: CoverageSummary; reachability?: TaskReachability | null; tasksReachability?: Array<{ taskId: string; title: string; method: string; status: string; publicUrl: string | null; publicUrlConfigured: boolean; failureReason: string; createdAt: string; updatedAt: string }> }): ReportModel {
  const { project, task, findings, tasks, findingRepo, taskRepo, title } = input;
  const models: FindingModel[] = findings.map((f) => {
    const evidence: EvidenceModel[] = f.evidence.map((e) => {
      let imageDataUri: string | null = null;
      if (e.kind === 'screenshot' && e.artifactId) {
        const row = findingRepo.getEvidenceRow(e.id);
        if (row?.file_path) {
          try {
            const checked = checkArtifactPathContained(row.file_path, input.artifactRoot ? [input.artifactRoot] : []);
            if (checked.allowed && checked.realPath) {
              const stat = fs.statSync(checked.realPath);
              if (stat.isFile() && stat.size <= 1.5 * 1024 * 1024) imageDataUri = 'data:image/png;base64,' + fs.readFileSync(checked.realPath).toString('base64');
            }
          } catch {
            /* ignore missing/rejected image */
          }
        }
      }
      const content = e.kind === 'traffic' ? safeRedact(e.contentText ?? '', 12000) : e.contentText ? safeRedact(e.contentText, 4000) : `Screenshot artifact ${e.artifactId ?? ''}`;
      return { id: e.id, kind: e.kind, title: e.title, content, artifactId: e.artifactId, trafficId: e.trafficId, imageDataUri, sha256: e.sha256 };
    });
    return {
      ...f,
      title: safeRedact(f.title, 300),
      parameter: safeRedact(f.parameter, 200),
      description: safeRedact(f.description, 12000),
      impact: safeRedact(f.impact, 6000),
      remediation: safeRedact(f.remediation, 6000),
      endpoint: redactUrl(f.endpoint),
      reproductionSteps: f.reproductionSteps.map((s) => safeRedact(s, 2000)),
      request: redactDeep(f.request, 4000) as Record<string, unknown> | null,
      response: redactDeep(f.response, 4000) as Record<string, unknown> | null,
      verification: redactDeep(f.verification, 4000) as Record<string, unknown> | null,
      evidence,
      verifications: (f.verifications ?? []).map((v) => ({ ...v, reasoning: safeRedact(v.reasoning, 6000), evidence: redactDeep(v.evidence, 2000) as Record<string, unknown> })),
      retests: (f.retests ?? []).map((r) => ({ ...r, summary: safeRedact(r.summary, 3000), reasoning: safeRedact(r.reasoning, 6000), notes: safeRedact(r.notes, 1000), evidence: redactDeep(r.evidence, 2000) as Record<string, unknown>, comparison: redactDeep(r.comparison, 2000) as Record<string, unknown> | null })),
    };
  });
  const byVerification: Record<string, number> = {};
  const bySeverity: Record<string, number> = {};
  for (const f of models) {
    byVerification[f.verificationStatus] = (byVerification[f.verificationStatus] ?? 0) + 1;
    bySeverity[f.severity] = (bySeverity[f.severity] ?? 0) + 1;
  }
  const visible = models.filter((f) => f.verificationStatus !== 'falsified');
  const falsified = models.filter((f) => f.verificationStatus === 'falsified');
  let finishSummary = '';
  const tests: string[] = [];
  const unresolved: string[] = [];
  if (task) {
    finishSummary = safeRedact(task.finishSummary || task.progressNote || '', 8000);
    const checkpoints = taskRepo.listCheckpoints(task.id, 100);
    const finish = checkpoints.find((c) => c.kind === 'finish');
    if (finish) {
      if (Array.isArray(finish.state.coverage)) tests.push(...finish.state.coverage.map(String));
      if (Array.isArray(finish.state.unresolved)) unresolved.push(...finish.state.unresolved.map(String));
    }
  }
  const scopeLines = task ? new ScopeEngine(task.scope).describe() : project.counts?.scopes ? [] : [];
  return {
    reachability: input.reachability ?? null,
    tasksReachability: input.tasksReachability,
    title: safeRedact(title, 300),
    generatedAt: nowIso(),
    platform: { name: 'DRIFT', version: VERSION },
    project: { id: project.id, name: safeRedact(project.name, 200), client: safeRedact(project.client, 200), description: safeRedact(project.description, 2000) },
    task: task
      ? {
          ...task,
          title: safeRedact(task.title, 300),
          target: safeRedact(task.target, 1000),
          finishSummary: safeRedact(task.finishSummary || '', 8000),
          instructions: safeRedact(task.instructions || '', 8000),
          goal: safeRedact(task.goal || '', 4000),
          authorizationNote: safeRedact(task.authorizationNote || '', 1000),
          progressNote: safeRedact(task.progressNote || '', 2000),
          pauseReason: safeRedact(task.pauseReason || '', 500),
          error: safeRedact(task.error || '', 2000),
          sessionFile: null,
        }
      : null,
    scopeLines,
    authorizationNote: safeRedact(task?.authorizationNote || '', 1000),
    authorized: Boolean(task?.authorized),
    goal: safeRedact(task?.goal || '', 4000),
    profile: task?.profile ?? 'project',
    instructions: safeRedact(task?.instructions || '', 8000),
    summary: {
      total: models.length,
      byVerification,
      bySeverity,
      confirmedOrPotential: (byVerification.confirmed ?? 0) + (byVerification.potential ?? 0),
    },
    coverage: {
      summary: finishSummary, tests: tests.map((t) => safeRedact(t, 500)), unresolved: unresolved.map((t) => safeRedact(t, 1000)),
      ...(input.coverageSummary ? { ledger: {
        totalCells: input.coverageSummary.total,
        closedCells: input.coverageSummary.closedCells ?? 0,
        waivedCells: input.coverageSummary.waivedCells ?? 0,
        openCells: input.coverageSummary.openCells ?? 0,
        parameterTotal: input.coverageSummary.parameters?.total ?? 0,
        parameterTested: input.coverageSummary.parameters?.tested ?? 0,
        parameterUntested: (input.coverageSummary.parameters?.untested ?? []).slice(0, 200),
        byLocation: input.coverageSummary.byLocation ?? {},
        byAuthState: input.coverageSummary.byAuthState ?? {},
        parameterGaps: (input.coverageSummary.parameterGaps ?? []).slice(0, 100).map((g) => ({ endpoint: g.endpoint, method: g.method, parameter: g.parameter, location: g.location, missingClasses: g.missingClasses, missingAuthStates: g.missingAuthStates, reason: safeRedact(g.reason, 400) })),
        gaps: input.coverageSummary.gaps.slice(0, 100).map((g) => ({ endpoint: g.endpoint, method: g.method, missingClasses: g.missingClasses, missingParameters: g.missingParameters })),
      } } : {}),
    },
    tasksSummary: tasks.map((t) => ({ id: t.id, title: t.title, kind: t.kind, status: t.status, model: t.model, turns: t.turns, findings: t.findingsCount ?? 0 })),
    findings: visible,
    falsified,
  };
}

// ---------------------------------------------------------------------------
// Markdown
// ---------------------------------------------------------------------------

function mdBadge(v: string): string {
  return v.toUpperCase();
}

function findingMarkdown(f: FindingModel, index: number): string {
  const lines: string[] = [];
  lines.push(`### ${index + 1}. ${f.title} (${f.id})`);
  lines.push('');
  lines.push(`| Field | Value |`);
  lines.push(`| --- | --- |`);
  lines.push(`| Severity | **${mdBadge(f.severity)}** |`);
  lines.push(`| Verification | **${mdBadge(f.verificationStatus)}**${f.verifiedAt ? ` (${f.verifiedAt})` : ''} |`);
  lines.push(`| Confidence | ${mdBadge(f.confidence)} |`);
  lines.push(`| Category | ${f.category} |`);
  lines.push(`| Endpoint | \`${f.method} ${f.endpoint}${f.parameter ? ` (${f.parameter})` : ''}\` |`);
  if (f.cvssScore !== null) lines.push(`| CVSS | ${f.cvssScore}${f.cvssVector ? ` (${f.cvssVector})` : ''} |`);
  lines.push(`| Triage status | ${f.status} |`);
  lines.push(`| Retest state | ${f.retestState} |`);
  if (f.duplicateOf) lines.push(`| Possible duplicate of | ${f.duplicateOf} |`);
  lines.push('');
  lines.push('**Description**');
  lines.push('');
  lines.push(f.description || '_(not provided)_');
  lines.push('');
  if (f.impact) {
    lines.push('**Security Impact**');
    lines.push('');
    lines.push(f.impact);
    lines.push('');
  }
  lines.push('**Reproduction Steps**');
  lines.push('');
  f.reproductionSteps.forEach((s, i) => lines.push(`${i + 1}. ${s}`));
  lines.push('');
  lines.push('**Evidence**');
  lines.push('');
  if (!f.evidence.length) lines.push('_No evidence recorded._');
  for (const e of f.evidence) {
    lines.push(`- **${e.kind}: ${e.title}**${e.trafficId ? ` (traffic ${e.trafficId})` : ''}${e.artifactId ? ` (artifact ${e.artifactId})` : ''}`);
    if (e.imageDataUri) lines.push(`  - Screenshot embedded in HTML version of this report (artifact ${e.artifactId}, sha256 ${e.sha256}).`);
    else if (e.kind === 'traffic') {
      lines.push('');
      lines.push(codeBlock(e.content, 'http'));
      lines.push('');
    } else if (e.content) {
      lines.push('');
      lines.push(codeBlock(e.content, 'text'));
      lines.push('');
    }
  }
  lines.push('');
  const latest = f.verifications?.find((v) => v.kind !== 'retest') ?? f.verifications?.[0];
  if (latest) {
    lines.push('**Independent Verification**');
    lines.push('');
    lines.push(`- Verdict: **${mdBadge(latest.verdict)}** (${latest.confidence} confidence), round ${latest.round}, ${latest.kind}, ${latest.createdAt}`);
    lines.push(`- Reasoning: ${latest.reasoning}`);
    const ev = latest.evidence as Record<string, unknown>;
    if (ev?.notes) lines.push(`- Verifier notes: ${safeRedact(String(ev.notes), 3000)}`);
    if (Array.isArray(ev?.traffic_ids) && ev.traffic_ids.length) lines.push(`- Fresh verifier traffic: ${ev.traffic_ids.join(', ')}`);
    if (Array.isArray(ev?.artifact_ids) && ev.artifact_ids.length) lines.push(`- Fresh verifier artifacts: ${ev.artifact_ids.join(', ')}`);
    lines.push('');
  }
  if (f.retests?.length) {
    lines.push('**Retest History**');
    lines.push('');
    for (const r of f.retests) {
      lines.push(`- Attempt ${r.attempt} (${r.createdAt}) — **${r.verdict ? mdBadge(r.verdict) : r.status.toUpperCase()}**${r.summary ? `: ${r.summary}` : ''}`);
      if (r.reasoning) lines.push(`  - Reasoning: ${safeRedact(r.reasoning, 6000)}`);
      const ev = (r.evidence ?? {}) as Record<string, unknown>;
      if (ev?.notes) lines.push(`  - Retest notes: ${safeRedact(String(ev.notes), 2000)}`);
      if (Array.isArray(ev?.traffic_ids) && ev.traffic_ids.length) lines.push(`  - Fresh retest traffic: ${(ev.traffic_ids as unknown[]).map(String).join(', ')}`);
      if (Array.isArray(ev?.artifact_ids) && ev.artifact_ids.length) lines.push(`  - Fresh retest artifacts: ${(ev.artifact_ids as unknown[]).map(String).join(', ')}`);
    }
    lines.push('');
  }
  if (f.remediation) {
    lines.push('**Remediation**');
    lines.push('');
    lines.push(f.remediation);
    lines.push('');
  }
  lines.push('---');
  lines.push('');
  return lines.join('\n');
}

export function renderMarkdown(m: ReportModel): string {
  const lines: string[] = [];
  lines.push(`# ${m.title}`);
  lines.push('');
  lines.push(`**Project:** ${m.project.name}${m.project.client ? ` · **Client:** ${m.project.client}` : ''}  `);
  if (m.task) lines.push(`**Task:** ${m.task.title} (${m.task.id}, ${m.task.kind}, ${m.task.status})  `);
  lines.push(`**Generated:** ${m.generatedAt} · **Platform:** ${m.platform.name} v${m.platform.version}  `);
  lines.push(`**Classification:** Confidential — Authorized security assessment`);
  lines.push('');
  lines.push('## 1. Executive Summary');
  lines.push('');
  lines.push(`This report documents the results of an authorized security assessment${m.task ? ` of **${m.task.target || 'the in-scope targets'}**` : ` for **${m.project.name}**`}. ${m.summary.total} finding${m.summary.total === 1 ? '' : 's'} were recorded and independently verified where possible.`);
  lines.push('');
  const v = m.summary.byVerification;
  lines.push(`| Confirmed | Potential | Inconclusive | Falsified | Pending verification |`);
  lines.push(`| ---: | ---: | ---: | ---: | ---: |`);
  lines.push(`| ${v.confirmed ?? 0} | ${v.potential ?? 0} | ${v.inconclusive ?? 0} | ${v.falsified ?? 0} | ${v.pending ?? 0} |`);
  lines.push('');
  const s = m.summary.bySeverity;
  lines.push(`**Non-falsified findings by severity:** Critical ${s.critical ?? 0} · High ${s.high ?? 0} · Medium ${s.medium ?? 0} · Low ${s.low ?? 0} · Info ${s.info ?? 0}`);
  lines.push('');
  if (m.coverage.summary) {
    lines.push('**Assessment summary from the executing agent:**');
    lines.push('');
    lines.push(m.coverage.summary);
    lines.push('');
  }
  lines.push('> Verification legend: **CONFIRMED** = independently reproduced with fresh evidence; **POTENTIAL** = plausible but impact not fully proven; **INCONCLUSIVE** = could not be meaningfully tested; **FALSIFIED** = tested and not reproducible or not a security issue. Falsified items are listed separately in the appendix and are not counted as vulnerabilities.');
  lines.push('');
  lines.push('## 2. Scope and Authorization');
  lines.push('');
  if (m.scopeLines.length) {
    lines.push('Authorized scope:');
    lines.push('');
    for (const sc of m.scopeLines) lines.push(`- \`${sc}\``);
    lines.push('');
  } else {
    lines.push('Scope is defined at project/task level in DRIFT.');
    lines.push('');
  }
  lines.push(`- Authorization attested: **${m.authorized ? 'yes' : 'no'}**`);
  if (m.authorizationNote) lines.push(`- Authorization note: ${m.authorizationNote}`);
  if (m.task) lines.push(`- State-changing actions: ${m.task.allowDestructive ? 'pre-approved for this task' : 'required per-action operator approval'}`);
  lines.push('- Every network action was enforced server-side against this scope; out-of-scope requests were blocked.');
  lines.push('');
  lines.push('## 3. Methodology and Coverage');
  lines.push('');
  if (m.task) {
    lines.push(`- Task profile: **${m.profile}**`);
    if (m.goal) lines.push(`- Goal: ${m.goal}`);
    lines.push(`- Agent/model: ${m.task.currentAgent || 'Pi assessment agent'} · model \`${m.task.model || 'n/a'}\` · turns ${m.task.turns} · provider tokens in/out ${m.task.tokensIn}/${m.task.tokensOut}`);
    lines.push(`- Started: ${m.task.startedAt ?? 'n/a'} · Ended: ${m.task.endedAt ?? 'n/a'}`);
    if (m.instructions) {
      lines.push('');
      lines.push('Operator instructions:');
      lines.push('');
      lines.push(codeBlock(m.instructions, 'text'));
    }
  } else {
    lines.push(`Project-wide report covering ${m.tasksSummary.length} task(s).`);
  }
  lines.push('');
  if (m.coverage.tests.length) {
    lines.push('Tests and coverage reported by the executing agent:');
    lines.push('');
    for (const t of m.coverage.tests) lines.push(`- ${t}`);
    lines.push('');
  }
  if (m.coverage.ledger) {
    const l = m.coverage.ledger;
    lines.push('Coverage ledger (parameter / location / identity / auth-state aware):');
    lines.push('');
    lines.push(`- Cells: **${l.totalCells}** total · **${l.closedCells}** closed with evidence/waiver · **${l.waivedCells}** waived · **${l.openCells}** open parameter/auth-state obligations`);
    lines.push(`- Parameters: **${l.parameterTested}/${l.parameterTotal}** tested${l.parameterUntested.length ? ` (untested: ${l.parameterUntested.slice(0, 25).join(', ')}${l.parameterUntested.length > 25 ? ', …' : ''})` : ''}`);
    if (Object.keys(l.byLocation).length) lines.push(`- Locations: ${Object.entries(l.byLocation).map(([k, n]) => `${k}=${n}`).join(', ')}`);
    if (Object.keys(l.byAuthState).length) lines.push(`- Auth states: ${Object.entries(l.byAuthState).map(([k, n]) => `${k}=${n}`).join(', ')}`);
    if (l.parameterGaps.length) {
      lines.push('');
      lines.push('Open parameter-level coverage gaps:');
      lines.push('');
      for (const g of l.parameterGaps.slice(0, 25)) lines.push(`- ${g.method} ${g.endpoint} \`${g.parameter}\` (${g.location || 'unspecified'}) — missing ${g.missingClasses.join(', ')}${g.missingAuthStates.length ? `; missing auth states: ${g.missingAuthStates.join(', ')}` : ''}`);
      if (l.parameterGaps.length > 25) lines.push(`- … ${l.parameterGaps.length - 25} more parameter gap(s) in the coverage ledger`);
    } else if (l.gaps.length) {
      lines.push('');
      for (const g of l.gaps.slice(0, 15)) lines.push(`- ${g.method} ${g.endpoint} — missing ${g.missingClasses.join(', ')}`);
    }
    lines.push('');
  }
  if (m.coverage.unresolved.length) {
    lines.push('Known limitations / unresolved areas:');
    lines.push('');
    for (const t of m.coverage.unresolved) lines.push(`- ${t}`);
    lines.push('');
  }
  if (!m.task && m.tasksSummary.length) {
    lines.push('Tasks included:');
    lines.push('');
    lines.push('| Task | Kind | Status | Model | Turns | Findings |');
    lines.push('| --- | --- | --- | --- | ---: | ---: |');
    for (const t of m.tasksSummary) lines.push(`| ${t.id} — ${t.title.replace(/\|/g, '\\|')} | ${t.kind} | ${t.status} | ${t.model} | ${t.turns} | ${t.findings} |`);
    lines.push('');
  }
  if (m.reachability) {
    const r = m.reachability;
    lines.push('OAST reachability and blind-channel proof capability:');
    lines.push('');
    lines.push(`- Provisioning method: **${r.method}** · status: **${r.status}** · public URL configured: **${r.publicUrlConfigured ? 'yes' : 'no'}** · public URL: ${r.publicUrl ? `\`${r.publicUrl}\`` : '_not available_'}`);
    lines.push(`- Provisioning timestamps: created ${r.createdAt} · updated ${r.updatedAt}`);
    if (r.failureReason) lines.push(`- Provisioning/fallback detail: ${r.failureReason}`);
    if (r.status === 'degraded' || (r.status !== 'local' && !r.publicUrlConfigured)) {
      lines.push('- **Capability degraded:** no public OAST callback URL was available for this non-local target. Blind-channel vulnerability classes (SSRF, XXE, command injection, SSTI, XSS, SQLi) may remain inconclusive without a public URL; configure `oastPublicUrl` / `DRIFT_OAST_PUBLIC_URL`, install `cloudflared`, or provide `NGROK_AUTHTOKEN` with the ngrok CLI.');
    } else if (r.method === 'manual') {
      lines.push('- Reachability was configured manually (automatic provisioning was unavailable); blind-channel evidence depends on that operator-configured public URL.');
    } else if (r.method === 'local') {
      lines.push('- Target was local; the built-in local OAST collaborators were used directly without a public tunnel.');
    }
    lines.push('');
  }
  if (!m.task && m.tasksReachability?.length) {
    lines.push('OAST reachability provisioning metadata:');
    lines.push('');
    lines.push('| Task | Method | Status | Public URL | Public URL configured | Failure/reason | Updated |');
    lines.push('| --- | --- | --- | --- | --- | --- | --- |');
    for (const r of m.tasksReachability) lines.push(`| ${r.taskId} — ${String(r.title).replace(/\|/g, '\\|')} | ${r.method} | ${r.status} | ${r.publicUrl ? `\`${r.publicUrl}\`` : '—'} | ${r.publicUrlConfigured ? 'yes' : 'no'} | ${String(r.failureReason || '—').replace(/\|/g, '\\|')} | ${r.updatedAt} |`);
    lines.push('');
  }
  lines.push('Automated verification: candidate findings were handed to an independent verifier agent with fresh context, which had to reproduce the issue and attach evidence captured in its own run. The verifier never saw the assessment agent\'s private reasoning and could not modify findings.');
  lines.push('');
  lines.push('## 4. Findings Summary');
  lines.push('');
  if (!m.findings.length) {
    lines.push('_No non-falsified findings were recorded._');
    lines.push('');
  } else {
    lines.push('| # | Finding | Severity | Verification | Retest | Endpoint |');
    lines.push('| ---: | --- | --- | --- | --- | --- |');
    m.findings.forEach((f, i) => lines.push(`| ${i + 1} | ${f.id} — ${f.title.replace(/\|/g, '\\|')} | ${mdBadge(f.severity)} | ${mdBadge(f.verificationStatus)} | ${f.retestState} | \`${f.method} ${f.endpoint.replace(/\|/g, '\\|')}\` |`));
    lines.push('');
  }
  lines.push('## 5. Detailed Findings');
  lines.push('');
  if (!m.findings.length) {
    lines.push('No findings to detail. See Appendix A for falsified candidates and methodology notes.');
    lines.push('');
  } else {
    m.findings.forEach((f, i) => lines.push(findingMarkdown(f, i)));
  }
  lines.push('## 6. Appendix');
  lines.push('');
  lines.push('### A. Falsified and not-reproduced candidates');
  lines.push('');
  if (!m.falsified.length) {
    lines.push('_None._');
    lines.push('');
  } else {
    for (const f of m.falsified) {
      const vlatest = f.verifications?.find((v) => v.kind !== 'retest') ?? f.verifications?.[0];
      lines.push(`- **${f.id} — ${f.title}** (${f.severity}, ${f.category}, \`${f.method} ${f.endpoint}\`): **FALSIFIED**. ${vlatest ? `Verifier reasoning: ${vlatest.reasoning}` : 'Not reproduced during verification.'}`);
    }
    lines.push('');
  }
  lines.push('### B. Report Notes');
  lines.push('');
  lines.push(`- Generated by ${m.platform.name} v${m.platform.version} at ${m.generatedAt}.`);
  lines.push('- Sensitive header values are redacted in captured evidence. Free-text fields are passed through best-effort secret redaction.');
  lines.push('- This report was generated locally. Nothing was submitted to any bug bounty platform or external party.');
  lines.push('');
  return lines.join('\n');
}

// ---------------------------------------------------------------------------
// HTML
// ---------------------------------------------------------------------------

const REPORT_CSS = `
:root{--ink:#121316;--muted:#666a72;--line:#dcd9cf;--bg:#f2f0e9;--card:#fff;--accent:#15171a;--accent-2:#3a3d42;--lime:#c9f23a;--critical:#b42318;--high:#d14316;--medium:#a15c07;--low:#175cd3;--info:#475467;--ok:#067647;--danger:#b42318;--pending:#5b48c9}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--ink);font:14px/1.6 -apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,Helvetica,Arial,sans-serif}
.wrap{max-width:1040px;margin:0 auto;padding:32px 24px 80px}
.cover{background:#101215;color:#f3f1ea;border-radius:4px;padding:38px 40px 32px;margin-bottom:26px;border-top:4px solid var(--lime);position:relative;overflow:hidden}
.cover .brand{font-size:12px;letter-spacing:.24em;text-transform:uppercase;color:#c9f23a;font-weight:700}
.cover h1{font-size:34px;line-height:1.08;margin:16px 0 18px;font-weight:750;letter-spacing:-.035em;max-width:820px}
.cover .meta{display:flex;flex-wrap:wrap;gap:8px 22px;color:#9fa3aa;font-size:12px}.cover .meta b{color:#f3f1ea;text-transform:uppercase;font-size:10px;letter-spacing:.12em;margin-right:4px}
.card{background:var(--card);border:1px solid var(--line);border-radius:4px;padding:26px 30px;margin:0 0 18px}
h2{font-size:12px;letter-spacing:.14em;text-transform:uppercase;margin:4px 0 16px;padding-bottom:10px;border-bottom:1px solid var(--ink);color:var(--ink)}
h3{font-size:17px;margin:4px 0 12px}
p{margin:0 0 12px}ul,ol{margin:0 0 12px;padding-left:22px}li{margin:3px 0}
code{font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;font-size:12.5px;background:#eef1f5;border-radius:4px;padding:1px 5px;overflow-wrap:anywhere}
pre{background:#0b1220;color:#e2e8f0;padding:14px 16px;border-radius:10px;overflow:auto;font:12px/1.55 ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;white-space:pre-wrap;overflow-wrap:anywhere;margin:8px 0 14px}
table{width:100%;border-collapse:collapse;margin:8px 0 16px;font-size:13px}th,td{text-align:left;padding:8px 10px;border-bottom:1px solid var(--line);vertical-align:top}th{color:var(--muted);font-size:11px;text-transform:uppercase;letter-spacing:.06em;background:#f9fafb}
.stats{display:grid;grid-template-columns:repeat(auto-fit,minmax(120px,1fr));gap:10px;margin:10px 0 16px}
.stat{border:1px solid var(--line);border-radius:10px;padding:12px 14px;background:#fafbfc}.stat .n{font-size:24px;font-weight:750;line-height:1.1}.stat .l{font-size:11px;text-transform:uppercase;letter-spacing:.06em;color:var(--muted);margin-top:4px}
.badge{display:inline-block;font-size:11px;font-weight:700;letter-spacing:.04em;padding:2px 8px;border-radius:999px;border:1px solid transparent;white-space:nowrap}
.b-critical{background:#fef3f2;color:var(--critical);border-color:#fecdca}.b-high{background:#fff4ed;color:var(--high);border-color:#f9dbaf}.b-medium{background:#fffaeb;color:var(--medium);border-color:#fedf89}.b-low{background:#eff8ff;color:var(--low);border-color:#b2ddff}.b-info{background:#f2f4f7;color:var(--info);border-color:#e4e7ec}.b-confirmed{background:#ecfdf3;color:var(--ok);border-color:#abefc6}.b-potential{background:#fffaeb;color:var(--medium);border-color:#fedf89}.b-inconclusive{background:#f4f3ff;color:var(--pending);border-color:#d9d6fe}.b-falsified{background:#fef3f2;color:var(--danger);border-color:#fecdca}.b-pending{background:#f2f4f7;color:var(--info);border-color:#e4e7ec}.b-neutral{background:#f2f4f7;color:#344054;border-color:#e4e7ec}
.finding{border:1px solid var(--line);border-radius:4px;margin:0 0 20px;overflow:hidden}.finding-head{padding:16px 20px;background:#f9fafb;border-bottom:1px solid var(--line);display:flex;justify-content:space-between;gap:12px;align-items:flex-start;flex-wrap:wrap}.finding-head h3{margin:0}.finding-body{padding:18px 20px}
.kv{display:grid;grid-template-columns:170px 1fr;gap:6px 14px;margin:0 0 14px;font-size:13px}.kv dt{color:var(--muted)}.kv dd{margin:0}
.label{font-size:11px;text-transform:uppercase;letter-spacing:.07em;color:var(--muted);font-weight:700;margin:16px 0 6px}
.note{background:#f7f9ec;border-left:3px solid #6b8f00;padding:10px 14px;border-radius:3px;margin:10px 0 16px;font-size:13px;color:#2f3a12}
.evidence{border:1px solid var(--line);border-radius:10px;padding:12px 14px;margin:0 0 12px;background:#fff}.evidence .et{font-weight:650;font-size:13px;margin-bottom:4px}
img.shot{max-width:100%;border:1px solid var(--line);border-radius:8px;margin:8px 0}
.small{font-size:12px;color:var(--muted)}.muted{color:var(--muted)}
footer{text-align:left;color:var(--muted);font-size:11px;letter-spacing:.08em;text-transform:uppercase;margin-top:28px;border-top:1px solid var(--line);padding-top:14px}
@media print{body{background:#fff}.wrap{padding:0;max-width:none}.card,.finding{break-inside:avoid;border-color:#ccc}.cover{border-radius:0}}
`;

function badge(value: string, kind: 'severity' | 'verification' | 'neutral'): string {
  const v = String(value ?? '').toLowerCase();
  if (kind === 'severity') return `<span class="badge b-${['critical', 'high', 'medium', 'low', 'info'].includes(v) ? v : 'info'}">${esc(v.toUpperCase())}</span>`;
  if (kind === 'verification') return `<span class="badge b-${['confirmed', 'potential', 'inconclusive', 'falsified', 'pending'].includes(v) ? v : 'pending'}">${esc(v.toUpperCase())}</span>`;
  return `<span class="badge b-neutral">${esc(v)}</span>`;
}

function findingHtml(f: FindingModel, index: number): string {
  const parts: string[] = [];
  parts.push(`<section class="finding" id="${esc(f.id)}">`);
  parts.push(`<div class="finding-head"><div><div class="small">FINDING ${index + 1} · ${esc(f.id)}</div><h3>${esc(f.title)}</h3></div><div>${badge(f.severity, 'severity')} ${badge(f.verificationStatus, 'verification')}${f.retestState !== 'none' ? ` ${badge('retest: ' + f.retestState, 'neutral')}` : ''}</div></div>`);
  parts.push('<div class="finding-body">');
  parts.push('<dl class="kv">');
  parts.push(`<dt>Endpoint</dt><dd><code>${esc(f.method)} ${esc(f.endpoint)}${f.parameter ? ` (${esc(f.parameter)})` : ''}</code></dd>`);
  parts.push(`<dt>Category</dt><dd>${esc(f.category)}</dd>`);
  parts.push(`<dt>Confidence</dt><dd>${esc(f.confidence)}</dd>`);
  if (f.cvssScore !== null) parts.push(`<dt>CVSS</dt><dd>${esc(f.cvssScore)} ${f.cvssVector ? `<code>${esc(f.cvssVector)}</code>` : ''}</dd>`);
  parts.push(`<dt>Triage status</dt><dd>${esc(f.status)}</dd>`);
  parts.push(`<dt>Retest state</dt><dd>${esc(f.retestState)}</dd>`);
  if (f.duplicateOf) parts.push(`<dt>Possible duplicate of</dt><dd>${esc(f.duplicateOf)}</dd>`);
  parts.push('</dl>');
  parts.push(`<div class="label">Description</div><p>${esc(f.description).replace(/\n/g, '<br>')}</p>`);
  if (f.impact) parts.push(`<div class="label">Security impact</div><p>${esc(f.impact).replace(/\n/g, '<br>')}</p>`);
  parts.push('<div class="label">Reproduction steps</div><ol>' + f.reproductionSteps.map((s) => `<li>${esc(s)}</li>`).join('') + '</ol>');
  parts.push('<div class="label">Evidence</div>');
  if (!f.evidence.length) parts.push('<p class="muted">No evidence recorded.</p>');
  for (const e of f.evidence) {
    parts.push('<div class="evidence">');
    parts.push(`<div class="et">${esc(e.kind.toUpperCase())} — ${esc(e.title)}</div>`);
    if (e.trafficId || e.artifactId) parts.push(`<div class="small">${e.trafficId ? `traffic ${esc(e.trafficId)}` : ''}${e.artifactId ? `artifact ${esc(e.artifactId)}` : ''} · sha256 ${esc(e.sha256.slice(0, 16))}…</div>`);
    if (e.imageDataUri) parts.push(`<img class="shot" alt="${esc(e.title)}" src="${e.imageDataUri}">`);
    else if (e.content) parts.push(`<pre>${esc(e.content)}</pre>`);
    parts.push('</div>');
  }
  const latest = f.verifications?.find((v) => v.kind !== 'retest') ?? f.verifications?.[0];
  if (latest) {
    parts.push('<div class="label">Independent verification</div>');
    parts.push(`<div class="note"><b>${esc(latest.verdict.toUpperCase())}</b> · ${esc(latest.confidence)} confidence · round ${esc(latest.round)} · ${esc(latest.createdAt)}<br>${esc(latest.reasoning)}`);
    const ev = latest.evidence as Record<string, unknown>;
    if (ev?.notes) parts.push(`<br><b>Verifier notes:</b> ${esc(String(ev.notes))}`);
    if (Array.isArray(ev?.traffic_ids) && ev.traffic_ids.length) parts.push(`<br><b>Fresh traffic:</b> ${esc(ev.traffic_ids.join(', '))}`);
    if (Array.isArray(ev?.artifact_ids) && ev.artifact_ids.length) parts.push(`<br><b>Fresh artifacts:</b> ${esc(ev.artifact_ids.join(', '))}`);
    parts.push('</div>');
  }
  if (f.retests?.length) {
    parts.push('<div class="label">Retest history</div>');
    parts.push('<table><thead><tr><th>Attempt</th><th>Verdict</th><th>Summary</th><th>Reasoning</th></tr></thead><tbody>');
    for (const r of f.retests) {
      const rev = (r.evidence ?? {}) as Record<string, unknown>;
      const revIds = [...(Array.isArray(rev.traffic_ids) ? (rev.traffic_ids as unknown[]).map(String) : []), ...(Array.isArray(rev.artifact_ids) ? (rev.artifact_ids as unknown[]).map(String) : [])];
      const revNote = rev.notes ? `<div class="small">Notes: ${esc(String(rev.notes))}</div>` : '';
      const revChips = revIds.length ? `<div class="small">Fresh evidence: ${revIds.map((x) => `<code>${esc(x)}</code>`).join(' ')}</div>` : '';
      parts.push(`<tr><td>${esc(r.attempt)}<div class="small">${esc(r.createdAt)}</div></td><td>${r.verdict ? badge(r.verdict, 'neutral') : esc(r.status)}</td><td>${esc(r.summary)}</td><td>${esc(r.reasoning)}${revNote}${revChips}</td></tr>`);
    }
    parts.push('</tbody></table>');
  }
  if (f.remediation) parts.push(`<div class="label">Remediation</div><p>${esc(f.remediation).replace(/\n/g, '<br>')}</p>`);
  parts.push('</div></section>');
  return parts.join('\n');
}

export function renderHtml(m: ReportModel): string {
  const v = m.summary.byVerification;
  const s = m.summary.bySeverity;
  const parts: string[] = [];
  parts.push('<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">');
  parts.push(`<title>${esc(m.title)}</title><style>${REPORT_CSS}</style></head><body><div class="wrap">`);
  parts.push('<header class="cover">');
  parts.push(`<div class="brand">${esc(m.platform.name)} · Security Assessment Report</div>`);
  parts.push(`<h1>${esc(m.title)}</h1>`);
  parts.push(`<div class="meta"><span><b>Project</b> ${esc(m.project.name)}</span>${m.project.client ? `<span><b>Client</b> ${esc(m.project.client)}</span>` : ''}${m.task ? `<span><b>Task</b> ${esc(m.task.title)}</span>` : ''}<span><b>Generated</b> ${esc(m.generatedAt)}</span><span><b>Classification</b> Confidential — authorized assessment</span></div>`);
  parts.push('</header>');
  parts.push('<section class="card"><h2>1. Executive Summary</h2>');
  parts.push(`<p>This report documents an authorized security assessment${m.task ? ` of <b>${esc(m.task.target || 'the in-scope targets')}</b>` : ` for <b>${esc(m.project.name)}</b>`}. <b>${m.summary.total}</b> finding${m.summary.total === 1 ? '' : 's'} were recorded and independently verified where possible.</p>`);
  parts.push('<div class="stats">');
  const stat = (n: number, l: string) => `<div class="stat"><div class="n">${n}</div><div class="l">${esc(l)}</div></div>`;
  parts.push(stat(v.confirmed ?? 0, 'Confirmed'), stat(v.potential ?? 0, 'Potential'), stat(v.inconclusive ?? 0, 'Inconclusive'), stat(v.falsified ?? 0, 'Falsified'), stat(v.pending ?? 0, 'Pending verification'));
  parts.push('</div>');
  parts.push(`<p><b>Non-falsified findings by severity:</b> ${badge('critical', 'severity')} ${s.critical ?? 0} &nbsp; ${badge('high', 'severity')} ${s.high ?? 0} &nbsp; ${badge('medium', 'severity')} ${s.medium ?? 0} &nbsp; ${badge('low', 'severity')} ${s.low ?? 0} &nbsp; ${badge('info', 'severity')} ${s.info ?? 0}</p>`);
  if (m.coverage.summary) parts.push(`<div class="note"><b>Assessment summary:</b> ${esc(m.coverage.summary)}</div>`);
  parts.push('<p class="small">CONFIRMED = independently reproduced with fresh evidence. POTENTIAL = plausible but impact not fully proven. INCONCLUSIVE = could not be meaningfully tested. FALSIFIED = tested and not reproducible or not a security issue (listed in the appendix).</p>');
  parts.push('</section>');
  parts.push('<section class="card"><h2>2. Scope and Authorization</h2>');
  if (m.scopeLines.length) parts.push('<ul>' + m.scopeLines.map((x) => `<li><code>${esc(x)}</code></li>`).join('') + '</ul>');
  parts.push(`<p><b>Authorization attested:</b> ${m.authorized ? 'yes' : 'no'}${m.authorizationNote ? ` — ${esc(m.authorizationNote)}` : ''}</p>`);
  if (m.task) parts.push(`<p><b>State-changing actions:</b> ${m.task.allowDestructive ? 'pre-approved for this task' : 'required per-action operator approval'}</p>`);
  parts.push('<p class="small">Every network action was enforced server-side against this scope; out-of-scope requests were blocked and logged.</p></section>');
  parts.push('<section class="card"><h2>3. Methodology and Coverage</h2>');
  if (m.task) {
    parts.push(`<p><b>Profile:</b> ${esc(m.profile)} &nbsp; <b>Model:</b> <code>${esc(m.task.model || 'n/a')}</code> &nbsp; <b>Turns:</b> ${esc(m.task.turns)} &nbsp; <b>Tokens in/out:</b> ${esc(m.task.tokensIn)}/${esc(m.task.tokensOut)}</p>`);
    if (m.goal) parts.push(`<p><b>Goal:</b> ${esc(m.goal)}</p>`);
    if (m.instructions) parts.push(`<div class="label">Operator instructions</div><pre>${esc(m.instructions)}</pre>`);
  } else {
    parts.push(`<p>Project-wide report covering ${m.tasksSummary.length} task(s).</p>`);
  }
  if (m.coverage.ledger) {
    const l = m.coverage.ledger;
    parts.push(`<div class="label">Coverage ledger (parameter / location / identity / auth-state aware)</div><ul><li>Cells: ${l.totalCells} total · ${l.closedCells} closed with evidence/waiver · ${l.waivedCells} waived · ${l.openCells} open obligations</li><li>Parameters: ${l.parameterTested}/${l.parameterTotal} tested${l.parameterUntested.length ? ` (untested: ${esc(l.parameterUntested.slice(0, 25).join(', '))})` : ''}</li><li>Locations: ${esc(Object.entries(l.byLocation).map(([k, n]) => `${k}=${n}`).join(', ') || 'none')} · Auth states: ${esc(Object.entries(l.byAuthState).map(([k, n]) => `${k}=${n}`).join(', ') || 'none')}</li></ul>`);
    if (l.parameterGaps.length) parts.push('<div class="label">Open parameter-level coverage gaps</div><ul>' + l.parameterGaps.slice(0, 25).map((g) => `<li>${esc(g.method)} ${esc(g.endpoint)} <code>${esc(g.parameter)}</code> (${esc(g.location || 'unspecified')}) — missing ${esc(g.missingClasses.join(', '))}${g.missingAuthStates.length ? `; missing auth states: ${esc(g.missingAuthStates.join(', '))}` : ''}</li>`).join('') + '</ul>');
    else if (l.gaps.length) parts.push('<div class="label">Endpoint coverage gaps</div><ul>' + l.gaps.slice(0, 15).map((g) => `<li>${esc(g.method)} ${esc(g.endpoint)} — missing ${esc(g.missingClasses.join(', '))}</li>`).join('') + '</ul>');
  }
  if (m.coverage.tests.length) parts.push('<div class="label">Tests and coverage</div><ul>' + m.coverage.tests.map((t) => `<li>${esc(t)}</li>`).join('') + '</ul>');
  if (m.coverage.unresolved.length) parts.push('<div class="label">Limitations / unresolved areas</div><ul>' + m.coverage.unresolved.map((t) => `<li>${esc(t)}</li>`).join('') + '</ul>');
  if (!m.task && m.tasksSummary.length) {
    parts.push('<table><thead><tr><th>Task</th><th>Kind</th><th>Status</th><th>Model</th><th>Turns</th><th>Findings</th></tr></thead><tbody>');
    for (const t of m.tasksSummary) parts.push(`<tr><td>${esc(t.id)} — ${esc(t.title)}</td><td>${esc(t.kind)}</td><td>${esc(t.status)}</td><td>${esc(t.model)}</td><td>${esc(t.turns)}</td><td>${esc(t.findings)}</td></tr>`);
    parts.push('</tbody></table>');
  }
  if (m.reachability) {
    const r = m.reachability;
    const warning = (r.status === 'degraded' || (r.status !== 'local' && !r.publicUrlConfigured))
      ? '<p class="small"><b>Capability degraded:</b> no public OAST callback URL was available for this non-local target. Blind-channel vulnerability classes (SSRF, XXE, command injection, SSTI, XSS, SQLi) may remain inconclusive without a public URL; configure <code>oastPublicUrl</code> / <code>DRIFT_OAST_PUBLIC_URL</code>, install <code>cloudflared</code>, or provide <code>NGROK_AUTHTOKEN</code> with the ngrok CLI.</p>'
      : (r.method === 'manual' ? '<p class="small">Reachability was configured manually (automatic provisioning was unavailable); blind-channel evidence depends on that operator-configured public URL.</p>' : '');
    parts.push(`<div class="label">OAST reachability and blind-channel proof capability</div><ul><li>Provisioning method: <b>${esc(r.method)}</b> · status: <b>${esc(r.status)}</b> · public URL configured: <b>${r.publicUrlConfigured ? 'yes' : 'no'}</b> · public URL: ${r.publicUrl ? `<code>${esc(r.publicUrl)}</code>` : '<i>not available</i>'}</li><li>Provisioning timestamps: created ${esc(r.createdAt)} · updated ${esc(r.updatedAt)}</li>${r.failureReason ? `<li>Provisioning/fallback detail: ${esc(r.failureReason)}</li>` : ''}</ul>${warning}`);
  }
  if (!m.task && m.tasksReachability?.length) {
    parts.push('<div class="label">OAST reachability provisioning metadata</div><table><thead><tr><th>Task</th><th>Method</th><th>Status</th><th>Public URL</th><th>Configured</th><th>Failure/reason</th><th>Updated</th></tr></thead><tbody>');
    for (const r of m.tasksReachability) parts.push(`<tr><td>${esc(r.taskId)} — ${esc(r.title)}</td><td>${esc(r.method)}</td><td>${esc(r.status)}</td><td>${r.publicUrl ? `<code>${esc(r.publicUrl)}</code>` : '—'}</td><td>${r.publicUrlConfigured ? 'yes' : 'no'}</td><td>${esc(r.failureReason || '—')}</td><td>${esc(r.updatedAt)}</td></tr>`);
    parts.push('</tbody></table>');
  }
  parts.push('<p class="small">Candidate findings were handed to an independent verifier agent with fresh context. The verifier had to reproduce the issue and attach evidence captured in its own run, and could not modify findings.</p></section>');
  parts.push('<section class="card"><h2>4. Findings Summary</h2>');
  if (!m.findings.length) parts.push('<p class="muted">No non-falsified findings were recorded.</p>');
  else {
    parts.push('<table><thead><tr><th>#</th><th>Finding</th><th>Severity</th><th>Verification</th><th>Retest</th><th>Endpoint</th></tr></thead><tbody>');
    m.findings.forEach((f, i) => parts.push(`<tr><td>${i + 1}</td><td><a href="#${esc(f.id)}">${esc(f.title)}</a><div class="small">${esc(f.id)}</div></td><td>${badge(f.severity, 'severity')}</td><td>${badge(f.verificationStatus, 'verification')}</td><td>${esc(f.retestState)}</td><td><code>${esc(f.method)} ${esc(f.endpoint)}</code></td></tr>`));
    parts.push('</tbody></table>');
  }
  parts.push('</section>');
  if (m.findings.length) {
    parts.push('<section class="card"><h2>5. Detailed Findings</h2>');
    m.findings.forEach((f, i) => parts.push(findingHtml(f, i)));
    parts.push('</section>');
  }
  parts.push('<section class="card"><h2>6. Appendix</h2><h3>A. Falsified and not-reproduced candidates</h3>');
  if (!m.falsified.length) parts.push('<p class="muted">None.</p>');
  else {
    parts.push('<table><thead><tr><th>Finding</th><th>Severity</th><th>Endpoint</th><th>Verifier reasoning</th></tr></thead><tbody>');
    for (const f of m.falsified) parts.push(`<tr><td>${esc(f.id)} — ${esc(f.title)}</td><td>${badge(f.severity, 'severity')}</td><td><code>${esc(f.method)} ${esc(f.endpoint)}</code></td><td>${esc((f.verifications?.find((v) => v.kind !== 'retest') ?? f.verifications?.[0])?.reasoning ?? 'Not reproduced during verification.')}</td></tr>`);
    parts.push('</tbody></table>');
  }
  parts.push('<h3>B. Report Notes</h3><ul class="small"><li>Generated by ' + esc(m.platform.name) + ' v' + esc(m.platform.version) + ' at ' + esc(m.generatedAt) + '.</li><li>Sensitive header values are redacted in captured evidence. Free-text fields are passed through best-effort secret redaction.</li><li>This report was generated locally. Nothing was submitted to any bug bounty platform or external party.</li></ul></section>');
  parts.push(`<footer>${esc(m.platform.name)} v${esc(m.platform.version)} · Confidential security report</footer>`);
  parts.push('</div></body></html>');
  return parts.join('\n');
}

export function renderJson(m: ReportModel): string {
  // Strip binary screenshot data and absolute paths from JSON output.
  const clean = (f: FindingModel) => {
    const { request: _req, response: _resp, ...rest } = f;
    return { ...rest, evidence: f.evidence.map(({ imageDataUri: _img, ...e }) => e) };
  };
  const copy = { ...m, findings: m.findings.map(clean), falsified: m.falsified.map(clean) };
  return JSON.stringify(redactDeep(copy, 8000), null, 2);
}

export function renderSarif(m: ReportModel): string {
  const levelFor = (sev: string): 'error' | 'warning' | 'note' => (sev === 'critical' || sev === 'high' ? 'error' : sev === 'medium' ? 'warning' : 'note');
  const rulesMap = new Map<string, Record<string, unknown>>();
  for (const f of m.findings) {
    if (!rulesMap.has(f.category)) {
      rulesMap.set(f.category, {
        id: f.category,
        name: f.category.replace(/_/g, ' ').replace(/\b\w/g, (c) => c.toUpperCase()),
        shortDescription: { text: `DRIFT finding category: ${f.category}` },
        defaultConfiguration: { level: 'warning' },
        properties: { tags: ['security', f.category] },
      });
    }
  }
  const results = m.findings.map((f) => ({
    ruleId: f.category,
    ruleIndex: [...rulesMap.keys()].indexOf(f.category),
    level: levelFor(f.severity),
    message: { text: `${f.title} — ${f.verificationStatus.toUpperCase()} (${f.confidence} confidence). ${f.description.slice(0, 600)}` },
    locations: [{ physicalLocation: { artifactLocation: { uri: (() => { try { const u = new URL(f.endpoint); return u.pathname || '/'; } catch { return f.endpoint || '/'; } })() } }, logicalLocations: [{ fullyQualifiedName: f.endpoint, kind: 'url' }] }],
    partialFingerprints: { driftFingerprint: f.fingerprint },
    properties: {
      findingId: f.id, verificationStatus: f.verificationStatus, severity: f.severity, confidence: f.confidence, triageStatus: f.status, retestState: f.retestState,
      category: f.category, method: f.method, endpoint: f.endpoint, parameter: f.parameter || undefined, cvssScore: f.cvssScore ?? undefined, cvssVector: f.cvssVector || undefined,
      verifiedAt: f.verifiedAt || undefined, evidenceCount: f.evidence.length, duplicateOf: f.duplicateOf || undefined, remediation: f.remediation || undefined,
    },
  }));
  return JSON.stringify({
    $schema: 'https://json.schemastore.org/sarif-2.1.0.json',
    version: '2.1.0',
    runs: [{ tool: { driver: { name: 'DRIFT', version: m.platform.version, informationUri: 'https://github.com/pistotester1/drift', rules: [...rulesMap.values()] } }, automatedReportingDetails: undefined, results }],
    properties: { generatedAt: m.generatedAt, project: m.project.name, taskId: m.task?.id ?? null, title: m.title, verificationSummary: m.summary.byVerification, falsifiedCandidatesExcluded: m.falsified.length, note: 'Falsified candidates are excluded from SARIF results; see the DRIFT HTML/JSON report appendix.' },
  }, null, 2);
}

// ---------------------------------------------------------------------------
// Service
// ---------------------------------------------------------------------------

export class ReportService {
  constructor(private readonly deps: ReportServiceDeps) {}

  async generate(input: { projectId: string; taskId?: string | null; title?: string; formats?: ('markdown' | 'html' | 'json' | 'sarif')[]; actor?: string }): Promise<Report[]> {
    let project = this.deps.projects.get(input.projectId);
    if (!project) {
      const resolved = this.deps.projects.resolve(input.projectId);
      if (!resolved) throw new Error('Project not found');
      project = resolved;
    }
    let task: Task | null = null;
    if (input.taskId) {
      const t = this.deps.tasks.resolve(input.taskId);
      if (!t) throw new Error('Task not found');
      if (t.projectId !== project.id) throw new Error('Task does not belong to the selected project');
      task = t;
    }
    const findingsBase = (task ? this.deps.findings.list({ taskId: task.id, limit: 1000 }) : this.deps.findings.list({ projectId: project.id, limit: 1000 })).filter((f) => f.lifecycle === 'promoted');
    const findings: Finding[] = [];
    for (const f of findingsBase) {
      const full = this.deps.findings.get(f.id);
      if (full) findings.push(full);
    }
    const tasks = this.deps.tasks.list({ projectId: project.id, limit: 500 });
    const scopeLines = task ? new ScopeEngine(task.scope).describe() : new ScopeEngine(this.deps.projects.listScopes(project.id)).describe();
    const title = (input.title || (task ? `${project.name} — ${task.title}` : `${project.name} — Security Assessment Report`)).slice(0, 200);
    const coverageSummary = task && this.deps.coverage ? this.deps.coverage.summary(task.id) : undefined;
    const reachability = task ? (this.deps.reachability?.get(task.id) ?? null) : null;
    const tasksReachability = !task && this.deps.reachability
      ? tasks.map((tk) => { const r = this.deps.reachability!.get(tk.id); return r ? { taskId: tk.id, title: tk.title, method: r.method, status: r.status, publicUrl: r.publicUrl, publicUrlConfigured: r.publicUrlConfigured, failureReason: r.failureReason, createdAt: r.createdAt, updatedAt: r.updatedAt } : null; }).filter(Boolean) as Array<{ taskId: string; title: string; method: string; status: string; publicUrl: string | null; publicUrlConfigured: boolean; failureReason: string; createdAt: string; updatedAt: string }>
      : undefined;
    const model = buildReportModel({ project, task, findings, tasks, findingRepo: this.deps.findings, taskRepo: this.deps.tasks, title, artifactRoot: this.deps.paths.evidenceDir, coverageSummary, reachability, tasksReachability });
    model.scopeLines = scopeLines;
    const formats = input.formats?.length ? [...new Set(input.formats)] : (['markdown', 'html'] as const);
    const output: Report[] = [];
    fs.mkdirSync(this.deps.paths.reportsDir, { recursive: true });
    for (const format of formats) {
      let content: string;
      if (format === 'markdown') content = renderMarkdown(model);
      else if (format === 'html') content = renderHtml(model);
      else if (format === 'sarif') content = renderSarif(model);
      else content = renderJson(model);
      const stamp = new Date().toISOString().replace(/[:.]/g, '-');
      const ext = format === 'markdown' ? 'md' : format === 'html' ? 'html' : format === 'sarif' ? 'sarif' : 'json';
      const fileName = `${stamp}_${slugify(title)}_${newId('x').slice(2, 8)}.${ext}`;
      const filePath = path.join(this.deps.paths.reportsDir, fileName);
      fs.writeFileSync(filePath, content, { encoding: 'utf8', mode: 0o600 });
      const hash = createHash('sha256').update(content).digest('hex');
      const report = this.deps.reports.create({ projectId: project.id, taskId: task?.id ?? null, title, format, filePath, sha256: hash, findingCount: findings.filter((f) => f.verificationStatus !== 'falsified').length });
      output.push(report);
      this.deps.bus.emit('report.created', { reportId: report.id, projectId: project.id, taskId: task?.id ?? null });
    }
    this.deps.audit.add(input.actor ?? 'operator', 'report.generated', 'report', output[0]?.id ?? '', { projectId: project.id, taskId: task?.id ?? null, formats, findingCount: model.summary.total });
    return output;
  }

  async autoReportForTask(taskId: string): Promise<Report[]> {
    const task = this.deps.tasks.get(taskId);
    if (!task || task.kind !== 'assessment') return [];
    const project = this.deps.projects.get(task.projectId);
    if (!project) return [];
    return this.generate({ projectId: project.id, taskId: task.id, title: `${project.name} — ${task.title}`, formats: ['markdown', 'html', 'json', 'sarif'], actor: 'system' });
  }

  read(reportId: string): { report: Report; filePath: string; content: string } {
    const report = this.deps.reports.resolve(reportId);
    if (!report) throw new Error('Report not found');
    const row = this.deps.reports.getRow(report.id)!;
    if (!fs.existsSync(row.file_path)) throw new Error('Report file is missing from disk');
    return { report, filePath: row.file_path, content: fs.readFileSync(row.file_path, 'utf8') };
  }

  delete(reportId: string, actor = 'operator'): void {
    const report = this.deps.reports.resolve(reportId);
    if (!report) throw new Error('Report not found');
    const row = this.deps.reports.getRow(report.id)!;
    try {
      fs.rmSync(row.file_path, { force: true });
    } catch {
      /* ignore */
    }
    this.deps.reports.delete(report.id);
    this.deps.audit.add(actor, 'report.deleted', 'report', report.id, { title: report.title });
    this.deps.bus.emit('report.deleted', { reportId: report.id });
  }
}
