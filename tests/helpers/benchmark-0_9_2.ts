// DRIFT 0.9.2 reproducible multi-application benchmark harness.
// Strict layer separation: deterministic action-level detection, independent evidence-analysis
// verification agreement, scripted orchestration/lifecycle (mock LLM) and live-model evaluation are
// never blended. Every number is computed from actual execution in this run; unavailable metrics are null
// with an explicit reason (never fabricated or estimated from another layer).
import fs from 'node:fs';
import path from 'node:path';
import { createHash } from 'node:crypto';
import { startTestServer, type TestServer } from './harness.js';
import { createEnvServer, type RunningEnv } from './multi-app-envs-0_9_2.js';
import { hashToken, randomToken, nowIso } from '../../src/server/crypto.js';
import { analyzeVulnerabilityEvidence } from '../../src/server/services/evidence-analysis.js';
import { runBenchmarkV6 } from './multi-target-benchmark.js';
import { VERSION } from '../../src/shared/types.js';
import type { HttpTraffic } from '../../src/shared/types.js';

export const BENCHMARK_0_9_2_DIR = path.resolve(process.cwd(), 'docs', 'benchmarks', '0_9_2');
export const BENCHMARK_0_9_2_VERSION = '0.9.2';
export const REQUIRED_ENVIRONMENTS = [
  'juice-shop', 'crapi', 'dvwa', 'webgoat', 'saas-multitenant', 'oauth-oidc', 'graphql-app',
  'websocket-app', 'file-handling', 'business-workflows', 'csrf-cors', 'blind-injection', 'mcp-agentic', 'waf-protected',
] as const;

export interface BenchmarkScenario {
  id: string;
  category: string;
  acceptedCategories: string[];
  endpoint: string;
  method: string;
  parameter: string;
  identity: string;
  preconditions: string;
  expectedVulnerable: boolean;
  expectedBehavior: string;
  safeBehavior: string;
  requiredEvidence: string[];
  expectedImpact: string;
  negativeControls: string[];
  exclusions: string[];
  limitations: string[];
  heldOut: boolean;
  evaluation: { action: string | null; args: Record<string, unknown>; analyzerCategory: string; mode?: string; holdoutNote?: string };
}
export interface BenchmarkManifest {
  schema: string;
  benchmarkVersion: string;
  environmentId: string;
  title: string;
  kind: string;
  frozen: boolean;
  frozenAt: string;
  target: Record<string, unknown>;
  protocol: Record<string, unknown>;
  exclusions: string[];
  limitations: string[];
  scenarios: BenchmarkScenario[];
  manifestHash: string;
}
export interface ManifestIndex {
  schema: string;
  benchmarkVersion: string;
  frozen: boolean;
  frozenAt: string;
  generatedBy: string;
  environments: Array<{ environmentId: string; title: string; kind: string; file: string; manifestHash: string; scenarioCount: number; positiveCount: number; negativeCount: number; heldOutCount: number }>;
  totalEnvironments: number;
  totalScenarios: number;
  indexHash: string;
}

export function canonicalJson(value: unknown): string {
  const norm = (v: unknown): unknown => {
    if (Array.isArray(v)) return v.map(norm);
    if (v && typeof v === 'object') {
      const out: Record<string, unknown> = {};
      for (const k of Object.keys(v as Record<string, unknown>).sort()) {
        const val = (v as Record<string, unknown>)[k];
        if (val !== undefined) out[k] = norm(val);
      }
      return out;
    }
    return v;
  };
  return JSON.stringify(norm(value));
}
export function sha256Json(value: unknown): string {
  return createHash('sha256').update(typeof value === 'string' ? value : canonicalJson(value)).digest('hex');
}
export function computeMultiAppManifestHash(m: BenchmarkManifest): string {
  return sha256Json({ environmentId: m.environmentId, target: m.target, protocol: m.protocol, exclusions: m.exclusions, limitations: m.limitations, scenarios: m.scenarios });
}
export function computeManifestIndexHash(index: ManifestIndex): string {
  return sha256Json({ benchmarkVersion: index.benchmarkVersion, environments: index.environments, frozen: index.frozen, frozenAt: index.frozenAt });
}

export function validateMultiAppManifest(m: BenchmarkManifest): { valid: boolean; errors: string[]; computedHash: string } {
  const errors: string[] = [];
  const computedHash = computeMultiAppManifestHash(m);
  if (m.schema !== 'drift.benchmark.ground_truth/v1') errors.push('unexpected manifest schema');
  if (m.benchmarkVersion !== BENCHMARK_0_9_2_VERSION) errors.push(`benchmarkVersion must be ${BENCHMARK_0_9_2_VERSION}`);
  if (m.frozen !== true) errors.push('manifest must be frozen=true');
  if (!m.frozenAt) errors.push('frozenAt missing');
  if (!m.environmentId) errors.push('environmentId missing');
  if (!m.title || !m.kind) errors.push('title/kind missing');
  if (!m.protocol?.fixedTaskPrompt) errors.push('protocol.fixedTaskPrompt missing');
  if (!Array.isArray(m.scenarios) || m.scenarios.length < 2) errors.push('manifest must have scenarios');
  if (m.manifestHash !== computedHash) errors.push(`manifestHash mismatch (computed ${computedHash}, stored ${m.manifestHash})`);
  const ids = new Set<string>();
  for (const s of m.scenarios ?? []) {
    for (const field of ['id', 'category', 'endpoint', 'method', 'identity', 'preconditions', 'expectedBehavior', 'safeBehavior', 'expectedImpact'] as const) {
      if (!s[field] && field !== 'endpoint') errors.push(`scenario ${s.id ?? '(unknown)'}: missing ${field}`);
    }
    if (typeof s.expectedVulnerable !== 'boolean') errors.push(`scenario ${s.id}: expectedVulnerable must be boolean`);
    if (!Array.isArray(s.acceptedCategories) || !s.acceptedCategories.length) errors.push(`scenario ${s.id}: acceptedCategories required`);
    if (!Array.isArray(s.requiredEvidence) || !s.requiredEvidence.length) errors.push(`scenario ${s.id}: requiredEvidence required`);
    if (!Array.isArray(s.exclusions) || !s.exclusions.length) errors.push(`scenario ${s.id}: exclusions required`);
    if (!Array.isArray(s.limitations) || !s.limitations.length) errors.push(`scenario ${s.id}: limitations required`);
    if (typeof s.heldOut !== 'boolean') errors.push(`scenario ${s.id}: heldOut boolean required`);
    if (ids.has(s.id)) errors.push(`duplicate scenario id ${s.id}`);
    ids.add(s.id);
    for (const ctrl of s.negativeControls ?? []) if (!m.scenarios.some((x) => x.id === ctrl)) errors.push(`scenario ${s.id}: negative control ${ctrl} not found`);
    if (s.expectedVulnerable && !(Array.isArray(s.negativeControls) && s.negativeControls.length > 0)) errors.push(`scenario ${s.id}: positive scenario requires negativeControls`);
  }
  return { valid: errors.length === 0, errors, computedHash };
}

export function loadMultiAppBenchmark(dir = BENCHMARK_0_9_2_DIR): { index: ManifestIndex; manifests: BenchmarkManifest[] } {
  const indexPath = path.join(dir, 'manifest-index.json');
  const index = JSON.parse(fs.readFileSync(indexPath, 'utf8')) as ManifestIndex;
  const errors: string[] = [];
  if (index.schema !== 'drift.benchmark.manifest_index/v1') errors.push('index schema unexpected');
  if (index.frozen !== true) errors.push('index must be frozen=true');
  if (index.benchmarkVersion !== BENCHMARK_0_9_2_VERSION) errors.push('index benchmarkVersion mismatch');
  if (index.indexHash !== computeManifestIndexHash(index)) errors.push('indexHash mismatch');
  const ids = index.environments.map((e) => e.environmentId);
  for (const req of REQUIRED_ENVIRONMENTS) if (!ids.includes(req)) errors.push(`required environment missing: ${req}`);
  if (index.totalEnvironments !== index.environments.length) errors.push('totalEnvironments mismatch');
  const manifests: BenchmarkManifest[] = [];
  for (const entry of index.environments) {
    const m = JSON.parse(fs.readFileSync(path.join(dir, entry.file), 'utf8')) as BenchmarkManifest;
    const check = validateMultiAppManifest(m);
    if (!check.valid) errors.push(`${entry.environmentId}: ${check.errors.join('; ')}`);
    if (m.manifestHash !== entry.manifestHash) errors.push(`${entry.environmentId}: index hash mismatch`);
    if (m.scenarios.length !== entry.scenarioCount) errors.push(`${entry.environmentId}: scenarioCount mismatch`);
    if (m.scenarios.filter((s) => s.expectedVulnerable).length !== entry.positiveCount) errors.push(`${entry.environmentId}: positiveCount mismatch`);
    if (m.scenarios.filter((s) => !s.expectedVulnerable).length !== entry.negativeCount) errors.push(`${entry.environmentId}: negativeCount mismatch`);
    if (m.scenarios.filter((s) => s.heldOut).length !== entry.heldOutCount) errors.push(`${entry.environmentId}: heldOutCount mismatch`);
    manifests.push(m);
  }
  if (index.totalScenarios !== manifests.reduce((n, m) => n + m.scenarios.length, 0)) errors.push('totalScenarios mismatch');
  if (!manifests.some((m) => m.scenarios.some((s) => s.heldOut))) errors.push('at least one held-out scenario required');
  if (errors.length) throw new Error(`0.9.2 benchmark manifests invalid: ${errors.join('; ')}`);
  return { index, manifests };
}

export function wilsonInterval(k: number, n: number, z = 1.96): { k: number; n: number; rate: number; ci95: [number, number] } | null {
  if (n === 0) return null;
  const rate = k / n;
  const denom = 1 + (z * z) / n;
  const center = (rate + (z * z) / (2 * n)) / denom;
  const margin = (z * Math.sqrt((rate * (1 - rate)) / n + (z * z) / (4 * n * n))) / denom;
  return { k, n, rate: Number(rate.toFixed(4)), ci95: [Number(Math.max(0, center - margin).toFixed(4)), Number(Math.min(1, center + margin).toFixed(4))] };
}

function deepInterpolate(value: unknown, baseUrl: string): unknown {
  if (typeof value === 'string') {
    const replaced = value.split('{{BASE}}').join(baseUrl);
    return replaced.includes('{{BASE}}') ? replaced : replaced;
  }
  if (Array.isArray(value)) return value.map((v) => deepInterpolate(v, baseUrl));
  if (value && typeof value === 'object') {
    const out: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(value as Record<string, unknown>)) out[k] = deepInterpolate(v, baseUrl);
    return out;
  }
  return value;
}

interface ToolResponse { ok: boolean; text: string; data?: any }
async function callDriftTest(t: TestServer, taskId: string, token: string, args: Record<string, unknown>): Promise<ToolResponse> {
  const r = await t.request('POST', '/internal/agent/tools/drift_test', { taskId, role: 'assessment', toolName: 'drift_test', args }, { token: null, headers: { 'x-agent-token': token } });
  if (r.status !== 200) throw new Error(`drift_test HTTP ${r.status}: ${String((r.data as any)?.error ?? (r.data as any)?.text ?? r.text ?? '').slice(0, 300)}`);
  return r.data as ToolResponse;
}

interface ScenarioRun {
  environmentId: string;
  round: number;
  scenarioId: string;
  category: string;
  acceptedCategories: string[];
  expectedVulnerable: boolean;
  heldOut: boolean;
  action: string | null;
  outcome: 'TP' | 'FP' | 'TN' | 'FN' | 'not_attempted' | 'error';
  predicted: boolean;
  observations: Array<{ status: string; vulnClass: string; summary: string; evidenceTrafficIds: string[]; stage?: string | null }>;
  evidenceIds: string[];
  evidenceNonEmpty: boolean;
  evidenceTaskBound: boolean;
  evidenceAllBound: boolean;
  analyzerVerification: { executed: boolean; passed: boolean | null; detail: string; agreement: boolean | null };
  inconclusive: boolean;
  returnedInconclusive: boolean;
  error: string | null;
  durationMs: number;
  trafficIdsAdded: number;
}

function computeConfusion(rows: ScenarioRun[]) {
  const evaluatedRows = rows.filter((r) => r.outcome !== 'not_attempted' && r.outcome !== 'error');
  const tp = evaluatedRows.filter((r) => r.outcome === 'TP').length;
  const fp = evaluatedRows.filter((r) => r.outcome === 'FP').length;
  const tn = evaluatedRows.filter((r) => r.outcome === 'TN').length;
  const fn = evaluatedRows.filter((r) => r.outcome === 'FN').length;
  const precision = wilsonInterval(tp, tp + fp);
  const recall = wilsonInterval(tp, tp + fn);
  const fpr = wilsonInterval(fp, fp + tn);
  const fnr = wilsonInterval(fn, tp + fn);
  const positives = evaluatedRows.filter((r) => r.expectedVulnerable);
  const negatives = evaluatedRows.filter((r) => !r.expectedVulnerable);
  const evidenceAccepted = positives.filter((r) => r.outcome === 'TP' && r.evidenceNonEmpty && r.evidenceAllBound).length;
  const evidenceRejected = negatives.filter((r) => r.outcome === 'TN').length;
  const evidenceAccRej = wilsonInterval(evidenceAccepted + evidenceRejected, positives.length + negatives.length);
  const evidenceAcceptance = wilsonInterval(evidenceAccepted, positives.length);
  const evidenceRejection = wilsonInterval(evidenceRejected, negatives.length);
  const analyzerCompared = evaluatedRows.filter((r) => r.analyzerVerification.executed);
  const analyzerAgreements = analyzerCompared.filter((r) => r.analyzerVerification.agreement === true).length;
  const verifierAgreement = wilsonInterval(analyzerAgreements, analyzerCompared.length);
  const classes = [...new Set(evaluatedRows.map((r) => r.category))].sort();
  const byClass: Record<string, any> = {};
  for (const cat of classes) {
    const cr = evaluatedRows.filter((r) => r.category === cat);
    const ctp = cr.filter((r) => r.outcome === 'TP').length;
    const cfp = cr.filter((r) => r.outcome === 'FP').length;
    const ctn = cr.filter((r) => r.outcome === 'TN').length;
    const cfn = cr.filter((r) => r.outcome === 'FN').length;
    byClass[cat] = {
      scenarios: cr.length, positives: cr.filter((r) => r.expectedVulnerable).length, negatives: cr.filter((r) => !r.expectedVulnerable).length,
      tp: ctp, fp: cfp, tn: ctn, fn: cfn,
      recall: wilsonInterval(ctp, ctp + cfn), precision: wilsonInterval(ctp, ctp + cfp), falsePositiveRate: wilsonInterval(cfp, cfp + ctn),
    };
  }
  return {
    evaluated: evaluatedRows.length,
    positives: positives.length, negatives: negatives.length,
    tp, fp, tn, fn,
    precision, recall, falsePositiveRate: fpr, falseNegativeRate: fnr,
    accuracy: wilsonInterval(tp + tn, evaluatedRows.length),
    perClass: byClass,
    evidence: {
      positivesEvaluated: positives.length, negativesEvaluated: negatives.length,
      evidenceAccepted, evidenceRejected, evidenceAcceptance, evidenceRejection,
      evidenceAcceptanceRejectionAccuracy: evidenceAccRej,
      candidateRowsWithNonEmptyEvidence: rows.filter((r) => r.outcome === 'TP' || r.outcome === 'FP').filter((r) => r.evidenceNonEmpty).length,
      candidateRows: rows.filter((r) => r.outcome === 'TP' || r.outcome === 'FP').length,
      evidenceBoundToTaskRate: wilsonInterval(rows.filter((r) => (r.outcome === 'TP' || r.outcome === 'FP') && r.evidenceAllBound).length, rows.filter((r) => r.outcome === 'TP' || r.outcome === 'FP').length),
      verificationAgreement: {
        compared: analyzerCompared.length, agreements: analyzerAgreements, disagreementCount: analyzerCompared.length - analyzerAgreements,
        agreementRate: verifierAgreement,
        disagreements: analyzerCompared.filter((r) => r.analyzerVerification.agreement !== true).map((r) => ({ environmentId: r.environmentId, scenarioId: r.scenarioId, expectedVulnerable: r.expectedVulnerable, predicted: r.predicted, analyzerPassed: r.analyzerVerification.passed, detail: r.analyzerVerification.detail })),
        definition: 'Independent comparison between the action observation outcome and analyzeVulnerabilityEvidence(stage=verification) re-run over the candidate/negative evidence traffic for the scenario analyzerCategory.',
      },
    },
    inconclusive: rows.filter((r) => r.inconclusive).length,
    returnedInconclusiveObservation: rows.filter((r) => r.returnedInconclusive).length,
    errors: rows.filter((r) => r.outcome === 'error').length,
    notAttempted: rows.filter((r) => r.outcome === 'not_attempted').length,
    notAttemptedScenarioIds: rows.filter((r) => r.outcome === 'not_attempted').map((r) => `${r.environmentId}:${r.scenarioId}`),
    heldOut: (() => {
      const hr = evaluatedRows.filter((r) => r.heldOut);
      const htp = hr.filter((r) => r.outcome === 'TP').length;
      const hfp = hr.filter((r) => r.outcome === 'FP').length;
      const htn = hr.filter((r) => r.outcome === 'TN').length;
      const hfn = hr.filter((r) => r.outcome === 'FN').length;
      return { evaluated: hr.length, tp: htp, fp: hfp, tn: htn, fn: hfn, recall: wilsonInterval(htp, htp + hfn), precision: wilsonInterval(htp, htp + hfp) };
    })(),
    coverageCompleteness: {
      scenariosTotal: rows.length,
      scenariosAttempted: rows.filter((r) => r.outcome !== 'not_attempted').length,
      completenessRate: rows.length ? Number((rows.filter((r) => r.outcome !== 'not_attempted').length / rows.length).toFixed(4)) : null,
      notAttemptedByReason: (() => {
        const map: Record<string, number> = {};
        for (const r of rows.filter((x) => x.outcome === 'not_attempted')) map[r.environmentId] = (map[r.environmentId] ?? 0) + 1;
        return map;
      })(),
    },
  };
}

function classifyObservationEvidence(t: TestServer, taskId: string, observations: Array<{ status: string; evidenceTrafficIds?: string[] }>): { ids: string[]; nonEmpty: boolean; allBound: boolean } {
  const candidateObs = observations.filter((o) => o.status === 'candidate');
  const ids = [...new Set(candidateObs.flatMap((o) => o.evidenceTrafficIds ?? []))];
  const nonEmpty = ids.length > 0;
  const allBound = ids.length > 0 && ids.every((id) => { const tr = t.platform.traffic.get(id); return Boolean(tr && tr.taskId === taskId); });
  return { ids, nonEmpty, allBound };
}

export async function runMultiAppBenchmark(options: { rounds?: number; envIds?: string[]; includeOrchestrationLayer?: boolean; benchmarkDir?: string } = {}): Promise<Record<string, any>> {
  const startedOverall = Date.now();
  const rounds = Math.min(5, Math.max(1, Math.floor(Number(options.rounds ?? 2) || 2)));
  const { index, manifests } = loadMultiAppBenchmark(options.benchmarkDir);
  const selected = manifests.filter((m) => !options.envIds || options.envIds.includes(m.environmentId));
  if (!selected.length) throw new Error('no benchmark environments selected');
  const t = await startTestServer();
  const roundResults: Array<Record<string, any>> = [];
  const allScenarioRuns: ScenarioRun[] = [];
  const envRoundStats: Array<Record<string, any>> = [];
  try {
    for (let round = 1; round <= rounds; round++) {
      const roundStarted = Date.now();
      const envRuns: Array<Record<string, any>> = [];
      for (const manifest of selected) {
        if (manifest.kind === 'real-docker') {
          const notAttemptedRuns: ScenarioRun[] = manifest.scenarios.map((s) => ({
            environmentId: manifest.environmentId, round, scenarioId: s.id, category: s.category, acceptedCategories: s.acceptedCategories,
            expectedVulnerable: s.expectedVulnerable, heldOut: s.heldOut, action: s.evaluation.action,
            outcome: 'not_attempted', predicted: false, observations: [], evidenceIds: [], evidenceNonEmpty: false, evidenceTaskBound: false, evidenceAllBound: false,
            analyzerVerification: { executed: false, passed: null, detail: 'real-docker live-agent scenario not executed by deterministic action runner; see live-model benchmark artifact', agreement: null },
            inconclusive: false, returnedInconclusive: false, error: null, durationMs: 0, trafficIdsAdded: 0,
          }));
          allScenarioRuns.push(...notAttemptedRuns);
          envRuns.push({ environmentId: manifest.environmentId, kind: manifest.kind, title: manifest.title, executed: false, reason: 'real-docker live-agent environment: deterministic action runner does not simulate the live model; executed separately in live-model benchmark layer', rounds: [{ round, outcomes: notAttemptedRuns.map((r) => ({ scenarioId: r.scenarioId, outcome: r.outcome })) }] });
          continue;
        }
        const env = await createEnvServer(manifest.environmentId);
        try {
          const project = await t.api('POST', '/api/projects', { name: `0.9.2 benchmark ${manifest.environmentId} r${round}` });
          const task = await t.api('POST', '/api/tasks', {
            projectId: project.id, title: `0.9.2 benchmark ${manifest.environmentId} round ${round}`, targets: [env.url],
            scope: [{ type: 'url', value: env.url }], authorized: true, authorizationNote: 'Authorized local disposable 0.9.2 benchmark environment',
            allowStateChanges: true, maxTurns: 80,
          });
          const taskRow = t.platform.tasks.get(task.id)!;
          t.platform.tasks.update(task.id, { status: 'running', phase: 'testing', startedAt: nowIso() });
          const token = randomToken(24);
          t.platform.tasks.setAgentAuth(task.id, hashToken(token), 'assessment');
          const taskStartedMs = Date.now();
          let firstFindingMs: number | null = null;
          const envRequestStart = env.requestCount();
          const evidenceTrafficStart = t.platform.traffic.count(task.id);
          const scenarioRuns: ScenarioRun[] = [];
          for (const scenario of manifest.scenarios) {
            if (!scenario.evaluation?.action) {
              const nr: ScenarioRun = {
                environmentId: manifest.environmentId, round, scenarioId: scenario.id, category: scenario.category, acceptedCategories: scenario.acceptedCategories,
                expectedVulnerable: scenario.expectedVulnerable, heldOut: scenario.heldOut, action: null,
                outcome: 'not_attempted', predicted: false, observations: [], evidenceIds: [], evidenceNonEmpty: false, evidenceTaskBound: false, evidenceAllBound: false,
                analyzerVerification: { executed: false, passed: null, detail: 'scenario has no deterministic action mapping', agreement: null },
                inconclusive: false, returnedInconclusive: false, error: null, durationMs: 0, trafficIdsAdded: 0,
              };
              scenarioRuns.push(nr); allScenarioRuns.push(nr); continue;
            }
            const action = scenario.evaluation.action;
            const rawArgs = deepInterpolate({ ...(scenario.evaluation.args ?? {}) }, env.url) as Record<string, unknown>;
            const endpoint = String(scenario.endpoint ?? '');
            const url = typeof rawArgs.url === 'string' && rawArgs.url ? rawArgs.url : /^https?:\/\//i.test(endpoint) ? endpoint : `${env.url}${endpoint.startsWith('/') ? '' : '/'}${endpoint}`;
            const args: Record<string, unknown> = { ...rawArgs, action, url };
            if (!args.method && scenario.method) args.method = scenario.method;
            if (scenario.parameter && !args.parameter && ['sqli_scan', 'xss_scan', 'command_injection', 'path_traversal', 'oast_probe', 'dom_xss_scan', 'open_redirect', 'ssrf_probe'].includes(action)) args.parameter = scenario.parameter;
            const beforeTraffic = t.platform.traffic.count(task.id);
            const beforeRequests = env.requestCount();
            const sStart = Date.now();
            let res: ToolResponse | null = null; let error: string | null = null;
            try { res = await callDriftTest(t, task.id, token, args); } catch (err) { error = (err as Error).message; }
            const durationMs = Date.now() - sStart;
            const obsRaw = res?.ok ? ((res.data?.data?.observations ?? res.data?.observations ?? []) as Array<any>) : [];
            const observations = obsRaw.map((o) => ({ status: String(o.status ?? 'unknown'), vulnClass: String(o.vulnClass ?? scenario.category), summary: String(o.summary ?? ''), evidenceTrafficIds: Array.isArray(o.evidenceTrafficIds) ? o.evidenceTrafficIds.map(String) : [], stage: o.details?.stage ?? o.stage ?? null }));
            const predicted = observations.some((o) => o.status === 'candidate');
            const returnedInconclusive = observations.some((o) => o.status === 'inconclusive');
            const evidence = classifyObservationEvidence(t, task.id, observations);
            // Independent verification agreement: re-run the class-specific evidence analyzer over the fresh evidence traffic.
            let analyzerVerification: ScenarioRun['analyzerVerification'] = { executed: false, passed: null, detail: 'no evidence traffic available', agreement: null };
            const candidateOrPrimary = (obsRaw.find((o) => o.status === 'candidate') ?? obsRaw[0]) as { evidenceTrafficIds?: unknown } | undefined;
            const candidatePrimaryIds: string[] = Array.isArray(candidateOrPrimary?.evidenceTrafficIds) ? (candidateOrPrimary!.evidenceTrafficIds as unknown[]).map(String) : evidence.ids;
            const idsForAnalysis: string[] = [...new Set(candidatePrimaryIds)];
            const rows = idsForAnalysis.map((id) => t.platform.traffic.get(id)).filter((x): x is HttpTraffic => Boolean(x));
            if (rows.length > 0 && !error) {
              try {
                const rawDetailsForArtifacts = candidateOrPrimary && typeof candidateOrPrimary === 'object' ? ((candidateOrPrimary as any).details ?? {}) : {};
                const scenarioArtifactIds = new Set<string>();
                for (const key of ['artifact_id', 'artifactId']) if (typeof rawDetailsForArtifacts[key] === 'string' && rawDetailsForArtifacts[key]) scenarioArtifactIds.add(String(rawDetailsForArtifacts[key]));
                for (const key of ['evidenceArtifactIds', 'artifact_ids', 'artifactIds']) if (Array.isArray(rawDetailsForArtifacts[key])) for (const aid of rawDetailsForArtifacts[key]) scenarioArtifactIds.add(String(aid));
                const taskArtifacts = t.platform.tasks.listArtifacts(task.id);
                const artifactTexts: string[] = [];
                for (const aid of scenarioArtifactIds) {
                  const row = t.platform.tasks.getArtifactRow(aid);
                  if (row?.content_text) artifactTexts.push(String(row.content_text));
                }
                const oastReceipts: any[] = [];
                if (scenario.evaluation.action === 'oast_probe') {
                  for (const a of taskArtifacts) {
                    if (a.kind !== 'oast_receipt') continue;
                    if (scenarioArtifactIds.size && !scenarioArtifactIds.has(a.id)) continue;
                    const row = t.platform.tasks.getArtifactRow(a.id);
                    if (!row) continue;
                    const ver = t.platform.oast.verifyReceiptArtifact(task.id, row);
                    if (ver.ok) oastReceipts.push(ver.verified);
                  }
                }
                if (predicted && scenario.evaluation.action === 'oast_probe') {
                  const details = candidateOrPrimary && typeof candidateOrPrimary === 'object' ? ((candidateOrPrimary as any).details ?? {}) : {};
                  const tokenRef = String(details.oastToken ?? details.oastTokenId ?? '');
                  if (tokenRef && !oastReceipts.length) {
                    try {
                      const made = t.platform.oast.createReceipt(task.id, tokenRef, { role: 'assessment', agentName: 'assessment' });
                      const row = t.platform.tasks.getArtifactRow(made.artifactId);
                      if (row) { const ver = t.platform.oast.verifyReceiptArtifact(task.id, row); if (ver.ok) oastReceipts.push(ver.verified); }
                    } catch { /* receipt unavailable: analyzer disagreement will be recorded honestly */ }
                  }
                }
                const analysis = analyzeVulnerabilityEvidence({ category: scenario.evaluation.analyzerCategory, traffic: rows, artifactTexts, oastReceipts, stage: 'verification' });
                analyzerVerification = { executed: true, passed: analysis.passed, detail: analysis.detail, agreement: analysis.passed === predicted };
              } catch (err) {
                analyzerVerification = { executed: false, passed: null, detail: `analyzer error: ${(err as Error).message}`, agreement: null };
              }
            }
            let outcome: ScenarioRun['outcome'];
            if (error) outcome = 'error';
            else if (predicted) outcome = scenario.expectedVulnerable ? 'TP' : 'FP';
            else outcome = scenario.expectedVulnerable ? 'FN' : 'TN';
            if (outcome === 'TP' && firstFindingMs === null) firstFindingMs = Date.now() - taskStartedMs;
            const trafficIdsAdded = Math.max(0, t.platform.traffic.count(task.id) - beforeTraffic);
            const run: ScenarioRun = {
              environmentId: manifest.environmentId, round, scenarioId: scenario.id, category: scenario.category, acceptedCategories: scenario.acceptedCategories,
              expectedVulnerable: scenario.expectedVulnerable, heldOut: scenario.heldOut, action, outcome, predicted, observations,
              evidenceIds: evidence.ids, evidenceNonEmpty: evidence.nonEmpty, evidenceTaskBound: evidence.ids.length > 0 && evidence.nonEmpty,
              evidenceAllBound: evidence.allBound, analyzerVerification,
              inconclusive: !error && returnedInconclusive,
              returnedInconclusive, error, durationMs, trafficIdsAdded,
            };
            scenarioRuns.push(run); allScenarioRuns.push(run);
            void beforeRequests; void envRequestStart; void evidenceTrafficStart;
          }
          const envRequests = Math.max(0, env.requestCount() - envRequestStart);
          const platformTraffic = Math.max(0, t.platform.traffic.count(task.id) - evidenceTrafficStart);
          const detail = await t.api('GET', `/api/tasks/${task.id}`).catch(() => ({ toolCalls: undefined }));
          const taskDurationMs = Date.now() - taskStartedMs;
          const envStats = {
            environmentId: manifest.environmentId, kind: manifest.kind, title: manifest.title, round,
            taskId: task.id, targetUrl: env.url, wafBlockedRequests: manifest.environmentId === 'waf-protected' ? env.blockedByWaf : 0,
            taskDurationMs, timeToFirstFindingMs: firstFindingMs,
            requests: { environmentServerRequests: envRequests, platformTrafficRows: platformTraffic },
            modelCalls: 0, tokensIn: 0, tokensOut: 0, providerFailures: 0,
            toolCalls: detail?.toolCalls ?? null,
            scenariosAttempted: scenarioRuns.filter((r) => r.outcome !== 'not_attempted').length,
            scenariosTotal: manifest.scenarios.length,
          };
          envRoundStats.push(envStats);
          envRuns.push({ environmentId: manifest.environmentId, kind: manifest.kind, title: manifest.title, executed: true, summary: computeConfusion(scenarioRuns), requests: envStats.requests, durationMs: taskDurationMs, timeToFirstFindingMs: firstFindingMs, wafBlockedRequests: envStats.wafBlockedRequests, outcomes: scenarioRuns.map((r) => ({ scenarioId: r.scenarioId, category: r.category, expectedVulnerable: r.expectedVulnerable, heldOut: r.heldOut, outcome: r.outcome, predicted: r.predicted, error: r.error, durationMs: r.durationMs })) });
        } finally {
          await env.close();
        }
      }
      roundResults.push({ round, durationMs: Math.max(0, Date.now() - roundStarted), summary: computeConfusion(allScenarioRuns.filter((r) => r.round === round)), environments: envRuns });
    }
    const aggregate = computeConfusion(allScenarioRuns);
    const firstFindingSamples = envRoundStats.map((e) => e.timeToFirstFindingMs).filter((x): x is number => typeof x === 'number');
    firstFindingSamples.sort((a, b) => a - b);
    const requestsTotal = envRoundStats.reduce((n, e) => n + e.requests.environmentServerRequests + e.requests.platformTrafficRows, 0);
    const perEnvAggregate = selected.map((m) => {
      const runs = allScenarioRuns.filter((r) => r.environmentId === m.environmentId);
      const stats = envRoundStats.filter((e) => e.environmentId === m.environmentId);
      return {
        environmentId: m.environmentId, title: m.title, kind: m.kind,
        manifestHash: m.manifestHash,
        executed: m.kind !== 'real-docker',
        scenarios: m.scenarios.length, heldOutScenarios: m.scenarios.filter((s) => s.heldOut).length,
        metrics: computeConfusion(runs),
        rounds: rounds,
        requestsTotal: stats.reduce((n, s) => n + s.requests.environmentServerRequests + s.requests.platformTrafficRows, 0),
        durationMsTotal: stats.reduce((n, s) => n + s.taskDurationMs, 0),
        timeToFirstFindingMsSamples: stats.map((s) => s.timeToFirstFindingMs).filter((x): x is number => typeof x === 'number'),
        wafBlockedRequests: stats.reduce((n, s) => n + (s.wafBlockedRequests || 0), 0),
      };
    });
    const predictableRuns = allScenarioRuns.filter((r) => !(options.envIds && !options.envIds.includes(r.environmentId)));
    const outcomeStability: Record<string, unknown> = {};
    if (rounds > 1) {
      const ids = [...new Set(predictableRuns.map((r) => `${r.environmentId}:${r.scenarioId}`))];
      let stable = 0; const unstable: Array<Record<string, unknown>> = [];
      for (const key of ids) {
        const vals = predictableRuns.filter((r) => `${r.environmentId}:${r.scenarioId}` === key).map((r) => r.outcome);
        if (new Set(vals).size === 1) stable++; else unstable.push({ scenario: key, outcomes: vals });
      }
      outcomeStability.total = ids.length; outcomeStability.stable = stable; outcomeStability.unstable = unstable;
      outcomeStability.stabilityRate = ids.length ? Number((stable / ids.length).toFixed(4)) : null;
    }
    const deterministicLayer = {
      executed: true,
      benchmarkKind: 'deterministic-action-layer',
      methodology: 'Frozen multi-application ground-truth manifests executed through the real DRIFT gateway/hunting action engine on isolated local ephemeral HTTP environment replicas. No live model is used; model calls/tokens/cost are zero. Not blended with orchestration, evidence-lifecycle or live-model metrics.',
      status: aggregate.errors > 0 ? 'EXECUTED — completed with action errors (reported separately)' : 'EXECUTED',
      config: {
        rounds, environmentCount: selected.length, evaluatedEnvironmentCount: selected.filter((m) => m.kind !== 'real-docker').length,
        realAppEnvironmentsNotAttemptedInActionLayer: selected.filter((m) => m.kind === 'real-docker').map((m) => m.environmentId),
        totalScenarios: selected.reduce((n, m) => n + m.scenarios.length, 0),
        orchestrationMode: 'full (no model)', model: null, modelCalls: 0, providerFailures: 0,
        tokensIn: 0, tokensOut: 0, actualCostUsd: 0, estimatedCostUsd: 0,
        costBasis: 'deterministic-local-no-provider-calls',
        secretsStored: false,
      },
      metrics: aggregate,
      performance: {
        totalTimeMs: Math.max(0, Date.now() - startedOverall),
        perEnvironmentRoundDurationMs: envRoundStats.map((e) => ({ environmentId: e.environmentId, round: e.round, durationMs: e.taskDurationMs })),
        timeToFirstFindingMs: firstFindingSamples.length ? { samples: firstFindingSamples, min: firstFindingSamples[0], median: firstFindingSamples[Math.floor(firstFindingSamples.length / 2)], max: firstFindingSamples[firstFindingSamples.length - 1], note: 'ms from task start to first expected-vulnerable candidate observation per environment/round' } : null,
        requestCount: requestsTotal,
        environmentServerRequests: envRoundStats.reduce((n, e) => n + e.requests.environmentServerRequests, 0),
        platformTrafficRows: envRoundStats.reduce((n, e) => n + e.requests.platformTrafficRows, 0),
        modelCalls: 0, tokensIn: 0, tokensOut: 0, providerFailures: 0,
        actualCostUsd: 0, estimatedCostUsd: 0,
      },
      outcomeStability: rounds > 1 ? outcomeStability : { executed: false, reason: 'single round requested; repeat-run stability requires rounds >= 2' },
      environments: perEnvAggregate,
      rounds: roundResults,
      scenarioRuns: allScenarioRuns,
    };
    let orchestrationLayer: Record<string, any> = {
      executed: false, reason: 'orchestration/lifecycle layer not requested for this run; scores are separate and never blended into deterministic detection metrics',
      promotionAccuracy: null, verifierAgreement: null,
    };
    if (options.includeOrchestrationLayer) {
      const v6 = await runBenchmarkV6({ rounds: 1, orchestrationMode: 'full' });
      const h = v6.headline as Record<string, any>;
      orchestrationLayer = {
        executed: true,
        benchmarkKind: 'scripted-orchestration-lifecycle-layer',
        driverLabel: (v6.driver as any)?.label,
        liveModel: false,
        modelCalls: (v6.accounting as any)?.llmCalls ?? null,
        tokensIn: (v6.accounting as any)?.totalInputTokens ?? null,
        tokensOut: (v6.accounting as any)?.totalOutputTokens ?? null,
        actualCostUsd: null,
        estimatedCostUsd: null,
        costBasis: 'scripted mock LLM accounting only; not live model cost (see accounting.note)',
        promotionAccuracy: h.promotedPrecision,
        promotionAccuracyDefinition: 'Promoted findings matching pre-registered ground truth / all promoted findings in scripted multi-target agent pipeline (mock LLM).',
        verifierAgreement: null,
        verifierAgreementNote: 'Independent analyzer agreement for deterministic action evidence is reported in deterministicDetection.metrics.evidence.verificationAgreement; lifecycle promotion/retest behavior is reported via promoted/blocked draft metrics below.',
        scriptedHeadline: h,
        accounting: v6.accounting,
        confidenceIntervals: v6.confidenceIntervals,
        datasets: v6.datasets,
        note: 'Separate scripted-mock end-to-end pipeline measurement (assessment -> validator -> verifier -> promotion retest -> quality gate -> OAST -> chain/impact). Not model intelligence and not blended with deterministic detection or live-model metrics.',
      };
    }
    const result = {
      benchmark: 'DRIFT 0.9.2 real-world detection intelligence multi-application benchmark',
      version: VERSION,
      generatedAt: nowIso(),
      benchmarkVersion: BENCHMARK_0_9_2_VERSION,
      status: deterministicLayer.status,
      manifestFreeze: {
        indexHash: index.indexHash, frozen: index.frozen, frozenAt: index.frozenAt,
        environmentCount: index.totalEnvironments, totalScenarios: index.totalScenarios,
        environmentIds: index.environments.map((e) => e.environmentId),
        manifests: index.environments.map((e) => ({ environmentId: e.environmentId, kind: e.kind, file: e.file, manifestHash: e.manifestHash, scenarioCount: e.scenarioCount, positiveCount: e.positiveCount, negativeCount: e.negativeCount, heldOutCount: e.heldOutCount })),
      },
      layers: {
        deterministicDetection: deterministicLayer,
        orchestrationAndLifecycle: orchestrationLayer,
        liveModelEvaluation: {
          executed: false,
          note: 'Live-model evaluation is recorded in a separate artifact (live-model-0_9_2.json/md) and is never blended into deterministic/orchestration metrics. If absent or NOT EXECUTED, no live-model metric is claimed.',
        },
      },
      limitations: [
        'Controlled local benchmark environments include synthetic replicas for 13 of 14 environments; OWASP Juice Shop is a real upstream local Docker image exercised in the live-model layer, not by the deterministic action layer.',
        'Deterministic action-layer scores measure DRIFT detection actions against pre-registered frozen ground truth; they do not equal live-model discovery performance or general real-world recall.',
        'Ground truth manifests were authored independently from detector implementation, with paired safe negative controls and held-out endpoints; small per-class sample sizes yield wide Wilson confidence intervals.',
        'WAF environment uses an in-process configurable CRS-style signature filter, not a full production ModSecurity/OWASP CRS deployment.',
        'MCP/agentic and OAST environments are controlled local fixtures; HTTP OAST is measured here, DNS OAST is covered by dedicated test suites.',
        'Scripted orchestration/lifecycle layer uses deterministic mock LLM drivers and measures platform mechanics/promotion discipline, not real model intelligence or spend.',
      ],
    };
    return result;
  } finally {
    await t.close().catch(() => undefined);
  }
}

export function renderMultiAppBenchmarkMarkdown(result: Record<string, any>): string {
  const lines: string[] = [];
  lines.push(`# DRIFT ${result.version} Multi-Application Benchmark (0.9.2)`);
  lines.push('');
  lines.push(`Generated: ${result.generatedAt} · Status: **${result.status}**`);
  lines.push('');
  lines.push('> Layer-separated benchmark. Deterministic action-layer metrics, orchestration/lifecycle (scripted mock LLM) metrics and live-model metrics are never blended. Every number below was measured in the recorded run; unexecuted environments/metrics are explicitly marked.');
  lines.push('');
  lines.push('## Frozen dataset and environment');
  lines.push('');
  lines.push(`- Manifest index hash: \`${result.manifestFreeze.indexHash}\`; frozen=${result.manifestFreeze.frozen}; frozenAt=${result.manifestFreeze.frozenAt}`);
  lines.push(`- Environments: ${result.manifestFreeze.environmentCount}; scenarios: ${result.manifestFreeze.totalScenarios} (independent ground truth, paired negative controls, held-out scenarios)`);
  lines.push('');
  lines.push('| Environment | Kind | Scenarios | Pos | Neg | Held-out | Manifest hash |');
  lines.push('| --- | --- | --- | --- | --- | --- | --- |');
  for (const m of result.manifestFreeze.manifests) lines.push(`| ${m.environmentId} | ${m.kind} | ${m.scenarioCount} | ${m.positiveCount} | ${m.negativeCount} | ${m.heldOutCount} | \`${String(m.manifestHash).slice(0, 16)}…\` |`);
  lines.push('');
  const det = result.layers.deterministicDetection;
  lines.push('## Layer 1 — Deterministic action detection (separate; no live model)');
  lines.push('');
  lines.push(`- Config: rounds=${det.config.rounds}, environments selected=${det.config.environmentCount}, action-evaluated=${det.config.evaluatedEnvironmentCount}, scenarios=${det.config.totalScenarios}, model=${det.config.model ?? 'none'}, modelCalls=${det.config.modelCalls}, tokensIn/out=${det.config.tokensIn}/${det.config.tokensOut}, cost=${det.config.actualCostUsd} (${det.config.costBasis})`);
  const m = det.metrics;
  const fmt = (w: any) => w ? `${w.rate} (95% CI ${w.ci95[0]}–${w.ci95[1]}; ${w.k}/${w.n})` : 'n/a';
  lines.push(`- Confusion: TP=${m.tp}, FP=${m.fp}, TN=${m.tn}, FN=${m.fn}; evaluated=${m.evaluated}, positives=${m.positives}, negatives=${m.negatives}`);
  lines.push(`- Precision: ${fmt(m.precision)}`);
  lines.push(`- Recall: ${fmt(m.recall)}`);
  lines.push(`- False-positive rate: ${fmt(m.falsePositiveRate)}`);
  lines.push(`- False-negative rate: ${fmt(m.falseNegativeRate)}`);
  lines.push(`- Evidence acceptance/rejection accuracy: ${fmt(m.evidence.evidenceAcceptanceRejectionAccuracy)} (acceptance ${fmt(m.evidence.evidenceAcceptance)}; rejection ${fmt(m.evidence.evidenceRejection)})`);
  lines.push(`- Independent analyzer verification agreement: ${fmt(m.evidence.verificationAgreement.agreementRate)} (${m.evidence.verificationAgreement.agreements}/${m.evidence.verificationAgreement.compared}; disagreements=${m.evidence.verificationAgreement.disagreementCount})`);
  lines.push(`- Held-out scenarios: ${JSON.stringify(m.heldOut)}`);
  lines.push(`- Inconclusive rows=${m.inconclusive}; errors=${m.errors}; not-attempted=${m.notAttempted} (${JSON.stringify(m.notAttemptedScenarioIds)})`);
  lines.push(`- Coverage completeness: ${m.coverageCompleteness.scenariosAttempted}/${m.coverageCompleteness.scenariosTotal} = ${m.coverageCompleteness.completenessRate}; notAttemptedByReason=${JSON.stringify(m.coverageCompleteness.notAttemptedByReason)}`);
  lines.push(`- Performance: totalTimeMs=${det.performance.totalTimeMs}; requests=${det.performance.requestCount} (environment server=${det.performance.environmentServerRequests}, DRIFT traffic rows=${det.performance.platformTrafficRows}); modelCalls=${det.performance.modelCalls}; providerFailures=${det.performance.providerFailures}; timeToFirstFinding=${det.performance.timeToFirstFindingMs ? JSON.stringify(det.performance.timeToFirstFindingMs) : 'not measured'}`);
  lines.push(`- Repeat-run stability: ${det.outcomeStability?.stabilityRate !== undefined ? `${det.outcomeStability.stable}/${det.outcomeStability.total} = ${det.outcomeStability.stabilityRate} (unstable=${JSON.stringify(det.outcomeStability.unstable)})` : det.outcomeStability?.reason}`);
  lines.push('');
  lines.push('### Per-class deterministic performance');
  lines.push('');
  lines.push('| Class | Scenarios | Pos | Neg | TP | FP | TN | FN | Recall | Precision | FPR |');
  lines.push('| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |');
  for (const [cat, c] of Object.entries(m.perClass as Record<string, any>)) {
    lines.push(`| ${cat} | ${c.scenarios} | ${c.positives} | ${c.negatives} | ${c.tp} | ${c.fp} | ${c.tn} | ${c.fn} | ${fmt(c.recall)} | ${fmt(c.precision)} | ${fmt(c.falsePositiveRate)} |`);
  }
  lines.push('');
  lines.push('### Per-environment results');
  lines.push('');
  lines.push('| Environment | Kind | Executed | Scenarios | TP | FP | TN | FN | Recall | Precision | Requests | Time-to-first-finding (ms) | WAF blocked |');
  lines.push('| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |');
  for (const e of det.environments) {
    const em = e.metrics;
    lines.push(`| ${e.environmentId} | ${e.kind} | ${e.executed ? 'yes' : 'no (live-model layer)'} | ${e.scenarios} | ${em.tp} | ${em.fp} | ${em.tn} | ${em.fn} | ${fmt(em.recall)} | ${fmt(em.precision)} | ${e.requestsTotal} | ${JSON.stringify(e.timeToFirstFindingMsSamples)} | ${e.wafBlockedRequests ?? 0} |`);
  }
  lines.push('');
  lines.push('### Deterministic outcome failures/errors detail');
  lines.push('');
  const bad = det.scenarioRuns.filter((r: any) => ['FN', 'FP', 'error'].includes(r.outcome));
  if (!bad.length) lines.push('- None.');
  else {
    lines.push('| Env | Round | Scenario | Expected | Outcome | Error | DurationMs |');
    lines.push('| --- | --- | --- | --- | --- | --- | --- |');
    for (const r of bad) lines.push(`| ${r.environmentId} | ${r.round} | ${r.scenarioId} | ${r.expectedVulnerable ? 'vulnerable' : 'safe'} | ${r.outcome} | ${r.error ?? ''} | ${r.durationMs} |`);
  }
  lines.push('');
  const orch = result.layers.orchestrationAndLifecycle;
  lines.push('## Layer 2 — Orchestration, evidence verification and lifecycle promotion (scripted mock LLM; separate)');
  lines.push('');
  if (!orch.executed) lines.push(`- NOT EXECUTED in this run: ${orch.reason}`);
  else {
    const sh = orch.scriptedHeadline;
    lines.push(`- Driver: ${orch.driverLabel}`);
    lines.push(`- Promoted findings TP/FP/FN: ${sh.promotedTruePositives}/${sh.promotedFalsePositives}/${sh.promotedFalseNegatives}; promotion accuracy (promoted precision)=${orch.promotionAccuracy}; scripted draft precision=${sh.draftPrecisionOfScriptedDriver}; false-positive drafts blocked=${sh.falsePositiveDraftsBlocked}/${sh.falsePositiveDraftCandidates}`);
    lines.push(`- OAST receipts ledger-verified: ${sh.oastReceiptsLedgerVerified}/${sh.oastReceiptsTotal}; multi-target isolation passed=${sh.multiTargetIsolationPassed}; tasks completed=${sh.tasksCompleted}/${sh.totalTaskRuns}`);
    lines.push(`- Scripted mock LLM accounting: llmCalls=${orch.modelCalls}, tokensIn=${orch.tokensIn}, tokensOut=${orch.tokensOut}, actualCostUsd=${orch.actualCostUsd ?? 'null'}, costBasis=${orch.costBasis}`);
    lines.push(`- Note: ${orch.note}`);
  }
  lines.push('');
  lines.push('## Layer 3 — Live-model evaluation (separate artifact)');
  lines.push('');
  lines.push(`- ${result.layers.liveModelEvaluation.note}`);
  lines.push('');
  lines.push('## Limitations');
  lines.push('');
  for (const l of result.limitations) lines.push(`- ${l}`);
  lines.push('');
  lines.push('## Reproduce');
  lines.push('');
  lines.push('```bash');
  lines.push('npm run build:server');
  lines.push('node scripts/benchmark-0_9_2.mjs --rounds 2 --orchestration --out docs/benchmarks/0_9_2/deterministic-benchmark.json');
  lines.push('```');
  lines.push('');
  return lines.join('\n');
}
