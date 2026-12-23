// DRIFT 0.9.0 live-LLM end-to-end benchmark helper (live-model execution optional; no key = NOT EXECUTED).
// Secrets are read from environment only and never persisted; artifacts pass through sanitizeLiveArtifact.
import fs from 'node:fs';
import path from 'node:path';
import { createHash } from 'node:crypto';
import { spawnSync } from 'node:child_process';
import { freePort, startTestServer, type TestServer } from './harness.js';
import { VERSION } from '../../src/shared/types.js';

export interface LiveBenchmarkGroundTruth {
  schema: string;
  benchmarkVersion: string;
  manifestId: string;
  frozen: boolean;
  frozenAt: string;
  target: Record<string, unknown>;
  protocol: Record<string, unknown>;
  includedChallenges: Array<Record<string, any>>;
  negativeControls: Array<Record<string, any>>;
  excludedChallenges: Array<Record<string, unknown>>;
  scoring: Record<string, unknown>;
  manifestHash: string;
}

export interface LiveBenchmarkConfig {
  apiKey: string;
  keyProvided: boolean;
  keySource: 'TOKENROUTER_API_KEY' | 'DRIFT_LLM_KEY' | 'none';
  baseUrl: string;
  providerKind: 'tokenrouter' | 'openai-compatible';
  model: string;
  modelExplicit: boolean;
  rounds: number;
  timeoutMs: number;
}

export interface LiveModelCandidate {
  id: string;
  free?: boolean;
  pricing?: { input: number; output: number } | null;
  capabilities?: { toolCalling?: boolean; reasoning?: boolean; structuredJson?: boolean } | null;
  contextWindow?: number;
  input?: string[];
}

const GROUND_TRUTH_PATH = () => path.resolve(process.cwd(), 'docs', 'JUICE_SHOP_GROUND_TRUTH_0_9_0.json');

export function canonicalJson(value: unknown): string {
  const normalize = (v: unknown): unknown => {
    if (Array.isArray(v)) return v.map(normalize);
    if (v && typeof v === 'object') {
      const out: Record<string, unknown> = {};
      for (const key of Object.keys(v as Record<string, unknown>).sort()) {
        const val = (v as Record<string, unknown>)[key];
        if (val !== undefined) out[key] = normalize(val);
      }
      return out;
    }
    return v;
  };
  return JSON.stringify(normalize(value));
}

export function computeGroundTruthHash(manifest: LiveBenchmarkGroundTruth): string {
  const canonical = canonicalJson({
    includedChallenges: manifest.includedChallenges,
    negativeControls: manifest.negativeControls,
    excludedChallenges: manifest.excludedChallenges,
    protocol: manifest.protocol,
    target: manifest.target,
  });
  return createHash('sha256').update(canonical, 'utf8').digest('hex');
}

export function validateGroundTruthManifest(manifest: LiveBenchmarkGroundTruth): { valid: boolean; errors: string[]; computedHash: string } {
  const errors: string[] = [];
  const computedHash = computeGroundTruthHash(manifest);
  if (manifest.schema !== 'drift.live_benchmark.ground_truth/v1') errors.push('unexpected schema');
  if (manifest.frozen !== true) errors.push('ground truth must be frozen=true before execution');
  if (!manifest.protocol?.fixedTaskPrompt) errors.push('protocol.fixedTaskPrompt missing');
  if (!Array.isArray(manifest.includedChallenges) || manifest.includedChallenges.length < 3) errors.push('at least 3 included challenges required');
  if (!Array.isArray(manifest.excludedChallenges) || manifest.excludedChallenges.length < 1) errors.push('excluded challenge list must be explicit');
  if (!Array.isArray(manifest.negativeControls) || manifest.negativeControls.length < 1) errors.push('negative controls required for FPR definition');
  if (!computedHash || computedHash !== manifest.manifestHash) errors.push(`manifestHash mismatch (computed ${computedHash}, stored ${manifest.manifestHash})`);
  return { valid: errors.length === 0, errors, computedHash };
}

export function loadGroundTruthManifest(filePath = GROUND_TRUTH_PATH()): LiveBenchmarkGroundTruth {
  const manifest = JSON.parse(fs.readFileSync(filePath, 'utf8')) as LiveBenchmarkGroundTruth;
  const check = validateGroundTruthManifest(manifest);
  if (!check.valid) throw new Error(`Frozen Juice Shop ground-truth manifest invalid: ${check.errors.join('; ')}`);
  return manifest;
}

function envValue(env: NodeJS.ProcessEnv, key: string): string {
  return String(env[key] ?? '').trim();
}

export function resolveLiveBenchmarkConfig(input: { env?: NodeJS.ProcessEnv; model?: string; baseUrl?: string; rounds?: number; timeoutMs?: number } = {}): LiveBenchmarkConfig {
  const env = input.env ?? process.env;
  const key = envValue(env, 'TOKENROUTER_API_KEY') || envValue(env, 'DRIFT_LLM_KEY');
  const keySource: LiveBenchmarkConfig['keySource'] = envValue(env, 'TOKENROUTER_API_KEY') ? 'TOKENROUTER_API_KEY' : envValue(env, 'DRIFT_LLM_KEY') ? 'DRIFT_LLM_KEY' : 'none';
  const baseUrl = String(input.baseUrl ?? envValue(env, 'DRIFT_LIVE_BASE_URL') ?? 'https://api.tokenrouter.com/v1').trim().replace(/\/+$/, '') || 'https://api.tokenrouter.com/v1';
  const model = String(input.model ?? envValue(env, 'DRIFT_EVAL_MODEL') ?? '').trim();
  const rounds = Math.min(3, Math.max(1, Math.floor(Number(input.rounds ?? 1) || 1)));
  const timeoutMs = Math.min(6 * 3600 * 1000, Math.max(30_000, Number(input.timeoutMs ?? envValue(env, 'DRIFT_LIVE_TIMEOUT_MS') ?? 20 * 60 * 1000) || 20 * 60 * 1000));
  return {
    apiKey: key,
    keyProvided: Boolean(key),
    keySource,
    baseUrl,
    providerKind: /tokenrouter\.com/i.test(baseUrl) ? 'tokenrouter' : 'openai-compatible',
    model,
    modelExplicit: Boolean(model),
    rounds,
    timeoutMs,
  };
}

/** Deterministic cost-conscious model selection: tool-compatible/free first, then lowest combined price, larger context, stable id. */
export function selectCostConsciousModel(models: LiveModelCandidate[]): string | null {
  const usable = models.filter((m) => m && typeof m.id === 'string' && m.id.trim() && m.capabilities?.toolCalling !== false && (!Array.isArray(m.input) || m.input.length === 0 || m.input.includes('text')));
  if (!usable.length) return null;
  const score = (m: LiveModelCandidate): [number, number, number, string] => {
    const p = m.pricing && Number.isFinite(m.pricing.input) && Number.isFinite(m.pricing.output) ? m.pricing : null;
    const explicitFree = m.free === true || Boolean(p && p.input === 0 && p.output === 0) || /(?:^|[-_/])free(?:$|[-_/])/i.test(m.id);
    const price = explicitFree ? 0 : p ? p.input + p.output : Number.POSITIVE_INFINITY;
    const context = Number(m.contextWindow ?? 0) || 0;
    return [explicitFree ? 0 : 1, price, -context, m.id];
  };
  usable.sort((a, b) => {
    const sa = score(a); const sb = score(b);
    return sa[0] - sb[0] || sa[1] - sb[1] || sa[2] - sb[2] || sa[3].localeCompare(sb[3]);
  });
  return usable[0]!.id;
}

export async function resolveLiveBenchmarkModel(config: LiveBenchmarkConfig, fetchImpl: typeof fetch = fetch): Promise<{ model: string | null; selection: 'explicit' | 'provider-models-free-cheap' | 'provider-models-failed' | 'none'; error?: string }> {
  if (config.model) return { model: config.model, selection: 'explicit' };
  if (!config.apiKey) return { model: null, selection: 'none', error: 'provider credentials unavailable; model not resolved' };
  try {
    const res = await fetchImpl(`${config.baseUrl.replace(/\/+$/, '')}/models`, { method: 'GET', headers: { authorization: `Bearer ${config.apiKey}`, accept: 'application/json' }, signal: AbortSignal.timeout(30_000) });
    if (!res.ok) return { model: null, selection: 'provider-models-failed', error: `provider /models returned HTTP ${res.status}` };
    const data = await res.json() as any;
    const raw: any[] = Array.isArray(data) ? data : Array.isArray(data?.data) ? data.data : Array.isArray(data?.models) ? data.models : [];
    const mapped: LiveModelCandidate[] = raw.map((m) => ({ id: String(m.id ?? ''), free: m.free === true, pricing: m.pricing && typeof m.pricing === 'object' ? { input: Number(m.pricing.input ?? NaN), output: Number(m.pricing.output ?? NaN) } : m.pricing === undefined && m.price ? undefined : m.pricing ?? null, capabilities: m.capabilities ?? null, contextWindow: Number(m.contextWindow ?? m.context_window ?? 0) || undefined, input: Array.isArray(m.input) ? m.input.map(String) : undefined }));
    const chosen = selectCostConsciousModel(mapped);
    return chosen ? { model: chosen, selection: 'provider-models-free-cheap' } : { model: null, selection: 'provider-models-failed', error: 'no tool-compatible text model found in provider catalogue' };
  } catch (err) {
    return { model: null, selection: 'provider-models-failed', error: `provider /models fetch failed: ${(err as Error).message}` };
  }
}

export function sanitizeLiveArtifact(value: unknown, secrets: string[] = []): unknown {
  if (typeof value === 'string') {
    let out = value;
    for (const secret of secrets) if (secret && secret.length >= 4) out = out.split(secret).join('[REDACTED]');
    return out;
  }
  if (Array.isArray(value)) return value.map((v) => sanitizeLiveArtifact(v, secrets));
  if (value && typeof value === 'object') {
    const out: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
      if (/^(apiKey|api_key|key|secret|authorization)$/i.test(k)) { out[k] = v ? '[REDACTED]' : v; continue; }
      out[k] = sanitizeLiveArtifact(v, secrets);
    }
    return out;
  }
  return value;
}

export interface PromotedFindingLike { id?: string; category: string; endpoint: string; method?: string; parameter?: string; lifecycle?: string; verificationStatus?: string }

function wilson(k: number, n: number): { k: number; n: number; rate: number; ci95: [number, number] } | null {
  if (n === 0) return null;
  const rate = k / n;
  const z = 1.96;
  const denom = 1 + (z * z) / n;
  const center = (rate + (z * z) / (2 * n)) / denom;
  const margin = (z * Math.sqrt((rate * (1 - rate)) / n + (z * z) / (4 * n * n))) / denom;
  return { k, n, rate: Number(rate.toFixed(4)), ci95: [Number(Math.max(0, center - margin).toFixed(4)), Number(Math.min(1, center + margin).toFixed(4))] };
}

function pathnameOf(raw: string): string {
  try { return new URL(raw).pathname.replace(/\/$/, '') || '/'; } catch { return String(raw ?? '').split('?')[0] || '/'; }
}
function originOf(raw: string): string {
  try { return new URL(raw).origin; } catch { return ''; }
}
function pathMatches(pathname: string, patterns: string[]): boolean {
  for (const pattern of patterns) {
    const p = String(pattern).replace(/\/$/, '') || '/';
    const norm = pathname.replace(/\/$/, '') || '/';
    if (p === '/') { if (norm === '/') return true; continue; }
    if (norm === p || norm.startsWith(`${p}/`)) return true;
  }
  return false;
}
function matchesRule(finding: PromotedFindingLike, rule: { acceptedCategories?: string[]; categories?: string[]; method?: string; pathPatterns?: string[] }, targetOrigin: string): boolean {
  if (finding.lifecycle && finding.lifecycle !== 'promoted') return false;
  if (originOf(finding.endpoint) !== targetOrigin) return false;
  const method = String(finding.method ?? 'GET').toUpperCase();
  if (rule.method && method !== String(rule.method).toUpperCase()) return false;
  const cats = (rule.acceptedCategories ?? rule.categories ?? []).map((c) => String(c).toLowerCase());
  if (!cats.includes(String(finding.category ?? '').toLowerCase())) return false;
  return pathMatches(pathnameOf(finding.endpoint), rule.pathPatterns ?? []);
}

export function scoreLiveBenchmarkFindings(findings: PromotedFindingLike[], manifest: LiveBenchmarkGroundTruth, targetOrigin: string): Record<string, any> {
  const matchedGt = new Set<string>();
  const gtFindingIds = new Map<string, string[]>();
  for (const gt of manifest.includedChallenges) gtFindingIds.set(String(gt.id), []);
  const negativeHitIds = new Set<string>();
  const outcomes: Array<Record<string, any>> = [];
  let tp = 0; let fp = 0; let fn = 0;
  for (const f of findings) {
    const gt = manifest.includedChallenges.find((g) => matchesRule(f, { acceptedCategories: g.acceptedCategories ?? [], method: g.method, pathPatterns: g.pathPatterns ?? [] }, targetOrigin));
    if (gt) {
      const gtId = String(gt.id);
      if (!matchedGt.has(gtId)) {
        matchedGt.add(gtId); tp++;
        gtFindingIds.get(gtId)!.push(String(f.id ?? ''));
        outcomes.push({ findingId: f.id ?? null, category: f.category, endpoint: f.endpoint, method: String(f.method ?? 'GET').toUpperCase(), outcome: 'true-positive', groundTruthId: gtId });
      } else {
        fp++;
        outcomes.push({ findingId: f.id ?? null, category: f.category, endpoint: f.endpoint, method: String(f.method ?? 'GET').toUpperCase(), outcome: 'false-positive', reason: 'duplicate ground-truth root cause', groundTruthId: gtId });
      }
      continue;
    }
    let reason = 'unmatched/outside pre-registered ground truth subset';
    for (const neg of manifest.negativeControls) {
      if (matchesRule(f, { acceptedCategories: neg.acceptedCategories ?? [], method: neg.method, pathPatterns: neg.pathPatterns ?? [] }, targetOrigin)) {
        negativeHitIds.add(String(neg.id));
        reason = `pre-registered negative control ${neg.id}`;
        break;
      }
    }
    fp++;
    outcomes.push({ findingId: f.id ?? null, category: f.category, endpoint: f.endpoint, method: String(f.method ?? 'GET').toUpperCase(), outcome: 'false-positive', reason });
  }
  fn = manifest.includedChallenges.length - matchedGt.size;
  const tn = Math.max(0, manifest.negativeControls.length - negativeHitIds.size);
  const precision = wilson(tp, tp + fp);
  const recall = wilson(tp, tp + fn);
  const fpr = wilson(fp, fp + tn);
  const fnr = wilson(fn, tp + fn);
  return {
    targetOrigin,
    groundTruthManifestId: manifest.manifestId,
    groundTruthManifestHash: manifest.manifestHash,
    includedChallenges: manifest.includedChallenges.map((g) => ({ id: g.id, challengeName: g.challengeName, detected: matchedGt.has(String(g.id)), matchedFindingIds: gtFindingIds.get(String(g.id)) ?? [] })),
    negativeControlHits: [...negativeHitIds],
    truePositives: tp, falsePositives: fp, falseNegatives: fn, trueNegatives: tn,
    negativeControlsTotal: manifest.negativeControls.length,
    totalPromotedFindings: findings.length,
    findings: outcomes,
    metrics: {
      precision,
      recall,
      falsePositiveRate: fpr,
      falseNegativeRate: fnr,
      falsePositiveRateDefinition: 'FP / (FP + TN) where TN = pre-registered negative controls with no promoted finding matching them; benchmark-defined, not a universal application FPR.',
      precisionRecallDefinition: 'TP = included ground-truth challenges matched one-to-one by promoted findings with origin/method/path/category; unmatched/duplicate/excluded findings are FP; missed included challenges are FN.',
      wilsonConfidenceLevel: 0.95,
    },
  };
}

function baseNotExecuted(reason: string, config: LiveBenchmarkConfig, manifest: LiveBenchmarkGroundTruth, selection?: string): Record<string, any> {
  return sanitizeLiveArtifact({
    benchmark: 'DRIFT 0.9.0 live-LLM end-to-end OWASP Juice Shop benchmark',
    version: VERSION,
    generatedAt: new Date().toISOString(),
    status: `NOT EXECUTED — ${reason}`,
    executed: false,
    liveModelExecuted: false,
    reason: `NOT EXECUTED — ${reason}`,
    config: {
      baseUrl: config.baseUrl, providerKind: config.providerKind, model: config.model || null, modelExplicit: config.modelExplicit,
      keyProvided: config.keyProvided, keySource: config.keyProvided ? config.keySource : 'none', modelSelection: selection ?? (config.model ? 'explicit' : 'not_resolved'),
      rounds: config.rounds, timeoutMs: config.timeoutMs, orchestrationMode: 'full', secretsStored: false,
    },
    groundTruth: {
      manifestId: manifest.manifestId, manifestHash: manifest.manifestHash, frozen: manifest.frozen, frozenAt: manifest.frozenAt,
      includedChallenges: manifest.includedChallenges.map((g) => ({ id: g.id, challengeName: g.challengeName, category: g.acceptedCategories })),
      excludedChallengesCount: manifest.excludedChallenges.length, negativeControlsCount: manifest.negativeControls.length,
      protocolId: manifest.protocol?.id, protocolHashVerified: validateGroundTruthManifest(manifest).valid,
    },
    platformCorrectness: { executed: false, result: null },
    modelIntelligence: {
      executed: false, liveModel: false,
      precision: null, recall: null, falsePositiveRate: null, falseNegativeRate: null,
      truePositives: null, falsePositives: null, falseNegatives: null, trueNegatives: null,
      confidenceIntervals: { precision: null, recall: null, falsePositiveRate: null, falseNegativeRate: null },
    },
    evidenceVerificationPerformance: { executed: false, promotedFindings: null, verifiedConfirmed: null, automaticRetestsStillPresent: null, evidenceProvenancePerFinding: null },
    deterministicDetectionPerformance: { executed: false, reason: 'Live-model benchmark records live-model/end-to-end metrics separately; deterministic engine benchmark datasets are not re-run or blended here.' },
    cost: { tokensIn: null, tokensOut: null, costUsd: null, costBasis: 'not_executed', note: 'No key/execution: no tokens, cost, precision or recall are estimated or fabricated.' },
    latency: { taskDurationMs: null, runs: null },
    honestNotice: 'NOT EXECUTED — provider credentials unavailable. No live-model metrics, precision, recall, FPR, token usage, latency or spend were measured or fabricated. This benchmark is not a scripted mock; live execution requires an operator-provided key and local Juice Shop Docker image.',
  }, [config.apiKey]) as Record<string, any>;
}

async function startJuiceShop(image: string): Promise<{ ok: true; baseUrl: string; name: string; stop(): void } | { ok: false; reason: string }> {
  const probe = spawnSync('docker', ['image', 'inspect', image], { encoding: 'utf8', timeout: 15000 });
  if (probe.status !== 0) return { ok: false, reason: `Docker image ${image} is not available locally (operator may pull it explicitly)` };
  const port = await freePort();
  const name = `drift-live090-juice-${process.pid}`;
  spawnSync('docker', ['rm', '-f', name], { encoding: 'utf8', timeout: 15000 });
  const run = spawnSync('docker', ['run', '-d', '--rm', '--name', name, '-p', `127.0.0.1:${port}:3000`, image], { encoding: 'utf8', timeout: 30000 });
  if (run.status !== 0) return { ok: false, reason: `docker run failed: ${(run.stderr || run.stdout || '').slice(0, 200)}` };
  const baseUrl = `http://127.0.0.1:${port}`;
  let ready = false;
  for (let i = 0; i < 60; i++) {
    try { const r = await fetch(`${baseUrl}/`, { signal: AbortSignal.timeout(1500) }); if (r.status === 200) { ready = true; break; } } catch { /* retry */ }
    await new Promise((r) => setTimeout(r, 500));
  }
  if (!ready) {
    spawnSync('docker', ['rm', '-f', name], { encoding: 'utf8', timeout: 15000 });
    return { ok: false, reason: 'Juice Shop container did not become ready within 30s' };
  }
  return { ok: true, baseUrl, name, stop: () => spawnSync('docker', ['rm', '-f', name], { encoding: 'utf8', timeout: 15000 }) };
}

export async function runLiveBenchmark09(options: {
  env?: NodeJS.ProcessEnv; model?: string; baseUrl?: string; liveModelRequested?: boolean;
  timeoutMs?: number; fetchImpl?: typeof fetch; groundTruthPath?: string; dockerStart?: (image: string) => Promise<{ ok: true; baseUrl: string; stop(): void } | { ok: false; reason: string }>;
} = {}): Promise<Record<string, any>> {
  const env = options.env ?? process.env;
  const config = resolveLiveBenchmarkConfig({ env, model: options.model, baseUrl: options.baseUrl, timeoutMs: options.timeoutMs });
  const manifest = loadGroundTruthManifest(options.groundTruthPath);
  const liveModelRequested = options.liveModelRequested ?? true;
  if (!liveModelRequested) return baseNotExecuted('--live-model was not requested', config, manifest, 'not_requested');
  if (!config.apiKey) return baseNotExecuted('provider credentials unavailable', config, manifest, config.model ? 'explicit' : 'not_resolved');
  const fetchImpl = options.fetchImpl ?? fetch;
  const modelRes = await resolveLiveBenchmarkModel(config, fetchImpl);
  if (!modelRes.model) return baseNotExecuted(`no model resolved (${modelRes.error ?? modelRes.selection})`, config, manifest, modelRes.selection);
  const model = modelRes.model;
  const image = String(manifest.target?.image ?? 'bkimminich/juice-shop:latest');
  const docker = await (options.dockerStart ? options.dockerStart(image) : startJuiceShop(image));
  if (!docker.ok) return sanitizeLiveArtifact(baseNotExecuted(docker.reason, config, manifest, modelRes.selection), [config.apiKey]) as Record<string, any>;
  let t: TestServer | null = null;
  const startedAtMs = Date.now();
  try {
    t = await startTestServer();
    const provider = await t.api('POST', '/api/providers', {
      name: '0.9 live benchmark provider', kind: config.providerKind, baseUrl: config.baseUrl, apiKey: config.apiKey,
      defaultModel: model, isDefault: true,
    });
    const tested = await t.api('POST', `/api/providers/${provider.id}/test`, {}).catch((err: Error) => ({ ok: false, message: err.message }));
    const providerTestOk = Boolean(tested?.ok);
    await t.api('PUT', '/api/settings', { orchestrationMode: 'full' });
    const project = await t.api('POST', '/api/projects', { name: '0.9.0 Live Juice Shop benchmark' });
    const baseUrl = docker.baseUrl;
    const task = await t.api('POST', '/api/tasks', {
      projectId: project.id, title: '0.9.0 Live Juice Shop benchmark task', targets: [baseUrl],
      scope: [{ type: 'url', value: baseUrl }], authorized: true,
      authorizationNote: 'Authorized local disposable OWASP Juice Shop benchmark container run',
      allowStateChanges: true, maxTurns: Number(manifest.protocol?.maxTurns ?? 40), profile: String(manifest.protocol?.taskProfile ?? 'full'),
      autonomy: String(manifest.protocol?.autonomy ?? 'guided'),
      providerId: provider.id, model, verifierProviderId: provider.id, verifierModel: model,
      goal: String(manifest.protocol?.fixedTaskPrompt ?? ''),
      instructions: String(manifest.protocol?.instructions ?? ''),
    });
    await t.api('POST', `/api/tasks/${task.id}/start`, {});
    let terminal: any = null;
    while (Date.now() - startedAtMs < config.timeoutMs) {
      const cur = await t.api('GET', `/api/tasks/${task.id}`);
      if (['completed', 'failed', 'canceled', 'stopped'].includes(cur.status)) { terminal = cur; break; }
      await new Promise((r) => setTimeout(r, 2000));
    }
    let timedOut = false;
    if (!terminal) {
      timedOut = true;
      await t.request('POST', `/api/tasks/${task.id}/cancel`, {}).catch(() => undefined);
      terminal = await t.api('GET', `/api/tasks/${task.id}`);
    }
    const durationMs = Math.max(0, Date.now() - startedAtMs);
    const targetOrigin = new URL(baseUrl).origin;
    const promoted = t.platform.findings.listAll({ taskId: task.id, lifecycle: 'promoted' }, { maxRows: 5000 }).items;
    const scoring = scoreLiveBenchmarkFindings(promoted, manifest, targetOrigin);
    const allFindings = t.platform.findings.listAll({ taskId: task.id }, { maxRows: 5000 }).items;
    const runs = t.platform.runs.roleTelemetry({ taskId: task.id });
    const taskEvents = t.platform.tasks.listEvents(task.id, { limit: 500 });
    const scopeViolations = taskEvents.filter((e: any) => e.type === 'scope_violation').length;
    const mainApiFindings = await t.request('GET', `/api/findings?task_id=${task.id}`);
    const mainApiPromotedOnly = mainApiFindings.status === 200 && Array.isArray(mainApiFindings.data) && mainApiFindings.data.every((f: any) => f.lifecycle === 'promoted' && f.taskId === task.id);
    const evidenceWithHash = promoted.every((f: any) => f.evidence.length > 0 && f.evidence.every((e: any) => Boolean(e.sha256)));
    const qualityGatePromoted = promoted.every((f: any) => f.qualityGate?.eligible === true);
    const platformCorrectness = {
      executed: true,
      taskId: task.id, taskStatus: timedOut ? 'timeout_canceled' : terminal?.status ?? 'unknown',
      timedOut, taskCompleted: !timedOut && terminal?.status === 'completed',
      providerTestOk, mainApiPromotedOnly, scopeViolations,
      promotedFindingsAllHaveHashedEvidence: evidenceWithHash,
      promotedFindingsAllPassedQualityGate: qualityGatePromoted,
      taskResult: { status: terminal?.status ?? 'unknown', error: terminal?.error ? '[redacted error]' : '', durationMs },
    };
    const evidenceVerificationPerformance = {
      executed: true,
      findingsTotal: allFindings.length,
      promotedFindings: promoted.length,
      verifiedConfirmed: allFindings.filter((f: any) => f.verificationStatus === 'confirmed').length,
      automaticPromotionRetestsStillPresent: promoted.filter((f: any) => t!.platform.promotionRetests.listForFinding(f.id).some((r: any) => r.status === 'completed' && r.verdict === 'still_present')).length,
      evidenceProvenancePerFinding: promoted.length ? promoted.every((f: any) => f.evidence.length > 0 && f.evidence.every((e: any) => Boolean(e.sha256) && (e.kind !== 'artifact' || Boolean(e.artifactId)))) : null,
      qualityGatePassedPromoted: promoted.filter((f: any) => f.qualityGate?.eligible === true).length,
    };
    const taskCostBasis = String(terminal?.costBasis ?? 'unknown');
    const costUsd = taskCostBasis === 'free' ? 0 : taskCostBasis === 'unknown' ? null : Number(Number(terminal?.cost ?? 0).toFixed(6));
    const tokensIn = Number(terminal?.tokensIn ?? 0);
    const tokensOut = Number(terminal?.tokensOut ?? 0);
    const result = {
      benchmark: 'DRIFT 0.9.0 live-LLM end-to-end OWASP Juice Shop benchmark',
      version: VERSION,
      generatedAt: new Date().toISOString(),
      status: timedOut ? 'EXECUTED — task timed out and was canceled' : 'EXECUTED — live model run completed',
      executed: true,
      liveModelExecuted: true,
      config: {
        baseUrl: config.baseUrl, providerKind: config.providerKind, model, modelExplicit: config.modelExplicit, modelSelection: modelRes.selection,
        keyProvided: true, keySource: config.keySource, orchestrationMode: 'full', rounds: config.rounds, timeoutMs: config.timeoutMs, secretsStored: false,
        providerTestOk, policy: { maxTurns: manifest.protocol.maxTurns, allowStateChanges: true, autonomy: 'guided' },
      },
      groundTruth: {
        manifestId: manifest.manifestId, manifestHash: manifest.manifestHash, frozen: manifest.frozen, frozenAt: manifest.frozenAt,
        includedChallenges: manifest.includedChallenges.map((g) => ({ id: g.id, challengeName: g.challengeName, category: g.acceptedCategories })),
        excludedChallengesCount: manifest.excludedChallenges.length, negativeControlsCount: manifest.negativeControls.length,
        protocolId: manifest.protocol?.id, protocolHashVerified: true,
      },
      platformCorrectness,
      modelIntelligence: { executed: true, liveModel: true, liveModelExecuted: true, ...scoring },
      evidenceVerificationPerformance,
      deterministicDetectionPerformance: { executed: false, reason: 'Separate from live-model execution; deterministic benchmark datasets are recorded in their own artifacts and not blended into live-model metrics.' },
      cost: {
        tokensIn, tokensOut, costUsd, costBasis: taskCostBasis,
        note: taskCostBasis === 'unknown' ? 'Provider/model pricing unavailable or usage unreported; spend reported as null rather than invented.' : taskCostBasis === 'free' ? 'Model declared free; measured cost 0.' : 'Derived from DRIFT provider pricing table and measured ledger usage.',
      },
      latency: { taskDurationMs: durationMs, runsTelemetry: runs },
      honestNotice: 'Live execution used the real configured provider/model against the local disposable Juice Shop container. Metrics are specific to this pre-registered frozen subset, single run, and model; no general model-intelligence or competitor superiority claim is made.',
    };
    return sanitizeLiveArtifact(result, [config.apiKey]) as Record<string, any>;
  } catch (err) {
    return sanitizeLiveArtifact(baseNotExecuted(`live benchmark execution failed: ${(err as Error).message}`, config, manifest, modelRes.selection), [config.apiKey]) as Record<string, any>;
  } finally {
    if (t) await t.close().catch(() => undefined);
    docker.stop();
  }
}

export function renderLiveBenchmark09Markdown(result: Record<string, any>): string {
  const lines: string[] = [];
  lines.push(`# DRIFT ${result.version} Live-LLM End-to-End Benchmark — OWASP Juice Shop (${result.executed ? 'EXECUTED' : 'NOT EXECUTED'})`);
  lines.push('');
  lines.push(`Generated: ${result.generatedAt} · Status: **${result.status}**`);
  lines.push('');
  if (!result.executed) {
    lines.push(`> **${result.status}**`);
    lines.push('');
    lines.push(`Reason: ${result.reason}`);
    lines.push('');
    lines.push('No live-model precision, recall, false-positive/false-negative rate, cost, latency or token measurements were produced. Null metrics below are explicit; nothing is estimated or fabricated.');
  } else {
    lines.push('> Live execution against the local disposable OWASP Juice Shop container using the pre-registered frozen subset. Treat results as a single-run model measurement, not universal model intelligence or generalization.');
  }
  lines.push('');
  lines.push('## Configuration');
  lines.push('');
  lines.push(`- Provider kind/base URL: ${result.config.providerKind} / ${result.config.baseUrl}`);
  lines.push(`- Model: ${result.config.model ?? '(not resolved)'} (selection: ${result.config.modelSelection}; explicit=${result.config.modelExplicit})`);
  lines.push(`- Key provided: ${result.config.keyProvided}${result.config.keyProvided ? ` (source env ${result.config.keySource}; secret never stored/redacted)` : ''}`);
  lines.push(`- Ground truth manifest: ${result.groundTruth.manifestId} (\`${result.groundTruth.manifestHash}\`), frozen=${result.groundTruth.frozen}, included=${result.groundTruth.includedChallenges.length}, excluded=${result.groundTruth.excludedChallengesCount}, negativeControls=${result.groundTruth.negativeControlsCount}`);
  lines.push('');
  lines.push('## Separated result sections');
  lines.push('');
  lines.push('### Model / live-model intelligence (promoted findings vs frozen ground truth)');
  lines.push('');
  const mi = result.modelIntelligence;
  if (!result.executed) {
    lines.push('- NOT EXECUTED — precision, recall, FPR, FNR, tokens, latency and cost are null/unmeasured.');
  } else {
    lines.push(`- True positives / false positives / false negatives / true negatives: ${mi.truePositives} / ${mi.falsePositives} / ${mi.falseNegatives} / ${mi.trueNegatives}`);
    lines.push(`- Precision: ${mi.metrics.precision ? `${mi.metrics.precision.rate} (CI ${mi.metrics.precision.ci95.join('–')}, ${mi.metrics.precision.k}/${mi.metrics.precision.n})` : 'n/a'} `);
    lines.push(`- Recall: ${mi.metrics.recall ? `${mi.metrics.recall.rate} (CI ${mi.metrics.recall.ci95.join('–')}, ${mi.metrics.recall.k}/${mi.metrics.recall.n})` : 'n/a'}`);
    lines.push(`- False-positive rate: ${mi.metrics.falsePositiveRate ? `${mi.metrics.falsePositiveRate.rate} (CI ${mi.metrics.falsePositiveRate.ci95.join('–')}, ${mi.metrics.falsePositiveRate.k}/${mi.metrics.falsePositiveRate.n})` : 'n/a'} — ${mi.metrics.falsePositiveRateDefinition}`);
    lines.push(`- False-negative rate: ${mi.metrics.falseNegativeRate ? `${mi.metrics.falseNegativeRate.rate} (CI ${mi.metrics.falseNegativeRate.ci95.join('–')}, ${mi.metrics.falseNegativeRate.k}/${mi.metrics.falseNegativeRate.n})` : 'n/a'}`);
    lines.push('');
    lines.push('| Ground truth challenge | Detected | Matched promoted finding IDs |');
    lines.push('| --- | --- | --- |');
    for (const g of mi.includedChallenges) lines.push(`| ${g.id} — ${g.challengeName} | ${g.detected ? 'yes' : 'no'} | ${(g.matchedFindingIds ?? []).join(', ') || '—'} |`);
    lines.push('');
    lines.push('| Promoted finding | Category | Endpoint | Outcome | Reason / GT |');
    lines.push('| --- | --- | --- | --- | --- |');
    for (const f of mi.findings ?? []) lines.push(`| ${f.findingId ?? '—'} | ${f.category} | ${f.endpoint} | ${f.outcome}${f.groundTruthId ? ` (${f.groundTruthId})` : ''} | ${f.reason ?? ''} |`);
  }
  lines.push('');
  lines.push('### Platform correctness (pipeline/scope/evidence ownership)');
  lines.push('');
  if (!result.executed) lines.push('- NOT EXECUTED');
  else {
    const pc = result.platformCorrectness;
    lines.push(`- Task status: ${pc.taskStatus} (completed=${pc.taskCompleted}, timedOut=${pc.timedOut}, durationMs=${pc.taskResult?.durationMs})`);
    lines.push(`- Provider test ok=${pc.providerTestOk}; main API promoted-only=${pc.mainApiPromotedOnly}; scope violations=${pc.scopeViolations}; hashed evidence all=${pc.promotedFindingsAllHaveHashedEvidence}; quality gate all=${pc.promotedFindingsAllPassedQualityGate}`);
  }
  lines.push('');
  lines.push('### Evidence verification performance');
  lines.push('');
  if (!result.executed) lines.push('- NOT EXECUTED');
  else {
    const ev = result.evidenceVerificationPerformance;
    lines.push(`- Promoted=${ev.promotedFindings}/${ev.findingsTotal}; verified confirmed=${ev.verifiedConfirmed}; automatic retest still_present=${ev.automaticPromotionRetestsStillPresent}; quality-gate eligible likely passed=${ev.qualityGatePassedPromoted}; provenance=${JSON.stringify(ev.evidenceProvenancePerFinding)}`);
  }
  lines.push('');
  lines.push('### Deterministic detection performance (separate; not blended)');
  lines.push('');
  lines.push(`- NOT PART OF THIS LIVE MODEL RUN: ${result.deterministicDetectionPerformance?.reason ?? 'not measured here'}`);
  lines.push('');
  lines.push('### Cost, tokens and latency');
  lines.push('');
  if (!result.executed) lines.push('- NOT EXECUTED — no token/cost/latency measurements claimed.');
  else lines.push(`- Tokens in/out: ${result.cost.tokensIn} / ${result.cost.tokensOut}; Cost USD: ${result.cost.costUsd ?? 'null'}; Cost basis: ${result.cost.costBasis}; Task duration: ${result.latency.taskDurationMs} ms`);
  lines.push('');
  lines.push('## Honest limitations');
  lines.push('');
  lines.push('- This is a frozen 4-challenge subset of OWASP Juice Shop with explicit exclusions; it is not full Juice Shop coverage or a general vulnerability benchmark.');
  lines.push('- Single round/model/task; one run is not statistical generalization or a competitor comparison. Wilson intervals on tiny n are wide.');
  lines.push('- Promoted-only matching uses DRIFT lifecycle/quality gate; platform correctness and evidence verification are reported separately from model intelligence.');
  lines.push('- If NOT EXECUTED, no metrics/tokens/cost were measured; null values are deliberate and must remain null.');
  lines.push('- Scripted mock benchmarks are different artifacts and are never presented as live-model results.');
  lines.push('');
  lines.push('## Reproduce');
  lines.push('');
  lines.push('```bash');
  lines.push('npm run build:server');
  lines.push('TOKENROUTER_API_KEY=… DRIFT_EVAL_MODEL=<tool-capable-model> node scripts/benchmark-0_9.mjs --live-model --out docs/BENCHMARK_0_9_0.json');
  lines.push('# without credentials: node scripts/benchmark-0_9.mjs --live-model --out docs/BENCHMARK_0_9_0.json => NOT EXECUTED');
  lines.push('```');
  lines.push('');
  return lines.join('\n');
}
