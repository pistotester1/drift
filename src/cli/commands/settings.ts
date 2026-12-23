import { ApiClient, type CliOptions } from '../client.js';
import type { AgentModelConfig, AppSettings } from '../../../src/shared/types.js';
import { TASK_PROFILES, THINKING_LEVELS } from '../../../src/shared/types.js';
import { pc, printJson } from '../render.js';

export async function settingsShow(client: ApiClient, opts: CliOptions): Promise<void> {
  const s = await client.get<AppSettings>('/api/settings');
  if (opts.json) {
    printJson(s);
    return;
  }
  process.stdout.write(`\n${pc.bold('Agent role models')}\n`);
  for (const role of Object.keys(s.agentRoles)) {
    const r = s.agentRoles[role as keyof typeof s.agentRoles];
    if (!r) continue;
    process.stdout.write(`  ${role.padEnd(18)} provider=${r.providerId || '(default)'}  model=${r.model || '(default)'}  thinking=${r.thinking ?? 'medium'}\n`);
  }
  process.stdout.write(`\n${pc.bold('Workflow & safety')}\n`);
  process.stdout.write(`  autoVerify=${s.autoVerify}  autoReportOnComplete=${s.autoReportOnComplete}  requireApprovalForStateChanges=${s.requireApprovalForStateChanges}\n`);
  process.stdout.write(`  defaultAutonomy=${s.defaultAutonomy ?? 'guided'}  autonomousPlanning=${s.autonomousPlanning ?? true}  validatorMandatory=${s.validatorMandatory ?? true}  orchestrationMode=${s.orchestrationMode ?? 'full'}\n`);
  process.stdout.write(`  plannerUseLlm=${s.plannerUseLlm ?? true}  plannerMaxCycles=${s.plannerMaxCycles ?? 24}  maxParallelSpecialists=${s.maxParallelSpecialists ?? 2}  promptTokenBudget=${s.promptTokenBudget ?? 24000}\n`);
  process.stdout.write(`  maxSpecialistTurns=${s.maxSpecialistTurns ?? 8}  maxSpecialistDepth=${s.maxSpecialistDepth ?? 1}  discoveryMaxRequests=${s.discoveryMaxRequests ?? 80}  discoveryMaxDepth=${s.discoveryMaxDepth ?? 3}\n`);
  process.stdout.write(`  taskMaxTokens=${s.taskMaxTokens ?? 1000000}  taskMaxCostUsd=${s.taskMaxCostUsd ?? 10}\n`);
  process.stdout.write(`  oastEnabled=${s.oastEnabled ?? true}  oastPublicUrl=${s.oastPublicUrl || '(local base)'}  oastTokenTtlSeconds=${s.oastTokenTtlSeconds ?? 86400}  oastMaxTokensPerTask=${s.oastMaxTokensPerTask ?? 100}  oastAutoTunnel=${s.oastAutoTunnel ?? true}\n`);
  process.stdout.write(`  oastDnsEnabled=${s.oastDnsEnabled ?? true}  oastDnsZone=${s.oastDnsZone ?? 'oast.drift.local'}  oastDnsHost=${s.oastDnsHost ?? '127.0.0.1'}  oastDnsPort=${s.oastDnsPort ?? 53}  oastDnsResolveIp=${s.oastDnsResolveIp ?? '127.0.0.1'}\n`);
  process.stdout.write(`  defaultAllowStateChanges=${s.defaultAllowStateChanges}  browserEnabled=${s.browserEnabled}\n`);
  process.stdout.write(`  approvalTimeoutSeconds=${s.approvalTimeoutSeconds}  stopGraceSeconds=${s.stopGraceSeconds}\n`);
  process.stdout.write(`\n${pc.bold('Resource limits (per task)')}\n`);
  process.stdout.write(Object.entries(s.limits).map(([k, v]) => `  ${k}=${v}`).join('\n') + '\n');
  process.stdout.write(`\n${pc.bold('New task defaults')}\n  defaultProfile=${s.defaultProfile}  defaultMaxTurns=${s.defaultMaxTurns}  defaultTimeoutSeconds=${s.defaultTimeoutSeconds}\n\n`);
}

function parseOnOff(name: string, value: string): boolean {
  const v = value.toLowerCase();
  if (['on', 'true', '1', 'yes'].includes(v)) return true;
  if (['off', 'false', '0', 'no'].includes(v)) return false;
  throw new Error(`--${name} expects on|off (or true|false)`);
}

export async function settingsSet(client: ApiClient, opts: CliOptions & Record<string, string | undefined>): Promise<void> {
  const cur = await client.get<AppSettings>('/api/settings');
  const body: Record<string, unknown> = {};
  const num = (key: string, opt: string) => {
    if (opts[opt] === undefined) return;
    const n = Number(opts[opt]);
    if (!Number.isFinite(n)) throw new Error(`--${opt} must be a number`);
    body[key] = n;
  };
  num('defaultMaxTurns', 'maxTurns');
  num('defaultTimeoutSeconds', 'timeout');
  num('approvalTimeoutSeconds', 'approvalTimeout');
  num('stopGraceSeconds', 'stopGrace');
  num('plannerMaxCycles', 'plannerMaxCycles');
  num('maxParallelSpecialists', 'maxParallelSpecialists');
  num('maxSpecialistTurns', 'maxSpecialistTurns');
  num('maxSpecialistDepth', 'maxSpecialistDepth');
  num('taskMaxTokens', 'taskMaxTokens');
  num('taskMaxCostUsd', 'taskMaxCostUsd');
  num('discoveryMaxRequests', 'discoveryMaxRequests');
  num('discoveryMaxDepth', 'discoveryMaxDepth');
  num('oastTokenTtlSeconds', 'oastTokenTtl');
  num('oastMaxTokensPerTask', 'oastMaxTokens');
  num('oastMaxInteractionsPerToken', 'oastMaxInteractions');
  num('oastDnsPort', 'oastDnsPort');
  num('promptTokenBudget', 'promptTokenBudget');
  const limitMap: Array<[keyof AppSettings['limits'], string]> = [
    ['maxRequestsPerTask', 'maxRequestsPerTask'], ['maxRequestsPerHost', 'maxRequestsPerHost'], ['maxConcurrentPerHost', 'maxConcurrentPerHost'],
    ['requestsPerSecond', 'requestsPerSecond'], ['burstRequests', 'burstRequests'], ['maxResponseBytes', 'maxResponseBytes'], ['maxDecompressedBytes', 'maxDecompressedBytes'],
    ['maxToolCalls', 'maxToolCalls'], ['maxExternalToolRuns', 'maxExternalToolRuns'], ['externalToolTimeoutSeconds', 'externalToolTimeoutSeconds'],
  ];
  const limits: Record<string, number> = {};
  for (const [key, opt] of limitMap) {
    if (opts[opt] === undefined) continue;
    const n = Number(opts[opt]);
    if (!Number.isFinite(n)) throw new Error(`--${opt} must be a number`);
    limits[key] = Math.round(n);
  }
  if (Object.keys(limits).length) body.limits = { ...cur.limits, ...limits };
  if (opts.defaultProfile !== undefined) {
    if (!TASK_PROFILES.includes(opts.defaultProfile as AppSettings['defaultProfile'])) throw new Error(`--default-profile must be one of: ${TASK_PROFILES.join(', ')}`);
    body.defaultProfile = opts.defaultProfile;
  }
  if (opts.oastPublicUrl !== undefined) body.oastPublicUrl = opts.oastPublicUrl;
  if (opts.oastEnabled !== undefined) body.oastEnabled = parseOnOff('oastEnabled', opts.oastEnabled);
  if (opts.oastDnsEnabled !== undefined) body.oastDnsEnabled = parseOnOff('oastDnsEnabled', opts.oastDnsEnabled);
  if (opts.oastAutoTunnel !== undefined) body.oastAutoTunnel = parseOnOff('oastAutoTunnel', opts.oastAutoTunnel);
  if (opts.oastDnsZone !== undefined) body.oastDnsZone = opts.oastDnsZone;
  if (opts.oastDnsHost !== undefined) body.oastDnsHost = opts.oastDnsHost;
  if (opts.oastDnsResolveIp !== undefined) body.oastDnsResolveIp = opts.oastDnsResolveIp;
  for (const [key, opt] of [['autoVerify', 'autoVerify'], ['autoReportOnComplete', 'autoReport'], ['requireApprovalForStateChanges', 'requireApproval'], ['browserEnabled', 'browser'], ['defaultAllowStateChanges', 'defaultAllowStateChanges']] as const) {
    if (opts[opt] !== undefined) body[key] = parseOnOff(opt, opts[opt]!);
  }
  for (const [key, opt] of [['autonomousPlanning', 'autonomousPlanning'], ['plannerUseLlm', 'plannerUseLlm'], ['validatorMandatory', 'validatorMandatory']] as const) {
    if (opts[opt] !== undefined) body[key] = parseOnOff(opt, opts[opt]!);
  }
  if (opts.orchestrationMode !== undefined) {
    const mode = String(opts.orchestrationMode).toLowerCase();
    if (!['full', 'lean'].includes(mode)) throw new Error('--orchestration-mode must be full or lean');
    body.orchestrationMode = mode;
  }
  if (opts.defaultAutonomy !== undefined) {
    if (!['guided', 'autonomous'].includes(opts.defaultAutonomy)) throw new Error('--default-autonomy must be guided or autonomous');
    body.defaultAutonomy = opts.defaultAutonomy;
  }
  const roleFlagMap: Array<[keyof AppSettings['agentRoles'] & string, string]> = [
    ['assessment', 'assessment'], ['verifier', 'verifier'], ['retest', 'retest'], ['planner', 'planner'], ['validator', 'validator'],
    ['chain_analyst', 'chainAnalyst'], ['impact_escalation', 'impactEscalation'], ['reporter', 'reporter'],
  ];
  const roles: Partial<Record<string, AgentModelConfig>> = {};
  for (const [role, prefix] of roleFlagMap) {
    const provider = opts[`${prefix}Provider`];
    const model = opts[`${prefix}Model`];
    const thinkingOpt = role === 'assessment' ? opts.thinking : opts[`${prefix}Thinking`] ?? (!['verifier', 'retest'].includes(role) ? undefined : opts.thinking);
    if (provider === undefined && model === undefined && thinkingOpt === undefined) continue;
    const next: AgentModelConfig = { ...(cur.agentRoles[role as keyof AppSettings['agentRoles']] ?? { providerId: '', model: '', thinking: 'medium' }) };
    if (provider !== undefined) {
      next.providerId = provider === 'default' || provider === 'none' ? '' : provider;
      next.model = model ?? '';
    } else if (model !== undefined) {
      next.model = model === 'default' || model === 'none' ? '' : model;
    }
    if (thinkingOpt !== undefined) {
      if (!THINKING_LEVELS.includes(thinkingOpt as NonNullable<AppSettings['agentRoles']['assessment']['thinking']>)) throw new Error(`Invalid thinking level: ${thinkingOpt}`);
      next.thinking = thinkingOpt as NonNullable<AppSettings['agentRoles']['assessment']['thinking']>;
    }
    roles[role] = next;
  }
  if (Object.keys(roles).length) body.agentRoles = { ...cur.agentRoles, ...roles };
  if (!Object.keys(body).length) {
    throw new Error('Nothing to change. Use flags like --max-turns, --default-profile, --verifier-provider, --auto-verify on|off, etc. Run "drift settings set --help".');
  }
  const saved = await client.put<AppSettings>('/api/settings', body);
  if (opts.json) {
    printJson(saved);
    return;
  }
  process.stdout.write(`${pc.green('Settings updated')}: ${Object.keys(body).join(', ')}\n`);
  process.stdout.write(`  assessment model: ${saved.agentRoles.assessment.providerId || 'default'} / ${saved.agentRoles.assessment.model || 'default'} (${saved.agentRoles.assessment.thinking ?? 'medium'})\n`);
  process.stdout.write(`  verifier model:   ${saved.agentRoles.verifier.providerId || 'default'} / ${saved.agentRoles.verifier.model || 'default'} (${saved.agentRoles.verifier.thinking ?? 'medium'})\n`);
  process.stdout.write(`  retest model:     ${saved.agentRoles.retest.providerId || 'default'} / ${saved.agentRoles.retest.model || 'default'} (${saved.agentRoles.retest.thinking ?? 'medium'})\n`);
  process.stdout.write(`  stage models:     planner=${saved.agentRoles.planner?.providerId || 'default'}/${saved.agentRoles.planner?.model || 'default'} validator=${saved.agentRoles.validator?.providerId || 'default'}/${saved.agentRoles.validator?.model || 'default'} chain=${saved.agentRoles.chain_analyst?.providerId || 'default'}/${saved.agentRoles.chain_analyst?.model || 'default'} impact=${saved.agentRoles.impact_escalation?.providerId || 'default'}/${saved.agentRoles.impact_escalation?.model || 'default'} reporter=${saved.agentRoles.reporter?.providerId || 'default'}/${saved.agentRoles.reporter?.model || 'default'}\n`);
  process.stdout.write(`  defaults: profile=${saved.defaultProfile} maxTurns=${saved.defaultMaxTurns} timeout=${saved.defaultTimeoutSeconds} autoVerify=${saved.autoVerify} autoReport=${saved.autoReportOnComplete} requireApproval=${saved.requireApprovalForStateChanges}\n`);
}
