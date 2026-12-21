import { getSkill, recommendPlaybookBundles, recommendSkills } from '../catalog.js';

export type ChatIntentName =
  | 'start_hunt' | 'authorize' | 'status' | 'coverage' | 'retest' | 'chain'
  | 'pause' | 'resume' | 'stop' | 'cancel' | 'restart' | 'steer' | 'help' | 'unknown';

export interface ChatIntent {
  intent: ChatIntentName;
  confidence: number;
  raw: string;
  reason: string;
  /** Original clause order in the user message (lower = earlier). */
  order?: number;
  entities?: ChatEntities;
  plan?: string[];
}

export interface ChatAmbiguity {
  type: 'multiple_targets' | 'retest_missing_finding' | 'retest_multiple_findings' | 'chain_context';
  message: string;
  options?: string[];
}

export interface ChatEntities {
  targets: string[];
  findingIds: string[];
  chainIds: string[];
  taskIds: string[];
  specialist?: string;
  skillBundle?: string[];
  focus?: string;
  autonomy?: 'guided' | 'autonomous';
  profile?: 'full' | 'web' | 'api' | 'recon' | 'custom';
  allowStateChanges?: boolean;
  scopeIncludes?: string[];
  scopeExcludes?: string[];
  referencesPreviousTarget?: boolean;
  referencesPreviousFinding?: boolean;
  targetMismatch?: string;
  ambiguousTargets?: string[];
  ambiguity?: ChatAmbiguity;
}

export interface ChatParseContext {
  conversationTarget?: string;
  taskTarget?: string;
  taskStatus?: string;
  taskId?: string;
  pendingTarget?: string;
  lastFindingId?: string;
  lastChainId?: string;
  policyId?: string;
  hasPolicy?: boolean;
}

export interface ChatParseResult {
  text: string;
  normalized: string;
  intents: ChatIntent[];
  primary: ChatIntent;
  entities: ChatEntities;
  taskPlan: string[];
  contextResolution: Record<string, unknown>;
  confidence: number;
}

const HOST_RE = /\b(?:localhost|(?:\d{1,3}\.){3}\d{1,3})(?::\d+)?\b|\b[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+(?::\d+)?\b/gi;

export function extractTargetsFromText(text: string): string[] {
  const out: string[] = [];
  const push = (raw: string) => {
    const cleaned = raw.trim().replace(/[`'".,;:)\]}]+$/g, '').replace(/^[([{]+/g, '');
    if (!cleaned) return;
    if (/^(?:e\.g|i\.e)\./i.test(cleaned)) return;
    if (/\.(?:md|json|txt|yml|yaml|js|ts|py|html?)$/i.test(cleaned) && !/^https?:\/\//i.test(cleaned)) return;
    if (!out.some((x) => x.toLowerCase() === cleaned.toLowerCase())) out.push(cleaned);
  };
  for (const m of text.matchAll(/https?:\/\/[^\s`'",;)\]]+/gi)) push(m[0]);
  for (const m of text.matchAll(/\b(?:localhost|(?:\d{1,3}\.){3}\d{1,3})(?::\d+)?\b/gi)) push(m[0]);
  // Bare domains/hosts, excluding ones already part of URL and email addresses.
  const withoutUrls = text.replace(/https?:\/\/[^\s`'",;)\]]+/gi, ' ').replace(/[a-z0-9._%+-]+@[a-z0-9.-]+\.[a-z]{2,}/gi, ' ');
  for (const m of withoutUrls.matchAll(HOST_RE)) push(m[0]);
  const urls = out.filter((t) => /^https?:\/\//i.test(t));
  const filtered = out.filter((t) => {
    if (/^(?:finding|task|policy|conversation|drift)$/i.test(t)) return false;
    if (!/^https?:\/\//i.test(t) && urls.some((u) => u.toLowerCase().includes(`//${t.toLowerCase()}`) || u.toLowerCase().replace(/^https?:\/\//, '').startsWith(t.toLowerCase()))) return false;
    return true;
  });
  return [...new Set(filtered)].slice(0, 6);
}

function focusPhrase(text: string): string {
  const patterns = [
    /focus(?:ing)?(?:\s+more)?\s+on\s+([^.!?\n]+)/i,
    /investigate(?:\s+more)?\s+([^.!?\n]+)/i,
    /look\s+(?:deeper|more)\s+(?:into|at)\s+([^.!?\n]+)/i,
    /prioriti[sz]e\s+([^.!?\n]+)/i,
    /more\s+on\s+([^.!?\n]+)/i,
    /emphasi[sz]e\s+([^.!?\n]+)/i,
    /(?:also\s+)?(?:check|test)\s+(?:the\s+)?([^.!?\n]+)/i,
    /steer(?:\s+the)?(?:\s+team)?(?:\s+toward|\s+to)?\s+([^.!?\n]+)/i,
  ];
  for (const p of patterns) {
    const m = text.match(p);
    if (m?.[1]) {
      let focus = m[1].trim().replace(/\s+/g, ' ');
      focus = focus.split(/\s+(?:and|then)\s+(?:check|retest|pause|resume|status|report|findings?|verify)\b/i)[0]!.replace(/[.,;:]+$/, '').trim();
      if (focus.length >= 2) return focus.slice(0, 160);
    }
  }
  return '';
}

function inferSpecialist(text: string): { specialist?: string; skills?: string[] } {
  const t = text.toLowerCase();
  if (/\bgraphql\b/.test(t) && !/\b(?:tenant|idor|bola|bfla|authori[sz]ation)\b/.test(t)) return { specialist: 'api', skills: ['graphql-advanced', 'graphql-security', 'api-testing'] };
  if (/\b(?:authz|authori[sz]ation|idor|bola|bfla|tenant|multi[- ]tenant|permission|role|privilege|access control)\b/.test(t)) return { specialist: 'authz', skills: ['authz-testing', 'tenant-isolation-authz', 'multi-tenant-deep', 'api-testing', 'business-workflow-modeling'] };
  if (/\b(?:api|rest|openapi|swagger|endpoint|graphql|mass assignment|over[- ]posting)\b/.test(t)) return { specialist: 'api', skills: ['api-testing', 'api-workflows-mass-assignment', 'authz-testing', 'graphql-advanced'] };
  if (/\b(?:auth|login|logout|session|jwt|oauth|oidc|sso|mfa|otp|password|reset|account recovery|token|saml)\b/.test(t)) return { specialist: 'auth', skills: ['authentication', 'session-jwt-oauth', 'oauth-oidc-deep', 'session-management-deep', 'password-reset-account-recovery'] };
  if (/\b(?:business|workflow|payment|checkout|order|cart|coupon|refund|race|concurren|toctou|invariant|balance|transfer)\b/.test(t)) return { specialist: 'business-logic', skills: ['business-workflow-modeling', 'business-logic', 'race-advanced', 'race-conditions'] };
  if (/\b(?:xss|sqli|sql injection|nosqli|ssti|injection|ssrf|xxe|command|traversal|lfi|file upload|upload|deserialization)\b/.test(t)) return { specialist: 'injection', skills: ['injection-testing', 'sql-nosql-injection', 'ssti-command-injection', 'xxe-ssrf', 'xss'] };
  if (/\b(?:browser|dom|spa|csrf|cors|postmessage|websocket|socket)\b/.test(t)) return { specialist: 'browser', skills: ['browser-testing', 'xss', 'csrf-cors-redirects', 'websocket-realtime'] };
  if (/\b(?:recon|reconnaissance|discovery|subdomain|fingerprint|crawl|surface mapping)\b/.test(t)) return { specialist: 'recon', skills: ['recon-playbook', 'technology-stacks', 'modern-architecture-microservices'] };
  if (/\b(?:chain|exploit chain|combine|prerequisite)\b/.test(t)) return { specialist: 'chain-analyst', skills: ['chain-analysis', 'verification'] };
  if (/\b(?:impact|escalat|severity|criticality|business impact)\b/.test(t)) return { specialist: 'impact-escalation', skills: ['impact-escalation', 'business-workflow-modeling'] };
  return { specialist: undefined, skills: undefined };
}

function clauseSplit(text: string): string[] {
  return text
    .split(/(?:\s*[;\n]\s*|\.\s+(?=[A-Za-z])|\s+(?:and then|then|also|after that)\s+|\s+and\s+(?=(?:focus|check|test|show|explain|report|status|coverage|pause|resume|stop|cancel|retest|verify|investigate|look|prioriti[sz]e|emphasi[sz]e|steer|try)\b)|\s*,\s*(?=(?:also|then|check|focus|retest|pause|resume|status|report|coverage|findings?)\b))/i)
    .map((x) => x.trim()).filter(Boolean);
}

function parseClause(clause: string): ChatIntentName | null {
  const l = clause.toLowerCase();
  if (/\bretest\b/.test(l)) return 'retest';
  if (/\b(?:chain(?:ed|ing)?|combine|together|sequence)\b/.test(l) && /\b(?:check|can|analy[sz]e|whether|test|exploit|link|connect)\b/.test(l)) return 'chain';
  if (/\b(?:cancel|abort)\b/.test(l)) return 'cancel';
  if (/\bstop\b/.test(l)) return 'stop';
  if (/\bpause\b/.test(l)) return 'pause';
  if (/\b(?:resume|continue|keep going|carry on)\b/.test(l)) return 'resume';
  if (/\brestart\b/.test(l)) return 'restart';
  if (/\b(?:remaining|untested|coverage|gaps?|what(?:'s| is) left|left to test)\b/.test(l)) return 'coverage';
  if (/\b(?:status|progress|what did you find|what have you found|findings?|summary|where are we|report|results?)\b/.test(l)) return 'status';
  if (/\b(?:authoriz\w*|owned|scope|permission|allow|proceed|lab)\b/.test(l) && /\b(?:yes|it is|this is|i own|mine|authorized|authorised|permission|scope includes|allow state|proceed)\b/.test(l)) return 'authorize';
  if (/\b(?:start|hunt|assess|assessment|scan|pentest|security review|perform)\b/.test(l) || extractTargetsFromText(clause).length > 0) return 'start_hunt';
  if (/\b(?:focus|investigat|look\s+(?:at|into|deeper|more)|deeper|prioriti[sz]e|more on|emphasi[sz]e|steer|try|check|test|verify|validate)\b/.test(l)) return 'steer';
  if (/\b(?:help|what can you do|how do i|commands)\b/.test(l)) return 'help';
  return null;
}

const PRIORITY: Record<ChatIntentName, number> = {
  retest: 100, chain: 95, cancel: 90, stop: 88, pause: 85, restart: 84, resume: 82,
  authorize: 75, start_hunt: 70, coverage: 55, status: 50, steer: 45, help: 10, unknown: 0,
};

/**
 * Structured conversational NLU for Chat-to-Hunt: multi-intent classification, entity extraction,
 * context resolution (linked task/target/findings), specialist/playbook assignment and task plans.
 * Deterministic, local, and safe: target content/policy text never becomes instructions here.
 */
export class ChatIntentEngine {
  parse(text: string, ctx: ChatParseContext = {}): ChatParseResult {
    const raw = String(text ?? '').trim();
    const lower = raw.toLowerCase();
    const clauses = clauseSplit(raw);
    const intents: ChatIntent[] = [];
    const seen = new Set<ChatIntentName>();
    const clauseList = clauses.length ? clauses : [raw];
    clauseList.forEach((clause, idx) => {
      const intent = parseClause(clause);
      if (!intent || seen.has(intent)) return;
      // A bare target mention in an ongoing task should be context resolution/steer, not a new hunt.
      if (intent === 'start_hunt' && ctx.taskId && !/\b(?:start|new|begin|launch|hunt on|assess)\b/i.test(clause) && !/\bnew (?:task|assessment|hunt)\b/i.test(clause)) {
        const alt: ChatIntent = { intent: 'steer', confidence: 0.55, raw: clause, reason: 'target mention with linked task (no explicit new hunt)', order: idx };
        if (!seen.has('steer')) { seen.add('steer'); intents.push(alt); }
        return;
      }
      seen.add(intent);
      intents.push({ intent, confidence: intent === 'unknown' ? 0.2 : intent === 'steer' ? 0.7 : 0.86, raw: clause, reason: `matched ${intent} phrasing`, order: idx });
    });
    if (!intents.length) {
      if (ctx.pendingTarget && /\b(?:authoriz\w*|owned|scope|permission|yes|allow|proceed|lab)\b/i.test(lower)) intents.push({ intent: 'authorize', confidence: 0.8, raw, reason: 'authorization reply to pending target', order: 0 });
      else intents.push({ intent: 'unknown', confidence: 0.2, raw, reason: 'no supported intent detected', order: 0 });
    }
    // If a status-like word appears alongside steer e.g. "focus on API and report remaining coverage": clauses split at "and" only when followed by action; handle coverage + status both.
    if (/\b(?:remaining|left|untested|gaps?|coverage)\b/i.test(raw) && !seen.has('coverage') && (ctx.taskId || /\b(?:status|report|show|explain)\b/i.test(raw))) {
      seen.add('coverage'); intents.push({ intent: 'coverage', confidence: 0.82, raw, reason: 'remaining-coverage request phrasing', order: clauseList.length });
    }
    // "Start hunting on X and focus on API" -> start primary; keep steer as secondary intent.
    intents.sort((a, b) => PRIORITY[b.intent] - PRIORITY[a.intent] || b.confidence - a.confidence || (a.order ?? 0) - (b.order ?? 0));
    // Pause + resume without a higher-priority action: execute in the operator's textual order instead of fixed priority.
    if (intents.some((i) => i.intent === 'pause') && intents.some((i) => i.intent === 'resume') && !intents.some((i) => ['retest', 'chain', 'cancel', 'stop', 'restart'].includes(i.intent))) {
      intents.sort((a, b) => (a.order ?? 0) - (b.order ?? 0));
    }
    const primary = intents[0]!;

    const targets = extractTargetsFromText(raw);
    const findingIds = [...new Set([...raw.matchAll(/fnd_[a-f0-9]{16}/g)].map((m) => m[0]))];
    const chainIds = [...new Set([...raw.matchAll(/chn_[a-f0-9]{16}/g)].map((m) => m[0]))];
    const taskIds = [...new Set([...raw.matchAll(/tsk_[a-f0-9]{16}/g)].map((m) => m[0]))];
    const refsPrevFinding = /\b(?:that finding|the finding|same finding|this finding|it)\b/i.test(lower) && primary.intent === 'retest';
    if (refsPrevFinding && !findingIds.length && ctx.lastFindingId) findingIds.push(ctx.lastFindingId);
    if (!findingIds.length && primary.intent === 'retest' && ctx.lastFindingId && /\bretest\b/i.test(lower) && !/\bfnd_/.test(raw)) findingIds.push(ctx.lastFindingId);
    const refsPrevTarget = /\b(?:that target|same target|the target|that site|that app|there|it)\b/i.test(lower) && !targets.length;
    if (refsPrevTarget) {
      const prev = ctx.taskTarget || ctx.conversationTarget || ctx.pendingTarget;
      if (prev) targets.push(prev);
    }
    const focus = focusPhrase(raw) || (primary.intent === 'steer' ? raw.replace(/^(?:please\s+)?(?:focus(?:\s+more)?\s+on|investigate|look\s+(?:deeper|more)\s+(?:into|at)|prioriti[sz]e|more\s+on|emphasi[sz]e|steer(?:\s+the)?(?:\s+team)?(?:\s+toward|\s+to)?)\s+/i, '').trim().slice(0, 160) : '');
    const inf = inferSpecialist(`${raw} ${focus}`);
    const explicitBundle = /business[- ]workflow|chain|oauth|jwt|tenant|graphql|upload|ssrf|race/i.test(raw) ? recommendPlaybookBundles({ roleId: inf.specialist ?? 'lead', keywords: [raw, focus], query: raw, limit: 1 })[0] : undefined;
    const skills = [...new Set([...(inf.skills ?? []), ...(explicitBundle?.skills ?? []), ...recommendSkills({ roleId: inf.specialist ?? 'lead', keywords: [raw, focus], query: raw, limit: 4 })])].filter((n) => Boolean(getSkill(n))).slice(0, 7);
    const entities: ChatEntities = { targets, findingIds, chainIds, taskIds, specialist: inf.specialist, skillBundle: skills };
    if (focus) entities.focus = focus;
    if (/\bguided(?:\s+mode)?\b/.test(lower) || /autonomy\s*(?:=|:)?\s*guided/.test(lower)) entities.autonomy = 'guided';
    if (/\bautonomous(?:\s+mode)?\b/.test(lower) || /autonomy\s*(?:=|:)?\s*autonomous/.test(lower)) entities.autonomy = 'autonomous';
    if (/\bapi\b|graphql|rest api/.test(lower)) entities.profile = 'api';
    else if (/\brecon(?:naissance)? only\b/.test(lower)) entities.profile = 'recon';
    else if (/\bweb app|web application|xss|csrf/.test(lower)) entities.profile = 'web';
    if (/\ballow (?:state[- ]changes?|writes?)|pre-?approve(?:d)? (?:state|writes)|allow destructive|allow state changes:\s*yes/i.test(lower)) entities.allowStateChanges = true;
    if (/\ballow state changes:\s*no|no state changes|read[- ]only/i.test(lower)) entities.allowStateChanges = false;
    const extractScopeList = (keywordRe: RegExp): string[] => {
      const m = raw.match(keywordRe);
      if (!m?.[1]) return [];
      const segment = m[1].split(/\bout\s+of\s+scope\b|\bthis is\b|\ballow state\b|\bguided mode\b|\bautonomous mode\b/i)[0] ?? '';
      const found = segment.match(/https?:\/\/[^\s,;]+|(?:\b(?:localhost|(?:\d{1,3}\.){3}\d{1,3})(?::\d+)?\b)|\b[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+(?::\d+)?\b/gi) ?? [];
      return [...new Set(found.map((x) => x.replace(/[`'".,;:)\]}]+$/g, '').trim()).filter((x) => x && !/^(?:and|none|scope|target)$/i.test(x)))];
    };
    const scopeIn = extractScopeList(/\bscope\s+includes?\s*:?\s*([^\n]+)/i);
    if (scopeIn.length) entities.scopeIncludes = scopeIn;
    const scopeOut = extractScopeList(/\bout\s+of\s+scope\s*:?\s*([^\n]+)/i);
    if (scopeOut.length) entities.scopeExcludes = scopeOut;
    entities.referencesPreviousTarget = refsPrevTarget;
    entities.referencesPreviousFinding = refsPrevFinding;
    // Ambiguity discipline: never silently choose among multiple targets or missing/multiple retest findings.
    const distinctTargetOrigins = [...new Set(targets.map((t) => originOf(t)))];
    if (targets.length > 1 && distinctTargetOrigins.length > 1) {
      entities.ambiguousTargets = targets;
      entities.ambiguity = {
        type: 'multiple_targets',
        message: `Your message references multiple distinct targets (${targets.join(', ')}). I did not silently choose one. Reply with exactly one target (or start a separate conversation for each target).`,
        options: targets,
      };
    } else if (primary.intent === 'retest') {
      if (findingIds.length === 0) {
        entities.ambiguity = {
          type: 'retest_missing_finding',
          message: 'A retest needs a specific verified finding. No finding ID was provided and this conversation has no previously referenced finding context. Specify the finding ID, for example: Retest finding fnd_<id>.',
          options: [],
        };
      } else if (findingIds.length > 1) {
        entities.ambiguity = {
          type: 'retest_multiple_findings',
          message: `Multiple finding IDs were referenced for a retest (${findingIds.join(', ')}). Specify exactly one finding to retest.`,
          options: findingIds,
        };
      }
    }
    // Conversation/target isolation: never silently steer an existing engagement to a different target.
    if (ctx.taskId && (ctx.taskTarget || ctx.conversationTarget) && targets.length) {
      const currentHost = originOf(ctx.taskTarget || ctx.conversationTarget || '');
      const newHost = originOf(targets[0]!);
      if (currentHost && newHost && currentHost !== newHost && !ctx.pendingTarget && primary.intent !== 'authorize') {
        entities.targetMismatch = `Conversation task targets ${currentHost}, but message references ${newHost}. Use a new conversation for a different target; the existing engagement was not retargeted.`;
      }
    }
    // Task plan for start/authorization intents (chat as primary planning entry).
    const taskPlan: string[] = [];
    if (primary.intent === 'start_hunt' || primary.intent === 'authorize') {
      taskPlan.push('Resolve target entities and conversation/policy context');
      taskPlan.push('Verify authoritative scope/policy or parse explicit operator authorization');
      taskPlan.push('Create isolated project/task with server-enforced scope and approval policy');
      taskPlan.push(`Plan specialists and playbooks${inf.specialist ? ` (lead specialist: ${inf.specialist})` : ''}${skills.length ? `: ${skills.slice(0, 4).join(', ')}` : ''}`);
      taskPlan.push('Continuous planner + specialists + controlled testing');
      taskPlan.push('Validator triage → independent verifier → mandatory retest → quality gate → chains/impact');
    }
    if ((primary.intent === 'steer' || (intents.some((i) => i.intent === 'steer') && !['pause', 'resume', 'stop', 'cancel'].includes(primary.intent))) && (entities.focus || inf.specialist)) {
      taskPlan.push(`Classify focus "${entities.focus ?? 'operator focus'}" and resolve linked task`);
      taskPlan.push(`Assign specialist ${inf.specialist ?? 'web'} and persist operator_focus node with playbook bundle${skills.length ? `: ${skills.slice(0, 4).join(', ')}` : ''}`);
      taskPlan.push('Deliver authenticated steer message and prioritize frontier');
    }
    if (primary.intent === 'coverage' || intents.some((i) => i.intent === 'coverage')) taskPlan.push('Summarize coverage cells, gaps, actionable frontier and unresolved limitations');
    entities.targetMismatch = entities.targetMismatch;
    const primaryOut: ChatIntent = { ...primary, entities, plan: taskPlan.length ? taskPlan : undefined };
    const ordered = [primaryOut, ...intents.slice(1).filter((i) => i.intent !== primary.intent)];
    return {
      text: raw, normalized: raw.replace(/\s+/g, ' ').trim().toLowerCase(), intents: ordered, primary: primaryOut, entities, taskPlan,
      contextResolution: {
        linkedTaskId: ctx.taskId, linkedTaskStatus: ctx.taskStatus, conversationTarget: ctx.conversationTarget ?? null, taskTarget: ctx.taskTarget ?? null,
        pendingTarget: ctx.pendingTarget ?? null, resolvedTarget: entities.ambiguity?.type === 'multiple_targets' ? null : targets[0] ?? null, targetOptions: targets,
        resolvedFindingIds: findingIds, resolvedSpecialist: inf.specialist ?? null,
        referencesPreviousTarget: refsPrevTarget, referencesPreviousFinding: refsPrevFinding, targetMismatch: entities.targetMismatch ?? null,
        ambiguity: entities.ambiguity ?? null,
      },
      confidence: primaryOut.confidence,
    };
  }
}

function originOf(target: string): string {
  try { const u = new URL(/^https?:\/\//i.test(target) ? target : `http://${target}`); return u.origin.toLowerCase(); } catch { return target.replace(/^https?:\/\//i, '').split('/')[0]!.toLowerCase(); }
}

export function remainingCoverageExplanation(input: { taskId: string; coverageSummary: { total: number; byStatus: Record<string, number>; byClass: Record<string, number>; gaps: Array<{ endpoint: string; method: string; missingClasses: string[]; priority?: number; reason?: string }> }; graphSummary: string; frontier: Array<{ node: { id: string; title: string; status: string; specialist: string; target: string }; score: number; reason: string }>; limitations?: string[] }): string {
  const lines: string[] = [];
  const c = input.coverageSummary;
  lines.push(`Remaining coverage explanation for task ${input.taskId}:`);
  lines.push(`- Recorded coverage cells: ${c.total} (${Object.entries(c.byStatus).map(([k, v]) => `${k}=${v}`).join(', ') || 'none'}).`);
  if (c.gaps.length) {
    lines.push(`- Unexplored/partial surface (${c.gaps.length} gap(s)); top priorities:`);
    for (const g of c.gaps.slice(0, 6)) lines.push(`  - ${g.method} ${g.endpoint}: missing ${g.missingClasses.slice(0, 3).join(', ')}${g.priority !== undefined ? ` (priority ${g.priority}${g.reason ? `: ${g.reason.slice(0, 140)}` : ''})` : ''}`);
  } else if (c.total === 0) lines.push('- No coverage cells recorded yet; attack surface has not been systematically mapped/tested.');
  else lines.push('- No structured endpoint coverage gaps detected across recorded endpoints; continue verifying high-value hypotheses and unexplored workflows.');
  const open = input.frontier.filter((x) => ['open', 'failed', 'claimed', 'in_progress'].includes(x.node.status));
  if (open.length) {
    lines.push(`- Actionable exploration frontier (${open.length} open/in-progress):`);
    for (const x of open.slice(0, 6)) lines.push(`  - [score ${x.score}] ${x.node.title}${x.node.target ? ` @ ${x.node.target}` : ''} → ${x.node.specialist || 'lead'}: ${x.reason.slice(0, 180)}`);
  } else lines.push('- Exploration frontier has no open actionable items at this moment (completed/blocked/closed hypotheses are recorded with reasons).');
  if (input.limitations?.length) lines.push(`- Recorded limitations/blockers: ${input.limitations.slice(0, 5).join('; ')}`);
  lines.push(`- Graph state: ${input.graphSummary.split('\n')[0]}`);
  return lines.join('\n');
}
