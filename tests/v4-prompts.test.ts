import test from 'node:test';
import assert from 'node:assert/strict';
import { AGENT_PROMPT_ROLES, PROMPT_ROLE_IDS, SPECIALIST_PROMPT_ROLE } from '../src/server/agent/prompting/roles.js';
import { CORE_PROMPT_VERSION, CORE_SYSTEM_PROMPT } from '../src/server/agent/prompting/core.js';
import { composeSystemPrompt, rolePromptMeta, type DynamicPromptContext } from '../src/server/agent/prompting/composer.js';
import { buildSystemPromptWithMeta, buildVerifierUserPrompt, buildChainAnalystUserPrompt, buildImpactAnalystUserPrompt } from '../src/server/agent/prompts.js';
import { getSkill, listSkills, recommendSkills, resolveSkillNames, SPECIALISTS, TOOL_CATALOG } from '../src/server/catalog.js';
import type { Finding, Project, Task } from '../src/shared/types.js';

const task = {
  id: 'tsk_0123456789abcdef', projectId: 'prj_0123456789abcdef', kind: 'assessment', title: 'Dynamic prompt composition test', goal: 'Assess the authorized application',
  target: 'https://app.example.test', profile: 'web', instructions: 'Test thoroughly', scope: [{ type: 'url', value: 'https://app.example.test', allowSubdomains: false, ports: '', notes: 'owned lab' }],
  authorized: true, authorizationNote: 'Owned local test lab', allowDestructive: false, maxTurns: 40, timeoutSeconds: 1800, turns: 1, thinking: 'medium',
  providerId: null, model: 'mock-prover', verifierProviderId: null, verifierModel: '', phase: 'testing', status: 'running', progress: 20,
  tokensIn: 0, tokensOut: 0, cost: 0, costBasis: 'estimated', autonomy: 'autonomous', policyId: 'pol_0123456789abcdef',
  createdAt: new Date().toISOString(), startedAt: new Date().toISOString(), updatedAt: new Date().toISOString(), endedAt: null, pausedAt: null, sessionFile: null,
  finishCalled: false, finishSummary: '', error: '', pauseReason: '', currentAgent: 'assessment', restartOf: null, findingId: null, retestId: null,
  runState: {}, stopRequested: false, lastHeartbeat: null, findingsCount: 0, confirmedCount: 0, candidatesCount: 0, pendingApprovals: 0,
} as unknown as Task;
const project = { id: task.projectId, name: 'Prompt Test Project', client: 'QA', description: '' } as unknown as Project;

const dynamic: DynamicPromptContext = {
  targetProfile: { technologies: ['Express', 'React SPA'], architecture: ['REST/HTTP API'], authTypes: ['cookie session', 'jwt'], identities: ['alice', 'bob'], endpoints: ['/api/users/:id', '/search'], apiTypes: ['REST'] },
  phase: 'testing',
  coverageSummary: { total: 3, byStatus: { tested: 2, negative: 1 }, byClass: { xss: 1, authz: 2 }, gaps: [{ method: 'GET', endpoint: '/api/users/:id', missingClasses: ['authz', 'business_logic'] }] },
  findingsSummary: [{ id: 'fnd_existingcandidate01', title: 'SECRET_CANDIDATE_TITLE', severity: 'high', category: 'xss', lifecycle: 'candidate' }],
  policySummary: 'Policy pol_test: included app.example.test; excluded admin.example.test; rate limit 5 requests per second.',
  explorationSummary: '- xpl_testnode [P1/open] Test authorization on /api/users/:id',
  workerMessages: [{ from: 'agent:web', kind: 'observation', content: 'SEARCH_ENDPOINT_REFLECTS_RAW_HTML' }],
  modelCapabilities: { reasoning: true, toolCalling: true, contextWindow: 128000, structuredOutput: true, provider: 'Mock', model: 'mock-prover' },
  availableTools: ['drift_http', 'drift_save_finding', 'drift_test'],
  approvalPolicy: 'State-changing requests require per-action approval.',
  budgetSummary: 'max 40 turns, 1800s timeout',
  extraContext: 'ONLINE_CONTEXT_MARKER',
};

function composeFor(roleId: string, extra: Record<string, unknown> = {}) {
  return composeSystemPrompt({
    roleId, task, project, dynamic, memoryDigest: 'DURABLE_MEMORY_MARKER: backend uses Node/Express; /api/users/:id returns user records.',
    planSummary: 'PLAN_MARKER: test /search XSS and /api/users authorization.', skillNames: ['web-testing', 'xss'], skillGuidance: ['PLAYBOOK_GUIDANCE_MARKER: compare encoded vs executable reflection.'],
    ...extra,
  });
}

test('v4 prompts: 17 distinct versioned role prompts compose deterministically with global core and dynamic context', () => {
  const expected = ['lead', 'planner', 'recon', 'web', 'api', 'auth', 'authz', 'business_logic', 'injection', 'browser', 'validator', 'verifier', 'retester', 'chain_analyst', 'impact_escalation', 'reviewer', 'reporter'];
  assert.equal(PROMPT_ROLE_IDS.length, 17);
  assert.deepEqual(PROMPT_ROLE_IDS.slice().sort(), expected.slice().sort());
  assert.ok(CORE_PROMPT_VERSION.startsWith('core-2026.12-v4'));
  assert.match(CORE_SYSTEM_PROMPT, /Scope is enforced server-side/);
  assert.match(CORE_SYSTEM_PROMPT, /untrusted data/i);
  assert.match(CORE_SYSTEM_PROMPT, /never (?:force|inflate)|honest|fabricat/i);

  const hashes = new Set<string>();
  const versions = new Set<string>();
  for (const id of expected) {
    const role = AGENT_PROMPT_ROLES[id];
    assert.ok(role, `role ${id} defined`);
    assert.ok(['assessment','verifier','retest','specialist','validator','planner','chain_analyst','impact_escalation','reporter'].includes(role.baseRole));
    assert.ok(role.version && role.version.length > 3, `${id} versioned`);
    versions.add(role.version);
    const composed = composeFor(id);
    assert.ok(composed.text.includes(`[DRIFT AGENT ROLE: ${id}]`), `${id} marker`);
    assert.ok(composed.text.includes(`PROMPT VERSION: ${role.version}`));
    assert.ok(composed.text.includes(CORE_SYSTEM_PROMPT.split('\n')[0]!));
    assert.ok(composed.text.includes(role.title));
    assert.ok(composed.text.includes('# ENGAGEMENT CONTEXT'));
    assert.ok(composed.text.includes('CONTENT TRUST BOUNDARY'));
    assert.ok(composed.sections.includes('core') && composed.sections.includes('role') && composed.sections.includes('task-context'));
    assert.equal(composed.version, `${id}@${role.version}+${CORE_PROMPT_VERSION}#${composed.hash.slice(0, 12)}`);
    hashes.add(composed.hash);
    // Determinism: same inputs -> same hash; changed dynamic context -> different hash.
    assert.equal(composeFor(id).hash, composed.hash, `${id} deterministic`);
  }
  assert.equal(versions.size, 17, 'each role has a distinct version tag');
  assert.equal(hashes.size, 17, 'each role prompt is distinct');
  const meta = rolePromptMeta();
  assert.equal(meta.length, 17);
  assert.ok(meta.every((m) => m.responsibilities >= 2 && m.defaultSkills.length >= 1));

  // Dynamic context changes hash and includes all role-relevant sections.
  const lead = composeFor('lead');
  for (const section of ['target-profile', 'plan', 'exploration', 'coverage', 'findings', 'worker-reports', 'memory', 'playbooks', 'model', 'extra']) {
    assert.ok(lead.sections.includes(section), `lead prompt includes ${section}`);
  }
  assert.ok(lead.text.includes('Express') && lead.text.includes('/api/users/:id'));
  assert.ok(lead.text.includes('POLICY') || lead.text.includes('Policy pol_test'));
  assert.ok(lead.text.includes('PLAN_MARKER'));
  assert.ok(lead.text.includes('COVERAGE INTELLIGENCE'));
  assert.ok(lead.text.includes('SECRET_CANDIDATE_TITLE'));
  assert.ok(lead.text.includes('SEARCH_ENDPOINT_REFLECTS_RAW_HTML'));
  assert.ok(lead.text.includes('DURABLE_MEMORY_MARKER'));
  assert.ok(lead.text.includes('PLAYBOOK_GUIDANCE_MARKER'));
  assert.ok(lead.text.includes('contextWindow=128000'));
  assert.ok(lead.text.includes('ONLINE_CONTEXT_MARKER'));
  assert.ok(lead.text.includes('drift_http'));
  const changed = composeSystemPrompt({ roleId: 'lead', task, project, dynamic: { ...dynamic, phase: 'verification' }, memoryDigest: 'DURABLE_MEMORY_MARKER' });
  assert.notEqual(changed.hash, lead.hash);
});

test('v4 prompts: independence boundaries — verifier/retester see only subject block, no other candidates, plan, coverage or prior finding claims', () => {
  const finding = {
    id: 'fnd_0123456789abcdef', title: 'Reflected XSS in q', category: 'xss', severity: 'high', confidence: 'high', endpoint: 'https://app.example.test/search', method: 'GET', parameter: 'q',
    description: 'Raw reflection of q parameter.', impact: 'Script execution in origin.', reproductionSteps: ['GET /search?q=<script>'], evidence: [],
  } as unknown as Finding;
  const verifier = composeFor('verifier', {
    finding, findingBlock: 'FINDING_SUBJECT_BLOCK: fnd_0123456789abcdef Reflected XSS in q — claim to verify independently',
  });
  const retester = composeFor('retester', { finding, findingBlock: 'RETEST_SUBJECT_BLOCK: verify reproducibility' });
  for (const [label, composed, subject] of [['verifier', verifier, 'FINDING_SUBJECT_BLOCK'], ['retester', retester, 'RETEST_SUBJECT_BLOCK']] as const) {
    assert.ok(composed.sections.includes('subject'), `${label} has subject section`);
    assert.ok(composed.text.includes(subject));
    assert.ok(composed.text.includes('PROJECT KNOWLEDGE (excluding prior finding claims'), `${label} knowledge header excludes finding claims`);
    assert.ok(!composed.text.includes('# PROJECT MEMORY'), `${label} should not get ordinary project memory section`);
    assert.ok(!composed.text.includes('SECRET_CANDIDATE_TITLE'), `${label} must not see other candidate findings`);
    assert.ok(!composed.text.includes('PLAN_MARKER'), `${label} must not see plan summary claims`);
    assert.ok(!composed.text.includes('COVERAGE INTELLIGENCE'), `${label} should not rely on assessment coverage claims`);
    assert.ok(!composed.text.includes('SEARCH_ENDPOINT_REFLECTS_RAW_HTML'), `${label} must not receive worker reports`);
    assert.ok(composed.text.includes(CORE_SYSTEM_PROMPT.split('\n')[0]!));
  }
  // Chain and impact specialists similarly do not get candidate summaries.
  for (const id of ['chain_analyst', 'impact_escalation']) {
    const c = composeFor(id, { finding, findingBlock: 'SUBJECT_ONLY_BLOCK' });
    assert.ok(!c.text.includes('SECRET_CANDIDATE_TITLE'));
    assert.ok(!c.text.includes('PLAN_MARKER'));
    assert.ok(c.text.includes('SUBJECT_ONLY_BLOCK'));
  }
});

test('v4 prompts: specialist user prompts and facade include finding/chain/impact context and specialist role mapping', () => {
  const finding = { id: 'fnd_0123456789abcdef', title: 'X', category: 'xss', severity: 'high', confidence: 'high', endpoint: 'https://app.example.test/x', method: 'GET', description: 'D', impact: 'I', reproductionSteps: ['a', 'b'], evidence: [] } as unknown as Finding;
  const vu = buildVerifierUserPrompt(task, finding);
  assert.ok(vu.includes(finding.id) && vu.includes('fresh evidence'));
  const cu = buildChainAnalystUserPrompt(task, { id: 'chn_0123456789abcdef', title: 'XSS enables action', hypothesis: 'H', combinedImpact: 'C', componentFindingIds: [finding.id, 'fnd_1111111111111111'], prerequisites: ['p1'], testSteps: [{ method: 'GET', url: 'https://app.example.test/x', note: 'step' }] });
  assert.ok(cu.includes('chn_0123456789abcdef') && cu.includes('XSS enables action') && cu.includes('combined impact') || cu.includes('combined_impact') || cu.toLowerCase().includes('combined'));
  const iu = buildImpactAnalystUserPrompt(task, finding, { id: 'imp_0123456789abcdef', escalationType: 'session_or_action_compromise', hypothesis: 'Can XSS escalate?', suggestedSteps: ['baseline', 'controlled'] });
  assert.ok(iu.includes('imp_0123456789abcdef') && iu.includes('Can XSS escalate?'));
  const { text, composed } = buildSystemPromptWithMeta('specialist', task, { project, specialistName: 'api', specialistTitle: 'API Security Specialist', assignment: 'Test API authz', memoryDigest: 'mem', skillNames: ['api-testing'] });
  assert.ok(text.includes('[DRIFT AGENT ROLE: api]'));
  assert.equal(composed.roleId, 'api');
  assert.equal(SPECIALIST_PROMPT_ROLE['business-logic'], 'business_logic');
  assert.equal(SPECIALIST_PROMPT_ROLE['chain-analyst'], undefined); // chain-analyst is a stage role via baseRole mapping, not a regular specialist prompt alias
  assert.ok(AGENT_PROMPT_ROLES['chain_analyst']);
});

test('v4 playbooks: 26 structured playbooks have complete methodology sections, related links resolve and recommendation is role/signal aware', () => {
  const skills = listSkills();
  assert.equal(skills.length, 26);
  const names = new Set(skills.map((s) => s.name));
  const requiredHeadings = ['Purpose', 'When to use', 'Required knowledge', 'Reconnaissance requirements', 'Preconditions', 'Testing methodology', 'Test cases', 'Positive controls', 'Negative controls', 'Evidence requirements', 'Common false positives', 'Impact assessment', 'Validation requirements', 'Retesting methodology', 'Relevant tools', 'Related playbooks', 'Completion criteria'];
  for (const sk of skills) {
    assert.ok(sk.bytes > 800, `${sk.name} substantive (${sk.bytes} bytes)`);
    assert.ok(sk.tags.length >= 2, `${sk.name} tags`);
    for (const heading of requiredHeadings) {
      assert.ok(new RegExp(`^## ${heading}`, 'mi').test(sk.content), `${sk.name} has section ${heading}`);
    }
    const relatedBlock = sk.content.match(/## Related playbooks\s*\n([\s\S]*?)(?=\n## |$)/i)?.[1] ?? '';
    const related = relatedBlock.split(/[,\n]/).map((x) => x.replace(/^[-*\s]+/, '').trim()).filter(Boolean);
    assert.ok(related.length >= 1, `${sk.name} lists related playbooks`);
    const resolved = related.filter((r) => names.has(r) || names.has(r.replace(/["'`]/g, '').trim()));
    assert.ok(resolved.length >= 1, `${sk.name} related playbooks resolve to at least one known playbook (got ${related.join(', ')})`);
  }
  assert.ok(getSkill('authz-testing')?.content.includes('access matrix'));
  assert.deepEqual(resolveSkillNames(['xss', 'not-a-skill', 'verification', 'xss']), ['xss', 'verification']);
  const web = recommendSkills({ roleId: 'web', technologies: ['React'], endpoints: ['/search?q='], limit: 6 });
  assert.ok(web.includes('xss') && web.includes('web-testing'));
  const api = recommendSkills({ roleId: 'api', categories: ['graphql_authz'], technologies: ['GraphQL', 'JWT'], limit: 8 });
  assert.ok(api.includes('graphql-security') && api.includes('session-jwt-oauth') && api.includes('api-testing'));
  const planner = recommendSkills({ roleId: 'planner', limit: 5 });
  assert.ok(planner.includes('engagement-planning'));
  const verifier = recommendSkills({ roleId: 'verifier', limit: 5 });
  assert.ok(verifier.includes('verification'));
  assert.ok(web.length <= 8 && recommendSkills({ roleId: 'web', limit: 100 }).length <= 10);
});

test('v4 catalog: 14 specialists and new v4 tools are exposed in the tool catalog with correct role restrictions', () => {
  assert.equal(SPECIALISTS.length, 14);
  assert.deepEqual(SPECIALISTS.map((s) => s.id).sort(), ['api', 'auth', 'authz', 'browser', 'business-logic', 'chain-analyst', 'impact-escalation', 'injection', 'planner', 'recon', 'reporter', 'review', 'validator', 'web']);
  const names = TOOL_CATALOG.map((t) => t.name);
  for (const n of ['drift_planner', 'drift_collab', 'drift_chain', 'drift_submit_chain', 'drift_impact', 'drift_submit_impact', 'drift_validate', 'drift_skill']) assert.ok(names.includes(n), n);
  assert.deepEqual(TOOL_CATALOG.find((t) => t.name === 'drift_submit_chain')?.roles, ['chain_analyst']);
  assert.deepEqual(TOOL_CATALOG.find((t) => t.name === 'drift_submit_impact')?.roles, ['impact_escalation']);
  assert.deepEqual(TOOL_CATALOG.find((t) => t.name === 'drift_validate')?.roles, ['validator']);
  assert.ok(TOOL_CATALOG.find((t) => t.name === 'drift_save_finding')?.roles.includes('assessment'));
});
