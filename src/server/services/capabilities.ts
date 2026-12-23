import { sha256 } from '../crypto.js';
import type { Finding } from '../../shared/types.js';

export type CapabilityId =
  | 'discloses_information'
  | 'identifier_or_schema'
  | 'credential_or_secret'
  | 'server_side_request'
  | 'internal_network_position'
  | 'client_script_execution'
  | 'victim_browser_context'
  | 'cross_site_request'
  | 'state_change_trigger'
  | 'workflow_state_manipulation'
  | 'economy_state_impact'
  | 'object_boundary_access'
  | 'privilege_boundary_access'
  | 'auth_boundary_weakness'
  | 'auth_flow_weakness'
  | 'redirect_control'
  | 'file_content_control'
  | 'command_or_code_execution'
  | 'sensitive_data_access'
  | 'schema_api_surface'
  | 'cache_or_trust_boundary'
  | 'trust_boundary_manipulation';

export interface FindingCapabilityProfile {
  findingId: string;
  category: string;
  endpoint: string;
  severity: string;
  hash: string;
  provides: CapabilityId[];
  rationale: string[];
}

export interface CapabilityChainRule {
  relationId: string;
  requiredProviderCapabilities: CapabilityId[];
  acceptedConsumerCapabilities: CapabilityId[];
  enables: string;
}

/** Explicit capability transitions for the chain relation vocabulary. */
export const CHAIN_CAPABILITY_RULES: Record<string, CapabilityChainRule> = {
  'leak-to-takeover': {
    relationId: 'leak-to-takeover',
    requiredProviderCapabilities: ['credential_or_secret', 'discloses_information'],
    acceptedConsumerCapabilities: ['auth_boundary_weakness', 'credential_or_secret', 'object_boundary_access', 'privilege_boundary_access'],
    enables: 'disclosed credential/context satisfies a consumer identity or object boundary weakness',
  },
  'ssrf-to-internal': {
    relationId: 'ssrf-to-internal',
    requiredProviderCapabilities: ['server_side_request', 'internal_network_position'],
    acceptedConsumerCapabilities: ['sensitive_data_access', 'auth_boundary_weakness', 'schema_api_surface', 'workflow_state_manipulation'],
    enables: 'server-side request position reaches a consumer internal surface with data/action weakness',
  },
  'xss-to-session-action': {
    relationId: 'xss-to-session-action',
    requiredProviderCapabilities: ['client_script_execution', 'victim_browser_context'],
    acceptedConsumerCapabilities: ['victim_browser_context', 'state_change_trigger', 'auth_boundary_weakness', 'workflow_state_manipulation'],
    enables: 'victim-browser script execution supplies the authenticated context for a state/action weakness',
  },
  'csrf-to-state-change': {
    relationId: 'csrf-to-state-change',
    requiredProviderCapabilities: ['cross_site_request', 'state_change_trigger'],
    acceptedConsumerCapabilities: ['state_change_trigger', 'workflow_state_manipulation', 'privilege_boundary_access', 'object_boundary_access'],
    enables: 'cross-site request trigger drives a sensitive state transition',
  },
  'redirect-to-token-theft': {
    relationId: 'redirect-to-token-theft',
    requiredProviderCapabilities: ['redirect_control'],
    acceptedConsumerCapabilities: ['auth_flow_weakness', 'credential_or_secret', 'auth_boundary_weakness'],
    enables: 'attacker-controlled redirect misdirects an auth/OAuth token or code flow',
  },
  'object-to-privilege': {
    relationId: 'object-to-privilege',
    requiredProviderCapabilities: ['object_boundary_access', 'identifier_or_schema'],
    acceptedConsumerCapabilities: ['privilege_boundary_access', 'workflow_state_manipulation', 'state_change_trigger', 'object_boundary_access'],
    enables: 'object-boundary access supplies object/tenant context for privilege or workflow escalation',
  },
  'info-to-authz-context': {
    relationId: 'info-to-authz-context',
    requiredProviderCapabilities: ['discloses_information', 'identifier_or_schema', 'schema_api_surface'],
    acceptedConsumerCapabilities: ['object_boundary_access', 'privilege_boundary_access', 'auth_boundary_weakness', 'schema_api_surface'],
    enables: 'leaked identifiers/schema/role context enables an authorization boundary test',
  },
  'upload-to-execution-path': {
    relationId: 'upload-to-execution-path',
    requiredProviderCapabilities: ['file_content_control', 'command_or_code_execution'],
    acceptedConsumerCapabilities: ['command_or_code_execution', 'client_script_execution', 'server_side_request', 'auth_boundary_weakness', 'sensitive_data_access'],
    enables: 'file/content placement or execution supplies content to a consumer execution/access sink',
  },
  'xss-to-oauth-session': {
    relationId: 'xss-to-oauth-session',
    requiredProviderCapabilities: ['client_script_execution', 'victim_browser_context'],
    acceptedConsumerCapabilities: ['credential_or_secret', 'auth_flow_weakness', 'auth_boundary_weakness'],
    enables: 'origin script execution accesses token/session/OAuth material consumed by a second weakness',
  },
};

const ADD: Record<string, CapabilityId[]> = {
  info_disclosure: ['discloses_information', 'identifier_or_schema', 'sensitive_data_access'],
  ssrf: ['server_side_request', 'internal_network_position', 'discloses_information'],
  open_redirect: ['redirect_control', 'trust_boundary_manipulation'],
  oauth: ['auth_flow_weakness', 'auth_boundary_weakness', 'redirect_control'],
  auth: ['auth_boundary_weakness', 'credential_or_secret'],
  session: ['auth_boundary_weakness', 'credential_or_secret'],
  jwt: ['auth_boundary_weakness', 'credential_or_secret', 'auth_flow_weakness'],
  xss: ['client_script_execution', 'victim_browser_context'],
  dom_xss: ['client_script_execution', 'victim_browser_context'],
  mcp_manifest_tampering: ['trust_boundary_manipulation', 'schema_api_surface', 'command_or_code_execution'],
  mcp_confused_deputy: ['auth_boundary_weakness', 'object_boundary_access', 'sensitive_data_access', 'state_change_trigger'],
  mcp_prompt_injection: ['trust_boundary_manipulation', 'state_change_trigger', 'sensitive_data_access'],
  mcp_cross_session_injection: ['trust_boundary_manipulation', 'state_change_trigger', 'sensitive_data_access'],
  mcp_trust_boundary: ['trust_boundary_manipulation', 'auth_boundary_weakness', 'sensitive_data_access'],
  csrf: ['cross_site_request', 'victim_browser_context', 'state_change_trigger'],
  idor: ['object_boundary_access', 'sensitive_data_access'],
  bola: ['object_boundary_access', 'sensitive_data_access'],
  bfla: ['privilege_boundary_access', 'auth_boundary_weakness', 'state_change_trigger'],
  privilege_escalation: ['privilege_boundary_access', 'state_change_trigger', 'auth_boundary_weakness'],
  tenant_isolation: ['object_boundary_access', 'sensitive_data_access'],
  authz: ['object_boundary_access', 'auth_boundary_weakness'],
  mass_assignment: ['state_change_trigger', 'privilege_boundary_access', 'workflow_state_manipulation'],
  business_logic: ['state_change_trigger', 'workflow_state_manipulation', 'economy_state_impact'],
  race_condition: ['state_change_trigger', 'workflow_state_manipulation', 'economy_state_impact'],
  file_upload: ['file_content_control', 'command_or_code_execution'],
  path_traversal: ['file_content_control', 'sensitive_data_access'],
  lfi: ['file_content_control', 'sensitive_data_access'],
  rfi: ['file_content_control', 'command_or_code_execution'],
  insecure_deserialization: ['file_content_control', 'command_or_code_execution'],
  command_injection: ['command_or_code_execution', 'sensitive_data_access'],
  ssti: ['command_or_code_execution', 'server_side_request', 'sensitive_data_access'],
  xxe: ['server_side_request', 'internal_network_position', 'file_content_control', 'sensitive_data_access'],
  file_download: ['sensitive_data_access', 'discloses_information'],
  api: ['schema_api_surface', 'auth_boundary_weakness', 'sensitive_data_access'],
  graphql_authz: ['schema_api_surface', 'auth_boundary_weakness', 'sensitive_data_access'],
  cache_poisoning: ['cache_or_trust_boundary', 'trust_boundary_manipulation'],
  cache_deception: ['cache_or_trust_boundary', 'sensitive_data_access'],
  host_header: ['cache_or_trust_boundary', 'trust_boundary_manipulation'],
  hpp: ['trust_boundary_manipulation', 'cache_or_trust_boundary'],
  request_smuggling: ['trust_boundary_manipulation', 'cache_or_trust_boundary'],
  prototype_pollution: ['command_or_code_execution', 'trust_boundary_manipulation'],
  webhook: ['trust_boundary_manipulation', 'server_side_request'],
  security_misconfiguration: ['discloses_information', 'trust_boundary_manipulation'],
  tls: ['trust_boundary_manipulation'],
  subdomain_takeover: ['redirect_control', 'trust_boundary_manipulation', 'client_script_execution'],
  rate_limit: ['state_change_trigger'],
  account: ['auth_boundary_weakness', 'object_boundary_access'],
};

const CREDENTIAL_RE = /\b(?:token|secret|password|passwd|cookie|session|jwt|bearer|authorization|api[-_ ]?key|reset[-_ ]?(?:token|link)|oauth[-_ ]?code|authorization code|credential)\b/i;
const IDENTIFIER_RE = /\b(?:id|identifier|schema|role|owner|tenant|object|user|account|order|field|endpoint|graphql|api)\b/i;
const INTERNAL_RE = /\b(?:internal|metadata|127\.0\.0\.1|localhost|server[- ]?side|fetch|callback|out[- ]?of[- ]?band|oast|xxe|external entity)\b/i;
const SENSITIVE_RE = /\b(?:sensitive|pii|email|secret|token|credential|private|balance|billing|payment|admin|tenant)\b/i;
const STATE_RE = /\b(?:update|create|delete|role|admin|transfer|refund|redeem|coupon|checkout|workflow|state|approval|redeem|invite|order)\b/i;
const FILE_RE = /\b(?:upload|download|file|attachment|path|traversal|template|deserialize|content)\b/i;

/** Deterministically derive capability tags from category plus concrete finding content signals. */
export function deriveCapabilityProfile(f: Finding): FindingCapabilityProfile {
  const set = new Set<CapabilityId>();
  const rationale: string[] = [];
  const add = (cap: CapabilityId, why: string) => {
    if (set.has(cap)) return;
    set.add(cap);
    rationale.push(`${cap}: ${why}`);
  };
  const cat = String(f.category ?? '').toLowerCase();
  const base = ADD[cat] ?? [];
  for (const cap of base) add(cap, `category ${cat || 'unknown'}`);
  const text = `${f.title ?? ''}\n${f.description ?? ''}\n${f.impact ?? ''}\n${f.parameter ?? ''}`;
  if (CREDENTIAL_RE.test(text)) {
    add('credential_or_secret', 'finding text mentions credential/token/session material');
    if (/auth|session|jwt|oauth|info_disclosure|ssrf|xss|csrf|idor|bola|api/.test(cat)) add('auth_boundary_weakness', 'credential context adjacent to auth/identity flow');
  }
  if (IDENTIFIER_RE.test(text) && /info_disclosure|api|graphql_authz|idor|bola|tenant_isolation|authz|bfla|mass_assignment|business_logic/i.test(cat)) add('identifier_or_schema', 'finding text/category exposes object or schema identifiers');
  if (INTERNAL_RE.test(text) && /ssrf|xxe|ssti|command_injection|file_upload|api|open_redirect|webhook/i.test(cat)) add('internal_network_position', 'internal/network/fetch context in finding text');
  if (SENSITIVE_RE.test(text) && /information|sensitive|data|exposure|disclos|leak|read|access/i.test(text)) add('sensitive_data_access', 'sensitive data context in finding text');
  if (STATE_RE.test(text) && /csrf|business_logic|race_condition|mass_assignment|bfla|privilege_escalation|authz|idor|bola/i.test(cat)) add('state_change_trigger', 'state-changing workflow/action context in finding text');
  if (FILE_RE.test(text) && /file|upload|path|lfi|xxe|deserial|template/i.test(cat)) add('file_content_control', 'file/content handling context in finding text');
  const provides = [...set];
  const hash = sha256(JSON.stringify({ id: f.id, category: cat, severity: f.severity, parameter: f.parameter ?? '', endpoint: f.endpoint ?? '', text: text.slice(0, 8000), provides })).slice(0, 32);
  return { findingId: f.id, category: cat, endpoint: f.endpoint ?? '', severity: f.severity, hash, provides, rationale };
}

export function capabilityPairCompatible(relationId: string, provider: FindingCapabilityProfile, consumer: FindingCapabilityProfile): { compatible: boolean; matchedProvider?: CapabilityId; matchedConsumer?: CapabilityId; reason: string } {
  const rule = CHAIN_CAPABILITY_RULES[relationId];
  if (!rule) return { compatible: true, reason: 'no specific capability rule (category/grounding governs)' };
  const matchedProvider = rule.requiredProviderCapabilities.find((c) => provider.provides.includes(c));
  if (!matchedProvider) return { compatible: false, reason: `provider ${provider.findingId} lacks required capability (${rule.requiredProviderCapabilities.join('|')})` };
  const matchedConsumer = rule.acceptedConsumerCapabilities.find((c) => consumer.provides.includes(c));
  if (!matchedConsumer) return { compatible: false, reason: `consumer ${consumer.findingId} lacks matching capability (${rule.acceptedConsumerCapabilities.join('|')})` };
  return { compatible: true, matchedProvider, matchedConsumer, reason: `${provider.findingId} provides ${matchedProvider} -> ${consumer.findingId} consumes ${matchedConsumer} (${rule.enables})` };
}

export function capabilitySummary(findings: Finding[]): FindingCapabilityProfile[] {
  return findings.map(deriveCapabilityProfile).sort((a, b) => a.findingId.localeCompare(b.findingId));
}

export interface AnalysisCompleteness {
  complete: boolean;
  analyzedFindings: number;
  totalPromotedFindings: number;
  omittedFindings: number;
  truncatedInputs: string[];
  reasons: string[];
  bounds: Record<string, number>;
}

export function buildCompleteness(input: {
  analyzedFindings: number;
  totalPromotedFindings: number;
  bounds: Record<string, number>;
  truncatedInputs?: string[];
  additionalReasons?: string[];
}): AnalysisCompleteness {
  const truncatedInputs = [...new Set(input.truncatedInputs ?? [])];
  const omittedFindings = Math.max(0, input.totalPromotedFindings - input.analyzedFindings);
  const reasons: string[] = [...(input.additionalReasons ?? [])];
  if (omittedFindings > 0) reasons.push(`promoted findings beyond analysis bound: analyzed ${input.analyzedFindings}/${input.totalPromotedFindings} (${omittedFindings} omitted)`);
  for (const t of truncatedInputs) reasons.push(`input bound reached: ${t}`);
  return {
    complete: omittedFindings === 0 && truncatedInputs.length === 0 && reasons.length === 0,
    analyzedFindings: input.analyzedFindings,
    totalPromotedFindings: input.totalPromotedFindings,
    omittedFindings,
    truncatedInputs,
    reasons: [...new Set(reasons)],
    bounds: input.bounds,
  };
}
