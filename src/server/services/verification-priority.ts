import type { Finding } from '../../shared/types.js';

export interface VerificationPriority {
  findingId: string;
  score: number;
  band: 'critical' | 'high' | 'medium' | 'low';
  rationale: string[];
  factors: {
    severity: number;
    category: number;
    evidence: number;
    confidence: number;
    endpoint: number;
    triage: number;
    staleness: number;
    penalty: number;
  };
}

const SEVERITY_SCORE: Record<string, number> = { critical: 100, high: 80, medium: 58, low: 36, info: 18 };

/** Deterministic, explainable verification queue priority: risk first, evidence/triage next, bounded staleness boost and duplicate penalty. */
export function scoreVerificationPriority(finding: Finding, opts: { now?: number } = {}): VerificationPriority {
  const rationale: string[] = [];
  const severity = SEVERITY_SCORE[finding.severity] ?? 40;
  rationale.push(`severity ${finding.severity} base ${severity}`);
  const cat = String(finding.category ?? '').toLowerCase();
  let category = 0;
  if (/(?:idor|bola|bfla|authz|tenant_isolation|privilege_escalation|auth|session|jwt|oauth|graphql_authz)/.test(cat)) category = 16;
  else if (/(?:command_injection|ssti|sqli|nosqli|xxe|insecure_deserialization|file_upload|path_traversal|lfi)/.test(cat)) category = 15;
  else if (/(?:ssrf|race_condition|race|business_logic|mass_assignment|csrf)/.test(cat)) category = 11;
  else if (/(?:xss|open_redirect|cors|websocket|cache_poisoning|cache_deception|hpp|prototype_pollution|api)/.test(cat)) category = 8;
  else if (/info_disclosure/.test(cat)) category = 5;
  rationale.push(`category ${cat || 'unknown'} impact weight +${category}`);
  const evidence = Math.min(10, (finding.evidence?.length ?? 0) * 2);
  rationale.push(`evidence items ${finding.evidence?.length ?? 0} +${evidence}`);
  const confidence = finding.confidence === 'high' ? 5 : finding.confidence === 'low' ? -5 : 0;
  if (confidence) rationale.push(`confidence ${finding.confidence} ${confidence > 0 ? '+' : ''}${confidence}`);
  const endpoint = /\/api\/|graphql|admin|billing|payment|tenant|role|order|account|user|upload|webhook/i.test(String(finding.endpoint ?? '')) ? 8 : 0;
  if (endpoint) rationale.push('high-value endpoint context +8');
  const triage = finding.triageDecision === 'proceed' ? 10 : finding.triageDecision === 'needs_evidence' ? -8 : finding.triageDecision === 'reject' ? -20 : 0;
  if (triage) rationale.push(`triage ${finding.triageDecision} ${triage > 0 ? '+' : ''}${triage}`);
  const created = Date.parse(finding.createdAt || '') || 0;
  const ageHours = created > 0 ? Math.max(0, ((opts.now ?? Date.now()) - created) / 3_600_000) : 0;
  const staleness = Math.min(6, Math.floor(ageHours * 2));
  if (staleness) rationale.push(`queue staleness ${ageHours.toFixed(1)}h +${staleness}`);
  const penalty = finding.duplicateOf ? -40 : 0;
  if (penalty) rationale.push('possible duplicate penalty -40');
  const score = severity + category + evidence + confidence + endpoint + triage + staleness + penalty;
  const band: VerificationPriority['band'] = score >= 100 ? 'critical' : score >= 78 ? 'high' : score >= 50 ? 'medium' : 'low';
  return { findingId: finding.id, score, band, rationale, factors: { severity, category, evidence, confidence, endpoint, triage, staleness, penalty } };
}

export function sortVerificationQueue(findings: Finding[], opts: { now?: number } = {}): Array<{ finding: Finding; priority: VerificationPriority }> {
  return findings.map((finding) => ({ finding, priority: scoreVerificationPriority(finding, opts) })).sort((a, b) =>
    b.priority.score - a.priority.score ||
    b.finding.severity.localeCompare(a.finding.severity) ||
    String(a.finding.createdAt).localeCompare(String(b.finding.createdAt)) ||
    a.finding.id.localeCompare(b.finding.id),
  );
}
