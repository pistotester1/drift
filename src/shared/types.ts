/**
 * Shared domain types used by the server, CLI and dashboard.
 * No Node-only imports here: this file is bundled into the browser app.
 */

export const VERSION = '0.9.2';

export const TASK_STATUSES = [
  'queued',
  'running',
  'paused',
  'waiting_approval',
  'stopping',
  'stopped',
  'completed',
  'failed',
  'canceled',
] as const;
export type TaskStatus = (typeof TASK_STATUSES)[number];
export const ACTIVE_TASK_STATUSES: TaskStatus[] = ['running', 'waiting_approval', 'stopping'];
export const TERMINAL_TASK_STATUSES: TaskStatus[] = ['stopped', 'completed', 'failed', 'canceled'];

export const TASK_KINDS = ['assessment', 'retest'] as const;
export type TaskKind = (typeof TASK_KINDS)[number];

export const TASK_PROFILES = ['full', 'web', 'api', 'recon', 'custom'] as const;
export type TaskProfile = (typeof TASK_PROFILES)[number];

export const TASK_PHASES = [
  'planning',
  'recon',
  'enumeration',
  'testing',
  'verification',
  'retesting',
  'promotion',
  'chain_analysis',
  'impact_assessment',
  'review',
  'reporting',
  'complete',
] as const;
export type TaskPhase = (typeof TASK_PHASES)[number];

export const SEVERITIES = ['critical', 'high', 'medium', 'low', 'info'] as const;
export type Severity = (typeof SEVERITIES)[number];

export const CONFIDENCES = ['high', 'medium', 'low'] as const;
export type Confidence = (typeof CONFIDENCES)[number];

export const VERIFICATION_STATUSES = ['pending', 'confirmed', 'potential', 'inconclusive', 'falsified'] as const;
export type VerificationStatus = (typeof VERIFICATION_STATUSES)[number];

export const FINDING_STATUSES = ['new', 'triaged', 'accepted', 'fixed', 'duplicate', 'false_positive', 'wontfix'] as const;
export type FindingStatus = (typeof FINDING_STATUSES)[number];

export const RETEST_STATES = ['none', 'requested', 'running', 'paused', 'still_present', 'fixed', 'partial', 'inconclusive'] as const;
export type RetestState = (typeof RETEST_STATES)[number];

export const RETEST_VERDICTS = ['still_present', 'fixed', 'partial', 'inconclusive'] as const;
export type RetestVerdict = (typeof RETEST_VERDICTS)[number];

export const RETEST_STATUSES = ['queued', 'running', 'paused', 'waiting_approval', 'stopping', 'completed', 'failed', 'canceled'] as const;
export type RetestStatus = (typeof RETEST_STATUSES)[number];

export const VERDICTS = ['confirmed', 'potential', 'inconclusive', 'falsified'] as const;
export type Verdict = (typeof VERDICTS)[number];

export const FINDING_CATEGORIES = [
  'idor',
  'bola',
  'bfla',
  'privilege_escalation',
  'auth',
  'session',
  'oauth',
  'business_logic',
  'xss',
  'dom_xss',
  'mcp_manifest_tampering',
  'mcp_confused_deputy',
  'mcp_prompt_injection',
  'mcp_cross_session_injection',
  'mcp_trust_boundary',
  'sqli',
  'nosqli',
  'command_injection',
  'ssti',
  'xxe',
  'ssrf',
  'csrf',
  'open_redirect',
  'file_upload',
  'file_download',
  'path_traversal',
  'lfi',
  'info_disclosure',
  'cors',
  'security_misconfiguration',
  'tls',
  'subdomain_takeover',
  'api',
  'cache_poisoning',
  'cache_deception',
  'request_smuggling',
  'host_header',
  'hpp',
  'prototype_pollution',
  'insecure_deserialization',
  'race_condition',
  'rate_limit',
  'tenant_isolation',
  'mass_assignment',
  'jwt',
  'graphql_authz',
  'websocket',
  'webhook',
  'other',
] as const;
export type FindingCategory = (typeof FINDING_CATEGORIES)[number];

export const PROVIDER_KINDS = ['tokenrouter', 'openai-compatible', 'openai', 'anthropic', 'google', 'openrouter'] as const;
export type ProviderKind = (typeof PROVIDER_KINDS)[number];

export const API_TYPES = ['openai-completions', 'openai-responses', 'anthropic-messages', 'google-generative-ai'] as const;
export type ApiType = (typeof API_TYPES)[number];

export const THINKING_LEVELS = ['off', 'minimal', 'low', 'medium', 'high', 'xhigh', 'max'] as const;
export type ThinkingLevel = (typeof THINKING_LEVELS)[number];

export const AGENT_ROLES = ['assessment', 'verifier', 'retest', 'planner', 'validator', 'chain_analyst', 'impact_escalation', 'reporter'] as const;
export type AgentRole = (typeof AGENT_ROLES)[number];

export const AUTONOMY_MODES = ['guided', 'autonomous'] as const;
export type AutonomyMode = (typeof AUTONOMY_MODES)[number];

export const FINDING_LIFECYCLES = ['candidate', 'verified', 'retest_pending', 'retested', 'promoted', 'rejected', 'potential', 'inconclusive', 'falsified'] as const;
export type FindingLifecycle = (typeof FINDING_LIFECYCLES)[number];

export const SCOPE_TYPES = ['domain', 'url', 'ip', 'cidr'] as const;
export type ScopeType = (typeof SCOPE_TYPES)[number];

export interface ModelCapabilities {
  /** Explicit capability flags when the provider/catalogue reports them; undefined means not reported (unknown, not assumed). */
  toolCalling?: boolean;
  structuredJson?: boolean;
  reasoning?: boolean;
  streaming?: boolean;
}

export interface ModelInfo {
  id: string;
  name?: string;
  contextWindow?: number;
  maxTokens?: number;
  reasoning?: boolean;
  input?: ('text' | 'image')[];
  source?: string;
  tags?: string[];
  supportedEndpoints?: string[];
  capabilities?: ModelCapabilities;
  /** USD per 1M tokens. null/undefined means pricing was not provided by the provider/catalogue. */
  pricing?: ModelPricing | null;
  /** True only when the provider/catalogue explicitly marks this model as free. */
  free?: boolean;
}

export interface ModelPricing {
  input: number;
  output: number;
  cacheRead?: number;
  cacheWrite?: number;
  source?: 'provider' | 'configured' | 'inferred-free';
}

export interface ResourceLimits {
  maxRequestsPerTask: number;
  maxRequestsPerHost: number;
  maxConcurrentPerHost: number;
  requestsPerSecond: number;
  burstRequests: number;
  maxResponseBytes: number;
  maxDecompressedBytes: number;
  maxToolCalls: number;
  maxExternalToolRuns: number;
  externalToolTimeoutSeconds: number;
}

export interface ProviderPublic {
  id: string;
  name: string;
  kind: ProviderKind;
  baseUrl: string;
  apiType: ApiType;
  hasKey: boolean;
  keyHint: string;
  models: ModelInfo[];
  defaultModel: string;
  isDefault: boolean;
  lastTestedAt: string | null;
  lastTestOk: boolean | null;
  lastTestMessage: string;
  createdAt: string;
  updatedAt: string;
}

export interface ProviderTestResult {
  ok: boolean;
  message: string;
  modelCount?: number;
  latencyMs?: number;
  models?: ModelInfo[];
  testedAt: string;
}

export interface ProviderRuntimeHealth {
  providerId: string;
  providerName: string;
  state: 'closed' | 'open' | 'half_open';
  consecutiveFailures: number;
  totalFailures: number;
  totalSuccesses: number;
  failureThreshold: number;
  cooldownSeconds: number;
  lastFailureAt: string | null;
  lastSuccessAt: string | null;
  openedAt: string | null;
  openUntil: string | null;
  lastError: string;
  circuitOpenCount: number;
  failFastCount: number;
  fallbackCount: number;
}

export interface ProviderHealthSummary {
  generatedAt: string;
  failureThreshold: number;
  cooldownSeconds: number;
  fallbackEnabled: boolean;
  providers: ProviderRuntimeHealth[];
}

export interface Project {
  id: string;
  name: string;
  description: string;
  client: string;
  createdAt: string;
  updatedAt: string;
  counts?: {
    tasks: number;
    findings: number;
    confirmed: number;
    scopes: number;
  };
}

export interface ScopeEntry {
  id?: string;
  type: ScopeType;
  value: string;
  allowSubdomains: boolean;
  ports: string;
  notes: string;
}

export interface ScopeInput {
  type?: ScopeType | string;
  value?: string;
  allowSubdomains?: boolean;
  allow_subdomains?: boolean;
  ports?: string | null;
  notes?: string;
}

export interface AgentModelConfig {
  providerId: string;
  model: string;
  thinking?: ThinkingLevel;
}

export type OrchestrationMode = 'full' | 'lean';

export interface AppSettings {
  agentRoles: Record<AgentRole, AgentModelConfig>;
  defaultMaxTurns: number;
  defaultTimeoutSeconds: number;
  defaultProfile: TaskProfile;
  autoVerify: boolean;
  autoReportOnComplete: boolean;
  requireApprovalForStateChanges: boolean;
  approvalTimeoutSeconds: number;
  stopGraceSeconds: number;
  browserEnabled: boolean;
  defaultAllowStateChanges: boolean;
  autonomousPlanning?: boolean;
  defaultAutonomy?: AutonomyMode;
  plannerUseLlm?: boolean;
  plannerMaxCycles?: number;
  maxParallelSpecialists?: number;
  discoveryMaxRequests?: number;
  discoveryMaxDepth?: number;
  maxSpecialistTurns?: number;
  maxSpecialistDepth?: number;
  taskMaxTokens?: number;
  taskMaxCostUsd?: number;
  oastEnabled?: boolean;
  oastPublicUrl?: string;
  oastTokenTtlSeconds?: number;
  oastMaxTokensPerTask?: number;
  oastMaxInteractionsPerToken?: number;
  oastDnsEnabled?: boolean;
  oastDnsZone?: string;
  oastDnsPort?: number;
  oastDnsHost?: string;
  oastDnsResolveIp?: string;
  oastAutoTunnel?: boolean;
  promptTokenBudget?: number;
  validatorMandatory?: boolean;
  /** LLM orchestration strategy: full (default legacy roles) or lean (max 4 LLM role categories; deterministic triage). */
  orchestrationMode?: OrchestrationMode;
  /** Runtime provider circuit breaker: consecutive failed agent runs before opening the circuit. */
  providerFailureThreshold?: number;
  /** How long an opened provider circuit stays open before a half-open probe is allowed. */
  providerCooldownSeconds?: number;
  /** Controlled fallback to another healthy, capability-compatible provider when the primary circuit is open. */
  providerFallbackEnabled?: boolean;
  limits: ResourceLimits;
}

export interface Task {
  id: string;
  projectId: string;
  projectName?: string;
  kind: TaskKind;
  restartOf: string | null;
  findingId: string | null;
  retestId: string | null;
  title: string;
  goal: string;
  target: string;
  instructions: string;
  profile: TaskProfile;
  scope: ScopeEntry[];
  authorized: boolean;
  authorizationNote: string;
  allowDestructive: boolean;
  maxTurns: number;
  timeoutSeconds: number;
  status: TaskStatus;
  phase: TaskPhase;
  progress: number;
  progressNote: string;
  providerId: string | null;
  model: string;
  verifierProviderId: string | null;
  verifierModel: string;
  thinking: ThinkingLevel;
  currentAgent: string;
  turns: number;
  tokensIn: number;
  tokensOut: number;
  tokensCacheRead?: number;
  tokensCacheWrite?: number;
  cost: number;
  costBasis?: 'reported' | 'estimated' | 'free' | 'unknown';
  sessionFile: string | null;
  agentRole: string;
  finishCalled: boolean;
  finishSummary: string;
  error: string;
  pauseReason: string;
  stopRequested: boolean;
  autonomy?: AutonomyMode;
  policyId?: string | null;
  conversationId?: string | null;
  runState: Record<string, unknown>;
  findingsCount?: number;
  confirmedCount?: number;
  candidatesCount?: number;
  pendingApprovals?: number;
  createdAt: string;
  startedAt: string | null;
  updatedAt: string;
  pausedAt: string | null;
  endedAt: string | null;
  lastHeartbeat: string | null;
}

export interface TaskEvent {
  id: number;
  taskId: string;
  ts: string;
  type: string;
  level: 'debug' | 'info' | 'warn' | 'error' | 'success';
  source: string;
  message: string;
  data: Record<string, unknown> | null;
}

export interface HttpTraffic {
  id: string;
  taskId: string;
  role: string;
  method: string;
  url: string;
  requestHeaders: Record<string, string>;
  requestBody: string | null;
  status: number | null;
  responseHeaders: Record<string, string>;
  responseBody: string | null;
  responseTruncated: boolean;
  durationMs: number;
  error: string | null;
  ts: string;
  agentName?: string;
  sessionId?: string | null;
  runId?: string | null;
  toolName?: string;
}

export interface TaskArtifact {
  id: string;
  taskId: string;
  kind: string;
  title: string;
  contentType: string;
  sha256: string;
  size: number;
  url?: string;
  role?: string;
  agentName?: string;
  sessionId?: string | null;
  runId?: string | null;
  createdAt: string;
}

export interface FindingEvidence {
  id: string;
  findingId: string;
  taskId: string;
  kind: 'traffic' | 'screenshot' | 'artifact' | 'note';
  title: string;
  contentType: string;
  contentText: string | null;
  trafficId: string | null;
  artifactId: string | null;
  sha256: string;
  size: number;
  createdAt: string;
  provenance?: EvidenceProvenance;
  traffic?: HttpTraffic | null;
}

export interface EvidenceProvenance {
  producerRole?: string;
  agentName?: string;
  sessionId?: string | null;
  runId?: string | null;
  toolName?: string;
  capturedAt?: string;
  source?: string;
}

export interface Finding {
  id: string;
  taskId: string;
  taskTitle?: string;
  projectId: string;
  projectName?: string;
  title: string;
  category: string;
  severity: Severity;
  confidence: Confidence;
  verificationStatus: VerificationStatus;
  status: FindingStatus;
  retestState: RetestState;
  description: string;
  impact: string;
  remediation: string;
  endpoint: string;
  method: string;
  parameter: string;
  cvssVector: string;
  cvssScore: number | null;
  reproductionSteps: string[];
  evidence: FindingEvidence[];
  request: Record<string, unknown> | null;
  response: Record<string, unknown> | null;
  verification: Record<string, unknown> | null;
  fingerprint: string;
  duplicateOf: string | null;
  lifecycle?: FindingLifecycle;
  cwe?: string;
  policyEligible?: boolean;
  policyReason?: string;
  qualityGate?: QualityGateResult | null;
  promotedAt?: string | null;
  chainIds?: string[];
  triageDecision?: 'proceed' | 'reject' | 'needs_evidence' | '';
  triagePlan?: string;
  triage?: Record<string, unknown> | null;
  duplicateCandidates?: { id: string; title: string; verificationStatus: string; severity: string; endpoint: string }[];
  verifications?: FindingVerification[];
  retests?: Retest[];
  source: string;
  createdAt: string;
  updatedAt: string;
  verifiedAt: string | null;
}

export interface FindingVerification {
  id: string;
  findingId: string;
  taskId: string | null;
  round: number;
  kind: string;
  verdict: string;
  confidence: string;
  reasoning: string;
  evidence: Record<string, unknown>;
  trafficIds: string[];
  createdAt: string;
}

export interface Retest {
  id: string;
  findingId: string;
  taskId: string;
  attempt: number;
  status: string;
  verdict: RetestVerdict | null;
  summary: string;
  reasoning: string;
  evidence: Record<string, unknown>;
  comparison: Record<string, unknown> | null;
  requestedBy: string;
  notes: string;
  error: string;
  createdAt: string;
  startedAt: string | null;
  endedAt: string | null;
  taskStatus?: TaskStatus;
  taskProgress?: number;
  taskPhase?: string;
}

export interface Approval {
  id: string;
  taskId: string;
  taskTitle?: string;
  action: string;
  reason: string;
  details: Record<string, unknown> | null;
  risk?: { score: number; level: 'low' | 'medium' | 'high'; reasons: string[] };
  status: 'pending' | 'approved' | 'denied';
  decisionNote: string;
  createdAt: string;
  decidedAt: string | null;
}

export interface Report {
  id: string;
  projectId: string;
  projectName?: string;
  taskId: string | null;
  taskTitle?: string;
  title: string;
  format: 'markdown' | 'html' | 'json' | 'sarif';
  sha256: string;
  findingCount: number;
  createdAt: string;
}

export interface AuditEntry {
  id: number;
  ts: string;
  actor: string;
  action: string;
  entityType: string;
  entityId: string;
  detail: Record<string, unknown> | null;
}

export interface KnowledgeEntry {
  id: string;
  projectId: string;
  taskId: string | null;
  category: string;
  key: string;
  title: string;
  content: string;
  tags: string[];
  confidence: 'high' | 'medium' | 'low';
  source: string;
  createdAt: string;
  updatedAt: string;
}

export interface Asset {
  id: string;
  projectId: string;
  type: string;
  value: string;
  normalized: string;
  name: string;
  source: string;
  metadata: Record<string, unknown>;
  firstTaskId: string | null;
  lastTaskId: string | null;
  firstSeen: string;
  lastSeen: string;
}

export type PlanStatus = 'pending' | 'in_progress' | 'done' | 'skipped';
export interface PlanItem {
  id: string;
  taskId: string;
  phase: string;
  title: string;
  status: PlanStatus;
  priority: number;
  notes: string;
  position: number;
  createdAt: string;
  updatedAt: string;
}

export interface WebhookPublic {
  id: string;
  name: string;
  url: string;
  events: string[];
  enabled: boolean;
  hasSecret: boolean;
  secretHint: string;
  lastStatus: number | null;
  lastMessage: string;
  lastTriggeredAt: string | null;
  createdAt: string;
  updatedAt: string;
}

export type RunKind = 'assessment' | 'specialist' | 'verifier' | 'retest' | 'planner' | 'validator' | 'chain_analyst' | 'impact_escalation' | 'reporter';
export type RunStatus = 'running' | 'completed' | 'failed' | 'aborted' | 'limited';

export interface TaskRun {
  id: string;
  taskId: string;
  role: RunKind;
  agentName: string;
  specialistType: string;
  findingId: string | null;
  providerId: string | null;
  model: string;
  status: RunStatus;
  startedAt: string;
  endedAt: string | null;
  turns: number;
  tokensIn: number;
  tokensOut: number;
  tokensCacheRead: number;
  tokensCacheWrite: number;
  cost: number;
  costBasis: 'reported' | 'estimated' | 'free' | 'unknown';
  error: string;
  metadata: Record<string, unknown>;
}

export type CoverageStatus = 'planned' | 'testing' | 'tested' | 'negative' | 'candidate' | 'verified' | 'falsified' | 'blocked' | 'skipped';

export interface TaskIdentity {
  id: string;
  taskId: string;
  name: string;
  kind: string;
  authState: string;
  role: string;
  tenant: string;
  objectScope: string;
  safeHeaders: Record<string, string>;
  hasSecret: boolean;
  secretHint: string;
  refreshConfigured: boolean;
  lastRefreshAt: string | null;
  refreshStatus: string;
  refreshError: string;
  notes: string;
  createdAt: string;
  updatedAt: string;
  revokedAt: string | null;
}

export interface OastToken {
  id: string;
  taskId: string;
  token: string;
  callbackUrl: string;
  vulnClass: string;
  endpoint: string;
  method: string;
  parameter: string;
  location: string;
  notes: string;
  createdByRole: string;
  createdBySession: string;
  createdAt: string;
  expiresAt: string;
  revokedAt: string | null;
  interactionCount: number;
  lastInteractionAt: string | null;
}

export interface OastInteraction {
  id: string;
  tokenId: string;
  taskId: string;
  token: string;
  method: string;
  path: string;
  query: string;
  headers: Record<string, string>;
  bodyPreview: string;
  contentType: string;
  remoteAddress: string;
  userAgent: string;
  receivedAt: string;
}

export interface OastReceiptPayload {
  schema: 'drift.oast.receipt/v1';
  id: string;
  taskId: string;
  tokenId: string;
  token: string;
  vulnClass: string;
  endpoint: string;
  method: string;
  parameter: string;
  location: string;
  tokenCreatedAt: string;
  tokenExpiresAt: string;
  createdAt: string;
  interactions: Array<{
    id: string;
    method: string;
    path: string;
    query: string;
    remoteAddress: string;
    userAgent: string;
    contentType: string;
    bodyPreview: string;
    receivedAt: string;
  }>;
  interactionCount: number;
}

export interface OastReceipt extends OastReceiptPayload {
  digest: string;
  signature: string;
  artifactId?: string | null;
}

export interface OastDnsToken {
  id: string;
  taskId: string;
  token: string;
  fqdn: string;
  zone: string;
  resolveIp: string;
  vulnClass: string;
  endpoint: string;
  method: string;
  parameter: string;
  location: string;
  notes: string;
  createdByRole: string;
  createdBySession: string;
  createdAt: string;
  expiresAt: string;
  revokedAt: string | null;
  queryCount: number;
  lastQueryAt: string | null;
}

export interface OastDnsQuery {
  id: string;
  dnsTokenId: string;
  taskId: string;
  token: string;
  qname: string;
  qtype: string;
  sourceIp: string;
  resolvedIp: string;
  rcode: number;
  receivedAt: string;
}

export interface OastDnsReceiptPayload {
  schema: 'drift.oast.dns_receipt/v1';
  id: string;
  taskId: string;
  dnsTokenId: string;
  token: string;
  fqdn: string;
  zone: string;
  resolveIp: string;
  vulnClass: string;
  endpoint: string;
  method: string;
  parameter: string;
  location: string;
  tokenCreatedAt: string;
  tokenExpiresAt: string;
  createdAt: string;
  queries: Array<{ id: string; qname: string; qtype: string; sourceIp: string; resolvedIp: string; rcode: number; receivedAt: string }>;
  queryCount: number;
}

export interface OastDnsReceipt extends OastDnsReceiptPayload {
  digest: string;
  signature: string;
  artifactId?: string | null;
}

export interface TaskReachability {
  taskId: string;
  method: string;
  status: 'local' | 'configured' | 'ready' | 'degraded' | 'provisioning' | 'failed';
  publicUrl: string | null;
  publicUrlConfigured: boolean;
  failureReason: string;
  createdAt: string;
  updatedAt: string;
}

export interface OastDnsResponderSummary {
  running: boolean;
  host: string;
  port: number | null;
  zone: string;
  resolveIp: string;
  warning?: string;
}

export interface OastSummary {
  enabled: boolean;
  publicBaseUrl: string;
  publicUrlConfigured: boolean;
  tokens: number;
  activeTokens: number;
  interactions: number;
  receipts: number;
  recentTokens: OastToken[];
  dnsTokens?: number;
  dnsQueries?: number;
  dnsReceipts?: number;
  dnsResponder?: OastDnsResponderSummary;
  reachability?: TaskReachability | null;
  warning?: string;
}

export interface CoverageEntry {
  id: string;
  taskId: string;
  runId: string | null;
  endpoint: string;
  method: string;
  vulnClass: string;
  identity: string;
  identityFp?: string;
  asset?: string;
  parameter?: string;
  location?: string;
  authState?: string;
  role?: string;
  methodology?: string;
  verificationState?: string;
  status: CoverageStatus;
  result: string;
  notes: string;
  waiverReason?: string;
  source?: string;
  evidenceTrafficIds: string[];
  evidenceArtifactIds?: string[];
  createdAt: string;
  updatedAt: string;
}

export interface CoverageParameter {
  id: string;
  taskId: string;
  endpoint: string;
  method: string;
  parameter: string;
  location: string;
  source: string;
  required: boolean;
  notes: string;
  metadata: Record<string, unknown>;
  inferredClasses?: string[];
  createdAt: string;
  updatedAt: string;
}

export interface CoverageParameterGap {
  endpoint: string;
  method: string;
  parameter: string;
  location: string;
  missingClasses: string[];
  missingAuthStates: string[];
  requiredAuthStates: string[];
  observedAuthStates: string[];
  testedClasses: string[];
  priority: number;
  reason: string;
}

export interface CoverageSummary {
  total: number;
  byStatus: Record<string, number>;
  byClass: Record<string, number>;
  byIdentity?: Record<string, number>;
  byMethodology?: Record<string, number>;
  byLocation?: Record<string, number>;
  byAuthState?: Record<string, number>;
  bySource?: Record<string, number>;
  parameters?: { total: number; tested: number; untested: string[]; byLocation: Record<string, number> };
  closedCells?: number;
  waivedCells?: number;
  openCells?: number;
  byEndpoint: Array<{ endpoint: string; method: string; classes: string[]; statuses: string[]; parameterCount?: number; testedParameters?: string[]; openCells?: number }>;
  gaps: Array<{ endpoint: string; method: string; missingClasses: string[]; missingParameters?: string[]; reason?: string }>;
  parameterGaps?: CoverageParameterGap[];
}

export interface ToolExecution {
  id: string;
  taskId: string;
  toolName: string;
  action: string;
  command: string[];
  status: 'running' | 'completed' | 'failed' | 'timeout' | 'canceled' | 'blocked';
  exitCode: number | null;
  startedAt: string;
  endedAt: string | null;
  durationMs: number;
  error: string;
  output: Record<string, unknown> | null;
  artifactId: string | null;
  createdByRole: string;
  agentName: string;
  runId: string | null;
}

export interface EvidenceManifest {
  id: string;
  taskId: string;
  projectId: string;
  seq: number;
  digest: string;
  previousDigest: string | null;
  algorithm: string;
  signature: string;
  createdBy: string;
  createdAt: string;
  payload?: Record<string, unknown>;
}

export interface ResourceStats {
  taskId?: string;
  requests: number;
  toolCalls: number;
  externalToolRuns: number;
  activeRequests: number;
  byHost: Record<string, { requests: number; active: number }>;
  limits: ResourceLimits;
  process?: { rssBytes: number; heapUsedBytes: number; uptimeSeconds: number };
}

export interface DashboardSummary {
  projects: number;
  tasks: Record<string, number>;
  tasksTotal: number;
  findings: {
    total: number;
    byVerification: Record<string, number>;
    bySeverity: Record<string, number>;
    byStatus: Record<string, number>;
  };
  pendingApprovals: number;
  recentTasks: Task[];
  recentFindings: Finding[];
  providers: { total: number; configured: number };
  reports: number;
  assetsTotal?: number;
  knowledgeTotal?: number;
  webhooks?: number;
  verifiedCount?: number;
}

export interface CreateTaskInput {
  projectId: string;
  title: string;
  goal?: string;
  targets?: string[];
  scope?: ScopeInput[];
  instructions?: string;
  profile?: TaskProfile;
  authorized: boolean;
  authorizationNote: string;
  allowStateChanges?: boolean;
  providerId?: string;
  model?: string;
  verifierProviderId?: string;
  verifierModel?: string;
  thinking?: ThinkingLevel;
  maxTurns?: number;
  timeoutSeconds?: number;
  start?: boolean;
  restartOf?: string;
  autonomy?: AutonomyMode;
  policyId?: string | null;
  conversationId?: string | null;
}


// ============================================================================
// DRIFT v4 — security intelligence, lifecycle, chains, impact, chat & policy
// ============================================================================

export interface QualityGateCheck { id: string; label: string; passed: boolean; detail: string; blocking: boolean }
export interface QualityGateResult {
  decision: 'promote' | 'reject' | 'hold';
  eligible: boolean;
  score: number;
  checks: QualityGateCheck[];
  reasons: string[];
  cwe: string;
  suggestedCvss: number | null;
  suggestedVector: string;
  evaluatedAt: string;
  evaluator: string;
  policyVersion?: string;
}

export interface PromptVersion {
  id: string;
  taskId: string | null;
  runId: string | null;
  agentRole: string;
  version: string;
  hash: string;
  systemPrompt: string;
  userPrompt: string;
  context: Record<string, unknown>;
  createdAt: string;
}

export interface ExplorationNode {
  id: string;
  taskId: string;
  kind: string;
  title: string;
  description: string;
  status: 'open' | 'claimed' | 'in_progress' | 'done' | 'blocked' | 'dead' | 'superseded' | 'closed' | 'failed';
  priority: number;
  parentId: string | null;
  target: string;
  vulnClass: string;
  specialist: string;
  skillNames: string[];
  expectedEvidence: string;
  metadata: Record<string, unknown>;
  createdBy: string;
  assignedTo: string;
  createdAt: string;
  updatedAt: string;
  /** v5 autonomous research graph extensions */
  direction?: string;
  claimedBy?: string;
  claimToken?: string | null;
  claimedAt?: string | null;
  lastHeartbeatAt?: string | null;
  leaseExpiresAt?: string | null;
  attempts?: number;
  maxAttempts?: number;
  result?: string;
  closeReason?: string;
  reopenReason?: string;
  parentIds?: string[];
}

export interface PlannerCycle {
  id: string;
  taskId: string;
  trigger: string;
  round: number;
  mode: 'deterministic' | 'hybrid' | 'llm';
  model: string;
  promptVersionId: string | null;
  summary: string;
  decisions: Array<Record<string, unknown>>;
  selected: Array<Record<string, unknown>>;
  scores: Array<Record<string, unknown>>;
  tokensIn: number;
  tokensOut: number;
  cost: number;
  durationMs: number;
  createdAt: string;
}

export interface PlaybookLoad {
  id: string;
  taskId: string;
  sessionId: string | null;
  role: string;
  skillName: string;
  skillHash: string;
  bytes: number;
  props?: Record<string, unknown>;
  createdAt: string;
}

export interface ExplorationEdge {
  id: string;
  taskId: string;
  fromNodeId: string;
  toNodeId: string;
  relation: string;
  createdAt: string;
}

export interface CollabMessage {
  id: string;
  taskId: string;
  fromAgent: string;
  toAgent: string;
  kind: string;
  content: string;
  refs: Record<string, unknown>;
  createdAt: string;
}

export interface PromotionRetest {
  id: string;
  findingId: string;
  taskId: string;
  attempt: number;
  status: 'running' | 'completed' | 'failed' | 'canceled' | 'timeout';
  verdict: RetestVerdict | null;
  summary: string;
  reasoning: string;
  evidence: Record<string, unknown>;
  comparison: Record<string, unknown> | null;
  sessionId: string | null;
  /** Execution run that produced this promotion retest attempt; null only for legacy records. */
  runId: string | null;
  error: string;
  createdAt: string;
  completedAt: string | null;
}

export interface Chain {
  id: string;
  taskId: string;
  projectId: string;
  title: string;
  description: string;
  hypothesis: string;
  status: 'proposed' | 'testing' | 'verified' | 'rejected' | 'inconclusive';
  severity: Severity;
  confidence: Confidence;
  combinedImpact: string;
  prerequisites: string[];
  sequence: Array<Record<string, unknown>>;
  testSteps?: Array<{ method?: string; url: string; note?: string }>;
  componentFindingIds: string[];
  evidence: Record<string, unknown>;
  verificationSessionId: string | null;
  reasoning: string;
  limitations: string;
  createdAt: string;
  updatedAt: string;
  verifiedAt: string | null;
  rankScore?: number;
  rationale?: string[];
  relations?: Array<Record<string, unknown>>;
}

export interface ChainComponent {
  chainId: string;
  findingId: string;
  roleInChain: string;
  sequenceOrder: number;
}

export interface ImpactAssessment {
  id: string;
  taskId: string;
  projectId: string;
  findingId: string;
  chainId: string | null;
  escalationType: string;
  hypothesis: string;
  suggestedSteps: string[];
  status: 'proposed' | 'testing' | 'demonstrated' | 'not_demonstrated' | 'inconclusive' | 'blocked';
  testedPath: Record<string, unknown> | null;
  demonstratedImpact: string;
  additionalSeverity: Severity | null;
  reasoning: string;
  limitations: string;
  evidence: Record<string, unknown>;
  verificationSessionId: string | null;
  createdAt: string;
  updatedAt: string;
  rankScore?: number;
  rationale?: string[];
}

export interface PolicyRules {
  includedAssets: string[];
  excludedAssets: string[];
  wildcards: string[];
  ports: string[];
  paths: string[];
  allowedCategories: string[];
  excludedCategories: string[];
  restrictions: string[];
  rateLimits: string;
  authRequirements: string;
  reportingRequirements: string;
  safeHarbor: boolean;
  notes: string;
}

export interface PolicyRecord {
  id: string;
  projectId: string | null;
  target: string;
  sourceType: 'manual' | 'security_txt' | 'program_page' | 'url' | 'unknown';
  sourceUrl: string;
  sourceTitle: string;
  retrievedAt: string;
  version: string;
  rawText: string;
  rules: PolicyRules;
  status: 'verified' | 'unverified' | 'partial';
  hash: string;
  citations: Array<{ url: string; title?: string; retrievedAt: string; excerpt?: string }>;
  createdAt: string;
}

export interface Conversation {
  id: string;
  projectId: string | null;
  title: string;
  taskId: string | null;
  policyId: string | null;
  status: string;
  context: Record<string, unknown>;
  createdAt: string;
  updatedAt: string;
  lastMessageAt: string | null;
  messageCount?: number;
}

export interface ConversationMessage {
  id: string;
  conversationId: string;
  role: 'user' | 'assistant' | 'system' | 'tool';
  content: string;
  data: Record<string, unknown> | null;
  taskId: string | null;
  createdAt: string;
}

export interface CandidateQueueSummary {
  total: number;
  byLifecycle: Record<string, number>;
  byStage: Record<string, number>;
  floors: { verification: number; promotionRetest: number; qualityGate: number; rejected: number };
  items: Finding[];
}
