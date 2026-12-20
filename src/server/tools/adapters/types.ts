export interface AdapterBuildContext {
  proxyUrl?: string;
  workDir: string;
  dataDir: string;
  limits: { maxRequestsPerTask: number; requestsPerSecond: number; maxConcurrentPerHost: number; externalToolTimeoutSeconds: number };
  input: Record<string, unknown>;
}

export interface AdapterScopeTarget {
  kind: 'url' | 'host' | 'hostPort' | 'dns';
  value: string;
  port?: number;
}

export interface AdapterBuildResult {
  argv: string[];
  scopeTargets: AdapterScopeTarget[];
  files?: Record<string, string>;
  stdin?: string;
  proxies: boolean;
  summary: string;
}

export interface AdapterRawObservation {
  title: string;
  vulnClass: string;
  severity?: 'critical' | 'high' | 'medium' | 'low' | 'info';
  confidence?: 'high' | 'medium' | 'low';
  endpoint: string;
  method?: string;
  parameter?: string;
  summary: string;
  details?: Record<string, unknown>;
  status?: 'candidate' | 'negative' | 'inconclusive';
}

export interface AdapterParsed {
  format: 'jsonl' | 'json' | 'text' | 'sarif';
  observations: AdapterRawObservation[];
  assets: Array<{ type: string; value: string; name?: string; metadata?: Record<string, unknown> }>;
  results: Array<Record<string, unknown>>;
  stats: Record<string, unknown>;
  warnings: string[];
}

export interface AdapterDefinition {
  name: string;
  title: string;
  description: string;
  license: string;
  binary: string;
  /** Extra binary names to look for (e.g. zap-baseline.py). */
  binaryAliases?: string[];
  versionArgs: string[];
  capabilities: string[];
  proxies: boolean;
  passiveOptIn?: boolean;
  allowedInputKeys: string[];
  build(ctx: AdapterBuildContext): AdapterBuildResult;
  parse(stdout: string, stderr: string, input: Record<string, unknown>): AdapterParsed;
}
