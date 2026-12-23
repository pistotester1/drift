import fs from 'node:fs';
import path from 'node:path';
import { DEFAULT_HOST, DEFAULT_PORT, piCliPath, extensionPath, runtimePaths, ensureRuntimeDirs, type RuntimePaths, type ServerConfig } from './config.js';
import { Database } from './db.js';
import { EventBus } from './events.js';
import { loadOrCreateFileSecret, SecretBox } from './crypto.js';
import { AuditRepo, SettingsRepo } from './repositories/settings.js';
import { ProjectRepo } from './repositories/projects.js';
import { TaskRepo } from './repositories/tasks.js';
import { TrafficRepo } from './repositories/traffic.js';
import { FindingRepo } from './repositories/findings.js';
import { ApprovalService } from './repositories/approvals.js';
import { ReportRepo } from './repositories/reports.js';
import { KnowledgeRepo } from './repositories/knowledge.js';
import { AssetRepo } from './repositories/assets.js';
import { PlanRepo } from './repositories/plans.js';
import { WebhookRepo } from './repositories/webhooks.js';
import { NotificationService } from './services/notifications.js';
import { ProviderService } from './providers/service.js';
import { BrowserManager } from './tools/browser.js';
import { ToolGateway } from './tools/gateway.js';
import { ReportService } from './reports/service.js';
import { Orchestrator } from './agent/orchestrator.js';
import { ResourceGovernor } from './services/governor.js';
import { EvidenceService } from './services/evidence.js';
import { RunRepo } from './repositories/runs.js';
import { CoverageRepo } from './repositories/coverage.js';
import { IdentityRepo } from './repositories/identities.js';
import { ToolExecutionRepo } from './repositories/tool-executions.js';
import { AdapterService } from './tools/adapters/service.js';
import { PromptRepo } from './repositories/prompts.js';
import { ExplorationRepo } from './repositories/exploration.js';
import { CollabRepo } from './repositories/collab.js';
import { PromotionRetestRepo, LifecycleEventRepo } from './repositories/promotion.js';
import { ChainRepo } from './repositories/chains.js';
import { ImpactRepo } from './repositories/impact.js';
import { ConversationRepo } from './repositories/conversations.js';
import { PolicyRepo } from './repositories/policies.js';
import { LifecycleService } from './services/lifecycle.js';
import { PlannerService } from './services/planner.js';
import { ChainEngine } from './services/chains.js';
import { ImpactEngine } from './services/impact.js';
import { PolicyDiscoveryService } from './services/policy.js';
import { ChatService } from './services/chat.js';
import { PlannerCycleRepo } from './repositories/planner.js';
import { PlaybookLoadRepo } from './repositories/playbooks.js';
import { FalsePositiveIntelligenceService } from './services/false-positive.js';
import { FpPatternRepo } from './repositories/fp-patterns.js';
import { DiscoveredPatternMiner } from './services/fp-pattern-mining.js';
import { OastService } from './services/oast.js';
import { ReachabilityRepo } from './repositories/reachability.js';
import { TunnelProvisioner } from './services/tunnel.js';
import { AnalysisCacheRepo } from './repositories/analysis-cache.js';
import { PromptEvaluationService } from './services/prompt-eval.js';
import { configureArtifactAllowedRoots } from './services/evidence-analysis.js';

export interface Platform {
  config: ServerConfig;
  paths: RuntimePaths;
  db: Database;
  bus: EventBus;
  settings: SettingsRepo;
  audit: AuditRepo;
  projects: ProjectRepo;
  tasks: TaskRepo;
  traffic: TrafficRepo;
  findings: FindingRepo;
  approvals: ApprovalService;
  reportsRepo: ReportRepo;
  knowledge: KnowledgeRepo;
  assets: AssetRepo;
  plans: PlanRepo;
  webhooks: WebhookRepo;
  notifications: NotificationService;
  providers: ProviderService;
  browser: BrowserManager;
  gateway: ToolGateway;
  reports: ReportService;
  orchestrator: Orchestrator;
  governor: ResourceGovernor;
  runs: RunRepo;
  coverage: CoverageRepo;
  identities: IdentityRepo;
  oast: OastService;
  reachability: ReachabilityRepo;
  tunnel: TunnelProvisioner;
  toolExecutions: ToolExecutionRepo;
  evidence: EvidenceService;
  adapters: AdapterService;
  prompts: PromptRepo;
  plannerCycles: PlannerCycleRepo;
  playbookLoads: PlaybookLoadRepo;
  falsePositive: FalsePositiveIntelligenceService;
  fpPatterns: FpPatternRepo;
  fpMining: DiscoveredPatternMiner;
  promptEval: PromptEvaluationService;
  exploration: ExplorationRepo;
  collab: CollabRepo;
  promotionRetests: PromotionRetestRepo;
  lifecycleEvents: LifecycleEventRepo;
  chains: ChainRepo;
  impact: ImpactRepo;
  conversations: ConversationRepo;
  policies: PolicyRepo;
  lifecycle: LifecycleService;
  planner: PlannerService;
  chainEngine: ChainEngine;
  impactEngine: ImpactEngine;
  analysisCache: AnalysisCacheRepo;
  policyDiscovery: PolicyDiscoveryService;
  chat: ChatService;
  apiToken: string;
  secretBox: SecretBox;
  close(): Promise<void>;
}

export interface CreatePlatformOptions {
  dataDir: string;
  host?: string;
  port?: number;
}

/**
 * Compose the platform object graph. No network listener is opened here;
 * the HTTP server updates config.baseUrl/port after binding.
 */
export function createPlatform(opts: CreatePlatformOptions): Platform {
  const host = opts.host ?? DEFAULT_HOST;
  const port = opts.port ?? DEFAULT_PORT;
  const paths = runtimePaths(path.resolve(opts.dataDir));
  ensureRuntimeDirs(paths);
  configureArtifactAllowedRoots([paths.evidenceDir]);
  const config: ServerConfig = {
    host,
    port,
    dataDir: paths.dataDir,
    piCliPath: piCliPath(),
    extensionPath: extensionPath(),
    baseUrl: `http://${host === '0.0.0.0' || host === '::' ? '127.0.0.1' : host}:${port}`,
    isLoopbackHost: host === '127.0.0.1' || host === 'localhost' || host === '::1',
  };
  const db = new Database(paths.dbFile);
  db.migrate();
  const masterKeyHex = loadOrCreateFileSecret(paths.masterKeyFile, 32);
  const secretBox = new SecretBox(masterKeyHex);
  const apiToken = loadOrCreateFileSecret(paths.apiTokenFile, 32);
  const bus = new EventBus();
  const settings = new SettingsRepo(db);
  const audit = new AuditRepo(db);
  const projects = new ProjectRepo(db);
  const tasks = new TaskRepo(db);
  const traffic = new TrafficRepo(db);
  const findings = new FindingRepo(db);
  const approvals = new ApprovalService(db, tasks, bus, settings);
  const reportsRepo = new ReportRepo(db);
  const knowledge = new KnowledgeRepo(db);
  const assets = new AssetRepo(db);
  const plans = new PlanRepo(db);
  const webhooks = new WebhookRepo(db);
  const notifications = new NotificationService({ webhooks, box: secretBox, bus, tasks, findings, approvals });
  const governor = new ResourceGovernor(settings);
  const runs = new RunRepo(db);
  const coverage = new CoverageRepo(db);
  const identities = new IdentityRepo(db, secretBox);
  const reachability = new ReachabilityRepo(db);
  const tunnel = new TunnelProvisioner({ reachability, settings, tasks, bus, port: () => config.port });
  const oast = new OastService(db, masterKeyHex, settings, tasks, bus, () => config.baseUrl, reachability);
  const analysisCache = new AnalysisCacheRepo(db);
  const toolExecutions = new ToolExecutionRepo(db);
  const evidence = new EvidenceService(db, masterKeyHex, tasks, traffic, findings, audit, bus, paths.evidenceDir);
  const prompts = new PromptRepo(db);
  const plannerCycles = new PlannerCycleRepo(db);
  const playbookLoads = new PlaybookLoadRepo(db);
  const exploration = new ExplorationRepo(db);
  const collab = new CollabRepo(db);
  const promotionRetests = new PromotionRetestRepo(db);
  const lifecycleEvents = new LifecycleEventRepo(db);
  const chains = new ChainRepo(db);
  const impact = new ImpactRepo(db);
  const conversations = new ConversationRepo(db);
  const policies = new PolicyRepo(db);
  const lifecycle = new LifecycleService({ findings, promotionRetests, lifecycleEvents, policies, tasks, traffic, audit, bus, oast });
  const planner = new PlannerService({ exploration, coverage, assets, findings, knowledge, collab, plannerCycles });
  const fpPatterns = new FpPatternRepo(db);
  const falsePositive = new FalsePositiveIntelligenceService({ findings, lifecycleEvents, patterns: fpPatterns });
  const fpMining = new DiscoveredPatternMiner({ falsePositive, patterns: fpPatterns, findings });
  const promptEval = new PromptEvaluationService({ prompts, findings, runs, tasks });
  const chainEngine = new ChainEngine({ chains, findings, assets, coverage, knowledge, cache: analysisCache });
  const impactEngine = new ImpactEngine({ impact, findings, traffic, tasks, coverage, assets, knowledge, chains, oast, cache: analysisCache });
  const policyDiscovery = new PolicyDiscoveryService(policies);
  const providers = new ProviderService(db, masterKeyHex, bus, settings, tasks, audit);
  providers.seedDefaults();
  const browser = new BrowserManager(paths.browserProfilesDir, tasks, paths.evidenceDir, () => settings.get().browserEnabled, traffic, governor);
  const gateway = new ToolGateway({ tasks, findings, traffic, approvals, settings, browser, bus, assets, knowledge, plans, governor, coverage, identities, oast, analysisCache, exploration, collab, chains, impact, promotionRetests, lifecycleEvents, policies, lifecycle, planner, chainEngine, impactEngine, promptRepo: prompts, playbookLoads, falsePositive });
  const adapters = new AdapterService({ paths, tasks, traffic, assets, toolExecutions, coverage, governor, bus, scopeFor: (task) => gateway.scopeForTask(task) });
  gateway.setAdapter((task, context, args, signal) => adapters.run(task, context, args, signal));
  const reports = new ReportService({ paths, reports: reportsRepo, projects, tasks, findings, bus, audit, coverage, reachability });
  const orchestrator = new Orchestrator({
    paths,
    baseUrl: () => config.baseUrl,
    piCliPath: config.piCliPath,
    extensionPath: config.extensionPath,
    tasks,
    projects,
    findings,
    traffic,
    providers,
    settings,
    approvals,
    reports,
    browser,
    bus,
    audit,
    knowledge,
    plans,
    coverage,
    governor,
    runs,
    prompts,
    plannerCycles,
    playbookLoads,
    falsePositive,
    exploration,
    collab,
    chains,
    impact,
    promotionRetests,
    lifecycleEvents,
    policies,
    lifecycle,
    planner,
    chainEngine,
    impactEngine,
    clearHttpState: (taskId) => gateway.clearTaskCookies(taskId),
    tunnel,
  });
  gateway.setDelegate((task, session, args, signal) => orchestrator.delegate(task, session, args, signal));
  const chat = new ChatService({ conversations, policyRepo: policies, policyDiscovery, projects, tasks, orchestrator, findings, chains, chainEngine, exploration, planner, audit, bus, settings, coverage });
  notifications.attach();

  const platform: Platform = {
    config,
    paths,
    db,
    bus,
    settings,
    audit,
    projects,
    tasks,
    traffic,
    findings,
    approvals,
    reportsRepo,
    knowledge,
    assets,
    plans,
    webhooks,
    notifications,
    providers,
    browser,
    gateway,
    reports,
    orchestrator,
    governor,
    runs,
    coverage,
    identities,
    oast,
    reachability,
    tunnel,
    toolExecutions,
    evidence,
    adapters,
    prompts,
    plannerCycles,
    playbookLoads,
    falsePositive,
    fpPatterns,
    fpMining,
    promptEval,
    exploration,
    collab,
    promotionRetests,
    lifecycleEvents,
    chains,
    impact,
    conversations,
    policies,
    lifecycle,
    planner,
    chainEngine,
    impactEngine,
    analysisCache,
    policyDiscovery,
    chat,
    apiToken,
    secretBox,
    async close() {
      notifications.stop();
      await orchestrator.interruptAll('Server shutting down');
      await tunnel.closeAll().catch(() => undefined);
      await oast.close().catch(() => undefined);
      await browser.closeAll();
      db.close();
      try {
        fs.rmSync(paths.pidFile, { force: true });
      } catch {
        /* ignore */
      }
    },
  };
  return platform;
}
