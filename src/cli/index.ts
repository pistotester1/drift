import { Command, CommanderError, Option } from 'commander';
import { VERSION } from '../shared/types.js';
import { ApiError, getClient, type CliOptions } from './client.js';
import { pc } from './render.js';
import { runDoctor, runLogs, runRestart, runServe, runStart, runStatus, runStop } from './commands/server.js';
import { providersAdd, providersDefault, providersDelete, providersHealth, providersList, providersModels, providersProbe, providersResetCircuit, providersSetKey, providersShow, providersTest, providersUpdate } from './commands/providers.js';
import { projectsCreate, projectsDelete, projectsList, projectsShow, projectsUpdate, scopesAdd, scopesList, scopesRemove } from './commands/projects.js';
import { tasksAction, tasksCreate, tasksDelete, tasksList, tasksLogs, tasksRestart, tasksShow, tasksSteer, tasksWatch } from './commands/tasks.js';
import { findingsDelete, findingsEvidence, findingsIntegrity, findingsList, findingsRetest, findingsShow, findingsUpdate } from './commands/findings.js';
import { approvalsDecide, approvalsList, auditList, reportsCreate, reportsDelete, reportsDownload, reportsList, reportsShow, retestsAction, retestsList, retestsShow } from './commands/misc.js';
import { runRepl } from './repl.js';
import { settingsSet, settingsShow } from './commands/settings.js';
import { assetsDelete, assetsEdges, assetsList, assetsSummary, catalogView, integrationsAdd, integrationsDelete, integrationsList, integrationsTest, integrationsToggle, integrationsUpdate, knowledgeAdd, knowledgeDelete, knowledgeList, knowledgeUpdate, planAdd, planDelete, planShow, planUpdate, systemHealth } from './commands/ops.js';
import { adaptersList, adaptersRun, evidenceCreate, evidenceList, evidenceShow, evidenceVerify, tasksArtifacts, tasksCoverage, tasksRuns, tasksTestRun, tasksToolRun, tasksTools, tasksTraffic } from './commands/v3.js';
import { identitiesAdd, identitiesList, identitiesRefresh, identitiesRemove } from './commands/identities.js';
import { oastAllocate, oastAllocateDns, oastInteractions, oastInteractionsDns, oastList, oastPoll, oastPollDns, oastReceipt, oastReceiptDns, oastRevoke, oastRevokeDns } from './commands/oast.js';
import { benchmarkView, candidatesList, candidatesShow, chainsGraph, chainsList, chainsPropose, chainsShow, conversationsCreate, conversationsDelete, conversationsList, conversationsSend, conversationsShow, explorationView, impactsList, impactsPropose, impactsShow, playbooksList, policiesAdd, policiesDelete, policiesDiscover, policiesList, policiesShow, policiesUpdate, promptsAb, promptsEval, promptsHistory, promptsList, promptsOutcomes, promptsShow } from './commands/v4.js';
import { fpConfirm, fpConflicts, fpDiscovered, fpDismiss, fpImpact, fpMine } from './commands/fp.js';
import { rolesAudit, rolesTelemetry } from './commands/roles.js';

function collect(value: string, previous: string[]): string[] {
  return [...(previous ?? []), value];
}

function intOpt(value: string | undefined): number | undefined {
  if (value === undefined) return undefined;
  const n = Number(value);
  if (!Number.isFinite(n)) throw new Error(`Expected a number, got "${value}"`);
  return n;
}

function globals(cmd: Command): CliOptions {
  const o = cmd.optsWithGlobals();
  return { url: o.url, dataDir: o.dataDir, json: Boolean(o.json), port: o.port !== undefined ? Number(o.port) : undefined, host: o.host };
}

function action<A extends unknown[]>(fn: (...args: A) => Promise<void>): (...args: A) => Promise<void> {
  return async (...args: A) => {
    try {
      await fn(...args);
    } catch (err) {
      handleError(err);
    }
  };
}

function handleError(err: unknown): void {
  if (err instanceof ApiError) {
    process.stderr.write(`${pc.red('Error')}${err.status ? pc.dim(` (HTTP ${err.status})`) : ''}: ${err.message}\n`);
  } else {
    process.stderr.write(`${pc.red('Error')}: ${(err as Error)?.message || String(err)}\n`);
  }
  process.exitCode = 1;
}

export function buildProgram(): Command {
  const program = new Command();
  program
    .name('drift')
    .description('DRIFT — AI-powered penetration testing & bug hunting platform with independent verification\nTerminal control center for tasks, findings, retests, reports, providers and settings. Shares one server/database with the web dashboard.')
    .version(VERSION, '-v, --version', 'print version')
    .option('--url <url>', 'DRIFT server URL (default: http://127.0.0.1:4310 or DRIFT_URL)')
    .option('--data-dir <dir>', 'Data directory (default: platform data dir or DRIFT_HOME)')
    .option('--port <port>', 'Server TCP port (default 4310, or DRIFT_PORT)')
    .option('--host <host>', 'Server bind address (default 127.0.0.1)')
    .option('--json', 'Output machine-readable JSON (where supported)')
    .addHelpText('after', `\nExamples:\n  drift start\n  drift doctor\n  drift providers list\n  drift providers set-key prv_xxx\n  drift projects create "Client Lab" --client "Acme"\n  drift tasks create --project prj_xxx --title "Web lab" --target http://127.0.0.1:3000 --authorized --authorization-note "Owned lab" --start\n  drift tasks watch tsk_xxx\n  drift findings list --verification confirmed\n  drift fp mine\n  drift findings retest fnd_xxx\n  drift approvals list\n  drift reports create --task tsk_xxx --format all\n  drift repl\n\nMost commands auto-start the background server if it is not running. Global options\n(--url, --data-dir, --json) may be placed before or after the subcommand.\n`);

  // ---------------- Server lifecycle ----------------
  program
    .command('serve')
    .description('Run the DRIFT server + dashboard in the foreground (use --host 0.0.0.0 / --port before or after the command)')
    .option('--quiet', 'Suppress the startup banner')
    .action(
      action(async (opts, cmd) => {
        const g = globals(cmd);
        await runServe({ ...g, host: g.host, port: g.port, quiet: Boolean(opts.quiet) });
      }),
    );

  program
    .command('start')
    .description('Start the DRIFT server in the background (detached, cross-platform)')
    .action(
      action(async (_opts, cmd) => {
        await runStart(globals(cmd));
      }),
    );

  program
    .command('stop')
    .description('Gracefully stop the running DRIFT server (active tasks are paused and checkpointed)')
    .action(action(async (_opts, cmd) => runStop(globals(cmd))));

  program
    .command('restart')
    .description('Restart the background server')
    .action(
      action(async (_opts, cmd) => {
        await runRestart(globals(cmd));
      }),
    );

  program
    .command('status')
    .description('Show server status, providers, tasks and findings summary')
    .action(action(async (_opts, cmd) => runStatus(globals(cmd))));

  program
    .command('doctor')
    .description('Check Node.js, data directory, Pi harness, browser and server health (Linux & Windows)')
    .action(action(async (_opts, cmd) => runDoctor(globals(cmd))));

  program
    .command('logs')
    .description('Show the background server log')
    .option('-n, --lines <n>', 'Number of lines', '80')
    .option('-f, --follow', 'Follow log output')
    .action(
      action(async (opts, cmd) => {
        await runLogs({ ...globals(cmd), lines: intOpt(opts.lines) ?? 80, follow: Boolean(opts.follow) });
      }),
    );

  // ---------------- Providers ----------------
  const providers = program.command('providers').description('Manage AI providers (TokenRouter first-class; OpenAI-compatible, Anthropic, Gemini, OpenRouter)');
  providers
    .command('list')
    .description('List providers, key status, models and last connection test')
    .action(action(async (_o, cmd) => providersList(await getClient(globals(cmd)), globals(cmd))));
  providers
    .command('add')
    .description('Add a provider (TokenRouter default kind). Use --key-stdin or paste the key hidden when prompted.')
    .option('--name <name>', 'Display name')
    .addOption(new Option('--kind <kind>', 'Provider kind').choices(['tokenrouter', 'openai-compatible', 'openai', 'anthropic', 'google', 'openrouter']))
    .option('--base-url <url>', 'API base URL (e.g. https://api.tokenrouter.com/v1)')
    .addOption(new Option('--api-type <type>', 'Wire API').choices(['openai-completions', 'openai-responses', 'anthropic-messages', 'google-generative-ai']))
    .option('--key <key>', 'API key (prefer --key-stdin or hidden prompt to avoid shell history)')
    .option('--key-stdin', 'Read API key from stdin')
    .option('--default-model <model>', 'Default model id')
    .option('--model <id>', 'Add a model id (repeatable)', collect, [])
    .option('--default', 'Make this the default provider')
    .action(
      action(async (opts, cmd) => {
        const g = globals(cmd);
        await providersAdd(await getClient(g), { ...g, name: opts.name, kind: opts.kind, baseUrl: opts.baseUrl, apiType: opts.apiType, key: opts.key, keyStdin: opts.keyStdin, defaultModel: opts.defaultModel, model: opts.model, default: opts.default });
      }),
    );
  providers
    .command('show <id>')
    .description('Show provider configuration, models and last test')
    .action(action(async (id, _o, cmd) => providersShow(await getClient(globals(cmd)), id, globals(cmd))));
  providers
    .command('update <id>')
    .description('Update provider name, endpoint, API type, key, default model or default flag')
    .option('--name <name>')
    .addOption(new Option('--kind <kind>').choices(['tokenrouter', 'openai-compatible', 'openai', 'anthropic', 'google', 'openrouter']))
    .option('--base-url <url>')
    .addOption(new Option('--api-type <type>').choices(['openai-completions', 'openai-responses', 'anthropic-messages', 'google-generative-ai']))
    .option('--key <key>', 'New API key')
    .option('--key-stdin', 'Read new API key from stdin')
    .option('--default-model <model>')
    .option('--default', 'Set as default provider')
    .action(
      action(async (id, opts, cmd) => {
        const g = globals(cmd);
        await providersUpdate(await getClient(g), id, { ...g, name: opts.name, kind: opts.kind, baseUrl: opts.baseUrl, apiType: opts.apiType, key: opts.key, keyStdin: opts.keyStdin, defaultModel: opts.defaultModel, default: opts.default });
      }),
    );
  providers
    .command('set-key <id>')
    .description('Store or replace a provider API key (encrypted at rest with AES-256-GCM)')
    .option('--key <key>', 'API key (prefer --key-stdin or hidden prompt)')
    .option('--key-stdin', 'Read API key from stdin')
    .action(
      action(async (id, opts, cmd) => {
        const g = globals(cmd);
        await providersSetKey(await getClient(g), id, { ...g, key: opts.key, keyStdin: opts.keyStdin });
      }),
    );
  providers
    .command('test <id>')
    .description('Test connectivity with the stored key and refresh the model catalogue')
    .action(action(async (id, _o, cmd) => providersTest(await getClient(globals(cmd)), id, globals(cmd))));
  providers
    .command('refresh <id>')
    .description('Refresh the model catalogue (tests the connection)')
    .action(action(async (id, _o, cmd) => providersTest(await getClient(globals(cmd)), id, globals(cmd))));
  providers
    .command('probe <id>')
    .description('Live model integration probe: chat streaming, tool calling, structured JSON, reasoning parameter and usage')
    .option('--model <id>', 'Model id to probe (defaults to provider default)')
    .option('--thinking <level>', 'Thinking/reasoning effort level to probe')
    .action(action(async (id, opts, cmd) => { const g = globals(cmd); await providersProbe(await getClient(g), id, { ...g, model: opts.model, thinking: opts.thinking }); }));
  providers
    .command('models <id>')
    .description('List cached models for a provider')
    .action(action(async (id, _o, cmd) => providersModels(await getClient(globals(cmd)), id, globals(cmd))));
  providers
    .command('default <id>')
    .description('Set the default provider')
    .action(action(async (id, _o, cmd) => providersDefault(await getClient(globals(cmd)), id, globals(cmd))));
  providers
    .command('health [id]')
    .description('Show runtime circuit-breaker health for all providers or one provider')
    .action(action(async (id, _o, cmd) => providersHealth(await getClient(globals(cmd)), { ...globals(cmd), id })));
  providers
    .command('reset-circuit <id>')
    .description('Reset an open provider circuit breaker')
    .action(action(async (id, _o, cmd) => providersResetCircuit(await getClient(globals(cmd)), id, globals(cmd))));
  providers
    .command('delete <id>')
    .description('Delete a provider (not allowed while used by active tasks)')
    .action(action(async (id, _o, cmd) => providersDelete(await getClient(globals(cmd)), id, globals(cmd))));

  // ---------------- Projects ----------------
  const projects = program.command('projects').description('Manage projects and authorized scope entries');
  projects
    .command('list')
    .description('List projects with task/finding counts')
    .action(action(async (_o, cmd) => projectsList(await getClient(globals(cmd)), globals(cmd))));
  projects
    .command('create <name>')
    .description('Create a project')
    .option('--client <client>', 'Client / program name')
    .option('--description <description>')
    .action(
      action(async (name, opts, cmd) => {
        const g = globals(cmd);
        await projectsCreate(await getClient(g), name, { ...g, client: opts.client, description: opts.description });
      }),
    );
  projects
    .command('show <id>')
    .description('Show project, scopes, recent tasks and findings')
    .action(action(async (id, _o, cmd) => projectsShow(await getClient(globals(cmd)), id, globals(cmd))));
  projects
    .command('update <id>')
    .description('Update project fields')
    .option('--name <name>')
    .option('--client <client>')
    .option('--description <description>')
    .action(
      action(async (id, opts, cmd) => {
        const g = globals(cmd);
        await projectsUpdate(await getClient(g), id, { ...g, name: opts.name, clientName: opts.client, description: opts.description });
      }),
    );
  projects
    .command('delete <id>')
    .description('Delete a project (must have no tasks)')
    .option('-y, --yes', 'Skip confirmation')
    .action(
      action(async (id, opts, cmd) => {
        const g = globals(cmd);
        await projectsDelete(await getClient(g), id, { ...g, yes: opts.yes });
      }),
    );
  const scope = projects.command('scope').description('Manage project scope entries');
  scope
    .command('list <project>')
    .description('List project scope entries')
    .action(action(async (project, _o, cmd) => scopesList(await getClient(globals(cmd)), project, globals(cmd))));
  scope
    .command('add <project>')
    .description('Add a scope entry')
    .addOption(new Option('--type <type>', 'Scope type').choices(['domain', 'url', 'ip', 'cidr']).default('domain'))
    .option('--value <value>', 'Domain, URL, IP or CIDR')
    .option('--subdomains', 'Allow subdomains (domain scope)')
    .option('--ports <ports>', 'Restrict to comma-separated ports (e.g. 80,443)')
    .option('--notes <notes>')
    .action(
      action(async (project, opts, cmd) => {
        const g = globals(cmd);
        await scopesAdd(await getClient(g), project, { ...g, type: opts.type, value: opts.value, subdomains: opts.subdomains, ports: opts.ports, notes: opts.notes });
      }),
    );
  scope
    .command('remove <project> <scopeId>')
    .description('Remove a project scope entry')
    .action(action(async (project, scopeId, _o, cmd) => scopesRemove(await getClient(globals(cmd)), project, scopeId, globals(cmd))));

  // ---------------- Tasks ----------------
  const tasks = program.command('tasks').description('Create, control and monitor assessment and retest tasks');
  tasks
    .command('list')
    .description('List tasks')
    .option('--project <id>', 'Filter by project')
    .option('--status <status>', 'Filter by status (comma-separated allowed)')
    .option('--kind <kind>', 'assessment or retest')
    .option('--search <text>', 'Search title/goal/target')
    .option('--limit <n>', 'Maximum rows')
    .action(
      action(async (opts, cmd) => {
        const g = globals(cmd);
        await tasksList(await getClient(g), { ...g, project: opts.project, status: opts.status, kind: opts.kind, search: opts.search, limit: intOpt(opts.limit) });
      }),
    );
  tasks
    .command('create')
    .description('Create a testing task. Requires explicit authorization attestation. Omit flags in an interactive terminal to be prompted.')
    .option('--project <id>', 'Project id')
    .option('--title <title>', 'Task title')
    .option('--target <target>', 'Scope target (repeatable): URL, domain, "domain example.com subdomains", IP, CIDR', collect, [])
    .option('--goal <goal>', 'Testing goal')
    .option('--instructions <text>', 'Operator instructions')
    .option('--instructions-file <path>', 'Read operator instructions from a file')
    .addOption(new Option('--profile <profile>', 'Testing profile').choices(['full', 'web', 'api', 'recon', 'custom']))
    .option('--authorized', 'Explicit attestation that you are authorized to test the targets')
    .option('--authorization-note <note>', 'Authorization reference (ownership, engagement, bug bounty scope)')
    .option('--allow-state-changes', 'Pre-approve state-changing HTTP requests and browser clicks/JS for this task (otherwise each needs operator approval)')
    .option('--provider <id>', 'Assessment provider id (default from settings/default provider)')
    .option('--model <model>', 'Assessment model')
    .option('--verifier-provider <id>', 'Verifier provider id')
    .option('--verifier-model <model>', 'Verifier model')
    .option('--thinking <level>', 'off|minimal|low|medium|high|xhigh|max')
    .option('--max-turns <n>', 'Maximum assistant turns')
    .option('--timeout <seconds>', 'Task timeout in seconds')
    .addOption(new Option('--autonomy <mode>', 'Autonomy mode').choices(['guided', 'autonomous']))
    .option('--policy <id>', 'Attach structured policy record (enforced server-side)')
    .option('--conversation <id>', 'Link task to chat conversation')
    .option('--start', 'Start immediately after creation')
    .action(
      action(async (opts, cmd) => {
        const g = globals(cmd);
        await tasksCreate(await getClient(g), {
          ...g,
          project: opts.project,
          title: opts.title,
          target: opts.target,
          goal: opts.goal,
          instructions: opts.instructions,
          instructionsFile: opts.instructionsFile,
          profile: opts.profile,
          authorized: Boolean(opts.authorized),
          authorizationNote: opts.authorizationNote,
          allowStateChanges: Boolean(opts.allowStateChanges),
          provider: opts.provider,
          model: opts.model,
          verifierProvider: opts.verifierProvider,
          verifierModel: opts.verifierModel,
          thinking: opts.thinking,
          maxTurns: intOpt(opts.maxTurns),
          timeout: intOpt(opts.timeout),
          autonomy: opts.autonomy,
          policyId: opts.policy,
          conversationId: opts.conversation,
          start: Boolean(opts.start),
        });
      }),
    );
  tasks
    .command('show <id>')
    .description('Show task details, scope, summary, checkpoints and pending approvals')
    .action(action(async (id, _o, cmd) => tasksShow(await getClient(globals(cmd)), id, globals(cmd))));
  for (const act of ['start', 'resume', 'stop', 'cancel'] as const) {
    tasks
      .command(`${act} <id>`)
      .description(`${act[0].toUpperCase() + act.slice(1)} a task`)
      .action(
        action(async (id, _o, cmd) => {
          const g = globals(cmd);
          await tasksAction(await getClient(g), id, act, g);
        }),
      );
  }
  tasks
    .command('pause <id>')
    .description('Pause a running task (aborts the current agent turn, checkpoints and closes the Pi process; resume continues the session)')
    .option('--reason <reason>', 'Pause reason')
    .action(
      action(async (id, opts, cmd) => {
        const g = globals(cmd);
        await tasksAction(await getClient(g), id, 'pause', { ...g, reason: opts.reason });
      }),
    );
  tasks
    .command('restart <id>')
    .description('Restart a finished task as a new linked task (retains history)')
    .option('--no-start', 'Create the restarted task without starting it')
    .action(
      action(async (id, opts, cmd) => {
        const g = globals(cmd);
        await tasksRestart(await getClient(g), id, { ...g, noStart: opts.start === false });
      }),
    );
  tasks
    .command('steer <id> <message...>')
    .description('Send an operator steering instruction to an active task (persisted + delivered to planner/agent)')
    .action(action(async (id, message, _o, cmd) => tasksSteer(await getClient(globals(cmd)), id, message.join(' '), globals(cmd))));
  tasks
    .command('delete <id>')
    .description('Delete a queued or finished task and its findings/evidence')
    .option('-y, --yes', 'Skip confirmation')
    .action(
      action(async (id, opts, cmd) => {
        const g = globals(cmd);
        await tasksDelete(await getClient(g), id, { ...g, yes: opts.yes });
      }),
    );
  tasks
    .command('logs <id>')
    .description('Show task execution logs/events (optionally follow live)')
    .option('-f, --follow', 'Follow live until the task reaches a terminal state')
    .option('--limit <n>', 'Number of existing events to show')
    .option('--level <level>', 'Filter by level: info|warn|error|success')
    .option('--types <types>', 'Comma-separated event types')
    .action(
      action(async (id, opts, cmd) => {
        const g = globals(cmd);
        await tasksLogs(await getClient(g), id, { ...g, follow: Boolean(opts.follow), limit: intOpt(opts.limit), level: opts.level, types: opts.types });
      }),
    );
  tasks
    .command('watch <id>')
    .description('Live monitor a task: agent messages, tool calls, verifier verdicts, approvals, status changes')
    .action(action(async (id, _o, cmd) => tasksWatch(await getClient(globals(cmd)), id, globals(cmd))));

  // ---------------- Findings ----------------
  tasks.command('runs <id>').description('Execution ledger: role runs, models, turns, tokens, cost basis and errors').option('--limit <n>').action(action(async (id, opts, cmd) => { const g = globals(cmd); await tasksRuns(await getClient(g), id, { ...g, limit: intOpt(opts.limit) }); }));
  tasks.command('tools <id>').description('External tool execution ledger for a task').option('--limit <n>').action(action(async (id, opts, cmd) => { const g = globals(cmd); await tasksTools(await getClient(g), id, { ...g, limit: intOpt(opts.limit) }); }));
  tasks.command('coverage <id>').description('Show coverage summary/entries/gaps, or record a cell with --record')
    .option('--record', 'Record/update a coverage cell')
    .option('--endpoint <path>', 'Endpoint path (with --record)')
    .option('--method <method>', 'HTTP method')
    .option('--vuln-class <class>', 'Vulnerability class (xss, sqli, authz, business_logic, ...)')
    .option('--status <status>', 'planned|testing|tested|negative|candidate|verified|falsified|blocked|skipped')
    .option('--identity <name>', 'Identity label')
    .option('--result <text>', 'Result summary')
    .option('--notes <text>', 'Notes')
    .option('--traffic <ids>', 'Comma-separated evidence traffic IDs')
    .option('--artifacts <ids>', 'Comma-separated evidence artifact IDs')
    .option('--asset <asset>', 'Asset identifier')
    .option('--parameter <parameter>', 'Parameter tested')
    .option('--location <location>', 'Parameter location (query|path|json|form|header|cookie|graphql|...)')
    .option('--identity-fp <fingerprint>', 'Opaque identity-context fingerprint')
    .option('--auth-state <state>', 'anonymous|authenticated|other_identity|...')
    .option('--role-name <role>', 'Authorization role tested')
    .option('--methodology <name>', 'Methodology/playbook used')
    .option('--verification-state <state>', 'unverified|candidate|verified|falsified')
    .option('--waiver-reason <text>', 'Justified waiver reason for closing a tested/negative cell without evidence')
    .option('--source <source>', 'Coverage record source')
    .action(action(async (id, opts, cmd) => { const g = globals(cmd); await tasksCoverage(await getClient(g), id, { ...g, record: opts.record, endpoint: opts.endpoint, method: opts.method, vulnClass: opts.vulnClass, status: opts.status, identity: opts.identity, result: opts.result, notes: opts.notes, traffic: opts.traffic, artifacts: opts.artifacts, asset: opts.asset, parameter: opts.parameter, location: opts.location, identityFp: opts.identityFp, authState: opts.authState, roleName: opts.roleName, methodology: opts.methodology, verificationState: opts.verificationState, waiverReason: opts.waiverReason, source: opts.source }); }));
  tasks.command('traffic <id>').description('Inspect captured HTTP traffic with provenance').option('--limit <n>').option('--search <text>').option('--method <method>').option('--status <code>').action(action(async (id, opts, cmd) => { const g = globals(cmd); await tasksTraffic(await getClient(g), id, { ...g, limit: intOpt(opts.limit), search: opts.search, method: opts.method, status: opts.status !== undefined ? intOpt(opts.status) : undefined }); }));
  tasks.command('artifacts <id>').description('Inspect task artifacts with provenance').action(action(async (id, _o, cmd) => tasksArtifacts(await getClient(globals(cmd)), id, globals(cmd))));
  tasks.command('tool <id> <tool>').description('Run an operator tool (drift_test, drift_http, drift_recon, drift_coverage, drift_tool, ...) against a task').option('--args <json>', 'JSON arguments').action(action(async (id, tool, opts, cmd) => { const g = globals(cmd); await tasksToolRun(await getClient(g), id, tool, { ...g, args: opts.args }); }));
  tasks.command('test <id>').description('Run a controlled drift_test action (xss_scan, sqli_scan, xxe_scan, smuggling_probe, deserialization_probe, dom_xss_scan, authz_matrix, diff, ssrf_probe, cors, race, workflow ...)').requiredOption('--action <action>').option('--args <json>', 'Extra JSON arguments').option('--target-url <url>', 'Target URL to test (in scope)').option('--parameter <name>').option('--method <method>').action(action(async (id, opts, cmd) => { const g = globals(cmd); await tasksTestRun(await getClient(g), id, { ...g, action: opts.action, args: opts.args, url: opts.targetUrl, parameter: opts.parameter, method: opts.method }); }));

  // ---------------- Identities ----------------
  const identities = program.command('identities').description('Manage first-class encrypted per-task test identities (secrets encrypted at rest, never returned)');
  identities
    .command('list <task>')
    .description('List stored identities for a task with safe metadata and secret key hints')
    .action(action(async (task, _o, cmd) => identitiesList(await getClient(globals(cmd)), task, globals(cmd))));
  identities
    .command('add <task>')
    .description('Store/update an encrypted identity with request headers and optional refresh configuration')
    .requiredOption('--name <name>', 'Identity name (letters/digits/_.:@-)')
    .option('--header <name:value>', 'Request header to encrypt (repeatable, e.g. "Authorization: Bearer ...")', collect, [])
    .option('--safe-header <name:value>', 'Non-secret header stored as plaintext metadata (repeatable)', collect, [])
    .option('--kind <kind>', 'Identity kind (cookie_session, bearer_or_auth_header, api_key, custom_headers)')
    .option('--auth-state <state>', 'anonymous | authenticated | other_identity')
    .option('--auth-role <role>', 'Authorization role label')
    .option('--tenant <tenant>', 'Tenant label')
    .option('--object-scope <scope>', 'Object scope label/description')
    .option('--notes <text>', 'Notes (non-secret)')
    .option('--refresh-url <url>', 'In-scope refresh endpoint URL')
    .option('--refresh-method <method>', 'Refresh HTTP method', 'GET')
    .option('--refresh-header <name:value>', 'Refresh request header (repeatable; encrypted config)', collect, [])
    .option('--refresh-body <body>', 'Refresh request body')
    .option('--refresh-response-header <header>', 'Header to update from refresh response')
    .option('--refresh-response-path <path>', 'JSON path in refresh response (e.g. access_token)')
    .option('--refresh-prefix <prefix>', 'Prefix for refreshed header value (e.g. "Bearer ")')
    .action(action(async (task, opts, cmd) => identitiesAdd(await getClient(globals(cmd)), task, { ...globals(cmd), ...opts })));
  identities
    .command('refresh <identity>')
    .description('Refresh an identity via its configured in-scope refresh endpoint')
    .option('--task <taskId>', 'Task id for resolving identity by name')
    .action(action(async (ref, opts, cmd) => identitiesRefresh(await getClient(globals(cmd)), ref, { ...globals(cmd), task: opts.task })));
  identities
    .command('remove <identity>')
    .description('Revoke an identity and destroy its encrypted secret material')
    .option('--task <taskId>', 'Task id for resolving identity by name')
    .action(action(async (ref, opts, cmd) => identitiesRemove(await getClient(globals(cmd)), ref, { ...globals(cmd), task: opts.task })));

  // ---------------- OAST collaborator ----------------
  const oast = program.command('oast').description('Manage first-class OAST collaborator tokens, interactions and signed receipt artifacts');
  oast
    .command('list <task>')
    .description('List OAST tokens, interaction counts and collaborator summary for a task')
    .action(action(async (task, _o, cmd) => oastList(await getClient(globals(cmd)), task, globals(cmd))));
  oast
    .command('allocate <task>')
    .description('Allocate a unique OAST callback token/URL for blind validation')
    .option('--vuln-class <class>', 'Vulnerability class (ssrf, xxe, xss, command_injection, ...)', 'ssrf')
    .option('--endpoint <endpoint>', 'Target endpoint being tested')
    .option('--method <method>', 'Target HTTP method', 'GET')
    .option('--parameter <name>', 'Injected parameter/location label')
    .option('--location <loc>', 'Parameter location (query|body|json|header|path)')
    .option('--notes <text>', 'Notes')
    .action(action(async (task, opts, cmd) => oastAllocate(await getClient(globals(cmd)), task, { ...globals(cmd), ...opts })));
  oast
    .command('interactions <task> <token>')
    .description('List persisted inbound interactions for an OAST token')
    .action(action(async (task, token, _o, cmd) => oastInteractions(await getClient(globals(cmd)), task, token, globals(cmd))));
  oast
    .command('poll <task> <token>')
    .description('Poll for inbound interactions (optionally wait up to wait-ms)')
    .option('--wait-ms <ms>', 'Wait timeout in milliseconds (0-10000)', '0')
    .option('--after-id <id>', 'Only return interactions received after this interaction id')
    .action(action(async (task, token, opts, cmd) => oastPoll(await getClient(globals(cmd)), task, token, { ...globals(cmd), waitMs: intOpt(opts.waitMs), afterId: opts.afterId })));
  oast
    .command('receipt <task> <token>')
    .description('Mint a signed receipt artifact from persisted token interactions')
    .option('--interactions <ids>', 'Comma-separated interaction IDs (default all)')
    .action(action(async (task, token, opts, cmd) => oastReceipt(await getClient(globals(cmd)), task, token, { ...globals(cmd), interactions: opts.interactions })));
  oast
    .command('revoke <task> <token>')
    .description('Revoke an OAST token so new callbacks are rejected')
    .action(action(async (task, token, _o, cmd) => oastRevoke(await getClient(globals(cmd)), task, token, globals(cmd))));
  oast
    .command('allocate-dns <task>')
    .description('Allocate a unique OAST DNS token/FQDN for blind DNS-channel validation')
    .option('--vuln-class <class>', 'Vulnerability class (ssrf, xxe, command_injection, ...)', 'ssrf')
    .option('--endpoint <endpoint>', 'Target endpoint being tested')
    .option('--method <method>', 'Target HTTP method', 'GET')
    .option('--parameter <name>', 'Injected parameter/location label')
    .option('--location <loc>', 'Parameter location (query|body|json|header|path)')
    .option('--notes <text>', 'Notes')
    .option('--ttl <seconds>', 'Token TTL seconds (60-604800)')
    .action(action(async (task, opts, cmd) => oastAllocateDns(await getClient(globals(cmd)), task, { ...globals(cmd), ...opts, ttl: intOpt(opts.ttl) })));
  oast
    .command('interactions-dns <task> <token>')
    .description('List persisted inbound DNS queries for an OAST DNS token')
    .action(action(async (task, token, _o, cmd) => oastInteractionsDns(await getClient(globals(cmd)), task, token, globals(cmd))));
  oast
    .command('poll-dns <task> <token>')
    .description('Poll for inbound DNS queries (optionally wait up to wait-ms)')
    .option('--wait-ms <ms>', 'Wait timeout in milliseconds (0-10000)', '0')
    .option('--after-id <id>', 'Only return queries received after this query id')
    .action(action(async (task, token, opts, cmd) => oastPollDns(await getClient(globals(cmd)), task, token, { ...globals(cmd), waitMs: intOpt(opts.waitMs), afterId: opts.afterId })));
  oast
    .command('receipt-dns <task> <token>')
    .description('Mint a signed DNS receipt artifact from persisted DNS queries')
    .option('--queries <ids>', 'Comma-separated query IDs (default all)')
    .action(action(async (task, token, opts, cmd) => oastReceiptDns(await getClient(globals(cmd)), task, token, { ...globals(cmd), queries: opts.queries })));
  oast
    .command('revoke-dns <task> <token>')
    .description('Revoke an OAST DNS token so new DNS queries receive NXDOMAIN')
    .action(action(async (task, token, _o, cmd) => oastRevokeDns(await getClient(globals(cmd)), task, token, globals(cmd))));

  const findings = program.command('findings').description('Inspect, triage, retest and export vulnerability findings');
  findings
    .command('list')
    .description('List findings (filters combine)')
    .option('--project <id>')
    .option('--task <id>')
    .option('--verification <status>', 'pending|confirmed|potential|inconclusive|falsified (comma-separated)')
    .option('--status <status>', 'new|triaged|accepted|fixed|duplicate|false_positive|wontfix')
    .option('--severity <sev>', 'critical|high|medium|low|info')
    .option('--category <category>')
    .option('--retest <state>', 'none|requested|running|still_present|fixed|partial|inconclusive')
    .option('--search <text>')
    .option('--lifecycle <state>', 'Internal lifecycle filter: candidate|verified|retest_pending|retested|promoted|rejected|potential|inconclusive|falsified')
    .option('--include-candidates', 'Include internal/unpromoted candidates (default: promoted reportable findings only)')
    .option('--limit <n>')
    .action(
      action(async (opts, cmd) => {
        const g = globals(cmd);
        await findingsList(await getClient(g), { ...g, project: opts.project, task: opts.task, verification: opts.verification, status: opts.status, severity: opts.severity, category: opts.category, retest: opts.retest, search: opts.search, lifecycle: opts.lifecycle, includeCandidates: Boolean(opts.includeCandidates), limit: intOpt(opts.limit) });
      }),
    );
  findings
    .command('show <id>')
    .description('Show finding details, reproduction, evidence, verification record and retest history')
    .option('--full', 'Print longer evidence excerpts')
    .action(action(async (id, opts, cmd) => findingsShow(await getClient(globals(cmd)), id, { ...globals(cmd), full: Boolean(opts.full) })));
  findings
    .command('retest <id>')
    .description('Request an independent retest of a finding (creates a task controllable from CLI and dashboard)')
    .option('--notes <notes>', 'Notes for the retest agent (e.g. what changed)')
    .option('--no-start', 'Queue the retest without starting it')
    .option('--provider <id>', 'Provider id override for the retest agent')
    .option('--model <model>', 'Model override for the retest agent')
    .action(
      action(async (id, opts, cmd) => {
        const g = globals(cmd);
        await findingsRetest(await getClient(g), id, { ...g, notes: opts.notes, noStart: opts.start === false, provider: opts.provider, model: opts.model });
      }),
    );
  findings
    .command('update <id>')
    .description('Triage a finding: status, verification verdict (manual), severity, confidence, duplicate link, description/impact/remediation')
    .option('--status <status>', 'new|triaged|accepted|fixed|duplicate|false_positive|wontfix')
    .option('--verification <status>', 'Manual verification override: pending|confirmed|potential|inconclusive|falsified')
    .option('--confidence <c>', 'high|medium|low')
    .option('--severity <sev>', 'critical|high|medium|low|info')
    .option('--duplicate-of <findingId>', 'Canonical finding id, or "none" to clear')
    .option('--note <note>', 'Reason/note for the change (stored in audit + verification record)')
    .option('--description <text>')
    .option('--impact <text>')
    .option('--remediation <text>')
    .action(
      action(async (id, opts, cmd) => {
        const g = globals(cmd);
        await findingsUpdate(await getClient(g), id, { ...g, status: opts.status, verification: opts.verification, confidence: opts.confidence, severity: opts.severity, duplicateOf: opts.duplicateOf, note: opts.note, description: opts.description, impact: opts.impact, remediation: opts.remediation });
      }),
    );
  findings
    .command('integrity <id>')
    .description('Verify SHA-256 integrity of every evidence item on a finding (traffic, artifacts, notes)')
    .action(action(async (id, _o, cmd) => findingsIntegrity(await getClient(globals(cmd)), id, globals(cmd))));
  findings
    .command('delete <id>')
    .description('Delete a finding (not allowed with an active retest)')
    .option('-y, --yes', 'Skip confirmation')
    .action(
      action(async (id, opts, cmd) => {
        const g = globals(cmd);
        await findingsDelete(await getClient(g), id, { ...g, yes: opts.yes });
      }),
    );
  findings
    .command('evidence <findingId> [evidenceId]')
    .description('List evidence for a finding, or print/save one evidence item (--out file)')
    .option('--out <file>', 'Save evidence content to a file (e.g. screenshot .png)')
    .action(
      action(async (findingId, evidenceId, opts, cmd) => {
        const g = globals(cmd);
        await findingsEvidence(await getClient(g), findingId, evidenceId, { ...g, out: opts.out });
      }),
    );

  // ---------------- Retests ----------------
  const retests = program.command('retests').description('Inspect and control retest workflows (backed by retest tasks)');
  retests
    .command('list')
    .description('List retests')
    .option('--finding <id>')
    .option('--limit <n>')
    .action(
      action(async (opts, cmd) => {
        const g = globals(cmd);
        await retestsList(await getClient(g), { ...g, finding: opts.finding, limit: intOpt(opts.limit) });
      }),
    );
  retests
    .command('show <id>')
    .description('Show retest verdict, comparison and evidence')
    .action(action(async (id, _o, cmd) => retestsShow(await getClient(globals(cmd)), id, globals(cmd))));
  for (const act of ['pause', 'resume', 'stop', 'cancel'] as const) {
    retests
      .command(`${act} <id>`)
      .description(`${act[0].toUpperCase() + act.slice(1)} the retest task for a retest id`)
      .action(
        action(async (id, _o, cmd) => {
          const g = globals(cmd);
          await retestsAction(await getClient(g), id, act, g);
        }),
      );
  }

  // ---------------- Approvals ----------------
  const approvals = program.command('approvals').description('Review and decide state-changing action approvals');
  approvals
    .command('list')
    .description('List approvals (pending by default; --all for decided)')
    .option('--status <status>', 'pending|approved|denied')
    .option('--task <id>')
    .option('--all', 'Include decided approvals')
    .action(
      action(async (opts, cmd) => {
        const g = globals(cmd);
        await approvalsList(await getClient(g), { ...g, status: opts.status, task: opts.task, all: opts.all });
      }),
    );
  approvals
    .command('approve <id>')
    .description('Approve one specific state-changing action')
    .option('--note <note>')
    .action(
      action(async (id, opts, cmd) => {
        const g = globals(cmd);
        await approvalsDecide(await getClient(g), id, 'approve', { ...g, note: opts.note });
      }),
    );
  approvals
    .command('deny <id>')
    .description('Deny one specific state-changing action')
    .option('--note <note>')
    .action(
      action(async (id, opts, cmd) => {
        const g = globals(cmd);
        await approvalsDecide(await getClient(g), id, 'deny', { ...g, note: opts.note });
      }),
    );

  // ---------------- Reports ----------------
  const reports = program.command('reports').description('Generate and export professional Markdown/HTML/JSON/SARIF reports (never auto-submitted)');
  reports
    .command('list')
    .description('List generated reports')
    .option('--project <id>')
    .option('--task <id>')
    .option('--limit <n>')
    .action(
      action(async (opts, cmd) => {
        const g = globals(cmd);
        await reportsList(await getClient(g), { ...g, project: opts.project, task: opts.task, limit: intOpt(opts.limit) });
      }),
    );
  reports
    .command('create')
    .description('Generate report(s) for a project or task')
    .option('--project <id>')
    .option('--task <id>')
    .option('--title <title>')
    .option('--format <formats>', 'markdown,md,html,json,sarif or all (comma-separated)', 'all')
    .action(
      action(async (opts, cmd) => {
        const g = globals(cmd);
        await reportsCreate(await getClient(g), { ...g, project: opts.project, task: opts.task, title: opts.title, format: opts.format });
      }),
    );
  reports
    .command('download <id>')
    .description('Download a report file (default: ./<reportId>.<ext>)')
    .option('-o, --out <file>', 'Output file path')
    .action(
      action(async (id, opts, cmd) => {
        const g = globals(cmd);
        await reportsDownload(await getClient(g), id, { ...g, out: opts.out });
      }),
    );
  reports
    .command('show <id>')
    .description('Show report metadata and content preview')
    .action(action(async (id, _o, cmd) => reportsShow(await getClient(globals(cmd)), id, globals(cmd))));
  reports
    .command('delete <id>')
    .description('Delete a generated report')
    .option('-y, --yes')
    .action(
      action(async (id, opts, cmd) => {
        const g = globals(cmd);
        await reportsDelete(await getClient(g), id, { ...g, yes: opts.yes });
      }),
    );

  // ---------------- Assets / knowledge / plan ----------------
  const assetsCmd = program.command('assets').description('Inspect the automatically discovered project attack-surface graph');
  assetsCmd.command('summary').description('Asset counts by type').option('--project <id>').action(action(async (opts, cmd) => { const g = globals(cmd); await assetsSummary(await getClient(g), { ...g, project: opts.project }); }));
  assetsCmd.command('list').description('List assets (domains, IPs, endpoints, services, technologies, parameters, certificates)').option('--project <id>').option('--type <type>').option('--search <text>').option('--limit <n>').action(action(async (opts, cmd) => { const g = globals(cmd); await assetsList(await getClient(g), { ...g, project: opts.project, type: opts.type, search: opts.search, limit: intOpt(opts.limit) }); }));
  assetsCmd.command('edges').description('List asset relationships (loads-script, references-endpoint, form-submits-to, exposes-endpoint, ...)').option('--project <id>').option('--relation <type>').option('--limit <n>').action(action(async (opts, cmd) => { const g = globals(cmd); await assetsEdges(await getClient(g), { ...g, project: opts.project, relation: opts.relation, limit: intOpt(opts.limit) }); }));
  assetsCmd.command('remove <id>').description('Remove an asset from the project graph').action(action(async (id, _o, cmd) => assetsDelete(await getClient(globals(cmd)), id, globals(cmd))));

  const knowledgeCmd = program.command('knowledge').description('Inspect or add durable project knowledge (agent memory)');
  knowledgeCmd.command('list').description('List knowledge entries').option('--project <id>').option('--task <id>').option('--category <category>').option('--search <text>').option('--limit <n>').action(action(async (opts, cmd) => { const g = globals(cmd); await knowledgeList(await getClient(g), { ...g, project: opts.project, task: opts.task, category: opts.category, search: opts.search, limit: intOpt(opts.limit) }); }));
  knowledgeCmd.command('add').description('Add a knowledge entry').requiredOption('--project <id>').requiredOption('--title <title>').requiredOption('--content <text>').option('--category <category>', 'category', 'note').option('--key <key>').option('--confidence <c>').option('--tags <a,b>').action(action(async (opts, cmd) => { const g = globals(cmd); await knowledgeAdd(await getClient(g), { ...g, project: opts.project, title: opts.title, content: opts.content, category: opts.category, key: opts.key, confidence: opts.confidence, tags: opts.tags }); }));
  knowledgeCmd.command('update <id>').description('Update a knowledge entry title/content/category/tags/confidence').option('--category <category>').option('--title <title>').option('--content <text>').option('--tags <a,b>').option('--confidence <c>').action(action(async (id, opts, cmd) => { const g = globals(cmd); await knowledgeUpdate(await getClient(g), id, { ...g, category: opts.category, title: opts.title, content: opts.content, tags: opts.tags, confidence: opts.confidence }); }));
  knowledgeCmd.command('delete <id>').description('Delete a knowledge entry').action(action(async (id, _o, cmd) => { const g = globals(cmd); await knowledgeDelete(await getClient(g), id, g); }));

  const planCmd = program.command('plan').description('View and manage a task engagement plan / coverage checklist');
  planCmd.command('show <task>').description('Show plan items').action(action(async (taskId, _o, cmd) => { const g = globals(cmd); await planShow(await getClient(g), taskId, g); }));
  planCmd.command('add <task> <title>').description('Add a plan item').option('--phase <phase>', 'phase', 'testing').option('--priority <n>').option('--notes <notes>').action(action(async (taskId, title, opts, cmd) => { const g = globals(cmd); await planAdd(await getClient(g), taskId, title, { ...g, phase: opts.phase, priority: intOpt(opts.priority), notes: opts.notes }); }));
  planCmd.command('update <task> <item>').description('Update plan item status/notes/title/priority').option('--status <status>', 'pending|in_progress|done|skipped').option('--notes <notes>').option('--title <title>').option('--priority <n>').action(action(async (taskId, itemId, opts, cmd) => { const g = globals(cmd); await planUpdate(await getClient(g), taskId, itemId, { ...g, status: opts.status, notes: opts.notes, title: opts.title, priority: intOpt(opts.priority) }); }));
  planCmd.command('delete <task> <item>').description('Delete a plan item').action(action(async (taskId, itemId, _o, cmd) => { const g = globals(cmd); await planDelete(await getClient(g), taskId, itemId, g); }));

  // ---------------- Evidence manifests & external tool adapters ----------------
  const evidenceCmd = program.command('evidence').description('Signed hash-chained evidence manifests (create, list, show, verify)');
  evidenceCmd.command('list <task>').description('List evidence manifests for a task').action(action(async (task, _o, cmd) => evidenceList(await getClient(globals(cmd)), task, globals(cmd))));
  evidenceCmd.command('create <task>').description('Create a signed manifest snapshot of current task evidence').action(action(async (task, _o, cmd) => evidenceCreate(await getClient(globals(cmd)), task, globals(cmd))));
  evidenceCmd.command('show <manifest>').description('Show manifest metadata and payload summary').action(action(async (manifest, _o, cmd) => evidenceShow(await getClient(globals(cmd)), manifest, globals(cmd))));
  evidenceCmd.command('verify <manifest>').description('Verify signature, digest, chain and optionally live evidence state').option('--live', 'Also compare live DB/file evidence hashes against the manifest payload').action(action(async (manifest, opts, cmd) => evidenceVerify(await getClient(globals(cmd)), manifest, { ...globals(cmd), live: Boolean(opts.live) })));

  const adaptersCmd = program.command('adapters').description('Confined external tool adapters (nuclei, httpx, subfinder, katana, naabu, dnsx, ffuf, semgrep, zap)');
  adaptersCmd.command('list').description('List adapters, availability and versions').option('--probe', 'Probe binary versions').action(action(async (opts, cmd) => adaptersList(await getClient(globals(cmd)), { ...globals(cmd), probe: Boolean(opts.probe) })));
  adaptersCmd.command('run <task> <tool>').description('Run an adapter against a task scope (operator-initiated)').option('--args <json>', 'Adapter input arguments').action(action(async (task, tool, opts, cmd) => { const g = globals(cmd); await adaptersRun(await getClient(g), task, tool, { ...g, args: opts.args }); }));

  // ---------------- Agents / tools / skills / integrations / health ----------------
  program.command('agents').description('Show built-in DRIFT agents (lead, specialists, verifier, retest) and their models').action(action(async (_o, cmd) => catalogView(await getClient(globals(cmd)), 'agents', globals(cmd))));
  program.command('tools').description('Show the DRIFT tool catalogue, roles and optional external binaries').action(action(async (_o, cmd) => catalogView(await getClient(globals(cmd)), 'tools', globals(cmd))));
  const skillsCmd = program.command('skills').description('List or inspect built-in security playbooks');
  skillsCmd.action(action(async (_o, cmd) => catalogView(await getClient(globals(cmd)), 'skills', globals(cmd))));
  skillsCmd.command('show <name>').description('Show a playbook summary').action(action(async (name, _o, cmd) => catalogView(await getClient(globals(cmd)), 'skills', globals(cmd), name)));

  // ---------------- v4: Chat, candidates, chains, impact, policies, prompts, exploration, benchmark ----------------
  const chatCmd = program.command('chat').alias('conversations').description('Chat workspace: natural-language policy-aware Chat-to-Hunt with persistent conversation memory');
  chatCmd.command('list').description('List conversations').action(action(async (_o, cmd) => conversationsList(await getClient(globals(cmd)), globals(cmd))));
  chatCmd.command('new').description('Create a conversation').option('--title <title>').option('--project <id>').action(action(async (opts, cmd) => conversationsCreate(await getClient(globals(cmd)), { ...globals(cmd), title: opts.title, project: opts.project })));
  chatCmd.command('show <id>').description('Show conversation messages and engagement context').action(action(async (id, _o, cmd) => conversationsShow(await getClient(globals(cmd)), id, globals(cmd))));
  chatCmd.command('send <id> <message...>').description('Send a natural-language message (start hunt, focus, pause/resume/stop/cancel/restart, retest, chain, status)').action(action(async (id, message, _o, cmd) => conversationsSend(await getClient(globals(cmd)), id, message.join(' '), globals(cmd))));
  chatCmd.command('delete <id>').description('Delete a conversation').action(action(async (id, _o, cmd) => conversationsDelete(await getClient(globals(cmd)), id, globals(cmd))));

  const candCmd = program.command('candidates').description('Internal candidate verification queue (never shown as main findings until promoted)');
  candCmd.command('list').description('Show candidate queue counts and items').option('--project <id>').option('--task <id>').option('--lifecycle <state>').option('--limit <n>').action(action(async (opts, cmd) => candidatesList(await getClient(globals(cmd)), { ...globals(cmd), project: opts.project, task: opts.task, lifecycle: opts.lifecycle, limit: intOpt(opts.limit) })));
  candCmd.command('show <finding>').description('Show lifecycle events, quality gate, auto-retest records, chains and impacts for a finding').action(action(async (finding, _o, cmd) => candidatesShow(await getClient(globals(cmd)), finding, globals(cmd))));

  const chainsCmd = program.command('chains').description('Vulnerability chains from independently verified findings (fresh-evidence chain verification required)');
  chainsCmd.command('list').description('List proposed/verified chains').option('--task <id>').option('--project <id>').option('--status <status>').action(action(async (opts, cmd) => chainsList(await getClient(globals(cmd)), { ...globals(cmd), task: opts.task, project: opts.project, status: opts.status })));
  chainsCmd.command('show <id>').description('Show chain hypothesis, components and verification').action(action(async (id, _o, cmd) => chainsShow(await getClient(globals(cmd)), id, globals(cmd))));
  chainsCmd.command('propose <task>').description('Derive rule-based chain hypotheses from promoted findings').action(action(async (task, _o, cmd) => chainsPropose(await getClient(globals(cmd)), task, globals(cmd))));
  chainsCmd.command('graph <task>').description('Show finding relationship graph').action(action(async (task, _o, cmd) => chainsGraph(await getClient(globals(cmd)), task, globals(cmd))));

  const impactsCmd = program.command('impacts').description('Controlled impact/escalation assessments for promoted findings');
  impactsCmd.command('list').description('List impact assessments').option('--task <id>').option('--project <id>').option('--status <status>').action(action(async (opts, cmd) => impactsList(await getClient(globals(cmd)), { ...globals(cmd), task: opts.task, project: opts.project, status: opts.status })));
  impactsCmd.command('show <id>').description('Show an impact assessment').action(action(async (id, _o, cmd) => impactsShow(await getClient(globals(cmd)), id, globals(cmd))));
  impactsCmd.command('propose <task>').description('Propose controlled escalation hypotheses from promoted findings').action(action(async (task, _o, cmd) => impactsPropose(await getClient(globals(cmd)), task, globals(cmd))));

  const policiesCmd = program.command('policies').description('Structured program policies/scope: manual operator policy and safe official policy discovery');
  policiesCmd.command('list').description('List policies').option('--project <id>').option('--target <target>').action(action(async (opts, cmd) => policiesList(await getClient(globals(cmd)), { ...globals(cmd), project: opts.project, target: opts.target })));
  policiesCmd.command('show <id>').description('Show a policy and parsed rules').action(action(async (id, _o, cmd) => policiesShow(await getClient(globals(cmd)), id, globals(cmd))));
  policiesCmd.command('add').description('Create an authoritative manual policy from text/file').requiredOption('--target <target>').option('--text <text>').option('--file <path>').option('--project <id>').option('--source-url <url>').option('--title <title>').action(action(async (opts, cmd) => policiesAdd(await getClient(globals(cmd)), { ...globals(cmd), target: opts.target, text: opts.text, file: opts.file, project: opts.project, sourceUrl: opts.sourceUrl, title: opts.title })));
  policiesCmd.command('discover').description('Safely discover security.txt/program policy from public sources (never infers authorization)').requiredOption('--target <target>').option('--project <id>').option('--no-platforms').action(action(async (opts, cmd) => policiesDiscover(await getClient(globals(cmd)), { ...globals(cmd), target: opts.target, project: opts.project, noPlatforms: opts.platforms === false })));
  policiesCmd.command('update <id>').description('Update policy status (verified/partial/unverified)').option('--status <status>').action(action(async (id, opts, cmd) => policiesUpdate(await getClient(globals(cmd)), id, { ...globals(cmd), status: opts.status })));
  policiesCmd.command('delete <id>').description('Delete a policy').action(action(async (id, _o, cmd) => policiesDelete(await getClient(globals(cmd)), id, globals(cmd))));

  const promptsCmd = program.command('prompts').description('Dual prompt system: core + 17 versioned specialist role prompts and rendered prompt history');
  promptsCmd.command('list').description('List role prompts and render usage').action(action(async (_o, cmd) => promptsList(await getClient(globals(cmd)), globals(cmd))));
  promptsCmd.command('show <idOrRole>').description('Show a role prompt definition or rendered prompt version').action(action(async (idOrRole, _o, cmd) => promptsShow(await getClient(globals(cmd)), idOrRole, globals(cmd))));
  promptsCmd.command('history').description('List rendered prompt versions').option('--task <id>').option('--role <role>').option('--limit <n>').action(action(async (opts, cmd) => promptsHistory(await getClient(globals(cmd)), { ...globals(cmd), task: opts.task, role: opts.role, limit: intOpt(opts.limit) })));
  promptsCmd.command('eval').description('Deterministic prompt-quality evaluation over rendered prompts').option('--task <id>').option('--role <role>').action(action(async (opts, cmd) => promptsEval(await getClient(globals(cmd)), { ...globals(cmd), task: opts.task, role: opts.role })));
  promptsCmd.command('ab').description('Compare two prompt version groups (rubric + observed outcome telemetry)').requiredOption('--role <role>').requiredOption('--a <version>').requiredOption('--b <version>').action(action(async (opts, cmd) => promptsAb(await getClient(globals(cmd)), { ...globals(cmd), role: opts.role, a: opts.a, b: opts.b })));
  promptsCmd.command('outcomes').description('Join rendered prompt version/role/model to runs, tasks, findings, validation agreement, tools, latency and cost').option('--task <id>').option('--role <role>').option('--version <v>').action(action(async (opts, cmd) => promptsOutcomes(await getClient(globals(cmd)), { ...globals(cmd), task: opts.task, role: opts.role, version: opts.version })));
  program.command('playbooks').description('List the structured security playbook library and preview budgeted retrieval').option('--role <role>').option('--query <q>').option('--budget <tokens>').action(action(async (opts, cmd) => playbooksList(await getClient(globals(cmd)), { ...globals(cmd), role: opts.role, query: opts.query, budget: intOpt(opts.budget) })));

  const explorationCmd = program.command('exploration').alias('planner').description('Exploration graph and coverage frontier');
  explorationCmd.command('show <task>').description('Show exploration graph and prioritized frontier').action(action(async (task, _o, cmd) => explorationView(await getClient(globals(cmd)), task, globals(cmd))));
  explorationCmd.command('seed <task>').description('Seed exploration nodes from coverage gaps and high-value assets').action(action(async (task, _o, cmd) => explorationView(await getClient(globals(cmd)), task, { ...globals(cmd), action: 'seed' })));
  explorationCmd.command('update <task> <node>').description('Update exploration node status/assignment').option('--status <status>').action(action(async (task, node, opts, cmd) => explorationView(await getClient(globals(cmd)), task, { ...globals(cmd), action: 'update', node, status: opts.status })));

  program.command('benchmark').description('Show latest benchmark results (deterministic vs mock vs optional live, clearly separated)').action(action(async (_o, cmd) => benchmarkView(await getClient(globals(cmd)), globals(cmd))));

  const integrationsCmd = program.command('integrations').description('Manage webhook notification integrations (task.completed, finding.verified, approvals, retests)');
  integrationsCmd.command('list').description('List webhooks').action(action(async (_o, cmd) => integrationsList(await getClient(globals(cmd)), globals(cmd))));
  integrationsCmd.command('add').description('Add a webhook (optional HMAC-SHA256 signing secret)').requiredOption('--name <name>').requiredOption('--endpoint <url>', 'Webhook URL (http/https)').option('--events <a,b>', 'Events (empty = all)', '').option('--secret <secret>').option('--disabled').action(action(async (opts, cmd) => { const g = globals(cmd); await integrationsAdd(await getClient(g), { ...g, name: opts.name, url: opts.endpoint, events: opts.events, secret: opts.secret, disabled: opts.disabled }); }));
  integrationsCmd.command('update <id>').description('Update a webhook name/url/events/secret').option('--name <name>').option('--endpoint <url>', 'Webhook URL').option('--events <a,b>', 'Events (empty = all)').option('--secret <secret>').option('--clear-secret').action(action(async (id, opts, cmd) => { const g = globals(cmd); await integrationsUpdate(await getClient(g), id, { ...g, name: opts.name, url: opts.endpoint, events: opts.events, secret: opts.secret, clearSecret: opts.clearSecret }); }));
  integrationsCmd.command('remove <id>').description('Remove a webhook').action(action(async (id, _o, cmd) => { const g = globals(cmd); await integrationsDelete(await getClient(g), id, g); }));
  integrationsCmd.command('test <id>').description('Send a test event to a webhook').action(action(async (id, _o, cmd) => { const g = globals(cmd); await integrationsTest(await getClient(g), id, g); }));
  integrationsCmd.command('enable <id>').description('Enable a webhook').action(action(async (id, _o, cmd) => { const g = globals(cmd); await integrationsToggle(await getClient(g), id, true, g); }));
  integrationsCmd.command('disable <id>').description('Disable a webhook').action(action(async (id, _o, cmd) => { const g = globals(cmd); await integrationsToggle(await getClient(g), id, false, g); }));

  const systemCmd = program.command('system').description('System operations');
  systemCmd.command('health').description('Detailed health checks: DB integrity, Pi harness, extension, providers, browser, storage, recent errors').action(action(async (_o, cmd) => systemHealth(await getClient(globals(cmd)), globals(cmd))));

  // ---------------- Settings ----------------
  const settings = program.command('settings').description('View and update platform configuration (agent role models, verification, approvals, defaults)');
  settings
    .command('show')
    .description('Show current settings')
    .action(action(async (_o, cmd) => settingsShow(await getClient(globals(cmd)), globals(cmd))));
  settings
    .command('set')
    .description('Update settings non-interactively (only the flags you pass are changed)')
    .option('--max-turns <n>', 'Default max turns for new tasks')
    .option('--timeout <seconds>', 'Default task timeout in seconds')
    .option('--default-profile <profile>', 'full|web|api|recon|custom')
    .option('--auto-verify <on|off>', 'Automatically verify candidate findings')
    .option('--auto-report <on|off>', 'Auto-generate reports on task completion')
    .option('--require-approval <on|off>', 'Require operator approval for state-changing actions')
    .option('--default-allow-state-changes <on|off>', 'Pre-approve state changes by default on new tasks')
    .option('--browser <on|off>', 'Enable browser testing tools')
    .option('--approval-timeout <seconds>', 'Approval request timeout')
    .option('--stop-grace <seconds>', 'Graceful stop grace period')
    .option('--max-requests-per-task <n>', 'Resource limit: max requests per task')
    .option('--max-requests-per-host <n>', 'Resource limit: max requests per host')
    .option('--max-concurrent-per-host <n>', 'Resource limit: max concurrent requests per host')
    .option('--requests-per-second <n>', 'Resource limit: sustained requests per second')
    .option('--burst-requests <n>', 'Resource limit: burst requests')
    .option('--max-response-bytes <n>', 'Resource limit: max raw response bytes')
    .option('--max-decompressed-bytes <n>', 'Resource limit: max decompressed bytes')
    .option('--max-tool-calls <n>', 'Resource limit: max tool calls per task')
    .option('--max-external-tool-runs <n>', 'Resource limit: max external tool executions per task')
    .option('--external-tool-timeout-seconds <seconds>', 'Resource limit: external tool timeout')
    .option('--assessment-provider <id|default>', 'Provider id for assessment role')
    .option('--assessment-model <model|default>', 'Model for assessment role')
    .option('--verifier-provider <id|default>', 'Provider id for verifier role')
    .option('--verifier-model <model|default>', 'Model for verifier role')
    .option('--retest-provider <id|default>', 'Provider id for retest role')
    .option('--retest-model <model|default>', 'Model for retest role')
    .option('--thinking <level>', 'Thinking level (applies to assessment, or verifier/retest unless overridden)')
    .option('--verifier-thinking <level>', 'Thinking level for verifier role')
    .option('--retest-thinking <level>', 'Thinking level for retest role')
    .option('--planner-provider <id|default>', 'Provider id for planner role')
    .option('--planner-model <model|default>', 'Model for planner role')
    .option('--planner-thinking <level>', 'Thinking level for planner role')
    .option('--validator-provider <id|default>', 'Provider id for validator role')
    .option('--validator-model <model|default>', 'Model for validator role')
    .option('--validator-thinking <level>', 'Thinking level for validator role')
    .option('--chain-analyst-provider <id|default>', 'Provider id for chain_analyst role')
    .option('--chain-analyst-model <model|default>', 'Model for chain_analyst role')
    .option('--chain-analyst-thinking <level>', 'Thinking level for chain_analyst role')
    .option('--impact-escalation-provider <id|default>', 'Provider id for impact_escalation role')
    .option('--impact-escalation-model <model|default>', 'Model for impact_escalation role')
    .option('--impact-escalation-thinking <level>', 'Thinking level for impact_escalation role')
    .option('--reporter-provider <id|default>', 'Provider id for reporter role')
    .option('--reporter-model <model|default>', 'Model for reporter role')
    .option('--reporter-thinking <level>', 'Thinking level for reporter role')
    .addOption(new Option('--default-autonomy <mode>', 'Default autonomy mode for new tasks').choices(['guided', 'autonomous']))
    .addOption(new Option('--orchestration-mode <mode>', 'LLM orchestration mode: full (default legacy roles) or lean (max 4 LLM role categories; deterministic validator triage)').choices(['full', 'lean']))
    .addOption(new Option('--plannerUseLlm <on|off>', 'Enable hybrid planner-model reasoning for autonomous tasks'))
    .addOption(new Option('--plannerMaxCycles <n>', 'Maximum planner cycles per task (0 = unlimited)'))
    .addOption(new Option('--maxParallelSpecialists <n>', 'Bounded parallel specialist dispatch (1-6)'))
    .option('--max-specialist-turns <n>', 'Maximum turns per specialist delegation (2-30)')
    .option('--max-specialist-depth <n>', 'Maximum specialist delegation depth (1-3)')
    .option('--task-max-tokens <n>', 'Task-wide token budget')
    .option('--task-max-cost-usd <usd>', 'Task-wide USD cost budget')
    .option('--discovery-max-requests <n>', 'Discovery action budget per task')
    .option('--discovery-max-depth <n>', 'Discovery crawl depth clamp (1-4)')
    .option('--oast-public-url <url>', 'Public/base URL for OAST callback links (empty clears)')
    .option('--oast-enabled <on|off>', 'Enable/disable OAST collaborator')
    .option('--oast-token-ttl <seconds>', 'OAST token TTL seconds (60-604800)')
    .option('--oast-max-tokens <n>', 'Max OAST tokens per task (1-1000)')
    .option('--oast-max-interactions <n>', 'Max interactions per OAST token (1-500)')
    .option('--oast-dns-enabled <on|off>', 'Enable/disable DNS collaborator')
    .option('--oast-dns-zone <zone>', 'Authoritative DNS zone for OAST DNS tokens')
    .option('--oast-dns-port <port>', 'UDP port for DNS responder (0=ephemeral, 53=default, fallback 5353)')
    .option('--oast-dns-host <host>', 'Bind host for DNS responder')
    .option('--oast-dns-resolve-ip <ip>', 'Fixed IP returned for matching DNS A/AAAA queries')
    .option('--oast-auto-tunnel <on|off>', 'Automatically provision cloudflared/ngrok tunnel for non-local targets')
    .addOption(new Option('--promptTokenBudget <n>', 'Prompt token budget for retrieved playbooks/context'))
    .addOption(new Option('--validatorMandatory <on|off>', 'Mandatory validator triage before verification'))
    .option('--autonomous-planning <on|off>', 'Enable planner-driven autonomous dispatch')
    .action(
      action(async (opts, cmd) => {
        const g = globals(cmd);
        await settingsSet(await getClient(g), { ...g, ...opts });
      }),
    );

  // ---------------- Roles, telemetry & lean orchestration audit ----------------
  const rolesCmd = program.command('roles').description('Role orchestration audit and measured per-role token telemetry from the task_runs ledger');
  rolesCmd
    .command('audit')
    .description('List all 17 prompt roles with full/lean orchestration classification and token estimates')
    .action(action(async (_opts, cmd) => rolesAudit(await getClient(globals(cmd)), globals(cmd))));
  rolesCmd
    .command('telemetry')
    .description('Show measured per-role run/turn/input/output token telemetry (task_runs ledger)')
    .option('--task <id>', 'Filter to one task')
    .action(action(async (opts, cmd) => {
      const g = globals(cmd);
      await rolesTelemetry(await getClient(g), { ...g, task: opts.task });
    }));

  // ---------------- False-positive pattern intelligence ----------------
  const fpCmd = program.command('fp').description('Discovered false-positive pattern mining and human review (pending candidates never affect lessons until confirmed)');
  fpCmd
    .command('mine')
    .description('Mine recurring rejection-reason clusters across all tasks/engagements; creates pending candidates only')
    .action(action(async (_opts, cmd) => fpMine(await getClient(globals(cmd)), globals(cmd))));
  fpCmd
    .command('discovered')
    .description('List discovered patterns with status/member/task provenance (auditable; includes dismissed patterns)')
    .addOption(new Option('--status <status>', 'Filter by status').choices(['pending', 'confirmed', 'dismissed']))
    .option('--category <category>', 'Filter by dominant finding category')
    .option('--limit <n>', 'Maximum rows', '200')
    .action(action(async (opts, cmd) => {
      const g = globals(cmd);
      await fpDiscovered(await getClient(g), { ...g, status: opts.status, category: opts.category, limit: intOpt(opts.limit) });
    }));
  fpCmd
    .command('impact')
    .description('Evaluate confirmed/curated lesson coverage of rejected corpus, potential overreach on promoted findings and recall safety')
    .action(action(async (_opts, cmd) => fpImpact(await getClient(globals(cmd)), globals(cmd))));
  fpCmd
    .command('conflicts')
    .description('List contradictory confirmed/dismissed similar discovered patterns requiring operator resolution')
    .action(action(async (_opts, cmd) => fpConflicts(await getClient(globals(cmd)), globals(cmd))));
  fpCmd
    .command('confirm <id>')
    .description('Human-confirm a pending discovered pattern so lessonsFor() includes it tagged [discovered]')
    .option('--note <note>', 'Review note preserved for audit')
    .action(action(async (id, opts, cmd) => {
      const g = globals(cmd);
      await fpConfirm(await getClient(g), id, { ...g, note: opts.note });
    }));
  fpCmd
    .command('dismiss <id>')
    .description('Dismiss a pending discovered pattern (kept auditable; never influences lessonsFor())')
    .option('--note <note>', 'Review note preserved for audit')
    .action(action(async (id, opts, cmd) => {
      const g = globals(cmd);
      await fpDismiss(await getClient(g), id, { ...g, note: opts.note });
    }));

  // ---------------- Audit ----------------
  program
    .command('audit')
    .description('Show the operator audit log')
    .option('--limit <n>')
    .option('--project <id>')
    .action(
      action(async (opts, cmd) => {
        const g = globals(cmd);
        await auditList(await getClient(g), { ...g, limit: intOpt(opts.limit), project: opts.project });
      }),
    );

  // ---------------- REPL ----------------
  program
    .command('repl')
    .description('Interactive terminal console (all commands, task/finding shortcuts, live watch)')
    .action(
      action(async (_opts, cmd) => {
        const g = globals(cmd);
        const prefix: string[] = [];
        if (g.url) prefix.push('--url', g.url);
        if (g.dataDir) prefix.push('--data-dir', g.dataDir);
        if (g.port) prefix.push('--port', String(g.port));
        if (g.host) prefix.push('--host', g.host);
        const executor = async (argv: string[]): Promise<void> => {
          // Commands that keep running (watch/follow) cannot be interrupted without leaving the REPL awkwardly; they are allowed.
          const savedExit = process.exitCode;
          try {
            await program.parseAsync([...prefix, ...argv], { from: 'user' });
          } catch (err) {
            if (err instanceof CommanderError) {
              if (err.code !== 'commander.helpDisplayed' && err.code !== 'commander.version' && err.exitCode !== 0) {
                // Commander already printed usage error; keep the REPL alive.
              }
            } else {
              handleError(err);
            }
          } finally {
            process.exitCode = savedExit;
          }
        };
        await runRepl(executor);
      }),
    );

  return program;
}

export async function runCli(argv: string[] = process.argv): Promise<void> {
  const program = buildProgram();
  program.exitOverride();
  program.configureOutput({
    writeErr: (str) => process.stderr.write(str),
  });
  try {
    await program.parseAsync(argv);
  } catch (err) {
    if (err instanceof CommanderError) {
      if (err.code === 'commander.helpDisplayed' || err.code === 'commander.version' || err.exitCode === 0) {
        process.exitCode = 0;
      } else {
        process.exitCode = err.exitCode || 1;
      }
      return;
    }
    handleError(err);
  }
}
