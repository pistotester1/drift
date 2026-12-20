# Pi Architecture Analysis (source-grounded)

Scope: `/var/tmp/research/pi-mono` and installed `@earendil-works/pi-coding-agent` 1.10.0.
The monorepo and installed package are both version 1.10.0 (all public packages versioned in lockstep). References below are to source paths in the monorepo; installed docs and `dist/` mirror them.

## 1. License

- **MIT License**, `Copyright (c) 2026 Earendil Inc.` (`LICENSE`; `package.json` of every published package declares `"license": "MIT"`).
- No copyleft obligations; redistribution/embedding allowed with copyright + permission notice. Some dependency licenses (e.g. `@silvia-odwyer/photon-node`) should still be reviewed for distribution.
- Package metadata: `engines.node >= 22.19.0`, ESM-only (`"type": "module"`), CLI bin `pi -> dist/bundle/cli.js`, exports `"."` (SDK) and `"./rpc-entry"` (RPC bundle).

## 2. Monorepo / package layout

Root workspaces: `packages/*`, `apps/*` (`apps/p2`, `apps/p4`), plus example extension workspaces (`packages/coding-agent/examples/extensions/...`). Build order in root `package.json`: telemetry → schema → chord → tui → codemode → mcp → ai → durable → env → agent → coding-agent.

| Package | Name | Role |
|---|---|---|
| `packages/agent` | `@earendil-works/pi-agent-core` | Provider-agnostic agent loop, `Agent` state/queues, `AgentTool` types, `runAgentLoop` |
| `packages/ai` | `@earendil-works/pi-ai` | Multi-provider LLM API, model catalog, streaming/types, auth/oauth, provider APIs |
| `packages/coding-agent` | `@earendil-works/pi-coding-agent` | CLI/TUI/RPC/JSON modes, `AgentSession`, sessions, extensions, tools, compaction, SDK |
| `packages/tui` | `@earendil-works/pi-tui` | Terminal UI framework (differential rendering, components, editor, overlay) |
| `packages/codemode` | `@earendil-works/pi-codemode` | QuickJS-WASI sandbox for `codemode` JS tool orchestration |
| `packages/mcp` | `@earendil-works/pi-mcp` | MCP client/servers integration |
| `packages/schema` | `@earendil-works/pi-schema` | JSON Schema validation for tool arguments |
| `packages/durable` | `@earendil-works/pi-durable` | Durable conversation/task/document runtime |
| `packages/env` | `@earendil-works/pi-env` | Environment support package |
| `packages/chord` | `@earendil-works/chord` | Cross-process object runtime/contracts/store/HTTP/workers |
| `packages/telemetry` | `@earendil-works/pi-telemetry` | Vendor-neutral telemetry contracts/adapters |
| `packages/evals` | `@earendil-works/pi-evals` | Evaluation harness/package (not MIT in package.json) |

`coding-agent` depends on `pi-agent-core`, `pi-ai`, `pi-codemode`, `pi-mcp`, `pi-schema`, `pi-tui`, plus `jiti` (TS extension loading), `quickjs-wasi`, `typebox`, `yaml`, `proper-lockfile`, `undici`, etc. `pi-ai` carries bundled model catalogs (`models.generated.ts`) with optional remote catalog overlay.

## 3. Agent loop and events

### Core loop (`packages/agent/src/agent-loop.ts`)

- Entry points: `agentLoop(prompts, context, config, signal, streamFn)` and `agentLoopContinue(...)`; `Agent` in `agent.ts` wraps a single active run (`AbortController`), message state, and steering/follow-up queues.
- The loop is an **outer loop around an inner turn loop**:
  - Inner loop runs while `hasMoreToolCalls || pendingMessages.length > 0`.
  - Each turn:
    1. Optional `prepareNextTurn(lastCompletedTurn)` may replace context/model/thinking and inject messages (used for compaction and prompt/tool-loadout patches).
    2. Drain steering messages, emit `turn_start` (except first), append messages with `message_start`/`message_end`.
    3. `prepareRequest(request, signal)` hook just before each provider request (used by `AgentSession` to project canonical session context, route virtual models, and auto-compact).
    4. `streamAssistantResponse`: `transformContext` → `convertToLlm` → `streamFunction(model, transcript, {signal, apiKey, ...})`; emits `message_start`, then `message_update` per provider delta, then `message_end` with finalized message.
    5. If assistant `stopReason` is `error` or `aborted`: emit `turn_end` (no tools) and `agent_end`, stop. Errors/aborts never execute tool calls.
    6. If tool calls exist:
       - `stopReason === "length"` → all tool calls are **failed without execution** (`failToolCallsFromTruncatedMessage`) to avoid acting on truncated args.
       - Otherwise execute sequentially if config says sequential or any tool has `executionMode: "sequential"`; else prepare sequentially and execute allowed tools concurrently (`executeToolCallsParallel`).
       - Tool lifecycle: `tool_execution_start` → `prepareToolCall` (unknown/invalid args and hooks) → optional `tool_execution_update` → `tool_execution_end` → `tool_result` message emitted (`message_start`/`message_end`).
    7. `finishTurn` hook (extensions `turn_end`) can force `{action:"continue"}` or `{action:"end"}`; then `turn_end`.
    8. Poll steering queue; if tool calls remain or steering exists, next turn.
  - Outer loop: if inner loop would stop, drain follow-up queue and continue; if `finishTurn` requested explicit continuation, run one context-only turn; else emit `agent_end`.
- **Steering vs follow-up**:
  - `steer`: delivered after the current assistant turn finishes its tool calls, before the next LLM call.
  - `follow_up`: delivered only when the agent would otherwise stop (after no tool calls/steering).
  - Queue modes `"all"` or `"one-at-a-time"` (default one-at-a-time).
- **Tool execution hooks** (`AgentLoopConfig`): `beforeToolCall` (block with reason/terminate), `afterToolCall` (replace content/details/isError/usage), plus `transformContext`, `convertToLlm`, `getApiKey`, `toolExecution` mode. Unknown tool or invalid args skip `tool_call`; blocked/aborted calls skip execution and `tool_result`, but still emit `tool_execution_end` with an error result.
- **System prompt/tools live in the transcript**, not just request options: `SystemMessage` carries `sections` plus `toolsAdded`/`toolsRemoved`. `declareToolChanges` inserts/patch system messages before requests so replaying a session reconstructs the exact prompt/tool loadout.
- **Abort**: `AbortSignal` is passed to provider streams and tools; bash tool kills its process tree on abort. `Agent.abort()` calls `activeRun.abortController.abort()`. `AgentSession.abort()` (coding-agent) also sets `_agentRunAbortRequested`, aborts retry/compaction/branch-summary, aborts the agent, and **awaits `waitForIdle()`**.

### Event families

- Low-level agent events (`AgentEvent`): `agent_start`, `turn_start`, `message_start`, `message_update`, `message_end`, `tool_execution_start`, `tool_execution_update`, `tool_execution_end`, `turn_end`, `agent_end`.
- Coding-agent session events (`AgentSessionEvent`, re-exported `JsonAgentSessionEvent` for JSON/RPC):
  - lifecycle: `agent_start`, `turn_start`, `turn_end`, `agent_end`, **`agent_settled`** (`aborted: boolean`)
  - messages/tools: `message_start`, `message_update` (wire removes cumulative `message`/`partial`; delta-only), `message_end`, `tool_execution_start/update/end`
  - queues/state: `queue_update`, `entry_appended`, `session_info_changed`, `thinking_level_changed`
  - compaction/retries: `compaction_start`, `compaction_end` (`reason`, `result`/`errorMessage`/`aborted`, `willRetry`), `auto_retry_start/end`, `summarization_retry_scheduled/attempt_start/finished`
  - RPC-only: `bash_execution_update` (echoes command `id`), `extension_error`
- Important semantics: `agent_end` closes **one low-level run**; retries, overflow recovery, compaction, steering, or follow-up work may still follow. **`agent_settled` is the terminal signal** that Pi will not continue automatically. An aborted run skips `agent_before_settle` and goes `agent_end` → `agent_settled`.

## 4. RPC mode, commands, events, sessions, abort

### Framing and process contract (`modes/rpc/rpc-mode.ts`, `jsonl.ts`, docs/rpc.md)

- `pi --mode rpc` is long-lived JSONL over stdin/stdout. **Strict LF framing** (strip optional CR); do not use `readline` (splits on U+2028/U+2029). Read stdout continuously (backpressure aware); stdout is reserved for protocol records, diagnostics go to stderr. Honor stdin backpressure.
- Four record families: stdin **command**, stdout **response** (`type:"response", command, success, data|error`), stdout **session event**, bidirectional **extension UI** records. Commands accept optional `id`; responses repeat it. Handling is asynchronous—correlate by `id`, not order. Malformed JSON returns `{type:"response", command:"parse", success:false}` with no id.
- `prompt` response only means accepted/queued/handled: `data.disposition` is `"started"`, `"queued"`, or `"handled"` (extension command/input handler consumed it; no run, do not wait for `agent_settled`). Subscribe before prompting. Provider failures/aborts after acceptance appear in events/messages, not as a second response.
- `--mode rpc` rejects `@file` arguments. Normal CLI flags still control cwd, model, tools, resources, sessions. Default no TTY: use explicit `--mode rpc`.

### Commands (`modes/rpc/rpc-types.ts`)

- Prompting: `prompt` (message, images, `streamingBehavior` required if already streaming), `steer`, `follow_up`, `abort`, `clear_queue`, `new_session` (optional `parentSession`).
- State: `get_state` (model, thinkingLevel, isStreaming, isCompacting, modes, sessionFile, sessionId, sessionName, autoCompactionEnabled, messageCount, pendingMessageCount), `get_messages`.
- Model/thinking: `set_model`, `cycle_model`, `get_available_models`, `set_thinking_level`, `cycle_thinking_level`, `get_available_thinking_levels`.
- Modes/compaction/retry: `set_steering_mode`, `set_follow_up_mode`, `compact` (optional customInstructions), `set_auto_compaction`, `set_auto_retry`, `abort_retry`.
- Bash: `bash` (command, optional `excludeFromContext`; streams `bash_execution_update` with matching id; output becomes `BashExecutionMessage`, injected as user text on next prompt unless excluded), `abort_bash`.
- Session: `get_session_stats`, `export_html`, `switch_session`, `fork`, `clone`, `get_fork_messages`, `get_entries` (cursor `since` entry id; includes pre-compaction/abandoned branches; returns `leafId`), `get_tree`, `get_last_assistant_text`, `set_session_name`.
- Discovery: `get_commands` (extension/prompt/skill commands; no built-in TUI commands). Run via `prompt` with `/name`. Extension commands execute immediately even while streaming; `steer`/`follow_up` reject extension commands.

### Extension UI over RPC

- `ctx.hasUI` is `true` and `ctx.mode === "rpc"`. Dialogs (`select`, `confirm`, `input`, `editor`) emit `extension_ui_request` and block until client sends `extension_ui_response` with matching id (`value`, `confirmed`, or `cancelled:true`). If `timeout` is set, agent auto-resolves with default (`undefined`/`false`) on expiry; **clients must answer or ensure timeouts**.
- Fire-and-forget: `notify`, `setStatus`, `setWidget` (string arrays only), `setTitle`, `set_editor_text`. TUI-only methods (`custom()`, footer/header/editor, terminal input, themes) are no-ops/degraded in RPC.

### Shutdown and abort

- **Abort command**: `session.abort()` stops active run/retries/compaction/branch summary and waits for idle before responding. `clear_queue` returns queued steering/follow-up text; to implement Esc semantics, `clear_queue` then `abort` (abort alone leaves queued messages that may continue).
- **Graceful shutdown**: close child stdin (EOF), or send SIGTERM/SIGHUP once. Pi disposes runtime and waits for pending work; a second signal exits immediately. `ctx.shutdown()` from an extension shuts down when idle/current command or prompt settles. Use `kill -9` only after a grace timeout; client must handle unexpected exits and startup failures.
- `RpcClient` (`modes/rpc/rpc-client.ts`, exported by package) spawns `node <cli> --mode rpc`, correlates requests, exposes typed command methods, `onEvent`, `promptAndWait`/`waitForIdle`. Note its default `cliPath` is `"dist/cli.js"`; production should pass the installed bundle path explicitly.

### Session persistence and resume (`core/session-manager.ts`, docs/session-format.md)

- Persistent by default unless `--no-session` (in-memory). Default location: `<agentDir>/sessions/--<encoded-cwd>--/<timestamp>_<session-id>.jsonl`; override with `--session-dir`, `PI_CODING_AGENT_SESSION_DIR`, or `sessionDir` setting. `<agentDir>` defaults `~/.pi/agent`, override `--agent-dir` / `PI_CODING_AGENT_DIR`.
- JSONL v3: first line `{"type":"session","version":3,"id","timestamp","cwd","parentSession"?}`; following entries form an append-only **tree** with `id`/`parentId`/ISO timestamp. Entry types: `message` (system/user/assistant/toolResult/custom/bash), `model_change`, `thinking_level_change`, `usage`, `compaction` (summary + `firstKeptEntryId` + system checkpoint), `context_edit` (omit/replace target in future context only), `branch_summary`, `custom` (extension state, not LLM context), `custom_message` (LLM-visible extension message), `label`, `session_info` (name).
- Writes: `_persist` is append-only; file is created lazily on first user/assistant message (setup entries stay in memory until then). Branches preserve abandoned history; `buildSessionContext` walks leaf→root, takes latest compaction, applies context edits, converts entries to model messages. Session `cwd` is fixed in header.
- Open/resume: `--session <path|id>` (opens in session's cwd), `--session-id <id>` (open or create in current cwd), `--continue` (most recent for cwd), `--resume` (picker), `--fork <path|id>` (new session in current cwd, `parentSession` set); RPC `switch_session`, `new_session`, `fork`, `clone`. Default session manager is restored in `createAgentSession` from `buildSessionContext()`; saved model is restored from `model_change` if auth is configured (session model/thinking changes restored without changing global defaults). `get_entries(since)` gives a durable client cursor across restarts.

## 5. SDK (`core/sdk.ts`, docs/sdk.md)

- `createAgentSession(options)` (in-process Node/Bun) returns `{ session, extensionsResult, modelFallbackMessage? }`. Options: `cwd`, `agentDir`, `modelRuntime`, `model`, `thinkingLevel`, `scopedModels`, `tools`/`excludeTools`/`noTools` (`"all"|"builtin"`), `customTools`, `resourceLoader`, `sessionManager`, `settingsManager`, `sessionStartEvent`.
- Defaults: `ModelRuntime` from `agentDir/auth.json` + `models.json`, `SettingsManager.create(cwd, agentDir)`, `SessionManager.create(cwd, defaultSessionDir)`, `DefaultResourceLoader` (auto-discovers resources/extensions), default tools `read,bash,edit,write`.
- `session.prompt(text, options)` resolves after the run finishes (including retries); while streaming it requires `streamingBehavior`, else throws. `steer()`, `followUp()`, `abort()`, `waitForIdle()`, `dispose()`. `session.subscribe(listener)` before prompting; `message_start/update/end`, tool events, lifecycle. `session.messages`, `session.model`, `session.thinkingLevel`, read-only `session.systemPrompt`, `getActiveToolNames()`. `SessionManager.inMemory()` for no files; `SessionManager.create/open/continueRecent`; `AgentSessionRuntime` provides `newSession()`, `switchSession()`, `fork()`, `importFromJsonl()`.
- Differences vs CLI/RPC: SDK does **not** auto-load built-in `codemode`, `tool_search`, or MCP extensions; add their factories to `DefaultResourceLoader` if needed. SDK events include cumulative streaming snapshots; RPC/JSON strip them to deltas. SDK examples use custom prompt/tools/sessions.
- Tradeoff: SDK gives direct access but runs inside ProofHound's process with shared globals/env/credentials; RPC subprocess isolates crash/state/config and is language-neutral.

## 6. Extensions, custom tools, providers, models.json, auth

### Extensions (`core/extensions/*`, docs/extensions.md)

- TypeScript modules loaded via **jiti** (no build step). Default factory: `export default function(pi: ExtensionAPI) {}` (may be async; awaited before startup, provider registrations flushed before startup model selection/`--list-models`).
- Auto-discovery: `<agentDir>/extensions/` and project `.pi/extensions/` (latter only after project trust), `settings.json` `extensions`/`packages`, or explicit `-e/--extension <path|dir>` (also `builtin:mcp`, `builtin:codemode`, etc.). `--no-extensions` disables discovery/built-ins; **explicit `-e` paths still load**.
- Security: extensions execute **inside the Pi process with full OS permissions**, can inspect prompts/tools/files/env/credentials/session; only load trusted code. `ctx.mode` (`tui|rpc|json|print`), `ctx.hasUI`.
- `ExtensionAPI`: `on(...)` events, `registerTool()`, `registerCommand()`, `registerShortcut()`, `registerFlag()`, `sendMessage()` (custom context message, optional triggerTurn/deliverAs), `sendUserMessage()`, `appendEntry()` (persisted non-LLM extension state), `appendUsage()`, `setSessionName()`, `exec()`, `getActiveTools()`, `setActiveTools()`, `getSettings()`, `registerProvider()`/`unregisterProvider()`, `registerMcpServer()`, `registerVirtualModel()`.
- Events cover: `project_trust`, `resources_discover`, `session_start/info_changed/before_switch/before_fork/before_compact/compact/compact_failed/before_tree/tree/shutdown`, `context`, `context_with_system`, `before_provider_request/headers`, `after_provider_response`, `provider_stream_event`, `before_agent_start`, `agent_start/end/before_settle/settled`, `turn_start/end`, `message_start/update/end`, `tool_execution_start/update/end`, `model_select`, `thinking_level_select`, `tool_call` (gate/mutate input), `tool_result` (modify/redact result), `user_bash`, `input` (transform/handle), `mcp_servers_change`, `ui_prompt_start/end`.
- `ExtensionContext` gives `ui`, `mode`, `hasUI`, `cwd`, `sessionManager`, `modelRegistry`, `model`, `scopedModels`, `thinkingLevel`, `isIdle()`, `isProjectTrusted()`, `signal`, `abort()`, `hasPendingMessages()`, `shutdown()`, `getContextUsage()`, `compact()`, `getSystemPrompt()`. Tool `execute()` gets `ExtensionToolContext` with `ctx.executeTool(name, args, opts)` for nested tool calls (same validation/hooks; recorded as `nestedCalls`).
- `tool_call` handlers mutate `event.input` in place; no re-validation after mutation. `tool_call`/`user_bash` errors fail closed (block). Tool `execute` errors are caught, reported to LLM as error results, and the run continues. Handler order = extension load order then registration order; gates (`block`, cancel) stop fallback.
- **Custom tool definition** (`ToolDefinition`, `defineTool`): `name`, `label`, `description`, `parameters` (TypeBox schema), optional `promptSnippet`, `promptGuidelines`, `outputSchema`, `executionMode` (`sequential|parallel`), `prepareArguments`, `expose`/`defaultActive`, `execute(toolCallId, params, signal, onUpdate, ctx)`. Return `{ content: (TextContent|ImageContent)[], details, structuredContent?, isError?, terminate?, usage? }`. Arguments validated as JSON Schema (`pi-schema`) with light coercion; TypeBox refinements/formats not all enforced. Tool result `terminate: true` only stops the batch when every finalized result in batch sets it.
- Provider registration: `pi.registerProvider(name, { baseUrl, api, apiKey, headers, compat, models, oauth, ... })` or a native `Provider` from `pi-ai`; only `baseUrl`/headers overrides preserve built-in models/catalog; supplying `models` replaces provider models. `models.json` overlays/overrides registered providers.

### `models.json` and auth

- Per-agent-dir `models.json` schema (`core/model-config.ts`, docs/models-configuration.md): `providers.<id>` with `name`, `baseUrl`, `api` (`openai-completions`, `openai-responses`, `azure-openai-responses`, `anthropic-messages`, `google-generative-ai`, `google-vertex`, `bedrock-converse-stream`, `mistral-conversations`, etc.), `apiKey`, `oauth` (`radius`), `headers`, `authHeader`, `compat`, `models[]`, `modelOverrides`. Models: `id`, `name`, `api`/`baseUrl` overrides, `reasoning`, `thinkingLevelMap`, `input`, `inputLimits`, `cost`, `promptCache`, `contextWindow` (default 128000), `maxTokens` (default 16384), `samplingParams`, `samplingParamsByThinkingLevel`, `headers`, `compat`. `modelOverrides` edits built-in/extension models by ID.
- Value resolution: `apiKey`/header values accept literal, `$NAME`/`${NAME}` env interpolation, or leading `!command` (shell command output, cached in process at request time; `$$`/`$!` escape); command values are executed by Pi. Treat `models.json` as sensitive/trusted input.
- Credential precedence (docs/models.md): runtime `--api-key` > stored `auth.json` credential > `models.json` `apiKey` > provider env vars/ambient cloud credentials. Provider extensions can define their own auth/OAuth.
- `<agentDir>/auth.json` stores API keys/OAuth credentials (`AuthStorage`, file-locked, 0600 intent); `pi auth login/logout/check/print-api-key/print-bearer-token`. Never commit/copy arbitrary host auth into task dirs.
- Built-in provider catalog is bundled in `pi-ai`; Pi may overlay newer catalog data from pi.dev. `--offline` / `PI_OFFLINE=1` disables automatic network catalog refreshes (provider inference requests still occur when prompting).

## 7. System prompt customization

- `core/system-prompt.ts` builds ordered, named sections wrapped in XML-like tags: `preamble` (untagged base instructions), `tools`, `rules`, `docs`, `addendum`, `project_context` (AGENTS.md/CLAUDE.md files), `skills`, `model`, `cwd`, plus arbitrary sections. Only `preamble`/forced prompt is plain; sections support patching on resume/compaction.
- Layers:
  1. `--system-prompt <text|path>` replaces the default base prompt (`customPrompt`, preamble); `--append-system-prompt <text|path>` is repeatable and appends addendum.
  2. `<agentDir>/SYSTEM.md` replaces default prompt; `<agentDir>/APPEND_SYSTEM.md` appends; project `.pi/SYSTEM.md`/`.pi/APPEND_SYSTEM.md` take precedence when project is trusted (trust-gated; single file, not combined).
  3. Context files `AGENTS.md`, `AGENTS.override.md`, `CLAUDE.md` load from agent dir, cwd, and ancestors **without project trust unless `--no-context-files`**. `--no-context-files` disables them.
  4. `before_agent_start` extension event exposes read-only `systemPrompt` and mutable `systemPromptOptions` (`NormalizedBuildSystemPromptOptions`: `customPrompt`, `forceSystemPrompt`, `selectedTools`, `hiddenTools`, `toolSnippets`, `toolGuidelines`, `promptGuidelines`, `appendSystemPrompt`, `sections`, `contextFiles`, `skills`, `cwd`, `model`); returning `{ systemPrompt }` replaces the complete prompt for that turn; handlers also see/mutate each other's changes in order. `context`/`context_with_system` hook the transcript before each model request.
  5. Tool descriptions/guidelines (`promptSnippet`, `promptGuidelines`) and skills contribute to prompt sections; hidden tools are omitted.
- SDK: supply system prompt via extension `before_agent_start`, resource loader (`SYSTEM.md`/`APPEND_SYSTEM.md`), or build options; `session.systemPrompt` is read-only snapshot of effective prompt. Prompt state is stored in session `SystemMessage` entries and replayed/patched on resume.

## 8. Limitations and security concerns for a pentest harness

- **No built-in permission system or sandbox.** Pi runs with the OS permissions of the user/process that launched it; there is no per-tool approval gate unless you build one with `tool_call` + UI. Project trust only gates loading project settings/resources at startup—it is **not** a runtime boundary (and `sessionDir` is read before trust resolution). Security must come from OS/container/VM isolation, dedicated user, scoped credentials, and network egress controls (docs/security.md).
- Extensions, provider code, package installers, and MCP servers run with the same permissions; any extension can execute arbitrary code and read the provider API key/environment/session files. Treat extension code as trusted, pinned, reviewed code. Prompt injection from target responses/pages/tool output is expected in pentesting; watching the transcript is not prevention.
- **No built-in multi-agent system or plan mode** (README explicitly says Pi skips sub-agents/plan mode). Multi-agent is only an example extension (`examples/extensions/subagent`) that spawns separate `pi` processes (JSON mode) with its own prompt/tool/model and concurrency caps, not core orchestration. ProofHound should own orchestration, role separation, and task scheduling itself.
- **RPC has no authentication/transport security**: stdio pipe is implicitly trusted; `bash` is an RPC command that executes shell commands *independently of enabled model tools* (it is not gated by `--no-builtin-tools`). Never forward model output or untrusted client requests to RPC `bash`. Extensions can use `ctx.ui.confirm` and block a run indefinitely in RPC if the client never replies.
- Default tools (`bash`, `read`, `edit`, `write`) are powerful and unsandboxed; `bash` supports arbitrary shell, optional `timeout` (no default timeout), detached process trees, and output truncation with temp-file spill. `--no-builtin-tools` removes them but still leaves extension/custom tools active; `--no-tools` removes extension tools too. Built-in extensions (`codemode`, `tool_search`, `mcp`) can expand reach if not disabled.
- Session JSONL files are plaintext and contain full prompts, tool args, target output, file contents, and potentially credentials. Protect/encrypt at rest and apply retention; `/share`/`/export`/`/bug` can exfiltrate transcript if invoked interactively. Compaction sends conversation history to the model provider for summarization.
- `models.json` `!command` and env interpolation can execute commands/read env; `before_provider_request`/headers hooks can inspect payloads; extension factories should not start background resources before `session_start` and must clean up in `session_shutdown`.
- RPC client failure modes: stdout interleaving/logging corrupts protocol; stopping reads stalls Pi via backpressure; missing `agent_settled` wait races; retries/compaction can follow `agent_end`; provider/model auth failures after prompt acceptance arrive as stream errors, not failed command responses.

## 9. Concrete integration design for ProofHound

Goal: use Pi as the LLM planning/execution loop while ProofHound retains all pentest tool implementations, scope enforcement, approvals, evidence, and verification. **Spawn one Pi RPC subprocess per task** with an isolated agent directory, no built-in tools, one trusted gateway extension, and persistent per-task session storage.

### Spawn contract

```text
<node> <node_modules/@earendil-works/pi-coding-agent/dist/bundle/cli.js>
  --mode rpc
  --agent-dir <dataDir>/tasks/<taskId>/pi-agent
  --session-dir <dataDir>/tasks/<taskId>/pi-sessions
  --session-id <taskId>
  --provider <providerId> --model <providerModelId> --thinking <level>
  --name <task-name>
  --no-builtin-tools
  --no-extensions -e <proofhound>/src/agent/extension.mjs
  --no-mcp --no-skills --no-prompt-templates --no-context-files
  --no-approve --offline
  --system-prompt <dataDir>/tasks/<taskId>/SYSTEM.md
  --append-system-prompt <role addendum or omit>
```

- Use `process.execPath` (Node >= 22.19) + repository `piCliPath()` (or resolve package bin); `cwd` = task workspace (a directory that exists and stays stable across resume). Do not set `--no-session` when pause/resume is required; `--session-id` creates the stable task session. If a task is truly ephemeral, add `--no-session`.
- `--no-builtin-tools` removes `read/bash/edit/write/grep/find/ls` but keeps extension/custom tools. **Do not use `--no-tools`** (it also disables gateway tools). `--no-extensions` disables auto-discovery, built-in extensions, and project/global extension packages; explicit `-e` still loads only our gateway. `--no-approve` avoids trust-gated project `.pi` resources; `--no-context-files` prevents AGENTS.md/CLAUDE.md injection from target/workspace; `--offline` prevents startup model-catalog network refreshes (LLM requests still work). Keep `--no-mcp` for defense-in-depth. Never expose RPC `bash` to the agent/task client.
- Per-task `pi-agent/` (0700, separate from host `~/.pi`): `models.json` generated from ProofHound provider config with `baseUrl`/`apiType`/`models[]` and `apiKey: "$PROOFHOUND_PROVIDER_KEY"` (or write a 0600 `auth.json`); `SYSTEM.md`/`APPEND_SYSTEM.md` for role/scope/verification instructions; no settings copied from host; no extensions except the explicit gateway path. Env whitelist: provider key, gateway URL/token, task id, minimal `PATH`; set `HOME` to a task-private directory and disable proxy/env leakage. Put gateway extension source in read-only application code, not writable workspace.

### Custom tool gateway extension

- Static, audited TypeScript/ESM loaded with `-e`. On factory load register tools via `pi.registerTool({ name, label, description, parameters: Type.Object(...), executionMode, execute(...) })`. Implement ProofHound tools (e.g. scoped HTTP request, browser action, scanner runner, `record_finding`, `verify_finding`, `finish_task`) as thin RPC/HTTP calls to ProofHound's loopback gateway with a per-task bearer token. Return `{ content:[{type:"text",text}], details, structuredContent, isError }`; honor `signal` (AbortSignal), `onUpdate` for progress, and truncate/format output for model context. Prefer `executionMode: "sequential"` for stateful target/browser tools.
- Enforce all security in the **gateway/server**, not the tool description or model: target scope allowlist (domain/IP/CIDR/port), SSRF/DNS-rebinding checks, methods/rate limits, request/body size limits, per-tool timeouts, approval state, audit log, evidence storage. Never expose a generic `shell` or arbitrary `read_file` tool; any filesystem tool must be rooted to task evidence/workspace. Tool gateway validates args again (Pi's schema validation is only model-side; `tool_call` input mutations are not revalidated).
- Use events deliberately: `tool_call` to audit/block/deny disallowed names or normalize args; `tool_result` to redact secrets from outputs; `before_agent_start` to inject current scope/phase/approval context; `session_start`/`session_shutdown` to open/close gateway connections; `input` if blocking slash commands; never rely on `ctx.ui` dialogs unless ProofHound handles `extension_ui_request` responses. Catch all tool errors and return `isError: true`; do not throw uncaught in event handlers.
- Optionally add a terminating `report_finding`/`finish` tool with `terminate: true` so a successful final result ends the batch; still treat `agent_settled` as run completion. For verifier/retest roles, spawn separate Pi processes with distinct session prefixes and tool allowlists (roles are separate agent dirs/tasks, not Pi multi-agent).

### RPC supervisor loop

- Spawn child with `stdio: ["pipe","pipe","pipe"]`; implement strict LF-only JSONL parser for stdout (buffer UTF-8, split on `\n`, strip trailing `\r`; never Node `readline`), write one JSON line per command with unique ids; drain stdout continuously and honor stdin backpressure. Log stderr separately as diagnostics, never parse it as protocol.
- Startup: wait for process alive; call `get_state` to confirm `sessionId`, `sessionFile`, `model`; verify `get_commands`/tool availability. Then send `prompt` (task prompt or resume prompt) and consume events. Track `prompt` response disposition; if `"handled"` do not await `agent_settled`; if `"queued"`, await the active run's settlement. Keep listener attached **before** sending prompt.
- Persist/stream: append every event to task event log/SSE; use `message_end` as authoritative assistant message, reconstruct live deltas from `message_update`; record `tool_execution_start/update/end` with call ids; handle `extension_ui_request` by immediately replying `{type:"extension_ui_response", id, cancelled:true}` (or route approval via ProofHound UI with a timeout; never leave pending). Handle `extension_error` and surface it. Completion = `agent_settled` for the active run (not `agent_end`); check `aborted` flag. Use `get_session_stats` for tokens/cost/context and enforce budget/time limits.
- Pause/stop: stop accepting new prompts; send `clear_queue` then `abort` (wait for response, which returns after idle); optionally wait for `agent_settled` events to flush; close stdin (EOF) or send SIGTERM once, wait grace (e.g. 5–10s), then SIGKILL. Never SIGKILL first: Pi's graceful shutdown lets it abort tools and flush the session JSONL. Record `get_state`/leaf and persist task status. On normal completion or crash, reap child and any detached bash children (Pi tracks/kills detached children on orderly shutdown; verify process group).
- Resume after pause/restart: spawn a fresh Pi process with the **same** `--agent-dir`, `--session-dir`, `--session-id` (or `--session <recorded sessionFile>`), `cwd`, and identical flags/extension path. Pi loads session entries, restores model/thinking from `model_change`/`thinking_level_change`, and replays system prompt/tool loadout; ensure gateway tools are registered before the first request and that target/approval state is rehydrated in the extension from task metadata. Verify with `get_state` (same sessionId/sessionFile), then send continuation prompt (e.g. "Resume task from the last confirmed state; inspect pending evidence and continue"). Note: a partial assistant message is not persisted (`pending` is not stored), and only finalized user/assistant/tool messages up to abort/crash are replayable; if session cwd was removed, Pi cannot continue in place—keep workspace stable or fork. Use `--fork`/RPC `new_session` only for deliberate branching, not retry.
- Use `get_entries({since: entryId})` as a durable cursor if ProofHound needs to re-import history into its own DB after a restart; `message`/`tool_execution` events plus entries give both live and authoritative views. Don't assume `get_last_assistant_text` is non-null for aborted/tool-only turns.
- Reliability: cap concurrent Pi processes, per-task wall-clock/idle timeouts, max turns/cost via `get_session_stats`, max output sizes, and restart policy. Treat unexpected child exit as task failure (or resumable if session had progress); never silently retry a partially executed pentest action without idempotency/approval checks. Consider the in-process SDK (`createAgentSession`) for unit tests only; keep RPC subprocess for production because it isolates crash state, env, credentials, extensions, and per-task config.

### Security posture summary

1. **Execution boundary**: only ProofHound's authenticated loopback gateway can touch targets; Pi has no built-in tools, no discovered extensions/MCP/skills/context files, and project trust denied. Still run Pi under an unprivileged OS user/container to contain extension or runtime bugs and to restrict filesystem/network/credentials; allow egress only to LLM provider and loopback gateway.
2. **Credentials**: provider key lives only in the Pi child env/task `models.json`/0600 `auth.json`; never reuse host `~/.pi` auth or copy secrets into tool results/system prompts. Gateway token scoped to one task and rotated per process.
3. **Untrusted content**: target/tool output is adversarial prompt-injection input; gateway enforces scope/approvals independent of model intent, tool descriptions are narrow, destructive actions require ProofHound approval state, and all tool calls/results are audited and size-capped. Scope enforcement is server-side and checked again on resume.
4. **Data**: task agent dir, session JSONL, and logs are 0700 and contain sensitive transcript data; encrypt/redact at rest as needed and apply retention. Do not enable auto-export/sharing; avoid custom `!command` in `models.json` (env interpolation only).

## 10. Key source references

- Monorepo: `package.json`, `README.md`, `LICENSE`, `packages/agent/src/{agent-loop.ts,agent.ts,types.ts}`, `packages/ai/src/types.ts`, `packages/coding-agent/src/core/{agent-session.ts,session-manager.ts,sdk.ts,system-prompt.ts,model-config.ts,model-runtime.ts,resource-loader.ts,agent-session-runtime.ts}`, `packages/coding-agent/src/core/extensions/{types.ts,loader.ts,runner.ts}`, `packages/coding-agent/src/core/tools/{bash.ts,index.ts}`, `packages/coding-agent/src/modes/rpc/{rpc-mode.ts,rpc-client.ts,rpc-types.ts,jsonl.ts}`, `packages/coding-agent/src/cli/args.ts`.
- Installed docs (`node_modules/@earendil-works/pi-coding-agent/docs/`): `rpc.md`, `rpc-commands.md`, `json.md`, `rpc-extension-ui.md`, `sdk.md`, `sessions.md`, `session-format.md`, `extensions.md`, `models.md`, `models-configuration.md`, `custom-provider.md`, `configuration.md`, `settings.md`, `security.md`, `cli.md`, `cli-integration.md`, `how-pi-works.md`, `message-types.md`.
