import readline from 'node:readline';
import { pc } from './render.js';
import { VERSION } from '../shared/types.js';

export type CommandExecutor = (argv: string[]) => Promise<void>;

function tokenize(line: string): string[] {
  const out: string[] = [];
  let cur = '';
  let quote: '"' | "'" | null = null;
  let escaped = false;
  for (const ch of line) {
    if (escaped) {
      cur += ch;
      escaped = false;
      continue;
    }
    if (ch === '\\' && quote !== "'") {
      escaped = true;
      continue;
    }
    if (quote) {
      if (ch === quote) quote = null;
      else cur += ch;
      continue;
    }
    if (ch === '"' || ch === "'") {
      quote = ch;
      continue;
    }
    if (/\s/.test(ch)) {
      if (cur) {
        out.push(cur);
        cur = '';
      }
      continue;
    }
    cur += ch;
  }
  if (cur || quote) out.push(cur);
  return out;
}

const HELP = `
${pc.bold('DRIFT interactive console')} — the full CLI is available without typing "drift".

${pc.bold('Context')}
  use task <id>             select a task for shortcuts (show, watch, pause, resume, stop, cancel, findings, report)
  use finding <id>          select a finding for "finding" and "retest"
  use clear                 clear context
  context                   show current context

${pc.bold('Shortcuts')}
  show                      show selected task (details, scope, checkpoints, pending approvals)
  watch                     live-watch selected task (Ctrl+C returns to the console)
  logs [-f]                 show recent logs (or follow) for selected task
  pause | resume | stop | cancel | restart     control selected task
  findings [filters]        list findings for selected task (e.g. findings --verification confirmed)
  finding [<id>]            show a finding (selected/first arg)
  retest [<finding>] [--notes "…"] [--no-start]   request a vulnerability retest
  report [--format all]     generate reports for selected task
  findings list | tasks list | projects list | providers list | approvals list | reports list | ...
  any other DRIFT command works directly (type the words after "drift").
  help                      this help
  exit | quit               leave the console

${pc.bold('Typical flow')}
  providers list                          → find your TokenRouter provider id
  providers set-key <id>                  → paste key (hidden) or use --key-stdin
  projects create "Client Lab"            → create a project
  tasks create --project <id> --title "Web lab" --target http://127.0.0.1:3000 --authorized --authorization-note "Owned lab" --start
  use task <id>                           → watch / pause / resume / stop / cancel / restart
  findings --task <id>                    → inspect, retest, triage
  reports create --task <id> --format all → export Markdown / HTML / JSON
`;

export async function runRepl(executor: CommandExecutor): Promise<void> {
  process.stdout.write(`\n${pc.bold(pc.cyan('DRIFT'))} ${pc.dim('v' + VERSION)} interactive console. Type ${pc.bold('help')} for commands, ${pc.bold('exit')} to quit.\n\n`);
  const rl = readline.createInterface({ input: process.stdin, output: process.stdout, prompt: pc.cyan('drift> '), terminal: true, historySize: 500, removeHistoryDuplicates: true });
  let taskId = '';
  let findingId = '';
  const prompt = () => {
    rl.setPrompt(taskId ? pc.cyan(`drift${findingId ? ` [${findingId}]` : ''}${taskId ? ` [${taskId.slice(0, 12)}]` : ''}> `) : pc.cyan('drift> '));
    rl.prompt();
  };
  rl.prompt();
  for await (const rawLine of rl) {
    const line = rawLine.trim();
    if (!line) {
      rl.prompt();
      continue;
    }
    if (line === 'exit' || line === 'quit') {
      rl.close();
      break;
    }
    try {
      if (line === 'help' || line === '?') {
        process.stdout.write(HELP + '\n');
        rl.prompt();
        continue;
      }
      if (line === 'context') {
        process.stdout.write(`  task:    ${taskId || '—'}\n  finding: ${findingId || '—'}\n\n`);
        rl.prompt();
        continue;
      }
      const tokens = tokenize(line);
      if (tokens[0] === 'use') {
        if (tokens[1] === 'task' && tokens[2]) taskId = tokens[2];
        else if (tokens[1] === 'finding' && tokens[2]) findingId = tokens[2];
        else if (tokens[1] === 'clear' || !tokens[1]) {
          taskId = '';
          findingId = '';
        } else {
          process.stdout.write('Usage: use task <id> | use finding <id> | use clear\n');
          rl.prompt();
          continue;
        }
        process.stdout.write(`  task:    ${taskId || '—'}\n  finding: ${findingId || '—'}\n\n`);
        rl.prompt();
        continue;
      }
      let argv: string[] | null = null;
      const cmd = tokens[0];
      const rest = tokens.slice(1);
      const needTask = () => {
        if (!taskId) {
          process.stderr.write('No task selected. Use: use task <id>\n');
          return false;
        }
        return true;
      };
      if (cmd === 'show') argv = needTask() ? ['tasks', 'show', taskId, ...rest] : null;
      else if (cmd === 'watch') argv = needTask() ? ['tasks', 'watch', taskId, ...rest] : null;
      else if (cmd === 'logs') argv = needTask() ? ['tasks', 'logs', taskId, ...rest] : null;
      else if (['pause', 'resume', 'stop', 'cancel'].includes(cmd)) argv = needTask() ? ['tasks', cmd, taskId, ...rest] : null;
      else if (cmd === 'restart') argv = needTask() ? ['tasks', 'restart', taskId, ...rest] : null;
      else if (cmd === 'findings') {
        const sub = rest[0] && !rest[0].startsWith('-') ? rest[0] : '';
        if (['list', 'show', 'retest', 'update', 'delete', 'evidence', 'integrity'].includes(sub)) argv = ['findings', ...rest];
        else argv = taskId && !rest.some((r) => r === '--task' || r.startsWith('--project') || r === '--all') ? ['findings', 'list', '--task', taskId, ...rest] : ['findings', 'list', ...rest];
      }
      else if (cmd === 'finding') {
        const id = rest[0] && !rest[0].startsWith('-') ? rest[0] : findingId || '';
        if (!id) process.stderr.write('No finding selected. Usage: finding <finding-id> or use finding <id>\n');
        else argv = ['findings', 'show', id, ...rest.slice(rest[0] && !rest[0].startsWith('-') ? 1 : 0)];
      } else if (cmd === 'retest') {
        const id = rest[0] && !rest[0].startsWith('-') ? rest[0] : findingId || '';
        if (!id) process.stderr.write('No finding selected. Usage: retest <finding-id> [--notes "..."] [--no-start]\n');
        else argv = ['findings', 'retest', id, ...rest.slice(rest[0] && !rest[0].startsWith('-') ? 1 : 0)];
      } else if (cmd === 'report') argv = needTask() ? ['reports', 'create', '--task', taskId, ...(rest.length ? rest : ['--format', 'all'])] : null;
      else if (cmd === 'approve' || cmd === 'deny') {
        if (!rest[0]) process.stderr.write(`Usage: ${cmd} <approval-id> [--note "..."]\n`);
        else argv = ['approvals', cmd, rest[0], ...rest.slice(1)];
      } else argv = tokens;
      if (argv) {
        await executor(argv);
        process.stdout.write('\n');
      }
    } catch (err) {
      process.stderr.write(pc.red(`Error: ${(err as Error).message}\n`));
    }
    rl.prompt();
  }
  void prompt;
}
