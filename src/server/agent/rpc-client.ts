import { spawn, type ChildProcessWithoutNullStreams } from 'node:child_process';
import { StringDecoder } from 'node:string_decoder';
import fs from 'node:fs';
import { redactText } from '../crypto.js';

export interface PiRpcOptions {
  piCliPath: string;
  args: string[];
  cwd: string;
  env: NodeJS.ProcessEnv;
  stderrLogFile?: string;
  secrets?: string[];
}

interface PendingCommand {
  resolve: (value: Record<string, unknown>) => void;
  reject: (err: Error) => void;
  timer: NodeJS.Timeout;
  command: string;
}

export type PiRecord = Record<string, unknown>;

/** JSONL RPC client for Pi, following docs/rpc.md strict LF framing. */
export class PiRpcClient {
  private child: ChildProcessWithoutNullStreams | null = null;
  private readonly pending = new Map<string, PendingCommand>();
  private readonly listeners = new Set<(event: PiRecord) => void>();
  private readonly exitListeners = new Set<(code: number | null, signal: NodeJS.Signals | null) => void>();
  private decoder = new StringDecoder('utf8');
  private buffer = '';
  private seq = 0;
  private exited = false;
  exitCode: number | null = null;
  exitSignal: NodeJS.Signals | null = null;
  private readonly secrets: string[];

  constructor(private readonly opts: PiRpcOptions) {
    this.secrets = (opts.secrets ?? []).filter(Boolean);
  }

  get pid(): number | undefined {
    return this.child?.pid;
  }

  get isRunning(): boolean {
    return Boolean(this.child) && !this.exited;
  }

  start(): Promise<void> {
    return new Promise((resolve, reject) => {
      let settled = false;
      try {
        this.child = spawn(process.execPath, [this.opts.piCliPath, ...this.opts.args], {
          cwd: this.opts.cwd,
          env: this.opts.env,
          stdio: ['pipe', 'pipe', 'pipe'],
          windowsHide: true,
        });
      } catch (err) {
        reject(err as Error);
        return;
      }
      const child = this.child;
      child.stdout.on('data', (chunk: Buffer) => this.onStdout(chunk));
      child.stderr.on('data', (chunk: Buffer) => this.onStderr(chunk));
      child.stdin.on('error', () => {
        /* EPIPE after exit is expected; exit handler cleans up */
      });
      child.once('spawn', () => {
        settled = true;
        resolve();
      });
      child.once('error', (err) => {
        if (!settled) {
          settled = true;
          reject(err);
        }
        this.handleExit(null, null);
      });
      child.once('exit', (code, signal) => {
        if (!settled) {
          settled = true;
          reject(new Error(`Pi exited during startup (code ${code}, signal ${signal})`));
        }
        this.handleExit(code, signal);
      });
    });
  }

  onEvent(listener: (event: PiRecord) => void): () => void {
    this.listeners.add(listener);
    return () => this.listeners.delete(listener);
  }

  onExit(listener: (code: number | null, signal: NodeJS.Signals | null) => void): () => void {
    this.exitListeners.add(listener);
    return () => this.exitListeners.delete(listener);
  }

  private onStdout(chunk: Buffer): void {
    this.buffer += this.decoder.write(chunk);
    let idx: number;
    while ((idx = this.buffer.indexOf('\n')) >= 0) {
      let line = this.buffer.slice(0, idx);
      this.buffer = this.buffer.slice(idx + 1);
      if (line.endsWith('\r')) line = line.slice(0, -1);
      if (!line.trim()) continue;
      let record: PiRecord;
      try {
        record = JSON.parse(line) as PiRecord;
      } catch {
        this.logStderr(`[rpc] unparseable stdout line (ignored): ${line.slice(0, 300)}\n`);
        continue;
      }
      this.handleRecord(record);
    }
  }

  private handleRecord(record: PiRecord): void {
    if (record.type === 'response') {
      const id = typeof record.id === 'string' ? record.id : undefined;
      if (id && this.pending.has(id)) {
        const p = this.pending.get(id)!;
        this.pending.delete(id);
        clearTimeout(p.timer);
        if (record.success) p.resolve(record);
        else p.reject(new Error(String(record.error ?? `${p.command} failed`)));
        return;
      }
    }
    for (const listener of this.listeners) {
      try {
        listener(record);
      } catch {
        /* listener errors must not break the reader */
      }
    }
  }

  private handleExit(code: number | null, signal: NodeJS.Signals | null): void {
    if (this.exited) return;
    this.exited = true;
    this.exitCode = code;
    this.exitSignal = signal;
    // Process any trailing buffered line without a newline (best effort).
    if (this.buffer.trim()) {
      try {
        this.handleRecord(JSON.parse(this.buffer) as PiRecord);
      } catch {
        /* ignore */
      }
      this.buffer = '';
    }
    for (const [id, p] of this.pending) {
      clearTimeout(p.timer);
      p.reject(new Error(`Pi process exited before responding to ${p.command} (code ${code}, signal ${signal})`));
      this.pending.delete(id);
    }
    for (const l of this.exitListeners) {
      try {
        l(code, signal);
      } catch {
        /* ignore */
      }
    }
  }

  private onStderr(chunk: Buffer): void {
    this.logStderr(redactText(chunk.toString('utf8'), this.secrets));
  }

  private logStderr(text: string): void {
    if (!this.opts.stderrLogFile) return;
    try {
      fs.appendFileSync(this.opts.stderrLogFile, text);
    } catch {
      /* ignore */
    }
  }

  sendCommand(command: Record<string, unknown>, timeoutMs = 30000): Promise<Record<string, unknown>> {
    if (!this.child || this.exited) return Promise.reject(new Error('Pi process is not running'));
    const id = typeof command.id === 'string' ? command.id : `drift-${++this.seq}`;
    const payload = { ...command, id };
    return new Promise((resolve, reject) => {
      const cmdName = String(command.type ?? 'command');
      const timer = setTimeout(() => {
        this.pending.delete(id);
        reject(new Error(`Pi command ${cmdName} timed out after ${timeoutMs}ms`));
      }, timeoutMs);
      timer.unref?.();
      this.pending.set(id, { resolve, reject, timer, command: cmdName });
      try {
        this.child!.stdin.write(JSON.stringify(payload) + '\n');
      } catch (err) {
        clearTimeout(timer);
        this.pending.delete(id);
        reject(err as Error);
      }
    });
  }

  async getState(timeoutMs = 20000): Promise<Record<string, unknown>> {
    const res = await this.sendCommand({ type: 'get_state' }, timeoutMs);
    return (res.data ?? {}) as Record<string, unknown>;
  }

  async prompt(message: string, timeoutMs = 30000): Promise<{ disposition?: string }> {
    const res = await this.sendCommand({ type: 'prompt', message }, timeoutMs);
    return (res.data ?? {}) as { disposition?: string };
  }

  async steer(message: string, timeoutMs = 15000): Promise<void> {
    await this.sendCommand({ type: 'steer', message }, timeoutMs);
  }

  async abort(timeoutMs = 15000): Promise<void> {
    await this.sendCommand({ type: 'abort' }, timeoutMs);
  }

  /** Orderly shutdown: close stdin, then terminate if the process does not exit. */
  async close(graceMs = 3000): Promise<void> {
    const child = this.child;
    if (!child || this.exited) return;
    try {
      child.stdin.end();
    } catch {
      /* ignore */
    }
    if (await this.waitExit(graceMs)) return;
    try {
      child.kill('SIGTERM');
    } catch {
      /* ignore */
    }
    if (await this.waitExit(2000)) return;
    try {
      child.kill('SIGKILL');
    } catch {
      /* ignore */
    }
    await this.waitExit(1000);
  }

  /** Immediate termination after abort. */
  async kill(): Promise<void> {
    const child = this.child;
    if (!child || this.exited) return;
    try {
      child.stdin.end();
    } catch {
      /* ignore */
    }
    try {
      child.kill('SIGTERM');
    } catch {
      /* ignore */
    }
    if (await this.waitExit(1500)) return;
    try {
      child.kill('SIGKILL');
    } catch {
      /* ignore */
    }
    await this.waitExit(1000);
  }

  private waitExit(ms: number): Promise<boolean> {
    if (this.exited) return Promise.resolve(true);
    return new Promise((resolve) => {
      const timer = setTimeout(() => {
        off();
        resolve(false);
      }, ms);
      const off = this.onExit(() => {
        clearTimeout(timer);
        off();
        resolve(true);
      });
    });
  }
}
