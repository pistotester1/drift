import { spawn, type ChildProcessWithoutNullStreams } from 'node:child_process';
import path from 'node:path';

export interface StdioMcpClientOptions {
  command: string;
  args?: string[];
  cwd?: string;
  /** Additional non-secret environment values for the controlled local MCP child; base env is scrubbed. */
  env?: Record<string, string>;
  timeoutMs?: number;
  maxMessageBytes?: number;
}

export class StdioMcpError extends Error {
  constructor(message: string, public readonly code: 'spawn' | 'timeout' | 'closed' | 'protocol' | 'rpc' | 'too_large' = 'protocol') {
    super(message);
    this.name = 'StdioMcpError';
  }
}

interface PendingRequest {
  resolve: (value: unknown) => void;
  reject: (err: Error) => void;
  timer: NodeJS.Timeout;
  method: string;
}

/**
 * Confined newline-delimited JSON-RPC 2.0 client for controlled local MCP stdio processes.
 * Safety: shell is never used, the child environment is scrubbed (only PATH/NODE_ENV + explicit non-secret
 * opts.env), stderr/stdout buffers are bounded, every request has a timeout, and close() kills the child.
 * This module is intentionally programmatic/operator-controlled and is not exposed as an agent-spawn tool.
 */
export class StdioMcpClient {
  private child: ChildProcessWithoutNullStreams | null = null;
  private nextId = 1;
  private buffer = '';
  private stderr = '';
  private pending = new Map<number, PendingRequest>();
  private closed = false;
  private readonly timeoutMs: number;
  private readonly maxMessageBytes: number;
  constructor(private readonly opts: StdioMcpClientOptions) {
    if (!opts.command || opts.command.includes('\0')) throw new StdioMcpError('command is required and must not contain NUL', 'spawn');
    this.timeoutMs = Math.min(120_000, Math.max(500, Number(opts.timeoutMs ?? 15_000) || 15_000));
    this.maxMessageBytes = Math.min(4 * 1024 * 1024, Math.max(1024, Number(opts.maxMessageBytes ?? 512 * 1024) || 512 * 1024));
  }

  get stderrPreview(): string { return this.stderr.slice(-4000); }
  get isClosed(): boolean { return this.closed; }

  async start(): Promise<void> {
    if (this.child) return;
    const childEnv: NodeJS.ProcessEnv = {
      PATH: process.env.PATH ?? '',
      ...(process.env.SYSTEMROOT ? { SYSTEMROOT: process.env.SYSTEMROOT } : {}),
      ...(process.env.PATHEXT ? { PATHEXT: process.env.PATHEXT } : {}),
      ...(process.env.NODE_ENV ? { NODE_ENV: process.env.NODE_ENV } : {}),
    };
    for (const [k, v] of Object.entries(this.opts.env ?? {})) {
      if (/^(?:.*(?:KEY|TOKEN|SECRET|PASSWORD|CREDENTIAL).*)$/i.test(k)) continue;
      if (k.includes('\0') || String(v).includes('\0')) continue;
      childEnv[k] = String(v);
    }
    const command = path.isAbsolute(this.opts.command) ? this.opts.command : this.opts.command;
    let child: ChildProcessWithoutNullStreams;
    try {
      child = spawn(command, (this.opts.args ?? []).map(String), { cwd: this.opts.cwd, env: childEnv, shell: false, stdio: ['pipe', 'pipe', 'pipe'], windowsHide: true });
    } catch (err) {
      throw new StdioMcpError(`failed to spawn MCP stdio process: ${(err as Error).message}`, 'spawn');
    }
    this.child = child;
    this.closed = false;
    await new Promise<void>((resolve, reject) => {
      const onError = (err: Error) => { cleanup(); reject(new StdioMcpError(`MCP stdio spawn error: ${err.message}`, 'spawn')); };
      const onSpawn = () => { cleanup(); resolve(); };
      const cleanup = () => { child.off('error', onError); child.off('spawn', onSpawn); };
      child.once('error', onError);
      child.once('spawn', onSpawn);
    }).catch((err) => { this.close(); throw err; });
    child.stdout.setEncoding('utf8');
    child.stderr.setEncoding('utf8');
    child.stdout.on('data', (chunk: string) => this.onStdout(chunk));
    child.stderr.on('data', (chunk: string) => { this.stderr = (this.stderr + chunk).slice(-16_384); });
    child.on('exit', (code, signal) => this.onExit(code, signal));
    child.stdin.on('error', () => undefined);
  }

  private onStdout(chunk: string): void {
    this.buffer += chunk;
    if (this.buffer.length > this.maxMessageBytes && !this.buffer.includes('\n')) {
      this.failAll(new StdioMcpError(`MCP stdio output exceeded ${this.maxMessageBytes} bytes without a newline`, 'too_large'));
      this.close();
      return;
    }
    let idx: number;
    while ((idx = this.buffer.indexOf('\n')) >= 0) {
      const line = this.buffer.slice(0, idx).replace(/\r$/, '');
      this.buffer = this.buffer.slice(idx + 1);
      if (!line.trim()) continue;
      if (Buffer.byteLength(line, 'utf8') > this.maxMessageBytes) { this.failAll(new StdioMcpError('MCP stdio message exceeds maxMessageBytes', 'too_large')); this.close(); return; }
      let msg: Record<string, unknown>;
      try { msg = JSON.parse(line) as Record<string, unknown>; } catch { continue; }
      if (typeof msg.id === 'number' && this.pending.has(msg.id)) {
        const p = this.pending.get(msg.id)!;
        this.pending.delete(msg.id);
        clearTimeout(p.timer);
        if (msg.error) p.reject(new StdioMcpError(`MCP RPC error for ${p.method}: ${String((msg.error as Record<string, unknown>).message ?? JSON.stringify(msg.error)).slice(0, 300)}`, 'rpc'));
        else p.resolve(msg.result);
      }
    }
  }

  private onExit(code: number | null, signal: NodeJS.Signals | null): void {
    const wasClosed = this.closed;
    this.closed = true;
    const msg = `MCP stdio process exited (${code ?? 'n/a'}${signal ? `, ${signal}` : ''})`;
    this.failAll(new StdioMcpError(msg, 'closed'));
    if (!wasClosed) this.child = null;
  }

  private failAll(err: Error): void {
    for (const [, p] of this.pending) { clearTimeout(p.timer); p.reject(err); }
    this.pending.clear();
  }

  async request(method: string, params: unknown = {}, timeoutMs?: number): Promise<unknown> {
    if (!this.child || this.closed) throw new StdioMcpError('MCP stdio client is not started/running', 'closed');
    const id = this.nextId++;
    const line = JSON.stringify({ jsonrpc: '2.0', id, method, params }) + '\n';
    if (Buffer.byteLength(line, 'utf8') > this.maxMessageBytes) throw new StdioMcpError('MCP request exceeds maxMessageBytes', 'too_large');
    const timeout = Math.min(120_000, Math.max(100, Number(timeoutMs ?? this.timeoutMs) || this.timeoutMs));
    return new Promise<unknown>((resolve, reject) => {
      const timer = setTimeout(() => {
        this.pending.delete(id);
        reject(new StdioMcpError(`MCP stdio request ${method} timed out after ${timeout}ms`, 'timeout'));
      }, timeout);
      timer.unref?.();
      this.pending.set(id, { resolve, reject, timer, method });
      try { this.child!.stdin.write(line); }
      catch (err) { clearTimeout(timer); this.pending.delete(id); reject(new StdioMcpError(`failed to write MCP stdin: ${(err as Error).message}`, 'closed')); }
    });
  }

  async initialize(timeoutMs?: number): Promise<Record<string, unknown>> {
    const result = await this.request('initialize', { protocolVersion: '2025-03-26', capabilities: {}, clientInfo: { name: 'drift-mcp-stdio-client', version: '0.9.2' } }, timeoutMs);
    return result && typeof result === 'object' ? result as Record<string, unknown> : {};
  }

  async listTools(timeoutMs?: number): Promise<Array<Record<string, unknown>>> {
    const result = await this.request('tools/list', {}, timeoutMs);
    const tools = result && typeof result === 'object' && Array.isArray((result as Record<string, unknown>).tools) ? (result as Record<string, unknown>).tools as unknown[] : [];
    return tools.filter((t): t is Record<string, unknown> => Boolean(t && typeof t === 'object' && !Array.isArray(t)));
  }

  async callTool(name: string, args: Record<string, unknown> = {}, timeoutMs?: number): Promise<unknown> {
    return this.request('tools/call', { name, arguments: args }, timeoutMs);
  }

  close(): void {
    this.closed = true;
    const child = this.child;
    this.child = null;
    this.failAll(new StdioMcpError('MCP stdio client closed', 'closed'));
    if (child) {
      try { child.stdin.end(); } catch { /* ignore */ }
      try { child.kill('SIGTERM'); } catch { /* ignore */ }
      const killTimer = setTimeout(() => { try { child.kill('SIGKILL'); } catch { /* ignore */ } }, 1500);
      killTimer.unref?.();
    }
  }
}
