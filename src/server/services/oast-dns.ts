import dgram from 'node:dgram';
import { buildDnsResponse, DNS_MAX_QUERY_BYTES, parseDnsQuery, type ParsedDnsQuery } from './dns-wire.js';

export interface DnsResponderDecision {
  rcode: number;
  ip?: string;
  ttl?: number;
}

export interface DnsResponderStatus {
  running: boolean;
  host: string;
  port: number | null;
  socketFamily: 'udp4' | 'udp6' | null;
  queriesReceived: number;
  malformedDropped: number;
  oversizedDropped: number;
  sendErrors: number;
  lastError: string;
}

export type DnsQueryHandler = (query: ParsedDnsQuery, sourceIp: string, sourcePort: number) => DnsResponderDecision;

/**
 * Minimal authoritative-mode UDP DNS responder. It answers only queries for valid collaborator
 * tokens (delegated by the handler), never recurses or forwards upstream, returns only a fixed
 * configured IP address, drops malformed/oversized packets safely and enforces a datagram size limit.
 */
export class DnsResponder {
  private socket: dgram.Socket | null = null;
  private status: DnsResponderStatus = {
    running: false, host: '', port: null, socketFamily: null,
    queriesReceived: 0, malformedDropped: 0, oversizedDropped: 0, sendErrors: 0, lastError: '',
  };

  constructor(private readonly handler: DnsQueryHandler) {}

  getStatus(): DnsResponderStatus {
    return { ...this.status };
  }

  async start(host: string, port: number, opts: { bindTimeoutMs?: number } = {}): Promise<{ host: string; port: number; socketFamily: 'udp4' | 'udp6' }> {
    if (this.socket) await this.stop();
    const family: 'udp4' | 'udp6' = String(host).includes(':') ? 'udp6' : 'udp4';
    const socket = dgram.createSocket({ type: family, reuseAddr: false });
    const timeoutMs = Math.max(250, Math.min(5000, Number(opts.bindTimeoutMs ?? 2500) || 2500));
    await new Promise<void>((resolve, reject) => {
      let settled = false;
      const timer = setTimeout(() => {
        if (settled) return;
        settled = true;
        try { socket.close(); } catch { /* ignore */ }
        reject(new Error(`DNS responder bind timed out after ${timeoutMs}ms (${host}:${port})`));
      }, timeoutMs);
      timer.unref?.();
      const onError = (err: Error) => {
        if (settled) return;
        settled = true;
        clearTimeout(timer);
        try { socket.close(); } catch { /* ignore */ }
        const msg = (err as NodeJS.ErrnoException).code ? `${(err as NodeJS.ErrnoException).code}: ${err.message}` : err.message;
        reject(new Error(`DNS responder bind failed on ${host}:${port} (${msg})`));
      };
      socket.once('error', onError);
      socket.once('listening', () => {
        if (settled) return;
        settled = true;
        clearTimeout(timer);
        socket.removeListener('error', onError);
        resolve();
      });
      try { socket.bind({ port, address: host, exclusive: true }); } catch (err) { onError(err as Error); }
    });
    const addr = socket.address();
    const actualPort = typeof addr === 'object' && addr ? addr.port : port;
    this.socket = socket;
    this.status = {
      running: true, host, port: actualPort, socketFamily: family,
      queriesReceived: 0, malformedDropped: 0, oversizedDropped: 0, sendErrors: 0, lastError: '',
    };
    socket.on('message', (msg: Buffer, rinfo: dgram.RemoteInfo) => this.handleMessage(socket, msg, rinfo));
    socket.on('error', (err: Error) => {
      this.status.lastError = err.message;
      this.status.running = false;
      try { socket.close(); } catch { /* ignore */ }
      if (this.socket === socket) this.socket = null;
    });
    return { host, port: actualPort, socketFamily: family };
  }

  private handleMessage(socket: dgram.Socket, msg: Buffer, rinfo: dgram.RemoteInfo): void {
    if (!Buffer.isBuffer(msg) || msg.length > DNS_MAX_QUERY_BYTES) {
      this.status.oversizedDropped += 1;
      return;
    }
    const parsed = parseDnsQuery(msg);
    if (!parsed.ok) {
      this.status.malformedDropped += 1;
      return;
    }
    this.status.queriesReceived += 1;
    const sourceIp = String(rinfo.address ?? '').replace(/^::ffff:/, '');
    let decision: DnsResponderDecision;
    try {
      decision = this.handler(parsed.query, sourceIp, Number(rinfo.port ?? 0));
    } catch {
      decision = { rcode: 2 }; // SERVFAIL on internal error, never crash the responder
    }
    let response: Buffer;
    try {
      response = buildDnsResponse(parsed.query, msg, decision);
    } catch {
      response = buildDnsResponse(parsed.query, msg, { rcode: 2 });
    }
    try {
      socket.send(response, 0, response.length, rinfo.port, rinfo.address, (err) => {
        if (err) this.status.sendErrors += 1;
      });
    } catch {
      this.status.sendErrors += 1;
    }
  }

  async stop(): Promise<void> {
    const socket = this.socket;
    this.socket = null;
    this.status.running = false;
    if (!socket) return;
    await new Promise<void>((resolve) => {
      const timer = setTimeout(() => resolve(), 1000);
      timer.unref?.();
      try {
        socket.close(() => { clearTimeout(timer); resolve(); });
      } catch {
        clearTimeout(timer);
        resolve();
      }
    });
  }
}
