import dns from 'node:dns/promises';
import net from 'node:net';
import type { ScopeEntry, ScopeType } from '../shared/types.js';
import { normalizeScopeEntry } from './repositories/projects.js';

export interface ScopeCheck {
  allowed: boolean;
  reason: string;
  matched?: ScopeEntry;
  host?: string;
  port?: number;
  protocol?: string;
}

export type Resolver = (host: string) => Promise<string[]>;

async function defaultResolver(host: string): Promise<string[]> {
  if (net.isIP(host)) return [host];
  const results = await dns.lookup(host, { all: true, verbatim: false });
  return results.map((r) => r.address);
}

function normalizeHost(host: string): string {
  return host.toLowerCase().replace(/^\[|\]$/g, '').replace(/\.$/, '');
}

function ipv4ToBigInt(ip: string): bigint {
  const parts = ip.split('.').map(Number);
  return (BigInt(parts[0]) << 24n) | (BigInt(parts[1]) << 16n) | (BigInt(parts[2]) << 8n) | BigInt(parts[3]);
}

function ipv6ToBigInt(ip: string): bigint {
  let input = ip.toLowerCase();
  // Handle embedded IPv4 tail (e.g. ::ffff:127.0.0.1)
  const v4match = input.match(/^(.*:)(\d+\.\d+\.\d+\.\d+)$/);
  if (v4match) {
    const n = ipv4ToBigInt(v4match[2]);
    input = v4match[1] + ((n >> 16n) & 0xffffn).toString(16) + ':' + (n & 0xffffn).toString(16);
  }
  const [head, tail] = input.split('::');
  const headParts = head ? head.split(':').filter(Boolean) : [];
  const tailParts = tail !== undefined ? tail.split(':').filter(Boolean) : [];
  const missing = 8 - (headParts.length + tailParts.length);
  const groups = [...headParts, ...Array(tail !== undefined ? Math.max(missing, 0) : 0).fill('0'), ...tailParts];
  let value = 0n;
  for (const g of groups) value = (value << 16n) + BigInt(parseInt(g || '0', 16));
  return value;
}

export function ipInCidr(ip: string, cidr: string): boolean {
  const [range, prefixStr] = cidr.split('/');
  const prefix = Number(prefixStr);
  const family = net.isIP(ip);
  const rangeFamily = net.isIP(range);
  if (!family || family !== rangeFamily) return false;
  if (family === 4) {
    const mask = prefix === 0 ? 0n : (~0n << BigInt(32 - prefix)) & 0xffffffffn;
    return (ipv4ToBigInt(ip) & mask) === (ipv4ToBigInt(range) & mask);
  }
  const mask = prefix === 0 ? 0n : (~0n << BigInt(128 - prefix)) & ((1n << 128n) - 1n);
  return (ipv6ToBigInt(ip) & mask) === (ipv6ToBigInt(range) & mask);
}

/** Parse human-friendly target/scope lines into scope entries. */
export function parseScopeSpec(input: string): ScopeEntry[] {
  const out: ScopeEntry[] = [];
  for (const rawLine of input.split(/\r?\n/)) {
    const line = rawLine.replace(/\s+#.*$/, '').trim();
    if (!line || line.startsWith('#')) continue;
    const tokens = line.split(/\s+/);
    let type: ScopeType | undefined;
    let value = '';
    let allowSubdomains = false;
    let ports = '';
    if (['domain', 'url', 'ip', 'cidr'].includes(tokens[0].toLowerCase())) {
      type = tokens[0].toLowerCase() as ScopeType;
      value = tokens[1] ?? '';
      let i = 2;
      while (i < tokens.length) {
        const t = tokens[i].toLowerCase();
        if (t === 'subdomains' || t === 'subdomains=true' || t === 'wildcard') allowSubdomains = true;
        else if (t === 'ports' || t === 'port') {
          ports = tokens[i + 1] ?? '';
          i++;
        } else if (t.startsWith('ports=')) ports = tokens[i].slice(6);
        else throw new Error(`Unexpected token "${tokens[i]}" in scope line: ${line}`);
        i++;
      }
    } else {
      value = tokens[0];
      const rest = tokens.slice(1);
      if (/^https?:\/\//i.test(value)) {
        type = 'url';
        ports = parsePortToken(rest);
      } else if (/^\*\./.test(value)) {
        type = 'domain';
        value = value.slice(2);
        allowSubdomains = true;
        ports = parsePortToken(rest);
      } else if (value.includes('/') && /^\d/.test(value)) {
        type = 'cidr';
        ports = parsePortToken(rest);
      } else if (net.isIP(value.replace(/^\[|\]$/g, ''))) {
        type = 'ip';
        ports = parsePortToken(rest);
      } else if (/^[a-z0-9.-]+(:\d+)?$/i.test(value)) {
        // host or host:port shorthand
        const m = value.match(/^([^:]+):(\d+)$/);
        if (m) {
          // host:port shorthand has no scheme: preserve both scheme freedom via domain + port restriction
          type = 'domain';
          value = m[1];
          ports = m[2];
        } else {
          type = 'domain';
          allowSubdomains = value.startsWith('*.');
          if (allowSubdomains) value = value.slice(2);
          ports = parsePortToken(rest);
        }
      } else {
        throw new Error(`Cannot parse scope line: ${line}`);
      }
    }
    if (!value) throw new Error(`Missing value in scope line: ${line}`);
    out.push(normalizeScopeEntry({ type, value, allowSubdomains, ports }));
  }
  return out;
}

function parsePortToken(tokens: string[]): string {
  for (let i = 0; i < tokens.length; i++) {
    const t = tokens[i].toLowerCase();
    if (t === 'ports' || t === 'port') return tokens[i + 1] ?? '';
    if (t.startsWith('ports=')) return tokens[i].slice(6);
  }
  return '';
}

export class ScopeEngine {
  readonly entries: ScopeEntry[];
  private readonly resolver: Resolver;
  private readonly ipCache = new Map<string, string[]>();

  constructor(entries: ScopeEntry[], resolver: Resolver = defaultResolver) {
    this.entries = entries.map((e) => normalizeScopeEntry(e));
    this.resolver = resolver;
  }

  private async resolve(host: string): Promise<string[]> {
    const key = normalizeHost(host);
    const cached = this.ipCache.get(key);
    if (cached) return cached;
    try {
      const ips = await this.resolver(key);
      this.ipCache.set(key, ips);
      return ips;
    } catch {
      this.ipCache.set(key, []);
      return [];
    }
  }

  private portAllowed(entry: ScopeEntry, port: number): boolean {
    if (!entry.ports) return true;
    return entry.ports.split(',').map(Number).includes(port);
  }

  private hostMatchesDomain(host: string, domain: string, allowSubdomains: boolean): boolean {
    const h = normalizeHost(host);
    const d = normalizeHost(domain);
    return h === d || (allowSubdomains && h.endsWith('.' + d));
  }

  async checkUrl(rawUrl: string): Promise<ScopeCheck> {
    let u: URL;
    try {
      u = new URL(rawUrl);
    } catch {
      return { allowed: false, reason: `Invalid URL: ${rawUrl}` };
    }
    if (!['http:', 'https:'].includes(u.protocol)) {
      return { allowed: false, reason: `Unsupported protocol: ${u.protocol}`, host: normalizeHost(u.hostname) };
    }
    const host = normalizeHost(u.hostname);
    const protocol = u.protocol.replace(':', '');
    const port = u.port ? Number(u.port) : protocol === 'https' ? 443 : 80;
    const base: ScopeCheck = { allowed: false, reason: '', host, port, protocol };
    if (!this.entries.length) return { ...base, reason: 'No scope entries are defined' };
    let hostMatchedButPort = false;
    let ipCandidates: string[] | null = null;
    for (const entry of this.entries) {
      if (entry.type === 'url') {
        const su = new URL(entry.value);
        const sHost = normalizeHost(su.hostname);
        const sProto = su.protocol.replace(':', '');
        const sPort = su.port ? Number(su.port) : sProto === 'https' ? 443 : 80;
        if (sProto !== protocol) continue;
        if (sPort !== port) continue;
        const hostOk = this.hostMatchesDomain(host, sHost, entry.allowSubdomains);
        if (!hostOk) continue;
        const prefix = su.pathname === '/' ? '/' : su.pathname.replace(/\/+$/, '');
        const pathOk = prefix === '/' || u.pathname === prefix || u.pathname.startsWith(prefix + '/') || u.pathname === prefix + '/';
        if (!pathOk) {
          hostMatchedButPort = true;
          continue;
        }
        return { ...base, allowed: true, reason: `In scope (URL ${entry.value})`, matched: entry };
      }
      if (entry.type === 'domain') {
        if (!this.hostMatchesDomain(host, entry.value, entry.allowSubdomains)) continue;
        if (this.portAllowed(entry, port)) return { ...base, allowed: true, reason: `In scope (domain ${entry.value})`, matched: entry };
        hostMatchedButPort = true;
        continue;
      }
      if (entry.type === 'ip' || entry.type === 'cidr') {
        if (!this.portAllowed(entry, port)) {
          // only mark port issue if host actually matches the IP rule below
        }
        if (net.isIP(host)) {
          const ok = entry.type === 'ip' ? host === normalizeHost(entry.value) : ipInCidr(host, entry.value);
          if (ok) {
            if (this.portAllowed(entry, port)) return { ...base, allowed: true, reason: `In scope (${entry.type} ${entry.value})`, matched: entry };
            hostMatchedButPort = true;
          }
          continue;
        }
        if (ipCandidates === null) ipCandidates = await this.resolve(host);
        const matchedIp = ipCandidates.find((ip) => (entry.type === 'ip' ? ip === normalizeHost(entry.value) : ipInCidr(ip, entry.value)));
        if (matchedIp) {
          if (this.portAllowed(entry, port)) return { ...base, allowed: true, reason: `In scope (${entry.type} ${entry.value}, resolved ${matchedIp})`, matched: entry };
          hostMatchedButPort = true;
        }
      }
    }
    return {
      ...base,
      allowed: false,
      reason: hostMatchedButPort
        ? `Out of scope: ${host}:${port} matches a scope host but not an allowed port/path`
        : `Out of scope: ${host}:${port} is not covered by the task scope`,
    };
  }

  /** Check a raw TCP port target (recon port scanning) against the scope. */
  async checkHostPort(rawHost: string, port: number): Promise<ScopeCheck> {
    const host = normalizeHost(rawHost);
    const base: ScopeCheck = { allowed: false, reason: '', host, port, protocol: 'tcp' };
    if (!this.entries.length) return { ...base, reason: 'No scope entries are defined' };
    let portMismatch = false;
    let ips: string[] | null = null;
    for (const entry of this.entries) {
      if (entry.type === 'domain') {
        if (!this.hostMatchesDomain(host, entry.value, entry.allowSubdomains)) continue;
        if (this.portAllowed(entry, port)) return { ...base, allowed: true, reason: `In scope (domain ${entry.value})`, matched: entry };
        portMismatch = true;
      } else if (entry.type === 'url') {
        const su = new URL(entry.value);
        const sHost = normalizeHost(su.hostname);
        const sPort = su.port ? Number(su.port) : su.protocol === 'https:' ? 443 : 80;
        if (!this.hostMatchesDomain(host, sHost, entry.allowSubdomains)) continue;
        if (sPort === port) return { ...base, allowed: true, reason: `In scope (URL ${entry.value})`, matched: entry };
        portMismatch = true;
      } else {
        if (!net.isIP(host)) {
          if (ips === null) ips = await this.resolve(host);
        }
        const candidates = net.isIP(host) ? [host] : ips ?? [];
        const matched = candidates.some((ip) => (entry.type === 'ip' ? ip === normalizeHost(entry.value) : ipInCidr(ip, entry.value)));
        if (!matched) continue;
        if (this.portAllowed(entry, port)) return { ...base, allowed: true, reason: `In scope (${entry.type} ${entry.value})`, matched: entry };
        portMismatch = true;
      }
    }
    return {
      ...base,
      allowed: false,
      reason: portMismatch ? `Out of scope: port ${port} on ${host} is not allowed` : `Out of scope: ${host}:${port} is not covered by the task scope`,
    };
  }

  async checkHost(rawHost: string): Promise<ScopeCheck> {
    const host = normalizeHost(rawHost);
    // Host-level checks (DNS lookups) are allowed when any entry covers the host (any port or the entry's port).
    const base: ScopeCheck = { allowed: false, reason: '', host };
    for (const entry of this.entries) {
      if (entry.type === 'domain' && this.hostMatchesDomain(host, entry.value, entry.allowSubdomains)) return { ...base, allowed: true, reason: 'In scope', matched: entry };
      if (entry.type === 'url') {
        const su = new URL(entry.value);
        if (this.hostMatchesDomain(host, normalizeHost(su.hostname), entry.allowSubdomains)) return { ...base, allowed: true, reason: 'In scope', matched: entry };
      }
      if (entry.type === 'ip' && host === normalizeHost(entry.value)) return { ...base, allowed: true, reason: 'In scope', matched: entry };
      if (entry.type === 'cidr') {
        const candidates = net.isIP(host) ? [host] : await this.resolve(host);
        if (candidates.some((ip) => ipInCidr(ip, entry.value))) return { ...base, allowed: true, reason: 'In scope', matched: entry };
      }
    }
    return { ...base, allowed: false, reason: `Out of scope: ${host} is not covered by the task scope` };
  }

  describe(): string[] {
    return this.entries.map((e) => {
      const bits: string[] = [e.type, e.value];
      if (e.allowSubdomains) bits.push('subdomains');
      if (e.ports) bits.push(`ports ${e.ports}`);
      return bits.join(' ');
    });
  }
}
