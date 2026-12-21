import net from 'node:net';
import type { PolicyRules, ScopeEntry, ScopeType } from '../shared/types.js';
import { normalizeScopeEntry } from './repositories/projects.js';
import { ipMatchesCidr, resolveHostAddresses, type ResolvedAddress } from './security/network.js';

export interface ScopeCheck {
  allowed: boolean;
  reason: string;
  matched?: ScopeEntry;
  host?: string;
  port?: number;
  protocol?: string;
  /** All addresses resolved for the host (when resolution was required). */
  addresses?: string[];
  /** Address actually validated for the connection; transports MUST connect to this exact IP. */
  pinnedAddress?: string;
  /** True when a hostname resolved only to private/reserved addresses without explicit IP scope. */
  privateAddressBlocked?: boolean;
}

export type Resolver = (host: string) => Promise<string[]>;

async function defaultResolver(host: string): Promise<string[]> {
  if (net.isIP(host)) return [host];
  const results = await resolveHostAddresses(host);
  return results.map((r) => r.address);
}

function normalizeHost(host: string): string {
  return host.toLowerCase().replace(/^\[|\]$/g, '').replace(/\.$/, '');
}

/** Kept for backwards compatibility; IPv4/IPv6 CIDR matching now lives in security/network.ts. */
export function ipInCidr(ip: string, cidr: string): boolean {
  return ipMatchesCidr(ip, cidr);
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
        const m = value.match(/^([^:]+):(\d+)$/);
        if (m) {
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

interface CachedResolution {
  ts: number;
  addresses: ResolvedAddress[];
}

export class ScopeEngine {
  readonly entries: ScopeEntry[];
  private readonly resolver: Resolver;
  private readonly ipCache = new Map<string, CachedResolution>();
  private readonly cacheTtlMs: number;
  readonly policyRules?: PolicyRules;

  constructor(entries: ScopeEntry[], resolver: Resolver = defaultResolver, opts: { cacheTtlMs?: number; policyRules?: PolicyRules } = {}) {
    this.entries = entries.map((e) => normalizeScopeEntry(e));
    this.resolver = resolver;
    // Short TTL limits rebinding windows while avoiding redundant lookups inside a request burst.
    this.cacheTtlMs = Math.max(0, opts.cacheTtlMs ?? 10_000);
    this.policyRules = opts.policyRules;
  }

  /** Program policy exclusions always override scope entries. Target content cannot expand policy. */
  private policyExclusion(rawHost: string, pathname = '/'): string | null {
    const excluded = this.policyRules?.excludedAssets ?? [];
    if (!excluded.length) return null;
    const host = normalizeHost(rawHost);
    for (const raw of excluded) {
      let patternHost = raw.trim().toLowerCase();
      let patternPath = '';
      if (/^https?:\/\//i.test(patternHost)) {
        try { const u = new URL(patternHost); patternHost = u.hostname.toLowerCase(); patternPath = u.pathname; } catch { /* keep */ }
      } else {
        patternHost = patternHost.replace(/^https?:\/\//, '').split('/')[0] ?? '';
        const slash = raw.indexOf('/', raw.indexOf('://') + 3);
        if (slash >= 0) patternPath = raw.slice(slash);
      }
      const hostMatches = patternHost.startsWith('*.') ? (host === patternHost.slice(2) || host.endsWith('.' + patternHost.slice(2))) : host === patternHost;
      if (!hostMatches) continue;
      if (!patternPath || patternPath === '/' || patternPath === '/*' || pathname === patternPath || pathname.startsWith(patternPath.replace(/\*$/, ''))) return `Policy excludes asset ${raw}`;
    }
    return null;
  }

  private async resolve(host: string): Promise<ResolvedAddress[]> {
    const key = normalizeHost(host);
    const cached = this.ipCache.get(key);
    if (cached && Date.now() - cached.ts < this.cacheTtlMs) return cached.addresses;
    try {
      const addresses = await resolveHostAddresses(key, this.resolver === defaultResolver ? undefined : this.resolver);
      this.ipCache.set(key, { ts: Date.now(), addresses });
      return addresses;
    } catch {
      // Never cache transient lookup failures as a permanent allow/deny decision.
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

  /** True if an IP address is explicitly listed (ip exact or cidr membership) with an allowed port. */
  private explicitIpAllowed(ip: string, port?: number): ScopeEntry | undefined {
    for (const entry of this.entries) {
      if (entry.type !== 'ip' && entry.type !== 'cidr') continue;
      const ok = entry.type === 'ip' ? normalizeHost(ip) === normalizeHost(entry.value) : ipMatchesCidr(ip, entry.value);
      if (ok && (port === undefined || this.portAllowed(entry, port))) return entry;
    }
    return undefined;
  }

  /**
   * Choose a validated connection address for a hostname covered by a domain/url entry.
   * Public addresses are preferred. Private/reserved addresses are ONLY accepted when an
   * explicit ip/cidr scope entry covers the resolved address (so a hostname scope cannot
   * silently reach internal networks via DNS/rebinding).
   */
  private choosePinnedForHost(host: string, addresses: ResolvedAddress[], port: number): { pinned?: string; privateBlocked?: string } {
    const explicitPrivate = addresses.find((a) => !a.public && this.explicitIpAllowed(a.address, port));
    if (explicitPrivate) return { pinned: explicitPrivate.address };
    const publicAddr = addresses.find((a) => a.public);
    if (publicAddr) return { pinned: publicAddr.address };
    const first = addresses[0];
    if (first) return { privateBlocked: `${host} resolves to private/reserved address ${first.address} (${first.category}) which is not explicitly covered by an IP/CIDR scope entry` };
    return { privateBlocked: `DNS resolution failed for ${host}` };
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
    const policyDeny = this.policyExclusion(host, u.pathname);
    if (policyDeny) return { ...base, reason: `Out of scope: ${policyDeny}`, matched: undefined };
    if (!this.entries.length) return { ...base, reason: 'No scope entries are defined' };
    let hostMatchedButPort = false;
    let privateBlockedReason = '';
    let resolutionAttempted = false;
    let resolved: ResolvedAddress[] = [];
    const ensureResolved = async (): Promise<ResolvedAddress[]> => {
      if (!resolutionAttempted) {
        resolutionAttempted = true;
        resolved = net.isIP(host) ? [{ address: host, family: net.isIP(host) as 4 | 6, category: 'explicit-ip-literal', public: true }] : await this.resolve(host);
      }
      return resolved;
    };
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
        if (net.isIP(host) || net.isIP(sHost)) {
          // The scope explicitly names an IP literal (e.g. local authorized lab).
          return { ...base, allowed: true, reason: `In scope (URL ${entry.value})`, matched: entry, addresses: [host], pinnedAddress: host };
        }
        const addrs = await ensureResolved();
        const chosen = this.choosePinnedForHost(host, addrs, port);
        if (chosen.pinned) return { ...base, allowed: true, reason: `In scope (URL ${entry.value}, pinned ${chosen.pinned})`, matched: entry, addresses: addrs.map((a) => a.address), pinnedAddress: chosen.pinned };
        if (chosen.privateBlocked) { privateBlockedReason = chosen.privateBlocked; continue; }
      }
      if (entry.type === 'domain') {
        if (!this.hostMatchesDomain(host, entry.value, entry.allowSubdomains)) continue;
        if (!this.portAllowed(entry, port)) {
          hostMatchedButPort = true;
          continue;
        }
        if (net.isIP(host)) {
          // Domain entries cannot match IP literals (normalization forbids it), but keep safe fallback.
          return { ...base, allowed: true, reason: `In scope (domain ${entry.value})`, matched: entry, addresses: [host], pinnedAddress: host };
        }
        const addrs = await ensureResolved();
        const chosen = this.choosePinnedForHost(host, addrs, port);
        if (chosen.pinned) return { ...base, allowed: true, reason: `In scope (domain ${entry.value}, pinned ${chosen.pinned})`, matched: entry, addresses: addrs.map((a) => a.address), pinnedAddress: chosen.pinned };
        if (chosen.privateBlocked) { privateBlockedReason = chosen.privateBlocked; continue; }
      }
      if (entry.type === 'ip' || entry.type === 'cidr') {
        if (net.isIP(host)) {
          const ok = entry.type === 'ip' ? host === normalizeHost(entry.value) : ipMatchesCidr(host, entry.value);
          if (ok) {
            if (this.portAllowed(entry, port)) return { ...base, allowed: true, reason: `In scope (${entry.type} ${entry.value})`, matched: entry, addresses: [host], pinnedAddress: host };
            hostMatchedButPort = true;
          }
          continue;
        }
        const addrs = await ensureResolved();
        const matched = addrs.find((a) => (entry.type === 'ip' ? a.address === normalizeHost(entry.value) : ipMatchesCidr(a.address, entry.value)));
        if (matched) {
          if (this.portAllowed(entry, port)) {
            return { ...base, allowed: true, reason: `In scope (${entry.type} ${entry.value}, resolved ${matched.address})`, matched: entry, addresses: addrs.map((a) => a.address), pinnedAddress: matched.address };
          }
          hostMatchedButPort = true;
        }
      }
    }
    if (privateBlockedReason) {
      return { ...base, allowed: false, privateAddressBlocked: true, addresses: resolved.map((a) => a.address), reason: `Out of scope: ${privateBlockedReason}` };
    }
    return {
      ...base,
      allowed: false,
      reason: hostMatchedButPort
        ? `Out of scope: ${host}:${port} matches a scope host but not an allowed port/path`
        : `Out of scope: ${host}:${port} is not covered by the task scope`,
    };
  }

  /** Check a raw TCP port target (recon port scanning, TLS, external tools) against the scope + safe DNS rules. */
  async checkHostPort(rawHost: string, port: number): Promise<ScopeCheck> {
    const host = normalizeHost(rawHost);
    const base: ScopeCheck = { allowed: false, reason: '', host, port, protocol: 'tcp' };
    const policyDeny = this.policyExclusion(host);
    if (policyDeny) return { ...base, reason: `Out of scope: ${policyDeny}` };
    if (!this.entries.length) return { ...base, reason: 'No scope entries are defined' };
    let portMismatch = false;
    let privateBlockedReason = '';
    let resolved: ResolvedAddress[] = [];
    let resolvedReady = false;
    const ensureResolved = async (): Promise<ResolvedAddress[]> => {
      if (!resolvedReady) {
        resolved = net.isIP(host) ? [{ address: host, family: net.isIP(host) as 4 | 6, category: 'explicit-ip-literal', public: true }] : await this.resolve(host);
        resolvedReady = true;
      }
      return resolved;
    };
    for (const entry of this.entries) {
      if (entry.type === 'domain') {
        if (!this.hostMatchesDomain(host, entry.value, entry.allowSubdomains)) continue;
        if (!this.portAllowed(entry, port)) {
          portMismatch = true;
          continue;
        }
        if (net.isIP(host)) return { ...base, allowed: true, reason: `In scope (domain ${entry.value})`, matched: entry, addresses: [host], pinnedAddress: host };
        const addrs = await ensureResolved();
        const chosen = this.choosePinnedForHost(host, addrs, port);
        if (chosen.pinned) return { ...base, allowed: true, reason: `In scope (domain ${entry.value}, pinned ${chosen.pinned})`, matched: entry, addresses: addrs.map((a) => a.address), pinnedAddress: chosen.pinned };
        if (chosen.privateBlocked) privateBlockedReason = chosen.privateBlocked;
      } else if (entry.type === 'url') {
        const su = new URL(entry.value);
        const sHost = normalizeHost(su.hostname);
        const sPort = su.port ? Number(su.port) : su.protocol === 'https:' ? 443 : 80;
        if (!this.hostMatchesDomain(host, sHost, entry.allowSubdomains)) continue;
        if (sPort !== port) {
          portMismatch = true;
          continue;
        }
        if (net.isIP(host) || net.isIP(sHost)) return { ...base, allowed: true, reason: `In scope (URL ${entry.value})`, matched: entry, addresses: [host], pinnedAddress: host };
        const addrs = await ensureResolved();
        const chosen = this.choosePinnedForHost(host, addrs, port);
        if (chosen.pinned) return { ...base, allowed: true, reason: `In scope (URL ${entry.value}, pinned ${chosen.pinned})`, matched: entry, addresses: addrs.map((a) => a.address), pinnedAddress: chosen.pinned };
        if (chosen.privateBlocked) privateBlockedReason = chosen.privateBlocked;
      } else {
        if (net.isIP(host)) {
          const ok = entry.type === 'ip' ? host === normalizeHost(entry.value) : ipMatchesCidr(host, entry.value);
          if (!ok) continue;
          if (this.portAllowed(entry, port)) return { ...base, allowed: true, reason: `In scope (${entry.type} ${entry.value})`, matched: entry, addresses: [host], pinnedAddress: host };
          portMismatch = true;
        } else {
          const addrs = await ensureResolved();
          const matched = addrs.find((a) => (entry.type === 'ip' ? a.address === normalizeHost(entry.value) : ipMatchesCidr(a.address, entry.value)));
          if (!matched) continue;
          if (this.portAllowed(entry, port)) return { ...base, allowed: true, reason: `In scope (${entry.type} ${entry.value}, resolved ${matched.address})`, matched: entry, addresses: addrs.map((a) => a.address), pinnedAddress: matched.address };
          portMismatch = true;
        }
      }
    }
    if (privateBlockedReason) return { ...base, allowed: false, privateAddressBlocked: true, addresses: resolved.map((a) => a.address), reason: `Out of scope: ${privateBlockedReason}` };
    return {
      ...base,
      allowed: false,
      reason: portMismatch ? `Out of scope: port ${port} on ${host} is not allowed` : `Out of scope: ${host}:${port} is not covered by the task scope`,
    };
  }

  /** Host-level authorization for DNS-only actions (does not grant connection permission). */
  async checkHost(rawHost: string): Promise<ScopeCheck> {
    const host = normalizeHost(rawHost);
    const base: ScopeCheck = { allowed: false, reason: '', host };
    const policyDeny = this.policyExclusion(host);
    if (policyDeny) return { ...base, reason: `Out of scope: ${policyDeny}` };
    for (const entry of this.entries) {
      if (entry.type === 'domain' && this.hostMatchesDomain(host, entry.value, entry.allowSubdomains)) return { ...base, allowed: true, reason: 'In scope', matched: entry };
      if (entry.type === 'url') {
        const su = new URL(entry.value);
        if (this.hostMatchesDomain(host, normalizeHost(su.hostname), entry.allowSubdomains)) return { ...base, allowed: true, reason: 'In scope', matched: entry };
      }
      if (entry.type === 'ip' && host === normalizeHost(entry.value)) return { ...base, allowed: true, reason: 'In scope', matched: entry };
      if (entry.type === 'cidr') {
        const addresses = net.isIP(host) ? [{ address: host }] : await this.resolve(host);
        const match = addresses.find((a) => ipMatchesCidr(a.address, entry.value));
        if (match) return { ...base, allowed: true, reason: 'In scope', matched: entry, pinnedAddress: match.address, addresses: addresses.map((a) => a.address) };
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
