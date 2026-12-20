import dns from 'node:dns/promises';
import net from 'node:net';

/** Parsed 32-bit IPv4 value. Assumes caller passed a valid dotted-quad. */
export function ipv4ToInt(ip: string): number {
  const p = ip.split('.').map(Number);
  return (((p[0] ?? 0) << 24) | ((p[1] ?? 0) << 16) | ((p[2] ?? 0) << 8) | (p[3] ?? 0)) >>> 0;
}

function ipv4InCidr(ip: string, base: string, prefix: number): boolean {
  const mask = prefix === 0 ? 0 : (0xffffffff << (32 - prefix)) >>> 0;
  return (ipv4ToInt(ip) & mask) === (ipv4ToInt(base) & mask);
}

/** Parse IPv6 into 8 16-bit groups; supports compressed form and embedded IPv4. */
export function ipv6Groups(ip: string): number[] | null {
  let input = ip.toLowerCase().trim().replace(/^\[|\]$/g, '').split('%')[0] ?? '';
  if (!net.isIPv6(input)) return null;
  const v4m = input.match(/^(.*:)(\d+\.\d+\.\d+\.\d+)$/);
  if (v4m) {
    const v = ipv4ToInt(v4m[2]);
    input = `${v4m[1]}${((v >>> 16) & 0xffff).toString(16)}:${(v & 0xffff).toString(16)}`;
  }
  const [head, tail] = input.split('::');
  const headParts = head ? head.split(':').filter((x) => x !== '') : [];
  const tailParts = tail !== undefined ? tail.split(':').filter((x) => x !== '') : [];
  const missing = 8 - (headParts.length + tailParts.length);
  const groups = [...headParts, ...Array(tail !== undefined ? Math.max(missing, 0) : 0).fill('0'), ...tailParts].map((g) => parseInt(g || '0', 16));
  return groups.length === 8 && groups.every((g) => Number.isInteger(g) && g >= 0 && g <= 0xffff) ? groups : null;
}

function ipv6InCidr(ip: string, base: string, prefix: number): boolean {
  const a = ipv6Groups(ip);
  const b = ipv6Groups(base);
  if (!a || !b) return false;
  let remaining = prefix;
  for (let i = 0; i < 8 && remaining > 0; i++) {
    const bits = Math.min(16, remaining);
    const mask = bits === 0 ? 0 : (0xffff << (16 - bits)) & 0xffff;
    if ((a[i] & mask) !== (b[i] & mask)) return false;
    remaining -= bits;
  }
  return true;
}

const PRIVATE_V4: Array<[string, number, string]> = [
  ['0.0.0.0', 8, 'this-network'],
  ['10.0.0.0', 8, 'private-rfc1918'],
  ['100.64.0.0', 10, 'carrier-grade-nat'],
  ['127.0.0.0', 8, 'loopback'],
  ['169.254.0.0', 16, 'link-local/cloud-metadata'],
  ['172.16.0.0', 12, 'private-rfc1918'],
  ['192.0.0.0', 24, 'ietf-protocol-assignments'],
  ['192.0.2.0', 24, 'documentation'],
  ['192.88.99.0', 24, '6to4-relay'],
  ['192.168.0.0', 16, 'private-rfc1918'],
  ['198.18.0.0', 15, 'benchmarking'],
  ['198.51.100.0', 24, 'documentation'],
  ['203.0.113.0', 24, 'documentation'],
  ['224.0.0.0', 4, 'multicast'],
  ['240.0.0.0', 4, 'reserved'],
  ['255.255.255.255', 32, 'broadcast'],
];

const PRIVATE_V6: Array<[string, number, string]> = [
  ['::', 128, 'unspecified'],
  ['::1', 128, 'loopback'],
  ['::ffff:0:0', 96, 'ipv4-mapped'],
  ['::ffff:0.0.0.0', 96, 'ipv4-mapped'],
  ['64:ff9b::', 96, 'nat64'],
  ['64:ff9b:1::', 48, 'local-nat64'],
  ['100::', 64, 'discard-only'],
  ['2001:db8::', 32, 'documentation'],
  ['2001:10::', 28, 'orchid'],
  ['2001:20::', 28, 'orchid-v2'],
  ['2002::', 16, '6to4'],
  ['fc00::', 7, 'unique-local'],
  ['fe80::', 10, 'link-local'],
  ['ff00::', 8, 'multicast'],
];

/**
 * Classify an IP address as public or private/reserved. IPv4-mapped IPv6 addresses
 * are unwrapped and checked as IPv4 so ::ffff:127.0.0.1 cannot bypass loopback rules.
 */
export function classifyIpAddress(raw: string): { public: boolean; category: string; address?: string } {
  const ip = String(raw ?? '').trim().replace(/^\[|\]$/g, '').split('%')[0] ?? '';
  const family = net.isIP(ip);
  if (!family) return { public: false, category: 'invalid' };
  if (family === 4) {
    for (const [base, prefix, category] of PRIVATE_V4) if (ipv4InCidr(ip, base, prefix)) return { public: false, category, address: ip };
    return { public: true, category: 'public', address: ip };
  }
  const groups = ipv6Groups(ip);
  if (!groups) return { public: false, category: 'invalid' };
  // Unwrap IPv4-mapped (::ffff:a.b.c.d) and NAT64 well-known prefix to check embedded IPv4.
  const embeddedV4 = (offset: number) => `${groups[offset]! >> 8}.${groups[offset]! & 255}.${groups[offset + 1]! >> 8}.${groups[offset + 1]! & 255}`;
  if (groups.slice(0, 5).every((g) => g === 0) && groups[5] === 0xffff) {
    const v4 = embeddedV4(6);
    const c = classifyIpAddress(v4);
    return { public: c.public, category: c.public ? 'public' : `ipv4-mapped:${c.category}`, address: ip };
  }
  if (groups[0] === 0x0064 && groups[1] === 0xff9b && groups.slice(2, 6).every((g) => g === 0)) {
    const v4 = embeddedV4(6);
    const c = classifyIpAddress(v4);
    return { public: c.public, category: c.public ? 'public' : `nat64:${c.category}`, address: ip };
  }
  for (const [base, prefix, category] of PRIVATE_V6) {
    // Skip mapped/nat64 special entries handled above except to mark category non-public.
    if (category === 'ipv4-mapped' || category === 'nat64' || category === 'local-nat64') {
      if (ipv6InCidr(ip, base, prefix)) return { public: false, category, address: ip };
      continue;
    }
    if (ipv6InCidr(ip, base, prefix)) return { public: false, category, address: ip };
  }
  return { public: true, category: 'public', address: ip };
}

export function isPublicIpAddress(ip: string): boolean {
  return classifyIpAddress(ip).public;
}

export function isPrivateOrReservedIp(ip: string): boolean {
  return !isPublicIpAddress(ip);
}

/** True if an IP (v4/v6, including mapped IPv6) falls within an ip/cidr range string. */
export function ipMatchesCidr(ip: string, cidr: string): boolean {
  const [base, prefixStr] = cidr.split('/');
  const prefix = Number(prefixStr);
  if (!base || !Number.isFinite(prefix)) return false;
  const fam = net.isIP(ip);
  const baseFam = net.isIP(base);
  if (!fam || fam !== baseFam) return false;
  if (fam === 4) return prefix >= 0 && prefix <= 32 && ipv4InCidr(ip, base, prefix);
  return prefix >= 0 && prefix <= 128 && ipv6InCidr(ip, base, prefix);
}

export interface ResolvedAddress { address: string; family: 4 | 6; category: string; public: boolean }

/** Resolve a hostname to all addresses with family/classification metadata. */
export async function resolveHostAddresses(host: string, resolver?: (host: string) => Promise<string[]>): Promise<ResolvedAddress[]> {
  const h = host.toLowerCase().replace(/^\[|\]$/g, '').replace(/\.$/, '');
  let raw: string[];
  if (net.isIP(h)) raw = [h];
  else if (resolver) raw = await resolver(h);
  else {
    const looked = await dns.lookup(h, { all: true, verbatim: false });
    raw = looked.map((x) => x.address);
  }
  const seen = new Set<string>();
  const out: ResolvedAddress[] = [];
  for (const address of raw) {
    const cleaned = String(address).trim().replace(/^\[|\]$/g, '');
    const family = net.isIP(cleaned);
    if (!family || seen.has(cleaned)) continue;
    seen.add(cleaned);
    const cls = classifyIpAddress(cleaned);
    out.push({ address: cleaned, family: family as 4 | 6, category: cls.category, public: cls.public });
  }
  return out;
}

/** Node http(s).request `lookup` implementation that only ever returns the pinned address. */
export function pinnedLookup(address: string): (hostname: string, options: unknown, callback: (...args: unknown[]) => void) => void {
  const family = net.isIP(address) === 6 ? 6 : 4;
  return ((_hostname: string, options: unknown, callback: (...args: unknown[]) => void) => {
    // http.request may invoke with a callback in the third position when options omitted.
    let cb = callback;
    let opts: { all?: boolean; family?: number } = {};
    if (typeof options === 'function') {
      cb = options as unknown as (...args: unknown[]) => void;
    } else if (typeof options === 'number') {
      opts = { family: options };
    } else if (options && typeof options === 'object') {
      opts = options as { all?: boolean; family?: number };
    }
    if (opts.all) cb(null, [{ address, family }]);
    else cb(null, address, family);
  }) as unknown as (hostname: string, options: unknown, callback: (...args: unknown[]) => void) => void;
}
