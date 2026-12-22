/**
 * Minimal RFC 1035 DNS wire codec for the authoritative OAST DNS collaborator.
 * Only standard queries (QR=0, opcode=0, one question) are accepted. The responder never
 * forwards queries upstream and only returns the operator-configured fixed IP address.
 */

export interface ParsedDnsQuery {
  id: number;
  flags: number;
  qname: string;
  qtype: number;
  qclass: number;
  questionEnd: number;
}

export type ParseDnsQueryResult =
  | { ok: true; query: ParsedDnsQuery }
  | { ok: false; error: string };

export const DNS_MAX_QUERY_BYTES = 4096;
export const DNS_MAX_RESPONSE_BYTES = 512;

const QTYPE_NAMES: Record<number, string> = {
  1: 'A', 2: 'NS', 5: 'CNAME', 6: 'SOA', 12: 'PTR', 15: 'MX', 16: 'TXT', 28: 'AAAA', 33: 'SRV', 35: 'NAPTR', 43: 'DS', 46: 'RRSIG', 48: 'DNSKEY', 64: 'SVCB', 65: 'HTTPS', 255: 'ANY',
};

export function dnsQtypeName(qtype: number): string {
  return QTYPE_NAMES[qtype] ?? `TYPE${qtype}`;
}

function isValidLabel(label: string): boolean {
  if (!label || label.length > 63) return false;
  return /^[a-z0-9_][a-z0-9_-]*$/i.test(label) && !label.endsWith('-');
}

export function normalizeDnsName(name: string): string {
  return String(name ?? '').trim().toLowerCase().replace(/\.+$/g, '');
}

export function parseDnsQuery(msg: Buffer): ParseDnsQueryResult {
  if (!Buffer.isBuffer(msg)) return { ok: false, error: 'packet is not a buffer' };
  if (msg.length < 12) return { ok: false, error: 'packet shorter than DNS header' };
  if (msg.length > DNS_MAX_QUERY_BYTES) return { ok: false, error: `packet exceeds ${DNS_MAX_QUERY_BYTES} byte limit` };
  const id = msg.readUInt16BE(0);
  const flags = msg.readUInt16BE(2);
  if ((flags & 0x8000) !== 0) return { ok: false, error: 'packet is a DNS response, not a query' };
  const opcode = (flags >> 11) & 0x0f;
  if (opcode !== 0) return { ok: false, error: `unsupported DNS opcode ${opcode}` };
  const qdcount = msg.readUInt16BE(4);
  const ancount = msg.readUInt16BE(6);
  const nscount = msg.readUInt16BE(8);
  const arcount = msg.readUInt16BE(10);
  if (qdcount !== 1) return { ok: false, error: 'exactly one question is required' };
  if (ancount !== 0 || nscount !== 0) return { ok: false, error: 'query cannot contain answer/authority records' };
  if (arcount > 8) return { ok: false, error: 'too many additional records' };
  let off = 12;
  const labels: string[] = [];
  let wireLength = 0;
  let terminated = false;
  while (off < msg.length) {
    const len = msg[off]!;
    if (len === 0) { off += 1; terminated = true; break; }
    if ((len & 0xc0) !== 0) return { ok: false, error: 'compressed names are not accepted in questions' };
    if (len > 63) return { ok: false, error: 'label exceeds 63 bytes' };
    off += 1;
    if (off + len > msg.length) return { ok: false, error: 'truncated label' };
    const label = msg.subarray(off, off + len).toString('ascii');
    if (!isValidLabel(label)) return { ok: false, error: 'invalid label characters' };
    labels.push(label.toLowerCase());
    wireLength += len + 1;
    if (wireLength > 254) return { ok: false, error: 'name exceeds 253 bytes' };
    off += len;
  }
  if (!terminated || !labels.length) return { ok: false, error: 'missing or empty question name' };
  if (off + 4 > msg.length) return { ok: false, error: 'truncated question type/class' };
  const qtype = msg.readUInt16BE(off);
  const qclass = msg.readUInt16BE(off + 2);
  if (qclass !== 1) return { ok: false, error: `unsupported question class ${qclass}` };
  const questionEnd = off + 4;
  return { ok: true, query: { id, flags, qname: labels.join('.'), qtype, qclass, questionEnd } };
}

export interface DnsAnswerInput {
  rcode: number;
  ip?: string;
  ttl?: number;
}

function encodeIpv4(ip: string): Buffer | null {
  const parts = ip.split('.');
  if (parts.length !== 4) return null;
  const nums = parts.map((p) => Number(p));
  if (nums.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) return null;
  return Buffer.from(nums);
}

function encodeIpv6(ip: string): Buffer | null {
  try {
    // Expand IPv6 textual forms safely using URL parsing (brackets required) and derive 16 bytes.
    // Node's net.isIP has already validated the address before it reaches here; expand manually.
    const lower = ip.toLowerCase();
    const zoneIdx = lower.indexOf('%');
    const clean = zoneIdx >= 0 ? lower.slice(0, zoneIdx) : lower;
    const halves = clean.split('::');
    if (halves.length > 2) return null;
    const parseSide = (side: string): number[] => {
      if (!side) return [];
      const out: number[] = [];
      for (const piece of side.split(':')) {
        if (!piece) return [];
        if (piece.includes('.')) {
          const v4 = encodeIpv4(piece);
          if (!v4) return [];
          out.push(v4.readUInt16BE(0), v4.readUInt16BE(2));
        } else {
          const n = parseInt(piece, 16);
          if (!Number.isFinite(n) || n < 0 || n > 0xffff) return [];
          out.push(n);
        }
      }
      return out;
    };
    const left = parseSide(halves[0] ?? '');
    const right = halves.length === 2 ? parseSide(halves[1] ?? '') : [];
    let groups: number[];
    if (halves.length === 2) {
      const fill = 8 - left.length - right.length;
      if (fill < 0) return null;
      groups = [...left, ...Array.from({ length: fill }, () => 0), ...right];
    } else groups = left;
    if (groups.length !== 8) return null;
    const buf = Buffer.alloc(16);
    groups.forEach((g, i) => buf.writeUInt16BE(g, i * 2));
    return buf;
  } catch { return null; }
}

export function encodeIpAddress(ip: string): { family: 4 | 6; bytes: Buffer } | null {
  const clean = String(ip ?? '').split('%')[0] ?? '';
  if (/^\d{1,3}(?:\.\d{1,3}){3}$/.test(clean)) {
    const b = encodeIpv4(clean);
    return b ? { family: 4, bytes: b } : null;
  }
  if (clean.includes(':')) {
    const b = encodeIpv6(clean);
    return b ? { family: 6, bytes: b } : null;
  }
  return null;
}

export function buildDnsResponse(query: ParsedDnsQuery, queryBytes: Buffer, answer: DnsAnswerInput): Buffer {
  const rcode = Number.isFinite(answer.rcode) ? Math.max(0, Math.min(15, Math.trunc(answer.rcode))) : 2;
  const ipInfo = answer.ip ? encodeIpAddress(answer.ip) : null;
  const wantsV4 = query.qtype === 1 || query.qtype === 255;
  const wantsV6 = query.qtype === 28 || query.qtype === 255;
  const answerType = ipInfo?.family === 4 && wantsV4 ? 1 : ipInfo?.family === 6 && wantsV6 ? 28 : null;
  const answerRdata = answerType === 1 ? ipInfo!.bytes : answerType === 28 ? ipInfo!.bytes : null;
  const header = Buffer.alloc(12);
  header.writeUInt16BE(query.id, 0);
  const flags = 0x8000 | 0x0400 | (query.flags & 0x0100) | rcode; // QR + AA + echo RD + rcode
  header.writeUInt16BE(flags, 2);
  header.writeUInt16BE(1, 4);
  header.writeUInt16BE(answerRdata && rcode === 0 ? 1 : 0, 6);
  header.writeUInt16BE(0, 8);
  header.writeUInt16BE(0, 10);
  const question = queryBytes.subarray(12, query.questionEnd);
  const parts: Buffer[] = [header, question];
  if (answerRdata && answerType) {
    const ans = Buffer.alloc(12 + answerRdata.length);
    ans.writeUInt16BE(0xc00c, 0); // pointer to question name at offset 12
    ans.writeUInt16BE(answerType, 2);
    ans.writeUInt16BE(1, 4); // IN
    ans.writeUInt32BE(Math.max(0, Math.min(86400, Math.trunc(answer.ttl ?? 60))), 6);
    ans.writeUInt16BE(answerRdata.length, 10);
    answerRdata.copy(ans, 12);
    parts.push(ans);
  }
  const response = Buffer.concat(parts);
  if (response.length > DNS_MAX_RESPONSE_BYTES) {
    // This responder never emits oversized answers; guard defensively by returning SERVFAIL header+question.
    const fail = Buffer.concat([header.subarray(0, 12), question]);
    fail.writeUInt16BE(flags & ~0x000f | 2, 2);
    fail.writeUInt16BE(0, 6);
    return fail;
  }
  return response;
}
