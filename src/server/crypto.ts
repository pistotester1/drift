import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';

export function sha256(data: string | Buffer): string {
  return crypto.createHash('sha256').update(data).digest('hex');
}

export function randomToken(bytes = 32): string {
  return crypto.randomBytes(bytes).toString('hex');
}

export function newId(prefix: string): string {
  return `${prefix}_${crypto.randomBytes(8).toString('hex')}`;
}

export function nowIso(): string {
  return new Date().toISOString();
}

export function constantTimeEqual(a: string, b: string): boolean {
  const ab = Buffer.from(a);
  const bb = Buffer.from(b);
  if (ab.length !== bb.length) {
    // Still compare to reduce timing signal, then return false.
    crypto.timingSafeEqual(ab, ab);
    return false;
  }
  return crypto.timingSafeEqual(ab, bb);
}

export function hashToken(token: string): string {
  return sha256(token);
}

export function loadOrCreateFileSecret(file: string, bytes = 32): string {
  try {
    const existing = fs.readFileSync(file, 'utf8').trim();
    if (existing.length >= 32) {
      if (process.platform !== 'win32') {
        try {
          fs.chmodSync(file, 0o600);
        } catch {
          /* ignore */
        }
      }
      return existing;
    }
  } catch {
    /* create below */
  }
  const secret = randomToken(bytes);
  fs.mkdirSync(path.dirname(file), { recursive: true });
  fs.writeFileSync(file, secret + '\n', { mode: 0o600, flag: 'wx' });
  if (process.platform !== 'win32') {
    try {
      fs.chmodSync(file, 0o600);
    } catch {
      /* ignore */
    }
  }
  return secret;
}

export class SecretBox {
  private readonly key: Buffer;

  constructor(masterKeyHex: string) {
    const key = Buffer.from(masterKeyHex.trim(), 'hex');
    if (key.length !== 32) throw new Error('Master key must be 32 bytes hex-encoded');
    this.key = key;
  }

  encrypt(plaintext: string): string {
    const iv = crypto.randomBytes(12);
    const cipher = crypto.createCipheriv('aes-256-gcm', this.key, iv);
    const enc = Buffer.concat([cipher.update(plaintext, 'utf8'), cipher.final()]);
    const tag = cipher.getAuthTag();
    return `v1:${iv.toString('base64')}:${tag.toString('base64')}:${enc.toString('base64')}`;
  }

  decrypt(payload: string | null | undefined): string {
    if (!payload) return '';
    const parts = payload.split(':');
    if (parts.length !== 4 || parts[0] !== 'v1') throw new Error('Unsupported secret format');
    const iv = Buffer.from(parts[1], 'base64');
    const tag = Buffer.from(parts[2], 'base64');
    const data = Buffer.from(parts[3], 'base64');
    const decipher = crypto.createDecipheriv('aes-256-gcm', this.key, iv);
    decipher.setAuthTag(tag);
    return Buffer.concat([decipher.update(data), decipher.final()]).toString('utf8');
  }
}

const SENSITIVE_HEADER_RE = /^(authorization|proxy-authorization|cookie|set-cookie|x-api-key|api-key|x-auth-token|x-access-token|cf-access-jwt-assertion)$/i;
const SENSITIVE_HEADER_FRAGMENT_RE = /(secret|token|password|passwd|session|credential)/i;

const SAFE_NON_SECRET_HEADERS = new Set(['access-control-allow-credentials', 'access-control-allow-origin', 'access-control-allow-methods', 'access-control-allow-headers', 'access-control-expose-headers', 'access-control-max-age']);

export function isSensitiveHeader(name: string): boolean {
  const n = name.toLowerCase();
  if (SAFE_NON_SECRET_HEADERS.has(n)) return false;
  return SENSITIVE_HEADER_RE.test(name) || SENSITIVE_HEADER_FRAGMENT_RE.test(name);
}

/** Redact secret-bearing HTTP headers while keeping useful metadata (names/flags). */
export function redactHeaders(headers: Record<string, string | string[] | undefined>, options: { preserveCookieNames?: boolean; sensitiveNames?: string[] } = {}): Record<string, string> {
  const out: Record<string, string> = {};
  const extraSensitive = new Set((options.sensitiveNames ?? []).map((n) => n.toLowerCase()));
  for (const [rawName, rawValue] of Object.entries(headers)) {
    if (rawValue === undefined) continue;
    const name = rawName.toLowerCase();
    const values = Array.isArray(rawValue) ? rawValue : [rawValue];
    if (extraSensitive.has(name)) {
      out[name] = '[REDACTED]';
    } else if (name === 'set-cookie') {
      out[name] = values
        .map((v) => {
          const parts = String(v).split(';');
          const first = parts[0] ?? '';
          const eq = first.indexOf('=');
          const cookieName = eq >= 0 ? first.slice(0, eq).trim() : 'cookie';
          return [`${cookieName}=[REDACTED]`, ...parts.slice(1).map((p) => p.trim())].join('; ');
        })
        .join('\n');
    } else if (name === 'cookie' && options.preserveCookieNames) {
      out[name] = values
        .join('; ')
        .split(';')
        .map((p) => `${p.split('=')[0]?.trim() ?? 'cookie'}=[REDACTED]`)
        .join('; ');
    } else if (isSensitiveHeader(name)) {
      out[name] = '[REDACTED]';
    } else {
      out[name] = values.join(', ');
    }
  }
  return out;
}

/**
 * Redact request headers for stored traffic while adding an opaque, non-reversible correlation fingerprint
 * for identity-bearing headers. This lets deterministic evidence analyzers distinguish different cookie/token
 * contexts without storing the secret values themselves.
 */
export function redactRequestHeaders(headers: Record<string, string | string[] | undefined>, extraSensitiveNames: string[] = []): Record<string, string> {
  const out = redactHeaders(headers, { sensitiveNames: extraSensitiveNames });
  const extra = extraSensitiveNames.map((n) => n.toLowerCase());
  const identityNames = ['authorization', 'cookie', 'x-api-key', 'api-key', 'x-auth-token', 'x-access-token', 'x-user-id', 'x-tenant-id', 'x-role', ...extra];
  const material: string[] = [];
  for (const rawName of Object.keys(headers)) {
    const n = rawName.toLowerCase();
    if (!identityNames.includes(n)) continue;
    const val = headers[rawName];
    if (val === undefined) continue;
    const text = Array.isArray(val) ? val.join(',') : String(val);
    if (text) material.push(`${n}=${text}`);
  }
  if (material.length) out['x-drift-request-fingerprint'] = sha256('drift-identity-fingerprint:' + material.sort().join('|')).slice(0, 24);
  return out;
}

/** Best-effort redaction for free text (logs, tool output, reports). */
export function redactText(input: string, extraSecrets: string[] = []): string {
  if (!input) return input;
  let out = input;
  for (const secret of extraSecrets) {
    if (secret && secret.length >= 6) out = out.split(secret).join('[REDACTED]');
  }
  out = out.replace(/\b(sk-[A-Za-z0-9_-]{8,})\b/g, 'sk-[REDACTED]');
  out = out.replace(/\b(gh[pousr]_[A-Za-z0-9]{20,})\b/g, '[REDACTED_GITHUB_TOKEN]');
  out = out.replace(/\b(AKIA[0-9A-Z]{16})\b/g, '[REDACTED_AWS_KEY]');
  out = out.replace(/(Bearer\s+)[A-Za-z0-9._~+/=-]{12,}/gi, '$1[REDACTED]');
  out = out.replace(/(Basic\s+)[A-Za-z0-9+/=]{12,}/gi, '$1[REDACTED]');
  out = out.replace(/\b(Cookie:\s*)([^\r\n]+)/gi, '$1[REDACTED]');
  out = out.replace(/\b(Set-Cookie:\s*)([^=;\r\n\s]+)=([^;\r\n]*)/gi, '$1$2=[REDACTED]');
  out = out.replace(/("?(?:password|passwd|secret|api[_-]?key|access[_-]?token|refresh[_-]?token|client[_-]?secret|authorization)"?\s*[:=]\s*")([^"]{4,})(")/gi, '$1[REDACTED]$3');
  return out;
}

export function redactUrl(url: string): string {
  try {
    const u = new URL(url);
    if (u.username || u.password) {
      if (u.username) u.username = 'REDACTED';
      if (u.password) u.password = 'REDACTED';
    }
    for (const key of [...u.searchParams.keys()]) {
      if (/(token|key|secret|password|auth|sig|signature)/i.test(key)) u.searchParams.set(key, 'REDACTED');
    }
    return u.toString();
  } catch {
    return url;
  }
}

export function maskKeyHint(apiKey: string): string {
  if (!apiKey) return '';
  const trimmed = apiKey.trim();
  if (trimmed.length <= 4) return '••••';
  return `••••${trimmed.slice(-4)}`;
}

/** Normalize an endpoint for duplicate fingerprinting. */
export function normalizeEndpoint(endpoint: string): string {
  let pathname = endpoint;
  try {
    const u = new URL(endpoint);
    pathname = u.hostname.toLowerCase() + ':' + (u.port || (u.protocol === 'https:' ? '443' : '80')) + u.pathname;
  } catch {
    /* keep raw */
  }
  pathname = pathname
    .toLowerCase()
    .replace(/\/+$/g, '')
    .replace(/\/[0-9a-f]{8}-[0-9a-f-]{27,}(?=\/|$)/g, '/:uuid')
    .replace(/\/\d+(?=\/|$)/g, '/:id')
    .replace(/\/[0-9a-f]{16,}(?=\/|$)/g, '/:hash');
  return pathname || '/';
}

export function findingFingerprint(input: { category: string; method: string; endpoint: string; parameter?: string }): string {
  const raw = [input.category.toLowerCase(), (input.method || 'GET').toUpperCase(), normalizeEndpoint(input.endpoint || ''), (input.parameter || '').toLowerCase()].join('|');
  return sha256(raw).slice(0, 24);
}
