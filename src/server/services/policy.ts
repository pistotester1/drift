import net from 'node:net';
import type { PolicyRecord, PolicyRules, ScopeEntry } from '../../shared/types.js';
import { emptyPolicyRules, PolicyRepo } from '../repositories/policies.js';
import { resolveHostAddresses } from '../security/network.js';
import { rawHttpRequest } from '../tools/http.js';
import { redactText, sha256 } from '../crypto.js';

export interface SafeFetchResult { status: number; url: string; finalUrl: string; contentType: string; body: string; retrievedAt: string }
export type PolicyFetcher = (url: string) => Promise<SafeFetchResult>;

/** Default policy fetcher: public-address-only, DNS-pinned, bounded, redirects revalidated and capped. */
export async function safePolicyFetch(url: string, opts: { timeoutMs?: number } = {}): Promise<SafeFetchResult> {
  let current = url;
  for (let hop = 0; hop < 4; hop++) {
    const u = new URL(current);
    if (!['http:', 'https:'].includes(u.protocol)) throw new Error('Unsupported policy URL protocol');
    const host = u.hostname.replace(/^\[|\]$/g, '');
    let pinned: string | undefined;
    if (net.isIP(host)) {
      const addrs = await resolveHostAddresses(host);
      const pub = addrs.find((a) => a.public);
      if (!pub) throw new Error(`Refusing to fetch policy from private/reserved address ${host}`);
      pinned = pub.address;
    } else {
      const addrs = await resolveHostAddresses(host);
      const pub = addrs.find((a) => a.public);
      if (!pub) throw new Error(`Policy host ${host} does not resolve to a public address`);
      pinned = pub.address;
    }
    const res = await rawHttpRequest({ method: 'GET', url: current, headers: { accept: 'text/plain,text/html,application/json,application/ld+json;q=0.9,*/*;q=0.5', 'user-agent': 'DRIFT-PolicyDiscovery/4.0 (authorized security engagement)' }, timeoutMs: opts.timeoutMs ?? 9000, pinnedAddress: pinned, maxResponseBytes: 512 * 1024, maxDecompressedBytes: 1024 * 1024 });
    if (res.status >= 300 && res.status < 400 && res.headers?.location) {
      current = new URL(res.headers.location, current).toString();
      continue;
    }
    const body = String(res.body ?? '').slice(0, 300_000);
    return { status: res.status, url, finalUrl: current, contentType: String(res.headers?.['content-type'] ?? ''), body, retrievedAt: new Date().toISOString() };
  }
  throw new Error('Too many redirects while fetching policy');
}

function htmlToText(html: string): string {
  return html
    .replace(/<script[\s\S]*?<\/script>/gi, ' ')
    .replace(/<style[\s\S]*?<\/style>/gi, ' ')
    .replace(/<(?:br|\/p|\/div|\/li|\/h[1-6]|\/tr)>/gi, '\n')
    .replace(/<[^>]+>/g, ' ')
    .replace(/&nbsp;/g, ' ').replace(/&amp;/g, '&').replace(/&lt;/g, '<').replace(/&gt;/g, '>').replace(/&quot;/g, '"').replace(/&#39;/g, "'")
    .replace(/[ \t]+/g, ' ')
    .replace(/\n\s*\n+/g, '\n')
    .trim();
}

const CATEGORY_WORDS: Array<[RegExp, string]> = [
  [/sql injection|sqli/i, 'sqli'], [/nosql/i, 'nosqli'], [/cross[- ]site scripting|xss/i, 'xss'], [/server[- ]side request|ssrf/i, 'ssrf'],
  [/remote code execution|command injection|rce/i, 'command_injection'], [/template injection|ssti/i, 'ssti'], [/xxe|xml external/i, 'xxe'],
  [/idor|bola|insecure direct object/i, 'idor'], [/bfla|broken function/i, 'bfla'], [/authentication|auth bypass|account takeover/i, 'auth'],
  [/authorization|access control/i, 'authz'], [/business logic/i, 'business_logic'], [/open redirect/i, 'open_redirect'], [/csrf/i, 'csrf'],
  [/cors/i, 'cors'], [/path traversal|lfi/i, 'path_traversal'], [/file upload/i, 'file_upload'], [/race condition/i, 'race_condition'],
  [/cache poisoning/i, 'cache_poisoning'], [/information disclosure|sensitive data/i, 'info_disclosure'], [/jwt/i, 'jwt'], [/graphql/i, 'graphql_authz'],
  [/tenant isolation/i, 'tenant_isolation'], [/mass assignment/i, 'mass_assignment'], [/webhook/i, 'webhook'],
];

function extractAssetTokens(text: string): string[] {
  const out = new Set<string>();
  for (const m of text.matchAll(/https?:\/\/[^\s)>,;"'`]+/gi)) out.add(m[0].replace(/[.,;:]+$/, ''));
  for (const m of text.matchAll(/(?<![@\w.-])(\*\.[a-z0-9-]+(?:\.[a-z0-9-]+)+|[a-z0-9-]+(?:\.[a-z0-9-]+)+)(?![@\w.-])/gi)) {
    const v = m[1]!.toLowerCase().replace(/[.,;:]+$/, '');
    if (/\.(?:js|css|png|jpg|svg|pdf|md|txt)$/.test(v)) continue;
    if (/^(?:www\.)?(?:hackerone|bugcrowd|github|twitter|x|linkedin|youtube|medium)\.com$/.test(v)) continue;
    if (v.includes('.')) out.add(v);
  }
  for (const m of text.matchAll(/\b(?:\d{1,3}\.){3}\d{1,3}(?:\/\d{1,2})?\b/g)) out.add(m[0]);
  return [...out];
}

function sectionLines(text: string, headings: RegExp): string[] {
  const lines = text.split(/\r?\n/).map((l) => l.trim());
  const out: string[] = [];
  let active = false;
  for (const line of lines) {
    const clean = line.replace(/^#+\s*|^[-*•\d.)\s]+/, '').trim();
    if (!clean) continue;
    if (headings.test(clean) && clean.length < 80) { active = true; continue; }
    if (active && /^(in scope|out of scope|excluded|scope|assets|targets|rules|restrictions|prohibited|reward|safe harbor|reporting|testing|requirements)\b[:\s]/i.test(clean) && clean.length < 80) { active = false; continue; }
    if (active) out.push(line);
  }
  return out;
}

/** Parse manual text or retrieved policy text into structured policy rules. Conservative: only explicit scope sections/labels become included assets. */
export function parsePolicyText(rawText: string, opts: { target?: string; sourceUrl?: string; manual?: boolean } = {}): PolicyRules {
  const rules = emptyPolicyRules();
  const text = rawText.replace(/\r/g, '');
  const lower = text.toLowerCase();
  const inLines: string[] = [];
  for (const m of text.matchAll(/(?:^|\n)\s*(?:[-*•]\s*)?(?:in[- ]scope|included(?:\s+assets)?|scope\s+includes|assets?\s+in\s+scope)(?:\s*[:\-]\s*|\s+)([^\n]+)/gi)) inLines.push(m[1]!);
  inLines.push(...sectionLines(text, /^(?:#{1,6}\s*)?(?:in[- ]scope|scope|included assets|assets in scope|targets)\b/i));
  const outLines: string[] = [];
  for (const m of text.matchAll(/(?:^|\n)\s*(?:[-*•]\s*)?(?:out[- ]of[- ]scope|excluded(?:\s+assets)?|not in scope)(?:\s*[:\-]\s*|\s+)([^\n]+)/gi)) outLines.push(m[1]!);
  outLines.push(...sectionLines(text, /^(?:#{1,6}\s*)?(?:out[- ]of[- ]scope|excluded|not in scope|prohibited targets)\b/i));
  const inText = inLines.join('\n');
  const outText = outLines.join('\n');
  const cleanTarget = (opts.target ?? '').trim().toLowerCase().replace(/^https?:\/\//, '').split('/')[0]!;
  const explicitIncluded = extractAssetTokens(inText);
  const explicitExcluded = extractAssetTokens(outText);
  // If there were no headings/labels but the manual text contains explicit "authorized"/"owned" + targets, allow target fallback.
  if (opts.manual && !inLines.length && cleanTarget && /\b(authorized|owned|i own|permission|written permission|scope|lab|test target)\b/i.test(opts.target ? rawText + ' ' + opts.target : rawText)) {
    rules.includedAssets.push(/^https?:\/\//i.test(opts.target ?? '') ? (opts.target ?? '').trim() : cleanTarget);
  }
  rules.includedAssets.push(...explicitIncluded);
  // Remove tokens that only appear as examples in restrictions when no explicit in-scope section found.
  if (!inLines.length && !opts.manual && explicitIncluded.length) rules.notes += 'Assets extracted from unstructured policy text; verify manually. ';
  // Out-of-scope assets override the same asset listed in scope.
  rules.includedAssets = rules.includedAssets.filter((a) => !explicitExcluded.includes(a));
  rules.excludedAssets = [...new Set(explicitExcluded)];
  for (const a of rules.includedAssets) {
    if (a.startsWith('*.')) rules.wildcards.push(a);
    else if (a.startsWith('/')) rules.paths.push(a);
    else if (a.includes(':') && !/^https?:/.test(a)) rules.ports.push(a.split(':').pop() ?? '');
    else if (/^https?:\/\//.test(a)) { try { const u = new URL(a); rules.ports.push(u.port || (u.protocol === 'https:' ? '443' : '80')); rules.paths.push(u.pathname); } catch { /* ignore */ } }
  }
  for (const m of text.matchAll(/\bports?\s*[:\-]?\s*([0-9]{1,5}(?:\s*[-,]\s*[0-9]{1,5})*)/gi)) rules.ports.push(...m[1]!.split(/[,\s]+/).filter(Boolean));
  rules.ports = [...new Set(rules.ports)];
  rules.paths = [...new Set(rules.paths)];
  rules.rateLimits = text.match(/(?:rate[- ]?limit|requests? per (?:second|minute|hour)|max(?:imum)? (?:requests|scans?)|throttl\w*)[^\n.]{0,180}/i)?.[0]?.trim() ?? '';
  rules.authRequirements = text.match(/(?:authenticat\w*|test accounts?|credentials?|login required|MFA|2FA)[^\n.]{0,180}/i)?.[0]?.trim() ?? '';
  rules.reportingRequirements = text.match(/(?:report(?:ing)?|submit|disclos\w*|coordinated disclosure|response time)[^\n.]{0,200}/i)?.[0]?.trim() ?? '';
  rules.safeHarbor = /safe\s*harbor|good\s*faith\s*security\s*research|we will not pursue|legal action will not/i.test(text);
  // Restrictions / prohibited activities
  const restrictionLines = text.split(/\r?\n/).map((l) => l.trim()).filter((l) => /prohibit|do not|must not|not allowed|disallow|forbid|restricted|no (?:dos|denial|social|spam|brute)|only test|avoid|limit/i.test(l));
  rules.restrictions = [...new Set(restrictionLines.map((l) => l.slice(0, 300)))].slice(0, 20);
  // Category allow/deny
  for (const m of text.matchAll(/(?<!not\s)(?:allowed|accepted|eligible|in[- ]scope)\s+(?:vulnerabilit(?:y|ies)|classes|categories|types?)[:\s]+([^\n]+)/gi)) {
    for (const [re, cat] of CATEGORY_WORDS) if (re.test(m[1]!)) rules.allowedCategories.push(cat);
  }
  for (const m of text.matchAll(/(?:not accepted|out of scope|excluded|prohibited|not eligible|won't fix|will not accept)\s+(?:vulnerabilit(?:y|ies)|classes|categories|types?|findings)?[:\s]+([^\n]+)/gi)) {
    for (const [re, cat] of CATEGORY_WORDS) if (re.test(m[1]!)) rules.excludedCategories.push(cat);
  }
  rules.excludedCategories = [...new Set(rules.excludedCategories)];
  rules.allowedCategories = [...new Set(rules.allowedCategories)].filter((c) => !rules.excludedCategories.includes(c));
  rules.includedAssets = [...new Set(rules.includedAssets)];
  rules.notes = (rules.notes + ' Parsed from ' + (opts.sourceUrl ? opts.sourceUrl : opts.manual ? 'operator-provided policy/scope' : 'retrieved policy text') + '.').trim();
  return rules;
}

export function policyFromScope(entries: ScopeEntry[], text = ''): PolicyRules {
  const r = emptyPolicyRules();
  r.includedAssets = entries.map((e) => e.type === 'domain' && e.allowSubdomains ? `*.${e.value}` : (e.type === 'url' ? e.value : e.value));
  r.ports = [...new Set(entries.map((e) => e.ports).filter(Boolean).flatMap((p) => p.split(',')))];
  r.notes = text || 'Policy derived from explicit task scope entries.';
  return r;
}

export function assetMatchesRule(assetOrUrl: string, pattern: string): boolean {
  let a = assetOrUrl.trim().toLowerCase();
  try { if (/^https?:\/\//.test(a)) a = new URL(a).hostname.toLowerCase(); } catch { /* keep */ }
  a = a.replace(/^https?:\/\//, '').split('/')[0]!.split(':')[0]!;
  let p = pattern.trim().toLowerCase().replace(/^https?:\/\//, '').split('/')[0]!.split(':')[0]!;
  if (!p) return false;
  if (p.startsWith('*.')) { const root = p.slice(2); return a === root || a.endsWith('.' + root); }
  return a === p;
}

export function policySummary(policy: PolicyRecord | null | undefined): string {
  if (!policy) return 'No structured policy record attached to this task. Scope entries are the only technical boundary; do not infer permission from DNS/public accessibility.';
  const r = policy.rules;
  const lines = [
    `Policy ${policy.id} (${policy.sourceType}, status ${policy.status}${policy.sourceUrl ? `, source ${policy.sourceUrl}` : ''}, retrieved ${policy.retrievedAt}, version ${policy.version})`,
    `Included assets: ${r.includedAssets.join(', ') || '(none parsed)'}`,
    `Excluded assets: ${r.excludedAssets.join(', ') || '(none parsed)'}`,
    r.ports.length ? `Ports: ${r.ports.join(', ')}` : '',
    r.allowedCategories.length ? `Allowed categories: ${r.allowedCategories.join(', ')}` : '',
    r.excludedCategories.length ? `Excluded categories: ${r.excludedCategories.join(', ')}` : '',
    r.rateLimits ? `Rate limits: ${r.rateLimits}` : '',
    r.authRequirements ? `Auth requirements: ${r.authRequirements}` : '',
    r.reportingRequirements ? `Reporting: ${r.reportingRequirements}` : '',
    `Safe harbor: ${r.safeHarbor ? 'stated' : 'not stated in parsed text'}`,
    r.restrictions.length ? `Restrictions:\n${r.restrictions.slice(0, 8).map((x) => `- ${x}`).join('\n')}` : '',
  ];
  return lines.filter(Boolean).join('\n');
}

export class PolicyDiscoveryService {
  constructor(private readonly repo: PolicyRepo, private readonly fetcher: PolicyFetcher = (url) => safePolicyFetch(url), private readonly opts: { lookupPlatforms?: boolean } = {}) {}

  private async tryFetch(url: string): Promise<SafeFetchResult | null> {
    try { const r = await this.fetcher(url); return r.status >= 200 && r.status < 300 ? r : null; } catch { return null; }
  }

  /** Discover security.txt and official program policy pages. Never infers authorization from DNS/public accessibility. */
  async discover(input: { target: string; projectId?: string | null; lookupPlatforms?: boolean }): Promise<PolicyRecord> {
    const rawTarget = input.target.trim();
    let base: URL;
    try { base = new URL(/^https?:\/\//i.test(rawTarget) ? rawTarget : `https://${rawTarget}`); } catch { return this.repo.create({ projectId: input.projectId, target: rawTarget, sourceType: 'unknown', rawText: '', rules: emptyPolicyRules(), status: 'unverified', citations: [] }); }
    const host = base.hostname.toLowerCase();
    const citations: PolicyRecord['citations'] = [];
    let sourceType: PolicyRecord['sourceType'] = 'unknown';
    let sourceUrl = '';
    let sourceTitle = '';
    const textParts: string[] = [];
    let securityTxtFound = false;
    let policyUrls: string[] = [];
    // 1) security.txt discovery
    for (const candidate of [`https://${host}/.well-known/security.txt`, `https://${host}/security.txt`]) {
      const res = await this.tryFetch(candidate);
      if (!res || res.status !== 200 || !/contact:|policy:|expires:/i.test(res.body)) continue;
      securityTxtFound = true;
      sourceType = 'security_txt'; sourceUrl = res.finalUrl; sourceTitle = `security.txt (${host})`;
      citations.push({ url: res.finalUrl, title: 'security.txt', retrievedAt: res.retrievedAt, excerpt: res.body.slice(0, 500) });
      textParts.push(res.body);
      for (const m of res.body.matchAll(/^Policy:\s*(\S+)/gim)) policyUrls.push(m[1]!);
      for (const m of res.body.matchAll(/^Contact:\s*(\S+)/gim)) citations.push({ url: m[1]!, title: 'security contact', retrievedAt: res.retrievedAt, excerpt: 'security.txt Contact' });
      break;
    }
    // 2) Fetch policy URLs referenced by security.txt; parse program pages as well as plain policy text.
    for (const pu of policyUrls.slice(0, 5)) {
      let abs: string; try { abs = new URL(pu, base).toString(); } catch { continue; }
      const res = await this.tryFetch(abs);
      if (!res) continue;
      const text = /html/i.test(res.contentType) ? htmlToText(res.body) : res.body;
      textParts.push(`\nPolicy URL: ${abs}\n${text}`);
      citations.push({ url: res.finalUrl, title: /hackerone|bugcrowd/i.test(abs) ? 'official program policy page' : 'policy document', retrievedAt: res.retrievedAt, excerpt: text.slice(0, 500) });
      sourceType = /hackerone\.com|bugcrowd\.com/i.test(abs) ? 'program_page' : 'url';
      sourceUrl = res.finalUrl;
    }
    // 3) If target is itself a program page URL (e.g. hackerone.com/...) parse it.
    if (/hackerone\.com|bugcrowd\.com/i.test(host) && base.pathname.length > 1) {
      const res = await this.tryFetch(base.toString());
      if (res) {
        const text = htmlToText(res.body); textParts.push(text); citations.push({ url: res.finalUrl, title: 'program page', retrievedAt: res.retrievedAt, excerpt: text.slice(0, 500) });
        sourceType = 'program_page'; sourceUrl = res.finalUrl;
      }
    }
    // 4) Attempt known platform program lookup for a plain domain (bounded, verified against target host appearance).
    const shouldLookup = input.lookupPlatforms ?? this.opts.lookupPlatforms ?? true;
    if (!/hackerone\.com|bugcrowd\.com/i.test(host) && shouldLookup && net.isIP(host) === 0 && host !== 'localhost' && !host.endsWith('.local')) {
      const label = host.replace(/^www\./, '').split('.')[0] ?? '';
      if (label.length >= 2) {
        const candidates = [`https://hackerone.com/${label}`, `https://bugcrowd.com/${label}`];
        for (const cu of candidates) {
          const res = await this.tryFetch(cu);
          if (!res) continue;
          const text = htmlToText(res.body);
          if (!text.toLowerCase().includes(host) || !/in scope|out of scope|scope|bounty|vulnerability disclosure|policy/i.test(text)) continue;
          textParts.push(`\nOfficial program page ${cu}\n${text}`);
          citations.push({ url: res.finalUrl, title: 'official program page', retrievedAt: res.retrievedAt, excerpt: text.slice(0, 600) });
          sourceType = 'program_page'; sourceUrl = res.finalUrl;
          break;
        }
      }
    }
    let rawText = textParts.join('\n').slice(0, 200_000);
    if (!rawText) {
      // No authoritative policy found: record unverified attempt, no included assets.
      return this.repo.create({ projectId: input.projectId, target: host, sourceType: 'unknown', sourceUrl: '', sourceTitle: '', rawText: '', rules: emptyPolicyRules(), status: 'unverified', citations: [] });
    }
    const rules = parsePolicyText(rawText, { target: host, sourceUrl });
    // Target-derived policy content cannot expand engagement scope to unrelated domains.
    const related = (asset: string): boolean => {
      if (!asset) return false;
      let a = asset.trim().toLowerCase();
      try { if (/^https?:\/\//.test(a)) a = new URL(a).hostname.toLowerCase(); } catch { a = a.replace(/^https?:\/\//, '').split('/')[0]!.split(':')[0]!; }
      a = a.replace(/^https?:\/\//, '').split('/')[0]!.split(':')[0]!;
      if (assetMatchesRule(host, a)) return true;
      if (assetMatchesRule(a, host)) return true;
      if (net.isIP(host) || net.isIP(a)) return false;
      const root = (x: string) => x.split('.').slice(-2).join('.');
      return a.includes('.') && root(host) === root(a);
    };
    const beforeIncluded = rules.includedAssets.length + rules.wildcards.length;
    const keptIncluded = rules.includedAssets.filter(related);
    const keptWildcards = [...new Set([...rules.wildcards, ...keptIncluded.filter((a) => a.startsWith('*.'))])].filter(related);
    const dropped = beforeIncluded - (keptIncluded.length + keptWildcards.filter((w) => !keptIncluded.includes(w)).length);
    rules.includedAssets = keptIncluded;
    rules.wildcards = keptWildcards;
    if (dropped > 0) rules.notes += ` Ignored ${dropped} unrelated asset(s) outside the target domain family to prevent target-content scope expansion.`;
    // Security.txt alone with no policy scope -> partial (contacts only). Program/security scope verified only when target matches included assets.
    const targetIncluded = rules.includedAssets.some((a) => assetMatchesRule(host, a)) || rules.wildcards.some((w) => assetMatchesRule(host, w));
    const hasProgramSignal = sourceType === 'program_page' || /bounty|vulnerability disclosure|safe harbor|in[- ]scope|out[- ]of[- ]scope/i.test(rawText);
    let status: PolicyRecord['status'] = 'unverified';
    if (targetIncluded && (sourceType === 'program_page' || sourceType === 'security_txt' || sourceType === 'url') && hasProgramSignal) status = 'verified';
    else if (securityTxtFound || rules.includedAssets.length || rules.excludedAssets.length) status = 'partial';
    const version = sha256(rawText + JSON.stringify(rules)).slice(0, 12);
    return this.repo.create({ projectId: input.projectId, target: host, sourceType, sourceUrl, sourceTitle, rawText, rules, status, citations, version });
  }

  /** Create a policy record from operator-supplied text/scope. Manual operator policy is authoritative for this platform. */
  createManual(input: { projectId?: string | null; target: string; text: string; scopeEntries?: ScopeEntry[]; sourceUrl?: string; title?: string }): PolicyRecord {
    const rules = input.scopeEntries?.length && !input.text.trim()
      ? policyFromScope(input.scopeEntries)
      : parsePolicyText(input.text, { target: input.target, sourceUrl: input.sourceUrl, manual: true });
    if (input.scopeEntries?.length) {
      const extra = policyFromScope(input.scopeEntries).includedAssets;
      for (const a of extra) if (!rules.includedAssets.includes(a)) rules.includedAssets.push(a);
    }
    const raw = input.text.trim() || `Authorized scope: ${(input.scopeEntries ?? []).map((s) => `${s.type} ${s.value}`).join(', ')}`;
    // A manual policy with explicit scope or authorization language is verified operator intent; otherwise partial.
    const status: PolicyRecord['status'] = rules.includedAssets.length ? 'verified' : 'partial';
    const version = sha256(raw + JSON.stringify(rules)).slice(0, 12);
    return this.repo.create({ projectId: input.projectId, target: input.target, sourceType: 'manual', sourceUrl: input.sourceUrl ?? '', sourceTitle: input.title ?? 'Operator-provided policy', rawText: raw, rules, status, citations: input.sourceUrl ? [{ url: input.sourceUrl, title: input.title ?? 'operator policy', retrievedAt: new Date().toISOString() }] : [], version });
  }
}

export function policyTargetAuthorized(policy: PolicyRecord, target: string): { ok: boolean; reason: string } {
  if (policy.status !== 'verified') return { ok: false, reason: `Policy status is ${policy.status}; no reliable verified authorization/scope established.` };
  const included = [...policy.rules.includedAssets, ...policy.rules.wildcards].some((a) => assetMatchesRule(target, a));
  if (!included) return { ok: false, reason: `Target ${target} is not listed in verified policy included assets.` };
  const excluded = policy.rules.excludedAssets.some((a) => assetMatchesRule(target, a));
  if (excluded) return { ok: false, reason: `Target ${target} is explicitly excluded by policy.` };
  return { ok: true, reason: `Target ${target} is covered by verified policy ${policy.id} (${policy.sourceType}${policy.sourceUrl ? ': ' + policy.sourceUrl : ''}).` };
}

export { redactText };
