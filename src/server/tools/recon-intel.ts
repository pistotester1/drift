import { parse, type HTMLElement } from 'node-html-parser';
import * as acorn from 'acorn';
import * as walk from 'acorn-walk';

export interface DiscoveredForm {
  action: string;
  method: string;
  selector: string;
  inputs: Array<{ name: string; type: string; value?: string; placeholder?: string; required?: boolean; hidden?: boolean }>;
  hasPassword?: boolean;
  hasCsrfToken?: boolean;
}

export interface ParsedHtml {
  title: string;
  generator: string;
  lang: string;
  meta: Record<string, string>;
  links: Array<{ href: string; text: string; rel?: string }>;
  scripts: string[];
  inlineScripts: string[];
  stylesheets: string[];
  forms: DiscoveredForm[];
  buttons: Array<{ text: string; type: string; selector?: string }>;
  comments: string[];
  sourceMaps: string[];
  webSocketEndpoints: string[];
  spaRoutes: string[];
  apiVersionEndpoints: string[];
  hiddenInputs: Array<{ name: string; value?: string; formAction: string }>;
  endpoints: Array<{ endpoint: string; source: string; context: string }>;
  parameters: Array<{ name: string; source: string; kind: string; endpoint?: string }>;
  dataAttributes: string[];
  text: string;
}

export interface JsEndpoint {
  endpoint: string;
  source: string;
  methods: string[];
  kind?: string;
  confidence?: string;
  parameterHints?: string[];
  context?: string;
}

export interface JsAnalysis {
  parsed: boolean;
  parseError?: string;
  endpoints: JsEndpoint[];
  secrets: Array<Record<string, string>>;
  sourceMaps: string[];
  webSocketEndpoints: string[];
  spaRoutes: string[];
  apiVersionEndpoints: string[];
  dynamicChunks: string[];
  graphqlOperations: Array<{ name: string; type: 'query' | 'mutation' | 'subscription' }>;
  localVariables: Record<string, string>;
  imports: string[];
  comments: string[];
}

const ASSET_EXT_RE = /\.(?:png|jpe?g|gif|svg|ico|css|woff2?|ttf|eot|mp4|webm|webp|pdf|zip|tar|gz|map)(?:\?|$)/i;
const STATIC_PATH_RE = /^\/(?:static|assets|images|img|fonts|css|js)\//i;

export function resolveUrlSafe(value: string, base: string): string | null {
  try {
    const u = new URL(value, base);
    if (!['http:', 'https:'].includes(u.protocol)) return null;
    return u.toString();
  } catch {
    return null;
  }
}

function cleanEndpoint(raw: string, base: string): string | null {
  let ep = raw.trim();
  if (!ep || ep.length < 2 || ep.length > 300) return null;
  if (/^(?:javascript|mailto|tel|data|blob):/i.test(ep)) return null;
  if (/\s/.test(ep)) return null;
  if (ASSET_EXT_RE.test(ep.split('?')[0] ?? '')) return null;
  if (/^\/(?:static|assets|images|img|fonts|css|js)\//i.test(ep) && !/api|graphql|v\d/i.test(ep)) return null;
  // Resolve relative URLs against the document/script origin; preserve path-only endpoints for scope checks.
  if (/^https?:\/\//i.test(ep)) {
    try { return new URL(ep).pathname + new URL(ep).search; } catch { return null; }
  }
  if (ep.startsWith('//')) {
    try { return new URL(`https:${ep}`).pathname; } catch { return null; }
  }
  if (!ep.startsWith('/') && !ep.startsWith('?')) {
    // Relative API paths are common in SPAs; try resolving against base directory.
    try {
      const u = new URL(ep, base);
      if (u.origin === new URL(base).origin) return u.pathname + u.search;
    } catch { /* ignore */ }
  }
  return ep.split('#')[0]!.slice(0, 220);
}

function selectorFor(el: HTMLElement): string {
  if (el.getAttribute('id')) return `#${el.getAttribute('id')}`;
  if (el.getAttribute('name')) return `${el.tagName.toLowerCase()}[name="${el.getAttribute('name')}"]`;
  const action = el.getAttribute('action');
  if (action) return `${el.tagName.toLowerCase()}[action="${action}"]`;
  return el.tagName.toLowerCase();
}

/** Parse HTML into structured security-relevant elements using a real parser instead of regex-only scraping. */
export function parseHtmlDocument(html: string, pageUrl: string): ParsedHtml {
  let root: HTMLElement;
  try {
    root = parse(html, { comment: true });
  } catch {
    root = parse('<html></html>');
  }
  const meta: Record<string, string> = {};
  for (const m of root.querySelectorAll('meta')) {
    const name = m.getAttribute('name') || m.getAttribute('property') || m.getAttribute('http-equiv');
    const content = m.getAttribute('content');
    if (name && content !== undefined) meta[name.toLowerCase()] = content;
  }
  const links: ParsedHtml['links'] = [];
  for (const a of root.querySelectorAll('a[href]')) {
    const href = a.getAttribute('href') || '';
    const text = (a.text || '').replace(/\s+/g, ' ').trim().slice(0, 120);
    const abs = resolveUrlSafe(href, pageUrl);
    if (abs) links.push({ href: abs, text, rel: a.getAttribute('rel') || undefined });
    if (links.length >= 400) break;
  }
  const scripts: string[] = [];
  const inlineScripts: string[] = [];
  for (const s of root.querySelectorAll('script')) {
    const src = s.getAttribute('src');
    if (src) {
      const abs = resolveUrlSafe(src, pageUrl);
      if (abs) scripts.push(abs);
    } else if (s.rawText) {
      inlineScripts.push(s.rawText.slice(0, 100_000));
    }
  }
  const stylesheets: string[] = [];
  for (const l of root.querySelectorAll('link[rel="stylesheet"][href], link[rel~="stylesheet"][href]')) {
    const href = l.getAttribute('href');
    const abs = href ? resolveUrlSafe(href, pageUrl) : null;
    if (abs) stylesheets.push(abs);
  }
  const forms: DiscoveredForm[] = [];
  for (const f of root.querySelectorAll('form')) {
    const actionRaw = f.getAttribute('action') || '';
    const action = actionRaw ? resolveUrlSafe(actionRaw, pageUrl) ?? pageUrl : pageUrl;
    const method = (f.getAttribute('method') || 'GET').toUpperCase();
    const inputs = f.querySelectorAll('input, textarea, select, button').map((i) => ({
      name: i.getAttribute('name') || '',
      type: i.getAttribute('type') || (i.tagName.toLowerCase() === 'textarea' ? 'textarea' : i.tagName.toLowerCase() === 'select' ? 'select' : 'text'),
      value: i.getAttribute('value') || undefined,
      placeholder: i.getAttribute('placeholder') || undefined,
      required: i.hasAttribute('required'),
      hidden: (i.getAttribute('type') || '').toLowerCase() === 'hidden',
    })).filter((i) => i.name || i.type === 'submit');
    forms.push({
      action,
      method,
      selector: selectorFor(f),
      inputs,
      hasPassword: inputs.some((i) => (i.type || '').toLowerCase() === 'password') || /password/i.test(f.rawText),
      hasCsrfToken: inputs.some((i) => /csrf|xsrf|authenticity_token|__requestverificationtoken/i.test(i.name || '')),
    });
  }
  const buttons = root.querySelectorAll('button, input[type=submit], input[type=button], [role=button]').slice(0, 120).map((b) => ({
    text: (b.text || b.getAttribute('value') || '').replace(/\s+/g, ' ').trim().slice(0, 80),
    type: b.getAttribute('type') || '',
  }));
  const comments: string[] = [];
  for (const c of root.querySelectorAll('*').flatMap((n) => (n.childNodes as unknown[]).filter((x) => (x as { nodeType?: number }).nodeType === 8).map((x) => String((x as { rawText?: string }).rawText ?? '')))) {
    if (c.trim()) comments.push(c.trim().slice(0, 500));
    if (comments.length >= 50) break;
  }
  const sourceMaps = new Set<string>();
  for (const js of inlineScripts) for (const m of js.matchAll(/sourceMappingURL=([^\s*]+)/g)) {
    const abs = resolveUrlSafe(m[1] ?? '', pageUrl);
    if (abs) sourceMaps.add(abs);
  }
  const endpoints: ParsedHtml['endpoints'] = [];
  const parameters: ParsedHtml['parameters'] = [];
  const addEndpoint = (ep: string, source: string, context: string) => {
    if (!endpoints.some((e) => e.endpoint.toLowerCase() === ep.toLowerCase())) endpoints.push({ endpoint: ep, source, context: context.slice(0, 160) });
  };
  const addParam = (name: string, source: string, kind: string, endpoint?: string) => {
    if (!name || name.length > 80 || /^\d+$/.test(name)) return;
    if (!parameters.some((p) => p.name === name && p.source === source && p.kind === kind)) parameters.push({ name, source, kind, endpoint });
  };
  for (const l of links) {
    try {
      const u = new URL(l.href);
      for (const k of u.searchParams.keys()) addParam(k, l.href, 'query', u.pathname);
      if (u.origin === new URL(pageUrl).origin && !ASSET_EXT_RE.test(u.pathname) && !STATIC_PATH_RE.test(u.pathname)) {
        const ep = cleanEndpoint(`${u.pathname}${u.search}`, pageUrl);
        if (ep) addEndpoint(ep, pageUrl, 'link');
      }
    } catch { /* ignore */ }
  }
  for (const f of forms) {
    const actionPath = (() => { try { return new URL(f.action).pathname; } catch { return f.action; } })();
    for (const i of f.inputs) if (i.name) addParam(i.name, f.action, i.hidden ? 'hidden' : 'form', actionPath);
    if (f.action && /api|graphql|login|auth|submit|search|form/i.test(f.action)) addEndpoint(actionPath, pageUrl, `form ${f.method}`);
  }
  for (const js of inlineScripts) {
    for (const m of js.matchAll(/["'`]((?:\/|https?:\/\/)[A-Za-z0-9_\-./{}:?=&%]{2,160})["'`]/g)) {
      const ep = cleanEndpoint(m[1] ?? '', pageUrl);
      if (ep) addEndpoint(ep, pageUrl, 'inline script');
    }
    for (const m of js.matchAll(/sourceMappingURL=([^\s*]+)/g)) {
      const abs = resolveUrlSafe(m[1] ?? '', pageUrl);
      if (abs) sourceMaps.add(abs);
    }
  }
  const dataAttributes = [...new Set([...root.querySelectorAll('*')].flatMap((el) => Object.keys(el.attributes ?? {}).filter((a) => a.startsWith('data-'))))].slice(0, 80);
  const webSocketEndpoints = new Set<string>();
  const spaRoutes = new Set<string>();
  const addWs = (raw: string) => {
    const clean = String(raw ?? '').trim().replace(/[),.;]+$/, '');
    if (!clean) return;
    try {
      if (/^wss?:\/\//i.test(clean)) { const u = new URL(clean); if (['http:', 'https:'].includes(u.protocol.replace('ws', 'http'))) webSocketEndpoints.add(u.toString()); }
      else if (clean.startsWith('/')) webSocketEndpoints.add(new URL(clean, pageUrl).toString());
    } catch { /* ignore */ }
  };
  const addSpaRoute = (raw: string) => { const r = String(raw ?? '').trim(); if (r.startsWith('#/') || r.startsWith('/')) spaRoutes.add(r.slice(0, 220)); };
  for (const l of links) {
    try { if (l.href && new URL(l.href).origin === new URL(pageUrl).origin && /#\//.test(l.href)) addSpaRoute(new URL(l.href).hash); } catch { /* ignore */ }
  }
  for (const js of inlineScripts) {
    for (const m of js.matchAll(/new\s+WebSocket\s*\(\s*["'`]([^"'`]+)["'`]/g)) addWs(m[1] ?? '');
    for (const m of js.matchAll(/["'`]((?:wss?:\/\/|\/)(?:[A-Za-z0-9_\-./{}:?=&%]*ws[A-Za-z0-9_\-./{}:?=&%]*|socket(?:\.io)?[A-Za-z0-9_\-./{}:?=&%]*))["'`]/gi)) addWs(m[1] ?? '');
    for (const m of js.matchAll(/["'`](#\/[A-Za-z0-9_\-./{}:?=&%]*)["'`]/g)) addSpaRoute(m[1] ?? '');
    for (const m of js.matchAll(/history\.(?:pushState|replaceState)\([^,]+,[^,]+,\s*["'`]([^"'`]+)["'`]/g)) addSpaRoute(m[1] ?? '');
  }
  for (const href of root.querySelectorAll('a[href^="#/"]').map((a) => a.getAttribute('href') || '')) addSpaRoute(href);
  for (const ep of endpoints) if (/\/v\d+(?:\/|$|\?)/i.test(ep.endpoint)) { /* apiVersionEndpoints derived below */ }
  const apiVersionEndpoints = endpoints.map((e) => e.endpoint).filter((e) => /(?:^|\/)v\d+(?:\/|\?|$)|\/api\/v\d+/i.test(e));
  const hiddenInputs = forms.flatMap((f) => f.inputs.filter((i) => i.hidden).map((i) => ({ name: i.name, value: i.value, formAction: f.action })));
  const text = (root.structuredText || root.text || '').replace(/\s+/g, ' ').trim().slice(0, 20000);
  return {
    title: (root.querySelector('title')?.text || '').replace(/\s+/g, ' ').trim().slice(0, 200),
    generator: meta.generator || '',
    lang: root.querySelector('html')?.getAttribute('lang') || '',
    meta,
    links: links.slice(0, 200),
    scripts: [...new Set(scripts)].slice(0, 80),
    inlineScripts,
    stylesheets: [...new Set(stylesheets)].slice(0, 50),
    forms,
    buttons,
    comments,
    sourceMaps: [...sourceMaps],
    webSocketEndpoints: [...webSocketEndpoints],
    spaRoutes: [...spaRoutes],
    apiVersionEndpoints,
    hiddenInputs,
    endpoints: endpoints.slice(0, 200),
    parameters: parameters.slice(0, 250),
    dataAttributes,
    text,
  };
}

function literalToString(node: acorn.Node): string | null {
  if (node.type === 'Literal' && typeof (node as acorn.Literal).value === 'string') return (node as acorn.Literal).value as string;
  if (node.type === 'TemplateLiteral') {
    const tl = node as unknown as { quasis: Array<{ value: { cooked?: string; raw: string } }>; expressions: unknown[] };
    let out = '';
    tl.quasis.forEach((q, i) => {
      out += q.value.cooked ?? q.value.raw;
      if (i < tl.expressions.length) out += '{param}';
    });
    return out;
  }
  return null;
}

function nearestContext(src: string, node: acorn.Node): string {
  const start = Math.max(0, (node.start ?? 0) - 80);
  const end = Math.min(src.length, (node.end ?? 0) + 80);
  return src.slice(start, end).replace(/\s+/g, ' ').slice(0, 180);
}

const SECRET_RULES: Array<{ type: string; re: RegExp; note: string }> = [
  { type: 'aws_access_key_id', re: /AKIA[0-9A-Z]{16}/g, note: 'AWS access key id pattern' },
  { type: 'google_api_key', re: /AIza[0-9A-Za-z_-]{35}/g, note: 'Google API key pattern' },
  { type: 'stripe_secret_key', re: /sk_live_[0-9a-zA-Z]{16,}/g, note: 'Stripe live secret key pattern' },
  { type: 'private_key', re: /-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----/g, note: 'Private key block' },
  { type: 'slack_token', re: /xox[baprs]-[0-9A-Za-z-]{10,}/g, note: 'Slack token pattern' },
  { type: 'github_token', re: /gh[pousr]_[A-Za-z0-9]{20,}/g, note: 'GitHub token pattern' },
  { type: 'jwt', re: /eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{0,}/g, note: 'JWT-like token embedded in client code' },
];

export function extractSecretsFromText(text: string, source: string): Array<Record<string, string>> {
  const out: Array<Record<string, string>> = [];
  for (const rule of SECRET_RULES) {
    for (const m of text.matchAll(rule.re)) {
      out.push({ type: rule.type, url: source, note: rule.note, redacted: `${m[0].slice(0, 6)}…[redacted]` });
      if (out.length >= 30) return out;
    }
  }
  const assignRe = /(?:api[_-]?key|client[_-]?secret|secret[_-]?key|access[_-]?token|auth[_-]?token|password)\s*["']?\s*[:=]\s*["']([^"'\s]{10,})["']/gi;
  for (const m of text.matchAll(assignRe)) {
    const context = text.slice(Math.max(0, (m.index ?? 0) - 40), (m.index ?? 0) + 30).replace(/\s+/g, ' ').slice(0, 100);
    // Skip obvious placeholders and example values.
    if (/example|placeholder|your[_-]|changeme|dummy|test[_-]?key/i.test(m[1] ?? '')) continue;
    out.push({ type: 'hardcoded_credential', url: source, note: 'Hardcoded secret-like assignment', redacted: context.replace(/["'][^"']{10,}["']/g, '"…[redacted]"') });
    if (out.length >= 30) return out;
  }
  return out;
}

/** AST-based JavaScript analyzer with regex fallback. Extracts API endpoints, methods, params, source maps, chunks, GraphQL ops and redacted secret leads. */
export function analyzeJsSource(code: string, scriptUrl: string): JsAnalysis {
  const endpoints = new Map<string, JsEndpoint>();
  const localVariables: Record<string, string> = {};
  const dynamicChunks = new Set<string>();
  const graphqlOperations: Array<{ name: string; type: 'query' | 'mutation' | 'subscription' }> = [];
  const imports = new Set<string>();
  const comments: string[] = [];
  const addEndpoint = (raw: string, methods: string[], kind: string, node?: acorn.Node, confidence = 'medium') => {
    const ep = cleanEndpoint(raw, scriptUrl);
    if (!ep) return;
    const key = ep.toLowerCase();
    const cur = endpoints.get(key);
    if (cur) {
      for (const m of methods) if (!cur.methods.includes(m)) cur.methods.push(m);
      if (confidence === 'high') cur.confidence = 'high';
      return;
    }
    if (endpoints.size >= 250) return;
    const parameterHints = [...ep.matchAll(/\{([^}]+)\}|\/:(?:[A-Za-z0-9_]+)/g)].map((m) => m[1] ?? m[0].replace(/^\/:/, ''));
    endpoints.set(key, { endpoint: ep, source: scriptUrl, methods, kind, confidence, parameterHints, context: node ? nearestContext(code, node) : undefined });
  };
  const METHOD_NAMES = ['get', 'post', 'put', 'patch', 'delete', 'head', 'options'];
  let parsed = false;
  let parseError: string | undefined;
  try {
    const ast = acorn.parse(code, { ecmaVersion: 'latest', sourceType: 'module', allowHashBang: true, allowReturnOutsideFunction: true, allowAwaitOutsideFunction: true });
    parsed = true;
    const literals: Array<{ value: string; node: acorn.Node }> = [];
    walk.full(ast, (node) => {
      if (node.type === 'Literal' && typeof (node as acorn.Literal).value === 'string') {
        const val = (node as acorn.Literal).value as string;
        if (val.length >= 2 && val.length <= 200 && val.includes('/')) literals.push({ value: val, node });
      }
      if (node.type === 'TemplateLiteral') {
        const tl = node as unknown as { quasis: Array<{ value: { cooked?: string; raw: string } }> };
        const s = tl.quasis.map((q) => q.value.cooked ?? q.value.raw).join('{}');
        if (s.length >= 2 && s.length <= 200 && s.includes('/')) literals.push({ value: s, node });
      }
      if (node.type === 'VariableDeclarator') {
        const vd = node as unknown as { id: { type: string; name?: string }; init: acorn.Node | null };
        if (vd.id?.type === 'Identifier' && vd.id.name && vd.init) {
          const v = literalToString(vd.init);
          if (v && v.length <= 160) localVariables[vd.id.name] = v;
        }
      }
      if (node.type === 'ImportDeclaration' || node.type === 'ImportExpression') {
        const src = (node as unknown as { source?: acorn.Node }).source;
        const v = src ? literalToString(src) : null;
        if (v) {
          imports.add(v);
          if (/\.(?:js|mjs|chunk)(?:\?|$)/.test(v) || /chunk|asset|static\/js/i.test(v)) {
            const abs = resolveUrlSafe(v, scriptUrl);
            if (abs) dynamicChunks.add(abs);
          }
        }
      }
      if (node.type === 'CallExpression') {
        const ce = node as unknown as { callee: { type: string; name?: string; property?: { type: string; name?: string }; object?: { type: string; name?: string } }; arguments: acorn.Node[] };
        const arg0 = ce.arguments?.[0];
        const calleeAny = ce.callee as { type?: string; name?: string; property?: { name?: string }; object?: { name?: string } };
        const calleeName = calleeAny?.type === 'Identifier' ? String(calleeAny.name ?? '') : calleeAny?.type === 'MemberExpression' ? `${calleeAny.object?.name ?? ''}.${calleeAny.property?.name ?? ''}` : '';
        let url: string | null = arg0 ? literalToString(arg0) : null;
        if (!url && arg0?.type === 'Identifier' && calleeAny?.type === 'Identifier' && calleeAny.name === 'fetch') {
          const name = (arg0 as unknown as { name?: string }).name;
          if (name && localVariables[name]) url = localVariables[name];
        }
        if (url && (calleeAny?.type === 'Identifier' ? /^(?:fetch|axios|request|http|https|ky|got|apiFetch|api)$/i.test(calleeAny.name ?? '') : /(?:axios|http|https|request|fetch|api)\./i.test(calleeName))) {
          const methodMatch = ce.callee?.type === 'MemberExpression' ? METHOD_NAMES.find((m) => ce.callee.property?.name?.toLowerCase() === m) : undefined;
          let methods: string[] = methodMatch ? [methodMatch.toUpperCase()] : [];
          // Look for second-argument options object with method.
          if (!methods.length && ce.arguments?.[1]?.type === 'ObjectExpression') {
            const props = (ce.arguments[1] as unknown as { properties?: Array<{ key?: { name?: string; value?: string }; value?: acorn.Node }> }).properties ?? [];
            for (const p of props) {
              if ((p.key?.name === 'method' || p.key?.value === 'method') && p.value) {
                const mv = literalToString(p.value);
                if (mv) methods = [mv.toUpperCase()];
              }
            }
          }
          if (!methods.length) methods = ['GET'];
          addEndpoint(url, methods, calleeName || 'call', node, 'high');
        }
        // GraphQL operation names in gql`query GetUser` template strings or graphql strings.
        const rawGql = arg0 ? literalToString(arg0) : null;
        if (rawGql && /\b(?:query|mutation|subscription)\b/.test(rawGql)) {
          for (const m of rawGql.matchAll(/\b(query|mutation|subscription)\s+([A-Za-z_][A-Za-z0-9_]*)/g)) {
            if (graphqlOperations.length < 100) graphqlOperations.push({ type: m[1] as 'query' | 'mutation' | 'subscription', name: m[2]! });
          }
        }
      }
      if (node.type === 'AssignmentExpression') {
        const ae = node as unknown as { left?: { type?: string; property?: { name?: string } }; right?: acorn.Node };
        if (ae.left?.type === 'MemberExpression' && ae.left.property?.name === 'sourceMappingURL' && ae.right) {
          const v = literalToString(ae.right);
          const abs = v ? resolveUrlSafe(v, scriptUrl) : null;
          if (abs) dynamicChunks.add(abs);
        }
      }
    });
    for (const l of literals) addEndpoint(l.value, [], 'literal', l.node, 'low');
    // Comments (sourceMappingURL etc.) are outside AST; regex below handles them.
  } catch (err) {
    parseError = (err as Error).message;
  }
  const sourceMaps = new Set<string>();
  for (const m of code.matchAll(/(?:\/\/[#@]\s*|\/\*[#@]\s*)sourceMappingURL=([^\s*]+)/g)) {
    const abs = resolveUrlSafe(m[1] ?? '', scriptUrl);
    if (abs) sourceMaps.add(abs);
  }
  for (const m of code.matchAll(/(?:import|require)\s*\(\s*["']([^"']+\.(?:js|mjs)(?:\?[^"']*)?)["']/g)) {
    const abs = resolveUrlSafe(m[1] ?? '', scriptUrl);
    if (abs) dynamicChunks.add(abs);
  }
  const secrets = extractSecretsFromText(code, scriptUrl);
  // Fallback regex endpoint extraction when parsing fails or for strings assembled dynamically.
  if (!parsed) {
    for (const m of code.matchAll(/["'`]((?:\/|https?:\/\/)[A-Za-z0-9_\-./{}:?=&%]{2,160})["'`]/g)) {
      addEndpoint(m[1] ?? '', [], 'regex', undefined, 'low');
    }
  }
  const commentMatches = [...code.slice(0, 200_000).matchAll(/\/\*[\s\S]{1,400}?\*\/|\/\/[^\n]{1,300}/g)].slice(0, 40).map((m) => m[0].replace(/\s+/g, ' ').slice(0, 300));
  comments.push(...commentMatches);
  const webSocketEndpoints = new Set<string>();
  for (const m of code.matchAll(/new\s+WebSocket\s*\(\s*["'`]([^"'`]+)["'`]/g)) {
    const raw = String(m[1] ?? '').trim();
    if (/^wss?:\/\//i.test(raw)) { try { const u = new URL(raw); webSocketEndpoints.add(u.toString()); } catch { /* ignore */ } }
    else if (raw.startsWith('/')) { const abs = resolveUrlSafe(raw, scriptUrl); if (abs) webSocketEndpoints.add(abs.replace(/^http/, 'ws')); }
  }
  for (const m of code.matchAll(/["'`]((?:wss?:\/\/)[A-Za-z0-9_\-./{}:?=&%]+|\/socket(?:\.io)?[A-Za-z0-9_\-./{}:?=&%]*|\/ws[A-Za-z0-9_\-./{}:?=&%]*)["'`]/gi)) {
    const raw = String(m[1] ?? '').trim();
    if (/^wss?:\/\//i.test(raw)) { try { webSocketEndpoints.add(new URL(raw).toString()); } catch { /* ignore */ } }
    else { const abs = resolveUrlSafe(raw, scriptUrl); if (abs) webSocketEndpoints.add(abs.replace(/^http/, 'ws')); }
  }
  const spaRoutes = new Set<string>();
  for (const m of code.matchAll(/["'`](#\/[A-Za-z0-9_\-./{}:?=&%]*)["'`]/g)) spaRoutes.add(String(m[1] ?? '').slice(0, 220));
  for (const m of code.matchAll(/history\.(?:pushState|replaceState)\([^,]+,[^,]+,\s*["'`]([^"'`]+)["'`]/g)) { const r = String(m[1] ?? '').trim(); if (r.startsWith('/') || r.startsWith('#/')) spaRoutes.add(r.slice(0, 220)); }
  const endpointList = [...endpoints.values()];
  const apiVersionEndpoints = [...new Set(endpointList.map((e) => e.endpoint).filter((e) => /(?:^|\/)v\d+(?:\/|\?|$)|\/api\/v\d+/i.test(e)))];
  return {
    parsed,
    parseError,
    endpoints: endpointList,
    secrets,
    sourceMaps: [...sourceMaps],
    webSocketEndpoints: [...webSocketEndpoints],
    spaRoutes: [...spaRoutes],
    apiVersionEndpoints,
    dynamicChunks: [...dynamicChunks].slice(0, 80),
    graphqlOperations: [...new Map(graphqlOperations.map((g) => [`${g.type}:${g.name}`, g])).values()],
    localVariables,
    imports: [...imports].slice(0, 80),
    comments,
  };
}

/** Analyze a downloaded source map: list sources/sourcesContent, extract endpoints and redacted secrets. */
export function analyzeSourceMap(text: string, mapUrl: string): Record<string, unknown> {
  try {
    const map = JSON.parse(text) as { file?: string; sources?: string[]; sourcesContent?: Array<string | null>; mappings?: string };
    const sources = Array.isArray(map.sources) ? map.sources.slice(0, 200) : [];
    const contents = Array.isArray(map.sourcesContent) ? map.sourcesContent : [];
    const endpoints = new Map<string, JsEndpoint>();
    const secrets: Array<Record<string, string>> = [];
    for (let i = 0; i < contents.length; i++) {
      const content = contents[i];
      if (typeof content !== 'string' || !content) continue;
      const srcName = `${mapUrl}#${sources[i] ?? i}`;
      const a = analyzeJsSource(content.slice(0, 400_000), srcName);
      for (const e of a.endpoints) if (!endpoints.has(e.endpoint.toLowerCase())) endpoints.set(e.endpoint.toLowerCase(), e);
      for (const s of a.secrets) if (secrets.length < 30) secrets.push(s);
    }
    return { url: mapUrl, valid: true, file: map.file ?? null, sourceCount: sources.length, sources: sources.slice(0, 100), sourcesWithContent: contents.filter((c) => typeof c === 'string' && c.length > 0).length, endpoints: [...endpoints.values()].slice(0, 200), secrets };
  } catch (err) {
    return { url: mapUrl, valid: false, error: (err as Error).message };
  }
}

export function extractEndpointsFromHtmlForms(forms: DiscoveredForm[]): Array<{ endpoint: string; method: string; parameters: string[] }> {
  return forms.map((f) => {
    let path = f.action;
    try { const u = new URL(f.action); path = u.pathname + u.search; } catch { /* ignore */ }
    return { endpoint: path, method: f.method, parameters: f.inputs.map((i) => i.name).filter(Boolean) };
  });
}
