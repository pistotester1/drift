/**
 * Static subdomain-takeover fingerprint table derived from the public can-i-take-over-xyz
 * fingerprint collection (https://github.com/EdOverflow/can-i-take-over-xyz) and provider docs.
 * Stored in-repository only; DRIFT never fetches this table at runtime.
 * A provider match is only a lead — proof requires BOTH a still-pointing CNAME and a fresh
 * response containing the provider-specific unclaimed/not-found signature.
 */
export interface SubdomainTakeoverFingerprint {
  provider: string;
  label: string;
  cnameSuffixes: string[];
  /** Optional regex strings matched against the normalized CNAME target (static data). */
  cnameRegexes?: string[];
  signatures: string[];
  reference: 'can-i-take-over-xyz';
}

export const SUBDOMAIN_TAKEOVER_FINGERPRINTS: SubdomainTakeoverFingerprint[] = [
  {
    provider: 'github-pages',
    label: 'GitHub Pages',
    cnameSuffixes: ['github.io', 'githubusercontent.com'],
    signatures: [
      "There isn't a GitHub Pages site here",
      'For root URLs (like http://example.com/) you must provide an index.html file',
      "404 There isn't a GitHub Pages site here",
    ],
    reference: 'can-i-take-over-xyz',
  },
  {
    provider: 'heroku',
    label: 'Heroku',
    cnameSuffixes: ['herokuapp.com', 'herokussl.com', 'herokudns.com'],
    signatures: ['No such app', 'There is no app configured at that hostname', 'Heroku | No such app'],
    reference: 'can-i-take-over-xyz',
  },
  {
    provider: 'aws-s3',
    label: 'AWS S3',
    cnameSuffixes: ['s3.amazonaws.com'],
    cnameRegexes: ['^[a-z0-9.-]+\\.s3(?:[.-][a-z0-9-]+)?\\.amazonaws\\.com$'],
    signatures: ['NoSuchBucket', 'The specified bucket does not exist'],
    reference: 'can-i-take-over-xyz',
  },
  {
    provider: 'azure',
    label: 'Microsoft Azure',
    cnameSuffixes: ['azurewebsites.net', 'cloudapp.azure.com', 'trafficmanager.net', 'blob.core.windows.net', 'azurestaticapps.net'],
    signatures: [
      'Error 404 - Web app not found',
      'Microsoft Azure Web App - Error 404',
      'The requested URI does not represent any resource on the server',
    ],
    reference: 'can-i-take-over-xyz',
  },
  {
    provider: 'fastly',
    label: 'Fastly',
    cnameSuffixes: ['fastly.net', 'fastlylb.net', 'fastly-edge.com'],
    signatures: ['Fastly error: unknown domain', 'Fastly error: unknown domain:'],
    reference: 'can-i-take-over-xyz',
  },
  {
    provider: 'shopify',
    label: 'Shopify',
    cnameSuffixes: ['myshopify.com'],
    signatures: ['Sorry, this shop is currently unavailable', 'This shop is currently unavailable'],
    reference: 'can-i-take-over-xyz',
  },
  {
    provider: 'netlify',
    label: 'Netlify',
    cnameSuffixes: ['netlify.app', 'netlify.com'],
    signatures: ['Not Found - Request ID', 'Page not found - Netlify'],
    reference: 'can-i-take-over-xyz',
  },
  {
    provider: 'vercel',
    label: 'Vercel',
    cnameSuffixes: ['vercel.app', 'now.sh'],
    signatures: ['DEPLOYMENT_NOT_FOUND', 'The deployment could not be found on Vercel'],
    reference: 'can-i-take-over-xyz',
  },
  {
    provider: 'ghost',
    label: 'Ghost',
    cnameSuffixes: ['ghost.io'],
    signatures: ['The thing you were looking for is no longer here', 'Domain error. To use a custom domain on Ghost'],
    reference: 'can-i-take-over-xyz',
  },
  {
    provider: 'surge',
    label: 'Surge.sh',
    cnameSuffixes: ['surge.sh'],
    signatures: ['project not found', 'Project not found'],
    reference: 'can-i-take-over-xyz',
  },
  {
    provider: 'fly',
    label: 'Fly.io',
    cnameSuffixes: ['fly.dev'],
    signatures: ['404 Not Found: This application is not running', 'Could not find app'],
    reference: 'can-i-take-over-xyz',
  },
  {
    provider: 'render',
    label: 'Render',
    cnameSuffixes: ['onrender.com'],
    signatures: ['No such service', 'Not Found - Render'],
    reference: 'can-i-take-over-xyz',
  },
  {
    provider: 'gitlab',
    label: 'GitLab Pages',
    cnameSuffixes: ['gitlab.io'],
    signatures: ['The page could not be found', '404 · GitLab'],
    reference: 'can-i-take-over-xyz',
  },
  {
    provider: 'bitbucket',
    label: 'Bitbucket Cloud',
    cnameSuffixes: ['bitbucket.io'],
    signatures: ['Repository not found', 'The requested repository either does not exist or you do not have access'],
    reference: 'can-i-take-over-xyz',
  },
];

export function normalizeCnameTarget(cname: string): string {
  return String(cname ?? '').trim().toLowerCase().replace(/\.+$/g, '');
}

export function matchTakeoverCname(cname: string): SubdomainTakeoverFingerprint | null {
  const target = normalizeCnameTarget(cname);
  if (!target || target.includes('..') || !/^[a-z0-9.-]+$/.test(target)) return null;
  for (const fp of SUBDOMAIN_TAKEOVER_FINGERPRINTS) {
    if (fp.cnameSuffixes.some((suffix) => target === suffix || target.endsWith(`.${suffix}`))) return fp;
    if (fp.cnameRegexes?.some((pattern) => { try { return new RegExp(pattern, 'i').test(target); } catch { return false; } })) return fp;
  }
  return null;
}

export function matchTakeoverResponse(providerOrFingerprint: string | SubdomainTakeoverFingerprint, body: string): { provider: string; label: string; matchedSignature: string; reference: 'can-i-take-over-xyz' } | null {
  const fp = typeof providerOrFingerprint === 'string'
    ? SUBDOMAIN_TAKEOVER_FINGERPRINTS.find((f) => f.provider === providerOrFingerprint)
    : providerOrFingerprint;
  if (!fp) return null;
  const lower = String(body ?? '').toLowerCase();
  for (const signature of fp.signatures) {
    if (signature && lower.includes(signature.toLowerCase())) {
      return { provider: fp.provider, label: fp.label, matchedSignature: signature, reference: fp.reference };
    }
  }
  return null;
}
