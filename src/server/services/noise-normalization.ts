/**
 * Shared dynamic-noise normalization used by response differential comparison
 * (evidence-analysis) and false-positive rejection-reason mining. Keep one
 * implementation so both subsystems strip the same finding-specific noise while
 * preserving meaningful technical distinctions (status codes, class names,
 * control/evidence terminology, security concepts, etc.).
 */

function decodeUrl(value: string): string {
  try { return decodeURIComponent(value); } catch { return value; }
}

/** Remove payload echoes (raw/decoded/url-encoded variants) from response text. */
export function stripEchoedValues(text: string, echoedValues: string[]): string {
  let out = String(text ?? '');
  for (const v of echoedValues) {
    if (!v) continue;
    for (const variant of [v, decodeUrl(v), encodeURIComponent(v), encodeURIComponent(v).replace(/%20/g, '+')]) {
      if (variant && variant.length >= 2) out = out.split(variant).join('<ECHO>');
    }
  }
  return out;
}

/**
 * Strip finding-specific dynamic noise: URLs, prefixed entity IDs, UUIDs,
 * timestamps, long hex values, opaque long tokens, numeric IDs >= 4 digits and
 * known dynamic JSON fields. Three-digit HTTP status codes and short technical
 * terms are intentionally preserved.
 */
export function normalizeDynamicNoise(text: string): string {
  let out = String(text ?? '');
  // URLs (keep a stable placeholder so URL-shaped dynamic values do not split clusters).
  out = out.replace(/\bhttps?:\/\/[^\s"'<>)\]}]+/gi, '<URL>');
  // Prefixed DRIFT entity/evidence IDs.
  out = out.replace(/\b(?:trf|fnd|tsk|prj|art|evt|lce|run|sess|oast|oastd|tgt|pol|rpt|req|snd|msg|ldr|fpp|cov|ast|knw|pln|chn|imp|prm|ret)_[A-Za-z0-9-]{3,}\b/g, '<ID>');
  // UUIDs.
  out = out.replace(/\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b/gi, '<UUID>');
  // ISO-8601-ish timestamps (finding/event timestamps).
  out = out.replace(/\b\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?\b/g, '<TIMESTAMP>');
  // Epoch seconds/milliseconds.
  out = out.replace(/\b\d{10,13}\b/g, '<TS>');
  // Long hex hashes/IDs.
  out = out.replace(/\b[0-9a-f]{16,}\b/gi, '<HEX>');
  // Dynamic JSON fields.
  out = out.replace(/"(csrf|csrf_token|xsrf|nonce|request_?id|trace_?id|timestamp|server_?time|session_?id|finding_?id|task_?id|request_?uid|uuid)"\s*:\s*"[^"]*"/gi, '"$1":"<DYNAMIC>"');
  // Opaque high-entropy tokens (>= 28 chars); ordinary technical words are shorter.
  out = out.replace(/\b[A-Za-z0-9_-]{28,}\b/g, '<TOKEN>');
  // Standalone numeric IDs / years / dynamic counters >= 4 digits (HTTP 3-digit statuses preserved).
  out = out.replace(/\b\d{4,}\b/g, '<NUM>');
  return out;
}

/**
 * Normalize an HTTP body/text for structural comparison while removing echoes
 * and dynamic noise. Used by boolean SQLi analysis and rejection-reason mining.
 */
export function normalizeDynamicForCompare(body: string, echoedValues: string[] = []): string {
  const out = normalizeDynamicNoise(stripEchoedValues(body, echoedValues));
  return out.replace(/\s+/g, ' ').trim();
}

const MINING_STOP_WORDS = new Set([
  'the', 'and', 'for', 'with', 'from', 'that', 'this', 'into', 'via', 'were', 'was', 'are', 'is', 'be', 'been', 'being',
  'has', 'have', 'had', 'not', 'but', 'only', 'also', 'than', 'then', 'when', 'where', 'which', 'while', 'what', 'who',
  'its', 'their', 'there', 'here', 'they', 'them', 'you', 'your', 'our', 'ours', 'a', 'an', 'of', 'to', 'in', 'on', 'at',
  'by', 'as', 'or', 'if', 'it', 'we', 'he', 'she', 'his', 'her', 'all', 'any', 'each', 'more', 'most', 'some', 'such',
  'can', 'could', 'should', 'would', 'may', 'might', 'must', 'do', 'does', 'did', 'done', 'so', 'too', 'very', 'just',
]);

/** Tokenization + unigram/bigram extraction over shared noise-normalized rejection text. */
export function tokenizeForMining(text: string): { normalized: string; tokens: string[]; ngrams: Set<string> } {
  const normalized = normalizeDynamicForCompare(text).toLowerCase().replace(/[^a-z0-9_<>\-]+/g, ' ').replace(/\s+/g, ' ').trim();
  const rawTokens = normalized.split(' ').map((t) => t.replace(/^[-_]+|[-_]+$/g, '')).filter((t) => t.length >= 2 && !/^<.*>$/.test(t) && !MINING_STOP_WORDS.has(t));
  const tokens = [...new Set(rawTokens)];
  const ngrams = new Set<string>(tokens);
  for (let i = 0; i + 1 < rawTokens.length; i++) {
    if (rawTokens[i] !== rawTokens[i + 1]) ngrams.add(`${rawTokens[i]}_${rawTokens[i + 1]}`);
  }
  return { normalized, tokens, ngrams };
}

export function jaccardSimilarity(a: Set<string>, b: Set<string>): number {
  if (!a.size || !b.size) return 0;
  let inter = 0;
  const [small, big] = a.size <= b.size ? [a, b] : [b, a];
  for (const x of small) if (big.has(x)) inter++;
  const union = a.size + b.size - inter;
  return union > 0 ? inter / union : 0;
}
