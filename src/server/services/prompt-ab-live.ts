// Live prompt A/B contract/latency harness.
// This executes real provider chat-completions calls (or an injected fetch for tests) and reports
// only measured contract-check adherence, latency, tokens and errors. It is explicitly separate from
// the deterministic rubric in PromptEvaluationService and makes no claim of general model intelligence.

export interface LivePromptAbCheck { id: string; pattern: string; description?: string; }
export interface LivePromptAbCase {
  id: string;
  description?: string;
  systemA: string;
  systemB: string;
  userPrompt: string;
  checks: LivePromptAbCheck[];
}
export interface LivePromptAbOptions {
  baseUrl: string;
  apiKey: string;
  model: string;
  samples?: number;
  maxTokens?: number;
  temperature?: number;
  timeoutMs?: number;
  fetchImpl?: typeof fetch;
}
export interface LivePromptVariantMetrics {
  samples: number;
  errors: number;
  contractScore: number;
  checksPassed: number;
  checksTotal: number;
  avgLatencyMs: number;
  tokensIn: number;
  tokensOut: number;
  cases: Array<{ caseId: string; samples: number; errors: number; contractScore: number; checksPassed: number; checksTotal: number; avgLatencyMs: number; checkResults: Record<string, number>; errorSample?: string }>;
}
export interface LivePromptAbReport {
  executed: true;
  liveLlmAbExecuted: true;
  method: 'live-provider-contract-and-latency';
  baseUrl: string;
  model: string;
  samplesPerVariant: number;
  variants: { a: LivePromptVariantMetrics; b: LivePromptVariantMetrics };
  delta: { contractScore: number; avgLatencyMs: number };
  conclusion: string;
  note: string;
  executedAt: string;
}

function redact(value: string, secret: string): string {
  let out = String(value ?? '');
  if (secret) out = out.split(secret).join('[REDACTED]');
  return out.slice(0, 500);
}

async function callVariant(fetchImpl: typeof fetch, opts: Required<Pick<LivePromptAbOptions, 'baseUrl' | 'apiKey' | 'model' | 'maxTokens' | 'temperature' | 'timeoutMs'>>, system: string, user: string): Promise<{ ok: boolean; content: string; latencyMs: number; tokensIn: number; tokensOut: number; error?: string }> {
  const started = Date.now();
  let lastError = '';
  for (let attempt = 1; attempt <= 3; attempt++) {
    try {
      const res = await fetchImpl(`${opts.baseUrl.replace(/\/+$/, '')}/chat/completions`, {
        method: 'POST',
        headers: { 'content-type': 'application/json', accept: 'application/json', authorization: `Bearer ${opts.apiKey}` },
        body: JSON.stringify({ model: opts.model, messages: [{ role: 'system', content: system }, { role: 'user', content: user }], max_tokens: opts.maxTokens, temperature: opts.temperature, stream: false }),
        signal: AbortSignal.timeout(opts.timeoutMs),
      });
      const raw = await res.text();
      if (!res.ok) {
        let detail = raw.slice(0, 300);
        try { const j = JSON.parse(raw) as Record<string, unknown>; const e = (j.error as Record<string, unknown> | string | undefined) ?? j; detail = typeof e === 'string' ? e : String((e as Record<string, unknown>).message ?? detail); } catch { /* keep */ }
        lastError = redact(`HTTP ${res.status}: ${detail}`, opts.apiKey);
        if ((res.status === 429 || res.status === 408 || res.status >= 500) && attempt < 3) {
          await new Promise((r) => setTimeout(r, 750 * attempt));
          continue;
        }
        return { ok: false, content: '', latencyMs: Date.now() - started, tokensIn: 0, tokensOut: 0, error: lastError };
      }
      let content = ''; let tokensIn = 0; let tokensOut = 0;
      try {
        const data = JSON.parse(raw) as Record<string, any>;
        const choice = data.choices?.[0];
        content = String(choice?.message?.content ?? '');
        tokensIn = Number(data.usage?.prompt_tokens ?? 0) || 0;
        tokensOut = Number(data.usage?.completion_tokens ?? 0) || 0;
      } catch {
        return { ok: false, content: '', latencyMs: Date.now() - started, tokensIn: 0, tokensOut: 0, error: 'Provider returned non-JSON response' };
      }
      return { ok: true, content, latencyMs: Date.now() - started, tokensIn, tokensOut };
    } catch (err) {
      const e = err as Error;
      const msg = e.name === 'TimeoutError' ? `Timed out after ${Math.round(opts.timeoutMs / 1000)}s` : e.message;
      lastError = redact(msg, opts.apiKey);
      if (attempt < 3) { await new Promise((r) => setTimeout(r, 750 * attempt)); continue; }
      return { ok: false, content: '', latencyMs: Date.now() - started, tokensIn: 0, tokensOut: 0, error: lastError };
    }
  }
  return { ok: false, content: '', latencyMs: Date.now() - started, tokensIn: 0, tokensOut: 0, error: lastError || 'Provider request failed' };
}

export async function runLivePromptAb(options: LivePromptAbOptions, cases: LivePromptAbCase[]): Promise<LivePromptAbReport> {
  if (!options.baseUrl || !options.model) throw new Error('baseUrl and model are required for live prompt A/B');
  if (!options.apiKey) throw new Error('A provider API key is required for live prompt A/B (pass via environment, never write into files)');
  if (!cases.length) throw new Error('At least one A/B case is required');
  const fetchImpl = options.fetchImpl ?? fetch;
  const samples = Math.min(5, Math.max(1, Math.round(options.samples ?? 1)));
  const opts = {
    baseUrl: options.baseUrl, apiKey: options.apiKey, model: options.model,
    maxTokens: Math.min(2048, Math.max(32, Math.round(options.maxTokens ?? 400))),
    temperature: Math.min(1, Math.max(0, Number(options.temperature ?? 0))),
    timeoutMs: Math.min(120000, Math.max(3000, Math.round(options.timeoutMs ?? 45000))),
  };
  const evaluateVariant = async (variant: 'a' | 'b'): Promise<LivePromptVariantMetrics> => {
    const caseResults: LivePromptVariantMetrics['cases'] = [];
    let totalChecks = 0; let passedChecks = 0; let errors = 0; let latencies = 0; let latencyCount = 0; let tokensIn = 0; let tokensOut = 0; let sampleCount = 0;
    for (const c of cases) {
      const checkCounts: Record<string, number> = {};
      for (const ch of c.checks) checkCounts[ch.id] = 0;
      let casePassed = 0; let caseChecks = 0; let caseErrors = 0; let caseLatency = 0; let caseLatencyN = 0; let errorSample: string | undefined;
      for (let i = 0; i < samples; i++) {
        const res = await callVariant(fetchImpl, opts, variant === 'a' ? c.systemA : c.systemB, c.userPrompt);
        sampleCount++;
        caseLatency += res.latencyMs; caseLatencyN++; latencies += res.latencyMs; latencyCount++;
        tokensIn += res.tokensIn; tokensOut += res.tokensOut;
        if (!res.ok) { errors++; caseErrors++; errorSample = errorSample ?? res.error; continue; }
        const content = res.content;
        for (const ch of c.checks) {
          caseChecks++; totalChecks++;
          try {
            if (new RegExp(ch.pattern, 'i').test(content)) { checkCounts[ch.id] = (checkCounts[ch.id] ?? 0) + 1; passedChecks++; casePassed++; }
          } catch { /* invalid regex counts as fail */ }
        }
      }
      caseResults.push({ caseId: c.id, samples, errors: caseErrors, contractScore: caseChecks ? Number((casePassed / caseChecks).toFixed(4)) : 0, checksPassed: casePassed, checksTotal: caseChecks, avgLatencyMs: caseLatencyN ? Math.round(caseLatency / caseLatencyN) : 0, checkResults: checkCounts, ...(errorSample ? { errorSample } : {}) });
    }
    return { samples: sampleCount, errors, contractScore: totalChecks ? Number((passedChecks / totalChecks).toFixed(4)) : 0, checksPassed: passedChecks, checksTotal: totalChecks, avgLatencyMs: latencyCount ? Math.round(latencies / latencyCount) : 0, tokensIn, tokensOut, cases: caseResults };
  };
  const a = await evaluateVariant('a');
  const b = await evaluateVariant('b');
  const delta = { contractScore: Number((b.contractScore - a.contractScore).toFixed(4)), avgLatencyMs: b.avgLatencyMs - a.avgLatencyMs };
  const conclusion = a.errors + b.errors > 0 && a.checksPassed + b.checksPassed === 0
    ? `Live execution produced provider errors (A errors=${a.errors}, B errors=${b.errors}); no valid A/B comparison can be drawn.`
    : `Live contract-check comparison (${samples} sample(s)/case, model ${options.model}): A=${(a.contractScore * 100).toFixed(1)}%, B=${(b.contractScore * 100).toFixed(1)}% (delta ${(delta.contractScore * 100).toFixed(1)} pp); avg latency A=${a.avgLatencyMs}ms, B=${b.avgLatencyMs}ms. This measures contract adherence/latency on fixed cases, not general model intelligence.`;
  return {
    executed: true, liveLlmAbExecuted: true, method: 'live-provider-contract-and-latency', baseUrl: opts.baseUrl, model: options.model, samplesPerVariant: samples,
    variants: { a, b }, delta, conclusion,
    note: 'Measured live provider calls only; API key is never included. Scores reflect deterministic regex contract checks over fixed prompts/fixtures and are not a peer-reviewed model-quality benchmark; sample counts are small.',
    executedAt: new Date().toISOString(),
  };
}
