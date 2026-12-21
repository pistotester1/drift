import { useEffect, useState } from 'react';
import { errorMessage, get } from '../api';
import { Icon } from '../components/Icon';
import { EmptyState, ErrorBanner, InfoBanner, LoadingBlock } from '../components/ui';
import { fmtDate } from '../format';

function fmtVal(v: unknown): string {
  if (v === null || v === undefined) return '—';
  if (typeof v === 'number') return Number.isInteger(v) ? String(v) : v.toFixed(4);
  if (typeof v === 'boolean') return v ? 'yes' : 'no';
  if (Array.isArray(v)) return v.length <= 4 ? v.join(', ') : `${v.length} items`;
  if (typeof v === 'object') return Object.entries(v as Record<string, unknown>).slice(0, 4).map(([k, x]) => `${k}=${fmtVal(x)}`).join(' · ');
  return String(v);
}

function MetricGrid({ data }: { data: Record<string, any> }) {
  const entries = Object.entries(data).filter(([, v]) => v === null || ['string', 'number', 'boolean'].includes(typeof v));
  return (
    <div className="grid grid-3" style={{ gap: 10 }}>
      {entries.map(([k, v]) => (
        <div key={k} className="card card-pad" style={{ padding: 12 }}>
          <div className="tiny muted mono">{k}</div>
          <div style={{ fontWeight: 700, fontSize: 17, marginTop: 3 }}>{fmtVal(v)}</div>
        </div>
      ))}
    </div>
  );
}

function summarizeDataset(d: any): { title: string; description: string; metrics: Record<string, any>; extra?: any } {
  return {
    title: d?.title || d?.label || 'Benchmark dataset',
    description: d?.description || d?.note || '',
    metrics: d?.metrics || d?.summary || d || {},
    extra: d,
  };
}

export function BenchmarksPage() {
  const [data, setData] = useState<any | null>(null);
  const [error, setError] = useState('');
  const load = () => get<any>('/api/benchmark').then(setData).catch((e) => setError(errorMessage(e)));
  useEffect(() => { load(); }, []);

  const latest = data?.latest?.data ?? null;
  const datasets: Array<[string, any]> = latest?.datasets ? Object.entries(latest.datasets) : [];
  const scenarios: any[] = latest?.scenarios ?? latest?.perScenario ?? [];

  return (
    <div className="page">
      <div className="page-header">
        <div>
          <h1 className="page-title"><Icon name="benchmark" size={23} /> Benchmark results</h1>
          <p className="page-sub">Honest, reproducible benchmark results. Deterministic engine tests, scripted mock-LLM lifecycle tests and optional live-LLM runs are reported separately — never blended into a single inflated figure. Live model availability/cost varies and is shown only when actually executed.</p>
        </div>
        <div className="header-actions"><button className="btn btn-secondary" onClick={load}><Icon name="refresh" size={15} />Refresh</button></div>
      </div>
      {error && <ErrorBanner message={error} onRetry={load} />}
      {!data ? <LoadingBlock label="Loading benchmark results…" /> : !latest ? (
        <div className="card"><EmptyState icon="benchmark" title="No benchmark artifact available" description="Run the benchmark harness (npm run benchmark:0_3, benchmark:v5 or benchmark:v4) to generate a benchmark artifact; the newest available artifact will appear here." /></div>
      ) : (
        <>
          <div className="card card-pad mb-16">
            <div className="row wrap" style={{ gap: 8 }}>
              <span className="badge badge-kind">{data.latest.file}</span>
              {latest.version && <span className="badge badge-outline">DRIFT v{latest.version}</span>}
              {latest.generatedAt && <span className="badge badge-neutral">generated {fmtDate(latest.generatedAt, true)}</span>}
              {latest.environment && <span className="tiny muted">{JSON.stringify(latest.environment)}</span>}
            </div>
            {latest.note && <div className="small muted mt-8">{latest.note}</div>}
          </div>

          {latest.headline && (
            <div className="card card-pad mb-16">
              <div className="section-title"><Icon name="activity" size={14} /> Headline metrics (see dataset separation below)</div>
              <MetricGrid data={latest.headline} />
            </div>
          )}

          {datasets.length > 0 && (
            <div className="stack mb-16">
              {datasets.map(([key, raw]) => {
                const d = summarizeDataset(raw);
                return (
                  <div className="card card-pad" key={key}>
                    <div className="between wrap mb-12">
                      <div>
                        <div className="section-title" style={{ marginBottom: 4 }}><Icon name={key.includes('deterministic') ? 'shield' : key.includes('live') ? 'providers' : 'agents'} size={14} /> {d.title} <span className="mono tiny muted">({key})</span></div>
                        {d.description && <div className="small muted">{d.description}</div>}
                      </div>
                      {raw?.executed === false && <span className="badge badge-medium">not executed / unavailable</span>}
                      {raw?.executed === true && <span className="badge badge-confirmed">executed</span>}
                    </div>
                    {raw?.unavailableReason && <InfoBanner kind="warn">{raw.unavailableReason}</InfoBanner>}
                    <MetricGrid data={d.metrics} />
                    {raw?.confidenceIntervals && Object.keys(raw.confidenceIntervals).length > 0 && (
                      <div className="mt-12">
                        <div className="section-title"><Icon name="info" size={14} /> Confidence intervals / stability</div>
                        <pre className="http-pre">{JSON.stringify(raw.confidenceIntervals, null, 2)}</pre>
                      </div>
                    )}
                    {raw?.notes?.length > 0 && <ul className="small muted" style={{ paddingLeft: 18, marginTop: 10 }}>{raw.notes.map((n: string, i: number) => <li key={i}>{n}</li>)}</ul>}
                  </div>
                );
              })}
            </div>
          )}

          {scenarios.length > 0 && (
            <div className="card mb-16">
              <div className="card-body" style={{ paddingBottom: 8 }}><div className="section-title" style={{ margin: 0 }}><Icon name="plan" size={14} /> Scenario results ({scenarios.length})</div></div>
              <div className="table-wrap">
                <table className="table">
                  <thead><tr><th>Scenario</th><th>Class</th><th>Expected</th><th>Detected</th><th>Verified</th><th>Retested</th><th>Promoted</th><th>Notes</th></tr></thead>
                  <tbody>
                    {scenarios.slice(0, 200).map((s, i) => (
                      <tr key={s.id ?? i}>
                        <td><div className="cell-title">{s.title ?? s.name ?? s.id}</div><div className="cell-sub mono tiny">{s.id}</div></td>
                        <td className="small">{s.class ?? s.category ?? '—'}</td>
                        <td className="small">{s.expected ?? (s.shouldDetect === false ? 'negative control' : 'positive')}</td>
                        <td>{s.detected === undefined ? '—' : s.detected ? <span className="badge badge-confirmed">yes</span> : <span className="badge badge-neutral">no</span>}</td>
                        <td>{s.verified === undefined ? '—' : s.verified ? <span className="badge badge-confirmed">yes</span> : <span className="badge badge-high">no</span>}</td>
                        <td>{s.retested === undefined ? '—' : s.retested ? <span className="badge badge-confirmed">{s.retestVerdict ?? 'done'}</span> : <span className="badge badge-neutral">—</span>}</td>
                        <td>{s.promoted === undefined ? '—' : s.promoted ? <span className="badge badge-confirmed">yes</span> : <span className="badge badge-neutral">no</span>}</td>
                        <td className="tiny muted">{fmtVal(s.note ?? s.reason ?? s.limitation ?? '')}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>
          )}

          {latest.limitations?.length > 0 && (
            <div className="card card-pad mb-16">
              <div className="section-title"><Icon name="alert" size={14} /> Limitations &amp; interpretation</div>
              <ul className="small" style={{ paddingLeft: 18 }}>{latest.limitations.map((l: string, i: number) => <li key={i}>{l}</li>)}</ul>
            </div>
          )}
          {latest.raw && <details className="card card-pad"><summary className="section-title" style={{ margin: 0, cursor: 'pointer' }}>Raw benchmark artifact JSON</summary><pre className="http-pre" style={{ marginTop: 12, maxHeight: 480 }}>{JSON.stringify(latest, null, 2)}</pre></details>}
          <div className="mt-16"><InfoBanner kind="info">Reproduce locally: <span className="mono">npm run benchmark:0_3</span> (add <span className="mono">-- --live-llm --model &lt;model-id&gt;</span> with an env-only provider key), or <span className="mono">npm run benchmark:v5 -- --real-apps</span>. CLI: <span className="mono">drift benchmark</span>. Deterministic engine results measure detector/gate correctness; hard negatives, chain/stateful/recovery, real-app ground truth, live-model results and competitor availability probes are separated; live-model accuracy is shown only when actually executed with an env-only provider key, and competitor scores are never invented.</InfoBanner></div>
        </>
      )}
    </div>
  );
}
