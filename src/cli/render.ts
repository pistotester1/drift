import pc from 'picocolors';

const ANSI_RE = /\x1b\[[0-9;]*m/g;

export function stripAnsi(s: string): string {
  return s.replace(ANSI_RE, '');
}

export function truncate(s: string, max: number): string {
  if (max <= 1) return s.slice(0, max);
  const plain = stripAnsi(s);
  if (plain.length <= max) return s;
  // If colored, fall back to plain to avoid broken escape sequences.
  return plain === s ? s.slice(0, max - 1) + '…' : plain.slice(0, max - 1) + '…';
}

export function statusColor(status: string): string {
  const s = status.toLowerCase();
  const map: Record<string, (x: string) => string> = {
    queued: pc.gray,
    running: pc.cyan,
    paused: pc.yellow,
    waiting_approval: pc.magenta,
    stopping: pc.yellow,
    stopped: pc.gray,
    completed: pc.green,
    verified: pc.green,
    connected: pc.green,
    failed: pc.red,
    canceled: pc.gray,
    pending: pc.gray,
    approved: pc.green,
    denied: pc.red,
    confirmed: pc.green,
    potential: pc.yellow,
    inconclusive: pc.magenta,
    falsified: pc.red,
    still_present: pc.red,
    fixed: pc.green,
    partial: pc.yellow,
    ok: pc.green,
    error: pc.red,
  };
  return (map[s] ?? pc.white)(status.replace(/_/g, ' '));
}

export function severityColor(severity: string): string {
  const map: Record<string, (x: string) => string> = {
    critical: (x) => pc.bold(pc.red(x)),
    high: pc.red,
    medium: pc.yellow,
    low: pc.blue,
    info: pc.gray,
  };
  return (map[severity.toLowerCase()] ?? pc.white)(severity.toUpperCase());
}

export function fmtDate(iso: string | null | undefined, short = true): string {
  if (!iso) return '—';
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return String(iso);
  const pad = (n: number) => String(n).padStart(2, '0');
  const date = `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())}`;
  if (short) return `${date} ${pad(d.getHours())}:${pad(d.getMinutes())}`;
  return `${date} ${pad(d.getHours())}:${pad(d.getMinutes())}:${pad(d.getSeconds())}`;
}

export function timeAgo(iso: string | null | undefined): string {
  if (!iso) return '—';
  const t = new Date(iso).getTime();
  if (Number.isNaN(t)) return String(iso);
  const diff = Math.floor((Date.now() - t) / 1000);
  if (diff < 5) return 'just now';
  if (diff < 60) return `${diff}s ago`;
  if (diff < 3600) return `${Math.floor(diff / 60)}m ago`;
  if (diff < 86400) return `${Math.floor(diff / 3600)}h ago`;
  return `${Math.floor(diff / 86400)}d ago`;
}

export function table(headers: string[], rows: Array<Array<string | number | null | undefined>>, opts: { maxWidth?: number; noBorder?: boolean } = {}): string {
  const maxWidth = opts.maxWidth ?? 52;
  const clean = rows.map((r) => r.map((c) => truncate(String(c ?? ''), maxWidth)));
  const widths = headers.map((h, i) => Math.max(stripAnsi(h).length, ...clean.map((r) => stripAnsi(r[i] ?? '').length)));
  const pad = (s: string, w: number) => s + ' '.repeat(Math.max(0, w - stripAnsi(s).length));
  const lines: string[] = [];
  lines.push(pc.bold(widths.map((w, i) => pad(pc.bold(headers[i]), w)).join('  ')));
  if (!opts.noBorder) lines.push(pc.dim(widths.map((w) => '─'.repeat(w)).join('  ')));
  for (const r of clean) lines.push(widths.map((w, i) => pad(r[i] ?? '', w)).join('  ').trimEnd());
  return lines.join('\n');
}

export function heading(text: string): string {
  return pc.bold(pc.cyan(text));
}

export function kv(pairs: Array<[string, string | number | boolean | null | undefined]>): string {
  const width = Math.max(...pairs.map(([k]) => k.length));
  return pairs.map(([k, v]) => `${pc.dim(k.padEnd(width))}  ${v ?? '—'}`).join('\n');
}

export function printJson(value: unknown): void {
  process.stdout.write(JSON.stringify(value, null, 2) + '\n');
}

export function bullet(text: string, color: (s: string) => string = pc.reset): string {
  return `${color('•')} ${text}`;
}

export function section(title: string): string {
  return `\n${pc.bold(title)}\n${pc.dim('─'.repeat(Math.min(title.length + 8, 80)))}`;
}

export function progressBar(value: number, width = 20): string {
  const v = Math.min(100, Math.max(0, Math.round(value)));
  const filled = Math.round((v / 100) * width);
  return `${pc.cyan('█'.repeat(filled))}${pc.dim('░'.repeat(width - filled))} ${String(v).padStart(3)}%`;
}

export function wrapText(text: string, width = 100, indent = ''): string {
  const lines: string[] = [];
  for (const para of String(text ?? '').split(/\r?\n/)) {
    if (!para) {
      lines.push('');
      continue;
    }
    let line = '';
    for (const word of para.split(/\s+/)) {
      if ((line + ' ' + word).trim().length > width) {
        lines.push(indent + line.trim());
        line = word;
      } else {
        line += ' ' + word;
      }
    }
    if (line.trim()) lines.push(indent + line.trim());
  }
  return lines.join('\n');
}

export { pc };
