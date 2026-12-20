import { useEffect, useState, type ReactNode } from 'react';
import { Icon } from './Icon';
import { titleCase } from '../format';

export function norm(s: string): string {
  return String(s ?? '').toLowerCase().replace(/_/g, '-').replace(/\s+/g, '-');
}

export function StatusBadge({ status, label, dot = true }: { status: string; label?: string; dot?: boolean }) {
  return (
    <span className={`badge badge-${norm(status)}`}>
      {dot && <span className="badge-dot" />}
      {label ?? titleCase(status)}
    </span>
  );
}

export function SeverityBadge({ severity }: { severity: string }) {
  return <span className={`badge badge-${norm(severity)}`}>{String(severity).toUpperCase()}</span>;
}

export function VerificationBadge({ status }: { status: string }) {
  const labels: Record<string, string> = { pending: 'Pending verification', confirmed: 'Confirmed', potential: 'Potential', inconclusive: 'Inconclusive', falsified: 'Falsified' };
  return <span className={`badge badge-${norm(status)}`}>{labels[status] ?? titleCase(status)}</span>;
}

export function RetestBadge({ state }: { state: string }) {
  if (!state || state === 'none') return null;
  const labels: Record<string, string> = { requested: 'Retest requested', running: 'Retest running', still_present: 'Retest: still present', fixed: 'Retest: fixed', partial: 'Retest: partial', inconclusive: 'Retest: inconclusive' };
  return <span className={`badge badge-${norm(state)}`}>{labels[state] ?? titleCase(state)}</span>;
}

export function KindBadge({ kind }: { kind: string }) {
  if (kind === 'assessment') return null;
  return <span className="badge badge-kind">{titleCase(kind)}</span>;
}

export function MethodBadge({ method }: { method: string }) {
  const m = String(method || 'GET').toUpperCase();
  return <span className={`method method-${m}`}>{m}</span>;
}

export function Modal({ title, onClose, children, footer, size = '' }: { title: ReactNode; onClose: () => void; children: ReactNode; footer?: ReactNode; size?: '' | 'modal-sm' | 'modal-lg' }) {
  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape') onClose();
    };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, [onClose]);
  return (
    <div className="modal-backdrop" onMouseDown={(e) => { if (e.target === e.currentTarget) onClose(); }}>
      <div className={`modal ${size}`} role="dialog" aria-modal="true">
        <div className="modal-header">
          <h3>{title}</h3>
          <button className="modal-close" onClick={onClose} aria-label="Close">
            ×
          </button>
        </div>
        <div className="modal-body">{children}</div>
        {footer && <div className="modal-footer">{footer}</div>}
      </div>
    </div>
  );
}

export function ConfirmDialog({ open, title, message, confirmLabel = 'Confirm', danger, busy, onConfirm, onCancel }: { open: boolean; title: string; message: ReactNode; confirmLabel?: string; danger?: boolean; busy?: boolean; onConfirm: () => void; onCancel: () => void }) {
  if (!open) return null;
  return (
    <Modal title={title} onClose={onCancel} size="modal-sm" footer={<><button className="btn btn-ghost" onClick={onCancel} disabled={busy}>Cancel</button><button className={`btn ${danger ? 'btn-danger' : 'btn-primary'}`} onClick={onConfirm} disabled={busy}>{busy ? <span className="spinner" /> : null}{confirmLabel}</button></>}>
      <div className="muted" style={{ lineHeight: 1.6 }}>{message}</div>
    </Modal>
  );
}

export function EmptyState({ icon = 'info', title, description, action }: { icon?: string; title: string; description?: ReactNode; action?: ReactNode }) {
  return (
    <div className="empty">
      <div className="empty-icon"><Icon name={icon} size={22} /></div>
      <h3>{title}</h3>
      {description && <p>{description}</p>}
      {action}
    </div>
  );
}

export function LoadingBlock({ label = 'Loading…' }: { label?: string }) {
  return (
    <div className="loading-block">
      <span className="spinner lg" /> <span>{label}</span>
    </div>
  );
}

export function ErrorBanner({ message, onRetry }: { message: string; onRetry?: () => void }) {
  return (
    <div className="banner banner-error mb-16">
      <Icon name="alert" size={17} style={{ flex: '0 0 17px', marginTop: 1 }} />
      <div className="grow"><b>Something went wrong.</b> {message}</div>
      {onRetry && <button className="btn btn-sm btn-secondary" onClick={onRetry}>Retry</button>}
    </div>
  );
}

export function InfoBanner({ kind = 'info', children }: { kind?: 'info' | 'warn' | 'error' | 'success'; children: ReactNode }) {
  const icon = kind === 'warn' || kind === 'error' ? 'alert' : kind === 'success' ? 'check' : 'info';
  return (
    <div className={`banner banner-${kind}`}>
      <Icon name={icon} size={16} style={{ flex: '0 0 16px', marginTop: 2 }} />
      <div className="grow">{children}</div>
    </div>
  );
}

export function ProgressBar({ value, status }: { value: number; status?: string }) {
  const cls = status === 'completed' ? 'done' : status === 'failed' ? 'fail' : '';
  return (
    <div className="progress" role="progressbar" aria-valuenow={value} aria-valuemin={0} aria-valuemax={100}>
      <div className={`progress-fill ${cls}`} style={{ width: `${Math.max(0, Math.min(100, value))}%` }} />
    </div>
  );
}

export function CopyButton({ text, label = 'Copy' }: { text: string; label?: string }) {
  const [copied, setCopied] = useState(false);
  return (
    <button
      className="btn btn-ghost btn-sm"
      onClick={async () => {
        try {
          await navigator.clipboard.writeText(text);
          setCopied(true);
          window.setTimeout(() => setCopied(false), 1400);
        } catch {
          /* clipboard may be unavailable */
        }
      }}
      title={label}
    >
      <Icon name={copied ? 'check' : 'copy'} size={13} />
      {copied ? 'Copied' : label}
    </button>
  );
}

export function Toggle({ checked, onChange, label }: { checked: boolean; onChange: (v: boolean) => void; label?: string }) {
  return <button type="button" className={`switch ${checked ? 'on' : ''}`} role="switch" aria-checked={checked} aria-label={label} onClick={() => onChange(!checked)} />;
}
