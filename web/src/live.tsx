import { createContext, useCallback, useContext, useEffect, useRef, useState, type ReactNode } from 'react';

export interface LiveEvent {
  type: string;
  data: Record<string, unknown>;
  ts?: string;
  _key?: number;
}

type Handler = (event: LiveEvent) => void;

interface LiveContextValue {
  connected: boolean;
  lastEvent: LiveEvent | null;
  recentEvents: LiveEvent[];
  subscribe: (handler: Handler) => () => void;
}

const LiveContext = createContext<LiveContextValue>({
  connected: false,
  lastEvent: null,
  recentEvents: [],
  subscribe: () => () => undefined,
});

const EVENT_TYPES = [
  'hello',
  'task.created',
  'task.updated',
  'task.deleted',
  'task.event',
  'task.completed',
  'task.stopped',
  'task.failed',
  'finding.created',
  'finding.updated',
  'finding.deleted',
  'finding.verified',
  'asset.updated',
  'knowledge.updated',
  'plan.updated',
  'integration.updated',
  'approval.created',
  'approval.updated',
  'retest.created',
  'retest.updated',
  'report.created',
  'report.deleted',
  'project.updated',
  'provider.updated',
  'settings.updated',
  'agent.delta',
];

export function LiveProvider({ children }: { children: ReactNode }) {
  const [connected, setConnected] = useState(false);
  const [lastEvent, setLastEvent] = useState<LiveEvent | null>(null);
  const [recentEvents, setRecentEvents] = useState<LiveEvent[]>([]);
  const handlersRef = useRef(new Set<Handler>());
  const seqRef = useRef(0);

  const subscribe = useCallback((handler: Handler) => {
    handlersRef.current.add(handler);
    return () => {
      handlersRef.current.delete(handler);
    };
  }, []);

  useEffect(() => {
    let es: EventSource | null = null;
    let closed = false;
    let retryTimer: number | undefined;
    const connect = () => {
      if (closed) return;
      es = new EventSource('/api/events', { withCredentials: true });
      es.onopen = () => setConnected(true);
      es.onerror = () => {
        setConnected(false);
        // EventSource auto-reconnects; if it was closed by auth/server, retry manually.
        if (es && es.readyState === EventSource.CLOSED && !closed) {
          window.clearTimeout(retryTimer);
          retryTimer = window.setTimeout(connect, 3000);
        }
      };
      for (const type of EVENT_TYPES) {
        es.addEventListener(type, (ev) => {
          let data: Record<string, unknown> = {};
          try {
            data = JSON.parse((ev as MessageEvent).data) as Record<string, unknown>;
          } catch {
            return;
          }
          if (type === 'hello') {
            setConnected(true);
            return;
          }
          const event: LiveEvent = { type, data, ts: typeof data.ts === 'string' ? data.ts : new Date().toISOString(), _key: ++seqRef.current };
          if (type !== 'agent.delta') {
            setLastEvent(event);
            const innerType = type === 'task.event' ? String((data.event as { type?: string } | undefined)?.type ?? '') : '';
            const notable = ['finding_created', 'verification_result', 'retest_result', 'task_completed', 'task_failed', 'task_canceled', 'approval_requested', 'approval_approved', 'approval_denied', 'agent_finished', 'finish_missing', 'scope_violation', 'report_generated', 'turn_limit_reached', 'timeout_exceeded', 'delegation_started', 'delegation_completed', 'delegation_failed', 'specialist_started', 'specialist_limit'];
            if (type !== 'task.event' || notable.includes(innerType)) {
              setRecentEvents((prev) => [...prev.slice(-59), event]);
            }
          }
          for (const h of handlersRef.current) {
            try {
              h(event);
            } catch {
              /* ignore subscriber errors */
            }
          }
        });
      }
    };
    connect();
    return () => {
      closed = true;
      window.clearTimeout(retryTimer);
      es?.close();
    };
  }, []);

  return <LiveContext.Provider value={{ connected, lastEvent, recentEvents, subscribe }}>{children}</LiveContext.Provider>;
}

export function useLive(handler: Handler, deps: unknown[] = []): void {
  const { subscribe } = useContext(LiveContext);
  const ref = useRef(handler);
  ref.current = handler;
  useEffect(() => {
    return subscribe((event) => ref.current(event));
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [subscribe, ...deps]);
}

export function useLiveState(): LiveContextValue {
  return useContext(LiveContext);
}

// ---------------- Toasts ----------------

export interface Toast {
  id: number;
  message: string;
  kind: 'info' | 'success' | 'error';
}

interface ToastContextValue {
  push: (message: string, kind?: Toast['kind']) => void;
}

const ToastContext = createContext<ToastContextValue>({ push: () => undefined });

export function ToastProvider({ children }: { children: ReactNode }) {
  const [toasts, setToasts] = useState<Toast[]>([]);
  const idRef = useRef(0);
  const push = useCallback((message: string, kind: Toast['kind'] = 'info') => {
    const id = ++idRef.current;
    setToasts((prev) => [...prev.slice(-4), { id, message, kind }]);
    window.setTimeout(() => setToasts((prev) => prev.filter((t) => t.id !== id)), kind === 'error' ? 6500 : 4200);
  }, []);
  return (
    <ToastContext.Provider value={{ push }}>
      {children}
      <div className="toast-stack" role="status" aria-live="polite">
        {toasts.map((t) => (
          <div key={t.id} className={`toast toast-${t.kind}`}>
            <span className="toast-dot" />
            <span>{t.message}</span>
            <button className="toast-close" onClick={() => setToasts((prev) => prev.filter((x) => x.id !== t.id))} aria-label="Dismiss">
              ×
            </button>
          </div>
        ))}
      </div>
    </ToastContext.Provider>
  );
}

export function useToast(): ToastContextValue {
  return useContext(ToastContext);
}
