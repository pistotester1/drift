export interface BusEvent {
  type: string;
  ts: string;
  data: Record<string, unknown>;
}

export type BusListener = (event: BusEvent) => void;

/** In-process pub/sub used to fan out live updates to SSE clients. */
export class EventBus {
  private readonly listeners = new Set<BusListener>();
  private seq = 0;

  subscribe(listener: BusListener): () => void {
    this.listeners.add(listener);
    return () => this.listeners.delete(listener);
  }

  emit(type: string, data: Record<string, unknown>, ts = new Date().toISOString()): void {
    const event: BusEvent = { type, ts, data: { ...data, _seq: ++this.seq } };
    for (const listener of this.listeners) {
      try {
        listener(event);
      } catch {
        /* a broken subscriber must never break the platform */
      }
    }
  }
}
