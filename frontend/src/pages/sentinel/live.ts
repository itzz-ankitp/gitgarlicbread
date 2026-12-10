/** One shared Server-Sent Events connection for all security-operations pages
 * (no polling). Topics: spectrum, event, alert, incident, lab, run. */
import { useEffect, useRef, useState } from "react";

type Fn = (data: any) => void;
const listeners = new Map<string, Set<Fn>>();
const statusFns = new Set<(s: string) => void>();
let es: EventSource | null = null;
let refs = 0;
let status = "connecting";

function setStatus(s: string) {
  status = s;
  statusFns.forEach((f) => f(s));
}

function open() {
  es = new EventSource("/api/cps/stream", { withCredentials: true });
  es.onopen = () => setStatus("live");
  es.onerror = () => setStatus(es?.readyState === EventSource.CLOSED ? "closed" : "reconnecting");
  es.onmessage = (m) => {
    try {
      const { topic, data } = JSON.parse(m.data);
      listeners.get(topic)?.forEach((f) => f(data));
      listeners.get("*")?.forEach((f) => f({ topic, data }));
    } catch {
      /* ignore malformed frame */
    }
  };
}

export function useLive(topic: string, fn: Fn) {
  const ref = useRef(fn);
  ref.current = fn;
  useEffect(() => {
    const h: Fn = (d) => ref.current(d);
    if (!listeners.has(topic)) listeners.set(topic, new Set());
    listeners.get(topic)!.add(h);
    if (refs++ === 0) open();
    return () => {
      listeners.get(topic)!.delete(h);
      if (--refs === 0) {
        es?.close();
        es = null;
        setStatus("connecting");
      }
    };
  }, [topic]);
}

export function useLiveStatus() {
  const [s, set] = useState(status);
  useEffect(() => {
    statusFns.add(set);
    return () => void statusFns.delete(set);
  }, []);
  return s;
}

/** Re-run `reload` (debounced) whenever any of the topics fires. */
export function useLiveReload(topics: string[], reload: () => void, ms = 600) {
  const t = useRef<number>();
  const fire = () => {
    window.clearTimeout(t.current);
    t.current = window.setTimeout(reload, ms);
  };
  for (const tp of topics) useLive(tp, fire); // fixed-length list per call site
}
