import { createContext, useCallback, useContext, useEffect, useRef, useState, type ReactNode } from "react";
import { ApiError } from "../api";

/* ------------------------------------------------------------ data hook */
export function useApi<T>(fn: () => Promise<T>, deps: unknown[] = [], intervalMs?: number) {
  const [data, setData] = useState<T | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(true);
  const alive = useRef(true);
  const load = useCallback(async (quiet = false) => {
    if (!quiet) setLoading(true);
    try {
      const d = await fn();
      if (alive.current) {
        setData(d);
        setError(null);
      }
    } catch (e) {
      if (alive.current) setError(e instanceof ApiError ? e.message : String(e));
    } finally {
      if (alive.current) setLoading(false);
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, deps);
  useEffect(() => {
    alive.current = true;
    load();
    let t: number | undefined;
    if (intervalMs) t = window.setInterval(() => load(true), intervalMs);
    return () => {
      alive.current = false;
      if (t) clearInterval(t);
    };
  }, [load, intervalMs]);
  return { data, error, loading, reload: load, setData };
}

/* ------------------------------------------------------------ primitives */
export function Panel({ title, actions, children, flush, className = "" }: { title?: ReactNode; actions?: ReactNode; children: ReactNode; flush?: boolean; className?: string }) {
  return (
    <section className={`panel ${className}`}>
      {(title || actions) && (
        <header className="panel-h">
          {typeof title === "string" ? <h3>{title}</h3> : title}
          {actions && <div className="row">{actions}</div>}
        </header>
      )}
      <div className={`panel-b ${flush ? "flush" : ""}`}>{children}</div>
    </section>
  );
}

export function PageHead({ title, sub, actions }: { title: string; sub?: ReactNode; actions?: ReactNode }) {
  return (
    <div className="page-head">
      <div>
        <h1>{title}</h1>
        {sub && <p>{sub}</p>}
      </div>
      {actions && <div className="row">{actions}</div>}
    </div>
  );
}

export function Stat({ label, value, unit, sub }: { label: string; value: ReactNode; unit?: string; sub?: ReactNode }) {
  return (
    <div className="stat">
      <div className="label">{label}</div>
      <div className="v num">
        {value}
        {unit && <small>{unit}</small>}
      </div>
      {sub && <div className="s">{sub}</div>}
    </div>
  );
}

const TONE: Record<string, string> = {
  APPROVED: "ok", RELEASED: "ok", ACTIVE: "ok", ONLINE: "info", SUCCESS: "ok", APPROVE: "ok", EXECUTED: "ok", EXACT: "ok", VERIFIED: "ok",
  SUBMITTED: "warn", SEALED: "info", GENERATED: "warn", OPEN: "warn", PENDING: "warn", OFFLINE: "warn", EDITED: "warn", WEAK: "warn", PARTIAL: "warn",
  REJECTED: "bad", REVOKED: "bad", FAILURE: "bad", REJECT: "bad", CANCELLED: "bad", UNMATCHED: "bad", VARIANT: "bad", RATE_LIMITED: "bad",
  DRAFT: "", RETIRED: "",
  CONFIRMED_PROVENANCE: "ok", STRONG_CORRELATION: "ok", PROBABLE_SOURCE: "warn", INSUFFICIENT_EVIDENCE: "", FABRICATED_OR_UNVERIFIABLE: "bad",
  LOW: "ok", MODERATE: "warn", HIGH: "bad",
};

export function Badge({ v, tone, children }: { v?: string; tone?: string; children?: ReactNode }) {
  const t = tone ?? (v ? TONE[v] ?? "" : "");
  return <span className={`badge ${t}`}>{children ?? v?.replace(/_/g, " ")}</span>;
}

export function Hash({ v, n = 12, full }: { v?: string | null; n?: number; full?: boolean }) {
  const [copied, setCopied] = useState(false);
  if (!v) return <span className="muted">-</span>;
  const shown = full || v.length <= n * 2 + 1 ? v : `${v.slice(0, n)}…${v.slice(-6)}`;
  return (
    <span className="hash" title={v}>
      <span>{shown}</span>
      <button
        type="button"
        aria-label="Copy value"
        onClick={() => {
          navigator.clipboard?.writeText(v);
          setCopied(true);
          setTimeout(() => setCopied(false), 1200);
        }}
      >
        {copied ? "✓" : "⧉"}
      </button>
    </span>
  );
}

export function Loading({ label = "Loading" }: { label?: string }) {
  return (
    <div className="loading" role="status">
      <span className="spinner" /> {label}…
    </div>
  );
}

export function ErrorBox({ error, retry }: { error: string; retry?: () => void }) {
  return (
    <div className="alert bad row between" role="alert">
      <span>{error}</span>
      {retry && (
        <button className="btn sm" onClick={retry}>
          Retry
        </button>
      )}
    </div>
  );
}

export function Empty({ title, children }: { title: string; children?: ReactNode }) {
  return (
    <div className="empty">
      <b>{title}</b>
      {children}
    </div>
  );
}

export function Check({ ok, children, pending }: { ok: boolean | null | undefined; children: ReactNode; pending?: boolean }) {
  return (
    <div className="check">
      <i className={pending || ok == null ? "muted" : ok ? "ok" : "bad"}>{pending || ok == null ? "··" : ok ? "✓" : "✕"}</i>
      <span>{children}</span>
    </div>
  );
}

/* ------------------------------------------------------------ dialog */
export function Dialog({ title, onClose, children, footer, wide }: { title: string; onClose: () => void; children: ReactNode; footer?: ReactNode; wide?: boolean }) {
  const ref = useRef<HTMLDivElement>(null);
  useEffect(() => {
    const prev = document.activeElement as HTMLElement | null;
    const el = ref.current;
    const focusables = () => Array.from(el?.querySelectorAll<HTMLElement>("button, [href], input, select, textarea, [tabindex]:not([tabindex='-1'])") ?? []).filter((x) => !x.hasAttribute("disabled"));
    (focusables()[1] ?? focusables()[0])?.focus();
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape") onClose();
      if (e.key === "Tab") {
        const f = focusables();
        if (!f.length) return;
        if (e.shiftKey && document.activeElement === f[0]) {
          e.preventDefault();
          f[f.length - 1].focus();
        } else if (!e.shiftKey && document.activeElement === f[f.length - 1]) {
          e.preventDefault();
          f[0].focus();
        }
      }
    };
    document.addEventListener("keydown", onKey);
    return () => {
      document.removeEventListener("keydown", onKey);
      prev?.focus();
    };
  }, [onClose]);
  return (
    <div className="scrim" onMouseDown={(e) => e.target === e.currentTarget && onClose()}>
      <div className={`dialog ${wide ? "wide" : ""}`} role="dialog" aria-modal="true" aria-label={title} ref={ref}>
        <div className="dialog-h">
          <h2>{title}</h2>
          <button className="btn ghost sm" onClick={onClose} aria-label="Close dialog">
            Esc ✕
          </button>
        </div>
        <div className="dialog-b">{children}</div>
        {footer && <div className="dialog-f">{footer}</div>}
      </div>
    </div>
  );
}

/* ------------------------------------------------------------ toasts */
type Toast = { id: number; text: string; tone: "ok" | "bad" | "" };
const ToastCtx = createContext<(text: string, tone?: Toast["tone"]) => void>(() => {});
export function ToastProvider({ children }: { children: ReactNode }) {
  const [items, setItems] = useState<Toast[]>([]);
  const push = useCallback((text: string, tone: Toast["tone"] = "") => {
    const id = Math.random();
    setItems((x) => [...x, { id, text, tone }]);
    setTimeout(() => setItems((x) => x.filter((t) => t.id !== id)), 5200);
  }, []);
  return (
    <ToastCtx.Provider value={push}>
      {children}
      <div className="toasts" aria-live="polite">
        {items.map((t) => (
          <div key={t.id} className={`toast ${t.tone}`}>
            {t.text}
          </div>
        ))}
      </div>
    </ToastCtx.Provider>
  );
}
export const useToast = () => useContext(ToastCtx);

/** Run an async action with busy state + toast feedback. */
export function useAction() {
  const toast = useToast();
  const [busy, setBusy] = useState<string | null>(null);
  const run = useCallback(
    async <T,>(key: string, fn: () => Promise<T>, okMsg?: string | ((r: T) => string)): Promise<T | undefined> => {
      setBusy(key);
      try {
        const r = await fn();
        if (okMsg) toast(typeof okMsg === "function" ? okMsg(r) : okMsg, "ok");
        return r;
      } catch (e) {
        toast(e instanceof Error ? e.message : String(e), "bad");
        return undefined;
      } finally {
        setBusy(null);
      }
    },
    [toast],
  );
  return { busy, run };
}

export function Clock() {
  const [t, setT] = useState(new Date());
  useEffect(() => {
    const i = setInterval(() => setT(new Date()), 1000);
    return () => clearInterval(i);
  }, []);
  return <span className="clock">{t.toISOString().replace("T", " ").slice(0, 19)} UTC</span>;
}
