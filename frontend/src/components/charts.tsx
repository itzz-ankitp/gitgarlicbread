/** Minimal, dependency-free SVG charts tuned to the Ghost Paper palette. */
import { useMemo, useState, type ReactNode } from "react";

export const PALETTE = {
  paper: "#e9e5db",
  seal: "#e0533d",
  verify: "#93c283",
  amber: "#d9a441",
  steel: "#82a6c6",
  muted: "#5d5b55",
  rule: "#2a2e2b",
};

/** Stacked horizontal bars - one row per category. */
export function StackedBars({ rows, series, height = 22 }: { rows: { label: string; values: Record<string, number> }[]; series: { key: string; label: string; color: string }[]; height?: number }) {
  const max = Math.max(1, ...rows.map((r) => series.reduce((a, s) => a + (r.values[s.key] ?? 0), 0)));
  return (
    <div>
      <div className="legend" style={{ marginBottom: 12 }}>
        {series.map((s) => (
          <span key={s.key}>
            <i style={{ background: s.color }} />
            {s.label}
          </span>
        ))}
      </div>
      <div className="stack" style={{ display: "grid", gap: 6 }}>
        {rows.map((r) => {
          const total = series.reduce((a, s) => a + (r.values[s.key] ?? 0), 0);
          return (
            <div key={r.label} style={{ display: "grid", gridTemplateColumns: "minmax(90px, 180px) 1fr 52px", gap: 10, alignItems: "center", marginTop: 0 }}>
              <span className="dim" style={{ fontSize: 12, overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }} title={r.label}>
                {r.label}
              </span>
              <div style={{ display: "flex", height, background: "var(--ink-3)", borderRadius: 1, overflow: "hidden" }} role="img" aria-label={`${r.label}: ${series.map((s) => `${s.label} ${r.values[s.key] ?? 0}`).join(", ")}`}>
                {series.map((s) => {
                  const v = r.values[s.key] ?? 0;
                  return v ? <div key={s.key} title={`${s.label}: ${v}`} style={{ width: `${(v / max) * 100}%`, background: s.color }} /> : null;
                })}
              </div>
              <span className="num dim" style={{ fontSize: 12, textAlign: "right" }}>
                {total}
              </span>
            </div>
          );
        })}
      </div>
    </div>
  );
}

/** Dot/strip plot with target line: each paper's expected score at one ability level. */
export function SpreadStrip({ values, target, limit, label }: { values: number[]; target: number; limit: number; label: string }) {
  const [hover, setHover] = useState<number | null>(null);
  const W = 640, Hh = 74, pad = 28;
  const lo = target - limit, hi = target + limit;
  const x = (v: number) => pad + ((v - lo) / (hi - lo)) * (W - pad * 2);
  const min = Math.min(...values), max = Math.max(...values);
  const jit = useMemo(() => values.map((_, i) => ((i * 7919) % 23) - 11), [values]);
  return (
    <div>
      <div className="row between" style={{ marginBottom: 4 }}>
        <span className="label">{label}</span>
        <span className="num dim" style={{ fontSize: 12 }}>
          spread <b className={max - min <= limit ? "ok" : "bad"}>{(max - min).toFixed(3)}</b> / limit {limit.toFixed(2)}
        </span>
      </div>
      <svg className="chart" viewBox={`0 0 ${W} ${Hh}`} width="100%" role="img" aria-label={`${label}: spread ${(max - min).toFixed(3)} against limit ${limit}`}>
        <rect x={x(target - limit / 2)} y={8} width={x(target + limit / 2) - x(target - limit / 2)} height={Hh - 30} fill="#93c28312" stroke="#93c28340" />
        <line className="axis" x1={pad} x2={W - pad} y1={Hh - 22} y2={Hh - 22} />
        <line x1={x(target)} x2={x(target)} y1={4} y2={Hh - 22} stroke={PALETTE.paper} strokeDasharray="3 3" />
        {values.map((v, i) => (
          <circle key={i} cx={x(v)} cy={(Hh - 22) / 2 + 4 + jit[i] * 1.3} r={hover === i ? 3.5 : 1.8} fill={PALETTE.steel} opacity={0.75} onMouseEnter={() => setHover(i)} onMouseLeave={() => setHover(null)} />
        ))}
        <text x={x(lo + limit / 2)} y={Hh - 6} textAnchor="middle">{(target - limit / 2).toFixed(2)}</text>
        <text x={x(target)} y={Hh - 6} textAnchor="middle" style={{ fill: PALETTE.paper }}>target {target.toFixed(2)}</text>
        <text x={x(hi - limit / 2)} y={Hh - 6} textAnchor="middle">{(target + limit / 2).toFixed(2)}</text>
        {hover != null && (
          <text x={Math.min(W - 80, x(values[hover]) + 6)} y={14} style={{ fill: PALETTE.paper }}>
            {values[hover].toFixed(3)}
          </text>
        )}
      </svg>
    </div>
  );
}

/** Vertical histogram. */
export function Histogram({ values, bins = 20, color = PALETTE.steel, label, fmt = (v: number) => v.toFixed(1) }: { values: number[]; bins?: number; color?: string; label?: string; fmt?: (v: number) => string }) {
  if (!values.length) return null;
  const lo = Math.min(...values), hi = Math.max(...values) + 1e-9;
  const counts = new Array(bins).fill(0);
  values.forEach((v) => counts[Math.min(bins - 1, Math.floor(((v - lo) / (hi - lo)) * bins))]++);
  const max = Math.max(...counts);
  const W = 640, Hh = 140, pad = 24;
  const bw = (W - pad * 2) / bins;
  return (
    <svg className="chart" viewBox={`0 0 ${W} ${Hh}`} width="100%" role="img" aria-label={label ?? "histogram"}>
      {[0.5, 1].map((f) => (
        <line key={f} className="grid-l" x1={pad} x2={W - pad} y1={Hh - 20 - (Hh - 34) * f} y2={Hh - 20 - (Hh - 34) * f} />
      ))}
      {counts.map((c, i) => (
        <rect key={i} x={pad + i * bw + 1} width={bw - 2} y={Hh - 20 - ((Hh - 34) * c) / max} height={((Hh - 34) * c) / max} fill={color} opacity={0.85}>
          <title>{`${fmt(lo + (i * (hi - lo)) / bins)}–${fmt(lo + ((i + 1) * (hi - lo)) / bins)}: ${c}`}</title>
        </rect>
      ))}
      <line className="axis" x1={pad} x2={W - pad} y1={Hh - 20} y2={Hh - 20} />
      <text x={pad} y={Hh - 5}>{fmt(lo)}</text>
      <text x={W - pad} y={Hh - 5} textAnchor="end">{fmt(hi)}</text>
      <text x={W - pad} y={12} textAnchor="end">max {max}</text>
    </svg>
  );
}

/** Proportional segmented bar with legend. */
export function Segments({ parts, height = 10 }: { parts: { label: string; value: number; color: string }[]; height?: number }) {
  const total = parts.reduce((a, p) => a + p.value, 0) || 1;
  return (
    <div>
      <div className="seg" style={{ height }} role="img" aria-label={parts.map((p) => `${p.label} ${p.value}`).join(", ")}>
        {parts.map((p) => (p.value ? <div key={p.label} title={`${p.label}: ${p.value}`} style={{ width: `${(p.value / total) * 100}%`, background: p.color }} /> : null))}
      </div>
      <div className="legend" style={{ marginTop: 10 }}>
        {parts.map((p) => (
          <span key={p.label}>
            <i style={{ background: p.color }} />
            {p.label} <b className="num">{p.value}</b>
          </span>
        ))}
      </div>
    </div>
  );
}

export function Meter({ value, max, color = PALETTE.verify, children }: { value: number; max: number; color?: string; children?: ReactNode }) {
  return (
    <div>
      <div className="seg" style={{ height: 6 }}>
        <div style={{ width: `${Math.min(100, (value / Math.max(1, max)) * 100)}%`, background: color }} />
      </div>
      {children && <div className="row between dim" style={{ fontSize: 12, marginTop: 6 }}>{children}</div>}
    </div>
  );
}
