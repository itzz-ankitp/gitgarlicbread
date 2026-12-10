import { useState } from "react";
import { api } from "../../api";
import { ErrorBox, Loading, PageHead, Panel, useApi } from "../../components/ui";
import { ModeBadge, Note, SevBadge, SubNav, ago } from "./common";
import { useLiveReload } from "./live";

function RouteMap({ s }: { s: any }) {
  const pts: [number, number][] = [...s.route.waypoints, ...s.track.filter((t: any) => t.gnss?.fix).map((t: any) => [t.gnss.lat, t.gnss.lon])];
  if (!pts.length) return null;
  const la = pts.map((p) => p[0]), lo = pts.map((p) => p[1]);
  const [a0, a1, o0, o1] = [Math.min(...la), Math.max(...la), Math.min(...lo), Math.max(...lo)];
  const W = 420, H = 260, pad = 16;
  const sx = (o: number) => pad + ((o - o0) / (o1 - o0 || 1)) * (W - 2 * pad);
  const sy = (a: number) => H - pad - ((a - a0) / (a1 - a0 || 1)) * (H - 2 * pad);
  const path = (p: [number, number][]) => p.map((q, i) => `${i ? "L" : "M"}${sx(q[1]).toFixed(1)},${sy(q[0]).toFixed(1)}`).join(" ");
  const tr = s.track.filter((t: any) => t.gnss?.fix).map((t: any) => [t.gnss.lat, t.gnss.lon] as [number, number]);
  const last = tr[tr.length - 1];
  return (
    <svg viewBox={`0 0 ${W} ${H}`} style={{ width: "100%", background: "#0d0f0e", border: "1px solid var(--rule)" }} role="img" aria-label="Approved route and reported positions">
      <path d={path(s.route.waypoints)} stroke="#82a6c6" strokeWidth={8} strokeOpacity={0.25} fill="none" />
      <path d={path(s.route.waypoints)} stroke="#82a6c6" strokeWidth={1.5} fill="none" strokeDasharray="4 3" />
      {tr.length > 1 && <path d={path(tr)} stroke="#d9a441" strokeWidth={1.5} fill="none" />}
      {tr.map((p: [number, number], i: number) => <circle key={i} cx={sx(p[1])} cy={sy(p[0])} r={1.8} fill="#d9a441" />)}
      {last && <circle cx={sx(last[1])} cy={sy(last[0])} r={5} fill="none" stroke="#e0533d" />}
    </svg>
  );
}

export default function Transit() {
  const [lab, setLab] = useState(true);
  const { data, error, loading, reload } = useApi(() => api.get(`/api/cps/custody/shipments?include_lab=${lab}`), [lab]);
  useLiveReload(["alert"], () => reload(true), 1200);
  const [sel, setSel] = useState<string | null>(null);
  if (loading && !data) return <Loading />;
  if (error && !data) return <ErrorBox error={error} retry={reload} />;
  const s = data.find((x: any) => x.shipment_id === sel) ?? data[0];
  return (
    <>
      <PageHead title="Transit and smart locks" sub="Secure trunks: route, lock/door/tamper state, signed unlock authorisations." />
      <SubNav />
      <div className="row" style={{ gap: 8, marginBottom: 12 }}>
        <label className="row" style={{ gap: 6, fontSize: 12 }}><input type="checkbox" checked={lab} onChange={(e) => setLab(e.target.checked)} /> include lab runs</label>
        <select aria-label="Shipment" value={s?.shipment_id ?? ""} onChange={(e) => setSel(e.target.value)} style={{ maxWidth: 320 }}>
          {data.map((x: any) => <option key={x.shipment_id} value={x.shipment_id}>{x.shipment_id} · {x.centre_id}{x.scenario_run ? ` · ${x.scenario_run}` : ""}</option>)}
        </select>
      </div>
      {!s ? <Panel><p className="muted">No shipments yet. Run a transit scenario in the Red / Blue lab (RT-04, RT-05, RT-16, NC-01) or connect a physical lock via the ingest API.</p></Panel> : (
        <div className="grid">
          <div className="c7">
            <Panel title={`Route · ${s.shipment_id}`} actions={<ModeBadge mode={s.source_mode} />}>
              <RouteMap s={s} />
              <Note>Blue: approved route (corridor {s.route.corridor_m} m). Amber: positions REPORTED by the lock's GNSS - unverified, spoofable and jammable. Trusted location comes only from fixed RFID checkpoints and escort hand-over.</Note>
            </Panel>
          </div>
          <div className="c5">
            <Panel title="Latest lock state">
              {s.track.length ? (() => { const t = s.track[s.track.length - 1]; return (
                <dl className="kv">
                  <dt>Reported</dt><dd>{ago(t.t)}</dd><dt>Door / lock</dt><dd>{t.door} / {t.lock}</dd><dt>Tamper loop</dt><dd className={t.tamper_loop === "INTACT" ? "ok" : "bad"}>{t.tamper_loop}</dd>
                  <dt>GNSS</dt><dd>{t.gnss?.fix ? `${t.gnss.lat}, ${t.gnss.lon} (unverified)` : "no fix"}</dd><dt>Battery (sim)</dt><dd>{t.battery_pct_sim}%</dd><dt>Comms</dt><dd>{t.comms}</dd>
                </dl>); })() : <p className="muted">No telemetry.</p>}
            </Panel>
            <div style={{ height: 20 }} />
            <Panel title={`Alerts · ${s.alerts.length}`}>
              {!s.alerts.length ? <p className="muted">None.</p> : s.alerts.map((a: any) => <div key={a.id} className="check"><SevBadge v={a.severity} /><span>{a.title}<div className="muted" style={{ fontSize: 12 }}>{a.interpretation}</div></span></div>)}
            </Panel>
          </div>
        </div>
      )}
      <Note>Opening requires a GP-UNLOCK-v1 authorisation signed by the custody key, which the lock verifies offline. The backend issues it only after a trusted arrival. Forced entry cannot be prevented electronically; it breaks the tamper loop and is detected.</Note>
    </>
  );
}
