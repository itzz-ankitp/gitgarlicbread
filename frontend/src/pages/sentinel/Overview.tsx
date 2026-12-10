import { Link } from "react-router-dom";
import { api } from "../../api";
import { ErrorBox, Loading, PageHead, Panel, Stat, useApi } from "../../components/ui";
import { CtlBadge, ModeBadge, Note, SevBadge, SubNav, ago } from "./common";
import { useLiveReload } from "./live";

export default function Overview() {
  const { data, error, loading, reload } = useApi(() => api.get("/api/cps/overview"), []);
  useLiveReload(["alert", "incident", "run"], () => reload(true));
  if (loading && !data) return <Loading />;
  if (error && !data) return <ErrorBox error={error} retry={reload} />;
  const d = data;
  const devN = (m: string) => d.devices.filter((x: any) => x.source_mode === m && x.status === "ACTIVE").reduce((a: number, x: any) => a + x.n, 0);
  const evN = (f: (x: any) => boolean) => d.events.filter(f).reduce((a: number, x: any) => a + x.n, 0);
  const s = d.sentinel;
  return (
    <>
      <PageHead title="Security operations" sub="RF Sentinel, paper custody, transit locks and device middleware - correlated with Ghost Paper's release controls." />
      <SubNav />
      <div className="stats" style={{ marginBottom: 20 }}>
        <Stat label="Physical devices" value={devN("PHYSICAL")} sub={`${devN("HARDWARE_IN_LOOP")} hardware-in-loop`} />
        <Stat label="Simulated devices" value={devN("SIMULATED")} sub="digital twins (lab runs excluded)" />
        <Stat label="Events verified" value={evN((x) => x.status.startsWith("ACCEPTED"))} sub={`${evN((x) => x.status.startsWith("REJECTED"))} rejected and kept`} />
        <Stat label="Open incidents" value={d.open_incidents.filter((i: any) => !i.scenario_run).length} sub={`${d.open_incidents.length} incl. lab`} />
        <Stat label="RF Sentinel" value={s.running ? s.mode : "STOPPED"} sub={s.running ? `${s.sweeps} sweeps · ${s.stats?.detections ?? 0} detections` : s.error ?? "not monitoring"} />
      </div>
      <div className="grid">
        <div className="c8">
          <Panel title="Recent alerts" flush>
            {!d.recent_alerts.length ? <div className="panel-b muted">No alerts.</div> : (
              <table className="data">
                <thead><tr><th>Seen</th><th>Severity</th><th>Control</th><th>Alert</th><th>Source</th></tr></thead>
                <tbody>{d.recent_alerts.map((a: any) => (
                  <tr key={a.id}><td className="mono muted">{ago(a.created_at)}</td><td><SevBadge v={a.severity} /></td><td><CtlBadge v={a.control} /></td>
                    <td>{a.title}{a.scenario_run && <div className="muted mono" style={{ fontSize: 11 }}>lab run {a.scenario_run}</div>}</td><td><ModeBadge mode={a.source_mode} /></td></tr>
                ))}</tbody>
              </table>
            )}
          </Panel>
        </div>
        <div className="c4">
          <Panel title="Incidents">
            {!d.open_incidents.length ? <p className="muted">None open.</p> : d.open_incidents.map((i: any) => (
              <div key={i.id} className="check"><SevBadge v={i.severity} /><span><Link to={`/app/sentinel/incidents?id=${i.id}`}>{i.code}</Link> {i.title}
                <span className="muted"> · {i.alerts} alert(s){i.scenario_run ? " · lab" : ""}</span></span></div>
            ))}
          </Panel>
          <div style={{ height: 20 }} />
          <Panel title="Infrastructure">
            <dl className="kv">
              <dt>MQTT bridge</dt><dd>{d.mqtt.enabled ? `${d.mqtt.state} (${d.mqtt.broker})` : "not configured (HTTPS ingest active)"}</dd>
              <dt>Evidence store</dt><dd>{d.evidence.store} · {d.evidence.objects} objects · {(d.evidence.bytes / 1e6).toFixed(1)} MB</dd>
              <dt>Lab</dt><dd>{d.lab.state}{d.lab.scenario ? ` · ${d.lab.scenario.id}` : ""}</dd>
              <dt>Live clients</dt><dd>{d.live_subscribers}</dd>
            </dl>
          </Panel>
        </div>
      </div>
      <Note>Evidentiary strength: PHYSICAL = device-signed observation; HARDWARE-IN-LOOP = laboratory measurement; SIMULATED = produced by a digital twin and never evidence. An alert never accuses a person or invalidates an examination by itself.</Note>
    </>
  );
}
