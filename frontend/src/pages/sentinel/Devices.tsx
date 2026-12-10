import { Fragment, useState } from "react";
import { api } from "../../api";
import { Badge, Dialog, ErrorBox, Hash, Loading, PageHead, Panel, useAction, useApi } from "../../components/ui";
import { ModeBadge, Note, StatusBadge, SubNav, ago } from "./common";
import { useLiveReload } from "./live";

export default function Devices() {
  const [lab, setLab] = useState(false);
  const { data, error, loading, reload } = useApi(() => Promise.all([api.get(`/api/cps/devices?include_lab=${lab}`), api.get("/api/cps/network"), api.get(`/api/cps/events?limit=40&include_lab=${lab}`)]), [lab]);
  useLiveReload(["event"], () => reload(true), 1500);
  const { busy, run } = useAction();
  const [rev, setRev] = useState<string | null>(null);
  const [reason, setReason] = useState("");
  if (loading && !data) return <Loading />;
  if (error && !data) return <ErrorBox error={error} retry={reload} />;
  const [devs, net, evs] = data!;
  return (
    <>
      <PageHead title="Devices and network" sub="Enrolled device credentials, verification outcomes and telemetry transports." />
      <SubNav />
      <div className="grid">
        <div className="c12">
          <Panel title={`Devices · ${devs.length}`} flush actions={<label className="row" style={{ gap: 6, fontSize: 12 }}><input type="checkbox" checked={lab} onChange={(e) => setLab(e.target.checked)} /> include lab devices</label>}>
            <div className="table-wrap"><table className="data">
              <thead><tr><th>Device</th><th>Type</th><th>Mode</th><th>Status</th><th>Key</th><th className="n">Last seq</th><th>Last seen</th><th /></tr></thead>
              <tbody>{devs.map((d: any) => (
                <tr key={d.device_id}><td className="mono">{d.device_id}<div className="muted" style={{ fontSize: 11 }}>{d.location}</div></td><td>{d.device_type}</td><td><ModeBadge mode={d.source_mode} /></td>
                  <td><Badge v={d.status} />{d.revoke_reason && <div className="muted" style={{ fontSize: 11 }}>{d.revoke_reason}</div>}</td><td><Hash v={d.ed25519_pk} n={8} /></td>
                  <td className="n">{d.last_seq}</td><td className="mono muted">{ago(d.last_seen_at)}</td>
                  <td>{d.status === "ACTIVE" && !d.scenario_run && <button className="btn sm" onClick={() => setRev(d.device_id)}>Revoke</button>}</td></tr>
              ))}</tbody>
            </table></div>
            {!devs.length && <div className="panel-b muted">No operational devices. Start the RF Sentinel or enrol a device (POST /api/cps/devices with proof of possession).</div>}
          </Panel>
        </div>
        <div className="c7">
          <Panel title="Recent verification outcomes" flush>
            <div className="table-wrap"><table className="data">
              <thead><tr><th>Received</th><th>Device</th><th>Event</th><th className="n">Seq</th><th>Verification</th><th>Via</th></tr></thead>
              <tbody>{evs.map((e: any) => <tr key={e.id}><td className="mono muted">{ago(e.received_at)}</td><td className="mono" style={{ fontSize: 12 }}>{e.device_id}</td><td>{e.event_type}</td><td className="n">{e.sequence_number}</td>
                <td><StatusBadge v={e.verification_status} />{e.flags.length > 0 && <div className="muted" style={{ fontSize: 11 }}>{e.flags.join("; ")}</div>}</td><td className="mono" style={{ fontSize: 11 }}>{e.transport}</td></tr>)}</tbody>
            </table></div>
          </Panel>
        </div>
        <div className="c5">
          <Panel title="Network and connectivity">
            <dl className="kv">
              <dt>MQTT bridge</dt><dd>{net.mqtt.enabled ? <>{net.mqtt.state} · {net.mqtt.broker} · {net.mqtt.received} msgs{net.mqtt.last_error && <div className="warn" style={{ fontSize: 12 }}>{net.mqtt.last_error}</div>}</> : "disabled (set GP_MQTT_HOST)"}</dd>
              {net.transports.map((t: any) => <Fragment key={t.transport}><dt>{t.transport}</dt><dd>{t.events} events · last {ago(t.last_received_at)}</dd></Fragment>)}
              <dt>Delivered late</dt><dd>{net.delayed_events} event(s) flagged DELAYED</dd>
              <dt>Private 5G</dt><dd>{net.open5gs.mode}</dd>
            </dl>
            <Note>{net.open5gs.note} Application-level signatures stay in force over every transport.</Note>
            {net.link_reports.length > 0 && <><div className="label" style={{ marginTop: 12 }}>Link outage reports</div>
              {net.link_reports.slice(0, 6).map((e: any) => <div key={e.id} className="check"><ModeBadge mode={e.source_mode} /><span>{e.device_id}: down {e.payload.outage_s}s via {e.payload.transport}</span></div>)}</>}
          </Panel>
        </div>
      </div>
      {rev && (
        <Dialog title={`Revoke ${rev}`} onClose={() => setRev(null)} footer={<>
          <button className="btn" onClick={() => setRev(null)}>Cancel</button>
          <button className="btn primary" disabled={!!busy || reason.length < 3} onClick={() => run("v", () => api.post(`/api/cps/devices/${rev}/revoke`, { reason })).then(() => { setRev(null); setReason(""); reload(true); })}>Revoke credential</button>
        </>}>
          <p>Every later event signed by this key is rejected and kept as evidence. Revocation cannot be undone; enrol a new device id to replace it.</p>
          <label className="field"><span>Reason</span><input value={reason} onChange={(e) => setReason(e.target.value)} /></label>
        </Dialog>
      )}
    </>
  );
}
