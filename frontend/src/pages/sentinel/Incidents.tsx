import { useState } from "react";
import { useSearchParams } from "react-router-dom";
import { api } from "../../api";
import { useAuth } from "../../auth";
import { Badge, Check, ErrorBox, Hash, Loading, PageHead, Panel, useAction, useApi } from "../../components/ui";
import { CtlBadge, ModeBadge, Note, SevBadge, StatusBadge, SubNav, ago } from "./common";
import { useLiveReload } from "./live";

function Timeline({ items }: { items: any[] }) {
  if (!items.length) return <p className="muted">No events.</p>;
  return (
    <div className="tl">
      {items.map((i, k) => [
        <div key={`a${k}`} className="mono muted">{new Date(i.t * 1000).toLocaleTimeString()}</div>,
        <div key={`b${k}`}>{i.kind === "ALERT" ? <Badge tone="bad">ALERT</Badge> : <ModeBadge mode={i.source_mode} />}</div>,
        <div key={`c${k}`}>{i.title} <span className="muted" style={{ fontSize: 11 }}>· {i.source} · {i.evidentiary_strength.replace(/_/g, " ").toLowerCase()}</span>
          {i.status && i.kind === "DEVICE_EVENT" && i.status !== "ACCEPTED" && <> <StatusBadge v={i.status} /></>}
          {i.flags?.length > 0 && <div className="warn" style={{ fontSize: 11 }}>{i.flags.join("; ")}</div>}
          {i.evidence_reference && <div style={{ fontSize: 11 }}>evidence <Hash v={i.evidence_reference} n={8} /></div>}</div>,
      ])}
    </div>
  );
}

export default function Incidents() {
  const { user } = useAuth();
  const [sp, setSp] = useSearchParams();
  const [lab, setLab] = useState(true);
  const { data, error, loading, reload } = useApi(() => Promise.all([api.get(`/api/cps/incidents?include_lab=${lab}`), api.get(`/api/cps/evidence?include_lab=${lab}`)]), [lab]);
  const id = sp.get("id");
  const inc = useApi(() => (id ? api.get(`/api/cps/incidents/${id}`) : Promise.resolve(null)), [id]);
  useLiveReload(["incident", "alert"], () => { reload(true); if (id) inc.reload(true); }, 1000);
  const { busy, run } = useAction();
  const [note, setNote] = useState("");
  const [ver, setVer] = useState<Record<string, any>>({});
  const [exam, setExam] = useState("");
  const [tl, setTl] = useState<any[] | null>(null);
  if (loading && !data) return <Loading />;
  if (error && !data) return <ErrorBox error={error} retry={reload} />;
  const [incs, ev] = data!;
  const d = inc.data;
  return (
    <>
      <PageHead title="Incidents, evidence and investigation" sub="Correlated alerts, the unified timeline and hash-verified evidence." />
      <SubNav admin={user?.role === "ADMIN"} />
      <div className="grid">
        <div className="c5">
          <Panel title={`Incidents · ${incs.length}`} flush actions={<label className="row" style={{ gap: 6, fontSize: 12 }}><input type="checkbox" checked={lab} onChange={(e) => setLab(e.target.checked)} /> include lab</label>}>
            <div className="table-wrap"><table className="data">
              <tbody>{incs.map((i: any) => (
                <tr key={i.id} style={{ cursor: "pointer", background: String(i.id) === id ? "var(--ink-3)" : undefined }} onClick={() => setSp({ id: String(i.id) })}>
                  <td><SevBadge v={i.severity} /></td><td><span className="mono">{i.code}</span> {i.title}<div className="muted" style={{ fontSize: 11 }}>{i.correlation_key} · {i.alerts} alert(s) · {i.status}{i.scenario_run ? ` · lab ${i.scenario_run}` : ""}</div></td>
                  <td>{i.source_modes.map((m: string) => <ModeBadge key={m} mode={m} />)}</td></tr>
              ))}</tbody>
            </table></div>
            {!incs.length && <div className="panel-b muted">No incidents.</div>}
          </Panel>
        </div>
        <div className="c7">
          {!d ? <Panel title="Incident"><p className="muted">Select an incident.</p></Panel> : (
            <Panel title={`${d.code} · ${d.status}`}>
              <h3 style={{ margin: "0 0 10px" }}>{d.title}</h3>
              {d.alert_list.map((a: any) => (
                <div key={a.id} className="check" style={{ alignItems: "flex-start" }}><SevBadge v={a.severity} /><CtlBadge v={a.control} />
                  <span>{a.title}<div className="muted" style={{ fontSize: 12 }}>{a.interpretation}</div><div style={{ fontSize: 11 }}>{a.evidentiary_strength.replace(/_/g, " ")}</div></span></div>
              ))}
              <div className="label" style={{ marginTop: 14 }}>Timeline</div>
              <Timeline items={d.timeline} />
              <div className="row" style={{ gap: 6, marginTop: 14 }}>
                <input placeholder="Note (recorded in the audit log)" value={note} onChange={(e) => setNote(e.target.value)} />
                {["CONTAINED", "CLOSED", "OPEN"].filter((x) => x !== d.status).map((x) => (
                  <button key={x} className="btn sm" disabled={!!busy} onClick={() => run(x, () => api.post(`/api/cps/incidents/${d.id}/status`, { status: x, note })).then(() => { setNote(""); inc.reload(true); reload(true); })}>{x === "OPEN" ? "Reopen" : x[0] + x.slice(1).toLowerCase()}</button>))}
              </div>
              {d.notes.map((n: any, i: number) => <Note key={i}>{ago(n.at)} {n.by}: {n.status} - {n.note}</Note>)}
            </Panel>
          )}
        </div>
        <div className="c12">
          <Panel title="Unified examination timeline" actions={<><input placeholder="Exam code, e.g. GP26-LIVE" value={exam} onChange={(e) => setExam(e.target.value)} style={{ width: 220 }} />
            <button className="btn sm" disabled={!exam || !!busy} onClick={() => run("t", () => api.get(`/api/cps/timeline?examination_id=${encodeURIComponent(exam)}`)).then(setTl)}>Build</button></>}>
            {tl ? <Timeline items={tl} /> : <p className="muted">Merges Ghost Paper's hash-chained audit events with device events and alerts for one examination, labelled by evidentiary strength. Physical, RF and application evidence are kept distinct.</p>}
          </Panel>
        </div>
        <div className="c12">
          <Panel title={`Evidence · ${ev.stats.objects} objects · ${(ev.stats.bytes / 1e6).toFixed(1)} MB (${ev.stats.store})`} flush>
            <div className="table-wrap"><table className="data">
              <thead><tr><th>SHA-256</th><th>Kind</th><th className="n">Size</th><th>Mode</th><th>Device</th><th>Created</th><th>Integrity</th></tr></thead>
              <tbody>{ev.items.map((e: any) => (
                <tr key={e.sha256}><td><Hash v={e.sha256} n={10} /></td><td>{e.kind}</td><td className="n">{(e.size / 1024).toFixed(0)} KB</td><td><ModeBadge mode={e.source_mode} /></td>
                  <td className="mono" style={{ fontSize: 11 }}>{e.device_id}</td><td className="mono muted">{ago(e.created_at)}</td>
                  <td>{ver[e.sha256] ? <Check ok={ver[e.sha256].intact}>{ver[e.sha256].intact ? "hash verified" : "MISMATCH"}</Check> :
                    <button className="btn sm" onClick={() => api.get(`/api/cps/evidence/${e.sha256}/verify`).then((v) => setVer({ ...ver, [e.sha256]: v }))}>Verify</button>}</td></tr>
              ))}</tbody>
            </table></div>
            {!ev.items.length && <div className="panel-b muted">No evidence objects.</div>}
          </Panel>
          <Note>IQ captures are stored content-addressed on the sensor host and referenced by SHA-256; raw IQ is never streamed continuously to the central application.</Note>
        </div>
      </div>
    </>
  );
}
