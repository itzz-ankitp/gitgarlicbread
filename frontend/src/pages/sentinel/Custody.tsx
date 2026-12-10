import { Fragment, useState } from "react";
import { api } from "../../api";
import { useAuth } from "../../auth";
import { Badge, Check, ErrorBox, Hash, Loading, PageHead, Panel, useAction, useApi } from "../../components/ui";
import { ModeBadge, Note, SubNav } from "./common";

export default function Custody() {
  const { user } = useAuth();
  const admin = user?.role === "ADMIN";
  const [lab, setLab] = useState(false);
  const { data, error, loading, reload } = useApi(() => api.get(`/api/cps/custody/packets?include_lab=${lab}`), [lab]);
  const { busy, run } = useAction();
  const [serial, setSerial] = useState("");
  const [claimCentre, setClaimCentre] = useState("");
  const [res, setRes] = useState<any>(null);
  const [reg, setReg] = useState({ examination_id: "GP26-LIVE", paper_id: "", centre_id: "C005", booklets: "1-3", pages: 4, manifest_ref: "" });
  const [issued, setIssued] = useState<any>(null);

  function lookup() {
    run("l", () => api.post("/api/cps/custody/lookup", { serial, claimed: claimCentre ? { centre_id: claimCentre } : {} })).then((r) => r && setRes(r));
  }
  function register() {
    const [a, b] = reg.booklets.split("-").map(Number);
    const booklets = Array.from({ length: (b || a) - a + 1 }, (_, i) => a + i);
    run("r", () => api.post("/api/cps/custody/serials", { ...reg, booklets, paper_id: reg.paper_id || `${reg.examination_id}-${reg.centre_id}`, manifest_ref: reg.manifest_ref || "manifest" }))
      .then((r) => r && setIssued(r));
  }
  return (
    <>
      <PageHead title="Paper custody" sub="UHF RFID packet identities and page-level serialised watermarks." />
      <SubNav admin={admin} />
      <div className="grid">
        <div className="c6">
          <Panel title="Leak / check-in lookup by page serial">
            <div className="stack">
              <label className="field"><span>Page serial</span><input value={serial} onChange={(e) => setSerial(e.target.value)} placeholder="GPS-XXXXX-XXXXX-XXXXX-XXXXX" /></label>
              <label className="field"><span>Expected centre (optional - for substitution checks)</span><input value={claimCentre} onChange={(e) => setClaimCentre(e.target.value)} placeholder="C005" /></label>
              <button className="btn" disabled={!!busy || serial.length < 4} onClick={lookup}>Look up provenance</button>
            </div>
            {res && (
              <div style={{ marginTop: 14 }}>
                <Badge tone={res.result === "MATCH" ? "ok" : "bad"}>{res.result.replace(/_/g, " ")}</Badge>
                {res.provenance && (<dl className="kv" style={{ marginTop: 10 }}>
                  {["examination_id", "paper_id", "centre_id", "booklet_id", "page_number", "manifest_reference"].map((k) => <Fragment key={k}><dt>{k.replace(/_/g, " ")}</dt><dd className="mono">{String(res.provenance[k])}</dd></Fragment>)}
                </dl>)}
                {res.signature_valid !== undefined && <Check ok={res.signature_valid}>Association signed by the custody key ({res.key_fp})</Check>}
                {res.mismatches && <pre className="mono" style={{ fontSize: 11 }}>{JSON.stringify(res.mismatches, null, 1)}</pre>}
                <p style={{ marginTop: 8 }}>{res.interpretation}</p>
              </div>
            )}
          </Panel>
        </div>
        <div className="c6">
          {admin ? (
            <Panel title="Issue page serials">
              <div className="stack">
                {(["examination_id", "centre_id", "paper_id", "booklets", "manifest_ref"] as const).map((k) => (
                  <label key={k} className="field"><span>{k === "booklets" ? "Booklets (e.g. 1-3)" : k.replace(/_/g, " ")}</span>
                    <input value={(reg as any)[k]} onChange={(e) => setReg({ ...reg, [k]: e.target.value })} /></label>))}
                <label className="field"><span>Pages per booklet</span><input type="number" min={1} max={64} value={reg.pages} onChange={(e) => setReg({ ...reg, pages: Number(e.target.value) })} /></label>
                <button className="btn" disabled={!!busy} onClick={register}>Issue signed serials</button>
              </div>
              {issued && <div style={{ marginTop: 12 }}><b>{issued.count}</b> serials issued. First: <span className="mono">{issued.serials[0]?.serial}</span>
                <Note>Print each serial on its page. A serial links a page to its registered origin; it cannot identify who disclosed it.</Note></div>}
            </Panel>
          ) : <Panel title="About serials"><p className="muted">Serials are issued by the examination authority. Lookups are recorded in the audit log.</p></Panel>}
        </div>
        <div className="c12">
          <Panel title="Registered packets (UHF EPC)" flush actions={<label className="row" style={{ gap: 6, fontSize: 12 }}><input type="checkbox" checked={lab} onChange={(e) => setLab(e.target.checked)} /> include lab runs</label>}>
            {loading && !data ? <Loading /> : error ? <ErrorBox error={error} retry={reload} /> : !data.length ? <div className="panel-b muted">No packets registered{lab ? "" : " outside lab runs"}.</div> : (
              <div className="table-wrap"><table className="data">
                <thead><tr><th>EPC</th><th>TID</th><th>Exam</th><th>Centre</th><th>Shipment</th><th>Booklets</th><th>Mode</th></tr></thead>
                <tbody>{data.map((p: any) => <tr key={p.epc + p.shipment_id}><td><Hash v={p.epc} n={10} /></td><td className="mono muted" style={{ fontSize: 11 }}>{p.tid}</td><td className="mono">{p.examination_id}</td>
                  <td className="mono">{p.centre_id}</td><td className="mono">{p.shipment_id}</td><td className="num">{p.booklets.join("-")}</td><td><ModeBadge mode={p.source_mode} /></td></tr>)}</tbody>
              </table></div>
            )}
          </Panel>
          <Note>An EPC is an identifier, not proof of authenticity: ordinary Gen2 tags can be cloned. Clone suspicion comes from cross-checks (TID, two places at once, tamper loop, counts). LF/HF/NFC readers are not UHF readers.</Note>
        </div>
      </div>
    </>
  );
}
