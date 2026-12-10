import { useState } from "react";
import { useNavigate, useParams } from "react-router-dom";
import { api, fmtTime } from "../../api";
import { Badge, Dialog, Empty, ErrorBox, Hash, Loading, PageHead, Panel, useAction, useApi } from "../../components/ui";

export default function CaseDetail() {
  const { id } = useParams();
  const nav = useNavigate();
  const c = useApi(() => api.get(`/api/investigator/cases/${id}`), [id]);
  const exams = useApi(() => api.get<any[]>("/api/investigator/exams"), []);
  const [mode, setMode] = useState<"text" | "file">("file");
  const [text, setText] = useState("");
  const [file, setFile] = useState<File | null>(null);
  const [note, setNote] = useState("");
  const [examId, setExamId] = useState<string>("");
  const [derived, setDerived] = useState<any[] | null>(null);
  const [truth, setTruth] = useState<any>(null);
  const { busy, run } = useAction();

  if (c.loading && !c.data) return <Loading />;
  if (c.error && !c.data) return <ErrorBox error={c.error} retry={c.reload} />;
  const d = c.data;
  const exam = examId || (d.exam_id ? String(d.exam_id) : exams.data?.[0]?.id ? String(exams.data[0].id) : "");

  async function submit() {
    const f = new FormData();
    if (mode === "file") {
      if (!file) return;
      f.append("file", file);
    } else {
      if (text.trim().length < 20) return;
      f.append("text", text);
    }
    f.append("note", note);
    const r = await run("ev", () => api.form(`/api/investigator/cases/${id}/evidence`, f), (r: any) => `Evidence ${r.code} preserved · sha256 ${r.sha256.slice(0, 12)}…`);
    if (r) { setText(""); setFile(null); setNote(""); c.reload(); }
  }

  return (
    <>
      <PageHead title={d.code} sub={d.title} actions={<Badge v={d.status} />} />
      <div className="grid">
        <div className="c5">
          <Panel title="Submit evidence">
            <div className="row" style={{ marginBottom: 12 }}>
              <button className={`btn sm ${mode === "file" ? "primary" : ""}`} onClick={() => setMode("file")}>File · image / PDF / text</button>
              <button className={`btn sm ${mode === "text" ? "primary" : ""}`} onClick={() => setMode("text")}>Paste text</button>
            </div>
            {mode === "file" ? (
              <label className="field"><span>Screenshot, photo, PDF or text (≤ 15 MB)</span><input type="file" accept="image/*,application/pdf,text/plain,application/json" onChange={(e) => setFile(e.target.files?.[0] ?? null)} /></label>
            ) : (
              <label className="field"><span>Suspected leaked content</span><textarea rows={8} value={text} onChange={(e) => setText(e.target.value)} placeholder="1. Question text…" /></label>
            )}
            <label className="field" style={{ marginTop: 10 }}><span>Source / chain-of-custody note</span><input value={note} onChange={(e) => setNote(e.target.value)} placeholder="e.g. forwarded Telegram message, received 09:14" /></label>
            <button className="btn primary" style={{ marginTop: 12 }} disabled={!!busy || (mode === "file" ? !file : text.trim().length < 20)} onClick={submit}>{busy === "ev" ? "Preserving…" : "Preserve as evidence"}</button>
            <p className="muted" style={{ fontSize: 12, marginTop: 10 }}>The original is stored write-once under its SHA-256. OCR and extraction outputs are stored separately and never overwrite it.</p>
            <hr />
            <div className="label" style={{ marginBottom: 8 }}>Demonstration · simulate a leak (PS1 adversary model)</div>
            <div className="row" style={{ gap: 6 }}>
              {["single", "partial", "edited", "mixed", "setter", "fabricated"].map((s) => (
                <button key={s} className="btn sm" disabled={!!busy || !exam} onClick={() => run("sim", () => api.post(`/api/investigator/cases/${id}/simulate`, { exam_id: +exam, scenario: s, seed: Math.floor(Math.random() * 1000) }), "Simulated evidence filed").then((r) => { if (r) { setTruth(r); c.reload(); } })}>{s}</button>
              ))}
            </div>
          </Panel>
        </div>
        <div className="c7">
          <Panel title={`Evidence · ${d.evidence.length}`} flush actions={
            <select aria-label="Examination" value={exam} onChange={(e) => setExamId(e.target.value)} style={{ width: 200 }}>
              {exams.data?.map((x) => <option key={x.id} value={x.id}>{x.code}</option>)}
            </select>
          }>
            {!d.evidence.length ? <Empty title="No evidence yet" /> : (
              <table className="data">
                <thead><tr><th>Item</th><th>SHA-256</th><th>Type</th><th className="n">Size</th><th /></tr></thead>
                <tbody>
                  {d.evidence.map((e: any) => (
                    <tr key={e.id}>
                      <td><div className="mono">{e.code}</div><div className="muted" style={{ fontSize: 11.5 }}>{e.filename} · {fmtTime(e.submitted_at)}</div>{e.note && <div className="dim" style={{ fontSize: 11.5 }}>{e.note}</div>}</td>
                      <td><Hash v={e.sha256} n={8} /></td><td className="mono" style={{ fontSize: 12 }}>{e.kind}</td><td className="n">{(e.size / 1024).toFixed(1)}k</td>
                      <td style={{ whiteSpace: "nowrap" }}>
                        <button className="btn sm seal" disabled={!!busy || !exam} onClick={() => run(`an-${e.id}`, () => api.post(`/api/investigator/evidence/${e.id}/analyze`, { exam_id: +exam })).then((r) => r && nav(`/app/investigator/analyses/${r.id}`))}>{busy === `an-${e.id}` ? "Analysing…" : "Analyse"}</button>
                        <button className="btn sm ghost" onClick={() => run("d", () => api.get(`/api/investigator/evidence/${e.id}/derived`)).then((r) => r && setDerived(r))}>Extracted</button>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            )}
          </Panel>
          <div style={{ height: 20 }} />
          <Panel title={`Analyses · ${d.analyses.length}`} flush>
            {!d.analyses.length ? <Empty title="No analyses yet" /> : (
              <table className="data">
                <thead><tr><th>Report</th><th>Finding</th><th>Analyzer</th><th>Result hash</th><th>Created</th></tr></thead>
                <tbody>
                  {d.analyses.map((a: any) => (
                    <tr key={a.id} className="click" tabIndex={0} onClick={() => nav(`/app/investigator/analyses/${a.id}`)} onKeyDown={(k) => k.key === "Enter" && nav(`/app/investigator/analyses/${a.id}`)}>
                      <td className="mono">{a.code}</td><td><Badge v={a.classification} /></td><td className="mono muted" style={{ fontSize: 12 }}>{a.analyzer_version}</td><td><Hash v={a.result_sha256} n={8} /></td><td className="muted" style={{ fontSize: 12 }}>{fmtTime(a.created_at)}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            )}
          </Panel>
        </div>
        <div className="c12">
          <Panel title="Investigation audit trail" flush>
            <div className="table-wrap" style={{ maxHeight: 260 }}>
              <table className="data">
                <tbody>
                  {d.audit_trail.map((t: any) => (
                    <tr key={t.seq}><td className="n muted">#{t.seq}</td><td className="mono" style={{ fontSize: 12 }}>{t.event_type}</td><td>{t.actor}</td><td className="mono muted" style={{ fontSize: 12 }}>{t.entity}</td><td><Badge v={t.outcome} /></td><td className="muted" style={{ fontSize: 12 }}>{fmtTime(t.ts)}</td></tr>
                  ))}
                </tbody>
              </table>
            </div>
          </Panel>
        </div>
      </div>
      {derived && (
        <Dialog wide title="Derived artefacts" onClose={() => setDerived(null)}>
          {!derived.length ? <p className="muted">No extraction has been run yet - analyse the evidence first.</p> : derived.map((x) => (
            <div key={x.id} style={{ marginBottom: 16 }}>
              <div className="row"><Badge tone="info" v={x.tool} /><span className="muted mono" style={{ fontSize: 11 }}>{JSON.stringify(x.params)}</span><Hash v={x.output_sha256} n={8} /></div>
              <pre className="mono" style={{ background: "var(--ink-0)", border: "1px solid var(--rule)", padding: 12, fontSize: 12, maxHeight: 400, overflow: "auto", whiteSpace: "pre-wrap" }}>{x.text}</pre>
            </div>
          ))}
        </Dialog>
      )}
      {truth && (
        <Dialog title="Simulated evidence filed" onClose={() => setTruth(null)}>
          <p className="dim">This ground truth is shown to you for the demonstration only. It is recorded in the audit log but is <b>not</b> available to the analyser.</p>
          <pre className="mono" style={{ background: "var(--ink-0)", border: "1px solid var(--rule)", padding: 12, fontSize: 12 }}>{JSON.stringify(truth.ground_truth, null, 2)}</pre>
        </Dialog>
      )}
    </>
  );
}
