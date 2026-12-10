import { useState, type FormEvent } from "react";
import { useNavigate } from "react-router-dom";
import { api, fmtTime } from "../../api";
import { Badge, Dialog, Empty, ErrorBox, Loading, PageHead, Panel, useAction, useApi } from "../../components/ui";

export default function Cases() {
  const cases = useApi(() => api.get<any[]>("/api/investigator/cases"), []);
  const exams = useApi(() => api.get<any[]>("/api/investigator/exams"), []);
  const [open, setOpen] = useState(false);
  const nav = useNavigate();
  return (
    <>
      <PageHead title="Investigations" sub="Submit suspected leaks, preserve them as evidence, and produce signed, reproducible attribution reports that state their own uncertainty." actions={<button className="btn primary" onClick={() => setOpen(true)}>Open case</button>} />
      {cases.error && <ErrorBox error={cases.error} retry={cases.reload} />}
      <Panel flush>
        {cases.loading && !cases.data ? <Loading /> : !cases.data?.length ? <Empty title="No open cases" /> : (
          <table className="data">
            <thead><tr><th>Case</th><th>Title</th><th>Status</th><th className="n">Evidence</th><th className="n">Analyses</th><th>Latest finding</th><th>Opened</th></tr></thead>
            <tbody>
              {cases.data.map((c) => (
                <tr key={c.id} className="click" tabIndex={0} onClick={() => nav(`/app/investigator/cases/${c.id}`)} onKeyDown={(k) => k.key === "Enter" && nav(`/app/investigator/cases/${c.id}`)}>
                  <td className="mono">{c.code}</td><td>{c.title}</td><td><Badge v={c.status} /></td><td className="n">{c.evidence}</td><td className="n">{c.analyses}</td>
                  <td>{c.latest_classification ? <Badge v={c.latest_classification} /> : <span className="muted">-</span>}</td><td className="muted" style={{ fontSize: 12 }}>{fmtTime(c.created_at)}</td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </Panel>
      {open && <NewCase exams={exams.data ?? []} onClose={() => setOpen(false)} onDone={(id) => nav(`/app/investigator/cases/${id}`)} />}
    </>
  );
}

function NewCase({ exams, onClose, onDone }: { exams: any[]; onClose: () => void; onDone: (id: number) => void }) {
  const [title, setTitle] = useState("");
  const [exam, setExam] = useState<string>(exams[0]?.id ? String(exams[0].id) : "");
  const [err, setErr] = useState<string | null>(null);
  const { busy, run } = useAction();
  async function submit(e: FormEvent) {
    e.preventDefault();
    if (title.trim().length < 3) return setErr("A case title is required.");
    const r = await run("c", () => api.post("/api/investigator/cases", { title, exam_id: exam ? +exam : null }), "Case opened");
    if (r) onDone(r.id);
  }
  return (
    <Dialog title="Open investigation" onClose={onClose} footer={<><button className="btn ghost" onClick={onClose}>Cancel</button><button className="btn primary" form="case-form" disabled={!!busy}>Open case</button></>}>
      <form id="case-form" className="stack" onSubmit={submit}>
        <label className="field"><span>Title</span><input value={title} onChange={(e) => setTitle(e.target.value)} aria-invalid={!!err} /></label>
        <label className="field"><span>Examination under investigation</span>
          <select value={exam} onChange={(e) => setExam(e.target.value)}>
            <option value="">(decide later)</option>
            {exams.map((x) => <option key={x.id} value={x.id}>{x.code} · {x.title}</option>)}
          </select>
        </label>
        {err && <div className="err-text">{err}</div>}
      </form>
    </Dialog>
  );
}
