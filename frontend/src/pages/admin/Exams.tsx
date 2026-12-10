import { useState, type FormEvent } from "react";
import { useNavigate } from "react-router-dom";
import { api, fmtTime, relTime } from "../../api";
import { Badge, Dialog, Empty, ErrorBox, Loading, PageHead, Panel, useAction, useApi } from "../../components/ui";

export default function Exams() {
  const { data, error, loading, reload } = useApi(() => api.get<any[]>("/api/admin/exams"), [], 10000);
  const [open, setOpen] = useState(false);
  const nav = useNavigate();
  return (
    <>
      <PageHead
        title="Examinations"
        sub="Configure an examination, generate centre-specific papers, seal them under the trustee quorum and time beacon, then open the release request."
        actions={<button className="btn primary" onClick={() => setOpen(true)}>New examination</button>}
      />
      {error && <ErrorBox error={error} retry={reload} />}
      <Panel flush>
        {loading && !data ? <Loading /> : !data?.length ? <Empty title="No examinations yet">Create one to begin.</Empty> : (
          <div className="table-wrap">
            <table className="data">
              <thead>
                <tr><th>Code</th><th>Title</th><th>Status</th><th>Release T</th><th className="n">Packages</th><th className="n">Approvals</th><th className="n">Tokens</th></tr>
              </thead>
              <tbody>
                {data.map((e) => (
                  <tr key={e.id} className="click" onClick={() => nav(`/app/admin/exams/${e.id}`)} tabIndex={0} onKeyDown={(k) => k.key === "Enter" && nav(`/app/admin/exams/${e.id}`)}>
                    <td className="mono">{e.code}</td>
                    <td>{e.title}</td>
                    <td><Badge v={e.status} /></td>
                    <td><div className="mono" style={{ fontSize: 12 }}>{fmtTime(e.release_epoch)}</div><div className="muted" style={{ fontSize: 11.5 }}>{relTime(e.release_epoch)}</div></td>
                    <td className="n">{e.packages}</td>
                    <td className="n">{e.approvals ? `${e.approvals.valid_approvals}/3` : "-"}</td>
                    <td className="n">{e.tokens_issued}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </Panel>
      {open && <CreateExam onClose={() => setOpen(false)} onCreated={(id) => { setOpen(false); reload(); nav(`/app/admin/exams/${id}`); }} />}
    </>
  );
}

function CreateExam({ onClose, onCreated }: { onClose: () => void; onCreated: (id: number) => void }) {
  const [code, setCode] = useState(`GP26-${Math.random().toString(36).slice(2, 6).toUpperCase()}`);
  const [title, setTitle] = useState("National Aptitude Assessment 2026 - Session C");
  const [mins, setMins] = useState(20);
  const [dur, setDur] = useState(240);
  const [err, setErr] = useState<string | null>(null);
  const { busy, run } = useAction();
  async function submit(e: FormEvent) {
    e.preventDefault();
    if (!/^[A-Z0-9-]{3,24}$/.test(code)) return setErr("Code: 3–24 characters, A–Z, 0–9 and hyphen.");
    if (title.trim().length < 3) return setErr("Title is required.");
    if (mins < 2) return setErr("Release must be at least 2 minutes ahead (sealing must complete before T).");
    setErr(null);
    const r = await run("create", () => api.post("/api/admin/exams", { code, title, release_in_minutes: mins, duration_minutes: dur }), "Examination created");
    if (r) onCreated(r.id);
  }
  return (
    <Dialog title="New examination" onClose={onClose} footer={<><button className="btn ghost" onClick={onClose}>Cancel</button><button className="btn primary" form="exam-form" disabled={!!busy}>{busy ? "Creating…" : "Create"}</button></>}>
      <form id="exam-form" onSubmit={submit} className="stack">
        <label className="field"><span>Code</span><input value={code} onChange={(e) => setCode(e.target.value.toUpperCase())} /></label>
        <label className="field"><span>Title</span><input value={title} onChange={(e) => setTitle(e.target.value)} /></label>
        <div className="grid">
          <label className="field c6"><span>Release in (minutes)</span><input type="number" min={2} value={mins} onChange={(e) => setMins(+e.target.value)} /></label>
          <label className="field c6"><span>Token validity (minutes)</span><input type="number" min={30} value={dur} onChange={(e) => setDur(+e.target.value)} /></label>
        </div>
        <p className="muted" style={{ fontSize: 12.5 }}>
          Fixed configuration: 90 questions · 9 per topic · 1 mark each · ≤ 6 per setter · 3-of-5 trustees · Rasch spread ≤ 0.5. The release epoch is rounded up
          to the beacon's 60-second granularity.
        </p>
        {err && <div className="alert bad">{err}</div>}
      </form>
    </Dialog>
  );
}
