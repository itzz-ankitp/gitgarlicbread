import { useState } from "react";
import { api } from "../../api";
import { Badge, Dialog, Empty, ErrorBox, Loading, PageHead, Panel, Stat, useAction, useApi } from "../../components/ui";
import { QuestionCard } from "../setter/Questions";

export default function Queue() {
  const [topic, setTopic] = useState("");
  const topics = useApi(() => api.get<any[]>("/api/topics"), []);
  const q = useApi(() => api.get(`/api/reviewer/queue${topic ? `?topic_id=${topic}` : ""}`), [topic], 20000);
  const [cur, setCur] = useState<any>(null);
  return (
    <>
      <PageHead title="Review queue" sub="Verify correctness, clarity and difficulty. Your calibrated Rasch difficulty replaces the setter's estimate and drives paper equating." />
      <div className="stats" style={{ marginBottom: 20 }}>
        <Stat label="Awaiting review" value={q.data?.total ?? "–"} />
        <Stat label="Reviewed by you" value={q.data?.reviewed_by_me ?? "–"} />
        <Stat label="Rule" value="4-eyes" sub="setters cannot review their own items" />
      </div>
      <div className="toolbar">
        <select aria-label="Topic" value={topic} onChange={(e) => setTopic(e.target.value)}>
          <option value="">All topics</option>
          {topics.data?.map((t) => <option key={t.id} value={t.id}>{t.code} · {t.name}</option>)}
        </select>
      </div>
      {q.error && <ErrorBox error={q.error} retry={q.reload} />}
      <Panel flush>
        {q.loading && !q.data ? <Loading /> : !q.data?.items.length ? <Empty title="Queue clear">No submitted questions are waiting.</Empty> : (
          <table className="data">
            <thead><tr><th>Ref</th><th>Stem</th><th>Topic</th><th>Setter</th><th>Proposed</th><th>Version</th></tr></thead>
            <tbody>
              {q.data.items.map((x: any) => (
                <tr key={x.id} className="click" tabIndex={0} onClick={() => setCur(x)} onKeyDown={(k) => k.key === "Enter" && setCur(x)}>
                  <td className="mono">{x.ref}</td><td style={{ maxWidth: 560 }}>{x.body.stem}</td><td className="mono">{x.topic}</td>
                  <td className="mono">{x.setter}</td><td className="mono" style={{ fontSize: 12 }}>{x.difficulty_label} ({x.difficulty_b.toFixed(2)})</td><td className="num">v{x.current_version}</td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </Panel>
      {cur && <Review q={cur} onClose={() => setCur(null)} onDone={() => { setCur(null); q.reload(); }} />}
    </>
  );
}

function Review({ q, onClose, onDone }: { q: any; onClose: () => void; onDone: () => void }) {
  const [comment, setComment] = useState("");
  const [b, setB] = useState<number>(q.difficulty_b);
  const [err, setErr] = useState<string | null>(null);
  const { busy, run } = useAction();
  async function decide(decision: "APPROVE" | "REJECT") {
    if (decision === "REJECT" && comment.trim().length < 5) return setErr("Explain the rejection so the setter can revise.");
    setErr(null);
    const r = await run(decision, () => api.post(`/api/reviewer/questions/${q.id}/review`, { decision, comment, calibrated_b: b, version: q.current_version }), decision === "APPROVE" ? "Approved" : "Returned to setter");
    if (r) onDone();
  }
  return (
    <Dialog wide title={`Review ${q.ref} · v${q.current_version}`} onClose={onClose} footer={
      <>
        <button className="btn" disabled={!!busy} onClick={() => decide("REJECT")}>Return with comments</button>
        <button className="btn primary" disabled={!!busy} onClick={() => decide("APPROVE")}>Approve v{q.current_version}</button>
      </>
    }>
      <div className="grid">
        <div className="c7"><QuestionCard q={q} /></div>
        <div className="c5 stack">
          <div className="row"><span className="label">Setter</span><Badge tone="info" v={q.setter} /></div>
          <label className="field"><span>Calibrated difficulty b = {b.toFixed(2)}</span><input type="range" min={-3} max={3} step={0.05} value={b} onChange={(e) => setB(+e.target.value)} /></label>
          <label className="field"><span>Comment</span><textarea rows={5} value={comment} onChange={(e) => setComment(e.target.value)} aria-invalid={!!err} /></label>
          {err && <div className="err-text">{err}</div>}
        </div>
      </div>
    </Dialog>
  );
}
