import { useState, type FormEvent } from "react";
import { api, fmtTime } from "../../api";
import { Meter, PALETTE } from "../../components/charts";
import { Badge, Dialog, Empty, ErrorBox, Loading, PageHead, Panel, Stat, useAction, useApi } from "../../components/ui";

const LABEL_B: Record<string, number> = { EASY: -1, MEDIUM: 0, HARD: 1 };

export default function SetterQuestions() {
  const [status, setStatus] = useState("");
  const [page, setPage] = useState(1);
  const list = useApi(() => api.get(`/api/setter/questions?status=${status}&page=${page}`), [status, page]);
  const quota = useApi(() => api.get("/api/setter/quota"), []);
  const topics = useApi(() => api.get<any[]>("/api/topics"), []);
  const [edit, setEdit] = useState<any | null>(null);
  const [view, setView] = useState<any | null>(null);
  const { busy, run } = useAction();
  const reload = () => { list.reload(); quota.reload(); };
  const q = quota.data;
  const pages = list.data ? Math.max(1, Math.ceil(list.data.total / 25)) : 1;

  return (
    <>
      <PageHead
        title="My questions"
        sub="You can see only your own items. Approved versions are immutable; edits to drafts or rejected items create a new version and preserve the old one."
        actions={<button className="btn primary" disabled={!q || q.total >= q.quota + q.reserve} onClick={() => setEdit({})}>New question</button>}
      />
      {q && (
        <div className="grid" style={{ marginBottom: 20 }}>
          <div className="c8">
            <div className="stats">
              <Stat label="Setter code" value={q.setter_code} />
              <Stat label="Approved" value={q.by_status.APPROVED ?? 0} unit={`/ ${q.quota}`} />
              <Stat label="In review" value={q.by_status.SUBMITTED ?? 0} />
              <Stat label="Drafts" value={q.by_status.DRAFT ?? 0} sub={`${q.by_status.REJECTED ?? 0} returned`} />
            </div>
          </div>
          <div className="c4">
            <Panel title="Assigned quota">
              <Meter value={q.by_status.APPROVED ?? 0} max={q.quota} color={PALETTE.verify}>
                <span className="num">{q.by_status.APPROVED ?? 0} / {q.quota} approved</span>
                <span>+{q.reserve} reserve slots</span>
              </Meter>
              <div className="row" style={{ marginTop: 12, gap: 6 }}>
                {Object.entries(q.by_topic as Record<string, number>).sort().map(([t, n]) => <span key={t} className="badge plain">{t} · {n}</span>)}
              </div>
            </Panel>
          </div>
        </div>
      )}
      <div className="toolbar">
        {["", "DRAFT", "SUBMITTED", "APPROVED", "REJECTED"].map((s) => (
          <button key={s} className={`btn sm ${status === s ? "primary" : ""}`} onClick={() => { setStatus(s); setPage(1); }}>{s || "All"}</button>
        ))}
      </div>
      {list.error && <ErrorBox error={list.error} retry={list.reload} />}
      <Panel flush>
        {list.loading && !list.data ? <Loading /> : !list.data?.items.length ? <Empty title="Nothing here">No questions with this status.</Empty> : (
          <div className="table-wrap">
            <table className="data">
              <thead><tr><th>Ref</th><th>Stem</th><th>Topic</th><th>Difficulty</th><th>Version</th><th>Status</th><th /></tr></thead>
              <tbody>
                {list.data.items.map((x: any) => (
                  <tr key={x.id}>
                    <td className="mono">{x.ref}</td>
                    <td style={{ maxWidth: 520 }}><div style={{ overflow: "hidden", textOverflow: "ellipsis", display: "-webkit-box", WebkitLineClamp: 2, WebkitBoxOrient: "vertical" }}>{x.body.stem}</div></td>
                    <td className="mono">{x.topic}</td>
                    <td><span className="mono" style={{ fontSize: 12 }}>{x.difficulty_label}</span> <span className="muted num" style={{ fontSize: 11 }}>b={x.difficulty_b.toFixed(2)}</span></td>
                    <td className="num">v{x.current_version}</td>
                    <td><Badge v={x.status} /></td>
                    <td style={{ whiteSpace: "nowrap" }}>
                      <button className="btn sm ghost" onClick={() => run("v", () => api.get(`/api/setter/questions/${x.id}`)).then((r) => r && setView(r))}>View</button>
                      {(x.status === "DRAFT" || x.status === "REJECTED") && <button className="btn sm" onClick={() => setEdit(x)}>Edit</button>}
                      {x.status === "DRAFT" && <button className="btn sm primary" disabled={!!busy} onClick={() => run("s", () => api.post(`/api/setter/questions/${x.id}/submit`), "Submitted for review").then(reload)}>Submit</button>}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </Panel>
      <div className="row" style={{ marginTop: 14, justifyContent: "flex-end" }}>
        <button className="btn sm" disabled={page <= 1} onClick={() => setPage(page - 1)}>← Prev</button>
        <span className="num muted" style={{ fontSize: 12 }}>{page} / {pages}</span>
        <button className="btn sm" disabled={page >= pages} onClick={() => setPage(page + 1)}>Next →</button>
      </div>
      {edit && topics.data && <Editor q={edit} topics={topics.data} onClose={() => setEdit(null)} onSaved={() => { setEdit(null); reload(); }} />}
      {view && (
        <Dialog title={`${view.ref} · v${view.current_version}`} onClose={() => setView(null)}>
          <QuestionCard q={view} />
          {view.reviews?.length > 0 && (
            <>
              <hr />
              <div className="label" style={{ marginBottom: 8 }}>Review history</div>
              {view.reviews.map((r: any, i: number) => (
                <div key={i} className="check"><Badge v={r.decision} /><span>v{r.version} · {r.comment || "no comment"} <span className="muted">· {fmtTime(r.at)}</span></span></div>
              ))}
            </>
          )}
        </Dialog>
      )}
    </>
  );
}

export function QuestionCard({ q }: { q: any }) {
  return (
    <div>
      <div className="row" style={{ marginBottom: 10 }}>
        <Badge tone="info" v={q.topic}>{q.topic} · {q.topic_name}</Badge>
        <span className="badge plain">{q.difficulty_label} · b {q.difficulty_b.toFixed(2)}</span>
        <span className="muted mono" style={{ fontSize: 11 }}>sha256 {q.content_hash?.slice(0, 12)}</span>
      </div>
      <p style={{ fontSize: 15 }}>{q.body.stem}</p>
      <ol style={{ listStyle: "none", padding: 0, margin: 0 }}>
        {q.body.options.map((o: string, i: number) => (
          <li key={i} className="check" style={{ padding: "4px 0" }}>
            <i className={i === q.body.answer ? "ok" : "muted"}>{"ABCD"[i]}</i>
            <span className={i === q.body.answer ? "ok" : ""}>{o}</span>
          </li>
        ))}
      </ol>
      {q.body.explanation && <p className="muted" style={{ fontSize: 12.5, marginTop: 10 }}>{q.body.explanation}</p>}
    </div>
  );
}

function Editor({ q, topics, onClose, onSaved }: { q: any; topics: any[]; onClose: () => void; onSaved: () => void }) {
  const isNew = !q.id;
  const [f, setF] = useState({
    topic_id: q.topic_id ?? topics[0]?.id,
    stem: q.body?.stem ?? "",
    options: q.body?.options ?? ["", "", "", ""],
    answer: q.body?.answer ?? 0,
    explanation: q.body?.explanation ?? "",
    difficulty_b: q.difficulty_b ?? 0,
  });
  const [err, setErr] = useState<Record<string, string>>({});
  const { busy, run } = useAction();
  function validate() {
    const e: Record<string, string> = {};
    if (f.stem.trim().length < 15) e.stem = "Stem must be at least 15 characters.";
    if (f.options.some((o: string) => !o.trim())) e.options = "All four options are required.";
    else if (new Set(f.options.map((o: string) => o.trim())).size !== 4) e.options = "Options must be distinct.";
    setErr(e);
    return !Object.keys(e).length;
  }
  async function submit(ev: FormEvent) {
    ev.preventDefault();
    if (!validate()) return;
    const r = await run("save", () => (isNew ? api.post("/api/setter/questions", f) : api.put(`/api/setter/questions/${q.id}`, f)), isNew ? "Draft created" : "New version saved");
    if (r) onSaved();
  }
  return (
    <Dialog wide title={isNew ? "New question" : `Edit ${q.ref} → v${q.current_version + 1}`} onClose={onClose} footer={<><button className="btn ghost" onClick={onClose}>Cancel</button><button className="btn primary" form="q-form" disabled={!!busy}>{busy ? "Saving…" : "Save draft"}</button></>}>
      <form id="q-form" className="stack" onSubmit={submit} noValidate>
        <div className="grid">
          <label className="field c6"><span>Topic</span>
            <select value={f.topic_id} onChange={(e) => setF({ ...f, topic_id: +e.target.value })}>{topics.map((t) => <option key={t.id} value={t.id}>{t.code} · {t.name}</option>)}</select>
          </label>
          <label className="field c6"><span>Proposed difficulty (Rasch b: {f.difficulty_b.toFixed(1)})</span>
            <div className="row">
              {Object.entries(LABEL_B).map(([l, b]) => <button type="button" key={l} className={`btn sm ${Math.abs(f.difficulty_b - b) < 0.5 ? "primary" : ""}`} onClick={() => setF({ ...f, difficulty_b: b })}>{l}</button>)}
              <input type="range" min={-3} max={3} step={0.1} value={f.difficulty_b} onChange={(e) => setF({ ...f, difficulty_b: +e.target.value })} aria-label="Difficulty b" style={{ flex: 1, minWidth: 120 }} />
            </div>
          </label>
        </div>
        <label className="field"><span>Stem</span><textarea rows={4} value={f.stem} aria-invalid={!!err.stem} onChange={(e) => setF({ ...f, stem: e.target.value })} />{err.stem && <span className="err-text">{err.stem}</span>}</label>
        <div className="field">
          <span>Options · select the correct answer</span>
          {f.options.map((o: string, i: number) => (
            <div key={i} className="row" style={{ flexWrap: "nowrap" }}>
              <label className="row" style={{ gap: 6, width: 54 }}><input type="radio" name="ans" checked={f.answer === i} onChange={() => setF({ ...f, answer: i })} style={{ width: "auto" }} /><b className="mono">{"ABCD"[i]}</b></label>
              <input value={o} aria-invalid={!!err.options} aria-label={`Option ${"ABCD"[i]}`} onChange={(e) => { const opts = [...f.options]; opts[i] = e.target.value; setF({ ...f, options: opts }); }} />
            </div>
          ))}
          {err.options && <span className="err-text">{err.options}</span>}
        </div>
        <label className="field"><span>Explanation / worked solution</span><textarea rows={2} value={f.explanation} onChange={(e) => setF({ ...f, explanation: e.target.value })} /></label>
      </form>
    </Dialog>
  );
}
