import { useState } from "react";
import { api, fmtTime } from "../../api";
import { useAuth } from "../../auth";
import { Badge, Check, Dialog, Empty, ErrorBox, Hash, Loading, PageHead, Panel, useAction, useApi } from "../../components/ui";

export default function Audit() {
  const { user } = useAuth();
  const [type, setType] = useState("");
  const [actor, setActor] = useState("");
  const [page, setPage] = useState(1);
  const { data, error, loading, reload } = useApi(() => api.get(`/api/audit/events?event_type=${type}&actor=${encodeURIComponent(actor)}&page=${page}&size=50`), [type, actor, page]);
  const [ver, setVer] = useState<any>(null);
  const [detail, setDetail] = useState<any>(null);
  const { busy, run } = useAction();
  const pages = data ? Math.max(1, Math.ceil(data.total / 50)) : 1;
  return (
    <>
      <PageHead
        title="Audit ledger"
        sub="Append-only, hash-chained event log. Checkpoints are signed with a KMS-held key and timestamped by the independent beacon, so history cannot be silently rewritten."
        actions={
          <>
            {user?.role === "ADMIN" && <button className="btn" disabled={!!busy} onClick={() => run("cp", () => api.post("/api/audit/checkpoint"), (r: any) => `Checkpoint at #${r.seq}`).then(() => reload())}>Checkpoint now</button>}
            <button className="btn primary" disabled={!!busy} onClick={() => run("v", () => api.get("/api/audit/verify")).then((r) => r && setVer(r))}>{busy === "v" ? "Verifying…" : "Verify entire chain"}</button>
          </>
        }
      />
      <div className="toolbar">
        <select aria-label="Event type" value={type} onChange={(e) => { setType(e.target.value); setPage(1); }}>
          <option value="">All event types</option>
          {data?.types?.map((t: string) => <option key={t}>{t}</option>)}
        </select>
        <input aria-label="Actor" placeholder="Actor username" value={actor} onChange={(e) => { setActor(e.target.value); setPage(1); }} />
        <span className="grow" />
        <span className="muted num" style={{ fontSize: 12 }}>{data?.total ?? 0} events</span>
      </div>
      {error && <ErrorBox error={error} retry={reload} />}
      <Panel flush>
        {loading && !data ? <Loading /> : !data?.items.length ? <Empty title="No events" /> : (
          <div className="table-wrap">
            <table className="data">
              <thead><tr><th className="n">Seq</th><th>Time</th><th>Event</th><th>Actor</th><th>Entity</th><th>Outcome</th><th>Chain hash</th></tr></thead>
              <tbody>
                {data.items.map((e: any) => (
                  <tr key={e.seq} className="click" tabIndex={0} onClick={() => setDetail(e)} onKeyDown={(k) => k.key === "Enter" && setDetail(e)}>
                    <td className="n">{e.seq}</td><td className="muted" style={{ fontSize: 12, whiteSpace: "nowrap" }}>{fmtTime(e.ts)}</td>
                    <td className="mono" style={{ fontSize: 12 }}>{e.event_type}</td><td>{e.actor}</td>
                    <td className="mono muted" style={{ fontSize: 12 }}>{e.entity_type ? `${e.entity_type}:${e.entity_id}` : ""}</td>
                    <td><Badge v={e.outcome} /></td><td><Hash v={e.hash} n={8} /></td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </Panel>
      <div className="row" style={{ marginTop: 14, justifyContent: "flex-end" }}>
        <button className="btn sm" disabled={page <= 1} onClick={() => setPage(page - 1)}>← Newer</button>
        <span className="num muted" style={{ fontSize: 12 }}>{page} / {pages}</span>
        <button className="btn sm" disabled={page >= pages} onClick={() => setPage(page + 1)}>Older →</button>
      </div>
      {ver && (
        <Dialog title={{ VALID: "Ledger intact", INVALID: "Ledger integrity failure", INCOMPLETE: "Ledger verified only in part", WITNESS_UNAVAILABLE: "External witness unavailable" }[ver.status as string] ?? ver.status} onClose={() => setVer(null)} wide>
          <div className={`alert ${ver.status === "VALID" ? "ok" : ver.status === "INVALID" ? "bad" : ""}`} style={{ marginBottom: 12 }}>
            Status: <b>{ver.status}</b>{ver.status === "VALID" ? " - local chain and every externally witnessed checkpoint agree." : ver.status === "INVALID" ? " - tampering or truncation detected." : " - not everything could be verified against the external witness; do not treat as fully verified."}
          </div>
          <Check ok={!ver.problems.some((p: any) => /link|modified|gap/.test(p.issue))}>{ver.events} events re-hashed; every link verified</Check>
          <Check ok={ver.checkpoints.every((c: any) => c.signature_valid && c.head_matches_chain)}>{ver.checkpoints.length} signed checkpoints match the chain</Check>
          <Check ok={ver.status !== "WITNESS_UNAVAILABLE" && !ver.problems.some((p: any) => /TRUNCATION|REWRITE|CHECKPOINT_DELETED|another audit ledger/.test(p.issue))}>{ver.witnessed_checkpoints} checkpoints enumerated from the independent witness agree with the local log (no truncation, rewrite or deleted checkpoint)</Check>
          <Check ok={!ver.incomplete.some((p: any) => /exceed the policy/.test(p.issue))}>{ver.uncheckpointed_tail} recent event(s) after the last witnessed checkpoint (protected by the chain only)</Check>
          {ver.incomplete.length > 0 && <ul className="muted" style={{ fontSize: 12.5, marginTop: 8 }}>{ver.incomplete.slice(0, 6).map((p: any, i: number) => <li key={i}>{p.seq ? `#${p.seq}: ` : ""}{p.issue}</li>)}</ul>}
          <p className="muted" style={{ fontSize: 12, marginTop: 8 }}>{ver.trust_note}</p>
          <dl className="kv" style={{ marginTop: 12 }}><dt>Head</dt><dd><Hash v={ver.head} full /></dd></dl>
          {ver.problems.length > 0 && (
            <table className="data" style={{ marginTop: 14 }}>
              <thead><tr><th className="n">Seq</th><th>Problem</th></tr></thead>
              <tbody>{ver.problems.map((p: any, i: number) => <tr key={i}><td className="n bad">{p.seq}</td><td className="bad">{p.issue}</td></tr>)}</tbody>
            </table>
          )}
        </Dialog>
      )}
      {detail && (
        <Dialog title={`Event #${detail.seq}`} onClose={() => setDetail(null)}>
          <dl className="kv">
            <dt>Type</dt><dd className="mono">{detail.event_type}</dd>
            <dt>Actor</dt><dd>{detail.actor}</dd>
            <dt>Time</dt><dd>{fmtTime(detail.ts)}</dd>
            <dt>Outcome</dt><dd><Badge v={detail.outcome} /></dd>
            <dt>Prev hash</dt><dd><Hash v={detail.prev_hash} full /></dd>
            <dt>Hash</dt><dd><Hash v={detail.hash} full /></dd>
          </dl>
          <pre className="mono" style={{ background: "var(--ink-0)", border: "1px solid var(--rule)", padding: 12, marginTop: 14, overflow: "auto", fontSize: 12 }}>{JSON.stringify(detail.details, null, 2)}</pre>
        </Dialog>
      )}
    </>
  );
}
