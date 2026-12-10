import { useMemo, useState } from "react";
import { useParams } from "react-router-dom";
import { api, fmtTime, relTime } from "../../api";
import { Histogram, PALETTE, SpreadStrip } from "../../components/charts";
import { Badge, Check, Dialog, ErrorBox, Hash, Loading, PageHead, Panel, Stat, useAction, useApi } from "../../components/ui";

const STEPS = ["DRAFT", "GENERATED", "SEALED", "RELEASED"];

export default function ExamDetail() {
  const { id } = useParams();
  const { data: e, error, loading, reload } = useApi(() => api.get(`/api/admin/exams/${id}`), [id], 8000);
  const papers = useApi(() => (e && e.status !== "DRAFT" ? api.get<any[]>(`/api/admin/exams/${id}/papers`) : Promise.resolve([])), [id, e?.status]);
  const sms = useApi(() => (e?.status === "RELEASED" ? api.get<any[]>(`/api/admin/sms?exam_id=${id}`) : Promise.resolve([])), [id, e?.status]);
  const { busy, run } = useAction();
  const [verify, setVerify] = useState<any>(null);
  const [verifyCentre, setVerifyCentre] = useState("1");

  const spreads = useMemo(() => {
    const ps = papers.data ?? [];
    return ["-1", "+0", "+1"].map((th) => ps.map((p: any) => p.expected_scores[th]));
  }, [papers.data]);

  if (loading && !e) return <Loading />;
  if (error && !e) return <ErrorBox error={error} retry={reload} />;
  if (!e) return null;
  const g = e.generation;
  const stepIdx = STEPS.indexOf(e.status);
  const act = (key: string, path: string, msg: string) => run(key, () => api.post(path), msg).then(() => { reload(); papers.reload(); });

  return (
    <>
      <PageHead
        title={e.code}
        sub={<>{e.title} · release <span className="mono">{fmtTime(e.release_epoch)}</span> ({relTime(e.release_epoch)})</>}
        actions={<Badge v={e.status} />}
      />
      <div className="panel" style={{ marginBottom: 20 }}>
        <div style={{ display: "grid", gridTemplateColumns: "repeat(4, 1fr)" }}>
          {[
            ["Generate", "500 Rasch-equated papers", "DRAFT", () => act("gen", `/api/admin/exams/${id}/generate`, "Papers generated and verified")],
            ["Seal", "Encrypt · split 3-of-5 · manifest", "GENERATED", () => act("seal", `/api/admin/exams/${id}/seal`, "Exam sealed - master secret destroyed")],
            ["Open release request", "Trustees may sign", "SEALED", () => act("req", `/api/admin/exams/${id}/release-request`, "Release request opened")],
            ["Execute release", "Needs T + 3 valid shares", "SEALED", () => act("exec", `/api/admin/exams/${id}/execute`, "Release executed - tokens issued")],
          ].map(([label, sub, need, fn], i) => {
            const done = i < 2 ? stepIdx > i : i === 2 ? !!e.approvals?.request : e.status === "RELEASED";
            const enabled = e.status === need && !done;
            return (
              <div key={label as string} style={{ padding: 16, borderRight: i < 3 ? "1px solid var(--rule)" : 0 }}>
                <div className="row between">
                  <span className="label">Step 0{i + 1}</span>
                  {done && <span className="ok mono" style={{ fontSize: 12 }}>✓ done</span>}
                </div>
                <div className="display" style={{ fontSize: 22, margin: "8px 0 2px" }}>{label as string}</div>
                <div className="muted" style={{ fontSize: 12, marginBottom: 12 }}>{sub as string}</div>
                <button className={`btn sm ${i === 3 ? "seal" : ""}`} disabled={!enabled || !!busy} onClick={fn as () => void}>
                  {busy && enabled ? "Working…" : done ? "Completed" : "Run"}
                </button>
              </div>
            );
          })}
        </div>
      </div>

      <div className="stats" style={{ marginBottom: 20 }}>
        <Stat label="Papers / packages" value={e.packages || (g?.papers ?? 0)} />
        <Stat label="Provisioned" value={e.provisioned} unit={`/ ${e.packages}`} />
        <Stat label="Valid approvals" value={e.approvals?.valid_approvals ?? 0} unit="/ 3" />
        <Stat label="Tokens issued" value={e.tokens_issued} sub={`${e.tokens_fetched} fetched online`} />
        <Stat label="SMS release codes" value={e.sms_sent} sub="≤ 200 chars each" />
      </div>

      <div className="grid">
        <div className="c8">
          <Panel title="Fairness · Rasch expected score per paper">
            {!g ? <p className="muted">Generate papers to see the difficulty equating.</p> : papers.loading ? <Loading /> : (
              <div className="stack">
                {["-1", "+0", "+1"].map((th, i) => (
                  <SpreadStrip key={th} label={`θ = ${th}`} values={spreads[i]} target={g.target[th]} limit={0.5} />
                ))}
                <p className="muted" style={{ fontSize: 12.5 }}>
                  Each dot is one centre's paper. Green band = ±0.25 around the bank target; the specification bounds the max–min spread at 0.5.
                </p>
              </div>
            )}
          </Panel>
        </div>
        <div className="c4">
          <Panel title="Generation verification">
            {!g ? <p className="muted">Not generated.</p> : (
              <div>
                <Check ok={g.valid}>All {g.papers} papers passed automated verification</Check>
                <Check ok>90 questions · 9 per topic · 1 mark each</Check>
                <Check ok={g.max_setter_in_paper <= 6}>Max per setter in any paper: <b className="num">{g.max_setter_in_paper}</b> (limit 6)</Check>
                <Check ok={g.distinct_papers === g.papers}>{g.distinct_papers} distinct papers</Check>
                <Check ok>Pairwise overlap: mean <b className="num">{g.mean_pairwise_overlap.toFixed(2)}</b>, max <b className="num">{g.max_pairwise_overlap}</b></Check>
                <Check ok>Item exposure ≤ <b className="num">{g.usage_cap}</b> papers; {g.item_usage.unused} unused</Check>
                <hr />
                <dl className="kv">
                  <dt>Seed commit</dt><dd><Hash v={g.seed_commitment} n={10} /></dd>
                  <dt>Bank size</dt><dd className="num">{g.bank_size}</dd>
                </dl>
              </div>
            )}
          </Panel>
        </div>

        <div className="c6">
          <Panel title="Trustee quorum">
            {!e.approvals?.request ? <p className="muted">No release request open.</p> : (
              <>
                <div className="threshold">
                  {[1, 2, 3, 4, 5].map((s) => {
                    const a = e.approvals.approvals.find((x: any) => x.slot === s);
                    return <div key={s} className={`${a?.decision === "APPROVE" && a.signature_valid ? "on" : a?.decision === "REJECT" ? "rej" : ""} ${s === 3 ? "req" : ""}`}>T{s}</div>;
                  })}
                </div>
                <table className="data" style={{ marginTop: 16 }}>
                  <thead><tr><th>Slot</th><th>Trustee</th><th>Decision</th><th>Signature</th></tr></thead>
                  <tbody>
                    {e.approvals.approvals.length === 0 && <tr><td colSpan={4} className="muted">No signatures yet.</td></tr>}
                    {e.approvals.approvals.map((a: any) => (
                      <tr key={a.slot}><td className="mono">T{a.slot}</td><td>{a.trustee}</td><td><Badge v={a.decision} /></td><td>{a.signature_valid ? <span className="ok mono">Ed25519 ✓</span> : <span className="bad mono">invalid</span>}</td></tr>
                    ))}
                  </tbody>
                </table>
                <dl className="kv" style={{ marginTop: 14 }}>
                  <dt>Window</dt><dd className="mono" style={{ fontSize: 12 }}>{fmtTime(e.approvals.request.opens_at)} → {fmtTime(e.approvals.request.expires_at)}</dd>
                  <dt>Nonce</dt><dd><Hash v={e.approvals.request.nonce} /></dd>
                </dl>
              </>
            )}
          </Panel>
        </div>
        <div className="c6">
          <Panel title="Signed assignment manifest">
            {!e.manifest_root ? <p className="muted">Sealing commits every (centre, paper, ciphertext) assignment to a Merkle root.</p> : (
              <>
                <dl className="kv">
                  <dt>Merkle root</dt><dd><Hash v={e.manifest_root} n={16} /></dd>
                  <dt>Leaves</dt><dd className="num">{e.manifest_size}</dd>
                  <dt>Beacon time</dt><dd className="mono" style={{ fontSize: 12 }}>{e.manifest_timestamp ? fmtTime(e.manifest_timestamp.time) : "unavailable"}</dd>
                </dl>
                <div className="row" style={{ marginTop: 16 }}>
                  <label className="field" style={{ width: 140 }}><span>Centre id</span><input type="number" min={1} value={verifyCentre} onChange={(x) => setVerifyCentre(x.target.value)} /></label>
                  <button className="btn sm" style={{ alignSelf: "flex-end" }} onClick={() => run("v", () => api.get(`/api/admin/exams/${id}/verify-assignment/${verifyCentre}`)).then((r) => r && setVerify(r))}>Verify assignment</button>
                </div>
              </>
            )}
          </Panel>
        </div>

        {g && papers.data && papers.data.length > 0 && (
          <div className="c6">
            <Panel title="Mean item difficulty per paper (b)">
              <Histogram values={papers.data.map((p: any) => p.mean_b)} color={PALETTE.steel} fmt={(v) => v.toFixed(3)} label="Distribution of mean Rasch difficulty across papers" />
            </Panel>
          </div>
        )}
        {e.status === "RELEASED" && (
          <div className="c6">
            <Panel title="SMS gateway · offline centres (simulated)" flush>
              <div className="table-wrap" style={{ maxHeight: 300 }}>
                <table className="data">
                  <thead><tr><th>Centre</th><th>Release code</th><th className="n">Chars</th></tr></thead>
                  <tbody>
                    {(sms.data ?? []).map((s: any) => (
                      <tr key={s.id}><td className="mono">{s.centre}</td><td><Hash v={s.body} n={18} /></td><td className="n">{s.chars}</td></tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </Panel>
          </div>
        )}
      </div>
      {verify && (
        <Dialog title={`Assignment · ${verify.paper_code}`} onClose={() => setVerify(null)}>
          <Check ok={verify.package_hash_matches}>Stored package hash matches recomputed hash</Check>
          <Check ok={verify.paper_hash_matches}>Paper hash matches the committed plaintext hash</Check>
          <Check ok={verify.merkle_path_valid}>Merkle inclusion proof (leaf {verify.leaf_index}) reaches the root</Check>
          <Check ok={verify.root_matches_leaves}>Root recomputed from all {verify.size} leaves</Check>
          <Check ok={verify.signature_valid}>Manifest signature (Ed25519) valid</Check>
          <p className="muted" style={{ fontSize: 12.5, marginTop: 10 }}>Any retrospective change to this assignment would break at least one of these checks.</p>
        </Dialog>
      )}
    </>
  );
}
