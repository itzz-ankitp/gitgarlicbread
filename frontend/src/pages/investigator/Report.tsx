import { useState } from "react";
import { Link, useParams } from "react-router-dom";
import { api, fmtTime } from "../../api";
import { PALETTE, Segments } from "../../components/charts";
import { Badge, Check, ErrorBox, Hash, Loading, PageHead, Panel, useAction, useApi } from "../../components/ui";

const LEVEL_TEXT: Record<string, string> = {
  CONFIRMED_PROVENANCE: "Confirmed cryptographic provenance",
  STRONG_CORRELATION: "Strong content correlation",
  PROBABLE_SOURCE: "Probable source",
  INSUFFICIENT_EVIDENCE: "Insufficient evidence",
  FABRICATED_OR_UNVERIFIABLE: "Fabricated or unverifiable",
};

export default function Report() {
  const { id } = useParams();
  const { data, error, loading, reload } = useApi(() => api.get(`/api/investigator/analyses/${id}`), [id]);
  const { busy, run } = useAction();
  const [repro, setRepro] = useState<any>(null);
  const [filter, setFilter] = useState("");
  if (loading && !data) return <Loading />;
  if (error && !data) return <ErrorBox error={error} retry={reload} />;
  const r = data.report;
  const s = r.summary;
  const blocks = r.blocks.filter((b: any) => !filter || b.class === filter);
  return (
    <>
      <PageHead
        title={data.code}
        sub={<>Attribution report for evidence <span className="mono">{r.evidence.code}</span> against <span className="mono">{r.exam.code}</span> · {fmtTime(data.created_at)}</>}
        actions={<button className="btn" disabled={!!busy} onClick={() => run("r", () => api.post(`/api/investigator/analyses/${id}/reproduce`)).then((x) => x && setRepro(x))}>{busy ? "Re-running…" : "Reproduce analysis"}</button>}
      />
      <div className="panel" style={{ marginBottom: 20 }}>
        <div className="panel-b">
          <div className="row between" style={{ alignItems: "flex-start" }}>
            <div style={{ maxWidth: 900 }}>
              <div className="label">Finding</div>
              <div className="display" style={{ fontSize: 40, margin: "6px 0 12px" }}>{LEVEL_TEXT[r.classification]}</div>
              <p style={{ fontSize: 15.5 }}>{r.statement}</p>
            </div>
            <div className="stack" style={{ textAlign: "right" }}>
              <Badge v={r.classification} />
              <div><span className="label">Uncertainty</span> <Badge v={r.uncertainty} /></div>
            </div>
          </div>
          {repro && (
            <div className={`alert ${repro.identical ? "ok" : "warn"}`} style={{ marginTop: 12 }}>
              Re-analysis from the preserved original: {repro.identical ? "identical result" : "result differs"} · extraction hash {repro.input_sha256_match ? "matches" : "differs"} · classification {repro.classification}{repro.analyzer_changed ? ` · analyzer changed ${repro.original_analyzer_version} → ${repro.analyzer_version}` : ""}
            </div>
          )}
        </div>
      </div>

      <div className="grid">
        <div className="c4">
          <Panel title="Material breakdown">
            <Segments parts={[
              { label: "Exact", value: s.exact, color: PALETTE.verify },
              { label: "Edited", value: s.edited, color: PALETTE.amber },
              { label: "Weak", value: s.weak, color: PALETTE.steel },
              { label: "Variant (altered)", value: s.variants ?? 0, color: "#b5523f" },
              { label: "Unmatched", value: s.unmatched, color: PALETTE.muted },
            ]} height={14} />
            <dl className="kv" style={{ marginTop: 16 }}>
              <dt>Blocks</dt><dd className="num">{s.blocks}</dd>
              <dt>Distinct bank items</dt><dd className="num">{s.distinct_bank_items}</dd>
              <dt>Explained by sources</dt><dd className="num">{s.explained_by_sources}</dd>
              <dt>Matched fraction</dt><dd className="num">{(s.matched_fraction * 100).toFixed(0)}%</dd>
            </dl>
          </Panel>
          <div style={{ height: 20 }} />
          <Panel title="Integrity of this report">
            <Check ok={data.signature_valid}>Report signed (Ed25519, attribution key) and signature verifies</Check>
            <Check ok>Original evidence preserved · sha256 <Hash v={r.evidence.sha256} n={8} /></Check>
            <Check ok>Extraction: {r.evidence.extraction.tool} · <Hash v={r.evidence.extraction.output_sha256} n={8} /></Check>
            <dl className="kv" style={{ marginTop: 10 }}>
              <dt>Result hash</dt><dd><Hash v={data.result_sha256} n={10} /></dd>
              <dt>Analyzer</dt><dd className="mono">{r.analyzer_version}</dd>
            </dl>
          </Panel>
        </div>
        <div className="c8">
          <Panel title="Candidate source papers" flush>
            {!r.sources.length ? (
              <div className="panel-b muted">No centre paper is implicated beyond chance.{r.candidate_papers.length > 0 && " Highest raw overlaps are listed below for transparency."}</div>
            ) : (
              <table className="data">
                <thead><tr><th>Paper</th><th>Centre</th><th>Level</th><th className="n">Items</th><th className="n">log₁₀ p (adj.)</th><th className="n">Next best</th><th>Order (τ)</th></tr></thead>
                <tbody>
                  {r.sources.map((x: any) => (
                    <tr key={x.paper_code}>
                      <td className="mono">{x.paper_code}</td><td className="mono">{x.centre_code}</td><td><Badge v={x.level} /></td>
                      <td className="n">{x.items_explained}/{x.items_tested}</td><td className="n">{x.log10_p_adjusted}</td><td className="n">{x.next_best_paper_overlap}</td>
                      <td><span className="num">{x.order_kendall_tau ?? "-"}</span><div className="muted" style={{ fontSize: 11 }}>{x.order_interpretation}</div></td>
                    </tr>
                  ))}
                </tbody>
              </table>
            )}
            {!r.sources.length && r.candidate_papers.length > 0 && (
              <table className="data">
                <thead><tr><th>Paper</th><th>Centre</th><th className="n">Raw overlap</th></tr></thead>
                <tbody>{r.candidate_papers.slice(0, 5).map((p: any) => <tr key={p.paper_code}><td className="mono">{p.paper_code}</td><td className="mono">{p.centre_code}</td><td className="n">{p.items_in_paper}</td></tr>)}</tbody>
              </table>
            )}
          </Panel>
          {r.sources.map((x: any) => x.release_context && (
            <div key={x.paper_code} className="alert" style={{ marginTop: 12, fontSize: 12.5 }}>
              <b className="mono">{x.centre_code}</b> release context: token via {x.release_context.token_channel ?? "-"}
              {x.release_context.token_fetched_at ? `, fetched ${fmtTime(x.release_context.token_fetched_at)}` : ""}
              {x.release_context.synced_unlock_events.length ? `, device unlock logged at ${x.release_context.synced_unlock_events.map((t: number) => fmtTime(t)).join(", ")}` : ", no synchronised unlock events"}. {x.release_context.note}
              {x.release_context.watchdog_alerts != null && (
                <div style={{ marginTop: 6 }}>
                  <b>Hall watchdog:</b> {x.release_context.watchdog_alerts} RF/wireless alert(s) during the release window (red-team tests excluded)
                  {x.release_context.watchdog_summary?.length ? `: ${x.release_context.watchdog_summary.join("; ")}` : "."}
                </div>
              )}
            </div>
          ))}
          {(r.ambiguous_sources ?? []).length > 0 && (
            <div className="alert" style={{ marginTop: 12, fontSize: 12.5 }}>
              <b>Not attributed - cannot distinguish a genuine source from planted questions:</b>
              <ul style={{ paddingLeft: 18, margin: "6px 0 0" }}>
                {r.ambiguous_sources.map((x: any) => (
                  <li key={x.paper_code}><span className="mono">{x.paper_code}</span> · {x.items_explained} items · {x.assessment}
                    {x.release_context?.device_state_alerts?.length ? ` Device-state alerts on record: ${x.release_context.device_state_alerts.map((a: any) => a.kind).join(", ")}.` : ""}</li>
                ))}
              </ul>
            </div>
          )}
          {r.hypotheses.length > 0 && (
            <>
              <div style={{ height: 20 }} />
              <Panel title="Alternative hypotheses tested">
                {r.hypotheses.map((h: any, i: number) => (
                  <div key={i} className="check"><Badge tone="info" v={h.type} /><span>{h.statement}</span></div>
                ))}
              </Panel>
            </>
          )}
        </div>

        <div className="c3"><Panel title="Conflicting evidence">{r.conflicting_evidence.length ? <ul style={{ paddingLeft: 18, margin: 0, fontSize: 13 }}>{r.conflicting_evidence.map((x: string, i: number) => <li key={i}>{x}</li>)}</ul> : <p className="muted">None identified.</p>}</Panel></div>
        <div className="c3"><Panel title="Alternative explanations"><ul style={{ paddingLeft: 18, margin: 0, fontSize: 13 }}>{r.alternative_explanations.map((x: string, i: number) => <li key={i}>{x}</li>)}</ul></Panel></div>
        <div className="c3"><Panel title="Missing evidence"><ul style={{ paddingLeft: 18, margin: 0, fontSize: 13 }}>{r.missing_evidence.map((x: string, i: number) => <li key={i}>{x}</li>)}</ul></Panel></div>
        <div className="c3"><Panel title="Limitations"><ul style={{ paddingLeft: 18, margin: 0, fontSize: 13 }}>{r.limitations.map((x: string, i: number) => <li key={i}>{x}</li>)}</ul></Panel></div>

        <div className="c12">
          <Panel title={`Block-level matches · ${r.blocks.length}`} actions={
            <select aria-label="Filter matches" value={filter} onChange={(e) => setFilter(e.target.value)} style={{ width: 160 }}>
              <option value="">All classes</option>{["EXACT", "EDITED", "WEAK", "VARIANT", "UNMATCHED"].map((c) => <option key={c}>{c}</option>)}
            </select>
          } flush>
            <div className="table-wrap">
              <table className="data">
                <thead><tr><th>#</th><th>Evidence text</th><th>Class</th><th className="n">Score</th><th>Features</th><th>Bank item</th><th>Edits</th></tr></thead>
                <tbody>
                  {blocks.map((b: any) => (
                    <tr key={b.index}>
                      <td className="mono muted">{b.label}</td>
                      <td style={{ maxWidth: 420, fontSize: 12.5 }}>{b.text}</td>
                      <td><Badge v={b.class} /></td>
                      <td className="n">{b.score.toFixed(3)}</td>
                      <td className="mono muted" style={{ fontSize: 11, whiteSpace: "nowrap" }}>cos {b.features.tfidf_cosine.toFixed(2)}<br />stem {b.features.stem_similarity.toFixed(2)}<br />num {b.features.numeric_agreement.toFixed(2)}</td>
                      <td className="mono" style={{ fontSize: 12 }}>{b.candidate_qid ? `Q${String(b.candidate_qid).padStart(5, "0")}` : <span className="muted">nearest Q{String(b.nearest_qid).padStart(5, "0")}</span>}<div className="muted">{b.topic} · {b.setter}</div></td>
                      <td style={{ fontSize: 11.5, maxWidth: 260 }}>{b.word_edits?.slice(0, 4).map((w: any, i: number) => <div key={i}><span className="bad" style={{ textDecoration: "line-through" }}>{w.original}</span> → <span className="warn">{w.evidence}</span></div>)}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </Panel>
        </div>
      </div>
      <p className="muted" style={{ marginTop: 16, fontSize: 12 }}>
        <Link to={-1 as any} className="dim">← Back to case</Link> · This report identifies candidate source papers through statistical content correlation. It does not establish who disclosed material or with what intent.
      </p>
    </>
  );
}
