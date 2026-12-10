import { Link } from "react-router-dom";
import { api, fmtShort, fmtTime, relTime } from "../../api";
import { PALETTE, Segments, StackedBars, Meter } from "../../components/charts";
import { Badge, ErrorBox, Loading, PageHead, Panel, Stat, useApi } from "../../components/ui";

export default function Overview() {
  const { data: d, error, loading, reload } = useApi(() => api.get("/api/admin/dashboard"), [], 15000);
  if (loading && !d) return <Loading />;
  if (error && !d) return <ErrorBox error={error} retry={reload} />;
  if (!d) return null;
  const qs = d.questions.by_status as Record<string, number>;
  const cent = (conn: string, st = "ACTIVE") => d.centres.filter((c: any) => c.connectivity === conn && c.status === st).reduce((a: number, c: any) => a + c.count, 0);
  const revoked = d.centres.filter((c: any) => c.status === "REVOKED").reduce((a: number, c: any) => a + c.count, 0);
  const totalCentres = d.centres.reduce((a: number, c: any) => a + c.count, 0);
  const live = d.exams.find((e: any) => e.status === "SEALED") ?? d.exams[0];
  const diff = d.questions.approved_by_difficulty as Record<string, number>;
  return (
    <>
      <PageHead title="Control room" sub="Live operational state of the examination network. Figures are read from the backend; nothing on this page is illustrative." />
      <div className="stats" style={{ marginBottom: 20 }}>
        <Stat label="Approved questions" value={qs.APPROVED ?? 0} sub={`${qs.SUBMITTED ?? 0} awaiting review · ${qs.DRAFT ?? 0} drafts`} />
        <Stat label="Centres" value={totalCentres} sub={`${cent("OFFLINE")} offline · ${revoked} revoked`} />
        <Stat label="Setters" value={d.setters} sub="max 6 items each per paper" />
        <Stat label="Active trustees" value={d.trustees} unit="/ 5" sub="3 required to release" />
        <Stat label="Examinations" value={d.exams.length} sub={d.exams.filter((e: any) => e.status === "RELEASED").length + " released"} />
      </div>
      <div className="grid">
        <div className="c8">
          {live ? (
            <Panel title={`Next release · ${live.code}`} actions={<Link className="btn sm" to={`/app/admin/exams/${live.id}`}>Open</Link>}>
              <div className="row between" style={{ alignItems: "flex-start" }}>
                <div>
                  <div className="display" style={{ fontSize: 30 }}>{live.title}</div>
                  <div className="dim mono" style={{ fontSize: 12, marginTop: 6 }}>
                    T = {fmtTime(live.release_epoch)} · {relTime(live.release_epoch, d.server_time)}
                  </div>
                </div>
                <Badge v={live.status} />
              </div>
              <div className="grid" style={{ marginTop: 18 }}>
                <div className="c4">
                  <div className="label" style={{ marginBottom: 8 }}>Trustee approvals</div>
                  <div className="threshold">
                    {[1, 2, 3, 4, 5].map((s) => {
                      const a = live.approvals?.approvals?.find((x: any) => x.slot === s);
                      return (
                        <div key={s} className={`${a?.decision === "APPROVE" && a.signature_valid ? "on" : a?.decision === "REJECT" ? "rej" : ""} ${s === 3 ? "req" : ""}`}>T{s}</div>
                      );
                    })}
                  </div>
                  <div className="muted" style={{ fontSize: 12, marginTop: 12 }}>{live.approvals?.valid_approvals ?? 0} of 3 required signatures</div>
                </div>
                <div className="c4">
                  <div className="label" style={{ marginBottom: 8 }}>Packages provisioned</div>
                  <Meter value={live.provisioned} max={live.packages} color={PALETTE.steel}>
                    <span className="num">{live.provisioned} / {live.packages}</span>
                    <span>pre-release</span>
                  </Meter>
                </div>
                <div className="c4">
                  <div className="label" style={{ marginBottom: 8 }}>Release tokens</div>
                  <Meter value={live.tokens_issued} max={live.packages} color={PALETTE.verify}>
                    <span className="num">{live.tokens_issued} issued</span>
                    <span>{live.sms_sent} via SMS</span>
                  </Meter>
                </div>
              </div>
            </Panel>
          ) : (
            <Panel title="Examinations"><div className="empty"><b>No examinations configured</b><Link to="/app/admin/exams" className="btn sm">Create one</Link></div></Panel>
          )}
        </div>
        <div className="c4">
          <Panel title="Centre connectivity">
            <Segments parts={[
              { label: "Online", value: cent("ONLINE"), color: PALETTE.steel },
              { label: "Offline (SMS)", value: cent("OFFLINE"), color: PALETTE.amber },
              { label: "Revoked", value: revoked, color: PALETTE.seal },
            ]} height={14} />
            <p className="muted" style={{ fontSize: 12.5, marginTop: 14 }}>
              Offline centres receive a 148-byte signed release code by SMS at T and decrypt their pre-provisioned package locally.
            </p>
          </Panel>
          <div style={{ height: 20 }} />
          <Panel title="Approved difficulty mix">
            <Segments parts={[
              { label: "Easy", value: diff.EASY ?? 0, color: PALETTE.verify },
              { label: "Medium", value: diff.MEDIUM ?? 0, color: PALETTE.steel },
              { label: "Hard", value: diff.HARD ?? 0, color: PALETTE.seal },
            ]} />
          </Panel>
        </div>
        <div className="c7">
          <Panel title="Question bank by topic">
            <StackedBars
              rows={d.questions.by_topic.map((t: any) => ({ label: `${t.code} ${t.name}`, values: t }))}
              series={[
                { key: "APPROVED", label: "Approved", color: PALETTE.verify },
                { key: "SUBMITTED", label: "In review", color: PALETTE.amber },
                { key: "DRAFT", label: "Draft", color: PALETTE.muted },
                { key: "REJECTED", label: "Rejected", color: PALETTE.seal },
              ]}
            />
          </Panel>
        </div>
        <div className="c5">
          <Panel title="Recent ledger entries" actions={<Link to="/app/audit" className="btn sm">Ledger</Link>} flush>
            <table className="data">
              <tbody>
                {d.recent_audit.map((e: any) => (
                  <tr key={e.seq}>
                    <td className="n muted">#{e.seq}</td>
                    <td>
                      <div className="mono" style={{ fontSize: 12 }}>{e.event_type}</div>
                      <div className="muted" style={{ fontSize: 11.5 }}>{e.actor} · {fmtShort(e.ts)}</div>
                    </td>
                    <td><Badge v={e.outcome} /></td>
                  </tr>
                ))}
              </tbody>
            </table>
          </Panel>
        </div>
      </div>
    </>
  );
}
