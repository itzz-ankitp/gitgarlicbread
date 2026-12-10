import { useState } from "react";
import { api } from "../../api";
import { Badge, ErrorBox, Loading, PageHead, Panel, Stat, useAction, useApi } from "../../components/ui";
import { CtlBadge, Note, SevBadge, SubNav } from "./common";
import { useLive } from "./live";

const OUT: Record<string, string> = { AS_EXPECTED: "ok", LIMITATION_DEMONSTRATED: "warn", INVESTIGATIVE_RESULT: "info", SKIPPED: "", FALSE_POSITIVE: "bad", MISSED: "bad", PARTIAL: "warn" };
const yn = (v: any) => (v == null ? "-" : v ? "yes" : "no");

export default function Lab() {
  const { data: sc, error, loading, reload } = useApi(() => Promise.all([api.get("/api/cps/lab/scenarios"), api.get("/api/cps/lab/state")]), []);
  const [state, setState] = useState<any>(null);
  const [pick, setPick] = useState("RT-01");
  const [seed, setSeed] = useState(7);
  const [matrix, setMatrix] = useState<any>(null);
  const { busy, run } = useAction();
  useLive("lab", setState);
  if (loading && !sc) return <Loading />;
  if (error && !sc) return <ErrorBox error={error} retry={reload} />;
  const [scenarios, initial] = sc!;
  const st = state ?? initial;
  const meta = scenarios.find((s: any) => s.id === pick);
  const call = (p: string, b?: any) => run(p, () => api.post(`/api/cps/lab/${p}`, b)).then((r) => r && setState(r));
  const a = st.result?.actual;
  return (
    <>
      <PageHead title="Red Team / Blue Team laboratory" sub="Controlled, seeded attack simulations against Ghost Paper's real verification, custody and release controls." />
      <SubNav />
      <div className="sim-banner">All Red Team stimuli are SIMULATED (digital twins, forged/replayed messages, virtual clock). No RF is transmitted and no third-party network is touched. The Blue Team side is the real system.</div>
      <div className="grid">
        <div className="c5">
          <Panel title="Scenario">
            <div className="stack">
              <label className="field"><span>Scenario</span>
                <select value={pick} onChange={(e) => setPick(e.target.value)}>{scenarios.map((s: any) => <option key={s.id} value={s.id}>{s.id} · {s.name}</option>)}</select></label>
              <label className="field"><span>Seed (same seed → same outcome)</span><input type="number" value={seed} onChange={(e) => setSeed(Number(e.target.value))} /></label>
              <div className="row" style={{ gap: 6, flexWrap: "wrap" }}>
                <button className="btn primary" disabled={!!busy || ["RUNNING", "PAUSED"].includes(st.state)} onClick={() => call("start", { scenario_id: pick, seed })}>Start</button>
                <button className="btn" disabled={st.state !== "RUNNING"} onClick={() => call("pause")}>Pause</button>
                <button className="btn" disabled={st.state !== "PAUSED"} onClick={() => call("resume")}>Resume</button>
                <button className="btn" disabled={!!busy} onClick={() => call("reset")}>Reset</button>
              </div>
            </div>
            {meta && <dl className="kv" style={{ marginTop: 14 }}>
              <dt>Category</dt><dd>{meta.category}</dd><dt>Initial conditions</dt><dd>{meta.initial}</dd><dt>Trigger</dt><dd>{meta.trigger}</dd>
              <dt>Expected observation</dt><dd>{meta.expected_observation}</dd><dt>Expected control</dt><dd>{meta.expected_control}</dd><dt>Recovery</dt><dd>{meta.recovery}</dd>
            </dl>}
          </Panel>
        </div>
        <div className="c7">
          <Panel title={st.scenario ? `${st.scenario.id} · ${st.scenario.name} - ${st.state}` : `Run - ${st.state}`}>
            {!st.log.length ? <p className="muted">Start a scenario to watch it unfold. Steps are paced so detections appear live on the other dashboards too.</p> :
              <ol style={{ paddingLeft: 18, margin: 0, fontSize: 13 }}>{st.log.map((l: any, i: number) => <li key={i}><span className="mono muted">t+{l.t}s</span> {l.msg}</li>)}</ol>}
            {st.alerts.length > 0 && <><div className="label" style={{ marginTop: 14 }}>Blue Team alerts</div>
              {st.alerts.map((x: any) => <div key={x.id} className="check"><SevBadge v={x.severity} /><CtlBadge v={x.control} /><span>{x.title}</span></div>)}</>}
            {a && (
              <div style={{ marginTop: 14 }}>
                <Badge tone={OUT[st.result.outcome] ?? ""}>{st.result.outcome.replace(/_/g, " ")}</Badge>
                <dl className="kv" style={{ marginTop: 10 }}>
                  <dt>Detected</dt><dd>{yn(a.detected)}{a.detection_latency_s != null && ` · latency ${a.detection_latency_s}s (virtual clock)`}</dd>
                  <dt>Prevented</dt><dd>{yn(a.prevented)}{a.prevented_by.length ? ` · ${a.prevented_by.join("; ")}` : ""}</dd>
                  <dt>Only after the fact</dt><dd>{yn(a.detected_after_the_fact)}</dd><dt>Evidence preserved</dt><dd>{yn(a.evidence_preserved)} · {a.events_sent} events, {a.evidence_objects} evidence object(s)</dd>
                  <dt>False positive</dt><dd>{yn(a.false_positive)}</dd><dt>Verification</dt><dd className="mono" style={{ fontSize: 11 }}>{JSON.stringify(a.event_statuses)}</dd>
                </dl>
                {st.result.investigation && <p style={{ fontSize: 13 }}><b>Investigation:</b> {st.result.investigation.result} - {st.result.investigation.interpretation}</p>}
                {st.result.notes.map((n: string, i: number) => <Note key={i}>{n}</Note>)}
              </div>
            )}
          </Panel>
        </div>
        <div className="c12">
          <Panel title="Attack-versus-defence evaluation matrix" flush actions={<button className="btn" disabled={!!busy || ["RUNNING", "PAUSED"].includes(st.state)} onClick={() => run("e", () => api.post("/api/cps/lab/evaluate", { seed })).then(setMatrix)}>{busy === "e" ? "Running all scenarios…" : `Run all (seed ${seed})`}</button>}>
            {matrix ? (<>
              <div className="stats" style={{ padding: 16 }}>
                <Stat label="Attacks" value={matrix.summary.attacks} />
                <Stat label="Detected" value={matrix.summary.detected} sub={`${matrix.summary.detected_after_the_fact} only after the fact`} />
                <Stat label="Prevented" value={matrix.summary.prevented} />
                <Stat label="Limitations shown" value={matrix.summary.limitations.length} sub={matrix.summary.limitations.join(", ")} />
                <Stat label="False positives" value={matrix.summary.false_positives.length} sub={`${matrix.summary.negative_controls} negative controls`} />
              </div>
              <div className="table-wrap"><table className="data">
                <thead><tr><th>ID</th><th>Scenario</th><th>Outcome</th><th>Detected</th><th className="n">Latency s</th><th>Prevented</th><th>After fact</th><th>Evidence</th><th>FP</th><th>Alerts</th></tr></thead>
                <tbody>{matrix.results.map((r: any) => (
                  <tr key={r.id}><td className="mono">{r.id}</td><td>{r.name}</td><td><Badge tone={OUT[r.outcome] ?? ""}>{r.outcome.replace(/_/g, " ")}</Badge></td><td>{yn(r.actual.detected)}</td>
                    <td className="n">{r.actual.detection_latency_s ?? "-"}</td><td>{yn(r.actual.prevented)}</td><td>{yn(r.actual.detected_after_the_fact)}</td><td>{yn(r.actual.evidence_preserved)}</td>
                    <td>{yn(r.actual.false_positive)}</td><td style={{ fontSize: 11.5, wordBreak: "break-word", maxWidth: 260 }}>{[...new Set(r.actual.alerts.map((x: any) => x.rule))].join(", ") || "-"}</td></tr>
                ))}</tbody>
              </table></div>
            </>) : <div className="panel-b muted">Runs every scenario and negative control with one seed. Results are not filtered: limitations and misses are shown as they occur.</div>}
          </Panel>
        </div>
      </div>
    </>
  );
}
