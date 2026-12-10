import { Fragment, useEffect, useRef, useState } from "react";
import { api } from "../../api";
import { Badge, ErrorBox, Loading, PageHead, Panel, Stat, useAction, useApi } from "../../components/ui";
import { ModeBadge, Note, SubNav, fmtHz } from "./common";
import { useLive } from "./live";

const W = 512, WF_ROWS = 160, MIN = -100, MAX = -30;

function colour(v: number): [number, number, number] {
  const t = Math.max(0, Math.min(1, (v - MIN) / (MAX - MIN)));
  return [Math.round(20 + 235 * Math.pow(t, 0.8)), Math.round(30 + 180 * Math.pow(t, 1.6)), Math.round(40 + 60 * (1 - t))];
}

export default function Rf() {
  const { data: st, error, loading, reload } = useApi(() => api.get("/api/cps/rf/status"), []);
  const { busy, run } = useAction();
  const [frame, setFrame] = useState<any>(null);
  const [band, setBand] = useState<string>("ALL");
  const [fault, setFault] = useState<string | null>(null);
  const spec = useRef<HTMLCanvasElement>(null);
  const wf = useRef<HTMLCanvasElement>(null);
  const [disc, setDisc] = useState<any>(null);
  const [prop, setProp] = useState<any>(null);

  useLive("spectrum", (f) => {
    if (f.type === "fault") {
      setFault(`${f.state}${f.reason ? `: ${f.reason}` : ""}`);
      return;
    }
    setFault(null);
    if (band !== "ALL" && f.band !== band) return;
    setFrame(f);
    draw(f);
  });
  useLive("event", (e) => {
    if (e.event_type === "SDR_STATUS" || e.event_type === "RF_SWEEP_SUMMARY") reload(true);
  });

  function draw(f: any) {
    const c = spec.current, w = wf.current;
    if (!c || !w) return;
    const g = c.getContext("2d")!, h = c.height, n = f.psd.length;
    g.fillStyle = "#0d0f0e";
    g.fillRect(0, 0, W, h);
    const y = (v: number) => h - ((v - MIN) / (MAX - MIN)) * h;
    g.strokeStyle = "#2a2e2b";
    for (let v = MIN; v <= MAX; v += 10) { g.beginPath(); g.moveTo(0, y(v)); g.lineTo(W, y(v)); g.stroke(); }
    g.strokeStyle = "#d9a441"; g.setLineDash([4, 4]); g.beginPath(); g.moveTo(0, y(f.threshold)); g.lineTo(W, y(f.threshold)); g.stroke();
    g.strokeStyle = "#5d5b55"; g.beginPath(); g.moveTo(0, y(f.noise_floor)); g.lineTo(W, y(f.noise_floor)); g.stroke(); g.setLineDash([]);
    g.strokeStyle = "#93c283"; g.beginPath();
    f.psd.forEach((v: number, i: number) => { const x = (i / (n - 1)) * W; i ? g.lineTo(x, y(v)) : g.moveTo(x, y(v)); });
    g.stroke();
    g.fillStyle = "#e0533d";
    for (const d of f.detections) {
      const x = ((d.centre_hz - f.f_lo_hz) / (f.f_hi_hz - f.f_lo_hz)) * W;
      g.fillRect(x - 1, 0, 2, 8);
    }
    g.fillStyle = "#858278"; g.font = "10px monospace";
    for (let v = MIN; v <= MAX; v += 20) g.fillText(`${v}`, 2, y(v) - 2);
    const wg = w.getContext("2d")!;
    wg.drawImage(w, 0, 0, W, WF_ROWS - 1, 0, 1, W, WF_ROWS - 1);
    const row = wg.createImageData(W, 1);
    for (let x = 0; x < W; x++) {
      const [r, gg, b] = colour(f.psd[Math.floor((x / W) * n)]);
      row.data.set([r, gg, b, 255], x * 4);
    }
    wg.putImageData(row, 0, 0);
  }

  useEffect(() => { if (frame) draw(frame); /* eslint-disable-next-line react-hooks/exhaustive-deps */ }, []);

  if (loading && !st) return <Loading />;
  if (error && !st) return <ErrorBox error={error} retry={reload} />;
  const s = st;
  const act = (p: string, b?: any) => run(p, () => api.post(`/api/cps/rf/${p}`, b)).then(() => reload(true));
  return (
    <>
      <PageHead title="RF Sentinel" sub="Passive spectrum monitoring - dspR-A100 (LimeSDR-Mini compatible) or its digital twin. TX is never used by the sentinel."
        actions={<>
          {!s.running && <button className="btn" disabled={!!busy} onClick={() => act("start", { mode: "simulated" })}>Start digital twin</button>}
          {!s.running && <button className="btn" disabled={!!busy} onClick={() => act("start", { mode: "physical" })}>Start A100 (passive RX)</button>}
          {s.running && <button className="btn" disabled={!!busy} onClick={() => act("stop")}>Stop</button>}
          <button className="btn" disabled={!!busy} onClick={() => run("d", () => api.get("/api/cps/rf/discover")).then(setDisc)}>Discover hardware</button>
        </>} />
      <SubNav />
      {s.running && s.source_mode === "SIMULATED" && <div className="sim-banner">DIGITAL TWIN - every spectrum frame and detection on this page is simulated and is not evidence.</div>}
      {disc && <div className={`alert ${disc.available ? "ok" : "warn"}`} style={{ marginBottom: 16 }}>{disc.available ? `Found: ${disc.devices.map((d: any) => `${d.label ?? d.name} S/N ${d.serial}`).join(", ")}` : disc.note}</div>}
      {s.error && <div className="alert bad" style={{ marginBottom: 16 }}>Sentinel stopped: {s.error}</div>}
      {fault && <div className="alert warn" style={{ marginBottom: 16 }}>Sensor {fault} - the spectrum is not being observed during this interval.</div>}
      <div className="stats" style={{ marginBottom: 20 }}>
        <Stat label="Mode" value={s.running ? <ModeBadge mode={s.source_mode} /> : "STOPPED"} sub={s.device ?? "-"} />
        <Stat label="Sweeps" value={s.sweeps} sub={s.plan ? `${s.plan.tiles} tiles · revisit ${s.plan.revisit_s}s` : "-"} />
        <Stat label="Detections" value={s.stats?.detections ?? 0} sub={`${s.open_tracks} open track(s)`} />
        <Stat label="Faults" value={(s.stats?.overflows ?? 0) + (s.stats?.disconnects ?? 0)} sub={`${s.stats?.overflows ?? 0} overflow · ${s.stats?.disconnects ?? 0} disconnect`} />
        <Stat label="Host" value={`${s.host.max_rss_mb}`} unit="MB" sub={`load ${s.host.load_avg.map((x: number) => x.toFixed(2)).join(" ")} · ${s.host.disk_free_gb} GB free`} />
      </div>
      <div className="grid">
        <div className="c8">
          <Panel title={frame ? `Live spectrum · ${frame.band} · ${fmtHz(frame.f_lo_hz)} - ${fmtHz(frame.f_hi_hz)}` : "Live spectrum"} actions={
            <select aria-label="Band" value={band} onChange={(e) => setBand(e.target.value)} style={{ width: 140 }}>
              <option value="ALL">All tiles</option>{(s.plan?.bands ?? []).map((b: any) => <option key={b.name}>{b.name}</option>)}
            </select>}>
            <div className="rf-stage">
              <canvas ref={spec} width={W} height={200} className="rf-canvas" aria-label="Power spectral density" />
              <div style={{ height: 8 }} />
              <canvas ref={wf} width={W} height={WF_ROWS} className="rf-canvas" aria-label="Waterfall" />
              {!s.running && !frame && (
                <div className="rf-idle">
                  <b>The sentinel is not listening.</b>
                  <span>Press <em>Start digital twin</em> (no hardware needed) or <em>Start A100 (passive RX)</em> with the SDR plugged in. The spectrum and waterfall will start moving here within a few seconds.</span>
                </div>
              )}
            </div>
            <Note>dBFS per bin (RBW ≈ 29 kHz) - not dBm unless a calibration record applies. Green: PSD; grey dashed: noise floor{frame ? ` (${frame.noise_floor} dBFS)` : ""}; amber: detection threshold; red ticks: detections. The waterfall stacks successive tiles of the sweep, so it is not a continuous time record of any one frequency.</Note>
          </Panel>
        </div>
        <div className="c4">
          <Panel title="Coverage (not continuous)">
            {s.coverage ? (<>
              <dl className="kv">{Object.entries(s.coverage.bands).map(([b, v]: any) => <Fragment key={b}><dt>{b}</dt><dd>{(v.observed_fraction * 100).toFixed(2)}% observed · {v.tiles} tile(s)</dd></Fragment>)}
                <dt>Retune / blind time</dt><dd>{s.coverage.gap_s}s of {s.coverage.elapsed_s}s</dd></dl>
              <Note>{s.coverage.note}</Note></>) : <p className="muted">Start the sentinel to measure coverage.</p>}
          </Panel>
          <div style={{ height: 20 }} />
          <Panel title={`Registered emitters (allowlist) · ${s.allowlist.length}`}>
            <p className="muted" style={{ fontSize: 12 }}>Transmitters already present during the baseline survey (Wi-Fi, cell towers…). They are expected, so they do not raise alerts.</p>
            <div style={{ maxHeight: 300, overflow: "auto", paddingRight: 6 }}>{s.allowlist.map((a: any, i: number) => <div key={`${a.label}-${a.freq_hz}-${i}`} className="check"><Badge tone="ok">{a.label}</Badge><span>{fmtHz(a.freq_hz)} ± {fmtHz(a.tolerance_hz)} - {a.reason}</span></div>)}</div>
          </Panel>
          {s.running && s.source_mode === "SIMULATED" && (<>
            <div style={{ height: 20 }} />
            <Panel title="Inject test emitter (twin only)">
              <div className="row" style={{ flexWrap: "wrap", gap: 6 }}>
                {s.injectable.map((n: string) => <button key={n} className="btn sm" disabled={!!busy || s.injected.includes(n)} onClick={() => act("sim/inject", { name: n })}>{n}</button>)}
                <button className="btn sm" disabled={!!busy} onClick={() => act("sim/clear")}>Clear</button>
              </div>
              <Note>Injected emitters exist only inside the digital twin. Nothing is transmitted.</Note>
            </Panel></>)}
        </div>
        <div className="c12">
          <Panel title="Sensor placement study (lightweight propagation model)" actions={<button className="btn sm" onClick={() => api.get("/api/cps/rf/propagation?sensors=5,12.5;35,12.5").then(setProp)}>Compute for 2 sensors</button>}>
            {prop ? (<>
              <div className="heat" style={{ gridTemplateColumns: `repeat(${prop.margin_db[0].length}, 1fr)`, maxWidth: 640 }}>
                {prop.margin_db.flatMap((row: number[], j: number) => row.map((v, i) => <div key={`${j}-${i}`} title={`${v} dB`} style={{ background: v >= 0 ? `rgba(147,194,131,${Math.min(1, 0.25 + v / 30)})` : "rgba(224,83,61,.55)" }} />))}
              </div>
              <Note>{prop.model}: {(prop.covered_fraction * 100).toFixed(0)}% of a 40×25 m hall covered for a {prop.tx_dbm} dBm emitter at {prop.freq_hz / 1e6} MHz; red = blind spot. ±{prop.uncertainty_db} dB uncertainty. Sionna available: {String(prop.sionna_available)}. {prop.caveat}</Note>
            </>) : <p className="muted">Estimates where a single receiver cannot see a low-power transmitter (walls, distance) - a planning aid, not a measurement.</p>}
          </Panel>
        </div>
      </div>
    </>
  );
}
