"""RF Sentinel: drives an SDRAdapter through a sweep plan and turns IQ into signed events.

Per dwell: tune -> read -> DSP analyse -> classify -> anomaly score -> allowlist -> track.
A NEW track emits RF_DETECTION (with an optional SHA-256 referenced IQ capture); a track
that disappears emits RF_ACTIVITY_ENDED. Every N sweeps an RF_SWEEP_SUMMARY reports
coverage, unobserved time and capture quality. Faults emit SDR_FAULT / SDR_STATUS.
Raw IQ never leaves the node except as bounded, hash-referenced evidence captures.
"""
from __future__ import annotations

import json
import time
from dataclasses import dataclass

import numpy as np

from ..adapters import AdapterError, DeviceDisconnected, SDRAdapter
from ..devices import DeviceIdentity
from . import dsp, specs
from .classify import AnomalyModel, Classifier
from .sweep import Coverage, SweepPlan


@dataclass
class AllowEntry:
    label: str
    freq_hz: float
    tolerance_hz: float
    reason: str


DEFAULT_ALLOWLIST = [
    AllowEntry("HALL-WIFI-AP", 2412e6, 11e6, "venue access point, registered with the centre"),
]


def iq_to_bytes(iq: np.ndarray, header: dict) -> bytes:
    """12-bit codes as interleaved int16 (SigMF-style ci16) prefixed by a JSON header line."""
    q = 2047
    a = np.empty(iq.size * 2, np.int16)
    a[0::2] = np.round(iq.real * q)
    a[1::2] = np.round(iq.imag * q)
    return json.dumps(header, sort_keys=True).encode() + b"\n" + a.tobytes()


def merge_detections(dets: list[dict], gap_hz: float) -> list[dict]:
    """Merge spectral fragments separated by less than gap_hz into one detection (power-weighted centre,
    spanning bandwidth, strongest SNR). Real wideband bursty signals fragment; the twin rarely does."""
    if not dets:
        return []
    ds = sorted(dets, key=lambda d: d["centre_hz"])
    groups, cur = [], [ds[0]]
    for d in ds[1:]:
        p = cur[-1]
        if (d["centre_hz"] - d["occupied_bw_hz"] / 2) - (p["centre_hz"] + p["occupied_bw_hz"] / 2) < gap_hz:
            cur.append(d)
        else:
            groups.append(cur)
            cur = [d]
    groups.append(cur)
    out = []
    for g in groups:
        if len(g) == 1:
            out.append(g[0])
            continue
        w = np.array([10 ** (x["power_dbfs"] / 10) for x in g])
        lo = min(x["centre_hz"] - x["occupied_bw_hz"] / 2 for x in g)
        hi = max(x["centre_hz"] + x["occupied_bw_hz"] / 2 for x in g)
        top = max(g, key=lambda x: x["snr_db"])
        m = {**top, "centre_hz": round(float((w * [x["centre_hz"] for x in g]).sum() / w.sum()), 1), "occupied_bw_hz": round(hi - lo, 1),
             "power_dbfs": round(float(10 * np.log10(w.sum())), 2), "bins": sum(x["bins"] for x in g), "fragments": len(g),
             "duty": max((x.get("duty") or 0) for x in g)}
        out.append(m)
    return out


class RFSentinel:
    def __init__(self, adapter: SDRAdapter, identity: DeviceIdentity, plan: SweepPlan | None = None, *,
                 allowlist: list[AllowEntry] | None = None, margin_db: float = 10.0, capture_iq: bool = True,
                 max_captures: int = 32, capture_samples: int = 65536, gain_db: float = 40.0, antenna: str = "LNAW",
                 summary_every: int = 10, calibration: list[specs.CalibrationRecord] | None = None,
                 examination_id: str | None = None, centre_id: str | None = None, baseline_sweeps: int = 0):
        self.a = adapter
        self.id = identity
        self.plan = plan or SweepPlan()
        self.tiles = self.plan.tiles()
        self.allow = list(DEFAULT_ALLOWLIST if allowlist is None else allowlist)
        self.margin_db = margin_db
        self.capture_iq = capture_iq
        self.max_captures = max_captures
        self.capture_samples = capture_samples
        self.gain_db, self.antenna = gain_db, antenna
        self.summary_every = summary_every
        self.calibration = calibration or []
        self.exam, self.centre = examination_id, centre_id
        self.classifier = Classifier()
        self.anomaly = AnomalyModel()
        self.baseline_rows: list[list[float]] = []
        self.baseline_sweeps = baseline_sweeps
        self.coverage = Coverage(self.plan)
        self.i = 0
        self.sweeps = 0
        self.tracks: dict[tuple, dict] = {}
        self.captures = 0
        self.connected = False
        self.last_fault: str | None = None
        self.pending: list = []  # DeviceEvents waiting for the sink
        self.store_capture = None  # callable(bytes, meta) -> sha256 | None
        self.stats = {"dwells": 0, "detections": 0, "faults": 0, "overflows": 0, "disconnects": 0}
        self.floor_base: dict[float, float] = {}  # per-tile lowest floor seen (baseline)
        self.floor_raised: set[float] = set()
        self.floor_raise_db = 10.0
        self.lo_dither_hz = 250e3  # alternate the LO +-250 kHz per visit so the DC guard never blinds the same frequency twice
        self.visits: dict[float, int] = {}
        # Anti-strobing: a strictly periodic sweep samples a periodic emitter at the same phase every visit, so an
        # emitter whose period divides the revisit time can stay invisible forever (found in the twin: a 10 ms OOK
        # key fob vs a 0.400 s revisit). Shuffle the tile order each sweep and jitter dwell timing (seeded, so runs
        # stay reproducible).
        import zlib as _z

        self.rng = np.random.default_rng(_z.crc32(identity.device_id.encode()))
        self.schedule_jitter_s = 0.010
        self.order = list(range(len(self.tiles)))
        self.end_after_misses = 3
        self.merge_gap_hz = 500e3  # fragments of one emission (Wi-Fi/BLE in a real band) closer than this are one detection
        self.max_new_tracks_per_visit = 3  # excess new tracks are counted (stats.suppressed_new_tracks), not silently lost  # hysteresis: a track ends only after this many consecutive visits without it

    # ------------------------------------------------------------ lifecycle
    def start(self) -> dict:
        info = self.a.open()
        cfg = specs.SDRConfig(centre_hz=self.tiles[0].centre_hz, sample_rate=specs.LAB["sample_rate"], bandwidth_hz=specs.LAB["sample_rate"],
                              usable_bandwidth_hz=self.plan.usable_bw, gain_db=self.gain_db, antenna=self.antenna)
        warnings = self.a.configure(cfg)
        self.connected = True
        self._emit("SDR_STATUS", {"state": "CONNECTED", "device": info, "config": cfg.as_dict(), "warnings": warnings,
                                  "plan": {"tiles": len(self.tiles), "revisit_s": round(self.plan.revisit_s(), 4),
                                           "dwell_s": self.plan.dwell_s, "bands": [b[0] for b in self.plan.bands]}})
        return info

    def stop(self):
        try:
            self.a.close()
        finally:
            self.connected = False
            self._emit("SDR_STATUS", {"state": "STOPPED", "counters": self.a.status().get("counters")})

    def _emit(self, etype: str, payload: dict, evidence_reference: str | None = None, observed_at: float | None = None):
        payload = {**payload, "processing_version": dsp.PROCESSING_VERSION}
        ev = self.id.emit(etype, payload, examination_id=self.exam, centre_id=self.centre, evidence_reference=evidence_reference,
                          observed_at=observed_at, source_mode=self.a.source_mode)
        self.pending.append(ev)
        return ev

    def drain(self) -> list:
        out, self.pending = self.pending, []
        return out

    # ------------------------------------------------------------ one dwell
    def _shuffle(self):
        """Shuffle the visiting order but keep tiles that use the same RX path together: on the A100 an antenna
        switch triggers recalibration, and a fully shuffled order slowed a sweep from ~1 s to ~2.5 s."""
        ant = getattr(self.a, "antenna_for", None)
        groups: dict[str, list[int]] = {}
        for k, t in enumerate(self.tiles):
            groups.setdefault(ant(t.centre_hz) if ant and getattr(self.a, "auto_antenna", False) else "all", []).append(k)
        keys = list(groups)
        self.rng.shuffle(keys)
        self.order = []
        for g in keys:
            idx = groups[g]
            self.rng.shuffle(idx)
            self.order.extend(idx)

    def step(self) -> dict:
        if self.i % len(self.tiles) == 0:
            self._shuffle()
        tile = self.tiles[self.order[self.i % len(self.tiles)]]
        if self.schedule_jitter_s and hasattr(self.a, "advance") and self.connected:
            gap = float(self.rng.uniform(0, self.schedule_jitter_s))  # twin: simulated idle gap; hardware jitters naturally
            self.a.advance(gap)
            self.coverage.record_gap(gap)
        try:
            if not self.connected:
                return self._try_recover(tile)
            v = self.visits.get(tile.centre_hz, 0)
            self.visits[tile.centre_hz] = v + 1
            lo = tile.centre_hz + (self.lo_dither_hz if v % 2 else -self.lo_dither_hz)
            retune = self.a.tune(lo)
            self.coverage.record_gap(retune)
            n = int(self.plan.dwell_s * specs.LAB["sample_rate"])
            iq, meta = self.a.read(n)
        except DeviceDisconnected as e:
            self.connected = False
            self.stats["disconnects"] += 1
            self.last_fault = str(e)
            self._emit("SDR_STATUS", {"state": "DISCONNECTED", "reason": str(e), "coverage": self.coverage.summary()})
            return {"type": "fault", "state": "DISCONNECTED", "reason": str(e)}
        except AdapterError as e:
            self.stats["faults"] += 1
            self._emit("SDR_FAULT", {"fault": "ADAPTER_ERROR", "reason": str(e)})
            return {"type": "fault", "state": "ERROR", "reason": str(e)}
        t0 = meta["t_start"]
        self.coverage.record(tile.centre_hz, t0, t0 + iq.size / specs.LAB["sample_rate"])
        cal = next((c for c in self.calibration if c.applies(lo, self.gain_db, self.antenna)), None)
        r = dsp.analyse(iq, specs.LAB["sample_rate"], lo, self.plan.usable_bw, margin_db=self.margin_db, expected=n,
                        overflows=meta["overflows"], dropped=meta["dropped"], calibration=cal, gain_db=self.gain_db, antenna=self.antenna)
        self.stats["dwells"] += 1
        if meta["overflows"]:
            self.stats["overflows"] += meta["overflows"]
            self._emit("SDR_FAULT", {"fault": "OVERFLOW", "tile_centre_hz": tile.centre_hz, "quality": r["quality"]})
        fl = r["noise_floor_dbfs_per_bin"]
        base = self.floor_base.get(tile.centre_hz)
        self.floor_base[tile.centre_hz] = fl if base is None else min(base, fl)
        if base is not None and fl > base + self.floor_raise_db and tile.centre_hz not in self.floor_raised:
            # Continuous wideband energy covering the whole tile hides from per-dwell detection; the floor rise does not.
            self.floor_raised.add(tile.centre_hz)
            self._emit("RF_FLOOR_RAISED", {"band": tile.band, "tile_centre_hz": tile.centre_hz, "floor_dbfs_per_bin": fl,
                                           "baseline_dbfs_per_bin": round(base, 2), "rise_db": round(fl - base, 2), "quality": r["quality"],
                                           "caveat": "Broadband energy or interference raised the noise floor across the tile; "
                                                     "signals in this tile may be masked."})
        elif base is not None and fl < base + 3 and tile.centre_hz in self.floor_raised:
            self.floor_raised.discard(tile.centre_hz)
        seen = set()
        new_here = 0
        for d in merge_detections(r["detections"], self.merge_gap_hz):
            key = self._match(tile, d)
            if key is not None:
                seen.add(key)
                tr = self.tracks[key]
                tr["last_t"], tr["hits"], tr["misses"] = t0, tr["hits"] + 1, 0
                continue
            if new_here >= self.max_new_tracks_per_visit:
                self.stats["suppressed_new_tracks"] = self.stats.get("suppressed_new_tracks", 0) + 1
                continue
            new_here += 1
            key = (tile.band, round(d["centre_hz"]), t0)
            seen.add(key)
            self._new_track(key, tile, d, r, iq, t0)
        for key in [k for k, tr in self.tracks.items() if k[0] == tile.band and k not in seen and tr["tile"] == tile.centre_hz]:
            tr = self.tracks[key]
            tr["misses"] = tr.get("misses", 0) + 1
            if tr["misses"] < self.end_after_misses:
                continue  # bursty emitters drop out between visits; do not churn tracks
            self.tracks.pop(key)
            if tr.get("quiet"):
                continue
            self._emit("RF_ACTIVITY_ENDED", {"track": tr["track_id"], "band": tile.band, "centre_hz": tr["centre_hz"],
                                             "first_seen_s": round(tr["first_t"], 4), "last_seen_s": round(tr["last_t"], 4),
                                             "observations": tr["hits"],
                                             "duration_bounds_s": [round(tr["last_t"] - tr["first_t"], 4),
                                                                   round(tr["last_t"] - tr["first_t"] + (self.end_after_misses + 1) * self.plan.revisit_s(), 4)],
                                             "note": "duration is bounded by the revisit interval, not measured continuously"})
        self.i += 1
        if self.i % len(self.tiles) == 0:
            self.sweeps += 1
            if self.sweeps == self.baseline_sweeps and self.baseline_rows:
                self.anomaly.fit(self.baseline_rows)
            if self.summary_every and self.sweeps % self.summary_every == 0:
                self._emit("RF_SWEEP_SUMMARY", {"sweeps": self.sweeps, "coverage": self.coverage.summary(), "stats": dict(self.stats),
                                                "open_tracks": len(self.tracks), "device": self.a.status()})
        return self._frame(tile, r, lo)

    def _new_track(self, key, tile, d, r, iq, t0):
        from .dsp import feature_vector

        cls = self.classifier.classify(d)
        baseline = self.sweeps < self.baseline_sweeps
        if baseline:
            self.baseline_rows.append(feature_vector(d))
            # Site baseline survey: emitters present before monitoring starts are registered openly, not alerted.
            # Limitation: a transmitter that is already on during the survey is baselined too.
            self.allow.append(AllowEntry("SITE-BASELINE", d["centre_hz"], max(d["occupied_bw_hz"] / 2 + 50e3, 100e3),
                                         f"present during baseline survey (sweep {self.sweeps + 1}/{self.baseline_sweeps})"))
        an = self.anomaly.score(d)
        allow = next((a for a in self.allow if abs(d["centre_hz"] - a.freq_hz) <= a.tolerance_hz), None)
        if allow and not baseline:
            # Registered emitter after the survey: no per-track event (it carries no security signal and was ~2/3 of the
            # volume on the real A100: ~35 MB/h). Counted in the signed RF_SWEEP_SUMMARY instead.
            self.stats["registered_activity"] = self.stats.get("registered_activity", 0) + 1
            self.tracks[key] = {"track_id": None, "first_t": t0, "last_t": t0, "hits": 1, "centre_hz": d["centre_hz"], "tile": tile.centre_hz,
                                "bw_hz": d["occupied_bw_hz"], "quiet": True, "label": allow.label}
            return
        ref = None
        if self.capture_iq and not allow and self.store_capture and self.captures < self.max_captures:
            hdr = {"format": "ci16_le (12-bit codes)", "sample_rate": specs.LAB["sample_rate"], "centre_hz": tile.centre_hz,
                   "gain_db": self.gain_db, "antenna": self.antenna, "device": self.id.device_id, "source_mode": self.a.source_mode,
                   "t_start": t0, "processing_version": dsp.PROCESSING_VERSION}
            try:
                ref = self.store_capture(iq_to_bytes(iq[: self.capture_samples], hdr), hdr)
                self.captures += 1
            except Exception as e:  # budget exhausted / store down: say so, never drop the detection
                d = {**d, "capture_error": str(e)[:160]}
        self.stats["detections"] += 1
        track_id = f"{self.id.device_id}:{self.stats['detections']}"
        self.tracks[key] = {"track_id": track_id, "first_t": t0, "last_t": t0, "hits": 1, "centre_hz": d["centre_hz"], "tile": tile.centre_hz,
                            "bw_hz": d["occupied_bw_hz"]}
        self._emit("RF_DETECTION", {
            "track": track_id, "band": tile.band, "tile_centre_hz": tile.centre_hz, "detection": d,
            "classification": cls, "anomaly": an, "allowlisted": bool(allow) or baseline,
            "allowlist_label": allow.label if allow else ("SITE-BASELINE" if baseline else None), "baseline_survey": baseline,
            "noise_floor_dbfs_per_bin": r["noise_floor_dbfs_per_bin"], "threshold_dbfs_per_bin": r["threshold_dbfs_per_bin"],
            "units": r["units"], "quality": r["quality"], "sim_time_s": round(t0, 4) if self.a.source_mode == "SIMULATED" else None,
            "revisit_s": round(self.plan.revisit_s(), 4),
            "caveat": "RF energy was observed. This does not show what was transmitted, by whom, or that examination content was involved.",
        }, evidence_reference=ref)

    def _match(self, tile, d):
        """Same emission if the centres are within max(200 kHz, half the wider bandwidth)."""
        best, dist = None, None
        for k, tr in self.tracks.items():
            if tr["tile"] != tile.centre_hz:
                continue
            tol = max(200e3, max(tr.get("bw_hz", 0), d["occupied_bw_hz"]) / 2)
            dd = abs(tr["centre_hz"] - d["centre_hz"])
            if dd <= tol and (dist is None or dd < dist):
                best, dist = k, dd
        return best

    def _try_recover(self, tile) -> dict:
        try:
            if hasattr(self.a, "recover"):
                self.a.recover()
            else:
                if hasattr(self.a, "advance"):
                    self.a.advance(0.5)
                    self.coverage.record_gap(0.5)
                self.a.open()
                self.a.tune(tile.centre_hz)
            self.connected = True
            self._emit("SDR_STATUS", {"state": "RECOVERED", "unobserved_gap_s": round(self.coverage.gap_s, 3)})
            return {"type": "fault", "state": "RECOVERED"}
        except (DeviceDisconnected, AdapterError) as e:
            return {"type": "fault", "state": "DISCONNECTED", "reason": str(e)}

    def _frame(self, tile, r, lo) -> dict:
        m = r["usable"]
        f = r["freq_offsets_hz"][m]
        p = r["psd_dbfs"][m]
        k = max(1, len(p) // 256)
        n = len(p) // k * k
        pooled = p[:n].reshape(-1, k).max(axis=1)
        fr = f[:n].reshape(-1, k).mean(axis=1)
        row = [round(float(v), 1) for v in pooled]
        return {"type": "spectrum", "band": tile.band, "centre_hz": tile.centre_hz, "lo_hz": lo, "f_lo_hz": float(lo + fr[0]),
                "f_hi_hz": float(lo + fr[-1]), "psd": row, "noise_floor": r["noise_floor_dbfs_per_bin"],
                "threshold": r["threshold_dbfs_per_bin"], "occupancy": r["occupancy"], "quality": r["quality"],
                "detections": [{"centre_hz": d["centre_hz"], "bw_hz": d["occupied_bw_hz"], "snr_db": d["snr_db"]} for d in r["detections"]],
                "source_mode": self.a.source_mode, "device": self.id.device_id, "wall_time": time.time(), "units": "dBFS/bin"}
