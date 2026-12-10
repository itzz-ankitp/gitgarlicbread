"""Reproducible RF dataset + evaluation (detection, classification, anomaly).

Record format (JSONL, one per dwell-level outcome):
  label, record_kind (DETECTION | MISS | NOISE_DWELL), device, session, location, freq_hz,
  sample_rate, snr_target_db, features{...}, source_mode, environment{...}, processing_version,
  seed, iq_sha256 (optional, when IQ is saved).

Splits are by capture session and device, never by random record, so neighbouring dwells of
the same session cannot leak between train and test. A held-out device AND a held-out location
measure generalisation. Physical A100 captures use the same format with source_mode PHYSICAL or
HARDWARE_IN_LOOP and a measured (not target) SNR.
"""
from __future__ import annotations

import hashlib
import json
import pickle
from pathlib import Path

import numpy as np

from . import dsp, specs
from .twin import Emitter, SimulatedSDR, TwinProfile

KINDS = {"tone": "CW_TONE", "fsk": "NARROWBAND_FSK", "ook": "BURSTY_OOK", "fm": "ANALOG_FM", "ofdm": "WIDEBAND_OFDM", "chirp": "CHIRP"}
DEVICES = {
    "D0": TwinProfile(noise_figure_db=1.6, dc_offset=0.002 + 0.001j, iq_gain_imbalance_db=0.08, lo_ppm=0.3),
    "D1": TwinProfile(noise_figure_db=1.9, dc_offset=0.003 - 0.002j, iq_gain_imbalance_db=0.12, lo_ppm=-0.8),
    "D2": TwinProfile(noise_figure_db=2.0, dc_offset=-0.001 + 0.002j, iq_gain_imbalance_db=0.15, lo_ppm=1.2),
    "D3": TwinProfile(noise_figure_db=2.4, dc_offset=0.004 + 0.003j, iq_gain_imbalance_db=0.2, lo_ppm=-1.5),  # held out
}
LOCATIONS = {"L0-lab": 0.0, "L1-hall": 3.0, "L2-urban-centre": 6.0}  # extra man-made noise (dB); L2 held out
DWELL_S = 0.005
FS = specs.LAB["sample_rate"]


def _emitter(rng, kind: str, fc: float, snr_db: float, nf: float, env_db: float) -> Emitter:
    bw = {"tone": 1e3, "fsk": float(rng.choice([25e3, 50e3, 100e3])), "ook": float(rng.choice([10e3, 20e3])), "fm": float(rng.choice([150e3, 200e3])),
          "ofdm": float(rng.choice([1e6, 2e6, 5e6])), "chirp": float(rng.choice([250e3, 500e3]))}[kind]
    off = float(rng.uniform(-6e6, 6e6))
    if abs(off) < 200e3:
        off += 400e3
    noise_in_bw = -174 + nf + env_db + 10 * np.log10(max(bw, FS / 1024 * 1.5))
    kw = {"duty": 0.35, "period_s": 0.0025} if kind == "ook" else {}
    return Emitter(kind, fc + off, noise_in_bw + snr_db, bw_hz=bw, label=f"{kind}", truth_class=KINDS[kind], **kw)


def generate(out: Path, *, sessions_per_pair: int = 2, dwells: int = 40, seed: int = 2026, save_iq: int = 0) -> dict:
    out.mkdir(parents=True, exist_ok=True)
    recs, iq_saved = [], 0
    n_sess = 0
    for di, (dev, prof) in enumerate(DEVICES.items()):
        for li, (loc, env_db) in enumerate(LOCATIONS.items()):
            for s in range(sessions_per_pair):
                n_sess += 1
                sess = f"{dev}-{loc}-S{s}"
                rng = np.random.default_rng([seed, di, li, s])
                fc = float(rng.choice([433.92e6, 866.5e6, 2440e6]))
                p = TwinProfile(**{**prof.__dict__, "environment_noise_db": env_db})
                for k in range(dwells):
                    kind = None if rng.random() < 0.25 else str(rng.choice(list(KINDS)))
                    snr = float(rng.uniform(-3, 30))
                    ems = [_emitter(rng, kind, fc, snr, p.noise_figure_db, env_db)] if kind else []
                    sdr = SimulatedSDR(seed=int(rng.integers(1 << 30)), emitters=ems, profile=p)
                    sdr.open()
                    sdr.configure(specs.SDRConfig(centre_hz=fc))
                    sdr.tune(fc)
                    iq, meta = sdr.read(int(DWELL_S * FS))
                    r = dsp.analyse(iq, FS, fc, specs.LAB["usable_bandwidth_hz"])
                    base = {"device": dev, "session": sess, "location": loc, "freq_hz": fc, "sample_rate": FS, "source_mode": "SIMULATED",
                            "environment": {"extra_noise_db": env_db, "noise_floor_dbfs_per_bin": r["noise_floor_dbfs_per_bin"]},
                            "processing_version": dsp.PROCESSING_VERSION, "seed": seed, "dwell": k, "snr_target_db": round(snr, 2) if kind else None}
                    if save_iq and iq_saved < save_iq:
                        from .sentinel import iq_to_bytes

                        b = iq_to_bytes(iq, {"session": sess, "dwell": k, "centre_hz": fc, "sample_rate": FS})
                        h = hashlib.sha256(b).hexdigest()
                        (out / "iq").mkdir(exist_ok=True)
                        (out / "iq" / f"{h}.ci16").write_bytes(b)
                        base["iq_sha256"] = h
                        iq_saved += 1
                    matched = False
                    for d in r["detections"]:
                        lab = "SPURIOUS"
                        if ems and abs(d["centre_hz"] - ems[0].freq_hz) <= ems[0].bw_hz / 2 + 100e3:
                            lab, matched = ems[0].truth_class, True
                        recs.append({**base, "record_kind": "DETECTION", "label": lab, "features": d, "vector": dsp.feature_vector(d)})
                    if ems and not matched:
                        recs.append({**base, "record_kind": "MISS", "label": ems[0].truth_class, "features": None})
                    if not ems:
                        recs.append({**base, "record_kind": "NOISE_DWELL", "label": "NOISE", "features": None,
                                     "false_detections": len(r["detections"])})
    with (out / "records.jsonl").open("w") as f:
        for r_ in recs:
            f.write(json.dumps(r_, default=float) + "\n")
    manifest = {"format": "gp-rf-dataset/1", "records": len(recs), "sessions": n_sess, "devices": list(DEVICES), "locations": list(LOCATIONS),
                "dwell_s": DWELL_S, "sample_rate": FS, "seed": seed, "iq_files": iq_saved, "processing_version": dsp.PROCESSING_VERSION,
                "source_mode": "SIMULATED", "sha256": hashlib.sha256((out / "records.jsonl").read_bytes()).hexdigest()}
    (out / "manifest.json").write_text(json.dumps(manifest, indent=2))
    return manifest


def load(out: Path) -> list[dict]:
    return [json.loads(line) for line in (out / "records.jsonl").read_text().splitlines()]


def _prf(tp, fp, fn):
    p = tp / (tp + fp) if tp + fp else None
    r = tp / (tp + fn) if tp + fn else None
    f = 2 * p * r / (p + r) if p and r else None
    return {"precision": round(p, 4) if p is not None else None, "recall": round(r, 4) if r is not None else None, "f1": round(f, 4) if f is not None else None}


def evaluate(recs: list[dict], revisit_s: float | None = None) -> dict:
    from sklearn.ensemble import IsolationForest, RandomForestClassifier
    from sklearn.metrics import classification_report, f1_score
    from sklearn.model_selection import GroupKFold

    from .classify import heuristic

    # ---- detection (stage 1)
    det = [r for r in recs if r["record_kind"] == "DETECTION"]
    tp = sum(r["label"] != "SPURIOUS" for r in det)
    fp = sum(r["label"] == "SPURIOUS" for r in det)
    miss = [r for r in recs if r["record_kind"] == "MISS"]
    sessions_with_emitter = {(r["session"], r["dwell"]) for r in recs if r["record_kind"] in ("DETECTION", "MISS") and r["label"] != "SPURIOUS"}
    noise = [r for r in recs if r["record_kind"] == "NOISE_DWELL"]
    fa = sum(r["false_detections"] for r in noise)
    obs_h = len(noise) * DWELL_S / 3600
    by_snr = {}
    for lo, hi in ((-3, 3), (3, 6), (6, 10), (10, 20), (20, 31)):
        hit = len({(r["session"], r["dwell"]) for r in det if r["label"] != "SPURIOUS" and lo <= r["snr_target_db"] < hi})
        mis = sum(1 for r in miss if lo <= r["snr_target_db"] < hi)
        by_snr[f"{lo}..{hi} dB"] = {"detected": hit, "missed": mis, "recall": round(hit / (hit + mis), 3) if hit + mis else None}
    detection = {**_prf(tp, fp, len(miss)), "emitter_dwells": len(sessions_with_emitter) + 0, "missed_event_rate": round(len(miss) / max(len(miss) + len({(r['session'], r['dwell']) for r in det if r['label'] != 'SPURIOUS'}), 1), 4),
                 "false_alarms_noise_dwells": fa, "false_alarms_per_observed_hour": round(fa / obs_h, 2) if obs_h else None,
                 "observed_noise_hours": round(obs_h, 5), "recall_by_snr": by_snr,
                 "false_alarm_rate_95pct_upper_per_hour": round(3 / obs_h, 1) if obs_h and fa == 0 else None,
                 "false_alarm_caveat": "Zero observed false alarms over a short observation only bounds the rate (rule of three); it does not show it is zero.",
                 "latency_note": "Single-dwell detection latency is one dwell (5 ms). With sweeping, expected latency for a continuous emitter is about half the "
                                 "revisit interval" + (f" (~{revisit_s / 2:.2f} s for the default plan)" if revisit_s else "") + "; short bursts may never be observed."}
    # ---- classification (stage 2): split by device AND location; D3 and L2 never seen in training
    lab = [r for r in det if r["label"] != "SPURIOUS"]
    train = [r for r in lab if r["device"] != "D3" and r["location"] != "L2-urban-centre"]
    test_dev = [r for r in lab if r["device"] == "D3"]
    test_loc = [r for r in lab if r["location"] == "L2-urban-centre" and r["device"] != "D3"]
    Xtr, ytr, gtr = np.array([r["vector"] for r in train]), [r["label"] for r in train], [r["session"] for r in train]
    best, cv = None, {}
    for depth in (4, 8, 16, None):  # model selection by session-grouped CV, not by the test sets
        scores = []
        for a, b in GroupKFold(n_splits=4).split(Xtr, ytr, gtr):
            m = RandomForestClassifier(n_estimators=200, max_depth=depth, random_state=0, class_weight="balanced").fit(Xtr[a], np.array(ytr)[a])
            scores.append(f1_score(np.array(ytr)[b], m.predict(Xtr[b]), average="macro"))
        cv[str(depth)] = round(float(np.mean(scores)), 4)
        if best is None or cv[str(depth)] > cv[str(best)]:
            best = depth
    rf = RandomForestClassifier(n_estimators=200, max_depth=best, random_state=0, class_weight="balanced").fit(Xtr, ytr)

    def score(rows):
        if not rows:
            return None
        y = [r["label"] for r in rows]
        X = np.array([r["vector"] for r in rows])
        yh = [heuristic(r["features"])["label"] for r in rows]
        yr = list(rf.predict(X))
        return {"n": len(rows), "random_forest_macro_f1": round(f1_score(y, yr, average="macro"), 4), "heuristic_macro_f1": round(f1_score(y, yh, average="macro"), 4),
                "random_forest_report": classification_report(y, yr, output_dict=True, zero_division=0)}

    classification = {"train_records": len(train), "train_sessions": len(set(gtr)), "cv_macro_f1_by_max_depth": cv, "selected_max_depth": best,
                      "unseen_device_D3": score(test_dev), "unseen_location_L2": score(test_loc), "features": dsp.FEATURE_NAMES}
    # ---- anomaly (stage 3): baseline = classes expected at a venue; novel classes are "anomalous"
    benign = {"WIDEBAND_OFDM", "NARROWBAND_FSK", "CW_TONE"}
    base = np.array([r["vector"] for r in train if r["label"] in benign])
    iso = IsolationForest(n_estimators=200, contamination=0.05, random_state=0).fit(base)
    test = test_dev + test_loc
    y = [r["label"] not in benign for r in test]
    yh = list(iso.predict(np.array([r["vector"] for r in test])) == -1) if test else []
    atp = sum(a and b for a, b in zip(y, yh))
    afp = sum((not a) and b for a, b in zip(y, yh))
    afn = sum(a and not b for a, b in zip(y, yh))
    anomaly = {"baseline_classes": sorted(benign), **_prf(atp, afp, afn), "n_test": len(test),
               "note": "An anomaly is 'unlike this site's baseline', not 'malicious'."}
    rf_f1 = (classification["unseen_device_D3"] or {}).get("random_forest_macro_f1") or 0
    cnn = {"trained": False, "reason": (f"Random Forest macro-F1 on the unseen device is {rf_f1:.2f}; a compact 1D CNN is only justified if classical "
                                        "features plateau well below operational needs or raw-IQ structure is required. Not trained; no epochs chosen.")}
    return {"detection": detection, "classification": classification, "anomaly": anomaly, "cnn": cnn, "_model": rf, "_model_meta": {"trained_on": f"{len(set(gtr))} sessions, devices D0-D2, locations L0-L1", "max_depth": best}}


def load_radioml(path: Path) -> dict:
    """RadioML 2016.10a (educational baseline only - different hardware, sample rate and labels).
    Reads a local copy; nothing is downloaded."""
    with open(path, "rb") as f:
        return pickle.load(f, encoding="latin1")
