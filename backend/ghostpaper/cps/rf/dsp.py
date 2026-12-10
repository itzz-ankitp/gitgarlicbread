"""Signal-processing pipeline:
IQ -> window -> FFT -> PSD (Welch) -> noise-floor estimate -> occupancy -> segments -> features.

All power values are dBFS: 0 dBFS = a complex sinusoid at ADC full scale. Per-bin values
are 'dBFS/bin' at the stated resolution bandwidth; they are NOT dBm.
"""
from __future__ import annotations

import numpy as np

PROCESSING_VERSION = "gp-rf-dsp/1.0"
IMAGE_REJECT_DB = 25.0  # mirror detections this much weaker than their counterpart are treated as IQ images
DC_GUARD_BINS = 2  # +-2 bins (~+-40 kHz at 20 MS/s, nfft 1024) around the LO are not analysed


def welch_psd(iq: np.ndarray, fs: float, nfft: int = 1024) -> tuple[np.ndarray, np.ndarray, int]:
    """Averaged periodogram, Hann window, 50 % overlap, centred (fftshift). Scaled so a
    full-scale tone on a bin centre reads ~0 dBFS. Returns (freq_offsets_hz, psd_linear, n_frames)."""
    x = np.asarray(iq, dtype=np.complex64)
    if x.size < nfft:
        raise ValueError(f"need at least {nfft} samples, got {x.size}")
    w = np.hanning(nfft).astype(np.float32)
    step = nfft // 2
    n = 1 + (x.size - nfft) // step
    idx = np.arange(nfft)[None, :] + step * np.arange(n)[:, None]
    frames = x[idx] * w
    spec = np.fft.fftshift(np.fft.fft(frames, axis=1), axes=1)
    per_frame = (np.abs(spec) ** 2) / (w.sum() ** 2)
    f = np.fft.fftshift(np.fft.fftfreq(nfft, 1 / fs))
    welch_psd.last_frames = per_frame  # exposed for the time-domain floor estimator
    return f, per_frame.mean(axis=0), n


def db(x):
    return 10 * np.log10(np.maximum(x, 1e-20))


def usable_mask(f: np.ndarray, usable_bw: float) -> np.ndarray:
    m = np.abs(f) <= usable_bw / 2
    k = int(np.argmin(np.abs(f)))
    m[max(0, k - DC_GUARD_BINS):k + DC_GUARD_BINS + 1] = False  # LO leakage / DC offset: a documented blind spot
    return m


def noise_floor(psd_db: np.ndarray) -> tuple[float, float]:
    """Low-percentile floor estimate, robust while up to ~75 % of bins are occupied (a
    20 MHz Wi-Fi channel can fill most of a 16 MHz tile, which breaks a plain median).
    For noise-only bins the averaged periodogram in dB is ~Gaussian, so
    spread = (p25 - p5) / 0.97 and floor = p10 + 1.28 * spread (~ the noise median).
    Beyond ~75 % occupancy the floor is over-estimated and weak signals are missed."""
    p5, p10, p25 = np.percentile(psd_db, [5, 10, 25])
    spread = max(float(p25 - p5) / 0.97, 0.1)
    return float(p10 + 1.28 * spread), spread


def time_floor(per_frame: np.ndarray, mask: np.ndarray) -> float | None:
    """Minimum statistics across FFT frames: a bursty emitter is absent from some frames,
    so each bin's 10th percentile over time sees the noise. A single-frame periodogram bin
    of noise is ~exponential, whose 10th percentile is 0.1054 x its mean (-9.77 dB)."""
    if per_frame is None or per_frame.shape[0] < 20:
        return None
    q = np.percentile(per_frame[:, mask], 10, axis=0)
    return float(db(np.median(q) / 0.10536))


def segments(psd_db: np.ndarray, threshold_db: float, merge_gap: int = 2, min_bins: int = 1) -> list[tuple[int, int]]:
    hot = psd_db > threshold_db
    out, i, n = [], 0, len(hot)
    while i < n:
        if hot[i]:
            j = i
            while j + 1 < n and (hot[j + 1] or (j + 1 + merge_gap < n and hot[j + 1:j + 2 + merge_gap].any())):
                j += 1
            if j - i + 1 >= min_bins:
                out.append((i, j))
            i = j + 1
        else:
            i += 1
    return out


def capture_quality(iq: np.ndarray, expected: int, overflows: int = 0, dropped: int = 0) -> dict:
    a = np.maximum(np.abs(iq.real), np.abs(iq.imag))
    clip = float((a >= 0.999).mean()) if iq.size else 0.0
    dc = complex(iq.mean()) if iq.size else 0j
    q = {
        "samples": int(iq.size), "expected": int(expected), "overflows": int(overflows), "dropped_samples": int(dropped),
        "clip_fraction": round(clip, 6), "dc_offset_dbfs": round(float(db(abs(dc) ** 2)), 1),
        "rms_dbfs": round(float(db(np.mean(np.abs(iq) ** 2))) if iq.size else -200.0, 1),
    }
    q["usable"] = clip < 0.001 and overflows == 0 and iq.size >= 0.9 * expected
    q["issues"] = [m for m, c in (("ADC clipping - reduce gain", clip >= 0.001), ("stream overflow - samples lost", overflows > 0),
                                  ("short capture", iq.size < 0.9 * expected)) if c]
    return q


def temporal_activity(iq: np.ndarray, fs: float, f_lo: float, f_hi: float, floor_lin_per_hz: float, blocks: int = 16, nfft: int = 256) -> dict:
    """Per sub-block band energy -> duty cycle, burst count, on-time. Needs >= blocks*nfft samples."""
    n = iq.size // blocks
    if n < nfft:
        return {"duty": None, "bursts": None, "active_s": None}
    win = np.hanning(nfft)
    f = np.fft.fftshift(np.fft.fftfreq(nfft, 1 / fs))
    band = (f >= f_lo) & (f <= f_hi)
    if not band.any():
        band[np.argmin(np.abs(f - (f_lo + f_hi) / 2))] = True
    act = []
    for b in range(blocks):
        seg = iq[b * n:b * n + nfft] * win
        p = np.abs(np.fft.fftshift(np.fft.fft(seg))) ** 2 / (win.sum() ** 2)
        e = p[band].sum()
        noise = floor_lin_per_hz * band.sum()
        act.append(e > 4 * noise)  # ~6 dB over the band's expected noise energy
    act = np.array(act)
    bursts = int(np.sum(act[1:] & ~act[:-1]) + (1 if act[0] else 0))
    return {"duty": round(float(act.mean()), 3), "bursts": bursts, "active_s": round(float(act.mean() * iq.size / fs), 6)}


def analyse(iq: np.ndarray, fs: float, centre_hz: float, usable_bw: float, *, nfft: int = 1024, margin_db: float = 10.0,
            expected: int | None = None, overflows: int = 0, dropped: int = 0, calibration=None, gain_db: float | None = None,
            antenna: str | None = None) -> dict:
    """Full pipeline for one observation (dwell). Returns spectrum + detections with features."""
    f, p, nframes = welch_psd(iq, fs, nfft)
    m = usable_mask(f, usable_bw)
    pdb = db(p)
    floor, spread = noise_floor(pdb[m])
    floor_method = "frequency-percentile"
    tf = time_floor(getattr(welch_psd, "last_frames", None), m)
    if tf is not None and tf < floor - 1.0:
        # The tile is heavily occupied: trust the time-domain minimum instead.
        floor, spread, floor_method = tf, 4.34 / np.sqrt(max(nframes * 0.7, 1)), "time-minimum-statistics"
    thr = floor + max(margin_db, 4 * spread)
    pdb_u = np.where(m, pdb, floor)  # guard bands / DC never produce detections
    rbw = fs / nfft * 1.5  # Hann ENBW = 1.5 bins
    floor_lin = 10 ** (floor / 10)
    dets = []
    for i, j in segments(pdb_u, thr):
        seg = p[i:j + 1]
        tot = seg.sum()
        c = np.cumsum(seg) / tot
        lo_i = i + int(np.searchsorted(c, 0.005))
        hi_i = i + int(np.searchsorted(c, 0.995))
        obw = (hi_i - lo_i + 1) * fs / nfft
        fc_off = float((f[i:j + 1] * seg).sum() / tot)
        noise_in_seg = floor_lin * (j - i + 1)
        snr = float(db(max(tot - noise_in_seg, 1e-20)) - db(noise_in_seg))
        flat = float(np.exp(np.mean(np.log(seg))) / np.mean(seg))
        peak = float(pdb[i:j + 1].max())
        d = {
            "centre_hz": round(centre_hz + fc_off, 1), "offset_hz": round(fc_off, 1), "occupied_bw_hz": round(obw, 1),
            "bins": j - i + 1, "peak_dbfs_per_bin": round(peak, 2), "power_dbfs": round(float(db(tot)), 2),
            "snr_db": round(snr, 2), "spectral_flatness": round(flat, 4), "peak_to_mean_db": round(peak - float(db(seg.mean())), 2),
        }
        d.update(temporal_activity(iq, fs, f[lo_i] if lo_i < len(f) else f[i], f[min(hi_i, len(f) - 1)], floor_lin / 1.0))
        d["power_dbm_est"] = None
        if calibration is not None and gain_db is not None and calibration.applies(centre_hz, gain_db, antenna):
            d["power_dbm_est"] = round(d["power_dbfs"] + calibration.offset_db, 1)
            d["power_dbm_uncertainty_db"] = calibration.uncertainty_db
        dets.append(d)
    # IQ-imbalance images: a strong signal at +f leaves a weak mirror at -f around the LO.
    # Drop a detection that mirrors one >= IMAGE_REJECT_DB stronger (counted, not hidden).
    images = []
    bin_hz = fs / nfft
    for d in dets:
        for o in dets:
            if o is not d and abs(o["offset_hz"] + d["offset_hz"]) <= 3 * bin_hz and o["power_dbfs"] - d["power_dbfs"] >= IMAGE_REJECT_DB:
                images.append({"centre_hz": d["centre_hz"], "image_of_hz": o["centre_hz"], "rejection_db": round(o["power_dbfs"] - d["power_dbfs"], 1)})
                break
    dets = [d for d in dets if d["centre_hz"] not in {i["centre_hz"] for i in images}]
    occ = float((pdb_u > thr)[m].mean())
    return {
        "processing_version": PROCESSING_VERSION, "centre_hz": centre_hz, "sample_rate": fs, "usable_bw_hz": usable_bw, "nfft": nfft,
        "rbw_hz": round(rbw, 1), "frames_averaged": nframes, "freq_offsets_hz": f, "psd_dbfs": pdb, "usable": m,
        "noise_floor_dbfs_per_bin": round(floor, 2), "noise_spread_db": round(float(spread), 2), "floor_method": floor_method, "threshold_dbfs_per_bin": round(thr, 2),
        "occupancy": round(occ, 4), "detections": dets, "suppressed_images": images, "units": "dBFS (not calibrated dBm)" if calibration is None else "dBFS + calibrated dBm estimate",
        "quality": capture_quality(iq, expected or iq.size, overflows, dropped),
    }


def feature_vector(d: dict) -> list[float]:
    """Fixed-order features for classification / anomaly models."""
    return [np.log10(max(d["occupied_bw_hz"], 1.0)), d["snr_db"], d["spectral_flatness"], d["peak_to_mean_db"],
            d.get("duty") if d.get("duty") is not None else 1.0, float(d.get("bursts") or 0), float(d["bins"])]


FEATURE_NAMES = ["log10_obw", "snr_db", "flatness", "peak_to_mean_db", "duty", "bursts", "bins"]
