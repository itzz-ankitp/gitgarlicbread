"""Baseline-relative emitter detection.

1. CALIBRATE: with the hall empty and phones collected, record K sweeps.
   Per 250 kHz bin keep the median mean-power and the 95th percentile of
   max-hold power. This absorbs everything that is always there (cell
   towers bleeding into TDD bands, the venue's own Wi-Fi, SDR spurs).
2. ARMED: a bin is "hot" when its max-hold or mean power exceeds the
   baseline by `margin_db`. Contiguous hot bins form a detection; detections
   are tracked across sweeps (frequency overlap) into emitters.
3. An emitter becomes an ALERT once it is seen in >= `persist` of the last
   `window` sweeps (rejects one-off spikes).
4. Classification is by band + occupied bandwidth + hopping behaviour.
   It is an indication of device type, never proof of a specific device.
"""
from __future__ import annotations

import time
from collections import deque
from dataclasses import dataclass, field

import numpy as np

from . import bandplan as bp


@dataclass
class Sweep:
    t: float
    mean_db: np.ndarray  # per coarse bin
    max_db: np.ndarray
    ble_duty: dict  # adv channel -> fraction of frames with a burst
    sweep_s: float
    source: str  # "SDR" | "SIM"
    clipped: int = 0


@dataclass
class Emitter:
    id: int
    f_lo: float
    f_hi: float
    band: str
    kind: str
    peak_delta: float
    peak_dbfs: float
    first_seen: float
    last_seen: float
    peak_f: float = 0.0
    hits: deque = field(default_factory=lambda: deque(maxlen=8))
    alerted: bool = False

    @property
    def centre(self):
        return (self.f_lo + self.f_hi) / 2

    @property
    def bw(self):
        return self.f_hi - self.f_lo

    @property
    def duty(self):
        return sum(self.hits) / max(1, len(self.hits))


class Baseline:
    def __init__(self):
        self.mean: list[np.ndarray] = []
        self.maxh: list[np.ndarray] = []
        self.ble: list[dict] = []
        self.ready = False
        self.ref_mean = self.ref_max = self.sigma = None
        self.ref_ble: dict = {}

    def add(self, s: Sweep):
        self.mean.append(s.mean_db)
        self.maxh.append(s.max_db)
        self.ble.append(s.ble_duty)

    def finalise(self):
        if len(self.mean) < 3:
            raise ValueError("need at least 3 calibration sweeps")
        M = np.stack(self.maxh)
        self.ref_mean = np.median(np.stack(self.mean), axis=0)
        self.ref_max = np.percentile(M, 95, axis=0)
        # per-bin variability: bursty bins (venue Wi-Fi, TDD towers) earn a higher threshold (CFAR-like)
        self.sigma = 1.4826 * np.median(np.abs(M - np.median(M, axis=0)), axis=0)
        self.ref_ble = {ch: float(np.percentile([b.get(ch, 0) for b in self.ble], 90)) for ch in bp.BLE_ADV}
        self.ready = True

    @property
    def n(self):
        return len(self.mean)


def classify(band_key: str, bw: float, n_segments_in_band: int) -> str:
    if band_key == "ism24":
        if bw >= 12e6:
            return "Wi-Fi-like wideband (hotspot / 802.11)"
        if n_segments_in_band >= 3:
            return "Frequency-hopping narrowband (Bluetooth-like)"
        return "Narrowband 2.4 GHz (BLE / proprietary link)"
    if band_key == "ism433":
        return "433 MHz ISM transmitter"
    if band_key in ("gsm900ul",):
        return "Handset uplink (2G/4G 900)" if bw <= 6e6 else "Wideband uplink (4G 900)"
    if band_key == "lte1800ul":
        return "Handset uplink (4G B3)"
    if band_key == "lte2300":
        return "4G TDD B40 activity"
    if band_key == "nr3500":
        return "5G n78 activity"
    return "Unclassified emitter"


class Detector:
    def __init__(self, margin_db: float = 10.0, persist: int = 3, window: int = 4, min_bins: int = 1, k_sigma: float = 3.0):
        self.margin_db = margin_db
        self.persist = persist
        self.window = window
        self.min_bins = min_bins
        self.k_sigma = k_sigma
        self.baseline = Baseline()
        self.freqs = bp.bin_freqs()
        self.band_idx = bp.bin_band_index()
        self.emitters: dict[int, Emitter] = {}
        self._next = 1

    def reset(self):
        self.baseline = Baseline()
        self.emitters.clear()

    def threshold(self) -> np.ndarray:
        b = self.baseline
        return b.ref_max + np.maximum(self.margin_db, self.k_sigma * b.sigma)

    def hot_mask(self, s: Sweep) -> np.ndarray:
        b = self.baseline
        return (s.max_db > self.threshold()) | ((s.mean_db - b.ref_mean) > self.margin_db + self.k_sigma * b.sigma)

    def segments(self, s: Sweep) -> list[dict]:
        hot = self.hot_mask(s)
        delta = s.max_db - self.baseline.ref_max
        segs = []
        i, n = 0, len(hot)
        while i < n:
            if not hot[i]:
                i += 1
                continue
            j = i
            # merge across 1-bin gaps inside the same band (wideband signals with ripple)
            while j + 1 < n and self.band_idx[j + 1] == self.band_idx[i] and (hot[j + 1] or (j + 2 < n and hot[j + 2] and self.band_idx[j + 2] == self.band_idx[i])):
                j += 1
            if j - i + 1 >= self.min_bins:
                k = i + int(np.argmax(delta[i : j + 1]))
                segs.append({"lo": self.freqs[i] - bp.BIN_HZ / 2, "hi": self.freqs[j] + bp.BIN_HZ / 2, "band": bp.BANDS[self.band_idx[i]].key,
                             "delta": float(delta[k]), "peak": float(s.max_db[k]), "peak_f": float(self.freqs[k])})
            i = j + 1
        return segs

    def update(self, s: Sweep) -> tuple[list[Emitter], list[dict]]:
        """Returns (newly alerted emitters, current segments)."""
        if not self.baseline.ready:
            return [], []
        segs = self.segments(s)
        # several narrow 2.4 GHz segments in one sweep = one frequency-hopping device (Bluetooth)
        narrow24 = [g for g in segs if g["band"] == "ism24" and g["hi"] - g["lo"] < 4e6]
        if len(narrow24) >= 3:
            top = max(narrow24, key=lambda g: g["delta"])
            merged = {"lo": min(g["lo"] for g in narrow24), "hi": max(g["hi"] for g in narrow24), "band": "ism24", "delta": top["delta"],
                      "peak": top["peak"], "peak_f": top["peak_f"], "hopping": len(narrow24)}
            segs = [g for g in segs if g not in narrow24] + [merged]
        per_band = {}
        for g in segs:
            per_band[g["band"]] = per_band.get(g["band"], 0) + 1
        seen = set()
        for g in segs:
            match = None
            if g.get("hopping"):
                kind = "Frequency-hopping narrowband (Bluetooth-like)"
                match = next((e for e in self.emitters.values() if e.band == "ism24" and "hopping" in e.kind), None)
            else:
                kind = classify(g["band"], g["hi"] - g["lo"], per_band[g["band"]])
                for e in self.emitters.values():
                    if "hopping" in e.kind:
                        continue  # a hopper's span covers the whole band; never absorb fixed-channel signals into it
                    if e.band == g["band"] and not (g["hi"] < e.f_lo - 0.5e6 or g["lo"] > e.f_hi + 0.5e6):
                        match = e
                        break
                # an isolated narrow 2.4 GHz hit is most likely one hop of an already-tracked hopper
                if match is None and g["band"] == "ism24" and g["hi"] - g["lo"] < 4e6:
                    match = next((e for e in self.emitters.values() if e.band == "ism24" and "hopping" in e.kind), None)
            if match is None:
                match = Emitter(self._next, g["lo"], g["hi"], g["band"], kind, g["delta"], g["peak"], s.t, s.t, g["peak_f"])
                self.emitters[self._next] = match
                self._next += 1
            else:
                if "hopping" in kind or "Wi-Fi" in kind:
                    match.kind = kind
                if not ("hopping" in match.kind):
                    match.f_lo, match.f_hi = min(match.f_lo, g["lo"]), max(match.f_hi, g["hi"])
                if g["delta"] > match.peak_delta:
                    match.peak_f = g["peak_f"]
                match.peak_delta = max(match.peak_delta, g["delta"])
                match.peak_dbfs = max(match.peak_dbfs, g["peak"])
                match.last_seen = s.t
            if match.id not in seen:
                match.hits.append(1)
                seen.add(match.id)
        for e in self.emitters.values():
            if e.id not in seen:
                e.hits.append(0)
        new_alerts = []
        for e in self.emitters.values():
            recent = list(e.hits)[-self.window :]
            if not e.alerted and sum(recent) >= self.persist and self.band_alerting(e.band):
                e.alerted = True
                new_alerts.append(e)
        # forget emitters silent for 60 s that never alerted
        for k in [k for k, e in self.emitters.items() if not e.alerted and s.t - e.last_seen > 60]:
            del self.emitters[k]
        return new_alerts, segs

    @staticmethod
    def band_alerting(key: str) -> bool:
        return next(b.alerting for b in bp.BANDS if b.key == key)

    def ble_activity(self, s: Sweep) -> dict:
        if not self.baseline.ready:
            return {ch: {"duty": d, "elevated": False} for ch, d in s.ble_duty.items()}
        out = {}
        for ch, d in s.ble_duty.items():
            ref = self.baseline.ref_ble.get(ch, 0)
            out[ch] = {"duty": d, "baseline": ref, "elevated": d > max(0.05, ref * 2 + 0.03)}
        return out


# ------------------------------------------------------------------ spectral helpers
def psd_chunk(x: np.ndarray, nfft: int = 1280) -> tuple[np.ndarray, np.ndarray]:
    """Welch PSD (mean) and max-hold across frames, aggregated to 250 kHz bins
    over the usable +/-8 MHz. Returns dBFS-per-bin arrays of length BINS_PER_CHUNK."""
    frames = len(x) // nfft
    x = x[: frames * nfft].reshape(frames, nfft)
    win = np.hanning(nfft).astype(np.float32)
    X = np.fft.fftshift(np.fft.fft(x * win, axis=1), axes=1)
    P = (np.abs(X) ** 2) / (np.sum(win**2) * nfft)
    # suppress the LO / DC spike (centre 3 FFT bins)
    c = nfft // 2
    P[:, c - 1 : c + 2] = np.median(P[:, c - 8 : c + 8], axis=1, keepdims=True)
    hz_per = bp.FS / nfft  # 15.625 kHz at nfft=1280: exactly 16 FFT bins per 250 kHz coarse bin
    per = round(bp.BIN_HZ / hz_per)
    assert abs(per * hz_per - bp.BIN_HZ) < 1e-6, "nfft must make FFT bins divide the coarse bin exactly"
    lo = round((bp.FS / 2 - bp.USABLE / 2) / hz_per)
    usable = P[:, lo : lo + per * bp.BINS_PER_CHUNK]
    u = usable[:, : per * bp.BINS_PER_CHUNK].reshape(frames, bp.BINS_PER_CHUNK, per).sum(axis=2)
    mean = 10 * np.log10(u.mean(axis=0) + 1e-20)
    mx = 10 * np.log10(u.max(axis=0) + 1e-20)
    return mean, mx


def ble_duty(x: np.ndarray, centre: float, ch_freq: float, nfft: int = 64) -> float | None:
    """Fraction of 3.2 us frames with a burst within +/-1 MHz of a BLE advertising channel."""
    off = ch_freq - centre
    if abs(off) > bp.USABLE / 2 - 1e6:
        return None
    frames = len(x) // nfft
    X = np.fft.fftshift(np.fft.fft(x[: frames * nfft].reshape(frames, nfft), axis=1), axes=1)
    P = np.abs(X) ** 2
    hz_per = bp.FS / nfft
    k = int(round(off / hz_per)) + nfft // 2
    band = P[:, max(0, k - 3) : k + 4].sum(axis=1)
    noise = np.median(band) + 1e-20
    return float(np.mean(band > noise * 10))  # +10 dB over the median frame


def now() -> float:
    return time.time()
