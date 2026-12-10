"""dspR-A100 digital twin: reproducible IQ with the hardware's relevant limits.

Models: tunable centre frequency, sample rate / instantaneous bandwidth, retune gaps,
receiver gain and ADC full-scale, 12-bit quantisation and clipping, thermal noise with
noise figure, slow noise-floor variation, emitters (tone, FSK, OOK, FM, OFDM-like
wideband, chirp) with drift, duty cycle and SNR, capture loss (overflow) and device
disconnection. Everything is SIMULATED and labelled as such.
"""
from __future__ import annotations

import zlib
from dataclasses import dataclass, field

import numpy as np

from ..adapters import AdapterError, DeviceDisconnected, SDRAdapter
from . import specs

KTB_DBM_HZ = -174.0


@dataclass
class Emitter:
    kind: str  # tone | fsk | ook | fm | ofdm | chirp
    freq_hz: float
    power_dbm: float  # simulated power at the antenna port
    bw_hz: float = 25e3
    duty: float = 1.0  # fraction of each period the emitter is on
    period_s: float = 1.0
    start_s: float = 0.0
    stop_s: float = float("inf")
    drift_hz_per_s: float = 0.0
    label: str = ""
    truth_class: str = ""  # ground truth for evaluation (simulation only)
    benign: bool = True

    def active_mask(self, t: np.ndarray) -> np.ndarray:
        on = (t >= self.start_s) & (t < self.stop_s)
        if self.duty < 1.0:
            on &= ((t - self.start_s) % self.period_s) < self.duty * self.period_s
        return on

    def active_intervals(self, t0: float, t1: float) -> list[tuple[float, float]]:
        lo, hi = max(t0, self.start_s), min(t1, self.stop_s)
        if lo >= hi:
            return []
        if self.duty >= 1.0:
            return [(lo, hi)]
        out, k = [], np.floor((lo - self.start_s) / self.period_s)
        while True:
            a = self.start_s + k * self.period_s
            b = a + self.duty * self.period_s
            if a >= hi:
                break
            if b > lo:
                out.append((max(a, lo), min(b, hi)))
            k += 1
        return out


@dataclass
class Faults:
    overflow_prob: float = 0.0  # per read
    overflow_fraction: float = 0.05  # fraction of the read lost when it happens
    disconnect_at_s: float | None = None
    reconnect_after_s: float | None = None
    noise_walk_db: float = 0.5  # std of slow noise-floor random walk per second


@dataclass
class TwinProfile:
    """Per-'device' imperfections so models can be tested on unseen devices."""
    noise_figure_db: float = 1.8
    dc_offset: complex = 0.002 + 0.001j
    iq_gain_imbalance_db: float = 0.1
    lo_ppm: float = 0.5  # VCTCXO frequency error
    environment_noise_db: float = 0.0  # extra in-band noise from the location (man-made noise)


class SimulatedSDR(SDRAdapter):
    source_mode = "SIMULATED"

    def __init__(self, seed: int = 1, emitters: list[Emitter] | None = None, faults: Faults | None = None,
                 profile: TwinProfile | None = None, retune_s: float = 0.02, device_label: str = "dspR-A100 digital twin"):
        self.rng = np.random.default_rng(seed)
        self.seed = seed
        self.emitters = list(emitters or [])
        self.faults = faults or Faults()
        self.profile = profile or TwinProfile()
        self.retune_s = retune_s
        self.device_label = device_label
        self.cfg = specs.SDRConfig()
        self.t = 0.0  # simulated seconds since open
        self.is_open = False
        self.noise_walk = 0.0
        self.counters = {"reads": 0, "overflows": 0, "dropped_samples": 0, "retunes": 0, "disconnects": 0}

    # -- lifecycle
    def open(self) -> dict:
        self.is_open = True
        return {"driver": "simulated", "label": self.device_label, "serial": f"SIM-{self.seed:04d}", "source_mode": self.source_mode,
                "spec": "dspR-A100 / LimeSDR-Mini compatible (twin)"}

    def close(self) -> None:
        self.is_open = False

    def _check_connected(self):
        f = self.faults
        if f.disconnect_at_s is not None and self.t >= f.disconnect_at_s:
            if f.reconnect_after_s is None or self.t < f.disconnect_at_s + f.reconnect_after_s:
                self.counters["disconnects"] += 1 if self.is_open else 0
                self.is_open = False
                raise DeviceDisconnected("USB device disappeared (simulated)")
        if not self.is_open:
            raise DeviceDisconnected("device not open")

    def advance(self, dt: float):
        self.t += dt
        if self.faults.reconnect_after_s is not None and self.faults.disconnect_at_s is not None and \
                self.t >= self.faults.disconnect_at_s + self.faults.reconnect_after_s:
            self.is_open = True

    # -- configuration
    def configure(self, cfg: specs.SDRConfig) -> list[str]:
        w = specs.validate(cfg)
        self.cfg = cfg
        return w

    def tune(self, centre_hz: float) -> float:
        self._check_connected()
        c = specs.SDRConfig(**{**self.cfg.as_dict(), "centre_hz": centre_hz})
        specs.validate(c)
        self.cfg = c
        self.t += self.retune_s
        self.counters["retunes"] += 1
        return self.retune_s

    # -- acquisition
    def read(self, n: int) -> tuple[np.ndarray, dict]:
        self._check_connected()
        fs, fc, g = self.cfg.sample_rate, self.cfg.centre_hz, self.cfg.gain_db
        t0 = self.t
        t = t0 + np.arange(n) / fs
        # Noise: kTB + NF over the full sample bandwidth, referred to dBFS (0 dBFS <=> -gain dBm at input).
        self.noise_walk += self.rng.normal(0, self.faults.noise_walk_db * np.sqrt(n / fs))
        self.noise_walk = float(np.clip(self.noise_walk, -3, 6))
        noise_dbm = KTB_DBM_HZ + self.profile.noise_figure_db + 10 * np.log10(fs) + self.profile.environment_noise_db + self.noise_walk
        sigma = 10 ** ((noise_dbm + g) / 20) / np.sqrt(2)
        x = (self.rng.normal(0, sigma, n) + 1j * self.rng.normal(0, sigma, n)).astype(np.complex128)
        lo_err = fc * self.profile.lo_ppm * 1e-6
        for e in self.emitters:
            off = e.freq_hz + e.drift_hz_per_s * t0 - fc - lo_err
            if e.kind == "ofdm":
                if abs(off) - e.bw_hz / 2 >= fs / 2:
                    continue  # entirely outside the anti-alias filter
            elif abs(off) > fs / 2 - e.bw_hz / 2:
                continue  # outside the anti-alias filter: not observed
            on = e.active_mask(t)
            if not on.any():
                continue
            a = 10 ** ((e.power_dbm + g) / 20)
            x += a * on * self._waveform(e, off, t, n, fs)
        x += self.profile.dc_offset
        x = x.real * 10 ** (self.profile.iq_gain_imbalance_db / 20) + 1j * x.imag
        # 12-bit ADC: +-2047 codes, clipping at full scale.
        q = 2 ** (specs.A100["adc_bits"] - 1) - 1
        xi = np.clip(np.round(x.real * q), -q, q)
        xq = np.clip(np.round(x.imag * q), -q, q)
        iq = ((xi + 1j * xq) / q).astype(np.complex64)
        meta = {"t_start": t0, "overflows": 0, "dropped": 0}
        if self.faults.overflow_prob and self.rng.random() < self.faults.overflow_prob:
            k = int(n * self.faults.overflow_fraction)
            iq = iq[:-k] if k else iq
            meta.update(overflows=1, dropped=k)
            self.counters["overflows"] += 1
            self.counters["dropped_samples"] += k
        self.t = t0 + n / fs
        self.counters["reads"] += 1
        return iq, meta

    def _waveform(self, e: Emitter, off: float, t: np.ndarray, n: int, fs: float) -> np.ndarray:
        ph = 2 * np.pi * off * t
        r = np.random.default_rng(zlib.crc32(f"{self.seed}|{e.label}|{e.freq_hz}".encode()))
        if e.kind == "tone":
            return np.exp(1j * ph)
        if e.kind in ("fsk", "ook"):
            sym_rate = max(e.bw_hz / 4, 1e3)
            bits = r.integers(0, 2, int(np.ceil((t[-1] - t[0]) * sym_rate)) + 2)
            b = bits[((t - t[0]) * sym_rate).astype(int)]
            if e.kind == "ook":
                return b * np.exp(1j * ph) * np.sqrt(2)
            dev = e.bw_hz / 4
            return np.exp(1j * (ph + 2 * np.pi * np.cumsum(np.where(b, dev, -dev)) / fs))
        if e.kind == "fm":
            dev = e.bw_hz / 2
            return np.exp(1j * (ph + dev / 1e3 * np.sin(2 * np.pi * 1e3 * t)))
        if e.kind == "chirp":
            k = e.bw_hz / 1e-3  # 1 ms up-chirp
            tt = (t - t[0]) % 1e-3
            return np.exp(1j * (ph + np.pi * k * tt**2 - np.pi * e.bw_hz * tt))
        if e.kind == "ofdm":
            # Shape noise directly at the offset; only the part inside the passband exists, and the
            # power scales with the fraction of the channel that falls inside it.
            spec = np.zeros(n, complex)
            fb = np.fft.fftfreq(n, 1 / fs)
            band = np.abs(fb - off) <= e.bw_hz / 2
            k = int(band.sum())
            if k == 0:
                return np.zeros(n, complex)
            spec[band] = r.normal(size=k) + 1j * r.normal(size=k)
            y = np.fft.ifft(spec)
            y /= np.sqrt(np.mean(np.abs(y) ** 2)) + 1e-12
            frac = min(1.0, k * fs / n / e.bw_hz)
            return y * np.sqrt(frac)
        raise AdapterError(f"unknown emitter kind {e.kind}")

    def status(self) -> dict:
        return {"connected": self.is_open, "source_mode": self.source_mode, "label": self.device_label, "config": self.cfg.as_dict(),
                "sim_time_s": round(self.t, 4), "counters": dict(self.counters), "temperature_c": None,
                "emitters": [{"label": e.label, "kind": e.kind, "freq_hz": e.freq_hz, "power_dbm_sim": e.power_dbm, "start_s": round(e.start_s, 4),
                              "duty": e.duty} for e in self.emitters],
                "temperature_note": "not modelled by the twin"}
