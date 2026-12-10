"""SDR sweep sources.

RealSDR    - dspR-A100 (LMS7002M) via SoapySDR "lime" driver.
SimSDR     - synthetic noise floor + injectable emitters, for rehearsal or
             when the radio is unplugged. The UI always labels which is live.

Red-team test emitter: the SAME radio can transmit a low-power burst on its
TX port while the RX port sweeps (the LMS7002M has independent TX/RX
synthesisers). TX gain is capped so the coupled power at the RX port stays
far below the 0 dBm absolute maximum, and the frequency is restricted to the
433 MHz ISM band.
"""
from __future__ import annotations

import sys
import threading
import time

import numpy as np

from . import bandplan as bp
from .detect import Sweep, ble_duty, psd_chunk

if "/usr/lib/python3/dist-packages" not in sys.path:
    sys.path.append("/usr/lib/python3/dist-packages")  # system SoapySDR binding

TEST_TX_FREQ = 433.92e6
TEST_TX_MAX_GAIN = 20.0  # dB on the LMS7002M's [-12, 64] dB TX range: tens of dB below the +10 dBm maximum
GAIN_STEPS = [40, 34, 28, 22, 16, 10, 4]


class SourceError(Exception):
    pass


class RealSDR:
    kind = "SDR"

    def __init__(self, gain_db: float = 38.0, samples: int = 32768):
        try:
            import SoapySDR
            from SoapySDR import SOAPY_SDR_CF32, SOAPY_SDR_RX, SOAPY_SDR_TX
        except ImportError as e:
            raise SourceError("SoapySDR python binding not found") from e
        self.S, self.RX, self.TX, self.CF32 = SoapySDR, SOAPY_SDR_RX, SOAPY_SDR_TX, SOAPY_SDR_CF32
        found = SoapySDR.Device.enumerate({"driver": "lime"})
        if not found:
            raise SourceError("no dspR-A100 / LimeSDR found on USB")
        self.info = dict(found[0])
        self.dev = SoapySDR.Device({"driver": "lime"})
        d = self.dev
        d.setSampleRate(self.RX, 0, bp.FS)
        d.setBandwidth(self.RX, 0, bp.FS)
        try:
            d.setDCOffsetMode(self.RX, 0, True)
        except Exception:
            pass
        self.gain = gain_db
        d.setGain(self.RX, 0, gain_db)
        self.rx = d.setupStream(self.RX, self.CF32, [0])
        d.activateStream(self.rx)
        self.buf = np.zeros(samples, np.complex64)
        self._ant = None
        self._cur_gain = gain_db
        self.chunk_gain: dict[float, float] = {}
        self.tx_on = False
        self.tx_stream = None
        self.tx_gain = 10.0
        self._tx_thread = None
        self._tx_stop = threading.Event()

    def label(self) -> str:
        return f"{self.info.get('name', 'SDR')} · S/N {self.info.get('serial', '?')}"

    def temperature(self) -> float | None:
        try:
            return float(self.dev.readSensor("lms7_temp"))
        except Exception:
            return None

    def set_gain(self, g: float):
        """Manual override: fixed gain for every chunk (disables auto-gain)."""
        self.gain = g
        self.chunk_gain = {k: g for k in self.chunk_gain}

    def autogain(self, plan):
        """Pick, per chunk, the highest gain that keeps the ADC well below full scale."""
        for band, centre in plan:
            chosen = GAIN_STEPS[-1]
            for g in GAIN_STEPS:
                self.chunk_gain[centre] = g
                peak = max(float(np.max(np.abs(self.capture(centre, band.antenna)[0]))) for _ in range(3))
                if peak < 0.3:
                    chosen = g
                    break
            self.chunk_gain[centre] = chosen
        return dict(self.chunk_gain)

    # ---------------------------------------------------------- red-team TX
    def set_test_tx(self, on: bool, gain: float = 10.0):
        """Continuous OOK test signal. Must run at the RX sample rate: the
        LMS7002M shares one sample clock, so a different TX rate would silently
        change the RX rate. BAND2 is the low-band TX path (< 2 GHz)."""
        gain = float(min(max(gain, -12.0), TEST_TX_MAX_GAIN))
        d = self.dev
        if on and self.tx_stream is None:
            d.setAntenna(self.TX, 0, "BAND2")
            d.setFrequency(self.TX, 0, TEST_TX_FREQ)
            d.setGain(self.TX, 0, gain)
            self.tx_stream = d.setupStream(self.TX, self.S.SOAPY_SDR_CS16, [0], {"skipCal": "true"})
            d.activateStream(self.tx_stream)
            n = 65536
            ph = np.exp(2j * np.pi * 50e3 * np.arange(n) / bp.FS) * 8000 * ((np.arange(n) // 16384) % 2)  # on-off keyed
            tone = np.empty(2 * n, np.int16)
            tone[0::2], tone[1::2] = ph.real, ph.imag
            self._tx_stop.clear()

            def pump(stream=self.tx_stream):
                while not self._tx_stop.is_set():
                    d.writeStream(stream, [tone], n, timeoutUs=200000)

            self._tx_thread = threading.Thread(target=pump, daemon=True)
            self._tx_thread.start()
        elif on:
            d.setGain(self.TX, 0, gain)
        elif not on and self.tx_stream is not None:
            self._tx_stop.set()
            self._tx_thread.join(2)
            d.deactivateStream(self.tx_stream)
            d.closeStream(self.tx_stream)
            self.tx_stream = None
        self.tx_on = on
        self.tx_gain = gain

    # ---------------------------------------------------------- RX
    def capture(self, freq: float, antenna: str) -> tuple[np.ndarray, bool]:
        d = self.dev
        if antenna != self._ant:
            d.setAntenna(self.RX, 0, antenna)
            self._ant = antenna
        g = self.chunk_gain.get(freq, self.gain)
        if g != self._cur_gain:
            d.setGain(self.RX, 0, g)
            self._cur_gain = g
        d.setFrequency(self.RX, 0, freq)
        # The USB FIFO holds ~20 ms of samples captured BEFORE the retune. Discard by
        # hardware timestamp (not by a fixed count) so every capture is truly at `freq`.
        settle = d.getHardwareTime() + 2_000_000  # +2 ms for PLL/gain settling
        r = None
        for i in range(40):
            r = d.readStream(self.rx, [self.buf], len(self.buf), timeoutUs=300000)
            if r.ret > 0 and r.timeNs >= settle:
                break
            # timestamps can jump when the TX stream starts/stops; fall back to a
            # count-based flush that comfortably exceeds the measured FIFO depth (~13 buffers)
            if i >= 20 and r.ret > 0:
                break
        if r.ret <= 0:
            raise SourceError(f"readStream error {r.ret}")
        x = self.buf[: r.ret].copy()
        clipped = bool(np.max(np.abs(x)) > 0.98)
        return x, clipped

    def gain_at(self, freq: float) -> float:
        return self.chunk_gain.get(freq, self.gain)

    def close(self):
        try:
            self.set_test_tx(False)
            self.dev.deactivateStream(self.rx)
            self.dev.closeStream(self.rx)
        except Exception:
            pass


class SimSDR:
    """Synthetic radio environment for rehearsal / no hardware."""

    kind = "SIM"

    def __init__(self, samples: int = 32768):
        self.n = samples
        self.rng = np.random.default_rng(7)
        self.injected: dict[str, bool] = {"bluetooth": False, "hotspot": False, "uplink": False, "ism433": False}
        self.tx_on = False
        self.tx_gain = 10.0
        self.gain = 38.0
        self.t0 = time.time()

    def label(self):
        return "Simulated radio (no hardware)"

    def temperature(self):
        return None

    def set_gain(self, g):
        self.gain = g

    def set_test_tx(self, on: bool, gain: float = 10.0):
        self.tx_on = on
        self.tx_gain = gain
        self.injected["ism433"] = on

    def gain_at(self, freq):
        return 0.0

    def autogain(self, plan):
        return {}

    def capture(self, freq: float, antenna: str):
        n = self.n
        x = (self.rng.standard_normal(n) + 1j * self.rng.standard_normal(n)).astype(np.complex64) * 0.003
        t = np.arange(n) / bp.FS
        # a constant venue Wi-Fi AP on channel 6 (part of the baseline)
        if abs(freq - 2437e6) < 10e6:
            x += self._wifi(n, 2437e6 - freq, 0.03, duty=0.5)
        if abs(freq - 2357e6) < 10e6:  # nearby B40 cell (baseline)
            x += self._wifi(n, 2350e6 - freq, 0.01, duty=1.0)
        inj = self.injected
        if inj["bluetooth"] and 2400e6 <= freq <= 2484e6:
            for _ in range(6):  # hopping 1 MHz bursts
                hop = 2402e6 + self.rng.integers(0, 79) * 1e6
                off = hop - freq
                if abs(off) < 9e6:
                    s = self.rng.integers(0, n - 2000)
                    x[s : s + 1500] += 0.08 * np.exp(2j * np.pi * off * t[s : s + 1500])
            for ch in (2402e6, 2426e6, 2480e6):  # BLE adverts
                off = ch - freq
                if abs(off) < 9e6:
                    for _ in range(4):
                        s = self.rng.integers(0, n - 800)
                        x[s : s + 700] += 0.06 * np.exp(2j * np.pi * off * t[s : s + 700])
        if inj["hotspot"]:
            x += self._wifi(n, 2462e6 - freq, 0.06, duty=0.4) if abs(freq - 2462e6) < 12e6 else 0
        if inj["uplink"] and 1710e6 <= freq <= 1790e6:
            off = 1747.5e6 - freq
            if abs(off) < 9e6:
                x += self._wifi(n, off, 0.05, duty=0.6, bw=5e6)
        if inj["ism433"] and abs(freq - 433.92e6) < 9e6:
            off = 433.92e6 + 50e3 - freq
            gate = ((np.arange(n) // 2000) % 2).astype(np.float32)
            x += (0.002 * 10 ** (self.tx_gain / 20)) * np.exp(2j * np.pi * off * t) * gate
        time.sleep(0.012)  # realistic retune + transfer time
        return x.astype(np.complex64), False

    def _wifi(self, n, off, amp, duty=0.5, bw=16e6):
        if abs(off) > 12e6:
            return np.zeros(n, np.complex64)
        noise = (self.rng.standard_normal(n) + 1j * self.rng.standard_normal(n)).astype(np.complex64)
        k = int(bw / bp.FS * n)
        F = np.fft.fft(noise)
        mask = np.zeros(n)
        mask[:k // 2] = 1
        mask[-k // 2:] = 1
        sig = np.fft.ifft(F * mask).astype(np.complex64)
        sig *= np.exp(2j * np.pi * off * np.arange(n) / bp.FS).astype(np.complex64)
        gate = (self.rng.random(n // 1024 + 1) < duty).repeat(1024)[:n]
        return (amp * sig / (np.std(sig) + 1e-9) * gate).astype(np.complex64)

    def close(self):
        pass


class Sweeper(threading.Thread):
    """Runs full band-plan sweeps continuously; calls on_sweep(Sweep)."""

    def __init__(self, source, on_sweep, on_error):
        super().__init__(daemon=True)
        self.src = source
        self.on_sweep = on_sweep
        self.on_error = on_error
        self.stop_evt = threading.Event()
        self.cmd_lock = threading.Lock()
        self.pending: list = []

    def command(self, fn):
        """Queue a radio command to run on the sweeper thread (Soapy is not thread-safe)."""
        with self.cmd_lock:
            self.pending.append(fn)

    def run(self):
        plan = bp.plan()
        while not self.stop_evt.is_set():
            with self.cmd_lock:
                cmds, self.pending = self.pending, []
            for c in cmds:
                try:
                    c(self.src)
                except Exception as e:
                    self.on_error(f"radio command failed: {e}")
            t0 = time.time()
            means, maxs, ble, clipped = [], [], {}, 0
            try:
                for band, centre in plan:
                    x, clip = self.src.capture(centre, band.antenna)
                    clipped += int(clip)
                    m, mx = psd_chunk(x)
                    g = self.src.gain_at(centre)  # input-referred: comparable across chunks with different gains
                    means.append(m - g)
                    maxs.append(mx - g)
                    if band.key == "ism24":
                        for ch, f in bp.BLE_ADV.items():
                            d = ble_duty(x, centre, f)
                            if d is not None:
                                ble[ch] = max(ble.get(ch, 0.0), d)
                    if self.stop_evt.is_set():
                        return
            except Exception as e:
                self.on_error(str(e))
                time.sleep(1.0)
                continue
            self.on_sweep(Sweep(time.time(), np.concatenate(means), np.concatenate(maxs), ble, time.time() - t0, self.src.kind, clipped))

    def stop(self):
        self.stop_evt.set()
