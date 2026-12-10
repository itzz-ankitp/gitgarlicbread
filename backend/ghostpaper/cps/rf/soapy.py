"""Physical dspR-A100 adapter via SoapySDR ('lime' driver). PASSIVE RX ONLY.

The adapter never opens a TX stream. Laboratory TX self-tests are a separate, manual,
conducted procedure (see docs/HIL_INTEGRATION.md and specs.validate_tx).
"""
from __future__ import annotations

import sys
import time

import numpy as np

from ..adapters import AdapterError, DeviceDisconnected, SDRAdapter
from . import specs

if "/usr/lib/python3/dist-packages" not in sys.path:
    sys.path.append("/usr/lib/python3/dist-packages")  # distro SoapySDR binding


def discover(timeout_s: float = 5.0) -> list[dict]:
    try:
        import SoapySDR
    except ImportError as e:
        raise AdapterError("SoapySDR python binding not installed") from e
    return [dict(d) for d in SoapySDR.Device.enumerate({"driver": "lime"})]


class PhysicalSDR(SDRAdapter):
    source_mode = "PHYSICAL"  # set to HARDWARE_IN_LOOP when observing a laboratory stimulus

    def __init__(self, args: dict | None = None, hardware_in_loop: bool = False, auto_antenna: bool = True):
        self.args = args or {"driver": "lime"}
        self.auto_antenna = auto_antenna
        if hardware_in_loop:
            self.source_mode = "HARDWARE_IN_LOOP"
        self.dev = None
        self.rx = None
        self.cfg = specs.SDRConfig()
        self.info: dict = {}
        self.device_label = "dspR-A100"
        self.counters = {"reads": 0, "overflows": 0, "timeouts": 0, "dropped_samples": 0, "retunes": 0, "recoveries": 0}
        self.calibration: list[specs.CalibrationRecord] = []

    def open(self) -> dict:
        try:
            import SoapySDR
            from SoapySDR import SOAPY_SDR_CF32, SOAPY_SDR_RX
        except ImportError as e:
            raise AdapterError("SoapySDR python binding not installed") from e
        self.S, self.RX, self.CF32 = SoapySDR, SOAPY_SDR_RX, SOAPY_SDR_CF32
        found = SoapySDR.Device.enumerate(self.args)
        if not found:
            raise DeviceDisconnected("no dspR-A100 / LimeSDR-Mini found (check USB 3 cable and udev rules)")
        self.info = dict(found[0])
        try:
            self.dev = SoapySDR.Device(self.args)
        except RuntimeError as e:  # libusb EBUSY when another process (e.g. the API's sentinel) holds the radio
            raise AdapterError(f"A100 found but could not be opened - it is probably in use by another process (only one may own the stream): {e}") from e
        self.device_label = f"{self.info.get('name', 'dspR-A100')} S/N {self.info.get('serial', '?')}"
        g = self.dev.getGainRange(self.RX, 0)
        self.info["rx_gain_range"] = (g.minimum(), g.maximum())
        self.info["rx_antennas"] = list(self.dev.listAntennas(self.RX, 0))
        return {"driver": "lime", "label": self.device_label, "serial": self.info.get("serial"), "source_mode": self.source_mode, **self.info}

    def configure(self, cfg: specs.SDRConfig) -> list[str]:
        w = specs.validate(cfg)
        if self.dev is None:
            raise DeviceDisconnected("device not open")
        d = self.dev
        self._stop_stream()
        d.setAntenna(self.RX, 0, cfg.antenna)
        d.setSampleRate(self.RX, 0, cfg.sample_rate)
        d.setBandwidth(self.RX, 0, cfg.bandwidth_hz)
        d.setGain(self.RX, 0, cfg.gain_db)
        d.setFrequency(self.RX, 0, cfg.centre_hz)
        try:
            d.setDCOffsetMode(self.RX, 0, True)
        except Exception:
            w.append("automatic DC-offset correction unavailable")
        actual = d.getSampleRate(self.RX, 0)
        if abs(actual - cfg.sample_rate) > 1:
            w.append(f"device chose {actual/1e6:.4f} MS/s")
        self.cfg = cfg
        self.rx = d.setupStream(self.RX, self.CF32, [0])
        d.activateStream(self.rx)
        return w

    def antenna_for(self, centre_hz: float) -> str:
        """Measured on the A100: LNAW below 1.5 GHz, LNAH above (cfg.antenna is used when auto_antenna is off)."""
        return "LNAW" if centre_hz < 1.5e9 else "LNAH"

    def tune(self, centre_hz: float) -> float:
        """Retune with a FIFO flush. Measured on the A100 (S/N A110261A013): LimeSuite's stream FIFO holds
        ~100 ms of samples, so without stopping the stream the first ~100 ms after setFrequency still
        belong to the PREVIOUS frequency and detections would be attributed to the wrong tile."""
        if self.dev is None or self.rx is None:
            raise DeviceDisconnected("device not open")
        specs.validate(specs.SDRConfig(**{**self.cfg.as_dict(), "centre_hz": centre_hz}))
        t0 = time.perf_counter()
        try:
            self.dev.deactivateStream(self.rx)
            if self.auto_antenna:
                ant = self.antenna_for(centre_hz)
                if ant != self.cfg.antenna:
                    self.dev.setAntenna(self.RX, 0, ant)
                    self.cfg.antenna = ant
            self.dev.setFrequency(self.RX, 0, centre_hz)
            self.dev.activateStream(self.rx)
        except Exception as e:  # USB gone mid-retune
            raise DeviceDisconnected(f"retune failed: {e}") from e
        self.cfg.centre_hz = centre_hz
        self.read(int(self.cfg.sample_rate * 0.001), _count=False)  # 1 ms settle after restart
        self.counters["retunes"] += 1
        return time.perf_counter() - t0

    def read(self, n: int, _count: bool = True) -> tuple[np.ndarray, dict]:
        if self.dev is None or self.rx is None:
            raise DeviceDisconnected("stream not active")
        buf = np.zeros(n, np.complex64)
        got, over, t_start = 0, 0, time.time()
        deadline = time.monotonic() + max(1.0, 4 * n / self.cfg.sample_rate)
        while got < n:
            if time.monotonic() > deadline:
                raise DeviceDisconnected("read deadline exceeded (device stalled or unplugged)")
            sr = self.dev.readStream(self.rx, [buf[got:]], n - got, timeoutUs=int(1e6))
            if sr.ret > 0:
                got += sr.ret
            elif sr.ret == -4:  # SOAPY_SDR_OVERFLOW: host did not keep up, samples were lost
                over += 1
            elif sr.ret == -1:  # SOAPY_SDR_TIMEOUT
                self.counters["timeouts"] += 1
            else:
                raise DeviceDisconnected(f"readStream error {sr.ret}")
        if _count:
            self.counters["reads"] += 1
            self.counters["overflows"] += over
        return buf, {"t_start": t_start, "overflows": over, "dropped": 0 if not over else -1}  # -1: lost count unknown

    def temperature(self) -> float | None:
        try:
            return float(self.dev.readSensor("lms7_temp"))
        except Exception:
            return None

    def status(self) -> dict:
        return {"connected": self.dev is not None, "source_mode": self.source_mode, "label": self.device_label, "config": self.cfg.as_dict(),
                "counters": dict(self.counters), "temperature_c": self.temperature() if self.dev else None,
                "tx": "DISABLED (passive monitoring)"}

    def _stop_stream(self):
        if self.dev is not None and self.rx is not None:
            try:
                self.dev.deactivateStream(self.rx)
                self.dev.closeStream(self.rx)
            except Exception:
                pass
            self.rx = None

    def close(self) -> None:
        self._stop_stream()
        self.dev = None

    def recover(self) -> dict:
        """Controlled recovery after a disconnect: close, re-enumerate, re-apply config."""
        self.close()
        info = self.open()
        self.configure(self.cfg)
        self.counters["recoveries"] += 1
        return info
