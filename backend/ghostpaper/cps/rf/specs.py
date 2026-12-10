"""dspR-A100 specifications and configuration validation.

Values are the manufacturer's datasheet figures; they are limits, not calibrated
measurements. Power reported by the pipeline is dBFS (relative to ADC full scale)
unless a CalibrationRecord for the exact frequency / gain / antenna exists, in which
case an *estimated* dBm is derived and labelled with the calibration's provenance.
"""
from __future__ import annotations

from dataclasses import asdict, dataclass, field

A100 = {
    "model": "dspR-A100",
    "compatible": "LimeSDR-Mini (SoapySDR 'lime' driver)",
    "rf_transceiver": "LMS7002M",
    "fpga": "Lattice LFE5U-45F",
    "usb": "FT601 (USB 3.0)",
    "reference": "40 MHz tunable VCTCXO",
    "freq_min_hz": 100e6,
    "freq_max_hz": 3.8e9,
    "channels": "SISO (1 TX, 1 RX), full duplex",
    "max_bandwidth_hz": 30.72e6,
    "max_sample_rate": 30.72e6,
    "min_sample_rate": 0.1e6,
    "adc_bits": 12,
    "noise_figure_db_max": 2.0,  # datasheet "below 2 dB"; real value depends on frequency and conditions
    "tx_power_dbm": {"433 MHz": 10.0, "866 MHz": 10.0, "2.4 GHz": 5.0},
    "rx_antennas": ["LNAH", "LNAW"],
    "tx_paths": ["BAND1", "BAND2"],
    "rx_gain_db": (-12.0, 61.0),  # as reported by the LimeSuite driver on the A100 (S/N A110261A013)
    "rx_abs_max_input_dbm": 0.0,  # never exceed: keep TX off RX, use attenuators in conducted tests
    "connectors": "SMA (RX, TX)",
    "software": ["SoapySDR", "GNU Radio"],
}

LAB = {
    "sample_rate": 20e6,
    "usable_bandwidth_hz": 16e6,  # anti-alias filter roll-off: outer 2 MHz each side discarded
    "rx_antenna": "LNAW",
    "self_test_hz": 433.875e6,
}


class ConfigInvalid(ValueError):
    def __init__(self, problems: list[str]):
        super().__init__("; ".join(problems))
        self.problems = problems


@dataclass
class SDRConfig:
    centre_hz: float = 433.92e6
    sample_rate: float = LAB["sample_rate"]
    bandwidth_hz: float = LAB["sample_rate"]
    usable_bandwidth_hz: float = LAB["usable_bandwidth_hz"]
    gain_db: float = 40.0
    antenna: str = "LNAW"

    def as_dict(self) -> dict:
        return asdict(self)


def validate(cfg: SDRConfig) -> list[str]:
    """Returns warnings; raises ConfigInvalid for anything the hardware cannot do."""
    p, w = [], []
    if not (A100["min_sample_rate"] <= cfg.sample_rate <= A100["max_sample_rate"]):
        p.append(f"sample rate {cfg.sample_rate/1e6:.3f} MS/s outside {A100['min_sample_rate']/1e6}-{A100['max_sample_rate']/1e6} MS/s")
    if cfg.bandwidth_hz > A100["max_bandwidth_hz"]:
        p.append(f"bandwidth {cfg.bandwidth_hz/1e6:.2f} MHz exceeds {A100['max_bandwidth_hz']/1e6} MHz")
    if cfg.usable_bandwidth_hz > cfg.sample_rate:
        p.append("usable bandwidth cannot exceed the sample rate")
    if cfg.usable_bandwidth_hz <= 0:
        p.append("usable bandwidth must be positive")
    lo, hi = cfg.centre_hz - cfg.usable_bandwidth_hz / 2, cfg.centre_hz + cfg.usable_bandwidth_hz / 2
    if lo < A100["freq_min_hz"] or hi > A100["freq_max_hz"]:
        p.append(f"observation {lo/1e6:.2f}-{hi/1e6:.2f} MHz outside the {A100['freq_min_hz']/1e6:.0f}-{A100['freq_max_hz']/1e6:.0f} MHz tuning range")
    g0, g1 = A100["rx_gain_db"]
    if not (g0 <= cfg.gain_db <= g1):
        p.append(f"RX gain {cfg.gain_db} dB outside {g0}-{g1} dB")
    if cfg.antenna not in A100["rx_antennas"]:
        p.append(f"RX antenna path must be one of {A100['rx_antennas']}")
    if p:
        raise ConfigInvalid(p)
    if cfg.antenna == "LNAH" and cfg.centre_hz < 1.5e9:
        w.append("LNAH is the high-band path; LNAW is usually better below ~1.5 GHz")
    if cfg.antenna == "LNAW" and cfg.centre_hz > 2.5e9:
        w.append("LNAW sensitivity drops at high frequency; consider LNAH")
    if cfg.sample_rate != LAB["sample_rate"]:
        w.append("sample rate differs from the validated laboratory configuration (20 MS/s)")
    return w


@dataclass
class CalibrationRecord:
    """Maps dBFS to an estimated dBm at the antenna port for ONE frequency/gain/antenna.
    Obtained with a calibrated signal generator in a conducted setup. Without a record the
    pipeline reports dBFS only."""
    centre_hz: float
    gain_db: float
    antenna: str
    offset_db: float  # dBm = dBFS + offset_db
    method: str
    measured_at: str
    valid_span_hz: float = 2e6
    uncertainty_db: float = 1.5

    def applies(self, centre_hz: float, gain_db: float, antenna: str) -> bool:
        return abs(centre_hz - self.centre_hz) <= self.valid_span_hz and abs(gain_db - self.gain_db) < 0.5 and antenna == self.antenna


@dataclass
class TxAuthorization:
    """TX is a conducted, shielded, attenuated laboratory self-test only. Never automated."""
    authorized_by: str = ""
    shielded_enclosure: bool = False
    conducted_path: bool = False  # TX -> attenuator -> RX via cable, never over the air
    attenuation_db: float = 0.0
    frequency_hz: float = 0.0
    notes: list[str] = field(default_factory=list)


def validate_tx(auth: TxAuthorization) -> None:
    p = []
    if not auth.authorized_by:
        p.append("TX requires a named authorizing person")
    if not auth.shielded_enclosure:
        p.append("TX requires a shielded enclosure")
    if not auth.conducted_path:
        p.append("TX is permitted only over a conducted (cabled) path")
    if auth.attenuation_db < 40:
        # +10 dBm max TX - 40 dB = -30 dBm at RX: far below the 0 dBm absolute maximum input.
        p.append("at least 40 dB of inline attenuation is required between TX and RX")
    if not any(abs(auth.frequency_hz - f) <= 1e6 for f in (433.92e6, 866.0e6)):
        p.append("self-test frequency must be within the 433.92 MHz or 866 MHz ISM test points")
    if p:
        raise ConfigInvalid(p)
