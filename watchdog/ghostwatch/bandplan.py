"""Bands swept by the hall watchdog (Indian allocations).

Only bands where an exam-hall cheating device would *transmit* are swept:
handset uplinks, ISM bands used by Bluetooth earpieces / hotspots / cheap
radio links. Downlinks (base stations) are deliberately excluded - they are
always present and say nothing about devices inside the hall.
"""
from __future__ import annotations

from dataclasses import dataclass

FS = 20e6  # complex sample rate per capture
USABLE = 16e6  # keep the flat middle of the analog filter
BIN_HZ = 250e3  # coarse detection/display bin
BINS_PER_CHUNK = int(USABLE / BIN_HZ)  # 64


@dataclass(frozen=True)
class Band:
    key: str
    name: str
    short: str
    lo: float  # Hz
    hi: float
    antenna: str
    hint: str
    alerting: bool = True  # TDD bands carry base-station downlink too: observe only

    def chunk_centres(self) -> list[float]:
        n = max(1, int(-(-(self.hi - self.lo) // USABLE)))
        first = self.lo + USABLE / 2
        return [first + i * USABLE for i in range(n)]


BANDS: list[Band] = [
    # chunk grids are offset so 433.92 MHz and the BLE advertising channels never sit on a chunk edge or the LO/DC notch
    Band("ism433", "433 MHz ISM", "433", 424e6, 440e6, "LNAW", "low-power radio links, spy earpiece transmitters, remotes"),
    Band("gsm900ul", "GSM/LTE 900 uplink", "900 UL", 880e6, 912e6, "LNAW", "handset transmitting on 2G/4G B8"),
    Band("lte1800ul", "LTE 1800 uplink (B3)", "1800 UL", 1710e6, 1790e6, "LNAH", "handset transmitting on 4G B3"),
    Band("lte2300", "LTE 2300 TDD (B40)", "B40 TDD", 2300e6, 2396e6, "LNAH", "TDD: shared with tower downlink - observe only", alerting=False),
    Band("ism24", "2.4 GHz ISM", "2.4 GHz ISM", 2396e6, 2492e6, "LNAH", "Bluetooth / BLE earpieces, Wi-Fi hotspots"),
    Band("nr3500", "5G n78 (3.3-3.6 GHz)", "5G n78", 3300e6, 3604e6, "LNAH", "TDD: shared with gNodeB downlink - observe only", alerting=False),
]

BLE_ADV = {37: 2402e6, 38: 2426e6, 39: 2480e6}


def plan() -> list[tuple[Band, float]]:
    out = []
    for b in BANDS:
        for c in b.chunk_centres():
            out.append((b, c))
    return out


def total_bins() -> int:
    return len(plan()) * BINS_PER_CHUNK


def bin_freqs():
    import numpy as np

    fs = []
    for _, c in plan():
        fs.append(c - USABLE / 2 + (np.arange(BINS_PER_CHUNK) + 0.5) * BIN_HZ)
    return np.concatenate(fs)


def bin_band_index():
    import numpy as np

    idx = []
    for b, _ in plan():
        idx.append(np.full(BINS_PER_CHUNK, BANDS.index(b)))
    return np.concatenate(idx)
