"""Frequency sweep schedule and observation-coverage accounting.

A single A100 observes ~16 MHz at a time. Sweeping a plan of bands is NOT continuous
coverage: every tile is unobserved most of the time. This module records exactly which
tile was observed when, the revisit interval, and (in simulation, where ground truth
exists) which emitter activity fell entirely into unobserved time.
"""
from __future__ import annotations

import math
from collections import defaultdict
from dataclasses import dataclass, field

DEFAULT_BANDS = [
    ("ISM-433", 433.05e6, 434.79e6),
    ("SRD-865", 865.0e6, 868.0e6),
    ("LTE-B8-UL", 880.0e6, 915.0e6),
    ("LTE-B3-UL", 1710.0e6, 1785.0e6),
    ("ISM-2G4", 2400.0e6, 2483.5e6),
]


@dataclass
class Tile:
    band: str
    centre_hz: float
    lo_hz: float
    hi_hz: float


def tiles_for(bands, usable_bw: float) -> list[Tile]:
    out = []
    for name, lo, hi in bands:
        n = max(1, math.ceil((hi - lo) / usable_bw))
        span = n * usable_bw
        start = (lo + hi) / 2 - span / 2
        for k in range(n):
            c = start + usable_bw * (k + 0.5)
            out.append(Tile(name, c, c - usable_bw / 2, c + usable_bw / 2))
    return out


@dataclass
class SweepPlan:
    bands: list = field(default_factory=lambda: list(DEFAULT_BANDS))
    usable_bw: float = 16e6
    dwell_s: float = 0.005
    retune_s: float = 0.02

    def tiles(self) -> list[Tile]:
        return tiles_for(self.bands, self.usable_bw)

    def revisit_s(self) -> float:
        return len(self.tiles()) * (self.dwell_s + self.retune_s)

    def duty_per_tile(self) -> float:
        return self.dwell_s / self.revisit_s()


class Coverage:
    def __init__(self, plan: SweepPlan, max_intervals: int = 5000):
        self.plan = plan
        self.obs: dict[float, list[tuple[float, float]]] = defaultdict(list)
        self.max_intervals = max_intervals
        self.t_first: float | None = None
        self.t_last = 0.0
        self.gap_s = 0.0  # time spent retuning / faulted / disconnected (no tile observed)

    def record(self, centre_hz: float, t0: float, t1: float):
        lst = self.obs[round(centre_hz)]
        lst.append((t0, t1))
        if len(lst) > self.max_intervals:
            del lst[: len(lst) - self.max_intervals]
        self.t_first = t0 if self.t_first is None else self.t_first
        self.t_last = max(self.t_last, t1)

    def record_gap(self, dt: float):
        self.gap_s += dt

    def observed(self, freq_hz: float, t0: float, t1: float) -> float:
        """Seconds within [t0,t1] during which freq_hz was inside an observed tile."""
        tot = 0.0
        for tile in self.plan.tiles():
            if tile.lo_hz <= freq_hz <= tile.hi_hz:
                for a, b in self.obs.get(round(tile.centre_hz), []):
                    tot += max(0.0, min(b, t1) - max(a, t0))
        return tot

    def summary(self) -> dict:
        elapsed = max(self.t_last - (self.t_first or 0.0), 1e-9)
        per_band = defaultdict(float)
        n_tiles = defaultdict(int)
        for tile in self.plan.tiles():
            n_tiles[tile.band] += 1
            per_band[tile.band] += sum(b - a for a, b in self.obs.get(round(tile.centre_hz), []))
        bands = {b: {"tiles": n_tiles[b], "observed_fraction": round(per_band[b] / n_tiles[b] / elapsed, 4)} for b in n_tiles}
        return {"elapsed_s": round(elapsed, 3), "tiles": len(self.plan.tiles()), "planned_revisit_s": round(self.plan.revisit_s(), 4),
                "planned_duty_per_tile": round(self.plan.duty_per_tile(), 4), "bands": bands, "gap_s": round(self.gap_s, 3),
                "note": "Sweeping is not continuous coverage: each tile is unobserved for the remainder of every revisit interval. "
                        "Tile order is shuffled each sweep and dwell timing is jittered so periodic emitters cannot stay phase-locked "
                        "to the gaps (anti-strobing); short or rare emissions can still be missed."}

    def missed_opportunities(self, emitters, t0: float, t1: float) -> list[dict]:
        """Ground-truth check (simulation only): activity bursts that fell entirely into unobserved time."""
        out = []
        for e in emitters:
            for a, b in e.active_intervals(t0, t1):
                seen = self.observed(e.freq_hz, a, b)
                if seen <= 0:
                    out.append({"label": e.label, "freq_hz": e.freq_hz, "start_s": round(a, 4), "end_s": round(b, 4)})
        return out
