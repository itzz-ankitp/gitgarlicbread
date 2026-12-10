"""Lightweight indoor propagation model for RF-sensor placement (fallback for Sionna).

Log-distance path loss with per-wall attenuation on a 2-D floor grid. For each cell it
estimates whether a hypothetical emitter there would exceed the detection threshold at the
best sensor. This is a planning aid with large uncertainty (+-8 dB typical), not a
measurement. When NVIDIA Sionna is installed, `sionna_available()` reports it so a
ray-traced scene can replace this model; nothing in the core depends on it.
"""
from __future__ import annotations

import math

import numpy as np


def sionna_available() -> bool:
    try:
        import sionna  # noqa: F401
        return True
    except Exception:
        return False


def _crossings(a, b, walls) -> float:
    loss = 0.0
    for (x1, y1, x2, y2, att) in walls:
        d = (b[0] - a[0]) * (y2 - y1) - (b[1] - a[1]) * (x2 - x1)
        if abs(d) < 1e-9:
            continue
        t = ((x1 - a[0]) * (y2 - y1) - (y1 - a[1]) * (x2 - x1)) / d
        u = ((x1 - a[0]) * (b[1] - a[1]) - (y1 - a[1]) * (b[0] - a[0])) / d
        if 0 < t < 1 and 0 <= u <= 1:
            loss += att
    return loss


def coverage_map(*, width_m=40.0, height_m=25.0, res_m=1.0, sensors=((5.0, 12.5),), walls=((20.0, 0.0, 20.0, 18.0, 8.0),),
                 freq_hz=2.44e9, tx_dbm=0.0, path_loss_exp=2.8, sensitivity_dbm=-95.0, margin_db=10.0) -> dict:
    """Returns detection margin (dB) per cell for an emitter of tx_dbm at that cell."""
    lam = 3e8 / freq_hz
    pl0 = 20 * math.log10(4 * math.pi * 1.0 / lam)  # free-space loss at 1 m
    nx, ny = int(width_m / res_m), int(height_m / res_m)
    grid = np.full((ny, nx), -999.0)
    for j in range(ny):
        for i in range(nx):
            c = ((i + 0.5) * res_m, (j + 0.5) * res_m)
            best = -999.0
            for s in sensors:
                d = max(math.dist(c, s), 1.0)
                rx = tx_dbm - (pl0 + 10 * path_loss_exp * math.log10(d)) - _crossings(c, s, walls)
                best = max(best, rx - (sensitivity_dbm + margin_db))
            grid[j, i] = best
    covered = float((grid >= 0).mean())
    return {"model": "log-distance + wall loss (fallback)", "sionna_available": sionna_available(), "freq_hz": freq_hz, "tx_dbm": tx_dbm,
            "res_m": res_m, "width_m": width_m, "height_m": height_m, "sensors": [list(s) for s in sensors], "walls": [list(w) for w in walls],
            "margin_db": [[round(float(v), 1) for v in row] for row in grid], "covered_fraction": round(covered, 3),
            "blind_spot_fraction": round(1 - covered, 3), "uncertainty_db": 8.0,
            "caveat": "Planning estimate only. Validate sensor placement with on-site measurements."}
