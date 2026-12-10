"""Smart transit-lock digital twin and unlock authorisations.

Security does not rest on GPS: GNSS position is reported as UNVERIFIED (spoofable,
jammable). Opening is authorised by a signed, time-bounded GP-UNLOCK-v1 authorisation
that the lock verifies OFFLINE against the custody public key, and that the backend only
issues after a trusted arrival (fixed RFID check-in reader at the destination centre).
Forced opening breaks the tamper loop, which the lock reports - detection, not prevention.
"""
from __future__ import annotations

import math
import time

import numpy as np

from ..crypto.primitives import b64d, b64e, canonical_json, ed25519_verify
from ..keystore import get_keystore
from .adapters import SmartLockAdapter

UNLOCK_DOMAIN = b"GP-UNLOCK-v1|"
EARTH_R = 6371000.0


def haversine_m(a, b) -> float:
    la1, lo1, la2, lo2 = map(math.radians, (a[0], a[1], b[0], b[1]))
    h = math.sin((la2 - la1) / 2) ** 2 + math.cos(la1) * math.cos(la2) * math.sin((lo2 - lo1) / 2) ** 2
    return 2 * EARTH_R * math.asin(math.sqrt(h))


def _xy(p, ref):
    return ((p[1] - ref[1]) * math.cos(math.radians(ref[0])) * EARTH_R * math.pi / 180, (p[0] - ref[0]) * EARTH_R * math.pi / 180)


def distance_to_route_m(p, route) -> float:
    best = float("inf")
    ref = route[0]
    px, py = _xy(p, ref)
    for a, b in zip(route, route[1:]):
        ax, ay = _xy(a, ref)
        bx, by = _xy(b, ref)
        dx, dy = bx - ax, by - ay
        L = dx * dx + dy * dy
        t = 0 if L == 0 else max(0, min(1, ((px - ax) * dx + (py - ay) * dy) / L))
        best = min(best, math.hypot(px - (ax + t * dx), py - (ay + t * dy)))
    return best


def interpolate(route, dist_m: float):
    for a, b in zip(route, route[1:]):
        seg = haversine_m(a, b)
        if dist_m <= seg:
            t = dist_m / seg if seg else 0
            return (a[0] + (b[0] - a[0]) * t, a[1] + (b[1] - a[1]) * t)
        dist_m -= seg
    return route[-1]


def route_length_m(route) -> float:
    return sum(haversine_m(a, b) for a, b in zip(route, route[1:]))


# ------------------------------------------------------------------ authorisations
def issue_unlock_authorization(*, shipment_id: str, lock_id: str, not_before: float, not_after: float, reason: str,
                               destination: tuple[float, float], radius_m: float = 300.0) -> dict:
    ks = get_keystore()
    st = {"domain": "GP-UNLOCK-v1", "shipment_id": shipment_id, "lock_id": lock_id, "not_before": int(not_before), "not_after": int(not_after),
          "reason": reason, "destination": [round(destination[0], 6), round(destination[1], 6)], "radius_m": radius_m}
    return {"statement": st, "signature": b64e(ks.signer("custody_sign").sign(UNLOCK_DOMAIN + canonical_json(st))),
            "key_fp": ks.fingerprint("custody_sign")}


def verify_unlock_authorization(auth: dict | None, *, lock_id: str, shipment_id: str, now: float, custody_pk: bytes) -> tuple[bool, str]:
    if not auth:
        return False, "NO_AUTHORIZATION"
    st = auth.get("statement") or {}
    try:
        ok = ed25519_verify(custody_pk, UNLOCK_DOMAIN + canonical_json(st), b64d(auth.get("signature", "")))
    except Exception:
        ok = False
    if not ok:
        return False, "BAD_SIGNATURE"
    if st.get("lock_id") != lock_id or st.get("shipment_id") != shipment_id:
        return False, "WRONG_LOCK_OR_SHIPMENT"
    if not (st["not_before"] <= now <= st["not_after"]):
        return False, "OUTSIDE_VALIDITY_WINDOW"
    return True, "OK"


# ------------------------------------------------------------------ the twin
class SimulatedSmartLock(SmartLockAdapter):
    source_mode = "SIMULATED"

    def __init__(self, lock_id: str, shipment_id: str, route: list[tuple[float, float]], *, seed: int = 1, speed_kmh: float = 50.0,
                 custody_pk: bytes | None = None, clock=time.time):
        self.lock_id, self.shipment_id, self.route = lock_id, shipment_id, route
        self.rng = np.random.default_rng(seed)
        self.speed = speed_kmh / 3.6
        self.custody_pk = custody_pk if custody_pk is not None else get_keystore().public("custody_sign")
        self.clock = clock
        self.travelled = 0.0
        self.moving = False
        self.lateral_m = 0.0  # deviation from route (simulated detour)
        self.deviation_rate = 0.0  # m per s of lateral drift while set
        self.gnss_ok = True
        self.gnss_spoof_offset = (0.0, 0.0)
        self.door, self.lock, self.tamper = "CLOSED", "LOCKED", "INTACT"
        self.battery = 96.0
        self.temperature = 31.0
        self.comms = "ONLINE"
        self.power = "OK"
        self.sim_t = 0.0

    def step(self, dt: float):
        self.sim_t += dt
        if self.moving and self.power == "OK":
            self.travelled = min(self.travelled + self.speed * dt, route_length_m(self.route))
            self.lateral_m += self.deviation_rate * dt
            if self.travelled >= route_length_m(self.route):
                self.moving = False
        self.battery = max(0.0, self.battery - (0.002 if self.power == "OK" else 0.05) * dt / 60)
        self.temperature += float(self.rng.normal(0, 0.05))

    def position(self):
        lat, lon = interpolate(self.route, self.travelled)
        if self.lateral_m:
            # offset perpendicular to the current route segment (a real detour, not a shift along the road)
            a, b = self._segment()
            ax, ay = _xy(a, a)
            bx, by = _xy(b, a)
            L = math.hypot(bx - ax, by - ay) or 1.0
            nx, ny = -(by - ay) / L, (bx - ax) / L
            lat += ny * self.lateral_m / 111_320.0
            lon += nx * self.lateral_m / (111_320.0 * math.cos(math.radians(lat)))
        return (lat + self.gnss_spoof_offset[0], lon + self.gnss_spoof_offset[1])

    def _segment(self):
        d = self.travelled
        for a, b in zip(self.route, self.route[1:]):
            seg = haversine_m(a, b)
            if d <= seg:
                return a, b
            d -= seg
        return self.route[-2], self.route[-1]

    def telemetry(self) -> dict:
        pos = self.position() if self.gnss_ok else None
        return {
            "lock_id": self.lock_id, "shipment_id": self.shipment_id, "sim_time_s": round(self.sim_t, 1),
            "gnss": {"fix": self.gnss_ok, "lat": round(pos[0], 6) if pos else None, "lon": round(pos[1], 6) if pos else None,
                     "hdop": round(float(0.9 + abs(self.rng.normal(0, 0.2))), 2) if pos else None,
                     "trust": "UNVERIFIED_GNSS (spoofable / jammable)"},
            "door": self.door, "lock": self.lock, "tamper_loop": self.tamper, "moving": self.moving,
            "temperature_c_sim": round(self.temperature, 1), "battery_pct_sim": round(self.battery, 1), "comms": self.comms, "power": self.power,
        }

    def request_unlock(self, authorization: dict | None) -> dict:
        ok, why = verify_unlock_authorization(authorization, lock_id=self.lock_id, shipment_id=self.shipment_id, now=self.clock(),
                                              custody_pk=self.custody_pk)
        if not ok:
            return {"granted": False, "reason": why}
        self.lock = "UNLOCKED"
        self.door = "OPEN"
        return {"granted": True, "reason": "OK", "authorization_ref": authorization["signature"][:16]}

    def force_open(self):
        self.door = "OPEN"
        self.tamper = "BROKEN"

    def status(self) -> dict:
        return {"lock_id": self.lock_id, "source_mode": self.source_mode, "door": self.door, "lock": self.lock, "tamper_loop": self.tamper,
                "comms": self.comms, "power": self.power}
