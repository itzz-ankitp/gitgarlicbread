"""Long-running RF Sentinel in the API process (one A100 or its twin), with bounded
resources: one background task, bounded live buffers, bounded IQ captures."""
from __future__ import annotations

import asyncio
import json
import logging
import os
import resource
import shutil
import time
from pathlib import Path

from sqlalchemy import select

from ..config import get_settings
from ..db import db_session
from ..models import CpsDevice
from . import bus
from .adapters import AdapterError
from .devices import DeviceIdentity
from .schema import GENESIS
from .evidence import store_evidence
from .middleware import enrol_device, ingest
from .rf.sentinel import AllowEntry, RFSentinel
from .rf.sweep import SweepPlan
from .rf.twin import Emitter, SimulatedSDR

log = logging.getLogger("ghostpaper.cps")

HALL_ENV = [
    Emitter("ofdm", 2437e6, -62, bw_hz=18e6, duty=0.3, period_s=0.002, label="venue-wifi", truth_class="WIDEBAND_OFDM"),
    Emitter("fsk", 2426e6, -78, bw_hz=1e6, duty=0.05, period_s=0.1, label="ble-beacon", truth_class="NARROWBAND_FSK"),
]
HALL_ALLOW = [AllowEntry("HALL-WIFI-AP", 2437e6, 11e6, "venue access point, registered"),
              AllowEntry("HALL-BLE-BEACON", 2426e6, 1.5e6, "attendance beacon, registered")]
INJECTABLE = {
    "covert-868": Emitter("fsk", 866.5e6, -72, bw_hz=50e3, label="covert-868 (injected)", truth_class="NARROWBAND_FSK", benign=False),
    "keyfob-433": Emitter("ook", 433.92e6, -70, bw_hz=20e3, duty=0.3, period_s=0.01, label="keyfob-433 (injected)", truth_class="BURSTY_OOK", benign=False),
    "phone-lte-b3": Emitter("ofdm", 1747.5e6, -60, bw_hz=5e6, duty=0.5, period_s=0.004, label="phone-lte-b3 (injected)", truth_class="WIDEBAND_OFDM", benign=False),
    "wideband-noise-2g4": Emitter("ofdm", 2465e6, -55, bw_hz=30e6, label="wideband-2g4 (injected)", truth_class="WIDEBAND_OFDM", benign=False),
}


def _key_path(device_id: str) -> Path:
    return get_settings().data_dir / "cps_keys" / f"{device_id}.json"


def load_or_enrol(device_id: str, dtype: str, mode: str, actor_label: str, location: str = "") -> DeviceIdentity:
    p = _key_path(device_id)
    ident = DeviceIdentity.load(p) if p.exists() else DeviceIdentity(device_id, dtype, mode)
    with db_session() as db:
        d = db.execute(select(CpsDevice).where(CpsDevice.device_id == device_id)).scalar_one_or_none()
        if d is None:
            # Co-located sensor: the key is created on this host; enrolment is recorded in the audit log.
            # A new enrolment starts a new event chain (e.g. after a demo database reset).
            ident.seq, ident.prev = 0, GENESIS
            enrol_device(db, device_id=device_id, device_type=dtype, source_mode=mode, ed25519_pk=ident.public_b64, require_proof=False,
                         location=location, meta={"auto_enrolled_by": actor_label})
        else:
            if d.ed25519_pk != ident.public_b64:
                raise AdapterError(f"{device_id} is enrolled with a different key; revoke it and enrol a new device id")
            if d.status == "REVOKED":
                raise AdapterError(f"{device_id} is revoked")
            ident.seq, ident.prev = max(ident.seq, d.last_seq), d.last_event_hash or ident.prev
    ident.save(p)
    return ident


class SentinelService:
    def __init__(self):
        self.s: RFSentinel | None = None
        self.task: asyncio.Task | None = None
        self.mode = "STOPPED"
        self.error: str | None = None
        self.injected: dict[str, Emitter] = {}
        self.last_frame_pub = 0.0
        self.frames = 0
        self.started_at: float | None = None
        self._inflight: asyncio.Future | None = None  # the dwell currently executing in a worker thread

    def status(self) -> dict:
        s = self.s
        ru = resource.getrusage(resource.RUSAGE_SELF)
        du = shutil.disk_usage(get_settings().data_dir)
        return {
            "running": bool(self.task and not self.task.done()), "mode": self.mode, "error": self.error, "started_at": self.started_at,
            "device": s.id.device_id if s else None, "source_mode": s.a.source_mode if s else None,
            "adapter": s.a.status() if s else None, "stats": dict(s.stats) if s else None, "sweeps": s.sweeps if s else 0,
            "coverage": s.coverage.summary() if s else None, "open_tracks": len(s.tracks) if s else 0,
            "plan": {"tiles": len(s.tiles), "revisit_s": round(s.plan.revisit_s(), 4), "dwell_s": s.plan.dwell_s,
                     "bands": [{"name": b[0], "lo_hz": b[1], "hi_hz": b[2]} for b in s.plan.bands]} if s else None,
            "allowlist": [a.__dict__ for a in s.allow] if s else [], "injected": sorted(self.injected),
            "injectable": sorted(INJECTABLE), "frames": self.frames,
            "host": {"max_rss_mb": round(ru.ru_maxrss / 1024, 1), "load_avg": os.getloadavg(), "disk_free_gb": round(du.free / 1e9, 1),
                     "cpu_s": round(ru.ru_utime + ru.ru_stime, 1)},
        }

    async def start(self, mode: str, write_lock: asyncio.Lock, actor: str):
        if self.task and not self.task.done():
            raise AdapterError("sentinel already running")
        self.error = None
        if mode == "physical":
            from .rf.soapy import PhysicalSDR

            adapter = PhysicalSDR()
            info = await asyncio.to_thread(adapter.open)
            adapter.close()
            dev_id = f"a100-{(info.get('serial') or 'unknown')[-8:]}"
            ident = await asyncio.to_thread(load_or_enrol, dev_id, "SDR", "PHYSICAL", actor, "lab bench")
        else:
            # injected emitters persist across restarts; they are active from the new twin's t=0 (their old start_s
            # belonged to the previous run's simulated clock and would delay them).
            adapter = SimulatedSDR(seed=int(time.time()) % 100000,
                                   emitters=list(HALL_ENV) + [Emitter(**{**e.__dict__, "start_s": 0.0}) for e in self.injected.values()])
            ident = await asyncio.to_thread(load_or_enrol, "a100-twin-01", "SDR", "SIMULATED", actor, "digital twin")
        plan = SweepPlan(retune_s=0.03) if mode == "physical" else SweepPlan()  # 30 ms measured on the A100 (stream flush + PLL)
        s = RFSentinel(adapter, ident, plan, allowlist=list(HALL_ALLOW) if mode != "physical" else [],
                         baseline_sweeps=5 if mode == "physical" else 0, summary_every=20)

        def cap(data, hdr):
            with db_session() as db:
                return store_evidence(db, data, kind="IQ_CAPTURE", source_mode=adapter.source_mode, device_id=ident.device_id, meta=hdr).sha256

        s.store_capture = cap
        await asyncio.to_thread(s.start)
        self.s, self.mode, self.started_at = s, mode.upper(), time.time()
        self.task = asyncio.get_running_loop().create_task(self._loop(write_lock))

    async def _loop(self, write_lock):
        s = self.s
        try:
            while True:
                # Keep a handle on the worker thread's dwell: cancelling this coroutine cannot stop the thread,
                # so stop() must wait for it before closing the radio (found on the real A100).
                self._inflight = asyncio.ensure_future(asyncio.to_thread(s.step))
                frame = await asyncio.shield(self._inflight)
                evs = s.drain()
                if evs:
                    async with write_lock:
                        await asyncio.to_thread(_ingest_many, evs)
                    ident = s.id
                    _key_path(ident.device_id).exists() and await asyncio.to_thread(ident.save, _key_path(ident.device_id))
                now = time.time()
                if frame.get("type") == "fault" or now - self.last_frame_pub > 0.12:
                    self.last_frame_pub = now
                    self.frames += 1
                    bus.publish("spectrum", frame)
                if s.a.source_mode == "SIMULATED" or frame.get("type") == "fault":
                    await asyncio.sleep(0.05 if frame.get("type") != "fault" else 0.5)
        except asyncio.CancelledError:
            raise
        except Exception as e:
            self.error = f"{e.__class__.__name__}: {e}"
            log.exception("sentinel loop stopped")

    async def stop(self, write_lock, lock_held: bool = False):
        """lock_held=True when called from a request handler that already holds the write lock."""
        if self.task:
            self.task.cancel()
            try:
                await self.task
            except (asyncio.CancelledError, Exception):
                pass
        if self._inflight is not None and not self._inflight.done():
            try:
                await asyncio.wait_for(asyncio.shield(self._inflight), timeout=10)
            except (asyncio.TimeoutError, Exception):
                pass  # a stalled read is reported by the adapter's own deadline; close regardless
        self._inflight = None
        if self.s:
            await asyncio.to_thread(self.s.stop)
            evs = self.s.drain()
            if lock_held:
                await asyncio.to_thread(_ingest_many, evs)
            else:
                async with write_lock:
                    await asyncio.to_thread(_ingest_many, evs)
            await asyncio.to_thread(self.s.id.save, _key_path(self.s.id.device_id))
        self.task, self.mode = None, "STOPPED"

    def inject(self, name: str):
        if name not in INJECTABLE:
            raise KeyError(name)
        if not self.s or self.s.a.source_mode != "SIMULATED":
            raise AdapterError("emitters can only be injected into the digital twin")
        e = INJECTABLE[name]
        e = Emitter(**{**e.__dict__, "start_s": self.s.a.t})
        self.injected[name] = e
        self.s.a.emitters.append(e)

    def clear(self):
        self.injected.clear()
        if self.s and self.s.a.source_mode == "SIMULATED":
            self.s.a.emitters = list(HALL_ENV)


def _ingest_many(evs):
    with db_session() as db:
        for ev in evs:
            ingest(db, ev, transport="DIRECT")


sentinel = SentinelService()
