"""Cyber-physical security API: devices, ingestion, RF Sentinel, custody, transit, lab,
incidents, evidence, live stream. ADMIN operates; INVESTIGATOR reads incidents, timelines,
evidence and performs provenance lookups. Device ingestion is authenticated by the
device's Ed25519 signature (and mTLS at the proxy), not by a user session."""
from __future__ import annotations

import asyncio
import json
import time

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from fastapi.responses import Response, StreamingResponse
from pydantic import BaseModel, Field
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from .. import audit
from ..db import get_db
from ..models import (CpsAlert, CpsDevice, CpsEvent, CpsEvidence, CpsIncident, CpsPacket, CpsScenarioRun, CpsShipment, User)
from ..security import RateLimiter, client_ip, require
from ..cps import bus, correlate, evidence as evstore, redteam
from ..cps.adapters import AdapterError
from ..cps.custody import lookup_page, register_page_serials
from ..cps.middleware import DeviceError, enrol_device, enrollment_nonce, event_view, ingest, revoke_device
from ..cps.mqtt_bridge import bridge
from ..cps.propagation import coverage_map
from ..cps.rf import specs
from ..cps.rules import alert_view, check_liveness
from ..cps.schema import EVIDENTIARY_STRENGTH
from ..cps.service import sentinel

router = APIRouter(prefix="/api/cps", tags=["cyber-physical"])
ADMIN = require("ADMIN")
READ = require("ADMIN", "INVESTIGATOR")
ingest_limiter = RateLimiter("cps-ingest", limit=600, window_s=60)
MAX_BATCH = 500


def _lock(request: Request) -> asyncio.Lock:
    return request.app.state.write_lock


def _derr(e: DeviceError):
    raise HTTPException(e.status, e.msg)


# ------------------------------------------------------------------ overview + stream
@router.get("/overview")
def overview(user: User = Depends(READ), db: Session = Depends(get_db)):
    dev = db.execute(select(CpsDevice.device_type, CpsDevice.source_mode, CpsDevice.status, func.count()).where(CpsDevice.scenario_run.is_(None))
                     .group_by(CpsDevice.device_type, CpsDevice.source_mode, CpsDevice.status)).all()
    ev = db.execute(select(CpsEvent.source_mode, CpsEvent.verification_status, func.count()).group_by(CpsEvent.source_mode, CpsEvent.verification_status)).all()
    inc = db.execute(select(CpsIncident).where(CpsIncident.status != "CLOSED").order_by(CpsIncident.updated_at.desc()).limit(8)).scalars().all()
    al = db.execute(select(CpsAlert).order_by(CpsAlert.id.desc()).limit(12)).scalars().all()
    sev = db.execute(select(CpsAlert.severity, CpsAlert.control, func.count()).group_by(CpsAlert.severity, CpsAlert.control)).all()
    return {
        "devices": [{"type": t, "source_mode": m, "status": s, "n": n} for t, m, s, n in dev],
        "events": [{"source_mode": m, "status": s, "n": n} for m, s, n in ev],
        "open_incidents": [correlate.incident_view(db, i) for i in inc],
        "recent_alerts": [alert_view(a) for a in al],
        "alert_counts": [{"severity": s, "control": c, "n": n} for s, c, n in sev],
        "sentinel": sentinel.status(), "lab": redteam.live.snapshot(), "mqtt": bridge.status(), "evidence": evstore.evidence_stats(db),
        "strength_legend": EVIDENTIARY_STRENGTH, "live_subscribers": bus.subscriber_count(),
    }


@router.get("/stream")
async def stream(request: Request, user: User = Depends(READ)):
    """Server-Sent Events: spectrum frames, events, alerts, incidents, lab progress."""
    q = bus.subscribe()

    async def gen():
        try:
            yield "retry: 3000\n\n"
            while True:
                if await request.is_disconnected():
                    break
                try:
                    msg = await asyncio.wait_for(q.get(), timeout=15)
                    yield f"data: {msg}\n\n"
                except asyncio.TimeoutError:
                    yield ": keep-alive\n\n"
        finally:
            bus.unsubscribe(q)

    return StreamingResponse(gen(), media_type="text/event-stream", headers={"X-Accel-Buffering": "no", "Cache-Control": "no-store"})


# ------------------------------------------------------------------ devices
class EnrolReq(BaseModel):
    device_id: str = Field(min_length=3, max_length=64, pattern=r"^[A-Za-z0-9._:-]+$")
    device_type: str
    source_mode: str
    ed25519_pk: str
    nonce: str
    proof: str
    centre_code: str | None = None
    location: str = Field(default="", max_length=128)


class RevokeReq(BaseModel):
    reason: str = Field(min_length=3, max_length=200)


def _device_view(d: CpsDevice) -> dict:
    return {"device_id": d.device_id, "device_type": d.device_type, "source_mode": d.source_mode, "status": d.status, "ed25519_pk": d.ed25519_pk,
            "centre_code": d.centre_code, "location": d.location, "enrolled_at": d.enrolled_at, "enrolled_by": d.enrolled_by, "revoked_at": d.revoked_at,
            "revoke_reason": d.revoke_reason, "last_seq": d.last_seq, "last_seen_at": d.last_seen_at, "scenario_run": d.scenario_run,
            "meta": json.loads(d.meta_json or "{}")}


@router.get("/devices")
def devices(include_lab: bool = False, user: User = Depends(READ), db: Session = Depends(get_db)):
    q = select(CpsDevice).order_by(CpsDevice.enrolled_at.desc())
    if not include_lab:
        q = q.where(CpsDevice.scenario_run.is_(None))
    return [_device_view(d) for d in db.execute(q.limit(500)).scalars()]


@router.post("/devices/nonce")
def device_nonce(user: User = Depends(ADMIN)):
    return {"nonce": enrollment_nonce(), "statement_domain": "GP-DEVICE-ENROLL-v1", "expires_in_s": 600}


@router.post("/devices")
def enrol(req: EnrolReq, user: User = Depends(ADMIN), db: Session = Depends(get_db)):
    try:
        d = enrol_device(db, device_id=req.device_id, device_type=req.device_type, source_mode=req.source_mode, ed25519_pk=req.ed25519_pk,
                         nonce=req.nonce, proof=req.proof, centre_code=req.centre_code, location=req.location, actor=user)
    except DeviceError as e:
        _derr(e)
    db.commit()
    return _device_view(d)


@router.post("/devices/{device_id}/revoke")
def revoke(device_id: str, req: RevokeReq, user: User = Depends(ADMIN), db: Session = Depends(get_db)):
    try:
        d = revoke_device(db, device_id, req.reason, actor=user)
    except DeviceError as e:
        _derr(e)
    db.commit()
    return _device_view(d)


@router.post("/devices/liveness")
def liveness(silent_after_s: int = 300, user: User = Depends(ADMIN), db: Session = Depends(get_db)):
    out = check_liveness(db, silent_after_s=silent_after_s)
    db.commit()
    return {"alerts": out}


# ------------------------------------------------------------------ ingestion (device-authenticated)
class IngestReq(BaseModel):
    events: list[dict] = Field(max_length=MAX_BATCH)


@router.post("/ingest")
def ingest_http(req: IngestReq, request: Request, db: Session = Depends(get_db)):
    ip = client_ip(request)
    if not ingest_limiter.check(ip, db):
        raise HTTPException(429, "ingest rate limit")
    transport = "HTTPS_MTLS" if request.headers.get("x-client-cert-verified") == "SUCCESS" else "HTTPS"
    out = []
    for raw in req.events:
        r = ingest(db, raw, transport=transport)
        out.append({"event_id": (raw or {}).get("event_id"), "status": r["status"], "flags": r["flags"]})
    db.commit()
    return {"results": out}


# ------------------------------------------------------------------ events / alerts / incidents / timeline
@router.get("/events")
def events(event_type: str | None = None, device_id: str | None = None, status: str | None = None, scenario_run: str | None = None,
           include_lab: bool = False, limit: int = Query(100, le=1000), user: User = Depends(READ), db: Session = Depends(get_db)):
    q = select(CpsEvent).order_by(CpsEvent.id.desc())
    for col, v in ((CpsEvent.event_type, event_type), (CpsEvent.device_id, device_id), (CpsEvent.scenario_run, scenario_run)):
        if v:
            q = q.where(col == v)
    if status:
        q = q.where(CpsEvent.verification_status.like(f"{status}%"))
    if not scenario_run and not include_lab:
        q = q.where(CpsEvent.scenario_run.is_(None))
    return [event_view(r) for r in db.execute(q.limit(limit)).scalars()]


@router.get("/alerts")
def alerts(include_lab: bool = False, scenario_run: str | None = None, limit: int = Query(100, le=1000), user: User = Depends(READ), db: Session = Depends(get_db)):
    q = select(CpsAlert).order_by(CpsAlert.id.desc())
    if scenario_run:
        q = q.where(CpsAlert.scenario_run == scenario_run)
    elif not include_lab:
        q = q.where(CpsAlert.scenario_run.is_(None))
    return [alert_view(a) for a in db.execute(q.limit(limit)).scalars()]


@router.get("/incidents")
def incidents(include_lab: bool = False, status: str | None = None, user: User = Depends(READ), db: Session = Depends(get_db)):
    q = select(CpsIncident).order_by(CpsIncident.updated_at.desc())
    if status:
        q = q.where(CpsIncident.status == status)
    if not include_lab:
        q = q.where(CpsIncident.scenario_run.is_(None))
    return [correlate.incident_view(db, i) for i in db.execute(q.limit(200)).scalars()]


@router.get("/incidents/{iid}")
def incident(iid: int, user: User = Depends(READ), db: Session = Depends(get_db)):
    inc = db.get(CpsIncident, iid)
    if not inc:
        raise HTTPException(404, "incident not found")
    return {**correlate.incident_view(db, inc, full=True), "timeline": correlate.timeline(db, incident_id=iid)}


class IncidentStatus(BaseModel):
    status: str
    note: str = Field(default="", max_length=1000)


@router.post("/incidents/{iid}/status")
def incident_status(iid: int, req: IncidentStatus, user: User = Depends(READ), db: Session = Depends(get_db)):
    inc = db.get(CpsIncident, iid)
    if not inc:
        raise HTTPException(404, "incident not found")
    try:
        correlate.set_status(db, inc, req.status, req.note, user)
    except ValueError:
        raise HTTPException(400, "status must be OPEN, CONTAINED or CLOSED")
    db.commit()
    return correlate.incident_view(db, inc, full=True)


@router.get("/timeline")
def timeline(examination_id: str | None = None, shipment_id: str | None = None, centre_id: str | None = None, scenario_run: str | None = None,
             limit: int = Query(300, le=2000), user: User = Depends(READ), db: Session = Depends(get_db)):
    return correlate.timeline(db, examination_id=examination_id, shipment_id=shipment_id, centre_id=centre_id, scenario_run=scenario_run, limit=limit)


# ------------------------------------------------------------------ RF Sentinel
class RfStart(BaseModel):
    mode: str = Field(default="simulated", pattern="^(simulated|physical)$")


class RfConfig(BaseModel):
    centre_hz: float
    sample_rate: float = specs.LAB["sample_rate"]
    bandwidth_hz: float = specs.LAB["sample_rate"]
    usable_bandwidth_hz: float = specs.LAB["usable_bandwidth_hz"]
    gain_db: float = 40.0
    antenna: str = "LNAW"


@router.get("/rf/status")
def rf_status(user: User = Depends(READ)):
    return sentinel.status()


@router.get("/rf/specs")
def rf_specs(user: User = Depends(READ)):
    return {"a100": specs.A100, "lab": specs.LAB}


@router.post("/rf/validate")
def rf_validate(cfg: RfConfig, user: User = Depends(READ)):
    try:
        return {"valid": True, "warnings": specs.validate(specs.SDRConfig(**cfg.model_dump()))}
    except specs.ConfigInvalid as e:
        return {"valid": False, "problems": e.problems}


@router.get("/rf/discover")
async def rf_discover(user: User = Depends(ADMIN)):
    from ..cps.rf.soapy import discover

    try:
        found = await asyncio.wait_for(asyncio.to_thread(discover), timeout=8)
        return {"available": bool(found), "devices": found, "note": None if found else "No LimeSDR-compatible device on USB."}
    except (AdapterError, asyncio.TimeoutError) as e:
        return {"available": False, "devices": [], "note": str(e) or "discovery timed out"}


@router.post("/rf/start")
async def rf_start(req: RfStart, request: Request, user: User = Depends(ADMIN), db: Session = Depends(get_db)):
    try:
        await sentinel.start(req.mode, _lock(request), user.username)
    except AdapterError as e:
        raise HTTPException(409, str(e))
    audit.record(db, "cps.sentinel.started", actor=user, entity_type="cps_sentinel", entity_id=sentinel.status()["device"], details={"mode": req.mode})
    db.commit()
    return sentinel.status()


@router.post("/rf/stop")
async def rf_stop(request: Request, user: User = Depends(ADMIN), db: Session = Depends(get_db)):
    await sentinel.stop(_lock(request), lock_held=True)
    audit.record(db, "cps.sentinel.stopped", actor=user, entity_type="cps_sentinel", entity_id="")
    db.commit()
    return sentinel.status()


class Inject(BaseModel):
    name: str


@router.post("/rf/sim/inject")
def rf_inject(req: Inject, user: User = Depends(ADMIN)):
    try:
        sentinel.inject(req.name)
    except KeyError:
        raise HTTPException(404, "unknown emitter")
    except AdapterError as e:
        raise HTTPException(409, str(e))
    return sentinel.status()


@router.post("/rf/sim/clear")
def rf_clear(user: User = Depends(ADMIN)):
    sentinel.clear()
    return sentinel.status()


@router.get("/rf/propagation")
def rf_propagation(freq_mhz: float = 2440, tx_dbm: float = 0, sensors: str = "5,12.5", user: User = Depends(READ)):
    try:
        pts = [tuple(float(v) for v in s.split(",")) for s in sensors.split(";") if s.strip()][:6]
    except ValueError:
        raise HTTPException(400, "sensors must be 'x,y;x,y'")
    return coverage_map(sensors=pts or ((5.0, 12.5),), freq_hz=freq_mhz * 1e6, tx_dbm=tx_dbm)


# ------------------------------------------------------------------ custody / transit
@router.get("/custody/packets")
def packets(include_lab: bool = False, limit: int = Query(200, le=2000), user: User = Depends(READ), db: Session = Depends(get_db)):
    q = select(CpsPacket).order_by(CpsPacket.id.desc())
    if not include_lab:
        q = q.where(CpsPacket.scenario_run.is_(None))
    return [{"epc": p.epc, "tid": p.tid, "examination_id": p.examination_id, "centre_id": p.centre_id, "shipment_id": p.shipment_id,
             "booklets": [p.booklet_from, p.booklet_to], "status": p.status, "source_mode": p.source_mode, "scenario_run": p.scenario_run}
            for p in db.execute(q.limit(limit)).scalars()]


@router.get("/custody/shipments")
def shipments(include_lab: bool = False, user: User = Depends(READ), db: Session = Depends(get_db)):
    q = select(CpsShipment).order_by(CpsShipment.id.desc())
    if not include_lab:
        q = q.where(CpsShipment.scenario_run.is_(None))
    out = []
    for s in db.execute(q.limit(100)).scalars():
        tel = db.execute(select(CpsEvent).where(CpsEvent.shipment_id == s.shipment_id, CpsEvent.event_type == "LOCK_TELEMETRY",
                                                CpsEvent.verification_status.like("ACCEPTED%")).order_by(CpsEvent.sequence_number)).scalars().all()
        out.append({"shipment_id": s.shipment_id, "examination_id": s.examination_id, "centre_id": s.centre_id, "lock_device_id": s.lock_device_id,
                    "route": json.loads(s.route_json), "status": s.status, "source_mode": s.source_mode, "scenario_run": s.scenario_run,
                    "track": [{"t": e.observed_at, **{k: v for k, v in json.loads(e.payload_json).items() if k in ("gnss", "door", "lock", "tamper_loop", "battery_pct_sim", "comms")}}
                              for e in tel][-200:],
                    "alerts": [alert_view(a) for a in db.execute(select(CpsAlert).where(CpsAlert.shipment_id == s.shipment_id)).scalars()]})
    return out


class Lookup(BaseModel):
    serial: str = Field(min_length=4, max_length=40)
    claimed: dict = Field(default_factory=dict)


@router.post("/custody/lookup")
def custody_lookup(req: Lookup, user: User = Depends(READ), db: Session = Depends(get_db)):
    r = lookup_page(db, req.serial, req.claimed)
    audit.record(db, "cps.page.lookup", actor=user, entity_type="page_serial", entity_id=req.serial[:40], details={"result": r["result"]})
    db.commit()
    return r


class SerialReq(BaseModel):
    examination_id: str = Field(min_length=2, max_length=32)
    paper_id: str = Field(min_length=2, max_length=32)
    centre_id: str = Field(min_length=2, max_length=16)
    booklets: list[int] = Field(min_length=1, max_length=500)
    pages: int = Field(ge=1, le=64)
    manifest_ref: str = Field(min_length=2, max_length=80)


@router.post("/custody/serials")
def custody_serials(req: SerialReq, user: User = Depends(ADMIN), db: Session = Depends(get_db)):
    try:
        out = register_page_serials(db, examination_id=req.examination_id, paper_id=req.paper_id, centre_id=req.centre_id, booklets=req.booklets,
                                    pages=req.pages, manifest_ref=req.manifest_ref)
    except ValueError as e:
        raise HTTPException(400, str(e))
    audit.record(db, "cps.page.serials.registered", actor=user, entity_type="exam", entity_id=req.examination_id,
                 details={"centre": req.centre_id, "paper": req.paper_id, "count": len(out)})
    db.commit()
    return {"count": len(out), "serials": out[:2000]}


# ------------------------------------------------------------------ Red Team / Blue Team lab
class LabStart(BaseModel):
    scenario_id: str
    seed: int = Field(default=7, ge=0, le=2**31 - 1)
    pace_s: float = Field(default=0.8, ge=0.0, le=5.0)


@router.get("/lab/scenarios")
def lab_scenarios(user: User = Depends(READ)):
    return [redteam.scenario_meta(s) for s in redteam.SCENARIOS]


@router.get("/lab/state")
def lab_state(user: User = Depends(READ)):
    return redteam.live.snapshot()


@router.post("/lab/start")
async def lab_start(req: LabStart, request: Request, user: User = Depends(ADMIN)):
    if req.scenario_id not in redteam.BY_ID:
        raise HTTPException(404, "unknown scenario")
    try:
        # The handler already holds the write lock (POST); the driver re-acquires it per step after we return.
        return await redteam.start_live(req.scenario_id, req.seed, user.username, _lock(request), req.pace_s)
    except RuntimeError as e:
        raise HTTPException(409, str(e))


@router.post("/lab/pause")
def lab_pause(user: User = Depends(ADMIN)):
    return redteam.pause_live()


@router.post("/lab/resume")
def lab_resume(user: User = Depends(ADMIN)):
    return redteam.resume_live()


@router.post("/lab/reset")
async def lab_reset(user: User = Depends(ADMIN)):
    return await redteam.reset_live()


class Evaluate(BaseModel):
    seed: int = Field(default=7, ge=0, le=2**31 - 1)
    only: list[str] | None = None


@router.post("/lab/evaluate")
async def lab_evaluate(req: Evaluate, user: User = Depends(ADMIN)):
    if redteam.live.state in ("RUNNING", "PAUSED"):
        raise HTTPException(409, "a live scenario is running; reset it first")
    return await asyncio.to_thread(redteam.evaluate_all, req.seed, user.username, req.only)


@router.get("/lab/runs")
def lab_runs(limit: int = Query(50, le=500), user: User = Depends(READ), db: Session = Depends(get_db)):
    rows = db.execute(select(CpsScenarioRun).order_by(CpsScenarioRun.id.desc()).limit(limit)).scalars()
    out = []
    for r in rows:
        res = json.loads(r.result_json or "{}")
        out.append({"run_id": r.run_id, "scenario_id": r.scenario_id, "seed": r.seed, "status": r.status, "started_at": r.started_at,
                    "finished_at": r.finished_at, "outcome": res.get("outcome"), "actual": res.get("actual"), "started_by": r.started_by})
    return out


@router.get("/lab/runs/{run_id}")
def lab_run(run_id: str, user: User = Depends(READ), db: Session = Depends(get_db)):
    r = db.execute(select(CpsScenarioRun).where(CpsScenarioRun.run_id == run_id)).scalar_one_or_none()
    if not r:
        raise HTTPException(404, "run not found")
    return {"run_id": r.run_id, "status": r.status, "result": json.loads(r.result_json or "{}"),
            "timeline": correlate.timeline(db, scenario_run=run_id, limit=500)}


# ------------------------------------------------------------------ evidence / network
@router.get("/evidence")
def evidence_list(include_lab: bool = False, user: User = Depends(READ), db: Session = Depends(get_db)):
    q = select(CpsEvidence).order_by(CpsEvidence.id.desc())
    if not include_lab:
        q = q.where(CpsEvidence.scenario_run.is_(None))
    return {"stats": evstore.evidence_stats(db),
            "items": [{"sha256": e.sha256, "kind": e.kind, "size": e.size, "store": e.store, "source_mode": e.source_mode,
                       "evidentiary_strength": EVIDENTIARY_STRENGTH.get(e.source_mode), "device_id": e.device_id, "created_at": e.created_at,
                       "meta": json.loads(e.meta_json), "scenario_run": e.scenario_run} for e in db.execute(q.limit(200)).scalars()]}


@router.get("/evidence/{sha}/verify")
def evidence_verify(sha: str, user: User = Depends(READ), db: Session = Depends(get_db)):
    return evstore.verify_evidence(db, sha.lower())


@router.get("/evidence/{sha}")
def evidence_get(sha: str, user: User = Depends(READ), db: Session = Depends(get_db)):
    v = evstore.verify_evidence(db, sha.lower())
    if not v.get("intact"):
        raise HTTPException(409 if v.get("registered") else 404, "evidence missing or failed its hash check")
    audit.record(db, "cps.evidence.downloaded", actor=user, entity_type="cps_evidence", entity_id=sha.lower())
    db.commit()
    return Response(evstore.get_store().get(sha.lower()), media_type="application/octet-stream",
                    headers={"Content-Disposition": f'attachment; filename="{sha.lower()[:16]}.ci16"'})


@router.get("/network")
def network(user: User = Depends(READ), db: Session = Depends(get_db)):
    by_t = db.execute(select(CpsEvent.transport, func.count(), func.max(CpsEvent.received_at)).group_by(CpsEvent.transport)).all()
    late = db.execute(select(func.count()).select_from(CpsEvent).where(CpsEvent.flags_json.contains("DELAYED"))).scalar_one()
    links = db.execute(select(CpsEvent).where(CpsEvent.event_type == "EDGE_LINK").order_by(CpsEvent.id.desc()).limit(20)).scalars().all()
    return {"mqtt": bridge.status(), "transports": [{"transport": t, "events": n, "last_received_at": m} for t, n, m in by_t],
            "delayed_events": late, "link_reports": [event_view(e) for e in links],
            "open5gs": {"mode": "simulated UE in the lab; UERANSIM path via HttpTransport(local_address=<uesimtun0 IP>)",
                        "note": "The dspR-A100 is a receiver here, not a 5G modem or gNB."}}
