"""Incident correlation and the unified investigation timeline.

Alerts sharing a correlation key (shipment > centre > examination > device) within a
window join one incident. The timeline merges device events, alerts, Ghost Paper's
hash-chained audit log and centre-terminal events, each tagged with its evidentiary
strength so physical, RF and application evidence are never conflated.
"""
from __future__ import annotations

import json
import time

from sqlalchemy import func, or_, select
from sqlalchemy.orm import Session

from ..models import AuditEvent, CpsAlert, CpsEvent, CpsIncident, Exam
from . import bus

WINDOW_S = 3600
SEV = ["INFO", "LOW", "MEDIUM", "HIGH", "CRITICAL"]


def key_for(a: CpsAlert) -> str:
    if a.shipment_id:
        return f"shipment:{a.shipment_id}"
    if a.centre_id:
        return f"centre:{a.centre_id}"
    if a.examination_id:
        return f"exam:{a.examination_id}"
    return f"device:{a.device_id or 'system'}"


def attach(db: Session, a: CpsAlert) -> CpsIncident | None:
    if a.severity in ("INFO",):
        return None
    k = key_for(a)
    q = select(CpsIncident).where(CpsIncident.correlation_key == k, CpsIncident.status == "OPEN", CpsIncident.updated_at > time.time() - WINDOW_S)
    q = q.where(CpsIncident.scenario_run == a.scenario_run) if a.scenario_run else q.where(CpsIncident.scenario_run.is_(None))
    inc = db.execute(q.order_by(CpsIncident.id.desc()).limit(1)).scalar_one_or_none()
    if inc is None:
        n = db.execute(select(func.count(CpsIncident.id))).scalar_one() + 1
        inc = CpsIncident(code=f"INC-{time.strftime('%Y')}-{n:05d}", title=a.title, severity=a.severity, correlation_key=k,
                          opened_at=time.time(), updated_at=time.time(), scenario_run=a.scenario_run)
        db.add(inc)
        db.flush()
        bus.publish("incident", incident_view(db, inc))
    else:
        inc.updated_at = time.time()
        if SEV.index(a.severity) > SEV.index(inc.severity):
            inc.severity, inc.title = a.severity, a.title
    a.incident_id = inc.id
    return inc


def incident_view(db: Session, inc: CpsIncident, full: bool = False) -> dict:
    from .rules import alert_view

    alerts = db.execute(select(CpsAlert).where(CpsAlert.incident_id == inc.id).order_by(CpsAlert.observed_at)).scalars().all()
    d = {"id": inc.id, "code": inc.code, "title": inc.title, "status": inc.status, "severity": inc.severity, "correlation_key": inc.correlation_key,
         "opened_at": inc.opened_at, "updated_at": inc.updated_at, "alerts": len(alerts), "scenario_run": inc.scenario_run,
         "controls": sorted({a.control for a in alerts}), "source_modes": sorted({a.source_mode for a in alerts}),
         "notes": json.loads(inc.notes_json)}
    if full:
        d["alert_list"] = [alert_view(a) for a in alerts]
    return d


def set_status(db: Session, inc: CpsIncident, status: str, note: str, actor) -> CpsIncident:
    from .. import audit

    if status not in ("OPEN", "CONTAINED", "CLOSED"):
        raise ValueError("bad status")
    notes = json.loads(inc.notes_json)
    notes.append({"at": time.time(), "by": actor.username, "status": status, "note": note[:1000]})
    inc.notes_json, inc.status, inc.updated_at = json.dumps(notes), status, time.time()
    audit.record(db, "cps.incident.status", actor=actor, entity_type="cps_incident", entity_id=inc.code, details={"status": status})
    return inc


STRENGTH_ORDER = {"APPLICATION_AUDIT (hash-chained, witnessed)": 0, "DEVICE_SIGNED_OBSERVATION": 1, "LABORATORY_MEASUREMENT": 2,
                  "SIMULATED_NOT_EVIDENCE": 3, "REJECTED_NOT_EVIDENCE": 4}


def timeline(db: Session, *, examination_id: str | None = None, shipment_id: str | None = None, centre_id: str | None = None,
             incident_id: int | None = None, scenario_run: str | None = None, limit: int = 400) -> list[dict]:
    from .middleware import event_view
    from .rules import alert_view

    items = []
    eq = select(CpsEvent)
    aq = select(CpsAlert)
    if incident_id:
        al = db.execute(select(CpsAlert).where(CpsAlert.incident_id == incident_id)).scalars().all()
        ids = {i for a in al for i in json.loads(a.event_ids_json)}
        eq = eq.where(CpsEvent.event_id.in_(ids) if ids else CpsEvent.id < 0)
        aq = aq.where(CpsAlert.incident_id == incident_id)
    for col_e, col_a, v in ((CpsEvent.examination_id, CpsAlert.examination_id, examination_id), (CpsEvent.shipment_id, CpsAlert.shipment_id, shipment_id),
                            (CpsEvent.centre_id, CpsAlert.centre_id, centre_id), (CpsEvent.scenario_run, CpsAlert.scenario_run, scenario_run)):
        if v:
            eq, aq = eq.where(col_e == v), aq.where(col_a == v)
    for r in db.execute(eq.order_by(CpsEvent.observed_at.desc()).limit(limit)).scalars():
        v = event_view(r)
        items.append({"t": r.observed_at, "received_at": r.received_at, "kind": "DEVICE_EVENT", "type": r.event_type, "source": r.device_id,
                      "source_mode": r.source_mode, "evidentiary_strength": v["evidentiary_strength"], "status": r.verification_status,
                      "title": _event_title(v), "ref": r.event_id, "flags": v["flags"], "evidence_reference": r.evidence_reference})
    for a in db.execute(aq.order_by(CpsAlert.observed_at.desc()).limit(limit)).scalars():
        items.append({"t": a.observed_at, "received_at": a.created_at, "kind": "ALERT", "type": a.rule, "source": a.device_id or "rules",
                      "source_mode": a.source_mode, "evidentiary_strength": a.evidentiary_strength, "status": f"{a.control}/{a.severity}",
                      "title": a.title, "ref": str(a.id), "interpretation": a.interpretation})
    if examination_id and not scenario_run:
        ex = db.execute(select(Exam).where(Exam.code == examination_id)).scalar_one_or_none()
        if ex:
            q = select(AuditEvent).where(or_(AuditEvent.entity_id == str(ex.id), AuditEvent.details.contains(examination_id)))
            for e in db.execute(q.order_by(AuditEvent.seq.desc()).limit(limit)).scalars():
                items.append({"t": float(e.ts), "received_at": float(e.ts), "kind": "APPLICATION", "type": e.event_type, "source": e.actor,
                              "source_mode": "APPLICATION", "evidentiary_strength": "APPLICATION_AUDIT (hash-chained, witnessed)",
                              "status": e.outcome, "title": f"{e.event_type} by {e.actor}", "ref": f"audit#{e.seq}"})
    items.sort(key=lambda x: x["t"])
    return items[-limit:]


def _event_title(v: dict) -> str:
    p = v["payload"]
    t = v["event_type"]
    if t == "RF_DETECTION":
        return f"RF {p['detection']['centre_hz']/1e6:.3f} MHz · {p['classification']['label']} · SNR {p['detection']['snr_db']:.0f} dB" + (" · allowlisted" if p.get("allowlisted") else "")
    if t == "RFID_INVENTORY":
        return f"Inventory at {p.get('location')}: {len(p.get('observations', []))} tag(s)"
    if t == "LOCK_TELEMETRY":
        g = p.get("gnss", {})
        return f"Lock {p.get('door')}/{p.get('lock')} tamper {p.get('tamper_loop')} · GNSS " + (f"{g.get('lat')},{g.get('lon')}" if g.get("fix") else "no fix")
    return f"{t} " + ", ".join(f"{k}={p[k]}" for k in list(p)[:3] if not isinstance(p[k], (dict, list)))
