"""Security interpretation of verified device events -> alerts.

Each alert states its CONTROL type honestly:
  PREVENTED     - the attack was blocked (e.g. a forged event rejected, an unlock refused)
  DETECTED      - the violation happened and was observed (possibly afterwards)
  INVESTIGATIVE - a lead for an investigator; not by itself a security violation
and an evidentiary strength derived from the event's source_mode. No rule accuses a person
or invalidates an examination; RF rules explicitly say RF energy is not content.
"""
from __future__ import annotations

import json
import time

from sqlalchemy import select
from sqlalchemy.orm import Session

from ..models import CpsAlert, CpsEvent, CpsPacket, CpsShipment
from . import bus
from .schema import EVIDENTIARY_STRENGTH

MISSING_ROUNDS = 3  # a registered tag must be absent from this many consecutive rounds before it is "missing"
DUP_EPC_WINDOW_S = 120
MAX_PLAUSIBLE_SPEED_MS = 250 / 3.6
SEV = ["INFO", "LOW", "MEDIUM", "HIGH", "CRITICAL"]

REJECTION_RULES = {
    "REJECTED_BAD_SIGNATURE": ("FORGED_DEVICE_EVENT", "HIGH", "Device event with an invalid signature was rejected"),
    "REJECTED_PAYLOAD_HASH": ("FORGED_DEVICE_EVENT", "HIGH", "Device event whose payload does not match its hash was rejected"),
    "REJECTED_UNKNOWN_DEVICE": ("UNKNOWN_DEVICE", "MEDIUM", "Event from an unenrolled device was rejected"),
    "REJECTED_REPLAY": ("REPLAY_ATTEMPT", "HIGH", "Replayed device event was rejected"),
    "REJECTED_SEQUENCE_CONFLICT": ("SEQUENCE_ATTACK", "HIGH", "Event reusing a sequence number was rejected"),
    "REJECTED_CHAIN_MISMATCH": ("SEQUENCE_ATTACK", "HIGH", "Event breaking the device hash chain was rejected"),
    "REJECTED_EVENT_ID_CONFLICT": ("SEQUENCE_ATTACK", "HIGH", "Event id reused with different content was rejected"),
    "REJECTED_REVOKED_DEVICE": ("REVOKED_DEVICE_ACTIVE", "HIGH", "Revoked device credential is still being used"),
    "REJECTED_SOURCE_MODE": ("SOURCE_MODE_VIOLATION", "HIGH", "Device tried to report data with a source mode it is not enrolled for"),
    "REJECTED_DEVICE_TYPE": ("SOURCE_MODE_VIOLATION", "MEDIUM", "Device reported events for a different device type"),
}


def _alert(db: Session, row: CpsEvent | None, *, rule: str, severity: str, control: str, title: str, detail: str = "",
           interpretation: str = "", scenario_run=None, source_mode: str | None = None, strength: str | None = None, extra_ids=(),
           device_id: str | None = None, shipment_id: str | None = None, examination_id: str | None = None, observed_at: float | None = None) -> CpsAlert:
    sm = source_mode or (row.source_mode if row else "SIMULATED")
    a = CpsAlert(rule=rule, severity=severity, control=control, title=title[:200], detail=detail, interpretation=interpretation,
                 evidentiary_strength=strength or (EVIDENTIARY_STRENGTH.get(sm, "UNKNOWN") if row is None or row.verification_status.startswith("ACCEPTED")
                                                   else "REJECTED_INPUT_RECORDED"),
                 source_mode=sm, device_id=row.device_id if row else device_id, examination_id=row.examination_id if row else examination_id,
                 shipment_id=row.shipment_id if row else shipment_id, centre_id=row.centre_id if row else None,
                 event_ids_json=json.dumps(([row.event_id] if row else []) + list(extra_ids)),
                 observed_at=row.observed_at if row else (observed_at or time.time()), created_at=time.time(), scenario_run=scenario_run)
    db.add(a)
    db.flush()
    from .correlate import attach

    attach(db, a)
    bus.publish("alert", alert_view(a))
    return a


def alert_view(a: CpsAlert) -> dict:
    return {"id": a.id, "rule": a.rule, "severity": a.severity, "control": a.control, "title": a.title, "detail": a.detail,
            "interpretation": a.interpretation, "evidentiary_strength": a.evidentiary_strength, "source_mode": a.source_mode,
            "device_id": a.device_id, "examination_id": a.examination_id, "shipment_id": a.shipment_id, "centre_id": a.centre_id,
            "event_ids": json.loads(a.event_ids_json), "observed_at": a.observed_at, "created_at": a.created_at, "incident_id": a.incident_id,
            "scenario_run": a.scenario_run}


def _recent(db, rule: str, key_field, key, run, within_s: float) -> bool:
    q = select(CpsAlert.id).where(CpsAlert.rule == rule, key_field == key, CpsAlert.created_at > time.time() - within_s)
    q = q.where(CpsAlert.scenario_run == run) if run else q.where(CpsAlert.scenario_run.is_(None))
    return db.execute(q.limit(1)).first() is not None


def _delay_note(row: CpsEvent) -> str:
    lag = row.received_at - row.observed_at
    return f" Reported {lag:.0f}s after it occurred (delivered late) - detected after the fact, not in real time." if lag > 120 else ""


def evaluate(db: Session, row: CpsEvent, scenario_run: str | None = None) -> list[dict]:
    st = row.verification_status
    out: list[CpsAlert] = []
    if st in REJECTION_RULES:
        rule, sev, title = REJECTION_RULES[st]
        # One alert per device and rule per minute; every rejected event is still stored as evidence.
        q = select(CpsAlert.id).where(CpsAlert.rule == rule, CpsAlert.device_id == row.device_id, CpsAlert.created_at > time.time() - 60)
        q = q.where(CpsAlert.scenario_run == scenario_run) if scenario_run else q.where(CpsAlert.scenario_run.is_(None))
        if db.execute(q.limit(1)).first() is not None:
            return []
        out.append(_alert(db, row, rule=rule, severity=sev, control="PREVENTED", title=f"{title} ({row.device_id})",
                          detail="; ".join(json.loads(row.flags_json)),
                          interpretation="The event was stored as rejected input and had no effect on custody state.", scenario_run=scenario_run))
        return [alert_view(a) for a in out]
    if not st.startswith("ACCEPTED"):
        return []
    p = json.loads(row.payload_json)
    fn = HANDLERS.get(row.event_type)
    if fn:
        out.extend(fn(db, row, p, scenario_run) or [])
    return [alert_view(a) for a in out]


# ------------------------------------------------------------------ handlers
def _rf_detection(db, row, p, run):
    if p.get("allowlisted"):
        return []
    d = p["detection"]
    an = p.get("anomaly") or {}
    # One alert per device and band per minute; every detection event is still stored and signed.
    q = select(CpsAlert.id).where(CpsAlert.rule == "RF_UNEXPECTED_ACTIVITY", CpsAlert.device_id == row.device_id,
                                  CpsAlert.title.contains(f"({p['band']})"), CpsAlert.created_at > time.time() - 60)
    q = q.where(CpsAlert.scenario_run == run) if run else q.where(CpsAlert.scenario_run.is_(None))
    if db.execute(q.limit(1)).first() is not None:
        return []
    sev = "LOW" if d["snr_db"] < 10 else "MEDIUM"
    return [_alert(db, row, rule="RF_UNEXPECTED_ACTIVITY", severity=sev, control="DETECTED",
                   title=f"Unexpected RF activity at {d['centre_hz']/1e6:.3f} MHz ({p['band']})",
                   detail=f"{p['classification']['label']} ({p['classification']['method']}), occupied BW {d['occupied_bw_hz']/1e3:.1f} kHz, "
                          f"SNR {d['snr_db']:.1f} dB, {d['power_dbfs']:.1f} dBFS" + (f", est. {d['power_dbm_est']} dBm" if d.get("power_dbm_est") is not None else "")
                          + (f"; anomaly score {an.get('score')}" if an.get("score") is not None else ""),
                   interpretation="An unregistered emission was observed in a monitored band. RF energy is not evidence that examination "
                                  "content was transmitted, nor of who operated the emitter. Corroborate with custody and CCTV records." + _delay_note(row),
                   scenario_run=run)]


def _floor_raised(db, row, p, run):
    return [_alert(db, row, rule="RF_FLOOR_RAISED", severity="MEDIUM", control="DETECTED",
                   title=f"Noise floor raised {p['rise_db']:.0f} dB across {p['band']} tile {p['tile_centre_hz']/1e6:.1f} MHz",
                   interpretation="Broadband energy (a wideband transmitter, interference or a local fault) covers the tile. Weaker signals in "
                                  "the tile can no longer be detected. This is not evidence of intent.", scenario_run=run)]


def _sdr_status(db, row, p, run):
    if p.get("state") == "DISCONNECTED":
        return [_alert(db, row, rule="SENSOR_OFFLINE", severity="MEDIUM", control="DETECTED", title=f"RF sensor {row.device_id} disconnected",
                       detail=p.get("reason", ""), interpretation="The spectrum was NOT monitored while the sensor was offline (coverage gap).",
                       scenario_run=run)]
    return []


def _sdr_fault(db, row, p, run):
    if _recent(db, "SENSOR_DEGRADED", CpsAlert.device_id, row.device_id, run, 600):
        return []
    return [_alert(db, row, rule="SENSOR_DEGRADED", severity="LOW", control="DETECTED", title=f"RF capture degraded: {p.get('fault')}",
                   detail=json.dumps(p.get("quality", {}).get("issues", [])), interpretation="Samples were lost; detection probability was reduced.",
                   scenario_run=run)]


def _rfid_inventory(db, row, p, run):
    out = []
    seen = {o["epc"]: o for o in p.get("observations", [])}
    reg = db.execute(select(CpsPacket).where(CpsPacket.epc.in_(list(seen)) if seen else CpsPacket.id < 0)).scalars().all()
    by_epc = {r.epc: r for r in reg}
    for epc, o in seen.items():
        r = by_epc.get(epc)
        if r and r.tid and o.get("tid") and o["tid"] != r.tid and not _recent(db, "RFID_CLONE_SUSPECTED", CpsAlert.detail, epc, run, 3600):
            out.append(_alert(db, row, rule="RFID_CLONE_SUSPECTED", severity="HIGH", control="DETECTED",
                              title=f"Tag {epc[:12]}… reports an unexpected TID", detail=epc,
                              interpretation="The EPC matches a registered packet but the chip TID does not. EPCs are identifiers, not proof: "
                                             "this indicates a cloned or substituted tag. Inspect the packet physically.", scenario_run=run))
        # Same EPC at another location recently -> duplicate identity
        other = db.execute(select(CpsEvent).where(CpsEvent.event_type == "RFID_INVENTORY", CpsEvent.device_id != row.device_id,
                                                  CpsEvent.verification_status.like("ACCEPTED%"), CpsEvent.observed_at > row.observed_at - DUP_EPC_WINDOW_S,
                                                  CpsEvent.payload_json.contains(epc)).limit(1)).scalar_one_or_none()
        if other:
            loc_a, loc_b = json.loads(other.payload_json).get("location"), p.get("location")
            if loc_a != loc_b and not _recent(db, "RFID_DUPLICATE_EPC", CpsAlert.detail, epc, run, 3600):
                out.append(_alert(db, row, rule="RFID_DUPLICATE_EPC", severity="HIGH", control="DETECTED",
                                  title=f"Same EPC seen at two places within {DUP_EPC_WINDOW_S}s", detail=epc,
                                  interpretation=f"EPC observed at '{loc_a}' and '{loc_b}'. One physical packet cannot be in both places: "
                                                 "at least one tag is a clone. Neither observation is trusted until inspected.",
                                  scenario_run=run, extra_ids=[other.event_id]))
    # Missing registered packets (absent for MISSING_ROUNDS consecutive rounds at the reader covering the shipment)
    if row.shipment_id:
        expected = db.execute(select(CpsPacket).where(CpsPacket.shipment_id == row.shipment_id)).scalars().all()
        last = db.execute(select(CpsEvent).where(CpsEvent.device_id == row.device_id, CpsEvent.event_type == "RFID_INVENTORY",
                                                 CpsEvent.verification_status.like("ACCEPTED%"))
                          .order_by(CpsEvent.sequence_number.desc()).limit(MISSING_ROUNDS)).scalars().all()
        if len(last) >= MISSING_ROUNDS:
            seen_any = set()
            for e in last:
                seen_any |= {o["epc"] for o in json.loads(e.payload_json).get("observations", [])}
            for pk in expected:
                if pk.epc not in seen_any and pk.status not in ("MISSING", "DELIVERED") and not _recent(db, "RFID_MISSING_PACKET", CpsAlert.detail, pk.epc, run, 3600):
                    out.append(_alert(db, row, rule="RFID_MISSING_PACKET", severity="HIGH", control="DETECTED",
                                      title=f"Packet for {pk.centre_id} (booklets {pk.booklet_from}-{pk.booklet_to}) not read in {MISSING_ROUNDS} rounds",
                                      detail=pk.epc, interpretation="The packet's tag was not observed. Causes include removal, tag damage, "
                                                                    "shielding or reader fault - physical count required.", scenario_run=run))
    return out


def _rfid_tamper(db, row, p, run):
    if p.get("state") != "BROKEN":
        return []
    return [_alert(db, row, rule="PACKET_TAMPERED", severity="CRITICAL", control="DETECTED",
                   title=f"Tamper loop broken on packet {str(p.get('epc'))[:12]}…", detail=json.dumps(p),
                   interpretation="The packet's tamper-evident seal circuit opened. Treat the packet's contents as potentially exposed; "
                                  "the examination authority decides on contingency papers." + _delay_note(row), scenario_run=run)]


def _reader_status(db, row, p, run):
    if p.get("ok", True):
        return []
    return [_alert(db, row, rule="READER_FAILURE", severity="MEDIUM", control="DETECTED", title=f"RFID reader {row.device_id} not responding",
                   detail=p.get("error", ""), interpretation="Custody is unobserved at this location until the reader recovers.", scenario_run=run)]


def _page_scan(db, row, p, run):
    from .custody import lookup_page

    r = lookup_page(db, p.get("serial", ""), claimed=p.get("claimed") or {})
    if r["result"] == "MATCH":
        return []
    rule = {"UNREGISTERED": "UNREGISTERED_PAGE", "CONTEXT_MISMATCH": "PAGE_SUBSTITUTION", "SIGNATURE_INVALID": "CUSTODY_REGISTRY_TAMPER"}[r["result"]]
    return [_alert(db, row, rule=rule, severity="HIGH", control="DETECTED", title=f"Page serial check failed: {r['result']}",
                   detail=json.dumps({k: r.get(k) for k in ("serial", "mismatches")}), interpretation=r["interpretation"], scenario_run=run)]


def _lock_telemetry(db, row, p, run):
    from .transit import distance_to_route_m

    out = []
    sh = db.execute(select(CpsShipment).where(CpsShipment.shipment_id == row.shipment_id)).scalar_one_or_none() if row.shipment_id else None
    g = p.get("gnss", {})
    if not g.get("fix"):
        if not _recent(db, "GNSS_UNAVAILABLE", CpsAlert.shipment_id, row.shipment_id, run, 900):
            out.append(_alert(db, row, rule="GNSS_UNAVAILABLE", severity="MEDIUM", control="DETECTED", title=f"Shipment {row.shipment_id}: no GNSS fix",
                              interpretation="Position is unknown. Could be a tunnel, jamming or a fault. Custody continues to rely on the lock, "
                                             "tamper loop and RFID checkpoints, not on GPS.", scenario_run=run))
        return out
    pos = (g["lat"], g["lon"])
    if sh:
        route = json.loads(sh.route_json)
        dev = distance_to_route_m(pos, route["waypoints"])
        if dev > route.get("corridor_m", 1000) and not _recent(db, "ROUTE_DEVIATION", CpsAlert.shipment_id, row.shipment_id, run, 900):
            out.append(_alert(db, row, rule="ROUTE_DEVIATION", severity="HIGH", control="DETECTED",
                              title=f"Shipment {row.shipment_id} is {dev/1000:.1f} km off its approved route",
                              detail=f"corridor {route.get('corridor_m', 1000)} m; GNSS position (unverified) {pos}",
                              interpretation="Reported GNSS position is outside the corridor. GNSS can be spoofed; confirm with the escort "
                                             "and the next RFID checkpoint before acting." + _delay_note(row), scenario_run=run))
    prevs = db.execute(select(CpsEvent).where(CpsEvent.device_id == row.device_id, CpsEvent.event_type == "LOCK_TELEMETRY",
                                              CpsEvent.sequence_number < row.sequence_number, CpsEvent.verification_status.like("ACCEPTED%"))
                       .order_by(CpsEvent.sequence_number.desc()).limit(20)).scalars().all()
    # Compare with the last fix that existed (a jump right after a GNSS outage is the classic spoofing pattern).
    prev = next((e for e in prevs if json.loads(e.payload_json).get("gnss", {}).get("fix")), None)
    if prev:
        pp = json.loads(prev.payload_json)
        pg = pp["gnss"]
        dt = (p.get("sim_time_s") or row.observed_at) - (pp.get("sim_time_s") or prev.observed_at)
        if dt > 0:
            from .transit import haversine_m

            v = haversine_m((pg["lat"], pg["lon"]), pos) / dt
            if v > MAX_PLAUSIBLE_SPEED_MS and not _recent(db, "LOCATION_INCONSISTENT", CpsAlert.shipment_id, row.shipment_id, run, 900):
                out.append(_alert(db, row, rule="LOCATION_INCONSISTENT", severity="HIGH", control="DETECTED",
                                  title=f"Shipment {row.shipment_id}: implausible position jump ({v*3.6:.0f} km/h)",
                                  interpretation="Consecutive GNSS fixes imply an impossible speed - consistent with GNSS spoofing or a "
                                                 "receiver fault. The reported position must not be trusted.", scenario_run=run, extra_ids=[prev.event_id]))
    if p.get("battery_pct_sim", 100) < 15 and not _recent(db, "LOCK_BATTERY_LOW", CpsAlert.shipment_id, row.shipment_id, run, 3600):
        out.append(_alert(db, row, rule="LOCK_BATTERY_LOW", severity="LOW", control="DETECTED", title=f"Lock battery low on {row.shipment_id}",
                          interpretation="Telemetry may stop; the mechanical lock and tamper loop remain.", scenario_run=run))
    if p.get("power") == "FAILED" and not _recent(db, "LOCK_POWER_FAILURE", CpsAlert.shipment_id, row.shipment_id, run, 3600):
        out.append(_alert(db, row, rule="LOCK_POWER_FAILURE", severity="MEDIUM", control="DETECTED", title=f"Lock on {row.shipment_id} on backup power",
                          interpretation="Main power lost. The lock fails secure (stays locked); telemetry continues on the backup cell.", scenario_run=run))
    return out


def _lock_refused(db, row, p, run):
    return [_alert(db, row, rule="UNAUTHORIZED_UNLOCK_ATTEMPT", severity="HIGH", control="PREVENTED",
                   title=f"Unlock refused on {row.shipment_id}: {p.get('reason')}",
                   interpretation="The lock verified the authorisation offline and refused it. The trunk stayed closed.", scenario_run=run)]


def _lock_opened(db, row, p, run):
    if p.get("authorized"):
        return []
    return [_alert(db, row, rule="UNAUTHORIZED_OPENING", severity="CRITICAL", control="DETECTED",
                   title=f"Trunk {row.shipment_id} opened without authorisation", detail=json.dumps(p),
                   interpretation="The door opened with the tamper loop broken (forced entry). Contents must be treated as exposed." + _delay_note(row),
                   scenario_run=run)]


def _edge_link(db, row, p, run):
    if p.get("state") != "RESTORED":
        return []
    return [_alert(db, row, rule="CONNECTIVITY_LOSS", severity="LOW" if p.get("outage_s", 0) < 300 else "MEDIUM", control="DETECTED",
                   title=f"Link from {row.device_id} was down {p.get('outage_s', 0):.0f}s via {p.get('transport')}",
                   detail=json.dumps(p), interpretation="Events from this period were buffered and delivered late; real-time response was not possible "
                                                        "during the outage. Buffered events were verified on arrival.", scenario_run=run)]


def app_alert(db, *, title: str, detail: dict, examination_id: str | None, run=None):
    """Application-layer control outcome (Ghost Paper release/investigation guards)."""
    return _alert(db, None, rule="SEALED_EXAM_ACCESS_DENIED", severity="HIGH", control="PREVENTED", title=title, detail=json.dumps(detail),
                  interpretation="Ghost Paper's release controls refused the request; no examination content was disclosed.",
                  scenario_run=run, source_mode="PHYSICAL", strength="APPLICATION_ENFORCED", examination_id=examination_id,
                  device_id="ghostpaper-api")


def _access(db, row, p, run):
    return [_alert(db, row, rule="SEALED_EXAM_ACCESS_DENIED", severity="HIGH", control="PREVENTED", title=p.get("title", "Access to sealed examination refused"),
                   detail=json.dumps(p), interpretation="Ghost Paper's release controls refused the request; no examination content was disclosed.",
                   scenario_run=run, strength="APPLICATION_ENFORCED")]


HANDLERS = {
    "RF_DETECTION": _rf_detection, "RF_FLOOR_RAISED": _floor_raised, "SDR_STATUS": _sdr_status, "SDR_FAULT": _sdr_fault, "RFID_INVENTORY": _rfid_inventory,
    "RFID_TAMPER": _rfid_tamper, "RFID_READER_STATUS": _reader_status, "PAGE_SERIAL_SCAN": _page_scan, "LOCK_TELEMETRY": _lock_telemetry,
    "LOCK_UNLOCK_REFUSED": _lock_refused, "LOCK_OPENED": _lock_opened, "EDGE_LINK": _edge_link, "APP_ACCESS_DENIED": _access,
}


def check_liveness(db: Session, now: float | None = None, silent_after_s: float = 300, scenario_run: str | None = None) -> list[dict]:
    """Alert on enrolled, active devices that have gone silent (missing heartbeats)."""
    from ..models import CpsDevice

    now = now or time.time()
    out = []
    q = select(CpsDevice).where(CpsDevice.status == "ACTIVE", CpsDevice.last_seen_at.is_not(None), CpsDevice.last_seen_at < now - silent_after_s)
    q = q.where(CpsDevice.scenario_run == scenario_run) if scenario_run else q.where(CpsDevice.scenario_run.is_(None))
    for d in db.execute(q).scalars():
        # one alert per silence episode (an alert raised after the device was last seen covers this episode)
        if db.execute(select(CpsAlert.id).where(CpsAlert.rule == "DEVICE_SILENT", CpsAlert.device_id == d.device_id,
                                                CpsAlert.observed_at >= d.last_seen_at).limit(1)).first():
            continue
        last = db.execute(select(CpsEvent).where(CpsEvent.device_id == d.device_id, CpsEvent.verification_status.like("ACCEPTED%"))
                          .order_by(CpsEvent.sequence_number.desc()).limit(1)).scalar_one_or_none()
        if last is not None and last.event_type == "SDR_STATUS" and json.loads(last.payload_json).get("state") == "STOPPED":
            continue  # stopped deliberately by an operator (recorded in the audit log), not silent
        a = _alert(db, None, rule="DEVICE_SILENT", severity="MEDIUM", control="DETECTED", title=f"{d.device_id} silent for {now - d.last_seen_at:.0f}s",
                   interpretation="No events received. The device, its power or its link may have failed; observations from it are unavailable.",
                   scenario_run=scenario_run, source_mode=d.source_mode, device_id=d.device_id,
                   shipment_id=json.loads(d.meta_json or "{}").get("shipment_id"), observed_at=now)
        out.append(alert_view(a))
    return out
