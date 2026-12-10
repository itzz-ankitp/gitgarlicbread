"""Device middleware: enrolment, credential verification, signature validation, replay
and duplicate suppression, sequence validation, revocation, storage and audit integration.

Fail-closed: anything that cannot be verified is stored as REJECTED_* (kept as evidence),
never as an observation. Historical rows are never rewritten.
"""
from __future__ import annotations

import json
import secrets
import time

from sqlalchemy import select
from sqlalchemy.orm import Session

from .. import audit
from ..crypto.primitives import b64d, ed25519_verify
from ..models import CpsDevice, CpsEvent
from . import bus
from .devices import enrollment_statement
from .schema import EVIDENTIARY_STRENGTH, DeviceEvent, DeviceType, SourceMode, TrustedTime, payload_hash

DELAY_FLAG_S = 120  # observed -> received later than this is flagged DELAYED
CLOCK_AHEAD_S = 30  # observed_at in the future by more than this is flagged CLOCK_AHEAD
REPLAY_AFTER_S = 300  # a duplicate arriving this long after the original is treated as a suspected replay
MAX_PAYLOAD_BYTES = 64 * 1024

_enroll_nonces: dict[str, float] = {}
# Rejected input is always STORED (evidence), but its audit record is throttled per (device, status) so a flood of
# junk on the open ingest endpoint cannot multiply into audit-log growth. Per process; the summary carries the count.
_reject_audit: dict[tuple, list] = {}
REJECT_AUDIT_WINDOW_S = 60


class DeviceError(Exception):
    def __init__(self, code: str, msg: str, status: int = 400):
        super().__init__(msg)
        self.code, self.msg, self.status = code, msg, status


# ------------------------------------------------------------------ enrolment
def enrollment_nonce() -> str:
    n = secrets.token_hex(16)
    now = time.time()
    for k, t in list(_enroll_nonces.items()):
        if t < now:
            _enroll_nonces.pop(k, None)
    _enroll_nonces[n] = now + 600
    return n


def enrol_device(db: Session, *, device_id: str, device_type: str, source_mode: str, ed25519_pk: str,
                 nonce: str | None = None, proof: str | None = None, centre_code: str | None = None, location: str = "",
                 actor=None, meta: dict | None = None, scenario_run: str | None = None, require_proof: bool = True) -> CpsDevice:
    if device_type not in DeviceType.__members__:
        raise DeviceError("BAD_TYPE", f"unknown device type {device_type}")
    if source_mode not in SourceMode.__members__:
        raise DeviceError("BAD_MODE", f"unknown source mode {source_mode}")
    try:
        pk = b64d(ed25519_pk)
        if len(pk) != 32:
            raise ValueError
    except Exception:
        raise DeviceError("BAD_KEY", "ed25519_pk must be a 32-byte base64 public key")
    if require_proof:
        # Proof of possession over a server nonce: the enroller must hold the private key.
        if not nonce or _enroll_nonces.pop(nonce, 0) < time.time():
            raise DeviceError("BAD_NONCE", "enrolment nonce missing, unknown or expired")
        if not proof or not ed25519_verify(pk, enrollment_statement(device_id, device_type, source_mode, ed25519_pk, nonce), b64d(proof)):
            raise DeviceError("BAD_PROOF", "enrolment proof-of-possession signature does not verify")
    if db.execute(select(CpsDevice).where(CpsDevice.device_id == device_id)).scalar_one_or_none():
        raise DeviceError("EXISTS", f"device {device_id} already enrolled (revoke and enrol a new id to rotate)", 409)
    if db.execute(select(CpsDevice).where(CpsDevice.ed25519_pk == ed25519_pk)).scalar_one_or_none():
        raise DeviceError("KEY_REUSED", "this public key is already bound to another device", 409)
    d = CpsDevice(device_id=device_id, device_type=device_type, source_mode=source_mode, ed25519_pk=ed25519_pk,
                  centre_code=centre_code, location=location, enrolled_by=getattr(actor, "username", None) or "system",
                  meta_json=json.dumps(meta or {}), scenario_run=scenario_run)
    db.add(d)
    db.flush()
    audit.record(db, "cps.device.enrolled", actor=actor, entity_type="cps_device", entity_id=device_id,
                 details={"type": device_type, "source_mode": source_mode, "scenario_run": scenario_run})
    return d


def revoke_device(db: Session, device_id: str, reason: str, actor=None) -> CpsDevice:
    d = db.execute(select(CpsDevice).where(CpsDevice.device_id == device_id)).scalar_one_or_none()
    if not d:
        raise DeviceError("UNKNOWN_DEVICE", "no such device", 404)
    if d.status != "REVOKED":
        d.status, d.revoked_at, d.revoke_reason = "REVOKED", int(time.time()), reason[:200]
        audit.record(db, "cps.device.revoked", actor=actor, entity_type="cps_device", entity_id=device_id, details={"reason": reason})
    return d


# ------------------------------------------------------------------ ingest
def _row(ev: DeviceEvent, status: str, flags: list[str], received: float, transport: str, scenario_run: str | None, ev_hash: str) -> CpsEvent:
    return CpsEvent(
        event_id=str(ev.event_id)[:64], event_type=str(ev.event_type)[:40], device_id=str(ev.device_id)[:64],
        device_type=str(ev.device_type)[:24], examination_id=ev.examination_id, shipment_id=ev.shipment_id, centre_id=ev.centre_id,
        source_mode=str(ev.source_mode)[:20], observed_at=float(ev.observed_at), received_at=received,
        trusted_time_status=str(ev.trusted_time_status)[:24], sequence_number=int(ev.sequence_number),
        previous_event_hash=str(ev.previous_event_hash)[:64], payload_json=json.dumps(ev.payload, sort_keys=True),
        payload_hash=str(ev.payload_hash)[:64], evidence_reference=ev.evidence_reference, signature=str(ev.signature)[:100],
        event_hash=ev_hash, verification_status=status, flags_json=json.dumps(flags), transport=transport[:24], scenario_run=scenario_run,
    )


def event_view(r: CpsEvent) -> dict:
    return {"id": r.id, "event_id": r.event_id, "event_type": r.event_type, "device_id": r.device_id, "device_type": r.device_type,
            "examination_id": r.examination_id, "shipment_id": r.shipment_id, "centre_id": r.centre_id, "source_mode": r.source_mode,
            "evidentiary_strength": EVIDENTIARY_STRENGTH.get(r.source_mode, "UNKNOWN") if r.verification_status.startswith("ACCEPTED") else "REJECTED_NOT_EVIDENCE",
            "observed_at": r.observed_at, "received_at": r.received_at, "trusted_time_status": r.trusted_time_status,
            "sequence_number": r.sequence_number, "previous_event_hash": r.previous_event_hash, "payload": json.loads(r.payload_json),
            "payload_hash": r.payload_hash, "evidence_reference": r.evidence_reference, "event_hash": r.event_hash,
            "verification_status": r.verification_status, "flags": json.loads(r.flags_json), "transport": r.transport,
            "scenario_run": r.scenario_run}


def ingest(db: Session, raw: dict | DeviceEvent, *, transport: str = "DIRECT", scenario_run: str | None = None,
           received_at: float | None = None, run_rules: bool = True) -> dict:
    """Verify and store one event. Returns {status, flags, event, alerts}."""
    received = received_at if received_at is not None else time.time()
    try:
        ev = raw if isinstance(raw, DeviceEvent) else DeviceEvent.from_dict(raw)
        if len(json.dumps(ev.payload)) > MAX_PAYLOAD_BYTES:
            raise ValueError("payload too large")
    except Exception as ex:
        audit.record(db, "cps.event.malformed", actor_label="device-middleware", entity_type="cps_event", outcome="REJECTED",
                     details={"error": str(ex)[:200], "transport": transport})
        return {"status": "REJECTED_MALFORMED", "flags": [str(ex)[:200]], "event": None, "alerts": []}
    ev_hash = ev.event_hash()
    status, flags = _verify(db, ev, ev_hash, received)
    row = _row(ev, status, flags, received, transport, scenario_run, ev_hash)
    db.add(row)
    db.flush()
    alerts = []
    if run_rules:
        from . import rules

        alerts = rules.evaluate(db, row, scenario_run=scenario_run)
    if not status.startswith("ACCEPTED") and status != "DUPLICATE_SUPPRESSED":
        k = (str(ev.device_id)[:64], status)
        last, suppressed = _reject_audit.get(k, [0.0, 0])
        if time.time() - last >= REJECT_AUDIT_WINDOW_S:
            audit.record(db, "cps.event.rejected", actor_label="device-middleware", entity_type="cps_event", entity_id=ev.event_id[:64],
                         outcome="REJECTED", details={"status": status, "device_id": ev.device_id[:64], "seq": ev.sequence_number,
                                                      "scenario_run": scenario_run, "similar_rejections_not_individually_audited": suppressed})
            _reject_audit[k] = [time.time(), 0]
        else:
            _reject_audit[k] = [last, suppressed + 1]
    view = event_view(row)
    bus.publish("event", view)
    return {"status": status, "flags": flags, "event": view, "alerts": alerts}


def _verify(db: Session, ev: DeviceEvent, ev_hash: str, received: float) -> tuple[str, list[str]]:
    flags: list[str] = []
    dev = db.execute(select(CpsDevice).where(CpsDevice.device_id == ev.device_id)).scalar_one_or_none()
    if not dev:
        return "REJECTED_UNKNOWN_DEVICE", ["device is not enrolled"]
    # Signature first: nothing else in an unauthenticated event is trustworthy.
    if payload_hash(ev.payload) != ev.payload_hash:
        return "REJECTED_PAYLOAD_HASH", ["payload does not match payload_hash"]
    try:
        sig_ok = ed25519_verify(b64d(dev.ed25519_pk), ev.signed_message(), b64d(ev.signature))
    except Exception:
        sig_ok = False
    if not sig_ok:
        return "REJECTED_BAD_SIGNATURE", ["signature does not verify under the enrolled device key"]
    if dev.status == "REVOKED":
        return "REJECTED_REVOKED_DEVICE", [f"device credential revoked at {dev.revoked_at}: {dev.revoke_reason}"]
    if ev.device_type != dev.device_type:
        return "REJECTED_DEVICE_TYPE", [f"event claims {ev.device_type}, device enrolled as {dev.device_type}"]
    allowed = {dev.source_mode} | ({"HARDWARE_IN_LOOP"} if dev.source_mode == "PHYSICAL" else set())
    if ev.source_mode not in allowed:
        return "REJECTED_SOURCE_MODE", [f"device enrolled as {dev.source_mode} may not report {ev.source_mode} data"]
    # Duplicates / replays (same event id already accepted).
    prior = db.execute(select(CpsEvent).where(CpsEvent.device_id == ev.device_id, CpsEvent.event_id == ev.event_id,
                                              CpsEvent.verification_status.like("ACCEPTED%")).limit(1)).scalar_one_or_none()
    if prior:
        if prior.event_hash != ev_hash:
            return "REJECTED_EVENT_ID_CONFLICT", ["event id reused with different content"]
        if received - prior.received_at > REPLAY_AFTER_S:
            return "REJECTED_REPLAY", [f"identical event first received {received - prior.received_at:.0f}s earlier"]
        return "DUPLICATE_SUPPRESSED", ["identical event already stored (at-least-once delivery)"]
    # Sequence / chain validation.
    same_seq = db.execute(select(CpsEvent).where(CpsEvent.device_id == ev.device_id, CpsEvent.sequence_number == ev.sequence_number,
                                                 CpsEvent.verification_status.like("ACCEPTED%")).limit(1)).scalar_one_or_none()
    if same_seq:
        return "REJECTED_SEQUENCE_CONFLICT", [f"sequence {ev.sequence_number} already used by event {same_seq.event_id[:12]} (fork or replay)"]
    if ev.sequence_number <= 0:
        return "REJECTED_SEQUENCE_CONFLICT", ["sequence numbers start at 1"]
    if ev.sequence_number > dev.last_seq:
        if ev.sequence_number == dev.last_seq + 1:
            if dev.last_seq and ev.previous_event_hash != dev.last_event_hash:
                return "REJECTED_CHAIN_MISMATCH", ["previous_event_hash does not match the device's last event (fork)"]
        else:
            flags.append(f"GAP: {ev.sequence_number - dev.last_seq - 1} event(s) not yet received")
    else:
        flags.append("OUT_OF_ORDER: delivered after a later event")
        pred = db.execute(select(CpsEvent).where(CpsEvent.device_id == ev.device_id, CpsEvent.sequence_number == ev.sequence_number - 1,
                                                 CpsEvent.verification_status.like("ACCEPTED%")).limit(1)).scalar_one_or_none()
        if pred and pred.event_hash != ev.previous_event_hash:
            return "REJECTED_CHAIN_MISMATCH", ["previous_event_hash does not match the stored predecessor"]
        succ = db.execute(select(CpsEvent).where(CpsEvent.device_id == ev.device_id, CpsEvent.sequence_number == ev.sequence_number + 1,
                                                 CpsEvent.verification_status.like("ACCEPTED%")).limit(1)).scalar_one_or_none()
        if succ and succ.previous_event_hash != ev_hash:
            return "REJECTED_CHAIN_MISMATCH", ["stored successor does not chain to this event"]
    # Time quality (flags only; the server clock is the reference for received_at).
    if received - ev.observed_at > DELAY_FLAG_S:
        flags.append(f"DELAYED: observed {received - ev.observed_at:.0f}s before receipt")
    if ev.observed_at - received > CLOCK_AHEAD_S:
        flags.append(f"CLOCK_AHEAD: device clock {ev.observed_at - received:.0f}s ahead of server")
    if ev.trusted_time_status not in TrustedTime.__members__ or ev.trusted_time_status == "UNKNOWN":
        flags.append("UNTRUSTED_TIME: device time source unknown")
    if ev.sequence_number > dev.last_seq:
        dev.last_seq, dev.last_event_hash = ev.sequence_number, ev_hash
    dev.last_seen_at = int(received)
    return ("ACCEPTED_FLAGGED" if flags else "ACCEPTED"), flags
