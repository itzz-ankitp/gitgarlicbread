"""Tamper-evident audit log.

* Every event is hash-chained: h_n = SHA256(h_{n-1} || canonical(event_n)).
* Periodic checkpoints sign (seq, head) with the audit key (KMS-held) AND are
  timestamped by the independent time beacon, which keeps its own witness log.
  An administrator with full DB write access can recompute the chain, but
  cannot forge the audit-key signature or the beacon's independent receipt for
  an earlier head, so a silent rewrite of history before the latest checkpoint
  is detectable. Events after the latest checkpoint are only protected by the
  chain (residual risk, documented in THREAT_MODEL.md).
"""
from __future__ import annotations

import json
import logging
import struct

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from .crypto.primitives import b64d, b64e, canonical_json, ed25519_verify, sha256, sha256_hex
from .keystore import get_keystore
from .models import AuditCheckpoint, AuditEvent, now

log = logging.getLogger("ghostpaper.audit")
GENESIS = "0" * 64
CHECKPOINT_EVERY = 50


def _event_hash(prev: str, ev: dict) -> str:
    return sha256_hex(bytes.fromhex(prev), canonical_json(ev))


def _payload(e: AuditEvent) -> dict:
    return {
        "seq": e.seq,
        "ts": e.ts,
        "actor_id": e.actor_id,
        "actor": e.actor,
        "event_type": e.event_type,
        "entity_type": e.entity_type,
        "entity_id": e.entity_id,
        "outcome": e.outcome,
        "details": json.loads(e.details),
    }


def record(
    db: Session,
    event_type: str,
    *,
    actor=None,
    actor_label: str | None = None,
    entity_type: str = "",
    entity_id="",
    outcome: str = "SUCCESS",
    details: dict | None = None,
) -> AuditEvent:
    """Append an event within the caller's transaction (mutating requests are
    serialised by the write-lock middleware; seq is also a primary key)."""
    last = db.execute(select(AuditEvent).order_by(AuditEvent.seq.desc()).limit(1)).scalar_one_or_none()
    seq = (last.seq + 1) if last else 1
    prev = last.hash if last else GENESIS
    e = AuditEvent(
        seq=seq,
        ts=now(),
        actor_id=getattr(actor, "id", None),
        actor=actor_label or getattr(actor, "username", None) or "system",
        event_type=event_type,
        entity_type=entity_type,
        entity_id=str(entity_id),
        outcome=outcome,
        details=json.dumps(details or {}, sort_keys=True, default=str),
    )
    e.hash = _event_hash(prev, _payload(e))
    e.prev_hash = prev
    db.add(e)
    db.flush()
    if seq % CHECKPOINT_EVERY == 0:
        checkpoint(db)
    return e


def checkpoint_message(seq: int, head: str) -> bytes:
    return b"GP-AUDIT-CKPT-v1" + struct.pack(">Q", seq) + bytes.fromhex(head)


def checkpoint(db: Session, beacon=None) -> AuditCheckpoint | None:
    last = db.execute(select(AuditEvent).order_by(AuditEvent.seq.desc()).limit(1)).scalar_one_or_none()
    if not last:
        return None
    msg = checkpoint_message(last.seq, last.hash)
    sig = get_keystore().signer("audit_sign").sign(msg)
    receipt = None
    try:
        from .beacon_client import get_beacon

        receipt = (beacon or get_beacon()).timestamp(sha256(msg).hex(), label=f"audit-checkpoint:{last.seq}")
    except Exception as ex:  # beacon unavailable: checkpoint is still signed; flagged in verification
        log.warning("beacon timestamp unavailable for audit checkpoint: %s", ex)
    cp = AuditCheckpoint(seq=last.seq, head_hash=last.hash, signature=b64e(sig), beacon_receipt=json.dumps(receipt) if receipt else None)
    db.add(cp)
    db.flush()
    return cp


def verify_chain(db: Session, beacon_pk: bytes | None = None) -> dict:
    audit_pk = get_keystore().public("audit_sign")
    prev = GENESIS
    expected_seq = 1
    count = 0
    heads: dict[int, str] = {}
    problems: list[dict] = []
    for e in db.execute(select(AuditEvent).order_by(AuditEvent.seq)).scalars():
        count += 1
        if e.seq != expected_seq:
            problems.append({"seq": e.seq, "issue": f"sequence gap: expected {expected_seq}"})
        if e.prev_hash != prev:
            problems.append({"seq": e.seq, "issue": "prev_hash does not link to previous event"})
        try:
            recomputed = _event_hash(e.prev_hash, _payload(e))
        except Exception:
            recomputed = ""
        if recomputed != e.hash:
            problems.append({"seq": e.seq, "issue": "event content does not match its hash (modified)"})
        heads[e.seq] = e.hash
        prev = e.hash
        expected_seq = e.seq + 1

    cps = db.execute(select(AuditCheckpoint).order_by(AuditCheckpoint.seq)).scalars().all()
    cp_results = []
    for cp in cps:
        r = {"seq": cp.seq, "signature_valid": ed25519_verify(audit_pk, checkpoint_message(cp.seq, cp.head_hash), b64d(cp.signature))}
        r["head_matches_chain"] = heads.get(cp.seq) == cp.head_hash
        r["beacon_timestamp"] = None
        if cp.beacon_receipt:
            rec = json.loads(cp.beacon_receipt)
            ok_digest = rec.get("digest") == sha256(checkpoint_message(cp.seq, cp.head_hash)).hex()
            ok_sig = beacon_pk is not None and verify_beacon_receipt(beacon_pk, rec)
            r["beacon_timestamp"] = {"time": rec.get("time"), "valid": bool(ok_digest and ok_sig) if beacon_pk else None}
        if not r["signature_valid"] or not r["head_matches_chain"]:
            problems.append({"seq": cp.seq, "issue": "checkpoint does not match chain (history rewritten)"})
        cp_results.append(r)
    covered = max((c.seq for c in cps), default=0)
    return {
        "valid": not problems,
        "events": count,
        "head": prev,
        "checkpoints": cp_results,
        "covered_by_checkpoint": covered,
        "uncheckpointed_tail": max(0, count - covered),
        "problems": problems[:50],
    }


def verify_beacon_receipt(beacon_pk: bytes, rec: dict) -> bool:
    msg = b"GP-BEACON-TS-v1" + struct.pack(">Q", int(rec["time"])) + bytes.fromhex(rec["digest"]) + rec.get("label", "").encode()
    return ed25519_verify(beacon_pk, msg, b64d(rec["signature"]))


def count_events(db: Session) -> int:
    return db.execute(select(func.count()).select_from(AuditEvent)).scalar_one()
