"""Tamper-evident audit log with EXTERNALLY WITNESSED checkpoints (audit P1-3).

* Every event is hash-chained: h_n = SHA256(h_{n-1} || canonical(event_n)).
* Checkpoints sign (seq, head) with the audit key AND are timestamped by the
  independent time beacon under the label

      audit:<audit-key fingerprint>:<ledger id>:<seq>

  where the ledger id is derived from the genesis event. The beacon keeps its
  own append-only witness log, which the verifier ENUMERATES (it does not ask the
  audited database which checkpoints exist).
* Every transaction that appends audit events gets a signed checkpoint of the
  head at commit time, witnessed by the beacon immediately AFTER the commit (so
  rolled-back heads are never witnessed). A periodic task re-witnesses a head
  whose witnessing failed (beacon outage).

verify_chain() therefore detects, against the external witness:
  - rewritten history (any event at or before a witnessed checkpoint),
  - tail truncation (local log ends before a witnessed checkpoint),
  - deleted local checkpoints,
  - a ledger rewritten from genesis / replaced (another ledger id witnessed under this key),
and reports a tail of events after the last witnessed checkpoint that is too
large or too old as INCOMPLETE. Statuses: VALID | INVALID | INCOMPLETE | WITNESS_UNAVAILABLE.

Residual (documented): if the witness is unreachable, events committed since the
last witnessed checkpoint are protected by the local chain only (reported
INCOMPLETE / WITNESS_UNAVAILABLE, never VALID).
Trust assumption: the beacon/witness is operated independently of the API host.
"""
from __future__ import annotations

import json
import logging
import re
import struct

from sqlalchemy import event, func, select, text
from sqlalchemy.orm import Session

from .crypto.primitives import b64d, b64e, canonical_json, ed25519_verify, sha256, sha256_hex
from .keystore import get_keystore
from .models import AuditCheckpoint, AuditEvent, now

log = logging.getLogger("ghostpaper.audit")
GENESIS = "0" * 64
AUDIT_LOCK_KEY = 0x47504155  # "GPAU" - Postgres advisory lock serialising audit-head updates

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


def _lock_head(db: Session) -> None:
    """Serialise audit appends across API workers. PostgreSQL: transaction-scoped
    advisory lock. SQLite allows a single writer per database file (and the
    in-process write lock in main.py serialises a single worker)."""
    if db.get_bind().dialect.name == "postgresql":
        db.execute(text("SELECT pg_advisory_xact_lock(:k)"), {"k": AUDIT_LOCK_KEY})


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
    """Append an event within the caller's transaction. The head is checkpointed
    when the transaction commits and witnessed externally right after the commit."""
    _lock_head(db)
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
    db.info["gp_audit_dirty"] = True
    return e


# ---------------------------------------------------------------- commit-time witnessing
# Witnessing happens only AFTER the transaction commits, so the beacon never
# witnesses a head that is later rolled back (which would look like a rewrite).
_witness_down_until = 0.0


@event.listens_for(Session, "before_commit")
def _before_commit(session: Session):
    if session.info.pop("gp_audit_dirty", False):
        checkpoint(session)


@event.listens_for(Session, "after_commit")
def _after_commit(session: Session):
    item = session.info.pop("gp_witness", None)
    if item:
        _witness_now(*item)


@event.listens_for(Session, "after_rollback")
def _after_rollback(session: Session):
    session.info.pop("gp_witness", None)
    session.info.pop("gp_audit_dirty", None)


def _witness_now(cp_id: int, seq: int, head: str, beacon=None) -> dict | None:
    global _witness_down_until
    import time as _t

    from .db import session_factory

    if _t.monotonic() < _witness_down_until:
        return None
    try:
        from .beacon_client import get_beacon

        with session_factory()() as s2:
            lid = ledger_id(s2)
            rec = (beacon or get_beacon()).timestamp(sha256(checkpoint_message(seq, head)).hex(), label=f"{witness_prefix(s2, lid)}{seq}")
            cp = s2.get(AuditCheckpoint, cp_id)
            if cp is not None and cp.head_hash == head:
                cp.beacon_receipt = json.dumps(rec)
                s2.commit()
            return rec
    except Exception as ex:  # witness unavailable: checkpoint stays signed-but-unwitnessed (reported INCOMPLETE)
        _witness_down_until = _t.monotonic() + 30
        log.warning("external witness unavailable for audit checkpoint %s: %s", seq, ex)
        return None


def checkpoint_message(seq: int, head: str) -> bytes:
    return b"GP-AUDIT-CKPT-v1" + struct.pack(">Q", seq) + bytes.fromhex(head)


def audit_key_fp() -> str:
    return sha256(get_keystore().public("audit_sign")).hex()[:16]


def ledger_id(db: Session) -> str | None:
    first = db.execute(select(AuditEvent).where(AuditEvent.seq == 1)).scalar_one_or_none()
    return first.hash[:16] if first else None


def witness_prefix(db: Session | None = None, lid: str | None = None) -> str:
    base = f"audit:{audit_key_fp()}:"
    return base + (f"{lid}:" if lid else "")


def checkpoint(db: Session, beacon=None) -> AuditCheckpoint | None:
    """Sign a local checkpoint of the current head (idempotent) and schedule its
    external witnessing for when this transaction commits."""
    last = db.execute(select(AuditEvent).order_by(AuditEvent.seq.desc()).limit(1)).scalar_one_or_none()
    if not last:
        return None
    prev_cp = db.execute(select(AuditCheckpoint).order_by(AuditCheckpoint.seq.desc(), AuditCheckpoint.id.desc()).limit(1)).scalar_one_or_none()
    if prev_cp is not None and prev_cp.seq == last.seq and prev_cp.head_hash == last.hash:
        cp = prev_cp
    else:
        sig = get_keystore().signer("audit_sign").sign(checkpoint_message(last.seq, last.hash))
        cp = AuditCheckpoint(seq=last.seq, head_hash=last.hash, signature=b64e(sig), beacon_receipt=None)
        db.add(cp)
        db.flush()
    if not cp.beacon_receipt:
        db.info["gp_witness"] = (cp.id, cp.seq, cp.head_hash, beacon)
    return cp


_LABEL = re.compile(r"^audit:([0-9a-f]{16}):([0-9a-f]{16}):(\d+)$")


def retire_message(lid: str, last_seq: int, head: str) -> bytes:
    return b"GP-AUDIT-RETIRE-v1" + bytes.fromhex(lid) + struct.pack(">Q", last_seq) + bytes.fromhex(head)


def retire_ledger(db: Session, beacon=None) -> dict | None:
    """Declare the CURRENT ledger retired (an authorised database reset / migration to a
    new ledger). Requires the audit signing key and is witnessed by the beacon, so it is
    itself an auditable act. Without it, a new ledger under the same key is reported as
    a replacement / rewrite (INVALID)."""
    from .beacon_client import get_beacon

    lid = ledger_id(db)
    last = db.execute(select(AuditEvent).order_by(AuditEvent.seq.desc()).limit(1)).scalar_one_or_none()
    if not lid or not last:
        return None
    msg = retire_message(lid, last.seq, last.hash)
    get_keystore().signer("audit_sign").sign(msg)
    return (beacon or get_beacon()).timestamp(sha256(msg).hex(), label=f"audit-retired:{audit_key_fp()}:{lid}")


def verify_chain(db: Session, beacon_pk: bytes | None = None, beacon=None, max_tail: int | None = None, max_tail_age_s: int | None = None) -> dict:
    from .beacon_client import BeaconUnavailable, get_beacon
    from .config import get_settings

    st = get_settings()
    max_tail = st.audit_max_unwitnessed_events if max_tail is None else max_tail
    max_tail_age_s = st.audit_max_unwitnessed_age_s if max_tail_age_s is None else max_tail_age_s
    audit_pk = get_keystore().public("audit_sign")
    prev = GENESIS
    expected_seq = 1
    count = 0
    heads: dict[int, str] = {}
    ts_of: dict[int, int] = {}
    problems: list[dict] = []
    incomplete: list[dict] = []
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
        ts_of[e.seq] = e.ts
        prev = e.hash
        expected_seq = e.seq + 1
    last_seq = max(heads, default=0)

    # ---- local checkpoints (signature + head)
    cps = db.execute(select(AuditCheckpoint).order_by(AuditCheckpoint.seq)).scalars().all()
    local_cp_seqs = set()
    cp_results = []
    for cp in cps:
        local_cp_seqs.add(cp.seq)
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

    # ---- external witness: enumerate what the beacon witnessed for this audit key
    witness_status = "OK"
    witnessed: dict[int, dict] = {}
    witnessed_all: dict[int, list[dict]] = {}  # EVERY record per seq: a later one must never mask a conflicting earlier one
    other_ledgers: set[str] = set()
    lid = ledger_id(db)
    try:
        b = beacon or get_beacon()
        recs = b.witness_records(witness_prefix(db))
        for rec in recs:
            m = _LABEL.match(rec.get("label", ""))
            if not m:
                continue
            if lid is None or m.group(2) != lid:
                other_ledgers.add(m.group(2))
                continue
            witnessed_all.setdefault(int(m.group(3)), []).append(rec)
            witnessed[int(m.group(3))] = rec
    except BeaconUnavailable as ex:
        witness_status = "UNAVAILABLE"
        incomplete.append({"seq": None, "issue": f"external witness unavailable: {ex}"})
    except Exception as ex:  # bad witness signature etc. -> cannot be trusted
        witness_status = "UNTRUSTED"
        problems.append({"seq": None, "issue": f"external witness response invalid: {ex}"})

    retired_ledgers = []
    if witness_status == "OK" and other_ledgers:
        try:
            retired = {r["label"].rsplit(":", 1)[1]: int(r["time"]) for r in b.witness_records(f"audit-retired:{audit_key_fp()}:")}
        except Exception:
            retired = {}
        first_witness = min((int(r["time"]) for r in witnessed.values()), default=None)
        for ol in sorted(other_ledgers):
            rt = retired.get(ol)
            if rt is not None and (first_witness is None or rt <= first_witness):
                retired_ledgers.append({"ledger_id": ol, "retired_at": rt})
            else:
                problems.append({"seq": None, "issue": f"another audit ledger ({ol}) was witnessed under this audit key without a prior retirement: "
                                                       "the log was replaced or rewritten from genesis"})
    if witness_status == "OK":
        for s_, recs_s in sorted(witnessed_all.items()):
            digests = {r["digest"] for r in recs_s}
            if len(digests) > 1:
                local = sha256(checkpoint_message(s_, heads[s_])).hex() if s_ in heads else None
                problems.append({"seq": s_, "issue": f"FORK: the witness holds {len(digests)} different checkpoints for seq {s_} under this "
                                                     f"ledger - two histories were witnessed" + ("; the local chain matches one of them"
                                                                                                if local in digests else "; the local chain matches none")})
                continue
        for s_, rec in sorted(witnessed.items()):
            if len({r["digest"] for r in witnessed_all.get(s_, [rec])}) > 1:
                continue  # already reported as FORK
            if s_ > last_seq:
                problems.append({"seq": s_, "issue": f"TRUNCATION: the witness holds a checkpoint at seq {s_} but the local log ends at seq {last_seq}"})
                continue
            if s_ not in heads:
                problems.append({"seq": s_, "issue": "witnessed checkpoint refers to a missing event"})
                continue
            if sha256(checkpoint_message(s_, heads[s_])).hex() != rec["digest"]:
                problems.append({"seq": s_, "issue": "REWRITE: local history up to this seq differs from the externally witnessed checkpoint"})
            if s_ not in local_cp_seqs:
                problems.append({"seq": s_, "issue": "CHECKPOINT_DELETED: local checkpoint record for a witnessed checkpoint is missing"})
    last_witnessed = max((s_ for s_ in witnessed if s_ <= last_seq), default=0)
    if witness_status == "OK":
        # a local checkpoint not covered by any later witnessed checkpoint (witnessing failed)
        for cp in cps:
            if cp.seq > last_witnessed and cp.seq not in witnessed and heads.get(cp.seq) == cp.head_hash:
                incomplete.append({"seq": cp.seq, "issue": "local checkpoint was never witnessed externally"})
    tail = max(0, last_seq - last_witnessed)
    tail_age = (now() - ts_of[last_witnessed + 1]) if tail and (last_witnessed + 1) in ts_of else 0
    if witness_status == "OK" and (tail > max_tail or tail_age > max_tail_age_s):
        incomplete.append({"seq": last_witnessed + 1, "issue": f"{tail} event(s) ({tail_age}s old) after the last witnessed checkpoint exceed the policy "
                                                             f"({max_tail} events / {max_tail_age_s}s); they are protected by the local chain only"})

    if problems:
        status = "INVALID"
    elif witness_status == "UNAVAILABLE":
        status = "WITNESS_UNAVAILABLE"
    elif incomplete:
        status = "INCOMPLETE"
    else:
        status = "VALID"
    return {
        "status": status,
        "valid": status == "VALID",
        "events": count,
        "head": prev,
        "ledger_id": lid,
        "retired_ledgers": retired_ledgers,
        "checkpoints": cp_results,
        "witnessed_checkpoints": len(witnessed),
        "last_witnessed_seq": last_witnessed,
        "covered_by_checkpoint": max((c.seq for c in cps), default=0),
        "uncheckpointed_tail": tail,
        "unwitnessed_tail_age_s": tail_age,
        "problems": problems[:50],
        "incomplete": incomplete[:50],
        "trust_note": "Witness = the time beacon's independent log. Guarantees require the beacon to be operated separately from the API host; "
                      "the prototype beacon is simulated.",
    }


def verify_beacon_receipt(beacon_pk: bytes, rec: dict) -> bool:
    msg = b"GP-BEACON-TS-v1" + struct.pack(">Q", int(rec["time"])) + bytes.fromhex(rec["digest"]) + rec.get("label", "").encode()
    return ed25519_verify(beacon_pk, msg, b64d(rec["signature"]))


def count_events(db: Session) -> int:
    return db.execute(select(func.count()).select_from(AuditEvent)).scalar_one()
