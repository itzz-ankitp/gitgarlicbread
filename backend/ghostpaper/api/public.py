"""Public transparency endpoints and the audit API."""
from __future__ import annotations

import json

from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from .. import audit
from ..beacon_client import get_beacon
from ..crypto.primitives import b64e
from ..crypto.protocol import TOKEN_LEN, TOKEN_MAX
from ..db import get_db
from ..keystore import get_keystore
from ..models import AuditEvent, Centre, Exam, Question, Topic, Trustee, User
from ..security import require
from ..services import exams as svc

router = APIRouter(prefix="/api", tags=["public"])


@router.get("/health")
def health():
    return {"ok": True}


@router.get("/public/overview")
def overview(db: Session = Depends(get_db)):
    """Aggregate, non-confidential metrics for the landing page."""
    c = lambda stmt: db.execute(stmt).scalar_one()
    return {
        "centres": c(select(func.count()).select_from(Centre)),
        "offline_centres": c(select(func.count()).select_from(Centre).where(Centre.connectivity == "OFFLINE")),
        "questions": c(select(func.count()).select_from(Question)),
        "approved_questions": c(select(func.count()).select_from(Question).where(Question.status == "APPROVED")),
        "topics": c(select(func.count()).select_from(Topic)),
        "setters": c(select(func.count()).select_from(User).where(User.role == "SETTER")),
        "trustees": c(select(func.count()).select_from(Trustee)),
        "threshold": 3,
        "questions_per_paper": 90,
        "per_topic": 9,
        "max_per_setter": 6,
        "token_bytes": TOKEN_LEN,
        "token_limit": TOKEN_MAX,
        "exams": [{"code": e.code, "status": e.status, "release_epoch": e.release_epoch, "manifest_root": e.manifest_root}
                  for e in db.execute(select(Exam).where(Exam.status.in_(["SEALED", "RELEASED"])).order_by(Exam.release_epoch.desc()).limit(5)).scalars()],
    }


@router.get("/public/keys")
def keys():
    d = get_keystore().public_directory()
    try:
        d["time_beacon"] = {"alg": "ed25519", "public_key": b64e(get_beacon().public_key)}
    except Exception:
        d["time_beacon"] = None
    return d


@router.get("/public/exams/{code}/manifest")
def manifest(code: str, db: Session = Depends(get_db)):
    e = db.execute(select(Exam).where(Exam.code == code)).scalar_one_or_none()
    if not e or not e.manifest_root:
        raise HTTPException(404, "no sealed manifest for this exam")
    return {"exam": e.code, "root": e.manifest_root, "size": e.manifest_size, "signature": e.manifest_sig, "release_epoch": e.release_epoch,
            "timestamp": json.loads(e.manifest_timestamp) if e.manifest_timestamp else None, "verification": svc.verify_manifest(e)}


AUDITORS = require("ADMIN", "INVESTIGATOR")


@router.get("/audit/events")
def events(event_type: str = "", entity: str = "", actor: str = "", page: int = Query(1, ge=1), size: int = Query(50, ge=1, le=200),
           user: User = Depends(AUDITORS), db: Session = Depends(get_db)):
    stmt = select(AuditEvent)
    if event_type:
        stmt = stmt.where(AuditEvent.event_type == event_type)
    if actor:
        stmt = stmt.where(AuditEvent.actor == actor)
    if entity and ":" in entity:
        et, eid = entity.split(":", 1)
        stmt = stmt.where(AuditEvent.entity_type == et, AuditEvent.entity_id == eid)
    total = db.execute(select(func.count()).select_from(stmt.subquery())).scalar_one()
    rows = db.execute(stmt.order_by(AuditEvent.seq.desc()).offset((page - 1) * size).limit(size)).scalars().all()
    types = [t for (t,) in db.execute(select(AuditEvent.event_type).distinct().order_by(AuditEvent.event_type))]
    return {"total": total, "types": types, "items": [
        {"seq": e.seq, "ts": e.ts, "actor": e.actor, "event_type": e.event_type, "entity_type": e.entity_type, "entity_id": e.entity_id,
         "outcome": e.outcome, "details": json.loads(e.details), "hash": e.hash, "prev_hash": e.prev_hash} for e in rows]}


@router.get("/audit/verify")
def verify(user: User = Depends(AUDITORS), db: Session = Depends(get_db)):
    try:
        bpk = get_beacon().public_key
    except Exception:
        bpk = None
    r = audit.verify_chain(db, bpk)
    audit.record(db, "AUDIT_VERIFIED", actor=user, outcome="SUCCESS" if r["valid"] else "FAILURE",
                 details={"status": r["status"], "events": r["events"], "problems": len(r["problems"]), "incomplete": len(r["incomplete"])})
    db.commit()
    return r


@router.post("/audit/checkpoint")
def checkpoint(user: User = Depends(require("ADMIN")), db: Session = Depends(get_db)):
    cp = audit.checkpoint(db)
    db.commit()
    if cp is None:
        raise HTTPException(409, "audit log is empty")
    db.refresh(cp)  # receipt is written by the post-commit witness step
    return {"seq": cp.seq, "head": cp.head_hash, "beacon_timestamp": json.loads(cp.beacon_receipt) if cp.beacon_receipt else None}
