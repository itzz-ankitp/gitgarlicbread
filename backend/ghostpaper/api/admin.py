from __future__ import annotations

import hashlib
import json
import secrets
import time

from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel, Field
from sqlalchemy import func, or_, select
from sqlalchemy.orm import Session

from .. import audit
from ..db import get_db
from ..models import (
    ROLES,
    AuditEvent,
    Centre,
    Exam,
    Paper,
    Question,
    SmsOutbox,
    Topic,
    Trustee,
    User,
    now,
)
from ..security import hash_password, require
from ..services import exams as svc
from .common import get_exam, user_view

router = APIRouter(prefix="/api/admin", tags=["admin"])
ADMIN = require("ADMIN")


@router.get("/dashboard")
def dashboard(user: User = Depends(ADMIN), db: Session = Depends(get_db)):
    q_status = dict(db.execute(select(Question.status, func.count()).group_by(Question.status)).all())
    by_topic = db.execute(select(Topic.code, Topic.name, Question.status, func.count()).join(Question, Question.topic_id == Topic.id).group_by(Topic.code, Topic.name, Question.status)).all()
    topics: dict = {}
    for code, name, st, n in by_topic:
        topics.setdefault(code, {"code": code, "name": name})[st] = n
    diff = dict(db.execute(select(Question.difficulty_label, func.count()).where(Question.status == "APPROVED").group_by(Question.difficulty_label)).all())
    conn = db.execute(select(Centre.connectivity, Centre.status, func.count()).group_by(Centre.connectivity, Centre.status)).all()
    exams = db.execute(select(Exam).order_by(Exam.release_epoch.desc())).scalars().all()
    recent = db.execute(select(AuditEvent).order_by(AuditEvent.seq.desc()).limit(12)).scalars().all()
    setters = db.execute(select(func.count()).select_from(User).where(User.role == "SETTER")).scalar_one()
    return {
        "server_time": now(),
        "questions": {"by_status": q_status, "by_topic": sorted(topics.values(), key=lambda t: t["code"]), "approved_by_difficulty": diff},
        "centres": [{"connectivity": c, "status": s, "count": n} for c, s, n in conn],
        "setters": setters,
        "trustees": db.execute(select(func.count()).select_from(Trustee).where(Trustee.status == "ACTIVE")).scalar_one(),
        "exams": [svc.exam_summary(db, e) for e in exams[:6]],
        "recent_audit": [{"seq": e.seq, "ts": e.ts, "actor": e.actor, "event_type": e.event_type, "outcome": e.outcome, "entity": f"{e.entity_type}:{e.entity_id}"} for e in recent],
    }


# ------------------------------------------------------------------ exams
class ExamCreate(BaseModel):
    code: str = Field(min_length=3, max_length=24, pattern=r"^[A-Z0-9\-]+$")
    title: str = Field(min_length=3, max_length=200)
    release_in_minutes: int | None = Field(default=None, ge=2, le=60 * 24 * 60)
    release_at: int | None = None
    duration_minutes: int = Field(default=240, ge=30, le=24 * 60)


@router.get("/exams")
def list_exams(user: User = Depends(ADMIN), db: Session = Depends(get_db)):
    return [svc.exam_summary(db, e) for e in db.execute(select(Exam).order_by(Exam.id.desc())).scalars()]


@router.post("/exams")
def create_exam(req: ExamCreate, user: User = Depends(ADMIN), db: Session = Depends(get_db)):
    if req.release_at is None and req.release_in_minutes is None:
        raise HTTPException(400, "provide release_at or release_in_minutes")
    epoch = req.release_at or (int(time.time()) + req.release_in_minutes * 60)
    e = svc.create_exam(db, user, req.code, req.title, epoch, req.duration_minutes * 60)
    db.commit()
    return svc.exam_summary(db, e)


@router.get("/exams/{exam_id}")
def exam_detail(exam_id: int, user: User = Depends(ADMIN), db: Session = Depends(get_db)):
    return svc.exam_summary(db, get_exam(db, exam_id))


@router.post("/exams/{exam_id}/generate")
def generate(exam_id: int, user: User = Depends(ADMIN), db: Session = Depends(get_db)):
    r = svc.generate_papers(db, user, get_exam(db, exam_id))
    db.commit()
    return r


@router.post("/exams/{exam_id}/seal")
def seal(exam_id: int, user: User = Depends(ADMIN), db: Session = Depends(get_db)):
    r = svc.seal_exam(db, user, get_exam(db, exam_id))
    db.commit()
    return r


@router.post("/exams/{exam_id}/release-request")
def release_request(exam_id: int, user: User = Depends(ADMIN), db: Session = Depends(get_db)):
    rr = svc.open_release_request(db, user, get_exam(db, exam_id))
    db.commit()
    return {"id": rr.id, "nonce": rr.nonce, "opens_at": rr.opens_at, "expires_at": rr.expires_at, "status": rr.status}


@router.post("/exams/{exam_id}/execute")
def execute(exam_id: int, user: User = Depends(ADMIN), db: Session = Depends(get_db)):
    r = svc.execute_release(db, user, get_exam(db, exam_id))
    db.commit()
    return r


@router.get("/exams/{exam_id}/papers")
def papers(exam_id: int, user: User = Depends(ADMIN), db: Session = Depends(get_db)):
    """Per-paper fairness statistics only - never question content."""
    rows = db.execute(select(Paper, Centre).join(Centre, Centre.id == Paper.centre_id).where(Paper.exam_id == exam_id).order_by(Paper.centre_id)).all()
    return [{"paper_code": p.paper_code, "centre": c.code, "connectivity": c.connectivity, "paper_hash": p.paper_hash, **json.loads(p.stats_json)} for p, c in rows]


@router.get("/exams/{exam_id}/verify-assignment/{centre_id}")
def verify_assignment(exam_id: int, centre_id: int, user: User = Depends(require("ADMIN", "INVESTIGATOR")), db: Session = Depends(get_db)):
    r = svc.verify_assignment(db, get_exam(db, exam_id), centre_id)
    audit.record(db, "ASSIGNMENT_VERIFIED", actor=user, entity_type="exam", entity_id=exam_id, details={"centre_id": centre_id, "valid": all(v for k, v in r.items() if isinstance(v, bool))})
    db.commit()
    return r


@router.get("/sms")
def sms(exam_id: int | None = None, user: User = Depends(ADMIN), db: Session = Depends(get_db)):
    q = select(SmsOutbox, Centre).join(Centre, Centre.id == SmsOutbox.centre_id).order_by(SmsOutbox.id.desc())
    if exam_id:
        q = q.where(SmsOutbox.exam_id == exam_id)
    from ..crypto.protocol import sms_segments

    return [{"id": s.id, "centre": c.code, "to": s.to_number, "exam_id": s.exam_id, "body": s.body, "chars": len(s.body),
             "segments": sms_segments(s.body), "status": s.status, "at": s.created_at} for s, c in db.execute(q.limit(200)).all()]


@router.get("/watchdog")
def watchdog(centre_id: int | None = None, alerts_only: bool = True, user: User = Depends(require("ADMIN", "INVESTIGATOR")), db: Session = Depends(get_db)):
    from ..models import WatchdogEvent

    q = select(WatchdogEvent, Centre).join(Centre, Centre.id == WatchdogEvent.centre_id).order_by(WatchdogEvent.device_time.desc())
    if centre_id:
        q = q.where(WatchdogEvent.centre_id == centre_id)
    if alerts_only:
        q = q.where(WatchdogEvent.event_type.like("%ALERT%"))
    return [{"centre": c.code, "seq": e.seq, "type": e.event_type, "device_time": e.device_time, "payload": json.loads(e.payload), "hash": e.hash}
            for e, c in db.execute(q.limit(300)).all()]


@router.get("/sync-conflicts")
def sync_conflicts(centre_id: int | None = None, user: User = Depends(require("ADMIN", "INVESTIGATOR")), db: Session = Depends(get_db)):
    """Preserved evidence of device-state rollback, cloning and token replay (P2-1)."""
    from ..models import DeviceSyncConflict

    q = select(DeviceSyncConflict, Centre).join(Centre, Centre.id == DeviceSyncConflict.centre_id).order_by(DeviceSyncConflict.id.desc())
    if centre_id:
        q = q.where(DeviceSyncConflict.centre_id == centre_id)
    return [{"id": c.id, "centre": ce.code, "stream": c.stream, "kind": c.kind, "seq": c.seq, "signature_valid": c.signature_valid,
             "existing_hash": c.existing_hash, "detail": c.detail, "submitted_event": json.loads(c.submitted_event), "at": c.created_at}
            for c, ce in db.execute(q.limit(500)).all()]


# ------------------------------------------------------------------ centres
@router.get("/centres")
def centres(q: str = "", status: str = "", connectivity: str = "", page: int = Query(1, ge=1), size: int = Query(50, ge=1, le=200),
            user: User = Depends(ADMIN), db: Session = Depends(get_db)):
    stmt = select(Centre)
    if q:
        like = f"%{q}%"
        stmt = stmt.where(or_(Centre.code.ilike(like), Centre.name.ilike(like), Centre.region.ilike(like)))
    if status:
        stmt = stmt.where(Centre.status == status)
    if connectivity:
        stmt = stmt.where(Centre.connectivity == connectivity)
    total = db.execute(select(func.count()).select_from(stmt.subquery())).scalar_one()
    rows = db.execute(stmt.order_by(Centre.id).offset((page - 1) * size).limit(size)).scalars().all()
    return {"total": total, "page": page, "items": [
        {"id": c.id, "code": c.code, "name": c.name, "region": c.region, "status": c.status, "connectivity": c.connectivity,
         "ed25519_pk": c.ed25519_pk, "x25519_pk": c.x25519_pk, "credential_issued_at": c.credential_issued_at, "revoked_at": c.revoked_at, "last_seen_at": c.last_seen_at}
        for c in rows]}


class ConnReq(BaseModel):
    connectivity: str = Field(pattern="^(ONLINE|OFFLINE)$")


@router.post("/centres/{cid}/connectivity")
def set_conn(cid: int, req: ConnReq, user: User = Depends(ADMIN), db: Session = Depends(get_db)):
    c = db.get(Centre, cid)
    if not c:
        raise HTTPException(404, "centre not found")
    c.connectivity = req.connectivity
    audit.record(db, "CENTRE_CONNECTIVITY", actor=user, entity_type="centre", entity_id=cid, details={"connectivity": req.connectivity})
    db.commit()
    return {"ok": True}


@router.post("/centres/{cid}/revoke")
def revoke(cid: int, user: User = Depends(ADMIN), db: Session = Depends(get_db)):
    c = db.get(Centre, cid)
    if not c:
        raise HTTPException(404, "centre not found")
    c.status, c.revoked_at = "REVOKED", now()
    for u in db.execute(select(User).where(User.centre_id == cid)).scalars():
        u.active = False
    audit.record(db, "CREDENTIAL_REVOKED", actor=user, entity_type="centre", entity_id=cid, details={"code": c.code})
    db.commit()
    return {"ok": True, "status": c.status}


@router.post("/centres/{cid}/enrollment")
def issue_enrollment(cid: int, user: User = Depends(ADMIN), db: Session = Depends(get_db)):
    """Issue a one-time enrolment code; the centre terminal generates its own
    keypairs and registers the public halves with this code."""
    c = db.get(Centre, cid)
    if not c:
        raise HTTPException(404, "centre not found")
    code = "-".join(secrets.token_hex(2).upper() for _ in range(4))
    c.enrollment_hash = hashlib.sha256(code.encode()).hexdigest()
    c.enrollment_expires = now() + 24 * 3600
    audit.record(db, "CREDENTIAL_ENROLLMENT_ISSUED", actor=user, entity_type="centre", entity_id=cid)
    db.commit()
    return {"enrollment_code": code, "expires_at": c.enrollment_expires, "note": "Deliver out of band. Examinations already sealed for this centre stay bound to the current device key; keep it until they are released."}


@router.post("/centres/{cid}/watchdog-enrollment")
def issue_watchdog_enrollment(cid: int, user: User = Depends(ADMIN), db: Session = Depends(get_db)):
    """One-time code (24 h) for enrolling a hall watchdog's OWN key for this centre (P2-8)."""
    from ..security import issue_challenge

    c = db.get(Centre, cid)
    if not c:
        raise HTTPException(404, "centre not found")
    code = issue_challenge(db, "WATCHDOG_ENROLL", c.id, "", 24 * 3600)
    audit.record(db, "WATCHDOG_ENROLLMENT_ISSUED", actor=user, entity_type="centre", entity_id=cid)
    db.commit()
    return {"enrollment_code": code, "centre": c.code}


@router.post("/watchdog-devices/{did}/revoke")
def revoke_watchdog(did: int, user: User = Depends(ADMIN), db: Session = Depends(get_db)):
    from ..models import WatchdogDevice

    d = db.get(WatchdogDevice, did)
    if not d:
        raise HTTPException(404, "watchdog device not found")
    d.status, d.revoked_at = "REVOKED", now()
    audit.record(db, "CREDENTIAL_REVOKED", actor=user, entity_type="watchdog", entity_id=did, details={"centre_id": d.centre_id})
    db.commit()
    return {"ok": True}


# ------------------------------------------------------------------ users / trustees
@router.get("/users")
def users(role: str = "", user: User = Depends(ADMIN), db: Session = Depends(get_db)):
    stmt = select(User).where(User.role != "CENTRE") if not role else select(User).where(User.role == role)
    return [user_view(u) for u in db.execute(stmt.order_by(User.role, User.username).limit(500)).scalars()]


class UserCreate(BaseModel):
    username: str = Field(min_length=3, max_length=64, pattern=r"^[a-z0-9_.\-]+$")
    display_name: str = Field(min_length=1, max_length=128)
    role: str
    password: str = Field(min_length=12, max_length=256)


@router.post("/users")
def create_user(req: UserCreate, user: User = Depends(ADMIN), db: Session = Depends(get_db)):
    if req.role not in ROLES or req.role in ("CENTRE", "TRUSTEE"):
        raise HTTPException(400, "invalid role (centres and trustees are enrolled through their own credential ceremonies)")
    if db.execute(select(User).where(User.username == req.username)).scalar_one_or_none():
        raise HTTPException(409, "username taken")
    u = User(username=req.username, display_name=req.display_name, role=req.role, password_hash=hash_password(req.password))
    if req.role == "SETTER":
        n = db.execute(select(func.count()).select_from(User).where(User.role == "SETTER")).scalar_one()
        u.setter_code = f"S{n + 1:02d}"
    db.add(u)
    db.flush()
    audit.record(db, "USER_CREATED", actor=user, entity_type="user", entity_id=u.id, details={"username": u.username, "role": u.role})
    db.commit()
    return user_view(u)


class ActiveReq(BaseModel):
    active: bool


@router.post("/users/{uid}/active")
def set_active(uid: int, req: ActiveReq, user: User = Depends(ADMIN), db: Session = Depends(get_db)):
    u = db.get(User, uid)
    if not u:
        raise HTTPException(404, "user not found")
    if u.id == user.id:
        raise HTTPException(400, "cannot change your own status")
    u.active = req.active
    audit.record(db, "USER_STATUS", actor=user, entity_type="user", entity_id=uid, details={"active": req.active})
    db.commit()
    return user_view(u)


@router.get("/trustees")
def trustees(user: User = Depends(ADMIN), db: Session = Depends(get_db)):
    return [{"id": t.id, "slot": t.slot, "name": t.user.display_name, "username": t.user.username, "status": t.status, "ed25519_pk": t.ed25519_pk or None,
             "x25519_pk": t.x25519_pk or None, "key_version": t.key_version, "enrolled_at": t.enrolled_at, "enrollment_method": t.enrollment_method}
            for t in db.execute(select(Trustee).order_by(Trustee.slot)).scalars()]


class TrusteeCreate(BaseModel):
    username: str = Field(min_length=3, max_length=64, pattern=r"^[a-z0-9_.\-]+$")
    display_name: str = Field(min_length=1, max_length=128)
    slot: int = Field(ge=1, le=5)
    password: str = Field(min_length=12, max_length=256)


@router.post("/trustees")
def create_trustee(req: TrusteeCreate, user: User = Depends(ADMIN), db: Session = Depends(get_db)):
    """Create a trustee account in a free slot. The trustee has NO keys until they
    complete the device enrolment ceremony with the one-time invitation returned here."""
    from ..services import trustees as tsvc

    if db.execute(select(User).where(User.username == req.username)).scalar_one_or_none():
        raise HTTPException(409, "username taken")
    if db.execute(select(Trustee).where(Trustee.slot == req.slot)).scalar_one_or_none():
        raise HTTPException(409, "trustee slot already assigned")
    u = User(username=req.username, display_name=req.display_name, role="TRUSTEE", password_hash=hash_password(req.password))
    db.add(u)
    db.flush()
    t = Trustee(user_id=u.id, slot=req.slot, ed25519_pk="", x25519_pk="", status="PENDING", key_version=0)
    db.add(t)
    db.flush()
    audit.record(db, "USER_CREATED", actor=user, entity_type="user", entity_id=u.id, details={"username": u.username, "role": "TRUSTEE", "slot": req.slot})
    code, inv = tsvc.issue_invitation(db, user, t)
    db.commit()
    return {"trustee_id": t.id, "slot": t.slot, "invitation_code": code, "expires_at": inv.expires_at, "key_version": inv.key_version}


@router.post("/trustees/{tid}/enrollment")
def trustee_invitation(tid: int, user: User = Depends(ADMIN), db: Session = Depends(get_db)):
    """Issue a one-time enrolment (or re-enrolment / key rotation) invitation. Deliver out of band."""
    from ..services import trustees as tsvc

    t = db.get(Trustee, tid)
    if not t:
        raise HTTPException(404, "trustee not found")
    code, inv = tsvc.issue_invitation(db, user, t)
    db.commit()
    return {"invitation_code": code, "expires_at": inv.expires_at, "key_version": inv.key_version,
            "note": "Single use. The trustee device generates its own keys; examinations already sealed stay pinned to the previous key."}


@router.post("/trustees/{tid}/revoke")
def revoke_trustee(tid: int, user: User = Depends(ADMIN), db: Session = Depends(get_db)):
    from ..services import trustees as tsvc

    t = db.get(Trustee, tid)
    if not t:
        raise HTTPException(404, "trustee not found")
    tsvc.revoke(db, user, t)
    db.commit()
    return {"ok": True}
