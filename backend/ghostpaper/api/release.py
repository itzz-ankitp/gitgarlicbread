"""Trustee and examination-centre endpoints."""
from __future__ import annotations

import hashlib
import json
import secrets
import threading
import time

from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.orm import Session

from .. import audit
from ..crypto.primitives import b64d, b64e, ed25519_verify
from ..db import get_db
from ..keystore import get_keystore
from ..models import Centre, Exam, PackageRow, ReleaseRequest, ReleaseTokenRow, Trustee, TrusteeApproval, TrusteeShare, User, now
from ..security import client_ip, require, token_limiter
from ..services import exams as svc
from .common import centre_of, get_exam

router = APIRouter(prefix="/api", tags=["release"])
TRUSTEE = require("TRUSTEE")
CENTRE = require("CENTRE")


# ------------------------------------------------------------------ trustee
def _trustee(db: Session, user: User) -> Trustee:
    t = db.execute(select(Trustee).where(Trustee.user_id == user.id)).scalar_one_or_none()
    if not t:
        raise HTTPException(403, "not a registered trustee")
    return t


@router.get("/trustee/requests")
def trustee_requests(user: User = Depends(TRUSTEE), db: Session = Depends(get_db)):
    """Everything a trustee needs to verify and sign - and nothing about paper content."""
    t = _trustee(db, user)
    out = []
    for rr in db.execute(select(ReleaseRequest).order_by(ReleaseRequest.id.desc())).scalars():
        exam = db.get(Exam, rr.exam_id)
        s = svc.seal_info(exam)
        if t.slot not in {x["slot"] for x in s["trustees"]}:
            continue
        share = db.execute(select(TrusteeShare).where(TrusteeShare.exam_id == exam.id, TrusteeShare.trustee_id == t.id)).scalar_one_or_none()
        mine = db.execute(select(TrusteeApproval).where(TrusteeApproval.request_id == rr.id, TrusteeApproval.trustee_id == t.id)).scalar_one_or_none()
        st = svc.approval_status(db, exam)
        out.append({
            "request_id": rr.id, "request_nonce": rr.nonce, "status": rr.status, "opens_at": rr.opens_at, "expires_at": rr.expires_at,
            "exam_id": exam.id, "exam_code": exam.code, "exam_title": exam.title, "exam_status": exam.status, "epoch": exam.release_epoch,
            "manifest_root": exam.manifest_root, "manifest_size": exam.manifest_size, "manifest_verification": svc.verify_manifest(exam),
            "trustee_slot": t.slot, "sealed_share": share.sealed_share if share else None, "rs_x_pk": s["rs_x_pk"],
            "my_decision": mine.decision if mine else None, "valid_approvals": st["valid_approvals"], "threshold": st["threshold"],
            "approvals": st["approvals"], "server_time": now(),
        })
    return out


class ApprovalReq(BaseModel):
    request_id: int
    message: str = Field(max_length=4000)
    signature: str = Field(max_length=200)
    resealed_share: str | None = Field(default=None, max_length=400)


@router.post("/trustee/approvals")
def approve(req: ApprovalReq, user: User = Depends(TRUSTEE), db: Session = Depends(get_db)):
    a = svc.submit_approval(db, user, req.request_id, req.message, req.signature, req.resealed_share)
    db.commit()
    rr = db.get(ReleaseRequest, req.request_id)
    return {"ok": True, "decision": a.decision, "status": svc.approval_status(db, db.get(Exam, rr.exam_id))}


@router.get("/trustee/history")
def history(user: User = Depends(TRUSTEE), db: Session = Depends(get_db)):
    t = _trustee(db, user)
    rows = db.execute(select(TrusteeApproval, ReleaseRequest, Exam).join(ReleaseRequest, ReleaseRequest.id == TrusteeApproval.request_id)
                      .join(Exam, Exam.id == ReleaseRequest.exam_id).where(TrusteeApproval.trustee_id == t.id).order_by(TrusteeApproval.id.desc())).all()
    return {"slot": t.slot, "ed25519_pk": t.ed25519_pk, "x25519_pk": t.x25519_pk, "items": [
        {"exam_code": e.code, "request_id": r.id, "decision": a.decision, "at": a.created_at, "signature": a.signature, "message": json.loads(a.message)} for a, r, e in rows]}


# ------------------------------------------------------------------ centre
_challenges: dict[str, tuple[int, int, float]] = {}  # challenge -> (centre_id, exam_id, expiry)
_clock = threading.Lock()


@router.get("/centre/me")
def centre_me(user: User = Depends(CENTRE), db: Session = Depends(get_db)):
    c = centre_of(db, user)
    exams = []
    for row, e in db.execute(select(PackageRow, Exam).join(Exam, Exam.id == PackageRow.exam_id).where(PackageRow.centre_id == c.id).order_by(Exam.release_epoch.desc())).all():
        tok = db.execute(select(ReleaseTokenRow).where(ReleaseTokenRow.exam_id == e.id, ReleaseTokenRow.centre_id == c.id)).scalar_one_or_none()
        exams.append({"id": e.id, "code": e.code, "title": e.title, "status": e.status, "release_epoch": e.release_epoch, "not_after": e.not_after,
                      "package_hash": row.package_hash, "provisioned_at": row.provisioned_at, "token_available": bool(tok), "token_channel": tok.channel if tok else None})
    return {"centre": {"id": c.id, "code": c.code, "name": c.name, "region": c.region, "status": c.status, "connectivity": c.connectivity,
                       "ed25519_pk": c.ed25519_pk, "x25519_pk": c.x25519_pk},
            "manifest_pk": b64e(get_keystore().public("manifest_sign")),
            "server_time": now(), "exams": exams}


@router.get("/centre/exams/{exam_id}/package")
def package(exam_id: int, user: User = Depends(CENTRE), db: Session = Depends(get_db)):
    c = centre_of(db, user)
    r = svc.centre_package(db, get_exam(db, exam_id), c, user)
    db.commit()
    return r


@router.get("/centre/exams/{exam_id}/verify")
def verify(exam_id: int, user: User = Depends(CENTRE), db: Session = Depends(get_db)):
    c = centre_of(db, user)
    return svc.verify_assignment(db, get_exam(db, exam_id), c.id)


@router.get("/centre/challenge")
def challenge(exam_id: int, user: User = Depends(CENTRE), db: Session = Depends(get_db)):
    c = centre_of(db, user)
    ch = secrets.token_hex(16)
    with _clock:
        t = time.time()
        for k in [k for k, v in _challenges.items() if v[2] < t]:
            _challenges.pop(k, None)
        _challenges[ch] = (c.id, exam_id, t + 120)
    return {"challenge": ch, "message": f"GP-CENTRE-AUTH-v1|{exam_id}|{c.id}|{ch}"}


class TokenReq(BaseModel):
    challenge: str = Field(min_length=32, max_length=32)
    signature: str = Field(max_length=200)


@router.post("/centre/exams/{exam_id}/token")
def token(exam_id: int, req: TokenReq, request: Request, user: User = Depends(CENTRE), db: Session = Depends(get_db)):
    """Online release: requires (a) centre operator session, (b) proof of
    possession of the centre device key via a one-time challenge, (c) an
    executed 3-of-5 release after T."""
    c = centre_of(db, user)
    if not token_limiter.check(f"{c.id}|{client_ip(request)}"):
        raise HTTPException(429, "rate limited")
    with _clock:
        entry = _challenges.pop(req.challenge, None)  # single use -> replay-proof
    if not entry or entry[0] != c.id or entry[1] != exam_id or entry[2] < time.time():
        audit.record(db, "TOKEN_REQUEST", actor=user, entity_type="centre", entity_id=c.id, outcome="REJECTED", details={"reason": "invalid or replayed challenge"})
        db.commit()
        raise HTTPException(401, "invalid, expired or replayed challenge")
    msg = f"GP-CENTRE-AUTH-v1|{exam_id}|{c.id}|{req.challenge}".encode()
    try:
        sig = b64d(req.signature)
    except Exception:
        sig = b""
    if not ed25519_verify(b64d(c.ed25519_pk), msg, sig):
        audit.record(db, "TOKEN_REQUEST", actor=user, entity_type="centre", entity_id=c.id, outcome="REJECTED", details={"reason": "device signature invalid"})
        db.commit()
        raise HTTPException(401, "centre device credential invalid")
    r = svc.centre_token(db, get_exam(db, exam_id), c, user)
    db.commit()
    return r


class SyncReq(BaseModel):
    events: list[dict] = Field(max_length=2000)


@router.post("/centre/sync")
def sync(req: SyncReq, user: User = Depends(CENTRE), db: Session = Depends(get_db)):
    c = centre_of(db, user)
    r = svc.sync_centre_events(db, c, user, req.events)
    db.commit()
    return r


@router.post("/centre/watchdog/sync")
def watchdog_sync(req: SyncReq, user: User = Depends(CENTRE), db: Session = Depends(get_db)):
    """Hall watchdog events (RF / Wi-Fi / Bluetooth alerts), signed with the centre device key."""
    from ..models import WatchdogEvent

    c = centre_of(db, user)
    r = svc.sync_centre_events(db, c, user, req.events, model=WatchdogEvent, domain=b"GP-WATCHDOG-EVT-v1", audit_type="WATCHDOG_SYNC")
    db.commit()
    return r


class EnrollReq(BaseModel):
    enrollment_code: str = Field(min_length=19, max_length=19)
    ed25519_pk: str = Field(min_length=43, max_length=43)
    x25519_pk: str = Field(min_length=43, max_length=43)


@router.post("/centre/enroll")
def enroll(req: EnrollReq, user: User = Depends(CENTRE), db: Session = Depends(get_db)):
    c = centre_of(db, user)
    h = hashlib.sha256(req.enrollment_code.upper().encode()).hexdigest()
    if not c.enrollment_hash or c.enrollment_hash != h or (c.enrollment_expires or 0) < now():
        audit.record(db, "CREDENTIAL_ENROLLMENT", actor=user, entity_type="centre", entity_id=c.id, outcome="REJECTED")
        db.commit()
        raise HTTPException(403, "invalid or expired enrolment code")
    if len(b64d(req.ed25519_pk)) != 32 or len(b64d(req.x25519_pk)) != 32:
        raise HTTPException(400, "malformed public keys")
    c.ed25519_pk, c.x25519_pk = req.ed25519_pk, req.x25519_pk
    c.enrollment_hash = c.enrollment_expires = None
    c.credential_issued_at, c.status = now(), "ACTIVE"
    audit.record(db, "CREDENTIAL_ENROLLMENT", actor=user, entity_type="centre", entity_id=c.id, details={"ed25519_pk": req.ed25519_pk, "x25519_pk": req.x25519_pk})
    db.commit()
    return {"ok": True}
