"""Trustee and examination-centre endpoints."""
from __future__ import annotations

import hashlib
import json

from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.orm import Session

from .. import audit
from ..crypto.primitives import b64d, b64e, canonical_json, ed25519_verify
from ..db import get_db
from ..keystore import get_keystore
from ..models import Centre, Exam, PackageRow, ReleaseRequest, ReleaseTokenRow, Trustee, TrusteeApproval, TrusteeShare, User, now
from ..security import client_ip, consume_challenge, issue_challenge, require, token_limiter
from ..services import exams as svc
from .common import centre_of, get_exam, key_in_use

router = APIRouter(prefix="/api", tags=["release"])
TRUSTEE = require("TRUSTEE")
CENTRE = require("CENTRE")


# ------------------------------------------------------------------ trustee
def _trustee(db: Session, user: User) -> Trustee:
    t = db.execute(select(Trustee).where(Trustee.user_id == user.id)).scalar_one_or_none()
    if not t:
        raise HTTPException(403, "not a registered trustee")
    return t


@router.get("/trustee/me")
def trustee_me(user: User = Depends(TRUSTEE), db: Session = Depends(get_db)):
    from ..services import trustees as tsvc

    return {"username": user.username, **tsvc.status_view(_trustee(db, user))}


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
            "time_pk": s["time_pk"], "trustee_pk": next((x["ed25519_pk"] for x in s["trustees"] if x["slot"] == t.slot), None),
            "protocol": exam.protocol_version or 1,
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
CHALLENGE_TTL_S = 120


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
    ch = issue_challenge(db, "CENTRE_TOKEN", c.id, str(exam_id), CHALLENGE_TTL_S)
    db.commit()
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
    if not token_limiter.check(f"{c.id}|{client_ip(request)}", db):
        raise HTTPException(429, "rate limited")
    if not consume_challenge(db, req.challenge, "CENTRE_TOKEN", c.id, str(exam_id)):  # atomic single use -> replay-proof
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


class WatchdogSyncReq(BaseModel):
    device_pk: str = Field(min_length=43, max_length=43)
    events: list[dict] = Field(max_length=2000)


@router.post("/centre/watchdog/sync")
def watchdog_sync(req: WatchdogSyncReq, user: User = Depends(CENTRE), db: Session = Depends(get_db)):
    """Hall watchdog events, signed with a DEDICATED, separately enrolled watchdog key (P2-8).
    The centre's paper-unlocking key is never accepted here."""
    from ..models import WatchdogDevice, WatchdogEvent

    c = centre_of(db, user)
    dev = db.execute(select(WatchdogDevice).where(WatchdogDevice.centre_id == c.id, WatchdogDevice.ed25519_pk == req.device_pk,
                                                  WatchdogDevice.status == "ACTIVE")).scalar_one_or_none()
    if dev is None:
        audit.record(db, "WATCHDOG_SYNC", actor=user, entity_type="centre", entity_id=c.id, outcome="REJECTED", details={"reason": "unknown or revoked watchdog device"})
        db.commit()
        raise HTTPException(403, "watchdog device is not enrolled for this centre (centre unlocking keys are not accepted)")
    r = svc.sync_centre_events(db, c, user, req.events, model=WatchdogEvent, domain=b"GP-WATCHDOG-EVT-v1", audit_type="WATCHDOG_SYNC",
                               pk_b64=dev.ed25519_pk, stream="WATCHDOG", scope={"device_id": dev.id})
    db.commit()
    return r


class WatchdogEnrollReq(BaseModel):
    enrollment_code: str = Field(min_length=32, max_length=32)
    ed25519_pk: str = Field(min_length=43, max_length=43)
    signature: str = Field(min_length=80, max_length=100)


def watchdog_enrollment_statement(centre_code: str, code: str, ed_pk: str) -> bytes:
    return canonical_json({"domain": "GP-WATCHDOG-ENROLL-v1", "centre": centre_code, "enrollment_code_sha256": hashlib.sha256(code.strip().encode()).hexdigest(), "ed25519_pk": ed_pk})


@router.post("/centre/watchdog/enroll")
def watchdog_enroll(req: WatchdogEnrollReq, user: User = Depends(CENTRE), db: Session = Depends(get_db)):
    from ..models import WatchdogDevice

    c = centre_of(db, user)
    if not ed25519_verify(b64d(req.ed25519_pk), watchdog_enrollment_statement(c.code, req.enrollment_code, req.ed25519_pk), b64d(req.signature)):
        raise HTTPException(403, "proof of possession of the watchdog key failed")
    if key_in_use(db, req.ed25519_pk, req.ed25519_pk) or db.execute(select(WatchdogDevice).where(WatchdogDevice.ed25519_pk == req.ed25519_pk)).first():
        raise HTTPException(409, "key already registered to another credential")
    if not consume_challenge(db, req.enrollment_code, "WATCHDOG_ENROLL", c.id, ""):
        audit.record(db, "WATCHDOG_DEVICE_ENROLLED", actor=user, entity_type="centre", entity_id=c.id, outcome="REJECTED", details={"reason": "invalid, expired or used code"})
        db.commit()
        raise HTTPException(403, "invalid, expired or already used watchdog enrolment code")
    dev = WatchdogDevice(centre_id=c.id, ed25519_pk=req.ed25519_pk)
    db.add(dev)
    db.flush()
    audit.record(db, "WATCHDOG_DEVICE_ENROLLED", actor=user, entity_type="centre", entity_id=c.id, details={"device_id": dev.id, "ed25519_pk": req.ed25519_pk})
    db.commit()
    return {"ok": True, "device_id": dev.id}


class EnrollReq(BaseModel):
    enrollment_code: str = Field(min_length=19, max_length=19)
    ed25519_pk: str = Field(min_length=43, max_length=43)
    x25519_pk: str = Field(min_length=43, max_length=43)
    # Ed25519 signature over centre_enrollment_message(...) - proof of possession of the new device key
    signature: str = Field(min_length=80, max_length=100)


def centre_enrollment_message(centre_id: int, code: str, ed_pk: str, x_pk: str) -> bytes:
    return canonical_json({"domain": "GP-CENTRE-ENROLL-v1", "centre_id": centre_id, "enrollment_code_sha256": hashlib.sha256(code.upper().encode()).hexdigest(),
                           "ed25519_pk": ed_pk, "x25519_pk": x_pk})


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
    if not ed25519_verify(b64d(req.ed25519_pk), centre_enrollment_message(c.id, req.enrollment_code, req.ed25519_pk, req.x25519_pk), b64d(req.signature)):
        audit.record(db, "CREDENTIAL_ENROLLMENT", actor=user, entity_type="centre", entity_id=c.id, outcome="REJECTED", details={"reason": "proof of possession failed"})
        db.commit()
        raise HTTPException(403, "proof of possession of the new device key failed")
    if key_in_use(db, req.ed25519_pk, req.x25519_pk):
        raise HTTPException(409, "public key already registered to another credential")
    c.ed25519_pk, c.x25519_pk = req.ed25519_pk, req.x25519_pk
    c.enrollment_hash = c.enrollment_expires = None
    c.credential_issued_at, c.status = now(), "ACTIVE"
    audit.record(db, "CREDENTIAL_ENROLLMENT", actor=user, entity_type="centre", entity_id=c.id, details={"ed25519_pk": req.ed25519_pk, "x25519_pk": req.x25519_pk})
    db.commit()
    return {"ok": True, "note": "Examinations already sealed for this centre remain bound to the previous device key; keep that key until they are released."}


# ------------------------------------------------------------------ trustee device enrolment (P1-1)
class TrusteeEnrollReq(BaseModel):
    invitation_code: str = Field(min_length=20, max_length=80)
    ed25519_pk: str = Field(min_length=43, max_length=43)
    x25519_pk: str = Field(min_length=43, max_length=43)
    key_version: int = Field(ge=1, le=10_000)
    message: str = Field(max_length=2000)
    signature: str = Field(min_length=80, max_length=100)


@router.post("/trustee/enroll")
def trustee_enroll(req: TrusteeEnrollReq, user: User = Depends(TRUSTEE), db: Session = Depends(get_db)):
    """The trustee device generated both key pairs locally; only public keys and a
    proof-of-possession signature reach the server."""
    from ..services import trustees as tsvc

    t = tsvc.complete_enrollment(db, user, req.invitation_code, req.ed25519_pk, req.x25519_pk, req.key_version, req.message, req.signature)
    db.commit()
    return {"ok": True, "slot": t.slot, "key_version": t.key_version, "status": t.status}
