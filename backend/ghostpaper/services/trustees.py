"""Independent trustee enrolment ceremony (audit P1-1).

1. The administrator issues a one-time, expiring invitation bound to ONE
   trustee identity (only SHA-256 of the code is stored).
2. The trustee's own device generates Ed25519 + X25519 key pairs locally.
3. The device signs a canonical enrolment statement (invitation hash,
   identity, both public keys, key version, protocol) with the new Ed25519 key.
4. The server verifies invitation + proof of possession + key uniqueness and
   stores PUBLIC keys only.

The server never generates, receives or stores trustee private keys.
Re-enrolment (new key version) and revocation are supported; examinations
already sealed remain pinned to the keys that were active when they were sealed.
"""
from __future__ import annotations

import hashlib
import secrets

from sqlalchemy import select
from sqlalchemy.orm import Session

from .. import audit
from ..api.common import key_in_use
from ..crypto.primitives import b64d, canonical_json, ed25519_verify
from ..models import Trustee, TrusteeEnrollment, User, now
from .exams import ServiceError

ENROLL_DOMAIN = "GP-TRUSTEE-ENROLL-v1"
INVITATION_TTL_S = 72 * 3600


def _code_hash(code: str) -> str:
    return hashlib.sha256(code.strip().encode()).hexdigest()


def enrollment_statement(code: str, slot: int, username: str, ed_pk: str, x_pk: str, key_version: int) -> str:
    return canonical_json({
        "domain": ENROLL_DOMAIN, "invitation_sha256": _code_hash(code), "trustee_slot": slot, "username": username,
        "ed25519_pk": ed_pk, "x25519_pk": x_pk, "key_version": key_version, "protocol": 2,
    }).decode()


def issue_invitation(db: Session, actor: User, trustee: Trustee, ttl_s: int = INVITATION_TTL_S) -> tuple[str, TrusteeEnrollment]:
    code = "GPT-" + secrets.token_urlsafe(24)
    kv = (trustee.key_version or 0) + 1 if trustee.ed25519_pk else 1
    # any outstanding invitation for this trustee is superseded
    for old in db.execute(select(TrusteeEnrollment).where(TrusteeEnrollment.trustee_id == trustee.id, TrusteeEnrollment.used_at.is_(None))).scalars():
        old.expires_at = min(old.expires_at, now() - 1)
    inv = TrusteeEnrollment(trustee_id=trustee.id, code_hash=_code_hash(code), expires_at=now() + ttl_s, key_version=kv, created_by=actor.id)
    db.add(inv)
    db.flush()
    audit.record(db, "TRUSTEE_ENROLLMENT_ISSUED", actor=actor, entity_type="trustee", entity_id=trustee.id, details={"slot": trustee.slot, "key_version": kv, "expires_at": inv.expires_at})
    return code, inv


def complete_enrollment(db: Session, user: User, code: str, ed_pk: str, x_pk: str, key_version: int, message: str, signature: str) -> Trustee:
    t = db.execute(select(Trustee).where(Trustee.user_id == user.id)).scalar_one_or_none()

    def reject(reason: str, status: int = 403):
        audit.record(db, "TRUSTEE_ENROLLMENT", actor=user, entity_type="trustee", entity_id=t.id if t else "", outcome="REJECTED", details={"reason": reason})
        db.commit()
        raise ServiceError(status, reason, "ENROLLMENT_REJECTED")

    if not t:
        raise ServiceError(403, "user is not a registered trustee")
    inv = db.execute(select(TrusteeEnrollment).where(TrusteeEnrollment.code_hash == _code_hash(code))).scalar_one_or_none()
    if not inv or inv.trustee_id != t.id:
        reject("invitation is invalid or was issued to a different trustee")
    if inv.used_at is not None:
        reject("invitation has already been used (replay)")
    if inv.expires_at < now():
        reject("invitation has expired")
    if key_version != inv.key_version:
        reject("key version does not match the invitation")
    try:
        if len(b64d(ed_pk)) != 32 or len(b64d(x_pk)) != 32:
            raise ValueError
    except Exception:
        reject("malformed public keys", 400)
    expected = enrollment_statement(code, t.slot, user.username, ed_pk, x_pk, key_version)
    if message != expected:
        reject("enrolment statement does not match the invitation, identity or keys", 400)
    try:
        sig = b64d(signature)
    except Exception:
        sig = b""
    if not ed25519_verify(b64d(ed_pk), message.encode(), sig):
        reject("proof of possession failed: statement not signed by the new Ed25519 key")
    if key_in_use(db, ed_pk, x_pk, exclude_trustee_id=None):
        reject("public key already registered to another credential", 409)
    inv.used_at = now()
    prev = {"ed25519_pk": t.ed25519_pk, "key_version": t.key_version} if t.ed25519_pk else None
    t.ed25519_pk, t.x25519_pk = ed_pk, x_pk
    t.key_version = key_version
    t.enrolled_at = now()
    t.status = "ACTIVE"
    t.revoked_at = None
    t.enrollment_method = "DEVICE_CEREMONY"
    audit.record(db, "TRUSTEE_ENROLLMENT", actor=user, entity_type="trustee", entity_id=t.id, details={
        "slot": t.slot, "key_version": key_version, "ed25519_pk": ed_pk, "x25519_pk": x_pk, "replaced": prev,
        "statement_sha256": hashlib.sha256(message.encode()).hexdigest()})
    return t


def revoke(db: Session, actor: User, t: Trustee) -> None:
    t.status = "REVOKED"
    t.revoked_at = now()
    for inv in db.execute(select(TrusteeEnrollment).where(TrusteeEnrollment.trustee_id == t.id, TrusteeEnrollment.used_at.is_(None))).scalars():
        inv.expires_at = min(inv.expires_at, now() - 1)
    audit.record(db, "CREDENTIAL_REVOKED", actor=actor, entity_type="trustee", entity_id=t.id, details={"slot": t.slot, "key_version": t.key_version})


def status_view(t: Trustee) -> dict:
    return {"slot": t.slot, "status": t.status, "key_version": t.key_version, "enrolled_at": t.enrolled_at,
            "enrollment_method": t.enrollment_method, "ed25519_pk": t.ed25519_pk or None}

