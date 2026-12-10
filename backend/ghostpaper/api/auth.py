from __future__ import annotations

import hashlib
import secrets
import time

from fastapi import APIRouter, Depends, HTTPException, Request, Response
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.orm import Session

from .. import audit
from ..config import get_settings
from ..crypto.primitives import b64d, ed25519_verify
from ..db import get_db
from ..models import Centre, SessionRow, Trustee, User, now
from ..security import (
    COOKIE,
    _h,
    authenticate,
    client_ip,
    consume_challenge,
    create_session,
    current_session,
    issue_challenge,
    login_ip_limiter,
    login_limiter,
    login_user_failures,
    progressive_delay_s,
)
from .common import user_view

router = APIRouter(prefix="/api/auth", tags=["auth"])
CLIENT_HEADER = "x-gp-client"


class DeviceProof(BaseModel):
    challenge: str = Field(min_length=32, max_length=32)
    signature: str = Field(min_length=80, max_length=100)


class LoginReq(BaseModel):
    username: str = Field(min_length=1, max_length=64)
    password: str = Field(min_length=1, max_length=256)
    # Optional proof of possession of the account's enrolled device key (trustees / centres).
    # A valid proof bypasses IP-based throttling, so a shared-IP attacker cannot lock a trustee out.
    device_proof: DeviceProof | None = None


def _device_pk(db: Session, u: User) -> str | None:
    if u.role == "TRUSTEE":
        t = db.execute(select(Trustee).where(Trustee.user_id == u.id)).scalar_one_or_none()
        return t.ed25519_pk if t and t.status == "ACTIVE" and t.ed25519_pk else None
    if u.role == "CENTRE" and u.centre_id:
        c = db.get(Centre, u.centre_id)
        return c.ed25519_pk if c and c.status == "ACTIVE" else None
    return None


def login_challenge_message(username: str, challenge: str) -> bytes:
    return f"GP-LOGIN-PROOF-v1|{username}|{challenge}".encode()


@router.get("/login-challenge")
def login_challenge(username: str, db: Session = Depends(get_db)):
    """Challenge for device proof-of-possession at login. Issued for any username
    (no account enumeration); only meaningful for accounts with an enrolled device key."""
    u = db.execute(select(User).where(User.username == username[:64])).scalar_one_or_none()
    ch = issue_challenge(db, "LOGIN_PROOF", u.id if u else 0, username[:64].lower(), 120)
    db.commit()
    return {"challenge": ch, "message": login_challenge_message(username[:64], ch).decode()}


@router.post("/login")
def login(req: LoginReq, request: Request, response: Response, db: Session = Depends(get_db)):
    ip = client_ip(request)
    uname = req.username.lower()
    proven = False
    if req.device_proof is not None:
        u0 = db.execute(select(User).where(User.username == req.username)).scalar_one_or_none()
        pk = _device_pk(db, u0) if u0 else None
        if u0 and pk and consume_challenge(db, req.device_proof.challenge, "LOGIN_PROOF", u0.id, uname):
            try:
                proven = ed25519_verify(b64d(pk), login_challenge_message(req.username, req.device_proof.challenge), b64d(req.device_proof.signature))
            except Exception:
                proven = False
    if not proven and (login_limiter.blocked(f"{ip}|{uname}", db) or login_ip_limiter.blocked(ip, db)):
        audit.record(db, "AUTH_LOGIN", actor_label=req.username[:64], outcome="RATE_LIMITED", details={"ip": ip})
        db.commit()
        raise HTTPException(429, "too many failed login attempts from this address; try again later or sign in with your device key")
    delay = progressive_delay_s(login_user_failures.count(uname, db))
    if delay and not proven:
        time.sleep(delay)  # per-username slow-down, never a lockout
    u = authenticate(db, req.username, req.password)
    if not u:
        login_limiter.hit(f"{ip}|{uname}", db)
        login_ip_limiter.hit(ip, db)
        login_user_failures.hit(uname, db)
        audit.record(db, "AUTH_LOGIN", actor_label=req.username[:64], outcome="FAILURE", details={"ip": ip, "device_proof": bool(req.device_proof)})
        db.commit()
        raise HTTPException(401, "invalid credentials")
    token, csrf = create_session(db, u, ip)
    audit.record(db, "AUTH_LOGIN", actor=u, details={"ip": ip, "device_proof": proven})
    db.commit()
    s = get_settings()
    response.set_cookie(COOKIE, token, httponly=True, secure=s.cookie_secure, samesite="strict", max_age=s.session_ttl_minutes * 60, path="/")
    return {"user": user_view(u), "csrf": csrf}


@router.post("/logout")
def logout(response: Response, sess=Depends(current_session), db: Session = Depends(get_db)):
    u, s = sess
    s = db.merge(s)
    s.revoked = True
    audit.record(db, "AUTH_LOGOUT", actor=u)
    db.commit()
    response.delete_cookie(COOKIE, path="/")
    return {"ok": True}


@router.get("/me")
def me(sess=Depends(current_session)):
    """Read-only: the current user. (CSRF rotation moved to POST /api/auth/session.)"""
    u, _ = sess
    return {"user": user_view(u)}


@router.post("/session")
def resume_session(request: Request, db: Session = Depends(get_db)):
    """Resume a session after a page reload: returns the user and a freshly rotated
    CSRF token. It cannot require the old CSRF token (the page lost it), so it
    requires the custom X-GP-Client header instead: a cross-site page cannot send
    that header without a CORS preflight, which only the configured origins pass.
    The session cookie is SameSite=Strict as well."""
    if request.headers.get(CLIENT_HEADER) != "web":
        raise HTTPException(403, "missing client header")
    token = request.cookies.get(COOKIE)
    if not token:
        raise HTTPException(401, "not authenticated")
    s = db.execute(select(SessionRow).where(SessionRow.token_hash == _h(token))).scalar_one_or_none()
    if not s or s.revoked or s.expires_at < now():
        raise HTTPException(401, "session expired")
    u = db.get(User, s.user_id)
    if not u or not u.active:
        raise HTTPException(401, "account disabled")
    csrf = secrets.token_urlsafe(24)
    s.csrf_hash = hashlib.sha256(csrf.encode()).hexdigest()
    db.commit()
    return {"user": user_view(u), "csrf": csrf}

