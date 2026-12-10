from __future__ import annotations

import hashlib
import secrets

from fastapi import APIRouter, Depends, HTTPException, Request, Response
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from .. import audit
from ..config import get_settings
from ..db import get_db
from ..security import COOKIE, authenticate, client_ip, create_session, current_session, login_limiter
from .common import user_view

router = APIRouter(prefix="/api/auth", tags=["auth"])


class LoginReq(BaseModel):
    username: str = Field(min_length=1, max_length=64)
    password: str = Field(min_length=1, max_length=256)


@router.post("/login")
def login(req: LoginReq, request: Request, response: Response, db: Session = Depends(get_db)):
    ip = client_ip(request)
    if not login_limiter.check(f"{ip}|{req.username.lower()}"):
        audit.record(db, "AUTH_LOGIN", actor_label=req.username[:64], outcome="RATE_LIMITED", details={"ip": ip})
        db.commit()
        raise HTTPException(429, "too many login attempts; try again later")
    u = authenticate(db, req.username, req.password)
    if not u:
        audit.record(db, "AUTH_LOGIN", actor_label=req.username[:64], outcome="FAILURE", details={"ip": ip})
        db.commit()
        raise HTTPException(401, "invalid credentials")
    token, csrf = create_session(db, u, ip)
    audit.record(db, "AUTH_LOGIN", actor=u, details={"ip": ip})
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
def me(sess=Depends(current_session), db: Session = Depends(get_db)):
    """Returns the user and a freshly rotated CSRF token (the response is not
    readable cross-origin, and the cookie is SameSite=Strict)."""
    u, s = sess
    s = db.merge(s)
    csrf = secrets.token_urlsafe(24)
    s.csrf_hash = hashlib.sha256(csrf.encode()).hexdigest()
    db.commit()
    return {"user": user_view(u), "csrf": csrf}
