"""Authentication, sessions, CSRF and role-based authorisation.

* Passwords: scrypt (n=2^14, r=8, p=1), per-user salt, constant-time compare.
* Sessions: 256-bit random token in an HttpOnly, SameSite=Strict cookie;
  only SHA-256(token) is stored server-side.
* CSRF: per-session token returned at login, required in X-CSRF-Token for every
  state-changing request (double defence with SameSite=Strict).
* Authorisation: every endpoint declares required roles; the role is read from
  the database row, never from the client.
* Login rate limiting: sliding window per (ip, username).
"""
from __future__ import annotations

import hashlib
import hmac
import os
import secrets
import threading
import time
from collections import defaultdict, deque

from fastapi import Depends, HTTPException, Request
from sqlalchemy import select
from sqlalchemy.orm import Session

from .config import get_settings
from .db import get_db
from .models import SessionRow, User, now

SCRYPT = {"n": 2**14, "r": 8, "p": 1, "dklen": 32}
COOKIE = "gp_session"


def hash_password(pw: str) -> str:
    salt = os.urandom(16)
    dk = hashlib.scrypt(pw.encode(), salt=salt, **SCRYPT)
    return f"scrypt${salt.hex()}${dk.hex()}"


def verify_password(pw: str, stored: str) -> bool:
    try:
        alg, salt, dk = stored.split("$")
    except ValueError:
        return False
    if alg != "scrypt":
        return False
    cand = hashlib.scrypt(pw.encode(), salt=bytes.fromhex(salt), **SCRYPT)
    return hmac.compare_digest(cand.hex(), dk)


_DUMMY = hash_password("timing-equaliser")


def _h(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


class RateLimiter:
    def __init__(self, limit: int, window_s: int):
        self.limit, self.window = limit, window_s
        self.hits: dict[str, deque] = defaultdict(deque)
        self.lock = threading.Lock()

    def check(self, key: str) -> bool:
        t = time.monotonic()
        with self.lock:
            q = self.hits[key]
            while q and t - q[0] > self.window:
                q.popleft()
            if len(q) >= self.limit:
                return False
            q.append(t)
            return True

    def reset(self):
        with self.lock:
            self.hits.clear()


login_limiter = RateLimiter(limit=8, window_s=300)
token_limiter = RateLimiter(limit=30, window_s=60)


def create_session(db: Session, user: User, ip: str | None) -> tuple[str, str]:
    token = secrets.token_urlsafe(32)
    csrf = secrets.token_urlsafe(24)
    db.add(SessionRow(token_hash=_h(token), csrf_hash=_h(csrf), user_id=user.id, expires_at=now() + get_settings().session_ttl_minutes * 60, ip=ip))
    db.flush()
    return token, csrf


def authenticate(db: Session, username: str, password: str) -> User | None:
    u = db.execute(select(User).where(User.username == username)).scalar_one_or_none()
    if not u:
        verify_password(password, _DUMMY)  # equalise timing
        return None
    if not u.active or not verify_password(password, u.password_hash):
        return None
    return u


def current_session(request: Request, db: Session = Depends(get_db)) -> tuple[User, SessionRow]:
    token = request.cookies.get(COOKIE)
    if not token:
        raise HTTPException(401, "not authenticated")
    s = db.execute(select(SessionRow).where(SessionRow.token_hash == _h(token))).scalar_one_or_none()
    if not s or s.revoked or s.expires_at < now():
        raise HTTPException(401, "session expired")
    u = db.get(User, s.user_id)
    if not u or not u.active:
        raise HTTPException(401, "account disabled")
    if request.method not in ("GET", "HEAD", "OPTIONS"):
        csrf = request.headers.get("x-csrf-token", "")
        if not csrf or not hmac.compare_digest(_h(csrf), s.csrf_hash):
            raise HTTPException(403, "CSRF token missing or invalid")
    return u, s


def current_user(sess=Depends(current_session)) -> User:
    return sess[0]


def require(*roles: str):
    def dep(user: User = Depends(current_user)) -> User:
        if user.role not in roles:
            raise HTTPException(403, f"role {user.role} is not permitted to perform this action")
        return user

    return dep


def client_ip(request: Request) -> str:
    return request.client.host if request.client else "unknown"
