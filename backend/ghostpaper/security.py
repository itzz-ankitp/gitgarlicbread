"""Authentication, sessions, CSRF and role-based authorisation.

* Passwords: scrypt (n=2^14, r=8, p=1), per-user salt, constant-time compare.
* Sessions: 256-bit random token in an HttpOnly, SameSite=Strict cookie;
  only SHA-256(token) is stored server-side.
* CSRF: per-session token returned at login, required in X-CSRF-Token for every
  state-changing request (double defence with SameSite=Strict).
* Authorisation: every endpoint declares required roles; the role is read from
  the database row, never from the client.
* Login rate limiting: database-backed sliding windows counting failures per
  (client ip, username) and per client ip; per-username progressive delay only.
  X-Forwarded-For is trusted only from configured proxies.
"""
from __future__ import annotations

import hashlib
import hmac
import os
import secrets
import time

from fastapi import Depends, HTTPException, Request
from sqlalchemy import delete, func, select, update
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
    """Sliding-window limiter whose counters live in the database, so every API
    worker shares them (audit P2-3 / P2-7). `check` = test-and-record (used for
    token fetches); `blocked` + `hit` let login count FAILURES only."""

    def __init__(self, name: str, limit: int, window_s: int):
        self.name, self.limit, self.window = name, limit, window_s

    def _bucket(self, key: str) -> str:
        return f"{self.name}|{key}"[:160]

    def _session(self, db):
        if db is not None:
            return db, False
        from .db import session_factory

        return session_factory()(), True

    def count(self, key: str, db=None) -> int:
        from .models import RateLimitHit

        db, own = self._session(db)
        try:
            t = time.time()
            return db.execute(select(func.count()).select_from(RateLimitHit).where(RateLimitHit.bucket == self._bucket(key), RateLimitHit.at > t - self.window)).scalar_one()
        finally:
            if own:
                db.close()

    def blocked(self, key: str, db=None) -> bool:
        return self.count(key, db) >= self.limit

    def hit(self, key: str, db=None) -> None:
        from .models import RateLimitHit

        db, own = self._session(db)
        try:
            t = time.time()
            db.execute(delete(RateLimitHit).where(RateLimitHit.bucket == self._bucket(key), RateLimitHit.at <= t - self.window))
            db.add(RateLimitHit(bucket=self._bucket(key), at=t))
            db.flush()
            if own:
                db.commit()
        finally:
            if own:
                db.close()

    def check(self, key: str, db=None) -> bool:
        if self.blocked(key, db):
            return False
        self.hit(key, db)
        return True

    def reset(self):
        from .db import session_factory
        from .models import RateLimitHit

        with session_factory()() as db:
            db.execute(delete(RateLimitHit).where(RateLimitHit.bucket.like(f"{self.name}|%")))
            db.commit()


# Login: failures only. Per (client IP, username) a hard limit; per client IP a broader limit
# (credential stuffing); per username across all IPs only a progressive delay - never a lockout,
# so an attacker cannot lock a trustee out from elsewhere (audit P2-3).
login_limiter = RateLimiter("login-ip-user", limit=8, window_s=300)
login_ip_limiter = RateLimiter("login-ip", limit=40, window_s=300)
login_user_failures = RateLimiter("login-user", limit=10**9, window_s=300)
token_limiter = RateLimiter("token", limit=30, window_s=60)


def progressive_delay_s(failures: int) -> float:
    """0 s for the first 3 failures, then 0.25, 0.5, 1, 2 s (capped)."""
    return 0.0 if failures < 4 else min(2.0, 0.25 * 2 ** (failures - 4))


# ------------------------------------------------------------------ single-use challenges (DB-backed)
def issue_challenge(db: Session, purpose: str, subject_id: int, scope: str = "", ttl_s: int = 120) -> str:
    from .models import AuthChallenge

    ch = secrets.token_hex(16)
    t = now()
    db.execute(delete(AuthChallenge).where(AuthChallenge.expires_at < t - 3600))
    db.add(AuthChallenge(challenge=ch, purpose=purpose, subject_id=subject_id, scope=scope, expires_at=t + ttl_s))
    db.flush()
    return ch


def consume_challenge(db: Session, challenge: str, purpose: str, subject_id: int, scope: str = "") -> bool:
    """Atomic compare-and-set: exactly one caller (across all workers) can consume a challenge."""
    from .models import AuthChallenge

    res = db.execute(update(AuthChallenge).where(
        AuthChallenge.challenge == challenge, AuthChallenge.purpose == purpose, AuthChallenge.subject_id == subject_id,
        AuthChallenge.scope == scope, AuthChallenge.consumed_at.is_(None), AuthChallenge.expires_at >= now(),
    ).values(consumed_at=now()))
    db.flush()
    return res.rowcount == 1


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
    """Client address. X-Forwarded-For is honoured ONLY when the direct peer is a
    configured trusted proxy (GP_TRUSTED_PROXIES); the right-most address that is
    not itself a trusted proxy is used, so a client cannot spoof its own IP."""
    peer = request.client.host if request.client else "unknown"
    trusted = set(get_settings().trusted_proxies)
    if peer not in trusted:
        return peer
    chain = [x.strip() for x in request.headers.get("x-forwarded-for", "").split(",") if x.strip()]
    for addr in reversed(chain):
        if addr not in trusted:
            return addr[:64]
    return peer
