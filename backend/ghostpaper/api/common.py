from __future__ import annotations

from fastapi import HTTPException
from sqlalchemy import or_, select
from sqlalchemy.orm import Session

from ..models import Centre, Exam, Trustee, User


def get_exam(db: Session, exam_id: int) -> Exam:
    e = db.get(Exam, exam_id)
    if not e:
        raise HTTPException(404, "exam not found")
    return e


def centre_of(db: Session, user: User) -> Centre:
    """A centre user may only ever act for the centre bound to their account
    (the centre id is never taken from the request -> no IDOR)."""
    if user.role != "CENTRE" or not user.centre_id:
        raise HTTPException(403, "not a centre account")
    c = db.get(Centre, user.centre_id)
    if not c:
        raise HTTPException(404, "centre not found")
    return c


def user_view(u: User) -> dict:
    return {"id": u.id, "username": u.username, "display_name": u.display_name, "role": u.role, "active": u.active,
            "centre_id": u.centre_id, "setter_code": u.setter_code, "created_at": u.created_at}


def key_in_use(db: Session, ed_pk: str, x_pk: str, exclude_trustee_id: int | None = None) -> bool:
    """A public key may belong to exactly one credential (trustee or centre)."""
    keys = [ed_pk, x_pk]
    t = db.execute(select(Trustee).where(or_(Trustee.ed25519_pk.in_(keys), Trustee.x25519_pk.in_(keys)))).scalars().all()
    if any(x.id != exclude_trustee_id for x in t):
        return True
    return db.execute(select(Centre.id).where(or_(Centre.ed25519_pk.in_(keys), Centre.x25519_pk.in_(keys)))).first() is not None
