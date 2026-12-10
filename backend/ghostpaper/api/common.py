from __future__ import annotations

from fastapi import HTTPException
from sqlalchemy.orm import Session

from ..models import Centre, Exam, User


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
