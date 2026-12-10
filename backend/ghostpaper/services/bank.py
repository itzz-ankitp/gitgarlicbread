"""Question-bank access helpers (vault-encrypted bodies, version history)."""
from __future__ import annotations

from sqlalchemy import select
from sqlalchemy.orm import Session

from ..crypto.primitives import canonical_json, sha256_hex
from ..generation import label_for
from ..models import Question, QuestionVersion, Topic, User, now
from ..vault import open_json, seal_json


def ctx(qid: int, version: int) -> str:
    return f"question:{qid}:v{version}"


def body_of(v: QuestionVersion) -> dict:
    return open_json(ctx(v.question_id, v.version), v.body_enc)


def add_version(db: Session, q: Question, body: dict, author: User) -> QuestionVersion:
    """Append a new immutable version. Old versions are never overwritten."""
    last = db.execute(select(QuestionVersion).where(QuestionVersion.question_id == q.id).order_by(QuestionVersion.version.desc()).limit(1)).scalar_one_or_none()
    ver = (last.version + 1) if last else 1
    clean = {"stem": body["stem"], "options": list(body["options"]), "answer": int(body["answer"]), "explanation": body.get("explanation", "")}
    v = QuestionVersion(question_id=q.id, version=ver, body_enc=seal_json(ctx(q.id, ver), clean), content_hash=sha256_hex(canonical_json(clean)), created_by=author.id)
    db.add(v)
    q.current_version = ver
    q.updated_at = now()
    db.flush()
    return v


def get_version(db: Session, qid: int, version: int) -> QuestionVersion:
    return db.execute(select(QuestionVersion).where(QuestionVersion.question_id == qid, QuestionVersion.version == version)).scalar_one()


def question_view(db: Session, q: Question, include_body: bool = True, version: int | None = None) -> dict:
    d = {
        "id": q.id,
        "ref": f"Q{q.id:05d}",
        "topic_id": q.topic_id,
        "topic": q.topic.code if q.topic else None,
        "topic_name": q.topic.name if q.topic else None,
        "setter_id": q.setter_id,
        "setter": q.setter.setter_code if q.setter else None,
        "status": q.status,
        "current_version": q.current_version,
        "approved_version": q.approved_version,
        "difficulty_b": q.difficulty_b,
        "difficulty_label": q.difficulty_label,
        "difficulty_se": q.difficulty_se,
        "calibration_status": q.calibration_status or "UNCALIBRATED",
        "updated_at": q.updated_at,
    }
    if include_body:
        v = get_version(db, q.id, version or q.current_version)
        d["body"] = body_of(v)
        d["content_hash"] = v.content_hash
    return d


def set_difficulty(q: Question, b: float):
    q.difficulty_b = float(max(-3.0, min(3.0, b)))
    q.difficulty_label = label_for(q.difficulty_b)


def topics(db: Session) -> list[Topic]:
    return db.execute(select(Topic).order_by(Topic.code)).scalars().all()
