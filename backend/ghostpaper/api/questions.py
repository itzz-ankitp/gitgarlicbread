"""Setter and reviewer workflows. Setters see only their own questions;
reviewers see only submitted questions; no role can edit an approved version."""
from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel, Field, field_validator
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from .. import audit
from ..db import get_db
from ..models import Question, QuestionReview, Topic, User, now
from ..security import current_user, require
from ..services.bank import add_version, question_view, set_difficulty

router = APIRouter(prefix="/api", tags=["questions"])
SETTER = require("SETTER")
REVIEWER = require("REVIEWER")
QUOTA = 75  # assigned items per setter per cycle
RESERVE = 10  # extra drafts allowed to replace rejected/retired items


class QuestionBody(BaseModel):
    topic_id: int
    stem: str = Field(min_length=15, max_length=2000)
    options: list[str] = Field(min_length=4, max_length=4)
    answer: int = Field(ge=0, le=3)
    explanation: str = Field(default="", max_length=4000)
    difficulty_b: float = Field(default=0.0, ge=-3, le=3)

    @field_validator("options")
    @classmethod
    def distinct(cls, v):
        v = [o.strip() for o in v]
        if any(not o for o in v) or len(set(v)) != 4:
            raise ValueError("four distinct non-empty options required")
        return v


@router.get("/topics")
def topics(user: User = Depends(current_user), db: Session = Depends(get_db)):
    return [{"id": t.id, "code": t.code, "name": t.name} for t in db.execute(select(Topic).order_by(Topic.code)).scalars()]


@router.get("/setter/questions")
def my_questions(status: str = "", page: int = Query(1, ge=1), user: User = Depends(SETTER), db: Session = Depends(get_db)):
    stmt = select(Question).where(Question.setter_id == user.id)
    if status:
        stmt = stmt.where(Question.status == status)
    total = db.execute(select(func.count()).select_from(stmt.subquery())).scalar_one()
    rows = db.execute(stmt.order_by(Question.updated_at.desc(), Question.id.desc()).offset((page - 1) * 25).limit(25)).scalars().all()
    return {"total": total, "items": [question_view(db, q) for q in rows]}


@router.get("/setter/quota")
def quota(user: User = Depends(SETTER), db: Session = Depends(get_db)):
    by_status = dict(db.execute(select(Question.status, func.count()).where(Question.setter_id == user.id).group_by(Question.status)).all())
    by_topic = db.execute(select(Topic.code, func.count()).join(Question, Question.topic_id == Topic.id).where(Question.setter_id == user.id).group_by(Topic.code)).all()
    return {"quota": QUOTA, "reserve": RESERVE, "total": sum(by_status.values()), "by_status": by_status, "by_topic": dict(by_topic), "setter_code": user.setter_code}


def _own(db: Session, user: User, qid: int) -> Question:
    q = db.get(Question, qid)
    if not q or q.setter_id != user.id:
        raise HTTPException(404, "question not found")  # 404, not 403: do not confirm existence of others' items
    return q


@router.get("/setter/questions/{qid}")
def get_mine(qid: int, user: User = Depends(SETTER), db: Session = Depends(get_db)):
    q = _own(db, user, qid)
    d = question_view(db, q)
    d["reviews"] = [{"decision": r.decision, "comment": r.comment, "version": r.version, "at": r.created_at}
                    for r in db.execute(select(QuestionReview).where(QuestionReview.question_id == q.id).order_by(QuestionReview.id.desc())).scalars()]
    return d


@router.post("/setter/questions")
def create(req: QuestionBody, user: User = Depends(SETTER), db: Session = Depends(get_db)):
    n = db.execute(select(func.count()).select_from(Question).where(Question.setter_id == user.id, Question.status != "RETIRED")).scalar_one()
    if n >= QUOTA + RESERVE:
        raise HTTPException(409, f"setter limit reached ({QUOTA} assigned + {RESERVE} reserve)")
    if not db.get(Topic, req.topic_id):
        raise HTTPException(400, "unknown topic")
    q = Question(topic_id=req.topic_id, setter_id=user.id, status="DRAFT", calibration_status="UNCALIBRATED")
    set_difficulty(q, req.difficulty_b)
    db.add(q)
    db.flush()
    v = add_version(db, q, req.model_dump(), user)
    audit.record(db, "QUESTION_CREATED", actor=user, entity_type="question", entity_id=q.id, details={"version": v.version, "content_hash": v.content_hash})
    db.commit()
    return question_view(db, q)


@router.put("/setter/questions/{qid}")
def update(qid: int, req: QuestionBody, user: User = Depends(SETTER), db: Session = Depends(get_db)):
    q = _own(db, user, qid)
    if q.status not in ("DRAFT", "REJECTED"):
        raise HTTPException(409, f"{q.status} questions cannot be edited")
    if not db.get(Topic, req.topic_id):
        raise HTTPException(400, "unknown topic")
    q.topic_id = req.topic_id
    set_difficulty(q, req.difficulty_b)
    q.calibration_status, q.difficulty_se = "UNCALIBRATED", None  # a setter's estimate is never treated as calibrated
    q.status = "DRAFT"
    v = add_version(db, q, req.model_dump(), user)
    audit.record(db, "QUESTION_MODIFIED", actor=user, entity_type="question", entity_id=q.id, details={"version": v.version, "content_hash": v.content_hash})
    db.commit()
    return question_view(db, q)


@router.post("/setter/questions/{qid}/submit")
def submit(qid: int, user: User = Depends(SETTER), db: Session = Depends(get_db)):
    q = _own(db, user, qid)
    if q.status != "DRAFT":
        raise HTTPException(409, "only drafts can be submitted")
    q.status, q.updated_at = "SUBMITTED", now()
    audit.record(db, "QUESTION_SUBMITTED", actor=user, entity_type="question", entity_id=q.id, details={"version": q.current_version})
    db.commit()
    return question_view(db, q, include_body=False)


# ------------------------------------------------------------------ reviewer
@router.get("/reviewer/queue")
def queue(topic_id: int | None = None, page: int = Query(1, ge=1), user: User = Depends(REVIEWER), db: Session = Depends(get_db)):
    stmt = select(Question).where(Question.status == "SUBMITTED")
    if topic_id:
        stmt = stmt.where(Question.topic_id == topic_id)
    total = db.execute(select(func.count()).select_from(stmt.subquery())).scalar_one()
    rows = db.execute(stmt.order_by(Question.updated_at).offset((page - 1) * 25).limit(25)).scalars().all()
    reviewed = db.execute(select(func.count()).select_from(QuestionReview).where(QuestionReview.reviewer_id == user.id)).scalar_one()
    return {"total": total, "reviewed_by_me": reviewed, "items": [question_view(db, q) for q in rows]}


@router.get("/reviewer/questions/{qid}")
def review_detail(qid: int, user: User = Depends(REVIEWER), db: Session = Depends(get_db)):
    q = db.get(Question, qid)
    if not q or q.status not in ("SUBMITTED",):
        raise HTTPException(404, "question not in review queue")
    return question_view(db, q)


class ReviewReq(BaseModel):
    decision: str = Field(pattern="^(APPROVE|REJECT)$")
    comment: str = Field(default="", max_length=2000)
    calibrated_b: float | None = Field(default=None, ge=-3, le=3)
    # Calibration evidence (P2-4). Without SE + sample size + method a calibrated_b is only PROVISIONAL.
    difficulty_se: float | None = Field(default=None, gt=0, le=3)
    calibration_sample_size: int | None = Field(default=None, ge=1, le=10_000_000)
    calibration_method: str | None = Field(default=None, max_length=64)
    calibration_version: str | None = Field(default=None, max_length=32)
    version: int


@router.post("/reviewer/questions/{qid}/review")
def review(qid: int, req: ReviewReq, user: User = Depends(REVIEWER), db: Session = Depends(get_db)):
    q = db.get(Question, qid)
    if not q or q.status != "SUBMITTED":
        raise HTTPException(404, "question not in review queue")
    if q.setter_id == user.id:
        raise HTTPException(403, "cannot review your own question")
    if req.version != q.current_version:
        raise HTTPException(409, "question changed since you opened it; reload")
    if req.decision == "REJECT" and len(req.comment.strip()) < 5:
        raise HTTPException(400, "a rejection requires a comment")
    db.add(QuestionReview(question_id=q.id, version=q.current_version, reviewer_id=user.id, decision=req.decision, comment=req.comment, calibrated_b=req.calibrated_b))
    if req.calibrated_b is not None:
        set_difficulty(q, req.calibrated_b)
        full = req.difficulty_se is not None and req.calibration_sample_size is not None and bool(req.calibration_method)
        q.calibration_status = "CALIBRATED" if full else "PROVISIONAL"
        q.difficulty_se = req.difficulty_se
        q.calibration_sample_size = req.calibration_sample_size
        q.calibration_method = req.calibration_method or ("reviewer-judgement" if not full else None)
        q.calibration_version = req.calibration_version
        q.calibrated_at = now()
    if req.decision == "APPROVE":
        q.status, q.approved_version = "APPROVED", q.current_version
    else:
        q.status = "REJECTED"
    q.updated_at = now()
    audit.record(db, "QUESTION_REVIEWED", actor=user, entity_type="question", entity_id=q.id, details={"decision": req.decision, "version": q.current_version, "calibrated_b": req.calibrated_b,
                                                                                                    "calibration_status": q.calibration_status, "difficulty_se": q.difficulty_se})
    db.commit()
    return question_view(db, q, include_body=False)
