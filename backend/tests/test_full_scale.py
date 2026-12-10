"""End-to-end at the exact fixed scale: 500 centres (100 offline), 3,000
questions, 10 topics, 40 setters x 75, 90-question papers, 5 trustees, 3-of-5."""
from collections import Counter

from sqlalchemy import func, select

from ghostpaper.db import db_session
from ghostpaper.models import Centre, Exam, Paper, Question, ReleaseTokenRow, SmsOutbox, Topic, User
from ghostpaper.services import exams as svc

from .conftest import make_exam


def test_full_scale_release(env):
    from ghostpaper.seed import seed_base

    with db_session() as db:
        env["keys"] = seed_base(db, n_centres=500, offline_every=5, keys_dir=env["tmp"] / "keys", extra_workflow=False)
    with db_session() as db:
        assert db.execute(select(func.count()).select_from(Centre)).scalar_one() == 500
        assert db.execute(select(func.count()).select_from(Centre).where(Centre.connectivity == "OFFLINE")).scalar_one() == 100
        assert db.execute(select(func.count()).select_from(Question).where(Question.status == "APPROVED")).scalar_one() == 3000
        assert db.execute(select(func.count()).select_from(Topic)).scalar_one() == 10
        per_setter = db.execute(select(Question.setter_id, func.count()).group_by(Question.setter_id)).all()
        assert len(per_setter) == 40 and {n for _, n in per_setter} == {75}

    exam_id = make_exam(env, code="FULL", approvals=[1, 3, 5])
    with db_session() as db:
        admin = db.execute(select(User).where(User.username == "admin")).scalar_one()
        r = svc.execute_release(db, admin, db.get(Exam, exam_id))
        assert r["tokens"] == 500
        topic_of = {q.id: q.topic_id for q in db.execute(select(Question)).scalars()}
        setter_of = {q.id: q.setter_id for q in db.execute(select(Question)).scalars()}
        papers = db.execute(select(Paper).where(Paper.exam_id == exam_id)).scalars().all()
        assert len(papers) == 500
        # compositions are no longer escrowed in the DB (P0-2): read them from the investigation package
        from ghostpaper.services.investigations import _open_investigation_payload

        payload = _open_investigation_payload(db, db.get(Exam, exam_id), None)
        comps = {x["centre_id"]: [q for q, _ in x["composition"]] for x in payload["papers"]}
        assert len(comps) == 500 and all(p.composition_enc == "" for p in papers)
        for p in papers:
            comp = comps[p.centre_id]
            assert len(comp) == 90 and len(set(comp)) == 90
            assert set(Counter(topic_of[q] for q in comp).values()) == {9}
            assert max(Counter(setter_of[q] for q in comp).values()) <= 6
        sms = db.execute(select(SmsOutbox).where(SmsOutbox.exam_id == exam_id)).scalars().all()
        assert len(sms) == 100 and max(len(s.body) for s in sms) <= 200
        toks = db.execute(select(ReleaseTokenRow).where(ReleaseTokenRow.exam_id == exam_id)).scalars().all()
        assert {t.size_bytes for t in toks} == {148}
        rep = svc.verify_manifest(db.get(Exam, exam_id))
        assert rep["root_matches_leaves"] and rep["signature_valid"] and rep["size"] == 500
