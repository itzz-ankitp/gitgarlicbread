"""Demo kit for trying the lab on real PCs without the central server: a private Ghost Paper environment
generates, seals and releases (3 of 5 trustees) an exam whose release code stays valid for 30 days.
    GP_LAB_KIT_OUT=dir pytest lab/e2e/test_make_demo_kit.py
"""
from __future__ import annotations

import json
import os
import sys
import time
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tests"))
from conftest import env, seeded  # noqa: E402,F401

OUT = os.environ.get("GP_LAB_KIT_OUT")
CANDIDATES = """roll,name,dob,seat
NEET27001,Asha Rao,14-03-2008,
NEET27002,Ravi Kumar,02-11-2007,
NEET27003,Meera Das,01-01-2008,
NEET27004,Imran Shaikh,23-07-2007,
NEET27005,Priya Nair,09-09-2008,
NEET27006,Arjun Mehta,30-12-2007,
"""


@pytest.mark.skipif(not OUT, reason="set GP_LAB_KIT_OUT")
def test_make_demo_kit(seeded):
    from sqlalchemy import select

    import tests.conftest as bc
    from ghostpaper.db import db_session
    from ghostpaper.models import Exam, ReleaseTokenRow, User
    from ghostpaper.services import exams as svc

    with db_session() as db:
        admin = db.execute(select(User).where(User.username == "admin")).scalar_one()
        e = svc.create_exam(db, admin, "NEET-DEMO-27", "NEET 2027 CBT rehearsal (demo questions)", int(time.time()) - 300, 30 * 86400, _allow_past=True)
        svc.generate_papers(db, admin, e)
        svc.seal_exam(db, admin, e, _allow_past=True)
        svc.open_release_request(db, admin, e)
        exam_id = e.id
    for slot in (1, 2, 3):
        bc.submit_approval(seeded, exam_id, slot)
    with db_session() as db:
        admin = db.execute(select(User).where(User.username == "admin")).scalar_one()
        svc.execute_release(db, admin, db.get(Exam, exam_id))
        tok = db.execute(select(ReleaseTokenRow).where(ReleaseTokenRow.exam_id == exam_id, ReleaseTokenRow.centre_id == 1)).scalar_one().token
        not_after = db.get(Exam, exam_id).not_after
    out = Path(OUT)
    out.mkdir(parents=True, exist_ok=True)
    (out / "1-centre-key.json").write_text(json.dumps(seeded["keys"]["centres"]["C001"]))
    (out / "2-candidates.csv").write_text(CANDIDATES)
    pkg = bc.client_for("centre-c001").get(f"/api/centre/exams/{exam_id}/package").json()
    (out / "3-exam-package.json").write_text(json.dumps(pkg))
    (out / "4-sms-release-code.txt").write_text(tok + "\n")
    (out / "valid-until.txt").write_text(time.strftime("%d %b %Y %H:%M", time.localtime(not_after)) + "\n")
