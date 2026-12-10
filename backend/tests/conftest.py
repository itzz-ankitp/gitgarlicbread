from __future__ import annotations

import os
import sys
import time
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))


class FakeClock:
    def __init__(self):
        self.offset = 0.0

    def __call__(self):
        return time.time() + self.offset


@pytest.fixture()
def env(tmp_path, monkeypatch):
    """Isolated environment: fresh data dir, DB, keystore and in-process time beacon."""
    monkeypatch.setenv("GP_DATA_DIR", str(tmp_path / "data"))
    pg = os.environ.get("GP_TEST_DATABASE_URL")  # optional: run the suite against a throwaway PostgreSQL database
    if pg:
        monkeypatch.setenv("GP_DATABASE_URL", pg)
    monkeypatch.setenv("GP_DEMO_MODE", "true")
    monkeypatch.setenv("GP_AUDIT_AUTOCHECKPOINT_S", "0")
    monkeypatch.setenv("GP_CPS_LIVENESS_S", "0")
    from fastapi.testclient import TestClient

    from beacon.app import BeaconCore, create_app as beacon_app
    from ghostpaper import config
    from ghostpaper.beacon_client import BeaconClient, set_beacon
    from ghostpaper.db import init_db
    from ghostpaper.security import login_limiter, token_limiter
    from ghostpaper.services.investigations import invalidate_corpus

    config.reset_settings(None)
    clock = FakeClock()
    core = BeaconCore(tmp_path / "beacon", clock=clock)
    bclient = BeaconClient(http=TestClient(beacon_app(core)))
    set_beacon(bclient)
    if pg:
        from ghostpaper import models  # noqa: F401
        from ghostpaper.db import Base, get_engine

        get_engine().dispose()
        Base.metadata.drop_all(get_engine())
    init_db()
    from ghostpaper import audit as _audit

    _audit._witness_down_until = 0.0
    login_limiter.reset()
    token_limiter.reset()
    invalidate_corpus()
    from ghostpaper.cps import middleware as _cps_mw

    _cps_mw._reject_audit.clear()  # per-process throttle state must not leak between tests
    yield {"tmp": tmp_path, "beacon": bclient, "core": core, "clock": clock}
    set_beacon(None)
    config.reset_settings(None)


@pytest.fixture()
def seeded(env):
    """Base data with a small number of centres (fast) - the full 500-centre
    configuration is exercised separately in test_full_scale."""
    from ghostpaper.db import db_session
    from ghostpaper.seed import seed_base

    with db_session() as db:
        keys = seed_base(db, n_centres=25, offline_every=5, keys_dir=env["tmp"] / "keys", extra_workflow=True)
    env["keys"] = keys
    return env


def make_exam(env, code="T-EXAM", past=True, approvals=(), open_request=True, minutes=None):
    """Create, generate and seal an exam. past=True -> release epoch 30 min ago."""
    from sqlalchemy import select

    from ghostpaper.db import db_session
    from ghostpaper.models import User
    from ghostpaper.services import exams as svc

    with db_session() as db:
        admin = db.execute(select(User).where(User.username == "admin")).scalar_one()
        epoch = int(time.time()) + (-1800 if past else (minutes or 10) * 60)
        e = svc.create_exam(db, admin, code, f"Exam {code}", epoch, 4 * 3600, _allow_past=past)
        svc.generate_papers(db, admin, e)
        svc.seal_exam(db, admin, e, _allow_past=past)
        if open_request:
            svc.open_release_request(db, admin, e)
        exam_id = e.id
    for slot in approvals:
        submit_approval(env, exam_id, slot)
    return exam_id


def trustee_ctx(exam_id: int, slot: int) -> dict:
    from sqlalchemy import select

    from ghostpaper.db import db_session
    from ghostpaper.models import Exam, ReleaseRequest, Trustee, TrusteeShare, User
    from ghostpaper.services import exams as svc

    with db_session() as db:
        exam = db.get(Exam, exam_id)
        rr = db.execute(select(ReleaseRequest).where(ReleaseRequest.exam_id == exam_id).order_by(ReleaseRequest.id.desc())).scalars().first()
        u = db.execute(select(User).where(User.username == f"trustee{slot}")).scalar_one()
        t = db.execute(select(Trustee).where(Trustee.user_id == u.id)).scalar_one()
        share = db.execute(select(TrusteeShare).where(TrusteeShare.exam_id == exam_id, TrusteeShare.trustee_id == t.id)).scalar_one()
        return {"request_id": rr.id, "request_nonce": rr.nonce, "exam_id": exam.id, "exam_code": exam.code, "epoch": exam.release_epoch,
                "manifest_root": exam.manifest_root, "trustee_slot": slot, "sealed_share": share.sealed_share, "rs_x_pk": svc.seal_info(exam)["rs_x_pk"],
                "time_pk": svc.seal_info(exam)["time_pk"], "trustee_pk": t.ed25519_pk}


def submit_approval(env, exam_id, slot, decision="APPROVE", keyfile=None, issued_at=None, ctx=None):
    from sqlalchemy import select

    from ghostpaper.clients import trustee_approve
    from ghostpaper.db import db_session
    from ghostpaper.models import User
    from ghostpaper.services import exams as svc

    ctx = ctx or trustee_ctx(exam_id, slot)
    a = trustee_approve(keyfile or env["keys"]["trustees"][slot], ctx, decision, issued_at or int(time.time()))
    with db_session() as db:
        u = db.execute(select(User).where(User.username == f"trustee{slot}")).scalar_one()
        svc.submit_approval(db, u, a["request_id"], a["message"], a["signature"], a["resealed_share"])
    return a


def client_for(username: str, password: str = None):
    from fastapi.testclient import TestClient

    from ghostpaper.main import create_app
    from ghostpaper.seed import DEMO_PASSWORD

    c = TestClient(create_app())
    r = c.post("/api/auth/login", json={"username": username, "password": password or DEMO_PASSWORD})
    assert r.status_code == 200, r.text
    c.headers["X-CSRF-Token"] = r.json()["csrf"]
    return c
