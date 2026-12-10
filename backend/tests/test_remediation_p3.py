"""Regression tests for the P3 findings: SMS segmentation, read-only GET /me, veto semantics,
explicit exceptions instead of asserts, token size invariant."""
import time

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select

from ghostpaper.clients import CentreTerminal
from ghostpaper.crypto.primitives import CryptoError, b64d
from ghostpaper.crypto.protocol import SMS_SEGMENT_CHARS, TOKEN_LEN, TOKEN_MAX, ReleaseToken, sms_segments
from ghostpaper.db import db_session
from ghostpaper.keystore import get_keystore
from ghostpaper.models import Centre, Exam, ReleaseRequest, ReleaseTokenRow
from ghostpaper.services import exams as svc
from ghostpaper.services.exams import ServiceError

from .conftest import client_for, make_exam, submit_approval


def test_token_payload_and_sms_transport(seeded):
    from .test_release import execute

    exam_id = make_exam(seeded, code="SMS", approvals=[1, 2, 3])
    execute(exam_id)
    with db_session() as db:
        c = db.execute(select(Centre).where(Centre.code == "C005")).scalar_one()
        row = db.execute(select(ReleaseTokenRow).where(ReleaseTokenRow.exam_id == exam_id, ReleaseTokenRow.centre_id == c.id)).scalar_one()
        bundle = svc.centre_package(db, db.get(Exam, exam_id), c, None)
        cid = c.id
    assert len(b64d(row.token)) == TOKEN_LEN == 148 <= TOKEN_MAX == 200  # application payload limit (bytes)
    assert len(row.token) == 198
    segs = sms_segments(row.token)
    assert len(segs) == 2 and all(len(s) <= SMS_SEGMENT_CHARS for s in segs)  # transport: 2 concatenated GSM-7 segments
    pasted = "\n".join(reversed(segs[::-1]))
    assert ReleaseToken.decode_text(pasted).encode_text() == row.token
    t = CentreTerminal(seeded["keys"]["centres"]["C005"], cid, get_keystore().public("manifest_sign"))
    t.provision(bundle, int(time.time()))
    assert len(t.unlock(pasted, int(time.time()))["questions"]) == 90
    assert client_for("admin").get(f"/api/admin/sms?exam_id={exam_id}").json()[0]["segments"][0].startswith("GP1/2 ")


def test_get_me_is_read_only_and_session_resume_needs_client_header(seeded):
    from ghostpaper.main import create_app
    from ghostpaper.seed import DEMO_PASSWORD

    c = TestClient(create_app())
    csrf = c.post("/api/auth/login", json={"username": "admin", "password": DEMO_PASSWORD}).json()["csrf"]
    for _ in range(3):
        assert "csrf" not in c.get("/api/auth/me").json()  # GET has no side effects
    assert c.post("/api/audit/checkpoint", headers={"X-CSRF-Token": csrf}).status_code == 200  # original token still valid
    assert c.post("/api/auth/session").status_code == 403  # no X-GP-Client header (cross-site form cannot set it)
    r = c.post("/api/auth/session", headers={"X-GP-Client": "web"})
    assert r.status_code == 200 and r.json()["csrf"] != csrf
    assert c.post("/api/audit/checkpoint", headers={"X-CSRF-Token": csrf}).status_code == 403  # rotated
    assert c.post("/api/audit/checkpoint", headers={"X-CSRF-Token": r.json()["csrf"]}).status_code == 200


def test_trustee_veto_closes_the_request(seeded):
    from .test_release import execute

    exam_id = make_exam(seeded, code="VETO", approvals=[1])
    submit_approval(seeded, exam_id, 2, decision="REJECT")
    submit_approval(seeded, exam_id, 3, decision="REJECT")
    with db_session() as db:
        assert db.execute(select(ReleaseRequest).where(ReleaseRequest.exam_id == exam_id)).scalar_one().status == "OPEN"
    submit_approval(seeded, exam_id, 4, decision="REJECT")  # 3 rejections: 3 approvals no longer reachable
    with db_session() as db:
        assert db.execute(select(ReleaseRequest).where(ReleaseRequest.exam_id == exam_id)).scalar_one().status == "REJECTED"
    with pytest.raises(ServiceError) as e:
        submit_approval(seeded, exam_id, 5)
    assert e.value.code == "CLOSED"
    with pytest.raises(ServiceError) as e:
        execute(exam_id)
    assert e.value.code == "NO_REQUEST"


def test_malformed_vault_blob_raises_crypto_error_not_assert():
    from ghostpaper.vault import open_json

    with pytest.raises(CryptoError):
        open_json("x", "v9.AAAA.BBBB")
    with pytest.raises(CryptoError):
        open_json("x", "garbage")
