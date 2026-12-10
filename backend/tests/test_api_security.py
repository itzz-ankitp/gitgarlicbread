"""API-level access control, CSRF, IDOR, audit tamper evidence, evidence integrity."""
import json
import time
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select, text

from ghostpaper.crypto.primitives import SigningKey, b64d, b64e
from ghostpaper.db import db_session, get_engine
from ghostpaper.models import AuditEvent, Centre, Exam, Question, User

from .conftest import client_for, make_exam


def test_unauthenticated_requests_rejected(seeded):
    from ghostpaper.main import create_app

    c = TestClient(create_app())
    for path in ["/api/admin/dashboard", "/api/setter/questions", "/api/trustee/requests", "/api/centre/me", "/api/investigator/cases", "/api/audit/events"]:
        assert c.get(path).status_code == 401, path
    assert c.get("/api/public/overview").status_code == 200


@pytest.mark.parametrize("user,path", [
    ("setter01", "/api/admin/dashboard"), ("setter01", "/api/reviewer/queue"), ("setter01", "/api/audit/events"),
    ("reviewer1", "/api/admin/exams"), ("reviewer1", "/api/setter/questions"),
    ("trustee1", "/api/admin/centres"), ("trustee1", "/api/investigator/cases"),
    ("centre-c001", "/api/admin/exams"), ("centre-c001", "/api/trustee/requests"), ("centre-c001", "/api/reviewer/queue"),
    ("investigator", "/api/admin/users"), ("investigator", "/api/centre/me"),
])
def test_role_matrix_denies_cross_role_access(seeded, user, path):
    assert client_for(user).get(path).status_code == 403


def test_privilege_escalation_via_user_creation_blocked(seeded):
    c = client_for("setter01")
    r = c.post("/api/admin/users", json={"username": "evil", "display_name": "x", "role": "ADMIN", "password": "x" * 16})
    assert r.status_code == 403
    a = client_for("admin")
    r = a.post("/api/admin/users", json={"username": "trustee9", "display_name": "x", "role": "TRUSTEE", "password": "x" * 16})
    assert r.status_code == 400  # trustees only via key ceremony


def test_csrf_required_for_state_changes(seeded):
    c = client_for("setter01")
    del c.headers["X-CSRF-Token"]
    r = c.post("/api/setter/questions", json={"topic_id": 1, "stem": "A sufficiently long question stem?", "options": ["1", "2", "3", "4"], "answer": 0})
    assert r.status_code == 403 and "CSRF" in r.text


def test_setter_cannot_read_or_edit_other_setters_questions(seeded):
    with db_session() as db:
        u2 = db.execute(select(User).where(User.username == "setter02")).scalar_one()
        other = db.execute(select(Question).where(Question.setter_id == u2.id)).scalars().first().id
    c = client_for("setter01")
    assert c.get(f"/api/setter/questions/{other}").status_code == 404
    body = {"topic_id": 1, "stem": "Overwrite attempt on another setter item?", "options": ["1", "2", "3", "4"], "answer": 0}
    assert c.put(f"/api/setter/questions/{other}", json=body).status_code == 404
    mine = c.get("/api/setter/questions").json()
    assert all(q["setter"] == "S01" for q in mine["items"])


def test_question_versions_are_preserved(seeded):
    c = client_for("setter01")
    body = {"topic_id": 1, "stem": "Version one of a brand new question stem?", "options": ["10", "20", "30", "40"], "answer": 1, "difficulty_b": 0.2}
    q = c.post("/api/setter/questions", json=body).json()
    body["stem"] = "Version two of a brand new question stem?"
    q2 = c.put(f"/api/setter/questions/{q['id']}", json=body).json()
    assert q2["current_version"] == 2
    from ghostpaper.models import QuestionVersion

    with db_session() as db:
        vs = db.execute(select(QuestionVersion).where(QuestionVersion.question_id == q["id"])).scalars().all()
        assert [v.version for v in vs] == [1, 2] and vs[0].content_hash != vs[1].content_hash
    assert c.post(f"/api/setter/questions/{q['id']}/submit").status_code == 200
    assert c.put(f"/api/setter/questions/{q['id']}", json=body).status_code == 409  # submitted -> frozen
    rv = client_for("reviewer1")
    assert rv.post(f"/api/reviewer/questions/{q['id']}/review", json={"decision": "APPROVE", "version": 1}).status_code == 409  # stale version
    assert rv.post(f"/api/reviewer/questions/{q['id']}/review", json={"decision": "APPROVE", "version": 2, "calibrated_b": 0.4}).status_code == 200


def test_centre_cannot_access_other_centre_paper(seeded):
    exam_id = make_exam(seeded, approvals=[1, 2, 3])
    c1 = client_for("centre-c001")
    pkg = c1.get(f"/api/centre/exams/{exam_id}/package").json()
    assert pkg["centre"]["code"] == "C001"
    # there is no parameter to name another centre; the centre id comes from the session
    # challenge issued to C001 cannot be signed by C002's device key
    ch = c1.get(f"/api/centre/challenge?exam_id={exam_id}").json()
    k2 = seeded["keys"]["centres"]["C002"]
    sig = SigningKey(b64d(k2["ed25519_sk"])).sign(ch["message"].encode())
    assert c1.post(f"/api/centre/exams/{exam_id}/token", json={"challenge": ch["challenge"], "signature": b64e(sig)}).status_code == 401
    # correct key works once; replay of the same challenge fails
    k1 = seeded["keys"]["centres"]["C001"]
    ch = c1.get(f"/api/centre/challenge?exam_id={exam_id}").json()
    sig = b64e(SigningKey(b64d(k1["ed25519_sk"])).sign(ch["message"].encode()))
    r = c1.post(f"/api/centre/exams/{exam_id}/token", json={"challenge": ch["challenge"], "signature": sig})
    assert r.status_code == 200 and r.json()["size_bytes"] <= 200
    assert c1.post(f"/api/centre/exams/{exam_id}/token", json={"challenge": ch["challenge"], "signature": sig}).status_code == 401


def test_revoked_centre_credential(seeded):
    exam_id = make_exam(seeded, approvals=[1, 2, 3])
    c3 = client_for("centre-c003")
    a = client_for("admin")
    with db_session() as db:
        cid = db.execute(select(Centre).where(Centre.code == "C003")).scalar_one().id
    assert a.post(f"/api/admin/centres/{cid}/revoke").status_code == 200
    assert c3.get("/api/centre/me").status_code == 401  # account disabled with the credential


def test_trustee_sees_no_paper_content(seeded):
    make_exam(seeded, past=False, minutes=30)
    r = client_for("trustee1").get("/api/trustee/requests").json()
    blob = json.dumps(r)
    assert r and "stem" not in blob and "options" not in blob and "ciphertext" not in blob


def test_login_rate_limit(seeded):
    from ghostpaper.main import create_app

    c = TestClient(create_app())
    codes = [c.post("/api/auth/login", json={"username": "admin", "password": "wrong"}).status_code for _ in range(10)]
    assert codes[:8] == [401] * 8 and codes[8] == 429


def test_audit_tampering_is_detected(seeded):
    a = client_for("admin")
    assert a.post("/api/audit/checkpoint").status_code == 200
    assert a.get("/api/audit/verify").json()["valid"]
    # 1. silent edit of a historical row
    with get_engine().begin() as conn:
        conn.execute(text("UPDATE audit_events SET outcome='FAILURE' WHERE seq=3"))
    r = a.get("/api/audit/verify").json()
    assert not r["valid"] and any(p["seq"] == 3 for p in r["problems"])
    # 2. attacker recomputes the whole chain after editing -> checkpoint signature/head mismatch
    from ghostpaper.audit import GENESIS, _event_hash, _payload

    with db_session() as db:
        prev = GENESIS
        for e in db.execute(select(AuditEvent).order_by(AuditEvent.seq)).scalars():
            e.prev_hash = prev
            e.hash = _event_hash(prev, _payload(e))
            prev = e.hash
    r = a.get("/api/audit/verify").json()
    assert not r["valid"] and any("checkpoint" in p["issue"] for p in r["problems"])


def test_audit_deletion_detected(seeded):
    a = client_for("admin")
    with get_engine().begin() as conn:
        conn.execute(text("DELETE FROM audit_events WHERE seq=2"))
    r = a.get("/api/audit/verify").json()
    assert not r["valid"]


def test_evidence_preserved_and_integrity_checked(seeded):
    exam_id = make_exam(seeded, approvals=[1, 2, 3])
    inv = client_for("investigator")
    case = inv.post("/api/investigator/cases", json={"title": "test case", "exam_id": exam_id}).json()
    ev = inv.post(f"/api/investigator/cases/{case['id']}/evidence", data={"text": "1. Some leaked question that will not match anything in the bank at all\n\n2. Another made up line of text for testing", "note": "t"}).json()
    # evidence can be preserved before release, but not analysed against a sealed exam (P0-1)
    pre = inv.post(f"/api/investigator/evidence/{ev['id']}/analyze", json={})
    assert pre.status_code == 403 and pre.json()["code"] == "NOT_RELEASED"
    from .test_release import execute

    execute(exam_id)
    an = inv.post(f"/api/investigator/evidence/{ev['id']}/analyze", json={}).json()
    assert an["signature_valid"] and an["report"]["classification"] == "FABRICATED_OR_UNVERIFIABLE"
    rep = inv.post(f"/api/investigator/analyses/{an['id']}/reproduce").json()
    assert rep["identical"] and rep["input_sha256_match"]
    orig = inv.get(f"/api/investigator/evidence/{ev['id']}/original")
    assert orig.headers["X-Evidence-SHA256"] == ev["sha256"]
    # the stored original is read-only and verified on every read
    from ghostpaper.models import Evidence

    with db_session() as db:
        p = Path(db.get(Evidence, ev["id"]).storage_path)
    assert not (p.stat().st_mode & 0o222)
    p.chmod(0o640)
    p.write_bytes(b"tampered")
    r = inv.get(f"/api/investigator/evidence/{ev['id']}/original")
    assert r.status_code == 500 and "INTEGRITY FAILURE" in r.text


def test_unsupported_evidence_type_rejected(seeded):
    inv = client_for("investigator")
    case = inv.post("/api/investigator/cases", json={"title": "test case"}).json()
    r = inv.post(f"/api/investigator/cases/{case['id']}/evidence", files={"file": ("x.exe", b"MZ....", "application/x-msdownload")})
    assert r.status_code == 415
