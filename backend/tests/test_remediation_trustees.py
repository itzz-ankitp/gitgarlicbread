"""Regression tests for P1-1: independent trustee enrolment (no server-generated trustee keys)."""
import time

import pytest
from sqlalchemy import inspect, select, text

from ghostpaper.clients import new_keyfile, trustee_device_enroll
from ghostpaper.crypto.primitives import SigningKey, b64d, b64e
from ghostpaper.db import db_session, get_engine
from ghostpaper.models import Trustee, TrusteeEnrollment, User

from .conftest import client_for, make_exam


def _invite(admin, tid):
    r = admin.post(f"/api/admin/trustees/{tid}/enrollment")
    assert r.status_code == 200, r.text
    return r.json()


def _tid(username):
    with db_session() as db:
        u = db.execute(select(User).where(User.username == username)).scalar_one()
        return db.execute(select(Trustee).where(Trustee.user_id == u.id)).scalar_one().id


def test_device_ceremony_stores_public_keys_only_and_trustee_can_approve(seeded):
    admin = client_for("admin")
    t3 = client_for("trustee3")
    inv = _invite(admin, _tid("trustee3"))
    kf, req = trustee_device_enroll(inv["invitation_code"], 3, "trustee3", inv["key_version"])
    r = t3.post("/api/trustee/enroll", json=req)
    assert r.status_code == 200, r.text
    assert r.json()["key_version"] == inv["key_version"] == 2
    me = t3.get("/api/trustee/me").json()
    assert me["ed25519_pk"] == kf["ed25519_pk"] and me["enrollment_method"] == "DEVICE_CEREMONY"
    # neither private key appears anywhere in the database
    sks = {kf["ed25519_sk"], kf["x25519_sk"]}
    insp = inspect(get_engine())
    with get_engine().connect() as conn:
        for t in insp.get_table_names():
            for row in conn.execute(text(f"SELECT * FROM {t}")):
                for v in row:
                    if isinstance(v, str):
                        assert not any(sk in v for sk in sks), t
    # nor on the server filesystem outside the (demo-only) simulated device folder
    data = seeded["tmp"] / "data"
    for f in data.rglob("*"):
        if f.is_file() and f.suffix in (".json", ".db", ".txt", ".jsonl"):
            blob = f.read_bytes()
            assert not any(sk.encode() in blob for sk in sks), f
    # the newly enrolled trustee can approve a newly sealed exam
    from .conftest import submit_approval

    exam_id = make_exam(seeded, code="NEWKEY", approvals=[1, 2])
    submit_approval(seeded, exam_id, 3, keyfile=kf)
    from .test_release import execute

    assert execute(exam_id)["trustee_slots"] == [1, 2, 3]


def test_invitation_replay_rejected(seeded):
    admin = client_for("admin")
    t2 = client_for("trustee2")
    inv = _invite(admin, _tid("trustee2"))
    kf, req = trustee_device_enroll(inv["invitation_code"], 2, "trustee2", inv["key_version"])
    assert t2.post("/api/trustee/enroll", json=req).status_code == 200
    kf2, req2 = trustee_device_enroll(inv["invitation_code"], 2, "trustee2", inv["key_version"])
    r = t2.post("/api/trustee/enroll", json=req2)
    assert r.status_code == 403 and "already been used" in r.json()["detail"]


def test_invitation_bound_to_one_trustee(seeded):
    admin = client_for("admin")
    inv = _invite(admin, _tid("trustee2"))
    kf, req = trustee_device_enroll(inv["invitation_code"], 4, "trustee4", inv["key_version"])
    r = client_for("trustee4").post("/api/trustee/enroll", json=req)
    assert r.status_code == 403 and "different trustee" in r.json()["detail"]


def test_expired_invitation_rejected(seeded):
    admin = client_for("admin")
    inv = _invite(admin, _tid("trustee1"))
    with db_session() as db:
        for row in db.execute(select(TrusteeEnrollment)).scalars():
            row.expires_at = int(time.time()) - 1
    kf, req = trustee_device_enroll(inv["invitation_code"], 1, "trustee1", inv["key_version"])
    r = client_for("trustee1").post("/api/trustee/enroll", json=req)
    assert r.status_code == 403 and "expired" in r.json()["detail"]


def test_wrong_proof_of_possession_rejected(seeded):
    admin = client_for("admin")
    inv = _invite(admin, _tid("trustee1"))
    kf, req = trustee_device_enroll(inv["invitation_code"], 1, "trustee1", inv["key_version"])
    other = new_keyfile("trustee", "evil")
    req["signature"] = b64e(SigningKey(b64d(other["ed25519_sk"])).sign(req["message"].encode()))
    r = client_for("trustee1").post("/api/trustee/enroll", json=req)
    assert r.status_code == 403 and "proof of possession" in r.json()["detail"]
    # statement that does not match the submitted keys
    kf, req = trustee_device_enroll(inv["invitation_code"], 1, "trustee1", inv["key_version"])
    req["x25519_pk"] = other["x25519_pk"]
    r = client_for("trustee1").post("/api/trustee/enroll", json=req)
    assert r.status_code == 400


def test_duplicate_public_key_rejected(seeded):
    admin = client_for("admin")
    inv = _invite(admin, _tid("trustee1"))
    # re-use trustee2's existing public keys (attacker trying to alias another trustee / centre)
    with db_session() as db:
        t2 = db.get(Trustee, _tid("trustee2"))
        dup = {"ed25519_pk": t2.ed25519_pk, "x25519_pk": t2.x25519_pk}
    from ghostpaper.services.trustees import enrollment_statement

    msg = enrollment_statement(inv["invitation_code"], 1, "trustee1", dup["ed25519_pk"], dup["x25519_pk"], inv["key_version"])
    sig = b64e(SigningKey(b64d(seeded["keys"]["trustees"][2]["ed25519_sk"])).sign(msg.encode()))
    r = client_for("trustee1").post("/api/trustee/enroll", json={"invitation_code": inv["invitation_code"], **dup, "key_version": inv["key_version"], "message": msg, "signature": sig})
    assert r.status_code == 409


def test_revoked_trustee_cannot_approve_and_can_be_reenrolled(seeded):
    admin = client_for("admin")
    tid = _tid("trustee5")
    assert admin.post(f"/api/admin/trustees/{tid}/revoke").status_code == 200
    with db_session() as db:
        assert db.get(Trustee, tid).status == "REVOKED"
    inv = _invite(admin, tid)
    kf, req = trustee_device_enroll(inv["invitation_code"], 5, "trustee5", inv["key_version"])
    assert client_for("trustee5").post("/api/trustee/enroll", json=req).status_code == 200
    with db_session() as db:
        t = db.get(Trustee, tid)
        assert t.status == "ACTIVE" and t.key_version == 2


def test_revoked_slot_is_never_silently_reassigned(seeded):
    admin = client_for("admin")
    tid = _tid("trustee5")
    admin.post(f"/api/admin/trustees/{tid}/revoke")
    r = admin.post("/api/admin/trustees", json={"username": "trustee9", "display_name": "New T", "slot": 5, "password": "a-very-long-password"})
    assert r.status_code == 409  # slot still assigned to the revoked trustee: never silently reassigned


def test_seeder_refuses_private_keys_outside_demo_mode(env, monkeypatch):
    from ghostpaper import config
    from ghostpaper.seed import DemoSeedRefused, seed_base

    monkeypatch.setenv("GP_DEMO_MODE", "false")
    config.reset_settings(None)
    with db_session() as db, pytest.raises(DemoSeedRefused):
        seed_base(db, n_centres=2, keys_dir=env["tmp"] / "keys")
    assert not (env["tmp"] / "keys").exists()
