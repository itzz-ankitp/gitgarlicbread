"""Regression tests: P2-1 offline replay detection, P2-2 credential rotation after sealing,
P2-3 login hardening, P2-7 shared state / concurrency, attacks 6, 8, 9, 10."""
import copy
import threading
import time

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import func, select

from ghostpaper.clients import CentreTerminal, new_keyfile
from ghostpaper.crypto.primitives import SigningKey, b64d, b64e
from ghostpaper.crypto.protocol import UnlockError
from ghostpaper.db import db_session
from ghostpaper.keystore import get_keystore
from ghostpaper.models import Centre, DeviceSyncConflict, Exam, ReleaseExecution, ReleaseTokenRow, User
from ghostpaper.services import exams as svc

from .conftest import client_for, make_exam


def execute(exam_id):
    from .test_release import execute as ex

    return ex(exam_id)


# =================================================================== P2-1 / attack 6
def _released(seeded, code="OFF"):
    exam_id = make_exam(seeded, code=code, approvals=[1, 2, 3])
    execute(exam_id)
    return exam_id


def _ctx(code="C005"):
    with db_session() as db:
        c = db.execute(select(Centre).where(Centre.code == code)).scalar_one()
        u = db.execute(select(User).where(User.centre_id == c.id)).scalar_one()
        return c.id, u.id


def _bundle_and_token(exam_id, cid, uid):
    with db_session() as db:
        e, c, u = db.get(Exam, exam_id), db.get(Centre, cid), db.get(User, uid)
        b = svc.centre_package(db, e, c, u)
        tok = db.execute(select(ReleaseTokenRow).where(ReleaseTokenRow.exam_id == exam_id, ReleaseTokenRow.centre_id == cid)).scalar_one().token
        return b, tok


def _sync(cid, uid, events):
    with db_session() as db:
        return svc.sync_centre_events(db, db.get(Centre, cid), db.get(User, uid), events)


def _terminal(seeded, code, cid):
    return CentreTerminal(seeded["keys"]["centres"][code], cid, get_keystore().public("manifest_sign"))


def test_normal_offline_unlock_and_sync_has_no_alerts(seeded):
    exam_id = _released(seeded)
    cid, uid = _ctx()
    b, tok = _bundle_and_token(exam_id, cid, uid)
    t = _terminal(seeded, "C005", cid)
    t.provision(b, int(time.time()))
    t.unlock(tok, int(time.time()))
    with pytest.raises(UnlockError) as e:
        t.unlock(tok, int(time.time()))  # local replay refusal still works
    assert e.value.code == "REPLAY"
    r = _sync(cid, uid, t.pending_events())
    assert r["accepted"] == 3 and r["alerts"] == [] and r["rejected"] == []  # provisioned, unlocked, local replay refusal


def test_cleared_storage_replay_detected_on_sync(seeded):
    """Device storage wiped -> consumed-token flag lost -> same token unlocks again."""
    exam_id = _released(seeded, "CLR")
    cid, uid = _ctx()
    b, tok = _bundle_and_token(exam_id, cid, uid)
    t = _terminal(seeded, "C005", cid)
    t.provision(b, int(time.time()))
    t.unlock(tok, int(time.time()))
    assert _sync(cid, uid, t.pending_events())["alerts"] == []
    wiped = _terminal(seeded, "C005", cid)  # same key, empty local state
    wiped.provision(b, int(time.time()) + 5)
    wiped.unlock(tok, int(time.time()) + 6)  # local check cannot see the earlier use
    r = _sync(cid, uid, wiped.pending_events())
    kinds = {a["kind"] for a in r["alerts"]}
    assert {"SEQUENCE_RESET", "NONCE_REUSE"} <= kinds, r
    with db_session() as db:
        rows = db.execute(select(DeviceSyncConflict).where(DeviceSyncConflict.centre_id == cid)).scalars().all()
        assert rows and all(r.signature_valid for r in rows)  # genuine device-signed evidence, preserved


def test_restored_backup_replay_detected(seeded):
    exam_id = _released(seeded, "BAK")
    cid, uid = _ctx()
    b, tok = _bundle_and_token(exam_id, cid, uid)
    t = _terminal(seeded, "C005", cid)
    t.provision(b, int(time.time()))
    backup = copy.deepcopy(t)  # browser profile backed up before the exam
    t.unlock(tok, int(time.time()))
    _sync(cid, uid, t.pending_events())
    backup.unlock(tok, int(time.time()) + 30)  # restored backup: token appears unused
    r = _sync(cid, uid, backup.pending_events())
    kinds = [a["kind"] for a in r["alerts"]]
    assert "FORK" in kinds and "NONCE_REUSE" in kinds, r


def test_cloned_device_divergent_histories_detected(seeded):
    exam_id = _released(seeded, "CLN")
    cid, uid = _ctx()
    b, tok = _bundle_and_token(exam_id, cid, uid)
    t = _terminal(seeded, "C005", cid)
    t.provision(b, int(time.time()))
    clone = copy.deepcopy(t)
    t.unlock(tok, int(time.time()))
    clone._event("PAPER_EXPORTED", {"exam_id": exam_id}, int(time.time()) + 1)
    assert _sync(cid, uid, t.pending_events())["alerts"] == []
    r = _sync(cid, uid, clone.pending_events())
    assert any(a["kind"] == "FORK" for a in r["alerts"])
    with db_session() as db:
        n = db.execute(select(func.count()).select_from(DeviceSyncConflict).where(DeviceSyncConflict.kind == "FORK")).scalar_one()
        assert n >= 1


def test_repeated_nonce_in_linked_history_detected(seeded):
    """A tampered terminal build that skips the local REPLAY check still produces a properly
    linked, signed log - the server flags the second unlock of the same nonce."""
    exam_id = _released(seeded, "NON")
    cid, uid = _ctx()
    b, tok = _bundle_and_token(exam_id, cid, uid)
    t = _terminal(seeded, "C005", cid)
    t.provision(b, int(time.time()))
    t.unlock(tok, int(time.time()))
    t.consumed.clear()  # bypass the local one-time check
    t.unlock(tok, int(time.time()) + 3)
    r = _sync(cid, uid, t.pending_events())
    assert r["accepted"] == 3 and [a["kind"] for a in r["alerts"]] == ["NONCE_REUSE"]


def test_forged_events_are_preserved_not_discarded(seeded):
    exam_id = _released(seeded, "FRG")
    cid, uid = _ctx()
    b, tok = _bundle_and_token(exam_id, cid, uid)
    evil = CentreTerminal(new_keyfile("centre", "evil"), cid, get_keystore().public("manifest_sign"))
    evil.provision(b, int(time.time()))
    r = _sync(cid, uid, evil.pending_events())
    assert r["accepted"] == 0 and r["rejected"][0]["kind"] == "BAD_SIGNATURE"
    with db_session() as db:
        row = db.execute(select(DeviceSyncConflict).where(DeviceSyncConflict.centre_id == cid)).scalar_one()
        assert row.kind == "BAD_SIGNATURE" and not row.signature_valid and "PACKAGE_PROVISIONED" in row.submitted_event


def test_sync_conflicts_visible_to_admin(seeded):
    test_cleared_storage_replay_detected_on_sync(seeded)
    rows = client_for("admin").get("/api/admin/sync-conflicts").json()
    assert {r["kind"] for r in rows} >= {"SEQUENCE_RESET", "NONCE_REUSE"}


# =================================================================== P2-2 (inverted original probe)
def test_centre_rekey_after_seal_does_not_break_sealed_exam(seeded):
    exam_id = make_exam(seeded, code="REKEY", approvals=[1, 2, 3])
    old = seeded["keys"]["centres"]["C002"]
    new = new_keyfile("centre", "C002")
    with db_session() as db:
        c = db.execute(select(Centre).where(Centre.code == "C002")).scalar_one()
        c.ed25519_pk, c.x25519_pk = new["ed25519_pk"], new["x25519_pk"]
        cid = c.id
    execute(exam_id)
    with db_session() as db:
        bundle = svc.centre_package(db, db.get(Exam, exam_id), db.get(Centre, cid), None)
        tok = db.execute(select(ReleaseTokenRow).where(ReleaseTokenRow.exam_id == exam_id, ReleaseTokenRow.centre_id == cid)).scalar_one().token
    t_old = CentreTerminal(keyfile=old, centre_id=cid, manifest_pk=get_keystore().public("manifest_sign"))
    t_old.provision(bundle, int(time.time()))
    paper = t_old.unlock(tok, int(time.time()))  # the device the package was sealed to still works
    assert len(paper["questions"]) == 90
    t_new = CentreTerminal(keyfile=new, centre_id=cid, manifest_pk=get_keystore().public("manifest_sign"))
    t_new.provision(bundle, int(time.time()))
    with pytest.raises(UnlockError):  # a replacement device cannot open a package sealed to the old key (documented)
        t_new.unlock(tok, int(time.time()))


def test_centre_enrolment_requires_proof_of_possession(seeded):
    from ghostpaper.api.release import centre_enrollment_message

    admin = client_for("admin")
    cid, _ = _ctx("C003")
    code = admin.post(f"/api/admin/centres/{cid}/enrollment").json()["enrollment_code"]
    kf = new_keyfile("centre", "C003")
    other = new_keyfile("centre", "x")
    msg = centre_enrollment_message(cid, code, kf["ed25519_pk"], kf["x25519_pk"])
    bad = b64e(SigningKey(b64d(other["ed25519_sk"])).sign(msg))
    cc = client_for("centre-c003")
    r = cc.post("/api/centre/enroll", json={"enrollment_code": code, "ed25519_pk": kf["ed25519_pk"], "x25519_pk": kf["x25519_pk"], "signature": bad})
    assert r.status_code == 403
    good = b64e(SigningKey(b64d(kf["ed25519_sk"])).sign(msg))
    r = cc.post("/api/centre/enroll", json={"enrollment_code": code, "ed25519_pk": kf["ed25519_pk"], "x25519_pk": kf["x25519_pk"], "signature": good})
    assert r.status_code == 200, r.text


# =================================================================== P2-3 / attack 8
def _proxy_client(monkeypatch):
    from ghostpaper import config
    from ghostpaper.main import create_app

    monkeypatch.setenv("GP_TRUSTED_PROXIES", "testclient")
    config.reset_settings(None)
    return TestClient(create_app())


def _login(c, user, pw, ip, **extra):
    return c.post("/api/auth/login", json={"username": user, "password": pw, **extra}, headers={"X-Forwarded-For": ip})


def test_attack8_failed_logins_do_not_lock_out_trustee_elsewhere(seeded, monkeypatch):
    monkeypatch.setattr("ghostpaper.security.progressive_delay_s", lambda n: 0.0)
    c = _proxy_client(monkeypatch)
    for _ in range(12):
        _login(c, "trustee1", "wrong-password", "203.0.113.66")
    assert _login(c, "trustee1", "wrong-password", "203.0.113.66").status_code == 429  # the attacker is throttled
    assert _login(c, "trustee1", "ghostpaper-demo", "198.51.100.7").status_code == 200  # the trustee is not


def test_forwarded_header_not_trusted_from_unknown_peer(seeded, monkeypatch):
    """Without a trusted proxy, rotating X-Forwarded-For does not evade the per-IP limit."""
    monkeypatch.setattr("ghostpaper.security.progressive_delay_s", lambda n: 0.0)
    from ghostpaper.main import create_app

    c = TestClient(create_app())
    for i in range(8):
        _login(c, "trustee2", "wrong", f"10.0.0.{i}")
    assert _login(c, "trustee2", "wrong", "10.9.9.9").status_code == 429


def test_device_proof_bypasses_shared_ip_throttle(seeded, monkeypatch):
    """Attacker and trustee behind the SAME NAT: the trustee proves possession of the enrolled
    device key and gets in; the password is still required."""
    monkeypatch.setattr("ghostpaper.security.progressive_delay_s", lambda n: 0.0)
    from ghostpaper.api.auth import login_challenge_message

    c = _proxy_client(monkeypatch)
    for _ in range(10):
        _login(c, "trustee3", "wrong", "192.0.2.10")
    assert _login(c, "trustee3", "ghostpaper-demo", "192.0.2.10").status_code == 429
    ch = c.get("/api/auth/login-challenge", params={"username": "trustee3"}).json()
    sk = SigningKey(b64d(seeded["keys"]["trustees"][3]["ed25519_sk"]))
    proof = {"challenge": ch["challenge"], "signature": b64e(sk.sign(login_challenge_message("trustee3", ch["challenge"])))}
    assert _login(c, "trustee3", "wrong", "192.0.2.10", device_proof=proof).status_code == 401  # password still checked
    ch = c.get("/api/auth/login-challenge", params={"username": "trustee3"}).json()
    proof = {"challenge": ch["challenge"], "signature": b64e(sk.sign(login_challenge_message("trustee3", ch["challenge"])))}
    assert _login(c, "trustee3", "ghostpaper-demo", "192.0.2.10", device_proof=proof).status_code == 200
    # the challenge is single use
    assert _login(c, "trustee3", "ghostpaper-demo", "192.0.2.10", device_proof=proof).status_code == 429


def test_progressive_delay_never_hard_locks():
    from ghostpaper.security import progressive_delay_s

    assert [progressive_delay_s(n) for n in (0, 3, 4, 5, 6, 50)] == [0.0, 0.0, 0.25, 0.5, 1.0, 2.0]


def test_throttling_is_audited(seeded, monkeypatch):
    monkeypatch.setattr("ghostpaper.security.progressive_delay_s", lambda n: 0.0)
    c = _proxy_client(monkeypatch)
    for _ in range(9):
        _login(c, "reviewer1", "nope", "203.0.113.9")
    from ghostpaper.models import AuditEvent

    with db_session() as db:
        assert db.execute(select(AuditEvent).where(AuditEvent.outcome == "RATE_LIMITED")).first() is not None


# =================================================================== P2-7 / attack 10
def test_challenges_are_shared_across_workers_and_single_use(seeded):
    from ghostpaper.crypto.primitives import SigningKey

    exam_id = _released(seeded, "CHL")
    w1, w2 = client_for("centre-c001"), client_for("centre-c001")  # two independent app instances (workers)
    ch = w1.get(f"/api/centre/challenge?exam_id={exam_id}").json()
    sig = b64e(SigningKey(b64d(seeded["keys"]["centres"]["C001"]["ed25519_sk"])).sign(ch["message"].encode()))
    assert w2.post(f"/api/centre/exams/{exam_id}/token", json={"challenge": ch["challenge"], "signature": sig}).status_code == 200
    assert w1.post(f"/api/centre/exams/{exam_id}/token", json={"challenge": ch["challenge"], "signature": sig}).status_code == 401


def test_attack10_concurrent_release_is_consistent_and_idempotent(seeded):
    exam_id = make_exam(seeded, code="RACE", approvals=[1, 2, 3])
    results, errors = [], []
    barrier = threading.Barrier(4)

    def worker():
        try:
            barrier.wait()
            with db_session() as db:
                admin = db.execute(select(User).where(User.username == "admin")).scalar_one()
                results.append(svc.execute_release(db, admin, db.get(Exam, exam_id)))
        except Exception as ex:  # noqa: BLE001
            errors.append(repr(ex))

    ts = [threading.Thread(target=worker) for _ in range(4)]
    [t.start() for t in ts]
    [t.join() for t in ts]
    assert not errors, errors
    assert sum(1 for r in results if r.get("released")) == 1
    assert sum(1 for r in results if r.get("already_released")) == 3
    with db_session() as db:
        assert db.execute(select(func.count()).select_from(ReleaseExecution).where(ReleaseExecution.exam_id == exam_id)).scalar_one() == 1
        assert db.execute(select(func.count()).select_from(ReleaseTokenRow).where(ReleaseTokenRow.exam_id == exam_id)).scalar_one() == 25


def test_concurrent_centre_token_requests_at_T_trigger_one_release(seeded):
    """Lazy release at T: many centres fetch simultaneously."""
    exam_id = make_exam(seeded, code="LAZY", approvals=[1, 2, 3])
    codes = ["C001", "C002", "C003", "C004", "C006", "C007"]
    out, errors = {}, []
    barrier = threading.Barrier(len(codes))

    def fetch(code):
        try:
            c = client_for(f"centre-{code.lower()}")
            ch = c.get(f"/api/centre/challenge?exam_id={exam_id}").json()
            sig = b64e(SigningKey(b64d(seeded["keys"]["centres"][code]["ed25519_sk"])).sign(ch["message"].encode()))
            barrier.wait()
            out[code] = c.post(f"/api/centre/exams/{exam_id}/token", json={"challenge": ch["challenge"], "signature": sig}).status_code
        except Exception as ex:  # noqa: BLE001
            errors.append(repr(ex))

    ts = [threading.Thread(target=fetch, args=(c,)) for c in codes]
    [t.start() for t in ts]
    [t.join() for t in ts]
    assert not errors, errors
    assert all(v == 200 for v in out.values()), out
    with db_session() as db:
        assert db.execute(select(func.count()).select_from(ReleaseExecution).where(ReleaseExecution.exam_id == exam_id)).scalar_one() == 1


# =================================================================== attack 9
def test_attack9_production_refuses_demo_mode_and_weak_config(monkeypatch, tmp_path):
    from ghostpaper.config import ConfigError, Settings, validate_settings

    monkeypatch.setenv("GP_DATA_DIR", str(tmp_path))
    monkeypatch.setenv("GP_ENV", "production")
    monkeypatch.setenv("GP_DEMO_MODE", "true")
    probs = validate_settings(Settings())
    joined = " ".join(probs)
    for needle in ("GP_DEMO_MODE", "PostgreSQL", "COOKIE_SECURE", "INVESTIGATION_OFFICE_PK", "BEACON_TOKEN"):
        assert needle in joined, needle
    from ghostpaper import config
    from ghostpaper.main import create_app

    config.reset_settings(None)
    with pytest.raises(ConfigError):
        create_app()
    config.reset_settings(None)


def test_attack9_production_preflight_refuses_seeded_demo_accounts(seeded):
    from ghostpaper.config import ConfigError
    from ghostpaper.seed import production_preflight

    with db_session() as db, pytest.raises(ConfigError) as e:
        production_preflight(db)
    msg = str(e.value)
    assert "demonstration password" in msg and "demo-simulated" in msg and "SYNTHETIC" in msg
