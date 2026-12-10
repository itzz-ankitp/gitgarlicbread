"""Regression tests for P2-8 (server side): dedicated watchdog identity, signed red-team windows."""
import time

from sqlalchemy import select

from ghostpaper.crypto.primitives import SigningKey, b64d, b64e
from ghostpaper.db import db_session
from ghostpaper.models import Centre, WatchdogEvent
from ghostpaper.services.exams import centre_event_hash
from ghostpaper.services.investigations import red_team_windows

from .conftest import client_for

DOMAIN = b"GP-WATCHDOG-EVT-v1"


def _events(sk: SigningKey, items):
    out, prev = [], "0" * 64
    for i, (etype, payload, t) in enumerate(items, start=1):
        ev = {"seq": i, "type": etype, "payload": payload, "device_time": t, "prev_hash": prev}
        ev["hash"] = centre_event_hash(prev, ev)
        ev["signature"] = b64e(sk.sign(DOMAIN + bytes.fromhex(ev["hash"])))
        out.append(ev)
        prev = ev["hash"]
    return out


def _enroll(seeded, code="C005"):
    from ghostpaper.api.release import watchdog_enrollment_statement

    admin = client_for("admin")
    with db_session() as db:
        cid = db.execute(select(Centre).where(Centre.code == code)).scalar_one().id
    ecode = admin.post(f"/api/admin/centres/{cid}/watchdog-enrollment").json()["enrollment_code"]
    k = SigningKey.generate()
    pk = b64e(k.public)
    body = {"enrollment_code": ecode, "ed25519_pk": pk, "signature": b64e(k.sign(watchdog_enrollment_statement(code, ecode, pk)))}
    cc = client_for(f"centre-{code.lower()}")
    r = cc.post("/api/centre/watchdog/enroll", json=body)
    assert r.status_code == 200, r.text
    assert cc.post("/api/centre/watchdog/enroll", json=body).status_code in (403, 409)  # single use / duplicate key
    return k, pk, cc, cid


def test_centre_unlocking_key_rejected_for_watchdog_sync(seeded):
    ck = seeded["keys"]["centres"]["C005"]
    sk = SigningKey(b64d(ck["ed25519_sk"]))
    cc = client_for("centre-c005")
    r = cc.post("/api/centre/watchdog/sync", json={"device_pk": ck["ed25519_pk"], "events": _events(sk, [("RF_ALERT", {"m": 1}, 1)])})
    assert r.status_code == 403


def test_enrolled_watchdog_syncs_and_wrong_signer_is_preserved_as_conflict(seeded):
    k, pk, cc, cid = _enroll(seeded)
    now = int(time.time())
    r = cc.post("/api/centre/watchdog/sync", json={"device_pk": pk, "events": _events(k, [("WATCHDOG_ARMED", {}, now), ("RF_ALERT", {"m": "x"}, now + 1)])}).json()
    assert r["accepted"] == 2
    # events signed with the centre key but submitted under the watchdog identity are rejected and kept
    csk = SigningKey(b64d(seeded["keys"]["centres"]["C005"]["ed25519_sk"]))
    r = cc.post("/api/centre/watchdog/sync", json={"device_pk": pk, "events": _events(csk, [("WATCHDOG_ARMED", {}, now), ("RF_ALERT", {}, now), ("RF_ALERT", {}, now)])[2:]}).json()
    assert r["accepted"] == 0 and r["rejected"]


def test_watchdog_enrolment_requires_proof_of_possession(seeded):
    from ghostpaper.api.release import watchdog_enrollment_statement

    admin = client_for("admin")
    with db_session() as db:
        cid = db.execute(select(Centre).where(Centre.code == "C010")).scalar_one().id
    ecode = admin.post(f"/api/admin/centres/{cid}/watchdog-enrollment").json()["enrollment_code"]
    k, other = SigningKey.generate(), SigningKey.generate()
    pk = b64e(k.public)
    r = client_for("centre-c010").post("/api/centre/watchdog/enroll", json={"enrollment_code": ecode, "ed25519_pk": pk,
                                                                            "signature": b64e(other.sign(watchdog_enrollment_statement("C010", ecode, pk)))})
    assert r.status_code == 403


def test_red_team_flag_only_trusted_inside_signed_window(seeded):
    k, pk, cc, cid = _enroll(seeded)
    t = int(time.time())
    evs = _events(k, [
        ("RED_TEAM_TX", {"on": True}, t), ("RF_ALERT", {"red_team_tx_active": True}, t + 10), ("RED_TEAM_TX", {"on": False}, t + 60),
        ("RF_ALERT", {"red_team_tx_active": True, "message": "forged flag to hide a real alert"}, t + 300),
    ])
    assert cc.post("/api/centre/watchdog/sync", json={"device_pk": pk, "events": evs}).json()["accepted"] == 4
    with db_session() as db:
        wins = red_team_windows(db, cid)
        assert len(wins) == 1 and wins[0][1] == t and wins[0][2] == t + 60
        alerts = db.execute(select(WatchdogEvent).where(WatchdogEvent.centre_id == cid, WatchdogEvent.event_type == "RF_ALERT")).scalars().all()
        inside = [a for a in alerts if any(a.device_id == d and s <= a.device_time <= e for d, s, e in wins)]
        assert len(inside) == 1 and inside[0].device_time == t + 10
