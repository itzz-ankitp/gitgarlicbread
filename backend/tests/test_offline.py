"""Offline release lifecycle with the reference centre terminal."""
import copy
import json
import time

import pytest
from sqlalchemy import select

from ghostpaper.clients import CentreTerminal
from ghostpaper.crypto.primitives import CryptoError, b64d, b64e
from ghostpaper.crypto.protocol import ReleaseToken, UnlockError
from ghostpaper.db import db_session
from ghostpaper.keystore import get_keystore
from ghostpaper.models import Centre, CentreEvent, Exam, ReleaseTokenRow, SmsOutbox, User
from ghostpaper.services import exams as svc

from .conftest import make_exam


def released(seeded, code="OFF-1"):
    exam_id = make_exam(seeded, code=code, approvals=[1, 2, 3])
    with db_session() as db:
        admin = db.execute(select(User).where(User.username == "admin")).scalar_one()
        svc.execute_release(db, admin, db.get(Exam, exam_id))
    return exam_id


def terminal(seeded, exam_id, code):
    with db_session() as db:
        c = db.execute(select(Centre).where(Centre.code == code)).scalar_one()
        u = db.execute(select(User).where(User.centre_id == c.id)).scalar_one()
        bundle = svc.centre_package(db, db.get(Exam, exam_id), c, u)
        t = CentreTerminal(seeded["keys"]["centres"][code], c.id, get_keystore().public("manifest_sign"))
        sms = db.execute(select(SmsOutbox).where(SmsOutbox.exam_id == exam_id, SmsOutbox.centre_id == c.id)).scalar_one_or_none()
        tok = db.execute(select(ReleaseTokenRow).where(ReleaseTokenRow.exam_id == exam_id, ReleaseTokenRow.centre_id == c.id)).scalar_one_or_none()
        return t, bundle, (sms.body if sms else None), (tok.token if tok else None), c, u


def test_offline_centre_unlocks_from_sms_payload(seeded):
    exam_id = released(seeded)
    t, bundle, sms, _, c, _ = terminal(seeded, exam_id, "C005")  # every 5th centre is offline
    assert c.connectivity == "OFFLINE" and sms is not None
    assert len(sms) <= 200 and len(b64d(sms)) <= 200
    t.provision(bundle, int(time.time()) - 86400)  # provisioned the day before
    # --- network is now unavailable: everything below is local ---
    paper = t.unlock(sms, int(time.time()))
    assert paper["centre"] == "C005" and len(paper["questions"]) == 90
    assert {q["marks"] for q in paper["questions"]} == {1}


def test_invalid_signature_fails(seeded):
    exam_id = released(seeded)
    t, bundle, sms, *_ = terminal(seeded, exam_id, "C010")
    t.provision(bundle, int(time.time()))
    raw = bytearray(b64d(sms))
    raw[25] ^= 0xFF
    with pytest.raises(UnlockError) as e:
        t.unlock(b64e(bytes(raw)), int(time.time()))
    assert e.value.code == "BAD_SIGNATURE"


def test_expired_authorisation_fails(seeded):
    exam_id = released(seeded)
    t, bundle, sms, *_ = terminal(seeded, exam_id, "C010")
    t.provision(bundle, int(time.time()))
    tok = ReleaseToken.decode_text(sms)
    with pytest.raises(UnlockError) as e:
        t.unlock(sms, tok.not_after + 1)
    assert e.value.code == "EXPIRED"


def test_wrong_centre_token_fails(seeded):
    exam_id = released(seeded)
    t5, b5, sms5, *_ = terminal(seeded, exam_id, "C005")
    t10, b10, sms10, *_ = terminal(seeded, exam_id, "C010")
    t5.provision(b5, int(time.time()))
    with pytest.raises(UnlockError) as e:
        t5.unlock(sms10, int(time.time()))
    assert e.value.code in ("WRONG_CENTRE",)


def test_replayed_authorisation_detected(seeded):
    exam_id = released(seeded)
    t, bundle, sms, *_ = terminal(seeded, exam_id, "C015")
    t.provision(bundle, int(time.time()))
    t.unlock(sms, int(time.time()))
    with pytest.raises(UnlockError) as e:
        t.unlock(sms, int(time.time()))
    assert e.value.code == "REPLAY"
    assert t.log[-1]["type"] == "TOKEN_REPLAY"


def test_tampered_package_fails_verification(seeded):
    exam_id = released(seeded)
    t, bundle, sms, *_ = terminal(seeded, exam_id, "C020")
    bad = copy.deepcopy(bundle)
    ct = bytearray(b64d(bad["package"]["ciphertext"]))
    ct[10] ^= 1
    bad["package"]["ciphertext"] = b64e(bytes(ct))
    with pytest.raises(CryptoError):
        t.provision(bad, int(time.time()))
    # header swap (e.g. pointing at an attacker's release key) is caught by the manifest
    bad2 = copy.deepcopy(bundle)
    bad2["package"]["header"]["rs_ed_pk"] = b64e(b"\x01" * 32)
    with pytest.raises(CryptoError):
        t.provision(bad2, int(time.time()))


def test_package_without_device_credential_is_useless(seeded):
    exam_id = released(seeded)
    t, bundle, sms, *_ = terminal(seeded, exam_id, "C005")
    stolen = CentreTerminal({**seeded["keys"]["centres"]["C005"], "x25519_sk": seeded["keys"]["centres"]["C006"]["x25519_sk"]}, t.centre_id, t.manifest_pk)
    stolen.provision(bundle, int(time.time()))
    with pytest.raises(UnlockError):
        stolen.unlock(sms, int(time.time()))


def test_sync_after_reconnection_and_idempotency(seeded):
    exam_id = released(seeded)
    t, bundle, sms, _, c, u = terminal(seeded, exam_id, "C025")
    t.provision(bundle, int(time.time()))
    t.unlock(sms, int(time.time()))
    events = t.pending_events()
    with db_session() as db:
        c, u = db.merge(c), db.merge(u)
        r1 = svc.sync_centre_events(db, c, u, events)
    assert r1["accepted"] == len(events) and not r1["rejected"]
    with db_session() as db:  # duplicate delivery (flaky link re-sends)
        c, u = db.merge(c), db.merge(u)
        r2 = svc.sync_centre_events(db, c, u, events)
    assert r2["accepted"] == 0 and r2["duplicates"] == len(events)
    with db_session() as db:
        assert len(db.execute(select(CentreEvent).where(CentreEvent.centre_id == c.id)).scalars().all()) == len(events)
    # a forged / forked event at an existing seq is rejected, state untouched
    forged = dict(events[0], payload={"exam_id": 999}, hash="ab" * 32)
    with db_session() as db:
        c, u = db.merge(c), db.merge(u)
        r3 = svc.sync_centre_events(db, c, u, [forged])
    assert r3["rejected"] and r3["accepted"] == 0
    # an unsigned new event is rejected
    t._event("PAPER_VIEWED", {"exam_id": exam_id}, int(time.time()))
    ev = dict(t.log[-1], signature=b64e(b"\x00" * 64))
    with db_session() as db:
        c, u = db.merge(c), db.merge(u)
        r4 = svc.sync_centre_events(db, c, u, [ev])
    assert r4["rejected"][0]["reason"] == "signature invalid"


def test_no_token_before_release(seeded):
    exam_id = make_exam(seeded, code="EARLY", past=False, minutes=10, approvals=[1, 2, 3])
    with db_session() as db:
        c = db.execute(select(Centre).where(Centre.code == "C001")).scalar_one()
        u = db.execute(select(User).where(User.centre_id == c.id)).scalar_one()
        with pytest.raises(svc.ServiceError) as e:
            svc.centre_token(db, db.get(Exam, exam_id), c, u)
    assert e.value.code == "NOT_RELEASED"


def test_tampered_token_with_consumed_nonce_reports_bad_signature_not_replay(seeded):
    """Replay detection only trusts authenticated nonces."""
    exam_id = released(seeded)
    t, bundle, sms, *_ = terminal(seeded, exam_id, "C005")
    t.provision(bundle, int(time.time()))
    t.unlock(sms, int(time.time()))
    raw = bytearray(b64d(sms))
    raw[40] ^= 1  # inside the time key; nonce unchanged
    with pytest.raises(UnlockError) as e:
        t.unlock(b64e(bytes(raw)), int(time.time()))
    assert e.value.code == "BAD_SIGNATURE"


def test_watchdog_events_sync_separately_and_feed_attribution(seeded):
    """Hall-watchdog events form their own signed chain (domain-separated from the
    terminal log), sync idempotently, and appear in attribution release context."""
    import hashlib
    import json as _json

    from ghostpaper.crypto.primitives import SigningKey, canonical_json
    from ghostpaper.models import WatchdogEvent

    exam_id = released(seeded)
    t, bundle, sms, _, c, u = terminal(seeded, exam_id, "C005")
    sk = SigningKey(b64d(seeded["keys"]["centres"]["C005"]["ed25519_sk"]))
    with db_session() as db:
        epoch = db.get(Exam, exam_id).release_epoch
    evs, prev = [], "0" * 64
    # the red-team alert is excluded only because it sits inside a SIGNED RED_TEAM_TX on/off window (P2-8)
    for i, (etype, payload) in enumerate([("WATCHDOG_ARMED", {}), ("RF_ALERT", {"message": "Bluetooth-like hopping at 2427 MHz", "red_team_tx_active": False}),
                                          ("RED_TEAM_TX", {"on": True}), ("RF_ALERT", {"message": "433 test", "red_team_tx_active": True}),
                                          ("RED_TEAM_TX", {"on": False})], start=1):
        ev = {"seq": i, "type": etype, "payload": payload, "device_time": epoch + 60 * i, "prev_hash": prev}
        ev["hash"] = hashlib.sha256(bytes.fromhex(prev) + canonical_json({k: ev[k] for k in ("seq", "type", "payload", "device_time")})).hexdigest()
        ev["signature"] = b64e(sk.sign(b"GP-WATCHDOG-EVT-v1" + bytes.fromhex(ev["hash"])))
        evs.append(ev)
        prev = ev["hash"]
    with db_session() as db:
        c, u = db.merge(c), db.merge(u)
        r = svc.sync_centre_events(db, c, u, evs, model=WatchdogEvent, domain=b"GP-WATCHDOG-EVT-v1")
    assert r["accepted"] == 5
    # a terminal-domain signature is NOT accepted on the watchdog chain
    bad = dict(evs[0], seq=6, prev_hash=prev)
    bad["hash"] = hashlib.sha256(bytes.fromhex(prev) + canonical_json({k: bad[k] for k in ("seq", "type", "payload", "device_time")})).hexdigest()
    bad["signature"] = b64e(sk.sign(b"GP-CENTRE-EVT-v1" + bytes.fromhex(bad["hash"])))
    with db_session() as db:
        c, u = db.merge(c), db.merge(u)
        assert svc.sync_centre_events(db, c, u, [bad], model=WatchdogEvent, domain=b"GP-WATCHDOG-EVT-v1")["rejected"]
    # attribution report for a leak of C005's paper shows 1 real alert (red-team test excluded)
    from ghostpaper.attribution.simulate import make_leak
    from ghostpaper.models import Case
    from ghostpaper.services import investigations as inv

    with db_session() as db:
        invu = db.execute(select(User).where(User.username == "investigator")).scalar_one()
        exam = db.get(Exam, exam_id)
        corpus = inv.build_corpus(db, exam)
        k = next(i for i, p in enumerate(corpus.papers) if p.centre_code == "C005")
        text, _ = make_leak(corpus, paper_idxs=[k], n=40)
        case = inv.create_case(db, invu, "wd", exam_id)
        ev = inv.store_evidence(db, invu, case, "x.txt", "text/plain", text.encode(), "")
        a = inv.run_analysis(db, invu, case, ev, exam)
        src = _json.loads(a.result_json)["sources"][0]
    assert src["centre_code"] == "C005" and src["release_context"]["watchdog_alerts"] == 1
    assert src["release_context"]["watchdog_red_team_flags_without_signed_window"] == 0
