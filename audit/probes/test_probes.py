"""Adversarial audit probes. Each test PASSES when the weakness is CONFIRMED."""
import json
import time

from sqlalchemy import select, text

from ghostpaper.crypto.primitives import sha256_hex
from ghostpaper.db import db_session, get_engine
from ghostpaper.models import AuditCheckpoint, AuditEvent, Centre, Exam, Paper, Topic
from ghostpaper.services import exams as svc
from tests.conftest import client_for, make_exam


def _paper_plain(exam_id, centre_code):
    with db_session() as db:
        e = db.get(Exam, exam_id)
        c = db.execute(select(Centre).where(Centre.code == centre_code)).scalar_one()
        p = db.execute(select(Paper).where(Paper.exam_id == exam_id, Paper.centre_id == c.id)).scalar_one()
        tn = {t.id: t.name for t in db.execute(select(Topic)).scalars()}
        return svc.paper_plaintext(db, e, p, c, tn), p.paper_hash


def test_P0_investigator_reads_sealed_paper_before_T(seeded):
    """Sealed exam, release in 60 min, ZERO trustee approvals, beacon refuses the epoch key."""
    exam_id = make_exam(seeded, code="LIVE-1", past=False, minutes=60, approvals=[])
    with db_session() as db:
        e = db.get(Exam, exam_id)
        assert e.status == "SEALED" and e.release_epoch > time.time() + 3000
    inv = client_for("investigator")
    assert any(x["id"] == exam_id for x in inv.get("/api/investigator/exams").json())
    cid = inv.post("/api/investigator/cases", json={"title": "probe", "exam_id": exam_id}).json()["id"]
    r = inv.post(f"/api/investigator/cases/{cid}/simulate", json={"exam_id": exam_id, "scenario": "single", "seed": 1})
    assert r.status_code == 200, r.text
    leak = r.json()
    paper_code = leak["ground_truth"]["papers"][0]
    centre_code = paper_code.split("-")[-1]
    text_ = inv.get(f"/api/investigator/evidence/{leak['id']}/original").content.decode()
    plain, _ = _paper_plain(exam_id, centre_code)
    stems = [q["stem"] for q in json.loads(plain)["questions"]]
    hits = sum(1 for s in stems if s in text_)
    print(f"\n[P0] pre-T leak via investigator simulate: {hits}/90 stems of {paper_code} recovered in order-preserving text")
    assert hits == 90


def test_P0_server_host_reconstructs_every_paper_before_T(seeded):
    """Only DB + vault KEK (same host): no trustee, no beacon, no centre key."""
    exam_id = make_exam(seeded, code="LIVE-2", past=False, minutes=60, approvals=[])
    plain, paper_hash = _paper_plain(exam_id, "C001")
    assert sha256_hex(plain) == paper_hash  # bit-identical to the sealed paper
    print("\n[P0] vault KEK + DB reproduces sealed paper C001 bit-for-bit before T")


def test_P1_audit_tail_truncation_undetected(seeded):
    a = client_for("admin")
    a.post("/api/audit/checkpoint")
    for _ in range(5):
        a.get("/api/auth/me")  # GETs that still append? use logins to add events
        client_for("reviewer1")
    with db_session() as db:
        cp = db.execute(select(AuditCheckpoint).order_by(AuditCheckpoint.seq.desc())).scalars().first()
        head = db.execute(select(AuditEvent.seq).order_by(AuditEvent.seq.desc())).scalars().first()
    assert head > cp.seq
    with get_engine().begin() as conn:
        conn.execute(text("DELETE FROM audit_events WHERE seq > :s"), {"s": cp.seq})
    r = a.get("/api/audit/verify").json()
    print(f"\n[P1] deleted events {cp.seq + 1}..{head}: verify valid={r['valid']}")
    assert r["valid"]


def test_P1_full_rewrite_plus_checkpoint_deletion_undetected(seeded):
    a = client_for("admin")
    a.post("/api/audit/checkpoint")
    with get_engine().begin() as conn:
        conn.execute(text("UPDATE audit_events SET actor='someone-else' WHERE seq=3"))
        conn.execute(text("DELETE FROM audit_checkpoints"))
    from ghostpaper.audit import GENESIS, _event_hash, _payload
    with db_session() as db:
        prev = GENESIS
        for e in db.execute(select(AuditEvent).order_by(AuditEvent.seq)).scalars():
            e.prev_hash, e.hash = prev, _event_hash(prev, _payload(e))
            prev = e.hash
    r = a.get("/api/audit/verify").json()
    print(f"\n[P1] rewrote seq 3 actor + deleted checkpoints: verify valid={r['valid']}")
    assert r["valid"]


def test_P2_login_lockout_of_victim_from_shared_ip(seeded):
    from fastapi.testclient import TestClient
    from ghostpaper.main import create_app
    c = TestClient(create_app())
    for _ in range(8):
        c.post("/api/auth/login", json={"username": "trustee1", "password": "wrong-password"})
    r = c.post("/api/auth/login", json={"username": "trustee1", "password": "ghostpaper-demo"})
    print(f"\n[P2] victim with correct password after 8 attacker failures from same proxy IP: {r.status_code}")
    assert r.status_code == 429


def test_P1_quorum_reached_before_T_gives_server_master(seeded):
    """Approvals are accepted up to 6 h before T; the server can then rebuild M pre-T."""
    from ghostpaper.crypto.primitives import b64d, open_sealed
    from ghostpaper.crypto.shamir import combine_shares
    from ghostpaper.keystore import get_keystore
    from ghostpaper.models import TrusteeApproval
    exam_id = make_exam(seeded, code="LIVE-3", past=False, minutes=60, approvals=[1, 2, 3])
    with db_session() as db:
        e = db.get(Exam, exam_id)
        rows = db.execute(select(TrusteeApproval)).scalars().all()
        shares = []
        for a in rows:
            slot = json.loads(a.message)["trustee_slot"]
            pt = open_sealed(get_keystore().dh_secret(), b64d(a.resealed_share), svc.reshare_label(exam_id, a.request_id, slot))
            shares.append((pt[0], pt[1:]))
        m = combine_shares(shares)
        assert svc.master_commit(exam_id, m) == svc.seal_info(e)["master_commit"]
        assert e.release_epoch > time.time()
    print("\n[P1] server reconstructed trustee master secret ~60 min BEFORE T (only beacon key remains)")


def test_P2_centre_rekey_after_seal_breaks_that_centre(seeded):
    from ghostpaper.clients import CentreTerminal, new_keyfile
    from ghostpaper.crypto.protocol import UnlockError
    from ghostpaper.keystore import get_keystore
    from ghostpaper.models import ReleaseTokenRow
    exam_id = make_exam(seeded, code="REKEY", approvals=[1, 2, 3])
    new = new_keyfile("centre", "C002")
    with db_session() as db:
        c = db.execute(select(Centre).where(Centre.code == "C002")).scalar_one()
        c.ed25519_pk, c.x25519_pk = new["ed25519_pk"], new["x25519_pk"]
        cid = c.id
    from tests.test_release import execute
    execute(exam_id)
    with db_session() as db:
        e = db.get(Exam, exam_id)
        bundle = svc.centre_package(db, e, db.get(Centre, cid), None)
        tok = db.execute(select(ReleaseTokenRow).where(ReleaseTokenRow.exam_id == exam_id, ReleaseTokenRow.centre_id == cid)).scalar_one().token
    t = CentreTerminal(keyfile=new, centre_id=cid, manifest_pk=get_keystore().public("manifest_sign"))
    t.provision(bundle, int(time.time()))
    try:
        t.unlock(tok, int(time.time()))
        ok = True
    except UnlockError as e:
        print(f"\n[P2] rotated centre key -> unlock fails: {e.code}")
        ok = False
    assert not ok
