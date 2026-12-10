"""Regression tests for P1-3: externally witnessed audit checkpoints.
The original audit probes (tail truncation; rewrite + checkpoint deletion) are re-run and must now be detected."""
import httpx
import pytest
from sqlalchemy import select, text

from ghostpaper import audit
from ghostpaper.audit import GENESIS, _event_hash, _payload, checkpoint_message
from ghostpaper.beacon_client import BeaconClient, set_beacon
from ghostpaper.crypto.primitives import b64e
from ghostpaper.db import db_session, get_engine
from ghostpaper.keystore import get_keystore
from ghostpaper.models import AuditCheckpoint, AuditEvent

from .conftest import client_for


def verify(seeded=None, **kw):
    with db_session() as db:
        return audit.verify_chain(db, **kw)


def _dead_beacon(seeded):
    return BeaconClient(http=httpx.Client(base_url="http://127.0.0.1:1", timeout=0.2), pinned_pk=seeded["beacon"].public_key, token="")


def test_untampered_ledger_is_valid_and_every_commit_is_witnessed(seeded):
    a = client_for("admin")
    for u in ("reviewer1", "trustee1", "investigator"):
        client_for(u)
    r = verify()
    assert r["status"] == "VALID", r
    assert r["last_witnessed_seq"] == r["events"] and r["uncheckpointed_tail"] == 0
    assert a.get("/api/audit/verify").json()["status"] == "VALID"


def test_attack5_tail_truncation_after_checkpoint_detected(seeded):
    """Original probe: checkpoint, then 5 more events, then DELETE the events after the checkpoint."""
    a = client_for("admin")
    cp_seq = a.post("/api/audit/checkpoint").json()["seq"]
    for _ in range(5):
        client_for("reviewer1")  # AUTH_LOGIN events, each committed and witnessed
    with db_session() as db:
        head = db.execute(select(AuditEvent.seq).order_by(AuditEvent.seq.desc())).scalars().first()
    assert head > cp_seq
    with get_engine().begin() as conn:
        conn.execute(text("DELETE FROM audit_events WHERE seq > :s"), {"s": cp_seq})
        conn.execute(text("DELETE FROM audit_checkpoints WHERE seq > :s"), {"s": cp_seq})
    r = verify()
    assert r["status"] == "INVALID" and not r["valid"]
    assert any("TRUNCATION" in p["issue"] for p in r["problems"]), r["problems"]


def test_rewrite_and_checkpoint_deletion_detected(seeded):
    """Original probe: rewrite seq 3, recompute the whole chain, delete every local checkpoint."""
    a = client_for("admin")
    a.post("/api/audit/checkpoint")
    with get_engine().begin() as conn:
        conn.execute(text("UPDATE audit_events SET actor='someone-else' WHERE seq=3"))
        conn.execute(text("DELETE FROM audit_checkpoints"))
    with db_session() as db:
        prev = GENESIS
        for e in db.execute(select(AuditEvent).order_by(AuditEvent.seq)).scalars():
            e.prev_hash, e.hash = prev, _event_hash(prev, _payload(e))
            prev = e.hash
        db.info.pop("gp_audit_dirty", None)
    r = verify()
    assert r["status"] == "INVALID"
    issues = " ".join(p["issue"] for p in r["problems"])
    assert "REWRITE" in issues and "CHECKPOINT_DELETED" in issues


def test_rewrite_with_resigned_local_checkpoints_detected(seeded):
    """Attacker holds the audit signing key: rewrites history and re-signs every local checkpoint.
    The independent witness still disagrees."""
    client_for("admin")
    with get_engine().begin() as conn:
        conn.execute(text("UPDATE audit_events SET outcome='FAILURE' WHERE seq=2"))
    ks = get_keystore()
    with db_session() as db:
        prev, heads = GENESIS, {}
        for e in db.execute(select(AuditEvent).order_by(AuditEvent.seq)).scalars():
            e.prev_hash, e.hash = prev, _event_hash(prev, _payload(e))
            prev = heads[e.seq] = e.hash
        for cp in db.execute(select(AuditCheckpoint)).scalars():
            cp.head_hash = heads[cp.seq]
            cp.signature = b64e(ks.signer("audit_sign").sign(checkpoint_message(cp.seq, cp.head_hash)))
    r = verify()
    assert r["status"] == "INVALID"
    assert all(c["signature_valid"] and c["head_matches_chain"] for c in r["checkpoints"])  # locally consistent...
    assert any("REWRITE" in p["issue"] for p in r["problems"])  # ...but contradicted by the witness


def test_checkpoint_deletion_only_detected(seeded):
    client_for("admin")
    with get_engine().begin() as conn:
        conn.execute(text("DELETE FROM audit_checkpoints"))
    r = verify()
    assert r["status"] == "INVALID" and any("CHECKPOINT_DELETED" in p["issue"] for p in r["problems"])


def test_witness_unavailable_is_never_reported_valid(seeded):
    client_for("admin")
    r = verify(beacon=_dead_beacon(seeded))
    assert r["status"] == "WITNESS_UNAVAILABLE" and r["valid"] is False


def test_unwitnessed_tail_is_reported_incomplete(seeded):
    client_for("admin")
    set_beacon(_dead_beacon(seeded))  # witness down while new events are committed
    try:
        with db_session() as db:
            for i in range(3):
                audit.record(db, "TEST_EVENT", details={"i": i})
    finally:
        set_beacon(seeded["beacon"])
        audit._witness_down_until = 0.0
    r = verify()
    assert r["status"] == "INCOMPLETE" and not r["valid"]
    assert r["uncheckpointed_tail"] == 3
    assert any("never witnessed" in p["issue"] for p in r["incomplete"])
    # once the head is witnessed again (periodic checkpointer) the ledger verifies
    with db_session() as db:
        audit.checkpoint(db)
    assert verify()["status"] == "VALID"


def test_tail_policy_size(seeded):
    set_beacon(_dead_beacon(seeded))
    try:
        with db_session() as db:
            for i in range(5):
                audit.record(db, "TEST_EVENT", details={"i": i})
    finally:
        set_beacon(seeded["beacon"])
        audit._witness_down_until = 0.0
    r = verify(max_tail=2)
    assert r["status"] == "INCOMPLETE" and any("exceed the policy" in p["issue"] for p in r["incomplete"])


def test_rolled_back_transactions_are_never_witnessed(seeded):
    client_for("admin")
    with pytest.raises(RuntimeError):
        with db_session() as db:
            audit.record(db, "WILL_ROLL_BACK")
            raise RuntimeError("boom")
    client_for("reviewer1")  # the next committed event re-uses that seq
    assert verify()["status"] == "VALID"


def test_ledger_replaced_from_genesis_detected_unless_retired(seeded):
    client_for("admin")
    # attacker wipes the log and starts a fresh one (new genesis -> new ledger id)
    with get_engine().begin() as conn:
        conn.execute(text("DELETE FROM audit_checkpoints"))
        conn.execute(text("DELETE FROM audit_events"))
    with db_session() as db:
        audit.record(db, "SYSTEM_SEEDED", details={"forged": True})
    r = verify()
    assert r["status"] == "INVALID" and any("another audit ledger" in p["issue"] for p in r["problems"])


def test_authorised_reset_with_retirement_is_not_flagged(seeded):
    client_for("admin")
    with db_session() as db:
        assert audit.retire_ledger(db)
    with get_engine().begin() as conn:
        conn.execute(text("DELETE FROM audit_checkpoints"))
        conn.execute(text("DELETE FROM audit_events"))
    with db_session() as db:
        audit.record(db, "SYSTEM_SEEDED", details={"note": "new installation"})
    r = verify()
    assert r["status"] == "VALID", r["problems"]
    assert len(r["retired_ledgers"]) == 1


def test_beacon_timestamp_requires_token_when_configured(tmp_path):
    from fastapi.testclient import TestClient

    from beacon.app import BeaconCore, create_app

    c = TestClient(create_app(BeaconCore(tmp_path / "b"), token="s3cret-token"))
    d = {"digest": "ab" * 32, "label": "x"}
    assert c.post("/v1/timestamp", json=d).status_code == 401
    assert c.post("/v1/timestamp", json=d, headers={"Authorization": "Bearer wrong"}).status_code == 401
    assert c.post("/v1/timestamp", json=d, headers={"Authorization": "Bearer s3cret-token"}).status_code == 200
    assert c.get("/v1/witness", params={"label_prefix": "x"}).status_code == 400  # prefix too short


def test_conflicting_witnessed_checkpoints_for_one_seq_are_a_fork(seeded):
    """Regression (found on the live demo ledger): two different histories witnessed under the same ledger id.
    A later honest record for the same seq must not mask an earlier conflicting one (dict-overwrite bug)."""
    from ghostpaper.crypto.primitives import sha256

    client_for("admin")
    with db_session() as db:
        lid, n = audit.ledger_id(db), db.execute(select(AuditEvent.seq).order_by(AuditEvent.seq.desc()).limit(1)).scalar_one()
    forged = sha256(checkpoint_message(n + 1, "ab" * 32)).hex()
    seeded["beacon"].timestamp(forged, label=f"audit:{audit.audit_key_fp()}:{lid}:{n + 1}")  # witnessed FIRST
    client_for("reviewer1")  # the honest seq n+1 is written and witnessed afterwards
    r = verify()
    assert r["status"] == "INVALID", r
    assert any("FORK" in p["issue"] and p["seq"] == n + 1 for p in r["problems"])
