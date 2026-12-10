"""Multi-authority release: threshold, binding, timing, credentials."""
import time

import pytest
from sqlalchemy import select

from ghostpaper.clients import new_keyfile, trustee_approve
from ghostpaper.crypto.primitives import b64e, random_bytes
from ghostpaper.db import db_session
from ghostpaper.models import Centre, Exam, ReleaseTokenRow, Trustee, TrusteeApproval, User
from ghostpaper.services import exams as svc
from ghostpaper.services.exams import ServiceError

from .conftest import make_exam, submit_approval, trustee_ctx


def execute(exam_id):
    with db_session() as db:
        admin = db.execute(select(User).where(User.username == "admin")).scalar_one()
        return svc.execute_release(db, admin, db.get(Exam, exam_id))


@pytest.mark.parametrize("n,ok", [(0, False), (1, False), (2, False), (3, True), (4, True), (5, True)])
def test_threshold(seeded, n, ok):
    exam_id = make_exam(seeded, code=f"TH-{n}", approvals=list(range(1, n + 1)))
    if ok:
        r = execute(exam_id)
        assert r["released"] and r["tokens"] == 25
        assert r["trustee_slots"] == list(range(1, n + 1))
    else:
        with pytest.raises(ServiceError) as e:
            execute(exam_id)
        assert e.value.code == "THRESHOLD"


def test_duplicate_approval_rejected_and_not_counted(seeded):
    exam_id = make_exam(seeded, approvals=[1, 2])
    with pytest.raises(ServiceError) as e:
        submit_approval(seeded, exam_id, 2)
    assert e.value.code == "DUPLICATE"
    with pytest.raises(ServiceError):
        execute(exam_id)


def test_invalid_trustee_key_rejected(seeded):
    exam_id = make_exam(seeded)
    impostor = new_keyfile("trustee", "evil")
    impostor["x25519_sk"] = seeded["keys"]["trustees"][1]["x25519_sk"]  # even with the share, signature fails
    with pytest.raises(ServiceError) as e:
        submit_approval(seeded, exam_id, 1, keyfile=impostor)
    assert e.value.code == "BAD_SIGNATURE"


def test_approval_cannot_be_replayed_for_another_exam(seeded):
    a_id = make_exam(seeded, code="EX-A")
    b_id = make_exam(seeded, code="EX-B")
    ctx_a = trustee_ctx(a_id, 1)
    a = trustee_approve(seeded["keys"]["trustees"][1], ctx_a, "APPROVE", int(time.time()))
    ctx_b = trustee_ctx(b_id, 1)
    with db_session() as db, pytest.raises(ServiceError) as e:
        u = db.execute(select(User).where(User.username == "trustee1")).scalar_one()
        svc.submit_approval(db, u, ctx_b["request_id"], a["message"], a["signature"], a["resealed_share"])
    assert e.value.code == "WRONG_BINDING"


def test_stale_approval_statement_rejected(seeded):
    exam_id = make_exam(seeded)
    with pytest.raises(ServiceError) as e:
        submit_approval(seeded, exam_id, 1, issued_at=int(time.time()) - 3600)
    assert e.value.code == "STALE"


def test_expired_window_rejected(seeded):
    exam_id = make_exam(seeded)
    with db_session() as db:
        from ghostpaper.models import ReleaseRequest

        rr = db.execute(select(ReleaseRequest).where(ReleaseRequest.exam_id == exam_id)).scalar_one()
        rr.expires_at = int(time.time()) - 1
    with pytest.raises(ServiceError) as e:
        submit_approval(seeded, exam_id, 1)
    assert e.value.code == "EXPIRED"


def test_revoked_trustee_rejected(seeded):
    exam_id = make_exam(seeded)
    with db_session() as db:
        u = db.execute(select(User).where(User.username == "trustee4")).scalar_one()
        db.execute(select(Trustee).where(Trustee.user_id == u.id)).scalar_one().status = "REVOKED"
    with pytest.raises(ServiceError) as e:
        submit_approval(seeded, exam_id, 4)
    assert e.value.code == "TRUSTEE_REVOKED"


def test_database_forged_approvals_do_not_count(seeded):
    """An attacker with DB write access inserts approval rows for trustees 3-5.
    They carry no valid signature under the pinned keys and no decryptable
    share, so the release threshold is not met."""
    exam_id = make_exam(seeded, approvals=[1, 2])
    with db_session() as db:
        from ghostpaper.models import ReleaseRequest

        rr = db.execute(select(ReleaseRequest).where(ReleaseRequest.exam_id == exam_id)).scalar_one()
        for slot in (3, 4, 5):
            u = db.execute(select(User).where(User.username == f"trustee{slot}")).scalar_one()
            t = db.execute(select(Trustee).where(Trustee.user_id == u.id)).scalar_one()
            db.add(TrusteeApproval(request_id=rr.id, trustee_id=t.id, decision="APPROVE", message='{"forged":true}', signature=b64e(random_bytes(64)), resealed_share=b64e(random_bytes(92))))
    with pytest.raises(ServiceError) as e:
        execute(exam_id)
    assert e.value.code == "THRESHOLD"


def test_db_swapped_trustee_key_is_ignored(seeded):
    """Replacing a trustee's public key in the DB does not help: approvals are
    checked against keys pinned in the sealed exam configuration."""
    exam_id = make_exam(seeded, approvals=[1, 2])
    evil = new_keyfile("trustee", "evil")
    with db_session() as db:
        u = db.execute(select(User).where(User.username == "trustee3")).scalar_one()
        db.execute(select(Trustee).where(Trustee.user_id == u.id)).scalar_one().ed25519_pk = evil["ed25519_pk"]
    with pytest.raises(ServiceError) as e:
        submit_approval(seeded, exam_id, 3, keyfile={**seeded["keys"]["trustees"][3], "ed25519_sk": evil["ed25519_sk"]})
    assert e.value.code == "BAD_SIGNATURE"


def test_malicious_share_is_isolated(seeded):
    """Trustee 2 signs validly but submits garbage instead of its share. With
    4 approvals the service finds a consistent 3-subset; with only 3 it refuses."""
    from ghostpaper.crypto.primitives import b64d, seal, seal2, sha256_hex
    from ghostpaper.crypto.protocol import TOKEN_LEN, reshare_context

    def bad_approval(exam_id, slot, legacy=False):
        ctx = trustee_ctx(exam_id, slot)
        garbage = bytes([slot]) + random_bytes(32)
        if legacy:
            blob = seal(b64d(ctx["rs_x_pk"]), garbage, f"gp-reshare|exam:{exam_id}|request:{ctx['request_id']}|slot:{slot}".encode())
        else:
            context = reshare_context(exam_id=exam_id, request_id=ctx["request_id"], request_nonce=ctx["request_nonce"], epoch=ctx["epoch"],
                                      manifest_root=ctx["manifest_root"], slot=slot, trustee_pk=ctx["trustee_pk"])
            blob = seal2(b64d(ctx["rs_x_pk"]), b64d(ctx["time_pk"]), garbage, context)
        a = trustee_approve(seeded["keys"]["trustees"][slot], ctx, "REJECT", int(time.time()))  # template
        import json

        stmt = json.loads(a["message"])
        stmt.update(decision="APPROVE", resealed_share_sha256=sha256_hex(blob))
        from ghostpaper.crypto.primitives import SigningKey, canonical_json

        msg = canonical_json(stmt).decode()
        sig = SigningKey(b64d(seeded["keys"]["trustees"][slot]["ed25519_sk"])).sign(msg.encode())
        with db_session() as db:
            u = db.execute(select(User).where(User.username == f"trustee{slot}")).scalar_one()
            svc.submit_approval(db, u, ctx["request_id"], msg, b64e(sig), b64e(blob))

    e0 = make_exam(seeded, code="MAL-LEG", approvals=[1, 3])
    with pytest.raises(ServiceError) as e:
        bad_approval(e0, 2, legacy=True)  # server-only (v1) envelope is refused outright: no fallback
    assert e.value.code == "LEGACY_ENVELOPE"

    e1 = make_exam(seeded, code="MAL-3", approvals=[1, 3])
    bad_approval(e1, 2)
    with pytest.raises(ServiceError) as e:
        execute(e1)
    assert e.value.code == "BAD_SHARES"

    e2 = make_exam(seeded, code="MAL-4", approvals=[1, 3, 4])
    bad_approval(e2, 2)
    r = execute(e2)
    assert r["released"]


def test_early_release_rejected(seeded):
    exam_id = make_exam(seeded, past=False, minutes=10, approvals=[1, 2, 3])
    with pytest.raises(ServiceError) as e:
        execute(exam_id)
    assert e.value.code == "TOO_EARLY"


def test_server_clock_manipulation_cannot_force_early_release(seeded, monkeypatch):
    """The release server's clock is moved past T, but the independent beacon
    refuses to release the epoch key, so no token can be produced."""
    exam_id = make_exam(seeded, past=False, minutes=10, approvals=[1, 2, 3])
    real = time.time
    monkeypatch.setattr(svc, "now", lambda: int(real()) + 3600)
    with pytest.raises(ServiceError) as e:
        execute(exam_id)
    assert e.value.code == "TOO_EARLY"


def test_revoked_centre_receives_no_token(seeded):
    exam_id = make_exam(seeded, approvals=[1, 2, 3])
    with db_session() as db:
        c = db.execute(select(Centre).where(Centre.code == "C003")).scalar_one()
        c.status = "REVOKED"
        cid = c.id
    r = execute(exam_id)
    assert r["tokens"] == 24
    with db_session() as db:
        assert db.execute(select(ReleaseTokenRow).where(ReleaseTokenRow.exam_id == exam_id, ReleaseTokenRow.centre_id == cid)).scalar_one_or_none() is None


def test_offline_centres_get_sms_tokens_within_limit(seeded):
    from ghostpaper.models import SmsOutbox

    exam_id = make_exam(seeded, approvals=[2, 4, 5])
    execute(exam_id)
    with db_session() as db:
        sms = db.execute(select(SmsOutbox).where(SmsOutbox.exam_id == exam_id)).scalars().all()
        offline = db.execute(select(Centre).where(Centre.connectivity == "OFFLINE")).scalars().all()
        assert len(sms) == len(offline) == 5  # 20% of 25
        for s in sms:
            assert len(s.body) <= 200
        for t in db.execute(select(ReleaseTokenRow).where(ReleaseTokenRow.exam_id == exam_id)).scalars():
            assert t.size_bytes == 148 <= 200
