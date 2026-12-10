"""Regression tests for audit findings P0-1, P0-2 and P1-2 (security/remediation-v1).

Each test re-runs the original attack and asserts it now FAILS."""
import itertools
import json
import time

import pytest
from sqlalchemy import inspect, select, text

from ghostpaper.beacon_client import TooEarly
from ghostpaper.crypto.primitives import CryptoError, DHKey, b64d, random_bytes, seal, seal2, open_sealed2, sha256_hex
from ghostpaper.crypto.protocol import reshare_context
from ghostpaper.crypto.shamir import THRESHOLD, combine_shares, split_secret
from ghostpaper.db import db_session, get_engine
from ghostpaper.keystore import get_keystore
from ghostpaper.models import Analysis, Centre, Evidence, Exam, InvestigationPackage, Paper, ReleaseExecution, Topic, TrusteeApproval
from ghostpaper.services import exams as svc
from ghostpaper.services import investigations as inv
from ghostpaper.services.exams import ServiceError
from ghostpaper.vault import open_json

from .conftest import client_for, make_exam


def execute(exam_id):
    from .test_release import execute as ex

    return ex(exam_id)


def _evidence_count():
    with db_session() as db:
        return db.execute(select(Evidence)).scalars().all().__len__()


# =================================================================== P0-1
@pytest.mark.parametrize("approvals", [[], [1, 2, 3], [1, 2, 3, 4, 5]])
def test_attack1_investigator_cannot_simulate_sealed_exam_before_T(seeded, approvals):
    """Original attack: investigator -> case -> simulate sealed paper -> download original evidence."""
    exam_id = make_exam(seeded, code=f"LIVE-{len(approvals)}", past=False, minutes=60, approvals=approvals)
    invc = client_for("investigator")
    cid = invc.post("/api/investigator/cases", json={"title": "probe", "exam_id": exam_id}).json()["id"]
    before = _evidence_count()
    r = invc.post(f"/api/investigator/cases/{cid}/simulate", json={"exam_id": exam_id, "scenario": "single", "seed": 1})
    assert r.status_code == 403, r.text
    assert r.json()["code"] == "NOT_RELEASED"
    assert _evidence_count() == before  # rejected request created no evidence
    # no stems of any sealed paper exist anywhere in evidence storage
    files = list((seeded["tmp"] / "data" / "evidence" / "original").glob("*"))
    assert files == []


def test_simulation_refused_for_sealed_exam_past_T_without_release(seeded):
    """Epoch passed, quorum present, but release not executed: still no composition access."""
    exam_id = make_exam(seeded, code="PAST-NOREL", approvals=[1, 2, 3])
    invc = client_for("investigator")
    cid = invc.post("/api/investigator/cases", json={"title": "probe", "exam_id": exam_id}).json()["id"]
    r = invc.post(f"/api/investigator/cases/{cid}/simulate", json={"exam_id": exam_id, "scenario": "mixed", "seed": 3})
    assert r.status_code == 403 and r.json()["code"] == "NOT_RELEASED"


def test_forged_released_status_does_not_grant_access(seeded):
    """A DB-level attacker flips status to RELEASED and forges a release record before T:
    the beacon-time check and the investigation package both refuse."""
    exam_id = make_exam(seeded, code="FORGE", past=False, minutes=60, approvals=[1, 2, 3])
    with get_engine().begin() as conn:
        conn.execute(text("UPDATE exams SET status='RELEASED' WHERE id=:i"), {"i": exam_id})
    invc = client_for("investigator")
    cid = invc.post("/api/investigator/cases", json={"title": "probe", "exam_id": exam_id}).json()["id"]
    r = invc.post(f"/api/investigator/cases/{cid}/simulate", json={"exam_id": exam_id, "scenario": "single", "seed": 1})
    assert r.status_code == 403 and r.json()["code"] == "NO_RELEASE_RECORD"
    with db_session() as db:
        rr_id = db.execute(text("SELECT id FROM release_requests WHERE exam_id=:i"), {"i": exam_id}).scalar_one()
        db.add(ReleaseExecution(exam_id=exam_id, request_id=rr_id, trustee_bitmap=7, time_key_verified=True, tokens_issued=0, beacon_time=0))
    r = invc.post(f"/api/investigator/cases/{cid}/simulate", json={"exam_id": exam_id, "scenario": "single", "seed": 1})
    assert r.status_code == 403 and r.json()["code"] == "BEFORE_RELEASE_TIME"
    assert _evidence_count() == 0


def test_analysis_role_matrix_and_release_gating(seeded):
    exam_id = make_exam(seeded, code="ROLE", approvals=[1, 2, 3])
    invc = client_for("investigator")
    cid = invc.post("/api/investigator/cases", json={"title": "role matrix", "exam_id": exam_id}).json()["id"]
    ev = invc.post(f"/api/investigator/cases/{cid}/evidence", data={"text": "1. What is 2+2?\n(A) 3 (B) 4", "note": "x"}).json()
    # investigator before release: refused, and no analysis / candidate list is produced
    r = invc.post(f"/api/investigator/evidence/{ev['id']}/analyze", json={})
    assert r.status_code == 403 and r.json()["code"] == "NOT_RELEASED"
    with db_session() as db:
        assert db.execute(select(Analysis)).first() is None
    # other roles never reach the analysis endpoint
    for who in ("admin", "trustee1", "centre-c001", "setter01", "reviewer1"):
        rr = client_for(who).post(f"/api/investigator/evidence/{ev['id']}/analyze", json={})
        assert rr.status_code == 403, (who, rr.text)
    execute(exam_id)
    r = invc.post(f"/api/investigator/evidence/{ev['id']}/analyze", json={})
    assert r.status_code == 200, r.text
    assert r.json()["report"]["exam"]["protocol"] == "v2"


def test_simulation_disabled_outside_demo_mode(seeded, monkeypatch):
    exam_id = make_exam(seeded, code="REL", approvals=[1, 2, 3])
    execute(exam_id)
    from ghostpaper import config

    monkeypatch.setenv("GP_DEMO_MODE", "false")
    config.reset_settings(None)
    invc = client_for("investigator")
    rc = invc.post("/api/investigator/cases", json={"title": "xyz", "exam_id": exam_id})
    assert rc.status_code == 200, rc.text
    r = invc.post(f"/api/investigator/cases/{rc.json()['id']}/simulate", json={"exam_id": exam_id, "scenario": "single", "seed": 1})
    assert r.status_code == 403 and r.json()["code"] == "DEMO_DISABLED"
    assert _evidence_count() == 0


def test_demo_mode_defaults_to_false(monkeypatch, tmp_path):
    from ghostpaper.config import Settings

    monkeypatch.delenv("GP_DEMO_MODE", raising=False)
    monkeypatch.setenv("GP_DATA_DIR", str(tmp_path))
    assert Settings().demo_mode is False


def test_simulation_and_attribution_work_after_release(seeded):
    exam_id = make_exam(seeded, code="POST", approvals=[1, 2, 4])
    execute(exam_id)
    invc = client_for("investigator")
    cid = invc.post("/api/investigator/cases", json={"title": "post", "exam_id": exam_id}).json()["id"]
    r = invc.post(f"/api/investigator/cases/{cid}/simulate", json={"exam_id": exam_id, "scenario": "single", "seed": 2})
    assert r.status_code == 200, r.text
    truth = r.json()["ground_truth"]["papers"]
    a = invc.post(f"/api/investigator/evidence/{r.json()['id']}/analyze", json={}).json()
    assert [s["paper_code"] for s in a["report"]["sources"]] == truth


# =================================================================== P0-2
def _all_text_values():
    insp = inspect(get_engine())
    with get_engine().connect() as conn:
        for t in insp.get_table_names():
            cols = [c["name"] for c in insp.get_columns(t)]
            for row in conn.execute(text(f"SELECT * FROM {t}")):
                for c, v in zip(cols, row):
                    if isinstance(v, str):
                        yield t, c, v


def test_attack4_no_plaintext_recoverable_composition_escrow(seeded):
    """API host with the full DB and the ENTIRE API keystore (vault KEK, release DH, signing keys)
    tries to recover any paper composition or the generation seed before T."""
    exam_id = make_exam(seeded, code="ESCROW", past=False, minutes=60, approvals=[1, 2, 3, 4, 5])
    with db_session() as db:
        exam = db.get(Exam, exam_id)
        papers = db.execute(select(Paper).where(Paper.exam_id == exam_id)).scalars().all()
        centres = [p.centre_id for p in papers]
        assert all(p.composition_enc == "" for p in papers)
        rep = json.loads(exam.generation_report)
        assert "seed_sealed" not in rep and rep["escrow_erased_at_seal"]
        with pytest.raises(ServiceError) as e:
            svc.paper_composition(papers[0])
        assert e.value.code == "COMPOSITION_SEALED"
        ip = db.execute(select(InvestigationPackage).where(InvestigationPackage.exam_id == exam_id)).scalar_one()
        assert ip.release_key_sealed is None  # the investigation key does not exist on the server before T
    # try every vault context that ever held composition/seed against every stored string
    contexts = [f"paper:{exam_id}:{c}" for c in centres] + [f"genseed:{exam_id}"]
    opened = 0
    for _t, _c, v in _all_text_values():
        if v.startswith("v1.") and v.count(".") == 2:
            for ctx in contexts:
                try:
                    open_json(ctx, v)
                    opened += 1
                except Exception:
                    pass
    assert opened == 0
    # the investigation package cannot be opened: the beacon refuses the epoch secret before T
    with pytest.raises(TooEarly):
        seeded["beacon"].epoch_secret(exam.release_epoch)
    # and the server-side paper_plaintext path used by the audit probe is gone
    with db_session() as db:
        e = db.get(Exam, exam_id)
        p = db.execute(select(Paper).where(Paper.exam_id == exam_id)).scalars().first()
        c = db.get(Centre, p.centre_id)
        tn = {t.id: t.name for t in db.execute(select(Topic)).scalars()}
        with pytest.raises(ServiceError):
            svc.paper_plaintext(db, e, p, c, tn)


def test_investigation_package_opens_after_release_and_reproduces_paper_hashes(seeded):
    exam_id = make_exam(seeded, code="INVPKG", approvals=[2, 3, 5])
    execute(exam_id)
    with db_session() as db:
        exam = db.get(Exam, exam_id)
        payload = inv._open_investigation_payload(db, exam, None)
        assert payload["exam_id"] == exam_id and payload["manifest_root"] == exam.manifest_root
        assert sha256_hex(__import__("struct").pack(">Q", payload["generation_seed"])) == payload["seed_commitment"]
        tn = {t.id: t.name for t in db.execute(select(Topic)).scalars()}
        by_centre = {p["centre_id"]: p for p in payload["papers"]}
        for p in db.execute(select(Paper).where(Paper.exam_id == exam_id)).scalars():
            comp = [tuple(x) for x in by_centre[p.centre_id]["composition"]]
            pt = svc.paper_plaintext(db, exam, p, db.get(Centre, p.centre_id), tn, composition=comp)
            assert sha256_hex(pt) == p.paper_hash  # original paper hashes and manifest leaves remain valid
        assert svc.verify_manifest(exam)["signature_valid"]


def test_investigation_package_tamper_detected(seeded):
    exam_id = make_exam(seeded, code="INVTAMP", approvals=[1, 2, 3])
    execute(exam_id)
    with db_session() as db:
        ip = db.execute(select(InvestigationPackage).where(InvestigationPackage.exam_id == exam_id)).scalar_one()
        d = json.loads(ip.package_json)
        d["header"]["epoch"] += 60
        ip.package_json = json.dumps(d)
    with db_session() as db:
        with pytest.raises(ServiceError) as e:
            inv._open_investigation_payload(db, db.get(Exam, exam_id), None)
        assert e.value.code == "INVPKG_TAMPERED"


def test_investigation_office_key_not_in_api_keystore(seeded):
    from ghostpaper.config import get_settings

    s = get_settings()
    api_keys = {p.name for p in s.key_dir.glob("*")}
    assert not any("investigation" in n for n in api_keys)
    assert s.investigation_key_dir.resolve() != s.key_dir.resolve()


# =================================================================== P1-2
def _ctx(**kw):
    base = dict(exam_id=7, request_id=3, request_nonce="ab" * 16, epoch=1_800_000_000, manifest_root="cd" * 32, slot=2, trustee_pk="pk")
    base.update(kw)
    return reshare_context(**base)


def test_seal2_requires_both_secrets_and_binds_context():
    rs, tk, other = DHKey.generate(), DHKey.generate(), DHKey.generate()
    share = bytes([2]) + random_bytes(32)
    blob = seal2(rs.public, tk.public, share, _ctx())
    assert open_sealed2(rs.sk, tk.sk, blob, _ctx()) == share
    with pytest.raises(CryptoError):
        open_sealed2(rs.sk, other.sk, blob, _ctx())  # server key alone / wrong epoch secret
    with pytest.raises(CryptoError):
        open_sealed2(other.sk, tk.sk, blob, _ctx())  # time secret alone
    for altered in (_ctx(epoch=1_800_000_060), _ctx(slot=3), _ctx(request_nonce="ff" * 16), _ctx(manifest_root="00" * 32), _ctx(trustee_pk="x")):
        with pytest.raises(CryptoError):
            open_sealed2(rs.sk, tk.sk, blob, altered)
    bad = bytearray(blob)
    bad[50] ^= 1
    with pytest.raises(CryptoError):
        open_sealed2(rs.sk, tk.sk, bytes(bad), _ctx())
    # a legacy single-recipient envelope is never accepted by the v2 opener
    with pytest.raises(CryptoError):
        open_sealed2(rs.sk, tk.sk, seal(rs.public, share, b"label"), _ctx())


def test_all_3_of_5_combinations_reconstruct_only_with_time_secret():
    rs, tk = DHKey.generate(), DHKey.generate()
    master = random_bytes(32)
    shares = split_secret(master)
    env = {idx: seal2(rs.public, tk.public, bytes([idx]) + sh, _ctx(slot=idx)) for idx, sh in shares}
    for k in range(0, 6):
        for combo in itertools.combinations(sorted(env), k):
            opened = [open_sealed2(rs.sk, tk.sk, env[i], _ctx(slot=i)) for i in combo]
            parts = [(p[0], p[1:]) for p in opened]
            if k >= THRESHOLD:
                assert combine_shares(parts[:THRESHOLD]) == master
            elif k > 0:
                with pytest.raises(CryptoError):
                    combine_shares(parts)  # below threshold: refused
            # without the time secret not even one envelope opens
            for i in combo:
                with pytest.raises(CryptoError):
                    open_sealed2(rs.sk, DHKey.generate().sk, env[i], _ctx(slot=i))


@pytest.mark.parametrize("n", [3, 5])
def test_attack2_3_quorum_before_T_server_cannot_reconstruct_master(seeded, n):
    """Original probe: approvals accepted up to 6 h before T; the server re-opened them with
    its own DH key and rebuilt M before T. Now every envelope also needs time_sk_T."""
    exam_id = make_exam(seeded, code=f"Q{n}", past=False, minutes=60, approvals=list(range(1, n + 1)))
    ks = get_keystore()
    with db_session() as db:
        exam = db.get(Exam, exam_id)
        rows = db.execute(select(TrusteeApproval)).scalars().all()
        assert len(rows) == n
        # the attacker's best guesses at the time secret: earlier (already public) epoch secrets
        guesses = [seeded["beacon"].epoch_secret(exam.release_epoch - 3600 * k) for k in (2, 3)] + [random_bytes(32)]
        opened = 0
        for a in rows:
            for g in guesses:
                for ctx in (b"", b"{}"):
                    try:
                        open_sealed2(ks.dh_secret(), g, b64d(a.resealed_share), ctx)
                        opened += 1
                    except CryptoError:
                        pass
        assert opened == 0
    with pytest.raises(TooEarly):
        seeded["beacon"].epoch_secret(exam.release_epoch)
    with pytest.raises(ServiceError) as e:
        execute(exam_id)
    assert e.value.code == "TOO_EARLY"


def test_quorum_reached_before_T_releases_correctly_at_T(seeded, monkeypatch):
    exam_id = make_exam(seeded, code="ATT", past=False, minutes=10, approvals=[1, 4, 5])
    seeded["clock"].offset = 11 * 60  # beacon reaches T
    real = time.time
    monkeypatch.setattr(svc, "now", lambda: int(real()) + 11 * 60)
    r = execute(exam_id)
    assert r["released"] and r["trustee_slots"] == [1, 4, 5]
