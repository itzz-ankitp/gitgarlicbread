"""Examination lifecycle: configure -> generate -> seal -> request release ->
trustee approvals -> release execution -> centre retrieval -> sync."""
from __future__ import annotations

import itertools
import json
import secrets
import struct

from sqlalchemy import func, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from .. import audit
from ..beacon_client import BeaconClient, TooEarly, get_beacon
from ..config import get_settings
from ..crypto import merkle
from ..crypto.primitives import (
    CryptoError,
    b64d,
    b64e,
    canonical_json,
    ed25519_verify,
    random_bytes,
    seal,
    sha256,
    sha256_hex,
    x25519_public,
)
from ..crypto.primitives import open_sealed2
from ..crypto.protocol import (
    PROTOCOL_VERSION,
    TOKEN_LEN,
    TOKEN_MAX,
    Package,
    build_investigation_package,
    build_package,
    investigation_key_for,
    issue_token,
    manifest_leaf,
    manifest_signing_bytes,
    release_key_for,
    reshare_context,
)
from ..crypto.shamir import THRESHOLD, combine_shares, split_secret
from ..generation import GenConfig, GenerationError, Item, generate_exam
from ..keystore import InvestigationKeyUnavailable, get_investigation_office, get_keystore
from ..models import (
    Centre,
    CentreEvent,
    DeviceSyncConflict,
    Exam,
    InvestigationPackage,
    PackageRow,
    Paper,
    Question,
    ReleaseExecution,
    ReleaseRequest,
    ReleaseTokenRow,
    SmsOutbox,
    Topic,
    Trustee,
    TrusteeApproval,
    TrusteeShare,
    User,
    now,
)
from ..vault import open_json, seal_json
from .bank import body_of, get_version

EPOCH_GRANULARITY = 60
APPROVAL_DOMAIN = "GP-APPROVAL-v2"
SHARE_ENVELOPE = "GP-SEAL2-v1"
APPROVAL_CLOCK_SKEW = 300
INVPKG_DOMAIN = b"GP-INVPKG-v1"


class ServiceError(Exception):
    def __init__(self, status: int, msg: str, code: str = "ERROR"):
        super().__init__(msg)
        self.status, self.msg, self.code = status, msg, code


def share_label(exam_id: int, slot: int) -> bytes:
    return f"gp-share|exam:{exam_id}|slot:{slot}".encode()


def invkey_label(exam_id: int) -> bytes:
    return f"gp-invkey|exam:{exam_id}".encode()


def master_commit(exam_id: int, master: bytes) -> str:
    return sha256_hex(b"gp/master-commit/v1", struct.pack(">I", exam_id), master)


def is_v2(exam: Exam) -> bool:
    return (exam.protocol_version or 0) >= PROTOCOL_VERSION


# ======================================================================= create
def create_exam(db: Session, actor: User, code: str, title: str, release_epoch: int, duration_s: int | None = None, _allow_past: bool = False) -> Exam:
    if release_epoch % EPOCH_GRANULARITY:
        release_epoch += EPOCH_GRANULARITY - release_epoch % EPOCH_GRANULARITY
    if release_epoch <= now() + 60 and not _allow_past:
        raise ServiceError(400, "release time must be in the future")
    if db.execute(select(Exam).where(Exam.code == code)).scalar_one_or_none():
        raise ServiceError(409, "exam code already exists")
    cfg = GenConfig()
    e = Exam(
        code=code,
        title=title,
        status="DRAFT",
        release_epoch=release_epoch,
        not_after=release_epoch + (duration_s or get_settings().token_validity_s),
        config_json=json.dumps({**cfg.__dict__, "questions_per_paper": cfg.paper_size, "trustees": 5, "threshold": THRESHOLD}),
        created_by=actor.id,
    )
    db.add(e)
    db.flush()
    audit.record(db, "EXAM_CREATED", actor=actor, entity_type="exam", entity_id=e.id, details={"code": code, "release_epoch": release_epoch})
    return e


# ======================================================================= generate
def generate_papers(db: Session, actor: User, exam: Exam) -> dict:
    if exam.status != "DRAFT":
        raise ServiceError(409, f"exam is {exam.status}; generation only allowed in DRAFT")
    qs = db.execute(select(Question).where(Question.status == "APPROVED")).scalars().all()
    topics = {t.id: i for i, t in enumerate(db.execute(select(Topic).order_by(Topic.code)).scalars())}
    items = [Item(q.id, topics[q.topic_id], q.setter_id, q.difficulty_b, q.approved_version or q.current_version, True) for q in qs if q.approved_version]
    centres = db.execute(select(Centre).where(Centre.status == "ACTIVE").order_by(Centre.id)).scalars().all()
    if not centres:
        raise ServiceError(400, "no active centres")
    seed = int.from_bytes(random_bytes(8), "big")
    cfg_d = json.loads(exam.config_json)
    cfg = GenConfig(**{k: v for k, v in cfg_d.items() if k in GenConfig.__dataclass_fields__})
    try:
        bank, papers, report = generate_exam(items, [c.id for c in centres], seed, cfg)
    except GenerationError as ex:
        audit.record(db, "PAPER_GENERATION", actor=actor, entity_type="exam", entity_id=exam.id, outcome="FAILURE", details={"error": str(ex)[:500]})
        raise ServiceError(422, f"generation failed: {ex}")
    vers = {it.qid: it.version for it in items}
    codes = {c.id: c.code for c in centres}
    # P2-4: uncertainty-aware fairness evidence (the nominal 0.5 hard constraint is unchanged)
    from ..generation import effective_se, uncertainty_analysis

    qmeta = {q.id: (q.calibration_status or "UNCALIBRATED", q.difficulty_se) for q in qs}
    se_vec, imp_vec, st_vec = [], [], []
    for qid in bank.qids:
        st_, se_ = qmeta[int(qid)]
        v, imputed = effective_se(st_, se_)
        se_vec.append(v)
        imp_vec.append(imputed)
        st_vec.append(st_ if not (st_ == "CALIBRATED" and imputed) else "UNCALIBRATED")
    import numpy as _np

    report["uncertainty"] = uncertainty_analysis(bank, [gp.items for gp in papers], _np.array(se_vec), st_vec, _np.array(imp_vec),
                                                 n_draws=200, seed=seed % (2**32))
    for gp in papers:
        comp = [(int(bank.qids[i]), vers[int(bank.qids[i])]) for i in gp.items]
        db.add(Paper(
            exam_id=exam.id,
            centre_id=gp.centre_key,
            paper_code=f"{exam.code}-{codes[gp.centre_key]}",
            composition_enc=seal_json(f"paper:{exam.id}:{gp.centre_key}", comp),
            stats_json=json.dumps(gp.stats),
        ))
    report["seed_commitment"] = sha256_hex(struct.pack(">Q", seed))
    report["seed_sealed"] = seal_json(f"genseed:{exam.id}", seed)
    report["bank_size"] = len(items)
    report["generated_at"] = now()
    exam.generation_report = json.dumps(report)
    exam.status = "GENERATED"
    audit.record(db, "PAPER_GENERATION", actor=actor, entity_type="exam", entity_id=exam.id, details={
        "papers": len(papers), "spread": report["expected_score_spread"], "max_overlap": report["max_pairwise_overlap"], "seed_commitment": report["seed_commitment"],
        "fairness_assurance": report["uncertainty"]["fairness_assurance"], "p95_spread_under_uncertainty": report["uncertainty"]["monte_carlo"]["p95_max_spread"]})
    return public_report(report)


def public_report(r: dict) -> dict:
    return {k: v for k, v in r.items() if k != "seed_sealed"}


def paper_composition(paper: Paper) -> list[tuple[int, int]]:
    """Pre-seal composition (GENERATED exams only, or legacy v1 exams). Under
    protocol v2 the escrow is erased at sealing and this raises."""
    if not paper.composition_enc:
        raise ServiceError(409, "paper composition was erased at sealing; it exists only inside the investigation package, "
                                "which can be opened after the release time", "COMPOSITION_SEALED")
    return [tuple(x) for x in open_json(f"paper:{paper.exam_id}:{paper.centre_id}", paper.composition_enc)]


def paper_plaintext(db: Session, exam: Exam, paper: Paper, centre: Centre, topic_names: dict, composition: list | None = None) -> bytes:
    qs = []
    comp = composition if composition is not None else paper_composition(paper)
    for n, (qid, ver) in enumerate(comp, start=1):
        q = db.get(Question, qid)
        body = body_of(get_version(db, qid, ver))
        qs.append({"n": n, "section": topic_names[q.topic_id], "stem": body["stem"], "options": body["options"], "marks": 1})
    doc = {"format": "ghostpaper/paper/v1", "exam": exam.code, "title": exam.title, "centre": centre.code, "paper": paper.paper_code,
           "release_epoch": exam.release_epoch, "total_marks": len(qs), "questions": qs}
    return canonical_json(doc)


# ======================================================================= seal
def seal_exam(db: Session, actor: User, exam: Exam, beacon: BeaconClient | None = None, _allow_past: bool = False) -> dict:
    """_allow_past is used only by the demo seeder to create a historical exam."""
    if exam.status != "GENERATED":
        raise ServiceError(409, f"exam is {exam.status}; sealing requires GENERATED")
    if exam.release_epoch <= now() and not _allow_past:
        raise ServiceError(400, "release epoch already passed; cannot seal")
    beacon = beacon or get_beacon()
    ks = get_keystore()
    trustees = db.execute(select(Trustee).where(Trustee.status == "ACTIVE").order_by(Trustee.slot)).scalars().all()
    if len(trustees) != 5:
        raise ServiceError(409, f"exactly 5 active trustees required, found {len(trustees)}")
    if any(not t.ed25519_pk or not t.x25519_pk for t in trustees):
        raise ServiceError(409, "every trustee must have completed device enrolment before sealing")
    try:
        office_pk = get_investigation_office().public()
    except InvestigationKeyUnavailable as ex:
        raise ServiceError(503, f"cannot seal: {ex}", "NO_INVESTIGATION_KEY")
    time_pk = beacon.epoch_public(exam.release_epoch)  # verified against beacon identity
    beacon_pk = beacon.public_key
    rs_ed_pk, rs_x_pk = ks.public("release_sign"), ks.public("release_dh")

    master = random_bytes(32)
    shares = split_secret(master)
    for t, (idx, share) in zip(trustees, shares):
        blob = seal(b64d(t.x25519_pk), bytes([idx]) + share, share_label(exam.id, t.slot))
        db.add(TrusteeShare(exam_id=exam.id, trustee_id=t.id, share_index=idx, sealed_share=b64e(blob)))

    topic_names = {t.id: t.name for t in db.execute(select(Topic)).scalars()}
    papers = db.execute(select(Paper).where(Paper.exam_id == exam.id).order_by(Paper.centre_id)).scalars().all()
    centres = {c.id: c for c in db.execute(select(Centre)).scalars()}
    leaves, rows, inv_papers = [], [], []
    for i, p in enumerate(papers):
        c = centres[p.centre_id]
        inv_papers.append({"paper_code": p.paper_code, "centre_id": c.id, "centre_code": c.code, "composition": [list(x) for x in paper_composition(p)]})
        pt = paper_plaintext(db, exam, p, c, topic_names)
        pkg = build_package(
            exam_id=exam.id, centre_id=c.id, paper_id=p.paper_code, epoch=exam.release_epoch, not_after=exam.not_after,
            plaintext=pt, centre_x_pk=b64d(c.x25519_pk), time_pk=time_pk,
            release_key=release_key_for(master, exam.id, c.id), rs_ed_pk=rs_ed_pk, rs_x_pk=rs_x_pk, beacon_pk=beacon_pk,
        )
        p.paper_hash = pkg.header["paper_hash"]
        leaves.append(manifest_leaf(pkg))
        rows.append(PackageRow(exam_id=exam.id, centre_id=c.id, paper_id=p.id, package_json=json.dumps(pkg.to_json()),
                               package_hash=pkg.package_hash.hex(), leaf_index=i))
    db.add_all(rows)
    root = merkle.merkle_root(leaves)
    msig = ks.signer("manifest_sign").sign(manifest_signing_bytes(exam.id, root, len(leaves), exam.release_epoch))
    try:
        ts = beacon.timestamp(sha256(manifest_signing_bytes(exam.id, root, len(leaves), exam.release_epoch)).hex(), label=f"manifest:{exam.code}")
    except Exception:
        ts = None
    exam.manifest_root, exam.manifest_size, exam.manifest_sig = root.hex(), len(leaves), b64e(msig)
    exam.manifest_timestamp = json.dumps(ts) if ts else None

    # ---- investigation package (P0-2): the only post-seal copy of the question-to-paper mapping
    report = json.loads(exam.generation_report or "{}")
    seed = open_json(f"genseed:{exam.id}", report["seed_sealed"]) if report.get("seed_sealed") else None
    for ip in inv_papers:
        ip["paper_hash"] = next(p.paper_hash for p in papers if p.paper_code == ip["paper_code"])
    inv_payload = canonical_json({
        "format": "ghostpaper/investigation/v1", "exam_id": exam.id, "exam_code": exam.code, "manifest_root": root.hex(),
        "generation_seed": seed, "seed_commitment": report.get("seed_commitment"), "papers": inv_papers,
    })
    ipkg = build_investigation_package(exam_id=exam.id, epoch=exam.release_epoch, manifest_root=root.hex(), plaintext=inv_payload,
                                       office_pk=office_pk, time_pk=time_pk, inv_key=investigation_key_for(master, exam.id))
    ipkg_hash = ipkg.package_hash.hex()
    db.add(InvestigationPackage(exam_id=exam.id, package_json=json.dumps(ipkg.to_json()), package_hash=ipkg_hash,
                                signature=b64e(ks.signer("manifest_sign").sign(INVPKG_DOMAIN + bytes.fromhex(ipkg_hash)))))
    # ---- erase the server-recoverable escrow: per-paper compositions and the generation seed
    for p in papers:
        p.composition_enc = ""
    report.pop("seed_sealed", None)
    report["escrow_erased_at_seal"] = True
    exam.generation_report = json.dumps(report)
    del inv_payload, inv_papers, seed
    exam.protocol_version = PROTOCOL_VERSION
    exam.seal_json = json.dumps({
        "protocol": PROTOCOL_VERSION,
        "investigation_package_hash": ipkg_hash,
        "office_pk": b64e(office_pk),
        "threshold": THRESHOLD,
        "trustees": [{"slot": t.slot, "trustee_id": t.id, "ed25519_pk": t.ed25519_pk, "x25519_pk": t.x25519_pk} for t in trustees],
        "master_commit": master_commit(exam.id, master),
        "time_pk": b64e(time_pk),
        "beacon_pk": b64e(beacon_pk),
        "rs_ed_pk": b64e(rs_ed_pk),
        "rs_x_pk": b64e(rs_x_pk),
        "manifest_pk": b64e(ks.public("manifest_sign")),
        "leaves": [l.hex() for l in leaves],
        "centre_x_pks": {str(p.centre_id): centres[p.centre_id].x25519_pk for p in papers},
        "sealed_at": now(),
    })
    del master, shares  # master secret is never persisted; only trustees' sealed shares remain
    exam.status = "SEALED"
    audit.record(db, "EXAM_SEALED", actor=actor, entity_type="exam", entity_id=exam.id, details={
        "packages": len(rows), "manifest_root": root.hex(), "beacon_timestamp": bool(ts), "protocol": PROTOCOL_VERSION,
        "investigation_package_hash": ipkg_hash, "composition_escrow_erased": True})
    return {"packages": len(rows), "manifest_root": root.hex(), "manifest_timestamp": ts}


def seal_info(exam: Exam) -> dict:
    if not exam.seal_json:
        raise ServiceError(409, "exam not sealed")
    return json.loads(exam.seal_json)


def manifest_bundle(exam: Exam, leaf_index: int) -> dict:
    s = seal_info(exam)
    leaves = [bytes.fromhex(x) for x in s["leaves"]]
    return {
        "root": exam.manifest_root,
        "size": exam.manifest_size,
        "signature": exam.manifest_sig,
        "manifest_pk": s["manifest_pk"],
        "leaf_index": leaf_index,
        "path": [p.hex() for p in merkle.audit_path(leaves, leaf_index)],
        "timestamp": json.loads(exam.manifest_timestamp) if exam.manifest_timestamp else None,
    }


def verify_manifest(exam: Exam) -> dict:
    s = seal_info(exam)
    leaves = [bytes.fromhex(x) for x in s["leaves"]]
    root = merkle.merkle_root(leaves)
    ok_root = root.hex() == exam.manifest_root
    ok_sig = ed25519_verify(b64d(s["manifest_pk"]), manifest_signing_bytes(exam.id, bytes.fromhex(exam.manifest_root), exam.manifest_size, exam.release_epoch), b64d(exam.manifest_sig))
    return {"root_matches_leaves": ok_root, "signature_valid": ok_sig, "size": len(leaves)}


def verify_assignment(db: Session, exam: Exam, centre_id: int) -> dict:
    """Recompute this centre's leaf from the stored package and check it against the signed root."""
    row = db.execute(select(PackageRow).where(PackageRow.exam_id == exam.id, PackageRow.centre_id == centre_id)).scalar_one_or_none()
    if not row:
        raise ServiceError(404, "no package for centre")
    pkg = Package.from_json(json.loads(row.package_json))
    leaf = manifest_leaf(pkg)
    mb = manifest_bundle(exam, row.leaf_index)
    ok_path = merkle.verify_path(leaf, row.leaf_index, exam.manifest_size, [bytes.fromhex(p) for p in mb["path"]], bytes.fromhex(exam.manifest_root))
    paper = db.get(Paper, row.paper_id)
    return {
        "centre_id": centre_id,
        "paper_code": paper.paper_code,
        "leaf_index": row.leaf_index,
        "package_hash_matches": pkg.package_hash.hex() == row.package_hash,
        "paper_hash_matches": pkg.header["paper_hash"] == paper.paper_hash,
        "merkle_path_valid": ok_path,
        **verify_manifest(exam),
    }


# ======================================================================= release request
def open_release_request(db: Session, actor: User, exam: Exam) -> ReleaseRequest:
    if exam.status != "SEALED":
        raise ServiceError(409, "release requests require a SEALED exam")
    existing = db.execute(select(ReleaseRequest).where(ReleaseRequest.exam_id == exam.id, ReleaseRequest.status == "OPEN")).scalar_one_or_none()
    if existing:
        return existing
    rr = ReleaseRequest(exam_id=exam.id, nonce=secrets.token_hex(16), status="OPEN",
                        opens_at=exam.release_epoch - get_settings().approval_window_before_s, expires_at=exam.not_after, created_by=actor.id)
    db.add(rr)
    db.flush()
    audit.record(db, "RELEASE_REQUEST_OPENED", actor=actor, entity_type="exam", entity_id=exam.id, details={"request_id": rr.id, "nonce": rr.nonce})
    return rr


def approval_statement(exam: Exam, rr: ReleaseRequest, slot: int, decision: str, issued_at: int, resealed_share_sha256: str) -> dict:
    return {
        "domain": APPROVAL_DOMAIN,
        "exam_id": exam.id,
        "exam_code": exam.code,
        "request_id": rr.id,
        "request_nonce": rr.nonce,
        "epoch": exam.release_epoch,
        "manifest_root": exam.manifest_root,
        "trustee_slot": slot,
        "decision": decision,
        "issued_at": issued_at,
        "resealed_share_sha256": resealed_share_sha256,
        "share_envelope": SHARE_ENVELOPE,
    }


def trustee_reshare_context(exam: Exam, rr: ReleaseRequest, slot: int, trustee_pk: str) -> bytes:
    return reshare_context(exam_id=exam.id, request_id=rr.id, request_nonce=rr.nonce, epoch=exam.release_epoch,
                           manifest_root=exam.manifest_root, slot=slot, trustee_pk=trustee_pk)


def submit_approval(db: Session, user: User, request_id: int, message: str, signature_b64: str, resealed_share_b64: str | None) -> TrusteeApproval:
    trustee = db.execute(select(Trustee).where(Trustee.user_id == user.id)).scalar_one_or_none()
    if not trustee:
        raise ServiceError(403, "user is not a registered trustee")

    def reject(code: str, msg: str, status: int = 400):
        audit.record(db, "TRUSTEE_APPROVAL", actor=user, entity_type="release_request", entity_id=request_id, outcome="REJECTED", details={"code": code, "reason": msg})
        db.commit()
        raise ServiceError(status, msg, code)

    if trustee.status != "ACTIVE":
        reject("TRUSTEE_REVOKED", "trustee credential revoked", 403)
    rr = db.get(ReleaseRequest, request_id)
    if not rr:
        raise ServiceError(404, "release request not found")
    exam = db.get(Exam, rr.exam_id)
    if not is_v2(exam):
        reject("LEGACY_PROTOCOL", "examination was sealed under legacy protocol v1 (server-only share envelopes); it must be resealed", 409)
    s = seal_info(exam)
    pinned = {t["slot"]: t for t in s["trustees"]}
    if trustee.slot not in pinned or pinned[trustee.slot]["trustee_id"] != trustee.id:
        reject("NOT_PINNED", "trustee was not part of this exam's sealed trustee set", 403)
    # 1. signature over the exact submitted bytes, against the key pinned at seal time
    try:
        sig = b64d(signature_b64)
    except Exception:
        reject("BAD_SIGNATURE", "signature encoding invalid")
    if not ed25519_verify(b64d(pinned[trustee.slot]["ed25519_pk"]), message.encode(), sig):
        reject("BAD_SIGNATURE", "approval signature does not verify against the trustee's pinned key", 403)
    try:
        m = json.loads(message)
    except ValueError:
        reject("BAD_MESSAGE", "approval statement is not valid JSON")
    # 2. statement binds to this exam / request / manifest / trustee
    if not isinstance(m, dict):
        reject("BAD_MESSAGE", "approval statement must be a JSON object")
    expect = {"domain": APPROVAL_DOMAIN, "exam_id": exam.id, "request_id": rr.id, "request_nonce": rr.nonce, "epoch": exam.release_epoch,
              "manifest_root": exam.manifest_root, "trustee_slot": trustee.slot, "share_envelope": SHARE_ENVELOPE}
    for k, v in expect.items():
        if m.get(k) != v:
            reject("WRONG_BINDING", f"approval statement field '{k}' does not match this release request (replay or misuse)")
    if m.get("decision") not in ("APPROVE", "REJECT"):
        reject("BAD_MESSAGE", "decision must be APPROVE or REJECT")
    t = now()
    if abs(int(m.get("issued_at", 0)) - t) > APPROVAL_CLOCK_SKEW:
        reject("STALE", "approval statement timestamp outside allowed skew (stale or replayed)")
    # 3. time window
    if rr.status != "OPEN":
        reject("CLOSED", f"release request is {rr.status}", 409)
    if t < rr.opens_at:
        reject("TOO_EARLY", "approval window not yet open", 425)
    if t > rr.expires_at:
        reject("EXPIRED", "approval window has expired", 410)
    # 4. duplicate
    dup = db.execute(select(TrusteeApproval).where(TrusteeApproval.request_id == rr.id, TrusteeApproval.trustee_id == trustee.id)).scalar_one_or_none()
    if dup:
        reject("DUPLICATE", "this trustee has already submitted a decision for this request", 409)
    # 5. share binding
    if m["decision"] == "APPROVE":
        if not resealed_share_b64:
            reject("NO_SHARE", "approval must carry the trustee's re-sealed key share")
        try:
            blob = b64d(resealed_share_b64)
        except Exception:
            reject("SHARE_MISMATCH", "re-sealed share encoding invalid")
        if not blob or blob[0] != 2:
            reject("LEGACY_ENVELOPE", "key share must use the two-condition (release server + time beacon) envelope")
        if sha256_hex(blob) != m.get("resealed_share_sha256"):
            reject("SHARE_MISMATCH", "re-sealed share does not match the signed statement")
    a = TrusteeApproval(request_id=rr.id, trustee_id=trustee.id, decision=m["decision"], message=message, signature=signature_b64,
                        resealed_share=resealed_share_b64 if m["decision"] == "APPROVE" else None)
    db.add(a)
    db.flush()
    audit.record(db, "TRUSTEE_APPROVAL", actor=user, entity_type="release_request", entity_id=rr.id, details={
        "decision": m["decision"], "slot": trustee.slot, "signature_sha256": sha256_hex(sig)})
    # Veto semantics: once so many trustees have rejected that THRESHOLD approvals are no longer
    # reachable (>= 3 of 5 REJECT), the request is closed as REJECTED. A new request (new nonce) is required.
    if m["decision"] == "REJECT":
        rejects = db.execute(select(func.count()).select_from(TrusteeApproval).where(TrusteeApproval.request_id == rr.id, TrusteeApproval.decision == "REJECT")).scalar_one()
        if rejects > len(pinned) - THRESHOLD:
            rr.status = "REJECTED"
            audit.record(db, "RELEASE_REQUEST_VETOED", actor=user, entity_type="exam", entity_id=exam.id, details={"request_id": rr.id, "rejections": rejects})
    return a


def approval_status(db: Session, exam: Exam) -> dict:
    rr = db.execute(select(ReleaseRequest).where(ReleaseRequest.exam_id == exam.id).order_by(ReleaseRequest.id.desc()).limit(1)).scalar_one_or_none()
    if not rr:
        return {"request": None, "approvals": [], "valid_approvals": 0, "threshold": THRESHOLD}
    rows = db.execute(select(TrusteeApproval, Trustee).join(Trustee, Trustee.id == TrusteeApproval.trustee_id).where(TrusteeApproval.request_id == rr.id)).all()
    s = seal_info(exam)
    pinned = {t["slot"]: t for t in s["trustees"]}
    out = []
    for a, t in rows:
        ok = ed25519_verify(b64d(pinned[t.slot]["ed25519_pk"]), a.message.encode(), b64d(a.signature)) if t.slot in pinned else False
        out.append({"slot": t.slot, "trustee": t.user.display_name, "decision": a.decision, "signature_valid": ok, "at": a.created_at})
    return {
        "request": {"id": rr.id, "nonce": rr.nonce, "status": rr.status, "opens_at": rr.opens_at, "expires_at": rr.expires_at},
        "approvals": sorted(out, key=lambda x: x["slot"]),
        "valid_approvals": sum(1 for x in out if x["decision"] == "APPROVE" and x["signature_valid"]),
        "threshold": THRESHOLD,
    }


# ======================================================================= release execution
def execute_release(db: Session, actor: User | None, exam: Exam, beacon: BeaconClient | None = None) -> dict:
    """Transactional, idempotent release. The exam row is locked (SELECT ... FOR
    UPDATE on PostgreSQL; SQLite serialises writers) so concurrent callers
    either perform the release once or observe it as already done."""
    beacon = beacon or get_beacon()
    label = getattr(actor, "username", None) or "release-service"
    # populate_existing: after waiting for the row lock, re-read the row - never trust the stale identity-map copy
    locked = db.execute(select(Exam).where(Exam.id == exam.id).with_for_update().execution_options(populate_existing=True)).scalar_one()
    exam = locked
    if exam.status == "RELEASED":
        ex = db.execute(select(ReleaseExecution).where(ReleaseExecution.exam_id == exam.id)).scalar_one()
        return {"already_released": True, "executed_at": ex.executed_at, "tokens": ex.tokens_issued}
    if exam.status != "SEALED":
        raise ServiceError(409, f"exam is {exam.status}")

    def fail(code, msg, status=409):
        db.rollback()
        audit.record(db, "RELEASE_ATTEMPT", actor=actor, actor_label=label, entity_type="exam", entity_id=exam.id, outcome="REJECTED", details={"code": code, "reason": msg})
        db.commit()
        raise ServiceError(status, msg, code)

    if not is_v2(exam):
        fail("LEGACY_PROTOCOL", "examination was sealed under legacy protocol v1; it does not carry the remediated release guarantees and must be resealed")
    btime = beacon.time()
    if btime < exam.release_epoch or now() < exam.release_epoch:
        fail("TOO_EARLY", f"release epoch not reached (beacon time {btime}, epoch {exam.release_epoch})", 425)
    if btime > exam.not_after:
        fail("EXPIRED", "release window has closed", 410)
    rr = db.execute(select(ReleaseRequest).where(ReleaseRequest.exam_id == exam.id, ReleaseRequest.status == "OPEN")).scalar_one_or_none()
    if not rr:
        fail("NO_REQUEST", "no open release request")
    s = seal_info(exam)
    # The time secret is needed FIRST: trustee share envelopes cannot be opened without it (P1-2).
    try:
        time_sk = beacon.epoch_secret(exam.release_epoch)
    except TooEarly:
        fail("TOO_EARLY", "time beacon has not released the epoch key", 425)
    if b64e(x25519_public(time_sk)) != s["time_pk"]:
        fail("BAD_TIME_KEY", "beacon key does not match the sealed epoch key")
    pinned = {t["slot"]: t for t in s["trustees"]}
    approvals = db.execute(select(TrusteeApproval, Trustee).join(Trustee, Trustee.id == TrusteeApproval.trustee_id).where(TrusteeApproval.request_id == rr.id, TrusteeApproval.decision == "APPROVE")).all()
    ks = get_keystore()
    shares: dict[int, tuple[int, bytes]] = {}
    for a, t in approvals:
        if t.status != "ACTIVE" or t.slot not in pinned:
            continue
        if not ed25519_verify(b64d(pinned[t.slot]["ed25519_pk"]), a.message.encode(), b64d(a.signature)):
            continue  # a forged DB row cannot pass: the key is pinned in the sealed config
        try:
            ctx = trustee_reshare_context(exam, rr, t.slot, pinned[t.slot]["ed25519_pk"])
            pt = open_sealed2(ks.dh_secret(), time_sk, b64d(a.resealed_share), ctx)
        except (CryptoError, ValueError):
            continue
        if len(pt) != 33:
            continue
        shares[t.slot] = (pt[0], pt[1:])
    if len(shares) < THRESHOLD:
        fail("THRESHOLD", f"{len(shares)} valid trustee approvals; {THRESHOLD} required")
    master, used = None, None
    for combo in itertools.combinations(sorted(shares), THRESHOLD):
        try:
            cand = combine_shares([shares[x] for x in combo])
        except CryptoError:
            continue
        if master_commit(exam.id, cand) == s["master_commit"]:
            master, used = cand, combo
            break
    if master is None:
        fail("BAD_SHARES", "submitted shares do not reconstruct the committed master secret (corrupted or malicious share)")
    bitmap = 0
    for slot in shares:  # record every approving trustee whose share was valid
        bitmap |= 1 << (slot - 1)
    signer = ks.signer("release_sign")
    pinned_centre_x = s.get("centre_x_pks", {})
    centres = {c.id: c for c in db.execute(select(Centre)).scalars()}
    pkgs = db.execute(select(PackageRow).where(PackageRow.exam_id == exam.id)).scalars().all()
    try:
        issued = 0
        for row in pkgs:
            c = centres[row.centre_id]
            if c.status != "ACTIVE":
                continue  # revoked centres receive no release key
            # Mask to the device key the package was SEALED to (pinned at seal time), so a later credential
            # rotation does not silently break an already sealed examination (P2-2).
            x_pk = pinned_centre_x.get(str(c.id), c.x25519_pk)
            tok = issue_token(exam_id=exam.id, centre_id=c.id, epoch=exam.release_epoch, not_after=exam.not_after, bitmap=bitmap,
                              time_sk=time_sk, release_key=release_key_for(master, exam.id, c.id), centre_x_pk=b64d(x_pk),
                              rs_x_sk=ks.dh_secret(), rs_sign=signer.sign)
            raw = tok.encode()
            if len(raw) != TOKEN_LEN or len(raw) > TOKEN_MAX:
                raise ServiceError(500, "release token size invariant violated", "TOKEN_SIZE")
            channel = "SMS" if c.connectivity == "OFFLINE" else "ONLINE"
            db.add(ReleaseTokenRow(exam_id=exam.id, centre_id=c.id, token=tok.encode_text(), nonce=tok.nonce.hex(), size_bytes=len(raw), channel=channel))
            if channel == "SMS":
                db.add(SmsOutbox(centre_id=c.id, exam_id=exam.id, to_number=c.sms_number, body=tok.encode_text()))
            issued += 1
        # Investigation key: sealed to the investigation office ONLY now, after T (P0-2).
        ip = db.execute(select(InvestigationPackage).where(InvestigationPackage.exam_id == exam.id)).scalar_one_or_none()
        if ip is not None:
            ip.release_key_sealed = b64e(seal(b64d(s["office_pk"]), investigation_key_for(master, exam.id), invkey_label(exam.id)))
        del master
        rr.status = "EXECUTED"
        exam.status = "RELEASED"
        db.add(ReleaseExecution(exam_id=exam.id, request_id=rr.id, trustee_bitmap=bitmap, time_key_verified=True, tokens_issued=issued, beacon_time=btime))
        db.flush()
    except IntegrityError:
        # another worker released concurrently (unique exam/centre token or execution row):
        # discard everything this attempt wrote and report the committed release (idempotent)
        db.rollback()
        ex = db.execute(select(ReleaseExecution).where(ReleaseExecution.exam_id == exam.id)).scalar_one_or_none()
        if ex is None:
            raise ServiceError(409, "concurrent release conflict; retry", "RETRY")
        return {"already_released": True, "executed_at": ex.executed_at, "tokens": ex.tokens_issued}
    audit.record(db, "RELEASE_EXECUTED", actor=actor, actor_label=label, entity_type="exam", entity_id=exam.id, details={
        "trustee_slots": sorted(shares), "combination_used": list(used), "tokens": issued, "beacon_time": btime})
    return {"released": True, "tokens": issued, "trustee_slots": sorted(shares), "beacon_time": btime}


# ======================================================================= centre side
def centre_package(db: Session, exam: Exam, centre: Centre, actor: User) -> dict:
    if centre.status != "ACTIVE":
        raise ServiceError(403, "centre credential revoked")
    row = db.execute(select(PackageRow).where(PackageRow.exam_id == exam.id, PackageRow.centre_id == centre.id)).scalar_one_or_none()
    if not row:
        raise ServiceError(404, "no package assigned to this centre")
    if row.provisioned_at is None:
        row.provisioned_at = now()
    audit.record(db, "PACKAGE_PROVISIONED", actor=actor, entity_type="centre", entity_id=centre.id, details={"exam_id": exam.id, "package_hash": row.package_hash})
    return {"exam": {"id": exam.id, "code": exam.code, "title": exam.title, "release_epoch": exam.release_epoch, "not_after": exam.not_after},
            "centre": {"id": centre.id, "code": centre.code}, "package": json.loads(row.package_json), "package_hash": row.package_hash,
            "manifest": manifest_bundle(exam, row.leaf_index)}


def centre_token(db: Session, exam: Exam, centre: Centre, actor: User, beacon: BeaconClient | None = None) -> dict:
    if centre.status != "ACTIVE":
        audit.record(db, "TOKEN_REQUEST", actor=actor, entity_type="centre", entity_id=centre.id, outcome="REJECTED", details={"reason": "revoked"})
        db.commit()
        raise ServiceError(403, "centre credential revoked", "REVOKED")
    if exam.status == "SEALED" and now() >= exam.release_epoch and approval_status(db, exam)["valid_approvals"] >= THRESHOLD:
        try:
            execute_release(db, None, exam, beacon)  # lazy execution at T if trustees have approved
            db.flush()
        except ServiceError:
            db.rollback()
            exam = db.get(Exam, exam.id)
    if exam.status != "RELEASED":
        audit.record(db, "TOKEN_REQUEST", actor=actor, entity_type="centre", entity_id=centre.id, outcome="REJECTED", details={"exam_id": exam.id, "reason": "not released"})
        db.commit()
        raise ServiceError(425, "examination not released yet", "NOT_RELEASED")
    row = db.execute(select(ReleaseTokenRow).where(ReleaseTokenRow.exam_id == exam.id, ReleaseTokenRow.centre_id == centre.id)).scalar_one_or_none()
    if not row:
        raise ServiceError(404, "no release token for this centre")
    row.fetched_at = row.fetched_at or now()
    centre.last_seen_at = now()
    audit.record(db, "TOKEN_ISSUED", actor=actor, entity_type="centre", entity_id=centre.id, details={"exam_id": exam.id, "nonce": row.nonce, "channel": "ONLINE"})
    return {"token": row.token, "size_bytes": row.size_bytes, "nonce": row.nonce}


def centre_event_hash(prev: str, ev: dict) -> str:
    return sha256_hex(bytes.fromhex(prev), canonical_json({"seq": ev["seq"], "type": ev["type"], "payload": ev["payload"], "device_time": ev["device_time"]}))


def sync_centre_events(db: Session, centre: Centre, actor: User, events: list[dict], model=None, domain: bytes = b"GP-CENTRE-EVT-v1",
                       audit_type: str = "CENTRE_SYNC", pk_b64: str | None = None, stream: str | None = None, scope: dict | None = None) -> dict:
    """Idempotent, order-checked ingestion of a device's signed, hash-linked local log
    (centre terminal, or hall watchdog with model=WatchdogEvent).

    Offline one-time use cannot be ENFORCED by browser storage (it can be cleared,
    restored from backup or cloned). What the server can do - and does here - is
    DETECT it when the device synchronises (audit P2-1):
      * FORK            - a different event at an already-synchronised seq (restored backup / clone)
      * SEQUENCE_RESET  - a fresh chain from seq 1 after history exists (storage cleared)
      * NONCE_REUSE     - a release-token nonce unlocked more than once
      * GAP / BAD_LINK / HASH_MISMATCH / BAD_SIGNATURE - malformed or forged submissions
    Every conflicting submission is PRESERVED (DeviceSyncConflict) with its signature
    validity; nothing is silently discarded. Genuine anti-rollback needs trusted
    hardware, platform attestation or a monotonic counter."""
    model = model or CentreEvent
    stream = stream or ("WATCHDOG" if model is not CentreEvent else "TERMINAL")
    pk = b64d(pk_b64 or centre.ed25519_pk)
    scope = scope or {}
    sc = [getattr(model, k) == v for k, v in scope.items()]  # per-device stream (watchdog)
    last = db.execute(select(model).where(model.centre_id == centre.id, *sc).order_by(model.seq.desc()).limit(1)).scalar_one_or_none()
    seen_nonces: dict[str, int] = {}
    for row in db.execute(select(model).where(model.centre_id == centre.id, *sc, model.event_type == "UNLOCK_SUCCESS")).scalars():
        n = json.loads(row.payload).get("nonce")
        if n:
            seen_nonces.setdefault(f"{json.loads(row.payload).get('exam_id')}:{n}", row.seq)
    accepted = duplicates = 0
    rejected, alerts = [], []

    def sig_ok(ev) -> bool:
        try:
            h = centre_event_hash(ev.get("prev_hash", "0" * 64), ev)
            return h == ev.get("hash") and ed25519_verify(pk, domain + bytes.fromhex(h), b64d(ev["signature"]))
        except Exception:
            return False

    def conflict(kind: str, ev: dict, reason: str, existing_hash: str | None = None):
        try:
            seq = int(ev.get("seq", 0))
        except (TypeError, ValueError):
            seq = 0
        db.add(DeviceSyncConflict(centre_id=centre.id, stream=stream, kind=kind, seq=seq, existing_hash=existing_hash,
                                  submitted_event=json.dumps(ev, default=str)[:8000], signature_valid=sig_ok(ev), detail=reason[:2000]))
        rejected.append({"seq": seq, "reason": reason, "kind": kind})
        if kind in ("FORK", "SEQUENCE_RESET", "NONCE_REUSE"):
            alerts.append({"kind": kind, "seq": seq, "reason": reason})

    try:
        ordered = sorted(events, key=lambda e: int(e["seq"]))
    except (KeyError, TypeError, ValueError):
        raise ServiceError(400, "every event needs an integer seq")
    for ev in ordered:
        existing = db.execute(select(model).where(model.centre_id == centre.id, *sc, model.seq == ev["seq"])).scalar_one_or_none()
        if existing:
            if existing.hash == ev.get("hash"):
                duplicates += 1
                continue
            kind = "SEQUENCE_RESET" if ev.get("prev_hash") == "0" * 64 and int(ev["seq"]) == 1 else "FORK"
            conflict(kind, ev, "conflicts with a previously synchronised event: device state was cleared, restored from a backup or cloned "
                               "(" + ("new chain started from seq 1" if kind == "SEQUENCE_RESET" else f"different event at seq {ev['seq']}") + ")", existing.hash)
            pl = ev.get("payload") or {}
            nkey = f"{pl.get('exam_id')}:{pl.get('nonce')}"
            if ev.get("type") == "UNLOCK_SUCCESS" and pl.get("nonce") and nkey in seen_nonces:
                conflict("NONCE_REUSE", ev, f"release token nonce {pl.get('nonce')} was already unlocked (seq {seen_nonces[nkey]}) - replay after state rollback")
            continue
        prev = last.hash if last else "0" * 64
        exp_seq = (last.seq + 1) if last else 1
        if ev["seq"] != exp_seq:
            conflict("GAP", ev, f"gap: expected seq {exp_seq}")
            continue
        if ev.get("prev_hash") != prev:
            conflict("BAD_LINK", ev, "prev_hash does not link")
            continue
        h = centre_event_hash(prev, ev)
        if h != ev.get("hash"):
            conflict("HASH_MISMATCH", ev, "hash mismatch")
            continue
        try:
            sig = b64d(ev["signature"])
        except Exception:
            sig = b""
        if not ed25519_verify(pk, domain + bytes.fromhex(h), sig):
            conflict("BAD_SIGNATURE", ev, "signature invalid")
            continue
        row = model(centre_id=centre.id, seq=ev["seq"], event_type=str(ev["type"])[:32], payload=json.dumps(ev["payload"])[:4000],
                    device_time=int(ev["device_time"]), prev_hash=prev, hash=h, signature=ev["signature"], **scope)
        db.add(row)
        db.flush()
        last = row
        accepted += 1
        if ev.get("type") == "UNLOCK_SUCCESS":
            pl = ev.get("payload") or {}
            key = f"{pl.get('exam_id')}:{pl.get('nonce')}"
            if pl.get("nonce") and key in seen_nonces:
                conflict("NONCE_REUSE", ev, f"release token nonce {pl.get('nonce')} unlocked again (first at seq {seen_nonces[key]}) - replay after state rollback or clone")
                rejected.pop()  # the event itself is valid and was accepted; only the alert stands
            else:
                seen_nonces[key] = ev["seq"]
    centre.last_seen_at = now()
    audit.record(db, audit_type, actor=actor, entity_type="centre", entity_id=centre.id, outcome="SUCCESS" if not rejected and not alerts else "PARTIAL",
                 details={"accepted": accepted, "duplicates": duplicates, "rejected": len(rejected), "alerts": len(alerts)})
    if alerts:
        audit.record(db, "DEVICE_SYNC_CONFLICT", actor=actor, entity_type="centre", entity_id=centre.id, outcome="ALERT",
                     details={"stream": stream, "alerts": [a["kind"] for a in alerts][:20]})
    return {"accepted": accepted, "duplicates": duplicates, "rejected": rejected, "alerts": alerts, "head_seq": last.seq if last else 0}


def exam_summary(db: Session, exam: Exam) -> dict:
    pk = db.execute(select(func.count()).select_from(PackageRow).where(PackageRow.exam_id == exam.id)).scalar_one()
    prov = db.execute(select(func.count()).select_from(PackageRow).where(PackageRow.exam_id == exam.id, PackageRow.provisioned_at.is_not(None))).scalar_one()
    toks = db.execute(select(func.count()).select_from(ReleaseTokenRow).where(ReleaseTokenRow.exam_id == exam.id)).scalar_one()
    fetched = db.execute(select(func.count()).select_from(ReleaseTokenRow).where(ReleaseTokenRow.exam_id == exam.id, ReleaseTokenRow.fetched_at.is_not(None))).scalar_one()
    sms = db.execute(select(func.count()).select_from(SmsOutbox).where(SmsOutbox.exam_id == exam.id)).scalar_one()
    rep = json.loads(exam.generation_report) if exam.generation_report else None
    return {
        "id": exam.id, "code": exam.code, "title": exam.title, "status": exam.status,
        "release_epoch": exam.release_epoch, "not_after": exam.not_after, "created_at": exam.created_at,
        "manifest_root": exam.manifest_root, "manifest_size": exam.manifest_size,
        "manifest_timestamp": json.loads(exam.manifest_timestamp) if exam.manifest_timestamp else None,
        "packages": pk, "provisioned": prov, "tokens_issued": toks, "tokens_fetched": fetched, "sms_sent": sms,
        "generation": public_report(rep) if rep else None,
        "approvals": approval_status(db, exam) if exam.seal_json else None,
    }
