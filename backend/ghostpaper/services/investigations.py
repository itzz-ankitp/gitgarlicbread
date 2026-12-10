"""Evidence management and leak investigation.

Originals are written once to content-addressed storage
(evidence/original/<sha256>), set read-only, and never modified. Every
derived artefact (extracted text, OCR output) is stored separately with its
own hash, tool name/version and parameters, so any analysis can be
reproduced and compared byte-for-byte.
"""
from __future__ import annotations

import io
import json
import os
import secrets
import threading
from pathlib import Path

from sqlalchemy import select
from sqlalchemy.orm import Session

from .. import audit
from ..attribution.engine import ANALYZER_VERSION, BankDoc, Corpus, PaperRef, analyze
from ..config import get_settings
from ..crypto.primitives import b64e, canonical_json, sha256_hex
from ..keystore import get_keystore
from ..models import Analysis, Case, Centre, Evidence, EvidenceDerivation, Exam, Paper, Question, User, now
from .bank import body_of, get_version
from .exams import ServiceError, paper_composition

MAX_EVIDENCE_BYTES = 15 * 1024 * 1024
ALLOWED = {
    "text/plain": "text", "text/markdown": "text", "application/json": "text", "application/pdf": "pdf",
    "image/png": "image", "image/jpeg": "image", "image/webp": "image", "image/bmp": "image", "image/tiff": "image",
}
_corpus_cache: dict[int, tuple[int, Corpus]] = {}
_lock = threading.Lock()


class AccessDenied(ServiceError):
    pass


def assert_investigation_access(db: Session, exam: Exam, actor: User | None, purpose: str, beacon=None) -> int:
    """Composition-dependent investigation (attribution, simulation, candidate
    enumeration) is permitted ONLY for an examination that has been released
    AND whose release time is confirmed by the independent beacon (audit P0-1).
    Enforced here, in the service layer, for every caller. Fails closed."""
    from ..beacon_client import get_beacon
    from ..models import ReleaseExecution

    def deny(code: str, msg: str, status: int = 403):
        audit.record(db, "INVESTIGATION_ACCESS_DENIED", actor=actor, entity_type="exam", entity_id=exam.id, outcome="REJECTED",
                     details={"purpose": purpose, "code": code, "exam_status": exam.status})
        db.commit()
        raise AccessDenied(status, msg, code)

    if exam.status != "RELEASED":
        deny("NOT_RELEASED", f"examination {exam.code} is {exam.status}; paper compositions are not available to investigation before release. "
                             "Evidence can be submitted and preserved now and analysed after the release time.")
    if db.execute(select(ReleaseExecution).where(ReleaseExecution.exam_id == exam.id)).scalar_one_or_none() is None:
        deny("NO_RELEASE_RECORD", "no authorised release execution is recorded for this examination")
    try:
        bt = (beacon or get_beacon()).time()  # signature-verified beacon time
    except Exception:
        deny("TIME_UNVERIFIABLE", "the independent time beacon is unavailable; release time cannot be verified", 503)
    if bt < exam.release_epoch:
        deny("BEFORE_RELEASE_TIME", "independent beacon time is before the release time")
    return bt


def _open_investigation_payload(db: Session, exam: Exam, actor: User | None, beacon=None) -> dict:
    """Open the v2 investigation package: investigation-office key + beacon epoch
    secret + trustee-derived investigation key (sealed to the office at release)."""
    from ..beacon_client import get_beacon
    from ..crypto.primitives import CryptoError, b64d, open_sealed
    from ..crypto.protocol import Package, open_investigation_package
    from ..keystore import InvestigationKeyUnavailable, get_investigation_office
    from ..models import InvestigationPackage
    from .exams import invkey_label

    row = db.execute(select(InvestigationPackage).where(InvestigationPackage.exam_id == exam.id)).scalar_one_or_none()
    if row is None or not row.release_key_sealed:
        raise ServiceError(409, "investigation package or its release key is missing", "NO_INVESTIGATION_PACKAGE")
    from ..crypto.primitives import ed25519_verify

    if not ed25519_verify(get_keystore().public("manifest_sign"), b"GP-INVPKG-v1" + bytes.fromhex(row.package_hash), b64d(row.signature)):
        raise ServiceError(500, "investigation package signature invalid (tampered)", "INVPKG_TAMPERED")
    pkg = Package.from_json(json.loads(row.package_json))
    if pkg.package_hash.hex() != row.package_hash:
        raise ServiceError(500, "investigation package hash mismatch (tampered)", "INVPKG_TAMPERED")
    try:
        office = get_investigation_office()
        office_sk = office.secret()
        inv_key = open_sealed(office_sk, b64d(row.release_key_sealed), invkey_label(exam.id))
        time_sk = (beacon or get_beacon()).epoch_secret(exam.release_epoch)
        pt = open_investigation_package(pkg, office_sk=office_sk, time_sk=time_sk, inv_key=inv_key, exam_id=exam.id,
                                        epoch=exam.release_epoch, manifest_root=exam.manifest_root)
    except InvestigationKeyUnavailable as ex:
        raise ServiceError(503, f"investigation office key unavailable: {ex}", "NO_INVESTIGATION_KEY")
    except CryptoError as ex:
        raise ServiceError(409, f"investigation package could not be opened: {ex}", "INVPKG_OPEN_FAILED")
    audit.record(db, "INVESTIGATION_PACKAGE_OPENED", actor=actor, entity_type="exam", entity_id=exam.id, details={"package_hash": row.package_hash})
    return json.loads(pt)


def _compositions(db: Session, exam: Exam, actor: User | None, beacon=None) -> tuple[dict[int, list[int]], bool]:
    """centre_id -> ordered question ids. Returns (map, legacy_flag)."""
    from .exams import is_v2

    if is_v2(exam):
        payload = _open_investigation_payload(db, exam, actor, beacon)
        return {p["centre_id"]: [int(q) for q, _ in p["composition"]] for p in payload["papers"]}, False
    # Legacy v1 exam: composition escrow still present in the DB (does NOT carry the v2 guarantees).
    out = {}
    for p in db.execute(select(Paper).where(Paper.exam_id == exam.id)).scalars():
        out[p.centre_id] = [q for q, _ in paper_composition(p)]
    return out, True


def build_corpus(db: Session, exam: Exam, actor: User | None = None, purpose: str = "attribution", beacon=None) -> Corpus:
    assert_investigation_access(db, exam, actor, purpose, beacon)
    key = (exam.id, exam.status, exam.manifest_root)
    with _lock:
        hit = _corpus_cache.get(exam.id)
        if hit and hit[0] == hash(key):
            return hit[1]
    docs = []
    for q in db.execute(select(Question).where(Question.approved_version.is_not(None))).scalars():
        body = body_of(get_version(db, q.id, q.approved_version))
        docs.append(BankDoc(q.id, q.topic.code, q.setter.setter_code or str(q.setter_id), body["stem"], body["options"]))
    centres = {c.id: c for c in db.execute(select(Centre)).scalars()}
    comps, legacy = _compositions(db, exam, actor, beacon)
    papers, artifacts = [], {}
    for p in db.execute(select(Paper).where(Paper.exam_id == exam.id).order_by(Paper.centre_id)).scalars():
        papers.append(PaperRef(p.paper_code, centres[p.centre_id].code, p.centre_id, comps[p.centre_id], p.paper_hash or ""))
        if p.paper_hash:
            artifacts[p.paper_hash] = f"canonical paper {p.paper_code} (centre {centres[p.centre_id].code}), manifest leaf of {exam.code}"
    c = Corpus(docs, papers, artifacts)
    c.legacy_protocol = legacy
    with _lock:
        _corpus_cache[exam.id] = (hash(key), c)
    return c


def invalidate_corpus():
    with _lock:
        _corpus_cache.clear()


SIM_SCENARIOS = ("single", "partial", "mixed", "setter", "fabricated", "edited")


def simulate_leak(db: Session, actor: User, case: Case, exam: Exam, scenario: str, seed: int) -> tuple[Evidence, dict]:
    """DEMONSTRATION ONLY: synthesise a leak from a RELEASED examination and file
    it as clearly-labelled simulated evidence. Disabled outside demo mode.
    Access is checked BEFORE anything is stored, so a refused request creates no evidence."""
    import random

    from ..attribution.simulate import make_leak

    if not get_settings().demo_mode:
        audit.record(db, "INVESTIGATION_ACCESS_DENIED", actor=actor, entity_type="exam", entity_id=exam.id, outcome="REJECTED", details={"purpose": "simulation", "code": "DEMO_DISABLED"})
        db.commit()
        raise AccessDenied(403, "leak simulation is disabled outside demo mode", "DEMO_DISABLED")
    if scenario not in SIM_SCENARIOS:
        raise ServiceError(400, "unknown scenario")
    corpus = build_corpus(db, exam, actor, purpose="simulation")
    r = random.Random(seed)
    k = r.randrange(len(corpus.papers))
    kw = {
        "single": dict(paper_idxs=[k], n=90),
        "partial": dict(paper_idxs=[k], n=25, ocr=0.03),
        "edited": dict(paper_idxs=[k], n=40, edit_frac=0.1, decoy_frac=0.15),
        "mixed": dict(paper_idxs=r.sample(range(len(corpus.papers)), 3), n=60, edit_frac=0.1, decoy_frac=0.2, reorder=True),
        "setter": dict(setter=r.choice(sorted({d.setter for d in corpus.docs})), n=30),
        "fabricated": dict(n=0, fabricated=30),
    }[scenario]
    text, truth = make_leak(corpus, seed=seed, **kw)
    ev = store_evidence(db, actor, case, f"simulated-{scenario}.txt", "text/plain", text.encode(), f"SIMULATED LEAK ({scenario}) - ground truth withheld from analysis")
    audit.record(db, "EVIDENCE_SIMULATED", actor=actor, entity_type="evidence", entity_id=ev.id, details={"scenario": scenario, "exam_id": exam.id, "truth": truth})
    return ev, truth


def red_team_windows(db: Session, centre_id: int) -> list[tuple[int | None, int, int]]:
    """Signed RED_TEAM_TX on/off records -> (device_id, start, end) windows. An alert's own
    red_team_tx_active flag is trusted only inside such a window (P2-8)."""
    from ..models import WatchdogEvent

    out, open_ = [], {}
    rows = db.execute(select(WatchdogEvent).where(WatchdogEvent.centre_id == centre_id, WatchdogEvent.event_type == "RED_TEAM_TX")
                      .order_by(WatchdogEvent.device_id, WatchdogEvent.seq)).scalars().all()
    for r in rows:
        on = bool(json.loads(r.payload).get("on"))
        if on:
            open_.setdefault(r.device_id, r.device_time)
        elif r.device_id in open_:
            out.append((r.device_id, open_.pop(r.device_id), r.device_time))
    for dev, start in open_.items():  # never stopped: window closes at 30 min (bounded)
        out.append((dev, start, start + 1800))
    return out


def create_case(db: Session, actor: User, title: str, exam_id: int | None) -> Case:
    c = Case(code=f"CASE-{secrets.token_hex(3).upper()}", title=title, exam_id=exam_id, created_by=actor.id)
    db.add(c)
    db.flush()
    audit.record(db, "CASE_OPENED", actor=actor, entity_type="case", entity_id=c.id, details={"title": title, "exam_id": exam_id})
    return c


def _write_once(path: Path, data: bytes):
    if path.exists():
        return
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o440)
    with os.fdopen(fd, "wb") as f:
        f.write(data)


def store_evidence(db: Session, actor: User, case: Case, filename: str, mime: str, data: bytes, note: str) -> Evidence:
    if len(data) == 0:
        raise ServiceError(400, "empty evidence")
    if len(data) > MAX_EVIDENCE_BYTES:
        raise ServiceError(413, "evidence exceeds 15 MB")
    kind = ALLOWED.get(mime)
    if kind is None:
        raise ServiceError(415, f"unsupported evidence type {mime}")
    digest = sha256_hex(data)
    path = get_settings().data_dir / "evidence" / "original" / digest
    _write_once(path, data)
    ev = Evidence(code=f"EV-{secrets.token_hex(4).upper()}", case_id=case.id, sha256=digest, filename=os.path.basename(filename)[:255] or "evidence",
                  mime=mime, size=len(data), kind=kind, storage_path=str(path), source_note=note[:2000], submitted_by=actor.id)
    db.add(ev)
    db.flush()
    audit.record(db, "EVIDENCE_SUBMITTED", actor=actor, entity_type="evidence", entity_id=ev.id, details={"sha256": digest, "size": len(data), "mime": mime, "case": case.code})
    return ev


def read_original(ev: Evidence) -> bytes:
    data = Path(ev.storage_path).read_bytes()
    if sha256_hex(data) != ev.sha256:
        raise ServiceError(500, "STORED EVIDENCE INTEGRITY FAILURE: hash mismatch")
    return data


_ocr = None


def _ocr_engine():
    global _ocr
    if _ocr is None:
        from rapidocr_onnxruntime import RapidOCR

        _ocr = RapidOCR()
    return _ocr


def _estimate_skew(gray) -> float:
    """Projection-profile deskew: the rotation that maximises the variance of
    row ink sums aligns text lines horizontally."""
    import numpy as np
    from PIL import Image

    small = gray.copy()
    small.thumbnail((800, 800))
    arr = np.asarray(small, dtype=np.float32)
    ink = Image.fromarray(((arr < arr.mean() - 30) * 255).astype("uint8"))
    best, best_score = 0.0, -1.0
    for ang in np.arange(-10, 10.01, 0.5):
        rows = np.asarray(ink.rotate(float(ang), expand=False, fillcolor=0), dtype=np.float32).sum(axis=1)
        score = float(np.var(rows))
        if score > best_score:
            best, best_score = float(ang), score
    return best


def ocr_image(data: bytes) -> tuple[str, dict]:
    from PIL import Image, ImageOps
    import numpy as np

    img = Image.open(io.BytesIO(data))
    img = ImageOps.exif_transpose(img).convert("RGB")
    if max(img.size) > 2400:
        img.thumbnail((2400, 2400))
    skew = _estimate_skew(img.convert("L"))
    if abs(skew) >= 0.5:
        img = img.rotate(skew, expand=True, fillcolor="white", resample=Image.BICUBIC)
    result, _ = _ocr_engine()(np.array(img), use_cls=True)
    if not result:
        return "", {"lines": 0, "deskew_degrees": skew}
    # group detected segments into visual lines by vertical centre, then left-to-right
    segs = []
    for box, txt, conf in result:
        ys = [p[1] for p in box]
        segs.append({"y": sum(ys) / 4, "h": max(ys) - min(ys), "x": min(p[0] for p in box), "t": txt, "c": float(conf)})
    segs.sort(key=lambda s: s["y"])
    lines: list[list[dict]] = []
    for sg in segs:
        if lines and abs(sg["y"] - sum(x["y"] for x in lines[-1]) / len(lines[-1])) < 0.5 * max(8.0, sg["h"]):
            lines[-1].append(sg)
        else:
            lines.append([sg])
    text = "\n".join(" ".join(x["t"] for x in sorted(ln, key=lambda s: s["x"])) for ln in lines)
    confs = [s["c"] for s in segs]
    return text, {"lines": len(lines), "segments": len(segs), "mean_confidence": round(sum(confs) / len(confs), 3), "deskew_degrees": skew}


def extract_text(db: Session, actor: User, ev: Evidence) -> tuple[str, EvidenceDerivation]:
    existing = db.execute(select(EvidenceDerivation).where(EvidenceDerivation.evidence_id == ev.id).order_by(EvidenceDerivation.id.desc())).scalars().first()
    if existing and Path(existing.output_path).exists():
        txt = Path(existing.output_path).read_text()
        if sha256_hex(txt.encode()) == existing.output_sha256:
            return txt, existing
    data = read_original(ev)
    meta: dict = {}
    if ev.kind == "text":
        txt, tool = data.decode("utf-8", errors="replace"), "utf8-decode"
        try:
            doc = json.loads(txt)
            if isinstance(doc, dict) and doc.get("format") == "ghostpaper/paper/v1":
                txt = "\n\n".join(f"{q['n']}. {q['stem']}\n" + "\n".join(f"({'ABCD'[i]}) {o}" for i, o in enumerate(q["options"])) for q in doc["questions"])
                tool = "ghostpaper-paper-json"
        except (ValueError, KeyError, TypeError):
            pass
    elif ev.kind == "pdf":
        from pypdf import PdfReader

        reader = PdfReader(io.BytesIO(data))
        txt = "\n\n".join((p.extract_text() or "") for p in reader.pages)
        tool = "pypdf"
        meta["pages"] = len(reader.pages)
    else:
        txt, meta = ocr_image(data)
        tool = "rapidocr-onnxruntime"
    out_bytes = txt.encode()
    dig = sha256_hex(out_bytes)
    out = get_settings().data_dir / "evidence" / "derived" / f"{ev.sha256}.{tool}.{dig[:12]}.txt"
    _write_once(out, out_bytes)
    d = EvidenceDerivation(evidence_id=ev.id, kind="text_extraction", tool=tool, params=json.dumps(meta), output_path=str(out), output_sha256=dig)
    db.add(d)
    db.flush()
    audit.record(db, "EVIDENCE_PROCESSED", actor=actor, entity_type="evidence", entity_id=ev.id, details={"tool": tool, "output_sha256": dig, **meta})
    return txt, d


def run_analysis(db: Session, actor: User, case: Case, ev: Evidence, exam: Exam, params: dict | None = None) -> Analysis:
    corpus = build_corpus(db, exam, actor, purpose="attribution")  # access check first: nothing derived before it passes
    text, deriv = extract_text(db, actor, ev)
    result = analyze(corpus, text, evidence_sha256=ev.sha256, params=params)
    # enrich: release timing evidence for implicated centres
    from ..models import CentreEvent, ReleaseTokenRow

    for s in result["sources"] + result.get("ambiguous_sources", []):
        tok = db.execute(select(ReleaseTokenRow).where(ReleaseTokenRow.exam_id == exam.id, ReleaseTokenRow.centre_id == s["centre_id"])).scalar_one_or_none()
        unlocks = db.execute(select(CentreEvent).where(CentreEvent.centre_id == s["centre_id"], CentreEvent.event_type == "UNLOCK_SUCCESS")).scalars().all()
        from ..models import WatchdogEvent

        wd = db.execute(select(WatchdogEvent).where(WatchdogEvent.centre_id == s["centre_id"], WatchdogEvent.event_type.like("%ALERT%"),
                                                  WatchdogEvent.device_time >= exam.release_epoch - 7200, WatchdogEvent.device_time <= exam.not_after)).scalars().all()
        windows = red_team_windows(db, s["centre_id"])
        wd_real, unbacked = [], 0
        for w in wd:
            flagged = bool(json.loads(w.payload).get("red_team_tx_active"))
            backed = any(w.device_id == dev and a_ <= w.device_time <= b_ for dev, a_, b_ in windows)
            if flagged and backed:
                continue  # inside a signed red-team test window of the same device: excluded
            unbacked += flagged
            wd_real.append(w)
        from ..models import DeviceSyncConflict

        conflicts = db.execute(select(DeviceSyncConflict).where(DeviceSyncConflict.centre_id == s["centre_id"], DeviceSyncConflict.kind.in_(["FORK", "SEQUENCE_RESET", "NONCE_REUSE"]))).scalars().all()
        s["release_context"] = {
            "device_state_alerts": [{"kind": c.kind, "seq": c.seq, "signature_valid": c.signature_valid} for c in conflicts[:10]],
            "watchdog_alerts": len(wd_real),
            "watchdog_red_team_flags_without_signed_window": unbacked,
            "watchdog_summary": [json.loads(w.payload).get("message", w.event_type) for w in wd_real[:5]],
            "token_channel": tok.channel if tok else None,
            "token_fetched_at": tok.fetched_at if tok else None,
            "synced_unlock_events": [u.device_time for u in unlocks if json.loads(u.payload).get("exam_id") == exam.id],
            "release_epoch": exam.release_epoch,
            "note": "Cryptographic release design prevents decryption before the release epoch under the declared trust assumptions; a pre-release leak matching this paper would indicate compromise of the generation environment rather than the centre.",
        }
    result["evidence"] = {"code": ev.code, "sha256": ev.sha256, "filename": ev.filename, "mime": ev.mime, "size": ev.size, "submitted_at": ev.submitted_at,
                          "extraction": {"tool": deriv.tool, "output_sha256": deriv.output_sha256, "params": json.loads(deriv.params)}}
    result["exam"] = {"id": exam.id, "code": exam.code, "manifest_root": exam.manifest_root,
                      "protocol": "legacy-v1 (composition escrow present; v2 guarantees do not apply)" if getattr(corpus, "legacy_protocol", False) else "v2"}
    body = canonical_json(result)
    rh = sha256_hex(body)
    sig = get_keystore().signer("attribution_sign").sign(b"GP-ATTRIB-v1" + bytes.fromhex(rh))
    a = Analysis(code=f"AN-{secrets.token_hex(4).upper()}", case_id=case.id, evidence_id=ev.id, exam_id=exam.id, analyzer_version=ANALYZER_VERSION,
                 params=json.dumps(result["params"]), input_sha256=deriv.output_sha256, result_json=body.decode(), result_sha256=rh, signature=b64e(sig),
                 classification=result["classification"], created_by=actor.id)
    db.add(a)
    db.flush()
    audit.record(db, "ATTRIBUTION_ANALYSIS", actor=actor, entity_type="analysis", entity_id=a.id, details={
        "evidence": ev.code, "classification": a.classification, "result_sha256": rh, "analyzer": ANALYZER_VERSION})
    return a


def reproduce(db: Session, actor: User, a: Analysis) -> dict:
    """Re-run an analysis from the preserved original and compare the
    deterministic parts of the result."""
    ev = db.get(Evidence, a.evidence_id)
    exam = db.get(Exam, a.exam_id)
    corpus = build_corpus(db, exam, actor, purpose="reproduce")
    text, deriv = extract_text(db, actor, ev)
    r = analyze(corpus, text, evidence_sha256=ev.sha256, params=json.loads(a.params))
    orig = json.loads(a.result_json)
    keys = ["classification", "summary", "sources", "ambiguous_sources", "hypotheses"]
    strip = lambda srcs: [{k: v for k, v in s.items() if k != "release_context"} for s in srcs]
    same = all((strip(r.get(k, [])) if k.endswith("sources") else r.get(k)) == (strip(orig.get(k, [])) if k.endswith("sources") else orig.get(k)) for k in keys)
    audit.record(db, "ANALYSIS_REPRODUCED", actor=actor, entity_type="analysis", entity_id=a.id, details={"identical": same, "input_sha256_match": deriv.output_sha256 == a.input_sha256})
    return {"identical": same, "input_sha256_match": deriv.output_sha256 == a.input_sha256, "classification": r["classification"],
            "original_classification": orig["classification"], "analyzer_version": ANALYZER_VERSION, "original_analyzer_version": a.analyzer_version,
            "analyzer_changed": ANALYZER_VERSION != a.analyzer_version}
