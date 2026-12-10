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


def build_corpus(db: Session, exam: Exam) -> Corpus:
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
    papers, artifacts = [], {}
    for p in db.execute(select(Paper).where(Paper.exam_id == exam.id).order_by(Paper.centre_id)).scalars():
        papers.append(PaperRef(p.paper_code, centres[p.centre_id].code, p.centre_id, [q for q, _ in paper_composition(p)], p.paper_hash or ""))
        if p.paper_hash:
            artifacts[p.paper_hash] = f"canonical paper {p.paper_code} (centre {centres[p.centre_id].code}), manifest leaf of {exam.code}"
    c = Corpus(docs, papers, artifacts)
    with _lock:
        _corpus_cache[exam.id] = (hash(key), c)
    return c


def invalidate_corpus():
    with _lock:
        _corpus_cache.clear()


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
    if exam.status not in ("SEALED", "RELEASED"):
        raise ServiceError(409, "attribution requires a sealed or released examination")
    text, deriv = extract_text(db, actor, ev)
    corpus = build_corpus(db, exam)
    result = analyze(corpus, text, evidence_sha256=ev.sha256, params=params)
    # enrich: release timing evidence for implicated centres
    from ..models import CentreEvent, ReleaseTokenRow

    for s in result["sources"]:
        tok = db.execute(select(ReleaseTokenRow).where(ReleaseTokenRow.exam_id == exam.id, ReleaseTokenRow.centre_id == s["centre_id"])).scalar_one_or_none()
        unlocks = db.execute(select(CentreEvent).where(CentreEvent.centre_id == s["centre_id"], CentreEvent.event_type == "UNLOCK_SUCCESS")).scalars().all()
        from ..models import WatchdogEvent

        wd = db.execute(select(WatchdogEvent).where(WatchdogEvent.centre_id == s["centre_id"], WatchdogEvent.event_type.like("%ALERT%"),
                                                  WatchdogEvent.device_time >= exam.release_epoch - 7200, WatchdogEvent.device_time <= exam.not_after)).scalars().all()
        wd_real = [w for w in wd if not json.loads(w.payload).get("red_team_tx_active")]
        s["release_context"] = {
            "watchdog_alerts": len(wd_real),
            "watchdog_summary": [json.loads(w.payload).get("message", w.event_type) for w in wd_real[:5]],
            "token_channel": tok.channel if tok else None,
            "token_fetched_at": tok.fetched_at if tok else None,
            "synced_unlock_events": [u.device_time for u in unlocks if json.loads(u.payload).get("exam_id") == exam.id],
            "release_epoch": exam.release_epoch,
            "note": "Cryptographic release design prevents decryption before the release epoch under the declared trust assumptions; a pre-release leak matching this paper would indicate compromise of the generation environment rather than the centre.",
        }
    result["evidence"] = {"code": ev.code, "sha256": ev.sha256, "filename": ev.filename, "mime": ev.mime, "size": ev.size, "submitted_at": ev.submitted_at,
                          "extraction": {"tool": deriv.tool, "output_sha256": deriv.output_sha256, "params": json.loads(deriv.params)}}
    result["exam"] = {"id": exam.id, "code": exam.code, "manifest_root": exam.manifest_root}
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
    text, deriv = extract_text(db, actor, ev)
    corpus = build_corpus(db, exam)
    r = analyze(corpus, text, evidence_sha256=ev.sha256, params=json.loads(a.params))
    orig = json.loads(a.result_json)
    keys = ["classification", "summary", "sources", "hypotheses"]
    strip = lambda srcs: [{k: v for k, v in s.items() if k != "release_context"} for s in srcs]
    same = all((strip(r[k]) if k == "sources" else r[k]) == (strip(orig[k]) if k == "sources" else orig[k]) for k in keys)
    audit.record(db, "ANALYSIS_REPRODUCED", actor=actor, entity_type="analysis", entity_id=a.id, details={"identical": same, "input_sha256_match": deriv.output_sha256 == a.input_sha256})
    return {"identical": same, "input_sha256_match": deriv.output_sha256 == a.input_sha256, "classification": r["classification"],
            "original_classification": orig["classification"], "analyzer_version": ANALYZER_VERSION, "original_analyzer_version": a.analyzer_version,
            "analyzer_changed": ANALYZER_VERSION != a.analyzer_version}
