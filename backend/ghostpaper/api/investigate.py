from __future__ import annotations

import json

from fastapi import APIRouter, Depends, File, Form, HTTPException, UploadFile
from fastapi.responses import Response
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.orm import Session

from .. import audit
from ..attribution.simulate import make_leak
from ..config import get_settings
from ..crypto.primitives import b64d, ed25519_verify
from ..db import get_db
from ..keystore import get_keystore
from ..models import Analysis, AuditEvent, Case, Evidence, EvidenceDerivation, Exam, User
from ..security import require
from ..services import investigations as inv
from .common import get_exam

router = APIRouter(prefix="/api/investigator", tags=["investigation"])
INV = require("INVESTIGATOR")


def _case(db, cid) -> Case:
    c = db.get(Case, cid)
    if not c:
        raise HTTPException(404, "case not found")
    return c


def _ev_view(e: Evidence) -> dict:
    return {"id": e.id, "code": e.code, "sha256": e.sha256, "filename": e.filename, "mime": e.mime, "size": e.size, "kind": e.kind,
            "note": e.source_note, "submitted_at": e.submitted_at, "submitted_by": e.submitted_by}


def _an_view(a: Analysis, full: bool = False) -> dict:
    d = {"id": a.id, "code": a.code, "evidence_id": a.evidence_id, "exam_id": a.exam_id, "classification": a.classification,
         "analyzer_version": a.analyzer_version, "result_sha256": a.result_sha256, "created_at": a.created_at}
    if full:
        d["report"] = json.loads(a.result_json)
        d["signature"] = a.signature
        d["signature_valid"] = ed25519_verify(get_keystore().public("attribution_sign"), b"GP-ATTRIB-v1" + bytes.fromhex(a.result_sha256), b64d(a.signature))
    return d


@router.get("/cases")
def cases(user: User = Depends(INV), db: Session = Depends(get_db)):
    out = []
    for c in db.execute(select(Case).order_by(Case.id.desc())).scalars():
        evs = db.execute(select(Evidence).where(Evidence.case_id == c.id)).scalars().all()
        ans = db.execute(select(Analysis).where(Analysis.case_id == c.id).order_by(Analysis.id.desc())).scalars().all()
        out.append({"id": c.id, "code": c.code, "title": c.title, "status": c.status, "exam_id": c.exam_id, "created_at": c.created_at,
                    "evidence": len(evs), "analyses": len(ans), "latest_classification": ans[0].classification if ans else None})
    return out


class CaseReq(BaseModel):
    title: str = Field(min_length=3, max_length=200)
    exam_id: int | None = None


@router.post("/cases")
def create_case(req: CaseReq, user: User = Depends(INV), db: Session = Depends(get_db)):
    if req.exam_id:
        get_exam(db, req.exam_id)
    c = inv.create_case(db, user, req.title, req.exam_id)
    db.commit()
    return {"id": c.id, "code": c.code}


@router.get("/cases/{cid}")
def case_detail(cid: int, user: User = Depends(INV), db: Session = Depends(get_db)):
    c = _case(db, cid)
    evs = db.execute(select(Evidence).where(Evidence.case_id == c.id).order_by(Evidence.id)).scalars().all()
    ans = db.execute(select(Analysis).where(Analysis.case_id == c.id).order_by(Analysis.id.desc())).scalars().all()
    trail = db.execute(select(AuditEvent).order_by(AuditEvent.seq.desc()).limit(2000)).scalars().all()
    ev_ids = {str(e.id) for e in evs}
    an_ids = {str(a.id) for a in ans}
    trail = [{"seq": t.seq, "ts": t.ts, "actor": t.actor, "event_type": t.event_type, "outcome": t.outcome, "entity": f"{t.entity_type}:{t.entity_id}"} for t in trail
             if (t.entity_type == "case" and t.entity_id == str(c.id)) or (t.entity_type == "evidence" and t.entity_id in ev_ids) or (t.entity_type == "analysis" and t.entity_id in an_ids)]
    return {"id": c.id, "code": c.code, "title": c.title, "status": c.status, "exam_id": c.exam_id, "created_at": c.created_at,
            "evidence": [_ev_view(e) for e in evs], "analyses": [_an_view(a) for a in ans], "audit_trail": trail}


@router.post("/cases/{cid}/evidence")
async def submit_evidence(cid: int, file: UploadFile | None = File(default=None), text: str | None = Form(default=None),
                          note: str = Form(default=""), user: User = Depends(INV), db: Session = Depends(get_db)):
    c = _case(db, cid)
    if file is not None:
        data = await file.read(inv.MAX_EVIDENCE_BYTES + 1)
        mime = (file.content_type or "application/octet-stream").split(";")[0]
        name = file.filename or "upload"
    elif text:
        data, mime, name = text.encode(), "text/plain", "pasted-text.txt"
    else:
        raise HTTPException(400, "provide a file or text")
    ev = inv.store_evidence(db, user, c, name, mime, data, note)
    db.commit()
    return _ev_view(ev)


class SimReq(BaseModel):
    exam_id: int
    scenario: str = Field(pattern="^(single|partial|mixed|setter|fabricated|edited)$")
    seed: int = 7


@router.post("/cases/{cid}/simulate")
def simulate(cid: int, req: SimReq, user: User = Depends(INV), db: Session = Depends(get_db)):
    """DEMONSTRATION ONLY: synthesise a leak per the PS1 adversary model and
    file it as evidence (clearly labelled as simulated)."""
    if not get_settings().demo_mode:
        raise HTTPException(403, "simulation disabled outside demo mode")
    c = _case(db, cid)
    exam = get_exam(db, req.exam_id)
    corpus = inv.build_corpus(db, exam)
    import random

    r = random.Random(req.seed)
    k = r.randrange(len(corpus.papers))
    kw = {
        "single": dict(paper_idxs=[k], n=90),
        "partial": dict(paper_idxs=[k], n=25, ocr=0.03),
        "edited": dict(paper_idxs=[k], n=40, edit_frac=0.1, decoy_frac=0.15),
        "mixed": dict(paper_idxs=r.sample(range(len(corpus.papers)), 3), n=60, edit_frac=0.1, decoy_frac=0.2, reorder=True),
        "setter": dict(setter=r.choice(sorted({d.setter for d in corpus.docs})), n=30),
        "fabricated": dict(n=0, fabricated=30),
    }[req.scenario]
    text, truth = make_leak(corpus, seed=req.seed, **kw)
    ev = inv.store_evidence(db, user, c, f"simulated-{req.scenario}.txt", "text/plain", text.encode(), f"SIMULATED LEAK ({req.scenario}) - ground truth withheld from analysis")
    audit.record(db, "EVIDENCE_SIMULATED", actor=user, entity_type="evidence", entity_id=ev.id, details={"scenario": req.scenario, "truth": truth})
    db.commit()
    return {**_ev_view(ev), "ground_truth": truth}


class AnalyzeReq(BaseModel):
    exam_id: int | None = None


@router.post("/evidence/{eid}/analyze")
def analyze(eid: int, req: AnalyzeReq, user: User = Depends(INV), db: Session = Depends(get_db)):
    ev = db.get(Evidence, eid)
    if not ev:
        raise HTTPException(404, "evidence not found")
    c = db.get(Case, ev.case_id)
    exam_id = req.exam_id or c.exam_id
    if not exam_id:
        raise HTTPException(400, "specify the examination to analyse against")
    a = inv.run_analysis(db, user, c, ev, get_exam(db, exam_id))
    db.commit()
    return _an_view(a, full=True)


@router.get("/evidence/{eid}/original")
def original(eid: int, user: User = Depends(INV), db: Session = Depends(get_db)):
    ev = db.get(Evidence, eid)
    if not ev:
        raise HTTPException(404, "evidence not found")
    data = inv.read_original(ev)
    audit.record(db, "EVIDENCE_ACCESSED", actor=user, entity_type="evidence", entity_id=ev.id, details={"action": "download_original"})
    db.commit()
    return Response(data, media_type=ev.mime, headers={"Content-Disposition": f'attachment; filename="{ev.code}-{ev.sha256[:12]}"', "X-Evidence-SHA256": ev.sha256})


@router.get("/evidence/{eid}/derived")
def derived(eid: int, user: User = Depends(INV), db: Session = Depends(get_db)):
    ev = db.get(Evidence, eid)
    if not ev:
        raise HTTPException(404, "evidence not found")
    rows = db.execute(select(EvidenceDerivation).where(EvidenceDerivation.evidence_id == eid)).scalars().all()
    from pathlib import Path

    audit.record(db, "EVIDENCE_ACCESSED", actor=user, entity_type="evidence", entity_id=ev.id, details={"action": "view_derived"})
    db.commit()
    return [{"id": d.id, "kind": d.kind, "tool": d.tool, "params": json.loads(d.params), "output_sha256": d.output_sha256, "created_at": d.created_at,
             "text": Path(d.output_path).read_text()[:20000]} for d in rows]


@router.get("/analyses/{aid}")
def analysis(aid: int, user: User = Depends(INV), db: Session = Depends(get_db)):
    a = db.get(Analysis, aid)
    if not a:
        raise HTTPException(404, "analysis not found")
    return _an_view(a, full=True)


@router.post("/analyses/{aid}/reproduce")
def reproduce(aid: int, user: User = Depends(INV), db: Session = Depends(get_db)):
    a = db.get(Analysis, aid)
    if not a:
        raise HTTPException(404, "analysis not found")
    r = inv.reproduce(db, user, a)
    db.commit()
    return r


@router.get("/exams")
def exams(user: User = Depends(INV), db: Session = Depends(get_db)):
    return [{"id": e.id, "code": e.code, "title": e.title, "status": e.status} for e in db.execute(select(Exam).where(Exam.status.in_(["SEALED", "RELEASED"]))).scalars()]
