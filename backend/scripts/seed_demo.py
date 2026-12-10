"""Build the full demonstration environment.

    python scripts/seed_demo.py --reset [--live-minutes 30]

Requires the time beacon to be running (python -m beacon.app).
Creates:
  * the fixed base configuration (500 centres, 3,000 questions, ...)
  * GP26-HIST : a released exam (T = now - 1h) with real 3-of-5 approvals,
                tokens issued (SMS for offline centres), a few centre
                terminals unlocked offline and synchronised
  * GP26-LIVE : a sealed exam releasing at now + N minutes with 2 of 3
                required trustee approvals already submitted
  * an investigation case with simulated leaks analysed against GP26-HIST
"""
from __future__ import annotations

import argparse
import zlib
import json
import shutil
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from ghostpaper.config import get_settings  # noqa: E402
from ghostpaper.db import db_session, init_db  # noqa: E402


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--reset", action="store_true")
    ap.add_argument("--live-minutes", type=int, default=30)
    args = ap.parse_args()
    s = get_settings()
    if not s.demo_mode:
        sys.exit("refusing to seed: GP_DEMO_MODE is not true")
    if args.reset:
        # drop tables in place (works on SQLite and Postgres, and lets a running API keep its connections)
        from ghostpaper import models  # noqa: F401
        from ghostpaper.db import Base, get_engine

        # declare the current audit ledger retired (witnessed) so the new ledger is not reported as a rewrite
        try:
            from ghostpaper import audit as _audit

            init_db()
            with db_session() as db:
                if _audit.retire_ledger(db):
                    print("previous audit ledger retired (witnessed by the beacon)")
        except Exception as ex:
            print(f"warning: could not retire the previous audit ledger: {ex}")

        Base.metadata.drop_all(get_engine())
        for d in ["evidence", "demo_keys", "cps_evidence", "cps_edge"]:  # cps_keys (sensor identities) are kept
            shutil.rmtree(s.data_dir / d, ignore_errors=True)
        s.__post_init__()
    init_db()

    from ghostpaper.beacon_client import get_beacon
    from ghostpaper.clients import CentreTerminal, trustee_approve
    from ghostpaper.crypto.primitives import b64d
    from ghostpaper.models import Centre, Exam, PackageRow, ReleaseTokenRow, User
    from ghostpaper.seed import seed_base, write_credentials_note
    from ghostpaper.services import exams as svc
    from ghostpaper.services import investigations as inv
    from ghostpaper.keystore import get_keystore
    from sqlalchemy import select

    beacon = get_beacon()
    try:
        beacon.time()
    except Exception as e:
        sys.exit(f"time beacon unreachable at {s.beacon_url}: {e}\nstart it with: python -m beacon.app")

    t0 = time.time()
    with db_session() as db:
        keys = seed_base(db)
    print(f"base seeded in {time.time() - t0:.1f}s")
    write_credentials_note(s.data_dir / "DEMO_CREDENTIALS.md")
    tk = keys["trustees"]
    ck = keys["centres"]

    # dedicated hall-watchdog keys for two offline centres (simulated device enrolment, P2-8)
    import os as _os

    from ghostpaper.crypto.primitives import SigningKey, b64e
    from ghostpaper.models import Centre as _C, WatchdogDevice

    wd_dir = s.data_dir / "demo_keys" / "watchdog"
    wd_dir.mkdir(parents=True, exist_ok=True)
    with db_session() as db:
        for code in ("C005", "C010"):
            k = SigningKey.generate()
            kf = {"kind": "watchdog", "id": code, "ed25519_sk": b64e(k.sk), "ed25519_pk": b64e(k.public)}
            cen = db.execute(select(_C).where(_C.code == code)).scalar_one()
            db.add(WatchdogDevice(centre_id=cen.id, ed25519_pk=kf["ed25519_pk"]))
            fd = _os.open(wd_dir / f"{code}-watchdog.json", _os.O_WRONLY | _os.O_CREAT | _os.O_TRUNC, 0o600)
            with _os.fdopen(fd, "w") as f:
                json.dump(kf, f, indent=1)

    def approve(db, exam, slots):
        for slot in slots:
            u = db.execute(select(User).where(User.username == f"trustee{slot}")).scalar_one()
            ctx = [r for r in _trustee_ctx(db, u) if r["exam_id"] == exam.id][0]
            a = trustee_approve(tk[slot], ctx, "APPROVE", int(time.time()))
            svc.submit_approval(db, u, a["request_id"], a["message"], a["signature"], a["resealed_share"])

    # ---------------- historical released exam
    now = int(time.time())
    with db_session() as db:
        admin = db.execute(select(User).where(User.username == "admin")).scalar_one()
        e = svc.create_exam(db, admin, "GP26-HIST", "National Aptitude Assessment 2026 - Session A", now - 3600, 6 * 3600, _allow_past=True)
        t = time.time()
        svc.generate_papers(db, admin, e)
        print(f"HIST generated {time.time() - t:.1f}s")
        t = time.time()
        svc.seal_exam(db, admin, e, _allow_past=True)
        print(f"HIST sealed {time.time() - t:.1f}s")
        svc.open_release_request(db, admin, e)
        approve(db, e, [1, 3, 4])
        r = svc.execute_release(db, admin, e)
        print("HIST released:", r)
        hist_id = e.id

    # a few centres unlock: online ones via token, offline ones from the SMS body
    with db_session() as db:
        exam = db.get(Exam, hist_id)
        mpk = get_keystore().public("manifest_sign")
        for code in ["C001", "C002", "C005", "C010", "C017"]:
            c = db.execute(select(Centre).where(Centre.code == code)).scalar_one()
            u = db.execute(select(User).where(User.centre_id == c.id)).scalar_one()
            term = CentreTerminal(ck[code], c.id, mpk)
            term.provision(svc.centre_package(db, exam, c, u), int(time.time()) - 7200)
            tok = db.execute(select(ReleaseTokenRow).where(ReleaseTokenRow.exam_id == exam.id, ReleaseTokenRow.centre_id == c.id)).scalar_one()
            if c.connectivity == "ONLINE":
                svc.centre_token(db, exam, c, u)
            term.unlock(tok.token, exam.release_epoch + 30)
            svc.sync_centre_events(db, c, u, term.pending_events())

    # ---------------- live exam
    with db_session() as db:
        admin = db.execute(select(User).where(User.username == "admin")).scalar_one()
        epoch = int(time.time()) + args.live_minutes * 60
        e = svc.create_exam(db, admin, "GP26-LIVE", "National Aptitude Assessment 2026 - Session B", epoch, 4 * 3600)
        svc.generate_papers(db, admin, e)
        svc.seal_exam(db, admin, e)
        svc.open_release_request(db, admin, e)
        approve(db, e, [1, 2])
        print(f"LIVE sealed; releases at {time.strftime('%H:%M:%S', time.localtime(e.release_epoch))} with 2/3 approvals")

    # ---------------- investigation
    with db_session() as db:
        invu = db.execute(select(User).where(User.username == "investigator")).scalar_one()
        exam = db.get(Exam, hist_id)
        case = inv.create_case(db, invu, "Social-media circulation of Session A questions", exam.id)
        corpus = inv.build_corpus(db, exam)
        from ghostpaper.attribution.simulate import make_leak

        for name, kw in [("telegram-forward.txt", dict(paper_idxs=[41], n=32, edit_frac=0.08, decoy_frac=0.15)),
                         ("whatsapp-compilation.txt", dict(paper_idxs=[7, 220, 388], n=54, edit_frac=0.1, decoy_frac=0.2, reorder=True)),
                         ("anonymous-tip.txt", dict(n=0, fabricated=24))]:
            text, truth = make_leak(corpus, seed=zlib.crc32(name.encode()) % 1000, **kw)
            ev = inv.store_evidence(db, invu, case, name, "text/plain", text.encode(), "SIMULATED demonstration evidence")
            inv.run_analysis(db, invu, case, ev, exam)
    print(f"demo environment ready in {time.time() - t0:.1f}s; credentials: {s.data_dir / 'DEMO_CREDENTIALS.md'}")


def _trustee_ctx(db, user):
    from ghostpaper.models import Exam, ReleaseRequest, Trustee, TrusteeShare
    from ghostpaper.services import exams as svc
    from sqlalchemy import select

    t = db.execute(select(Trustee).where(Trustee.user_id == user.id)).scalar_one()
    out = []
    for rr in db.execute(select(ReleaseRequest).where(ReleaseRequest.status == "OPEN")).scalars():
        exam = db.get(Exam, rr.exam_id)
        s = svc.seal_info(exam)
        share = db.execute(select(TrusteeShare).where(TrusteeShare.exam_id == exam.id, TrusteeShare.trustee_id == t.id)).scalar_one()
        out.append({"request_id": rr.id, "request_nonce": rr.nonce, "exam_id": exam.id, "exam_code": exam.code, "epoch": exam.release_epoch,
                    "manifest_root": exam.manifest_root, "trustee_slot": t.slot, "sealed_share": share.sealed_share, "rs_x_pk": s["rs_x_pk"],
                    "time_pk": s["time_pk"], "trustee_pk": t.ed25519_pk})
    return out


if __name__ == "__main__":
    main()
