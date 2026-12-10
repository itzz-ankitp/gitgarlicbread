"""Multi-worker correctness check on PostgreSQL (audit P2-7, attack 10).

    GP_DATABASE_URL=postgresql+psycopg://... python scripts/multiworker_check.py

DESTRUCTIVE for the given database (drops all tables) - point it at a throwaway
database only. Starts an isolated time beacon and `uvicorn --workers 3`, then:
  * concurrent logins / failed logins across workers (audit-chain contention),
  * 25 centres fetch their release token simultaneously at T (lazy release),
  * one challenge used twice against different workers,
and checks: exactly one release, one token per active centre, every request
answered without 5xx, audit chain status VALID (externally witnessed).
"""
from __future__ import annotations

import json
import os
import signal
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

import httpx

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
API, BEACON = "http://127.0.0.1:18000", "http://127.0.0.1:18100"


def main():
    url = os.environ.get("GP_DATABASE_URL", "")
    if not url.startswith("postgresql"):
        sys.exit("set GP_DATABASE_URL to a THROWAWAY PostgreSQL database")
    tmp = Path(tempfile.mkdtemp(prefix="gp-mw-"))
    env = {**os.environ, "GP_DATA_DIR": str(tmp / "data"), "GP_DEMO_MODE": "true", "GP_ENV": "development", "GP_BEACON_URL": BEACON,
           "GP_BEACON_DATA_DIR": str(tmp / "beacon"), "GP_BEACON_PORT": "18100", "GP_AUDIT_AUTOCHECKPOINT_S": "0"}
    env.pop("PYTHONPATH", None)
    os.environ.update(env)
    procs = []
    try:
        procs.append(subprocess.Popen([sys.executable, "-m", "beacon.app"], cwd=ROOT, env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL))
        for _ in range(50):
            try:
                httpx.get(f"{BEACON}/v1/info", timeout=0.5)
                break
            except httpx.HTTPError:
                time.sleep(0.2)

        from sqlalchemy import func, select

        from ghostpaper import models  # noqa: F401
        from ghostpaper.clients import trustee_approve
        from ghostpaper.db import Base, db_session, get_engine, init_db
        from ghostpaper.models import Exam, ReleaseExecution, ReleaseRequest, ReleaseTokenRow, Trustee, TrusteeShare, User
        from ghostpaper.seed import DEMO_PASSWORD, seed_base
        from ghostpaper.services import exams as svc

        Base.metadata.drop_all(get_engine())
        init_db()
        with db_session() as db:
            keys = seed_base(db, n_centres=30, keys_dir=tmp / "keys", extra_workflow=False)
        with db_session() as db:
            admin = db.execute(select(User).where(User.username == "admin")).scalar_one()
            e = svc.create_exam(db, admin, "MW-1", "multi-worker", int(time.time()) + 75, 4 * 3600)
            svc.generate_papers(db, admin, e)
            svc.seal_exam(db, admin, e)
            rr = svc.open_release_request(db, admin, e)
            exam_id, epoch = e.id, e.release_epoch
            s = svc.seal_info(e)
            for slot in (1, 2, 3):
                u = db.execute(select(User).where(User.username == f"trustee{slot}")).scalar_one()
                t = db.execute(select(Trustee).where(Trustee.user_id == u.id)).scalar_one()
                sh = db.execute(select(TrusteeShare).where(TrusteeShare.exam_id == e.id, TrusteeShare.trustee_id == t.id)).scalar_one()
                ctx = {"request_id": rr.id, "request_nonce": rr.nonce, "exam_id": e.id, "exam_code": e.code, "epoch": e.release_epoch, "manifest_root": e.manifest_root,
                       "trustee_slot": slot, "sealed_share": sh.sealed_share, "rs_x_pk": s["rs_x_pk"], "time_pk": s["time_pk"], "trustee_pk": t.ed25519_pk}
                a = trustee_approve(keys["trustees"][slot], ctx, "APPROVE", int(time.time()))
                svc.submit_approval(db, u, a["request_id"], a["message"], a["signature"], a["resealed_share"])
        print(f"seeded; exam MW-1 releases at T={epoch} ({epoch - int(time.time())}s)")

        procs.append(subprocess.Popen([sys.executable, "-m", "uvicorn", "ghostpaper.main:get_app", "--factory", "--port", "18000", "--workers", "3"],
                                      cwd=ROOT, env=env, stdout=subprocess.DEVNULL, stderr=open(tmp / "api.log", "w")))
        for _ in range(100):
            try:
                httpx.get(f"{API}/api/health", timeout=0.5).raise_for_status()
                break
            except httpx.HTTPError:
                time.sleep(0.2)
        time.sleep(2)

        statuses: list[int] = []
        lock = threading.Lock()

        def login(user, pw):
            c = httpx.Client(base_url=API, timeout=30, headers={"X-GP-Client": "web"})
            r = c.post("/api/auth/login", json={"username": user, "password": pw})
            with lock:
                statuses.append(r.status_code)
            if r.status_code == 200:
                c.headers["X-CSRF-Token"] = r.json()["csrf"]
            return c, r

        users = ["admin", "investigator", "reviewer1", "reviewer2"] + [f"setter{i:02d}" for i in range(1, 21)]
        ts = [threading.Thread(target=login, args=(u, DEMO_PASSWORD if i % 4 else "wrong-password")) for i, u in enumerate(users * 2)]
        [t.start() for t in ts]
        [t.join() for t in ts]
        print(f"concurrent logins: {len(statuses)} requests, 5xx={sum(1 for s in statuses if s >= 500)}")

        from ghostpaper.crypto.primitives import SigningKey, b64d, b64e

        codes = [f"C{i:03d}" for i in range(1, 26)]
        sessions = {code: login(f"centre-{code.lower()}", DEMO_PASSWORD)[0] for code in codes}
        while int(time.time()) < epoch + 2:
            time.sleep(0.5)
        results: dict[str, int] = {}
        barrier = threading.Barrier(len(codes))

        def fetch(code):
            c = sessions[code]
            ch = c.get(f"/api/centre/challenge?exam_id={exam_id}").json()
            sig = b64e(SigningKey(b64d(keys["centres"][code]["ed25519_sk"])).sign(ch["message"].encode()))
            barrier.wait()
            r = c.post(f"/api/centre/exams/{exam_id}/token", json={"challenge": ch["challenge"], "signature": sig})
            with lock:
                results[code] = r.status_code

        ts = [threading.Thread(target=fetch, args=(c,)) for c in codes]
        [t.start() for t in ts]
        [t.join() for t in ts]
        print(f"simultaneous token fetches at T: {sorted(set(results.values()))} ({len(results)} centres)")

        # challenge replay across workers
        c1 = sessions["C001"]
        ch = c1.get(f"/api/centre/challenge?exam_id={exam_id}").json()
        sig = b64e(SigningKey(b64d(keys["centres"]["C001"]["ed25519_sk"])).sign(ch["message"].encode()))
        first = c1.post(f"/api/centre/exams/{exam_id}/token", json={"challenge": ch["challenge"], "signature": sig}).status_code
        second = sessions["C001"].post(f"/api/centre/exams/{exam_id}/token", json={"challenge": ch["challenge"], "signature": sig}).status_code

        admin_c, _ = login("admin", DEMO_PASSWORD)
        ver = admin_c.get("/api/audit/verify").json()
        with db_session() as db:
            n_exec = db.execute(select(func.count()).select_from(ReleaseExecution).where(ReleaseExecution.exam_id == exam_id)).scalar_one()
            n_tok = db.execute(select(func.count()).select_from(ReleaseTokenRow).where(ReleaseTokenRow.exam_id == exam_id)).scalar_one()
            status = db.get(Exam, exam_id).status
        checks = {
            "no 5xx on concurrent logins": all(s < 500 for s in statuses),
            "all 25 simultaneous token fetches returned 200": len(results) == 25 and all(v == 200 for v in results.values()),
            "exactly one release execution": n_exec == 1 and status == "RELEASED",
            "one token per active centre (30)": n_tok == 30,
            "challenge single-use across workers": first == 200 and second == 401,
            "audit chain VALID (witnessed) after multi-worker writes": ver["status"] == "VALID",
        }
        for k, v in checks.items():
            print(f"  {'PASS' if v else 'FAIL'}  {k}")
        if ver["status"] != "VALID":
            print(json.dumps({k: ver[k] for k in ("status", "problems", "incomplete")}, indent=1)[:2000])
        sys.exit(0 if all(checks.values()) else 1)
    finally:
        for p in procs:
            p.send_signal(signal.SIGTERM)
        for p in procs:
            try:
                p.wait(timeout=10)
            except subprocess.TimeoutExpired:
                p.kill()


if __name__ == "__main__":
    main()
