"""Fixtures: a private Ghost Paper server (own data dir, own time beacon, real HTTP port) with an exam
that has been generated, sealed, approved by 3 of 5 trustees and released - so the lab is tested
against packages and tokens issued by the real server code, never against hand-made ones."""
from __future__ import annotations

import os
import socket
import sys
import threading
import time
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "backend"))
sys.path.insert(0, str(ROOT / "lab"))
os.environ.setdefault("GP_LAB_SCRYPT_N", str(2**14))  # fast KDF for tests; production uses 2^17

from tests.conftest import env, make_exam, seeded  # noqa: E402,F401  (backend fixtures)


def free_port() -> int:
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


@pytest.fixture()
def server(seeded):
    """Real uvicorn server for the seeded private environment."""
    import uvicorn

    from ghostpaper.main import create_app

    port = free_port()
    srv = uvicorn.Server(uvicorn.Config(create_app(), host="127.0.0.1", port=port, log_level="warning"))
    t = threading.Thread(target=srv.run, daemon=True)
    t.start()
    for _ in range(100):
        if srv.started:
            break
        time.sleep(0.05)
    seeded["url"] = f"http://127.0.0.1:{port}"
    yield seeded
    srv.should_exit = True
    t.join(5)


@pytest.fixture()
def released(server):
    from sqlalchemy import select

    from ghostpaper.db import db_session
    from ghostpaper.models import Exam, ReleaseTokenRow, User
    from ghostpaper.services import exams as svc

    exam_id = make_exam(server, code="CBT-LAB", approvals=(1, 2, 3))
    with db_session() as db:
        admin = db.execute(select(User).where(User.username == "admin")).scalar_one()
        svc.execute_release(db, admin, db.get(Exam, exam_id))
        tokens = {r.centre_id: r.token for r in db.execute(select(ReleaseTokenRow).where(ReleaseTokenRow.exam_id == exam_id)).scalars()}
    server.update(exam_id=exam_id, tokens=tokens)
    return server
