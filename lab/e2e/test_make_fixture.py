"""Writes a real released-exam fixture for the Ubuntu 24.04 container test (offline / SMS path):
centre C001 key, its encrypted package as downloaded by the centre, genuine SMS release codes for C001
and C002, and the private server's release-service secret (throwaway environment) so the test can open
the sealed response export exactly as the board would.     GP_LAB_FIXTURE_OUT=dir pytest lab/e2e/test_make_fixture.py
"""
from __future__ import annotations

import json
import os
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tests"))
from conftest import env, make_exam, released, seeded, server  # noqa: E402,F401

OUT = os.environ.get("GP_LAB_FIXTURE_OUT")


@pytest.mark.skipif(not OUT, reason="set GP_LAB_FIXTURE_OUT")
def test_make_fixture(released):
    import tests.conftest as bc
    from ghostpaper.crypto.primitives import b64e
    from ghostpaper.keystore import get_keystore

    out = Path(OUT)
    out.mkdir(parents=True, exist_ok=True)
    (out / "C001.json").write_text(json.dumps(released["keys"]["centres"]["C001"]))
    pkg = bc.client_for("centre-c001").get(f"/api/centre/exams/{released['exam_id']}/package").json()
    (out / "package_C001.json").write_text(json.dumps(pkg))
    (out / "sms_C001.txt").write_text(released["tokens"][1])
    (out / "sms_C002.txt").write_text(released["tokens"][2])
    (out / "rs_dh_secret.b64").write_text(b64e(get_keystore().dh_secret()))
    (out / "meta.json").write_text(json.dumps({"exam_id": released["exam_id"]}))
