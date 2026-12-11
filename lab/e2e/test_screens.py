"""Visual walk-through: drives a real lab (private Ghost Paper server, master, 2 stations) and screenshots
each screen with headless Chromium. Not part of the normal suite:
    GP_LAB_SHOTS=/path/out pytest lab/e2e/test_screens.py
"""
from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tests"))
from conftest import env, free_port, make_exam, released, seeded, server  # noqa: E402,F401
from test_lab import PASS, ROSTER, Admin, approve_all, kiosk, lab, wait  # noqa: E402,F401

OUT = os.environ.get("GP_LAB_SHOTS")
SHOT = os.environ.get("GP_LAB_SHOT_JS")
pytestmark = pytest.mark.skipif(not (OUT and SHOT), reason="set GP_LAB_SHOTS and GP_LAB_SHOT_JS")


def shoot(name, url, passphrase=None, w=1440, h=900, click=None):
    args = ["node", SHOT, url, f"{OUT}/{name}.png", str(w), str(h), passphrase or "", click or ""]
    subprocess.run(args, check=True, timeout=60)


def test_screens(lab, monkeypatch):
    m, adm, (n1, k1), (n2, k2) = lab["m"], lab["adm"], lab["nodes"][0], lab["nodes"][1]
    srv, mu = lab["srv"], f"http://127.0.0.1:{m.admin_port}/"
    monkeypatch.setenv("GP_LAB_USB_ROOTS", str(lab["usb"].parent))
    adm("lock")
    shoot("01_master_locked", mu)
    adm.unlock(lab["usb"] / "ghostpaper-lab.usbkey")
    wait(lambda: kiosk(k1, "/api/status")[1].get("code"))
    shoot("02_station_pairing", f"http://127.0.0.1:{k1}/", w=1280, h=800)
    shoot("03_master_new_stations", mu, PASS)
    adm.unlock(lab["usb"] / "ghostpaper-lab.usbkey")
    approve_all(lab)
    adm("roster", {"csv": ROSTER})
    adm("central", {"url": srv["url"], "username": "centre-c001", "password": "ghostpaper-demo"})
    adm("provision", {"exam_id": srv["exam_id"]})
    shoot("04_station_waiting", f"http://127.0.0.1:{k1}/", w=1280, h=800)
    adm("release/online")
    shoot("05_station_signin", f"http://127.0.0.1:{k1}/", w=1280, h=800)
    adm("exam/start", {"duration_min": 90})
    wait(lambda: kiosk(k1, "/api/status")[1].get("exam", {}).get("state") == "RUNNING")
    kiosk(k1, "/api/login", {"roll": "NEET001", "dob": "14-03-2008"})
    kiosk(k2, "/api/login", {"roll": "NEET002", "dob": "02-11-2007"})
    p = kiosk(k1, "/api/paper", {})[1]["questions"]
    for q in p[:7]:
        kiosk(k1, "/api/answer", {"q": q["n"], "opt": q["options"][1]["i"]})
    p2 = kiosk(k2, "/api/paper", {})[1]["questions"]
    for q in p2[:3]:
        kiosk(k2, "/api/answer", {"q": q["n"], "opt": q["options"][0]["i"]})
    shoot("06_station_exam", f"http://127.0.0.1:{k1}/", w=1440, h=900)
    shoot("07_station_submit_dialog", f"http://127.0.0.1:{k1}/", w=1440, h=900, click="#sub")
    from ghostpaper_lab import integrity
    monkeypatch.setattr(integrity, "remote_access_tools", lambda: [{"code": "REMOTE_ACCESS_TOOL", "severity": "CRITICAL", "detail": "AnyDesk running (pid 4242)"}])
    wait(lambda: any("AnyDesk" in a["msg"] for a in m.st["alerts"]))
    shoot("08_master_running", mu, PASS, h=1100)


def test_candidate_types_and_signs_in(lab):
    """Regression: the sign-in form must survive the 1-second status refresh while a person types."""
    import json as _json
    m, adm, (n1, k1) = lab["m"], lab["adm"], lab["nodes"][0]
    srv = lab["srv"]
    approve_all(lab)
    adm("roster", {"csv": ROSTER})
    adm("central", {"url": srv["url"], "username": "centre-c001", "password": "ghostpaper-demo"})
    adm("provision", {"exam_id": srv["exam_id"]})
    adm("release/online")
    adm("exam/start", {"duration_min": 60})
    wait(lambda: kiosk(k1, "/api/status")[1].get("exam", {}).get("state") == "RUNNING")
    js = str(Path(SHOT).with_name("type_login.js"))
    r = subprocess.run(["node", js, f"http://127.0.0.1:{k1}/", f"{OUT}/09_typed_signin.png"], capture_output=True, text=True, timeout=90)
    assert r.returncode == 0, r.stderr
    got = _json.loads(r.stdout.strip().splitlines()[-1])
    assert got == {"roll": "NEET001", "dob": "14-03-2008", "exam": "Asha Rao"}
    kiosk(k1, "/api/submit", {})
    wait(lambda: kiosk(k1, "/api/status")[1]["session"]["receipt"])
    shoot("10_receipt", f"http://127.0.0.1:{k1}/", w=1280, h=800)
