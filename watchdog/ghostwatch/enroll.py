"""Enrol this hall watchdog with its OWN key (audit P2-8).

    python -m ghostwatch.enroll --api http://127.0.0.1:8000 --user centre-c005 --centre C005 --code <one-time code> [--out FILE]

The key pair is generated here, on the watchdog machine. Only the public key and
a proof-of-possession signature are sent. The private key file is written with
mode 0600 (keep it on removable media for the auto-detect feature).
"""
from __future__ import annotations

import argparse
import getpass
import json
import os
from pathlib import Path

from .ledger import new_watchdog_keyfile, sign_enrollment


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--api", required=True)
    ap.add_argument("--user", required=True)
    ap.add_argument("--centre", required=True)
    ap.add_argument("--code", required=True)
    ap.add_argument("--out", default=None)
    a = ap.parse_args()
    import httpx

    kf = new_watchdog_keyfile(a.centre)
    with httpx.Client(base_url=a.api, timeout=15) as c:
        r = c.post("/api/auth/login", json={"username": a.user, "password": getpass.getpass("centre operator password: ")})
        r.raise_for_status()
        r = c.post("/api/centre/watchdog/enroll", json=sign_enrollment(kf, a.code), headers={"X-CSRF-Token": r.json()["csrf"]})
        r.raise_for_status()
    out = Path(a.out or f"{a.centre}-watchdog.json")
    fd = os.open(out, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w") as f:
        json.dump(kf, f, indent=1)
    print(f"enrolled watchdog device {r.json()['device_id']} for {a.centre}; key written to {out}")


if __name__ == "__main__":
    main()
