"""Candidate roster and sign-in: roll number + date of birth (+ optional exam-day access code).

Date of birth alone is weak (it is printed on admit cards and often public), so the roster can carry
a per-candidate access code handed out at the gate after ID checks, and can bind each candidate to a
seat. Failed attempts are limited per roll number; a locked roll needs an invigilator reset.
"""
from __future__ import annotations

import csv
import hmac
import io
import re

MAX_FAILS = 5


def norm_dob(s: str) -> str:
    s = s.strip()
    m = re.fullmatch(r"(\d{4})-(\d{1,2})-(\d{1,2})", s)
    if m:
        y, mo, d = m.groups()
    else:
        m = re.fullmatch(r"(\d{1,2})[/.-](\d{1,2})[/.-](\d{4})", s)  # DD-MM-YYYY (Indian convention)
        if not m:
            raise ValueError(f"unrecognised date '{s}'")
        d, mo, y = m.groups()
    return f"{int(y):04d}-{int(mo):02d}-{int(d):02d}"


def norm_roll(s: str) -> str:
    return re.sub(r"\s+", "", s).upper()


def parse_csv(text: str) -> dict[str, dict]:
    rows = list(csv.DictReader(io.StringIO(text.strip())))
    if not rows or not {"roll", "dob"} <= {k.strip().lower() for k in rows[0]}:
        raise ValueError("roster CSV needs at least the columns: roll, dob (optional: name, seat, access_code)")
    out = {}
    for r in rows:
        r = {k.strip().lower(): (v or "").strip() for k, v in r.items()}
        roll = norm_roll(r["roll"])
        if roll in out:
            raise ValueError(f"duplicate roll number {roll}")
        out[roll] = {"roll": roll, "name": r.get("name", ""), "dob": norm_dob(r["dob"]), "seat": r.get("seat", "").upper(),
                     "access_code": r.get("access_code", "").upper()}
    return out


class Roster:
    def __init__(self, entries: dict[str, dict] | None = None):
        self.entries = entries or {}
        self.fails: dict[str, int] = {}

    def check(self, roll: str, dob: str, seat: str, code: str = "") -> tuple[bool, str, dict | None]:
        roll = norm_roll(roll)
        if self.fails.get(roll, 0) >= MAX_FAILS:
            return False, "LOCKED", None
        c = self.entries.get(roll)
        try:
            dob_ok = c is not None and hmac.compare_digest(norm_dob(dob), c["dob"])
        except ValueError:
            dob_ok = False
        code_ok = c is not None and (not c["access_code"] or hmac.compare_digest(code.strip().upper(), c["access_code"]))
        if not (dob_ok and code_ok):
            self.fails[roll] = self.fails.get(roll, 0) + 1
            return False, ("LOCKED" if self.fails[roll] >= MAX_FAILS else "BAD_CREDENTIALS"), None
        if c["seat"] and seat and c["seat"] != seat.upper():
            return False, "WRONG_SEAT", c
        self.fails.pop(roll, None)
        return True, "OK", c

    def reset(self, roll: str) -> None:
        self.fails.pop(norm_roll(roll), None)
