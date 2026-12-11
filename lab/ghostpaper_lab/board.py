"""Exam-board side: open a lab's sealed response export and check it against the signed attendance sheet.

The sealed file only proves that nobody changed it after it was made. Because anyone can seal a file to
the board's public key, the board must also check what the lab software cannot control: the receipt
code each candidate copied onto the attendance sheet at submission. A dropped, added or altered answer,
a missing candidate or a fabricated file all show up as receipt mismatches.
"""
from __future__ import annotations

import csv
import io
import json
from pathlib import Path

from .common import P, answer_message, b64d, canonical_json, receipt_code, sha256
from .ledger import GENESIS


def open_export(path: Path, release_dh_secret: bytes, exam_id: int, centre_id: int) -> dict:
    blob = Path(path).read_bytes()
    label = f"ghostpaper/cbt-responses/v1|{exam_id}|{centre_id}".encode()
    try:
        signed = json.loads(P.open_sealed(release_dh_secret, blob, label))
    except P.CryptoError as e:
        raise ValueError(f"cannot open: file altered, wrong exam/centre, or not sealed to this board ({e})")
    return {"signed": signed, "sha256": sha256(blob).hex()}


def check(signed: dict, sheet_csv: str | None = None) -> dict:
    b = signed["bundle"]
    out = {"master_signature": P.ed25519_verify(b64d(b["master_pk"]), b"GP-LAB-EXPORT-v1|" + canonical_json(b), b64d(signed["sig"])),
           "candidates": {}, "missing_from_file": [], "problems": []}
    pks = {s["node_id"]: b64d(s["pk"]) for s in b["stations"]}
    for s in b["sessions"]:
        head, ans, ok = GENESIS, {}, True
        for ev in s["events"]:
            ok &= ev["prev"] == head and ev["node"] in pks and P.ed25519_verify(pks[ev["node"]], answer_message(ev), b64d(ev["sig"]))
            head = sha256(answer_message(ev)).hex()
            if ev["opt"] is None:
                ans.pop(str(ev["q"]), None)
            else:
                ans[str(ev["q"])] = ev["opt"]
        seq = s["events"][-1]["seq"] if s["events"] else 0
        recomputed = receipt_code(b["exam_id"], s["roll"], seq, head)
        ok &= ans == s["answers"] and head == s["head"]
        out["candidates"][s["roll"]] = {"answered": len(ans), "chain_and_signatures": bool(ok), "receipt": recomputed, "sheet": None}
        if not ok:
            out["problems"].append(f"{s['roll']}: answer chain or station signature invalid")
    if sheet_csv is not None:
        for r in csv.DictReader(io.StringIO(sheet_csv.strip())):
            roll, code = r["roll"].strip().upper(), r["receipt"].strip().upper()
            c = out["candidates"].get(roll)
            if not c:
                out["missing_from_file"].append(roll)
                out["problems"].append(f"{roll}: on the attendance sheet but missing from the file")
                continue
            c["sheet"] = code
            if code != c["receipt"]:
                out["problems"].append(f"{roll}: receipt on sheet {code} != file {c['receipt']} - answers were changed")
    out["verdict"] = "OK" if out["master_signature"] and not out["problems"] else "REJECT"
    return out
