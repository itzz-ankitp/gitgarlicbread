"""Hash-chained, append-only lab ledger (same construction as Ghost Paper's audit log).

Each line: {seq, t, type, data, prev, hash} with hash = SHA-256(prev || canonical({seq,t,type,data})).
Candidate answers are additionally signed by the station that recorded them, so an operator who edits
responses on the master afterwards is detected by the exam board when it verifies the export.
"""
from __future__ import annotations

import json
import os
import threading
from pathlib import Path

from .common import canonical_json, now, sha256

GENESIS = "0" * 64


class Ledger:
    def __init__(self, path: Path):
        self.path = Path(path)
        self.lock = threading.Lock()
        self.seq, self.head = 0, GENESIS
        if self.path.exists():
            for line in self.path.read_text().splitlines():
                if line.strip():
                    e = json.loads(line)
                    self.seq, self.head = e["seq"], e["hash"]

    def append(self, type_: str, data: dict, durable: bool = False) -> dict:
        with self.lock:
            e = {"seq": self.seq + 1, "t": now(), "type": type_, "data": data, "prev": self.head}
            e["hash"] = sha256(bytes.fromhex(self.head), canonical_json({k: e[k] for k in ("seq", "t", "type", "data")})).hex()
            with open(self.path, "a") as f:
                f.write(json.dumps(e, separators=(",", ":")) + "\n")
                f.flush()
                if durable:
                    os.fsync(f.fileno())
            self.seq, self.head = e["seq"], e["hash"]
            return e

    def entries(self) -> list[dict]:
        if not self.path.exists():
            return []
        return [json.loads(x) for x in self.path.read_text().splitlines() if x.strip()]


def verify(entries: list[dict]) -> dict:
    prev = GENESIS
    for i, e in enumerate(entries, 1):
        if e["seq"] != i or e["prev"] != prev:
            return {"status": "INVALID", "at": i, "reason": "sequence or link broken"}
        h = sha256(bytes.fromhex(prev), canonical_json({k: e[k] for k in ("seq", "t", "type", "data")})).hex()
        if h != e["hash"]:
            return {"status": "INVALID", "at": i, "reason": "entry content altered"}
        prev = h
    return {"status": "VALID", "entries": len(entries), "head": prev}
