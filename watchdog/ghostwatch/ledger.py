"""Tamper-evident watchdog ledger.

Same construction as the centre terminal log (hash chain over canonical JSON,
Ed25519 signature per event with the centre device key) but a separate
domain ("GP-WATCHDOG-EVT-v1") so a watchdog signature can never be replayed
as a terminal event or vice versa. Persisted as JSON lines; synchronised to
the Ghost Paper API on demand.
"""
from __future__ import annotations

import base64
import hashlib
import json
import os
import threading
import time
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

DOMAIN = b"GP-WATCHDOG-EVT-v1"
GENESIS = "0" * 64


def b64e(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()


def b64d(s: str) -> bytes:
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


def canonical(o) -> bytes:
    return json.dumps(o, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()


def event_hash(prev: str, ev: dict) -> str:
    return hashlib.sha256(bytes.fromhex(prev) + canonical({"seq": ev["seq"], "type": ev["type"], "payload": ev["payload"], "device_time": ev["device_time"]})).hexdigest()


class Ledger:
    def __init__(self, path: Path):
        self.path = path
        path.parent.mkdir(parents=True, exist_ok=True)
        self.events: list[dict] = []
        self.key: Ed25519PrivateKey | None = None
        self.keyfile: dict | None = None
        self.synced_seq = 0
        self.lock = threading.Lock()
        if path.exists():
            for line in path.read_text().splitlines():
                if line.strip():
                    self.events.append(json.loads(line))
        meta = path.with_suffix(".meta.json")
        if meta.exists():
            self.synced_seq = json.loads(meta.read_text()).get("synced_seq", 0)

    def load_key(self, keyfile: dict):
        sk = Ed25519PrivateKey.from_private_bytes(b64d(keyfile["ed25519_sk"]))
        pk = sk.public_key().public_bytes_raw()
        if b64e(pk) != keyfile["ed25519_pk"]:
            raise ValueError("key file inconsistent: public key does not match private key")
        self.key, self.keyfile = sk, keyfile

    def append(self, etype: str, payload: dict) -> dict:
        with self.lock:
            prev = self.events[-1]["hash"] if self.events else GENESIS
            ev = {"seq": len(self.events) + 1, "type": etype, "payload": payload, "device_time": int(time.time()), "prev_hash": prev}
            ev["hash"] = event_hash(prev, ev)
            ev["signature"] = b64e(self.key.sign(DOMAIN + bytes.fromhex(ev["hash"]))) if self.key else ""
            self.events.append(ev)
            with open(self.path, "a") as f:
                f.write(json.dumps(ev) + "\n")
                f.flush()
                os.fsync(f.fileno())
            return ev

    def verify(self) -> tuple[bool, str]:
        prev = GENESIS
        for ev in self.events:
            if ev["prev_hash"] != prev or event_hash(prev, ev) != ev["hash"]:
                return False, f"chain broken at seq {ev['seq']}"
            prev = ev["hash"]
        return True, f"{len(self.events)} events, chain intact"

    def pending(self) -> list[dict]:
        return [e for e in self.events if e["seq"] > self.synced_seq]

    def mark_synced(self, seq: int):
        self.synced_seq = max(self.synced_seq, seq)
        self.path.with_suffix(".meta.json").write_text(json.dumps({"synced_seq": self.synced_seq}))
