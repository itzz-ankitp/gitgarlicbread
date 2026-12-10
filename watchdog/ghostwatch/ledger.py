"""Tamper-evident watchdog ledger.

Same construction as the centre terminal log (hash chain over canonical JSON,
Ed25519 signature per event) but:

* signed with a DEDICATED watchdog key (keyfile kind "watchdog"), enrolled
  separately with the server - never the centre's paper-unlocking key (P2-8);
* a separate domain ("GP-WATCHDOG-EVT-v1") so a watchdog signature can never be
  replayed as a terminal event or vice versa;
* bystander identifiers (Wi-Fi SSID/BSSID, Bluetooth address/name) are replaced
  by keyed HMAC pseudonyms BEFORE anything is persisted: the same device keeps
  the same pseudonym within an installation, but raw identifiers never reach disk
  or the server.

Events recorded before a key is loaded are unsigned, stay local and are never
synchronised. Persisted as JSON lines.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import threading
import time
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

DOMAIN = b"GP-WATCHDOG-EVT-v1"
ENROLL_DOMAIN = "GP-WATCHDOG-ENROLL-v1"
GENESIS = "0" * 64
IDENTIFIER_FIELDS = ("ssid", "bssid", "address", "name", "mac")


def b64e(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()


def b64d(s: str) -> bytes:
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


def canonical(o) -> bytes:
    return json.dumps(o, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()


def event_hash(prev: str, ev: dict) -> str:
    return hashlib.sha256(bytes.fromhex(prev) + canonical({"seq": ev["seq"], "type": ev["type"], "payload": ev["payload"], "device_time": ev["device_time"]})).hexdigest()


def new_watchdog_keyfile(centre_code: str) -> dict:
    sk = Ed25519PrivateKey.generate()
    return {"kind": "watchdog", "id": centre_code, "ed25519_sk": b64e(sk.private_bytes_raw()), "ed25519_pk": b64e(sk.public_key().public_bytes_raw())}


def enrollment_statement(centre_code: str, code: str, ed_pk: str) -> bytes:
    """Mirrors the server's watchdog enrolment statement (proof of possession)."""
    return canonical({"domain": ENROLL_DOMAIN, "centre": centre_code, "enrollment_code_sha256": hashlib.sha256(code.strip().encode()).hexdigest(), "ed25519_pk": ed_pk})


def sign_enrollment(keyfile: dict, code: str) -> dict:
    sk = Ed25519PrivateKey.from_private_bytes(b64d(keyfile["ed25519_sk"]))
    msg = enrollment_statement(keyfile["id"], code, keyfile["ed25519_pk"])
    return {"enrollment_code": code.strip(), "ed25519_pk": keyfile["ed25519_pk"], "signature": b64e(sk.sign(msg))}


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
        self._pseudo_key = self._load_pseudonym_key(path.parent / "pseudonym.key")

    @staticmethod
    def _load_pseudonym_key(p: Path) -> bytes:
        if not p.exists():
            fd = os.open(p, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(fd, "wb") as f:
                f.write(os.urandom(32))
        return p.read_bytes()

    def pseudonym(self, field: str, value: str) -> str:
        if not value:
            return ""
        return "hmac:" + hmac.new(self._pseudo_key, f"{field}|{value}".encode(), hashlib.sha256).hexdigest()[:16]

    def sanitize(self, payload: dict) -> dict:
        """Replace raw bystander identifiers with keyed pseudonyms, including inside free-text messages."""
        out = dict(payload)
        raw = {}
        for k in IDENTIFIER_FIELDS:
            v = out.get(k)
            if isinstance(v, str) and v and not v.startswith("hmac:"):
                out[k] = raw[v] = self.pseudonym(k, v)
        for k, v in list(out.items()):
            if isinstance(v, str) and k not in IDENTIFIER_FIELDS:
                for rv, ps in raw.items():
                    v = v.replace(rv, ps)
                out[k] = v
        return out

    def load_key(self, keyfile: dict):
        if keyfile.get("kind") != "watchdog":
            raise ValueError("the watchdog needs its own enrolled watchdog key; centre paper-unlocking keys must not be used here")
        sk = Ed25519PrivateKey.from_private_bytes(b64d(keyfile["ed25519_sk"]))
        pk = sk.public_key().public_bytes_raw()
        if b64e(pk) != keyfile["ed25519_pk"]:
            raise ValueError("key file inconsistent: public key does not match private key")
        self.key, self.keyfile = sk, keyfile

    def append(self, etype: str, payload: dict) -> dict:
        with self.lock:
            prev = self.events[-1]["hash"] if self.events else GENESIS
            ev = {"seq": len(self.events) + 1, "type": etype, "payload": self.sanitize(payload), "device_time": int(time.time()), "prev_hash": prev}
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
