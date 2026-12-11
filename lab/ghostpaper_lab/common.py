"""Shared helpers for the Ghost Paper CBT lab edition.

All cryptography comes from Ghost Paper's own audited module (ghostpaper.crypto, built on the
`cryptography` library). The .deb ships an unmodified copy of it; in a source checkout it is
imported from ../backend.
"""
from __future__ import annotations

import json
import os
import sys
import threading
import time
from pathlib import Path

_BACKEND = Path(__file__).resolve().parents[2] / "backend"
if (_BACKEND / "ghostpaper" / "crypto").is_dir() and str(_BACKEND) not in sys.path:
    sys.path.append(str(_BACKEND))

from ghostpaper.crypto import primitives as P  # noqa: E402
from ghostpaper.crypto import protocol as proto  # noqa: E402

VERSION = "1.0.2"
BEACON_PORT = 47811
ADMIN_PORT = 7700
NODE_API_PORT = 7701
KIOSK_PORT = 7702
WEB = Path(__file__).resolve().parent / "web"

b64e, b64d, sha256, canonical_json = P.b64e, P.b64d, P.sha256, P.canonical_json


def now() -> int:
    return int(time.time())


def data_dir(role: str) -> Path:
    """Node state is system-wide (root service). Master state belongs to the signed-in admin."""
    env = os.environ.get("GP_LAB_DATA")
    if env:
        d = Path(env)
    elif role == "node":
        d = Path("/var/lib/ghostpaper-lab/node")
    else:
        d = Path(os.environ.get("XDG_DATA_HOME", Path.home() / ".local/share")) / "ghostpaper-lab"
    d.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(d, 0o700)
    except PermissionError:
        pass
    return d


def write_private(path: Path, data: bytes | str) -> None:
    """Atomic write, mode 0600."""
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(path.suffix + ".tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "wb") as f:
        f.write(data.encode() if isinstance(data, str) else data)
        f.flush()
        os.fsync(f.fileno())
    os.replace(tmp, path)


def read_json(path: Path, default=None):
    try:
        return json.loads(Path(path).read_text())
    except FileNotFoundError:
        return default


def pairing_code(master_pk: bytes, cert_fp: str, node_pk: bytes) -> str:
    """Short authentication string shown on both screens; matching codes rule out a rogue master or node."""
    d = sha256(b"GP-LAB-PAIR-v1|" + master_pk + b"|" + cert_fp.encode() + b"|" + node_pk)
    n = int.from_bytes(d[:8], "big") % 1_000_000
    return f"{n // 1000:03d} {n % 1000:03d}"


def req_message(method: str, path: str, ts: int, nonce: str, body: bytes) -> bytes:
    return f"GP-LAB-REQ-v1|{method}|{path}|{ts}|{nonce}|{sha256(body).hex()}".encode()


def receipt_code(exam_id, roll: str, seq: int, head: str) -> str:
    """Code shown to the candidate at submission and written on the signed attendance sheet.
    It fingerprints the candidate's whole answer chain (60 bits), so nobody operating the lab -
    and no file built later - can change, drop or add an answer without the codes disagreeing."""
    import base64
    d = sha256(f"GP-LAB-RECEIPT-v1|{exam_id}|{roll}|{seq}|{head}".encode())
    c = base64.b32encode(d).decode()[:12]
    return f"{c[:4]}-{c[4:8]}-{c[8:]}"


def answer_message(ev: dict) -> bytes:
    return b"GP-LAB-ANSWER-v1|" + canonical_json({k: ev[k] for k in ("exam", "roll", "seq", "q", "opt", "t", "prev", "node")})


class Log:
    """Tiny stderr logger (journald picks it up under systemd). Never logs secrets."""
    lock = threading.Lock()

    @classmethod
    def info(cls, *a):
        with cls.lock:
            print(time.strftime("%H:%M:%S"), *a, file=sys.stderr, flush=True)
