"""Device identities and the signer every adapter (physical or simulated) uses.

Simulated twins get software keys generated in the data directory, flagged SIMULATED
at enrolment; the middleware refuses a SIMULATED-enrolled key claiming PHYSICAL data.
Physical devices are expected to hold their key in a secure element / TPM; the file
store here is the laboratory fallback and is documented as not production-grade.
"""
from __future__ import annotations

import json
import os
import threading
import time
from pathlib import Path

from ..crypto.primitives import SigningKey, b64d, b64e, canonical_json
from .schema import GENESIS, DeviceEvent, TrustedTime, new_event_id, payload_hash

ENROLL_DOMAIN = b"GP-DEVICE-ENROLL-v1|"


def enrollment_statement(device_id: str, device_type: str, source_mode: str, ed25519_pk: str, nonce: str) -> bytes:
    return ENROLL_DOMAIN + canonical_json({"device_id": device_id, "device_type": device_type, "source_mode": source_mode,
                                           "ed25519_pk": ed25519_pk, "nonce": nonce})


class DeviceIdentity:
    def __init__(self, device_id: str, device_type: str, source_mode: str, sk: bytes | None = None,
                 clock=time.time, time_status: str = TrustedTime.NETWORK_SYNCED.value):
        self.device_id = device_id
        self.device_type = device_type
        self.source_mode = source_mode
        self.key = SigningKey(sk) if sk else SigningKey.generate()
        self.clock = clock
        self.time_status = time_status
        self.seq = 0
        self.prev = GENESIS
        self._lock = threading.Lock()

    @property
    def public_b64(self) -> str:
        return b64e(self.key.public)

    def sign_enrollment(self, nonce: str) -> str:
        return b64e(self.key.sign(enrollment_statement(self.device_id, self.device_type, self.source_mode, self.public_b64, nonce)))

    def emit(self, event_type: str, payload: dict, *, examination_id=None, shipment_id=None, centre_id=None,
             evidence_reference=None, observed_at: float | None = None, source_mode: str | None = None) -> DeviceEvent:
        with self._lock:
            self.seq += 1
            ev = DeviceEvent(
                event_id=new_event_id(), event_type=event_type, device_id=self.device_id, device_type=self.device_type,
                source_mode=source_mode or self.source_mode, observed_at=round(observed_at if observed_at is not None else self.clock(), 3),
                trusted_time_status=self.time_status, sequence_number=self.seq, previous_event_hash=self.prev,
                payload=payload, payload_hash=payload_hash(payload), examination_id=examination_id, shipment_id=shipment_id,
                centre_id=centre_id, evidence_reference=evidence_reference,
            )
            ev.signature = b64e(self.key.sign(ev.signed_message()))
            self.prev = ev.event_hash()
            return ev

    # ---- persistence (laboratory key files, 0600)
    def save(self, path: Path) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        tmp = path.with_suffix(".tmp")
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w") as f:
            json.dump({"device_id": self.device_id, "device_type": self.device_type, "source_mode": self.source_mode,
                       "sk": b64e(self.key.sk), "ed25519_pk": self.public_b64, "seq": self.seq, "prev": self.prev}, f)
        os.replace(tmp, path)

    @classmethod
    def load(cls, path: Path, **kw) -> "DeviceIdentity":
        d = json.loads(path.read_text())
        ident = cls(d["device_id"], d["device_type"], d["source_mode"], sk=b64d(d["sk"]), **kw)
        ident.seq, ident.prev = d.get("seq", 0), d.get("prev", GENESIS)
        return ident
