"""Unified device-event schema and its canonical signing form.

An event is signed by the device's Ed25519 key over
    "GP-DEVEVENT-v1|" + canonical_json(all fields except signature / verification_status)
payload_hash = SHA-256(canonical_json(payload)); event_hash = SHA-256(signed message).
previous_event_hash chains a device's events so gaps, forks and reordering are visible.
"""
from __future__ import annotations

import hashlib
import json
import secrets
from dataclasses import asdict, dataclass, field
from enum import Enum

from ..crypto.primitives import canonical_json

DOMAIN = b"GP-DEVEVENT-v1|"
GENESIS = "0" * 64


class SourceMode(str, Enum):
    SIMULATED = "SIMULATED"  # produced entirely by a software twin
    HARDWARE_IN_LOOP = "HARDWARE_IN_LOOP"  # real device observing a laboratory-generated stimulus
    PHYSICAL = "PHYSICAL"  # real device observing the real world


class DeviceType(str, Enum):
    SDR = "SDR"
    RFID_READER = "RFID_READER"
    SMART_LOCK = "SMART_LOCK"
    EDGE_AGENT = "EDGE_AGENT"
    CAPTURE = "CAPTURE"


class TrustedTime(str, Enum):
    DEVICE_CLOCK = "DEVICE_CLOCK"  # device RTC, not independently verified
    GNSS = "GNSS"  # device clock disciplined by GNSS (spoofable)
    NETWORK_SYNCED = "NETWORK_SYNCED"  # NTP / beacon-synchronised at last contact
    UNKNOWN = "UNKNOWN"


# How much an event can prove. Ordered weakest -> strongest; never upgraded implicitly.
EVIDENTIARY_STRENGTH = {
    "SIMULATED": "SIMULATED_NOT_EVIDENCE",
    "HARDWARE_IN_LOOP": "LABORATORY_MEASUREMENT",
    "PHYSICAL": "DEVICE_SIGNED_OBSERVATION",
}


def sha256_hex(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def payload_hash(payload: dict) -> str:
    return sha256_hex(canonical_json(payload))


def new_event_id() -> str:
    return secrets.token_hex(16)


@dataclass
class DeviceEvent:
    event_id: str
    event_type: str
    device_id: str
    device_type: str
    source_mode: str
    observed_at: float
    trusted_time_status: str
    sequence_number: int
    previous_event_hash: str
    payload: dict
    payload_hash: str
    examination_id: str | None = None
    shipment_id: str | None = None
    centre_id: str | None = None
    evidence_reference: str | None = None
    signature: str = ""
    verification_status: str = "UNVERIFIED"
    extra: dict = field(default_factory=dict)  # transport metadata, never signed, never trusted

    SIGNED_FIELDS = ("event_id", "event_type", "device_id", "device_type", "source_mode", "observed_at",
                     "trusted_time_status", "sequence_number", "previous_event_hash", "payload_hash",
                     "examination_id", "shipment_id", "centre_id", "evidence_reference")

    def signed_message(self) -> bytes:
        return DOMAIN + canonical_json({k: getattr(self, k) for k in self.SIGNED_FIELDS})

    def event_hash(self) -> str:
        return sha256_hex(self.signed_message())

    def to_dict(self) -> dict:
        d = asdict(self)
        d.pop("extra", None)
        return d

    @classmethod
    def from_dict(cls, d: dict) -> "DeviceEvent":
        required = set(cls.SIGNED_FIELDS) | {"payload", "signature"}
        missing = [k for k in required if k not in d and k not in ("examination_id", "shipment_id", "centre_id", "evidence_reference")]
        if missing:
            raise ValueError(f"event missing fields: {', '.join(sorted(missing))}")
        kw = {k: d.get(k) for k in required}
        kw["sequence_number"] = int(kw["sequence_number"])
        kw["observed_at"] = float(kw["observed_at"])
        if not isinstance(kw["payload"], dict):
            raise ValueError("payload must be an object")
        return cls(**kw)


def to_json(ev: DeviceEvent) -> str:
    return json.dumps(ev.to_dict(), sort_keys=True)
