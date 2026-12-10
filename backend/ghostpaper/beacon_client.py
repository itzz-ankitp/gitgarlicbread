"""Client for the independent time beacon. Every response is verified:
epoch public keys against the beacon identity signature; epoch secrets
against the epoch public key; timestamps against the identity key."""
from __future__ import annotations

import struct

import httpx

from .config import get_settings
from .crypto.primitives import CryptoError, b64d, ed25519_verify, x25519_public


class BeaconUnavailable(Exception):
    pass


class TooEarly(Exception):
    pass


class BeaconClient:
    def __init__(self, base_url: str | None = None, http: httpx.Client | None = None, pinned_pk: bytes | None = None, token: str | None = None):
        self.http = http or httpx.Client(base_url=base_url or get_settings().beacon_url, timeout=5.0)
        self._pk = pinned_pk
        self.token = token if token is not None else get_settings().beacon_token

    def _get(self, path: str):
        try:
            r = self.http.get(path)
        except httpx.HTTPError as e:
            raise BeaconUnavailable(str(e)) from e
        if r.status_code == 425:
            raise TooEarly(r.json().get("detail"))
        if r.status_code != 200:
            raise BeaconUnavailable(f"beacon {path}: HTTP {r.status_code}")
        return r.json()

    @property
    def public_key(self) -> bytes:
        if self._pk is None:
            self._pk = b64d(self._get("/v1/info")["public_key"])
        return self._pk

    def time(self) -> int:
        d = self._get("/v1/time")
        if not ed25519_verify(self.public_key, b"GP-BEACON-TIME-v1" + struct.pack(">Q", d["time"]), b64d(d["signature"])):
            raise CryptoError("beacon time signature invalid")
        return int(d["time"])

    def epoch_public(self, epoch: int) -> bytes:
        d = self._get(f"/v1/epochs/{epoch}/public")
        pk = b64d(d["time_pk"])
        if d["epoch"] != epoch or not ed25519_verify(self.public_key, b"GP-BEACON-PK-v1" + struct.pack(">Q", epoch) + pk, b64d(d["signature"])):
            raise CryptoError("beacon epoch key signature invalid")
        return pk

    def epoch_secret(self, epoch: int) -> bytes:
        d = self._get(f"/v1/epochs/{epoch}/secret")
        sk = b64d(d["time_sk"])
        if x25519_public(sk) != self.epoch_public(epoch):
            raise CryptoError("beacon released a secret that does not match its committed epoch key")
        return sk

    def timestamp(self, digest_hex: str, label: str = "") -> dict:
        headers = {"Authorization": f"Bearer {self.token}"} if self.token else {}
        try:
            r = self.http.post("/v1/timestamp", json={"digest": digest_hex, "label": label}, headers=headers)
        except httpx.HTTPError as e:
            raise BeaconUnavailable(str(e)) from e
        if r.status_code != 200:
            raise BeaconUnavailable(f"timestamp HTTP {r.status_code}")
        rec = r.json()
        msg = b"GP-BEACON-TS-v1" + struct.pack(">Q", int(rec["time"])) + bytes.fromhex(rec["digest"]) + rec.get("label", "").encode()
        if rec["digest"] != digest_hex or not ed25519_verify(self.public_key, msg, b64d(rec["signature"])):
            raise CryptoError("beacon timestamp signature invalid")
        return rec


    def witness_records(self, label_prefix: str) -> list[dict]:
        """Every witness record under a label prefix, each signature-verified.
        Raises BeaconUnavailable / CryptoError; never silently drops a bad record."""
        try:
            r = self.http.get("/v1/witness", params={"label_prefix": label_prefix})
        except httpx.HTTPError as e:
            raise BeaconUnavailable(str(e)) from e
        if r.status_code != 200:
            raise BeaconUnavailable(f"witness HTTP {r.status_code}")
        recs = r.json()["records"]
        for rec in recs:
            msg = b"GP-BEACON-TS-v1" + struct.pack(">Q", int(rec["time"])) + bytes.fromhex(rec["digest"]) + rec.get("label", "").encode()
            if not ed25519_verify(self.public_key, msg, b64d(rec["signature"])):
                raise CryptoError(f"beacon witness record signature invalid ({rec.get('label')})")
        return recs


_beacon: BeaconClient | None = None


def get_beacon() -> BeaconClient:
    global _beacon
    if _beacon is None:
        _beacon = BeaconClient()
    return _beacon


def set_beacon(b: BeaconClient | None):
    global _beacon
    _beacon = b
