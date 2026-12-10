"""Ghost Paper Time Beacon - an INDEPENDENT trusted time service.

PROTOTYPE STATUS: this is a SIMULATED, single-operator beacon. Its guarantees
hold only if it runs on separate infrastructure, under a separate operator,
from the examination API. Production must replace it with a threshold network
(drand + tlock) and an independently operated witness log.

Run as a separate process, ideally operated by a different organisation from
the examination authority (production: replace with drand + tlock, a
threshold network of independent operators).

For every epoch T (unix seconds, multiple of EPOCH_GRANULARITY) the beacon
deterministically derives an X25519 keypair from its master seed:

    time_sk_T = HKDF(seed, info="gp/beacon/epoch" || T)

* The PUBLIC key is available at any time (signed by the beacon identity key),
  so packages can be encrypted "to time T" weeks in advance.
* The SECRET key is released only once the beacon's own clock reaches T.

The beacon also issues signed timestamps over digests (manifest roots, audit
checkpoints) and keeps an append-only witness log of them.

Trust assumption: the beacon does not release time_sk_T early and its clock
is correct. Nobody else (not admins, not all 5 trustees, not centres) can
derive time_sk_T before T.
"""
from __future__ import annotations

import hmac
import json
import os
import struct
import sys
import threading
import time
from pathlib import Path

from fastapi import FastAPI, HTTPException, Request
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, Field

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from ghostpaper.crypto.primitives import SigningKey, b64d, b64e, hkdf, random_bytes, x25519_public  # noqa: E402

EPOCH_GRANULARITY = 60


class BeaconCore:
    def __init__(self, data_dir: Path, clock=time.time):
        self.data_dir = data_dir
        data_dir.mkdir(parents=True, exist_ok=True)
        self.clock = clock
        sp = data_dir / "beacon_secret.json"
        if not sp.exists():
            fd = os.open(sp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            with os.fdopen(fd, "w") as f:
                json.dump({"seed": b64e(random_bytes(32)), "identity": b64e(SigningKey.generate().sk)}, f)
        d = json.loads(sp.read_text())
        self._seed = b64d(d["seed"])
        self._id = SigningKey(b64d(d["identity"]))
        self._log_path = data_dir / "witness_log.jsonl"
        self._lock = threading.Lock()

    @property
    def public_key(self) -> bytes:
        return self._id.public

    def now(self) -> int:
        return int(self.clock())

    def _epoch_sk(self, epoch: int) -> bytes:
        return hkdf(self._seed, salt=b"gp/beacon/v1", info=b"gp/beacon/epoch" + struct.pack(">Q", epoch))

    @staticmethod
    def check_epoch(epoch: int):
        if epoch <= 0 or epoch % EPOCH_GRANULARITY:
            raise ValueError(f"epoch must be a positive multiple of {EPOCH_GRANULARITY}")

    def epoch_public(self, epoch: int) -> dict:
        self.check_epoch(epoch)
        pk = x25519_public(self._epoch_sk(epoch))
        sig = self._id.sign(b"GP-BEACON-PK-v1" + struct.pack(">Q", epoch) + pk)
        return {"epoch": epoch, "time_pk": b64e(pk), "signature": b64e(sig)}

    def epoch_secret(self, epoch: int) -> dict | None:
        self.check_epoch(epoch)
        if self.now() < epoch:
            return None
        return {"epoch": epoch, "time_sk": b64e(self._epoch_sk(epoch)), "released_at": self.now()}

    def timestamp(self, digest_hex: str, label: str = "") -> dict:
        digest = bytes.fromhex(digest_hex)
        if len(digest) != 32:
            raise ValueError("digest must be SHA-256 hex")
        t = self.now()
        sig = self._id.sign(b"GP-BEACON-TS-v1" + struct.pack(">Q", t) + digest + label.encode())
        rec = {"digest": digest_hex, "time": t, "label": label, "signature": b64e(sig)}
        with self._lock, open(self._log_path, "a") as f:
            f.write(json.dumps(rec) + "\n")
        return rec

    def witness(self, digest_hex: str) -> list[dict]:
        return [r for r in self._records() if r["digest"] == digest_hex]

    def witness_prefix(self, prefix: str, limit: int = 100_000) -> list[dict]:
        """All signed records whose label starts with `prefix` (e.g. one audit ledger's
        checkpoints), so a verifier can enumerate EXPECTED checkpoints - not just look
        up the ones the audited party chooses to show."""
        out = [r for r in self._records() if r.get("label", "").startswith(prefix)]
        return out[:limit]

    def _records(self):
        if not self._log_path.exists():
            return
        with self._lock, open(self._log_path) as f:
            lines = f.readlines()
        for line in lines:
            if line.strip():
                yield json.loads(line)


class TsReq(BaseModel):
    digest: str = Field(min_length=64, max_length=64, pattern="^[0-9a-f]{64}$")
    label: str = Field(default="", max_length=128)


class _Limiter:
    """Per-client sliding window for timestamp requests (the beacon is a single process)."""

    def __init__(self, limit: int, window_s: float):
        self.limit, self.window, self.hits, self.lock = limit, window_s, {}, threading.Lock()

    def allow(self, key: str) -> bool:
        t = time.monotonic()
        with self.lock:
            q = [x for x in self.hits.get(key, []) if t - x < self.window]
            if len(q) >= self.limit:
                self.hits[key] = q
                return False
            q.append(t)
            self.hits[key] = q
            return True


def create_app(core: BeaconCore | None = None, token: str | None = None) -> FastAPI:
    """`token` (or GP_BEACON_TOKEN): when set, POST /v1/timestamp requires
    `Authorization: Bearer <token>` (P3: unauthenticated timestamp requests let
    anyone fill the witness log). Read endpoints stay public: they are the transparency surface."""
    core = core or BeaconCore(Path(os.environ.get("GP_BEACON_DATA_DIR", Path(__file__).resolve().parent / "data")))
    token = token if token is not None else os.environ.get("GP_BEACON_TOKEN", "")
    limiter = _Limiter(int(os.environ.get("GP_BEACON_TS_RATE", "600")), 60.0)
    app = FastAPI(title="Ghost Paper Time Beacon (SIMULATED single-operator beacon)", version="1.1")
    app.add_middleware(CORSMiddleware, allow_origins=["*"], allow_methods=["GET"], allow_headers=[])
    app.state.core = core

    @app.get("/v1/info")
    def info():
        return {"public_key": b64e(core.public_key), "epoch_granularity": EPOCH_GRANULARITY, "time": core.now()}

    @app.get("/v1/time")
    def signed_time():
        t = core.now()
        return {"time": t, "signature": b64e(core._id.sign(b"GP-BEACON-TIME-v1" + struct.pack(">Q", t)))}

    @app.get("/v1/epochs/{epoch}/public")
    def epoch_public(epoch: int):
        try:
            return core.epoch_public(epoch)
        except ValueError as e:
            raise HTTPException(400, str(e))

    @app.get("/v1/epochs/{epoch}/secret")
    def epoch_secret(epoch: int):
        try:
            s = core.epoch_secret(epoch)
        except ValueError as e:
            raise HTTPException(400, str(e))
        if s is None:
            raise HTTPException(425, f"epoch {epoch} not reached; beacon time {core.now()}")
        return s

    @app.post("/v1/timestamp")
    def timestamp(req: TsReq, request: Request):
        if token and not hmac.compare_digest(request.headers.get("authorization", ""), f"Bearer {token}"):
            raise HTTPException(401, "timestamp requests require the beacon client token")
        client = request.client.host if request.client else "unknown"
        if not limiter.allow(client):
            raise HTTPException(429, "timestamp rate limit exceeded")
        return core.timestamp(req.digest, req.label)

    @app.get("/v1/witness")
    def witness_prefix(label_prefix: str):
        if len(label_prefix) < 6:
            raise HTTPException(400, "label_prefix too short")
        return {"records": core.witness_prefix(label_prefix)}

    @app.get("/v1/witness/{digest}")
    def witness(digest: str):
        return {"records": core.witness(digest)}

    return app


if __name__ == "__main__":
    import uvicorn

    uvicorn.run(create_app(), host=os.environ.get("GP_BEACON_HOST", "127.0.0.1"), port=int(os.environ.get("GP_BEACON_PORT", "8100")))
