"""Server key custody (KMS / HSM integration boundary).

In this reference deployment keys are files in GP_KEY_DIR (mode 0600, outside
the database). In production each method maps to a KMS/HSM operation and the
private material never leaves the module:

    sign_release / sign_manifest / sign_audit  -> KMS Sign (Ed25519)
    release_dh                                  -> HSM ECDH (X25519)
    vault_kek                                   -> KMS envelope key (AES-256)

A database-only attacker obtains none of these keys.
"""
from __future__ import annotations

import json
import os
from functools import lru_cache
from pathlib import Path

from .config import get_settings
from .crypto.primitives import DHKey, SigningKey, b64d, b64e, random_bytes, sha256

KEY_PURPOSES = {
    "release_sign": "ed25519",  # signs release tokens
    "release_dh": "x25519",  # receives re-sealed trustee shares; masks tokens
    "manifest_sign": "ed25519",  # signs assignment manifests
    "audit_sign": "ed25519",  # signs audit checkpoints
    "attribution_sign": "ed25519",  # signs attribution reports
    "custody_sign": "ed25519",  # signs page-serial provenance associations (cyber-physical custody)
    "vault_kek": "aes256",  # envelope encryption of confidential DB fields
}


class KeyStore:
    def __init__(self, key_dir: Path):
        self.key_dir = key_dir
        self._cache: dict[str, bytes] = {}

    def _path(self, purpose: str) -> Path:
        return self.key_dir / f"{purpose}.key.json"

    def _load(self, purpose: str) -> bytes:
        if purpose in self._cache:
            return self._cache[purpose]
        p = self._path(purpose)
        if not p.exists():
            alg = KEY_PURPOSES[purpose]
            sk = {"ed25519": lambda: SigningKey.generate().sk, "x25519": lambda: DHKey.generate().sk, "aes256": lambda: random_bytes(32)}[alg]()
            tmp = p.with_suffix(".tmp")
            fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            with os.fdopen(fd, "w") as f:
                json.dump({"purpose": purpose, "alg": alg, "sk": b64e(sk)}, f)
            os.replace(tmp, p)
        sk = b64d(json.loads(p.read_text())["sk"])
        self._cache[purpose] = sk
        return sk

    # -- signing
    def signer(self, purpose: str) -> SigningKey:
        if KEY_PURPOSES.get(purpose) != "ed25519":
            raise ValueError(f"{purpose} is not an Ed25519 signing key")
        return SigningKey(self._load(purpose))

    def public(self, purpose: str) -> bytes:
        alg = KEY_PURPOSES[purpose]
        if alg == "ed25519":
            return self.signer(purpose).public
        if alg == "x25519":
            return DHKey(self._load(purpose)).public
        raise ValueError("symmetric key has no public part")

    def dh_secret(self) -> bytes:
        return self._load("release_dh")

    def kek(self) -> bytes:
        return self._load("vault_kek")

    def fingerprint(self, purpose: str) -> str:
        return sha256(self.public(purpose)).hex()[:16]

    def public_directory(self) -> dict:
        return {p: {"alg": a, "public_key": b64e(self.public(p)), "fingerprint": self.fingerprint(p)} for p, a in KEY_PURPOSES.items() if a != "aes256"}


@lru_cache(maxsize=4)
def _ks(path: str) -> KeyStore:
    return KeyStore(Path(path))


def get_keystore() -> KeyStore:
    return _ks(str(get_settings().key_dir))


# ---------------------------------------------------------------------------
# Investigation office key (audit P0-2). Deliberately NOT part of KeyStore:
# ordinary API routes never receive it. Production configures only the public
# key on the API host (GP_INVESTIGATION_OFFICE_PK); the private key lives with
# the investigation office (GP_INVESTIGATION_KEY_DIR on its workstation / HSM).
# Demo mode generates a local keypair in a separate directory to simulate that.
class InvestigationKeyUnavailable(Exception):
    pass


class InvestigationOffice:
    FILE = "investigation_office.key.json"

    def __init__(self, key_dir: Path, configured_pk: str = "", allow_generate: bool = False):
        self.key_dir = key_dir
        self.configured_pk = configured_pk
        self.allow_generate = allow_generate

    def _file(self) -> Path:
        return self.key_dir / self.FILE

    def _ensure(self) -> None:
        p = self._file()
        if p.exists() or self.configured_pk or not self.allow_generate:
            return
        self.key_dir.mkdir(parents=True, exist_ok=True)
        os.chmod(self.key_dir, 0o700)
        k = DHKey.generate()
        fd = os.open(p, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "w") as f:
            json.dump({"purpose": "investigation_office", "alg": "x25519", "sk": b64e(k.sk), "pk": b64e(k.public),
                       "note": "SIMULATED investigation office key (demo mode). Production: held by the investigation office only."}, f)

    def public(self) -> bytes:
        if self.configured_pk:
            return b64d(self.configured_pk)
        self._ensure()
        p = self._file()
        if not p.exists():
            raise InvestigationKeyUnavailable("investigation office public key not provisioned (set GP_INVESTIGATION_OFFICE_PK)")
        return b64d(json.loads(p.read_text())["pk"])

    def secret(self) -> bytes:
        p = self._file()
        if not p.exists():
            raise InvestigationKeyUnavailable("investigation office private key is not available on this host")
        d = json.loads(p.read_text())
        sk = b64d(d["sk"])
        if DHKey(sk).public != self.public():
            raise InvestigationKeyUnavailable("investigation office private key does not match the provisioned public key")
        return sk


def get_investigation_office() -> InvestigationOffice:
    s = get_settings()
    return InvestigationOffice(s.investigation_key_dir, s.investigation_office_pk, allow_generate=s.demo_mode)
