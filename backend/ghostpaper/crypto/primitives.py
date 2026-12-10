"""Thin, audited wrappers around established primitives.

Nothing here is a novel algorithm. We use:
  * Ed25519 (RFC 8032)          - signatures
  * X25519  (RFC 7748)          - key agreement
  * HKDF-SHA256 (RFC 5869)      - key derivation
  * AES-256-GCM (NIST SP 800-38D) - authenticated encryption
  * SHA-256                     - hashing / commitments
All via the `cryptography` package (OpenSSL backend).
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
from dataclasses import dataclass

from cryptography.exceptions import InvalidSignature, InvalidTag
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

RAW = serialization.Encoding.Raw
RAW_PUB = serialization.PublicFormat.Raw
RAW_PRIV = serialization.PrivateFormat.Raw
NOENC = serialization.NoEncryption()


class CryptoError(Exception):
    """Raised on any verification / decryption failure. Message is safe to show."""


def b64e(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()


def b64d(s: str) -> bytes:
    s = s.strip()
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


def sha256(*parts: bytes) -> bytes:
    h = hashlib.sha256()
    for p in parts:
        h.update(p)
    return h.digest()


def sha256_hex(*parts: bytes) -> str:
    return sha256(*parts).hex()


def canonical_json(obj) -> bytes:
    """Deterministic JSON encoding used everywhere something is hashed or signed."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()


def ct_equal(a: bytes, b: bytes) -> bool:
    return hmac.compare_digest(a, b)


def random_bytes(n: int) -> bytes:
    return os.urandom(n)


def hkdf(ikm: bytes, *, salt: bytes, info: bytes, length: int = 32) -> bytes:
    return HKDF(algorithm=hashes.SHA256(), length=length, salt=salt, info=info).derive(ikm)


# ---------------------------------------------------------------- Ed25519
@dataclass(frozen=True)
class SigningKey:
    sk: bytes  # 32-byte seed

    @classmethod
    def generate(cls) -> "SigningKey":
        return cls(Ed25519PrivateKey.generate().private_bytes(RAW, RAW_PRIV, NOENC))

    @property
    def public(self) -> bytes:
        return Ed25519PrivateKey.from_private_bytes(self.sk).public_key().public_bytes(RAW, RAW_PUB)

    def sign(self, msg: bytes) -> bytes:
        return Ed25519PrivateKey.from_private_bytes(self.sk).sign(msg)


def ed25519_verify(pk: bytes, msg: bytes, sig: bytes) -> bool:
    try:
        Ed25519PublicKey.from_public_bytes(pk).verify(sig, msg)
        return True
    except (InvalidSignature, ValueError):
        return False


# ---------------------------------------------------------------- X25519
@dataclass(frozen=True)
class DHKey:
    sk: bytes

    @classmethod
    def generate(cls) -> "DHKey":
        return cls(X25519PrivateKey.generate().private_bytes(RAW, RAW_PRIV, NOENC))

    @property
    def public(self) -> bytes:
        return x25519_public(self.sk)

    def exchange(self, peer_pk: bytes) -> bytes:
        return x25519(self.sk, peer_pk)


def x25519_public(sk: bytes) -> bytes:
    return X25519PrivateKey.from_private_bytes(sk).public_key().public_bytes(RAW, RAW_PUB)


def x25519(sk: bytes, pk: bytes) -> bytes:
    try:
        shared = X25519PrivateKey.from_private_bytes(sk).exchange(X25519PublicKey.from_public_bytes(pk))
    except ValueError as e:  # all-zero output (small-order point) is rejected by OpenSSL
        raise CryptoError("invalid X25519 public key") from e
    return shared


# ---------------------------------------------------------------- AES-GCM
def aead_encrypt(key: bytes, plaintext: bytes, aad: bytes = b"") -> tuple[bytes, bytes]:
    nonce = os.urandom(12)
    return nonce, AESGCM(key).encrypt(nonce, plaintext, aad)


def aead_decrypt(key: bytes, nonce: bytes, ciphertext: bytes, aad: bytes = b"") -> bytes:
    try:
        return AESGCM(key).decrypt(nonce, ciphertext, aad)
    except InvalidTag as e:
        raise CryptoError("authenticated decryption failed (wrong key or tampered data)") from e


# ---------------------------------------------------------------- Sealed box (ECIES)
SEAL_INFO = b"ghostpaper/seal/v1"


def seal(recipient_pk: bytes, plaintext: bytes, label: bytes) -> bytes:
    """ECIES: ephemeral X25519 -> HKDF-SHA256 -> AES-256-GCM.
    Output: eph_pk(32) || nonce(12) || ciphertext+tag."""
    eph = DHKey.generate()
    shared = eph.exchange(recipient_pk)
    key = hkdf(shared, salt=eph.public + recipient_pk, info=SEAL_INFO + b"|" + label)
    nonce, ct = aead_encrypt(key, plaintext, aad=label)
    return eph.public + nonce + ct


def open_sealed(recipient_sk: bytes, blob: bytes, label: bytes) -> bytes:
    if len(blob) < 32 + 12 + 16:
        raise CryptoError("sealed blob too short")
    eph_pk, nonce, ct = blob[:32], blob[32:44], blob[44:]
    shared = x25519(recipient_sk, eph_pk)
    key = hkdf(shared, salt=eph_pk + x25519_public(recipient_sk), info=SEAL_INFO + b"|" + label)
    return aead_decrypt(key, nonce, ct, aad=label)


# ---------------------------------------------------------------- Two-condition sealed box (v2)
# Used for trustee key-share envelopes. The envelope key needs BOTH the release
# server's X25519 secret AND the time-beacon secret for epoch T, so the release
# server alone cannot open trustee shares before T (audit finding P1-2).
# There is deliberately no fallback to the single-recipient `seal` above.
SEAL2_VERSION = 2
SEAL2_INFO = b"ghostpaper/seal2/v1"


def _seal2_key(ikm: bytes, eph_pk: bytes, rs_pk: bytes, time_pk: bytes, context: bytes) -> bytes:
    return hkdf(ikm, salt=sha256(eph_pk, rs_pk, time_pk), info=SEAL2_INFO + b"|" + sha256(context))


def seal2(rs_pk: bytes, time_pk: bytes, plaintext: bytes, context: bytes) -> bytes:
    """Output: 0x02 || eph_pk(32) || nonce(12) || ciphertext+tag.
    `context` (canonical bytes binding exam, request, slot, epoch, manifest) is
    authenticated as AES-GCM associated data and mixed into the HKDF info."""
    eph = DHKey.generate()
    ikm = eph.exchange(rs_pk) + eph.exchange(time_pk)
    key = _seal2_key(ikm, eph.public, rs_pk, time_pk, context)
    nonce, ct = aead_encrypt(key, plaintext, aad=bytes([SEAL2_VERSION]) + context)
    return bytes([SEAL2_VERSION]) + eph.public + nonce + ct


def open_sealed2(rs_sk: bytes, time_sk: bytes, blob: bytes, context: bytes) -> bytes:
    if len(blob) < 1 + 32 + 12 + 16:
        raise CryptoError("sealed envelope too short")
    if blob[0] != SEAL2_VERSION:
        raise CryptoError("unsupported envelope version (v2 two-condition envelope required)")
    eph_pk, nonce, ct = blob[1:33], blob[33:45], blob[45:]
    ikm = x25519(rs_sk, eph_pk) + x25519(time_sk, eph_pk)
    key = _seal2_key(ikm, eph_pk, x25519_public(rs_sk), x25519_public(time_sk), context)
    return aead_decrypt(key, nonce, ct, aad=bytes([SEAL2_VERSION]) + context)
