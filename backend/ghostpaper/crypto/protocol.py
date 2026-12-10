"""Ghost Paper release protocol (v1).

Three independent secrets are required to derive a centre's paper key:

    K_c = HKDF( X25519(eph_c, centre_x_pk)      <- centre device credential
              || X25519(eph_c, time_pk_T)       <- time beacon, revealed only at T
              || release_key_c,                 <- derived from 3-of-5 trustee shares
              salt = SHA256(header), info = "ghostpaper/package/v1")

* release_key_c = HKDF(M, info = exam|centre), where M is the exam master
  secret split 3-of-5 among trustees and destroyed by the packager.
* The packager also destroys every eph_c after encryption.

The **release token** (<= 200 bytes, fixed 148 bytes) is what reaches a centre at T
(over HTTPS for online centres, via SMS for offline centres):

    off  len  field
    0    1    version (0x01)
    1    4    exam_id         uint32 BE
    5    2    centre_id       uint16 BE
    7    4    epoch T         uint32 BE (unix seconds)
    11   4    not_after       uint32 BE (unix seconds)
    15   4    token nonce     random; replay identifier
    19   1    trustee bitmap  bit i set => trustee slot i+1 approved
    20   32   time_sk_T       beacon secret for epoch T (public after T)
    52   32   masked release_key_c  (XOR with HKDF(X25519(rs_x, centre_x)))
    84   64   Ed25519 signature by the release service over b"GP-TOKEN-v1"||bytes[0:84]
    = 148 bytes  (198 chars base64url, unpadded)
"""
from __future__ import annotations

import struct
from dataclasses import dataclass

from . import merkle
from .primitives import (
    CryptoError,
    DHKey,
    aead_decrypt,
    aead_encrypt,
    b64d,
    b64e,
    canonical_json,
    ct_equal,
    ed25519_verify,
    hkdf,
    random_bytes,
    sha256,
    x25519,
    x25519_public,
)

TOKEN_VERSION = 1
TOKEN_HEAD = struct.Struct(">BIHII4sB")  # 20 bytes
TOKEN_LEN = TOKEN_HEAD.size + 32 + 32 + 64  # 148
TOKEN_MAX = 200
TOKEN_SIG_DOMAIN = b"GP-TOKEN-v1"
PACKAGE_INFO = b"ghostpaper/package/v1"
assert TOKEN_LEN <= TOKEN_MAX


def release_key_for(master: bytes, exam_id: int, centre_id: int) -> bytes:
    return hkdf(master, salt=b"ghostpaper/release-key", info=struct.pack(">IH", exam_id, centre_id))


def release_commit(exam_id: int, centre_id: int, release_key: bytes) -> bytes:
    return sha256(b"gp/release-commit/v1", struct.pack(">IH", exam_id, centre_id), release_key)


def token_mask(shared: bytes, exam_id: int, centre_id: int, epoch: int, nonce: bytes) -> bytes:
    return hkdf(shared, salt=struct.pack(">IHI", exam_id, centre_id, epoch) + nonce, info=b"gp/token-mask/v1")


def _xor(a: bytes, b: bytes) -> bytes:
    return bytes(x ^ y for x, y in zip(a, b))


# ------------------------------------------------------------------ package
@dataclass
class Package:
    header: dict
    nonce: bytes
    ciphertext: bytes

    @property
    def header_bytes(self) -> bytes:
        return canonical_json(self.header)

    @property
    def package_hash(self) -> bytes:
        return sha256(self.header_bytes, self.nonce, self.ciphertext)

    def to_json(self) -> dict:
        return {"header": self.header, "nonce": b64e(self.nonce), "ciphertext": b64e(self.ciphertext)}

    @classmethod
    def from_json(cls, d: dict) -> "Package":
        return cls(header=d["header"], nonce=b64d(d["nonce"]), ciphertext=b64d(d["ciphertext"]))


def build_package(
    *,
    exam_id: int,
    centre_id: int,
    paper_id: str,
    epoch: int,
    not_after: int,
    plaintext: bytes,
    centre_x_pk: bytes,
    time_pk: bytes,
    release_key: bytes,
    rs_ed_pk: bytes,
    rs_x_pk: bytes,
    beacon_pk: bytes,
) -> Package:
    eph = DHKey.generate()
    header = {
        "v": 1,
        "exam_id": exam_id,
        "centre_id": centre_id,
        "paper_id": paper_id,
        "epoch": epoch,
        "not_after": not_after,
        "paper_hash": sha256(plaintext).hex(),
        "eph_pk": b64e(eph.public),
        "time_pk": b64e(time_pk),
        "release_commit": b64e(release_commit(exam_id, centre_id, release_key)),
        "rs_ed_pk": b64e(rs_ed_pk),
        "rs_x_pk": b64e(rs_x_pk),
        "beacon_pk": b64e(beacon_pk),
    }
    hb = canonical_json(header)
    ikm = eph.exchange(centre_x_pk) + eph.exchange(time_pk) + release_key
    key = hkdf(ikm, salt=sha256(hb), info=PACKAGE_INFO)
    nonce, ct = aead_encrypt(key, plaintext, aad=hb)
    # eph secret goes out of scope here; it is never persisted.
    return Package(header=header, nonce=nonce, ciphertext=ct)


def manifest_leaf(pkg: Package) -> bytes:
    h = pkg.header
    data = canonical_json(
        {
            "exam_id": h["exam_id"],
            "centre_id": h["centre_id"],
            "paper_id": h["paper_id"],
            "paper_hash": h["paper_hash"],
            "package_hash": pkg.package_hash.hex(),
            "epoch": h["epoch"],
        }
    )
    return merkle.leaf_hash(data)


def manifest_signing_bytes(exam_id: int, root: bytes, size: int, epoch: int) -> bytes:
    return b"GP-MANIFEST-v1" + struct.pack(">IIQ", exam_id, size, epoch) + root


# ------------------------------------------------------------------ token
@dataclass
class ReleaseToken:
    exam_id: int
    centre_id: int
    epoch: int
    not_after: int
    nonce: bytes
    bitmap: int
    time_sk: bytes
    masked_release_key: bytes
    signature: bytes = b""

    def body(self) -> bytes:
        return (
            TOKEN_HEAD.pack(TOKEN_VERSION, self.exam_id, self.centre_id, self.epoch, self.not_after, self.nonce, self.bitmap)
            + self.time_sk
            + self.masked_release_key
        )

    def encode(self) -> bytes:
        out = self.body() + self.signature
        if len(out) != TOKEN_LEN:
            raise CryptoError("token not signed")
        return out

    def encode_text(self) -> str:
        return b64e(self.encode())

    @classmethod
    def decode(cls, raw: bytes) -> "ReleaseToken":
        if len(raw) != TOKEN_LEN:
            raise CryptoError(f"release token must be {TOKEN_LEN} bytes, got {len(raw)}")
        v, exam, centre, epoch, na, nonce, bitmap = TOKEN_HEAD.unpack(raw[: TOKEN_HEAD.size])
        if v != TOKEN_VERSION:
            raise CryptoError("unsupported token version")
        o = TOKEN_HEAD.size
        return cls(exam, centre, epoch, na, nonce, bitmap, raw[o : o + 32], raw[o + 32 : o + 64], raw[o + 64 :])

    @classmethod
    def decode_text(cls, s: str) -> "ReleaseToken":
        try:
            raw = b64d(s)
        except Exception as e:
            raise CryptoError("release token is not valid base64url") from e
        return cls.decode(raw)

    @property
    def approvals(self) -> list[int]:
        return [i + 1 for i in range(5) if self.bitmap >> i & 1]


def issue_token(
    *,
    exam_id: int,
    centre_id: int,
    epoch: int,
    not_after: int,
    bitmap: int,
    time_sk: bytes,
    release_key: bytes,
    centre_x_pk: bytes,
    rs_x_sk: bytes,
    rs_sign,
) -> ReleaseToken:
    nonce = random_bytes(4)
    mask = token_mask(x25519(rs_x_sk, centre_x_pk), exam_id, centre_id, epoch, nonce)
    t = ReleaseToken(exam_id, centre_id, epoch, not_after, nonce, bitmap, time_sk, _xor(release_key, mask))
    t.signature = rs_sign(TOKEN_SIG_DOMAIN + t.body())
    return t


# ------------------------------------------------------------------ centre side
class UnlockError(CryptoError):
    def __init__(self, code: str, msg: str):
        super().__init__(msg)
        self.code = code


def verify_token_for_package(token: ReleaseToken, pkg: Package, centre_id: int, now: int) -> None:
    h = pkg.header
    if not ed25519_verify(b64d(h["rs_ed_pk"]), TOKEN_SIG_DOMAIN + token.body(), token.signature):
        raise UnlockError("BAD_SIGNATURE", "release token signature invalid")
    if token.centre_id != centre_id or h["centre_id"] != centre_id:
        raise UnlockError("WRONG_CENTRE", "token or package is bound to a different centre")
    if token.exam_id != h["exam_id"]:
        raise UnlockError("WRONG_EXAM", "token is bound to a different examination")
    if token.epoch != h["epoch"]:
        raise UnlockError("WRONG_EPOCH", "token epoch does not match package release epoch")
    if bin(token.bitmap & 0b11111).count("1") < 3:
        raise UnlockError("THRESHOLD", "token records fewer than 3 trustee approvals")
    if now > token.not_after:
        raise UnlockError("EXPIRED", "release token has expired")
    if not ct_equal(x25519_public(token.time_sk), b64d(h["time_pk"])):
        raise UnlockError("BAD_TIME_KEY", "time key does not match the beacon key sealed into the package")


def unlock_package(token: ReleaseToken, pkg: Package, centre_x_sk: bytes, centre_id: int, now: int) -> bytes:
    verify_token_for_package(token, pkg, centre_id, now)
    h = pkg.header
    shared = x25519(centre_x_sk, b64d(h["rs_x_pk"]))
    rk = _xor(token.masked_release_key, token_mask(shared, token.exam_id, token.centre_id, token.epoch, token.nonce))
    if not ct_equal(release_commit(h["exam_id"], h["centre_id"], rk), b64d(h["release_commit"])):
        raise UnlockError("BAD_RELEASE_KEY", "trustee release key does not match package commitment")
    eph = b64d(h["eph_pk"])
    ikm = x25519(centre_x_sk, eph) + x25519(token.time_sk, eph) + rk
    hb = pkg.header_bytes
    key = hkdf(ikm, salt=sha256(hb), info=PACKAGE_INFO)
    try:
        pt = aead_decrypt(key, pkg.nonce, pkg.ciphertext, aad=hb)
    except CryptoError as e:
        raise UnlockError("DECRYPT_FAILED", str(e)) from e
    if sha256(pt).hex() != h["paper_hash"]:
        raise UnlockError("HASH_MISMATCH", "decrypted paper hash mismatch")
    return pt
