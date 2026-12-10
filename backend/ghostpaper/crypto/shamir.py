"""3-of-5 secret sharing of the 32-byte exam release master secret.

Uses PyCryptodome's Shamir implementation (GF(2^128), 16-byte secrets).
A 32-byte secret is split as two independent 16-byte halves sharing the same
x-coordinates; each trustee therefore holds a 32-byte share (half_a || half_b).
"""
from __future__ import annotations

from Crypto.Protocol.SecretSharing import Shamir

from .primitives import CryptoError

THRESHOLD = 3
TRUSTEES = 5


def split_secret(secret: bytes, k: int = THRESHOLD, n: int = TRUSTEES) -> list[tuple[int, bytes]]:
    if len(secret) != 32:
        raise ValueError("secret must be 32 bytes")
    a = Shamir.split(k, n, secret[:16])
    b = Shamir.split(k, n, secret[16:])
    out = []
    for (ia, sa), (ib, sb) in zip(a, b):
        if ia != ib:
            raise CryptoError("share index mismatch between secret halves")
        out.append((ia, sa + sb))
    return out


def combine_shares(shares: list[tuple[int, bytes]], k: int = THRESHOLD) -> bytes:
    uniq = {}
    for idx, s in shares:
        if len(s) != 32:
            raise CryptoError("malformed share")
        uniq[idx] = s
    if len(uniq) < k:
        raise CryptoError(f"need at least {k} distinct shares, got {len(uniq)}")
    chosen = sorted(uniq.items())[:k]
    a = Shamir.combine([(i, s[:16]) for i, s in chosen])
    b = Shamir.combine([(i, s[16:]) for i, s in chosen])
    return a + b
