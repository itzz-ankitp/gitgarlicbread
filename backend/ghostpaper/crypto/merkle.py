"""RFC 6962-style Merkle tree (domain-separated leaf/node hashing).

Used for the signed assignment manifest: every (exam, centre, paper, hashes)
assignment is a leaf; the root is signed and timestamped by the time beacon.
Each centre package carries its audit path so a centre can verify its own
assignment against the published root offline.
"""
from __future__ import annotations

from .primitives import sha256


def leaf_hash(data: bytes) -> bytes:
    return sha256(b"\x00", data)


def node_hash(left: bytes, right: bytes) -> bytes:
    return sha256(b"\x01", left, right)


def _split(n: int) -> int:
    k = 1
    while k * 2 < n:
        k *= 2
    return k


def merkle_root(leaves: list[bytes]) -> bytes:
    """leaves: already leaf-hashed values."""
    if not leaves:
        return sha256(b"")
    if len(leaves) == 1:
        return leaves[0]
    k = _split(len(leaves))
    return node_hash(merkle_root(leaves[:k]), merkle_root(leaves[k:]))


def audit_path(leaves: list[bytes], index: int) -> list[bytes]:
    if len(leaves) <= 1:
        return []
    k = _split(len(leaves))
    if index < k:
        return audit_path(leaves[:k], index) + [merkle_root(leaves[k:])]
    return audit_path(leaves[k:], index - k) + [merkle_root(leaves[:k])]


def verify_path(leaf: bytes, index: int, size: int, path: list[bytes], root: bytes) -> bool:
    """Recompute root from a leaf hash and audit path (RFC 9162 §2.1.3.2)."""
    if index >= size or size == 0:
        return False
    fn, sn = index, size - 1
    r = leaf
    for p in path:
        if sn == 0:
            return False
        if fn % 2 == 1 or fn == sn:
            r = node_hash(p, r)
            if fn % 2 == 0:
                while fn % 2 == 0 and fn != 0:
                    fn >>= 1
                    sn >>= 1
        else:
            r = node_hash(r, p)
        fn >>= 1
        sn >>= 1
    return sn == 0 and r == root
