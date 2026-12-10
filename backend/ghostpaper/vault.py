"""Envelope encryption for confidential database fields (question bodies,
paper compositions). A database dump alone reveals no question text."""
from __future__ import annotations

import json

from .crypto.primitives import aead_decrypt, aead_encrypt, b64d, b64e, canonical_json, hkdf
from .keystore import get_keystore


def _key(context: str) -> bytes:
    return hkdf(get_keystore().kek(), salt=b"gp/vault/v1", info=context.encode())


def seal_json(context: str, obj) -> str:
    nonce, ct = aead_encrypt(_key(context), canonical_json(obj), aad=context.encode())
    return "v1." + b64e(nonce) + "." + b64e(ct)


def open_json(context: str, blob: str):
    v, n, c = blob.split(".")
    assert v == "v1"
    return json.loads(aead_decrypt(_key(context), b64d(n), b64d(c), aad=context.encode()))
