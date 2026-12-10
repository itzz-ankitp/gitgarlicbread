"""Reference client implementations (Python) of the two parties whose private
keys never touch the server:

* Trustee client - decrypts its key share, re-seals it to the release service,
  signs the approval statement.
* Centre terminal - verifies and stores the pre-provisioned package, unlocks it
  OFFLINE from a <=200-byte release token, keeps a hash-chained signed local
  log and synchronises on reconnection.

The browser implementations in frontend/src/crypto mirror these exactly and
are cross-checked against vectors produced here (tests/test_cross_language).
"""
from __future__ import annotations

import json
from dataclasses import dataclass, field

from .crypto import merkle
from .crypto.primitives import (
    CryptoError,
    DHKey,
    SigningKey,
    b64d,
    b64e,
    canonical_json,
    ed25519_verify,
    open_sealed,
    seal2,
    sha256_hex,
)
from .crypto.protocol import TOKEN_SIG_DOMAIN, Package, ReleaseToken, UnlockError, manifest_leaf, manifest_signing_bytes, reshare_context, unlock_package


# ------------------------------------------------------------------ trustee
def new_keyfile(kind: str, ident: str) -> dict:
    ed, x = SigningKey.generate(), DHKey.generate()
    return {"kind": kind, "id": ident, "ed25519_sk": b64e(ed.sk), "ed25519_pk": b64e(ed.public), "x25519_sk": b64e(x.sk), "x25519_pk": b64e(x.public)}


def trustee_device_enroll(invitation_code: str, slot: int, username: str, key_version: int) -> tuple[dict, dict]:
    """Runs ON THE TRUSTEE DEVICE: generate keys locally and build the signed
    enrolment request. Returns (private keyfile kept on device, request for the server)."""
    from .services.trustees import enrollment_statement

    kf = new_keyfile("trustee", username)
    kf["slot"] = slot
    kf["key_version"] = key_version
    msg = enrollment_statement(invitation_code, slot, username, kf["ed25519_pk"], kf["x25519_pk"], key_version)
    sig = SigningKey(b64d(kf["ed25519_sk"])).sign(msg.encode())
    req = {"invitation_code": invitation_code, "ed25519_pk": kf["ed25519_pk"], "x25519_pk": kf["x25519_pk"], "key_version": key_version,
           "message": msg, "signature": b64e(sig)}
    return kf, req


def trustee_approve(keyfile: dict, ctx: dict, decision: str, issued_at: int) -> dict:
    """ctx is what GET /api/trustee/requests returns for one request. The share is
    re-sealed with the two-condition envelope: release server key AND the time
    beacon's public key for epoch T (P1-2)."""
    slot = ctx["trustee_slot"]
    resealed = None
    rs_hash = ""
    if decision == "APPROVE":
        share = open_sealed(b64d(keyfile["x25519_sk"]), b64d(ctx["sealed_share"]), f"gp-share|exam:{ctx['exam_id']}|slot:{slot}".encode())
        context = reshare_context(exam_id=ctx["exam_id"], request_id=ctx["request_id"], request_nonce=ctx["request_nonce"], epoch=ctx["epoch"],
                                  manifest_root=ctx["manifest_root"], slot=slot, trustee_pk=keyfile["ed25519_pk"])
        blob = seal2(b64d(ctx["rs_x_pk"]), b64d(ctx["time_pk"]), share, context)
        resealed = b64e(blob)
        rs_hash = sha256_hex(blob)
    stmt = {
        "domain": "GP-APPROVAL-v2", "exam_id": ctx["exam_id"], "exam_code": ctx["exam_code"], "request_id": ctx["request_id"],
        "request_nonce": ctx["request_nonce"], "epoch": ctx["epoch"], "manifest_root": ctx["manifest_root"], "trustee_slot": slot,
        "decision": decision, "issued_at": issued_at, "resealed_share_sha256": rs_hash, "share_envelope": "GP-SEAL2-v1",
    }
    message = canonical_json(stmt).decode()
    sig = SigningKey(b64d(keyfile["ed25519_sk"])).sign(message.encode())
    return {"request_id": ctx["request_id"], "message": message, "signature": b64e(sig), "resealed_share": resealed}


# ------------------------------------------------------------------ centre terminal
GENESIS = "0" * 64


@dataclass
class CentreTerminal:
    keyfile: dict
    centre_id: int
    manifest_pk: bytes  # pinned at enrolment (out of band)
    packages: dict = field(default_factory=dict)  # exam_id -> bundle
    consumed: dict = field(default_factory=dict)  # token nonce hex -> exam_id
    log: list = field(default_factory=list)
    synced_seq: int = 0

    def _event(self, etype: str, payload: dict, device_time: int):
        from .services.exams import centre_event_hash

        prev = self.log[-1]["hash"] if self.log else GENESIS
        ev = {"seq": len(self.log) + 1, "type": etype, "payload": payload, "device_time": device_time, "prev_hash": prev}
        ev["hash"] = centre_event_hash(prev, ev)
        ev["signature"] = b64e(SigningKey(b64d(self.keyfile["ed25519_sk"])).sign(b"GP-CENTRE-EVT-v1" + bytes.fromhex(ev["hash"])))
        self.log.append(ev)
        return ev

    def provision(self, bundle: dict, device_time: int) -> dict:
        pkg = Package.from_json(bundle["package"])
        m = bundle["manifest"]
        h = pkg.header
        if h["centre_id"] != self.centre_id:
            raise CryptoError("package is for a different centre")
        if pkg.package_hash.hex() != bundle["package_hash"]:
            raise CryptoError("package hash mismatch (tampered in transit or storage)")
        root = bytes.fromhex(m["root"])
        if not ed25519_verify(self.manifest_pk, manifest_signing_bytes(h["exam_id"], root, m["size"], h["epoch"]), b64d(m["signature"])):
            raise CryptoError("manifest signature invalid")
        if not merkle.verify_path(manifest_leaf(pkg), m["leaf_index"], m["size"], [bytes.fromhex(p) for p in m["path"]], root):
            raise CryptoError("package is not included in the signed assignment manifest")
        self.packages[h["exam_id"]] = bundle
        self._event("PACKAGE_PROVISIONED", {"exam_id": h["exam_id"], "package_hash": bundle["package_hash"]}, device_time)
        return {"verified": True, "exam_id": h["exam_id"], "paper_id": h["paper_id"]}

    def unlock(self, token_text: str, device_time: int) -> dict:
        try:
            tok = ReleaseToken.decode_text(token_text)
        except CryptoError as e:
            self._event("UNLOCK_FAILED", {"code": "MALFORMED", "reason": str(e)}, device_time)
            raise UnlockError("MALFORMED", str(e))
        nh = tok.nonce.hex()
        bundle = self.packages.get(tok.exam_id)
        if not bundle:
            self._event("UNLOCK_FAILED", {"code": "NO_PACKAGE", "exam_id": tok.exam_id}, device_time)
            raise UnlockError("NO_PACKAGE", "no provisioned package for this examination")
        # authenticate the token before trusting its nonce for replay detection
        if not ed25519_verify(b64d(bundle["package"]["header"]["rs_ed_pk"]), TOKEN_SIG_DOMAIN + tok.body(), tok.signature):
            self._event("UNLOCK_FAILED", {"code": "BAD_SIGNATURE", "exam_id": tok.exam_id}, device_time)
            raise UnlockError("BAD_SIGNATURE", "release token signature invalid")
        if nh in self.consumed:
            self._event("TOKEN_REPLAY", {"exam_id": tok.exam_id, "nonce": nh}, device_time)
            raise UnlockError("REPLAY", "release token already consumed on this terminal")
        try:
            pt = unlock_package(tok, Package.from_json(bundle["package"]), b64d(self.keyfile["x25519_sk"]), self.centre_id, device_time)
        except UnlockError as e:
            self._event("UNLOCK_FAILED", {"code": e.code, "exam_id": tok.exam_id}, device_time)
            raise
        self.consumed[nh] = tok.exam_id
        self._event("UNLOCK_SUCCESS", {"exam_id": tok.exam_id, "nonce": nh, "trustees": tok.approvals, "paper_hash": sha256_hex(pt)}, device_time)
        return json.loads(pt)

    def pending_events(self) -> list[dict]:
        return self.log[self.synced_seq :]
