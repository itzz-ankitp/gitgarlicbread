"""Cross-language conformance between the Python reference and the browser.

  python scripts/cross_vectors.py gen  <out.json>     # Python -> vectors
  (frontend) npm test                                  # TS opens them, writes ts_out.json
  python scripts/cross_vectors.py check <vectors.json> <ts_out.json>
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from ghostpaper.clients import new_keyfile  # noqa: E402
from ghostpaper.crypto import merkle  # noqa: E402
from ghostpaper.crypto.primitives import DHKey, SigningKey, b64d, b64e, canonical_json, ed25519_verify, open_sealed2, random_bytes, seal, sha256_hex  # noqa: E402
from ghostpaper.crypto.protocol import build_package, issue_token, manifest_leaf, manifest_signing_bytes, release_key_for, reshare_context  # noqa: E402
from ghostpaper.services.exams import centre_event_hash  # noqa: E402


def gen(out: Path):
    centre = new_keyfile("centre", "C042")
    tsk = DHKey.generate()
    rs_ed, rs_x, man = SigningKey.generate(), DHKey.generate(), SigningKey.generate()
    master = random_bytes(32)
    exam_id, centre_id, epoch = 9, 42, 1_800_000_000
    paper = canonical_json({"format": "ghostpaper/paper/v1", "exam": "X", "questions": [{"n": 1, "stem": "Ünïcode-free stem?".encode("ascii", "ignore").decode(), "options": ["a", "b", "c", "d"]}]})
    pkgs = []
    for cid in (41, 42, 43):
        pkgs.append(build_package(exam_id=exam_id, centre_id=cid, paper_id=f"X-C{cid}", epoch=epoch, not_after=epoch + 14400, plaintext=paper if cid == 42 else b"other",
                                  centre_x_pk=b64d(centre["x25519_pk"]) if cid == 42 else DHKey.generate().public, time_pk=tsk.public,
                                  release_key=release_key_for(master, exam_id, cid), rs_ed_pk=rs_ed.public, rs_x_pk=rs_x.public, beacon_pk=b"\x07" * 32))
    leaves = [manifest_leaf(p) for p in pkgs]
    root = merkle.merkle_root(leaves)
    sig = man.sign(manifest_signing_bytes(exam_id, root, 3, epoch))
    tok = issue_token(exam_id=exam_id, centre_id=centre_id, epoch=epoch, not_after=epoch + 14400, bitmap=0b01011, time_sk=tsk.sk,
                      release_key=release_key_for(master, exam_id, centre_id), centre_x_pk=b64d(centre["x25519_pk"]), rs_x_sk=rs_x.sk, rs_sign=rs_ed.sign)
    trustee = new_keyfile("trustee", "trustee2")
    trustee["slot"] = 2
    share = bytes([2]) + random_bytes(32)
    v = {
        "centre_keyfile": centre,
        "manifest_pk": b64e(man.public),
        "bundle": {"exam": {"id": exam_id, "code": "X", "title": "X", "release_epoch": epoch, "not_after": epoch + 14400}, "centre": {"id": centre_id, "code": "C042"},
                   "package": pkgs[1].to_json(), "package_hash": pkgs[1].package_hash.hex(),
                   "manifest": {"root": root.hex(), "size": 3, "signature": b64e(sig), "manifest_pk": b64e(man.public), "leaf_index": 1,
                                "path": [p.hex() for p in merkle.audit_path(leaves, 1)], "timestamp": None}},
        "token": tok.encode_text(),
        "paper_sha256": sha256_hex(paper),
        "now": epoch + 100,
        "trustee_keyfile": trustee,
        "trustee_ctx": {"request_id": 5, "request_nonce": "ab" * 16, "exam_id": exam_id, "exam_code": "X", "epoch": epoch, "manifest_root": root.hex(), "trustee_slot": 2,
                        "sealed_share": b64e(seal(b64d(trustee["x25519_pk"]), share, f"gp-share|exam:{exam_id}|slot:2".encode())), "rs_x_pk": b64e(rs_x.public),
                        "time_pk": b64e(tsk.public), "trustee_pk": trustee["ed25519_pk"]},
        "_private": {"rs_x_sk": b64e(rs_x.sk), "time_sk": b64e(tsk.sk), "share": b64e(share)},
    }
    out.write_text(json.dumps(v, indent=1))
    print(f"wrote {out}")


def check(vec_path: Path, ts_path: Path):
    v = json.loads(vec_path.read_text())
    t = json.loads(ts_path.read_text())
    ok = True
    # 1. approval statement signed in the browser verifies in Python; re-sealed share opens with the release key
    a = t["approval"]
    pk = b64d(v["trustee_keyfile"]["ed25519_pk"])
    s1 = ed25519_verify(pk, a["message"].encode(), b64d(a["signature"]))
    stmt = json.loads(a["message"])
    blob = b64d(a["resealed_share"])
    c = v["trustee_ctx"]
    ctx = reshare_context(exam_id=c["exam_id"], request_id=c["request_id"], request_nonce=c["request_nonce"], epoch=c["epoch"],
                          manifest_root=c["manifest_root"], slot=2, trustee_pk=v["trustee_keyfile"]["ed25519_pk"])
    share = open_sealed2(b64d(v["_private"]["rs_x_sk"]), b64d(v["_private"]["time_sk"]), blob, ctx)
    s2 = share == b64d(v["_private"]["share"]) and sha256_hex(blob) == stmt["resealed_share_sha256"] and stmt["domain"] == "GP-APPROVAL-v2"
    # the release-server key alone must NOT open the browser-made envelope
    try:
        open_sealed2(b64d(v["_private"]["rs_x_sk"]), DHKey.generate().sk, blob, ctx)
        s2 = False
    except Exception:
        pass
    # 2. canonical JSON produced by TS equals Python's canonicalisation
    s3 = canonical_json(stmt).decode() == a["message"]
    # 3. terminal events: hash chain and signatures
    epk = b64d(v["centre_keyfile"]["ed25519_pk"])
    prev = "0" * 64
    s4 = True
    for ev in t["events"]:
        h = centre_event_hash(prev, ev)
        s4 &= h == ev["hash"] and ev["prev_hash"] == prev and ed25519_verify(epk, b"GP-CENTRE-EVT-v1" + bytes.fromhex(h), b64d(ev["signature"]))
        prev = h
    # 4. trustee enrolment request built in the browser verifies against the Python statement
    from ghostpaper.services.trustees import enrollment_statement

    e = t["enrol"]
    s5 = e["message"] == enrollment_statement(e["invitation_code"], 4, "trustee4", e["ed25519_pk"], e["x25519_pk"], 2) and \
        ed25519_verify(b64d(e["ed25519_pk"]), e["message"].encode(), b64d(e["signature"]))
    for name, r in [("trustee enrolment proof of possession", s5), ("approval signature", s1), ("two-condition re-sealed share (v2)", s2), ("canonical JSON", s3), ("terminal event chain", s4), ("TS unlocked paper", t["unlocked_sha256"] == v["paper_sha256"])]:
        print(f"  {'PASS' if r else 'FAIL'}  {name}")
        ok &= bool(r)
    sys.exit(0 if ok else 1)


if __name__ == "__main__":
    if sys.argv[1] == "gen":
        gen(Path(sys.argv[2]))
    else:
        check(Path(sys.argv[2]), Path(sys.argv[3]))
