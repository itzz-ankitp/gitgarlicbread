"""Client for the central Ghost Paper server, acting as the lab's examination centre.

Uses the same endpoints and proofs as the browser centre terminal:
  login -> /api/centre/me -> /api/centre/exams/{id}/package          (provision, before T)
  /api/centre/challenge + Ed25519 signature -> /api/centre/exams/{id}/token   (release, after T)
Offline labs skip this: the package arrives as a file and the token as the SMS release code.
"""
from __future__ import annotations

import http.cookiejar
import json
import ssl
import urllib.error
import urllib.request

from .common import P, b64d, b64e, canonical_json, proto


class CentralError(Exception):
    pass


class Central:
    def __init__(self, base_url: str, cafile: str | None = None):
        self.base = base_url.rstrip("/")
        self.csrf = ""
        ctx = ssl.create_default_context(cafile=cafile) if self.base.startswith("https") else None
        self.op = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()),
                                              urllib.request.HTTPSHandler(context=ctx) if ctx else urllib.request.HTTPHandler())

    def _call(self, method: str, path: str, body: dict | None = None) -> dict:
        req = urllib.request.Request(self.base + path, method=method, data=json.dumps(body).encode() if body is not None else None,
                                     headers={"Content-Type": "application/json", **({"X-CSRF-Token": self.csrf} if self.csrf else {})})
        try:
            with self.op.open(req, timeout=20) as r:
                return json.loads(r.read() or b"{}")
        except urllib.error.HTTPError as e:
            try:
                detail = json.loads(e.read()).get("detail")
            except Exception:
                detail = e.reason
            raise CentralError(f"{e.code}: {detail}") from None
        except (urllib.error.URLError, OSError) as e:
            raise CentralError(f"server unreachable: {e}") from None

    def login(self, username: str, password: str) -> dict:
        r = self._call("POST", "/api/auth/login", {"username": username, "password": password})
        self.csrf = r.get("csrf", "")
        return r

    def me(self) -> dict:
        return self._call("GET", "/api/centre/me")

    def enroll(self, centre_id: int, code: str, keys: dict) -> dict:
        """Register this lab master's freshly generated device keys (proof of possession)."""
        msg = canonical_json({"domain": "GP-CENTRE-ENROLL-v1", "centre_id": centre_id,
                              "enrollment_code_sha256": P.sha256_hex(code.upper().encode()), "ed25519_pk": keys["ed25519_pk"], "x25519_pk": keys["x25519_pk"]})
        sig = P.SigningKey(b64d(keys["ed25519_sk"])).sign(msg)
        return self._call("POST", "/api/centre/enroll", {"enrollment_code": code, "ed25519_pk": keys["ed25519_pk"],
                                                          "x25519_pk": keys["x25519_pk"], "signature": b64e(sig)})

    def package(self, exam_id: int) -> dict:
        r = self._call("GET", f"/api/centre/exams/{exam_id}/package")
        pkg = proto.Package.from_json(r["package"])
        if pkg.package_hash.hex() != r["package_hash"]:
            raise CentralError("package hash mismatch - download corrupted or tampered")
        return r

    def token(self, exam_id: int, keys: dict) -> str:
        ch = self._call("GET", f"/api/centre/challenge?exam_id={exam_id}")
        sig = P.SigningKey(b64d(keys["ed25519_sk"])).sign(ch["message"].encode())
        return self._call("POST", f"/api/centre/exams/{exam_id}/token", {"challenge": ch["challenge"], "signature": b64e(sig)})["token"]
