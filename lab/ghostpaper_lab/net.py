"""Lab network: pinned TLS, signed node requests and the discovery beacon.

* The master has a self-signed TLS certificate. Nodes pin its SHA-256 fingerprint at pairing time
  (confirmed by the 6-digit code both screens show), so no CA, DNS or internet is needed.
* Every node request carries an Ed25519 signature over method|path|time|nonce|body-hash
  (replay window 120 s, nonces remembered).
* Discovery is a signed UDP broadcast. It only tells a node where the master is; trust comes from pairing.
  Routed / VLAN networks that drop broadcasts use `gp-lab-node pair --master HOST`.
"""
from __future__ import annotations

import datetime
import hashlib
import http.client
import json
import socket
import ssl
import threading
import time

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from .common import BEACON_PORT, P, b64d, b64e, canonical_json, now, req_message

REPLAY_WINDOW_S = 120


def make_tls_identity(lab_name: str) -> tuple[str, str]:
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, f"ghostpaper-lab {lab_name}"[:64])])
    t = datetime.datetime.now(datetime.timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
            .serial_number(x509.random_serial_number()).not_valid_before(t - datetime.timedelta(days=1))
            .not_valid_after(t + datetime.timedelta(days=3650)).sign(key, hashes.SHA256()))
    return (cert.public_bytes(serialization.Encoding.PEM).decode(),
            key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()).decode())


def cert_fingerprint(cert_pem: str) -> str:
    der = x509.load_pem_x509_certificate(cert_pem.encode()).public_bytes(serialization.Encoding.DER)
    return hashlib.sha256(der).hexdigest()


class PinnedClient:
    """HTTPS client that accepts exactly one server certificate (by SHA-256 fingerprint)."""

    def __init__(self, host: str, port: int, fingerprint: str | None, signer: P.SigningKey | None = None, node_id: str = ""):
        self.host, self.port, self.fp, self.signer, self.node_id = host, port, fingerprint, signer, node_id
        self.ctx = ssl.create_default_context()
        self.ctx.check_hostname = False
        self.ctx.verify_mode = ssl.CERT_NONE  # identity is the pinned fingerprint, checked below before any data is sent

    def peer_fingerprint(self, timeout=5) -> str:
        with socket.create_connection((self.host, self.port), timeout=timeout) as s, self.ctx.wrap_socket(s) as t:
            return hashlib.sha256(t.getpeercert(binary_form=True)).hexdigest()

    def call(self, method: str, path: str, body: dict | None = None, timeout=8) -> tuple[int, dict]:
        raw = json.dumps(body or {}).encode()
        c = http.client.HTTPSConnection(self.host, self.port, context=self.ctx, timeout=timeout)
        try:
            c.connect()
            got = hashlib.sha256(c.sock.getpeercert(binary_form=True)).hexdigest()
            if self.fp and got != self.fp:
                raise ssl.SSLError(f"master certificate fingerprint mismatch ({got[:16]}…) - possible impostor")
            h = {"Content-Type": "application/json"}
            if self.signer:
                ts, nonce = now(), b64e(P.random_bytes(12))
                h.update({"X-GP-Node": self.node_id, "X-GP-Ts": str(ts), "X-GP-Nonce": nonce,
                          "X-GP-Sig": b64e(self.signer.sign(req_message(method, path, ts, nonce, raw)))})
            c.request(method, path, body=raw if method != "GET" else None, headers=h)
            r = c.getresponse()
            data = r.read()
            try:
                return r.status, json.loads(data or b"{}")
            except ValueError:
                return r.status, {"error": data[:200].decode(errors="replace")}
        finally:
            c.close()


class ReplayGuard:
    def __init__(self):
        self.seen: dict[str, float] = {}
        self.lock = threading.Lock()

    def fresh(self, nonce: str, ts: int) -> bool:
        t = time.time()
        if abs(t - ts) > REPLAY_WINDOW_S:
            return False
        with self.lock:
            if len(self.seen) > 50_000:
                self.seen = {k: v for k, v in self.seen.items() if t - v < REPLAY_WINDOW_S}
            if nonce in self.seen:
                return False
            self.seen[nonce] = t
            return True


def verify_request(pk: bytes, method: str, path: str, headers, raw: bytes, guard: ReplayGuard) -> bool:
    try:
        ts, nonce, sig = int(headers["X-GP-Ts"]), headers["X-GP-Nonce"], b64d(headers["X-GP-Sig"])
    except (KeyError, TypeError, ValueError):
        return False
    return P.ed25519_verify(pk, req_message(method, path, ts, nonce, raw), sig) and guard.fresh(nonce, ts)


# ------------------------------------------------------------------ discovery beacon
def beacon_payload(signer: P.SigningKey, lab_id: str, lab_name: str, port: int, fp: str) -> bytes:
    body = {"kind": "ghostpaper-lab-master", "lab_id": lab_id, "name": lab_name, "port": port, "fp": fp,
            "master_pk": b64e(signer.public), "t": now()}
    return json.dumps({**body, "sig": b64e(signer.sign(b"GP-LAB-BEACON-v1|" + canonical_json(body)))}).encode()


def parse_beacon(data: bytes) -> dict | None:
    try:
        d = json.loads(data)
        body = {k: d[k] for k in ("kind", "lab_id", "name", "port", "fp", "master_pk", "t")}
        if body["kind"] != "ghostpaper-lab-master" or abs(now() - body["t"]) > 60:
            return None
        if not P.ed25519_verify(b64d(body["master_pk"]), b"GP-LAB-BEACON-v1|" + canonical_json(body), b64d(d["sig"])):
            return None
        return body
    except (ValueError, KeyError, TypeError):
        return None


def broadcast_loop(payload_fn, stop: threading.Event, port: int = BEACON_PORT, every_s: float = 2.0):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
    while not stop.is_set():
        try:
            s.sendto(payload_fn(), ("255.255.255.255", port))
        except OSError:
            pass  # no route yet (cable unplugged) - keep trying
        stop.wait(every_s)


def listen_beacons(on_beacon, stop: threading.Event, port: int = BEACON_PORT):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(("", port))
    s.settimeout(1.0)
    while not stop.is_set():
        try:
            data, addr = s.recvfrom(4096)
        except socket.timeout:
            continue
        b = parse_beacon(data)
        if b:
            on_beacon(b, addr[0])
