"""Lab master: the invigilator's console for one CBT lab.

Two listeners:
  * admin console  http://127.0.0.1:7700   (this machine only; needs pendrive + passphrase)
  * station API    https://0.0.0.0:7701    (pinned TLS, every request signed by a paired station key)

The master never holds anything that opens the paper before time T: it holds the encrypted package and
the centre device key; the paper opens only with the 3-of-5 trustee release token (online or SMS).
"""
from __future__ import annotations

import hmac
import json
import os
import random
import re
import tempfile
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlparse

import ssl

from . import ledger as L
from . import net, vault as V
from .central import Central, CentralError
from .common import ADMIN_PORT, NODE_API_PORT, WEB, Log, P, answer_message, receipt_code, b64d, b64e, canonical_json, now, pairing_code, proto, read_json, sha256, write_private
from .roster import Roster, norm_roll

OFFLINE_AFTER_S = 15
ANSWER_GRACE_S = 30


class Refused(Exception):
    def __init__(self, status: int, code: str, msg: str = "", **extra):
        super().__init__(msg or code)
        self.status, self.code, self.extra = status, code, extra


def _fresh_state() -> dict:
    return {"stations": {}, "roster": {}, "sessions": {}, "exam": None, "pairing_open": True, "alerts": [], "cmd_seq": 0}


class Master:
    def __init__(self, ddir: Path, admin_port: int = ADMIN_PORT, node_port: int = NODE_API_PORT, beacon: bool = True):
        self.ddir = Path(ddir)
        self.vault_path = self.ddir / "vault.json"
        self.ledger = L.Ledger(self.ddir / "ledger.jsonl")
        self.lock = threading.RLock()
        self.st = _fresh_state()
        self.roster = Roster()
        self.vault: V.Vault | None = None
        self.usb_file: Path | None = None
        self.admin_token: str | None = None
        self.paper: dict | None = None  # plaintext exists in memory only, after the release token is verified
        self.signer = self.data_key = None
        self.guard = net.ReplayGuard()
        self.stop = threading.Event()
        self.admin_port, self.node_port, self.beacon = admin_port, node_port, beacon
        self.node_srv = None
        self.dirty = False

    # ------------------------------------------------------------------ vault / console lock
    def initialised(self) -> bool:
        return self.vault_path.exists() or any((u.parent / V.USB_VAULT).exists() for u in V.find_usb_keys())

    def unlock(self, passphrase: str, usb: str | None = None) -> str:
        cands = [Path(usb)] if usb else V.find_usb_keys()
        if not cands:
            raise Refused(400, "NO_USB", "insert the lab key pendrive")
        last = None
        for c in cands:
            vp = V.vault_for(self.vault_path, c)
            if not vp:
                last = V.VaultError("NO_VAULT", "this pendrive has no lab vault - run gp-lab-master init")
                continue
            try:
                v = V.open_vault(vp, c, passphrase)
                if vp != self.vault_path:  # first unlock on this PC: adopt the pendrive's vault
                    write_private(self.vault_path, vp.read_text())
                    v.path = self.vault_path
                    self.ledger.append("LAB_ADOPTED", {"lab_id": v.header["lab_id"], "usb_id": v.header["usb_id"]})
                break
            except V.VaultError as e:
                last = e
                if e.code != "WRONG_USB":
                    raise Refused(401, e.code, str(e))
        else:
            raise Refused(401, last.code, str(last))
        with self.lock:
            first = self.signer is None
            self.vault, self.usb_file = v, c
            s = v.secrets
            self.signer, self.data_key = P.SigningKey(b64d(s["master_sk"])), b64d(s["data_key"])
            if first:
                self._load_state()
            self.admin_token = b64e(P.random_bytes(24))
            self.ledger.append("CONSOLE_UNLOCKED", {"usb_id": v.header["usb_id"]})
        if first:
            self._start_services()
            self._reopen_paper()
        return self.admin_token

    def lock_console(self, reason: str) -> None:
        with self.lock:
            if self.admin_token is None:
                return
            self.admin_token = None
            if self.vault:
                self.vault.wipe()
            self.ledger.append("CONSOLE_LOCKED", {"reason": reason})
            Log.info("console locked:", reason)

    def _usb_watch(self):
        while not self.stop.wait(2):
            if self.admin_token and self.usb_file and not self.usb_file.exists():
                self.lock_console("pendrive removed")

    def _need_admin(self, token: str | None):
        if not self.admin_token or not token or not hmac.compare_digest(token, self.admin_token):
            raise Refused(401, "LOCKED", "console locked - insert the pendrive and enter the passphrase")
        if not self.vault or not self.vault.secrets:
            raise Refused(401, "LOCKED", "console locked")

    # ------------------------------------------------------------------ persistence (encrypted at rest)
    def _load_state(self):
        p = self.ddir / "state.enc"
        if p.exists():
            d = json.loads(p.read_text())
            self.st = json.loads(P.aead_decrypt(self.data_key, b64d(d["nonce"]), b64d(d["ct"]), aad=b"ghostpaper/lab/state/v1"))
        self.roster = Roster(self.st["roster"])

    def _save(self):
        with self.lock:
            nonce, ct = P.aead_encrypt(self.data_key, canonical_json(self.st), aad=b"ghostpaper/lab/state/v1")
            write_private(self.ddir / "state.enc", json.dumps({"nonce": b64e(nonce), "ct": b64e(ct)}))
            self.dirty = False

    def _saver(self):
        while not self.stop.wait(1):
            if self.dirty:
                self._save()
            self._sweep_offline()

    def _alert(self, sev: str, code: str, msg: str, **ctx):
        a = {"t": now(), "sev": sev, "code": code, "msg": msg, **ctx}
        self.st["alerts"].insert(0, a)
        del self.st["alerts"][300:]
        self.ledger.append("ALERT", a)
        self.dirty = True

    # ------------------------------------------------------------------ services
    def _start_services(self):
        s = self.vault.secrets
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        with tempfile.TemporaryDirectory(dir=self.ddir) as td:  # key file exists only for the instant OpenSSL reads it
            kp, cp = Path(td) / "k.pem", Path(td) / "c.pem"
            write_private(kp, s["tls_key"])
            cp.write_text(s["tls_cert"])
            ctx.load_cert_chain(cp, kp)
        self.cert_fp = net.cert_fingerprint(s["tls_cert"])
        self.lab_id, self.lab_name = s["lab_id"], s["lab_name"]
        self.node_srv = ThreadingHTTPServer(("0.0.0.0", self.node_port), _node_handler(self))
        self.node_srv.socket = ctx.wrap_socket(self.node_srv.socket, server_side=True)
        self.node_srv.daemon_threads = True
        threading.Thread(target=self.node_srv.serve_forever, daemon=True).start()
        threading.Thread(target=self._saver, daemon=True).start()
        threading.Thread(target=self._usb_watch, daemon=True).start()
        if self.beacon:
            threading.Thread(target=net.broadcast_loop, args=(lambda: net.beacon_payload(self.signer, self.lab_id, self.lab_name, self.node_port, self.cert_fp), self.stop), daemon=True).start()
        Log.info(f"station API on :{self.node_port}  fingerprint {self.cert_fp[:16]}…")

    # ------------------------------------------------------------------ exam: provision / release
    def _exam(self) -> dict:
        if not self.st["exam"]:
            raise Refused(409, "NO_EXAM", "no examination package provisioned")
        return self.st["exam"]

    def _install_package(self, resp: dict, source: str):
        pkg = proto.Package.from_json(resp["package"])
        centre = self.vault.secrets.get("centre")
        if not centre:
            raise Refused(409, "NO_CENTRE_KEY", "enrol or import the centre device key first")
        h = pkg.header
        if h["centre_id"] != centre["centre_id"]:
            raise Refused(409, "WRONG_CENTRE", f"package is for centre {h['centre_id']}, this lab is centre {centre['centre_id']}")
        if self.st["exam"] and self.st["exam"]["state"] in ("RUNNING", "PAUSED"):
            raise Refused(409, "EXAM_RUNNING", "an exam is running")
        e = resp.get("exam", {})
        self.st["exam"] = {"exam_id": h["exam_id"], "code": e.get("code", f"EXAM-{h['exam_id']}"), "title": e.get("title", ""),
                           "paper_id": h["paper_id"], "release_epoch": h["epoch"], "not_after": h["not_after"], "package": resp["package"],
                           "package_hash": pkg.package_hash.hex(), "token": None, "state": "PROVISIONED", "duration_s": 3 * 3600,
                           "started_at": None, "paused_at": None, "paused_total": 0, "ended_at": None, "extensions": {},
                           "shuffle_key": b64e(P.random_bytes(32)), "source": source}
        self.st["sessions"] = {}
        self.paper = None
        self.ledger.append("PACKAGE_INSTALLED", {"exam_id": h["exam_id"], "paper_id": h["paper_id"], "package_hash": pkg.package_hash.hex(), "source": source})
        self.dirty = True

    def _open_with_token(self, token_text: str, channel: str):
        ex = self._exam()
        centre = self.vault.secrets["centre"]
        tok = proto.ReleaseToken.decode_text(token_text)
        pkg = proto.Package.from_json(ex["package"])
        try:
            pt = proto.unlock_package(tok, pkg, b64d(centre["x25519_sk"]), centre["centre_id"], now())
        except proto.UnlockError as e:
            self.ledger.append("RELEASE_REJECTED", {"code": e.code, "channel": channel})
            raise Refused(409, e.code, str(e))
        self.paper = json.loads(pt)
        ex["token"] = tok.encode_text()
        if ex["state"] == "PROVISIONED":
            ex["state"] = "UNLOCKED"
        self.ledger.append("PAPER_UNLOCKED", {"channel": channel, "approvals": tok.approvals, "paper_hash": pkg.header["paper_hash"]})
        self.dirty = True

    def _reopen_paper(self):
        """After a master restart mid-exam: re-derive the paper from the stored token (same checks)."""
        ex = self.st.get("exam")
        if ex and ex.get("token") and self.vault.secrets.get("centre"):
            try:
                tok = proto.ReleaseToken.decode_text(ex["token"])
                self.paper = json.loads(proto.unlock_package(tok, proto.Package.from_json(ex["package"]), b64d(self.vault.secrets["centre"]["x25519_sk"]),
                                                             self.vault.secrets["centre"]["centre_id"], now()))
            except proto.UnlockError as e:
                self._alert("HIGH", "REOPEN_FAILED", f"could not reopen paper after restart: {e}")

    def _end_t(self, roll: str | None) -> int | None:
        """Wall-clock time this candidate's answering closes (master clock)."""
        ex = self.st["exam"]
        if not ex or not ex["started_at"]:
            return None
        if ex["state"] == "ENDED":
            return ex["ended_at"]
        ext = ex["extensions"].get("*", 0) + (ex["extensions"].get(roll, 0) if roll else 0)
        return ex["started_at"] + ex["duration_s"] + ext + ex["paused_total"] + ((now() - ex["paused_at"]) if ex["paused_at"] else 0)

    def remaining(self, roll: str | None = None) -> int | None:
        ex = self.st["exam"]
        if not ex or not ex["started_at"]:
            return None
        if ex["state"] == "ENDED":
            return 0
        ext = ex["extensions"].get("*", 0) + (ex["extensions"].get(roll, 0) if roll else 0)
        t = ex["paused_at"] or now()
        return max(0, ex["started_at"] + ex["duration_s"] + ext + ex["paused_total"] - t)

    # ------------------------------------------------------------------ admin actions
    def admin(self, action: str, b: dict) -> dict:
        with self.lock:
            r = self._admin(action, b) or {}
            self.dirty = True
            return r

    def _admin(self, action: str, b: dict):
        s = self.vault.secrets
        if action == "station/approve":
            st = self.st["stations"].get(b["node_id"]) or _raise(404, "NO_STATION")
            seat = (b.get("seat") or "").strip().upper()
            if not seat or any(x["seat"] == seat and x["node_id"] != st["node_id"] and x["status"] == "APPROVED" for x in self.st["stations"].values()):
                raise Refused(409, "SEAT", "seat label missing or already used")
            st.update(status="APPROVED", seat=seat)
            self.ledger.append("STATION_APPROVED", {"node_id": st["node_id"], "seat": seat, "pk": st["pk"]})
        elif action == "station/remove":
            st = self.st["stations"].get(b["node_id"]) or _raise(404, "NO_STATION")
            st["status"] = "REMOVED"
            self.ledger.append("STATION_REMOVED", {"node_id": st["node_id"]})
        elif action == "pairing":
            self.st["pairing_open"] = bool(b["open"])
        elif action == "roster":
            from .roster import parse_csv
            try:
                self.st["roster"] = parse_csv(b["csv"])
            except ValueError as e:
                raise Refused(400, "ROSTER", str(e))
            self.roster = Roster(self.st["roster"])
            self.ledger.append("ROSTER_LOADED", {"candidates": len(self.st["roster"]), "sha256": sha256(b["csv"].encode()).hex()})
            return {"candidates": len(self.st["roster"])}
        elif action == "central":
            s["central"] = {"url": b["url"], "username": b["username"], "password": b["password"]}
            self.vault.save()
            self.ledger.append("CENTRAL_CONFIGURED", {"url": b["url"], "username": b["username"]})
        elif action == "centre/import":
            k = json.loads(b["keyfile"]) if isinstance(b["keyfile"], str) else b["keyfile"]
            s["centre"] = {"centre_id": int(k["centre_id"]), "code": k.get("id", ""), **{x: k[x] for x in ("ed25519_sk", "ed25519_pk", "x25519_sk", "x25519_pk")}}
            self.vault.save()
            self.ledger.append("CENTRE_KEY_IMPORTED", {"centre_id": s["centre"]["centre_id"], "ed25519_pk": k["ed25519_pk"]})
        elif action == "centre/enroll":
            c = self._central()
            me = c.me()["centre"]
            ed, x = P.SigningKey.generate(), P.DHKey.generate()
            keys = {"ed25519_sk": b64e(ed.sk), "ed25519_pk": b64e(ed.public), "x25519_sk": b64e(x.sk), "x25519_pk": b64e(x.public)}
            try:
                c.enroll(me["id"], b["code"].strip(), keys)
            except CentralError as e:
                raise Refused(409, "ENROLL", str(e))
            s["centre"] = {"centre_id": me["id"], "code": me["code"], **keys}
            self.vault.save()
            self.ledger.append("CENTRE_KEY_ENROLLED", {"centre_id": me["id"], "ed25519_pk": keys["ed25519_pk"]})
        elif action == "central/exams":
            return {"exams": self._central().me()["exams"]}
        elif action == "provision":
            try:
                self._install_package(self._central().package(int(b["exam_id"])), "online")
            except CentralError as e:
                raise Refused(502, "CENTRAL", str(e))
        elif action == "package/import":
            d = json.loads(b["file"]) if isinstance(b["file"], str) else b["file"]
            self._install_package(d if "package" in d else {"package": d}, "file")
        elif action == "release/online":
            ex = self._exam()
            try:
                tok = self._central().token(ex["exam_id"], s["centre"])
            except CentralError as e:
                self.ledger.append("RELEASE_REJECTED", {"channel": "online", "reason": str(e)})
                raise Refused(409, "CENTRAL", str(e))
            self._open_with_token(tok, "online")
        elif action == "release/sms":
            try:
                self._open_with_token(b["code"], "sms")
            except P.CryptoError as e:
                raise Refused(400, "BAD_CODE", str(e))
        elif action == "exam/start":
            ex = self._exam()
            if ex["state"] != "UNLOCKED" or not self.paper:
                raise Refused(409, "NOT_RELEASED", "the paper has not been released yet")
            ex.update(state="RUNNING", started_at=now(), duration_s=int(b.get("duration_min", 180)) * 60)
            self.st["pairing_open"] = False
            self.ledger.append("EXAM_STARTED", {"duration_s": ex["duration_s"]})
        elif action == "exam/pause":
            ex = self._exam()
            if ex["state"] == "RUNNING":
                ex.update(state="PAUSED", paused_at=now())
                self.ledger.append("EXAM_PAUSED", {"reason": b.get("reason", "")})
        elif action == "exam/resume":
            ex = self._exam()
            if ex["state"] == "PAUSED":
                ex["paused_total"] += now() - ex["paused_at"]
                ex.update(state="RUNNING", paused_at=None)
                self.ledger.append("EXAM_RESUMED", {})
        elif action == "exam/extend":
            ex = self._exam()
            who = norm_roll(b.get("roll") or "*") if b.get("roll") else "*"
            ex["extensions"][who] = ex["extensions"].get(who, 0) + int(b["minutes"]) * 60
            self.ledger.append("TIME_EXTENDED", {"roll": who, "minutes": int(b["minutes"]), "reason": b.get("reason", "")})
        elif action == "exam/end":
            ex = self._exam()
            ex.update(state="ENDED", ended_at=now())
            self.ledger.append("EXAM_ENDED", {"sessions": len(self.st["sessions"])})
        elif action == "candidate/reset":
            roll = norm_roll(b["roll"])
            self.roster.reset(roll)
            sess = self.st["sessions"].get(roll)
            if sess and b.get("release_station"):
                sess["node_id"] = None  # candidate may continue on another station (hardware failure)
            self.ledger.append("CANDIDATE_RESET", {"roll": roll, "release_station": bool(b.get("release_station")), "reason": b.get("reason", "")})
        elif action == "command":
            kind = b["type"]
            if kind not in ("LOCKDOWN_APPLY", "LOCKDOWN_REVERT", "MESSAGE"):
                raise Refused(400, "COMMAND", "unsupported command")  # stations never execute arbitrary commands
            targets = [b["node_id"]] if b.get("node_id") else [k for k, v in self.st["stations"].items() if v["status"] == "APPROVED"]
            for t in targets:
                self.st["cmd_seq"] += 1
                self.st["stations"][t].setdefault("commands", []).append({"id": self.st["cmd_seq"], "type": kind, "text": b.get("text", "")[:300]})
            self.ledger.append("COMMAND_QUEUED", {"type": kind, "targets": len(targets)})
            return {"queued": len(targets)}
        elif action == "export":
            return self._export(b.get("dir"))
        elif action == "alerts/clear":
            self.st["alerts"] = []
        else:
            raise Refused(404, "UNKNOWN", action)

    def _central(self) -> Central:
        c = self.vault.secrets.get("central") or _raise(409, "NO_CENTRAL", "configure the Ghost Paper server first")
        cl = Central(c["url"])
        try:
            cl.login(c["username"], c["password"])
        except CentralError as e:
            raise Refused(502, "CENTRAL", str(e))
        return cl

    def _export(self, out_dir: str | None) -> dict:
        ex = self._exam()
        if ex["state"] != "ENDED":
            raise Refused(409, "NOT_ENDED", "end the examination before exporting responses")
        h = proto.Package.from_json(ex["package"]).header
        bundle = {"format": "ghostpaper/cbt-responses/v1", "lab_id": self.lab_id, "lab_name": self.lab_name, "exam_id": ex["exam_id"],
                  "centre_id": h["centre_id"], "paper_id": ex["paper_id"], "paper_hash": h["paper_hash"], "master_pk": b64e(self.signer.public),
                  "stations": [{k: v[k] for k in ("node_id", "pk", "seat", "hostname")} for v in self.st["stations"].values() if v["status"] == "APPROVED"],
                  "sessions": [{**{k: v[k] for k in ("roll", "name", "node_id", "seat", "login_at", "submitted_at", "answers", "events", "head", "seq")},
                                "receipt": receipt_code(ex["exam_id"], v["roll"], v["seq"], v["head"])} for v in self.st["sessions"].values()],
                  "ledger_head": self.ledger.head, "ledger_seq": self.ledger.seq, "created": now()}
        sig = self.signer.sign(b"GP-LAB-EXPORT-v1|" + canonical_json(bundle))
        signed = canonical_json({"bundle": bundle, "sig": b64e(sig)})
        # Only the Ghost Paper release service can open it: sealed to the release-service X25519 key named in the package.
        blob = P.seal(b64d(h["rs_x_pk"]), signed, f"ghostpaper/cbt-responses/v1|{ex['exam_id']}|{h['centre_id']}".encode())
        out = Path(out_dir) if out_dir else (self.usb_file.parent if self.usb_file else self.ddir)
        name = f"GP-{ex['code']}-C{h['centre_id']:03d}-responses"
        write_private(out / f"{name}.gpsealed", blob)
        (out / f"{name}.ledger.jsonl").write_text((self.ddir / "ledger.jsonl").read_text())
        digest = sha256(blob).hex()
        self.ledger.append("RESPONSES_EXPORTED", {"file": f"{name}.gpsealed", "sha256": digest, "sessions": len(bundle["sessions"])})
        return {"file": str(out / f"{name}.gpsealed"), "sha256": digest, "sessions": len(bundle["sessions"])}

    # ------------------------------------------------------------------ station API
    def _station(self, node_id: str) -> dict:
        st = self.st["stations"].get(node_id)
        if not st or st["status"] != "APPROVED":
            raise Refused(403, "NOT_APPROVED", "station not approved by the invigilator")
        return st

    def node(self, path: str, node_id: str, b: dict, ip: str) -> dict:
        with self.lock:
            st = self._station(node_id)
            st.update(last_seen=now(), ip=ip, online=True)
            if path not in ("heartbeat", "login", "paper", "answers", "submit"):
                raise Refused(404, "NOT_FOUND")
            r = getattr(self, "_n_" + path)(st, b)
            self.dirty = True
            if path in ("login", "submit"):
                self._save()
            return r

    def pair(self, b: dict, ip: str) -> dict:
        with self.lock:
            pk = b64d(b["pk"])
            node_id = sha256(pk).hex()[:12]
            st = self.st["stations"].get(node_id)
            if not st:
                if not self.st["pairing_open"]:
                    raise Refused(403, "PAIRING_CLOSED", "the invigilator has closed station pairing")
                st = self.st["stations"][node_id] = {"node_id": node_id, "pk": b["pk"], "status": "PENDING", "seat": "", "commands": [], "findings": [],
                                                     "acked": 0, "lockdown": None, "candidate": None}
                self.ledger.append("STATION_PAIRING", {"node_id": node_id, "hostname": b.get("hostname", "")[:64], "ip": ip})
            st.update(hostname=b.get("hostname", "")[:64], ip=ip, last_seen=now(), online=True,
                      code=pairing_code(self.signer.public, self.cert_fp, pk))
            self.dirty = True
            return {"node_id": node_id, "status": st["status"], "lab_name": self.lab_name, "seat": st["seat"], "master_pk": b64e(self.signer.public)}

    def _exam_view(self, roll=None) -> dict:
        ex = self.st["exam"]
        if not ex:
            return {"state": "NONE"}
        return {"state": ex["state"], "exam_id": ex["exam_id"], "code": ex["code"], "title": ex["title"], "release_epoch": ex["release_epoch"],
                "remaining_s": self.remaining(roll), "duration_s": ex["duration_s"], "total": len(self.paper["questions"]) if self.paper else None}

    def _n_heartbeat(self, st, b):
        if b.get("lockdown") == "PARTIAL" and st.get("lockdown") != "PARTIAL":
            self._alert("HIGH", "LOCKDOWN_PARTIAL", f"{st['seat']}: lockdown incomplete - {'; '.join(b.get('lockdown_failed', []))[:200]}", seat=st["seat"])
        st["lockdown"] = b.get("lockdown")
        st["acked"] = max(st.get("acked", 0), int(b.get("acked", 0)))
        st["commands"] = [c for c in st.get("commands", []) if c["id"] > st["acked"]]
        key = lambda f: (f.get("code"), re.sub(r"\(pid \d+\)", "", str(f.get("detail", ""))))  # a restarted tool is not a new finding
        seen = {key(f) for f in st.get("findings", [])}
        for f in b.get("findings", [])[:20]:
            if key(f) not in seen:
                seen.add(key(f))
                self._alert(f.get("severity", "MEDIUM"), f["code"], f"{st['seat']}: {f.get('detail', '')}", seat=st["seat"], node_id=st["node_id"])
        st["findings"] = b.get("findings", [])[:20]
        if st.get("offline_alerted"):
            st["offline_alerted"] = False
            self.ledger.append("STATION_BACK_ONLINE", {"seat": st["seat"]})
        sess = self.st["sessions"].get(st.get("candidate") or "")
        return {"seat": st["seat"], "lab_name": self.lab_name, "server_time": now(), "commands": st["commands"], "exam": self._exam_view(st.get("candidate")),
                "candidate": {"roll": sess["roll"], "name": sess["name"], "submitted": bool(sess["submitted_at"])} if sess else None}

    def _sweep_offline(self):
        with self.lock:
            for st in self.st["stations"].values():
                if st["status"] == "APPROVED" and st.get("online") and now() - st.get("last_seen", 0) > OFFLINE_AFTER_S:
                    st["online"] = False
                    if not st.get("offline_alerted"):
                        st["offline_alerted"] = True
                        self._alert("MEDIUM", "STATION_OFFLINE", f"{st['seat']} stopped reporting (cable, power or tampering)", seat=st["seat"])

    def _n_login(self, st, b):
        ex = self.st["exam"]
        if not ex or ex["state"] in ("PROVISIONED", "NONE"):
            raise Refused(409, "NOT_OPEN", "sign-in opens when the paper has been released")
        if ex["state"] == "ENDED":
            raise Refused(409, "ENDED", "the examination has ended")
        ok, code, cand = self.roster.check(b.get("roll", ""), b.get("dob", ""), st["seat"], b.get("access_code", ""))
        if not ok:
            self.ledger.append("CANDIDATE_LOGIN_FAILED", {"roll": norm_roll(b.get("roll", ""))[:32], "seat": st["seat"], "code": code})
            if code == "LOCKED":
                self._alert("HIGH", "CANDIDATE_LOCKED", f"{st['seat']}: too many failed sign-ins for roll {norm_roll(b.get('roll', ''))[:32]}", seat=st["seat"])
            raise Refused(401, code, {"BAD_CREDENTIALS": "roll number or date of birth incorrect", "LOCKED": "too many attempts - call the invigilator",
                                      "WRONG_SEAT": "you are assigned to a different seat"}.get(code, code))
        roll = cand["roll"]
        other = next((x for x in self.st["stations"].values() if x.get("candidate") == roll and x["node_id"] != st["node_id"]), None)
        sess = self.st["sessions"].get(roll)
        if sess and sess["node_id"] and sess["node_id"] != st["node_id"]:
            raise Refused(409, "IN_USE", "this roll number is signed in at another station - call the invigilator")
        if st.get("candidate") and st["candidate"] != roll and not (self.st["sessions"].get(st["candidate"]) or {}).get("submitted_at"):
            raise Refused(409, "STATION_BUSY", "another candidate is signed in at this station")
        if other:
            other["candidate"] = None
        if not sess:
            sess = self.st["sessions"][roll] = {"roll": roll, "name": cand["name"], "seat": st["seat"], "node_id": st["node_id"], "login_at": now(),
                                                "answers": {}, "events": [], "head": L.GENESIS, "seq": 0, "submitted_at": None}
        sess.update(node_id=st["node_id"], seat=st["seat"])
        st["candidate"] = roll
        self.ledger.append("CANDIDATE_SIGNED_IN", {"roll": roll, "seat": st["seat"], "node_id": st["node_id"]})
        return {"roll": roll, "name": cand["name"], "seat": st["seat"], "seq": sess["seq"], "head": sess["head"], "answers": sess["answers"],
                "submitted": bool(sess["submitted_at"])}

    def _sess(self, st, roll) -> dict:
        roll = norm_roll(roll or "")
        sess = self.st["sessions"].get(roll)
        if not sess or sess["node_id"] != st["node_id"] or st.get("candidate") != roll:
            raise Refused(403, "NO_SESSION", "not signed in at this station")
        return sess

    def _n_paper(self, st, b):
        sess = self._sess(st, b.get("roll"))
        ex = self._exam()
        if ex["state"] not in ("RUNNING", "PAUSED") or not self.paper:
            raise Refused(409, "NOT_STARTED", "the examination has not started")
        # Per-candidate order of questions (within each section) and of options: neighbours do not see the same screen.
        rng = random.Random(sha256(b64d(ex["shuffle_key"]), sess["roll"].encode()).hex())
        qs, sections = [], {}
        for q in self.paper["questions"]:
            sections.setdefault(q["section"], []).append(q)
        for name, items in sections.items():
            items = items[:]
            rng.shuffle(items)
            for q in items:
                opts = list(enumerate(q["options"]))
                rng.shuffle(opts)
                qs.append({"n": q["n"], "section": name, "stem": q["stem"], "options": [{"i": i, "text": t} for i, t in opts], "marks": q.get("marks", 1)})
        return {"exam": self._exam_view(sess["roll"]), "title": self.paper.get("title"), "questions": qs, "answers": sess["answers"],
                "seq": sess["seq"], "head": sess["head"]}

    def _n_answers(self, st, b):
        sess = self._sess(st, b.get("roll"))
        ex = self._exam()
        if sess["submitted_at"]:
            raise Refused(409, "SUBMITTED", "responses already submitted")
        end_t = self._end_t(sess["roll"])
        if ex["state"] == "PAUSED":
            raise Refused(409, "PAUSED", "the examination is paused")
        if ex["state"] not in ("RUNNING", "ENDED") or end_t is None or now() > end_t + ANSWER_GRACE_S:
            raise Refused(409, "CLOSED", "answers are not being accepted")
        pk = b64d(st["pk"])
        accepted = 0
        nq = len(self.paper["questions"])
        for ev in b.get("events", [])[:500]:
            if ev.get("seq", 0) <= sess["seq"]:
                continue  # already have it (retransmission after a network blip)
            if ev["seq"] > sess["seq"] + 1:
                # The master is behind (e.g. restarted); the station re-sends from its signed journal.
                raise Refused(409, "GAP", "answers missing - resend from journal", seq=sess["seq"], head=sess["head"])
            if ev["prev"] != sess["head"] or ev["roll"] != sess["roll"] or ev["node"] != st["node_id"] or ev["exam"] != ex["exam_id"]:
                self._alert("HIGH", "ANSWER_CHAIN_BROKEN", f"{st['seat']}: answer sequence broken for {sess['roll']}", seat=st["seat"])
                raise Refused(409, "CHAIN", "answer chain broken")
            if not P.ed25519_verify(pk, answer_message(ev), b64d(ev["sig"])):
                self._alert("CRITICAL", "ANSWER_FORGED", f"{st['seat']}: answer with invalid station signature", seat=st["seat"])
                raise Refused(403, "SIGNATURE", "answer signature invalid")
            if not (1 <= int(ev["q"]) <= nq) or (ev["opt"] is not None and not (0 <= int(ev["opt"]) < 8)):
                raise Refused(400, "RANGE", "question or option out of range")
            if ev["t"] > end_t + 2:
                continue  # recorded after time was up (station clock is synced to the master at every heartbeat)
            q = str(ev["q"])
            if ev["opt"] is None:
                sess["answers"].pop(q, None)
            else:
                sess["answers"][q] = int(ev["opt"])
            sess["events"].append(ev)
            sess["seq"], sess["head"] = ev["seq"], sha256(answer_message(ev)).hex()
            self.ledger.append("ANSWER", ev, durable=True)  # on disk before the station is told it was accepted
            accepted += 1
        return {"accepted": accepted, "seq": sess["seq"], "head": sess["head"], "remaining_s": self.remaining(sess["roll"]), "state": ex["state"]}

    def _n_submit(self, st, b):
        sess = self._sess(st, b.get("roll"))
        if not sess["submitted_at"]:
            sess["submitted_at"] = now()
            code = receipt_code(self.st["exam"]["exam_id"], sess["roll"], sess["seq"], sess["head"])
            self.ledger.append("RESPONSES_SUBMITTED", {"roll": sess["roll"], "seat": st["seat"], "answered": len(sess["answers"]), "head": sess["head"], "receipt": code})
        return {"submitted_at": sess["submitted_at"], "answered": len(sess["answers"]),
                "receipt": receipt_code(self.st["exam"]["exam_id"], sess["roll"], sess["seq"], sess["head"])}

    # ------------------------------------------------------------------ console view
    def view(self, token: str | None = None) -> dict:
        with self.lock:
            unlocked = bool(self.admin_token) and bool(token) and hmac.compare_digest(token, self.admin_token)
            base = {"initialised": self.initialised(), "unlocked": unlocked, "usb_found": [str(p) for p in V.find_usb_keys()],
                    "running": self.signer is not None, "server_time": now()}
            if not unlocked:
                return base
            s = self.vault.secrets
            ex = self.st["exam"]
            total = len(self.paper["questions"]) if self.paper else None
            stations = []
            for v in sorted(self.st["stations"].values(), key=lambda x: (x["status"] != "PENDING", x["seat"] or "zz", x["node_id"])):
                sess = self.st["sessions"].get(v.get("candidate") or "")
                stations.append({**{k: v.get(k) for k in ("node_id", "status", "seat", "hostname", "ip", "code", "online", "last_seen", "lockdown", "findings")},
                                 "candidate": {"roll": sess["roll"], "name": sess["name"], "answered": len(sess["answers"]), "submitted": bool(sess["submitted_at"]),
                                               "receipt": receipt_code(ex["exam_id"], sess["roll"], sess["seq"], sess["head"]) if sess["submitted_at"] else None} if sess else None,
                                 "pending_commands": len(v.get("commands", []))})
            return {**base, "lab": {"id": s["lab_id"], "name": s["lab_name"], "fingerprint": self.cert_fp, "master_pk": b64e(self.signer.public),
                                    "port": self.node_port, "usb": str(self.usb_file)},
                    "centre": {k: s["centre"][k] for k in ("centre_id", "code", "ed25519_pk")} if s.get("centre") else None,
                    "central": {"url": s["central"]["url"], "username": s["central"]["username"]} if s.get("central") else None,
                    "exam": ({k: ex[k] for k in ("exam_id", "code", "title", "paper_id", "release_epoch", "not_after", "package_hash", "state", "duration_s",
                                                  "started_at", "ended_at", "source", "extensions")} | {"released": bool(ex["token"]), "remaining_s": self.remaining(), "total": total}) if ex else None,
                    "roster": {"candidates": len(self.st["roster"]), "signed_in": len(self.st["sessions"]),
                               "submitted": sum(1 for x in self.st["sessions"].values() if x["submitted_at"])},
                    "pairing_open": self.st["pairing_open"], "stations": stations, "alerts": self.st["alerts"][:60],
                    "ledger": {"seq": self.ledger.seq, "head": self.ledger.head}}


def _raise(status, code, msg=""):
    raise Refused(status, code, msg)


# ------------------------------------------------------------------ HTTP plumbing
class _Base(BaseHTTPRequestHandler):
    server_version = "GhostPaperLab"
    sys_version = ""

    def log_message(self, *a):
        pass

    def _send(self, code: int, obj, ctype="application/json"):
        data = obj if isinstance(obj, bytes) else json.dumps(obj).encode()
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.end_headers()
        self.wfile.write(data)

    def _body(self) -> bytes:
        n = int(self.headers.get("Content-Length") or 0)
        if n > 8 * 1024 * 1024:
            raise Refused(413, "TOO_LARGE")
        return self.rfile.read(n) if n else b""


def _admin_handler(m: Master):
    class H(_Base):
        def do_GET(self):
            p = urlparse(self.path).path
            if p in ("/", "/index.html"):
                return self._send(200, (WEB / "master.html").read_bytes(), "text/html; charset=utf-8")
            if p == "/api/state":
                return self._send(200, m.view(self.headers.get("X-GP-Admin")))
            if p == "/api/ledger":
                try:
                    m._need_admin(self.headers.get("X-GP-Admin"))
                except Refused as e:
                    return self._send(e.status, {"code": e.code, "error": str(e)})
                ents = m.ledger.entries()
                return self._send(200, {"verify": L.verify(ents), "entries": ents[-200:][::-1]})
            self._send(404, {"error": "not found"})

        def do_POST(self):
            p = urlparse(self.path).path
            # Same-origin only: browsers send Origin on POST; anything else is a cross-site request.
            if self.headers.get("Origin") not in (None, f"http://127.0.0.1:{m.admin_port}", f"http://localhost:{m.admin_port}"):
                return self._send(403, {"error": "cross-origin request refused"})
            try:
                b = json.loads(self._body() or b"{}")
                if p == "/api/unlock":
                    return self._send(200, {"token": m.unlock(b.get("passphrase", ""), b.get("usb"))})
                m._need_admin(self.headers.get("X-GP-Admin"))
                if p == "/api/lock":
                    m.lock_console("operator locked the console")
                    return self._send(200, {"ok": True})
                return self._send(200, m.admin(p.removeprefix("/api/"), b))
            except Refused as e:
                self._send(e.status, {"code": e.code, "error": str(e)})
            except (KeyError, ValueError, TypeError) as e:
                self._send(400, {"code": "BAD_REQUEST", "error": f"bad request: {e}"})
    return H


def _node_handler(m: Master):
    class H(_Base):
        def do_POST(self):
            p = urlparse(self.path).path
            try:
                raw = self._body()
                b = json.loads(raw or b"{}")
                ip = self.client_address[0]
                if p == "/node/pair":
                    if not net.verify_request(b64d(b["pk"]), "POST", p, self.headers, raw, m.guard):
                        raise Refused(401, "SIGNATURE", "pairing request not signed by the presented key")
                    return self._send(200, m.pair(b, ip))
                node_id = self.headers.get("X-GP-Node", "")
                st = m.st["stations"].get(node_id)
                if not st or not net.verify_request(b64d(st["pk"]), "POST", p, self.headers, raw, m.guard):
                    raise Refused(401, "SIGNATURE", "request signature invalid or replayed")
                return self._send(200, m.node(p.removeprefix("/node/"), node_id, b, ip))
            except Refused as e:
                self._send(e.status, {"code": e.code, "error": str(e), **e.extra})
            except (KeyError, ValueError, TypeError) as e:
                self._send(400, {"code": "BAD_REQUEST", "error": f"bad request: {e}"})
    return H


def serve(ddir: Path, admin_port=ADMIN_PORT, node_port=NODE_API_PORT, beacon=True, open_browser=False) -> Master:
    m = Master(ddir, admin_port, node_port, beacon)
    srv = ThreadingHTTPServer(("127.0.0.1", admin_port), _admin_handler(m))
    srv.daemon_threads = True
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    m.admin_srv = srv
    Log.info(f"Ghost Paper lab master console: http://127.0.0.1:{admin_port}")
    if open_browser and (os.environ.get("DISPLAY") or os.environ.get("WAYLAND_DISPLAY")):
        import subprocess
        subprocess.Popen(["xdg-open", f"http://127.0.0.1:{admin_port}"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    return m


def init(ddir: Path, usb_dir: Path, passphrase: str, lab_name: str, centre_keyfile: dict | None = None, portable: bool = False) -> dict:
    ddir = Path(ddir)
    ddir.mkdir(parents=True, exist_ok=True)
    os.chmod(ddir, 0o700)
    cert, key = net.make_tls_identity(lab_name)
    secrets = {"lab_id": b64e(P.random_bytes(9)), "lab_name": lab_name, "master_sk": b64e(P.SigningKey.generate().sk), "data_key": b64e(P.random_bytes(32)),
               "tls_cert": cert, "tls_key": key, "centre": None, "central": None}
    if centre_keyfile:
        k = centre_keyfile
        secrets["centre"] = {"centre_id": int(k["centre_id"]), "code": k.get("id", ""), **{x: k[x] for x in ("ed25519_sk", "ed25519_pk", "x25519_sk", "x25519_pk")}}
    h = V.create(ddir / "vault.json", Path(usb_dir), passphrase, secrets["lab_id"], secrets, portable=portable)
    L.Ledger(ddir / "ledger.jsonl").append("LAB_INITIALISED", {"lab_id": secrets["lab_id"], "lab_name": lab_name, "usb_id": h["usb_id"],
                                                               "tls_fingerprint": net.cert_fingerprint(cert)})
    return {"lab_id": secrets["lab_id"], "usb_id": h["usb_id"], "fingerprint": net.cert_fingerprint(cert)}


def wait_forever(m: Master):
    try:
        while True:
            time.sleep(3600)
    except KeyboardInterrupt:
        m.stop.set()
        with m.lock:
            if m.data_key:
                m._save()
