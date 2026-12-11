"""Exam station agent (systemd service, root) + the candidate's local exam screen (127.0.0.1:7702).

Every answer is signed with this station's Ed25519 key, chained to the previous answer, written to a
local journal first (survives a cable pull or reboot) and then sent to the master. The master can ask a
station to do only three things: apply lockdown, revert lockdown, show a message. There is no remote
command execution.
"""
from __future__ import annotations

import json
import socket
import threading
import time
from http.server import ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlparse

from . import integrity, lockdown, net
from .common import BEACON_PORT, KIOSK_PORT, NODE_API_PORT, WEB, Log, P, answer_message, receipt_code, b64d, b64e, now, pairing_code, read_json, sha256, write_private
from .master import _Base

HEARTBEAT_S = 3


class Node:
    def __init__(self, ddir: Path, master: str | None = None, kiosk_port: int = KIOSK_PORT, listen_beacons: bool = True):
        self.ddir = Path(ddir)
        k = read_json(self.ddir / "node.json")
        if not k:
            k = {"ed25519_sk": b64e(P.SigningKey.generate().sk)}
            write_private(self.ddir / "node.json", json.dumps(k))
        self.key = P.SigningKey(b64d(k["ed25519_sk"]))
        self.node_id = sha256(self.key.public).hex()[:12]
        self.pair = read_json(self.ddir / "pair.json")  # pinned master after approval
        self.candidates: dict[str, dict] = {}  # discovered masters by master_pk
        self.manual = master
        self.kiosk_port = kiosk_port
        self.lock = threading.RLock()
        self.stop = threading.Event()
        self.status = {"phase": "SEARCHING", "connected": False}
        self.offset = 0
        self.acked = read_json(self.ddir / "acked.json", {"n": 0})["n"]
        self.message = None
        self.session: dict | None = None  # {roll, name, exam, seq, head}
        self.outbox: list[dict] = []
        self.deadline: float | None = None  # monotonic time this candidate's clock reaches zero
        self.monitor = integrity.Monitor({NODE_API_PORT, KIOSK_PORT})
        self.listen_beacons = listen_beacons
        if lockdown.status(self.ddir)["applied"]:
            self.monitor.rebaseline(integrity.firewall_digest())

    # ------------------------------------------------------------------ master link
    def _target(self) -> dict | None:
        if self.pair:
            return self.pair
        if self.manual:
            host, _, port = self.manual.partition(":")
            port = int(port or NODE_API_PORT)
            if "manual" not in self.candidates:
                try:
                    fp = net.PinnedClient(host, port, None).peer_fingerprint()
                    self.candidates["manual"] = {"host": host, "port": port, "fp": fp, "master_pk": None, "name": host}
                except OSError:
                    return None
            return self.candidates["manual"]
        return next(iter(self.candidates.values()), None)

    def _client(self, t: dict) -> net.PinnedClient:
        return net.PinnedClient(t["host"], t["port"], t["fp"], self.key, self.node_id)

    def on_beacon(self, b: dict, ip: str):
        with self.lock:
            c = {"host": ip, "port": b["port"], "fp": b["fp"], "master_pk": b["master_pk"], "name": b["name"], "lab_id": b["lab_id"]}
            if self.pair:
                if b["master_pk"] == self.pair["master_pk"] and b["fp"] == self.pair["fp"] and ip != self.pair["host"]:
                    self.pair["host"] = ip  # master got a new DHCP address: same identity, new place
                    write_private(self.ddir / "pair.json", json.dumps(self.pair))
                    lockdown.set_master_ips(self.ddir, [ip])
                return
            self.candidates[b["master_pk"]] = c

    def call(self, path: str, body: dict) -> tuple[int, dict]:
        t = self._target()
        if not t:
            return 503, {"code": "NO_MASTER", "error": "lab master not found on the network"}
        try:
            return self._client(t).call("POST", path, body)
        except OSError as e:
            self.status["connected"] = False
            return 503, {"code": "OFFLINE", "error": f"cannot reach the lab master ({e.__class__.__name__})"}

    def _pair_step(self):
        t = self._target()
        if not t:
            self.status = {"phase": "SEARCHING", "connected": False}
            return
        body = {"pk": b64e(self.key.public), "hostname": socket.gethostname()}
        try:
            st, r = net.PinnedClient(t["host"], t["port"], t["fp"], self.key, self.node_id).call("POST", "/node/pair", body)
        except OSError:
            self.status = {"phase": "SEARCHING", "connected": False}
            return
        if st != 200:
            self.status = {"phase": "PAIRING_REFUSED", "connected": True, "error": r.get("error")}
            return
        if t.get("master_pk") and t["master_pk"] != r["master_pk"]:
            self.status = {"phase": "PAIRING_REFUSED", "connected": True, "error": "master identity differs from its beacon"}
            return
        t["master_pk"] = r["master_pk"]
        # The code is computed HERE from the certificate this station actually saw; an impostor in the
        # middle presents a different certificate, so the code on its screen will not match the master's.
        code = pairing_code(b64d(r["master_pk"]), t["fp"], self.key.public)
        if r["status"] == "APPROVED":
            self.pair = {**t, "lab_name": r["lab_name"]}
            write_private(self.ddir / "pair.json", json.dumps(self.pair))
            Log.info(f"paired with lab master {r['lab_name']} as seat {r['seat']}")
        self.status = {"phase": "PENDING", "connected": True, "code": code, "lab_name": r["lab_name"], "master": t["host"]}

    def _heartbeat(self):
        findings = self.monitor.scan()
        ld = lockdown.status(self.ddir)
        st, r = self.call("/node/heartbeat", {"findings": findings, "lockdown": ld["state"], "lockdown_failed": ld["failed"][:5], "acked": self.acked})
        if st != 200:
            self.status.update(connected=False, error=r.get("error"))
            if r.get("code") == "NOT_APPROVED":
                self.pair = None
                (self.ddir / "pair.json").unlink(missing_ok=True)
            return
        self.offset = r["server_time"] - now()
        for c in r["commands"]:
            if c["id"] <= self.acked:
                continue
            self._command(c)
            self.acked = c["id"]
            write_private(self.ddir / "acked.json", json.dumps({"n": self.acked}))
        with self.lock:
            self.status = {"phase": "READY", "connected": True, "seat": r["seat"], "lab_name": r["lab_name"], "exam": r["exam"],
                           "lockdown": ld["state"], "findings": [f["code"] for f in findings]}
            self._set_deadline(r["exam"].get("remaining_s"))
            if self.session and r.get("candidate") is None:
                self.session = None  # invigilator moved the candidate to another station
        self._flush()

    def _command(self, c: dict):
        Log.info("master command", c["type"])
        try:
            if c["type"] == "LOCKDOWN_APPLY" and not lockdown.status(self.ddir)["applied"]:
                lockdown.apply(self.ddir, [self.pair["host"]] if self.pair else [], keep_wifi=bool(read_json(self.ddir / "config.json", {}).get("keep_wifi")))
                self.monitor.rebaseline(integrity.firewall_digest())
            elif c["type"] == "LOCKDOWN_REVERT":
                lockdown.revert(self.ddir)
                self.monitor.rebaseline(None)
            elif c["type"] == "MESSAGE":
                self.message = {"text": c.get("text", ""), "t": now()}
        except (OSError, RuntimeError) as e:
            Log.info("command failed:", e)

    def loop(self):
        while not self.stop.is_set():
            try:
                if self.pair:
                    self._heartbeat()
                else:
                    self._pair_step()
            except Exception as e:  # keep the station alive whatever happens; report on next beat
                Log.info("heartbeat error:", repr(e))
            self.stop.wait(HEARTBEAT_S)

    # ------------------------------------------------------------------ candidate actions
    def _journal(self) -> Path:
        s = self.session
        return self.ddir / f"journal-{s['exam']}-{s['roll']}.jsonl"

    def login(self, b: dict) -> tuple[int, dict]:
        st, r = self.call("/node/login", {"roll": b.get("roll", ""), "dob": b.get("dob", ""), "access_code": b.get("access_code", "")})
        if st != 200:
            return st, r
        exam = (self.status.get("exam") or {}).get("code", "exam")
        with self.lock:
            self.session = {"roll": r["roll"], "name": r["name"], "exam": exam, "seq": r["seq"], "head": r["head"], "submitted": r["submitted"]}
            # Resume: anything journalled locally beyond what the master has is re-sent.
            self.outbox = [e for e in self._read_journal() if e["seq"] > r["seq"]]
            if self.outbox:
                self.session["seq"], self.session["head"] = self.outbox[-1]["seq"], sha256(answer_message(self.outbox[-1])).hex()
        self._flush()
        return 200, {**r, "pending": len(self.outbox)}

    def _read_journal(self) -> list[dict]:
        p = self._journal()
        return [json.loads(x) for x in p.read_text().splitlines() if x.strip()] if p.exists() else []

    def paper(self) -> tuple[int, dict]:
        if not self.session:
            return 401, {"code": "NO_SESSION", "error": "sign in first"}
        st, r = self.call("/node/paper", {"roll": self.session["roll"]})
        if st == 200:
            for e in self.outbox:  # local answers not yet acknowledged are still the candidate's answers
                if e["opt"] is None:
                    r["answers"].pop(str(e["q"]), None)
                else:
                    r["answers"][str(e["q"])] = e["opt"]
        return st, r

    def answer(self, b: dict) -> tuple[int, dict]:
        with self.lock:
            s = self.session
            if not s:
                return 401, {"code": "NO_SESSION", "error": "sign in first"}
            if s.get("submitted"):
                return 409, {"code": "SUBMITTED", "error": "already submitted"}
            ex = self.status.get("exam") or {}
            if ex.get("state") != "RUNNING":
                return 409, {"code": ex.get("state", "CLOSED"), "error": "answers are not being accepted now"}
            if self._remaining() == 0:
                return 409, {"code": "TIME_UP", "error": "time is over"}
            ev = {"exam": ex.get("exam_id"), "roll": s["roll"], "seq": s["seq"] + 1, "q": int(b["q"]), "opt": None if b.get("opt") is None else int(b["opt"]),
                  "t": now() + self.offset, "prev": s["head"], "node": self.node_id}
            ev["sig"] = b64e(self.key.sign(answer_message(ev)))
            with open(self._journal(), "a") as f:
                f.write(json.dumps(ev) + "\n")
                f.flush()
            s["seq"], s["head"] = ev["seq"], sha256(answer_message(ev)).hex()
            self.outbox.append(ev)
        synced = self._flush()
        return 200, {"saved": True, "synced": synced, "pending": len(self.outbox)}

    def _flush(self) -> bool:
        with self.lock:
            if not self.session or not self.outbox:
                return True
            batch = list(self.outbox)
            roll = self.session["roll"]
        st, r = self.call("/node/answers", {"roll": roll, "events": batch})
        if st == 409 and r.get("code") == "GAP":
            with self.lock:  # master restarted behind us: replay our own signed journal from where it stands
                self.outbox = [e for e in self._read_journal() if e["seq"] > r["seq"]]
                batch = list(self.outbox)
            st, r = self.call("/node/answers", {"roll": roll, "events": batch})
        if st == 200:
            with self.lock:
                self.outbox = [e for e in self.outbox if e["seq"] > r["seq"]]
                self._set_deadline(r.get("remaining_s"))
            return not self.outbox
        return False

    def submit(self) -> tuple[int, dict]:
        if not self.session:
            return 401, {"code": "NO_SESSION", "error": "sign in first"}
        if not self._flush():
            return 503, {"code": "UNSYNCED", "error": "some answers are not yet with the lab master - check the network cable and try again"}
        st, r = self.call("/node/submit", {"roll": self.session["roll"]})
        if st == 200:
            self.session["submitted"] = True
        return st, r

    def _set_deadline(self, remaining):
        self.deadline = None if remaining is None else time.monotonic() + remaining

    def _remaining(self) -> int | None:
        ex = self.status.get("exam") or {}
        if self.deadline is None:
            return None
        if ex.get("state") == "PAUSED":
            return ex.get("remaining_s")
        return max(0, int(round(self.deadline - time.monotonic())))

    def export_journal(self, out: Path) -> dict:
        """Copy this station's signed answer journals (recovery copy if the master's export is lost)."""
        out = Path(out)
        out.mkdir(parents=True, exist_ok=True)
        files = sorted(self.ddir.glob("journal-*.jsonl"))
        name = f"station-{self.node_id}"
        for f in files:
            (out / f"{name}-{f.name}").write_bytes(f.read_bytes())
        (out / f"{name}.pub.json").write_text(json.dumps({"node_id": self.node_id, "ed25519_pk": b64e(self.key.public)}))
        return {"node_id": self.node_id, "journals": len(files), "dir": str(out)}

    def view(self) -> dict:
        with self.lock:
            s = dict(self.status)
            if s.get("exam"):
                s["exam"] = {**s["exam"], "remaining_s": self._remaining()}
            return {**s, "node_id": self.node_id, "message": self.message, "pending": len(self.outbox), "server_offset": self.offset,
                    "session": {**{k: self.session[k] for k in ("roll", "name", "submitted")},
                                # computed here from this station's own chain, only once every answer is with the master
                                "receipt": receipt_code((s.get("exam") or {}).get("exam_id"), self.session["roll"], self.session["seq"], self.session["head"])
                                if not self.outbox and (self.session["submitted"] or (s.get("exam") or {}).get("state") == "ENDED" or (s.get("exam") or {}).get("remaining_s") == 0) else None}
                    if self.session else None}


def _kiosk_handler(n: Node):
    class H(_Base):
        def _local_only(self) -> bool:
            if self.client_address[0] != "127.0.0.1":
                self._send(403, {"error": "local exam screen only"})
                return False
            return True

        def do_GET(self):
            if not self._local_only():
                return
            p = urlparse(self.path).path
            if p in ("/", "/index.html"):
                return self._send(200, (WEB / "node.html").read_bytes(), "text/html; charset=utf-8")
            if p == "/api/status":
                return self._send(200, n.view())
            self._send(404, {"error": "not found"})

        def do_POST(self):
            if not self._local_only():
                return
            if self.headers.get("Origin") not in (None, f"http://127.0.0.1:{n.kiosk_port}"):
                return self._send(403, {"error": "cross-origin request refused"})
            p = urlparse(self.path).path
            try:
                b = json.loads(self._body() or b"{}")
            except ValueError:
                return self._send(400, {"error": "bad json"})
            fn = {"/api/login": lambda: n.login(b), "/api/paper": n.paper, "/api/answer": lambda: n.answer(b), "/api/submit": n.submit}.get(p)
            if not fn:
                return self._send(404, {"error": "not found"})
            st, r = fn()
            self._send(st, r)
    return H


def serve(ddir: Path, master: str | None = None, kiosk_port: int = KIOSK_PORT, beacons: bool = True) -> Node:
    n = Node(ddir, master, kiosk_port, beacons)
    if beacons:
        threading.Thread(target=net.listen_beacons, args=(n.on_beacon, n.stop, BEACON_PORT), daemon=True).start()
    threading.Thread(target=n.loop, daemon=True).start()
    srv = ThreadingHTTPServer(("127.0.0.1", kiosk_port), _kiosk_handler(n))
    srv.daemon_threads = True
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    n.kiosk_srv = srv
    Log.info(f"station {n.node_id}: exam screen http://127.0.0.1:{kiosk_port}")
    return n


def wait_forever(n: Node):
    try:
        while True:
            time.sleep(3600)
    except KeyboardInterrupt:
        n.stop.set()
