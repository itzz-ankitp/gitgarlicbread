"""Ghost Paper attacker toolkit - live attack demonstrations against YOUR OWN demo installation.

It bypasses the website and talks to the server / lab network directly, the way an insider or an
intruder would. Every result printed is what the system actually answered; nothing is scripted.
Only use it against your own Ghost Paper demo stack and lab machines.

    cd backend && env -u PYTHONPATH .venv/bin/python scripts/attacker.py --help
    ... attacker.py before-t                      # every "get the paper early" attack, run before time T
    ... attacker.py forge-sms                     # fake SMS release code
    ... attacker.py rogue-station --lab 127.0.0.1 # plug a fake exam PC into the CBT lab
    ... attacker.py scan --host 10.42.0.23        # probe an exam PC from the network (run again after lockdown)
    ... attacker.py guess-passphrase              # stolen pendrive: guess the lab passphrase (locks the console 5 min)
"""
from __future__ import annotations

import argparse
import http.cookiejar
import json
import socket
import sys
import urllib.error
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "backend"))
sys.path.insert(0, str(ROOT / "lab"))

from ghostpaper.crypto import primitives as P  # noqa: E402
from ghostpaper.crypto import protocol as proto  # noqa: E402

PW = "ghostpaper-demo"
RED, GRN, YEL, DIM, END = "\033[31m", "\033[32m", "\033[33m", "\033[2m", "\033[0m"
RESULTS: list[tuple[str, bool]] = []


def attempt(name: str):
    print(f"\n{YEL}▶ ATTACK{END} {name}")


def outcome(blocked: bool, detail: str):
    RESULTS.append((detail, blocked))
    print(f"  {GRN + 'BLOCKED ' if blocked else RED + 'SUCCEEDED (vulnerability!) '}{END}{detail}")


def http_outcome(st: int, r: dict):
    """A refusal only counts if the server understood the request; a malformed request proves nothing."""
    if st in (400, 422):
        RESULTS.append(("inconclusive", False))
        print(f"  {YEL}INCONCLUSIVE{END} the attack request itself was malformed ({st}: {why(r)[:120]}) - not counted as blocked")
    else:
        outcome(st >= 400, f"server answered {st}: {why(r)}")


class Client:
    def __init__(self, base: str):
        self.base, self.csrf = base.rstrip("/"), ""
        self.op = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()))

    def call(self, method: str, path: str, body=None) -> tuple[int, dict]:
        req = urllib.request.Request(self.base + path, method=method, data=None if body is None else json.dumps(body).encode(),
                                     headers={"Content-Type": "application/json", **({"X-CSRF-Token": self.csrf} if self.csrf else {})})
        try:
            with self.op.open(req, timeout=30) as r:
                return r.status, json.loads(r.read() or b"{}")
        except urllib.error.HTTPError as e:
            try:
                return e.code, json.loads(e.read() or b"{}")
            except ValueError:
                return e.code, {}

    def login(self, user: str) -> "Client":
        st, r = self.call("POST", "/api/auth/login", {"username": user, "password": PW})
        if st != 200:
            sys.exit(f"cannot sign in as {user} ({st}) - is ./dev.sh running and seeded?")
        self.csrf = r["csrf"]
        return self


def why(r: dict) -> str:
    d = r.get("detail", r.get("error", r))
    return d if isinstance(d, str) else json.dumps(d)[:160]


def live_exam(srv: str) -> dict:
    st, exams = Client(srv).login("admin").call("GET", "/api/admin/exams")
    sealed = [e for e in exams if e.get("status") == "SEALED"] or exams
    if not sealed:
        sys.exit("no examination found - run ./dev.sh seed 15 first")
    return sealed[0]


def key(keys: Path, centre: str) -> dict:
    return json.loads((keys / "centres" / f"{centre}.json").read_text())


# ------------------------------------------------------------------ attacks on the national system
def before_t(a):
    ex = live_exam(a.server)
    import time
    left = ex["release_epoch"] - int(time.time())
    print(f"{DIM}target: {ex['code']} · status {ex['status']} · time T {'in ' + str(left // 60) + ' min ' + str(left % 60) + ' s' if left > 0 else 'has passed'}{END}")

    attempt("Corrupt administrator forces the release before T (direct API call, bypassing the website)")
    st, r = Client(a.server).login("admin").call("POST", f"/api/admin/exams/{ex['id']}/execute")
    http_outcome(st, r)

    attempt("Corrupt administrator asks for the question content of the sealed papers")
    st, r = Client(a.server).login("admin").call("GET", f"/api/admin/exams/{ex['id']}/papers")
    leaked = st == 200 and any("stem" in json.dumps(p) or "questions" in p for p in (r if isinstance(r, list) else []))
    outcome(not leaked, f"server answered {st}: {'question text returned!' if leaked else 'only difficulty statistics, no question text'}")

    attempt("Centre insider with the real device key requests the release token early")
    c = Client(a.server).login(a.centre_user)
    st, ch = c.call("GET", f"/api/centre/challenge?exam_id={ex['id']}")
    sig = P.SigningKey(P.b64d(key(a.keys, a.centre)["ed25519_sk"])).sign(ch["message"].encode())
    st, r = c.call("POST", f"/api/centre/exams/{ex['id']}/token", {"challenge": ch["challenge"], "signature": P.b64e(sig)})
    http_outcome(st, r)

    attempt("Centre insider downloads the encrypted package and tries to decrypt it with the device key alone")
    st, pk = c.call("GET", f"/api/centre/exams/{ex['id']}/package")
    pkg = proto.Package.from_json(pk["package"])
    k = key(a.keys, a.centre)
    fake = proto.ReleaseToken(pkg.header["exam_id"], pkg.header["centre_id"], pkg.header["epoch"], pkg.header["not_after"], b"\0" * 4, 0b11111,
                              P.random_bytes(32), P.random_bytes(32), P.random_bytes(64))
    try:
        proto.unlock_package(fake, pkg, P.b64d(k["x25519_sk"]), pkg.header["centre_id"], int(time.time()))
        outcome(False, "paper decrypted!")
    except proto.UnlockError as e:
        outcome(True, f"cannot open: {e.code} - the key also needs the trustees' release and the time-beacon secret for T")

    attempt("Replay: the same signed challenge sent a second time")
    st, r = c.call("POST", f"/api/centre/exams/{ex['id']}/token", {"challenge": ch["challenge"], "signature": P.b64e(sig)})
    http_outcome(st, r)

    attempt("Investigator tries to obtain the sealed exam's papers (generate a 'leak' from it) before release")
    inv = Client(a.server).login("investigator")
    st, case = inv.call("POST", "/api/investigator/cases", {"title": "pre-T fishing", "exam_id": ex["id"]})
    if st < 300:
        st, r = inv.call("POST", f"/api/investigator/cases/{case['id']}/simulate", {"exam_id": ex["id"], "scenario": "single"})
        http_outcome(st, r)
    else:
        http_outcome(st, case)
    print(f"\n{DIM}Every refusal above is now in the audit ledger (website -> Audit ledger).{END}")


def forge_sms(a):
    import time
    ex = live_exam(a.server)
    c = Client(a.server).login(a.centre_user)
    st, pk = c.call("GET", f"/api/centre/exams/{ex['id']}/package")
    pkg = proto.Package.from_json(pk["package"])
    k = key(a.keys, a.centre)
    attempt("Forge an SMS release code: correct format and length, signed with the attacker's own key")
    h = pkg.header
    t = proto.ReleaseToken(h["exam_id"], h["centre_id"], h["epoch"], h["not_after"], P.random_bytes(4), 0b00111, P.random_bytes(32), P.random_bytes(32))
    t.signature = P.SigningKey.generate().sign(proto.TOKEN_SIG_DOMAIN + t.body())
    code = t.encode_text()
    print(f"  forged code ({len(code)} chars): {code[:40]}…")
    try:
        proto.unlock_package(proto.ReleaseToken.decode_text(code), pkg, P.b64d(k["x25519_sk"]), h["centre_id"], int(time.time()))
        outcome(False, "paper decrypted with a forged code!")
    except proto.UnlockError as e:
        outcome(True, f"refused: {e.code} - {e}")
    print(f"{DIM}Paste the forged code into the centre terminal's 'SMS code' box or the lab console's 'Enter SMS code' to see the same refusal on screen:{END}\n{code}")


# ------------------------------------------------------------------ attacks on the CBT lab network
def rogue_station(a):
    from ghostpaper_lab import net
    from ghostpaper_lab.common import pairing_code

    attempt(f"Plug a fake exam PC into the lab network and join the lab master at {a.lab}:7701")
    me = P.SigningKey.generate()
    node_id = P.sha256(me.public).hex()[:12]
    fp = net.PinnedClient(a.lab, 7701, None).peer_fingerprint()
    cl = net.PinnedClient(a.lab, 7701, fp, me, node_id)
    st, r = cl.call("POST", "/node/pair", {"pk": P.b64e(me.public), "hostname": "rogue-laptop"})
    if st != 200:
        outcome(True, f"pairing refused {st}: {why(r)}")
        return
    code = pairing_code(P.b64d(r["master_pk"]), fp, me.public)
    print(f"  it appears on the console as a NEW STATION with code {code} - no exam PC shows that code, so the invigilator does not approve it")
    attempt("Fake PC signs a candidate in / requests the paper without approval")
    st, r = cl.call("POST", "/node/login", {"roll": "NEET27001", "dob": "14-03-2008"})
    http_outcome(st, r)
    st, r = cl.call("POST", "/node/paper", {"roll": "NEET27001"})
    http_outcome(st, r)
    attempt("Fake PC impersonates an approved station (uses its station id, but cannot sign with its key)")
    st0, s = net.PinnedClient(a.lab, 7701, fp).call("POST", "/node/heartbeat", {})
    outcome(st0 >= 400, f"unsigned request refused {st0}: {why(s)}")


def scan(a):
    attempt(f"Probe the exam PC {a.host} from the network (remote desktop, SSH, web, the exam screen)")
    ports = {22: "SSH", 3389: "remote desktop (RDP)", 5900: "VNC", 7070: "AnyDesk", 5938: "TeamViewer", 80: "web", 443: "web (TLS)", 7702: "exam screen"}
    for p, name in ports.items():
        s = socket.socket()
        s.settimeout(2)
        try:
            s.connect((a.host, p))
            res, blocked = "OPEN", False
        except socket.timeout:
            res, blocked = "no answer (dropped by firewall)", True
        except ConnectionRefusedError:
            res, blocked = "refused (nothing listening)", True
        except OSError as e:
            res, blocked = f"unreachable ({e.strerror})", True
        finally:
            s.close()
        print(f"  port {p:<5} {name:<24} {(GRN if blocked else RED) + res + END}")
        RESULTS.append((f"{a.host}:{p}", blocked))
    print(f"{DIM}Run this once before 'Lock down all' and once after: after lockdown everything is dropped.{END}")


def guess_passphrase(a):
    attempt("Stolen pendrive: guess the lab console passphrase (lab console must be running on this machine)")
    for i, guess in enumerate(["password123456", "ghostpaper2027", "lab1lab1lab1", "admin@12345678", "neet2027neet", "123456789012"], 1):
        req = urllib.request.Request(a.console.rstrip("/") + "/api/unlock", method="POST", data=json.dumps({"passphrase": guess}).encode(),
                                     headers={"Content-Type": "application/json"})
        try:
            with urllib.request.urlopen(req, timeout=60) as r:
                outcome(False, f"guess {i} '{guess}' UNLOCKED the console")
                return
        except urllib.error.HTTPError as e:
            r = json.loads(e.read() or b"{}")
            print(f"  guess {i} '{guess}': {e.code} {r.get('code')} - {r.get('error')}")
            if r.get("code") == "LOCKED_OUT":
                outcome(True, "after 5 wrong guesses unlocking is locked for 5 minutes (even the right passphrase waits)")
                return
        except OSError:
            sys.exit(f"lab console not running at {a.console}")
    outcome(True, "no guess worked")


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--server", default="http://127.0.0.1:8000", help="Ghost Paper API")
    ap.add_argument("--keys", type=Path, default=ROOT / "backend/data/demo_keys", help="demo key folder (stands in for a stolen device)")
    ap.add_argument("--centre", default="C001")
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("before-t", help="all 'get the paper before T' attacks")
    sub.add_parser("forge-sms", help="forge an SMS release code")
    rs = sub.add_parser("rogue-station", help="fake exam PC joins the CBT lab")
    rs.add_argument("--lab", default="127.0.0.1", help="lab master address")
    sc = sub.add_parser("scan", help="probe an exam PC from the network")
    sc.add_argument("--host", required=True)
    gp = sub.add_parser("guess-passphrase", help="stolen pendrive: passphrase guessing (locks the console for 5 minutes)")
    gp.add_argument("--console", default="http://127.0.0.1:7700")
    a = ap.parse_args()
    a.centre_user = f"centre-{a.centre.lower()}"
    {"before-t": before_t, "forge-sms": forge_sms, "rogue-station": rogue_station, "scan": scan, "guess-passphrase": guess_passphrase}[a.cmd](a)
    b = sum(1 for _, ok in RESULTS if ok)
    print(f"\n{GRN if b == len(RESULTS) else RED}{b}/{len(RESULTS)} attempts blocked{END}")
    sys.exit(0 if b == len(RESULTS) else 1)


if __name__ == "__main__":
    main()
