"""Ubuntu 24.04 lab test: master + 3 stations + an outsider host on one Docker LAN, every machine running the
installed .deb packages. Exercises discovery, pairing, lockdown (real nftables), offline SMS release, the exam,
a cable pull, a master crash, a real remote-access process, the pendrive pull, export verification, package removal.

    python3 lab/e2e/run_e2e.py          (needs: docker, lab/e2e/fixture from test_make_fixture.py)
"""
from __future__ import annotations

import json
import subprocess
import sys
import time
from pathlib import Path

LAB = Path(__file__).resolve().parents[1]
FIX = LAB / "e2e/fixture"
OUT = LAB / "e2e/out"
IMG, NET = "gplab:24.04", "gplab-e2e"
PASS = "exam day passphrase 2027"
NODES = ["n1", "n2", "n3"]
RESULTS: list[tuple[str, bool, str]] = []


def sh(cmd, check=True, inp=None, timeout=180):
    r = subprocess.run(cmd, input=inp, capture_output=True, text=True, timeout=timeout)
    if check and r.returncode != 0:
        raise RuntimeError(f"{' '.join(cmd)}\n{r.stdout}\n{r.stderr}")
    return r.stdout.strip()


def dx(c, script, inp=None, check=True):
    return sh(["docker", "exec", "-i", c, "sh", "-c", script], check=check, inp=inp)


def check(name, ok, detail=""):
    RESULTS.append((name, bool(ok), detail))
    print(("PASS " if ok else "FAIL ") + name + (f"  - {detail}" if detail else ""), flush=True)
    return ok


ADMIN = r'''
import json, sys, urllib.request, urllib.error
B = "http://127.0.0.1:7700"
def call(m, p, b=None, t=None):
    req = urllib.request.Request(B + p, method=m, data=None if b is None else json.dumps(b).encode(),
                                 headers={"Content-Type": "application/json", **({"X-GP-Admin": t} if t else {})})
    try:
        with urllib.request.urlopen(req, timeout=90) as r: return [r.status, json.loads(r.read() or b"{}")]
    except urllib.error.HTTPError as e: return [e.code, json.loads(e.read() or b"{}")]
a = json.loads(sys.stdin.read())
st, r = call("POST", "/api/unlock", {"passphrase": a["pass"]})
out = [[st, r]]
for m, p, b in a["calls"]:
    out.append(call(m, p, b, r.get("token")))
print(json.dumps(out))
'''

KIOSK = r'''
import json, sys, urllib.request, urllib.error
a = json.loads(sys.stdin.read())
out = []
for m, p, b in a:
    req = urllib.request.Request("http://127.0.0.1:7702" + p, method=m, data=None if b is None else json.dumps(b).encode(), headers={"Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=30) as r: out.append([r.status, json.loads(r.read() or b"{}")])
    except urllib.error.HTTPError as e: out.append([e.code, json.loads(e.read() or b"{}")])
    except OSError as e: out.append([0, {"error": str(e)}])
print(json.dumps(out))
'''

PROBE = r'''
import socket, sys
h, p = sys.argv[1], int(sys.argv[2])
try:
    socket.create_connection((h, p), timeout=3).close(); print("open")
except OSError as e: print("blocked")
'''


def admin(*calls, pw=PASS):
    out = json.loads(dx("master", "python3 -I -c " + _q(ADMIN), json.dumps({"pass": pw, "calls": [list(c) + [None] * (3 - len(c)) if len(c) < 3 else list(c) for c in calls]})))
    return out


def kiosk(node, *calls):
    return json.loads(dx(node, "python3 -I -c " + _q(KIOSK), json.dumps([list(c) + [None] * (3 - len(c)) if len(c) < 3 else list(c) for c in calls])))


def state():
    return admin(("GET", "/api/state"))[1][1]


def probe(node, host, port):
    return dx(node, f"python3 -I -c {_q(PROBE)} {host} {port}")


def _q(s):
    return "'" + s.replace("'", "'\"'\"'") + "'"


def wait(pred, timeout=40, step=1.0, what=""):
    t = time.time() + timeout
    last = None
    while time.time() < t:
        last = pred()
        if last:
            return last
        time.sleep(step)
    raise TimeoutError(f"timed out: {what} (last={last})")


def ip_of(c):
    return sh(["docker", "inspect", "-f", "{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}", c])


def cleanup():
    for c in ["master", "outsider", *NODES]:
        sh(["docker", "rm", "-f", c], check=False)
    sh(["docker", "network", "rm", NET], check=False)


def main():
    OUT.mkdir(parents=True, exist_ok=True)
    print("building packages and image…", flush=True)
    sh([str(LAB / "packaging/build_deb.sh")])
    sh(["docker", "build", "-q", "-f", str(LAB / "e2e/Dockerfile"), "-t", IMG, str(LAB)], timeout=900)
    cleanup()
    usb = OUT / "usb"
    if usb.exists():  # files in it were written as root inside the container
        sh(["docker", "run", "--rm", "-v", f"{OUT}:/o", IMG, "rm", "-rf", "/o/usb"])
    usb.mkdir()
    sh(["docker", "network", "create", NET])
    sh(["docker", "run", "-d", "--name", "master", "--hostname", "lab-master", "--network", NET, "-v", f"{FIX}:/fixture:ro",
        "-v", f"{usb}:/media/admin/LABKEY", IMG, "sleep", "infinity"])
    sh(["docker", "run", "-d", "--name", "outsider", "--network", NET, IMG, "python3", "-m", "http.server", "8080"])
    for i, n in enumerate(NODES, 1):
        sh(["docker", "run", "-d", "--name", n, "--hostname", f"exam-pc-{i:02d}", "--network", NET, "--cap-add", "NET_ADMIN", IMG,
            "sh", "-c", "gp-lab-node run >/var/log/gp-node.log 2>&1"])
    mip, oip = ip_of("master"), ip_of("outsider")

    # ---- master: two-factor init from a "pendrive"
    out = dx("master", "gp-lab-master init --usb /media/admin/LABKEY --lab-name 'Physics Lab 2' --import-centre-key /fixture/C001.json", PASS + "\n")
    check("master init writes key file to pendrive", (usb / "ghostpaper-lab.usbkey").exists(), json.loads(out[: out.rindex("}") + 1])["fingerprint"][:16])
    raw = dx("master", "cat /media/admin/LABKEY/ghostpaper-lab.usbkey /root/.local/share/ghostpaper-lab/vault.json")
    check("key file on the pendrive is readable only by its owner (0600)", dx("master", "stat -c %a /media/admin/LABKEY/ghostpaper-lab.usbkey") == "600")
    check("neither the pendrive nor the vault contains the passphrase or keys in clear", PASS not in raw and "ed25519_sk" not in raw)
    dx("master", "nohup gp-lab-master run --no-browser >/var/log/gp-master.log 2>&1 &")
    time.sleep(2)
    r = admin(pw="wrong passphrase here")
    check("wrong passphrase refused", r[0][0] == 401 and r[0][1]["code"] == "BAD_PASSPHRASE")
    st = state()
    check("console unlocks with pendrive (auto-detected) + passphrase", st["unlocked"] and st["lab"]["usb"].startswith("/media/admin/LABKEY"))

    # ---- discovery + pairing by matching codes
    st = wait(lambda: (s := state()) and len([x for x in s["stations"] if x["status"] == "PENDING"]) == 3 and s, what="3 stations discovered")
    check("3 stations found the master by broadcast (no address configured)", True)
    ids = {}
    for i, n in enumerate(NODES, 1):
        v = wait(lambda: (k := kiosk(n, ("GET", "/api/status"))[0][1]).get("code") and k, what=f"{n} code")
        con = next(x for x in st["stations"] if x["node_id"] == v["node_id"])
        check(f"{n}: pairing code on station screen == code on console ({v['code']})", con["code"] == v["code"])
        ids[n] = v["node_id"]
        admin(("POST", "/api/station/approve", {"node_id": v["node_id"], "seat": f"A{i}"}))
    wait(lambda: all(kiosk(n, ("GET", "/api/status"))[0][1].get("phase") == "READY" for n in NODES), what="stations READY")
    check("all stations approved and reporting", True)

    # ---- lockdown with real nftables
    check("before lockdown: station can reach the outsider host", probe("n1", oip, 8080) == "open")
    admin(("POST", "/api/command", {"type": "LOCKDOWN_APPLY"}))
    st = wait(lambda: (s := state()) and all(x["lockdown"] in ("ON", "PARTIAL") for x in s["stations"]) and s, what="lockdown applied")
    tbl = dx("n1", "nft list table inet ghostpaper_lab")
    check("lockdown: nftables table installed on station", "policy drop" in tbl and mip in tbl)
    check("lockdown: station can still reach the master", probe("n1", mip, 7701) == "open")
    check("lockdown: station can NOT reach any other host (outsider, internet)", probe("n1", oip, 8080) == "blocked" and probe("n1", "1.1.1.1", 443) == "blocked")
    lds = {x["seat"]: x["lockdown"] for x in st["stations"]}
    partial = [a for a in st["alerts"] if a["code"] == "LOCKDOWN_PARTIAL"]
    check("lockdown honestly reported PARTIAL where container lacks udev/rfkill/systemd", all(v == "PARTIAL" for v in lds.values()) and len(partial) == 3,
          partial[0]["msg"][:90] if partial else "")
    check("lockdown: kiosk session, Firefox policy, USB rules written (GDM absent in container, so not touched)",
          "WebsiteFilter" in dx("n1", "cat /etc/firefox/policies/policies.json") and "gnome-kiosk-script" in dx("n1", "cat /var/lib/AccountsService/users/gp-candidate; ls /home/gp-candidate/.local/bin")
          and 'bInterfaceClass}=="08"' in dx("n1", "cat /etc/udev/rules.d/90-ghostpaper-lab-usb.rules"))

    # ---- roster, package, SMS release
    roster = "roll,name,dob,seat\nNEET27001,Asha Rao,14-03-2008,A1\nNEET27002,Ravi Kumar,2007-11-02,A2\nNEET27003,Meera Das,01-01-2008,A3\n"
    pkg = json.loads((FIX / "package_C001.json").read_text())
    r = admin(("POST", "/api/roster", {"csv": roster}), ("POST", "/api/package/import", {"file": pkg}),
              ("POST", "/api/exam/start", {"duration_min": 30}),
              ("POST", "/api/release/sms", {"code": (FIX / "sms_C002.txt").read_text()}),
              ("POST", "/api/release/sms", {"code": (FIX / "sms_C001.txt").read_text()[:60] + "AAAA" + (FIX / "sms_C001.txt").read_text()[64:]}))
    check("roster + encrypted package loaded", r[1][0] == 200 and r[2][0] == 200)
    check("exam cannot start before the paper is released", r[3][1].get("code") == "NOT_RELEASED")
    check("another centre's SMS code is refused", r[4][0] == 409, r[4][1].get("code"))
    check("a mistyped/forged SMS code is refused", r[5][0] in (400, 409), r[5][1].get("code"))
    r = admin(("POST", "/api/release/sms", {"code": (FIX / "sms_C001.txt").read_text()}), ("POST", "/api/exam/start", {"duration_min": 30}))
    check("genuine SMS code opens the paper (3-of-5 token verified offline)", r[1][0] == 200, str(state()["exam"]["total"]) + " questions")
    check("exam started", r[2][0] == 200)
    wait(lambda: all(kiosk(n, ("GET", "/api/status"))[0][1].get("exam", {}).get("state") == "RUNNING" for n in NODES), what="RUNNING on stations")

    # ---- candidates
    r = kiosk("n1", ("POST", "/api/login", {"roll": "NEET27002", "dob": "02-11-2007"}), ("POST", "/api/login", {"roll": "neet27001", "dob": "14-03-2008"}))
    check("candidate at the wrong seat refused", r[0][1].get("code") == "WRONG_SEAT")
    check("candidate signs in with roll number + DOB", r[1][0] == 200 and r[1][1]["name"] == "Asha Rao")
    bad = kiosk("n3", *[("POST", "/api/login", {"roll": "NEET27003", "dob": "01-01-2009"})] * 5)
    st = state()
    check("5 wrong DOBs lock the roll number and alert the invigilator", bad[-1][1].get("code") == "LOCKED" and any(a["code"] == "CANDIDATE_LOCKED" for a in st["alerts"]))
    admin(("POST", "/api/candidate/reset", {"roll": "NEET27003", "reason": "ID verified at desk"}))
    check("invigilator reset lets the candidate in", kiosk("n3", ("POST", "/api/login", {"roll": "NEET27003", "dob": "01-01-2008"}))[0][0] == 200)
    check("candidate 2 signs in (DD-MM-YYYY)", kiosk("n2", ("POST", "/api/login", {"roll": "NEET27002", "dob": "02-11-2007"}))[0][0] == 200)
    papers = {n: kiosk(n, ("POST", "/api/paper", {}))[0][1]["questions"] for n in NODES}
    check("each candidate sees the same questions in a different order", len({tuple(q["n"] for q in p) for p in papers.values()}) == 3 and
          len({tuple(sorted(q["n"] for q in p)) for p in papers.values()}) == 1)
    for n, k in (("n1", 10), ("n2", 3), ("n3", 6)):
        res = kiosk(n, *[("POST", "/api/answer", {"q": q["n"], "opt": q["options"][1]["i"]}) for q in papers[n][:k]])
        assert all(x[0] == 200 for x in res), res

    # ---- cable pull on n2
    sh(["docker", "network", "disconnect", NET, "n2"])
    res = kiosk("n2", *[("POST", "/api/answer", {"q": q["n"], "opt": q["options"][0]["i"]}) for q in papers["n2"][3:7]])
    check("cable pulled: answers still saved on the station", all(x[0] == 200 and x[1]["saved"] and not x[1]["synced"] for x in res), f"pending {res[-1][1]['pending']}")
    sh(["docker", "network", "connect", NET, "n2"])
    wait(lambda: kiosk("n2", ("GET", "/api/status"))[0][1]["pending"] == 0, what="n2 resync")
    a2 = next(s for s in state()["stations"] if s["seat"] == "A2")
    check("cable back: journalled answers reach the master", a2["candidate"]["answered"] == 7, f"{a2['candidate']['answered']} answered")

    # ---- master crash mid-exam
    dx("master", "pkill -f '[r]un.py master'", check=False)
    time.sleep(1)
    dx("master", "nohup gp-lab-master run --no-browser >>/var/log/gp-master.log 2>&1 &")
    time.sleep(2)
    st = wait(lambda: (s := state()) and s.get("unlocked") and s, what="master back")
    check("master restarted: paper re-opened from the stored token, exam still RUNNING", st["exam"]["state"] == "RUNNING" and st["exam"]["total"])
    res = kiosk("n1", *[("POST", "/api/answer", {"q": q["n"], "opt": q["options"][2]["i"]}) for q in papers["n1"][10:13]])
    check("answers continue after the master restart", all(x[0] == 200 and x[1]["synced"] for x in res))

    # ---- real remote-access process and a new network interface on n3
    dx("n3", "cp /bin/sleep /tmp/anydesk && (nohup /tmp/anydesk 600 >/dev/null 2>&1 &)")
    dx("n3", "ip link add gptether0 type dummy")
    st = wait(lambda: (s := state()) and {"REMOTE_ACCESS_TOOL", "NEW_NETWORK_INTERFACE"} <= {a["code"] for a in s["alerts"] if a.get("seat") == "A3"} and s, what="integrity alerts")
    a = next(a for a in st["alerts"] if a["code"] == "REMOTE_ACCESS_TOOL")
    check("remote-access tool running on a station raises a CRITICAL alert", a["sev"] == "CRITICAL", a["msg"])
    check("new network interface (tethering) raises an alert", True, next(a for a in st["alerts"] if a["code"] == "NEW_NETWORK_INTERFACE")["msg"])

    # ---- submit, end, pendrive pull, export
    r = kiosk("n1", ("POST", "/api/submit", {}), ("POST", "/api/answer", {"q": papers["n1"][20]["n"], "opt": 0}))
    check("submission is final", r[0][0] == 200 and r[1][0] == 409)
    dx("master", "mv /media/admin/LABKEY/ghostpaper-lab.usbkey /root/usbkey.out")
    time.sleep(3)
    r = admin(("GET", "/api/state"))
    check("pendrive removed: console locks and cannot be unlocked", r[0][0] == 400 and r[0][1]["code"] == "NO_USB")
    check("pendrive removed: stations keep working", kiosk("n2", ("POST", "/api/answer", {"q": papers["n2"][8]["n"], "opt": 1}))[0][1].get("synced"))
    dx("master", "mv /root/usbkey.out /media/admin/LABKEY/ghostpaper-lab.usbkey")
    r = admin(("POST", "/api/exam/end", {}), ("POST", "/api/export", {}))
    check("exam ended and responses exported to the pendrive", r[2][0] == 200, Path(r[2][1].get("file", "")).name)
    verify = r'''
import json, sys
sys.path.insert(0, "/usr/lib/ghostpaper-lab")
from ghostpaper.crypto import primitives as P
from ghostpaper_lab.common import answer_message, sha256, canonical_json
from ghostpaper_lab.ledger import GENESIS
f, label = sys.argv[1], sys.argv[2].encode()
signed = json.loads(P.open_sealed(P.b64d(open("/fixture/rs_dh_secret.b64").read()), open(f, "rb").read(), label))
b = signed["bundle"]
ok = P.ed25519_verify(P.b64d(b["master_pk"]), b"GP-LAB-EXPORT-v1|" + canonical_json(b), P.b64d(signed["sig"]))
pks = {s["node_id"]: P.b64d(s["pk"]) for s in b["stations"]}
n = 0
for s in b["sessions"]:
    head, ans = GENESIS, {}
    for ev in s["events"]:
        ok &= ev["prev"] == head and P.ed25519_verify(pks[ev["node"]], answer_message(ev), P.b64d(ev["sig"]))
        head = sha256(answer_message(ev)).hex(); n += 1
        if ev["opt"] is None: ans.pop(str(ev["q"]), None)
        else: ans[str(ev["q"])] = ev["opt"]
    ok &= head == s["head"] and ans == s["answers"]
print(json.dumps({"ok": bool(ok), "sessions": len(b["sessions"]), "events": n, "answered": {s["roll"]: len(s["answers"]) for s in b["sessions"]}}))
'''
    exam_id = json.loads((FIX / "meta.json").read_text())["exam_id"]
    v = json.loads(dx("master", f"python3 -I -c {_q(verify)} {r[2][1]['file']} 'ghostpaper/cbt-responses/v1|{exam_id}|1'"))
    check("board-side check: export opens only with the release-service key; master + every station signature + chain verify", v["ok"], json.dumps(v["answered"]))
    led = json.loads(dx("master", "gp-lab-master verify-ledger"))
    check("lab ledger hash chain intact", led["status"] == "VALID", f"{led.get('entries')} entries")

    # ---- release lockdown, uninstall safety
    admin(("POST", "/api/command", {"type": "LOCKDOWN_REVERT", "node_id": ids["n1"]}))
    wait(lambda: probe("n1", oip, 8080) == "open", what="n1 released")
    check("release lockdown: station network restored, files restored", "ghostpaper_lab" not in dx("n1", "nft list tables") and
          not dx("n1", "ls /etc/ghostpaper-lab/nftables.conf 2>/dev/null || true"))
    dx("n3", "apt-get remove -y ghostpaper-lab-node >/dev/null 2>&1; true")
    check("uninstalling the station package reverts the lockdown", "ghostpaper_lab" not in dx("n3", "nft list tables") and probe("n3", oip, 8080) == "open")

    (OUT / "report.json").write_text(json.dumps([{"check": n, "pass": ok, "detail": d} for n, ok, d in RESULTS], indent=1))
    failed = [n for n, ok, _ in RESULTS if not ok]
    print(f"\n{len(RESULTS) - len(failed)}/{len(RESULTS)} checks passed")
    return 1 if failed else 0


if __name__ == "__main__":
    try:
        rc = main()
    finally:
        if "--keep" not in sys.argv:
            cleanup()
    sys.exit(rc)
