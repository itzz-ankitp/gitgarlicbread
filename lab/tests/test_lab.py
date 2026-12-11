from __future__ import annotations

import json
import time
import urllib.error
import urllib.request
from pathlib import Path

import pytest

from conftest import free_port
from ghostpaper_lab import ledger as L
from ghostpaper_lab import lockdown, master as M, node as N, roster as R, vault as V
from ghostpaper_lab.common import P, answer_message, b64d, b64e, canonical_json, sha256

PASS = "correct horse battery staple"


# ------------------------------------------------------------------ helpers
def http(method, url, body=None, headers=None):
    req = urllib.request.Request(url, method=method, data=json.dumps(body).encode() if body is not None else None,
                                 headers={"Content-Type": "application/json", **(headers or {})})
    try:
        with urllib.request.urlopen(req, timeout=15) as r:
            return r.status, json.loads(r.read() or b"{}")
    except urllib.error.HTTPError as e:
        return e.code, json.loads(e.read() or b"{}")


class Admin:
    def __init__(self, port):
        self.base, self.tok = f"http://127.0.0.1:{port}", None

    def unlock(self, usb, pw=PASS):
        st, r = http("POST", self.base + "/api/unlock", {"passphrase": pw, "usb": str(usb)})
        self.tok = r.get("token")
        return st, r

    def __call__(self, action, body=None):
        return http("POST", f"{self.base}/api/{action}", body or {}, {"X-GP-Admin": self.tok or ""})

    def state(self):
        return http("GET", self.base + "/api/state", headers={"X-GP-Admin": self.tok or ""})[1]


def kiosk(port, path, body=None):
    return http("POST" if body is not None else "GET", f"http://127.0.0.1:{port}{path}", body)


def wait(pred, timeout=15, step=0.1):
    t = time.time() + timeout
    while time.time() < t:
        v = pred()
        if v:
            return v
        time.sleep(step)
    raise AssertionError("timed out waiting")


@pytest.fixture()
def lab(released, tmp_path, monkeypatch):
    """Master + two stations on localhost, wired to the private Ghost Paper server."""
    monkeypatch.setattr(N, "HEARTBEAT_S", 0.3)
    usb = tmp_path / "usb"
    usb.mkdir()
    keys = released["keys"]["centres"]["C001"]
    M.init(tmp_path / "master", usb, PASS, "Lab 1", centre_keyfile=keys)
    ap, np_ = free_port(), free_port()
    m = M.serve(tmp_path / "master", ap, np_, beacon=False)
    adm = Admin(ap)
    assert adm.unlock(usb / V.USB_FILE)[0] == 200
    nodes = []
    for i in (1, 2):
        kp = free_port()
        n = N.serve(tmp_path / f"node{i}", f"127.0.0.1:{np_}", kp, beacons=False)
        nodes.append((n, kp))
    yield {"m": m, "adm": adm, "nodes": nodes, "usb": usb, "srv": released, "tmp": tmp_path}
    m.stop.set()
    m.node_srv.shutdown()
    m.admin_srv.shutdown()
    for n, _ in nodes:
        n.stop.set()
        n.kiosk_srv.shutdown()


def approve_all(lab):
    adm = lab["adm"]
    for i, (n, kp) in enumerate(lab["nodes"], 1):
        code = wait(lambda: kiosk(kp, "/api/status")[1].get("code"))
        st = wait(lambda: next((s for s in adm.state()["stations"] if s["node_id"] == n.node_id), None))
        assert st["code"] == code, "pairing codes on station and console must match"
        assert adm("station/approve", {"node_id": n.node_id, "seat": f"A{i}"})[0] == 200
    for n, kp in lab["nodes"]:
        wait(lambda: kiosk(kp, "/api/status")[1].get("phase") == "READY")


ROSTER = "roll,name,dob,seat\nNEET001,Asha Rao,14-03-2008,A1\nNEET002,Ravi Kumar,2007-11-02,A2\nNEET003,Meera Das,01/01/2008,\n"


# ------------------------------------------------------------------ unit: vault / roster / ledger / lockdown
def test_vault_needs_both_factors(tmp_path):
    usb, usb2 = tmp_path / "u1", tmp_path / "u2"
    usb.mkdir(), usb2.mkdir()
    V.create(tmp_path / "v.json", usb, PASS, "lab", {"x": 1})
    assert V.open_vault(tmp_path / "v.json", usb / V.USB_FILE, PASS).secrets == {"x": 1}
    with pytest.raises(V.VaultError) as e:
        V.open_vault(tmp_path / "v.json", usb / V.USB_FILE, "wrong passphrase!!")
    assert e.value.code == "BAD_PASSPHRASE"
    V.create(tmp_path / "other.json", usb2, PASS, "lab2", {})
    with pytest.raises(V.VaultError) as e:
        V.open_vault(tmp_path / "v.json", usb2 / V.USB_FILE, PASS)  # pendrive of another lab, correct passphrase
    assert e.value.code == "WRONG_USB"
    with pytest.raises(V.VaultError) as e:
        V.create(tmp_path / "w.json", usb, "short", "lab", {})
    assert e.value.code == "WEAK_PASSPHRASE"
    with pytest.raises(V.VaultError) as e:
        V.create(tmp_path / "v.json", usb, PASS, "lab", {})
    assert e.value.code == "EXISTS"
    raw = (usb / V.USB_FILE).read_text() + (tmp_path / "v.json").read_text()
    assert '"x": 1' not in raw and PASS not in raw


def test_vault_lockout_after_repeated_failures(tmp_path):
    (tmp_path / "u").mkdir()
    V.create(tmp_path / "v.json", tmp_path / "u", PASS, "lab", {})
    for _ in range(V.MAX_FAILS):
        with pytest.raises(V.VaultError):
            V.open_vault(tmp_path / "v.json", tmp_path / "u" / V.USB_FILE, "nope nope nope")
    with pytest.raises(V.VaultError) as e:
        V.open_vault(tmp_path / "v.json", tmp_path / "u" / V.USB_FILE, PASS)  # even the right passphrase waits
    assert e.value.code == "LOCKED_OUT"


def test_roster_rules():
    r = R.Roster(R.parse_csv(ROSTER))
    assert r.check("neet001", "2008-03-14", "A1")[0]
    assert r.check("NEET 002", "02/11/2007", "A2")[0]
    assert r.check("NEET001", "2008-03-14", "A2")[1] == "WRONG_SEAT"
    assert r.check("NEET003", "2008-01-01", "B9")[0]  # no seat bound
    for _ in range(R.MAX_FAILS):
        assert not r.check("NEET002", "2000-01-01", "A2")[0]
    assert r.check("NEET002", "2007-11-02", "A2")[1] == "LOCKED"
    r.reset("NEET002")
    assert r.check("NEET002", "2007-11-02", "A2")[0]
    rc = R.Roster(R.parse_csv("roll,dob,access_code\nX1,2008-01-01,K7Q2\n"))
    assert rc.check("X1", "2008-01-01", "", "")[1] == "BAD_CREDENTIALS"
    assert rc.check("X1", "2008-01-01", "", "k7q2")[0]
    with pytest.raises(ValueError):
        R.parse_csv("roll,dob\nA,2008-01-01\nA,2008-01-02\n")


def test_ledger_detects_edit(tmp_path):
    lg = L.Ledger(tmp_path / "l.jsonl")
    for i in range(5):
        lg.append("ANSWER", {"q": i, "opt": 1})
    ents = lg.entries()
    assert L.verify(ents)["status"] == "VALID"
    ents[2]["data"]["opt"] = 3
    assert L.verify(ents) == {"status": "INVALID", "at": 3, "reason": "entry content altered"}


def test_lockdown_apply_and_revert_restore_everything(tmp_path):
    root, state = tmp_path / "root", tmp_path / "state"
    (root / "etc/gdm3").mkdir(parents=True)
    state.mkdir()
    orig = "[daemon]\n# AutomaticLoginEnable = true\nWaylandEnable=true\n\n[security]\n"
    (root / "etc/gdm3/custom.conf").write_text(orig)
    (root / "etc/firefox/policies").mkdir(parents=True)
    (root / "etc/firefox/policies/policies.json").write_text('{"policies": {}}')
    r = lockdown.apply(state, ["192.168.1.10"], root=str(root))
    assert r["applied"]
    gdm = (root / "etc/gdm3/custom.conf").read_text()
    assert "AutomaticLogin=gp-candidate" in gdm and "WaylandEnable=true" in gdm and "[security]" in gdm
    assert "192.168.1.10" in (root / "etc/ghostpaper-lab/nftables.conf").read_text()
    pol = json.loads((root / "etc/firefox/policies/policies.json").read_text())["policies"]
    assert pol["WebsiteFilter"]["Block"] == ["<all_urls>"] and pol["DisableDeveloperTools"]
    assert 'bInterfaceClass}=="08"' in (root / "etc/udev/rules.d/90-ghostpaper-lab-usb.rules").read_text()
    with pytest.raises(RuntimeError):
        lockdown.apply(state, ["192.168.1.10"], root=str(root))
    r = lockdown.revert(state, root=str(root))
    assert r["reverted"]
    assert (root / "etc/gdm3/custom.conf").read_text() == orig
    assert (root / "etc/firefox/policies/policies.json").read_text() == '{"policies": {}}'
    assert not (root / "etc/ghostpaper-lab/nftables.conf").exists()
    assert not (root / "etc/udev/rules.d/90-ghostpaper-lab-usb.rules").exists()
    assert not lockdown.status(state)["applied"]


# ------------------------------------------------------------------ integration with a real Ghost Paper server
def test_full_cbt_exam(lab):
    m, adm, (n1, k1), (n2, k2) = lab["m"], lab["adm"], lab["nodes"][0], lab["nodes"][1]
    srv = lab["srv"]
    approve_all(lab)
    assert adm("roster", {"csv": ROSTER}) == (200, {"candidates": 3})

    # Candidates cannot sign in before the paper has been released.
    assert adm("central", {"url": srv["url"], "username": "centre-c001", "password": "ghostpaper-demo"})[0] == 200
    assert adm("provision", {"exam_id": srv["exam_id"]})[0] == 200
    st, r = kiosk(k1, "/api/login", {"roll": "NEET001", "dob": "14-03-2008"})
    assert st == 409 and r["code"] == "NOT_OPEN"

    # Online release: centre device key proves possession; server issues the 3-of-5 token; paper opens on the master.
    st, r = adm("release/online")
    assert st == 200, r
    ex = adm.state()["exam"]
    assert ex["released"] and ex["state"] == "UNLOCKED" and ex["total"] > 0
    assert adm("exam/start", {"duration_min": 60})[0] == 200
    wait(lambda: kiosk(k1, "/api/status")[1].get("exam", {}).get("state") == "RUNNING")
    wait(lambda: kiosk(k2, "/api/status")[1].get("exam", {}).get("state") == "RUNNING")

    # Sign-in rules.
    assert kiosk(k1, "/api/login", {"roll": "NEET001", "dob": "15-03-2008"})[1]["code"] == "BAD_CREDENTIALS"
    assert kiosk(k2, "/api/login", {"roll": "NEET001", "dob": "14-03-2008"})[1]["code"] == "WRONG_SEAT"
    assert kiosk(k1, "/api/login", {"roll": "NEET001", "dob": "14-03-2008"})[0] == 200
    assert kiosk(k2, "/api/login", {"roll": "NEET002", "dob": "2007-11-02"})[0] == 200

    # Same paper (this centre's), different order per candidate.
    p1, p2 = kiosk(k1, "/api/paper", {})[1], kiosk(k2, "/api/paper", {})[1]
    assert sorted(q["n"] for q in p1["questions"]) == sorted(q["n"] for q in p2["questions"])
    assert [q["n"] for q in p1["questions"]] != [q["n"] for q in p2["questions"]]
    assert {q["section"] for q in p1["questions"]} == {q["section"] for q in p2["questions"]}

    # Answer; change an answer; clear one.
    qs = p1["questions"]
    for q in qs[:5]:
        assert kiosk(k1, "/api/answer", {"q": q["n"], "opt": q["options"][0]["i"]})[1]["synced"]
    kiosk(k1, "/api/answer", {"q": qs[0]["n"], "opt": qs[0]["options"][1]["i"]})
    kiosk(k1, "/api/answer", {"q": qs[4]["n"], "opt": None})

    # Network blip: station keeps answers locally, then syncs.
    good = dict(n1.pair)
    n1.pair["port"] = free_port()
    r = kiosk(k1, "/api/answer", {"q": qs[6]["n"], "opt": qs[6]["options"][2]["i"]})[1]
    assert r["saved"] and not r["synced"] and r["pending"] == 1
    n1.pair.update(good)
    wait(lambda: kiosk(k1, "/api/status")[1]["pending"] == 0)

    for q in p2["questions"][:3]:
        kiosk(k2, "/api/answer", {"q": q["n"], "opt": q["options"][-1]["i"]})
    assert kiosk(k1, "/api/submit", {})[0] == 200
    assert kiosk(k1, "/api/answer", {"q": qs[8]["n"], "opt": 0})[0] == 409  # nothing after submission

    sess = m.st["sessions"]["NEET001"]
    assert sess["answers"] == {str(qs[0]["n"]): qs[0]["options"][1]["i"], **{str(q["n"]): q["options"][0]["i"] for q in qs[1:4]},
                               str(qs[6]["n"]): qs[6]["options"][2]["i"]}

    # End and export: sealed so that only the Ghost Paper release service can open it.
    assert adm("exam/end")[0] == 200
    st, r = adm("export", {"dir": str(lab["tmp"])})
    assert st == 200 and r["sessions"] == 2
    blob = Path(r["file"]).read_bytes()
    from ghostpaper.keystore import get_keystore

    ex = m.st["exam"]
    label = f"ghostpaper/cbt-responses/v1|{ex['exam_id']}|1".encode()
    signed = json.loads(P.open_sealed(get_keystore().dh_secret(), blob, label))
    b = signed["bundle"]
    assert P.ed25519_verify(b64d(b["master_pk"]), b"GP-LAB-EXPORT-v1|" + canonical_json(b), b64d(signed["sig"]))
    pks = {s["node_id"]: b64d(s["pk"]) for s in b["stations"]}
    for s in b["sessions"]:  # the board re-derives every answer from station-signed, chained events
        head, answers = L.GENESIS, {}
        for ev in s["events"]:
            assert ev["prev"] == head and P.ed25519_verify(pks[ev["node"]], answer_message(ev), b64d(ev["sig"]))
            head = sha256(answer_message(ev)).hex()
            if ev["opt"] is None:
                answers.pop(str(ev["q"]), None)
            else:
                answers[str(ev["q"])] = ev["opt"]
        assert head == s["head"] and answers == s["answers"]
    assert L.verify(m.ledger.entries())["status"] == "VALID"


def test_sms_release_and_wrong_centre_code(lab):
    adm, srv = lab["adm"], lab["srv"]
    approve_all(lab)
    pkg_resp = _download_package(srv, "centre-c001")
    assert adm("package/import", {"file": pkg_resp})[0] == 200
    st, r = adm("release/sms", {"code": srv["tokens"][2]})  # C002's code typed at C001's lab
    assert st == 409 and r["code"] in ("WRONG_CENTRE", "BAD_SIGNATURE", "BAD_RELEASE_KEY")
    st, r = adm("release/sms", {"code": srv["tokens"][1]})
    assert st == 200, r
    assert adm.state()["exam"]["released"]


def _download_package(srv, user):
    import tests.conftest as bc

    c = bc.client_for(user)
    return c.get(f"/api/centre/exams/{srv['exam_id']}/package").json()


def test_no_release_before_trustees(server, tmp_path, monkeypatch):
    """A sealed exam without 3 approvals: the lab cannot get a token, so the paper stays closed."""
    exam_id = make_exam_local(server)
    usb = tmp_path / "usb"
    usb.mkdir()
    M.init(tmp_path / "m", usb, PASS, "Lab", centre_keyfile=server["keys"]["centres"]["C001"])
    ap = free_port()
    m = M.serve(tmp_path / "m", ap, free_port(), beacon=False)
    adm = Admin(ap)
    adm.unlock(usb / V.USB_FILE)
    adm("central", {"url": server["url"], "username": "centre-c001", "password": "ghostpaper-demo"})
    assert adm("provision", {"exam_id": exam_id})[0] == 200
    st, r = adm("release/online")
    assert st == 409
    assert adm.state()["exam"]["released"] is False
    assert adm("exam/start", {})[1]["code"] == "NOT_RELEASED"
    assert m.paper is None
    m.stop.set()


def make_exam_local(server):
    import tests.conftest as bc

    return bc.make_exam(server, code="CBT-SEALED", approvals=(1, 2))


def test_console_and_station_api_refuse_attacks(lab):
    m, adm, (n1, k1), (n2, k2) = lab["m"], lab["adm"], lab["nodes"][0], lab["nodes"][1]
    # Unapproved station: cannot sign anybody in.
    st, r = kiosk(k1, "/api/login", {"roll": "NEET001", "dob": "14-03-2008"})
    assert st in (403, 503) and r["code"] in ("NOT_APPROVED", "NO_MASTER", "OFFLINE")
    approve_all(lab)
    # Console without the unlock token / from another origin.
    assert http("POST", f"{adm.base}/api/exam/start", {})[0] == 401
    assert http("POST", f"{adm.base}/api/exam/start", {}, {"X-GP-Admin": adm.tok, "Origin": "http://evil.example"})[0] == 403
    # Only whitelisted station commands exist.
    assert adm("command", {"type": "SHELL", "text": "rm -rf /"})[1]["code"] == "COMMAND"
    # Replayed signed request is refused.
    from ghostpaper_lab import net

    c = net.PinnedClient("127.0.0.1", m.node_port, m.cert_fp, n1.key, n1.node_id)
    import http.client as hcl
    body = json.dumps({"findings": []}).encode()
    ts, nonce = int(time.time()), b64e(P.random_bytes(12))
    from ghostpaper_lab.common import req_message
    hdr = {"Content-Type": "application/json", "X-GP-Node": n1.node_id, "X-GP-Ts": str(ts), "X-GP-Nonce": nonce,
           "X-GP-Sig": b64e(n1.key.sign(req_message("POST", "/node/heartbeat", ts, nonce, body)))}
    codes = []
    for _ in range(2):
        hc = hcl.HTTPSConnection("127.0.0.1", m.node_port, context=c.ctx, timeout=5)
        hc.request("POST", "/node/heartbeat", body=body, headers=hdr)
        codes.append(hc.getresponse().status)
        hc.close()
    assert codes == [200, 401]
    # Wrong pinned certificate: station refuses to talk.
    bad = net.PinnedClient("127.0.0.1", m.node_port, "00" * 32, n1.key, n1.node_id)
    with pytest.raises(Exception):
        bad.call("POST", "/node/heartbeat", {})
    # Without the session token the console reveals nothing about the lab.
    anon = http("GET", f"{adm.base}/api/state")[1]
    assert anon["unlocked"] is False and "stations" not in anon
    # Pulling the pendrive locks the console.
    (lab["usb"] / V.USB_FILE).rename(lab["usb"] / "moved")
    wait(lambda: adm.state()["unlocked"] is False, timeout=6)
    assert adm("exam/start", {})[0] == 401
    assert any(e["type"] == "CONSOLE_LOCKED" for e in m.ledger.entries())


def test_forged_answer_is_rejected_and_alerted(lab):
    m, adm, (n1, k1), _ = lab["m"], lab["adm"], lab["nodes"][0], lab["nodes"][1]
    srv = lab["srv"]
    approve_all(lab)
    adm("roster", {"csv": ROSTER})
    adm("central", {"url": srv["url"], "username": "centre-c001", "password": "ghostpaper-demo"})
    adm("provision", {"exam_id": srv["exam_id"]})
    adm("release/online")
    adm("exam/start", {"duration_min": 30})
    wait(lambda: kiosk(k1, "/api/status")[1].get("exam", {}).get("state") == "RUNNING")
    kiosk(k1, "/api/login", {"roll": "NEET001", "dob": "14-03-2008"})
    ev = {"exam": m.st["exam"]["exam_id"], "roll": "NEET001", "seq": 1, "q": 1, "opt": 2, "t": int(time.time()), "prev": L.GENESIS, "node": n1.node_id}
    ev["sig"] = b64e(P.SigningKey.generate().sign(answer_message(ev)))  # not the station's key
    st, r = n1.call("/node/answers", {"roll": "NEET001", "events": [ev]})
    assert st == 403 and r["code"] == "SIGNATURE"
    assert any(a["code"] == "ANSWER_FORGED" for a in m.st["alerts"])
    assert m.st["sessions"]["NEET001"]["answers"] == {}


def test_integrity_findings_raise_alerts(lab, monkeypatch):
    from ghostpaper_lab import integrity

    m, (n1, k1) = lab["m"], lab["nodes"][0]
    approve_all(lab)
    monkeypatch.setattr(integrity, "remote_access_tools", lambda: [{"code": "REMOTE_ACCESS_TOOL", "severity": "CRITICAL", "detail": "AnyDesk running (pid 4242)"}])
    # both in-process stations see the patched scanner: each must raise its own alert, once
    # (independent of what really runs on the test host: only the patched AnyDesk finding is counted)
    anydesk = lambda: [a for a in m.st["alerts"] if a["code"] == "REMOTE_ACCESS_TOOL" and "AnyDesk" in a["msg"]]
    wait(lambda: {a["seat"] for a in anydesk()} == {"A1", "A2"})
    time.sleep(1)  # repeated heartbeats with the same finding must not repeat the alert
    assert len(anydesk()) == 2 and all(a["sev"] == "CRITICAL" for a in anydesk())


def test_loopback_listeners_are_not_flagged(tmp_path, monkeypatch):
    from ghostpaper_lab import integrity

    net = tmp_path / "proc/net"
    net.mkdir(parents=True)
    hdr = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n"
    rows = ["0: 3500007F:0035 00000000:0000 0A", "1: 0100007F:1E12 00000000:0000 0A", "2: 00000000:1A0B 00000000:0000 0A",
            "3: 0A00A8C0:0016 00000000:0000 0A", "4: 00000000:2B5D 00000000:0000 01"]
    (net / "tcp").write_text(hdr + "\n".join(r + " 00000000:00000000 00:00000000 00000000 0 0 1" for r in rows) + "\n")
    (net / "tcp6").write_text(hdr)
    monkeypatch.setattr(integrity, "ROOT", tmp_path)
    found = integrity.listening_ports({7701, 7702})
    assert sorted(f["detail"].split()[-1] for f in found) == ["22", "6667"]  # 192.168.0.10:22 and 0.0.0.0:6667; resolver/localhost ignored


def test_station_resyncs_after_master_loses_answers(lab):
    """Master restarts behind the station (answers acknowledged but not in its snapshot): the station replays its journal."""
    m, adm, (n1, k1), _ = lab["m"], lab["adm"], lab["nodes"][0], lab["nodes"][1]
    srv = lab["srv"]
    approve_all(lab)
    adm("roster", {"csv": ROSTER})
    adm("central", {"url": srv["url"], "username": "centre-c001", "password": "ghostpaper-demo"})
    adm("provision", {"exam_id": srv["exam_id"]})
    adm("release/online")
    adm("exam/start", {"duration_min": 30})
    wait(lambda: kiosk(k1, "/api/status")[1].get("exam", {}).get("state") == "RUNNING")
    kiosk(k1, "/api/login", {"roll": "NEET001", "dob": "14-03-2008"})
    qs = kiosk(k1, "/api/paper", {})[1]["questions"]
    for q in qs[:4]:
        assert kiosk(k1, "/api/answer", {"q": q["n"], "opt": q["options"][0]["i"]})[1]["synced"]
    with m.lock:  # simulate the lost tail: master forgets the last 3 answers
        s = m.st["sessions"]["NEET001"]
        s["events"] = s["events"][:1]
        s["seq"], s["head"] = 1, sha256(answer_message(s["events"][0])).hex()
        s["answers"] = {str(s["events"][0]["q"]): s["events"][0]["opt"]}
    r = kiosk(k1, "/api/answer", {"q": qs[5]["n"], "opt": qs[5]["options"][1]["i"]})[1]
    assert r["synced"]
    s = m.st["sessions"]["NEET001"]
    assert s["seq"] == 5 and len(s["answers"]) == 5
    assert not any(a["code"] == "ANSWER_CHAIN_BROKEN" for a in m.st["alerts"])


def test_portable_pendrive_sets_up_a_new_master(tmp_path, monkeypatch):
    """Key made on one PC; a different PC with only the package installed becomes the master from the pendrive + passphrase."""
    usb = tmp_path / "usb"
    usb.mkdir()
    M.init(tmp_path / "pc1", usb, PASS, "Lab 7", portable=True)
    assert (usb / V.USB_VAULT).exists()
    m = M.Master(tmp_path / "pc2", free_port(), free_port(), beacon=False)
    monkeypatch.setenv("GP_LAB_USB_ROOTS", str(tmp_path))
    assert m.initialised()
    with pytest.raises(M.Refused) as e:
        m.unlock("wrong passphrase!!", str(usb / V.USB_FILE))
    assert e.value.code == "BAD_PASSPHRASE" and not (tmp_path / "pc2/vault.json").exists()
    m.unlock(PASS, str(usb / V.USB_FILE))
    assert (tmp_path / "pc2/vault.json").exists() and m.view(m.admin_token)["lab"]["name"] == "Lab 7"
    assert any(x["type"] == "LAB_ADOPTED" for x in m.ledger.entries())
    m.stop.set()
    m.node_srv.shutdown()
    # change passphrase: old stops working on both copies, new works, pendrive secret unchanged
    before = (usb / V.USB_FILE).read_text()
    assert V.change_passphrase([tmp_path / "pc2/vault.json", usb / V.USB_VAULT], usb / V.USB_FILE, PASS, "a brand new passphrase") == 2
    assert (usb / V.USB_FILE).read_text() == before
    for vp in (tmp_path / "pc2/vault.json", usb / V.USB_VAULT):
        with pytest.raises(V.VaultError):
            V.open_vault(vp, usb / V.USB_FILE, PASS)
        assert V.open_vault(vp, usb / V.USB_FILE, "a brand new passphrase").secrets["lab_name"] == "Lab 7"


def test_board_detects_tampering_fabrication_and_recovers_from_station_journal(lab):
    """What a dishonest lab master could do to the response file, and how the board catches it."""
    import copy

    from ghostpaper.keystore import get_keystore
    from ghostpaper_lab import board
    from ghostpaper_lab.common import receipt_code

    m, adm, (n1, k1), (n2, k2) = lab["m"], lab["adm"], lab["nodes"][0], lab["nodes"][1]
    srv = lab["srv"]
    approve_all(lab)
    adm("roster", {"csv": ROSTER})
    adm("central", {"url": srv["url"], "username": "centre-c001", "password": "ghostpaper-demo"})
    adm("provision", {"exam_id": srv["exam_id"]})
    adm("release/online")
    adm("exam/start", {"duration_min": 30})
    wait(lambda: kiosk(k2, "/api/status")[1].get("exam", {}).get("state") == "RUNNING")
    sheet = {}
    for (n, k), roll, dob in (((n1, k1), "NEET001", "14-03-2008"), ((n2, k2), "NEET002", "2007-11-02")):
        kiosk(k, "/api/login", {"roll": roll, "dob": dob})
        for q in kiosk(k, "/api/paper", {})[1]["questions"][:4]:
            kiosk(k, "/api/answer", {"q": q["n"], "opt": q["options"][0]["i"]})
        r = kiosk(k, "/api/submit", {})[1]
        shown = kiosk(k, "/api/status")[1]["session"]["receipt"]  # what the candidate copies onto the sheet
        assert shown == r["receipt"]
        sheet[roll] = shown
    sheet_csv = "roll,receipt\n" + "".join(f"{r},{c}\n" for r, c in sheet.items())
    adm("exam/end")
    st, r = adm("export", {"dir": str(lab["tmp"])})
    f, ex = Path(r["file"]), m.st["exam"]
    sk, pk = get_keystore().dh_secret(), get_keystore().public("release_dh")
    o = board.open_export(f, sk, ex["exam_id"], 1)
    assert board.check(o["signed"], sheet_csv)["verdict"] == "OK"

    # 1. change any byte of the sealed file -> it no longer opens
    raw = bytearray(f.read_bytes())
    raw[len(raw) // 2] ^= 1
    (lab["tmp"] / "flipped.gpsealed").write_bytes(raw)
    with pytest.raises(ValueError):
        board.open_export(lab["tmp"] / "flipped.gpsealed", sk, ex["exam_id"], 1)

    def forge(bundle):
        """The master builds a brand-new, perfectly sealed and signed file (it can: sealing uses the board's PUBLIC key)."""
        fake_station = P.SigningKey.generate()
        for s in bundle["stations"]:
            s["pk"] = b64e(fake_station.public)
        for s in bundle["sessions"]:
            head, ans = L.GENESIS, {}
            for ev in s["events"]:
                ev["prev"] = head
                ev["sig"] = b64e(fake_station.sign(answer_message(ev)))
                head = sha256(answer_message(ev)).hex()
                if ev["opt"] is None:
                    ans.pop(str(ev["q"]), None)
                else:
                    ans[str(ev["q"])] = ev["opt"]
            s["head"], s["answers"] = head, ans
            s["seq"] = s["events"][-1]["seq"] if s["events"] else 0
            s["receipt"] = receipt_code(bundle["exam_id"], s["roll"], s["seq"], head)
        signed = {"bundle": bundle, "sig": b64e(m.signer.sign(b"GP-LAB-EXPORT-v1|" + canonical_json(bundle)))}
        blob = P.seal(pk, canonical_json(signed), f"ghostpaper/cbt-responses/v1|{ex['exam_id']}|1".encode())
        p = lab["tmp"] / "forged.gpsealed"
        p.write_bytes(blob)
        return board.check(board.open_export(p, sk, ex["exam_id"], 1)["signed"], sheet_csv)

    base = o["signed"]["bundle"]
    # 2. one answer changed, everything re-signed consistently -> signatures pass, receipt does not
    b2 = copy.deepcopy(base)
    s1 = next(s for s in b2["sessions"] if s["roll"] == "NEET001")
    s1["events"][0]["opt"] = (s1["events"][0]["opt"] + 1) % 4
    r2 = forge(b2)
    assert r2["candidates"]["NEET001"]["chain_and_signatures"] and r2["verdict"] == "REJECT"
    assert any("NEET001" in p and "changed" in p for p in r2["problems"])
    # 3. a candidate left out of the file
    b3 = copy.deepcopy(base)
    b3["sessions"] = [s for s in b3["sessions"] if s["roll"] != "NEET002"]
    r3 = forge(b3)
    assert r3["verdict"] == "REJECT" and r3["missing_from_file"] == ["NEET002"]
    # 4. last answer quietly dropped
    b4 = copy.deepcopy(base)
    s1 = next(s for s in b4["sessions"] if s["roll"] == "NEET001")
    s1["events"] = s1["events"][:-1]
    assert forge(b4)["verdict"] == "REJECT"

    # 5. file deleted -> each station's own signed journal rebuilds the candidate's answers and receipt
    info = n1.export_journal(lab["tmp"] / "recovery")
    pub = json.loads((lab["tmp"] / "recovery" / f"station-{n1.node_id}.pub.json").read_text())
    j = next((lab["tmp"] / "recovery").glob("station-*-journal-*NEET001.jsonl"))
    head = L.GENESIS
    events = [json.loads(x) for x in j.read_text().splitlines() if x.strip()]
    for ev in events:
        assert ev["prev"] == head and P.ed25519_verify(b64d(pub["ed25519_pk"]), answer_message(ev), b64d(ev["sig"]))
        head = sha256(answer_message(ev)).hex()
    assert info["journals"] == 1 and receipt_code(ex["exam_id"], "NEET001", events[-1]["seq"], head) == sheet["NEET001"]


def test_attacker_toolkit_is_blocked_before_t(server, tmp_path, monkeypatch):
    """backend/scripts/attacker.py against a private server: exam sealed, T in 10 min, 2 of 3 trustees signed."""
    import subprocess
    import sys as _sys

    import tests.conftest as bc

    bc.make_exam(server, code="ATTACK-T", past=False, minutes=10, approvals=(1, 2))
    script = Path(__file__).resolve().parents[2] / "backend/scripts/attacker.py"
    base = [_sys.executable, str(script), "--server", server["url"], "--keys", str(server["tmp"] / "keys")]
    for cmd in (["before-t"], ["forge-sms"]):
        r = subprocess.run(base + cmd, capture_output=True, text=True, timeout=120)
        assert r.returncode == 0 and "SUCCEEDED" not in r.stdout, r.stdout + r.stderr
        assert "attempts blocked" in r.stdout
    out = subprocess.run(base + ["before-t"], capture_output=True, text=True, timeout=120).stdout
    assert "TOO_EARLY" in out or "release epoch not reached" in out
    assert "not released" in out.lower()

    # lab attacks: rogue station and passphrase guessing against a running lab master
    usb = tmp_path / "usb"
    usb.mkdir()
    M.init(tmp_path / "m", usb, PASS, "Lab", portable=True)
    ap, np_ = free_port(), free_port()
    m = M.serve(tmp_path / "m", ap, np_, beacon=False)
    Admin(ap).unlock(usb / V.USB_FILE)
    lab_cmd = [_sys.executable, str(script)]
    # rogue station: the attacker script uses port 7701; point it at this test master by patching nothing - run the function directly
    import importlib.util
    spec = importlib.util.spec_from_file_location("attacker", script)
    atk = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(atk)
    monkeypatch.setattr(atk.socket, "socket", atk.socket.socket)
    from ghostpaper_lab import net as _net
    orig = _net.PinnedClient.__init__
    monkeypatch.setattr(_net.PinnedClient, "__init__", lambda self, host, port, *a, **k: orig(self, host, np_ if port == 7701 else port, *a, **k))
    atk.RESULTS.clear()
    atk.rogue_station(type("A", (), {"lab": "127.0.0.1"})())
    assert atk.RESULTS and all(ok for _, ok in atk.RESULTS)
    assert any(s["hostname"] == "rogue-laptop" and s["status"] == "PENDING" for s in m.st["stations"].values())
    monkeypatch.setenv("GP_LAB_USB_ROOTS", str(tmp_path))  # the console sees the "pendrive" as if it were mounted
    r = subprocess.run(lab_cmd + ["guess-passphrase", "--console", f"http://127.0.0.1:{ap}"], capture_output=True, text=True, timeout=300)
    assert r.returncode == 0 and "LOCKED_OUT" in r.stdout, r.stdout + r.stderr
    m.stop.set()
    m.node_srv.shutdown()
    m.admin_srv.shutdown()
