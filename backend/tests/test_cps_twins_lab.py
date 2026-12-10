"""RFID custody, page serials, transit lock, Red Team / Blue Team lab, and the existing
Ghost Paper controls the lab exercises."""
import json
import time

import pytest
from sqlalchemy import select

from ghostpaper.db import db_session
from ghostpaper.models import CpsAlert, CpsPageSerial

from .conftest import client_for, make_exam
from .test_cps_middleware import T0, _dev, _send


# ------------------------------------------------------------------ RFID custody
def _packets(n=3, sid="SHP-1"):
    from ghostpaper.cps.custody import register_packet

    with db_session() as db:
        return [(p.epc, p.tid) for p in (register_packet(db, examination_id="E1", centre_id="C1", shipment_id=sid, packet_no=i, booklets=(1, 25))
                                          for i in range(n))]


def _rules(r):
    return {a["rule"] for a in r["alerts"]}


def test_missing_tag_only_after_three_consecutive_rounds(env):
    from ghostpaper.cps.custody import SimulatedRFIDReader

    pk = _packets()
    d = _dev(dtype="RFID_READER", name="rdr")
    reader = SimulatedRFIDReader("rdr", "strongroom", read_prob=1.0)
    for epc, tid in pk[:2]:
        reader.place(epc, tid)  # third packet never arrives
    rs = [_send(d.emit("RFID_INVENTORY", reader.inventory(), shipment_id="SHP-1")) for _ in range(3)]
    assert "RFID_MISSING_PACKET" not in _rules(rs[0]) | _rules(rs[1])
    assert "RFID_MISSING_PACKET" in _rules(rs[2])
    assert "RFID_MISSING_PACKET" not in _rules(_send(d.emit("RFID_INVENTORY", reader.inventory(), shipment_id="SHP-1")))  # deduplicated


def test_duplicate_epc_and_clone_tid(env):
    from ghostpaper.cps.custody import SimulatedRFIDReader

    (epc, tid), = _packets(1)
    a, b = _dev(dtype="RFID_READER", name="rdr-a"), _dev(dtype="RFID_READER", name="rdr-b")
    ra, rb = SimulatedRFIDReader("rdr-a", "strongroom", read_prob=1.0), SimulatedRFIDReader("rdr-b", "hostel", read_prob=1.0)
    ra.place(epc, tid)
    rb.place(epc, "E280DEADBEEF")
    _send(a.emit("RFID_INVENTORY", ra.inventory()))
    rules = _rules(_send(b.emit("RFID_INVENTORY", rb.inventory())))
    assert {"RFID_DUPLICATE_EPC", "RFID_CLONE_SUSPECTED"} <= rules


def test_reader_failure_and_tamper(env):
    from ghostpaper.cps.adapters import AdapterError
    from ghostpaper.cps.custody import SimulatedRFIDReader

    r = SimulatedRFIDReader("rdr", "x")
    r.failed = True
    with pytest.raises(AdapterError):
        r.inventory()
    d = _dev(dtype="RFID_READER", name="rdr")
    assert "READER_FAILURE" in _rules(_send(d.emit("RFID_READER_STATUS", {"ok": False, "error": "timeout"})))
    assert "PACKET_TAMPERED" in _rules(_send(d.emit("RFID_TAMPER", {"epc": "E2AA", "state": "BROKEN"})))
    assert _rules(_send(d.emit("RFID_TAMPER", {"epc": "E2AA", "state": "INTACT"}))) == set()


# ------------------------------------------------------------------ page serials
def test_page_serial_provenance_lookup(env):
    from ghostpaper.cps.custody import lookup_page, register_page_serials

    with db_session() as db:
        s = register_page_serials(db, examination_id="E1", paper_id="P1", centre_id="C005", booklets=[12], pages=3, manifest_ref="m")
    with db_session() as db:
        r = lookup_page(db, s[1]["serial"].lower())
        assert r["result"] == "MATCH" and r["provenance"]["page_number"] == 2 and r["provenance"]["centre_id"] == "C005"
        assert "does not identify who disclosed" in r["interpretation"]
        assert lookup_page(db, s[1]["serial"], {"centre_id": "C010"})["result"] == "CONTEXT_MISMATCH"
        assert lookup_page(db, "GPS-00000-00000-00000-00000")["result"] == "UNREGISTERED"
        row = db.execute(select(CpsPageSerial).where(CpsPageSerial.serial == s[0]["serial"])).scalar_one()
        st = json.loads(row.statement_json)
        st["centre_id"] = "C999"  # registry tampering
        row.statement_json = json.dumps(st)
        db.flush()
        assert lookup_page(db, s[0]["serial"])["result"] == "SIGNATURE_INVALID"


def test_page_serials_are_unguessable_and_unique(env):
    from ghostpaper.cps.custody import register_page_serials

    with db_session() as db:
        s = register_page_serials(db, examination_id="E1", paper_id="P1", centre_id="C1", booklets=list(range(20)), pages=10, manifest_ref="m")
    serials = [x["serial"] for x in s]
    assert len(set(serials)) == 200 and all(len(x) == 27 for x in serials)


# ------------------------------------------------------------------ transit lock
ROUTE = [(28.5355, 77.3910), (28.5700, 77.3800), (28.6100, 77.4100)]


def _lock_twin(clock=lambda: T0):
    from ghostpaper.cps.transit import SimulatedSmartLock

    return SimulatedSmartLock("lock-1", "SHP-1", ROUTE, clock=clock)


def test_lock_verifies_unlock_authorisation_offline(env):
    from ghostpaper.cps.transit import issue_unlock_authorization

    lock = _lock_twin()
    assert lock.request_unlock(None) == {"granted": False, "reason": "NO_AUTHORIZATION"}
    ok = issue_unlock_authorization(shipment_id="SHP-1", lock_id="lock-1", not_before=T0 - 10, not_after=T0 + 10, reason="arrival", destination=ROUTE[-1])
    wrong = issue_unlock_authorization(shipment_id="SHP-1", lock_id="lock-2", not_before=T0 - 10, not_after=T0 + 10, reason="x", destination=ROUTE[-1])
    old = issue_unlock_authorization(shipment_id="SHP-1", lock_id="lock-1", not_before=T0 - 100, not_after=T0 - 50, reason="x", destination=ROUTE[-1])
    tampered = json.loads(json.dumps(ok))
    tampered["statement"]["not_after"] += 86400
    assert lock.request_unlock(wrong)["reason"] == "WRONG_LOCK_OR_SHIPMENT"
    assert lock.request_unlock(old)["reason"] == "OUTSIDE_VALIDITY_WINDOW"
    assert lock.request_unlock(tampered)["reason"] == "BAD_SIGNATURE"
    assert lock.lock == "LOCKED"
    assert lock.request_unlock(ok)["granted"] and lock.door == "OPEN" and lock.tamper == "INTACT"


def test_route_deviation_and_gnss_unavailable(env):
    from ghostpaper.models import CpsShipment

    with db_session() as db:
        db.add(CpsShipment(shipment_id="SHP-1", examination_id="E1", centre_id="C1", lock_device_id="lock-1",
                           route_json=json.dumps({"waypoints": ROUTE, "corridor_m": 1000}), source_mode="SIMULATED", created_at=T0))
    d = _dev()
    tw = _lock_twin()
    tw.moving = True
    tw.step(60)
    assert _rules(_send(d.emit("LOCK_TELEMETRY", tw.telemetry(), shipment_id="SHP-1"))) == set()
    tw.deviation_rate = 30
    tw.step(60)
    assert "ROUTE_DEVIATION" in _rules(_send(d.emit("LOCK_TELEMETRY", tw.telemetry(), shipment_id="SHP-1")))
    tw.gnss_ok = False
    assert "GNSS_UNAVAILABLE" in _rules(_send(d.emit("LOCK_TELEMETRY", tw.telemetry(), shipment_id="SHP-1")))


# ------------------------------------------------------------------ lab
def test_full_lab_matrix_against_real_controls(seeded):
    from ghostpaper.cps import redteam

    make_exam(seeded, code="LAB-SEALED", past=False, open_request=False)  # a real SEALED exam for RT-14
    r = redteam.evaluate_all(seed=7)
    by = {x["id"]: x for x in r["results"]}
    s = r["summary"]
    assert s["false_positives"] == [] and s["deviations"] == []
    assert by["RT-14"]["outcome"] == "AS_EXPECTED" and by["RT-14"]["actual"]["prevented"]
    assert "NOT_RELEASED" in by["RT-14"]["actual"]["prevented_by"][0]
    assert by["RT-12"]["outcome"] == "LIMITATION_DEMONSTRATED"
    assert by["RT-09"]["actual"]["detected_after_the_fact"] and by["RT-09"]["actual"]["detection_latency_s"] >= 300
    for sid in ("RT-06", "RT-07", "RT-15"):
        assert by[sid]["actual"]["prevented"], sid
    assert all(x["actual"]["evidence_preserved"] for x in r["results"])
    assert by["RT-01"]["actual"]["evidence_objects"] >= 1
    with db_session() as db:  # the sealed exam is untouched
        from ghostpaper.models import Exam

        assert db.execute(select(Exam).where(Exam.code == "LAB-SEALED")).scalar_one().status == "SEALED"


def test_lab_is_deterministic_for_a_seed(env):
    from ghostpaper.cps import redteam

    def sig(res):
        a = res["actual"]
        return (res["outcome"], a["detected"], a["detection_latency_s"], a["prevented"], sorted(x["rule"] for x in a["alerts"]), a["event_statuses"])

    for sid in ("RT-02", "RT-05", "RT-16", "RT-18", "NC-01"):
        assert sig(redteam.run_sync(sid, seed=21)) == sig(redteam.run_sync(sid, seed=21)), sid


def test_lab_data_is_separated_from_operational_views(env):
    from ghostpaper.cps import redteam
    from ghostpaper.cps.correlate import timeline

    res = redteam.run_sync("RT-03", seed=3)
    with db_session() as db:
        assert all(a.scenario_run == res["run_id"] for a in db.execute(select(CpsAlert)).scalars())
        items = timeline(db, scenario_run=res["run_id"])
        assert items and all(i["source_mode"] == "SIMULATED" for i in items)
        assert all(i["evidentiary_strength"] in ("SIMULATED_NOT_EVIDENCE", "REJECTED_NOT_EVIDENCE") for i in items)


def test_live_lab_start_pause_resume_reset_via_api(seeded):
    from fastapi.testclient import TestClient

    from ghostpaper.main import create_app
    from ghostpaper.seed import DEMO_PASSWORD

    with TestClient(create_app()) as c:
        r = c.post("/api/auth/login", json={"username": "admin", "password": DEMO_PASSWORD})
        c.headers["X-CSRF-Token"] = r.json()["csrf"]
        assert c.post("/api/cps/lab/start", json={"scenario_id": "RT-07", "seed": 1, "pace_s": 0.3}).json()["state"] == "RUNNING"
        assert c.post("/api/cps/lab/start", json={"scenario_id": "RT-01"}).status_code == 409
        assert c.post("/api/cps/lab/pause").json()["state"] == "PAUSED"
        n = len(c.get("/api/cps/lab/state").json()["log"])
        time.sleep(0.8)
        assert len(c.get("/api/cps/lab/state").json()["log"]) == n  # nothing advances while paused
        assert c.post("/api/cps/lab/resume").json()["state"] == "RUNNING"
        for _ in range(100):
            st = c.get("/api/cps/lab/state").json()
            if st["state"] == "COMPLETED":
                break
            time.sleep(0.1)
        assert st["state"] == "COMPLETED" and st["result"]["outcome"] == "AS_EXPECTED"
        c.post("/api/cps/lab/start", json={"scenario_id": "NC-01", "seed": 1, "pace_s": 1.0})
        assert c.post("/api/cps/lab/reset").json()["state"] == "IDLE"
        runs = c.get("/api/cps/lab/runs").json()
        assert {r["status"] for r in runs} >= {"COMPLETED", "RESET"}  # reset runs are recorded, not deleted
        inv = client_for("investigator")
        assert inv.post("/api/cps/lab/start", json={"scenario_id": "RT-01"}).status_code == 403
        assert inv.get("/api/cps/lab/scenarios").status_code == 200
        assert inv.post("/api/cps/custody/lookup", json={"serial": "GPS-00000-00000-00000-00000"}).json()["result"] == "UNREGISTERED"


def test_sentinel_service_start_inject_stop_via_api(seeded):
    from fastapi.testclient import TestClient

    from ghostpaper.main import create_app
    from ghostpaper.seed import DEMO_PASSWORD

    with TestClient(create_app()) as c:
        c.headers["X-CSRF-Token"] = c.post("/api/auth/login", json={"username": "admin", "password": DEMO_PASSWORD}).json()["csrf"]
        st = c.post("/api/cps/rf/start", json={"mode": "simulated"}).json()
        assert st["running"] and st["source_mode"] == "SIMULATED"
        assert c.post("/api/cps/rf/sim/inject", json={"name": "covert-868"}).status_code == 200
        for _ in range(150):
            ev = c.get("/api/cps/events?event_type=RF_DETECTION").json()
            if any(abs(e["payload"]["detection"]["centre_hz"] - 866.5e6) < 100e3 for e in ev):
                break
            time.sleep(0.1)
        assert any(abs(e["payload"]["detection"]["centre_hz"] - 866.5e6) < 100e3 for e in ev)
        assert all(e["evidentiary_strength"] == "SIMULATED_NOT_EVIDENCE" for e in ev)
        assert not c.post("/api/cps/rf/stop").json()["running"]
        assert c.post("/api/cps/rf/validate", json={"centre_hz": 50e6}).json()["valid"] is False
