"""Device middleware: enrolment, signatures, replay/sequence, revocation, time quality,
offline buffering, transports (MQTT / HTTP / DB down), evidence integrity, source-mode separation."""
import json

import httpx
import pytest
from sqlalchemy import select

from ghostpaper.crypto.primitives import SigningKey, b64e
from ghostpaper.db import db_session
from ghostpaper.models import CpsAlert, CpsEvent

from .conftest import client_for

T0 = 1_800_000_000.0


def _dev(dtype="SMART_LOCK", mode="SIMULATED", name="lock-1", clock=None):
    from ghostpaper.cps.devices import DeviceIdentity
    from ghostpaper.cps.middleware import enrol_device, enrollment_nonce

    ident = DeviceIdentity(name, dtype, mode, clock=clock or (lambda: T0))
    with db_session() as db:
        n = enrollment_nonce()
        enrol_device(db, device_id=name, device_type=dtype, source_mode=mode, ed25519_pk=ident.public_b64, nonce=n, proof=ident.sign_enrollment(n))
    return ident


def _send(ev, received=T0 + 1, transport="DIRECT"):
    from ghostpaper.cps.middleware import ingest

    raw = ev if isinstance(ev, dict) else ev.to_dict()
    with db_session() as db:
        return ingest(db, raw, received_at=received, transport=transport)


def _tel(ident, **kw):
    return ident.emit("LOCK_TELEMETRY", {"door": "CLOSED", "lock": "LOCKED", "tamper_loop": "INTACT", "gnss": {"fix": True, "lat": 28.5, "lon": 77.3}, **kw})


def test_valid_event_accepted_and_chained(env):
    d = _dev()
    a, b = _tel(d), _tel(d)
    assert _send(a)["status"] == "ACCEPTED"
    assert _send(b)["status"] == "ACCEPTED"
    assert b.previous_event_hash == a.event_hash()


def test_forged_signature_rejected_and_preserved(env):
    from ghostpaper.cps import middleware as _m

    _m._reject_audit.clear()
    d = _dev()
    _send(_tel(d))
    from ghostpaper.cps.devices import DeviceIdentity

    fake = DeviceIdentity("lock-1", "SMART_LOCK", "SIMULATED", clock=lambda: T0)
    fake.seq, fake.prev = d.seq, d.prev
    r = _send(fake.emit("LOCK_OPENED", {"authorized": True}))
    assert r["status"] == "REJECTED_BAD_SIGNATURE"
    assert r["alerts"][0]["rule"] == "FORGED_DEVICE_EVENT" and r["alerts"][0]["control"] == "PREVENTED"
    with db_session() as db:
        row = db.execute(select(CpsEvent).where(CpsEvent.verification_status == "REJECTED_BAD_SIGNATURE")).scalar_one()
        assert row.event_type == "LOCK_OPENED"  # stored as rejected input, kept as evidence
        assert db.execute(select(CpsAlert).where(CpsAlert.rule == "UNAUTHORIZED_OPENING")).first() is None  # never interpreted


def test_payload_tamper_rejected(env):
    d = _dev()
    raw = _tel(d).to_dict()
    raw["payload"]["door"] = "OPEN"
    assert _send(raw)["status"] == "REJECTED_PAYLOAD_HASH"
    raw2 = _tel(d).to_dict()
    raw2["payload"]["door"] = "OPEN"
    from ghostpaper.cps.schema import payload_hash

    raw2["payload_hash"] = payload_hash(raw2["payload"])  # attacker recomputes the hash -> signature breaks
    assert _send(raw2)["status"] == "REJECTED_BAD_SIGNATURE"


def test_unknown_device_and_malformed(env):
    from ghostpaper.cps.devices import DeviceIdentity

    assert _send(DeviceIdentity("ghost", "SDR", "SIMULATED", clock=lambda: T0).emit("X", {}))["status"] == "REJECTED_UNKNOWN_DEVICE"
    assert _send({"event_id": "x"})["status"] == "REJECTED_MALFORMED"


def test_duplicate_suppressed_then_replay_rejected(env):
    d = _dev()
    ev = _tel(d)
    assert _send(ev, received=T0 + 1)["status"] == "ACCEPTED"
    r = _send(ev, received=T0 + 5)
    assert r["status"] == "DUPLICATE_SUPPRESSED" and r["alerts"] == []
    r = _send(ev, received=T0 + 1000)
    assert r["status"] == "REJECTED_REPLAY" and r["alerts"][0]["rule"] == "REPLAY_ATTEMPT"


def test_sequence_conflict_and_fork(env):
    d = _dev()
    a = _tel(d)
    _send(a)
    seq, prev = d.seq, d.prev
    b = _tel(d)
    _send(b)
    d.seq, d.prev = seq, prev  # device (or key thief) re-uses seq 2 with different content
    assert _send(_tel(d, door="OPEN"))["status"] == "REJECTED_SEQUENCE_CONFLICT"
    d.seq, d.prev = 2, "f" * 64  # seq 3 that does not chain to seq 2
    assert _send(_tel(d))["status"] == "REJECTED_CHAIN_MISMATCH"


def test_gap_then_out_of_order_delivery(env):
    d = _dev()
    e1, e2, e3 = _tel(d), _tel(d), _tel(d)
    assert _send(e1)["status"] == "ACCEPTED"
    r = _send(e3)
    assert r["status"] == "ACCEPTED_FLAGGED" and any(f.startswith("GAP") for f in r["flags"])
    r = _send(e2)
    assert r["status"] == "ACCEPTED_FLAGGED" and any(f.startswith("OUT_OF_ORDER") for f in r["flags"])


def test_clock_uncertainty_flags(env):
    d = _dev()
    d.clock = lambda: T0 - 600
    assert any(f.startswith("DELAYED") for f in _send(_tel(d), received=T0)["flags"])
    d.clock = lambda: T0 + 600
    assert any(f.startswith("CLOCK_AHEAD") for f in _send(_tel(d), received=T0)["flags"])
    d.time_status = "UNKNOWN"
    d.clock = lambda: T0
    assert any(f.startswith("UNTRUSTED_TIME") for f in _send(_tel(d), received=T0)["flags"])


def test_revoked_device_rejected(env):
    from ghostpaper.cps.middleware import revoke_device

    d = _dev()
    _send(_tel(d))
    with db_session() as db:
        revoke_device(db, "lock-1", "stolen")
    r = _send(_tel(d))
    assert r["status"] == "REJECTED_REVOKED_DEVICE" and r["alerts"][0]["rule"] == "REVOKED_DEVICE_ACTIVE"


def test_simulated_device_cannot_report_physical(env):
    d = _dev()
    r = _send(d.emit("LOCK_TELEMETRY", {"door": "CLOSED"}, source_mode="PHYSICAL"))
    assert r["status"] == "REJECTED_SOURCE_MODE"
    p = _dev(dtype="SDR", mode="PHYSICAL", name="a100-real")
    assert _send(p.emit("SDR_STATUS", {"state": "CONNECTED"}, source_mode="HARDWARE_IN_LOOP"))["status"] == "ACCEPTED"


def test_evidentiary_strength_by_source_mode(env):
    sim = _dev()
    phy = _dev(dtype="SDR", mode="PHYSICAL", name="a100-real")
    assert _send(_tel(sim))["event"]["evidentiary_strength"] == "SIMULATED_NOT_EVIDENCE"
    assert _send(phy.emit("SDR_STATUS", {"state": "CONNECTED"}))["event"]["evidentiary_strength"] == "DEVICE_SIGNED_OBSERVATION"
    assert _send(phy.emit("SDR_STATUS", {"state": "X"}, source_mode="HARDWARE_IN_LOOP"))["event"]["evidentiary_strength"] == "LABORATORY_MEASUREMENT"
    from ghostpaper.cps.devices import DeviceIdentity

    fake = DeviceIdentity("a100-real", "SDR", "PHYSICAL", clock=lambda: T0)
    assert _send(fake.emit("SDR_STATUS", {}))["event"]["evidentiary_strength"] == "REJECTED_NOT_EVIDENCE"


def test_enrolment_requires_proof_and_single_use_nonce(env):
    from ghostpaper.cps.devices import DeviceIdentity
    from ghostpaper.cps.middleware import DeviceError, enrol_device, enrollment_nonce

    ident = DeviceIdentity("rdr-1", "RFID_READER", "SIMULATED")
    other = DeviceIdentity("rdr-1", "RFID_READER", "SIMULATED")
    with db_session() as db:
        n = enrollment_nonce()
        with pytest.raises(DeviceError) as e:
            enrol_device(db, device_id="rdr-1", device_type="RFID_READER", source_mode="SIMULATED", ed25519_pk=ident.public_b64, nonce=n,
                         proof=other.sign_enrollment(n))
        assert e.value.code == "BAD_PROOF"
        with pytest.raises(DeviceError) as e:  # the nonce was consumed by the failed attempt
            enrol_device(db, device_id="rdr-1", device_type="RFID_READER", source_mode="SIMULATED", ed25519_pk=ident.public_b64, nonce=n,
                         proof=ident.sign_enrollment(n))
        assert e.value.code == "BAD_NONCE"
        n = enrollment_nonce()
        enrol_device(db, device_id="rdr-1", device_type="RFID_READER", source_mode="SIMULATED", ed25519_pk=ident.public_b64, nonce=n,
                     proof=ident.sign_enrollment(n))
        n = enrollment_nonce()
        with pytest.raises(DeviceError) as e:
            from ghostpaper.cps.devices import enrollment_statement

            proof = b64e(ident.key.sign(enrollment_statement("rdr-2", "RFID_READER", "SIMULATED", ident.public_b64, n)))
            enrol_device(db, device_id="rdr-2", device_type="RFID_READER", source_mode="SIMULATED", ed25519_pk=ident.public_b64, nonce=n, proof=proof)
        assert e.value.code == "KEY_REUSED"


# ------------------------------------------------------------------ edge buffering / transports
def _agent(env, transport, ident):
    from ghostpaper.cps.edge import EdgeAgent

    return EdgeAgent(ident, env["tmp"] / "edge.sqlite", transport, clock=ident.clock)


def _deliver(events, name):
    return [{"event_id": e["event_id"], "status": _send(e, transport=name)["status"]} for e in events]


def test_offline_buffering_and_resync_after_outage(env):
    from ghostpaper.cps.transport import DirectTransport, SimulatedLinkTransport

    t = {"now": T0}
    clock = lambda: t["now"]
    lock = _dev(clock=clock)
    edge = _dev(dtype="EDGE_AGENT", name="edge-1", clock=clock)
    link = SimulatedLinkTransport(DirectTransport(_deliver), outages=[(T0 + 10, T0 + 400)], clock=clock)
    agent = _agent(env, link, edge)
    for k in range(8):
        t["now"] = T0 + k * 60
        agent.enqueue(_tel(lock))
        r = agent.flush()
        if T0 + 10 <= t["now"] < T0 + 400:
            assert r["link"] == "DOWN" and r["pending"] > 0
    assert agent.pending() == 0
    with db_session() as db:
        rows = db.execute(select(CpsEvent).where(CpsEvent.device_id == "lock-1")).scalars().all()
        assert len(rows) == 8 and all(r.verification_status.startswith("ACCEPTED") for r in rows)
        assert [r.sequence_number for r in rows] == list(range(1, 9))
        assert db.execute(select(CpsAlert).where(CpsAlert.rule == "CONNECTIVITY_LOSS")).scalar_one()


def test_buffer_is_bounded_and_refusals_counted(env):
    from ghostpaper.cps.transport import DirectTransport, SimulatedLinkTransport

    lock = _dev()
    link = SimulatedLinkTransport(DirectTransport(_deliver))
    link.forced_down = True
    from ghostpaper.cps.edge import EdgeAgent

    agent = EdgeAgent(lock, env["tmp"] / "b.sqlite", link, max_rows=3)
    assert [agent.enqueue(_tel(lock)) for _ in range(5)] == [True, True, True, False, False]
    assert agent.status()["refused_buffer_full"] == 2 and agent.pending() == 3


def test_mqtt_broker_down_keeps_events_buffered(env):
    from ghostpaper.cps.transport import MqttTransport

    lock = _dev()
    agent = _agent(env, MqttTransport("127.0.0.1", 1), lock)  # nothing listens on port 1
    agent.enqueue(_tel(lock))
    r = agent.flush()
    assert r["link"] == "DOWN" and r["pending"] == 2 and "unreachable" in r["error"]  # the event + the agent's heartbeat


def test_backend_database_down_keeps_events_buffered(env):
    from ghostpaper.cps.transport import HttpTransport

    lock = _dev()
    client = httpx.Client(transport=httpx.MockTransport(lambda req: httpx.Response(503, json={"detail": "database unavailable"})))
    agent = _agent(env, HttpTransport("http://gp/api/cps/ingest", client=client), lock)
    agent.enqueue(_tel(lock))
    r = agent.flush()
    assert r["link"] == "DOWN" and r["pending"] == 2 and "503" in r["error"]  # the event + the agent's heartbeat


def test_http_ingest_endpoint_verifies_signatures(seeded):
    from fastapi.testclient import TestClient

    from ghostpaper.main import create_app

    import time

    lock = _dev(clock=time.time)
    c = TestClient(create_app())
    good, bad = _tel(lock).to_dict(), _tel(lock).to_dict()
    bad["signature"] = b64e(SigningKey.generate().sign(b"x"))
    r = c.post("/api/cps/ingest", json={"events": [good, bad]})
    assert r.status_code == 200
    assert [x["status"] for x in r.json()["results"]] == ["ACCEPTED", "REJECTED_BAD_SIGNATURE"]


# ------------------------------------------------------------------ evidence
def test_evidence_hash_verification_detects_tampering(env):
    from ghostpaper.cps.evidence import get_store, store_evidence, verify_evidence

    with db_session() as db:
        row = store_evidence(db, b"iq-bytes" * 100, kind="IQ_CAPTURE", source_mode="SIMULATED")
        sha = row.sha256
        assert verify_evidence(db, sha)["intact"]
        path = get_store()._path(sha)
        path.write_bytes(b"altered")
        v = verify_evidence(db, sha)
        assert v["registered"] and not v["intact"] and v["actual_sha256"] != sha
        assert not verify_evidence(db, "0" * 64)["registered"]


def test_evidence_budget_refuses_instead_of_deleting(env):
    from ghostpaper.cps.evidence import BudgetExceeded, LocalEvidenceStore

    st = LocalEvidenceStore(env["tmp"] / "ev", budget=100)
    st.put(b"a" * 80, kind="x", source_mode="SIMULATED", device_id=None, meta={})
    with pytest.raises(BudgetExceeded):
        st.put(b"b" * 80, kind="x", source_mode="SIMULATED", device_id=None, meta={})
    assert len([p for p in (env["tmp"] / "ev").rglob("*") if p.is_file()]) == 1


def test_device_api_requires_admin_and_lists_devices(seeded):
    _dev()
    inv = client_for("investigator")
    assert inv.post("/api/cps/devices/nonce").status_code == 403
    adm = client_for("admin")
    assert any(d["device_id"] == "lock-1" for d in adm.get("/api/cps/devices").json())
    r = adm.post("/api/cps/devices/lock-1/revoke", json={"reason": "test revoke"})
    assert r.status_code == 200 and r.json()["status"] == "REVOKED"
    ov = adm.get("/api/cps/overview").json()
    assert "sentinel" in ov and "strength_legend" in ov
    assert json.dumps(ov)  # serialisable


def test_silent_device_detected_during_outage(env):
    from ghostpaper.cps.rules import check_liveness

    d = _dev()
    _send(_tel(d), received=T0)
    with db_session() as db:
        assert check_liveness(db, now=T0 + 60, silent_after_s=180) == []
        a = check_liveness(db, now=T0 + 400, silent_after_s=180)
        assert a and a[0]["rule"] == "DEVICE_SILENT" and a[0]["device_id"] == "lock-1"
        assert check_liveness(db, now=T0 + 420, silent_after_s=180) == []  # not repeated


def test_deliberately_stopped_sensor_is_not_reported_silent(env):
    from ghostpaper.cps.rules import check_liveness

    d = _dev(dtype="SDR", name="a100-x")
    _send(d.emit("SDR_STATUS", {"state": "CONNECTED"}), received=T0)
    _send(d.emit("SDR_STATUS", {"state": "STOPPED"}), received=T0 + 1)
    with db_session() as db:
        assert check_liveness(db, now=T0 + 3600, silent_after_s=180) == []


def test_edge_agent_heartbeat_keeps_agent_alive_but_not_through_an_outage(env):
    from ghostpaper.cps.rules import check_liveness
    from ghostpaper.cps.transport import DirectTransport, SimulatedLinkTransport

    t = {"now": T0}
    clock = lambda: t["now"]
    edge = _dev(dtype="EDGE_AGENT", name="edge-1", clock=clock)
    link = SimulatedLinkTransport(DirectTransport(lambda evs, n: [{"event_id": e["event_id"], "status": _send(e, received=t["now"], transport=n)["status"]} for e in evs]),
                                  outages=[(T0 + 600, T0 + 1200)], clock=clock)
    agent = _agent(env, link, edge)
    for k in range(0, 600, 30):  # healthy link: heartbeats every 30 s
        t["now"] = T0 + k
        agent.flush()
    with db_session() as db:
        assert check_liveness(db, now=T0 + 600, silent_after_s=180) == []
    for k in range(600, 1000, 30):  # outage: heartbeats are buffered, so the server sees silence
        t["now"] = T0 + k
        agent.flush()
    with db_session() as db:
        a = check_liveness(db, now=T0 + 1000, silent_after_s=180)
        assert [x["device_id"] for x in a] == ["edge-1"]


def test_junk_flood_is_stored_but_does_not_multiply_alerts_or_audit(env):
    from ghostpaper.cps.devices import DeviceIdentity
    from ghostpaper.models import AuditEvent

    d = _dev()
    fake = DeviceIdentity("lock-1", "SMART_LOCK", "SIMULATED", clock=lambda: T0)
    with db_session() as db:
        a0 = db.execute(select(AuditEvent)).scalars().all().__len__()
    for _ in range(40):
        assert _send(fake.emit("LOCK_OPENED", {"authorized": True}))["status"] == "REJECTED_BAD_SIGNATURE"
    with db_session() as db:
        assert len(db.execute(select(CpsEvent).where(CpsEvent.verification_status == "REJECTED_BAD_SIGNATURE")).scalars().all()) == 40
        assert len(db.execute(select(CpsAlert).where(CpsAlert.rule == "FORGED_DEVICE_EVENT")).scalars().all()) == 1
        assert len(db.execute(select(AuditEvent)).scalars().all()) - a0 == 1
