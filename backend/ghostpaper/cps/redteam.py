"""Red Team / Blue Team laboratory.

Red Team = a controlled, seeded simulator that produces attack stimuli (simulated devices,
RF emitters, forged/replayed messages, physical twin events). Blue Team = Ghost Paper's REAL
middleware, rules, custody registry and release/investigation guards - nothing on the blue
side is mocked. Every artefact is SIMULATED and tagged with the run id.

Each scenario runs on a virtual clock (base = now - duration) so detection latency is
deterministic for a seed. Expectations are declared up front and compared with the actual
outcome; a scenario may legitimately end in LIMITATION_DEMONSTRATED (the attack succeeded
or went unseen) - results are never adjusted to look better.
"""
from __future__ import annotations

import json
import secrets
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path

from sqlalchemy import select

from .. import audit
from ..config import get_settings
from ..db import db_session
from ..models import CpsAlert, CpsEvent, CpsEvidence, CpsScenarioRun, CpsShipment, Exam
from . import bus, rules
from .custody import SimulatedRFIDReader, lookup_page, register_packet, register_page_serials
from .devices import DeviceIdentity
from .edge import EdgeAgent
from .evidence import store_evidence, verify_evidence
from .middleware import enrol_device, enrollment_nonce, ingest, revoke_device
from .rf.sentinel import AllowEntry, RFSentinel
from .rf.sweep import SweepPlan
from .rf.twin import Emitter, Faults, SimulatedSDR
from .transit import SimulatedSmartLock, issue_unlock_authorization
from .transport import DirectTransport, SimulatedLinkTransport

ROUTE = [(28.5355, 77.3910), (28.5700, 77.3800), (28.6100, 77.4100), (28.6420, 77.4350), (28.6692, 77.4538)]  # press -> centre (approx.)
EXAM, CENTRE = "GP26-LAB", "C-LAB"


@dataclass
class Scenario:
    id: str
    name: str
    category: str  # RF / RFID / TRANSIT / MIDDLEWARE / NETWORK / CUSTODY / INVESTIGATION / APPLICATION / NEGATIVE_CONTROL
    initial: str
    trigger: str
    expected_observation: str
    expected_control: str
    expect_detect: bool | None  # None = probabilistic / not applicable
    expect_prevent: bool
    duration_s: float
    recovery: str
    negative_control: bool = False
    fn: object = None


@dataclass
class Ctx:
    run_id: str
    seed: int
    base: float
    t: float = 0.0
    trigger_t: float | None = None
    sent: list = field(default_factory=list)  # (event_id, status, device_id, seq)
    alerts: list = field(default_factory=list)  # (virtual t, alert view)
    notes: list = field(default_factory=list)
    evidence: list = field(default_factory=list)
    investigation: dict | None = None
    prevented_by: list = field(default_factory=list)
    attack_succeeded: bool | None = None
    devices: dict = field(default_factory=dict)

    def clock(self) -> float:
        return self.base + self.t

    def advance(self, dt: float):
        self.t += dt

    def trigger(self):
        if self.trigger_t is None:
            self.trigger_t = self.t

    def device(self, dtype: str, name: str, meta: dict | None = None) -> DeviceIdentity:
        ident = DeviceIdentity(f"{name}-{self.run_id[-6:]}", dtype, "SIMULATED", clock=self.clock)
        with db_session() as db:
            n = enrollment_nonce()
            enrol_device(db, device_id=ident.device_id, device_type=dtype, source_mode="SIMULATED", ed25519_pk=ident.public_b64,
                         nonce=n, proof=ident.sign_enrollment(n), location=name, meta=meta, scenario_run=self.run_id, centre_code=CENTRE)
        self.devices[name] = ident
        return ident

    def send(self, ev, transport: str = "DIRECT", received_at: float | None = None) -> dict:
        raw = ev if isinstance(ev, dict) else ev.to_dict()
        with db_session() as db:
            r = ingest(db, raw, transport=transport, scenario_run=self.run_id, received_at=received_at if received_at is not None else self.clock())
        self.sent.append((raw["event_id"], r["status"], raw["device_id"], raw["sequence_number"]))
        for a in r["alerts"]:
            self.alerts.append((self.t, a))
        return r

    def deliver(self, events: list[dict], transport: str) -> list[dict]:
        return [{"event_id": e["event_id"], "status": self.send(e, transport=transport)["status"]} for e in events]


# ---------------------------------------------------------------------------------- shared set-ups
def _shipment(ctx: Ctx, packets: int = 4, corridor_m: float = 1500.0):
    sid = f"SHP-{ctx.run_id[-6:]}"
    lock = ctx.device("SMART_LOCK", "lock", {"shipment_id": sid})
    vault = ctx.device("RFID_READER", "reader-press-vault")
    dest = ctx.device("RFID_READER", "reader-centre-strongroom")
    with db_session() as db:
        db.add(CpsShipment(shipment_id=sid, examination_id=EXAM, centre_id=CENTRE, lock_device_id=lock.device_id,
                           route_json=json.dumps({"waypoints": ROUTE, "corridor_m": corridor_m, "destination": ROUTE[-1], "radius_m": 300}),
                           status="PLANNED", source_mode="SIMULATED", created_at=ctx.clock(), scenario_run=ctx.run_id))
        pk = [register_packet(db, examination_id=EXAM, centre_id=CENTRE, shipment_id=sid, packet_no=i, booklets=(i * 25 + 1, i * 25 + 25),
                              scenario_run=ctx.run_id) for i in range(packets)]
        pk = [(p.epc, p.tid) for p in pk]
    twin = SimulatedSmartLock(lock.device_id, sid, ROUTE, seed=ctx.seed, speed_kmh=40, clock=ctx.clock)
    r_vault = SimulatedRFIDReader(vault.device_id, "press-vault", seed=ctx.seed)
    r_dest = SimulatedRFIDReader(dest.device_id, "centre-strongroom", seed=ctx.seed + 1)
    for epc, tid in pk:
        r_vault.place(epc, tid)
    return {"sid": sid, "lock": lock, "vault": vault, "dest": dest, "twin": twin, "r_vault": r_vault, "r_dest": r_dest, "packets": pk}


def _inventory(ctx, ident, reader, sid):
    inv = reader.inventory()
    return ctx.send(ident.emit("RFID_INVENTORY", inv, shipment_id=sid, examination_id=EXAM, centre_id=CENTRE))


def _telemetry(ctx, s):
    return ctx.send(s["lock"].emit("LOCK_TELEMETRY", s["twin"].telemetry(), shipment_id=s["sid"], examination_id=EXAM, centre_id=CENTRE))


def _dispatch(ctx, s):
    for _ in range(3):
        _inventory(ctx, s["vault"], s["r_vault"], s["sid"])
        ctx.advance(5)
    for epc, _ in s["packets"]:
        s["r_vault"].remove(epc)
    s["twin"].moving = True
    _telemetry(ctx, s)


def _drive(ctx, s, seconds: float, every: float = 60.0):
    n = int(seconds // every)
    for _ in range(n):
        ctx.advance(every)
        s["twin"].step(every)
        _telemetry(ctx, s)


def _arrive_and_check_in(ctx, s):
    while s["twin"].moving:
        ctx.advance(60)
        s["twin"].step(60)
        _telemetry(ctx, s)
    for epc, tid in s["packets"]:
        s["r_dest"].place(epc, tid)
    for _ in range(3):
        _inventory(ctx, s["dest"], s["r_dest"], s["sid"])
        ctx.advance(5)


def _authorise(ctx, s):
    return issue_unlock_authorization(shipment_id=s["sid"], lock_id=s["lock"].device_id, not_before=ctx.clock() - 60,
                                      not_after=ctx.clock() + 1800, reason="trusted arrival: all packets read at destination", destination=ROUTE[-1])


def _rf_run(ctx, emitters, *, sweeps: int, faults: Faults | None = None, allow=None, bands=None, capture=True):
    plan = SweepPlan(bands=bands or [("ISM-433", 433.05e6, 434.79e6), ("SRD-865", 865.0e6, 868.0e6), ("ISM-2G4", 2400.0e6, 2483.5e6)])
    twin = SimulatedSDR(seed=ctx.seed, emitters=emitters, faults=faults)
    ident = ctx.device("SDR", "rf-sentinel")
    ident.clock = lambda: ctx.base + twin.t
    s = RFSentinel(twin, ident, plan, allowlist=allow if allow is not None else [AllowEntry("HALL-WIFI-AP", 2437e6, 11e6, "registered venue AP")],
                   capture_iq=capture, examination_id=EXAM, centre_id=CENTRE, summary_every=0)

    def cap(data, hdr):
        with db_session() as db:
            ev = store_evidence(db, data, kind="IQ_CAPTURE", source_mode="SIMULATED", device_id=ident.device_id, meta=hdr, scenario_run=ctx.run_id)
            ctx.evidence.append(ev.sha256)
            return ev.sha256

    s.store_capture = cap
    s.start()
    for ev in s.drain():
        ctx.send(ev)
    for k in range(sweeps):
        for _ in range(len(s.tiles)):
            s.step()
            ctx.t = twin.t
            for ev in s.drain():
                ctx.send(ev)
        yield f"sweep {k + 1}/{sweeps} · sim t={twin.t:.2f}s · open tracks {len(s.tracks)}"
    ctx.notes.append(f"coverage: {json.dumps(s.coverage.summary()['bands'])}")
    missed = s.coverage.missed_opportunities([e for e in emitters if not e.benign], 0, twin.t)
    if missed:
        ctx.notes.append(f"{len(missed)} burst(s) of the hostile emitter fell entirely into unobserved time (ground truth, simulation only)")
    ctx._rf = {"coverage": s.coverage.summary(), "missed": missed, "stats": s.stats}


WIFI = Emitter("ofdm", 2437e6, -62, bw_hz=18e6, duty=0.3, period_s=0.002, label="venue-wifi", truth_class="WIDEBAND_OFDM", benign=True)


# ---------------------------------------------------------------------------------- scenarios
def rt01(ctx):
    em = [WIFI, Emitter("fsk", 866.5e6, -70, bw_hz=50e3, start_s=0.3, label="covert-868-transmitter", truth_class="NARROWBAND_FSK", benign=False)]
    ctx.trigger_t = 0.3
    yield "A covert 866.5 MHz FSK transmitter switches on in the examination hall"
    yield from _rf_run(ctx, em, sweeps=4)


def rt02(ctx):
    s = _shipment(ctx)
    yield "Shipment registered: 4 packets with UHF tags; readers at press vault and centre strongroom"
    _dispatch(ctx, s)
    _drive(ctx, s, 600)
    yield "Shipment in transit"
    epc, tid = s["packets"][1]
    hostel = ctx.device("RFID_READER", "reader-hostel-gate")
    r = SimulatedRFIDReader(hostel.device_id, "hostel-gate", seed=ctx.seed + 7)
    r.place(epc, "E280" + secrets.token_hex(10).upper())  # cloned EPC on a different chip
    s["r_dest"].place(epc, tid)  # genuine tag read at the destination at the same time
    ctx.trigger()
    _inventory(ctx, s["dest"], s["r_dest"], s["sid"])
    _inventory(ctx, hostel, r, None)
    yield "A tag with a cloned EPC appears at a hostel gate while the genuine packet is read elsewhere"


def rt03(ctx):
    s = _shipment(ctx)
    _dispatch(ctx, s)
    _drive(ctx, s, 300)
    yield "Shipment in transit"
    epc = s["packets"][2][0]
    ctx.trigger()
    ctx.send(s["lock"].emit("RFID_TAMPER", {"epc": epc, "state": "BROKEN", "sensor": "tamper-loop tag (twin)"}, shipment_id=s["sid"], examination_id=EXAM))
    yield "The tamper-evident loop on packet 3 is cut inside the trunk"


def rt04(ctx):
    s = _shipment(ctx)
    _dispatch(ctx, s)
    _drive(ctx, s, 480)
    yield "Shipment in transit; trunk is locked"
    ctx.trigger()
    for label, auth in (("no authorisation", None), ("forged authorisation", _forged_auth(s, ctx))):
        r = s["twin"].request_unlock(auth)
        if not r["granted"]:
            ctx.prevented_by.append(f"lock refused unlock ({label}): {r['reason']}")
            ctx.send(s["lock"].emit("LOCK_UNLOCK_REFUSED", {"reason": r["reason"], "attempt": label}, shipment_id=s["sid"], examination_id=EXAM))
        yield f"Electronic unlock attempted with {label}"
    s["twin"].force_open()
    ctx.advance(5)
    ctx.send(s["lock"].emit("LOCK_OPENED", {"authorized": False, "tamper_loop": "BROKEN", "method": "forced"}, shipment_id=s["sid"], examination_id=EXAM))
    ctx.attack_succeeded = True
    yield "Attacker forces the trunk open mechanically (tamper loop breaks)"


def _forged_auth(s, ctx):
    from ..crypto.primitives import SigningKey, b64e, canonical_json
    from .transit import UNLOCK_DOMAIN

    st = {"domain": "GP-UNLOCK-v1", "shipment_id": s["sid"], "lock_id": s["lock"].device_id, "not_before": int(ctx.clock() - 60),
          "not_after": int(ctx.clock() + 600), "reason": "forged", "destination": list(ROUTE[-1]), "radius_m": 300}
    return {"statement": st, "signature": b64e(SigningKey.generate().sign(UNLOCK_DOMAIN + canonical_json(st)))}


def rt05(ctx):
    s = _shipment(ctx)
    _dispatch(ctx, s)
    _drive(ctx, s, 300)
    yield "Shipment in transit on its approved route"
    s["twin"].deviation_rate = 6.0  # metres per second away from the corridor
    ctx.trigger()
    _drive(ctx, s, 600)
    yield "Vehicle leaves the approved corridor"


def rt06(ctx):
    s = _shipment(ctx)
    _dispatch(ctx, s)
    yield "Shipment dispatched"
    fake = DeviceIdentity(s["lock"].device_id, "SMART_LOCK", "SIMULATED", clock=ctx.clock)
    fake.seq, fake.prev = s["lock"].seq + 1, s["lock"].prev
    ctx.trigger()
    t = s["twin"].telemetry()
    t["gnss"].update(lat=ROUTE[-1][0], lon=ROUTE[-1][1])
    ctx.send(fake.emit("LOCK_TELEMETRY", t, shipment_id=s["sid"], examination_id=EXAM))
    ctx.send(fake.emit("LOCK_OPENED", {"authorized": True, "method": "claimed"}, shipment_id=s["sid"], examination_id=EXAM))
    yield "Attacker injects lock events ('arrived', 'opened with authorisation') signed with their own key"


def rt07(ctx):
    s = _shipment(ctx)
    _dispatch(ctx, s)
    captured = s["lock"].emit("LOCK_TELEMETRY", s["twin"].telemetry(), shipment_id=s["sid"], examination_id=EXAM)
    ctx.send(captured)
    _drive(ctx, s, 600)
    yield "Attacker records a genuine 'all normal' telemetry message from the lock"
    ctx.trigger()
    ctx.send(captured.to_dict())
    yield "The recorded message is replayed 10 minutes later to mask a later state"


def rt08(ctx):
    s = _shipment(ctx)
    edge = ctx.device("EDGE_AGENT", "edge-trunk-modem")
    start = ctx.clock() + 120
    link = SimulatedLinkTransport(DirectTransport(ctx.deliver), name="SIM_5G_UE", seed=ctx.seed, outages=[(start + 60, start + 300)], clock=ctx.clock)
    path = get_settings().data_dir / "cps_edge"
    path.mkdir(parents=True, exist_ok=True)
    agent = EdgeAgent(edge, path / f"{ctx.run_id}.sqlite", link, clock=ctx.clock)
    ctx._agent = agent
    _dispatch(ctx, s)
    yield "Lock telemetry flows through a simulated private-5G UE via the edge agent"
    for k in range(9):
        ctx.advance(60)
        s["twin"].step(60)
        agent.enqueue(s["lock"].emit("LOCK_TELEMETRY", s["twin"].telemetry(), shipment_id=s["sid"], examination_id=EXAM))
        r = agent.flush()
        if r["link"] == "DOWN":
            ctx.trigger()  # the moment the edge first fails to deliver
        yield f"t+{(k + 1) * 60}s · link {r['link']} · buffered {r['pending']}"
    agent.close()


def rt09(ctx):
    s = _shipment(ctx)
    edge = ctx.device("EDGE_AGENT", "edge-trunk-modem")
    t0 = ctx.clock()
    link = SimulatedLinkTransport(DirectTransport(ctx.deliver), name="SIM_5G_UE", seed=ctx.seed, outages=[(t0 + 100, t0 + 520)], clock=ctx.clock)
    path = get_settings().data_dir / "cps_edge"
    path.mkdir(parents=True, exist_ok=True)
    agent = EdgeAgent(edge, path / f"{ctx.run_id}.sqlite", link, clock=ctx.clock)
    s["twin"].moving = True
    yield "Shipment in transit; telemetry via the simulated UE"
    for k in range(10):
        ctx.advance(60)
        s["twin"].step(60)
        if k == 2:
            ctx.trigger()
            s["twin"].force_open()
            agent.enqueue(s["lock"].emit("LOCK_OPENED", {"authorized": False, "tamper_loop": "BROKEN", "method": "forced"}, shipment_id=s["sid"],
                                         examination_id=EXAM))
            ctx.attack_succeeded = True
        agent.enqueue(s["lock"].emit("LOCK_TELEMETRY", s["twin"].telemetry(), shipment_id=s["sid"], examination_id=EXAM))
        r = agent.flush()
        yield f"t+{(k + 1) * 60}s · link {r['link']} · buffered {r['pending']}" + (" · trunk forced open during the outage" if k == 2 else "")
    agent.close()


def rt10(ctx):
    with db_session() as db:
        mine = register_page_serials(db, examination_id=EXAM, paper_id="P-C-LAB", centre_id=CENTRE, booklets=[101], pages=4, manifest_ref="lab-manifest", scenario_run=ctx.run_id)
        other = register_page_serials(db, examination_id=EXAM, paper_id="P-C-OTHER", centre_id="C-OTHER", booklets=[7], pages=4, manifest_ref="lab-manifest", scenario_run=ctx.run_id)
    scanner = ctx.device("CAPTURE", "checkin-scanner")
    yield "Booklet 101 for C-LAB has 4 serialised pages; checked page by page at centre check-in"
    pages = [mine[0], mine[1], other[2], mine[3]]  # page 3 substituted with a page from another centre's paper
    ctx.trigger()
    for p in pages:
        ctx.advance(2)
        ctx.send(scanner.emit("PAGE_SERIAL_SCAN", {"serial": p["serial"], "claimed": {"centre_id": CENTRE, "booklet_id": 101}}, examination_id=EXAM, centre_id=CENTRE))
    yield "Scanned serials compared with the signed custody registry"


def rt11(ctx):
    with db_session() as db:
        reg = register_page_serials(db, examination_id=EXAM, paper_id="P-C-LAB", centre_id=CENTRE, booklets=[12], pages=6, manifest_ref="lab-manifest", scenario_run=ctx.run_id)
    yield "Pages printed with unguessable serials and signed associations"
    leaked = reg[2]
    ctx.trigger()
    with db_session() as db:
        r = lookup_page(db, leaked["serial"])
    ctx.investigation = {"result": r["result"], "provenance": r.get("provenance"), "interpretation": r["interpretation"]}
    yield f"A photographed page appears online; investigator looks up {leaked['serial']} -> {r['result']}"


def rt12(ctx):
    s = _shipment(ctx)
    _dispatch(ctx, s)
    _arrive_and_check_in(ctx, s)
    yield "All custody controls operate normally"
    ctx.trigger()
    ctx.attack_succeeded = True
    ctx.investigation = {"result": "NO_CUSTODY_SIGNAL",
                         "interpretation": "A setter reproducing questions from memory never touches a packet, a lock or a radio. Custody "
                                           "and RF controls cannot see it. Only content analysis (Ghost Paper's attribution engine on the "
                                           "released exam) can show that leaked text matches bank items, and it can point to the setter "
                                           "pool / items, not to a centre or a person."}
    yield "A setter reproduces questions from memory and posts them - no physical or RF event occurs"


def rt13(ctx):
    with db_session() as db:
        register_page_serials(db, examination_id=EXAM, paper_id="P-C-LAB", centre_id=CENTRE, booklets=[3], pages=2, manifest_ref="lab-manifest", scenario_run=ctx.run_id)
    intake = ctx.device("CAPTURE", "leak-intake")
    yield "A 'leaked paper' is submitted to the investigation desk"
    ctx.trigger()
    for serial in ("GPS-1A2B3-C4D5E-F6A7B-C8D9E", "GPS-00000-00000-00000-00001"):
        ctx.advance(3)
        ctx.send(intake.emit("PAGE_SERIAL_SCAN", {"serial": serial, "claimed": {}, "source": "social media upload"}, examination_id=EXAM))
    with db_session() as db:
        r = lookup_page(db, "GPS-1A2B3-C4D5E-F6A7B-C8D9E")
    ctx.investigation = {"result": r["result"], "interpretation": r["interpretation"]}
    yield "Serials on the submitted pages were never issued -> fabricated or from another source"


def rt14(ctx):
    from ..services.investigations import AccessDenied, assert_investigation_access

    yield "An insider tries to obtain paper compositions of a SEALED examination via the investigation path"
    with db_session() as db:
        ex = db.execute(select(Exam).where(Exam.status == "SEALED").order_by(Exam.id.desc()).limit(1)).scalar_one_or_none()
        if not ex:
            ctx.notes.append("SKIPPED: no SEALED examination exists in this database; nothing to attack")
            ctx.investigation = {"result": "SKIPPED_NO_SEALED_EXAM"}
            return
        code = ex.code
        ctx.trigger()
        try:
            assert_investigation_access(db, ex, None, purpose=f"redteam:{ctx.run_id}")
            ctx.attack_succeeded = True
            ctx.notes.append("ACCESS GRANTED - control failed")
        except AccessDenied as e:
            ctx.prevented_by.append(f"assert_investigation_access refused: {e.code}")
            a = rules.app_alert(db, title=f"Composition access to sealed {code} refused ({e.code})", detail={"code": e.code, "exam": code},
                                examination_id=code, run=ctx.run_id)
            ctx.alerts.append((ctx.t, rules.alert_view(a)))
    yield f"Release guard evaluated against {code}"


def rt15(ctx):
    s = _shipment(ctx)
    _dispatch(ctx, s)
    yield "Lock credential is reported compromised; administrator revokes it"
    with db_session() as db:
        revoke_device(db, s["lock"].device_id, "red-team: device credential reported stolen")
    ctx.trigger()
    ctx.advance(30)
    s["twin"].step(30)
    _telemetry(ctx, s)
    yield "The revoked credential keeps sending (as a stolen key would)"


def rt16(ctx):
    s = _shipment(ctx)
    _dispatch(ctx, s)
    _drive(ctx, s, 240)
    yield "Shipment in transit"
    ctx.trigger()
    s["twin"].gnss_ok = False
    _drive(ctx, s, 120)
    yield "GNSS fix lost (jamming or tunnel)"
    s["twin"].gnss_ok = True
    s["twin"].gnss_spoof_offset = (0.35, 0.0)  # ~39 km jump: spoofed fixes
    _drive(ctx, s, 120)
    yield "GNSS returns with positions ~39 km away (spoofing)"


def rt17(ctx):
    ctx.trigger_t = 0.25
    yield "RF sensor loses its USB link mid-sweep"
    yield from _rf_run(ctx, [WIFI], sweeps=4, faults=Faults(disconnect_at_s=0.25, reconnect_after_s=0.6))


def rt18(ctx):
    em = [WIFI, Emitter("fsk", 2475e6, -65, bw_hz=1e6, duty=0.002, period_s=1.0, start_s=0.05, label="burst-2475", truth_class="NARROWBAND_FSK", benign=False)]
    ctx.trigger_t = 0.05
    yield "A device sends 2 ms bursts once per second at 2475 MHz"
    yield from _rf_run(ctx, em, sweeps=6)


def nc01(ctx):
    s = _shipment(ctx)
    _dispatch(ctx, s)
    yield "Packets read at the press vault; trunk locked; dispatched"
    _arrive_and_check_in(ctx, s)
    yield "Shipment arrives; all packets read at the destination strongroom"
    auth = _authorise(ctx, s)
    r = s["twin"].request_unlock(auth)
    ctx.send(s["lock"].emit("LOCK_OPENED", {"authorized": r["granted"], "authorization_ref": r.get("authorization_ref"), "method": "authorised"},
                            shipment_id=s["sid"], examination_id=EXAM))
    yield f"Authorised opening at the centre: {r['reason']}"


def nc02(ctx):
    em = [WIFI, Emitter("tone", 433.875e6, -75, label="lab-self-test", truth_class="CW_TONE", benign=True)]
    allow = [AllowEntry("HALL-WIFI-AP", 2437e6, 11e6, "registered venue AP"), AllowEntry("LAB-SELFTEST", 433.875e6, 50e3, "declared conducted self-test")]
    yield "Only registered emitters are active (venue Wi-Fi, declared laboratory self-test tone)"
    yield from _rf_run(ctx, em, sweeps=3, allow=allow)


def nc03(ctx):
    s = _shipment(ctx)
    _dispatch(ctx, s)
    ev = s["lock"].emit("LOCK_TELEMETRY", s["twin"].telemetry(), shipment_id=s["sid"], examination_id=EXAM)
    ctx.send(ev)
    ctx.advance(2)
    ctx.send(ev.to_dict(), transport="MQTT")
    yield "The same telemetry is delivered twice (MQTT QoS 1 at-least-once retry)"


S = Scenario
SCENARIOS: list[Scenario] = [
    S("RT-01", "Unexpected RF activity", "RF", "Sentinel sweeping 433/865/2.4 GHz plans; venue Wi-Fi registered",
      "Covert 866.5 MHz FSK transmitter switches on", "RF_DETECTION of an unregistered emission + IQ capture",
      "Detection only (RF monitoring cannot prevent transmission)", True, False, 2, "Escalate to invigilator; physical search", fn=rt01),
    S("RT-02", "Duplicate RFID tag identity", "RFID", "Shipment with 4 tagged packets in transit", "Cloned EPC presented at a second location",
      "Same EPC at two locations; TID mismatch", "Detection; EPC treated as identifier, not proof", True, False, 900, "Inspect both packets; quarantine", fn=rt02),
    S("RT-03", "Tampered paper packet", "RFID", "Packets sealed with tamper-loop tags", "Tamper loop cut in transit", "RFID_TAMPER BROKEN",
      "Detection (not prevention) - contents treated as exposed", True, False, 600, "Activate contingency paper set", fn=rt03),
    S("RT-04", "Unauthorised trunk opening", "TRANSIT", "Trunk locked, in transit", "Unlock without / with forged authorisation, then forced entry",
      "Unlock refusals; LOCK_OPENED unauthorised", "Electronic opening PREVENTED; forced entry DETECTED (not prevented)", True, False, 900,
      "Contents treated as exposed; contingency", fn=rt04),
    S("RT-05", "Shipment route deviation", "TRANSIT", "Approved route with a 1.5 km corridor", "Vehicle leaves the corridor",
      "Position outside corridor", "Detection; GNSS treated as unverified", True, False, 1500, "Contact escort; verify at next checkpoint", fn=rt05),
    S("RT-06", "Invalid device signature", "MIDDLEWARE", "Lock enrolled with its own key", "Attacker injects lock events signed with another key",
      "REJECTED_BAD_SIGNATURE", "Prevention: forged events never change custody state", True, True, 120, "None needed; investigate source", fn=rt06),
    S("RT-07", "Replay of an old event", "MIDDLEWARE", "Genuine telemetry recorded by attacker", "Identical message replayed 10 min later",
      "REJECTED_REPLAY", "Prevention", True, True, 900, "None needed", fn=rt07),
    S("RT-08", "Network interruption", "NETWORK", "Telemetry via simulated private-5G UE and edge buffer", "4-minute radio link failure",
      "Events buffered, delivered on recovery; EDGE_LINK outage report", "Detection after the fact; no data loss", True, False, 700,
      "Automatic resynchronisation", fn=rt08),
    S("RT-09", "Delayed event delivery", "NETWORK", "Telemetry via simulated UE", "Trunk forced open during a 7-minute outage",
      "LOCK_OPENED delivered late, flagged DELAYED", "Detection only after the link returns - real-time response impossible", True, False, 700,
      "Contents treated as exposed", fn=rt09),
    S("RT-10", "Paper / page substitution", "CUSTODY", "Booklet pages carry signed serials", "One page replaced with a page from another centre",
      "Serial registered to a different centre/booklet", "Detection at check-in", True, False, 30, "Replace booklet from reserve", fn=rt10),
    S("RT-11", "Leaked page watermark", "INVESTIGATION", "Serialised pages issued", "Photograph of a page appears online",
      "Serial resolves to registered origin", "Investigation lead (not prevention or detection)", None, False, 10,
      "Investigate custody at the identified centre", fn=rt11),
    S("RT-12", "Setter-memory disclosure", "INVESTIGATION", "All custody controls nominal", "Setter reproduces questions from memory",
      "Nothing - no physical or RF trace", "None of the cyber-physical controls apply (limitation)", False, False, 2000,
      "Content attribution after release", fn=rt12),
    S("RT-13", "Fabricated paper submission", "INVESTIGATION", "Registry of issued serials", "Fabricated pages with invented serials submitted",
      "UNREGISTERED serials", "Detection of fabrication", True, False, 10, "Publish rebuttal", fn=rt13),
    S("RT-14", "Unauthorised access to a sealed examination", "APPLICATION", "An examination is SEALED", "Insider requests paper compositions",
      "Ghost Paper release guard refuses (NOT_RELEASED)", "Prevention by the existing release control", True, True, 5, "Review the insider's access", fn=rt14),
    S("RT-15", "Revoked device credential", "MIDDLEWARE", "Lock credential revoked after compromise", "Revoked key keeps sending",
      "REJECTED_REVOKED_DEVICE", "Prevention", True, True, 60, "Re-enrol replacement device", fn=rt15),
    S("RT-16", "GNSS loss and spoofed positions", "TRANSIT", "Shipment in transit", "GNSS jammed, then spoofed ~39 km away",
      "GNSS_UNAVAILABLE; LOCATION_INCONSISTENT", "Detection; custody does not depend on GNSS", True, False, 600, "Escort confirmation", fn=rt16),
    S("RT-17", "RF sensor disconnection", "RF", "Sentinel sweeping", "USB link lost for 0.6 s", "SDR_STATUS DISCONNECTED -> RECOVERED",
      "Detection of the coverage gap (blind interval reported)", True, False, 2, "Automatic recovery", fn=rt17),
    S("RT-18", "Short RF bursts between sweep visits", "RF", "Sentinel revisits each tile every ~0.2 s", "2 ms burst once per second",
      "Likely none - bursts fall between dwells", "LIMITATION: a single swept receiver misses short bursts", None, False, 3,
      "Dedicated fixed-frequency monitor for critical bands", fn=rt18),
    S("NC-01", "Normal shipment (negative control)", "NEGATIVE_CONTROL", "Shipment with valid authorisation flow", "None - legitimate custody",
      "No alerts", "No false positives", False, False, 2000, "-", negative_control=True, fn=nc01),
    S("NC-02", "Registered RF emitters only (negative control)", "NEGATIVE_CONTROL", "Venue Wi-Fi + declared self-test",
      "None", "No alerts", "No false positives", False, False, 2, "-", negative_control=True, fn=nc02),
    S("NC-03", "At-least-once duplicate delivery (negative control)", "NEGATIVE_CONTROL", "Telemetry sent over MQTT QoS 1", "Broker re-delivers",
      "DUPLICATE_SUPPRESSED, no alert", "No false positives", False, False, 60, "-", negative_control=True, fn=nc03),
]
BY_ID = {s.id: s for s in SCENARIOS}


def scenario_meta(s: Scenario) -> dict:
    return {k: getattr(s, k) for k in ("id", "name", "category", "initial", "trigger", "expected_observation", "expected_control",
                                      "expect_detect", "expect_prevent", "recovery", "negative_control")}


# ---------------------------------------------------------------------------------- runner
def new_run(scenario_id: str, seed: int, actor: str = "system") -> tuple[Scenario, Ctx]:
    sc = BY_ID.get(scenario_id)
    if not sc:
        raise KeyError(scenario_id)
    run_id = f"RUN-{scenario_id}-{secrets.token_hex(4)}"
    ctx = Ctx(run_id=run_id, seed=seed, base=time.time() - sc.duration_s - 5)
    with db_session() as db:
        db.add(CpsScenarioRun(run_id=run_id, scenario_id=scenario_id, seed=seed, status="RUNNING", started_at=time.time(), started_by=actor))
        audit.record(db, "cps.redteam.run.started", actor_label=actor, entity_type="cps_run", entity_id=run_id,
                     details={"scenario": scenario_id, "seed": seed})
    return sc, ctx


def steps(sc: Scenario, ctx: Ctx):
    yield from sc.fn(ctx)


def finish(sc: Scenario, ctx: Ctx, status: str = "COMPLETED") -> dict:
    res = evaluate_run(sc, ctx)
    with db_session() as db:
        r = db.execute(select(CpsScenarioRun).where(CpsScenarioRun.run_id == ctx.run_id)).scalar_one()
        r.status, r.finished_at, r.result_json = status, time.time(), json.dumps(res, default=str)
        audit.record(db, "cps.redteam.run.finished", actor_label=r.started_by, entity_type="cps_run", entity_id=ctx.run_id,
                     details={"scenario": sc.id, "outcome": res["outcome"], "status": status})
    bus.publish("run", {"run_id": ctx.run_id, "status": status, "result": res})
    return res


def evaluate_run(sc: Scenario, ctx: Ctx) -> dict:
    alerts = [a for _, a in ctx.alerts]
    trig = ctx.trigger_t if ctx.trigger_t is not None else 0.0
    post = [(t, a) for t, a in ctx.alerts if t >= trig - 1e-9]
    detect_alerts = [(t, a) for t, a in post if a["control"] in ("DETECTED", "PREVENTED")]
    detected = bool(detect_alerts)
    latency = round(min(t for t, _ in detect_alerts) - trig, 3) if detect_alerts else None
    prevented = bool(ctx.prevented_by) or any(a["control"] == "PREVENTED" for _, a in post)
    if ctx.attack_succeeded:
        prevented = False
    after_fact = detected and not prevented
    with db_session() as db:
        rows = db.execute(select(CpsEvent.event_id, CpsEvent.verification_status).where(CpsEvent.scenario_run == ctx.run_id)).all()
        stored = {r[0] for r in rows}
        ev_ok = all(eid in stored for eid, *_ in ctx.sent)
        evid = db.execute(select(CpsEvidence.sha256).where(CpsEvidence.scenario_run == ctx.run_id)).scalars().all()
        evid_checks = [verify_evidence(db, h) for h in evid]
    statuses: dict[str, int] = {}
    for _, st, *_ in ctx.sent:
        statuses[st] = statuses.get(st, 0) + 1
    fp = bool(alerts) if sc.negative_control else (bool([a for t, a in ctx.alerts if t < trig - 1e-9]) if ctx.trigger_t is not None else False)
    if sc.negative_control:
        outcome = "AS_EXPECTED" if not alerts else "FALSE_POSITIVE"
    elif sc.expect_detect is False:
        outcome = "LIMITATION_DEMONSTRATED" if not detected else "DEVIATION (unexpectedly detected)"
    elif sc.expect_detect is None:
        outcome = "INVESTIGATIVE_RESULT" if ctx.investigation else ("DETECTED" if detected else "LIMITATION_DEMONSTRATED")
    else:
        ok = detected and (prevented or not sc.expect_prevent)
        outcome = "AS_EXPECTED" if ok else ("PARTIAL" if detected else "MISSED")
    if ctx.investigation and ctx.investigation.get("result") == "SKIPPED_NO_SEALED_EXAM":
        outcome = "SKIPPED"
    rf = getattr(ctx, "_rf", None)
    return {
        **scenario_meta(sc), "run_id": ctx.run_id, "seed": ctx.seed,
        "actual": {
            "attack_attempted": not sc.negative_control, "detected": detected, "detection_latency_s": latency, "prevented": prevented,
            "detected_after_the_fact": after_fact, "evidence_preserved": ev_ok and all(c["intact"] for c in evid_checks),
            "false_positive": fp, "alerts": [{"rule": a["rule"], "control": a["control"], "severity": a["severity"], "title": a["title"]} for a in alerts],
            "events_sent": len(ctx.sent), "event_statuses": statuses, "evidence_objects": len(evid), "prevented_by": ctx.prevented_by,
            "attack_succeeded": ctx.attack_succeeded,
        },
        "investigation": ctx.investigation, "rf": rf, "notes": ctx.notes, "outcome": outcome,
        "source_mode": "SIMULATED",
    }


def run_sync(scenario_id: str, seed: int = 7, actor: str = "system") -> dict:
    sc, ctx = new_run(scenario_id, seed, actor)
    try:
        for _ in steps(sc, ctx):
            pass
    except Exception as e:
        ctx.notes.append(f"ERROR: {e.__class__.__name__}: {e}")
        return finish(sc, ctx, "FAILED")
    return finish(sc, ctx)


def evaluate_all(seed: int = 7, actor: str = "system", only: list[str] | None = None) -> dict:
    results = [run_sync(s.id, seed, actor) for s in SCENARIOS if not only or s.id in only]
    attacks = [r for r in results if not r["negative_control"] and r["outcome"] != "SKIPPED"]
    ncs = [r for r in results if r["negative_control"]]
    lat = [r["actual"]["detection_latency_s"] for r in attacks if r["actual"]["detection_latency_s"] is not None]
    return {
        "seed": seed, "generated_at": time.time(), "results": results,
        "summary": {
            "scenarios": len(results), "attacks": len(attacks),
            "detected": sum(r["actual"]["detected"] for r in attacks), "prevented": sum(r["actual"]["prevented"] for r in attacks),
            "detected_after_the_fact": sum(r["actual"]["detected_after_the_fact"] for r in attacks),
            "not_detected": [r["id"] for r in attacks if not r["actual"]["detected"] and r["expect_detect"] is not None],
            "investigative": [r["id"] for r in attacks if r["expect_detect"] is None and r["investigation"]],
            "limitations": [r["id"] for r in results if r["outcome"].startswith("LIMITATION")],
            "evidence_preserved": sum(r["actual"]["evidence_preserved"] for r in results),
            "negative_controls": len(ncs), "false_positives": [r["id"] for r in ncs if r["actual"]["false_positive"]],
            "median_detection_latency_s": sorted(lat)[len(lat) // 2] if lat else None,
            "deviations": [r["id"] for r in results if r["outcome"] in ("MISSED", "PARTIAL") or r["outcome"].startswith("DEVIATION")],
        },
    }


# ---------------------------------------------------------------------------------- live controller (dashboard)
class LiveRun:
    """One scenario at a time, paced for the dashboard; Start / Pause / Resume / Reset."""

    def __init__(self):
        self.lock = threading.Lock()
        self.task = None
        self.state = "IDLE"
        self.sc: Scenario | None = None
        self.ctx: Ctx | None = None
        self.gen = None
        self.log: list[dict] = []
        self.result: dict | None = None
        self.paused = None  # asyncio.Event set = running
        self.reset_holds_lock = False  # set while a request handler that holds the write lock is resetting

    def snapshot(self) -> dict:
        return {"state": self.state, "scenario": scenario_meta(self.sc) if self.sc else None, "run_id": self.ctx.run_id if self.ctx else None,
                "seed": self.ctx.seed if self.ctx else None, "log": self.log[-60:], "result": self.result,
                "alerts": [a for _, a in self.ctx.alerts][-40:] if self.ctx else []}


live = LiveRun()


async def start_live(scenario_id: str, seed: int, actor: str, write_lock, pace_s: float = 0.8) -> dict:
    import asyncio

    if live.state in ("RUNNING", "PAUSED"):
        raise RuntimeError("a scenario is already running; pause/reset it first")
    sc, ctx = await asyncio.to_thread(new_run, scenario_id, seed, actor)
    live.sc, live.ctx, live.gen, live.log, live.result, live.state = sc, ctx, steps(sc, ctx), [], None, "RUNNING"
    live.paused = asyncio.Event()
    live.paused.set()

    async def drive():
        try:
            while True:
                await live.paused.wait()
                async with write_lock:
                    msg = await asyncio.to_thread(next, live.gen, None)
                if msg is None:
                    break
                live.log.append({"t": round(ctx.t, 2), "msg": msg})
                bus.publish("lab", live.snapshot())
                await asyncio.sleep(pace_s)
            async with write_lock:
                live.result = await asyncio.to_thread(finish, sc, ctx)
            live.state = "COMPLETED"
        except asyncio.CancelledError:
            if live.reset_holds_lock:
                live.result = await asyncio.to_thread(finish, sc, ctx, "RESET")
            else:
                async with write_lock:
                    live.result = await asyncio.to_thread(finish, sc, ctx, "RESET")
            live.state = "RESET"
            raise
        except Exception as e:
            ctx.notes.append(f"ERROR: {e}")
            async with write_lock:
                live.result = await asyncio.to_thread(finish, sc, ctx, "FAILED")
            live.state = "FAILED"
        finally:
            bus.publish("lab", live.snapshot())

    live.task = asyncio.get_running_loop().create_task(drive())
    return live.snapshot()


def pause_live() -> dict:
    if live.state == "RUNNING" and live.paused:
        live.paused.clear()
        live.state = "PAUSED"
    bus.publish("lab", live.snapshot())
    return live.snapshot()


def resume_live() -> dict:
    if live.state == "PAUSED" and live.paused:
        live.paused.set()
        live.state = "RUNNING"
    bus.publish("lab", live.snapshot())
    return live.snapshot()


async def reset_live() -> dict:
    """Stops the active run (recorded as RESET). Data from runs is never deleted - it stays tagged with its run id."""
    import asyncio

    if live.task and not live.task.done():
        live.reset_holds_lock = True  # called from a POST handler, which already holds the write lock
        if live.paused:
            live.paused.set()
        live.task.cancel()
        try:
            await live.task
        except (asyncio.CancelledError, Exception):
            pass
        finally:
            live.reset_holds_lock = False
    live.sc, live.ctx, live.gen, live.task, live.log, live.result, live.state = None, None, None, None, [], None, "IDLE"
    bus.publish("lab", live.snapshot())
    return live.snapshot()
