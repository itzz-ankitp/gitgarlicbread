"""External edge agent: simulated RFID reader + transit-lock twins publishing SIGNED events
through a real transport (HTTPS, HTTPS bound to a 5G UE tunnel, or MQTT), with an SQLite
store-and-forward buffer. Every device it enrols is SIMULATED.

  # LAN, HTTPS
  python scripts/edge_agent.py --api http://127.0.0.1:8000 --transport https
  # Private 5G: run on the UERANSIM host, bind to the UE tunnel address (ip addr show uesimtun0)
  python scripts/edge_agent.py --api https://gp.lab:8443 --transport https --bind 10.45.0.2 --ca ca.pem --cert edge.crt --key edge.key
  # MQTT (Mosquitto)
  python scripts/edge_agent.py --api http://127.0.0.1:8000 --transport mqtt --mqtt-host 127.0.0.1 --mqtt-user gp-edge

Enrolment needs an ADMIN session once (GP_ADMIN_USER / GP_ADMIN_PASSWORD); the device keys are
created HERE and only their public keys leave this host, with a proof-of-possession signature.
"""
import argparse
import os
import sys
import time
from pathlib import Path

import httpx

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from ghostpaper.cps.adapters import AdapterError  # noqa: E402
from ghostpaper.cps.devices import DeviceIdentity  # noqa: E402
from ghostpaper.cps.edge import EdgeAgent  # noqa: E402
from ghostpaper.cps.transport import HttpTransport, MqttTransport, SimulatedLinkTransport  # noqa: E402

ROUTE = [(28.5355, 77.3910), (28.5700, 77.3800), (28.6100, 77.4100), (28.6420, 77.4350), (28.6692, 77.4538)]


def enrol(api: str, ident: DeviceIdentity, location: str, verify) -> None:
    c = httpx.Client(base_url=api, verify=verify, timeout=10)
    r = c.post("/api/auth/login", json={"username": os.environ.get("GP_ADMIN_USER", "admin"), "password": os.environ["GP_ADMIN_PASSWORD"]})
    r.raise_for_status()
    c.headers["X-CSRF-Token"] = r.json()["csrf"]
    c.headers["X-GP-Client"] = "web"
    n = c.post("/api/cps/devices/nonce").json()["nonce"]
    r = c.post("/api/cps/devices", json={"device_id": ident.device_id, "device_type": ident.device_type, "source_mode": "SIMULATED",
                                         "ed25519_pk": ident.public_b64, "nonce": n, "proof": ident.sign_enrollment(n), "location": location})
    if r.status_code == 409:
        return  # already enrolled with this key
    r.raise_for_status()


def identity(keys: Path, name: str, dtype: str, api: str, location: str, verify) -> DeviceIdentity:
    p = keys / f"{name}.json"
    if p.exists():
        return DeviceIdentity.load(p)
    ident = DeviceIdentity(name, dtype, "SIMULATED")
    enrol(api, ident, location, verify)
    ident.save(p)
    return ident


def main():
    from ghostpaper.cps.custody import SimulatedRFIDReader
    from ghostpaper.cps.transit import SimulatedSmartLock

    ap = argparse.ArgumentParser()
    ap.add_argument("--api", required=True)
    ap.add_argument("--transport", choices=["https", "mqtt"], default="https")
    ap.add_argument("--bind", help="source IP to bind (UE tunnel address for the private-5G path)")
    ap.add_argument("--ca"), ap.add_argument("--cert"), ap.add_argument("--key")
    ap.add_argument("--mqtt-host", default="127.0.0.1"), ap.add_argument("--mqtt-port", type=int, default=1883), ap.add_argument("--mqtt-user")
    ap.add_argument("--simulate-outages", action="store_true", help="wrap the transport in a simulated UE link with periodic outages")
    ap.add_argument("--buffer", default="edge.sqlite"), ap.add_argument("--keys", default="edge-keys")
    ap.add_argument("--interval", type=float, default=5.0), ap.add_argument("--name", default="edge-sim")
    a = ap.parse_args()
    keys = Path(a.keys)
    keys.mkdir(parents=True, exist_ok=True, mode=0o700)
    verify = a.ca or True
    for attempt in range(30):  # the API may still be starting
        try:
            lock = identity(keys, f"{a.name}-lock", "SMART_LOCK", a.api, "transit trunk (twin)", verify)
            reader = identity(keys, f"{a.name}-reader", "RFID_READER", a.api, "dispatch vault (twin)", verify)
            edge = identity(keys, f"{a.name}-agent", "EDGE_AGENT", a.api, "edge agent", verify)
            break
        except (httpx.HTTPError, KeyError) as e:
            print("waiting for API:", e)
            time.sleep(3)
    else:
        sys.exit("could not enrol devices")
    if a.transport == "mqtt":
        tr = MqttTransport(a.mqtt_host, a.mqtt_port, tls_ca=a.ca, cert=(a.cert, a.key) if a.cert else None, client_id=a.name)
        if a.mqtt_user:
            tr.c.username_pw_set(a.mqtt_user, os.environ.get("GP_MQTT_PASSWORD", ""))
    else:
        tr = HttpTransport(a.api.rstrip("/") + "/api/cps/ingest", ca=verify, cert=(a.cert, a.key) if a.cert else None, local_address=a.bind)
    if a.simulate_outages:
        t0 = time.time()
        tr = SimulatedLinkTransport(tr, name="SIM_5G_UE", outages=[(t0 + 60 + k * 300, t0 + 120 + k * 300) for k in range(100)])
    agent = EdgeAgent(edge, a.buffer, tr)
    twin = SimulatedSmartLock(lock.device_id, "SHP-EDGE", ROUTE, custody_pk=b"\0" * 32)
    twin.moving = True
    rdr = SimulatedRFIDReader(reader.device_id, "dispatch vault")
    print(f"edge agent running: transport={tr.name} devices={lock.device_id},{reader.device_id} (SIMULATED)")
    while True:
        twin.step(a.interval)
        agent.enqueue(lock.emit("LOCK_TELEMETRY", twin.telemetry(), shipment_id="SHP-EDGE"))
        agent.enqueue(reader.emit("RFID_INVENTORY", rdr.inventory()))
        r = agent.flush()
        for ident in (lock, reader, edge):
            ident.save(keys / f"{ident.device_id}.json")
        print(time.strftime("%H:%M:%S"), r)
        time.sleep(a.interval)


if __name__ == "__main__":
    try:
        main()
    except AdapterError as e:
        sys.exit(str(e))
