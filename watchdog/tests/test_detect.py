"""Watchdog detection tests using the simulated radio (no hardware needed)."""
import time

import pytest

from ghostwatch import bandplan as bp
from ghostwatch.detect import Detector
from ghostwatch.sdr import SimSDR, Sweeper


def collect(src, n):
    out = []
    sw = Sweeper(src, out.append, lambda e: None)
    sw.start()
    t0 = time.time()
    while len(out) < n and time.time() - t0 < 60:
        time.sleep(0.05)
    sw.stop()
    sw.join(5)
    return out[:n]


@pytest.fixture(scope="module")
def calibrated():
    src = SimSDR()
    det = Detector()
    for s in collect(src, 8):
        det.baseline.add(s)
    det.baseline.finalise()
    return src, det


def run(src, det, n):
    alerts = []
    for s in collect(src, n):
        alerts += det.update(s)[0]
    return alerts


def test_band_plan_covers_ble_advertising_channels():
    covered = [(c - bp.USABLE / 2, c + bp.USABLE / 2) for b, c in bp.plan() if b.key == "ism24"]
    for f in bp.BLE_ADV.values():
        assert any(lo + 1e6 <= f <= hi - 1e6 for lo, hi in covered), f


def test_no_false_alerts_in_quiet_hall(calibrated):
    src, det = calibrated
    assert run(src, det, 8) == []


@pytest.mark.parametrize("signal,band,word", [
    ("uplink", "lte1800ul", "uplink"),
    ("hotspot", "ism24", "Wi-Fi"),
    ("bluetooth", "ism24", "hopping"),
    ("ism433", "ism433", "433"),
])
def test_each_device_type_detected_and_classified(signal, band, word):
    src, det = SimSDR(), Detector()
    for s in collect(src, 8):
        det.baseline.add(s)
    det.baseline.finalise()
    src.injected[signal] = True
    alerts = run(src, det, 6)
    hits = [e for e in alerts if e.band == band and word.lower() in e.kind.lower()]
    assert hits, [(e.band, e.kind) for e in alerts]
    if signal == "ism433":
        assert abs(hits[0].peak_f - 433.97e6) < 0.5e6
    if signal == "bluetooth":
        assert len([e for e in alerts if "hopping" in e.kind]) == 1  # hops folded into one emitter


def test_ble_advertising_activity_flagged():
    src, det = SimSDR(), Detector()
    for s in collect(src, 6):
        det.baseline.add(s)
    det.baseline.finalise()
    src.injected["bluetooth"] = True
    s = collect(src, 2)[-1]
    act = det.ble_activity(s)
    assert set(act) == {37, 38, 39}
    assert sum(v["elevated"] for v in act.values()) >= 2


def test_single_spike_does_not_alert(calibrated):
    src, det = SimSDR(), Detector(persist=2)
    for s in collect(src, 6):
        det.baseline.add(s)
    det.baseline.finalise()
    src.injected["ism433"] = True
    one = collect(src, 1)
    src.injected["ism433"] = False
    rest = collect(src, 3)
    alerts = det.update(one[0])[0]
    for s in rest:
        alerts += det.update(s)[0]
    assert alerts == []


def test_ledger_chain_and_signature(tmp_path):
    import base64

    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

    from ghostwatch.ledger import DOMAIN, Ledger, b64d, b64e

    sk = Ed25519PrivateKey.generate()
    kf = {"kind": "watchdog", "id": "C005", "ed25519_sk": b64e(sk.private_bytes_raw()), "ed25519_pk": b64e(sk.public_key().public_bytes_raw())}
    L = Ledger(tmp_path / "l.jsonl")
    L.load_key(kf)
    for i in range(5):
        L.append("RF_ALERT", {"i": i})
    assert L.verify()[0]
    for e in L.events:
        Ed25519PublicKey.from_public_bytes(b64d(kf["ed25519_pk"])).verify(b64d(e["signature"]), DOMAIN + bytes.fromhex(e["hash"]))
    # reload from disk, tamper a payload -> chain breaks
    L2 = Ledger(tmp_path / "l.jsonl")
    assert L2.verify()[0]
    L2.events[2]["payload"]["i"] = 99
    assert not L2.verify()[0]


@pytest.mark.parametrize("off", [-7.3e6, -2.1e6, 0.9e6, 5.55e6, 7.6e6])
def test_frequency_axis_is_exact(off):
    """A pure tone must land in the coarse bin that contains its true frequency."""
    import numpy as np

    from ghostwatch.detect import psd_chunk

    n = 32768
    centre = 1000e6
    x = (np.exp(2j * np.pi * off * np.arange(n) / bp.FS) + 1e-3 * np.random.default_rng(0).standard_normal(n)).astype(np.complex64)
    _, mx = psd_chunk(x)
    k = int(np.argmax(mx))
    f = centre - bp.USABLE / 2 + (k + 0.5) * bp.BIN_HZ
    assert abs(f - (centre + off)) <= bp.BIN_HZ / 2 + 1


def test_centre_unlocking_key_is_refused(tmp_path):
    from ghostwatch.ledger import Ledger, new_watchdog_keyfile

    L = Ledger(tmp_path / "l.jsonl")
    centre_like = {**new_watchdog_keyfile("C005"), "kind": "centre"}
    with pytest.raises(ValueError, match="own enrolled watchdog key"):
        L.load_key(centre_like)
    L.load_key(new_watchdog_keyfile("C005"))


def test_bystander_identifiers_never_persisted(tmp_path):
    import json

    from ghostwatch.ledger import Ledger, new_watchdog_keyfile

    L = Ledger(tmp_path / "l.jsonl")
    L.load_key(new_watchdog_keyfile("C005"))
    L.append("WIFI_ALERT", {"ssid": "Ravi's iPhone", "bssid": "a2:11:22:33:44:55", "message": "New Wi-Fi network 'Ravi's iPhone' (a2:11:22:33:44:55, ch 6)"})
    L.append("BLUETOOTH_ALERT", {"name": "Galaxy Buds", "address": "7c:aa:bb:cc:dd:ee", "message": "New Bluetooth device 'Galaxy Buds' (7c:aa:bb:cc:dd:ee)"})
    L.append("WIFI_ALERT", {"ssid": "Ravi's iPhone", "bssid": "a2:11:22:33:44:55", "message": "again"})
    disk = (tmp_path / "l.jsonl").read_text()
    for raw in ("Ravi", "a2:11:22:33:44:55", "Galaxy Buds", "7c:aa:bb:cc:dd:ee"):
        assert raw not in disk
    evs = [json.loads(x) for x in disk.splitlines()]
    assert evs[0]["payload"]["bssid"].startswith("hmac:") and evs[0]["payload"]["bssid"] == evs[2]["payload"]["bssid"]  # stable pseudonym
    assert evs[0]["payload"]["bssid"] in evs[0]["payload"]["message"]
    assert L.verify()[0]
    # a different installation (different HMAC key) yields unlinkable pseudonyms
    L2 = Ledger(tmp_path / "other" / "l.jsonl")
    assert L2.pseudonym("bssid", "a2:11:22:33:44:55") != evs[0]["payload"]["bssid"]


def test_events_before_key_stay_unsigned_and_unsynced(tmp_path):
    from ghostwatch.ledger import Ledger

    L = Ledger(tmp_path / "l.jsonl")
    L.append("RF_ALERT", {"i": 1})
    assert L.events[0]["signature"] == ""
    assert [e for e in L.pending() if e["signature"]] == []
