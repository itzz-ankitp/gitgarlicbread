"""RF Sentinel: A100 configuration limits, DSP feature extraction, twin realism, coverage."""
import os

import numpy as np
import pytest

from ghostpaper.cps.adapters import AdapterError, DeviceDisconnected
from ghostpaper.cps.devices import DeviceIdentity
from ghostpaper.cps.rf import dsp, specs
from ghostpaper.cps.rf.classify import heuristic
from ghostpaper.cps.rf.sentinel import RFSentinel
from ghostpaper.cps.rf.sweep import SweepPlan, tiles_for
from ghostpaper.cps.rf.twin import Emitter, Faults, SimulatedSDR

FS = specs.LAB["sample_rate"]


def capture(emitters, fc=433e6, seed=3, n=100_000, gain=40.0, faults=None):
    s = SimulatedSDR(seed=seed, emitters=emitters, faults=faults)
    s.open()
    s.configure(specs.SDRConfig(centre_hz=fc, gain_db=gain))
    s.tune(fc)
    iq, meta = s.read(n)
    return iq, meta, dsp.analyse(iq, FS, fc, specs.LAB["usable_bandwidth_hz"], expected=n, overflows=meta["overflows"], dropped=meta["dropped"])


# ------------------------------------------------------------------ configuration
@pytest.mark.parametrize("kw,needle", [
    ({"sample_rate": 40e6}, "sample rate"),
    ({"bandwidth_hz": 40e6}, "bandwidth"),
    ({"centre_hz": 90e6}, "tuning range"),
    ({"centre_hz": 3.799e9}, "tuning range"),  # +8 MHz of usable span crosses 3.8 GHz
    ({"gain_db": 62}, "gain"),
    ({"antenna": "LNAL"}, "antenna"),
    ({"usable_bandwidth_hz": 25e6}, "usable bandwidth"),
])
def test_invalid_sdr_settings_rejected(kw, needle):
    with pytest.raises(specs.ConfigInvalid) as e:
        specs.validate(specs.SDRConfig(**kw))
    assert any(needle in p for p in e.value.problems)


def test_lab_configuration_valid_with_path_advice():
    assert specs.validate(specs.SDRConfig(centre_hz=433.875e6)) == []
    assert any("LNAW" in w for w in specs.validate(specs.SDRConfig(centre_hz=433e6, antenna="LNAH")))
    assert any("20 MS/s" in w for w in specs.validate(specs.SDRConfig(sample_rate=10e6, bandwidth_hz=10e6, usable_bandwidth_hz=8e6)))


def test_tx_needs_shielded_conducted_attenuated_authorisation():
    with pytest.raises(specs.ConfigInvalid) as e:
        specs.validate_tx(specs.TxAuthorization())
    assert len(e.value.problems) == 5
    specs.validate_tx(specs.TxAuthorization(authorized_by="lab lead", shielded_enclosure=True, conducted_path=True, attenuation_db=40, frequency_hz=433.92e6))
    with pytest.raises(specs.ConfigInvalid):
        specs.validate_tx(specs.TxAuthorization(authorized_by="x", shielded_enclosure=True, conducted_path=True, attenuation_db=40, frequency_hz=2.45e9))


def test_twin_rejects_out_of_range_tune():
    s = SimulatedSDR()
    s.open()
    with pytest.raises(specs.ConfigInvalid):
        s.tune(50e6)


# ------------------------------------------------------------------ DSP
def test_tone_frequency_and_snr():
    _, _, r = capture([Emitter("tone", 433.92e6, -80, label="t")])
    assert len(r["detections"]) == 1
    d = r["detections"][0]
    assert abs(d["centre_hz"] - 433.92e6) < FS / 1024  # within one FFT bin (LO error 0.5 ppm ~ 217 Hz)
    assert d["snr_db"] > 25
    assert d["bins"] <= 5 and d["spectral_flatness"] < 0.3
    # theoretical noise floor: kTB + NF + 10log10(fs) + gain, per bin with Hann (1.5/N)
    expected = -174 + 1.8 + 10 * np.log10(FS) + 40 + 10 * np.log10(1.5 / 1024)
    assert abs(r["noise_floor_dbfs_per_bin"] - expected) < 2.5
    assert r["units"].startswith("dBFS") and d["power_dbm_est"] is None


@pytest.mark.parametrize("seed", range(12))
def test_noise_only_produces_no_detections(seed):
    _, _, r = capture([], seed=seed)
    assert r["detections"] == [], r["detections"]


def test_wideband_occupied_bandwidth():
    _, _, r = capture([Emitter("ofdm", 428e6, -70, bw_hz=2e6, label="w")])
    d = max(r["detections"], key=lambda x: x["occupied_bw_hz"])
    assert 1.6e6 < d["occupied_bw_hz"] < 2.4e6
    assert d["spectral_flatness"] > 0.6
    assert heuristic(d)["label"] == "WIDEBAND_OFDM"


def test_bursty_signal_duty_cycle():
    _, _, r = capture([Emitter("ook", 431e6, -75, bw_hz=20e3, duty=0.3, period_s=0.01, label="o")])
    d = r["detections"][0]
    assert 0.1 <= d["duty"] <= 0.55
    assert heuristic(d)["label"] == "BURSTY_OOK"


def test_low_snr_signal_is_missed_not_invented():
    _, _, r = capture([Emitter("tone", 433.92e6, -128, label="faint")])
    assert r["detections"] == []


def test_adc_clipping_flagged():
    _, _, r = capture([Emitter("tone", 433.92e6, -20, label="hot")])  # +20 dBFS before the 12-bit ADC
    q = r["quality"]
    assert q["clip_fraction"] > 0 and not q["usable"] and any("clipping" in i for i in q["issues"])


def test_overflow_and_dropped_samples_reported():
    _, meta, r = capture([], faults=Faults(overflow_prob=1.0, overflow_fraction=0.1))
    assert meta["overflows"] == 1 and meta["dropped"] == 10_000
    assert any("overflow" in i for i in r["quality"]["issues"]) and not r["quality"]["usable"]


def test_calibration_converts_only_when_applicable():
    iq, _, _ = capture([Emitter("tone", 433.92e6, -80, label="t")])
    cal = specs.CalibrationRecord(centre_hz=433e6, gain_db=40, antenna="LNAW", offset_db=-41.0, method="conducted sig-gen", measured_at="2026-12-01")
    r = dsp.analyse(iq, FS, 433e6, 16e6, calibration=cal, gain_db=40, antenna="LNAW")
    d = r["detections"][0]
    assert d["power_dbm_est"] == round(d["power_dbfs"] - 41.0, 1)
    r2 = dsp.analyse(iq, FS, 433e6, 16e6, calibration=cal, gain_db=30, antenna="LNAW")
    assert r2["detections"][0]["power_dbm_est"] is None


def test_twin_is_reproducible_per_seed():
    a, _, _ = capture([Emitter("fsk", 436e6, -80, bw_hz=50e3, label="f")], seed=11)
    b, _, _ = capture([Emitter("fsk", 436e6, -80, bw_hz=50e3, label="f")], seed=11)
    c, _, _ = capture([Emitter("fsk", 436e6, -80, bw_hz=50e3, label="f")], seed=12)
    assert np.array_equal(a, b) and not np.array_equal(a, c)


def test_occupied_tile_uses_time_minimum_statistics():
    _, _, r = capture([Emitter("ofdm", 2437e6, -60, bw_hz=18e6, duty=0.3, period_s=0.002, label="wifi")], fc=2433.75e6)
    assert r["floor_method"] == "time-minimum-statistics"
    assert abs(r["noise_floor_dbfs_per_bin"] - (-87.5)) < 4
    assert r["detections"]


# ------------------------------------------------------------------ sweep / coverage / sentinel
def test_sweep_is_not_continuous_coverage():
    plan = SweepPlan()
    tiles = plan.tiles()
    assert len(tiles) == len(tiles_for(plan.bands, 16e6)) == 16
    assert all(t.hi_hz - t.lo_hz == 16e6 for t in tiles)
    assert plan.duty_per_tile() < 0.02  # each tile is watched < 2 % of the time


def _sentinel(emitters, faults=None, plan=None):
    sdr = SimulatedSDR(seed=5, emitters=emitters, faults=faults)
    ident = DeviceIdentity("a100-test", "SDR", "SIMULATED", clock=lambda: 1e9 + sdr.t)
    s = RFSentinel(sdr, ident, plan or SweepPlan(bands=[("ISM-433", 433.05e6, 434.79e6), ("SRD-865", 865e6, 868e6)]), allowlist=[], summary_every=1)
    s.start()
    return s, sdr


def test_sentinel_emits_detection_once_per_track_and_end_event():
    e = Emitter("fsk", 866.5e6, -70, bw_hz=50e3, stop_s=0.3, label="x", benign=False)
    s, _ = _sentinel([e])
    for _ in range(40):
        s.step()
    evs = s.drain()
    det = [x for x in evs if x.event_type == "RF_DETECTION"]
    assert len(det) == 1 and det[0].payload["band"] == "SRD-865"
    assert "does not show what was transmitted" in det[0].payload["caveat"]
    assert any(x.event_type == "RF_ACTIVITY_ENDED" for x in evs)
    assert any(x.event_type == "RF_SWEEP_SUMMARY" for x in evs)
    assert all(x.source_mode == "SIMULATED" for x in evs)


def test_sentinel_disconnect_and_recovery():
    s, _ = _sentinel([], faults=Faults(disconnect_at_s=0.1, reconnect_after_s=0.4))
    states = []
    for _ in range(30):
        f = s.step()
        if f.get("type") == "fault":
            states.append(f["state"])
    assert "DISCONNECTED" in states and "RECOVERED" in states
    kinds = [(e.event_type, e.payload.get("state")) for e in s.drain()]
    assert ("SDR_STATUS", "DISCONNECTED") in kinds and ("SDR_STATUS", "RECOVERED") in kinds
    assert s.coverage.gap_s > 0.4


def test_missed_opportunities_from_ground_truth():
    e = Emitter("fsk", 866.5e6, -65, bw_hz=50e3, duty=0.002, period_s=1.0, start_s=0.01, label="burst", benign=False)
    s, sdr = _sentinel([e])
    for _ in range(40):
        s.step()
    missed = s.coverage.missed_opportunities([e], 0, sdr.t)
    seen = [x for x in s.drain() if x.event_type == "RF_DETECTION"]
    # every burst is either detected or reported missed - never silently ignored
    assert len(missed) + len(seen) >= 1
    assert s.coverage.summary()["bands"]["SRD-865"]["observed_fraction"] < 0.5


def test_floor_rise_reported_for_tile_filling_wideband_energy():
    s, sdr = _sentinel([])
    for _ in range(6):
        s.step()
    sdr.emitters.append(Emitter("ofdm", 866.5e6, -60, bw_hz=30e6, start_s=sdr.t, label="wide", benign=False))
    for _ in range(6):
        s.step()
    assert any(e.event_type == "RF_FLOOR_RAISED" for e in s.drain())


def test_physical_adapter_fails_cleanly_without_hardware():
    from ghostpaper.cps.rf.soapy import PhysicalSDR, discover

    try:
        found = discover()
    except AdapterError:
        found = []
    if found:
        pytest.skip("an A100 is attached; covered by the hardware test")
    with pytest.raises((AdapterError, DeviceDisconnected)):
        PhysicalSDR().open()


@pytest.mark.skipif(os.environ.get("GP_HW_A100") != "1", reason="hardware-in-the-loop test: set GP_HW_A100=1 with the A100 attached")
def test_a100_passive_capture_hardware():  # pragma: no cover - requires hardware
    from ghostpaper.cps.rf.soapy import PhysicalSDR

    sdr = PhysicalSDR()
    sdr.open()
    try:
        sdr.configure(specs.SDRConfig(centre_hz=433.875e6, gain_db=30))
        iq, meta = sdr.read(200_000)
        r = dsp.analyse(iq, FS, 433.875e6, 16e6, overflows=meta["overflows"])
        assert r["quality"]["samples"] == 200_000
        assert np.isfinite(r["noise_floor_dbfs_per_bin"])
    finally:
        sdr.close()


def test_iq_image_is_suppressed_and_reported():
    _, _, r = capture([Emitter("tone", 434e6, -45, label="strong")])  # +1 MHz offset, strong
    assert len(r["detections"]) == 1
    assert len(r["suppressed_images"]) == 1 and r["suppressed_images"][0]["rejection_db"] >= 25


def test_dataset_is_reproducible_and_split_without_leakage(tmp_path):
    from ghostpaper.cps.rf import dataset

    a = dataset.generate(tmp_path / "a", sessions_per_pair=1, dwells=6, seed=5)
    b = dataset.generate(tmp_path / "b", sessions_per_pair=1, dwells=6, seed=5)
    assert a["sha256"] == b["sha256"]
    recs = dataset.load(tmp_path / "a")
    assert all(r["source_mode"] == "SIMULATED" and r["processing_version"] for r in recs)
    sessions = {r["session"]: (r["device"], r["location"]) for r in recs}
    assert all(s.startswith(f"{d}-{loc}") for s, (d, loc) in sessions.items())  # a session belongs to exactly one device/location


def test_fragments_of_one_emission_are_merged():
    from ghostpaper.cps.rf.sentinel import merge_detections

    frag = lambda c, bw, p, snr: {"centre_hz": c, "occupied_bw_hz": bw, "power_dbfs": p, "snr_db": snr, "bins": 3, "duty": 0.4}
    out = merge_detections([frag(2430.0e6, 100e3, -50, 12), frag(2430.3e6, 80e3, -52, 10), frag(2436.0e6, 50e3, -60, 9)], 500e3)
    assert len(out) == 2 and out[0]["fragments"] == 2 and out[0]["occupied_bw_hz"] == pytest.approx(390e3)
    assert out[1]["centre_hz"] == 2436.0e6


def test_baseline_survey_registers_existing_emitters_and_alerts_only_new_ones():
    pre = Emitter("fsk", 866.2e6, -70, bw_hz=50e3, label="pre-existing", benign=True)
    sdr = SimulatedSDR(seed=5, emitters=[pre])
    ident = DeviceIdentity("a100-test", "SDR", "SIMULATED", clock=lambda: 1e9 + sdr.t)
    s = RFSentinel(sdr, ident, SweepPlan(bands=[("SRD-865", 865e6, 868e6)]), allowlist=[], summary_every=0, baseline_sweeps=3)
    s.start()
    for _ in range(4):
        s.step()
    sdr.emitters.append(Emitter("fsk", 867.4e6, -70, bw_hz=50e3, start_s=sdr.t, label="new", benign=False))
    for _ in range(4):
        s.step()
    det = [e for e in s.drain() if e.event_type == "RF_DETECTION"]
    assert any(e.payload["baseline_survey"] and e.payload["allowlisted"] for e in det)
    new = [e for e in det if not e.payload["allowlisted"]]
    assert len(new) == 1 and abs(new[0].payload["detection"]["centre_hz"] - 867.4e6) < 100e3
    assert any(a.label == "SITE-BASELINE" for a in s.allow)


@pytest.mark.skipif(os.environ.get("GP_HW_A100") != "1", reason="hardware-in-the-loop test: set GP_HW_A100=1 with the A100 attached")
def test_a100_retune_flushes_stale_samples_hardware():  # pragma: no cover - requires hardware
    """Regression for a defect found on the real A100: LimeSuite's FIFO held ~100 ms of samples from the
    previous frequency after setFrequency. After tune(), the first block must already be the new frequency."""
    from ghostpaper.cps.rf.soapy import PhysicalSDR

    sdr = PhysicalSDR(auto_antenna=False)
    sdr.open()
    try:
        sdr.configure(specs.SDRConfig(centre_hz=433.92e6, gain_db=40))
        floors = {}
        for fc in (897.5e6, 433.92e6, 897.5e6, 433.92e6):
            sdr.tune(fc)
            blocks = [dsp.analyse(sdr.read(200_000)[0], FS, fc, 16e6)["noise_floor_dbfs_per_bin"] for _ in range(12)]
            assert max(blocks) - min(blocks) < 6, (fc, blocks)  # no step part-way through = no stale samples
            floors.setdefault(fc, []).append(blocks[0])
        assert all(abs(v[0] - v[1]) < 6 for v in floors.values())  # repeatable per frequency
    finally:
        sdr.close()


@pytest.mark.parametrize("start", [0.0, 0.425, 1.0, 0.207, 0.333])
def test_periodic_emitter_cannot_hide_in_sweep_strobing(start):
    """Regression: a 10 ms-period OOK emitter whose period divides the 0.400 s revisit was invisible at some
    start phases with a strictly periodic sweep. With shuffled order + jitter it is found at every phase."""
    from ghostpaper.cps.service import HALL_ALLOW, HALL_ENV, INJECTABLE

    sdr = SimulatedSDR(seed=3, emitters=list(HALL_ENV))
    s = RFSentinel(sdr, DeviceIdentity("t", "SDR", "SIMULATED"), SweepPlan(), allowlist=list(HALL_ALLOW), summary_every=0, capture_iq=False)
    s.start()
    sdr.emitters.append(Emitter(**{**INJECTABLE["keyfob-433"].__dict__, "start_s": start}))
    for _ in range(16 * 12):
        s.step()
    assert any(abs(e.payload["detection"]["centre_hz"] - 433.92e6) < 100e3 for e in s.drain() if e.event_type == "RF_DETECTION")
