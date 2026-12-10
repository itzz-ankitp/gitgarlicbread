# Hardware-in-the-loop integration

## dspR-A100 (passive RX)

**Status: verified on hardware, passive RX only.** The unit is a dspR-A100, S/N A110261A013, on
USB 3.0 / FT601. It enumerates as `driver=lime` and is LimeSDR-Mini compatible. Two hardware
tests pass with `GP_HW_A100=1`: a passive capture, and the retune flush. The live sentinel ran in
PHYSICAL mode through the API with 0 overflows and 0 faults.

### Measured on this unit (2026-12-11)

| Quantity | Measured |
|---|---|
| RX gain range reported by the driver | −12 … 61 dB (now used by `specs.validate`) |
| RX antenna paths | `NONE`, `LNAH`, `LNAL_NC`, `LNAW`, `Auto` |
| Sample rate / analogue bandwidth | 20.000 MS/s / 20 MHz as requested |
| Retune with stream flush | 23–30 ms. The sweep plan uses 30 ms in physical mode, so 16 tiles take about 1 s of wall time including DSP. |
| Overflows at 20 MS/s on USB 3 | 0 in 160+ consecutive dwells |
| LMS7002M temperature | 32.7–34.5 °C |
| Floor, antenna port `NONE`, gain 40 | −87.5 to −88.0 dBFS/bin. This matches the kTB + NF + gain model (−87.5) used by the twin. |
| Floor with the antenna connected, gain 40 | −40 to −72 dBFS/bin depending on the tile. Local RF energy dominates sensitivity, not the receiver. |

### Defects and site findings from the hardware

1. **Stale samples after retune (fixed).** LimeSuite's stream FIFO holds about 100 ms of samples.
   Without stopping the stream around `setFrequency`, the first ~100 ms of IQ after a retune belongs
   to the *previous* frequency, so detections were attributed to the wrong tile. `PhysicalSDR.tune`
   now deactivates the stream, retunes and reactivates it.
   Regression test: `test_a100_retune_flushes_stale_samples_hardware`.
2. **Local interference enters through the antenna.** Tones at k × 40 MHz (440.0 and 2400.0 MHz)
   and a 30–35 dB floor rise appear with the antenna connected and vanish on the `NONE` port. The
   likely sources are the radio's own 40 MHz reference, the host or the USB 3 link. Recommendations:
   * move the antenna away from the laptop and USB cable (use a USB 3 extension, ferrites)
   * remeasure with `RF Sentinel → Start A100`
3. **Real 2.4 GHz, LTE B3/B8 uplink and LTE B5 downlink activity.** The 865–920 MHz tiles include
   LTE B5 downlink (869–894 MHz), which raises their floor. Real wideband bursty signals fragment
   into many spectral pieces, which is now handled:
   * fragments are merged (gap < 500 kHz)
   * tracks are matched by bandwidth
   * new tracks are capped at 3 per tile visit, and the excess is counted
   Together these cut event volume from 344 to 88 per 10 sweeps.
4. **Baseline survey.** In physical mode, emitters present during the first 5 sweeps are
   registered as `SITE-BASELINE` (55 on this bench) and listed on the RF page. Only later emitters
   alert, and RF alerts are de-duplicated per band per minute.
   **Limitation:** a transmitter that is already on during the survey is baselined too.
5. **Stop race (fixed).** Cancelling the sentinel coroutine cannot stop the worker thread inside `readStream`.
   `stop()` now waits for the in-flight dwell (bounded at 10 s) before closing the radio. Verified with 5/5
   physical start/stop cycles via the API: each stop took 0.1–0.3 s and left a signed CONNECTED/STOPPED pair.
6. **Anti-strobing costs sweep rate.** Tile order is shuffled each sweep so periodic emitters cannot stay
   phase-locked to the gaps. Shuffling freely across RX paths made every retune switch antenna (LimeSuite
   recalibrates), giving about 2.5 s per sweep. Shuffling within each antenna group gives **1.58 s per sweep**
   measured, against about 1.0 s for a fixed order.
7. **Data volume.** Steady state on this bench is about **333 events/min (~20 MB/h)**, with about 3 alerts
   per minute. Before registered emitters were made quiet it was about 550/min and 35 MB/h. Per-track events
   are no longer emitted for registered emitters after the survey; the signed sweep summary counts them.
8. **One process owns the radio.** A second opener gets libusb EBUSY (errno 16), which the adapter now
   reports as a clear "in use by another process" error. Stop the API sentinel before running the hardware tests.
9. **Operating conclusion.** In this RF-busy location, 2.4 GHz and LTE-uplink activity is
   near-continuous. The sentinel is most informative on quiet bands, or in an exam window where the
   hall is expected to be RF-silent.

### Host setup

```bash
sudo apt install soapysdr-tools python3-soapysdr soapysdr-module-lms7 limesuite
SoapySDRUtil --find="driver=lime"           # must list the A100 (LimeSDR-Mini compatible)
LimeUtil --update                           # only if the vendor says firmware/gateware is outdated
```

The API imports the distro binding from `/usr/lib/python3/dist-packages`. Use a USB 3 port
(FT601); on USB 2 the 20 MS/s stream overflows.

### Run

* **Dashboard:** go to **Security operations → RF Sentinel**. Click **Discover hardware**, then
  **Start A100 (passive RX)**.
* **API:** `POST /api/cps/rf/start {"mode":"physical"}`. The device is enrolled as
  `a100-<serial>` with source mode PHYSICAL. Its key lives in `data/cps_keys/`.
* **Hardware tests:** `GP_HW_A100=1 pytest tests/test_cps_rf.py -k hardware` runs a passive
  capture at 433.875 MHz and the retune/FIFO-flush regression.

The validated laboratory configuration is:
* 20 MS/s, 16 MHz usable per observation
* antenna chosen automatically: LNAW below 1.5 GHz, LNAH above (`PhysicalSDR(auto_antenna=True)`)
* gain 30–40 dB, depending on local signal levels

`specs.validate` refuses anything outside the datasheet limits:
* tuning range 100 MHz–3.8 GHz, which applies to the whole usable span
* at most 30.72 MS/s and 30.72 MHz bandwidth
* RX gain range
* antenna path

The adapter reports these health signals:
* overflow (`SOAPY_SDR_OVERFLOW`, counted)
* timeouts
* read stalls, treated as a disconnect
* LMS7002M temperature (`lms7_temp`), if available

After a disconnect, recovery closes the device, re-enumerates it and re-applies the configuration.

### What is not claimed

* **Units:** values are dBFS. dBm needs a `CalibrationRecord` for that exact frequency, gain and
  antenna. To produce one:
  1. Feed a calibrated signal generator through a known attenuator into RX.
  2. Record dBFS at the tone.
  3. Compute `offset_db = P_in_dBm − dBFS`.
  4. State the uncertainty; about 1.5 dB is typical.
* **Noise figure:** "< 2 dB" is a datasheet figure. Do not use it as a measured value.
* **Content:** an RF detection says nothing about content, operator or intent.

### TX self-test (manual, never automated)

The sentinel never opens a TX stream. A laboratory self-test requires all of the following,
checked by `specs.validate_tx`:
* a named authoriser
* a shielded enclosure
* a conducted path: TX → at least 40 dB of attenuation → RX. Never connect TX directly to RX.
  With +10 dBm maximum TX and 40 dB of attenuation, about −30 dBm reaches RX, far below the
  0 dBm absolute maximum input.
* a frequency at the 433.92 MHz or 866 MHz test points

Record the run as HARDWARE_IN_LOOP and add the test tone to the allowlist for its duration. Never
transmit over the air outside an authorised test environment. Jamming or interfering with
third-party networks is never in scope.

## UHF RFID reader

Use `custody.LLRPReaderAdapter`. A physical UHF reader such as Impinj or Zebra needs LLRP and the
`sllurp` package. The adapter refuses to start without them. An LF, HF or NFC reader is not a UHF
reader and must not be used as one.

To integrate a reader, map each inventory round to an `RFID_INVENTORY` payload
`{reader, location, antenna, observations:[{epc, tid, rssi_dbm, count}]}`, signed by the reader's
enrolled key. Report RSSI as `rssi_dbm` only if the reader calibrates it; otherwise use a relative
field.

## Smart lock / GNSS tracker

Any device can participate if it:
1. holds an Ed25519 key, ideally in a secure element
2. enrols with proof of possession (`POST /api/cps/devices/nonce`, then `POST /api/cps/devices`)
3. sends `LOCK_TELEMETRY`, `LOCK_UNLOCK_REFUSED` and `LOCK_OPENED` events in the unified schema, by
   HTTPS or MQTT

To unlock, the lock must verify `GP-UNLOCK-v1` authorisations offline against the custody public
key, available from `GET /api/public/keys` (`custody_sign`).

## Edge agent

`scripts/edge_agent.py` runs simulated reader and lock twins behind a real transport. Use it to
rehearse the network path before the physical devices exist.
