# GHOST PAPER cyber-physical testbed: system analysis

State as of 2026-12-11, `main` plus the follow-up commit on `feature/cps-sentinel`. Every figure here
comes from a run on this machine with the dspR-A100 (S/N A110261A013) attached, unless it is marked
otherwise.

---

## 1. Summary

Ghost Paper is now two systems joined by one evidence model:

1. **The examination system** (pre-existing, unchanged in behaviour): generation, fairness, sealing,
   threshold trustee release, offline centres, signed manifests, leak attribution, and a hash-chained,
   externally witnessed audit log.
2. **The cyber-physical layer** (new, about 4,700 lines of backend, 750 of UI, 900 of tests):
   * an RF Sentinel on the real A100
   * twins for RFID custody, transit locks and a private-5G link
   * a signed-event middleware
   * a Red/Blue laboratory
   * dashboards with live push

**What works, verified:**
* The A100 runs as a passive receiver inside the API, with 0 overflows in every run.
* Every observation is signed per device, chained, verified, stored and labelled PHYSICAL or SIMULATED.
* Rejected input is kept as evidence.
* Authenticated MQTT and an S3 evidence store work for real, including real outages and real tampering.
* The containerised stack builds and runs.
* The lab runs 18 attacks and 3 negative controls against the real controls, with 0 false positives.

**What is not true or not verified:**
* There is no RF calibration (all values are dBFS).
* No RFID reader, lock or 5G hardware has been exercised.
* The RF classifier is unvalidated on real signals.
* On this bench the receiver's sensitivity is limited by local interference, not by the radio.
* **The demo audit ledger currently reads INVALID (FORK).** This was caused by this work's own testing
  and needs an authorised reseed (§9).

**The three most important findings:**

1. The audit verifier had a real blind spot: a later witness record masked a conflicting earlier one.
   It's now fixed and tested (§6.1).
2. Swept RF monitoring has three structural blind spots:
   * short bursts between visits
   * periodic emitters phase-locked to the sweep (stroboscopic blindness; fixed by randomisation)
   * busy bands where "new emitter" alerts are near-continuous

   These are properties of a single swept receiver, not bugs to be tuned away (§4).
3. Hardware revealed defects that no simulation did:
   * stale FIFO samples after retune
   * signal fragmentation
   * a stop race
   * an EBUSY error leak
   * the antenna-switch cost

   All are fixed, with hardware regression tests (§3).

---

## 2. How data moves, end to end

Here is one real observation from capture to display.

1. **Capture.** `PhysicalSDR.tune()` stops the stream, picks LNAW (<1.5 GHz) or LNAH, retunes, restarts
   the stream (which flushes the FIFO) and discards 1 ms. `read()` pulls 100,000 complex samples (5 ms
   at 20 MS/s) and counts overflows.
2. **DSP** (`rf/dsp.py`):
   * Hann-windowed 1024-point FFTs with 50 % overlap, averaging about 195 frames into a Welch PSD in dBFS/bin
   * outer 2 MHz each side and ±2 bins around DC excluded
   * noise floor from the 10th percentile of frequency bins, or, if lower, the per-bin 10th percentile
     across time (minimum statistics)
   * threshold = floor + max(10 dB, 4σ)
   * contiguous bins above threshold → segments → features
   * mirror-image detections at least 25 dB weaker than their counterpart are dropped as IQ images and counted
3. **Sentinel** (`rf/sentinel.py`):
   * merges fragments less than 500 kHz apart
   * matches each detection to an existing track by bandwidth-aware distance
   * new tracks: classify (heuristic), anomaly-score (Isolation Forest once fitted), check the allowlist
     or site baseline
   * an unregistered new track → signed `RF_DETECTION` with an optional IQ capture referenced by SHA-256
   * tracks end after 3 missed visits → `RF_ACTIVITY_ENDED` with duration *bounds*
   * a tile floor more than 10 dB over its baseline → `RF_FLOOR_RAISED`
   * every 20 sweeps a signed `RF_SWEEP_SUMMARY` with coverage
4. **Signing** (`devices.py`): Ed25519 over `GP-DEVEVENT-v1|canonical(fields)`, with `payload_hash` and
   `previous_event_hash`. The key file is held by the API host in `data/cps_keys/` (0600).
5. **Middleware** (`middleware.ingest`), in fail-closed order:
   1. parse
   2. enrolled device?
   3. payload hash, then signature
   4. revoked?
   5. device type
   6. source mode allowed for this enrolment
   7. duplicate or replay
   8. sequence and chain
   9. time flags

   The row is stored whatever the outcome.
6. **Rules** (`rules.py`): an unregistered RF emission → `RF_UNEXPECTED_ACTIVITY`, at most one per device
   and band per minute. Every RF alert text says energy is not evidence of content, of who operated the
   emitter, or of intent.
7. **Correlation** (`correlate.py`): alerts sharing a shipment, centre, exam or device within an hour join
   one incident. Severity takes the maximum.
8. **Live push:** the event, alert and incident go out on the SSE bus (bounded queues). The dashboard
   redraws the spectrum (≤8 frames/s) and reloads lists only on relevant topics. There is no polling.
9. **Investigation:** `/api/cps/timeline?examination_id=` merges device events, alerts and Ghost Paper's
   audit events, each labelled with an evidentiary strength:
   * `DEVICE_SIGNED_OBSERVATION`
   * `LABORATORY_MEASUREMENT`
   * `SIMULATED_NOT_EVIDENCE`
   * `REJECTED_NOT_EVIDENCE`
   * `APPLICATION_AUDIT`

Other paths use the same pipeline from step 4:
* RFID readers, locks and page scanners, both twins and real devices
* the external edge agent, via its SQLite buffer over HTTPS, MQTT or a UE-bound socket

---

## 3. The A100 in this environment (measured)

| Quantity | Value |
|---|---|
| Discovery | `driver=lime`, dspR-A100, USB 3.0 / FT601 |
| RX gain range (driver) | −12 … 61 dB (the validator now uses this) |
| Sample rate / bandwidth | 20.000 MS/s / 20 MHz, exactly as requested |
| Overflows | **0** in every run (hundreds of retunes, thousands of dwells) |
| Retune + flush | 23–30 ms. The physical sweep plan uses 30 ms. |
| Sweep time, 16 tiles | about 1.0 s in fixed order; **1.58 s** with antenna-grouped shuffling (2.5 s if the order is fully shuffled) |
| LMS7002M temperature | 32.7 → 38.0 °C over the session |
| Floor, antenna port `NONE`, gain 40 | −87.5 to −88.0 dBFS/bin, matching the kTB + NF + gain model the twin uses |
| Floor with the antenna connected | −40 to −72 dBFS/bin by tile. Local energy dominates sensitivity. |
| Local tones | k × 40 MHz (440.0, 2400.0 MHz), present only with the antenna connected. Likely the radio's own 40 MHz reference, the host or USB 3 coupling into the antenna. |
| Real activity | 2.4 GHz Wi-Fi/BLE fills up to 85 % of a tile; LTE B3 and B8 uplink; LTE B5 downlink (869–894 MHz) raises the 865–920 MHz tiles |
| Baseline survey (5 sweeps) | 55–64 site emitters registered |
| Steady state | about **333 events/min (~20 MB/h)** and **~3 alerts/min** |

**Hardware-only defects found and fixed:**

| Defect | Effect before the fix | Fix and proof |
|---|---|---|
| Stale samples after retune | The first ~100 ms of IQ after `setFrequency` still belonged to the previous frequency, so detections were attributed to the wrong tile | Stop and restart the stream around the retune. Hardware test `test_a100_retune_flushes_stale_samples_hardware`. |
| Fragmentation of real signals | 344 detection events per 10 sweeps | Fragment merge, track matching and a new-track cap: 88 per 10 sweeps |
| Registered emitters dominated volume | 550 events/min, 35 MB/h | Quiet registered tracks counted in the signed summary: 333/min, 20 MB/h |
| Stop race | The radio was closed while a worker thread was inside `readStream`; one API stop request hung | Wait for the in-flight dwell. 5/5 stop cycles in 0.1–0.3 s. |
| Second opener | A raw `RuntimeError` (libusb EBUSY) | Clear `AdapterError`: "in use by another process" |
| Antenna-switch cost | Shuffling across RX paths gave 2.5 s per sweep | Shuffle within antenna groups: 1.58 s |

The twin cannot reproduce these effects, which is why the hardware runs mattered.

---

## 4. What the RF Sentinel can and cannot see

**Coverage arithmetic (physical):**
* 16 tiles × 5 ms dwell in about 1.58 s means each tile is observed **about 0.3 % of the time**
  (about 1.3 % in the faster twin).
* A continuous emitter is found within about one sweep. Measured lab latency: 0.4 s in the twin.
* Short emissions are a matter of probability. A 2 ms burst once a second is observed with roughly
  (2 + 5) / 1580 ≈ 0.4 % probability per burst. RT-18 shows this: ground truth confirms every burst fell
  into unobserved time.

**Blind spots, by mechanism:**

| Mechanism | Status |
|---|---|
| Short or rare bursts between visits | Structural. Reported as `missed_opportunities` in simulation and as coverage fractions everywhere. Needs a dedicated fixed-frequency receiver for critical bands. |
| Periodic emitter phase-locked to a periodic sweep (stroboscopic) | **Found in the twin:** a 10 ms on/off key fob was invisible at some start phases, because 0.400 s revisit = 40 periods. **Fixed:** seeded shuffle of the tile order per sweep plus dwell jitter. Regression test at 5 phases. |
| Within ±2 bins of the LO (DC guard) | The LO dithers ±250 kHz per visit, so no frequency is hidden at DC twice running |
| Wideband energy covering a whole tile | Per-dwell detection can't see it; `RF_FLOOR_RAISED` can |
| Weak signals | Twin recall: about 0 below 6 dB SNR, 0.16 at 6–10 dB, 0.90 at 10–20 dB, 1.0 above 20 dB. With the antenna connected here, the floor is 30–45 dB above the internal floor, so weak emitters are masked by local interference. |
| Emitters present during the baseline survey | They are registered and never alerted. This is a deliberate trade-off and is documented. |
| Busy bands | 2.4 GHz and LTE uplink produce "new emitter" tracks continuously. The sensor is informative for quiet bands or an RF-silent exam window, and noisy for 2.4 GHz in an occupied building. |

**Classification and anomaly:**
* Evaluated **on simulated data only**. On held-out devices and locations the Random Forest scores
  macro-F1 0.875 / 0.894, against 0.43 / 0.38 for the heuristic.
* The live sentinel uses the heuristic, because no trained model has been saved. On real signals the
  labels are not meaningful; for example, LTE uplink is labelled "BURSTY_OOK" or "CHIRP".
* The Isolation Forest recall for novel classes is 0.37.
* **No class label from real hardware should be trusted until it has been validated on labelled real captures.**

**Interpretation boundary:** every RF alert states that energy is not evidence of content, of who
operated the emitter, or of intent. Alerts never invalidate an exam or accuse anyone.

---

## 5. Middleware, transports and evidence (verified for real)

| Property | Evidence |
|---|---|
| Forged, tampered, unknown, replayed, revoked or wrong-mode events are rejected and stored | Unit tests plus lab RT-06/07/15; 7 rejected events present in the demo DB |
| Duplicates (at-least-once delivery) are suppressed, not alerted | Real MQTT outage: 10 re-sent duplicates suppressed |
| No loss across outages | Two real Mosquitto outages: 94/94, then 189/189 events per device, 0 sequence gaps |
| Detection *during* an outage | `DEVICE_SILENT` fired while the broker was down, in both live runs. Before the liveness loop it was detected only after recovery (RT-08). |
| Edge self-liveness | Added a signed `EDGE_HEARTBEAT` after the agent was reported silent by design |
| Reconnect latency | 56 s with paho's default backoff; about 2 s after capping it at 5 s |
| Broker hardening | Anonymous and wrong-password clients refused; the write-only ACL holds (0 messages readable by the edge account) |
| S3 evidence | SeaweedFS 3.80: object stored, hash verified; tampering in S3 → `intact: false`, download 409 |
| Containerised stack | 7 containers, non-root, nginx with SSE, MQTT ingest from the edge container, audit VALID |
| Flood resistance | 40 junk events → 40 stored, **1** alert, **1** audit record (previously one of each per event) |

Still open in this area:
* The S3 store has **no byte budget**; only the local store has one.
* The ingest endpoint relies on signatures, a 600/min per-IP limit and the throttle. Stored rejected
  rows still grow under a sustained flood.
* mTLS is documented, not deployed.

---

## 6. Security analysis

### 6.1 Audit verifier fork blind spot (found this session, pre-existing code)

`verify_chain` kept witness records in `dict[seq] = record`. When the beacon held two checkpoints for the
same seq under one ledger id (two histories), only the last one survived, and the fork became invisible
once the local log grew past it.

* **Exploit shape:** an operator who forks the database and gets the forked history witnessed could mask
  the original witnessed checkpoints, provided the forked records sort later.
* **Fix:** keep all records per seq and report any seq with more than one digest as **FORK**, noting
  whether the local chain matches one of them.
* **Test:** `test_conflicting_witnessed_checkpoints_for_one_seq_are_a_fork`. The full audit suite passes
  on SQLite and PostgreSQL.
* **How it was found:** the session's own contamination (§9) exposed it. The verifier reported VALID on a
  ledger that demonstrably had 96 forked seqs.

### 6.2 Trust boundaries

| Boundary | Assessment |
|---|---|
| Device → API | Event authenticity rests on per-device Ed25519, not on the transport. MQTT and 5G add availability, not trust. |
| Co-located sensor key | The A100's key is a 0600 file on the API host, auto-enrolled with `require_proof=False` (recorded in the audit log). Anyone with root on the host can forge "PHYSICAL" RF events. Production needs a TPM or secure element on a separate sensor node. |
| Source-mode separation | A SIMULATED key cannot claim PHYSICAL. A PHYSICAL key may claim HARDWARE_IN_LOOP. The UI never renders simulated data as evidence. |
| Unlock authorisations | Verified offline by the lock against the custody key. Forced entry is detected, not prevented. |
| Page serials | 80 random bits, signed associations. They prove registered origin, not who leaked. |
| RFID EPCs | Identifiers, not authenticators. Clone suspicion comes from cross-checks only. |
| GNSS | Unverified by design. Spoofing is detected by an implausible jump against the last valid fix. |
| Ghost Paper release | Unchanged. The lab's RT-14 verifies the existing guard on a real SEALED exam and never calls `execute_release`. |

### 6.3 Residual risks (ranked)

1. **The demo audit ledger is INVALID (FORK)** until it is retired (§9).
2. **Host compromise equals sensor compromise** for the co-located A100 (the key file on the API host).
3. **RF false-alarm load in busy environments** (about 3 alerts/min here) can cause alert fatigue. Real
   emitters could hide in that noise.
4. **Uncalibrated, unvalidated RF semantics:** dBFS only, and heuristic labels unvalidated on real signals.
5. **Storage growth:** about 20 MB/h of physical events, plus rejected rows under a flood. There is no
   retention policy, by design: evidence is never silently deleted.
6. **Single swept receiver:** burst and coverage limits (§4).
7. **Insider disclosure from memory** (RT-12) leaves no cyber-physical trace.

---

## 7. Red/Blue laboratory results (seed 7, private beacon, final code)

Of 18 attacks:
* **15 detected**; **4 prevented**: a forged event, a replay, a revoked credential and access to a sealed exam
* **11 detected only after the fact**
* **2 limitations demonstrated**: setter memory, and short RF bursts
* **1 investigative result**: a leaked page serial resolves to its registered centre, booklet and page

The 3 negative controls produced **0 false positives**, and evidence was preserved in 21 of 21 runs.
Latencies are on a virtual clock:
* RF: 0.4 s
* route deviation: 300 s
* link-outage report: 240 s
* forced opening during an outage: 360 s; real-time response is impossible while the link is down

Full matrix: `audit/CPS_LAB_MATRIX.md`.

---

## 8. Test evidence

| Suite | Result |
|---|---|
| Full backend, PostgreSQL 16 | 274 passed, 3 skipped (22 min) |
| Changed suites re-run on PostgreSQL (audit + CPS) | 94 passed, 3 skipped |
| Full backend, SQLite | 282 passed, 3 skipped (11 min 49 s) |
| CPS suites, final code | 81 passed, 3 skipped (hardware-gated) |
| A100 hardware tests (`GP_HW_A100=1`) | 2/2 passed on the final code |
| Frontend: typecheck, vitest, cross-language | clean; 9/9; PASS |
| Browser smoke (Playwright) | 7 pages render live; no overflow at 390 px |
| Docker | images built; compose stack ran (7 containers) |

---

## 9. Operational state and actions required

| Item | State | Action |
|---|---|---|
| Demo audit ledger | **INVALID, FORK from seq 56.** Caused by this session's red-team evaluation on a copy of the demo data pointed at the live beacon. The script now uses a private beacon. | Run `./dev.sh seed 30` (retires the ledger with a signed, witnessed act, and resets the demo data). It was blocked here as destructive and needs your go-ahead. |
| Physical sentinel | Running on `a100-0261A013`, PHYSICAL, TX disabled | Stop it in the RF Sentinel page before running the hardware tests |
| Test PostgreSQL container `gp-test-pg` | Removed | - |
| Process on :18001 | An older API instance from the earlier isolated E2E run | `kill <pid>` once you confirm you don't need it |
| Git | Feature commit merged to `main` locally; follow-up fixes committed on the branch and merged | `git push -u origin feature/cps-sentinel && git push origin main` |

---

## 10. Recommendations, in priority order

1. Retire and reseed the demo ledger, then confirm `/api/audit/verify` reports VALID.
2. Move the A100 to a separate sensor host with a hardware-protected key. Enrol it with proof of
   possession and use the edge agent with mTLS.
3. Reduce local interference: use a USB 3 extension and ferrites, and move the antenna away from the
   laptop. Then make a conducted calibration record at 433.92 MHz and gain 40 to obtain real dBm.
4. Record labelled real captures (`scripts/rf_dataset.py` format, `source_mode=HARDWARE_IN_LOOP`) before
   trusting any class label. Retrain and evaluate per device and location.
5. Define the RF operating profile for exams:
   * quiet-band focus
   * a baseline taken with the hall empty
   * alert thresholds per band
   * a fixed-frequency watch on critical bands
6. Add a retention and archiving policy (export and seal, never silent deletion) and a byte budget for S3.
7. Exercise UERANSIM/Open5GS and a physical UHF reader with the existing adapters.
