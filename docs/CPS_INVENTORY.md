# Inventory: physical, simulated, unverified, production-ready

Terms:
* **Verified:** executed by an automated test in this repository, with the result recorded in
  `audit/CPS_TESTING_REPORT.md`.
* **Unverified:** written but not executed against the real counterpart.

## Physical

| Item | State |
|---|---|
| dspR-A100 passive RX via SoapySDR `lime` (`rf/soapy.py`) | **Verified on hardware** (S/N A110261A013, USB 3): discovery, configuration, passive capture, retune with FIFO flush, live PHYSICAL sentinel via the API (0 overflows). Two hardware tests (`GP_HW_A100=1`). **Not calibrated:** values are dBFS; no dBm calibration record exists. Measurements are in `docs/HIL_INTEGRATION.md`. |
| A100 TX | **Deliberately not implemented.** Only a validator for a manual, conducted, shielded self-test (`specs.validate_tx`). |
| UHF RFID reader (LLRP) | **Not integrated.** The adapter refuses without `sllurp`; no physical reader was available. |
| Smart lock / GNSS tracker hardware | **Not available.** The ingestion path for real devices (HTTPS/MQTT, signed events, enrolment with proof of possession) is verified with software identities. |
| Open5GS / UERANSIM path | **Unverified.** The UE-bound HTTPS transport is written; the 5G link itself is simulated. |
| NVIDIA Sionna | **Not used.** A detection hook plus a lightweight log-distance and wall-loss fallback model. |

## Simulated (digital twins) - working and tested

* **RF twin:**
  * Models tuning, the 20 MS/s rate and 16 MHz usable span, retune gaps, gain and ADC full scale,
    12-bit quantisation and clipping, and kTB+NF noise. The noise floor matches theory within 0.6 dB.
  * Models noise-floor drift, LO ppm error, DC offset, IQ imbalance (images), and emitter types
    tone, FSK, OOK, FM, OFDM and chirp, with drift, duty cycle and SNR.
  * Models overflow / dropped samples and disconnect / reconnect.
* **RFID reader twin:** read probability, simulated RSSI, failure.
* **Smart-lock twin:** route, perpendicular detour, GNSS loss and spoof offset, door, lock, tamper
  loop, battery, power, offline authorisation check.
* **5G UE / link twin:** outages, loss, latency.
* **Red Team scenarios:** 18 attacks and 3 negative controls.

Everything above emits `source_mode = SIMULATED`. It is displayed as "SIMULATED · not evidence"
and cannot be enrolled or reported as PHYSICAL.

## Real (not simulated) software controls - verified

* Device middleware:
  * Ed25519 verification, payload hash, enrolment proof of possession with single-use nonces
  * revocation, source-mode enforcement, duplicate suppression, replay rejection
  * sequence and fork detection, gap and out-of-order handling, time-quality flags
  * storage of rejected input
* Rules, alert control types, incident correlation, the unified timeline (including Ghost Paper
  audit events), silent-device liveness.
* Offline-verifiable unlock authorisations (`GP-UNLOCK-v1`) and signed page-serial associations
  (`GP-PAGE-SERIAL-v1`), using the new `custody_sign` key.
* Edge store-and-forward buffer with bounded size, and the transports:
  * MQTT: **verified against a live, authenticated Mosquitto 2.0.20**. Anonymous and wrong-password
    clients are refused, and the write-only ACL holds. Two real broker outages (60 s and 70 s) lost
    nothing: 189/189 events per device, with re-sent duplicates suppressed. A silent-device alert
    fired during the outage. With the reconnect backoff capped, delivery resumes about 2 s after the
    broker returns (it was about 56 s before the fix).
  * HTTP, verified for 503 / database-down behaviour
* Evidence content-addressed storage, hash verification and budget refusal.
  * S3 adapter (`MinioEvidenceStore`, S3 API): **verified against SeaweedFS 3.80**. An IQ capture was
    stored in the bucket, its hash verified, and tampering inside S3 was detected (download refused,
    HTTP 409). MinIO itself could not be pulled: it is no longer published on Docker Hub, and Quay
    requires login. The S3 store has **no byte budget** (only the local store has one).
* The DSP pipeline, sweep coverage accounting, LO dithering, image rejection and floor-rise detection.
* Reproducible dataset generation and evaluation. The figures come from simulated data only.
* RT-14 against the existing release guard: verified on a real SEALED exam, in both the test suite
  and an isolated copy of the demo database.

## Production readiness

**Not production-ready as a cyber-physical system.** These limitations are known:
1. The A100 works as a passive receiver, but no RF calibration (dBm) exists and its sensitivity on this bench is limited by local interference. No RFID reader or lock hardware has been validated.
2. Co-located sensor keys are file-based (0600). Production needs secure elements or a TPM.
3. A single swept receiver misses short bursts. RT-18 demonstrates this; ground truth showed 2
   bursts fell entirely into unobserved time.
4. Insider disclosure from memory leaves no physical trace (RT-12). Only post-release content
   attribution applies.
5. RFID EPCs can be cloned. Clone detection depends on cross-checks, not on cryptography.
6. GNSS is unverified by design. Position trust comes only from fixed checkpoints.
7. The Isolation Forest recall for novel classes is low: 0.37 on held-out data.
8. Detection recall below 6 dB SNR is about 0.
9. The Docker images were not built or run.

The existing Ghost Paper controls keep their status as documented in `audit/REMEDIATION_REPORT.md`.
