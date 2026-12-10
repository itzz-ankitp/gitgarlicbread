# Cyber-physical extension: testing report and five-minute demonstration

Date: 2026-12-10. Branch: `feature/cps-sentinel`. Every number below comes from a run that was
actually executed; anything not executed is listed as such.

## Automated tests

| Suite | Result |
|---|---|
| New CPS tests: `tests/test_cps_rf.py`, `test_cps_middleware.py`, `test_cps_twins_lab.py` (final code, A100 attached, `GP_HW_A100=1`) | 76 passed, 1 skipped (the "no hardware attached" test, correctly skipped with the A100 present); includes 2 hardware tests |
| Full backend suite on SQLite | 282 passed, 3 skipped (11 min 49 s; the 3 skips are hardware-gated). It started before the last two sentinel changes (antenna-grouped shuffle, injected start time); those were covered by the CPS suites re-run afterwards (81 passed, 3 skipped) and by the 2 A100 hardware tests. |
| Full backend suite on PostgreSQL 16 | 274 passed, 3 skipped (22 min 15 s), throwaway container. The suites changed afterwards (audit fork fix, CPS) were re-run on PostgreSQL: 94 passed, 3 skipped. |
| Frontend typecheck (`tsc -b --noEmit`) | clean |
| Frontend unit tests (vitest) | 9 passed, with Python ↔ TypeScript cross-language vectors (`cross_vectors.py check`: PASS) |
| Production build (`vite build`) | succeeds |
| Browser smoke test (Playwright, live dev stack): 7 security-operations pages + 390 px phone width | all 7 render with the live SSE link; no horizontal scroll; no page errors |
| `docker compose ... -f docker-compose.sim.yml config` | valid; fails closed without secrets |
| A100 hardware tests (`GP_HW_A100=1`) | 2 passed on S/N A110261A013. Live PHYSICAL sentinel via the API: 22 sweeps, 364 dwells, 0 overflows, 0 faults |
| Docker images build/run | **Built** (API 1.6 GB, web 75.5 MB). The full `docker-compose.sim.yml` stack ran: 7 containers, API as uid 10001, login and SSE through nginx, the edge-sim container enrolled and published over authenticated MQTT (22 events verified), container audit VALID. Not re-run after the final sentinel changes. |
| Live Mosquitto 2.0.20 | **Verified** (isolated stack): anonymous and wrong-password clients refused; write-only ACL held. Two real broker outages (70 s, 60 s): 0 events lost (189/189 per device), duplicates suppressed, `DEVICE_SILENT` during the outage. Resumption after the broker returns: ~56 s, then ~2 s after the backoff fix. |
| S3 evidence store | **Verified against SeaweedFS 3.80** (MinIO images are no longer on Docker Hub; Quay needs login): capture stored in the bucket, hash verified, tampering in S3 detected, download refused (409). Inside the compose stack the S3 path was **not** confirmed: the twin produced no detection there, which led to finding the strobing defect. |
| Open5GS / UERANSIM | **not run** (simulated-UE transport tested) |

Coverage of the requested test areas:

| Area | Tests |
|---|---|
| Device connection / disconnect | `test_sentinel_disconnect_and_recovery`, `test_physical_adapter_fails_cleanly_without_hardware`, `test_sentinel_service_start_inject_stop_via_api` |
| SDR configuration and invalid sample settings | `test_invalid_sdr_settings_rejected` (7 cases), `test_lab_configuration_valid_with_path_advice`, `test_twin_rejects_out_of_range_tune`, `test_tx_needs_shielded_conducted_attenuated_authorisation` |
| DSP feature extraction | tone frequency/SNR/noise floor against theory, wideband OBW, duty cycle, clipping, overflow, calibration, image rejection, occupied-tile floor, floor rise, false-alarm sweep over 12 seeds |
| Signal classification | heuristic class assertions; Random Forest evaluation (`scripts/rf_dataset.py`) |
| Missing RFID tags / duplicate EPC / tamper | `test_missing_tag_only_after_three_consecutive_rounds`, `test_duplicate_epc_and_clone_tid`, `test_reader_failure_and_tamper` |
| Signature forgery, replay, sequence | `test_forged_signature_rejected_and_preserved`, `test_payload_tamper_rejected`, `test_duplicate_suppressed_then_replay_rejected`, `test_sequence_conflict_and_fork`, `test_gap_then_out_of_order_delivery` |
| Route deviation / GPS unavailable | `test_route_deviation_and_gnss_unavailable`; lab RT-05, RT-16 |
| Clock uncertainty | `test_clock_uncertainty_flags` |
| Offline buffering / out-of-order sync | `test_offline_buffering_and_resync_after_outage`, `test_buffer_is_bounded_and_refusals_counted`, `test_silent_device_detected_during_outage` |
| Database downtime / MQTT downtime | `test_backend_database_down_keeps_events_buffered`, `test_mqtt_broker_down_keeps_events_buffered` |
| Evidence hash verification | `test_evidence_hash_verification_detects_tampering`, `test_evidence_budget_refuses_instead_of_deleting` |
| Simulated vs physical separation | `test_simulated_device_cannot_report_physical`, `test_evidentiary_strength_by_source_mode`, `test_lab_data_is_separated_from_operational_views` |
| Existing Ghost Paper release / investigation | full existing suite; `test_full_lab_matrix_against_real_controls` (RT-14 on a real SEALED exam, which is still SEALED afterwards) |
| Determinism | `test_twin_is_reproducible_per_seed`, `test_lab_is_deterministic_for_a_seed`, `test_dataset_is_reproducible_and_split_without_leakage` |

## Attack-versus-defence matrix (seed 7)

The full table is in `audit/CPS_LAB_MATRIX.md`. It was produced on an isolated copy of the demo
data, with a private beacon. Summary:

* 18 attack scenarios:
  * 15 detected
  * 4 prevented (forged event, replay, revoked credential, sealed-exam access)
  * 11 detected only after the fact
* 2 limitations demonstrated:
  * RT-12, setter memory: no physical or RF trace at all
  * RT-18, 2 ms bursts between sweep visits: ground truth shows both bursts fell into unobserved time
* 1 investigative result (RT-11: a leaked page serial resolves to its registered centre/booklet/page)
* 3 negative controls: 0 false positives
* Evidence preserved in 21 of 21 runs

Detection latencies are measured on the virtual clock:
* RT-05 route deviation: 300 s, which is the corridor exit at the telemetry interval
* RT-08 link outage: 240 s, because it was reported at link recovery. A `DEVICE_SILENT` liveness
  check (every 60 s, silent after 180 s) was added after the evaluation showed this gap.
* RT-09 forced opening during an outage: 360 s, which is why real-time response is impossible
  while the link is down

## RF evaluation (simulated data only)

`docs/RF_EVALUATION.md`, seed 2026, dataset sha256 `0879b0c9…`. The hash is identical across two runs.

**Detection:**
* precision 1.0, recall 0.64
* recall by SNR band: <6 dB ≈ 0, 6–10 dB 0.16, 10–20 dB 0.90, >20 dB 1.0

**False alarms:** 0, but over only 0.0003 observed hours. The rule-of-three upper bound is wide, and
the report says so rather than claiming zero.

**Classification** (held-out device D3 / held-out location L2), macro-F1:

| Model | D3 | L2 |
|---|---|---|
| Random Forest | 0.875 | 0.894 |
| Heuristic | 0.43 | 0.38 |

Model depth was chosen by session-grouped CV.

**Anomaly (Isolation Forest):** precision 0.83, recall 0.37. This is weak, and is reported as weak.

**CNN:** not trained. Classical features were evaluated first, and there is no evidence that a neural
model is needed.

## Issues found and fixed during this work

1. **Wideband emitters vanished at tile edges** in the twin; they are now partially synthesised in band.
2. **A median noise floor failed when Wi-Fi filled a tile.** Fixed with a percentile floor plus
   time-domain minimum statistics. A floor-rise detector was added for wideband energy that fills
   the whole tile.
3. **The DC blind spot split signals at a tile centre.** Fixed with LO dithering (±250 kHz).
4. **IQ-imbalance images produced phantom detections.** Fixed with image rejection (≥25 dB mirror,
   reported).
5. **The detour model shifted the truck along the road.** It now offsets perpendicular to the route.
6. **Spoof-jump rule:** it compared against fix-less telemetry and is now compared with the last valid fix.
7. **Track churn:** bursty allowlisted emitters wrote about 7 signed events/s; hysteresis now ends
   a track after 3 missed visits, and event volume fell from 184 to 6 per 60 sweeps.
8. **Lock re-entrancy:** a deadlock in `rf/stop` and `lab/reset` under the API write lock.
9. **Audit witness contamination caused by this work** (see below). The script now uses a private
   beacon by default.
10. **Hardware: stale samples after retune.** The FIFO held ~100 ms from the previous frequency.
    Fixed with a stream flush; regression test on hardware.
11. **Hardware: fragmentation of real signals.** Fixed with fragment merging, track matching and a
    new-track cap (344 → 88 events per 10 sweeps). A baseline survey and per-band alert
    de-duplication were added.
12. **Liveness re-alerting** for a deliberately stopped sensor every 3 minutes. Stopped sensors are
    now skipped, and each silence episode alerts once.
13. **Audit verifier could not see forks (pre-existing; in the P1-3 remediation code).** Witness records
    were kept in a dict keyed by seq, so a later record masked a conflicting earlier one. The verifier now
    keeps all records and reports FORK. New regression test. The demo ledger correctly reads INVALID (FORK
    from seq 56) after this session's contamination.
14. **Sentinel stop race on hardware.** The radio was closed while a worker thread was still reading.
15. **Reseed left the sensor key's sequence counter**, which would have produced a fake gap of about 2,000
    events. The chain now restarts on re-enrolment.
16. **MQTT reconnect backoff:** paho's default (up to 120 s) delayed resumption by about 56 s. Capped at 5 s.
17. **Edge agent reported silent by design**, because it had no heartbeat. A signed `EDGE_HEARTBEAT` is
    now sent every 30 s.
18. **Ingest flood amplification:** every junk event wrote an audit record and an alert. Now each is
    throttled per (device, status/rule) per 60 s; all events are still stored.
19. **Stroboscopic blindness.** A periodic emitter whose period divides the revisit time could be invisible
    forever. Fixed with a shuffled order and jitter; regression test at 5 phases.
20. **Injected twin emitters kept a stale start time across restarts.**
21. **`docker-compose.sim.yml` used a MinIO image that no longer exists.** Switched to SeaweedFS.

## Incident during this work: demo audit ledger now reads INVALID

For isolation, the red-team evaluation was first run on a **copy** of `backend/data`. However, it
was pointed at the **live** time beacon (:8100). The copy shares the ledger id and audit key, so
the live beacon witnessed checkpoints at seq 63+ from the copy's diverging chain. The real demo
ledger ends at seq 62. Its verification therefore reports `TRUNCATION`, which is exactly what the
detector exists to catch.

* The demo database's audit rows were not modified.
* `scripts/redteam_eval.py` now uses a private in-process beacon unless `--use-configured-beacon`
  is passed. The re-run left the live beacon's witnessed count unchanged (105 → 105).
* **Remedy (needs the owner's authorisation, because it resets the demo database):** `./dev.sh seed`.
  It retires the ledger with a signed, witnessed act and reseeds.

## Five-minute demonstration

Start the stack with `./dev.sh`, then sign in as `admin` / `ghostpaper-demo`.

1. **0:00 Security operations, Overview.** Device counts are split into PHYSICAL and SIMULATED,
   along with verified versus rejected events and open incidents.
2. **0:30 RF Sentinel.**
   1. Click **Start digital twin**. Note the banner: *simulated, not evidence*.
   2. Watch the live spectrum and waterfall.
   3. Point out coverage: each tile is observed about 1.3 % of the time, and this is not continuous
      coverage.
   4. **Inject** `covert-868`. Within about a second an `RF_UNEXPECTED_ACTIVITY` alert appears, and
      its caveat says RF energy is not evidence of content.
   5. Optionally, **Compute for 2 sensors** to show blind spots in the hall.
3. **1:45 Red / Blue lab.**
   1. Choose `RT-04 Unauthorised trunk opening` with seed 7, then **Start**.
   2. **Pause** and **Resume** while it runs.
   3. Point out that the electronic unlocks are *refused* (prevented) and the forced entry is
      *detected* (not prevented).
4. **2:45 Transit locks.** Show the route against the unverified GNSS track, and RT-16 if it has been run.
5. **3:15 Lab, Run all.** Show the matrix:
   * 0 false positives
   * the honest limitations RT-12 and RT-18
   * RT-14 prevented by Ghost Paper's real release guard
6. **4:15 Incidents & evidence.**
   1. Open an incident and read its timeline, labelled by evidentiary strength.
   2. **Verify** an IQ capture hash.
   3. In **RFID custody**, look up a page serial to show provenance, and that it doesn't identify
      the person who leaked it.
7. **4:50** Close with the inventory (`docs/CPS_INVENTORY.md`): what is physical, simulated and
   unverified.
