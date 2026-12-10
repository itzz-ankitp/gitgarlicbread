# Attack-versus-defence matrix (seed 7)

All Red Team stimuli SIMULATED; Blue Team = the real middleware, rules and release guards.

| ID | Scenario | Outcome | Detected | Latency (s, virtual) | Prevented | Only after the fact | Evidence preserved | False positive | Alerts |
|---|---|---|---|---|---|---|---|---|---|
| RT-01 | Unexpected RF activity | AS_EXPECTED | yes | 0.397 | no | yes | yes | no | RF_UNEXPECTED_ACTIVITY |
| RT-02 | Duplicate RFID tag identity | AS_EXPECTED | yes | 0.0 | no | yes | yes | no | RFID_CLONE_SUSPECTED, RFID_DUPLICATE_EPC |
| RT-03 | Tampered paper packet | AS_EXPECTED | yes | 0.0 | no | yes | yes | no | PACKET_TAMPERED |
| RT-04 | Unauthorised trunk opening | AS_EXPECTED | yes | 0.0 | no | yes | yes | no | UNAUTHORIZED_OPENING, UNAUTHORIZED_UNLOCK_ATTEMPT |
| RT-05 | Shipment route deviation | AS_EXPECTED | yes | 300.0 | no | yes | yes | no | ROUTE_DEVIATION |
| RT-06 | Invalid device signature | AS_EXPECTED | yes | 0.0 | yes | no | yes | no | FORGED_DEVICE_EVENT |
| RT-07 | Replay of an old event | AS_EXPECTED | yes | 0.0 | yes | no | yes | no | REPLAY_ATTEMPT |
| RT-08 | Network interruption | AS_EXPECTED | yes | 240.0 | no | yes | yes | no | CONNECTIVITY_LOSS |
| RT-09 | Delayed event delivery | AS_EXPECTED | yes | 360.0 | no | yes | yes | no | CONNECTIVITY_LOSS, UNAUTHORIZED_OPENING |
| RT-10 | Paper / page substitution | AS_EXPECTED | yes | 6.0 | no | yes | yes | no | PAGE_SUBSTITUTION |
| RT-11 | Leaked page watermark | INVESTIGATIVE_RESULT | no | - | no | no | yes | no | - |
| RT-12 | Setter-memory disclosure | LIMITATION_DEMONSTRATED | no | - | no | no | yes | no | - |
| RT-13 | Fabricated paper submission | AS_EXPECTED | yes | 3.0 | no | yes | yes | no | UNREGISTERED_PAGE |
| RT-14 | Unauthorised access to a sealed examination | AS_EXPECTED | yes | 0.0 | yes | no | yes | no | SEALED_EXAM_ACCESS_DENIED |
| RT-15 | Revoked device credential | AS_EXPECTED | yes | 30.0 | yes | no | yes | no | REVOKED_DEVICE_ACTIVE |
| RT-16 | GNSS loss and spoofed positions | AS_EXPECTED | yes | 60.0 | no | yes | yes | no | GNSS_UNAVAILABLE, LOCATION_INCONSISTENT, ROUTE_DEVIATION |
| RT-17 | RF sensor disconnection | AS_EXPECTED | yes | 0.012 | no | yes | yes | no | SENSOR_OFFLINE |
| RT-18 | Short RF bursts between sweep visits | LIMITATION_DEMONSTRATED | no | - | no | no | yes | no | - |
| NC-01 | Normal shipment (negative control) | AS_EXPECTED | no | - | no | no | yes | no | - |
| NC-02 | Registered RF emitters only (negative control) | AS_EXPECTED | no | - | no | no | yes | no | - |
| NC-03 | At-least-once duplicate delivery (negative control) | AS_EXPECTED | no | - | no | no | yes | no | - |

## Summary
```
{
  "scenarios": 21,
  "attacks": 18,
  "detected": 15,
  "prevented": 4,
  "detected_after_the_fact": 11,
  "not_detected": [
    "RT-12"
  ],
  "investigative": [
    "RT-11"
  ],
  "limitations": [
    "RT-12",
    "RT-18"
  ],
  "evidence_preserved": 21,
  "negative_controls": 3,
  "false_positives": [],
  "median_detection_latency_s": 0.397,
  "deviations": []
}
```

## Notes per scenario
- **RT-01**: coverage: {"ISM-433": {"tiles": 1, "observed_fraction": 0.0214}, "SRD-865": {"tiles": 1, "observed_fraction": 0.0214}, "ISM-2G4": {"tiles": 6, "observed_fraction": 0.0214}}
- **RT-11**:  Investigation: MATCH - The page matches its registered origin. This links the page to where it was issued; it does not identify who disclosed it (serials can be photographed or copied).
- **RT-12**:  Investigation: NO_CUSTODY_SIGNAL - A setter reproducing questions from memory never touches a packet, a lock or a radio. Custody and RF controls cannot see it. Only content analysis (Ghost Paper's attribution engine on the released exam) can show that leaked text matches bank items, and it can point to the setter pool / items, not to a centre or a person.
- **RT-13**:  Investigation: UNREGISTERED - No such serial was issued. The page may be fabricated, misread, or from another system.
- **RT-17**: coverage: {"ISM-433": {"tiles": 1, "observed_fraction": 0.008}, "SRD-865": {"tiles": 1, "observed_fraction": 0.008}, "ISM-2G4": {"tiles": 6, "observed_fraction": 0.0102}}
- **RT-18**: coverage: {"ISM-433": {"tiles": 1, "observed_fraction": 0.0219}, "SRD-865": {"tiles": 1, "observed_fraction": 0.0219}, "ISM-2G4": {"tiles": 6, "observed_fraction": 0.0219}} 2 burst(s) of the hostile emitter fell entirely into unobserved time (ground truth, simulation only)
- **NC-02**: coverage: {"ISM-433": {"tiles": 1, "observed_fraction": 0.0215}, "SRD-865": {"tiles": 1, "observed_fraction": 0.0215}, "ISM-2G4": {"tiles": 6, "observed_fraction": 0.0215}}
