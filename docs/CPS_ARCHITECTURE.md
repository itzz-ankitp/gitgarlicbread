# Cyber-physical security testbed - architecture and data flow

GHOST PAPER's examination workflow (generation, fairness, sealing, trustee release, offline
centres, signed manifests, attribution, audit) is unchanged. This extension adds RF spectrum
monitoring, RFID paper custody, smart transit locks and a device-event middleware, all inside
the existing FastAPI process (`backend/ghostpaper/cps/`), plus optional edge agents.
It adds no new microservices.

## Layers

```mermaid
flowchart LR
  subgraph Edge["Edge / sensor host"]
    A100["dspR-A100<br/>PhysicalSDR (SoapySDR lime)"]:::phy
    TWIN["SimulatedSDR<br/>(digital twin)"]:::sim
    RFIDT["SimulatedRFIDReader / LLRPReaderAdapter"]
    LOCKT["SimulatedSmartLock"]
    SENT["RFSentinel<br/>sweep → DSP → classify → anomaly"]
    ID["DeviceIdentity<br/>Ed25519 sign + hash chain"]
    BUF["EdgeAgent<br/>SQLite store-and-forward"]
    A100 --> SENT
    TWIN --> SENT
    SENT --> ID
    RFIDT --> ID
    LOCKT --> ID
    ID --> BUF
  end
  BUF -- "HTTPS / mTLS" --> ING
  BUF -- "MQTT QoS1 (Mosquitto)" --> BR["MQTT bridge"] --> ING
  BUF -- "HTTPS via 5G UE (UERANSIM/Open5GS)" --> ING
  subgraph API["Ghost Paper API (FastAPI)"]
    ING["middleware.ingest<br/>verify: device · signature · payload hash · revocation ·<br/>source mode · duplicate/replay · sequence/chain · time"]
    RULES["rules.evaluate<br/>alerts: PREVENTED / DETECTED / INVESTIGATIVE"]
    COR["correlate<br/>incidents + unified timeline"]
    GP["Existing Ghost Paper<br/>release guard · manifests · attribution · audit"]
    ING --> RULES --> COR
    GP --> COR
    ING --> AUD["hash-chained audit log"]
  end
  SENT -. "IQ capture (bounded)" .-> EV["Evidence store<br/>local CAS / MinIO, SHA-256"]
  COR --> BUS["SSE bus"] --> UI["React dashboards"]
  classDef sim fill:#3a2f15,stroke:#d9a441,color:#eee
  classDef phy fill:#1b2b1b,stroke:#93c283,color:#eee
```

## Interfaces (`cps/adapters.py`)

| Interface | Physical implementation | Software twin | Same event schema |
|---|---|---|---|
| `SDRAdapter` | `rf/soapy.PhysicalSDR` (SoapySDR `lime`, RX only) | `rf/twin.SimulatedSDR` | yes |
| `RFIDReaderAdapter` | `custody.LLRPReaderAdapter` (needs `sllurp`; not wired to hardware in this build) | `custody.SimulatedRFIDReader` | yes |
| `SmartLockAdapter` | any lock that signs `LOCK_*` events and posts them to `/api/cps/ingest` or MQTT | `transit.SimulatedSmartLock` | yes |
| `NetworkAdapter` | `transport.HttpTransport` (mTLS, UE binding), `transport.MqttTransport` | `transport.SimulatedLinkTransport` (5G UE / lossy LAN) | n/a |
| `EvidenceCaptureAdapter` | `evidence.MinioEvidenceStore` | `evidence.LocalEvidenceStore` (also used in production for the sensor host) | n/a |

## Unified event schema (`cps/schema.py`)

`event_id, event_type, device_id, device_type, examination_id, shipment_id, centre_id,
source_mode, observed_at, trusted_time_status, sequence_number, previous_event_hash, payload,
evidence_reference, payload_hash, signature, verification_status`.

* Signature: Ed25519 over `"GP-DEVEVENT-v1|" + canonical_json(signed fields)`. The signed fields
  are everything except `payload` (covered by `payload_hash`), `signature` and `verification_status`.
* `previous_event_hash` chains each device's events, so the server can see gaps, forks and reordering.
* `source_mode` ∈ `SIMULATED | HARDWARE_IN_LOOP | PHYSICAL`. It is fixed at enrolment. A
  SIMULATED-enrolled key can never report PHYSICAL data (`REJECTED_SOURCE_MODE`). A PHYSICAL
  device may report HARDWARE_IN_LOOP, for example a real A100 observing a laboratory stimulus.
* Evidentiary strength is derived, never claimed. The mapping is:
  * SIMULATED → `SIMULATED_NOT_EVIDENCE`
  * HARDWARE_IN_LOOP → `LABORATORY_MEASUREMENT`
  * PHYSICAL → `DEVICE_SIGNED_OBSERVATION`
  * rejected input → `REJECTED_NOT_EVIDENCE`
  * Ghost Paper audit → `APPLICATION_AUDIT`

## Verification order (fail-closed)

1. Parse. A malformed event is recorded in the audit log only.
2. Look up the device: is it enrolled?
3. Check `payload_hash`, then the signature under the enrolled key. Nothing in an unauthenticated
   event is trusted.
4. Check for revocation, device-type match and source-mode match.
5. Check the event ID:
   * an identical event within 300 s → `DUPLICATE_SUPPRESSED` (at-least-once delivery)
   * an identical event later than 300 s → `REJECTED_REPLAY`
   * the same ID with different content → `REJECTED_EVENT_ID_CONFLICT`
6. Check the sequence:
   * a reused sequence number → `REJECTED_SEQUENCE_CONFLICT`
   * a chain that doesn't link → `REJECTED_CHAIN_MISMATCH`
   * a jump forward → accepted with a `GAP` flag
   * an earlier missing event → accepted with an `OUT_OF_ORDER` flag (chain-checked against its neighbours)
7. Check time quality and flag it: `DELAYED` (>120 s), `CLOCK_AHEAD` (>30 s) or `UNTRUSTED_TIME`.

Every event is stored, including rejected ones, as evidence of the attempt. No row is ever
rewritten. Enrolment needs proof of possession: a signature over a single-use server nonce
(`GP-DEVICE-ENROLL-v1`).

## RF processing chain (separated stages)

1. **Detection** (`rf/dsp.py`):
   * IQ → Hann window → FFT → Welch PSD (50 % overlap)
   * noise floor: the frequency-percentile estimate, or the time-domain minimum statistics when a
     tile is heavily occupied
   * threshold: floor + max(10 dB, 4σ)
   * segments → features: centre, occupied BW (99 %), power (dBFS), SNR, flatness, peak-to-mean,
     duty, bursts, capture quality
   * the DC guard (±2 bins) and IQ-image rejection (≥25 dB mirror) are reported, not hidden
2. **Classification** (`rf/classify.py`): a heuristic by default, or a Random Forest trained on the
   reproducible dataset (`scripts/rf_dataset.py --save-model`).
3. **Anomaly** (`rf/classify.AnomalyModel`): an Isolation Forest fitted on the site's baseline sweeps.
4. **Security interpretation** (`cps/rules.py`): an unregistered emission → `RF_UNEXPECTED_ACTIVITY`.
   The alert text always states that RF energy is not evidence of examination content or of who
   operated the emitter.

Sweeping (`rf/sweep.py`):
* The default plan has 16 tiles of 16 MHz: 433 MHz ISM, 865 MHz SRD, LTE B8 UL, LTE B3 UL and 2.4 GHz ISM.
* Each dwell is 5 ms plus a 20 ms retune, giving a revisit time of about 0.4 s. Each tile is
  observed for **under 2 %** of the time.
* `Coverage` records observed intervals and blind (retune/fault) time. In simulation it also
  records the ground-truth bursts that fell entirely into unobserved time.
* The LO dithers ±250 kHz between visits, so the DC guard never hides the same frequency twice.
* A floor rise of more than 10 dB above the tile's baseline raises `RF_FLOOR_RAISED`. This catches
  wideband energy that fills a whole tile, which per-dwell detection cannot see.

Units: everything is dBFS unless a `CalibrationRecord` for the exact frequency, gain and antenna
applies. In that case an *estimated* dBm with its uncertainty is added.

## Custody and transit

* **RFID** (`custody.py`):
  * Packets carry EPCs. EPCs are identifiers, not authenticators.
  * The rules detect a packet missing for 3 consecutive rounds, the same EPC at two locations within
    120 s, a TID mismatch (clone suspected), tamper-loop breaks and reader failure.
* **Page serials:**
  * Each page gets 80 random bits (`GPS-XXXXX-…`) plus a `GP-PAGE-SERIAL-v1` statement signed by
    the `custody_sign` key.
  * `lookup_page` returns MATCH, CONTEXT_MISMATCH (substitution), UNREGISTERED (fabricated) or
    SIGNATURE_INVALID (registry tampered).
* **Transit locks** (`transit.py`):
  * Opening requires a `GP-UNLOCK-v1` authorisation, verified by the lock **offline** against the
    custody public key. It is bound to the lock, the shipment and a validity window. This is
    prevention.
  * Forced entry breaks the tamper loop. This is detection.
  * GNSS is reported as unverified. Rules flag a route-corridor exit, loss of fix, and an
    implausible jump compared with the last valid fix (spoofing).

## Red Team / Blue Team (`cps/redteam.py`)

* There are 18 attack scenarios and 3 negative controls on a virtual clock (seeded and deterministic).
* The Blue Team is the real middleware, rules, custody registry and Ghost Paper's
  `assert_investigation_access` (RT-14). Nothing on the defending side is mocked. `execute_release`
  is never called, so a lab run cannot release an examination.
* Live mode offers Start, Pause, Resume and Reset under the API write lock. Reset stops a run and
  records it as RESET; no data is deleted.
* Every artefact is tagged with its `scenario_run` and is hidden from operational views by default.

## Live updates

`GET /api/cps/stream` is Server-Sent Events. The topics are `spectrum` (≤8 frames/s), `event`,
`alert`, `incident`, `lab` and `run`. Queues are bounded at 200 messages per client, and a slow
client drops frames. The dashboards reload only on relevant topics; nothing polls.

## Integration with existing Ghost Paper

* **Release controls:** RT-14 calls `services.investigations.assert_investigation_access` on a real
  SEALED exam. The denial is recorded in the existing audit chain.
* **Unified timeline:** `GET /api/cps/timeline?examination_id=` merges audit events, device events
  and alerts, each labelled by its evidentiary strength.
* **No automatic consequences:** alerts open incidents for people to review. They never invalidate
  an examination or accuse a person.
* **Audit:** device enrolment, revocation, rejected events, sentinel start/stop, page-serial
  issuance and lookups, evidence downloads, incident status changes and lab runs are all recorded
  in the hash-chained audit log.
