# Ghost Paper

**A system for exam papers that are distinct for every centre, sealed until release time T, and traceable when they leak.**

Ghost Paper generates a different paper for each of 500 centres, with comparable difficulty across all of them. Each paper is locked behind three independent secrets: the centre's device key, a 3-of-5 trustee quorum, and an independent time beacon. Offline centres receive a **148-byte** release code (198 base64 characters, sent by SMS) at T and unlock their pre-provisioned package locally. When a leak occurs, the system attributes it with stated uncertainty and never presents similarity as proof.

Built for VertechX 14 · Astra 2026 (cybersecurity track), problem statement *"Ghost Paper"*.

## Fixed requirements: how each is met

| Requirement | Implementation | Verified by |
|---|---|---|
| 500 centres, 20% offline | 500 centres seeded; every 5th is offline (100) | `tests/test_full_scale.py` |
| 3,000 questions, 10 topics, 40 setters × 75 | Synthetic bank; 300 per topic, 75 per setter | `test_bank_shape_matches_fixed_conditions` |
| 90 questions, 9 per topic, 1 mark, max 6 per setter | Hard constraints in generator and verifier | `test_500_papers_satisfy_every_hard_constraint` |
| Comparable difficulty (spread ≤ 0.5 at θ = −1, 0, +1, Rasch model) | Rasch-equated local search; measured spread **0.24** | `test_rasch_expected_score_spread_within_half_mark` |
| 5 trustees, at least 3 approvals | Shamir 3-of-5 + Ed25519-signed approval statements | `test_threshold[0..5]` and 10 more release tests |
| Valid centre credentials | X25519 device key is part of the paper key; Ed25519 proof of possession for online fetch | `test_package_without_device_credential_is_useless`, API tests |
| Time-bound release: no decryption before T even if all trustees, administrators and centres collude, **provided the time beacon is operated independently** (the prototype beacon is simulated) | Package encrypted to the beacon's epoch key; trustee shares re-sealed so they open only with the beacon key for T | `test_full_collusion_before_T_cannot_decrypt`, `test_server_clock_manipulation…` |
| Offline payload ≤ 200 bytes | **148 bytes** binary / **198** characters base64url | Python + TypeScript tests, full-scale test |
| Leaks of 20–90 questions, up to 3 papers / setter memory / fabricated, ≤ 10% edits, ≤ 20% decoys | Attribution engine | 13 tests in `tests/test_attribution.py` (incl. real OCR) |

## Quick start (local)

```bash
# backend
cd backend && python3 -m venv .venv && .venv/bin/pip install -r requirements-dev.txt
# frontend
cd ../frontend && npm ci
# run (beacon :8100, API :8000, UI :5173)
cd .. && ./dev.sh            # terminal 1
./dev.sh seed 30             # terminal 2: full demo environment, live exam releases in 30 min
```

Open http://localhost:5173. All demo accounts use the password `ghostpaper-demo`; the login page has one-click buttons for each. Private key files for trustees and centres are written to `backend/data/demo_keys/`, and the UI asks you to load one when it is needed.

Docker: `cp .env.example .env && docker compose up --build`, then seed with `docker compose exec api python scripts/seed_demo.py --reset`. The UI is at http://localhost:8080.

## Suggested 5-minute demo
1. **Landing page**: shows the token anatomy and the trust model.
2. **admin**: open *Examinations → GP26-LIVE*. You'll see the fairness strip charts, the generation checks, the 2/3 quorum, and the signed manifest.
3. **trustee3**: load `trustee-3.json`, then *Approve… → Sign locally → Submit*. The quorum reaches 3/3.
4. **admin**: *Audit ledger → Verify entire chain*.
5. **centre-c005** (an offline centre): load `C005.json` and protect it with a passphrase (the browser stores the device key only encrypted), provision **GP26-HIST**, and click *Simulate network loss*. Paste the SMS code for C005 (shown in admin → GP26-HIST → SMS gateway) and the 90-question paper decrypts on the device. Paste the same code again and the terminal refuses it as REPLAY (a local check; reuse after clearing or restoring browser state is detected by the server at sync). Restore the network, then click *Synchronise*.
6. **investigator**: open the seeded case and look at the mixed-source report (3 papers, edits, decoys). Click *Reproduce analysis*, then try *simulate → fabricated*.
7. After T (or create a new exam with release in 2 minutes): online centres click *Fetch release*.

## Tests (all executed)

| Suite | Count | Command |
|---|---|---|
| Backend: unit, integration, security and remediation regression tests | 200 | `backend/scripts/test.sh` (~10 min, SQLite) |
| Same suite on PostgreSQL | 200 | `GP_TEST_DATABASE_URL=postgresql+psycopg://… backend/scripts/test.sh` (throwaway DB) |
| Multi-worker (3 uvicorn workers, PostgreSQL) | 6 checks | `backend/scripts/multiworker_check.py` (throwaway DB) |
| TypeScript unit + ↔ Python conformance | 9 + 6 checks | see [TESTING.md](docs/TESTING.md) |
| Browser end-to-end (Playwright) | 12 checks | `backend/tests_e2e/e2e_ui.py` against a running stack |
| Hall watchdog (simulated radio) | 17 | `cd watchdog && ../backend/.venv/bin/python -m pytest` |
| Attribution benchmark | report | `backend/scripts/attribution_benchmark.py 15` |

## Hall Watchdog (desktop app + SDR)
A native desktop console that watches the exam hall for transmitting devices using the **dspR-A100 SDR** plus the laptop's Wi-Fi and Bluetooth. It includes a live red-team test transmitter on the same SDR, and its alerts go into a signed ledger that feeds leak attribution. Launch it from the **Ghost Paper Watchdog** icon on the Desktop (`watchdog/install_desktop.sh`), or with `watchdog/run.sh [--simulate]`. See [WATCHDOG.md](docs/WATCHDOG.md).

## Cyber-physical security testbed (Security operations)
An integrated RF Sentinel (dspR-A100 via SoapySDR, or its digital twin), UHF RFID paper custody with signed page serials, smart transit-lock twins with offline-verified unlock authorisations, and a device-event middleware. The middleware enforces Ed25519 signatures, replay/sequence checks, revocation, source-mode separation and offline buffering over HTTPS, MQTT or a simulated private-5G UE. Admins open **Security operations** in the web app; the **Red / Blue lab** runs 18 seeded attack scenarios and 3 negative controls against the real controls. Simulated data is always labelled and never shown as evidence. The A100 adapter is verified on hardware as a passive receiver (uncalibrated dBFS; see the HIL notes). See [CPS architecture](docs/CPS_ARCHITECTURE.md) · [inventory](docs/CPS_INVENTORY.md) · [hardware-in-the-loop](docs/HIL_INTEGRATION.md) · [Open5GS](docs/OPEN5GS_INTEGRATION.md) · [deployment](docs/CPS_DEPLOYMENT.md) · [RF evaluation](docs/RF_EVALUATION.md) · [testing report](audit/CPS_TESTING_REPORT.md).

## Documentation
[Architecture](docs/ARCHITECTURE.md) · [Hall watchdog](docs/WATCHDOG.md) · [Threat model](docs/THREAT_MODEL.md) · [Security](docs/SECURITY.md) · [Cryptography](docs/CRYPTOGRAPHY.md) · [Offline protocol](docs/OFFLINE_PROTOCOL.md) · [Leak attribution](docs/LEAK_ATTRIBUTION.md) · [Database](docs/DATABASE.md) · [API](docs/API_DOCUMENTATION.md) · [Testing](docs/TESTING.md) · [Deployment](docs/DEPLOYMENT.md) · [Environment variables](docs/ENVIRONMENT_VARIABLES.md)

## What is simulated (and what is not)
- **Simulated:** the time beacon (and audit witness) is a single process; in production it would be a drand/tlock threshold network plus an independently operated witness log. The SMS gateway writes to an outbox table. Server keys are files behind a KMS-shaped interface rather than an HSM. In demo mode the seeder plays the trustees' and centres' devices (the enrolment ceremony itself is real) and generates a simulated investigation-office key. All data is synthetic.
- **Demo mode is off by default.** `./dev.sh` enables it for local development; `GP_ENV=production` refuses to start with demo mode or demo data. See [the remediation report](audit/REMEDIATION_REPORT.md).
- **Real:** every cryptographic operation, the threshold reconstruction, the offline unlock (it runs in the browser with the network cut), the hash-chained ledger, the OCR, and the statistical attribution.
