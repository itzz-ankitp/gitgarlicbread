# Testing

Everything listed here was run during development. Last full run (security remediation v1): **200 backend tests passed on SQLite and on PostgreSQL**, the multi-worker PostgreSQL check passed (6/6), TypeScript unit tests 9/9, cross-language conformance 6/6, watchdog 17/17, and the isolated browser end-to-end run passed (12 checks). The remediation regression tests are `backend/tests/test_remediation_*.py`; see [the remediation report](../audit/REMEDIATION_REPORT.md) for the per-finding mapping and the attribution benchmark.

## Backend (`backend/scripts/test.sh`, ~4.5 min)
The script runs pytest with `PYTHONPATH` unset and plugin autoload disabled, isolating it from system-wide Python packages.

| File | Tests | Covers |
|---|---|---|
| `test_crypto.py` | 41 | sealed-box label binding; every 3-of-5 subset reconstructs and no 2-subset does; duplicate shares don't count; Merkle paths for sizes 1–33 and 500; token = 148 B and ≤ 200 chars; unlock success; expired, tampered, wrong-centre, wrong-device, tampered-ciphertext and below-threshold cases; **full collusion before T fails**; per-centre key separation |
| `test_generation.py` | 7 | bank shape (3000 / 10×300 / 40×75); **500 papers**: 90 questions, 9 per topic, 1 mark, ≤ 6 per setter, no duplicates; **Rasch spread ≤ 0.5** at θ = −1, 0, +1; distinctness and exposure; unapproved items excluded; the verifier rejects bad papers; spread violations detected |
| `test_release.py` | 19 | **0/1/2 approvals rejected, 3/4/5 accepted**; duplicate; invalid trustee key; cross-exam replay; stale statement; expired window; revoked trustee; **DB-forged approvals**; **DB-swapped trustee key**; malicious share isolated; early release; **server clock manipulation**; revoked centre gets no token; SMS ≤ 200 |
| `test_offline.py` | 11 | SMS unlock offline; bad signature; expired; wrong centre; **replay detected**; tampered package and header; stolen package without device key; **sync + idempotent re-delivery + fork rejection + unsigned event rejection**; no token before release; tampered token with consumed nonce gives BAD_SIGNATURE |
| `test_attribution.py` | 13 | exact, partial, reordered, OCR noise, 10% edits + decoys, 3-paper mix, fabricated, modified (variants), setter memory, inconclusive, **real OCR of a cropped, rotated JPEG**, provenance only on exact hash, determinism; no accusatory wording |
| `test_api_security.py` | 25 | unauthenticated access; 12-case role matrix; privilege escalation; CSRF; setter IDOR; version history and stale-version review; centre cross-access and challenge replay; credential revocation; trustees see no content; login rate limit; **audit row edit, full-chain rewrite and deletion detected**; evidence integrity and reproducibility; unsupported upload type |
| `test_full_scale.py` | 1 | the exact fixed configuration end to end: 500 centres / 100 offline / 3000 / 10 / 40×75 → 500 papers, 500 tokens of 148 B, 100 SMS, manifest of 500 leaves |

## Hall watchdog (`watchdog/tests`, 14 tests)
Simulated-radio tests: BLE channel coverage, frequency-axis exactness, zero false alerts in a quiet simulated hall, detection and classification of uplink / hotspot / Bluetooth hopping / 433 MHz, single-spike rejection, BLE advertising activity, ledger chain and signatures. Real-hardware results are recorded in [WATCHDOG.md](WATCHDOG.md#measured-on-the-real-hardware-this-laptop-crowded-hackathon-venue). Backend: `test_watchdog_events_sync_separately_and_feed_attribution`.

Bugs found on real hardware and fixed: TX sample rate silently changing the RX rate (shared LMS7002M clock); stale FIFO samples after retune (count-based flush replaced by timestamp gating); wrong TX port for 433 MHz (BAND2 is the low band); PSD bins not dividing 250 kHz (650 kHz frequency error); BLE channel 39 and 433.92 MHz falling on chunk edge / DC notch; clipping at fixed gain (per-chunk auto-gain); TDD bands producing false alarms (observe-only).

## Cross-language conformance (Python ↔ browser)
```bash
backend/.venv/bin/python backend/scripts/cross_vectors.py gen /tmp/gp_vectors.json
(cd frontend && GP_VECTORS=/tmp/gp_vectors.json GP_TS_OUT=/tmp/gp_ts_out.json npx vitest run)
backend/.venv/bin/python backend/scripts/cross_vectors.py check /tmp/gp_vectors.json /tmp/gp_ts_out.json
```
TypeScript verifies a Python-built package and manifest, unlocks it, and rejects tampering, the wrong centre and expiry. Python then verifies the browser's approval signature, the re-sealed share, canonical-JSON equality, and the terminal event chain.

## Browser end-to-end (`backend/tests_e2e/e2e_ui.py`)
Requires the running stack (`./dev.sh`) and a seeded demo. It uses headless Chromium (`pip install playwright && playwright install chromium`). Checks: landing page (desktop + 390 px mobile, no horizontal scroll); admin dashboards; audit verification; a trustee signing in-browser; an **offline centre decrypting the paper from the SMS code with the browser context set offline**; replay and tamper refusals; sync after reconnection; a signed report plus reproduction; setter → reviewer flow; role redirect. It writes screenshots to `tests_e2e/shots/`.

## Postgres
The full `seed_demo.py` run (generate, seal, approve, release 500 tokens, centre unlocks, sync, investigations) was run against `postgres:16-alpine`, and the audit chain verified as valid with beacon receipts.

## Bugs found by testing and fixed
- Beacon request model nested in a function wasn't parsed (422 errors on timestamps).
- OCR text without spaces between words defeated matching → added a space-insensitive channel.
- OCR line ordering on rotated images → added projection-profile deskew.
- OCR gluing "6." to "9 volunteers" → added a sequential-numbering heuristic.
- Fabricated bank-style questions false-matched → added the VARIANT class and a numeric-agreement gate.
- Centre terminal: stale-closure race erased the loaded device key → switched to ref-based functional updates.
- Tampered tokens with a consumed nonce were reported as replays → the signature is now verified before the replay check.
- Unlock errors were hidden behind the dialog → the error now shows inside the dialog.
- Report statement led with the weaker source → sources are now ordered strongest-first.
