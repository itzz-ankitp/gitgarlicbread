# Ghost Paper: Security Remediation v1, Implementation Report

Branch `security/remediation-v1` (from audited commit `37644f2`; the code matched the audit, so no discrepancy needed reconciling). Nothing has been committed: changes are in the working tree, together with your pre-existing edits to `frontend/src/api.ts` and `frontend/src/auth.tsx`, which are preserved. The only edits to those files are the session-resume call site and the new `X-GP-Client` header. Git history was not rewritten.

Every result quoted below was executed and observed during this session. Where something was not run, it says so.

---

## A. Implementation summary

### New files
| File | Purpose |
|---|---|
| `backend/ghostpaper/migrations.py` | Safe, additive, idempotent migrations. They add the new columns and mark legacy records (`protocol_version=1`, `LEGACY_SERVER_GENERATED` trustees, `UNCALIBRATED` questions). |
| `backend/ghostpaper/services/trustees.py` | Trustee enrolment ceremony: invitation, proof of possession, revocation, re-enrolment and key versions (P1-1). |
| `backend/ghostpaper/attribution/benchmark.py`, `backend/scripts/attribution_benchmark.py` | Reproducible adversarial ground-truth benchmark (P2-5). |
| `backend/scripts/multiworker_check.py` | Multi-worker PostgreSQL correctness check (P2-7, attack 10). |
| `frontend/src/crypto/keywrap.ts` | Passphrase-wrapped device keys using WebCrypto PBKDF2 (600k iterations) and AES-256-GCM (P1-4). |
| `watchdog/ghostwatch/enroll.py` | Watchdog device enrolment with its own key (P2-8). |
| `docker-compose.demo.yml` | Explicit, local-only demo override. |
| Tests: `backend/tests/test_remediation_{release,trustees,audit,ops,fairness,attribution,watchdog,p3}.py`, `frontend/src/crypto/keywrap.test.ts` | Regression tests for every finding. |

### Modified files (main changes)
| File | Change |
|---|---|
| `crypto/primitives.py` | `seal2` / `open_sealed2`: a versioned two-condition envelope with DH to the release server and DH to `time_pk_T`. HKDF info binds SHA-256 of the context, and the AAD is the version byte plus the context. There is no v1 fallback. |
| `crypto/protocol.py` | Investigation package (build and open), `reshare_context`, `investigation_key_for`, SMS segmentation and normalisation. The token-size `assert` is replaced by an explicit check. |
| `crypto/shamir.py`, `vault.py`, `synthetic.py`, `keystore.py` | Security-relevant `assert`s replaced by explicit exceptions. New `InvestigationOffice` key custody, kept outside the API keystore. |
| `services/exams.py` | Seal builds the investigation package and erases the composition and seed escrow. Approvals use v2 statements and envelopes, and legacy exams are refused. Release is now row-locked, takes the time key first and seals the investigation key to the office after T. Release is idempotent on `IntegrityError`, using `populate_existing`. Centre keys are pinned at seal. Veto semantics added. Device sync preserves conflicts and raises FORK, SEQUENCE_RESET and NONCE_REUSE alerts. Fairness uncertainty is added to generation. |
| `services/investigations.py` | `assert_investigation_access` (RELEASED, a release record and a beacon-verified time ≥ T, failing closed) sits in front of every composition use. Compositions come only from the opened investigation package. Simulation moved into the service. Red-team windows are validated from signed records. Ambiguous sources are added to reports. |
| `audit.py` | Every committing transaction gets a signed checkpoint, witnessed by the beacon **after commit** so rolled-back heads are never witnessed. Labels are `audit:<key-fp>:<ledger-id>:<seq>`. A PostgreSQL advisory lock guards the audit head. Witnessed ledger retirement is supported. `verify_chain` enumerates the witness and returns VALID, INVALID, INCOMPLETE or WITNESS_UNAVAILABLE. |
| `beacon/app.py`, `beacon_client.py` | Bearer-token authentication and a rate limit on `POST /v1/timestamp`. Prefix enumeration of the witness log with per-record signature checks. Labelled SIMULATED. |
| `security.py`, `api/auth.py` | Database-backed rate limits that count failures only, per (IP, user) and per IP, with only a progressive delay per user. Trusted-proxy `X-Forwarded-For` handling. Database-backed single-use challenges. A device proof-of-possession login bypass. `GET /me` is now read-only, and CSRF rotation moved to `POST /api/auth/session`, which requires an `X-GP-Client` header. |
| `config.py`, `main.py`, `seed.py` | `GP_DEMO_MODE` defaults to false and `GP_ENV` is introduced. Production startup validation and a preflight refuse demo data. The seeder refuses to run outside demo mode and runs the trustee ceremony in simulation. Questions are marked SYNTHETIC with a stated SE. A periodic re-witness task is added. |
| `api/*.py` | Trustee and watchdog enrolment endpoints, the sync-conflicts view, investigator exam list flags, calibration evidence on review, centre-enrolment proof of possession, and SMS segments. |
| `attribution/engine.py` | Analyser v2.0. Secondary sources need contiguity, printed order or a substantial share; otherwise they get `CANNOT_DISTINGUISH_GENUINE_SOURCE_FROM_PLANTED_ITEMS`. |
| `generation.py` | `effective_se` and `uncertainty_analysis`, using first-order (delta method) and Monte Carlo estimates. |
| Frontend `core.ts`, `protocol.ts`, `Terminal.tsx`, `KeyLoader.tsx`, `Requests.tsx`, `Audit.tsx`, `Report.tsx` | `seal2` and v2 approvals in TypeScript. Trustee device enrolment UI. The wrapped key vault with lock, unlock and legacy-plaintext scrubbing. Raw keys are no longer written to sessionStorage. Audit status display and an ambiguous-source panel. |
| Watchdog `ledger.py`, `app.py` | Refuses centre keys. HMAC pseudonyms replace SSID, BSSID, Bluetooth address and name in the ledger and in exports. No arming without a key. Sync sends `device_pk`. |
| `docker-compose.yml`, both Dockerfiles, `nginx.conf` | No root containers, unprivileged nginx on 8080, read-only root filesystems, production by default, secrets required, a fixed proxy IP that is trusted, and the edge overwrites `X-Forwarded-For`. |
| `dev.sh` | Exports `GP_ENV=development GP_DEMO_MODE=true` for local development only. |
| `.gitignore` | `watchdog/data/` added; the tracked ledger was removed from the index (`git rm --cached`; your working copy is kept). |
| Docs | README, ENVIRONMENT_VARIABLES, OFFLINE_PROTOCOL, THREAT_MODEL and WATCHDOG updated with honest claims. |

---

## B. Audit finding closure matrix

| Finding | Sev. | Main files | Regression test(s) | Result | Remaining risk |
|---|---|---|---|---|---|
| P0-1 Investigator reads sealed paper via simulate | P0 | `services/investigations.py`, `api/investigate.py`, `config.py`, `dev.sh` | `test_attack1_*` (0, 3 and 5 approvals), `test_simulation_refused_for_sealed_exam_past_T_without_release`, `test_forged_released_status_does_not_grant_access`, `test_analysis_role_matrix_and_release_gating`, `test_simulation_disabled_outside_demo_mode`, `test_demo_mode_defaults_to_false`; the original probe now **fails** | **Closed** | Investigators cannot analyse before T by design. Evidence can be preserved earlier. |
| P0-2 Server-recoverable composition escrow | P0 | `services/exams.py`, `crypto/protocol.py`, `keystore.py`, `models.py` | `test_attack4_no_plaintext_recoverable_composition_escrow` (every DB string × every vault context), `test_investigation_package_opens_after_release_and_reproduces_paper_hashes`, `test_investigation_package_tamper_detected`, `test_investigation_office_key_not_in_api_keystore`; the original probe now **fails** | **Closed** under the declared trust assumptions | (1) Composition is vault-escrowed between *generate* and *seal* (the pre-seal window). (2) The question **bank** itself is necessarily server-held for authoring. (3) Production must keep the office private key off the API host. |
| P1-1 Server-generated trustee keys | P1 | `services/trustees.py`, `api/admin.py`, `api/release.py`, `seed.py`, `Requests.tsx`, `protocol.ts` | `test_remediation_trustees.py` (9 tests: no private key in DB or files, wrong PoP, replay, expiry, wrong trustee, duplicate key, revocation and re-enrolment, seeder refusal) plus the TS↔Python PoP vector | **Closed** | The X25519 key has no separate PoP; it is bound under the Ed25519 signature. Demo trustees are *simulated* devices, flagged `DEMO_SIMULATED`, and rejected by the production preflight. |
| P1-2 Early quorum lets the server rebuild M | P1 | `primitives.py`, `exams.py`, `clients.py`, `core.ts`, `protocol.ts` | `test_seal2_requires_both_secrets_and_binds_context`, `test_all_3_of_5_combinations_reconstruct_only_with_time_secret`, `test_attack2_3_quorum_before_T_server_cannot_reconstruct_master` (3 and 5 trustees), `test_quorum_reached_before_T_releases_correctly_at_T`, `LEGACY_ENVELOPE` rejection, cross-language v2 envelope check; the original probe now **fails** | **Closed** | It relies on the beacon not releasing `time_sk_T` early, and the beacon is simulated. |
| P1-3 Audit truncation and checkpoint deletion | P1 | `audit.py`, `beacon/app.py`, `beacon_client.py`, `main.py`, `Audit.tsx` | `test_remediation_audit.py` (12 tests: truncation, rewrite with checkpoint deletion, rewrite with re-signed checkpoints, checkpoint deletion, witness down, unwitnessed tail, tail policy, rollback never witnessed, ledger replaced from genesis, authorised retirement, beacon token); both original probes now **fail** | **Closed** (detection) | If the witness is unreachable, events since the last witnessed head are protected only locally. This is reported INCOMPLETE or WITNESS_UNAVAILABLE, never VALID. Whoever holds the audit key and the beacon token can retire a ledger, and that retirement is itself witnessed. |
| P1-4 Plaintext device key in IndexedDB | P1 | `keywrap.ts`, `Terminal.tsx`, `KeyLoader.tsx` | `keywrap.test.ts`; **end-to-end: IndexedDB, sessionStorage and localStorage inspected in Chromium, no raw key present** | **Closed** | Offline passphrase guessing on a stolen device is still possible. Non-extractable hardware-backed keys (WebAuthn) are the production path. Trustee keys are now held in memory only. |
| P2-1 Offline one-time use relies on browser storage | P2 | `exams.sync_centre_events`, `models.DeviceSyncConflict`, `api/admin.py`, `investigations.py` | `test_cleared_storage_replay_detected_on_sync`, `test_restored_backup_replay_detected`, `test_cloned_device_divergent_histories_detected`, `test_repeated_nonce_in_linked_history_detected`, `test_forged_events_are_preserved_not_discarded` | **Closed** (detect and preserve) | Prevention is not possible without trusted hardware, attestation or a monotonic counter. This is documented and no longer claimed. |
| P2-2 Centre re-key breaks a sealed exam | P2 | `exams.py` (keys pinned at seal), `api/release.py` | `test_centre_rekey_after_seal_does_not_break_sealed_exam` | **Partial** | The original device keeps working. **Primary and backup dual-device provisioning was not implemented**: a replacement device cannot open a package sealed to the old key. See H. |
| P2-3 Login lockout behind a shared proxy | P2 | `security.py`, `api/auth.py`, `nginx.conf`, compose | `test_attack8_*`, `test_forwarded_header_not_trusted_from_unknown_peer`, `test_device_proof_bypasses_shared_ip_throttle`, `test_progressive_delay_never_hard_locks`, `test_throttling_is_audited` | **Mitigated** | With a password alone from the *same* IP, the victim cannot be told apart from the attacker, so the original probe still "passes". The fixes are correct proxy configuration (distinct client IPs) and the device-key login bypass. |
| P2-4 Fairness ignores difficulty uncertainty | P2 | `generation.py`, `exams.py`, `api/questions.py`, `models.py` | `test_remediation_fairness.py` (6 tests) | **Closed** (reporting) | All demo items are SYNTHETIC (SE 0.15), so assurance is `NOMINAL_ONLY_SYNTHETIC`. Real calibration data is needed. The reviewer UI has no SE fields; the API accepts them. |
| P2-5 Framing and weak multi-source recall | P2 | `attribution/engine.py`, `benchmark.py`, `Report.tsx` | `test_remediation_attribution.py` (11 tests including the benchmark floor) | **Closed** for framing; recall limit **documented** | The 3×10 reordered case has recall 0.167; thresholds were not lowered. An attacker who plants at least 25% of the items, or a contiguous ordered excerpt, can still implicate a centre. Content provenance is not responsibility. |
| P2-6 Unsafe demo and Docker configuration | P2 | `config.py`, `main.py`, `seed.py`, compose, Dockerfiles, nginx | `test_attack9_production_refuses_demo_mode_and_weak_config`, `test_attack9_production_preflight_refuses_seeded_demo_accounts`; `docker compose config` validated | **Closed** in code | **Images were not built or run (UNVERIFIED).** The compose file co-locates the simulated beacon. |
| P2-7 In-process state breaks multiple workers | P2 | `security.py`, `audit.py`, `exams.py`, `models.py` | `test_challenges_are_shared_across_workers_and_single_use`, `test_attack10_*`, `test_concurrent_centre_token_requests_at_T_trigger_one_release`; **`scripts/multiworker_check.py` on PostgreSQL with 3 uvicorn workers: 6/6 PASS** | **Closed** | On SQLite, multi-worker is unsupported (single writer), and production requires PostgreSQL. The PostgreSQL run found and fixed a stale-row bug (`populate_existing`). |
| P2-8 Watchdog key reuse, unsigned data, bystander identifiers | P2 | Watchdog `ledger.py`, `app.py`, `enroll.py`; `api/release.py`, `api/admin.py`, `investigations.py` | Watchdog: `test_centre_unlocking_key_is_refused`, `test_bystander_identifiers_never_persisted`, `test_events_before_key_stay_unsigned_and_unsynced`; backend: `test_remediation_watchdog.py` (4) | **Closed** | The **git history** of `37644f2` still contains 9 raw BSSID or Bluetooth records (see F). |
| P3 SMS segmentation | P3 | `protocol.py`, `protocol.ts`, `api/admin.py` | `test_token_payload_and_sms_transport`, TS reassembly test | Closed | |
| P3 Centre-enrolment proof of possession | P3 | `api/release.py` | `test_centre_enrolment_requires_proof_of_possession` | Closed | |
| P3 Beacon timestamp authentication and rate limit | P3 | `beacon/app.py` | `test_beacon_timestamp_requires_token_when_configured` | Closed | Per-process in-memory limiter, since the beacon is a single process. |
| P3 Security `assert`s | P3 | shamir, vault, protocol, keystore, exams | `test_malformed_vault_blob_raises_crypto_error_not_assert` | Closed | |
| P3 Mutating `GET /me` | P3 | `api/auth.py`, `auth.tsx`, `api.ts` | `test_get_me_is_read_only_and_session_resume_needs_client_header` | Closed | |
| P3 Trustee veto semantics | P3 | `exams.submit_approval` | `test_trustee_veto_closes_the_request` | Closed | Rule: at least 3 of 5 REJECTs make 3 APPROVEs unreachable, so the request becomes REJECTED and a new request is needed. |
| P3 README and TESTING counts | P3 | README, TESTING.md | n/a | Closed | |

**Original audit probes** (`audit/probes/test_probes.py`), re-run unchanged against the new code: **5 of 7 now fail**, meaning those weaknesses are gone. The two that still pass are the P2-3 same-IP lockout without a device proof and the P2-2 *replacement* device, both explained above.

---

## C. Architecture changes

### Time release and trustee envelopes (P1-2)
```
seal (per exam):  M ── Shamir 3-of-5 ──► share_i sealed to trustee_i (v1 seal, trustee device key)
approve (device): share_i ──seal2──► env_i = AEAD( HKDF( DH(e,rs_x_pk) ‖ DH(e,time_pk_T) ),
                                              ctx = {exam, request, nonce, epoch, manifest_root, slot, trustee_pk} )
release (≥ T):    time_sk_T ◄── beacon (verified against sealed time_pk)
                  share_i = open_sealed2(rs_x_sk, time_sk_T, env_i, ctx)   ×3 ──► M ──► tokens
```
Before T the release server holds only `rs_x_sk`, so no envelope opens, even with all five approvals. Approvals are v2 statements (`GP-APPROVAL-v2`, `share_envelope: GP-SEAL2-v1`). A v1 envelope is rejected and there is no fallback.

### Paper composition storage (P0-2)
```
generate:  composition_enc (vault) + seed_sealed (vault)        ← pre-seal window only
seal:      investigation package = AEAD( HKDF( DH(e,office_pk) ‖ DH(e,time_pk_T) ‖ HKDF(M,"investigation"|exam) ),
                                         AAD = header{exam, epoch, manifest_root, office_pk, time_pk, commit, payload_hash} )
           signed by the manifest key; composition_enc := "" ; seed_sealed removed
release:   inv_key sealed to office_pk (only now, after T)
investigate (released + beacon time ≥ T): office_sk (outside API keystore) + time_sk_T + inv_key → mapping
```

### Trustee enrolment (P1-1)
The admin issues a one-time invitation bound to one trustee and stores only its SHA-256. The trustee's browser generates Ed25519 and X25519 keys and signs `GP-TRUSTEE-ENROLL-v1` (invitation hash, slot, username, both public keys, key version, protocol). The server checks the invitation, expiry, single use, statement equality, signature and key uniqueness, then stores public keys only and a key version. Sealed exams stay pinned to the keys in force at seal time.

### Centre credentials (P1-4, P2-2, P3)
Centre enrolment requires proof of possession. The browser stores the device key only wrapped (PBKDF2-600k with AES-256-GCM, public metadata as AAD). Each centre's X25519 key is pinned in `seal_json` at seal time, so release masks to the sealed key.

### Audit witness (P1-3)
```
tx commits ─► before_commit: sign checkpoint(seq, head) ─► after_commit: beacon.timestamp(label=audit:<fp>:<ledger>:<seq>)
verify: walk local chain → enumerate witness (prefix) → compare every witnessed (seq,digest) with local heads
        → TRUNCATION / REWRITE / CHECKPOINT_DELETED / other-ledger (unless witnessed retirement) → status
```

### Offline protocol (P2-1, P3)
The local REPLAY refusal is kept and described as a *local signal*. The server detects FORK, SEQUENCE_RESET and NONCE_REUSE at sync and preserves the evidence. The SMS carries 2 GSM-7 segments with markers, while the payload is still the 148-byte token.

### Leak attribution (P2-5)
The primary source is judged statistically, as before. A secondary source needs independent support (an adjacent and ordered run of at least 5, printed order with tau at least 0.6 over at least 6 items, or at least 25% share with at least 10 items). Otherwise it is listed in `ambiguous_sources` with an assessment and its release context (unlock logs, device-state alerts, watchdog). It is never reported as a source.

---

## D. Test report (executed)

Environment: Linux 6.8, Python 3.10 venv (`backend/.venv`), Node via `npx`, PostgreSQL 16-alpine in a throwaway Docker container bound to 127.0.0.1, headless Chromium 1148. Isolated data directories and keystores were used for every run; `backend/data` was never touched.

| # | Suite | Command | Result |
|---|---|---|---|
| 1–8, 14 | Backend (existing plus remediation regression tests), SQLite | `backend/scripts/test.sh -q tests` | **200 passed, 0 failed, 0 skipped** (9 min 40 s) |
| 12 | Same suite on PostgreSQL | `GP_TEST_DATABASE_URL=postgresql+psycopg://…/gp backend/scripts/test.sh -q tests` | **200 passed, 0 failed, 0 skipped** (20 min 25 s) |
| 13 | Multi-worker (3 uvicorn workers, PostgreSQL, real beacon) | `GP_DATABASE_URL=… python scripts/multiworker_check.py` | 6/6 PASS (48 concurrent logins with no 5xx; 25 simultaneous token fetches at T all returned 200; exactly one release; 30 tokens; challenge single-use across workers; audit VALID) |
| 3 | TS↔Python conformance | `cross_vectors.py gen` → `vitest run` → `cross_vectors.py check` | 9 vitest passed, 6/6 checks PASS |
| 10 | Frontend typecheck and unit tests | `npx tsc -b --noEmit`; `npx vitest run` | Clean; 9 passed |
| 9 | Watchdog | `cd watchdog && …pytest tests` | 17 passed |
| 11 | Playwright end-to-end, isolated stack (ports 18101, 18001, 5180, temporary data) | `run_e2e.sh` → `tests_e2e/e2e_ui.py` | 12/12 checks PASS, including the IndexedDB inspection |
| – | Attribution benchmark, N=15 (framing N=30 after tightening) | `python scripts/attribution_benchmark.py 15` | Below |
| – | Original audit probes | `pytest audit/probes` | 5 fail (fixed), 2 pass (explained) |

Warnings: one pre-existing FastAPI `on_event` deprecation warning (filtered in `pytest.ini`).

Interim findings, kept on record:
- The first full run had 2 failures in *legacy* tests that encoded the old behaviour. `test_full_scale` read the DB escrow, and the watchdog test relied on an unsigned red-team flag. Both were updated to the new semantics.
- The first PostgreSQL run exposed a **real bug**: a stale identity-map row after `FOR UPDATE`. It was fixed with `populate_existing`, and the affected tests then passed 3 of 3 on PostgreSQL.

**Attribution benchmark** (synthetic bank with 500 papers):

| Scenario | Precision | Recall | Source-set accuracy |
|---|---|---|---|
| single 90 / partial 20 / partial 20 OCR / edit10+decoy20 (n20, n40) | 1.00 | 1.00 | 1.00 |
| 3 sources, n60, edit, decoy, reorder | 1.00 | 1.00 | 1.00 |
| 3 sources, 3×10, reorder | 1.00 | 0.167 | 0.03 |
| 3 sources, n90, OCR | 1.00 | 1.00 | 1.00 |
| **Overall** | **1.00** | **0.829** | |

| Adversarial case | Before (audit) | After |
|---|---|---|
| Innocent B (12 planted among 48 from A) confidently implicated | 20/20 | **0/30** (30/30 listed as ambiguous; A found 30/30) |
| Fabricated bank-style leaks | 0 FP | 0 FP |
| Similar but unrelated (bank templates, different values) | n/a | 0 FP |
| Setter memory | n/a | setter identified 15/15, no centre falsely implicated |

Confidence calibration: STRONG 165/165 and PROBABLE 9/9 correct at N=15.

**Not executed:** Docker image build and run (needs network for package installation).

---

## E. Database migration report
| Migration | Effect | Destructive? |
|---|---|---|
| `0001_remediation_columns` | Adds the nullable columns `questions.difficulty_se`, `calibration_status`, `calibration_sample_size`, `calibration_method`, `calibration_version` and `calibrated_at`; `trustees.key_version`, `enrolled_at`, `enrollment_method` and `revoked_at`; `exams.protocol_version`; `watchdog_events.device_id` | No |
| (create_all) | New tables `investigation_packages`, `trustee_enrollments`, `device_sync_conflicts`, `auth_challenges`, `rate_limit_hits`, `watchdog_devices` and `schema_migrations` | No |
| `0002_mark_legacy_records` | Sealed exams without a version get `protocol_version=1`; trustees with keys get `LEGACY_SERVER_GENERATED`; questions without provenance get `UNCALIBRATED` | No (marks only) |

**Legacy records and recovery:**
- **v1 exams** (for example the current local GP26-LIVE and GP26-HIST) keep their paper hashes and manifests. Approvals and release on a v1 exam are refused with `LEGACY_PROTOCOL`, and the exam must be resealed. Analysis of a released v1 exam still works but is labelled `legacy-v1 (composition escrow present; v2 guarantees do not apply)`.
- **Demo:** re-run `./dev.sh seed` or `./demo.sh`, which reseed. The reset first retires the old audit ledger with the witness.
- **Legacy trustees** must re-enrol with an invitation before production.
- On old SQLite files, the original `uq_watchdog_seq(centre_id, seq)` constraint remains, because SQLite can't drop it in place. A centre with two watchdog devices therefore needs a reseed or a manual table rebuild.

---

## F. Remaining production gaps (still simulated or needing external infrastructure)
1. **Time beacon:** single process, SIMULATED, and the only thing standing between "all parties collude" and early decryption. It needs drand/tlock or an independently operated threshold beacon on separate infrastructure.
2. **External witness:** the same simulated beacon. Production needs an independently operated append-only log (for example a transparency log or a second organisation) and the audit public key pinned there.
3. **Key custody:** file keystore behind a KMS-shaped interface. The investigation office key is "separate" only by directory in demo mode, and production must keep it off the API host (`GP_INVESTIGATION_OFFICE_PK` only).
4. **Anti-rollback:** detection only; there is no trusted hardware, attestation or monotonic counter.
5. **Backup and replacement centre devices (P2-2):** not implemented.
6. **SMS:** outbox table only, with no gateway, delivery receipts or retries.
7. **Calibration:** all items synthetic. The reviewer UI lacks SE fields.
8. **Docker images:** not built or tested here.
9. **Git history:** commit `37644f2` contains `watchdog/data/watchdog_ledger.jsonl` with 9 records of raw BSSIDs and Bluetooth addresses. Recommendation, which *you* should decide and run, not done automatically: `git filter-repo --path watchdog/data/watchdog_ledger.jsonl --invert-paths`, then force-push and have collaborators re-clone. Do this only if the repository has been or will be shared.
10. **Pre-seal window:** composition is still vault-escrowed between *Generate* and *Seal*. Recommendation: make generate-and-seal one operation.
11. **Disaster recovery:** backup and restore of the beacon seed, keystore and witness log is undocumented and untested.

## G. Final acceptance checklist (problem-statement requirements)
| Requirement | Reproducible evidence |
|---|---|
| 500 centres, 20% offline | `test_full_scale_release` (500 papers, 100 SMS) |
| 3,000 questions, 10 topics, 40 setters × 75 | `test_full_scale_release`, seed |
| 90 per paper, 9 per topic, at most 6 per setter | `test_full_scale_release`, `test_generation.py` |
| Rasch spread ≤ 0.5 at θ = −1, 0, +1 | `test_generation.py`; uncertainty reported (`test_remediation_fairness.py`) |
| 5 trustees, at least 3 distinct valid approvals | `test_threshold` (0–5), `test_all_3_of_5_combinations…` |
| Valid centre credentials | `test_offline.py`, challenge and PoP tests, centre-enrolment PoP |
| No decryption before T (declared assumptions) | `test_full_collusion_before_T_cannot_decrypt`, `test_attack2_3_*`, `test_attack4_*`, `test_server_clock_manipulation…` |
| Offline payload ≤ 200 bytes | `test_token_payload_and_sms_transport` (148 B, 198 chars, 2 SMS segments) |
| Leak analysis: 20–90 questions, ≤ 3 sources, setter memory, ≤ 10% edits, ≤ 20% decoys | `test_attribution.py`, `test_remediation_attribution.py`, benchmark |
| Attacks 1–10 | 1 `test_attack1_*`; 2 and 3 `test_attack2_3_*`; 4 `test_attack4_*`; 5 `test_attack5_*`; 6 `test_cleared_storage…`/`restored_backup…`; 7 `test_attack7_*`; 8 `test_attack8_*`; 9 `test_attack9_*`; 10 `test_attack10_*` plus the multi-worker check |

## H. Recommended next tasks (by security impact)
1. Replace the simulated beacon and witness with drand/tlock and an independent transparency log, pinning the audit key externally.
2. Move the keystore to KMS/HSM. Provision the investigation office key off-host with dual control.
3. Implement primary and backup centre device provisioning: two package variants per centre, a device-specific token mask, and manifest leaves per device.
4. Make generate-and-seal atomic to remove the pre-seal escrow window.
5. Use hardware-backed, non-extractable device keys (WebAuthn/platform) and, where available, attestation or monotonic counters.
6. Decide on cleaning the git history (F.9).
7. Build and scan the Docker images in CI, and run `docker compose` with a production `.env`.
8. Add a real SMS gateway with delivery receipts and retries.
9. Add reviewer UI fields for calibration SE and sample size, and import real calibration data.
10. Run the attribution benchmark on real (non-synthetic) papers. Investigate order-free multi-source recall without lowering evidence thresholds.
