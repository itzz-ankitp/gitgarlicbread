# GHOST PAPER: Independent Security and Architecture Audit

Audit date: 2026-12-10 · Commit audited: `37644f2`, plus uncommitted edits to `frontend/src/api.ts` and `frontend/src/auth.tsx` (auth re-check only; no security relevance).
Method: full source read of backend, beacon, browser crypto, terminal and watchdog; every test suite that can run without re-seeding the live demo; 7 adversarial probes (`audit/probes/test_probes.py`); and a quantitative ground-truth evaluation (`audit/eval_quant.py`, output in `audit/eval_out.txt`). No application code was modified.

Labels used: **[V]** verified by executing code · **[C]** established by reading code · **[A]** assumption · **[R]** recommendation.

---

## A. Executive verdict

**Prototype: conditionally fit to demonstrate.** The cryptographic core is well engineered:

- 3-factor package key
- 148-byte signed release token
- pinned-key trustee statements
- RFC 6962 manifest
- honest, statistically grounded attribution

The paper generator really does meet every hard constraint at 500 centres, and the 0.24 spread is genuinely computed. However, one **P0 must be fixed before any demonstration**: an investigator account can retrieve the full plaintext of any sealed paper before T, with zero trustee approvals **[V]**. This contradicts the headline claim.

**Production: not ready.** Several problems remain:

- The release guarantee ("safe even if everyone colludes") is false as built. The API host holds every paper composition and every question body under a vault key on the same host **[V]**, and it generates all five trustee private keys **[C]**.
- The audit ledger is tamper-evident only against careless edits. Tail truncation and checkpoint deletion go undetected **[V]**.
- Offline one-time release relies on browser storage **[C]**.
- The time beacon is a single process deployed beside the API **[C]**.

**Does it fulfil the problem statement?** It largely does at the level of features. It does **not** at the level of security claims until P0-1 and P0-2 are addressed and the claims are narrowed to what the design actually guarantees.

---

## B. Requirement traceability matrix

| # | Requirement | Source location | Relevant test | Executed? | Result | Status | Missing work |
|---|---|---|---|---|---|---|---|
| 1 | 500 centres, 20 % offline | `ghostpaper/seed.py:seed_base` (L76-87) | `test_full_scale.py::test_full_scale_release` | Yes | pass | PASS | "Offline" is a static DB flag; no connectivity detection |
| 2 | 3,000 Q, 10 topics, 40 setters × 75 | `ghostpaper/synthetic.py:build_bank` | `test_bank_shape_matches_fixed_conditions` | Yes | pass | PASS | Bank is synthetic and templated |
| 3 | 90 Q / paper, exactly 9 per topic | `generation.py:verify_paper` (L245) | `test_500_papers_satisfy_every_hard_constraint` + audit eval (3 seeds × 500) | Yes | pass | PASS | — |
| 4 | ≤ 6 Q per setter | `generation.py:_seed`, `_equate`, `verify_paper` | same + eval (`setter_max=6`) | Yes | pass | PASS | — |
| 5 | Rasch spread ≤ 0.5 at θ = −1, 0, +1 | `generation.py:verify_exam` (L266) | `test_rasch_expected_score_spread_within_half_mark` + eval | Yes | 0.238–0.240 across 3 seeds | PASS (relative to declared *b*) | Calibration uncertainty not modelled (see F) |
| 6 | 5 trustees, ≥ 3 distinct valid approvals | `services/exams.py:submit_approval` (L317), `execute_release` (L405) | `test_threshold[0..5]`, 13 release tests | Yes | pass | PARTIAL | Server generates trustee keys (P1-1); quorum can be reached pre-T, so the server holds the master secret before T (P1-2) |
| 7 | Valid centre credentials | `crypto/protocol.py:build_package` (centre DH in IKM); `api/release.py:token` (Ed25519 PoP) | `test_package_without_device_credential_is_useless`, API tests | Yes | pass | PASS | Key stored in plaintext in browser (P1-4); rotation breaks paper (P2-2) |
| 8 | No decryption before T even if all trustees + centres collude | `beacon/app.py:BeaconCore.epoch_secret`; `protocol.py:unlock_package` | `test_full_collusion_before_T_cannot_decrypt`, `test_server_clock_manipulation…` | Yes | tests pass, but the first is tautological (it only checks that honest code rejects a wrong time key) | **FAIL** (system) / PASS (package construction only) | P0-1 investigator bypass; P0-2 server-side plaintext |
| 9 | Offline release payload ≤ 200 bytes | `protocol.py` `TOKEN_LEN` (=148) | crypto tests, full-scale | Yes | 148 B binary; 198 chars base64url | PASS | Needs a 2-segment SMS (P3-1) |
| 10 | Leaks of 20–90 Q from ≤ 3 papers | `attribution/engine.py:analyze` (L195) | `test_attribution.py` (13) + eval (160 leaks) | Yes | precision 1.000, recall 0.825 overall | PARTIAL | 3 sources × 10 Q with edits/decoys: recall 0.18 |
| 11 | Setter-memory scenario | `engine.py` SETTER_ORIGIN hypothesis | test + eval | Yes | 20/20 identified, 0/20 centres falsely implicated | PASS | — |
| 12 | Fabricated content | `engine.py` VARIANT / FABRICATED classes | test + eval | Yes | 0/20 false positives | PASS | — |
| 13 | ≤ 10 % edits, ≤ 20 % decoys | `engine.py:_match_block` | test + eval | Yes | Random decoys: pass. Adversarial decoys from another paper: innocent centre implicated 20/20 | PARTIAL | Framing resistance (P2-4) |
| 14 | Verifiable paper assignment | `crypto/merkle.py`, `exams.py:seal_exam`, `verify_assignment` | Merkle sizes 1–33/500; offline provisioning tests; TS conformance | Yes | pass | PASS | Manifest key fetched TOFU in browser |
| 15 | Detect retrospective manipulation | `audit.py:verify_chain` (L107) | `test_audit_tampering_is_detected`, `test_audit_deletion_detected` | Yes | Middle edits detected; **tail truncation and checkpoint deletion undetected** | PARTIAL | P1-3 |
| 16 | Secure retrieval during connectivity failure | `frontend/src/pages/centre/Terminal.tsx:doUnlock`; `clients.py:CentreTerminal` | `test_offline.py` (11) (Python model); Playwright E2E | Python: yes. E2E: **no** | Python pass | PARTIAL | One-time release not enforceable (P2-1); SMS delivery simulated |

---

## C. Architecture review

**Keep unchanged**

- **Package key:** `HKDF(DH(eph, centre_x) ‖ DH(eph, time_pk_T) ‖ release_key_c)` with SHA-256(header) as salt and the header as AEAD associated data. The ephemeral key and the AES-GCM key are fresh for every package, so there is no nonce-reuse risk. Domain-separated HKDF info strings are used throughout. X25519 is used only for agreement and Ed25519 only for signatures.
- **148-byte token:** signed by the release service. It carries `time_sk_T`, which is public after T anyway, so offline centres never need the beacon. The trustee-derived key is masked per centre, and `release_commit` in the signed package header makes the trustee contribution verifiable offline.
- **Trustee approvals:** bound to domain, exam, request nonce, epoch, manifest root, slot, `issued_at` and the hash of the re-sealed share. They are verified against keys pinned in `seal_json` at seal time and limited by a unique constraint per trustee and request. Malicious shares are isolated by searching 3-subsets against `master_commit`.
- **Release checks:** `execute_release` checks beacon-signed time and the beacon's own refusal, not just the server clock (verified by `test_server_clock_manipulation…`).
- **Assignment manifest:** RFC 6962 Merkle tree. The centre verifies inclusion and the manifest signature before storing a package.
- **Attribution engine:** binomial tail with Bonferroni correction, greedy "explaining away", a numeric-fingerprint gate, a VARIANT class, Kendall τ for question order, mandatory caveats, signed and reproducible reports, and write-once evidence storage addressed by hash.
- **Web and auth basics:** RBAC reads the role from the DB, `centre_of()` removes IDOR, cookies are SameSite=Strict + HttpOnly, CSRF uses a hashed token, passwords use scrypt, and parameterised ORM queries are used everywhere.

**Poorly designed**

- **Plaintext escrow:** the server keeps a vault-encrypted copy of every paper's composition (`Paper.composition_enc`) and the generation seed. The vault KEK lives in `GP_KEY_DIR` on the same host. This plaintext path sits next to the time-locked packages and voids their guarantee.
- **Server-generated trustee keys:** trustee identities are created only by the seeder, which writes the private keys.
- **Early reconstruction:** trustees re-seal shares to a server key that is usable immediately, so a quorum gathered before T hands the server the master secret before T.
- **Ledger anchoring:** the audit signing key is on the same host as the DB, and the beacon witness log is never consulted during verification.
- **Single-process state:** the asyncio write lock, rate limiters and challenge store are in-process, so the API cannot run with more than one worker.

**Not needed:** microservices and blockchain. Every fix below is local.

---

## D. Findings (ranked)

### P0 — critical security failures

**P0-1 · Investigator can read any sealed paper before T** [V]
- *Where:*
  - `backend/ghostpaper/api/investigate.py:simulate` (L110-135)
  - `services/investigations.py:build_corpus` (L39)
  - `api/investigate.py:exams` (L199): lists SEALED exams
  - `config.py:25`: `GP_DEMO_MODE` defaults to `true`, as do `.env.example` and `docker-compose.yml`
- *Issue:* `simulate` builds a leak from the real paper compositions of any SEALED exam. It has no T check and no quorum check. The leak is stored as evidence and returned with `ground_truth` naming the paper.
- *Attack:* log in as `investigator` → create a case → `POST /cases/{id}/simulate {"scenario":"single"}` → `GET /evidence/{id}/original`.
- *Impact:* probe `test_P0_investigator_reads_sealed_paper_before_T` recovered **90/90 questions of LIVE-1-C005 in printed order, 60 min before T, with 0 approvals**. One non-trustee role defeats the quorum, the time-lock and the centre credential. `analyze` against a SEALED exam also returns `candidate_papers`, which works as a composition oracle.
- *Fix:*
  - In `simulate`, return 403 unless `exam.status == "RELEASED"` and `beacon.time() >= exam.release_epoch`. Better still, simulate only against a dedicated synthetic exam.
  - Default `demo_mode` to `false`.
  - For SEALED exams, `analyze` should return only the classification, and its use should be logged as a privileged pre-release action.
- *Regression test:* the probe above, inverted to expect 403.

**P0-2 · Server host can reconstruct every paper before T; the "everyone colludes" claim is false** [V]
- *Where:*
  - `services/exams.py:generate_papers` (L136, `composition_enc=seal_json(...)`)
  - `paper_plaintext` (L158)
  - `report["seed_sealed"]` (L140)
  - `vault.py`, `keystore.py` (`vault_kek` in `GP_KEY_DIR`)
  - README "safe even if everyone colludes"
  - `docs/THREAT_MODEL.md` L9, which claims an admin cannot "seal then quietly read the paper"
- *Issue:* compositions and question bodies stay decryptable on the API host after sealing.
- *Attack:* an infrastructure admin, or anyone with DB + key-dir access (backup theft, container compromise), runs `paper_composition()` + `body_of()`.
- *Impact:* probe `test_P0_server_host_reconstructs_every_paper_before_T` produced a paper **bit-identical to the sealed `paper_hash`** before T, with no trustee, beacon or centre involvement. The crypto protects the *packages*, not the *papers*.
- *Fix (minimal):*
  1. **Now:** correct the README and THREAT_MODEL. The guarantee covers "trustees + centres colluding, provided the API host and the beacon are honest". The bank itself is necessarily server-readable, and since every item appears in about 15 papers, a bank leak is an exam leak.
  2. **Next:** at seal time, encrypt the composition table as one extra "investigation package" using the same `build_package` construction (to an investigator-office X25519 key + `time_pk_T` + `release_key`). Delete `composition_enc` and `seed_sealed`. Attribution after T opens that package.
  3. **Production:** keep the vault KEK in an HSM/KMS, with a policy that denies decrypt to the API role between seal and T.
- *Regression test:* after seal, assert that `Paper.composition_enc` is NULL and that no code path can produce plaintext with `beacon.time() < T`.

### P1 — major correctness or security issues

**P1-1 · All trustee private keys are generated by the server** [C]
- *Where:* `seed.py:seed_base` L64-72. `api/admin.py:create_user` L231 refuses role TRUSTEE, and no other route creates `Trustee` rows.
- *Issue:* the only way to create trustees writes their private keys to `backend/data/demo_keys/trustees/`.
- *Scenario:* whoever ran the seeder holds 5/5 shares.
- *Fix:* add a trustee enrolment ceremony mirroring `/api/centre/enroll`: an admin-issued one-time code, keys generated client-side, and a proof-of-possession signature over `(enrolment_code, ed_pk, x_pk)`. Make the seeder refuse to write trustee keys when `demo_mode` is false.
- *Test:* enrol a trustee through the API, then assert that the server filesystem and DB contain no `ed25519_sk` or `x25519_sk`.

**P1-2 · Quorum before T gives the server the master secret before T** [V]
- *Where:* `exams.py:open_release_request` L294 (`opens_at = T − 6 h`); browser `protocol.ts:trusteeApprove` re-seals to `rs_x_pk` only.
- *Impact:* probe `test_P1_quorum_reached_before_T_gives_server_master` rebuilt M 60 min before T. Only the beacon then stands between the server and every `release_key`. That is acceptable under the declared assumption, but it means "3-of-5" adds nothing against a malicious server in the hours before T.
- *Fix:* re-seal each share to a **two-key envelope**, `seal2(rs_x_pk, time_pk_T)` with IKM `DH(eph, rs_x) ‖ DH(eph, time_pk_T)`, so the server can open shares only after the beacon releases `time_sk_T`. This is about 15 lines in `primitives.py` and `core.ts`.
- *Test:* 3 approvals pre-T; assert that `open_sealed` fails without `time_sk`.

**P1-3 · Audit ledger: tail truncation and checkpoint deletion go undetected** [V]
- *Where:* `audit.py:verify_chain` (L107-153).
- *Issue:* verification never consults the beacon witness log, does not require any checkpoint to exist, and reports the unchecked tail only as a number. The audit signing key sits on the API host, so an admin with host access can re-sign.
- *Impact:* probes show `valid=True` after deleting events 5–9 past the last checkpoint, and after rewriting seq 3 and deleting all checkpoints.
- *Fix:*
  - In `verify_chain`, fetch `/v1/witness` for every `audit-checkpoint:*` label, or keep a beacon-side index by label prefix.
  - Fail if any witnessed checkpoint is missing locally or does not match the chain.
  - Fail if `uncheckpointed_tail` exceeds N or is older than X minutes.
  - Checkpoint after every security-relevant event (seal, approval, release).
- *Test:* both probes inverted.

**P1-4 · Centre device private key persisted unencrypted in IndexedDB** [C]
- *Where:* `frontend/src/pages/centre/Terminal.tsx:setKey` (L85-92) → `update` → `idbSet` (L44). This contradicts `KeyLoader.tsx` L6, which says "sessionStorage only if the operator opts in".
- *Scenario:* shared PC, browser profile backup, malware or a future XSS → the `x25519_sk` and `ed25519_sk` are exfiltrated. Cloning cannot be detected.
- *Fix:* store keys as non-extractable WebCrypto `CryptoKey`s (Ed25519/X25519 are supported in current Chromium/Firefox), or wrap them with a passphrase-derived key (PBKDF2 ≥ 600k iterations) and keep only the wrapped form in IndexedDB.
- *Test:* E2E check that after loading a key, the IndexedDB dump does not contain `x25519_sk`.

### P2 — important reliability or functionality gaps

**P2-1 · Offline "one-time release" and anti-rollback are not guaranteed** [C]
- *Where:* `Terminal.tsx` L125 (`s0.consumed` in IndexedDB); `clients.py:CentreTerminal.consumed` (in memory).
- *Issue:* clearing site data or restoring a backup re-enables the token. A cloned device has its own map. `not_after` is checked against the device clock.
- *Impact:* low confidentiality impact, since the paper is meant to be readable at T, but the README presents REPLAY refusal as a security property.
- *Fix:*
  - Describe it as "local audit signal", not prevention.
  - Detect replays after the fact on the server during sync: the same nonce consumed twice, a forked `seq`, or a chain restarting at seq 1 for an already-known device.
  - True anti-rollback needs a TPM monotonic counter or WebAuthn/platform attestation.
- *Test:* a sync test where a second terminal with a reset log reports `UNLOCK_SUCCESS` for the same nonce, and the server flags it.

**P2-2 · Rotating a centre credential after sealing permanently breaks that centre's paper** [V]
- *Where:* `api/release.py:enroll` (L192); `exams.py:execute_release` masks the token to the *current* `x25519_pk`.
- *Impact:* probe → `DECRYPT_FAILED`. A lost or stolen device before exam day leaves the centre with no paper. The admin UI warns about this, but there is no recovery path.
- *Fix:* enrol a primary and a backup device key per centre and encrypt each package to both (two package variants, or wrap the package key twice). Alternatively, refuse rotation while a SEALED, unreleased exam exists unless an explicit re-provision is approved by quorum.
- *Test:* the rotation probe, expecting success with the backup key.

**P2-3 · Login rate limiter lets an attacker lock out trustees and centres** [V]
- *Where:* `security.py:client_ip` (L132), `login_limiter` (L80). Behind nginx every client shares the proxy IP, and uvicorn `--proxy-headers` trusts forwarded headers only from 127.0.0.1.
- *Impact:* probe: 8 bad passwords → the real `trustee1` gets 429 for 5 min. Repeating this at T blocks release approvals and online centre fetches.
- *Fix:* run uvicorn with `--forwarded-allow-ips=<nginx>`, key failures by username with exponential backoff instead of a hard block, and add a second factor (the device key PoP) rather than locking.
- *Test:* the probe, expecting 200 for the correct password from a different client IP.

**P2-4 · Fairness assurance is only as good as declared difficulties** [V]
- *Where:* `api/questions.py` (`difficulty_b` default 0.0, setter-supplied, L29); reviewer `calibrated_b` is optional (L145/161); `generation.py` tolerance 0.12.
- *Measurement:* if true difficulty = declared *b* + N(0, σ), the true worst-case spread across 500 papers is **1.25 marks at σ = 0.1** (a typical Rasch standard error), 3.8 at σ = 0.3 and 5.9 at σ = 0.5. The claimed figure is 0.24.
- *Fix:*
  - Store a calibration standard error per item, and require reviewer calibration before APPROVE.
  - Report the spread with a confidence band (`Var(E_p) ≈ Σ (P(1−P))² · SE²`).
  - Prefer low-SE items in `_equate`, and plan post-exam equating.
- *Test:* a generator test that fails when any approved item lacks calibration data.

**P2-5 · Attribution can be framed, and recall is weak for small multi-source leaks** [V]
- *Where:* `engine.py:analyze` source loop (L234-277).
- *Measurement:* 48 items from paper A plus 12 items from innocent paper B → B is reported as `PROBABLE_SOURCE` in **20/20** trials. A 30-question leak from 3 papers with edits and decoys → recall **0.18** (reported as insufficient, which is safe, but undetected).
- *Fix:*
  - Label every secondary source "cannot be distinguished from deliberately planted items".
  - Require a stricter threshold for sources found after the first.
  - Lower the error rate on contiguous runs: check whether a secondary source's items form a contiguous span of its printed order, which genuine page photos do and scattered plants do not.
- *Test:* add the framing scenario to `test_attribution.py`.

**P2-6 · Deployment defaults are unsafe** [C]
- *Issues:*
  - `docker-compose.yml` runs `api` and `beacon` as root (`user: "0"`), overriding the Dockerfile's non-root `ghost` user.
  - The beacon shares the compose project and host with the API, so it is not independent.
  - `GP_DEMO_MODE=true` by default, with a hard-coded `ghostpaper-demo` password advertised on `Login.tsx`.
  - Nothing prevents seed accounts from existing when demo mode is off.
- *Fix:* remove `user: "0"`, default demo mode to off, and refuse to start when demo mode is off and any `DEMO_PASSWORD` hash exists. Ship the beacon as a separate deployment, or use drand/tlock (as the README already says).

**P2-7 · Single-process state** [C, load UNVERIFIED]
- *Where:* `main.py:serialise_writes` (asyncio lock); `release.py:_challenges` (L86); in-memory limiters.
- *Impact:* more than one worker breaks the audit chain (seq collisions become 500 errors) and invalidates challenges. A restart drops all challenges. The lazy `execute_release` inside `centre_token` would race across processes; the `ReleaseExecution.exam_id` unique constraint turns that into an `IntegrityError` → 500.
- *Fix:* use a DB-level advisory lock or `SELECT … FOR UPDATE` on the audit head, keep challenges in the DB, and catch `IntegrityError` in lazy release.
- *Note:* a 500-centre concurrent release was not load-tested.

**P2-8 · Watchdog integrity and privacy** [V/C]
- *Issues:*
  - The watchdog reuses the **centre device key**, the same key that unlocks papers, on a separate desktop app.
  - Events appended before a key is loaded are stored unsigned (`ledger.py` L70). All **80/80** events in the committed `watchdog/data/watchdog_ledger.jsonl` are unsigned, so they are forgeable and will be rejected at sync.
  - That file contains about **84 real bystander identifiers** (SSIDs, BSSIDs, Bluetooth names and addresses) and is tracked in git.
  - `red_team_tx_active` is self-asserted, so an operator can mark real alerts as tests.
- *Fix:*
  - Give the watchdog its own enrolled key.
  - Refuse to arm without a key.
  - Untrack and purge the ledger, and hash identifiers before storage.
  - Record red-team windows as separate signed events with start and stop, and validate alert times against those windows on the server.

### P3 — improvements

1. **SMS size:** 198 characters exceeds one GSM-7 segment (160) and 148 bytes exceeds one binary SMS (140 octets), so delivery needs 2 concatenated segments. Spec ≤ 200 is met. Add a short checksum or grouping (for example, 6-character blocks) so operators can key the code by hand.
2. **Enrolment PoP:** `/api/centre/enroll` accepts public keys without a proof-of-possession signature.
3. **Beacon timestamps:** `/v1/timestamp` is unauthenticated, so the witness log can be spammed. Add a rate limit and auth.
4. **Vault version check:** `vault.open_json` checks the version with `assert`, which is stripped under `python -O`. Raise an exception instead.
5. **GET side effect:** `GET /api/auth/me` mutates state (CSRF rotation). It is harmless with SameSite=Strict, but should be POST.
6. **Docs drift:** README says 117 tests and TESTING.md says 116. The actual count is **117**.
7. **Veto semantics:** trustee REJECT has none. Document it, or add "≥ 3 REJECT cancels the request".

---

## E. Cryptographic security review

### Primitives

All primitives come from `cryptography`/OpenSSL (Python) and the pinned `@noble/curves` 1.9.1, `@noble/ciphers` 1.3.0 and `@noble/hashes` 1.8.0 (browser, `core.ts`):

- **Randomness:** `os.urandom`.
- **AEAD:** AES-256-GCM with a 96-bit random nonce under single-use keys.
- **Key derivation:** HKDF-SHA256 with distinct `info` labels.
- **Ed25519:** domain-separation prefixes (`GP-TOKEN-v1`, `GP-MANIFEST-v1`, `GP-APPROVAL-v1`, `GP-CENTRE-EVT-v1`, `GP-WATCHDOG-EVT-v1`, `GP-ATTRIB-v1`, `GP-AUDIT-CKPT-v1`).
- **Small-order points:** low-order X25519 outputs are rejected.

The TypeScript↔Python conformance run passed. No misuse was found [C].

### Shamir

PyCryptodome GF(2^128) on two 16-byte halves with shared x-coordinates; k=3, n=5. `combine_shares` deduplicates by index, and `execute_release` validates every 3-subset against `master_commit`. All 3-subsets reconstruct and no 2-subset does (test executed). Share confidentiality: shares are sealed to the trustee's X25519 key with a label bound to exam and slot. Share integrity is ensured by the commitment search.

### Approval binding

Approvals are cryptographically valid and distinct [V]. Replay is blocked by the request nonce and ±300 s `issued_at` window. Expiry is enforced by `opens_at`/`expires_at`. Duplicates are blocked by a unique constraint.

**Caveat:** "distinct trustees" is only as strong as trustee key custody. Today the server generates those keys (P1-1).

### Centre authentication

- **Online:** Ed25519 challenge-response over `GP-CENTRE-AUTH-v1|exam|centre|challenge`; single-use, 120 s.
- **Offline:** possession is proven implicitly, because the X25519 secret is a required input to the package key.
- **Isolation:**
  - cross-centre: header, token and HKDF salt all bind `centre_id`
  - cross-device: a different key gives a different DH output
  - revocation: enforced server-side only, so a revoked centre receives no token
- **Weaknesses:**
  - keys are stored in plaintext in the browser (P1-4)
  - rotation breaks the paper (P2-2)
  - no enrolment PoP (P3-2)

### Time authority: what is cryptographic and what is process

| Property | Nature |
|---|---|
| Package undecryptable without `time_sk_T` | **Cryptographic** (X25519 CDH) |
| `time_sk_T` matches the key committed at seal | **Cryptographic** (centre and server both check `x25519_public(time_sk) == time_pk`) |
| `time_sk_T` is not released before T | **Process only.** A single process compares its own wall clock (`beacon/app.py:epoch_secret`, L80). The seed in `beacon_secret.json` derives **every** past and future epoch key. |
| Beacon independent of the backend | **Not met as deployed.** `dev.sh` runs it as the same OS user beside the API, and `docker-compose.yml` places it in the same project as root. |
| Time manipulation | The server clock alone cannot force release (test executed). Changing the beacon's own clock, or reading its seed, does. |
| Full trustee collusion before T | Blocked only if the beacon is honest **and** the API host is honest (P0-2), since the host also holds plaintext. |
| Beacon restart | Deterministic derivation makes it safe. Unavailability at T blocks release: the beacon is a single point of failure with no fallback. |

Verdict: the time-lock is a **trusted-third-party simulation** with correct cryptographic plumbing. It becomes a genuine time-lock only with drand/tlock (a threshold BLS beacon, using IBE to the round), which the README already lists as the production plan. The demo should say "simulated beacon" explicitly.

### Offline protocol and the 200-byte limit (computed independently)

**Token layout:**

| Field | Bytes |
|---|---|
| Version | 1 |
| Exam ID | 4 |
| Centre ID | 2 |
| Epoch | 4 |
| `not_after` | 4 |
| Nonce | 4 |
| Bitmap | 1 |
| `time_sk` | 32 |
| Masked release key | 32 |
| Ed25519 signature | 64 |
| **Total** | **148** |

**Encodings:**

- Binary: **148 bytes**.
- base64url, unpadded: ⌈148·4/3⌉ = **198 ASCII characters**, which is also 198 bytes.

**Overhead:** signature 64 bytes (43 %); metadata 20 bytes. Both representations are ≤ 200.

**Scenario coverage:**

| Scenario | Result |
|---|---|
| Wrong centre / device / manifest / altered code / expired code | Covered by executed tests |
| Replay | Only a local signal (P2-1) |
| Storage deletion, backup restore, cloning | Not prevented. Needs a TPM monotonic counter or attestation. |
| Interrupted release | `execute_release` runs in one DB transaction, so it is atomic on commit [C] |
| Sync conflicts | Fork and gap rejection verified |
| Duplicate submission | Idempotent (test executed) |

---

## F. Fairness and leak-attribution accuracy

### Fairness

Generation is genuine constrained optimisation. Each paper's deviation must be ≤ 0.25 from the bank-average target at every θ. `verify_exam` then recomputes the max–min spread across *all* papers at θ = −1, 0, +1.

Audit run, 3 seeds × 500 papers (each in under 8 s):

| Metric | Value |
|---|---|
| Spread | 0.238–0.240 |
| Max pairwise overlap | 11–13 items |
| Mean pairwise overlap | 2.56 items |
| Max item usage | 24 |
| Setter max per paper | 6 |

An infeasible bank (one setter writes a whole topic) is rejected with `GenerationError` [V]. The 0.24 figure is real **with respect to declared *b***.

**Hidden assumptions:**

- *b* values are exact (see P2-4 for what happens when they are not).
- Items are locally independent.
- Rasch discrimination is equal across items.
- Answer-key balance and content overlap between similar template items are not controlled.

**Reproducibility:** the seed is committed, but sealed under the vault key. No public re-verification endpoint exists.

### Attribution

Ground truth: 500 generated papers, 20 seeds per scenario.

| Scenario | Precision | Recall | F1 | Exact source set |
|---|---|---|---|---|
| 90 Q, single paper | 1.00 | 1.00 | 1.00 | 20/20 |
| 20 Q partial (± 3 % OCR noise) | 1.00 | 1.00 | 1.00 | 20/20 |
| 20 Q / 40 Q, 10 % edits + 20 % decoys | 1.00 | 1.00 | 1.00 | 20/20 |
| 3 papers, 60 Q, edits + decoys + reorder | 1.00 | 1.00 | 1.00 | 20/20 |
| 3 papers, 90 Q, OCR + reorder | 1.00 | 1.00 | 1.00 | 20/20 |
| **3 papers, 30 Q, edits + decoys + reorder** | 1.00 | **0.18** | 0.31 | 3/20 |
| **All paper-source scenarios** | **1.00** | **0.825** | **0.904** | — |

| Negative / adversarial | Result |
|---|---|
| Fabricated bank-style questions (20–90) | False-positive rate **0/20** |
| Setter memory (30 Q) | Setter identified 20/20; centre falsely implicated 0/20 |
| 10 % unseen-word replacement + option shuffle | Correct source 20/20 |
| **Framing (12 planted items from paper B)** | **Innocent B implicated 20/20** |

**Caveats:**

- The bank is templated and synthetic, so real-world semantic near-duplicates and true paraphrase or translation were **UNVERIFIED**.
- Real OCR was verified by one test on a single JPEG.
- p-values are well-founded binomial tails, but there is no calibration study mapping `log10_p` to empirical error rates.

**Provenance vs responsibility:** this distinction is handled correctly. Reports state "identifies a source PAPER, never an individual", and CONFIRMED_PROVENANCE requires a bit-identical hash. Wording is non-accusatory (tested).

---

## G. Operational reliability and deployment

| Area | Finding |
|---|---|
| Restart | Beacon: deterministic, safe. API: in-memory challenges and rate-limit state are lost (acceptable). |
| DB outage | The request fails and the transaction rolls back. No retry or queue. |
| Beacon outage at T | Release blocked (no fallback beacon); audit checkpoints are saved without a receipt (flagged). |
| SMS | Outbox table only: no gateway, delivery receipts, retry or alternative channel. |
| Key rotation / revocation | Centre: rotation breaks sealed exams (P2-2). Trustee: revocation works; no enrolment flow. Server keys: no rotation or versioning; `kid` absent from token and manifest. |
| Backups | The DB plus `GP_KEY_DIR` together contain all plaintext (P0-2). Backups must be treated as exam-secret until T. |
| Secrets in git | None committed. `.gitignore` covers `backend/data/` and `*.key.json`. Committed watchdog ledger: privacy concern (P2-8). |
| Load | 500 centres in one process: generation, seal and release completed in the full-scale test. Concurrent fetch load was **UNVERIFIED**. |
| Demo leakage into production | Demo mode on by default, a public demo password, the `simulate` endpoint, and seed accounts with no startup guard (P2-6). |

---

## Test execution record (all run on 2026-12-10, isolated temp data dirs)

| Suite | Command | Executed | Passed | Failed | Skipped | Notes |
|---|---|---|---|---|---|---|
| Backend | `backend/scripts/test.sh -q -rs` | Yes | **117** | 0 | 0 | 1 DeprecationWarning (starlette/anyio); 296 s |
| Watchdog | `cd watchdog && ../backend/.venv/bin/python -m pytest -q` | Yes | **14** | 0 | 0 | Simulated radio only; no RF transmitted |
| TS↔Python conformance | `cross_vectors.py gen` → `npx vitest run` → `cross_vectors.py check` | Yes | 4 vitest + 5 checks | 0 | 0 | — |
| TypeScript typecheck | `npx tsc --noEmit` | Yes | clean | — | — | — |
| Browser E2E (Playwright) | `backend/tests_e2e/e2e_ui.py` | **No** | — | — | — | Needs a running, re-seeded stack, which would overwrite your current demo DB. **UNVERIFIED.** |
| Postgres run | per TESTING.md | **No** | — | — | — | **UNVERIFIED** |
| Real SDR hardware | — | **No** | — | — | — | Not attempted (no over-the-air transmission). **UNVERIFIED** |
| Audit probes | `audit/probes`: `pytest test_probes.py` | Yes | 7/7 weaknesses confirmed | — | — | — |
| Quant eval | `python -I audit/eval_quant.py 20` | Yes | see F | — | — | — |

---

## H. Prioritised roadmap

**Phase 1: must fix before demonstration** (about half a day)
1. P0-1: gate `simulate` and pre-T `analyze` on beacon time ≥ T. Default `demo_mode=false` in `config.py` and set it explicitly in `dev.sh`.
2. P0-2 (documentation part): restate the guarantee precisely in the README, THREAT_MODEL and landing page. Say on screen that the beacon is simulated.
3. P2-8: untrack `watchdog/data/watchdog_ledger.jsonl`, and refuse to arm the watchdog without a key.
4. Remove `user: "0"` from compose.

**Phase 2: strengthen for judging** (1–2 days)
1. P1-2: two-key re-seal of trustee shares (time-locked to T).
2. P0-2: an investigation package replaces `composition_enc` and `seed_sealed`.
3. P1-3: beacon-witness cross-check in `verify_chain`, plus a checkpoint on every security-relevant event.
4. P1-4: non-extractable or passphrase-wrapped device keys in the browser.
5. P1-1: trustee enrolment ceremony.
6. P2-5: framing caveat and contiguity test in the attribution engine.
7. Add the 7 probes (inverted) to the main test suite.

**Phase 3: production requirements**
- drand/tlock beacon
- HSM/KMS keys with decrypt-deny before T; key IDs and rotation
- backup device key per centre (P2-2)
- server-side replay detection on sync, and TPM/attestation for anti-rollback
- DB-backed locks, challenges and limiters; multi-worker load test with 500 concurrent fetches
- real SMS gateway with delivery receipts and a fallback channel
- item calibration with standard errors and a spread confidence band (P2-4)
- external anchoring of audit checkpoints

**Phase 4: optional**
- Watchdog with its own key, hashed identifiers, server-validated red-team windows, and a regulatory review of the transmitter.
- Semantic (embedding) matching channel for heavy paraphrase.
- Public generation re-verification endpoint.

**Watchdog classification: OPTIONAL.** It is not required by the problem statement. Its evidence is labelled honestly ("a transmitter, not a person"). It must stop sharing the centre unlock key so it cannot weaken the core.

---

## I. Final acceptance checklist

| Requirement | Reproducible demonstration or test | Status now |
|---|---|---|
| 500 centres / 100 offline | `pytest tests/test_full_scale.py` | ✅ |
| 3,000 / 10 / 40×75 bank | `pytest tests/test_generation.py::test_bank_shape_matches_fixed_conditions` | ✅ |
| 90 Q, 9/topic, ≤ 6/setter, unique | `pytest tests/test_generation.py::test_500_papers_satisfy_every_hard_constraint`; `audit/eval_quant.py` | ✅ |
| Spread ≤ 0.5 at θ = −1, 0, +1 | `test_rasch_expected_score_spread_within_half_mark`; admin UI fairness strip | ✅ (state the calibration caveat) |
| ≥ 3 of 5 valid, distinct trustee approvals | `pytest tests/test_release.py -k threshold`; UI demo step 3 | ⚠ after P1-1 and P1-2 |
| Valid centre credential required | `test_package_without_device_credential_is_useless`; wrong-key unlock in UI | ✅ |
| No decryption before T, even under collusion | Inverted `audit/probes` P0 tests + new test: 5 trustees + centre + server without beacon cannot open the reshare or the composition | ❌ until P0-1 and P0-2 |
| Offline payload ≤ 200 B | `test_crypto.py` token-size test; admin → SMS gateway shows 198 chars | ✅ |
| Offline unlock with network cut | `test_offline.py::test_offline_centre_unlocks_from_sms_payload`; UI "Simulate network loss" | ✅ (E2E not re-run) |
| 20–90 Q, ≤ 3 sources, edits ≤ 10 %, decoys ≤ 20 % | `test_attribution.py`; `audit/eval_quant.py` | ⚠ low recall at 3×10 Q; framing |
| Setter memory | `test_attribution.py` setter test; investigator → simulate "setter" (after T) | ✅ |
| Fabricated content | `test_attribution.py` fabricated/variant tests | ✅ |
| Verifiable assignments | `verify-assignment` endpoint; centre provisioning check | ✅ |
| Retrospective manipulation detected | `test_audit_tampering_is_detected` + inverted P1-3 probes | ⚠ until P1-3 |
| Uncertainty communicated | Attribution report fields `uncertainty`, `limitations`, `alternative_explanations` | ✅ |
