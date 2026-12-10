# Threat model

Method: STRIDE per component, plus explicit insider and collusion analysis. Assets: question content before T, the paper-to-centre assignment, release authority, the integrity of history (audit, versions, evidence), and the correctness of attribution.

## Actors

| Actor | Can | Must never | Abuse scenario | Control |
|---|---|---|---|---|
| Administrator | configure exams, centres, users; generate/seal; open release requests; view audit | decrypt papers early, forge approvals, rewrite history | seal then quietly read the paper; insert fake approvals; edit the ledger | master secret destroyed at seal; approvals need pinned trustee signatures + shares; signed, beacon-witnessed checkpoints |
| Question setter | author and edit own drafts | read others' items; edit approved versions | leak own items; plant near-duplicates | per-setter isolation (404 on others' items); immutable versions; ≤ 6 items per paper; setter-origin detection |
| Reviewer | approve or reject submitted versions, calibrate b | review own items; approve a changed version | rubber-stamp; approve a swapped body | 4-eyes rule; approval tied to a version number |
| Release trustee | inspect request metadata, sign approve/reject | see content; release alone | collude (≥ 3) before T | the time term makes collusion useless before T; shares are re-sealed in two-condition envelopes (release server key AND beacon key for T), so even the server cannot rebuild the master secret before T. Keys are generated on the trustee's device (enrolment ceremony) |
| Centre operator | provision, unlock own paper, sync | fetch another centre's paper; unlock early | use a stolen key; replay a token; tamper with the log | centre id taken from the session; device proof of possession; package bound to device key; signed, hash-chained log |
| Invigilator / candidate | sit the exam | any system access | photograph the paper | attribution (distinct papers) |
| System administrator (infra) | operate hosts and DB | read keys | dump the DB | no keys in the DB; question bodies vault-encrypted |
| Investigator | submit/analyse evidence, read the ledger | alter evidence; turn similarity into guilt | fabricate evidence; cherry-pick | write-once storage by hash; signed, reproducible reports; mandatory caveats |
| External / network attacker | - | - | intercept SMS/HTTPS; replay | the token is useless without device key + package; challenges are single-use; TLS |

## STRIDE highlights

| Threat | Where | Mitigation | Test |
|---|---|---|---|
| **S**poofed trustee | approvals | Ed25519 under the pinned key | `test_invalid_trustee_key_rejected`, `test_db_swapped_trustee_key_is_ignored` |
| Spoofed centre | token fetch | single-use challenge + device signature | `test_centre_cannot_access_other_centre_paper` |
| **T**ampered package | transit/storage | Merkle inclusion + manifest signature + AEAD | `test_tampered_package_fails_verification` |
| Tampered token | SMS | Ed25519 signature before any other use | `test_invalid_signature_fails`, `…consumed_nonce…` |
| Tampered audit | DB | chain + signed checkpoints witnessed by the beacon | `test_audit_tampering_is_detected`, `test_audit_deletion_detected` |
| Tampered evidence | disk | write-once 0440, hash checked on every read | `test_evidence_preserved_and_integrity_checked` |
| **R**epudiation of approval | trustee | signed statement retained verbatim | `/api/trustee/history` |
| **I**nformation disclosure before T | everyone | three-term key; beacon holds the time term | `test_full_collusion_before_T_cannot_decrypt` |
| Disclosure via DB dump | DB | envelope encryption of bodies and compositions | `vault.py` |
| **D**oS: login brute force | auth | 8 attempts per 5 min per (ip, user) | `test_login_rate_limit` |
| DoS: beacon down at T | release | tokens can be issued as soon as it returns; production uses a threshold beacon | residual |
| **E**levation: cross-role | API | server-side role from the DB row on every route | `test_role_matrix_denies_cross_role_access` (12 cases) |
| IDOR | setter, centre | ownership filters; centre id from session | `test_setter_cannot_read_or_edit_other_setters_questions` |
| CSRF | API | SameSite=Strict + per-session token header | `test_csrf_required_for_state_changes` |
| Replay (approval, challenge, token) | all | nonce/request binding, single-use challenges, consumed-nonce set | `test_approval_cannot_be_replayed…`, challenge replay, `test_replayed_authorisation_detected` |
| Clock manipulation (server) | release | beacon-signed time + beacon refusal | `test_server_clock_manipulation_cannot_force_early_release` |
| Clock manipulation (device) | offline | can't make unlock happen early; only extends expiry (logged) | design |
| Malicious share | release | combination search against `master_commit` | `test_malicious_share_is_isolated` |
| Fabricated leak evidence | investigation | VARIANT / UNMATCHED classes, fabricated level | `test_fabricated_questions`, `test_modified_questions_flagged_as_variants` |

## Trust assumptions
1. The time beacon doesn't reveal epoch keys early and its clock is correct (production: threshold drand).
2. The generation/sealing environment is not compromised **during** sealing. It necessarily sees plaintext and `M` briefly. Mitigation path: run sealing inside a TEE/HSM.
3. KMS/HSM keys are not exfiltrated.
4. Centre devices are not compromised **before** T in a way that lets an attacker watch the screen after a legitimate unlock.
5. Trustees keep their key files secret, and at most 2 trustees are compromised if you also want *availability* guarantees.

## Residual risks (accepted, stated)
- Anyone with question-bank access (setters, reviewers, admins with KMS) can leak *questions* before T. Attribution then points to setter-origin / bank-level, not to a centre.
- After a legitimate unlock, a centre can photograph its paper. That is addressed by attribution, not prevention.
- Audit events after the latest checkpoint are protected only by the hash chain until the next checkpoint (every 50 events and at seal/release).
- If 3 or more trustees refuse or are unavailable, release fails (availability vs. safety trade-off).
- A compromised API host after T could issue tokens to revoked centres. Revocation is enforced server-side only.
