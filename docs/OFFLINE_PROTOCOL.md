# Offline release protocol

## What the 200-byte limit covers
The fixed condition is *"offline release payload: maximum 200 bytes"*. A 90-question paper is roughly 15–20 KB, so the paper can't travel in 200 bytes, and we don't claim it does. We separate four things:

| Item | Size | When / how it travels | Counts toward 200 B? |
|---|---|---|---|
| Encrypted centre package (ciphertext + header) | ~18 KB | Pre-provisioned online, days before (or by USB) | No |
| Manifest inclusion proof + root signature | ~0.4 KB | With the package | No |
| Pinned keys (manifest key, release-service keys, beacon `time_pk`) | in header | With the package / at enrolment | No |
| **Release token** | **148 bytes** (198 base64url chars) | **At T, by SMS** (online centres: HTTPS) | **Yes** |

The assumption needed: the centre was online at some point before the exam to receive its package. The problem statement says centres are offline *at release time*, which fits this.

## Token layout (big-endian)
| Offset | Len | Field |
|---|---|---|
| 0 | 1 | version = 1 |
| 1 | 4 | exam_id |
| 5 | 2 | centre_id |
| 7 | 4 | release epoch T (unix s) |
| 11 | 4 | not_after (unix s) |
| 15 | 4 | nonce (replay id) |
| 19 | 1 | trustee bitmap (bit i = slot i+1) |
| 20 | 32 | `time_sk_T` (beacon secret; public after T anyway) |
| 52 | 32 | `release_key_c ⊕ HKDF(X25519(rs_dh, centre_x), exam‖centre‖T‖nonce)` |
| 84 | 64 | Ed25519(`release_sign`, "GP-TOKEN-v1" ‖ bytes[0:84]) |
| **148** | | |

Fields we left out: package hash, paper id and the full centre public key are already in the provisioned header. Trustee signatures are verified server-side, and only the bitmap is carried, because 3 × 64 bytes wouldn't fit next to the keys.

## Verification on the device (no network)
1. Length = 148, version = 1.
2. Ed25519 signature under `rs_ed_pk` from the verified package header. This happens **before** the replay check, so a forged nonce can't be mistaken for a replay.
3. Replay: the nonce must not be in the terminal's consumed set. Replays are refused and logged as `TOKEN_REPLAY`. **This is a local signal, not a guarantee**: browser storage can be cleared, restored from a backup or cloned. Such reuse is *detected* when the device synchronises (see below); preventing it would need trusted hardware, platform attestation or a monotonic counter.
4. `centre_id` and `exam_id` match the device credential and the package. Epoch matches.
5. Bitmap has ≥ 3 bits set.
6. `now ≤ not_after` (device clock: policy only).
7. `X25519_pub(time_sk) == header.time_pk`. This proves the key is the beacon's and that T has passed.
8. Unmask the release key with the device's own X25519 key, then check `release_commit`. This proves ≥ 3 trustees were combined.
9. Derive `K_c` and decrypt with AES-GCM (AAD = header). Check `SHA-256(paper) == paper_hash`.
10. Append `UNLOCK_SUCCESS` (hash-chained, signed with the device Ed25519 key) to the local log.

The decrypted paper stays in memory and is not written to device storage.

## Preventing premature local access
A disconnected device can't ask anyone whether it is time yet, and it doesn't need to: before T, the time term of the key **does not exist anywhere** outside the beacon. Changing the device clock, the JavaScript, or the IndexedDB contents gives no advantage. The token needs signatures from the release service, which won't issue one before the beacon releases `time_sk_T`. Without it there is nothing to decrypt with.

What must be trusted and provisioned beforehand: the device keypair (enrolled out of band with a one-time code), the manifest public key pinned at enrolment, and the verified package.

## Synchronisation
On reconnection the terminal posts its log. The server checks sequence continuity, `prev_hash` links, hashes and the per-centre Ed25519 signature. Duplicates (same seq and hash) are skipped idempotently. A conflicting event at an existing seq is rejected as a fork or tamper. Tests: `test_sync_after_reconnection_and_idempotency`.

## Credential rotation after sealing
A package is bound to the centre's X25519 key at sealing time, so rotating that key afterwards makes the package unusable. This is the intended effect when a device is stolen. Operational procedure: revoke the credential (no token will ever be issued for it) and move that centre's candidates to a reserve centre. Re-provisioning would need a new sealing ceremony.


## Replay, rollback and clone detection at synchronisation (remediation P2-1)
Every terminal event is hash-linked and signed with the device key. On sync the server:
* accepts events that extend the device's chain;
* records a **FORK** when a different event arrives for an already-synchronised sequence number (restored backup, cloned device);
* records a **SEQUENCE_RESET** when a new chain starts at seq 1 after history exists (storage cleared);
* records **NONCE_REUSE** when a release-token nonce is unlocked more than once, in one chain or across conflicting chains;
* records GAP / BAD_LINK / HASH_MISMATCH / BAD_SIGNATURE submissions.

Nothing is discarded: every conflicting submission is preserved (`device_sync_conflicts`, with whether its signature verifies under the device key), raised as a `DEVICE_SYNC_CONFLICT` audit alert, shown to administrators (`GET /api/admin/sync-conflicts`) and attached to the release context of attribution reports.

## Device key at rest (remediation P1-4)
The browser never stores the raw device key. It is wrapped with WebCrypto PBKDF2-HMAC-SHA256 (600,000 iterations, random salt) + AES-256-GCM under an operator passphrase; only the wrapped blob and public metadata reach IndexedDB. The unwrapped key lives in memory and is dropped on *Lock*, reload or navigation. A stolen device can still be attacked offline by passphrase guessing; hardware-backed, non-extractable keys are the production path.

## SMS transport (remediation P3)
The application payload is the **148-byte** token (limit 200 bytes), i.e. 198 base64url characters. Transport segmentation is separate: the code is sent as two GSM-7 concatenated segments (`GP1/2 …`, `GP2/2 …`, ≤ 153 characters each, grouped in blocks of 6). The terminal strips the markers and whitespace before decoding, so pasting both messages in either order of lines works.
