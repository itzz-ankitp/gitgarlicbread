# Cryptography

No novel primitives are used. Every operation is a standard construction from reviewed libraries.

| Primitive | Standard | Library (server / browser) | Use |
|---|---|---|---|
| Ed25519 | RFC 8032 | `cryptography` / `@noble/curves` | approvals, tokens, manifests, audit checkpoints, centre auth, terminal log, reports |
| X25519 | RFC 7748 | same | package key agreement, share sealing, token masking |
| HKDF-SHA256 | RFC 5869 | `cryptography` / `@noble/hashes` | all key derivation |
| AES-256-GCM | SP 800-38D | `cryptography` / `@noble/ciphers` | packages, sealed boxes, vault |
| Shamir secret sharing over GF(2¹²⁸) | Shamir 1979 | PyCryptodome `Crypto.Protocol.SecretSharing` | 3-of-5 split of the 32-byte master (two 16-byte halves) |
| Merkle tree | RFC 6962 (0x00/0x01 domain separation) | own ~40 lines, tested for sizes 1–33 and 500 | assignment manifest |
| scrypt | RFC 7914 | hashlib | passwords |

## Sealed box (ECIES)
`seal(pk, m, label)`: ephemeral X25519 key `e`, then `k = HKDF(X25519(e, pk), salt = e_pk‖pk, info = "ghostpaper/seal/v1|"‖label)`. The output is `e_pk ‖ nonce ‖ AES-GCM(k, m, aad = label)`. The label binds the ciphertext to its context (for example `gp-share|exam:7|slot:3`), so a share sealed for one exam or slot can't be replayed in another.

## The paper key: three independent secrets
```
K_c = HKDF( X25519(eph_c, centre_x_pk)   ‖   X25519(eph_c, time_pk_T)   ‖   release_key_c ,
            salt = SHA256(header), info = "ghostpaper/package/v1")
release_key_c = HKDF(M, salt="ghostpaper/release-key", info = exam_id ‖ centre_id)
```
- **Device term:** needs the centre's X25519 private key. This makes a stolen package useless.
- **Time term:** needs `time_sk_T`, which exists only inside the beacon until T.
- **Trustee term:** needs `M`, which can only be rebuilt from ≥ 3 trustee shares. `M` and `eph_c` are discarded after sealing.
- The header (including `paper_hash`, the commitments and the pinned public keys) is the AEAD associated data and is also bound into the salt.

Commitments let each secret be checked on its own before decryption:
`release_commit = SHA256("gp/release-commit/v1" ‖ exam ‖ centre ‖ release_key_c)`, `time_pk` (for `time_sk`), and `master_commit = SHA256("gp/master-commit/v1" ‖ exam ‖ M)` on the server.

## Trustee authorisation: why it isn't a counter
An approval counts only if **all** of the following hold:
1. The Ed25519 signature over the exact submitted statement verifies under the trustee key **pinned in the sealed exam configuration**, not the key currently in the users table.
2. The statement binds `domain`, `exam_id`, `request_id`, `request_nonce`, `epoch`, `manifest_root` and `trustee_slot`, and its `issued_at` is within ±5 minutes.
3. It arrives inside the request window, and there's one per trustee (enforced by a DB unique constraint plus a check).
4. It carries the trustee's share re-sealed to `release_dh`, and the SHA-256 of that share is inside the signed statement.

At release, the service decrypts the shares and reconstructs `M` only if a 3-subset matches `master_commit`. A database attacker who inserts approval rows gets neither valid signatures nor decryptable shares (tested). We considered BLS threshold signatures and decided they add nothing here: authorisation is already enforced cryptographically by share reconstruction, and the offline token gets its authenticity from commitments, not from a threshold signature.

## Time-bound security: what is guaranteed
Under the assumption that **the beacon doesn't reveal `time_sk_T` before T**, no coalition can decrypt before T, even all 5 trustees, every centre, and the release-service keys together. `time_sk_T` is a uniformly derived X25519 scalar, so substituting any other key fails the `time_pk` check and the AEAD. The release server checks the beacon's *signed* time, so moving the server's own clock forward doesn't help (tested). Expiry (`not_after`) on an offline device is a policy check only, because a device clock can be manipulated. Early unlock is prevented by cryptography; late unlock is only discouraged and is logged.

*Production upgrade:* replace the beacon with drand + tlock (IBE over BLS12-381, run by a threshold network of independent operators). The interface (public key for epoch T, secret at T) stays the same.

## Release token (148 bytes)
See [OFFLINE_PROTOCOL.md](OFFLINE_PROTOCOL.md).

## Key inventory
| Key | Holder | Purpose |
|---|---|---|
| trustee Ed25519 / X25519 | trustee device | sign approvals / open own share |
| centre Ed25519 / X25519 | centre device | auth + log signing / package decryption |
| `release_sign` (Ed25519) | KMS | token signatures |
| `release_dh` (X25519) | HSM | receive re-sealed shares, mask tokens |
| `manifest_sign` | KMS | assignment manifest |
| `audit_sign` | KMS | ledger checkpoints |
| `attribution_sign` | KMS | investigation reports |
| `vault_kek` (AES-256) | KMS | envelope encryption of question bodies and compositions |
| beacon identity + seed | beacon operator | epoch keys, timestamps |
