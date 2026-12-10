# Architecture

## Components and trust boundaries

```
 ┌──────────────── Trustee device ───────────────┐      ┌──────── Centre terminal (browser / device) ────────┐
 │ Ed25519 + X25519 private keys (never uploaded)│      │ device keys · IndexedDB: packages, consumed nonces, │
 │ decrypt own share → re-seal → sign statement  │      │ signed hash-chained local log · offline unlock      │
 └───────────────▲───────────────────────────────┘      └─────────▲──────────────────────▲────────────────────┘
                 │ HTTPS (session + CSRF)                         │ HTTPS (pre-provision, │ SMS (148 B at T)
                 │                                                │ token, sync)          │
 ┌───────────────┴────────────── Ghost Paper API (FastAPI) ───────┴──────────────────────┴───┐
 │ auth/RBAC · question bank · generation · sealing · release · centre ops · investigations  │
 │ audit chain · evidence store (write-once) · attribution engine                            │
 │        │ KMS/HSM interface (keystore.py)            │ SQLAlchemy                          │
 └────────┼────────────────────────────────────────────┼─────────────────────────────────────┘
          ▼                                            ▼
   release_sign / release_dh / manifest_sign    PostgreSQL (SQLite in dev): no private keys,
   audit_sign / attribution_sign / vault_kek    question bodies and paper compositions encrypted
                                                (envelope, vault_kek)
 ┌──────────────── Time Beacon (separate operator) ───────────────┐
 │ per-epoch X25519 keypair from secret seed; publishes pk any     │
 │ time, sk only when its clock ≥ T; signed timestamps + witness  │
 └─────────────────────────────────────────────────────────────────┘
```

**Boundary 1 (devices ↔ server):** trustee and centre private keys never cross it. The server only ever sees signatures, re-sealed shares, and public keys.
**Boundary 2 (API ↔ key custody):** the database holds no private keys. Keys sit behind `keystore.py`, which in production maps to KMS/HSM sign, ECDH and envelope operations.
**Boundary 3 (exam authority ↔ beacon):** the beacon is operated independently. It is the only party that can produce `time_sk_T`.

## Technology choices

| Concern | Choice | Why |
|---|---|---|
| Backend | Python 3.10+, FastAPI, SQLAlchemy 2 | Mature crypto (`cryptography`/OpenSSL, PyCryptodome); numpy/scipy/scikit-learn for equating and attribution; strict request validation with pydantic |
| Database | PostgreSQL (SQLite for dev and tests) | Transactions, constraints and FKs; verified on Postgres 16 |
| Frontend | React 18 + Vite + TypeScript, hand-written CSS | No UI kit, so the visual identity is our own; small bundle; offline-capable SPA |
| Browser crypto | `@noble/curves`, `@noble/hashes`, `@noble/ciphers` | Audited, dependency-free; consistent Ed25519/X25519 support across browsers (WebCrypto X25519 support is still uneven) |
| OCR | RapidOCR (ONNX runtime) | Runs on-premises, so no evidence leaves the system; handles rotation |
| Time | Independent beacon service (drand-compatible design) | A database timestamp cannot stop early decryption; key non-existence can |

Not chosen: serverless for the API. Generation and sealing are CPU-bound (~20–40 s), the release needs serialised audit writes, and OCR needs native libraries. The static frontend can go on any CDN or Vercel; the API, beacon and database need long-running hosts.

## Lifecycle

1. **Bank:** setters author questions, and every edit appends an immutable version. Reviewers approve a specific version and calibrate the Rasch difficulty `b`. Bodies are vault-encrypted.
2. **Generate:** one paper per active centre (`generation.py`), then independent verification of the whole exam. The seed is committed by hash and stored sealed.
3. **Seal:** fetch and verify the beacon public key for T. Pick a random master `M`, split it 3-of-5 with Shamir, and seal each share to a trustee's X25519 key. Build per-centre packages. Build the Merkle manifest, sign it, and timestamp it with the beacon. Discard `M` and the ephemeral keys. Pin the trustee keys and commitments in `seal_json`.
4. **Provision:** centres download and verify their package (signature + Merkle path) days before.
5. **Approve:** trustees sign statements bound to the exam, nonce, manifest root and slot, and attach their share re-sealed to the release service.
6. **Release (≥ T):** check the beacon's signed time, re-verify approvals against the pinned keys, reconstruct `M` (trying 3-subsets until it matches the commitment), fetch and verify `time_sk_T`, and issue one 148-byte token per non-revoked centre. Offline centres get theirs via the SMS outbox.
7. **Unlock:** online centres fetch over HTTPS after an Ed25519 challenge. Offline centres paste the SMS code. Decryption is local either way.
8. **Sync:** terminal logs (hash-chained and signed per centre) are ingested idempotently.
9. **Investigate:** evidence is preserved write-once, extracted or OCR'd, matched and correlated, and a report is signed.

## Code map
```
backend/ghostpaper/
  crypto/primitives.py   Ed25519, X25519, HKDF, AES-GCM, sealed box
  crypto/shamir.py       3-of-5 sharing (PyCryptodome)
  crypto/merkle.py       RFC 6962 tree, audit paths
  crypto/protocol.py     package format, 148-byte token, unlock
  generation.py          Rasch-equated generator + verifiers
  attribution/           segmentation, matching, statistical attribution, leak simulator
  services/exams.py      seal, approvals, release, centre ops, sync
  services/investigations.py  evidence store, OCR, analysis, reproduction
  audit.py               hash chain, signed + beacon-witnessed checkpoints
  keystore.py vault.py   KMS boundary, envelope encryption
  clients.py             reference trustee client and centre terminal
  api/                   routers (auth, admin, questions, release, investigate, public)
backend/beacon/app.py    independent time beacon
frontend/src/crypto/     browser mirror of the protocol (cross-tested)
```
