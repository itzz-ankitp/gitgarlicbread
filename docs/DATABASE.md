# Database

PostgreSQL 16 in deployment (tested by seeding the full demo); SQLite in development and tests. The schema is created by SQLAlchemy (`models.py`). All timestamps are integer UTC seconds taken from the server clock.

## Entities
| Table | Purpose | Key constraints |
|---|---|---|
| `users` | accounts, role, optional `centre_id` / `setter_code` | unique username, role CHECK |
| `sessions` | hashed session and CSRF tokens | unique token_hash |
| `topics` | 10 topics | unique code |
| `questions` | metadata, status, `current_version`, `approved_version`, Rasch `b` | status CHECK, FKs to topic and setter |
| `question_versions` | **immutable** vault-sealed body + content hash | unique (question_id, version) |
| `question_reviews` | decision per version, calibrated b | FK question |
| `centres` | public keys, status, connectivity, enrolment code hash | unique code, status/connectivity CHECK |
| `trustees` | slot 1–5, public keys | unique slot, unique user |
| `exams` | config, release epoch, generation report, `seal_json` (pinned keys, commitments, leaves), manifest root/signature/timestamp | unique code, status CHECK |
| `papers` | vault-sealed ordered composition, paper hash, fairness stats | unique (exam, centre) |
| `packages` | encrypted package JSON, hash, leaf index, provisioning time | unique (exam, centre) |
| `trustee_shares` | share sealed to the trustee's X25519 key | unique (exam, trustee) |
| `release_requests` | nonce, window, status | unique nonce |
| `trustee_approvals` | verbatim statement, signature, re-sealed share | **unique (request, trustee)** |
| `release_executions` | bitmap, beacon time, tokens issued | unique exam |
| `release_tokens` | token text, nonce, size, channel, fetch time | unique (exam, centre) |
| `sms_outbox` | simulated SMS gateway | |
| `centre_events` | synchronised terminal log | unique (centre, seq) |
| `cases`, `evidence`, `evidence_derivations`, `analyses` | investigations; evidence hash and storage path; derived artefacts; signed reports | unique codes |
| `audit_events` | hash chain | seq PK, unique hash, index (entity_type, entity_id) |
| `audit_checkpoints` | signed heads + beacon receipts | |
| `key_metadata` | public-key registry | unique (purpose, owner, public_key) |

## Confidential vs. public
Confidential (encrypted at rest with `vault_kek`): question bodies and paper compositions. Sensitive but not secret: packages (ciphertext) and sealed shares (encrypted to their holders). Public or metadata: everything else. The generation seed is stored sealed; only its SHA-256 commitment is exposed.

## History preservation
Rows that carry evidence (question versions, reviews, approvals, executions, tokens, centre events, evidence, derivations, analyses, audit events) are never updated in place. Status columns record transitions, and every transition is also written to the audit chain.
