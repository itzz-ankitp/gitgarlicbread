# API

Interactive OpenAPI docs: `GET /api/docs` (with the API running). Every non-GET request needs the session cookie and `X-CSRF-Token`. Errors return `{"detail": "...", "code": "..."}`.

## Auth
| Method | Path | Notes |
|---|---|---|
| POST | `/api/auth/login` | `{username, password}` → sets cookie, returns `{user, csrf}`; rate-limited |
| POST | `/api/auth/logout` | revokes the session |
| GET | `/api/auth/me` | user + rotated CSRF token |

## Public
`GET /api/health`, `GET /api/public/overview` (aggregate counts), `GET /api/public/keys` (public-key directory + beacon key), `GET /api/public/exams/{code}/manifest` (root, signature, timestamp, verification).

## Admin (`ADMIN`)
| Method | Path | |
|---|---|---|
| GET | `/api/admin/dashboard` | operational state |
| GET/POST | `/api/admin/exams` | list / create `{code, title, release_in_minutes \| release_at, duration_minutes}` |
| GET | `/api/admin/exams/{id}` | summary, generation report, approval status |
| POST | `/api/admin/exams/{id}/generate` · `/seal` · `/release-request` · `/execute` | lifecycle |
| GET | `/api/admin/exams/{id}/papers` | per-paper fairness stats (no content) |
| GET | `/api/admin/exams/{id}/verify-assignment/{centre_id}` | Merkle + signature check (also `INVESTIGATOR`) |
| GET | `/api/admin/sms?exam_id=` | simulated SMS outbox |
| GET | `/api/admin/centres?q=&status=&connectivity=&page=` | search |
| POST | `/api/admin/centres/{id}/revoke` · `/connectivity` · `/enrollment` | credential management |
| GET/POST | `/api/admin/users`, POST `/api/admin/users/{id}/active` | accounts |
| GET | `/api/admin/trustees`, POST `/api/admin/trustees/{id}/revoke` | trustees |

## Questions
`GET /api/topics` · Setter: `GET/POST /api/setter/questions`, `GET/PUT /api/setter/questions/{id}`, `POST /api/setter/questions/{id}/submit`, `GET /api/setter/quota` · Reviewer: `GET /api/reviewer/queue`, `GET /api/reviewer/questions/{id}`, `POST /api/reviewer/questions/{id}/review` `{decision, comment, calibrated_b, version}`.

## Trustee (`TRUSTEE`)
`GET /api/trustee/requests`: everything needed to verify and sign (exam, nonce, manifest, own sealed share, release-service key, quorum). `POST /api/trustee/approvals` `{request_id, message, signature, resealed_share}`. `GET /api/trustee/history`.

## Centre (`CENTRE`; the centre always comes from the session)
| Method | Path | |
|---|---|---|
| GET | `/api/centre/me` | identity, pinned manifest key, assignments |
| GET | `/api/centre/exams/{id}/package` | package + Merkle proof (logged) |
| GET | `/api/centre/exams/{id}/verify` | server-side assignment check |
| GET | `/api/centre/challenge?exam_id=` | single-use challenge (120 s) |
| POST | `/api/centre/exams/{id}/token` | `{challenge, signature}` → `{token, size_bytes: 148}`; 425 before release |
| POST | `/api/centre/sync` | `{events: [...]}` → accepted / duplicates / rejected |
| POST | `/api/centre/enroll` | `{enrollment_code, ed25519_pk, x25519_pk}` |

## Investigator (`INVESTIGATOR`)
`GET/POST /api/investigator/cases`, `GET /api/investigator/cases/{id}` (evidence, analyses, audit trail), `POST /api/investigator/cases/{id}/evidence` (multipart `file` or `text`, plus `note`), `POST /api/investigator/cases/{id}/simulate` (demo mode only), `POST /api/investigator/evidence/{id}/analyze` `{exam_id}`, `GET /api/investigator/evidence/{id}/original` (header `X-Evidence-SHA256`), `GET /api/investigator/evidence/{id}/derived`, `GET /api/investigator/analyses/{id}` (report + signature check), `POST /api/investigator/analyses/{id}/reproduce`.

## Audit (`ADMIN`, `INVESTIGATOR`)
`GET /api/audit/events?event_type=&actor=&entity=type:id&page=`, `GET /api/audit/verify`, `POST /api/audit/checkpoint` (admin).

## Time beacon (separate service, :8100)
`GET /v1/info`, `GET /v1/time` (signed), `GET /v1/epochs/{T}/public` (signed), `GET /v1/epochs/{T}/secret` (**425 before T**), `POST /v1/timestamp {digest, label}`, `GET /v1/witness/{digest}`.
