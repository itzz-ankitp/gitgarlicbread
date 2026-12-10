# Security controls

## Authentication and sessions
- Passwords: scrypt (N = 2¹⁴, r = 8, p = 1) with a per-user salt. A constant-time compare plus a dummy hash for unknown users equalises timing.
- Sessions: 256-bit random token in an `HttpOnly; SameSite=Strict` cookie (`Secure` in production). Only SHA-256(token) is stored, and logout revokes it.
- CSRF: per-session token (only its hash is stored) required in `X-CSRF-Token` on every non-GET request; it is rotated on `/api/auth/me`.
- Rate limits: login is limited to 8 per 5 minutes per (ip, username); token fetch to 30 per minute per centre.

## Authorisation
- Each route declares its roles (`require(...)`), and the role is read from the DB row, never from the client.
- Object-level checks: setters only ever see their own questions (404 for anything else, so existence isn't confirmed); reviewers can't review their own; the centre id always comes from the session; trustees only see requests for exams sealed with their slot.
- The frontend redirects on role mismatch for UX, but security does **not** depend on that.

## Data protection
- Question bodies and paper compositions are AES-GCM envelope-encrypted with a KMS key. The ciphertext is bound to its row context (`question:{id}:v{n}`), so blobs can't be swapped between rows.
- No private keys are stored in the database.
- Evidence originals are write-once (`O_EXCL`, mode 0440) and verified against their hash on every read.
- API responses carry `Cache-Control: no-store`, `X-Frame-Options: DENY`, `nosniff`, a restrictive CSP, and `Referrer-Policy: no-referrer`.
- The service worker never caches `/api/*`.

## Input handling
pydantic validation on all bodies (lengths, patterns, enums). SQLAlchemy parameterised queries only. Upload size and MIME type are allow-listed (text, JSON, PDF, common image formats; 15 MB maximum). There is no server-side URL fetching, so there's no SSRF surface (the beacon URL comes from config only).

## Integrity of history
- Question versions are append-only; reviews reference a version.
- Approvals are stored verbatim (statement + signature).
- The audit ledger is hash-chained, with checkpoints every 50 events and at seal/release. Each checkpoint is signed with `audit_sign` and timestamped by the beacon, which keeps an append-only witness log. `GET /api/audit/verify` recomputes everything.
- Mutating requests are serialised, which keeps the chain linear. The seq primary key is the backstop.

## Known limitations
See [THREAT_MODEL.md § residual risks](THREAT_MODEL.md#residual-risks-accepted-stated). In short: the beacon, sealing-time and KMS trust assumptions apply; a legitimately unlocked paper can be photographed; there are no anti-automation controls beyond rate limits; the demo's single process holds challenges in memory (use Redis when running multiple workers).

## Reporting
This is a hackathon prototype using synthetic data. Don't use it for a real examination without an independent security review, HSM/KMS integration, and a threshold beacon.
