# Deployment

## Topology
| Service | Runtime | Notes |
|---|---|---|
| `web` | nginx serving the static SPA, reverse proxy for `/api` | can instead go on any CDN or Vercel, provided `/api` is proxied same-origin (cookies are SameSite=Strict) |
| `api` | uvicorn, **1 worker** per instance | CPU-bound sealing and OCR; in-memory challenge store and write lock. For several instances, move challenges and rate limits to Redis and rely on the Postgres seq PK / advisory lock |
| `beacon` | separate host, **separate operator** | production: replace with drand + tlock |
| `db` | PostgreSQL 16 | backups encrypted; point-in-time recovery |
| KMS/HSM | cloud KMS or HSM | implement `keystore.KeyStore` methods against it |

Serverless platforms aren't a good fit for `api`: sealing 500 packages takes 15–40 s, release must be serialised, and OCR needs native ONNX/OpenCV libraries.

## Docker Compose (reference)
```bash
cp .env.example .env        # set GP_DB_PASSWORD
docker compose up --build -d
docker compose exec api python scripts/seed_demo.py --reset --live-minutes 30   # demo only
open http://localhost:8080
```

## Production checklist
- `GP_COOKIE_SECURE=true`, TLS everywhere (HSTS at the edge), `GP_DEMO_MODE=false` (disables the leak simulator and seeding).
- Replace the file keystore with KMS/HSM; never mount key files into the API container in production.
- Operate the beacon independently, or use drand; pin its public key.
- Enrol trustees and centres through their own key ceremonies (`/api/centre/enroll` with one-time codes); never generate their keys on the server.
- Forward logs to append-only storage; schedule `POST /api/audit/checkpoint`.
- Run sealing on a hardened, isolated host (ideally in a TEE), because it briefly holds plaintext and `M`.
- Encrypted database backups; test restores. Evidence storage on WORM or object-lock buckets.
