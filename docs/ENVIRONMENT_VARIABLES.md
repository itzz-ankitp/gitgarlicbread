# Environment variables

## API (`backend/ghostpaper/config.py`)
| Variable | Default | Meaning |
|---|---|---|
| `GP_ENV` | `development` | `production` makes startup fail closed on unsafe configuration or demo artefacts (see below) |
| `GP_DATA_DIR` | `backend/data` | evidence store, SQLite DB, demo keys |
| `GP_DATABASE_URL` | `sqlite:///$GP_DATA_DIR/ghostpaper.db` | e.g. `postgresql+psycopg://user:pass@host:5432/ghostpaper` |
| `GP_KEY_DIR` | `$GP_DATA_DIR/keys` | file keystore (development only; use KMS/HSM in production) |
| `GP_BEACON_URL` | `http://127.0.0.1:8100` | time beacon / external witness |
| `GP_BEACON_TOKEN` | *(empty)* | bearer token for beacon timestamp requests (required in production; must match the beacon's) |
| `GP_INVESTIGATION_OFFICE_PK` | *(empty)* | investigation office X25519 **public** key (required in production). The private key is never on the API host |
| `GP_INVESTIGATION_KEY_DIR` | `$GP_DATA_DIR/investigation_office` | where the investigation office private key lives on the investigation workstation; demo mode generates a simulated one here. Must not be inside `GP_KEY_DIR` |
| `GP_TRUSTED_PROXIES` | *(empty)* | comma-separated reverse-proxy IPs whose `X-Forwarded-For` is honoured (empty = trust none) |
| `GP_AUDIT_MAX_TAIL` / `GP_AUDIT_MAX_TAIL_AGE_S` | `25` / `900` | unwitnessed audit tail beyond these is reported `INCOMPLETE` |
| `GP_AUDIT_AUTOCHECKPOINT_S` | `120` | period of the background task that re-witnesses an unwitnessed audit head (`0` = off) |
| `GP_CORS_ORIGINS` | `http://localhost:5173,http://127.0.0.1:5173` | comma-separated allowed origins |
| `GP_COOKIE_SECURE` | `false` | set `true` behind TLS |
| `GP_SESSION_TTL_MIN` | `480` | session lifetime in minutes |
| `GP_DEMO_MODE` | **`false`** | enables demo seeding (simulated device ceremonies, synthetic bank) and the leak simulator. `dev.sh` sets it for local development only; refused when `GP_ENV=production` |
| `GP_APPROVAL_WINDOW_S` | `21600` | approvals accepted from T − window |
| `GP_TOKEN_VALIDITY_S` | `14400` | default token `not_after` = T + validity |
| `GP_DEMO_PASSWORD` | `ghostpaper-demo` | password for seeded demo accounts (must not be set in production) |
| `GP_TEST_DATABASE_URL` | *(unset)* | tests only: run the suite against a THROWAWAY PostgreSQL database (tables are dropped per test) |

## Beacon (`backend/beacon/app.py`)
| Variable | Default | |
|---|---|---|
| `GP_BEACON_DATA_DIR` | `backend/beacon/data` | seed, identity key, witness log (keep secret, back up) |
| `GP_BEACON_HOST` / `GP_BEACON_PORT` | `127.0.0.1` / `8100` | |
| `GP_BEACON_TOKEN` | *(empty)* | when set, `POST /v1/timestamp` requires `Authorization: Bearer <token>` |
| `GP_BEACON_TS_RATE` | `600` | timestamp requests per client per minute |

## Compose (`.env`)
`GP_DB_PASSWORD` and `GP_BEACON_TOKEN` (required), `GP_INVESTIGATION_OFFICE_PK`, `GP_PUBLIC_ORIGIN`, `GP_COOKIE_SECURE`, `GP_ENV` (default `production`), `GP_DEMO_MODE` (default `false`).
Local Docker demo only: `docker compose -f docker-compose.yml -f docker-compose.demo.yml up`.

## Production startup checks (`GP_ENV=production`)
The API refuses to start if: demo mode is on; the database is SQLite; cookies are not `Secure`; `GP_INVESTIGATION_OFFICE_PK` or `GP_BEACON_TOKEN` is missing; the beacon URL is local; `GP_DEMO_PASSWORD` is set; CORS origins are not https; the investigation key directory is inside the API key directory; or (after connecting) any active account uses the demo password, any active trustee has demo-simulated or server-generated keys, the approved bank contains SYNTHETIC items, or `data/demo_keys` exists.

## Frontend dev
`GP_API` (default `http://127.0.0.1:8000`): the Vite proxy target.

Never commit `.env`, key directories, or `backend/data/` (all are git-ignored).
