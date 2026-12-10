# Environment variables

## API (`backend/ghostpaper/config.py`)
| Variable | Default | Meaning |
|---|---|---|
| `GP_DATA_DIR` | `backend/data` | evidence store, SQLite DB, demo keys |
| `GP_DATABASE_URL` | `sqlite:///$GP_DATA_DIR/ghostpaper.db` | e.g. `postgresql+psycopg://user:pass@host:5432/ghostpaper` |
| `GP_KEY_DIR` | `$GP_DATA_DIR/keys` | file keystore (development only; use KMS/HSM in production) |
| `GP_BEACON_URL` | `http://127.0.0.1:8100` | time beacon |
| `GP_CORS_ORIGINS` | `http://localhost:5173,http://127.0.0.1:5173` | comma-separated allowed origins |
| `GP_COOKIE_SECURE` | `false` | set `true` behind TLS |
| `GP_SESSION_TTL_MIN` | `480` | session lifetime in minutes |
| `GP_DEMO_MODE` | `true` | enables seeding and the leak simulator |
| `GP_APPROVAL_WINDOW_S` | `21600` | approvals accepted from T − window |
| `GP_TOKEN_VALIDITY_S` | `14400` | default token `not_after` = T + validity |
| `GP_DEMO_PASSWORD` | `ghostpaper-demo` | password for seeded demo accounts |

## Beacon (`backend/beacon/app.py`)
| Variable | Default | |
|---|---|---|
| `GP_BEACON_DATA_DIR` | `backend/beacon/data` | seed, identity key, witness log (keep secret, back up) |
| `GP_BEACON_HOST` / `GP_BEACON_PORT` | `127.0.0.1` / `8100` | |

## Compose (`.env`)
`GP_DB_PASSWORD` (required), `GP_PUBLIC_ORIGIN`, `GP_COOKIE_SECURE`, `GP_DEMO_MODE`.

## Frontend dev
`GP_API` (default `http://127.0.0.1:8000`): the Vite proxy target.

Never commit `.env`, key directories, or `backend/data/` (all are git-ignored).
