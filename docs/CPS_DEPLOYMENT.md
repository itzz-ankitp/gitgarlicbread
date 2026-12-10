# Deploying the cyber-physical testbed

## Local development (no Docker)

```bash
./dev.sh                    # beacon :8100, API :8000, UI :5173
./dev.sh seed 30            # demo data (resets the demo database)
```
To try it in the browser:
1. Sign in as `admin`.
2. Open **Security operations** → **RF Sentinel**, then **Start digital twin**.
3. Open **Red / Blue lab** and click **Run all**.

Optional external edge agent over HTTPS:
```bash
cd backend && GP_ADMIN_PASSWORD=ghostpaper-demo env -u PYTHONPATH .venv/bin/python scripts/edge_agent.py --api http://127.0.0.1:8000
```

## Complete software simulation (Docker Compose)

```bash
docker run --rm -v $PWD/deploy/mosquitto:/m eclipse-mosquitto:2.0.20 sh -c \
  'mosquitto_passwd -b -c /m/passwd ghostpaper-bridge "$P" && mosquitto_passwd -b /m/passwd gp-edge "$P"' # with P=<mqtt password>
GP_DB_PASSWORD=... GP_BEACON_TOKEN=... GP_MQTT_PASSWORD=... GP_S3_SECRET=... \
  docker compose -f docker-compose.yml -f docker-compose.demo.yml -f docker-compose.sim.yml up --build
```
This brings up:
* PostgreSQL, the beacon, the API, nginx (:8080)
* Mosquitto: authenticated, anonymous access disabled, with an ACL
* an S3 evidence store (SeaweedFS 3.80; MinIO no longer ships community images on Docker Hub)
* `edge-sim`: lock and reader twins publishing signed events over MQTT

The compose file validates with `docker compose config`. **The images were not built or run
during this work.**

## Environment variables (new)

| Variable | Default | Meaning |
|---|---|---|
| `GP_MQTT_HOST`, `GP_MQTT_PORT` | unset, 1883 | Enables the MQTT ingestion bridge |
| `GP_MQTT_USERNAME`, `GP_MQTT_PASSWORD`, `GP_MQTT_CA`, `GP_MQTT_CERT`, `GP_MQTT_KEY` | - | Broker credentials, TLS and mTLS |
| `GP_EVIDENCE_S3_ENDPOINT`, `..._ACCESS_KEY`, `..._SECRET_KEY`, `..._BUCKET`, `..._TLS` | unset | Use MinIO/S3 for evidence instead of the local store |
| `GP_EVIDENCE_BUDGET_BYTES` | 512 MiB | Local evidence budget. New captures are refused when it is reached; old evidence is never deleted. |
| `GP_CPS_LIVENESS_S` / `GP_CPS_SILENT_AFTER_S` | 60 / 180 | Silent-device detection |

## mTLS for device ingestion

Event signatures are mandatory whatever the transport. mTLS adds transport authentication. Put a
dedicated TLS server block in front of `/api/cps/ingest`:

```nginx
server {
  listen 8443 ssl;
  ssl_certificate /etc/nginx/tls/server.crt;  ssl_certificate_key /etc/nginx/tls/server.key;
  ssl_client_certificate /etc/nginx/tls/device-ca.crt;  ssl_verify_client on;
  location = /api/cps/ingest {
    proxy_pass http://api:8000;
    proxy_set_header X-Forwarded-For $remote_addr;
    proxy_set_header X-Client-Cert-Verified $ssl_client_verify;   # only this proxy may set it
  }
  location / { return 404; }
}
```
The default HTTP server always blanks `X-Client-Cert-Verified`, so a client cannot claim mTLS.
Events received over this block are stored with transport `HTTPS_MTLS`.

## Resource limits

* **Sentinel:** one background task. Spectrum frames are throttled to about 8/s.
* **IQ captures:** at most 32 per sentinel run, 64k samples each, within the evidence budget.
* **Edge buffer:** bounded at 100k rows.
* **Live queues:** bounded at 200 messages per client.
* **Monitoring:** the RF status shows RSS, load and free disk.
