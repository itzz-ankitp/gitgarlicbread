#!/usr/bin/env bash
# Local development stack: time beacon :8100, API :8000, UI :5173.
#   ./dev.sh seed      build the full demo environment (beacon must be running)
#   ./dev.sh           start beacon + API + UI
set -euo pipefail
ROOT="$(cd "$(dirname "$0")" && pwd)"
PY="env -u PYTHONPATH $ROOT/backend/.venv/bin/python"
if [[ "${1:-}" == "seed" ]]; then
  cd "$ROOT/backend" && $PY scripts/seed_demo.py --reset --live-minutes "${2:-30}"; exit
fi
trap 'kill 0' EXIT
(cd "$ROOT/backend" && $PY -m beacon.app) &
sleep 1
(cd "$ROOT/backend" && $PY -m uvicorn ghostpaper.main:get_app --factory --host 127.0.0.1 --port 8000) &
(cd "$ROOT/frontend" && npx vite --host 127.0.0.1 --port 5173) &
wait
