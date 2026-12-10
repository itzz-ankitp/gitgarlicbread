#!/usr/bin/env bash
# Ghost Paper local stack: time beacon :8100, API :8000, website :5173.
#   ./dev.sh             start everything (Ctrl+C stops everything)
#   ./dev.sh seed [N]    reset the demo data; live exam releases in N minutes (default 30)
#   ./dev.sh stop        stop anything still holding the demo ports
set -uo pipefail
ROOT="$(cd "$(dirname "$(readlink -f "$0")")" && pwd)"
# Demo mode (synthetic accounts, simulated device ceremonies, leak simulation) is OFF by default
# in the application and is enabled here, for the local development stack only.
export GP_ENV=development GP_DEMO_MODE=true
PY="env -u PYTHONPATH $ROOT/backend/.venv/bin/python"
PORTS=(8100 8000 5173)

busy() { for p in "${PORTS[@]}"; do fuser "$p/tcp" >/dev/null 2>&1 && echo "$p"; done; }

case "${1:-start}" in
  stop)
    for p in "${PORTS[@]}" 5174; do fuser -k "$p/tcp" >/dev/null 2>&1 && echo "stopped process on port $p"; done
    echo "all demo ports free"
    ;;
  seed)
    if ! curl -s -o /dev/null http://127.0.0.1:8100/v1/info; then
      echo "The time beacon is not running. Start the stack first with ./dev.sh (in another terminal)."; exit 1
    fi
    cd "$ROOT/backend" && $PY scripts/seed_demo.py --reset --live-minutes "${2:-30}"
    ;;
  start)
    b=$(busy)
    if [ -n "$b" ]; then
      echo "These ports are already in use: $(echo $b | tr '\n' ' ')"
      echo "Ghost Paper may already be running. Run ./dev.sh stop, then ./dev.sh again."
      exit 1
    fi
    trap 'echo; echo "stopping..."; kill 0' EXIT
    (cd "$ROOT/backend" && exec $PY -m beacon.app) &
    sleep 1
    (cd "$ROOT/backend" && exec $PY -m uvicorn ghostpaper.main:get_app --factory --host 127.0.0.1 --port 8000) &
    (cd "$ROOT/frontend" && exec npx vite --host 127.0.0.1 --port 5173 --strictPort) &
    sleep 3
    echo
    echo "  Ghost Paper is running:  http://127.0.0.1:5173"
    echo "  Password for every demo account: ghostpaper-demo"
    echo "  Press Ctrl+C here to stop everything."
    echo
    wait
    ;;
  *) echo "usage: ./dev.sh [start|seed [minutes]|stop]"; exit 1 ;;
esac
