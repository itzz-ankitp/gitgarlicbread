#!/usr/bin/env bash
# Ghost Paper · Hall Watchdog. Uses the SDR if present, otherwise the simulated radio.
#   ./run.sh               real SDR (falls back to simulation)
#   ./run.sh --simulate    force simulated radio
cd "$(dirname "$(readlink -f "$0")")"
exec env -u PYTHONPATH ../backend/.venv/bin/python -m ghostwatch "$@"
