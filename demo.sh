#!/usr/bin/env bash
# Guided demo: resets the demo data and drives the website step by step (press Enter per step).
# Start Ghost Paper first in another terminal:  ./dev.sh
#   ./demo.sh             reset data, then guided demo
#   ./demo.sh --no-reset  keep current data
cd "$(dirname "$(readlink -f "$0")")"
exec env -u PYTHONPATH backend/.venv/bin/python demo/pilot.py "$@"
