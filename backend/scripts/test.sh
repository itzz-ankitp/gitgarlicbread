#!/usr/bin/env bash
# Run the backend test suite in isolation from any system-wide PYTHONPATH / pytest plugins.
cd "$(dirname "$0")/.."
exec env -u PYTHONPATH PYTEST_DISABLE_PLUGIN_AUTOLOAD=1 .venv/bin/python -m pytest "$@"
