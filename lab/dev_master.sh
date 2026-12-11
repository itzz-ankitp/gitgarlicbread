#!/bin/sh
# Run the CBT lab master from this source checkout (for machines without the .deb, e.g. Ubuntu 22.04 / Python 3.10).
# Uses the backend's virtualenv; same console as the package: http://127.0.0.1:7700
cd "$(dirname "$0")" && exec env -u PYTHONPATH ../backend/.venv/bin/python -c "from ghostpaper_lab.cli import master_main; import sys; master_main(sys.argv[1:] or ['run'])" "$@"
