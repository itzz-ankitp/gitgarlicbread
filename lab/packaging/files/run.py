"""Entry point installed at /usr/lib/ghostpaper-lab/run.py (python3 -I: no user site, no PYTHONPATH)."""
import sys

sys.path.insert(0, "/usr/lib/ghostpaper-lab")
from ghostpaper_lab.cli import master_main, node_main  # noqa: E402

role = sys.argv.pop(1)
{"master": master_main, "node": node_main}[role]()
