"""Reproducible attribution benchmark (audit P2-5).   python scripts/attribution_benchmark.py [N]"""
import json
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from ghostpaper.attribution.benchmark import build_corpus, run_benchmark  # noqa: E402

if __name__ == "__main__":
    n = int(sys.argv[1]) if len(sys.argv) > 1 else 15
    t0 = time.time()
    c = build_corpus()
    print(f"corpus built in {time.time() - t0:.1f}s", file=sys.stderr)
    print(json.dumps(run_benchmark(c, n), indent=1))
