import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "backend"))
from tests.conftest import *  # noqa: F401,F403  (env, seeded fixtures)
