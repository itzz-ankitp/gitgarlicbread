"""Run every Red Team / Blue Team scenario and negative control with one seed and write the
attack-versus-defence matrix (JSON + Markdown). Use an ISOLATED data directory:

    GP_DATA_DIR=/tmp/gp-lab python scripts/redteam_eval.py --seed 7 --out ../audit/CPS_LAB_MATRIX
"""
import argparse
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from ghostpaper.db import init_db  # noqa: E402


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--seed", type=int, default=7)
    ap.add_argument("--out", default="lab_matrix")
    ap.add_argument("--use-configured-beacon", action="store_true",
                    help="witness with GP_BEACON_URL instead of a private in-process beacon. NEVER point a copied database at a "
                         "beacon that witnesses the original: the copy's checkpoints would make the original ledger read as truncated.")
    a = ap.parse_args()
    if not a.use_configured_beacon:
        import os
        import tempfile

        from fastapi.testclient import TestClient

        from beacon.app import BeaconCore, create_app
        from ghostpaper.beacon_client import BeaconClient, set_beacon

        root = Path(tempfile.mkdtemp(prefix="gp-lab-beacon-"))
        set_beacon(BeaconClient(http=TestClient(create_app(BeaconCore(root)))))
        os.environ["GP_AUDIT_AUTOCHECKPOINT_S"] = "0"
        print(f"private in-process beacon at {root} (lab results are not witnessed by any shared beacon)")
    init_db()
    from ghostpaper.cps import redteam

    r = redteam.evaluate_all(seed=a.seed, actor="redteam_eval")
    out = Path(a.out)
    out.with_suffix(".json").write_text(json.dumps(r, indent=2, default=str))
    yn = lambda v: "-" if v is None else ("yes" if v else "no")  # noqa: E731
    md = [f"# Attack-versus-defence matrix (seed {a.seed})", "", "All Red Team stimuli SIMULATED; Blue Team = the real middleware, rules and release guards.", "",
          "| ID | Scenario | Outcome | Detected | Latency (s, virtual) | Prevented | Only after the fact | Evidence preserved | False positive | Alerts |",
          "|---|---|---|---|---|---|---|---|---|---|"]
    for x in r["results"]:
        ac = x["actual"]
        md.append(f"| {x['id']} | {x['name']} | {x['outcome']} | {yn(ac['detected'])} | {ac['detection_latency_s'] if ac['detection_latency_s'] is not None else '-'} | "
                  f"{yn(ac['prevented'])} | {yn(ac['detected_after_the_fact'])} | {yn(ac['evidence_preserved'])} | {yn(ac['false_positive'])} | "
                  f"{', '.join(sorted({y['rule'] for y in ac['alerts']})) or '-'} |")
    md += ["", "## Summary", "```", json.dumps(r["summary"], indent=2), "```", "", "## Notes per scenario"]
    for x in r["results"]:
        if x["notes"] or x["investigation"]:
            md.append(f"- **{x['id']}**: " + " ".join(x["notes"]) + (f" Investigation: {x['investigation'].get('result')} - {x['investigation'].get('interpretation', '')}" if x["investigation"] else ""))
    out.with_suffix(".md").write_text("\n".join(md) + "\n")
    print("\n".join(md[:30]))


if __name__ == "__main__":
    main()
