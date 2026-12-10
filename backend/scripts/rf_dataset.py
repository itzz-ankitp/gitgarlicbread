"""Generate the reproducible RF dataset and evaluate detection / classification / anomaly.

    python scripts/rf_dataset.py --out data/rf_dataset --seed 2026 [--save-iq 20] [--save-model]

Writes records.jsonl, manifest.json and evaluation.json/evaluation.md into --out.
"""
import argparse
import json
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from ghostpaper.cps.rf import dataset  # noqa: E402
from ghostpaper.cps.rf.sweep import SweepPlan  # noqa: E402


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default="data/rf_dataset")
    ap.add_argument("--seed", type=int, default=2026)
    ap.add_argument("--sessions", type=int, default=2, help="sessions per (device, location) pair")
    ap.add_argument("--dwells", type=int, default=40)
    ap.add_argument("--save-iq", type=int, default=0)
    ap.add_argument("--save-model", action="store_true")
    a = ap.parse_args()
    out = Path(a.out)
    t = time.time()
    m = dataset.generate(out, sessions_per_pair=a.sessions, dwells=a.dwells, seed=a.seed, save_iq=a.save_iq)
    print(f"dataset: {m['records']} records, {m['sessions']} sessions, sha256 {m['sha256'][:16]} ({time.time() - t:.1f}s)")
    ev = dataset.evaluate(dataset.load(out), revisit_s=SweepPlan().revisit_s())
    model, meta = ev.pop("_model"), ev.pop("_model_meta")
    ev["dataset"] = m
    (out / "evaluation.json").write_text(json.dumps(ev, indent=2, default=str))
    d, c, an = ev["detection"], ev["classification"], ev["anomaly"]
    md = [f"# RF evaluation (seed {a.seed}, dataset sha256 {m['sha256'][:16]})", "",
          f"All data SIMULATED ({m['records']} records, {m['sessions']} sessions). Splits by session/device/location.", "",
          "## Detection", f"- precision {d['precision']}, recall {d['recall']}, F1 {d['f1']}",
          f"- missed-event rate {d['missed_event_rate']}", f"- false alarms: {d['false_alarms_noise_dwells']} in {d['observed_noise_hours']} h observed "
          f"({d['false_alarms_per_observed_hour']} / observed hour; 95 % upper bound {d.get('false_alarm_rate_95pct_upper_per_hour')} / h - {d['false_alarm_caveat']})", f"- {d['latency_note']}", "", "| SNR | detected | missed | recall |", "|---|---|---|---|"]
    md += [f"| {k} | {v['detected']} | {v['missed']} | {v['recall']} |" for k, v in d["recall_by_snr"].items()]
    md += ["", "## Classification", f"- model selection (session-grouped 4-fold CV, macro-F1 by max_depth): {c['cv_macro_f1_by_max_depth']} -> {c['selected_max_depth']}"]
    for k in ("unseen_device_D3", "unseen_location_L2"):
        v = c[k]
        if v:
            md.append(f"- {k}: n={v['n']}, Random Forest macro-F1 {v['random_forest_macro_f1']}, heuristic macro-F1 {v['heuristic_macro_f1']}")
    md += ["", "## Anomaly (Isolation Forest)", f"- baseline {an['baseline_classes']}: precision {an['precision']}, recall {an['recall']}, F1 {an['f1']} (n={an['n_test']})",
           f"- {an['note']}", "", "## Neural model", f"- {ev['cnn']['reason']}"]
    (out / "evaluation.md").write_text("\n".join(md) + "\n")
    print("\n".join(md))
    if a.save_model:
        from ghostpaper.cps.rf.classify import save_model

        print("model saved to", save_model(model, meta))


if __name__ == "__main__":
    main()
