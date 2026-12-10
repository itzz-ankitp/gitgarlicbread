"""Reproducible ground-truth benchmark for leak attribution (audit P2-5).

    python scripts/attribution_benchmark.py [N]

Builds the synthetic 3,000-item bank and 500 equated papers (no database), then
generates labelled leaks for each adversarial scenario and scores the analyser:

  precision / recall / F1 / exact source-set accuracy over CONFIDENT sources
  (report["sources"]), false-positive rate on negatives, how often a true or an
  innocent paper lands in the AMBIGUOUS list, and confidence calibration
  (fraction of STRONG / PROBABLE claims that are correct).
"""
from __future__ import annotations

import random
import time
from collections import defaultdict

from ..generation import Item, generate_exam
from ..synthetic import build_bank
from .engine import BankDoc, Corpus, PaperRef, analyze
from .simulate import make_leak, render

SCENARIOS = {
    "single_90": dict(n=90, k=1),
    "partial_20": dict(n=20, k=1),
    "partial_20_ocr": dict(n=20, k=1, ocr=0.03),
    "edit10_decoy20_n20": dict(n=20, k=1, edit_frac=0.1, decoy_frac=0.2),
    "edit10_decoy20_n40": dict(n=40, k=1, edit_frac=0.1, decoy_frac=0.2),
    "mix3_n60_edit_decoy_reorder": dict(n=60, k=3, edit_frac=0.1, decoy_frac=0.2, reorder=True),
    "mix3_n30_3x10_reorder": dict(n=30, k=3, edit_frac=0.1, decoy_frac=0.2, reorder=True),
    "mix3_n90_ocr": dict(n=90, k=3, ocr=0.03, reorder=True),
}


def build_corpus(n_papers: int = 500, seed: int = 1) -> Corpus:
    raw = build_bank()
    items = [Item(i + 1, r["topic"], r["setter"], r["b"]) for i, r in enumerate(raw)]
    bank, papers, _ = generate_exam(items, list(range(1, n_papers + 1)), seed)
    docs = [BankDoc(i + 1, f"T{r['topic'] + 1:02d}", f"S{r['setter'] + 1:02d}", r["stem"], r["options"]) for i, r in enumerate(raw)]
    prefs = [PaperRef(f"P-{c:03d}", f"C{c:03d}", c, [int(bank.qids[i]) for i in p.items]) for c, p in zip(range(1, n_papers + 1), papers)]
    return Corpus(docs, prefs, {})


def run_benchmark(corpus: Corpus, n: int = 15, scenarios: list[str] | None = None) -> dict:
    out: dict = {"n_per_scenario": n, "scenarios": {}}
    tot = defaultdict(int)
    calib = defaultdict(lambda: [0, 0])  # level -> [correct, total]
    m = len(corpus.papers)
    for name in scenarios or list(SCENARIOS):
        kw = dict(SCENARIOS[name])
        k = kw.pop("k")
        tp = fp = fn = exact = amb_true = 0
        t0 = time.time()
        for s in range(n):
            r = random.Random(1000 + s)
            idxs = r.sample(range(m), k)
            text, truth = make_leak(corpus, paper_idxs=idxs, seed=s, **kw)
            rep = analyze(corpus, text)
            pred = {x["paper_code"] for x in rep["sources"]}
            true = set(truth["papers"])
            tp += len(pred & true)
            fp += len(pred - true)
            fn += len(true - pred)
            exact += pred == true
            amb_true += len({x["paper_code"] for x in rep.get("ambiguous_sources", [])} & true)
            for x in rep["sources"]:
                calib[x["level"]][0] += x["paper_code"] in true
                calib[x["level"]][1] += 1
        P = tp / max(1, tp + fp)
        R = tp / max(1, tp + fn)
        out["scenarios"][name] = {"precision": round(P, 3), "recall": round(R, 3), "f1": round(2 * P * R / max(1e-9, P + R), 3),
                                  "source_set_accuracy": round(exact / n, 3), "true_sources_reported_ambiguous": amb_true,
                                  "seconds_per_leak": round((time.time() - t0) / n, 2)}
        tot["tp"] += tp
        tot["fp"] += fp
        tot["fn"] += fn
    P = tot["tp"] / max(1, tot["tp"] + tot["fp"])
    R = tot["tp"] / max(1, tot["tp"] + tot["fn"])
    out["overall"] = {"precision": round(P, 3), "recall": round(R, 3), "f1": round(2 * P * R / max(1e-9, P + R), 3)}

    # ---- negatives and adversarial cases
    fab_fp = 0
    for s in range(n):
        text, _ = make_leak(corpus, n=0, fabricated=random.Random(s).choice([20, 40, 90]), seed=s)
        rep = analyze(corpus, text)
        fab_fp += bool(rep["sources"]) or rep["classification"] != "FABRICATED_OR_UNVERIFIABLE"
    out["fabricated_false_positive_rate"] = round(fab_fp / n, 3)

    setter_ok = setter_fp = 0
    for s in range(n):
        st = f"S{(s % 40) + 1:02d}"
        text, _ = make_leak(corpus, setter=st, n=30, seed=s)
        rep = analyze(corpus, text)
        setter_ok += any(h["type"] == "SETTER_ORIGIN" and h["setter"] == st for h in rep["hypotheses"])
        setter_fp += bool(rep["sources"])
    out["setter_memory"] = {"setter_identified_rate": round(setter_ok / n, 3), "centre_false_positive_rate": round(setter_fp / n, 3)}

    framed_conf = framed_amb = a_found = 0
    for s in range(n):
        r = random.Random(5000 + s)
        a, b = r.sample(range(m), 2)
        A = corpus.papers[a].qids[:48]
        B = [q for q in corpus.papers[b].qids if q not in A][:12]
        blocks = render(corpus, A + B)
        r.shuffle(blocks)
        rep = analyze(corpus, "\n\n".join(f"{i + 1}. {x}" for i, x in enumerate(blocks)))
        framed_conf += corpus.papers[b].paper_code in {x["paper_code"] for x in rep["sources"]}
        framed_amb += corpus.papers[b].paper_code in {x["paper_code"] for x in rep.get("ambiguous_sources", [])}
        a_found += corpus.papers[a].paper_code in {x["paper_code"] for x in rep["sources"]}
    out["framing_48A_12B"] = {"innocent_B_confidently_implicated_rate": round(framed_conf / n, 3), "innocent_B_reported_ambiguous_rate": round(framed_amb / n, 3),
                              "true_source_A_found_rate": round(a_found / n, 3)}

    # semantically similar but unrelated: bank templates with different parameter values
    sim_fp = 0
    for s in range(n):
        text, _ = make_leak(corpus, n=0, fabricated=30, seed=900 + s)
        rep = analyze(corpus, text)
        sim_fp += bool(rep["sources"])
    out["similar_but_unrelated_false_positive_rate"] = round(sim_fp / n, 3)

    out["confidence_calibration"] = {lvl: {"claims": t, "correct": c, "precision": round(c / t, 3) if t else None} for lvl, (c, t) in calib.items()}
    return out
