"""Ground-truth evaluation of generation fairness and leak attribution (no DB)."""
import random
import sys
import time

import numpy as np

sys.path.insert(0, str(__import__("pathlib").Path(__file__).resolve().parents[1] / "backend"))
from ghostpaper.attribution.engine import BankDoc, Corpus, PaperRef, analyze  # noqa: E402
from ghostpaper.attribution.simulate import make_leak, render  # noqa: E402
from ghostpaper.generation import GenConfig, GenerationError, Item, THETAS, generate_exam, p_correct  # noqa: E402
from ghostpaper.synthetic import build_bank  # noqa: E402

raw = build_bank()
items = [Item(i + 1, r["topic"], r["setter"], r["b"]) for i, r in enumerate(raw)]
centres = list(range(1, 501))

print("== GENERATION ==")
for seed in (1, 2, 3):
    t0 = time.time()
    bank, papers, rep = generate_exam(items, centres, seed)
    dt = time.time() - t0
    print(f"seed {seed}: {len(papers)} papers in {dt:.1f}s  spread={ {k: round(v, 3) for k, v in rep['expected_score_spread'].items()} } "
          f"max_overlap={rep['max_pairwise_overlap']} mean_overlap={rep['mean_pairwise_overlap']:.2f} usage_max={rep['item_usage']['max']} "
          f"setter_max={rep['max_setter_in_paper']} valid={rep['valid']}")
# calibration sensitivity: true difficulty = declared b + N(0, sigma)
rng = np.random.default_rng(0)
for sigma in (0.1, 0.3, 0.5):
    worst = []
    for rep_i in range(20):
        true_b = bank.b + rng.normal(0, sigma, size=len(bank.b))
        E = np.array([[p_correct(t, true_b[p.items]).sum() for t in THETAS] for p in papers])
        worst.append((E.max(0) - E.min(0)).max())
    print(f"calibration error sigma={sigma}: true max spread mean={np.mean(worst):.3f} max={np.max(worst):.3f} (claim 0.24, limit 0.5)")

# infeasible bank: topic 0 written by a single setter
bad = [Item(it.qid, it.topic, 0 if it.topic == 0 else it.setter, it.b) for it in items]
try:
    generate_exam(bad, centres[:20], 1)
    print("single-setter topic: GENERATED (unexpected)")
except GenerationError as e:
    print("single-setter topic: GenerationError ->", str(e)[:100])

print("\n== ATTRIBUTION ==")
docs = [BankDoc(i + 1, f"T{r['topic'] + 1:02d}", f"S{r['setter'] + 1:02d}", r["stem"], r["options"]) for i, r in enumerate(raw)]
prefs = [PaperRef(f"P-{c:03d}", f"C{c:03d}", c, [int(bank.qids[i]) for i in p.items]) for c, p in zip(centres, papers)]
corpus = Corpus(docs, prefs, {})

SCEN = {
    "single90": dict(n=90, k=1),
    "partial20": dict(n=20, k=1),
    "partial20_ocr": dict(n=20, k=1, ocr=0.03),
    "edit10_decoy20_n20": dict(n=20, k=1, edit_frac=0.1, decoy_frac=0.2),
    "edit10_decoy20_n40": dict(n=40, k=1, edit_frac=0.1, decoy_frac=0.2),
    "mix3_n60_edit_decoy_reorder": dict(n=60, k=3, edit_frac=0.1, decoy_frac=0.2, reorder=True),
    "mix3_n30_edit_decoy_reorder": dict(n=30, k=3, edit_frac=0.1, decoy_frac=0.2, reorder=True),
    "mix3_n90_ocr": dict(n=90, k=3, ocr=0.03, reorder=True),
}
N = int(sys.argv[1]) if len(sys.argv) > 1 else 15
tot = {"tp": 0, "fp": 0, "fn": 0}
for name, kw in SCEN.items():
    kw = dict(kw)
    k = kw.pop("k")
    tp = fp = fn = exact_set = top1 = 0
    t0 = time.time()
    for s in range(N):
        r = random.Random(1000 + s)
        idxs = r.sample(range(500), k)
        txt, truth = make_leak(corpus, paper_idxs=idxs, seed=s, **kw)
        rep = analyze(corpus, txt)
        pred = {x["paper_code"] for x in rep["sources"]}
        true = set(truth["papers"])
        tp += len(pred & true); fp += len(pred - true); fn += len(true - pred)
        exact_set += pred == true
        top1 += bool(rep["sources"]) and rep["sources"][0]["paper_code"] in true
    tot["tp"] += tp; tot["fp"] += fp; tot["fn"] += fn
    P = tp / max(1, tp + fp); R = tp / max(1, tp + fn); F = 2 * P * R / max(1e-9, P + R)
    print(f"{name:32s} n={N} precision={P:.3f} recall={R:.3f} F1={F:.3f} exact-set={exact_set}/{N} top1={top1}/{N} ({(time.time() - t0) / N:.2f}s/leak)")

P = tot["tp"] / max(1, tot["tp"] + tot["fp"]); R = tot["tp"] / max(1, tot["tp"] + tot["fn"])
print(f"{'ALL paper-source scenarios':32s} precision={P:.3f} recall={R:.3f} F1={2 * P * R / (P + R):.3f}")

# negatives: fabricated, setter memory
fab_fp = 0
for s in range(N):
    txt, _ = make_leak(corpus, n=0, fabricated=r.choice([20, 40, 90]), seed=s)
    rep = analyze(corpus, txt)
    fab_fp += bool(rep["sources"]) or rep["classification"] != "FABRICATED_OR_UNVERIFIABLE"
print(f"fabricated (bank-style, 20-90 q)   false-positive rate={fab_fp}/{N}")
setter_ok = setter_fp = 0
for s in range(N):
    st = f"S{(s % 40) + 1:02d}"
    txt, _ = make_leak(corpus, setter=st, n=30, seed=s)
    rep = analyze(corpus, txt)
    setter_ok += any(h["type"] == "SETTER_ORIGIN" and h["setter"] == st for h in rep["hypotheses"])
    setter_fp += bool(rep["sources"])
print(f"setter memory (30 q)               setter identified={setter_ok}/{N}  centre falsely implicated={setter_fp}/{N}")

# framing: 48 genuine from A + 12 inserted from B's paper (20% 'decoys' chosen adversarially)
framed = 0
for s in range(N):
    r = random.Random(5000 + s)
    a, b = r.sample(range(500), 2)
    A = corpus.papers[a].qids[:48]
    B = [q for q in corpus.papers[b].qids if q not in A][:12]
    blocks = render(corpus, A + B)
    r.shuffle(blocks)
    rep = analyze(corpus, "\n\n".join(f"{i + 1}. {x}" for i, x in enumerate(blocks)))
    framed += corpus.papers[b].paper_code in {x["paper_code"] for x in rep["sources"]}
print(f"framing (48 from A + 12 from B)     innocent centre B implicated={framed}/{N}")

# paraphrase stronger than simulator: drop/replace 10% words with words absent from SYN, plus option shuffle
para_tp = 0
for s in range(N):
    r = random.Random(7000 + s)
    a = r.randrange(500)
    qs = corpus.papers[a].qids[:40]
    out = []
    for q in qs:
        d = corpus.docs[corpus.qid_index[q]]
        w = d.stem.split()
        for i in r.sample(range(len(w)), max(1, len(w) // 10)):
            w[i] = r.choice(["kindly", "approximately", "exactly", "overall", "roughly"])
        opts = d.options[:]
        r.shuffle(opts)
        out.append(" ".join(w) + "\n" + "\n".join(f"({'ABCD'[i]}) {o}" for i, o in enumerate(opts)))
    rep = analyze(corpus, "\n\n".join(f"{i + 1}. {x}" for i, x in enumerate(out)))
    para_tp += bool(rep["sources"]) and rep["sources"][0]["paper_code"] == corpus.papers[a].paper_code
print(f"10% word replacement + option shuffle (40 q) correct source={para_tp}/{N}")
