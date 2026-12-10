"""Regression tests for P2-5 (framing resistance) on the reproducible ground-truth benchmark."""
import random

import pytest

from ghostpaper.attribution.benchmark import build_corpus, run_benchmark
from ghostpaper.attribution.engine import AMBIGUOUS, analyze
from ghostpaper.attribution.simulate import render


@pytest.fixture(scope="module")
def corpus():
    return build_corpus()


def _leak(corpus, qids, shuffle_seed=None):
    blocks = render(corpus, qids)
    if shuffle_seed is not None:
        random.Random(shuffle_seed).shuffle(blocks)
    return "\n\n".join(f"{i + 1}. {b}" for i, b in enumerate(blocks))


@pytest.mark.parametrize("seed", range(8))
def test_attack7_planted_items_do_not_implicate_innocent_centre(corpus, seed):
    r = random.Random(5000 + seed)
    a, b = r.sample(range(len(corpus.papers)), 2)
    A = corpus.papers[a].qids[:48]
    B = [q for q in corpus.papers[b].qids if q not in A][:12]
    rep = analyze(corpus, _leak(corpus, A + B, shuffle_seed=seed))
    confident = {s["paper_code"] for s in rep["sources"]}
    ambiguous = {s["paper_code"]: s for s in rep["ambiguous_sources"]}
    assert corpus.papers[a].paper_code in confident
    assert corpus.papers[b].paper_code not in confident
    assert ambiguous[corpus.papers[b].paper_code]["level"] == AMBIGUOUS
    assert any(h["type"] == "POSSIBLE_PLANTED_ITEMS" for h in rep["hypotheses"])
    assert "independent evidence" in ambiguous[corpus.papers[b].paper_code]["assessment"]


def test_genuine_contiguous_secondary_excerpt_is_still_reported(corpus):
    """Positive control: a real second source copied as a page (adjacent blocks, printed order)."""
    a, b = 3, 77
    A = corpus.papers[a].qids[:40]
    B = [q for q in corpus.papers[b].qids if q not in A][:12]
    rep = analyze(corpus, _leak(corpus, A + B))  # B appended as one contiguous, ordered excerpt
    src = {s["paper_code"]: s for s in rep["sources"]}
    assert corpus.papers[b].paper_code in src
    assert src[corpus.papers[b].paper_code]["secondary_support"]


def test_no_individual_is_named(corpus):
    rep = analyze(corpus, _leak(corpus, corpus.papers[5].qids[:30]))
    assert any("not responsibility" in x for x in rep["alternative_explanations"])
    assert "setter" not in {k for s in rep["sources"] for k in s}


def test_benchmark_regression_floor(corpus):
    """Permanent floor on the adversarial benchmark (small N for CI speed; full run: scripts/attribution_benchmark.py)."""
    r = run_benchmark(corpus, 6)
    for name, m in r["scenarios"].items():
        assert m["precision"] == 1.0, name  # never a wrong confident source
    for name in ("single_90", "partial_20", "partial_20_ocr", "edit10_decoy20_n20", "edit10_decoy20_n40", "mix3_n60_edit_decoy_reorder", "mix3_n90_ocr"):
        assert r["scenarios"][name]["recall"] >= 0.95, (name, r["scenarios"][name])
    assert r["fabricated_false_positive_rate"] == 0.0
    assert r["similar_but_unrelated_false_positive_rate"] == 0.0
    assert r["setter_memory"]["centre_false_positive_rate"] == 0.0 and r["setter_memory"]["setter_identified_rate"] >= 0.8
    assert r["framing_48A_12B"]["innocent_B_confidently_implicated_rate"] == 0.0
    assert r["framing_48A_12B"]["true_source_A_found_rate"] == 1.0
    for lvl, c in r["confidence_calibration"].items():
        assert c["precision"] == 1.0, lvl
