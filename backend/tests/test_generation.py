from collections import Counter

import numpy as np
import pytest

from ghostpaper.generation import Bank, GenConfig, Item, expected_scores, generate_exam, verify_exam, verify_paper
from ghostpaper.synthetic import build_bank


@pytest.fixture(scope="module")
def exam500():
    bank = build_bank()
    items = [Item(i + 1, q["topic"], q["setter"], q["b"]) for i, q in enumerate(bank)]
    b, papers, report = generate_exam(items, list(range(500)), seed=123)
    return bank, items, b, papers, report


def test_bank_shape_matches_fixed_conditions():
    bank = build_bank()
    assert len(bank) == 3000
    assert Counter(q["topic"] for q in bank) == {t: 300 for t in range(10)}
    assert Counter(q["setter"] for q in bank) == {s: 75 for s in range(40)}
    assert len({q["stem"] for q in bank}) == 3000


def test_500_papers_satisfy_every_hard_constraint(exam500):
    _, items, b, papers, report = exam500
    assert len(papers) == 500
    for p in papers:
        qids = [int(b.qids[i]) for i in p.items]
        assert len(qids) == 90
        assert len(set(qids)) == 90, "duplicate question"
        assert Counter(b.topic[p.items].tolist()) == {t: 9 for t in range(10)}
        assert max(Counter(b.setter[p.items].tolist()).values()) <= 6
        assert p.stats["marks"] == 90  # 1 mark each


def test_rasch_expected_score_spread_within_half_mark(exam500):
    _, _, b, papers, report = exam500
    for theta in ("-1", "+0", "+1"):
        vals = [expected_scores(b.b[p.items])[theta] for p in papers]
        assert max(vals) - min(vals) <= 0.5, (theta, max(vals) - min(vals))
    assert report["valid"]


def test_papers_are_distinct_and_exposure_is_controlled(exam500):
    _, _, b, papers, report = exam500
    assert report["distinct_papers"] == 500
    assert report["max_pairwise_overlap"] <= GenConfig().max_pairwise_overlap
    assert report["item_usage"]["max"] <= report["usage_cap"]


def test_only_approved_questions_are_used():
    bank = build_bank()
    items = [Item(i + 1, q["topic"], q["setter"], q["b"], approved=(i % 10 != 0)) for i, q in enumerate(bank)]
    b, papers, report = generate_exam(items, list(range(40)), seed=5)
    unapproved = {it.qid for it in items if not it.approved}
    for p in papers:
        assert not ({int(b.qids[i]) for i in p.items} & unapproved)


def test_verifier_rejects_invalid_papers(exam500):
    _, _, b, papers, _ = exam500
    cfg = GenConfig()
    good = list(papers[0].items)
    assert verify_paper(b, good, cfg) == []
    assert any("expected 90" in e for e in verify_paper(b, good[:-1], cfg))
    dup = good[:-1] + [good[0]]
    assert any("duplicate" in e for e in verify_paper(b, dup, cfg))
    # swap a topic-0 item for a topic-1 item -> topic imbalance
    t1 = [i for i in b.by_topic[1] if i not in good][0]
    pos0 = [k for k, i in enumerate(good) if b.topic[i] == 0][0]
    bad = list(good)
    bad[pos0] = t1
    assert any("topic" in e for e in verify_paper(b, bad, cfg))
    # setter overload: replace items with 7 from one setter in the same topics
    s = int(b.setter[good[0]])
    pool = [i for i in range(len(b.qids)) if b.setter[i] == s and i not in good]
    over = list(good)
    replaced = 0
    for i in pool:
        k = next((k for k, j in enumerate(over) if b.topic[j] == b.topic[i] and b.setter[j] != s), None)
        if k is not None:
            over[k] = i
            replaced += 1
        if Counter(b.setter[over].tolist())[s] >= 7:
            break
    assert any("setter" in e for e in verify_paper(b, over, cfg))


def test_exam_verifier_detects_spread_violation(exam500):
    _, _, b, papers, _ = exam500
    cfg = GenConfig()
    easy = []
    for t in range(10):
        idx = b.by_topic[t][np.argsort(b.b[b.by_topic[t]])][:30]
        chosen, sc = [], Counter()
        for i in idx:
            if sc[b.setter[i]] < 6:
                chosen.append(int(i))
                sc[b.setter[i]] += 1
            if len(chosen) == 9:
                break
        easy.extend(chosen)
    rep = verify_exam(b, [papers[0].items, easy], cfg)
    assert not rep["valid"]
    assert any("spread" in e for e in rep["errors"])
