"""Regression tests for P2-4: calibration uncertainty is reported and never silently treated as precise."""
import json

import numpy as np
from ghostpaper.db import db_session
from ghostpaper.generation import Item, effective_se, generate_exam, uncertainty_analysis
from ghostpaper.models import Exam, Question
from ghostpaper.synthetic import build_bank

from .conftest import client_for, make_exam


def _small_exam(n=60):
    raw = build_bank()
    items = [Item(i + 1, r["topic"], r["setter"], r["b"]) for i, r in enumerate(raw)]
    bank, papers, rep = generate_exam(items, list(range(1, n + 1)), 11)
    return bank, [p.items for p in papers], rep


def _analyse(bank, papers, se, status="CALIBRATED", imputed=False):
    n = len(bank.qids)
    return uncertainty_analysis(bank, papers, np.full(n, se), [status] * n, np.full(n, imputed), n_draws=60, seed=1)


def test_zero_uncertainty_reproduces_nominal_spread():
    bank, papers, rep = _small_exam()
    u = _analyse(bank, papers, 1e-9)
    for th in ("-1", "+0", "+1"):
        assert abs(u["first_order"][th]["nominal_spread"] - rep["expected_score_spread"][th]) < 1e-6
        assert abs(u["monte_carlo"]["per_theta_p95"][th] - rep["expected_score_spread"][th]) < 1e-3
    assert u["fairness_assurance"] == "CALIBRATED_95"


def test_uncertainty_widens_the_spread_monotonically():
    bank, papers, _ = _small_exam()
    p95 = [_analyse(bank, papers, se)["monte_carlo"]["p95_max_spread"] for se in (0.05, 0.2, 0.5)]
    assert p95[0] < p95[1] < p95[2]
    assert _analyse(bank, papers, 0.5)["fairness_assurance"] != "CALIBRATED_95"  # nominal pass, not assured


def test_first_order_formula():
    bank, papers, _ = _small_exam(5)
    se = 0.3
    u = _analyse(bank, papers, se)
    th = 0.0
    P = 1 / (1 + np.exp(-(th - bank.b[papers[0]])))
    sd0 = np.sqrt(((P * (1 - P)) ** 2 * se ** 2).sum())
    assert u["first_order"]["+0"]["max_paper_sd"] >= sd0 - 1e-9


def test_missing_calibration_is_never_precise():
    assert effective_se("CALIBRATED", None) == (0.5, True)  # inconsistent record -> conservative
    assert effective_se(None, None) == (0.5, True)
    assert effective_se("PROVISIONAL", None) == (0.35, True)
    assert effective_se("CALIBRATED", 0.08) == (0.08, False)


def test_generation_report_carries_uncertainty_and_coverage(seeded):
    exam_id = make_exam(seeded, code="FAIR")
    with db_session() as db:
        rep = json.loads(db.get(Exam, exam_id).generation_report)
    u = rep["uncertainty"]
    assert rep["valid"] and max(rep["expected_score_spread"].values()) <= 0.5  # nominal hard constraint unchanged
    assert u["calibration_coverage"]["synthetic"] == u["calibration_coverage"]["items_used"]
    assert u["fairness_assurance"] == "NOMINAL_ONLY_SYNTHETIC"
    assert u["monte_carlo"]["p95_max_spread"] >= max(rep["expected_score_spread"].values())


def test_reviewer_calibration_requires_evidence(seeded):
    rv = client_for("reviewer1")
    queue = rv.get("/api/reviewer/queue").json()
    items = queue if isinstance(queue, list) else queue.get("items", [])
    q1, q2 = items[0], items[1]
    r = rv.post(f"/api/reviewer/questions/{q1['id']}/review", json={"decision": "APPROVE", "calibrated_b": 0.4, "version": q1["current_version"]})
    assert r.status_code == 200, r.text
    r = rv.post(f"/api/reviewer/questions/{q2['id']}/review", json={"decision": "APPROVE", "calibrated_b": -0.2, "version": q2["current_version"],
                                                                     "difficulty_se": 0.09, "calibration_sample_size": 1200, "calibration_method": "rasch-cml"})
    assert r.status_code == 200, r.text
    with db_session() as db:
        assert db.get(Question, q1["id"]).calibration_status == "PROVISIONAL"
        c = db.get(Question, q2["id"])
        assert c.calibration_status == "CALIBRATED" and c.difficulty_se == 0.09
