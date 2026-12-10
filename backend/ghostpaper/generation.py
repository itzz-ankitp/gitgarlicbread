"""Adaptive, difficulty-equated paper generation.

Fairness model (from the PS1 specification): Rasch / 1PL IRT,
    P(correct | ability θ, item difficulty b) = 1 / (1 + exp(-(θ - b)))
Expected score of a paper at ability θ:  E_p(θ) = Σ_i P(θ, b_i)
Requirement: for θ ∈ {-1, 0, +1}, max_p E_p(θ) - min_p E_p(θ) ≤ 0.5.

Algorithm (per paper, centres processed sequentially):
 1. Target  T(θ) = Σ_topic 9 · mean_{q ∈ topic} P(θ, b_q)  (bank-average paper).
 2. Seed:  for each topic draw 9 eligible items, weighted towards
    low-exposure items, respecting the per-setter cap (≤ 6) and per-item
    exposure cap.
 3. Equate: steepest-descent swap search. Repeatedly pick the item whose
    replacement best reduces  Σ_θ (E_p(θ) - T(θ))² + λ·topic-drift + μ·exposure
    among same-topic candidates that keep every hard constraint satisfied,
    until max_θ |E_p(θ) - T(θ)| ≤ tol (default 0.12 → spread ≤ 0.24 < 0.5).
 4. Verify the paper against all hard constraints; reject & retry on failure.
After all papers: exam-level verification (spread, distinctness, exposure).

This is constrained optimisation, not random selection: the randomness only
provides diversity (needed for leak attribution); equating is deterministic.
"""
from __future__ import annotations

import math
from collections import Counter
from dataclasses import dataclass, field

import numpy as np

THETAS = (-1.0, 0.0, 1.0)


@dataclass
class GenConfig:
    n_topics: int = 10
    per_topic: int = 9
    max_per_setter: int = 6
    marks_per_question: int = 1
    tolerance: float = 0.12  # per-θ deviation from target
    max_spread: float = 0.5  # exam-level hard limit (spec)
    exposure_factor: float = 1.6  # per-item usage cap = ceil(expected * factor)
    max_pairwise_overlap: int = 20  # distinctness for attribution
    topic_drift_weight: float = 0.02
    exposure_weight: float = 0.002
    max_iters: int = 400

    @property
    def paper_size(self) -> int:
        return self.n_topics * self.per_topic


@dataclass
class Item:
    qid: int
    topic: int  # 0..n_topics-1
    setter: int
    b: float
    version: int = 1
    approved: bool = True


def p_correct(theta: float, b) -> np.ndarray:
    return 1.0 / (1.0 + np.exp(-(theta - np.asarray(b))))


def expected_scores(bs) -> dict:
    bs = np.asarray(bs, dtype=float)
    return {f"{t:+.0f}": float(p_correct(t, bs).sum()) for t in THETAS}


def label_for(b: float) -> str:
    return "EASY" if b < -0.5 else ("HARD" if b > 0.5 else "MEDIUM")


class GenerationError(Exception):
    pass


@dataclass
class Bank:
    items: list[Item]
    cfg: GenConfig

    def __post_init__(self):
        el = [it for it in self.items if it.approved]
        self.eligible = el
        self.qids = np.array([it.qid for it in el])
        self.topic = np.array([it.topic for it in el])
        self.setter = np.array([it.setter for it in el])
        self.b = np.array([it.b for it in el], dtype=float)
        self.P = np.stack([p_correct(t, self.b) for t in THETAS], axis=1)  # (N, 3)
        self.by_topic = [np.where(self.topic == t)[0] for t in range(self.cfg.n_topics)]
        for t, idx in enumerate(self.by_topic):
            if len(idx) < self.cfg.per_topic:
                raise GenerationError(f"topic {t} has only {len(idx)} eligible items")
        self.target = sum(self.cfg.per_topic * self.P[idx].mean(axis=0) for idx in self.by_topic)
        self.topic_mean_b = np.array([self.b[idx].mean() for idx in self.by_topic])
        self.index_of = {int(q): i for i, q in enumerate(self.qids)}


@dataclass
class GeneratedPaper:
    centre_key: object
    items: list[int]  # ordered bank indices
    stats: dict = field(default_factory=dict)


class PaperGenerator:
    def __init__(self, bank: Bank, n_papers: int, seed: int):
        self.bank = bank
        self.cfg = bank.cfg
        self.rng = np.random.default_rng(seed)
        self.usage = np.zeros(len(bank.qids), dtype=int)
        per_topic_pool = min(len(i) for i in bank.by_topic)
        expected = n_papers * self.cfg.per_topic / per_topic_pool
        self.usage_cap = max(3, math.ceil(expected * self.cfg.exposure_factor))
        self.membership: list[np.ndarray] = []  # boolean vectors of prior papers

    # ---------------------------------------------------------------- helpers
    def _objective(self, E, topic_b):
        dev = E - self.bank.target
        drift = topic_b - self.bank.topic_mean_b
        return float((dev**2).sum() + self.cfg.topic_drift_weight * (drift**2).sum())

    def _seed(self) -> list[int]:
        cfg, bank = self.cfg, self.bank
        chosen: list[int] = []
        setter_count: Counter = Counter()
        for t in self.rng.permutation(cfg.n_topics):
            pool = bank.by_topic[t]
            ok = pool[self.usage[pool] < self.usage_cap]
            w = 1.0 / (1.0 + self.usage[ok]) ** 2
            order = self.rng.choice(ok, size=len(ok), replace=False, p=w / w.sum())
            got = 0
            for i in order:
                s = bank.setter[i]
                if setter_count[s] >= cfg.max_per_setter:
                    continue
                chosen.append(int(i))
                setter_count[s] += 1
                got += 1
                if got == cfg.per_topic:
                    break
            if got < cfg.per_topic:
                raise GenerationError(f"cannot fill topic {t} under setter/exposure caps")
        return chosen

    def _equate(self, chosen: list[int]) -> list[int]:
        cfg, bank = self.cfg, self.bank
        chosen = list(chosen)
        in_paper = np.zeros(len(bank.qids), dtype=bool)
        in_paper[chosen] = True
        setter_count = Counter(int(bank.setter[i]) for i in chosen)
        E = bank.P[chosen].sum(axis=0)
        topic_sum = np.zeros(cfg.n_topics)
        for i in chosen:
            topic_sum[bank.topic[i]] += bank.b[i]
        n = cfg.per_topic
        for _ in range(cfg.max_iters):
            dev = E - bank.target
            if np.abs(dev).max() <= cfg.tolerance:
                break
            cur = self._objective(E, topic_sum / n)
            best = (0.0, None, None)
            # evaluate a random subset of positions for speed
            positions = self.rng.choice(len(chosen), size=min(30, len(chosen)), replace=False)
            for pos in positions:
                i = chosen[pos]
                t = bank.topic[i]
                cand = bank.by_topic[t]
                mask = (~in_paper[cand]) & (self.usage[cand] < self.usage_cap)
                si = bank.setter[i]
                # setter cap after swap
                sc = np.array([setter_count[int(s)] for s in bank.setter[cand]])
                mask &= (sc < cfg.max_per_setter) | (bank.setter[cand] == si)
                cand = cand[mask]
                if len(cand) == 0:
                    continue
                newE = E[None, :] - bank.P[i][None, :] + bank.P[cand]
                new_tb = topic_sum[t] - bank.b[i] + bank.b[cand]
                f = ((newE - bank.target) ** 2).sum(axis=1)
                drift_other = (topic_sum / n - bank.topic_mean_b) ** 2
                drift_other_sum = drift_other.sum() - drift_other[t]
                f += cfg.topic_drift_weight * (drift_other_sum + (new_tb / n - bank.topic_mean_b[t]) ** 2)
                f += cfg.exposure_weight * (self.usage[cand] - self.usage[i])
                k = int(np.argmin(f))
                gain = cur - f[k]
                if gain > best[0]:
                    best = (gain, pos, int(cand[k]))
            if best[1] is None:
                break
            pos, j = best[1], best[2]
            i = chosen[pos]
            in_paper[i], in_paper[j] = False, True
            setter_count[int(bank.setter[i])] -= 1
            setter_count[int(bank.setter[j])] += 1
            E = E - bank.P[i] + bank.P[j]
            topic_sum[bank.topic[i]] += bank.b[j] - bank.b[i]
            chosen[pos] = j
        return chosen

    def _order(self, chosen: list[int]) -> list[int]:
        """Sections in topic order; items shuffled within a section. The order
        is centre-specific and becomes part of the paper fingerprint."""
        out = []
        for t in range(self.cfg.n_topics):
            sec = [i for i in chosen if self.bank.topic[i] == t]
            out.extend(int(x) for x in self.rng.permutation(sec))
        return out

    def generate_one(self, centre_key, retries: int = 6) -> GeneratedPaper:
        last_err = None
        for _ in range(retries):
            chosen = self._equate(self._seed())
            ordered = self._order(chosen)
            errs = verify_paper(self.bank, ordered, self.cfg)
            vec = np.zeros(len(self.bank.qids), dtype=bool)
            vec[ordered] = True
            if self.membership:
                ov = np.stack(self.membership) @ vec.astype(int)
                if ov.max() > self.cfg.max_pairwise_overlap:
                    errs.append(f"overlap {int(ov.max())} with an earlier paper exceeds {self.cfg.max_pairwise_overlap}")
            if not errs:
                self.usage[ordered] += 1
                self.membership.append(vec)
                return GeneratedPaper(centre_key, ordered, paper_stats(self.bank, ordered))
            last_err = errs
        raise GenerationError(f"paper for {centre_key} failed verification: {last_err}")


def paper_stats(bank: Bank, ordered: list[int]) -> dict:
    bs = bank.b[ordered]
    return {
        "n": len(ordered),
        "expected_scores": expected_scores(bs),
        "mean_b": float(bs.mean()),
        "labels": dict(Counter(label_for(x) for x in bs)),
        "topics": {int(t): int(c) for t, c in Counter(bank.topic[ordered].tolist()).items()},
        "setters": {int(s): int(c) for s, c in Counter(bank.setter[ordered].tolist()).items()},
        "marks": len(ordered),
    }


def verify_paper(bank: Bank, ordered: list[int], cfg: GenConfig) -> list[str]:
    errs = []
    if len(ordered) != cfg.paper_size:
        errs.append(f"paper has {len(ordered)} questions, expected {cfg.paper_size}")
    if len(set(ordered)) != len(ordered):
        errs.append("duplicate questions in paper")
    tc = Counter(bank.topic[ordered].tolist())
    for t in range(cfg.n_topics):
        if tc.get(t, 0) != cfg.per_topic:
            errs.append(f"topic {t} has {tc.get(t, 0)} questions, expected {cfg.per_topic}")
    sc = Counter(bank.setter[ordered].tolist())
    worst = max(sc.values()) if sc else 0
    if worst > cfg.max_per_setter:
        errs.append(f"a setter contributes {worst} questions (max {cfg.max_per_setter})")
    E = bank.P[ordered].sum(axis=0)
    dev = np.abs(E - bank.target)
    if dev.max() > cfg.max_spread / 2:
        errs.append(f"expected-score deviation {dev.max():.3f} exceeds {cfg.max_spread / 2}")
    return errs


def verify_exam(bank: Bank, papers: list[list[int]], cfg: GenConfig, approved_qids: set[int] | None = None) -> dict:
    """Exam-level independent verification. Returns a report; `valid` false on any violation."""
    errors = []
    for k, p in enumerate(papers):
        for e in verify_paper(bank, p, cfg):
            errors.append(f"paper {k}: {e}")
        if approved_qids is not None:
            bad = [int(bank.qids[i]) for i in p if int(bank.qids[i]) not in approved_qids]
            if bad:
                errors.append(f"paper {k}: unapproved questions {bad[:5]}")
    E = np.array([bank.P[p].sum(axis=0) for p in papers])
    spread = {f"{t:+.0f}": float(E[:, j].max() - E[:, j].min()) for j, t in enumerate(THETAS)}
    for th, s in spread.items():
        if s > cfg.max_spread + 1e-9:
            errors.append(f"expected-score spread at θ={th} is {s:.3f} > {cfg.max_spread}")
    M = np.zeros((len(papers), len(bank.qids)), dtype=np.int32)
    for k, p in enumerate(papers):
        M[k, p] = 1
    ov = M @ M.T
    np.fill_diagonal(ov, 0)
    max_ov = int(ov.max()) if len(papers) > 1 else 0
    if max_ov >= cfg.paper_size:
        errors.append("two papers are identical")
    usage = M.sum(axis=0)
    setter_max = max(max(Counter(bank.setter[p].tolist()).values()) for p in papers)
    return {
        "valid": not errors,
        "errors": errors[:50],
        "papers": len(papers),
        "expected_score_spread": spread,
        "expected_score_mean": {f"{t:+.0f}": float(E[:, j].mean()) for j, t in enumerate(THETAS)},
        "target": {f"{t:+.0f}": float(bank.target[j]) for j, t in enumerate(THETAS)},
        "max_pairwise_overlap": max_ov,
        "mean_pairwise_overlap": float(ov.sum() / max(1, len(papers) * (len(papers) - 1))),
        "distinct_papers": len({tuple(sorted(p)) for p in papers}),
        "item_usage": {"max": int(usage.max()), "mean_used": float(usage[usage > 0].mean()) if usage.any() else 0, "unused": int((usage == 0).sum())},
        "max_setter_in_paper": int(setter_max),
        "setter_exposure": {int(s): int(c) for s, c in Counter(np.concatenate([bank.setter[p] for p in papers]).tolist()).most_common()},
    }


def generate_exam(items: list[Item], centre_keys: list, seed: int, cfg: GenConfig | None = None):
    cfg = cfg or GenConfig()
    bank = Bank(items, cfg)
    gen = PaperGenerator(bank, len(centre_keys), seed)
    papers = [gen.generate_one(k) for k in centre_keys]
    report = verify_exam(bank, [p.items for p in papers], cfg, approved_qids={it.qid for it in items if it.approved})
    report["seed_commitment"] = None  # filled by caller
    report["usage_cap"] = gen.usage_cap
    report["config"] = cfg.__dict__
    if not report["valid"]:
        raise GenerationError("; ".join(report["errors"][:5]))
    return bank, papers, report


# ---------------------------------------------------------------------------
# Calibration uncertainty (audit P2-4). The hard constraint above uses the
# NOMINAL difficulties. This analysis asks how large the spread could really be
# given each item's difficulty standard error. Missing calibration data is never
# treated as precise: a conservative default SE is applied per status.
DEFAULT_SE = {"CALIBRATED": None, "SYNTHETIC": 0.15, "PROVISIONAL": 0.35, "UNCALIBRATED": 0.5}


def effective_se(status: str | None, se: float | None) -> tuple[float, bool]:
    """(se to use, imputed?)  An explicit SE is used only when present; otherwise the
    status default (UNCALIBRATED when unknown). CALIBRATED without an SE is inconsistent
    and is treated as UNCALIBRATED."""
    st = status or "UNCALIBRATED"
    if se is not None and se > 0:
        return float(se), False
    d = DEFAULT_SE.get(st) or DEFAULT_SE["UNCALIBRATED"]
    return d, True


def uncertainty_analysis(bank: "Bank", papers: list[list[int]], se: np.ndarray, statuses: list[str], imputed: np.ndarray,
                         n_draws: int = 200, seed: int = 0, limit: float = 0.5) -> dict:
    """First-order (delta-method) and Monte Carlo analysis of the expected-score spread
    when true difficulty b_i ~ N(b_hat_i, SE_i^2) independently.

    First order:  Var(E_p(theta)) ~= sum_i [P_i (1 - P_i)]^2 SE_i^2
    Monte Carlo:  draw b, recompute every paper's E_p(theta), take max - min per theta."""
    k = len(papers)
    M = np.zeros((k, len(bank.qids)), dtype=np.float32)
    for j, p in enumerate(papers):
        M[j, p] = 1.0
    used = M.sum(axis=0) > 0
    first = {}
    for t_i, th in enumerate(THETAS):
        P = p_correct(th, bank.b)
        w = (P * (1 - P)) ** 2 * se ** 2
        var = M @ w
        E = M @ P
        sd = np.sqrt(var)
        hi, lo = int(E.argmax()), int(E.argmin())
        # conservative: treat the two extreme papers as independent (shared items would only reduce this)
        ub = float(E[hi] - E[lo] + 1.645 * math.sqrt(var[hi] + var[lo]))
        first[f"{th:+.0f}"] = {"nominal_spread": float(E[hi] - E[lo]), "max_paper_sd": float(sd.max()), "spread_upper_95": ub}
    rng = np.random.default_rng(seed)
    spreads = np.zeros((n_draws, len(THETAS)))
    for d in range(n_draws):
        b = bank.b + rng.normal(0.0, 1.0, size=len(bank.b)) * se
        for t_i, th in enumerate(THETAS):
            E = M @ p_correct(th, b)
            spreads[d, t_i] = E.max() - E.min()
    worst = spreads.max(axis=1)
    counts = {}
    for st, u in zip(statuses, used):
        if u:
            counts[st] = counts.get(st, 0) + 1
    n_used = int(used.sum())
    calibrated = counts.get("CALIBRATED", 0)
    imputed_used = int((imputed & used).sum())
    mc = {
        "draws": n_draws,
        "mean_max_spread": float(worst.mean()),
        "p95_max_spread": float(np.percentile(worst, 95)),
        "max_max_spread": float(worst.max()),
        "prob_exceeds_limit": float((worst > limit).mean()),
        "per_theta_p95": {f"{th:+.0f}": float(np.percentile(spreads[:, i], 95)) for i, th in enumerate(THETAS)},
    }
    assured = calibrated == n_used and imputed_used == 0 and mc["p95_max_spread"] <= limit
    return {
        "model": "b_i ~ N(b_hat_i, SE_i^2), independent; first-order delta method + Monte Carlo",
        "first_order": first,
        "monte_carlo": mc,
        "calibration_coverage": {"items_used": n_used, "by_status": counts, "calibrated": calibrated, "synthetic": counts.get("SYNTHETIC", 0),
                                 "se_imputed": imputed_used, "calibrated_fraction": calibrated / n_used if n_used else 0.0},
        "fairness_assurance": "CALIBRATED_95" if assured else ("NOMINAL_ONLY_SYNTHETIC" if counts.get("SYNTHETIC", 0) == n_used else "NOMINAL_ONLY"),
        "note": "The 0.5 hard constraint is enforced on nominal difficulties. Assurance under uncertainty requires every used item to be "
                "CALIBRATED with a measured SE and the 95th-percentile spread to stay within the limit.",
    }
