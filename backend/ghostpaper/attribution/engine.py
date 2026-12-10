"""Leak intelligence engine.

Pipeline
  1. Segment evidence into question blocks (text.py).
  2. Match each block against the question bank:
       char n-gram TF-IDF cosine (robust to OCR noise, cropping, edits)
     + RapidFuzz token-set similarity on the stem
     + numeric-fingerprint agreement (parameter values are highly identifying)
     -> per-block class EXACT / EDITED / WEAK / UNMATCHED.
  3. Correlate matched items with centre papers. Each paper contains ~3% of
     the bank, so under the null hypothesis "paper p is not a source" the
     number of leaked items found in p is ~Binomial(n, 0.03). We compute
     Bonferroni-adjusted tail probabilities and select sources greedily with
     "explaining away": once a paper is accepted, items it explains are
     removed before the next paper is tested (handles mixed-source leaks and
     the natural ~2.6-item overlap between papers).
  4. Test alternative hypotheses: setter-origin (author concentration),
     bank-level leak (items with no paper concentration), fabrication.
  5. Check order agreement (Kendall tau) with each source's printed order.
  6. Emit an uncertainty-aware report. Similarity is never presented as proof.

Evidence levels
  CONFIRMED_PROVENANCE   bit-identical to an artefact committed in a signed manifest
  STRONG_CORRELATION     adj. p < 1e-12 and >= 15 items explained
  PROBABLE_SOURCE        adj. p < 1e-6 and >= 5 items explained
  CANNOT_DISTINGUISH_GENUINE_SOURCE_FROM_PLANTED_ITEMS
                         a further paper's items are present, but nothing distinguishes a genuine
                         second source from questions deliberately planted to implicate that centre
                         (no contiguity, no order, minority share) - reported separately, never as a source
  INSUFFICIENT_EVIDENCE  matches exist but no source passes the thresholds
  FABRICATED_OR_UNVERIFIABLE  < 20% of blocks match any bank question
"""
from __future__ import annotations

import difflib
import math
from dataclasses import dataclass, field

import numpy as np
from rapidfuzz import fuzz
from scipy.stats import binom
from sklearn.feature_extraction.text import TfidfVectorizer

from .text import normalise, numbers, segment

ANALYZER_VERSION = "gp-attrib-2.0"

AMBIGUOUS = "CANNOT_DISTINGUISH_GENUINE_SOURCE_FROM_PLANTED_ITEMS"
LEVELS = ["CONFIRMED_PROVENANCE", "STRONG_CORRELATION", "PROBABLE_SOURCE", AMBIGUOUS, "INSUFFICIENT_EVIDENCE", "FABRICATED_OR_UNVERIFIABLE"]

DEFAULT_PARAMS = {
    "exact_threshold": 0.95,
    "edited_threshold": 0.80,
    "weak_threshold": 0.70,
    "min_numeric_agreement": 0.6,
    "weak_margin": 0.04,
    "strong_log10p": -12.0,
    "probable_log10p": -6.0,
    "min_items_strong": 15,
    "min_items_probable": 5,
    "max_sources": 4,
    "fabricated_fraction": 0.2,
    "setter_min_items": 8,
    "setter_share": 0.6,
    # Secondary sources (framing resistance, audit P2-5). A further paper is reported as a
    # probable source only with support beyond "these items are in that paper":
    "secondary_min_share": 0.25,  # ...a substantial share of the explained items (with >= secondary_min_items)
    "secondary_min_items": 10,
    "secondary_contiguity": 5,  # ...or a contiguous run of evidence blocks from that paper
    "secondary_order_tau": 0.6,  # ...or preservation of that paper's printed order
    "secondary_order_min_items": 6,
}


@dataclass
class BankDoc:
    qid: int
    topic: str
    setter: str
    stem: str
    options: list[str]

    @property
    def text(self) -> str:
        return self.stem + " " + " ".join(self.options)


@dataclass
class PaperRef:
    paper_code: str
    centre_code: str
    centre_id: int
    qids: list[int]  # printed order
    paper_hash: str = ""


@dataclass
class Corpus:
    docs: list[BankDoc]
    papers: list[PaperRef]
    artifacts: dict = field(default_factory=dict)  # sha256 hex -> description (signed manifest entries)

    def __post_init__(self):
        self.qid_index = {d.qid: i for i, d in enumerate(self.docs)}
        self.norm = [normalise(d.text) for d in self.docs]
        self.norm_stem = [normalise(d.stem) for d in self.docs]
        self.nums = [numbers(d.text) for d in self.docs]
        self.vec = TfidfVectorizer(analyzer="char_wb", ngram_range=(3, 5), sublinear_tf=True, min_df=1)
        self.X = self.vec.fit_transform(self.norm)
        # space-insensitive channel: OCR frequently drops or inserts spaces
        self.nospace = [_nospace(t) for t in self.norm]
        self.nospace_stem = [_nospace(t) for t in self.norm_stem]
        self.vec2 = TfidfVectorizer(analyzer="char", ngram_range=(4, 5), sublinear_tf=True, min_df=1)
        self.X2 = self.vec2.fit_transform(self.nospace)
        P = np.zeros((len(self.papers), len(self.docs)), dtype=np.int8)
        self.pos = []
        for k, p in enumerate(self.papers):
            pos = {}
            for j, q in enumerate(p.qids):
                if q in self.qid_index:
                    P[k, self.qid_index[q]] = 1
                    pos[q] = j
            self.pos.append(pos)
        self.P = P
        self.inclusion_rate = float(P.sum() / max(1, P.size)) if len(self.papers) else 0.03


def _nospace(s: str) -> str:
    return "".join(ch for ch in s if ch.isalnum() or ch in ".%")


def _match_block(c: Corpus, text: str, params: dict) -> dict:
    nt = normalise(text)
    ns = _nospace(nt)
    v = c.vec.transform([nt])
    sims = np.maximum((c.X @ v.T).toarray().ravel(), (c.X2 @ c.vec2.transform([ns]).T).toarray().ravel())
    top = np.argsort(-sims)[:8]
    bn = numbers(text)
    scored = []
    for i in top:
        stem_r = max(fuzz.partial_ratio(c.norm_stem[i], nt), fuzz.partial_ratio(c.nospace_stem[i], ns)) / 100.0
        dn = c.nums[i]
        num_agree = len(bn & dn) / len(dn | bn) if (dn or bn) else 1.0
        score = 0.5 * float(sims[i]) + 0.25 * stem_r + 0.25 * num_agree
        scored.append((score, int(i), float(sims[i]), stem_r, num_agree))
    scored.sort(reverse=True)
    best, second = scored[0], scored[1] if len(scored) > 1 else (0, -1, 0, 0, 0)
    s = best[0]
    margin = s - second[0]
    num_ok = best[4]
    if s >= params["exact_threshold"]:
        cls = "EXACT"
    elif s >= params["edited_threshold"] and num_ok >= params["min_numeric_agreement"]:
        cls = "EDITED"
    elif s >= params["weak_threshold"] and margin >= params["weak_margin"] and num_ok >= params["min_numeric_agreement"] - 0.1:
        cls = "WEAK"
    elif best[2] >= 0.55 and best[3] >= 0.8:
        # same template/structure as a bank item but the parameters differ:
        # altered or fabricated in the bank's style. Never counted as a match.
        cls = "VARIANT"
    else:
        cls = "UNMATCHED"
    d = c.docs[best[1]]
    out = {
        "class": cls,
        "score": round(s, 4),
        "margin": round(margin, 4),
        "features": {"tfidf_cosine": round(best[2], 4), "stem_similarity": round(best[3], 4), "numeric_agreement": round(best[4], 4)},
        "candidate_qid": d.qid if cls in ("EXACT", "EDITED", "WEAK") else None,
        "nearest_qid": d.qid,
        "topic": d.topic,
        "setter": d.setter,
    }
    if cls in ("EDITED", "WEAK", "VARIANT"):
        a, b = normalise(d.stem).split(), nt.split()
        sm = difflib.SequenceMatcher(a=a, b=b[: len(a) + 12])
        changes = []
        for op, i1, i2, j1, j2 in sm.get_opcodes():
            if op != "equal":
                changes.append({"op": op, "original": " ".join(a[i1:i2]), "evidence": " ".join(b[j1:j2])})
        out["word_edits"] = changes[:12]
        out["edit_ratio"] = round(1 - sm.ratio(), 3)
    return out


def _kendall_tau(order: list[int]) -> float | None:
    n = len(order)
    if n < 3:
        return None
    conc = disc = 0
    for i in range(n):
        for j in range(i + 1, n):
            if order[i] < order[j]:
                conc += 1
            elif order[i] > order[j]:
                disc += 1
    return (conc - disc) / max(1, conc + disc)


def _log10_sf(k: int, n: int, p: float) -> float:
    if k <= 0:
        return 0.0
    v = binom.logsf(k - 1, n, p)
    return float(v / math.log(10))


def analyze(c: Corpus, text: str, *, evidence_sha256: str | None = None, params: dict | None = None) -> dict:
    params = {**DEFAULT_PARAMS, **(params or {})}
    blocks = segment(text)
    matches = []
    for b in blocks:
        m = _match_block(c, b["text"], params)
        matches.append({**b, **m, "text": b["text"][:400]})

    matched = [m for m in matches if m["class"] in ("EXACT", "EDITED", "WEAK")]
    weights = {}
    for m in matched:
        w = 1.0 if m["class"] in ("EXACT", "EDITED") else 0.5
        weights[m["candidate_qid"]] = max(weights.get(m["candidate_qid"], 0), w)
    n_blocks = len(blocks)
    n_matched = len(matched)
    frac_matched = n_matched / n_blocks if n_blocks else 0.0

    # ---------------------------------------------------------- provenance
    provenance = None
    if evidence_sha256 and evidence_sha256 in c.artifacts:
        provenance = {"level": "CONFIRMED_PROVENANCE", "artifact": c.artifacts[evidence_sha256], "sha256": evidence_sha256}

    # ---------------------------------------------------------- source search
    strong_ids = [q for q, w in weights.items() if w >= 1.0]
    weak_ids = [q for q, w in weights.items() if w < 1.0]
    all_idx = np.array([c.qid_index[q] for q in weights], dtype=int)
    n_test = len(all_idx)
    p0 = c.inclusion_rate or 0.03
    m_papers = max(1, len(c.papers))
    remaining = set(weights)
    sources = []
    candidates_table = []
    if n_test and len(c.papers):
        counts_all = c.P[:, all_idx].sum(axis=1) if n_test else np.zeros(len(c.papers))
        order = np.argsort(-counts_all)[:10]
        for k in order:
            if counts_all[k] == 0:
                break
            candidates_table.append({"paper_code": c.papers[k].paper_code, "centre_code": c.papers[k].centre_code, "items_in_paper": int(counts_all[k])})
        for _ in range(params["max_sources"]):
            if not remaining:
                break
            idx = np.array([c.qid_index[q] for q in remaining], dtype=int)
            counts = c.P[:, idx].sum(axis=1)
            k = int(np.argmax(counts))
            kk = int(counts[k])
            n_rem = len(idx)
            log10p = _log10_sf(kk, n_rem, p0) + math.log10(m_papers)
            log10p = min(0.0, log10p)
            if kk < params["min_items_probable"] or log10p > params["probable_log10p"]:
                break
            explained = [q for q in remaining if c.P[k, c.qid_index[q]]]
            # order agreement among explained items, in evidence order
            ev_order = [m["candidate_qid"] for m in matched if m["candidate_qid"] in explained]
            seen = []
            for q in ev_order:
                if q not in seen:
                    seen.append(q)
            tau = _kendall_tau([c.pos[k][q] for q in seen])
            # contiguity: longest run of ADJACENT evidence blocks from this paper that also follow
            # the paper's printed order - what a copied page/excerpt looks like. Items scattered
            # into someone else's leak (planting) do not form such runs except by rare chance.
            pos_q = [(i, c.pos[k][m["candidate_qid"]]) for i, m in enumerate(matches) if m.get("candidate_qid") in explained]
            run = best_run = 1 if pos_q else 0
            for (a_, pa), (b_, pb) in zip(pos_q, pos_q[1:]):
                run = run + 1 if (b_ - a_ == 1 and pb > pa) else 1
                best_run = max(best_run, run)
            level = "STRONG_CORRELATION" if (log10p <= params["strong_log10p"] and kk >= params["min_items_strong"]) else "PROBABLE_SOURCE"
            others = np.delete(c.P[:, [c.qid_index[q] for q in explained]].sum(axis=1), k)
            paper = c.papers[k]
            sources.append({
                "paper_code": paper.paper_code,
                "centre_code": paper.centre_code,
                "centre_id": paper.centre_id,
                "level": level,
                "items_explained": kk,
                "items_tested": n_rem,
                "edited_items": sum(1 for m in matched if m["candidate_qid"] in explained and m["class"] != "EXACT"),
                "log10_p_adjusted": round(log10p, 2),
                "chance_explanation": f"Probability that an unrelated paper contains {kk} of these {n_rem} items by chance (Bonferroni over {m_papers} papers): 10^{log10p:.1f}",
                "order_kendall_tau": None if tau is None else round(tau, 3),
                "order_interpretation": (
                    "insufficient items to assess order" if tau is None else
                    "evidence preserves this paper's centre-specific question order" if tau > 0.8 else
                    "order partially consistent with this paper" if tau > 0.3 else
                    "evidence is reordered relative to this paper (order carries no support)"
                ),
                "next_best_paper_overlap": int(others.max()) if len(others) else 0,
                "coverage_of_paper": round(kk / len(paper.qids), 3),
                "selection_rank": len(sources) + 1,
                "contiguity_run": best_run,
            })
            remaining -= set(explained)

    # ---------------------------------------------------------- framing resistance (P2-5)
    # The primary source (most items) is judged on the statistics above. A FURTHER paper is
    # reported as a source only with independent support; otherwise it is ambiguous: a genuine
    # compilation and a deliberate plant of that centre's questions look identical.
    ambiguous_sources = []
    total_explained = sum(x["items_explained"] for x in sources) or 1
    kept = []
    for src in sources:
        src["share_of_explained"] = round(src["items_explained"] / total_explained, 3)
        if src["selection_rank"] == 1:
            src["secondary_support"] = None
            kept.append(src)
            continue
        support = []
        if src["contiguity_run"] >= params["secondary_contiguity"]:
            support.append(f"{src['contiguity_run']} of its items appear as a contiguous run of evidence blocks (an excerpt, not scattered insertions)")
        if src["order_kendall_tau"] is not None and src["order_kendall_tau"] >= params["secondary_order_tau"] and src["items_explained"] >= params["secondary_order_min_items"]:
            support.append(f"its items preserve this paper's printed order (Kendall tau {src['order_kendall_tau']})")
        if src["share_of_explained"] >= params["secondary_min_share"] and src["items_explained"] >= params["secondary_min_items"]:
            support.append(f"it accounts for {src['share_of_explained']:.0%} of the attributed items")
        if support:
            src["secondary_support"] = support
            kept.append(src)
        else:
            src["level"] = AMBIGUOUS
            src["secondary_support"] = []
            src["assessment"] = (f"{src['items_explained']} items of paper {src['paper_code']} are present, but they are scattered, not in that paper's order "
                                 f"and only {src['share_of_explained']:.0%} of the attributed items. A genuine second source cannot be distinguished from "
                                 "questions deliberately inserted to implicate this centre. Not reported as a source; independent evidence (unlock logs, "
                                 "release timing, device-state alerts) is required.")
            ambiguous_sources.append(src)
    sources = kept
    # present strongest evidence first (selection order is an artefact of the greedy search)
    sources.sort(key=lambda x: (x["level"] != "STRONG_CORRELATION", x["log10_p_adjusted"]))
    explained_all = set(weights) - remaining
    # ---------------------------------------------------------- alternative hypotheses
    hypotheses = []
    if len(weights) >= params["setter_min_items"]:
        from collections import Counter

        sc = Counter(c.docs[c.qid_index[q]].setter for q in weights)
        top_setter, top_n = sc.most_common(1)[0]
        share = top_n / len(weights)
        n_setters = len({d.setter for d in c.docs}) or 40
        log10p_set = min(0.0, _log10_sf(top_n, len(weights), 1 / n_setters) + math.log10(n_setters))
        if share >= params["setter_share"] and log10p_set <= params["probable_log10p"]:
            # do these items concentrate in any paper? if not -> bank-level / setter-memory leak
            setter_items = [q for q in weights if c.docs[c.qid_index[q]].setter == top_setter]
            idx = [c.qid_index[q] for q in setter_items]
            max_in_paper = int(c.P[:, idx].sum(axis=1).max()) if len(c.papers) else 0
            hypotheses.append({
                "type": "SETTER_ORIGIN",
                "setter": top_setter,
                "items": top_n,
                "share": round(share, 3),
                "log10_p_adjusted": round(log10p_set, 2),
                "max_items_in_any_single_paper": max_in_paper,
                "statement": (
                    f"{top_n} of {len(weights)} matched items ({share:.0%}) were authored by setter {top_setter}; "
                    f"no single centre paper contains more than {max_in_paper} of them. This pattern is consistent with "
                    "disclosure from the question-authoring stage (setter memory/notes, or bank access), not from a released centre paper."
                ),
            })
    if ambiguous_sources:
        hypotheses.append({
            "type": "POSSIBLE_PLANTED_ITEMS",
            "papers": [a["paper_code"] for a in ambiguous_sources],
            "statement": "Minority sets of items from " + ", ".join(f"{a['paper_code']} ({a['items_explained']})" for a in ambiguous_sources)
                         + " are present without contiguity or order support. This is equally consistent with a multi-source compilation and with "
                           "a deliberate attempt to implicate those centres; no conclusion is drawn about them.",
        })
    unexplained = sorted(remaining)
    if unexplained and sources:
        hypotheses.append({
            "type": "UNEXPLAINED_BANK_ITEMS",
            "items": len(unexplained),
            "statement": f"{len(unexplained)} matched bank items are not explained by the identified source paper(s). They may be decoys drawn from the bank, items remembered from another stage, or a further source below the detection threshold.",
        })

    # ---------------------------------------------------------- overall classification
    if provenance:
        overall = "CONFIRMED_PROVENANCE"
    elif n_blocks == 0 or frac_matched < params["fabricated_fraction"]:
        overall = "FABRICATED_OR_UNVERIFIABLE"
    elif any(s["level"] == "STRONG_CORRELATION" for s in sources):
        overall = "STRONG_CORRELATION"
    elif sources or any(h["type"] == "SETTER_ORIGIN" for h in hypotheses):
        overall = "PROBABLE_SOURCE"
    else:
        overall = "INSUFFICIENT_EVIDENCE"

    unmatched = [m for m in matches if m["class"] == "UNMATCHED"]
    variants = [m for m in matches if m["class"] == "VARIANT"]
    conflicting, alternatives, missing, limitations = [], [], [], []
    if len(sources) > 1:
        conflicting.append(f"Content correlates with {len(sources)} distinct centre papers ({', '.join(s['paper_code'] for s in sources)}): mixed-source compilation, collusion between centres, or an upstream leak.")
    if unmatched:
        conflicting.append(f"{len(unmatched)} of {n_blocks} blocks ({len(unmatched) / max(1, n_blocks):.0%}) match no bank question - fabricated content, decoys, or OCR failure.")
    if variants:
        conflicting.append(f"{len(variants)} blocks follow the structure of bank questions but with different values - altered or fabricated in the style of the bank. They are excluded from attribution.")
    for s in sources:
        if s["order_kendall_tau"] is not None and s["order_kendall_tau"] < 0.3:
            conflicting.append(f"Question order does not follow {s['paper_code']}'s printed order; the material may have been reorganised or compiled from notes.")
        if s["edited_items"]:
            conflicting.append(f"{s['edited_items']} items attributed to {s['paper_code']} were altered relative to the original wording.")
    alternatives += [
        "A person with access before release (setter, reviewer, administrator, or anyone with bank access) could reproduce bank questions without any centre being involved.",
        "Candidates may reconstruct questions from memory after the examination; post-exam circulation is not a pre-release leak.",
        "Content correlation identifies a source PAPER, never an individual. The paper was available to everyone present at the centre after release.",
    ]
    if sources:
        alternatives.append("An adversary who obtained one centre's paper could deliberately frame another centre by mixing in its questions; check device unlock logs and release timing.")
    alternatives.append("Content provenance is not responsibility: no individual is ever identified by question similarity alone.")
    missing += [
        "Time of first circulation of the evidence (needed to separate pre-release from post-release disclosure).",
        "Chain of custody of the evidence prior to submission.",
        "Centre terminal unlock logs and invigilator records for the identified centre(s).",
    ]
    limitations += [
        "Similarity scores are heuristic; they are not cryptographic proof and do not establish intent or identity.",
        "Heavy paraphrasing (well beyond ~10% word edits) or translation can defeat lexical matching.",
        "Statistical tests assume papers include items roughly independently (~3% inclusion); exposure control makes this approximately true.",
        "OCR errors may cause blocks to be split, merged or missed.",
    ]
    if overall == "FABRICATED_OR_UNVERIFIABLE":
        statement = "The submitted material could not be linked to the question bank. It is either fabricated, unrelated, or too degraded to verify. No centre can be implicated."
    elif overall == "CONFIRMED_PROVENANCE":
        statement = f"The file is bit-identical to an artefact recorded in a signed assignment manifest ({provenance['artifact']}). This proves the file is an authentic copy of that paper; it does not identify who disclosed it."
    elif sources:
        lead = sources[0]
        word = "strongly correlates with" if lead["level"] == "STRONG_CORRELATION" else "probably originates from"
        statement = (f"The evidence {word} paper {lead['paper_code']} assigned to centre {lead['centre_code']} "
                     f"({lead['items_explained']} items; chance probability 10^{lead['log10_p_adjusted']}). "
                     "This is statistical content correlation, not cryptographic proof, and it does not identify an individual.")
        if len(sources) > 1:
            statement += f" Additional source paper(s): {', '.join(s['paper_code'] for s in sources[1:])}."
    elif hypotheses and hypotheses[0]["type"] == "SETTER_ORIGIN":
        statement = hypotheses[0]["statement"]
    else:
        statement = "Some questions match the bank, but no centre paper is implicated beyond chance. Insufficient evidence for attribution."

    uncertainty = "LOW" if overall in ("CONFIRMED_PROVENANCE", "STRONG_CORRELATION") and len(sources) <= 1 and not unmatched and not variants else (
        "MODERATE" if overall in ("STRONG_CORRELATION", "PROBABLE_SOURCE") else "HIGH")

    return {
        "analyzer_version": ANALYZER_VERSION,
        "params": params,
        "classification": overall,
        "uncertainty": uncertainty,
        "statement": statement,
        "provenance": provenance,
        "summary": {
            "blocks": n_blocks,
            "matched": n_matched,
            "exact": sum(1 for m in matches if m["class"] == "EXACT"),
            "edited": sum(1 for m in matches if m["class"] == "EDITED"),
            "weak": sum(1 for m in matches if m["class"] == "WEAK"),
            "unmatched": len(unmatched),
            "variants": len(variants),
            "distinct_bank_items": len(weights),
            "explained_by_sources": len(explained_all),
            "matched_fraction": round(frac_matched, 3),
        },
        "sources": sources,
        "ambiguous_sources": ambiguous_sources,
        "candidate_papers": candidates_table,
        "hypotheses": hypotheses,
        "conflicting_evidence": conflicting,
        "alternative_explanations": alternatives,
        "missing_evidence": missing,
        "limitations": limitations,
        "blocks": matches,
        "strong_ids": len(strong_ids),
        "weak_ids": len(weak_ids),
    }
