"""Leak attribution under the PS1 adversary model (20-90 questions, up to 3
papers, setter memory, fabrication, <=10% word edits, <=20% decoys)."""
import io
import re

import pytest

from ghostpaper.attribution.engine import BankDoc, Corpus, PaperRef, analyze
from ghostpaper.attribution.simulate import make_leak, render
from ghostpaper.generation import Item, generate_exam
from ghostpaper.synthetic import build_bank

GUILT_WORDS = re.compile(r"\b(guilty|culprit|perpetrator|leaked by|is responsible|proved|proves that the centre)\b", re.I)


@pytest.fixture(scope="module")
def corpus():
    bank = build_bank()
    items = [Item(i + 1, q["topic"], q["setter"], q["b"]) for i, q in enumerate(bank)]
    b, papers, _ = generate_exam(items, list(range(500)), seed=99)
    docs = [BankDoc(i + 1, f"T{q['topic'] + 1:02d}", f"S{q['setter'] + 1:02d}", q["stem"], q["options"]) for i, q in enumerate(bank)]
    refs = [PaperRef(f"P{k:03d}", f"C{k + 1:03d}", k + 1, [int(b.qids[i]) for i in p.items]) for k, p in enumerate(papers)]
    return Corpus(docs, refs)


def no_accusation(r):
    assert not GUILT_WORDS.search(r["statement"]), r["statement"]
    assert any("not cryptographic proof" in x or "never an individual" in x or "not identify" in x for x in r["limitations"] + r["alternative_explanations"] + [r["statement"]])


def test_exact_complete_leak(corpus):
    text, _ = make_leak(corpus, paper_idxs=[3], n=90)
    r = analyze(corpus, text)
    assert r["classification"] == "STRONG_CORRELATION"
    assert r["sources"][0]["paper_code"] == "P003" and r["sources"][0]["items_explained"] == 90
    assert r["sources"][0]["order_kendall_tau"] > 0.95
    no_accusation(r)


def test_partial_leak_20_questions(corpus):
    text, _ = make_leak(corpus, paper_idxs=[120], n=20, seed=3)
    r = analyze(corpus, text)
    assert r["sources"] and r["sources"][0]["paper_code"] == "P120"
    assert r["classification"] in ("STRONG_CORRELATION", "PROBABLE_SOURCE")


def test_reordered_questions(corpus):
    text, _ = make_leak(corpus, paper_idxs=[77], n=40, reorder=True, seed=4)
    r = analyze(corpus, text)
    s = r["sources"][0]
    assert s["paper_code"] == "P077"
    assert s["order_kendall_tau"] < 0.5  # reported: order carries no support
    assert "reordered" in s["order_interpretation"] or "partially" in s["order_interpretation"]


def test_ocr_errors(corpus):
    text, _ = make_leak(corpus, paper_idxs=[200], n=30, ocr=0.05, seed=5)
    r = analyze(corpus, text)
    assert r["sources"][0]["paper_code"] == "P200"


def test_paraphrased_ten_percent_edits_with_decoys(corpus):
    text, truth = make_leak(corpus, paper_idxs=[310], n=40, edit_frac=0.1, decoy_frac=0.2, seed=6)
    r = analyze(corpus, text)
    assert r["sources"][0]["paper_code"] == "P310"
    assert r["summary"]["edited"] > 0
    assert r["uncertainty"] in ("MODERATE", "LOW")
    assert any(h["type"] == "UNEXPLAINED_BANK_ITEMS" for h in r["hypotheses"])  # decoys reported, not silently absorbed


def test_mixed_source_three_papers(corpus):
    text, truth = make_leak(corpus, paper_idxs=[11, 222, 433], n=60, edit_frac=0.1, decoy_frac=0.2, reorder=True, seed=7)
    r = analyze(corpus, text)
    found = {s["paper_code"] for s in r["sources"]}
    assert {"P011", "P222", "P433"} <= found
    assert r["uncertainty"] == "MODERATE"
    assert any("distinct centre papers" in c for c in r["conflicting_evidence"])


def test_fabricated_questions(corpus):
    text, _ = make_leak(corpus, n=0, fabricated=30, seed=8)
    r = analyze(corpus, text)
    assert r["classification"] == "FABRICATED_OR_UNVERIFIABLE"
    assert not r["sources"]
    assert "No centre can be implicated" in r["statement"]


def test_modified_questions_flagged_as_variants(corpus):
    """Real bank questions with their numbers changed: structurally identical but
    a different question - must not be counted as matches."""
    docs = corpus.docs[:30]
    blocks = []
    for k, d in enumerate(docs):
        stem = re.sub(r"\d+", lambda m: str(int(m.group()) + 7), d.stem)
        blocks.append(f"{k + 1}. {stem}\n(A) 1 (B) 2 (C) 3 (D) 4")
    r = analyze(corpus, "\n\n".join(blocks))
    assert r["summary"]["variants"] + r["summary"]["unmatched"] >= 25
    assert r["classification"] == "FABRICATED_OR_UNVERIFIABLE"


def test_setter_memory_leak(corpus):
    text, _ = make_leak(corpus, setter="S12", n=30, seed=9)
    r = analyze(corpus, text)
    assert not r["sources"] or r["sources"][0]["level"] != "STRONG_CORRELATION"
    hyp = [h for h in r["hypotheses"] if h["type"] == "SETTER_ORIGIN"]
    assert hyp and hyp[0]["setter"] == "S12"


def test_inconclusive_small_leak(corpus):
    text, _ = make_leak(corpus, paper_idxs=[50], n=3, seed=10)
    r = analyze(corpus, text)
    assert r["classification"] == "INSUFFICIENT_EVIDENCE"
    assert r["uncertainty"] == "HIGH"


def test_cropped_rotated_screenshot_via_ocr(corpus):
    """Render part of a paper to an image, crop the top line off, rotate and
    JPEG-compress it, then run real OCR."""
    from PIL import Image, ImageDraw, ImageFont

    from ghostpaper.services.investigations import ocr_image

    qids = corpus.papers[260].qids[:12]
    lines = []
    for i, block in enumerate(render(corpus, qids)):
        stem, *opts = block.split("\n")
        words, cur = stem.split(), ""
        first = True
        for w in words:
            if len(cur) + len(w) > 70:
                lines.append((f"{i + 1}. " if first else "    ") + cur)
                first, cur = False, w
            else:
                cur = (cur + " " + w).strip()
        lines.append((f"{i + 1}. " if first else "    ") + cur)
        lines.append("    " + "  ".join(opts))
    font = ImageFont.truetype("/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf", 22)
    img = Image.new("RGB", (1300, 34 * len(lines) + 40), "white")
    d = ImageDraw.Draw(img)
    for k, ln in enumerate(lines):
        d.text((20, 20 + 34 * k), ln, fill="black", font=font)
    img = img.crop((0, 60, img.width - 40, img.height))  # cropped screenshot
    img = img.rotate(3, expand=True, fillcolor="white")
    buf = io.BytesIO()
    img.save(buf, "JPEG", quality=55)
    text, meta = ocr_image(buf.getvalue())
    r = analyze(corpus, text)
    assert r["sources"] and r["sources"][0]["paper_code"] == "P260", (r["summary"], text[:300])
    assert r["summary"]["matched"] >= 8


def test_confirmed_provenance_requires_exact_artifact_hash(corpus):
    text, _ = make_leak(corpus, paper_idxs=[5], n=90)
    c2 = Corpus(corpus.docs, corpus.papers, {"ab" * 32: "canonical paper P005"})
    r = analyze(c2, text, evidence_sha256="ab" * 32)
    assert r["classification"] == "CONFIRMED_PROVENANCE"
    assert "does not identify who disclosed it" in r["statement"]
    r2 = analyze(c2, text, evidence_sha256="cd" * 32)
    assert r2["classification"] == "STRONG_CORRELATION"  # content alone never yields "confirmed"


def test_analysis_is_deterministic(corpus):
    text, _ = make_leak(corpus, paper_idxs=[9, 99], n=40, edit_frac=0.1, seed=11)
    a, b = analyze(corpus, text), analyze(corpus, text)
    assert a["classification"] == b["classification"] and a["sources"] == b["sources"] and a["summary"] == b["summary"]
