"""Normalisation and segmentation of suspected-leak text (typed, OCR'd, PDF)."""
from __future__ import annotations

import re
import unicodedata

QSTART = re.compile(r"^\s*(?:Q(?:uestion)?\s*\.?\s*)?\(?(\d{1,3})\s*[\).:\-]\s*([A-Za-z].*)$", re.I)
QLOOSE = re.compile(r"^\s*(?:Q(?:uestion)?\s*\.?\s*)?\(?(\d{1,3})\s*[\).:\-]\s*(.*)$", re.I)
OPTLINE = re.compile(r"^\s*(?:\(?([A-Da-d])\s*[\).:]|\(([A-Da-d])\))\s*(.*)$")
NUM = re.compile(r"-?\d+(?:\.\d+)?")


def normalise(s: str) -> str:
    s = unicodedata.normalize("NFKC", s)
    s = s.replace("’", "'").replace("‘", "'").replace("“", '"').replace("”", '"').replace("–", "-").replace("—", "-")
    s = s.lower()
    s = re.sub(r"[^\w\s\.\-\^%:/+=,?]", " ", s)
    return re.sub(r"\s+", " ", s).strip()


def numbers(s: str) -> set[str]:
    out = set()
    for m in NUM.findall(s):
        try:
            v = float(m)
        except ValueError:
            continue
        out.add(f"{v:g}")
    return out


def segment(text: str) -> list[dict]:
    """Split evidence text into candidate question blocks.

    Strategy (robust to OCR): numbered questions -> blank-line paragraphs ->
    question-mark sentences. Option lines (A)/(B)/... attach to the open block.
    Returns [{"index", "label", "text"}]."""
    lines = [ln.rstrip() for ln in text.replace("\r", "").split("\n")]
    blocks: list[dict] = []
    cur = None
    numbered = sum(1 for ln in lines if QSTART.match(ln)) >= 2
    if numbered:
        last_label = 0
        for ln in lines:
            m = QSTART.match(ln)
            if not m:
                # OCR glues "6." to a following digit ("6.9 volunteers"): accept
                # the loose form only when it continues the numbering sequence.
                ml = QLOOSE.match(ln)
                if ml and int(ml.group(1)) == last_label + 1:
                    m = ml
            if m and not OPTLINE.match(ln):
                last_label = int(m.group(1))
                if cur:
                    blocks.append(cur)
                cur = {"label": m.group(1), "parts": [m.group(2)]}
            elif ln.strip():
                if cur is None:
                    cur = {"label": "pre", "parts": []}
                om = OPTLINE.match(ln)
                cur["parts"].append(om.group(3) if om else ln.strip())
        if cur:
            blocks.append(cur)
    else:
        paras = [p for p in re.split(r"\n\s*\n", text) if p.strip()]
        if len(paras) <= 1:
            sents = re.split(r"(?<=\?)\s+", text)
            paras = [s for s in sents if s.strip()]
        blocks = [{"label": str(i + 1), "parts": [p.replace("\n", " ")]} for i, p in enumerate(paras)]
    out = []
    for i, b in enumerate(blocks):
        t = " ".join(x for x in b["parts"] if x).strip()
        if len(normalise(t)) < 25:  # headers, page numbers, stray OCR fragments
            continue
        out.append({"index": len(out), "label": b["label"], "text": t})
    return out
