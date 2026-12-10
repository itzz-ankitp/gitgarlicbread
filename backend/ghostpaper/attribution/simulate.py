"""Synthetic leak generator used by tests and the demonstration environment.

Implements the adversary model from the PS1 specification:
  * leaks of 20-90 questions,
  * drawn from up to 3 papers, or from setter memory, or fabricated,
  * up to 10% of words edited, up to 20% decoys,
  * optional reordering, OCR-style character noise and cropping.
"""
from __future__ import annotations

import random

from ..synthetic import GENERATORS
from .engine import Corpus

SYN = {"find": "determine", "what": "which", "many": "much", "is": "was", "the": "a", "of": "for", "at": "in",
       "records": "notes", "counts": "tallies", "observes": "notices", "uses": "applies", "has": "holds"}


def edit_words(text: str, frac: float, rng: random.Random) -> str:
    words = text.split()
    k = int(round(len(words) * frac))
    for i in rng.sample(range(len(words)), min(k, len(words))):
        w = words[i]
        lw = w.lower().strip(".,?")
        if lw in SYN:
            words[i] = SYN[lw]
        elif rng.random() < 0.5:
            words[i] = w[::-1] if len(w) > 3 else w + "s"
        else:
            words[i] = rng.choice(["certain", "given", "local", "small", "new"])
    return " ".join(words)


def ocr_noise(text: str, rate: float, rng: random.Random) -> str:
    conf = {"o": "0", "l": "1", "e": "c", "a": "o", "i": "l", "s": "5", "m": "rn", "g": "q"}
    out = []
    for ch in text:
        if ch in conf and rng.random() < rate:
            out.append(conf[ch])
        else:
            out.append(ch)
    return "".join(out)


def fabricated_question(rng: random.Random) -> str:
    (stem, opts, _), _b = rng.choice(GENERATORS)(rng)
    return stem + "\n" + "\n".join(f"({'ABCD'[i]}) {o}" for i, o in enumerate(opts))


def render(c: Corpus, qids: list[int]) -> list[str]:
    out = []
    for q in qids:
        d = c.docs[c.qid_index[q]]
        out.append(d.stem + "\n" + "\n".join(f"({'ABCD'[i]}) {o}" for i, o in enumerate(d.options)))
    return out


def make_leak(
    c: Corpus,
    *,
    paper_idxs: list[int] | None = None,
    n: int = 30,
    edit_frac: float = 0.0,
    decoy_frac: float = 0.0,
    fabricated: int = 0,
    reorder: bool = False,
    ocr: float = 0.0,
    setter: str | None = None,
    seed: int = 1,
) -> tuple[str, dict]:
    rng = random.Random(seed)
    truth = {"papers": [], "setter": setter}
    chosen: list[int] = []
    if setter is not None:
        pool = [d.qid for d in c.docs if d.setter == setter]
        chosen = rng.sample(pool, min(n, len(pool)))
    elif paper_idxs:
        per = [n // len(paper_idxs) + (1 if i < n % len(paper_idxs) else 0) for i in range(len(paper_idxs))]
        for k, cnt in zip(paper_idxs, per):
            p = c.papers[k]
            start = rng.randrange(0, max(1, len(p.qids) - cnt + 1))
            seg = p.qids[start : start + cnt]  # contiguous span = what a photographed page looks like
            chosen.extend(q for q in seg if q not in chosen)
            truth["papers"].append(p.paper_code)
    n_decoy = int(round(len(chosen) * decoy_frac))
    in_any = set(chosen)
    decoys = rng.sample([d.qid for d in c.docs if d.qid not in in_any], n_decoy) if n_decoy else []
    blocks = render(c, chosen) + render(c, decoys) + [fabricated_question(rng) for _ in range(fabricated)]
    if decoys or fabricated or reorder:
        if reorder:
            rng.shuffle(blocks)
        else:  # keep genuine items in order but interleave the rest
            genuine, extra = blocks[: len(chosen)], blocks[len(chosen) :]
            for e in extra:
                genuine.insert(rng.randrange(len(genuine) + 1), e)
            blocks = genuine
    if edit_frac:
        blocks = [edit_words(b, edit_frac, rng) if "\n" not in b else edit_words(b.split("\n")[0], edit_frac, rng) + "\n" + "\n".join(b.split("\n")[1:]) for b in blocks]
    text = "\n\n".join(f"{i + 1}. {b}" for i, b in enumerate(blocks))
    if ocr:
        text = ocr_noise(text, ocr, rng)
    truth.update({"genuine": len(chosen), "decoys": len(decoys), "fabricated": fabricated})
    return text, truth
