# Leak intelligence and attribution

## Why distinct papers make attribution possible
Each centre's paper is a different Rasch-equated selection: 9 of ~300 items per topic. Measured on the 500-paper demo exam, two papers share **2.6 items on average and at most 11**. Any 20 items from one paper therefore form a fingerprint that no other paper reproduces by chance. There are no visible watermarks, and the papers are interchangeable in difficulty (spread 0.24 against a 0.5 limit), so candidates aren't disadvantaged.

Considered and rejected: per-centre textual variants of the same question. They're fragile to edits and paraphrase, they raise fairness questions, and they are visible to a careful adversary.

## Pipeline
1. **Ingest:** the original is stored write-once under its SHA-256. Text and JSON are decoded; PDF goes through `pypdf`; images go through EXIF orientation, projection-profile **deskew**, RapidOCR, then line regrouping. Derived text is stored separately with tool, parameters and hash.
2. **Segment:** numbered questions, tolerant of OCR gluing such as `6.9volunteers`; otherwise paragraphs or sentences ending in "?".
3. **Match each block:** score = 0.5·TF-IDF cosine (max of a word-boundary char 3–5-gram channel and a **space-insensitive** 4–5-gram channel) + 0.25·stem partial ratio + 0.25·numeric-fingerprint agreement.
   - EXACT ≥ 0.95 · EDITED ≥ 0.80 with numbers agreeing ≥ 60% · WEAK ≥ 0.70 with a margin over the runner-up
   - **VARIANT:** same structure as a bank item but different values, meaning altered or fabricated content in the bank's style. It is **excluded** from attribution.
   - UNMATCHED: everything else.
4. **Correlate with papers.** Under the null hypothesis "paper *p* is not a source", the number of matched items in *p* is ~Binomial(n, 0.03) (exposure control keeps inclusion near-uniform). The tail probability is Bonferroni-adjusted over the 500 papers.
5. **Explain away (mixed sources).** Greedily accept the best paper if its adjusted p < 10⁻⁶ with ≥ 5 items, remove the items it explains, and repeat (up to 4). This separates genuine second and third sources from the ordinary 2–11-item overlap with the first source.
6. **Alternative hypotheses.** *Setter origin:* ≥ 60% of the items come from one author, with significance, and no paper concentrates them; that suggests the leak came from the authoring stage, not a centre. *Unexplained bank items:* decoys or further sources.
7. **Order evidence.** Kendall τ between the evidence order and the source's centre-specific printed order is reported as supporting or not, never as decisive.
8. **Provenance.** If the evidence file's SHA-256 equals a `paper_hash` committed in the signed manifest, the level is CONFIRMED_PROVENANCE. That shows the file is an authentic copy; it does not show who disclosed it.
9. **Release context.** For each implicated centre the report adds token channel, fetch time and synchronised unlock events.
10. **Sign and store** the report (Ed25519, attribution key). *Reproduce* re-runs from the preserved original and compares the results.

## Levels and wording
| Level | Criterion | Wording used |
|---|---|---|
| CONFIRMED_PROVENANCE | hash equality with a manifest artefact | "bit-identical… does not identify who disclosed it" |
| STRONG_CORRELATION | adj. p < 10⁻¹² and ≥ 15 items | "strongly correlates with paper X… statistical, not cryptographic proof" |
| PROBABLE_SOURCE | adj. p < 10⁻⁶ (or a setter-origin pattern) | "probably originates from…" |
| INSUFFICIENT_EVIDENCE | matches, but nothing beyond chance | "no centre paper is implicated beyond chance" |
| FABRICATED_OR_UNVERIFIABLE | < 20% of blocks match the bank | "No centre can be implicated." |

Every report lists conflicting evidence, alternative explanations (bank-level insiders, post-exam recall, framing by mixing), missing evidence (time of first circulation, chain of custody, unlock logs) and limitations. Reports never name a person. A test (`no_accusation`) checks the statement text for accusatory wording.

## Measured behaviour (synthetic bank, 500 papers)
| Scenario (PS1 adversary model) | Result |
|---|---|
| Exact 90-question leak | STRONG, correct paper, τ = 1.0, p ≈ 10⁻¹³⁴ |
| Partial 20 questions | STRONG, correct paper, p ≈ 10⁻²⁸ |
| 10% word edits + 20% decoys | correct paper; decoys reported as unexplained |
| Reordered | correct paper; τ ≈ 0 reported as "order carries no support" |
| OCR noise 5% / real OCR of a cropped, rotated JPEG screenshot | correct paper |
| 3-paper mix + edits + decoys + reorder | all three papers identified; uncertainty MODERATE |
| Setter memory (30 items, one author) | SETTER_ORIGIN hypothesis; no centre implicated |
| 30 fabricated questions in bank style | FABRICATED_OR_UNVERIFIABLE (21 flagged as VARIANT) |
| 3 questions only | INSUFFICIENT_EVIDENCE, uncertainty HIGH |

## Limitations
Heavy paraphrase or translation beyond ~10% edits defeats lexical matching (a semantic-embedding channel would be the next step). OCR can drop lines; the report says so. The independence approximation behind the p-values is conservative but not exact.
