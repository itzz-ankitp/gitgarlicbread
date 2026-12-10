"""Stage 2 and 3 of the RF chain, kept separate from detection (stage 1) and from
security interpretation (stage 4, rules.py):

  classification - WHAT kind of emission is this? (heuristic, or a Random Forest trained
                   on the reproducible dataset when a model file exists)
  anomaly        - is this unlike the baseline of this site? (Isolation Forest)

Neither says anything about intent or about examination content.
"""
from __future__ import annotations

import json
from pathlib import Path

import numpy as np

from ...config import get_settings
from .dsp import FEATURE_NAMES, PROCESSING_VERSION, feature_vector

CLASSES = ["CW_TONE", "NARROWBAND_FSK", "BURSTY_OOK", "ANALOG_FM", "WIDEBAND_OFDM", "CHIRP"]


def heuristic(d: dict) -> dict:
    bw, flat, duty = d["occupied_bw_hz"], d["spectral_flatness"], d.get("duty") or 1.0
    if bw >= 400e3 and flat > 0.5:
        lab = "WIDEBAND_OFDM"
    elif duty < 0.8:
        lab = "BURSTY_OOK"
    elif d["bins"] <= 4 and flat < 0.3:
        lab = "CW_TONE"
    elif bw >= 150e3:
        lab = "CHIRP" if flat > 0.3 else "ANALOG_FM"
    else:
        lab = "NARROWBAND_FSK"
    return {"label": lab, "method": "heuristic", "confidence": None}


def model_dir() -> Path:
    p = get_settings().data_dir / "cps_models"
    p.mkdir(parents=True, exist_ok=True)
    return p


class Classifier:
    def __init__(self, path: Path | None = None):
        self.model = None
        self.meta: dict = {}
        path = path or model_dir() / "rf_classifier.joblib"
        if path.exists():
            import joblib

            obj = joblib.load(path)
            if obj.get("processing_version") == PROCESSING_VERSION:
                self.model, self.meta = obj["model"], obj["meta"]

    def classify(self, d: dict) -> dict:
        if self.model is None:
            return heuristic(d)
        proba = self.model.predict_proba([feature_vector(d)])[0]
        k = int(np.argmax(proba))
        return {"label": str(self.model.classes_[k]), "method": f"random_forest ({self.meta.get('trained_on', '?')})",
                "confidence": round(float(proba[k]), 3)}


class AnomalyModel:
    """Isolation Forest over detection features from a baseline (learning) period."""

    def __init__(self, contamination: float = 0.02, seed: int = 7):
        self.model = None
        self.n = 0
        self.contamination = contamination
        self.seed = seed

    def fit(self, rows: list[list[float]]):
        from sklearn.ensemble import IsolationForest

        if len(rows) < 20:
            self.model = None
            return
        self.model = IsolationForest(n_estimators=100, contamination=self.contamination, random_state=self.seed).fit(np.array(rows))
        self.n = len(rows)

    def score(self, d: dict) -> dict:
        if self.model is None:
            return {"score": None, "anomalous": None, "model": "not trained (insufficient baseline)"}
        s = float(self.model.decision_function([feature_vector(d)])[0])
        return {"score": round(s, 4), "anomalous": s < 0, "model": f"isolation_forest (baseline n={self.n})"}


def save_model(model, meta: dict, path: Path | None = None) -> Path:
    import joblib

    path = path or model_dir() / "rf_classifier.joblib"
    joblib.dump({"model": model, "meta": meta, "processing_version": PROCESSING_VERSION, "features": FEATURE_NAMES}, path)
    path.with_suffix(".json").write_text(json.dumps(meta, indent=2))
    return path
