from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class ScoreConfig:
    phone_points: int = 40
    multiple_people_points: int = 20
    paper_points: int = 25
    medium_threshold: int = 30
    high_threshold: int = 60


class RiskScorer:
    """Accumulates review-priority points, never a probability or misconduct verdict."""

    def __init__(self, config: ScoreConfig):
        self.config = config
        self.score = 0

    def add(self, event_type: str) -> int:
        weights = {
            "mobile_phone_detected": self.config.phone_points,
            "multiple_people_detected": self.config.multiple_people_points,
            "unauthorized_paper_candidate": self.config.paper_points,
        }
        delta = max(0, weights.get(event_type, 0))
        self.score += delta
        return delta

    def category(self) -> str:
        if self.score >= self.config.high_threshold:
            return "high"
        if self.score >= self.config.medium_threshold:
            return "medium"
        return "low"
