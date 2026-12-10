from __future__ import annotations

from collections import defaultdict, deque
from dataclasses import dataclass
from time import monotonic


@dataclass(frozen=True)
class BehaviorObservation:
    event_type: str
    details: dict[str, float | int | str]


class PoseMotionAnalyzer:
    """Reports coarse motion observations; head motion alone never adds risk points."""

    def __init__(self, window_seconds: float = 15.0, minimum_changes: int = 5):
        self.window_seconds = window_seconds
        self.minimum_changes = minimum_changes
        self.samples: dict[int, deque[tuple[float, float, float]]] = defaultdict(deque)
        self.hand_samples: dict[int, deque[tuple[float, float, float]]] = defaultdict(deque)
        self.last_emitted: dict[tuple[int, str], float] = {}

    def observe(self, track_id: int, keypoints: list[tuple[float, float]]) -> list[BehaviorObservation]:
        # COCO pose indices: nose=0, ears=3/4, shoulders=5/6. Low-quality poses are ignored.
        if len(keypoints) < 7 or any(keypoints[index] == (0.0, 0.0) for index in (0, 3, 4, 5, 6)):
            return []
        nose, left_ear, right_ear, left_shoulder, right_shoulder = (
            keypoints[0], keypoints[3], keypoints[4], keypoints[5], keypoints[6]
        )
        ear_width = max(abs(right_ear[0] - left_ear[0]), 1.0)
        shoulder_y = (left_shoulder[1] + right_shoulder[1]) / 2
        side_ratio = (nose[0] - (left_ear[0] + right_ear[0]) / 2) / ear_width
        down_ratio = (nose[1] - shoulder_y) / max(abs(shoulder_y), 1.0)
        now = monotonic()
        history = self.samples[track_id]
        history.append((now, side_ratio, down_ratio))
        while history and now - history[0][0] > self.window_seconds:
            history.popleft()
        shoulder_width = max(abs(right_shoulder[0] - left_shoulder[0]), 1.0)
        wrists = keypoints[9:11]
        hand_history = self.hand_samples[track_id]
        if len(keypoints) >= 11 and all(point != (0.0, 0.0) for point in wrists):
            hand_x = ((wrists[0][0] + wrists[1][0]) / 2 - (left_shoulder[0] + right_shoulder[0]) / 2) / shoulder_width
            hand_y = ((wrists[0][1] + wrists[1][1]) / 2 - shoulder_y) / shoulder_width
            hand_history.append((now, hand_x, hand_y))
        while hand_history and now - hand_history[0][0] > self.window_seconds:
            hand_history.popleft()
        if len(history) < self.minimum_changes:
            return []

        side_changes = sum(
            abs(history[index][1] - history[index - 1][1]) > 0.18
            for index in range(1, len(history))
        )
        down_changes = sum(
            abs(history[index][2] - history[index - 1][2]) > 0.08
            for index in range(1, len(history))
        )
        observations = []
        for event_type, changes in (
            ("repeated_head_side_motion_observation", side_changes),
            ("repeated_head_down_motion_observation", down_changes),
        ):
            last = self.last_emitted.get((track_id, event_type), 0.0)
            if changes >= self.minimum_changes and now - last >= self.window_seconds:
                self.last_emitted[(track_id, event_type)] = now
                observations.append(
                    BehaviorObservation(event_type, {"track_id": track_id, "changes_in_window": changes})
                )
        hand_changes = sum(
            abs(hand_history[index][1] - hand_history[index - 1][1])
            + abs(hand_history[index][2] - hand_history[index - 1][2]) > 0.2
            for index in range(1, len(hand_history))
        )
        if hand_changes >= self.minimum_changes:
            hand_event = "repeated_hand_motion_observation"
            last = self.last_emitted.get((track_id, hand_event), 0.0)
            if now - last >= self.window_seconds:
                self.last_emitted[(track_id, hand_event)] = now
                observations.append(
                    BehaviorObservation(hand_event, {"track_id": track_id, "changes_in_window": hand_changes})
                )
        return observations
