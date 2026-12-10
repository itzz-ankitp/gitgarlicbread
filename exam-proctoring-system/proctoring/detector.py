from __future__ import annotations

from dataclasses import dataclass
from typing import Any


@dataclass
class FrameResult:
    frame: Any
    detections: list[dict[str, Any]]
    observations: list[dict[str, Any]]


class YoloDetector:
    """Ultralytics YOLOv8 detector with optional pose observations and ByteTrack IDs."""

    def __init__(self, model_path: str, pose_model_path: str, confidence: float, enable_pose: bool = True):
        try:
            from ultralytics import YOLO
        except ImportError as error:
            raise RuntimeError("Ultralytics is missing. Install requirements.txt to enable YOLO.") from error
        self.model = YOLO(model_path)
        self.pose_model = YOLO(pose_model_path) if enable_pose else None
        self.confidence = confidence

    def process(self, frame: Any) -> FrameResult:
        detection_results = self.model.track(
            frame, persist=True, tracker="bytetrack.yaml", conf=self.confidence, verbose=False
        )
        detections: list[dict[str, Any]] = []
        for result in detection_results:
            names = result.names
            boxes = result.boxes
            if boxes is None:
                continue
            for box in boxes:
                class_id = int(box.cls[0].item())
                confidence = float(box.conf[0].item())
                track_id = int(box.id[0].item()) if box.id is not None else None
                detections.append(
                    {
                        "label": str(names[class_id]).lower(),
                        "class_id": class_id,
                        "confidence": confidence,
                        "track_id": track_id,
                        "bbox": [float(value) for value in box.xyxy[0].tolist()],
                    }
                )
        annotated = detection_results[0].plot() if detection_results else frame.copy()
        observations = self._pose_observations(frame)
        return FrameResult(annotated, detections, observations)

    def _pose_observations(self, frame: Any) -> list[dict[str, Any]]:
        if self.pose_model is None:
            return []
        from .behavior import PoseMotionAnalyzer

        if not hasattr(self, "pose_analyzer"):
            self.pose_analyzer = PoseMotionAnalyzer()
        observations = []
        for result in self.pose_model.track(
            frame, persist=True, tracker="bytetrack.yaml", conf=self.confidence, verbose=False
        ):
            if result.keypoints is None or result.boxes is None:
                continue
            xy = result.keypoints.xy.cpu().tolist()
            track_ids = result.boxes.id
            if track_ids is None:
                continue
            for track_id, points in zip(track_ids.int().cpu().tolist(), xy):
                found = self.pose_analyzer.observe(
                    int(track_id), [(float(point[0]), float(point[1])) for point in points]
                )
                observations.extend(
                    {"event_type": item.event_type, "details": item.details, "confidence": None}
                    for item in found
                )
        return observations
