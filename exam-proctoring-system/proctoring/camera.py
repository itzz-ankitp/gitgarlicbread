from __future__ import annotations

import threading
import time
from dataclasses import dataclass, field
from typing import Any

from . import db
from .config import Settings
from .detector import YoloDetector
from .scoring import RiskScorer, ScoreConfig


@dataclass
class CameraSession:
    camera_id: str
    source: str
    student_id: str
    exam_id: str
    running: bool = False
    status: str = "starting"
    last_error: str = ""
    latest_frame: bytes | None = None
    detections: list[dict[str, Any]] = field(default_factory=list)
    risk_score: int = 0
    risk_category: str = "low"
    frames_processed: int = 0
    thread: threading.Thread | None = None
    capture: Any = None
    database_session_id: int | None = None
    lock: threading.Lock = field(default_factory=threading.Lock)


class CameraManager:
    def __init__(self, settings: Settings):
        self.settings = settings
        self.sessions: dict[str, CameraSession] = {}
        self.lock = threading.Lock()

    def start(self, camera_id: str, source: str, student_id: str, exam_id: str) -> CameraSession:
        with self.lock:
            existing = self.sessions.get(camera_id)
            if existing and existing.running:
                return existing
            session = CameraSession(camera_id, source, student_id, exam_id, running=True)
            session.database_session_id = db.open_camera_session(
                self.settings.database_path, student_id, exam_id, camera_id, source
            )
            self.sessions[camera_id] = session
        session.thread = threading.Thread(target=self._run, args=(session,), daemon=True)
        session.thread.start()
        return session

    def stop(self, camera_id: str) -> bool:
        session = self.sessions.get(camera_id)
        if not session:
            return False
        session.running = False
        if session.thread:
            session.thread.join(timeout=3)
        session.status = "stopped"
        return True

    def stop_all(self) -> None:
        for camera_id in list(self.sessions):
            self.stop(camera_id)

    def _run(self, session: CameraSession) -> None:
        try:
            import cv2

            is_network_source = session.source.lower().startswith(("rtsp://", "http://", "https://"))
            is_file = not session.source.isdigit() and not is_network_source
            source: int | str = int(session.source) if not is_file else session.source
            session.capture = cv2.VideoCapture(source)
            if not session.capture.isOpened():
                raise RuntimeError(f"Unable to open video source: {session.source}")
            try:
                detector = YoloDetector(
                    self.settings.yolo_model,
                    self.settings.pose_model,
                    self.settings.confidence_threshold,
                )
            except RuntimeError as error:
                detector = None
                session.last_error = f"Live preview only; YOLO inference unavailable: {error}"
            scorer = RiskScorer(
                ScoreConfig(
                    phone_points=self.settings.phone_points,
                    multiple_people_points=self.settings.multiple_people_points,
                    paper_points=self.settings.paper_points,
                    medium_threshold=self.settings.risk_medium,
                    high_threshold=self.settings.risk_high,
                )
            )
            last_logged: dict[str, float] = {}
            last_person_seen: float | None = None
            scene_empty_logged = False
            session.status = "running" if detector else "preview_only_yolo_unavailable"
            while session.running:
                ok, frame = session.capture.read()
                if not ok:
                    if is_file:
                        session.status = "video_ended"
                        break
                    time.sleep(0.1)
                    continue
                if detector is None:
                    cv2.putText(
                        frame,
                        "LIVE PREVIEW - YOLO NOT AVAILABLE",
                        (16, 32),
                        cv2.FONT_HERSHEY_SIMPLEX,
                        0.7,
                        (0, 170, 255),
                        2,
                        cv2.LINE_AA,
                    )
                    ok, encoded = cv2.imencode(".jpg", frame)
                    if ok:
                        with session.lock:
                            session.latest_frame = encoded.tobytes()
                            session.detections = []
                            session.frames_processed += 1
                    continue

                result = detector.process(frame)
                people = sum(item["label"] == "person" for item in result.detections)
                candidates = []
                for detection in result.detections:
                    label = detection["label"]
                    if label in {"cell phone", "mobile phone", "mobile_phone"}:
                        candidates.append(("mobile_phone_detected", detection["confidence"], detection))
                    elif label in {"paper", "paper_sheet"}:
                        candidates.append(("unauthorized_paper_candidate", detection["confidence"], detection))
                    elif label == "book":
                        candidates.append(("book_detected_observation", detection["confidence"], detection))
                    elif label != "person":
                        safe_label = "".join(character if character.isalnum() else "_" for character in label)
                        candidates.append((f"object_{safe_label}_observation", detection["confidence"], detection))
                if people > 1:
                    candidates.append(("multiple_people_detected", None, {"person_count": people}))
                if people:
                    last_person_seen = time.monotonic()
                    scene_empty_logged = False
                elif last_person_seen and time.monotonic() - last_person_seen >= 5 and not scene_empty_logged:
                    candidates.append(("camera_scene_empty_observation", None, {}))
                    scene_empty_logged = True
                for observation in result.observations:
                    candidates.append((observation["event_type"], observation.get("confidence"), observation["details"]))
                now = time.monotonic()
                for event_type, confidence, details in candidates:
                    if now - last_logged.get(event_type, 0) < self.settings.event_cooldown_seconds:
                        continue
                    last_logged[event_type] = now
                    delta = scorer.add(event_type)
                    db.add_event(
                        self.settings.database_path,
                        student_id=session.student_id,
                        exam_id=session.exam_id,
                        camera_id=session.camera_id,
                        event_type=event_type,
                        confidence=confidence,
                        details=details,
                        score_delta=delta,
                        cumulative_risk=scorer.score,
                    )
                ok, encoded = cv2.imencode(".jpg", result.frame)
                if ok:
                    with session.lock:
                        session.latest_frame = encoded.tobytes()
                        session.detections = result.detections
                        session.frames_processed += 1
                        session.risk_score = scorer.score
                        session.risk_category = scorer.category()
        except Exception as error:  # Keep a camera failure visible to the dashboard/API.
            session.last_error = str(error)
            session.status = "error"
        finally:
            if session.capture is not None:
                session.capture.release()
            if session.database_session_id is not None:
                db.close_camera_session(self.settings.database_path, session.database_session_id)
            session.running = False

    def list_status(self) -> list[dict[str, Any]]:
        result = []
        with self.lock:
            sessions = list(self.sessions.values())
        for session in sessions:
            result.append(
                {
                    "camera_id": session.camera_id,
                    "source": session.source,
                    "student_id": session.student_id,
                    "exam_id": session.exam_id,
                    "running": session.running,
                    "status": session.status,
                    "last_error": session.last_error,
                    "detections": session.detections,
                    "risk_score": session.risk_score,
                    "risk_category": session.risk_category,
                    "frames_processed": session.frames_processed,
                }
            )
        return result
