from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path


@dataclass(frozen=True)
class Settings:
    database_path: Path
    yolo_model: str
    pose_model: str
    confidence_threshold: float
    risk_medium: int
    risk_high: int
    phone_points: int
    multiple_people_points: int
    paper_points: int
    llm_api_key: str
    llm_model: str
    llm_base_url: str
    api_access_token: str
    event_cooldown_seconds: int
    default_student_id: str
    default_exam_id: str


def get_settings() -> Settings:
    return Settings(
        database_path=Path(os.getenv("DATABASE_PATH", "data/proctoring.db")),
        yolo_model=os.getenv("YOLO_MODEL", "yolov8n.pt"),
        pose_model=os.getenv("POSE_MODEL", "yolov8n-pose.pt"),
        confidence_threshold=float(os.getenv("DETECTION_CONFIDENCE", "0.45")),
        risk_medium=int(os.getenv("RISK_MEDIUM_THRESHOLD", "30")),
        risk_high=int(os.getenv("RISK_HIGH_THRESHOLD", "60")),
        phone_points=int(os.getenv("RISK_PHONE_POINTS", "40")),
        multiple_people_points=int(os.getenv("RISK_MULTIPLE_PEOPLE_POINTS", "20")),
        paper_points=int(os.getenv("RISK_PAPER_POINTS", "25")),
        llm_api_key=os.getenv("NVIDIA_API_KEY", ""),
        llm_model=os.getenv("NVIDIA_MODEL_ID", "nvidia/nemotron-3-ultra-550b-a55b"),
        llm_base_url=os.getenv(
            "LLM_BASE_URL", "https://integrate.api.nvidia.com/v1/chat/completions"
        ),
        api_access_token=os.getenv("API_ACCESS_TOKEN", ""),
        event_cooldown_seconds=int(os.getenv("EVENT_COOLDOWN_SECONDS", "30")),
        default_student_id=os.getenv("DEFAULT_STUDENT_ID", "UNASSIGNED"),
        default_exam_id=os.getenv("DEFAULT_EXAM_ID", "DEMO"),
    )
