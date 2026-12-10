from __future__ import annotations

from contextlib import asynccontextmanager
import hmac
import sqlite3
from typing import Literal

from fastapi import FastAPI, HTTPException, Query
from fastapi.responses import JSONResponse, Response
from pydantic import BaseModel, Field
from dotenv import load_dotenv

from . import db
from .camera import CameraManager
from .config import get_settings
from .llm import summarize_events
from .reports import csv_bytes, pdf_bytes, report_text

load_dotenv()
settings = get_settings()
db.initialize(settings.database_path)
cameras = CameraManager(settings)


@asynccontextmanager
async def lifespan(_: FastAPI):
    yield
    cameras.stop_all()


app = FastAPI(title="Examination Monitoring API", version="1.0.0", lifespan=lifespan)


@app.middleware("http")
async def require_dashboard_token(request, call_next):
    if request.url.path == "/health":
        return await call_next(request)
    token = settings.api_access_token
    if not token:
        return JSONResponse(status_code=503, content={"detail": "Set API_ACCESS_TOKEN before using protected endpoints"})
    provided = request.headers.get("authorization", "")
    if not provided.startswith("Bearer ") or not hmac.compare_digest(provided[7:], token):
        return JSONResponse(status_code=401, content={"detail": "Authentication required"})
    return await call_next(request)


class CameraStart(BaseModel):
    source: str = Field(default="0", description="Webcam index or video file/RTSP URL")
    student_id: str | None = None
    exam_id: str | None = None


class CameraRegistration(BaseModel):
    camera_id: str = Field(min_length=1, max_length=80)
    name: str = Field(min_length=1, max_length=120)
    source: str = Field(min_length=1, max_length=2048)
    location: str = Field(default="", max_length=200)
    notes: str = Field(default="", max_length=1000)
    enabled: bool = True


class VerificationUpdate(BaseModel):
    status: Literal["confirmed", "dismissed", "pending"]


@app.get("/health")
def health() -> dict[str, str]:
    return {"status": "ok", "llm": "configured" if settings.llm_api_key and settings.llm_model else "fallback"}


@app.get("/api/cameras")
def camera_status() -> list[dict]:
    return cameras.list_status()


@app.get("/api/admin/cameras")
def registered_cameras() -> list[dict]:
    return db.list_cameras(settings.database_path)


@app.post("/api/admin/cameras", status_code=201)
def register_camera(body: CameraRegistration) -> dict:
    try:
        return db.create_camera(
            settings.database_path,
            body.camera_id.strip(),
            body.name.strip(),
            body.source.strip(),
            body.location.strip(),
            body.notes.strip(),
        )
    except sqlite3.IntegrityError as error:
        raise HTTPException(status_code=409, detail="Camera ID is already registered") from error


@app.put("/api/admin/cameras/{camera_id}")
def edit_registered_camera(camera_id: str, body: CameraRegistration) -> dict:
    if camera_id != body.camera_id:
        raise HTTPException(status_code=400, detail="Path camera ID must match request body")
    if not db.update_camera(
        settings.database_path,
        camera_id,
        body.name.strip(),
        body.source.strip(),
        body.location.strip(),
        body.notes.strip(),
        body.enabled,
    ):
        raise HTTPException(status_code=404, detail="Registered camera not found")
    return db.get_camera(settings.database_path, camera_id) or {}


@app.delete("/api/admin/cameras/{camera_id}")
def remove_registered_camera(camera_id: str) -> dict[str, bool]:
    session = cameras.sessions.get(camera_id)
    if session and session.running:
        raise HTTPException(status_code=409, detail="Stop the active camera before removing it")
    if not db.delete_camera(settings.database_path, camera_id):
        raise HTTPException(status_code=404, detail="Registered camera not found")
    return {"deleted": True}


@app.post("/api/cameras/{camera_id}/start")
def start_camera(camera_id: str, body: CameraStart) -> dict:
    session = cameras.start(
        camera_id,
        body.source,
        body.student_id or settings.default_student_id,
        body.exam_id or settings.default_exam_id,
    )
    return {"camera_id": session.camera_id, "status": session.status, "source": session.source}


@app.post("/api/cameras/{camera_id}/stop")
def stop_camera(camera_id: str) -> dict[str, bool]:
    if not cameras.stop(camera_id):
        raise HTTPException(status_code=404, detail="Camera session not found")
    return {"stopped": True}


@app.get("/api/cameras/{camera_id}/frame.jpg")
def camera_frame(camera_id: str) -> Response:
    session = cameras.sessions.get(camera_id)
    if not session or not session.latest_frame:
        raise HTTPException(status_code=404, detail="No camera frame available")
    return Response(content=session.latest_frame, media_type="image/jpeg", headers={"Cache-Control": "no-store"})


@app.get("/api/events")
def events(limit: int = Query(default=100, ge=1, le=1000)) -> list[dict]:
    return db.list_events(settings.database_path, limit)


@app.post("/api/events/{event_id}/verification")
def verify_event(event_id: int, body: VerificationUpdate) -> dict[str, str]:
    if not db.set_verification(settings.database_path, event_id, body.status):
        raise HTTPException(status_code=404, detail="Event not found")
    return {"status": body.status}


@app.get("/api/summary")
def monitoring_summary() -> dict:
    return db.summary(settings.database_path)


def _report_data() -> tuple[list[dict], str, str, str]:
    all_events = list(reversed(db.list_events(settings.database_path, 1000)))
    exam_id = all_events[-1]["exam_id"] if all_events else settings.default_exam_id
    student_id = all_events[-1]["student_id"] if all_events else settings.default_student_id
    selected = [
        event for event in all_events
        if event["exam_id"] == exam_id and event["student_id"] == student_id
    ]
    summary_text, _ = summarize_events(
        selected, settings.llm_api_key, settings.llm_model, settings.llm_base_url
    )
    return selected, exam_id, student_id, summary_text


@app.post("/api/reports/generate")
def generate_report() -> dict:
    selected, exam_id, student_id, summary_text = _report_data()
    duration = db.monitoring_duration_seconds(settings.database_path, student_id, exam_id)
    text = report_text(selected, exam_id, student_id, summary_text, duration)
    report_id = db.save_report(settings.database_path, student_id, exam_id, text, len(selected))
    return {"report_id": report_id, "exam_id": exam_id, "student_id": student_id, "event_count": len(selected), "summary": summary_text}


@app.get("/api/reports.csv")
def download_csv() -> Response:
    selected, _, _, _ = _report_data()
    return Response(csv_bytes(selected), media_type="text/csv", headers={"Content-Disposition": "attachment; filename=examination-events.csv"})


@app.get("/api/reports.pdf")
def download_pdf() -> Response:
    selected, exam_id, student_id, summary_text = _report_data()
    try:
        duration = db.monitoring_duration_seconds(settings.database_path, student_id, exam_id)
        content = pdf_bytes(report_text(selected, exam_id, student_id, summary_text, duration))
    except RuntimeError as error:
        raise HTTPException(status_code=501, detail=str(error)) from error
    return Response(content, media_type="application/pdf", headers={"Content-Disposition": "attachment; filename=examination-report.pdf"})
