from __future__ import annotations

import json
import sqlite3
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


def connect(database_path: Path | str) -> sqlite3.Connection:
    path = Path(database_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    connection = sqlite3.connect(path, timeout=10)
    connection.row_factory = sqlite3.Row
    connection.execute("PRAGMA foreign_keys = ON")
    return connection


def initialize(database_path: Path | str) -> None:
    with connect(database_path) as connection:
        connection.executescript(
            """
            CREATE TABLE IF NOT EXISTS students (
                student_id TEXT PRIMARY KEY,
                display_name TEXT NOT NULL DEFAULT '',
                created_at TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS examinations (
                exam_id TEXT PRIMARY KEY,
                title TEXT NOT NULL DEFAULT '',
                started_at TEXT NOT NULL,
                ended_at TEXT
            );
            CREATE TABLE IF NOT EXISTS detection_events (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                student_id TEXT NOT NULL,
                exam_id TEXT NOT NULL,
                camera_id TEXT NOT NULL,
                event_type TEXT NOT NULL,
                timestamp TEXT NOT NULL,
                confidence REAL,
                details_json TEXT NOT NULL DEFAULT '{}',
                FOREIGN KEY(student_id) REFERENCES students(student_id),
                FOREIGN KEY(exam_id) REFERENCES examinations(exam_id)
            );
            CREATE TABLE IF NOT EXISTS suspicious_activities (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                detection_event_id INTEGER NOT NULL UNIQUE,
                score_delta INTEGER NOT NULL,
                cumulative_risk INTEGER NOT NULL,
                verification_status TEXT NOT NULL DEFAULT 'pending'
                    CHECK(verification_status IN ('pending', 'confirmed', 'dismissed')),
                explanation TEXT NOT NULL DEFAULT '',
                FOREIGN KEY(detection_event_id) REFERENCES detection_events(id) ON DELETE CASCADE
            );
            CREATE TABLE IF NOT EXISTS incident_reports (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                student_id TEXT NOT NULL,
                exam_id TEXT NOT NULL,
                created_at TEXT NOT NULL,
                summary TEXT NOT NULL,
                event_count INTEGER NOT NULL,
                review_status TEXT NOT NULL DEFAULT 'pending',
                FOREIGN KEY(student_id) REFERENCES students(student_id),
                FOREIGN KEY(exam_id) REFERENCES examinations(exam_id)
            );
            CREATE TABLE IF NOT EXISTS camera_sessions (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                student_id TEXT NOT NULL,
                exam_id TEXT NOT NULL,
                camera_id TEXT NOT NULL,
                source TEXT NOT NULL,
                started_at TEXT NOT NULL,
                ended_at TEXT,
                FOREIGN KEY(student_id) REFERENCES students(student_id),
                FOREIGN KEY(exam_id) REFERENCES examinations(exam_id)
            );
            CREATE TABLE IF NOT EXISTS cameras (
                camera_id TEXT PRIMARY KEY,
                name TEXT NOT NULL,
                source TEXT NOT NULL,
                location TEXT NOT NULL DEFAULT '',
                notes TEXT NOT NULL DEFAULT '',
                enabled INTEGER NOT NULL DEFAULT 1 CHECK(enabled IN (0, 1)),
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_events_exam_time
                ON detection_events(exam_id, timestamp DESC);
            CREATE INDEX IF NOT EXISTS idx_events_student_time
                ON detection_events(student_id, timestamp DESC);
            """
        )


def create_camera(
    database_path: Path | str,
    camera_id: str,
    name: str,
    source: str,
    location: str = '',
    notes: str = '',
) -> dict[str, Any]:
    now = datetime.now(timezone.utc).isoformat()
    with connect(database_path) as connection:
        connection.execute(
            """INSERT INTO cameras
               (camera_id, name, source, location, notes, created_at, updated_at)
               VALUES (?, ?, ?, ?, ?, ?, ?)""",
            (camera_id, name, source, location, notes, now, now),
        )
    camera = get_camera(database_path, camera_id)
    if camera is None:
        raise RuntimeError('Camera insert did not persist')
    return camera


def list_cameras(database_path: Path | str) -> list[dict[str, Any]]:
    with connect(database_path) as connection:
        rows = connection.execute(
            'SELECT * FROM cameras ORDER BY name COLLATE NOCASE, camera_id'
        ).fetchall()
    return [dict(row) for row in rows]


def get_camera(database_path: Path | str, camera_id: str) -> dict[str, Any] | None:
    with connect(database_path) as connection:
        row = connection.execute(
            'SELECT * FROM cameras WHERE camera_id = ?', (camera_id,)
        ).fetchone()
    return dict(row) if row is not None else None


def update_camera(
    database_path: Path | str,
    camera_id: str,
    name: str,
    source: str,
    location: str = '',
    notes: str = '',
    enabled: bool = True,
) -> bool:
    with connect(database_path) as connection:
        cursor = connection.execute(
            """UPDATE cameras SET name = ?, source = ?, location = ?, notes = ?,
                      enabled = ?, updated_at = ? WHERE camera_id = ?""",
            (
                name,
                source,
                location,
                notes,
                int(enabled),
                datetime.now(timezone.utc).isoformat(),
                camera_id,
            ),
        )
        return cursor.rowcount > 0


def delete_camera(database_path: Path | str, camera_id: str) -> bool:
    with connect(database_path) as connection:
        cursor = connection.execute('DELETE FROM cameras WHERE camera_id = ?', (camera_id,))
        return cursor.rowcount > 0


def open_camera_session(
    database_path: Path | str,
    student_id: str,
    exam_id: str,
    camera_id: str,
    source: str,
) -> int:
    ensure_subjects(database_path, student_id, exam_id)
    with connect(database_path) as connection:
        cursor = connection.execute(
            """INSERT INTO camera_sessions(student_id, exam_id, camera_id, source, started_at)
               VALUES (?, ?, ?, ?, ?)""",
            (student_id, exam_id, camera_id, source, datetime.now(timezone.utc).isoformat()),
        )
        return int(cursor.lastrowid)


def close_camera_session(database_path: Path | str, session_id: int) -> None:
    with connect(database_path) as connection:
        connection.execute(
            "UPDATE camera_sessions SET ended_at = ? WHERE id = ? AND ended_at IS NULL",
            (datetime.now(timezone.utc).isoformat(), session_id),
        )


def monitoring_duration_seconds(
    database_path: Path | str, student_id: str, exam_id: str
) -> int:
    with connect(database_path) as connection:
        row = connection.execute(
            """SELECT MIN(started_at) AS first_start, MAX(COALESCE(ended_at, ?)) AS last_end
               FROM camera_sessions WHERE student_id = ? AND exam_id = ?""",
            (datetime.now(timezone.utc).isoformat(), student_id, exam_id),
        ).fetchone()
    if not row["first_start"] or not row["last_end"]:
        return 0
    start = datetime.fromisoformat(row["first_start"])
    end = datetime.fromisoformat(row["last_end"])
    return max(0, int((end - start).total_seconds()))


def ensure_subjects(database_path: Path | str, student_id: str, exam_id: str) -> None:
    now = datetime.now(timezone.utc).isoformat()
    with connect(database_path) as connection:
        connection.execute(
            "INSERT OR IGNORE INTO students(student_id, created_at) VALUES (?, ?)",
            (student_id, now),
        )
        connection.execute(
            "INSERT OR IGNORE INTO examinations(exam_id, started_at) VALUES (?, ?)",
            (exam_id, now),
        )


def add_event(
    database_path: Path | str,
    *,
    student_id: str,
    exam_id: str,
    camera_id: str,
    event_type: str,
    confidence: float | None,
    details: dict[str, Any],
    score_delta: int,
    cumulative_risk: int,
) -> int:
    ensure_subjects(database_path, student_id, exam_id)
    timestamp = datetime.now(timezone.utc).isoformat()
    with connect(database_path) as connection:
        cursor = connection.execute(
            """INSERT INTO detection_events
               (student_id, exam_id, camera_id, event_type, timestamp, confidence, details_json)
               VALUES (?, ?, ?, ?, ?, ?, ?)""",
            (
                student_id,
                exam_id,
                camera_id,
                event_type,
                timestamp,
                confidence,
                json.dumps(details, separators=(",", ":")),
            ),
        )
        event_id = int(cursor.lastrowid)
        connection.execute(
            """INSERT INTO suspicious_activities
               (detection_event_id, score_delta, cumulative_risk, explanation)
               VALUES (?, ?, ?, ?)""",
            (
                event_id,
                score_delta,
                cumulative_risk,
                "Automated observation only; human verification required.",
            ),
        )
        return event_id


def list_events(database_path: Path | str, limit: int = 100) -> list[dict[str, Any]]:
    with connect(database_path) as connection:
        rows = connection.execute(
            """SELECT e.*, a.score_delta, a.cumulative_risk, a.verification_status,
                      a.explanation
               FROM detection_events e JOIN suspicious_activities a
                 ON a.detection_event_id = e.id
               ORDER BY e.id DESC LIMIT ?""",
            (max(1, min(limit, 1000)),),
        ).fetchall()
    result = []
    for row in rows:
        item = dict(row)
        item["details"] = json.loads(item.pop("details_json"))
        result.append(item)
    return result


def get_event(database_path: Path | str, event_id: int) -> dict[str, Any] | None:
    with connect(database_path) as connection:
        row = connection.execute(
            """SELECT e.*, a.score_delta, a.cumulative_risk, a.verification_status,
                      a.explanation
               FROM detection_events e JOIN suspicious_activities a
                 ON a.detection_event_id = e.id WHERE e.id = ?""",
            (event_id,),
        ).fetchone()
    if row is None:
        return None
    item = dict(row)
    item["details"] = json.loads(item.pop("details_json"))
    return item


def set_verification(database_path: Path | str, event_id: int, status: str) -> bool:
    with connect(database_path) as connection:
        cursor = connection.execute(
            "UPDATE suspicious_activities SET verification_status = ? WHERE detection_event_id = ?",
            (status, event_id),
        )
        return cursor.rowcount > 0


def summary(database_path: Path | str) -> dict[str, Any]:
    with connect(database_path) as connection:
        total = connection.execute("SELECT COUNT(*) FROM detection_events").fetchone()[0]
        by_type = connection.execute(
            "SELECT event_type, COUNT(*) AS count FROM detection_events GROUP BY event_type"
        ).fetchall()
        pending = connection.execute(
            "SELECT COUNT(*) FROM suspicious_activities WHERE verification_status = 'pending'"
        ).fetchone()[0]
        high = connection.execute(
            "SELECT COALESCE(MAX(cumulative_risk), 0) FROM suspicious_activities"
        ).fetchone()[0]
    return {
        "total_events": total,
        "pending_review": pending,
        "max_review_score": high,
        "events_by_type": {row["event_type"]: row["count"] for row in by_type},
    }


def save_report(
    database_path: Path | str,
    student_id: str,
    exam_id: str,
    text: str,
    event_count: int,
) -> int:
    ensure_subjects(database_path, student_id, exam_id)
    with connect(database_path) as connection:
        cursor = connection.execute(
            """INSERT INTO incident_reports(student_id, exam_id, created_at, summary, event_count)
               VALUES (?, ?, ?, ?, ?)""",
            (student_id, exam_id, datetime.now(timezone.utc).isoformat(), text, event_count),
        )
        return int(cursor.lastrowid)


def create_camera(
    database_path: Path | str,
    camera_id: str,
    name: str,
    source: str,
    location: str = '',
    notes: str = '',
) -> dict[str, Any]:
    now = datetime.now(timezone.utc).isoformat()
    with connect(database_path) as connection:
        connection.execute(
            """INSERT INTO cameras
               (camera_id, name, source, location, notes, created_at, updated_at)
               VALUES (?, ?, ?, ?, ?, ?, ?)""",
            (camera_id, name, source, location, notes, now, now),
        )
    camera = get_camera(database_path, camera_id)
    if camera is None:
        raise RuntimeError('Camera insert did not persist')
    return camera


def list_cameras(database_path: Path | str) -> list[dict[str, Any]]:
    with connect(database_path) as connection:
        rows = connection.execute(
            'SELECT * FROM cameras ORDER BY name COLLATE NOCASE, camera_id'
        ).fetchall()
    return [dict(row) for row in rows]


def get_camera(database_path: Path | str, camera_id: str) -> dict[str, Any] | None:
    with connect(database_path) as connection:
        row = connection.execute(
            'SELECT * FROM cameras WHERE camera_id = ?', (camera_id,)
        ).fetchone()
    return dict(row) if row is not None else None


def update_camera(
    database_path: Path | str,
    camera_id: str,
    name: str,
    source: str,
    location: str = '',
    notes: str = '',
    enabled: bool = True,
) -> bool:
    with connect(database_path) as connection:
        cursor = connection.execute(
            """UPDATE cameras SET name = ?, source = ?, location = ?, notes = ?,
                      enabled = ?, updated_at = ? WHERE camera_id = ?""",
            (
                name,
                source,
                location,
                notes,
                int(enabled),
                datetime.now(timezone.utc).isoformat(),
                camera_id,
            ),
        )
        return cursor.rowcount > 0


def delete_camera(database_path: Path | str, camera_id: str) -> bool:
    with connect(database_path) as connection:
        cursor = connection.execute('DELETE FROM cameras WHERE camera_id = ?', (camera_id,))
        return cursor.rowcount > 0
