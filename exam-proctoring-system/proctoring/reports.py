from __future__ import annotations

import csv
import io
from collections import Counter
from typing import Any


def csv_bytes(events: list[dict[str, Any]]) -> bytes:
    output = io.StringIO(newline="")
    fields = [
        "id", "student_id", "exam_id", "camera_id", "event_type", "timestamp",
        "confidence", "score_delta", "cumulative_risk", "verification_status", "explanation",
    ]
    writer = csv.DictWriter(output, fieldnames=fields, extrasaction="ignore")
    writer.writeheader()
    writer.writerows(events)
    return output.getvalue().encode("utf-8")


def report_text(
    events: list[dict[str, Any]],
    exam_id: str,
    student_id: str,
    summary: str,
    monitoring_duration_seconds: int = 0,
) -> str:
    counts = Counter(event["event_type"] for event in events)
    lines = [
        "Examination Monitoring Report",
        f"Exam: {exam_id}",
        f"Student reference: {student_id}",
        f"Monitoring duration: {monitoring_duration_seconds} seconds",
        f"Recorded event count: {len(events)}",
        "Event classification:",
    ]
    lines.extend(f"- {event_type}: {count}" for event_type, count in sorted(counts.items()))
    lines.append("Incident timestamps and review status:")
    lines.extend(
        f"- {event['timestamp']} | {event['event_type']} | {event['verification_status']}"
        for event in events
    )
    lines.extend(["", "AI-generated observations:", summary, "", "All entries require manual verification."])
    return "\n".join(lines)


def pdf_bytes(text: str) -> bytes:
    try:
        from reportlab.lib.pagesizes import letter
        from reportlab.pdfgen import canvas
    except ImportError as error:
        raise RuntimeError("PDF export requires reportlab. Install requirements.txt.") from error
    output = io.BytesIO()
    page = canvas.Canvas(output, pagesize=letter)
    width, height = letter
    y = height - 48
    for line in text.splitlines():
        if y < 48:
            page.showPage()
            y = height - 48
        page.drawString(48, y, line[:120])
        y -= 16
    page.save()
    return output.getvalue()
