from __future__ import annotations

import json
from typing import Any


def fallback_summary(events: list[dict[str, Any]]) -> str:
    if not events:
        return "No events were recorded. No conclusion about examination conduct can be drawn."
    names = ", ".join(f"{event['event_type']} at {event['timestamp']}" for event in events[:12])
    return (
        f"Recorded observations: {names}. These automated signals may be incomplete or have "
        "benign explanations. They are not proof of misconduct. A human reviewer should inspect "
        "the relevant context and verify each event before taking any action."
    )


def summarize_events(
    events: list[dict[str, Any]], api_key: str, model: str, base_url: str, timeout: int = 25
) -> tuple[str, bool]:
    if not api_key or not model:
        return fallback_summary(events), False
    try:
        import requests
    except ImportError:
        return fallback_summary(events), False
    payload = {
        "model": model,
        "temperature": 0.2,
        "max_tokens": 500,
        "messages": [
            {
                "role": "system",
                "content": (
                    "Write a concise examination monitoring note from structured observations. "
                    "Separate observed facts from uncertainty, include plausible benign explanations, "
                    "and recommend human verification. Never state or imply that a student is guilty. "
                    "Do not infer intent from gaze or head movement alone."
                ),
            },
            {"role": "user", "content": json.dumps({"detected_events": events})},
        ],
    }
    try:
        response = requests.post(
            base_url,
            headers={"Authorization": f"Bearer {api_key}", "Content-Type": "application/json"},
            json=payload,
            timeout=timeout,
        )
        response.raise_for_status()
        text = response.json()["choices"][0]["message"]["content"].strip()
        if not text:
            raise ValueError("The LLM returned an empty summary")
        return text, True
    except (requests.RequestException, KeyError, IndexError, TypeError, ValueError):
        return fallback_summary(events), False
