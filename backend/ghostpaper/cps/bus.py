"""In-process live-update bus (Server-Sent Events fan-out). Bounded queues: a slow
dashboard drops frames rather than growing memory without limit."""
from __future__ import annotations

import asyncio
import json
import threading

_subs: set[tuple[asyncio.AbstractEventLoop, asyncio.Queue]] = set()
_lock = threading.Lock()
QUEUE_MAX = 200


def subscribe() -> asyncio.Queue:
    q: asyncio.Queue = asyncio.Queue(maxsize=QUEUE_MAX)
    with _lock:
        _subs.add((asyncio.get_running_loop(), q))
    return q


def unsubscribe(q: asyncio.Queue) -> None:
    with _lock:
        for item in list(_subs):
            if item[1] is q:
                _subs.discard(item)


def _put(q: asyncio.Queue, msg: str) -> None:
    try:
        q.put_nowait(msg)
    except asyncio.QueueFull:
        pass  # dashboard is behind: drop (the dashboard re-fetches state on reconnect)


def publish(topic: str, data) -> None:
    msg = json.dumps({"topic": topic, "data": data}, default=str)
    with _lock:
        subs = list(_subs)
    for loop, q in subs:
        try:
            loop.call_soon_threadsafe(_put, q, msg)
        except RuntimeError:  # loop closed
            unsubscribe(q)


def subscriber_count() -> int:
    with _lock:
        return len(_subs)
