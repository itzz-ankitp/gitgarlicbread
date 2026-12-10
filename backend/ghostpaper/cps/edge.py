"""Edge agent: SQLite store-and-forward buffer between device adapters and a transport.

Events are signed BEFORE buffering, so delay or reordering in the buffer cannot alter
them. The buffer is bounded; when full, new events are refused and counted (never are
old ones silently deleted). Link outages are reported afterwards in a signed EDGE_LINK
event, so the backend knows the interval for which it was blind.
"""
from __future__ import annotations

import json
import sqlite3
import threading
import time
from pathlib import Path

from .adapters import AdapterError, NetworkAdapter
from .devices import DeviceIdentity
from .schema import DeviceEvent


class EdgeAgent:
    def __init__(self, identity: DeviceIdentity, buffer_path: Path | str, transport: NetworkAdapter, *, max_rows: int = 100_000,
                 batch: int = 200, clock=time.time, heartbeat_s: float = 30.0):
        self.id = identity
        self.transport = transport
        self.max_rows, self.batch, self.clock = max_rows, batch, clock
        self.db = sqlite3.connect(str(buffer_path), check_same_thread=False, isolation_level=None)
        self.db.execute("PRAGMA journal_mode=WAL")
        self.db.execute("CREATE TABLE IF NOT EXISTS outbox (id INTEGER PRIMARY KEY AUTOINCREMENT, event_id TEXT UNIQUE, body TEXT, queued_at REAL)")
        self.lock = threading.Lock()
        self.down_since: float | None = None
        self.refused = 0
        self.delivered = 0
        self.attempts = 0
        self.last_results: list[dict] = []
        self.heartbeat_s = heartbeat_s
        self.last_heartbeat: float | None = None

    def pending(self) -> int:
        return self.db.execute("SELECT COUNT(*) FROM outbox").fetchone()[0]

    def enqueue(self, ev: DeviceEvent) -> bool:
        with self.lock:
            if self.pending() >= self.max_rows:
                self.refused += 1
                return False
            self.db.execute("INSERT OR IGNORE INTO outbox(event_id, body, queued_at) VALUES (?,?,?)",
                            (ev.event_id, json.dumps(ev.to_dict()), self.clock()))
            return True

    def flush(self) -> dict:
        """Deliver buffered events in device order. Stops at the first failure (kept for retry)."""
        now = self.clock()
        if self.heartbeat_s and (self.last_heartbeat is None or now - self.last_heartbeat >= self.heartbeat_s):
            # The agent's own liveness signal (without it the server would report the agent itself as silent).
            self.last_heartbeat = now
            self.enqueue(self.id.emit("EDGE_HEARTBEAT", {"pending": self.pending(), "delivered": self.delivered, "refused_buffer_full": self.refused,
                                                         "link": "DOWN" if self.down_since is not None else "UP", "transport": self.transport.name}))
        sent = 0
        with self.lock:
            while True:
                rows = self.db.execute("SELECT id, body FROM outbox ORDER BY id LIMIT ?", (self.batch,)).fetchall()
                if not rows:
                    break
                self.attempts += 1
                try:
                    res = self.transport.send([json.loads(b) for _, b in rows])
                except AdapterError as e:
                    if self.down_since is None:
                        self.down_since = self.clock()
                    return {"sent": sent, "pending": self.pending(), "link": "DOWN", "error": str(e)}
                self.last_results = res
                self.db.execute(f"DELETE FROM outbox WHERE id IN ({','.join('?' * len(rows))})", [r[0] for r in rows])
                sent += len(rows)
                self.delivered += len(rows)
            if self.down_since is not None:
                down, self.down_since = self.down_since, None
                ev = self.id.emit("EDGE_LINK", {"state": "RESTORED", "down_from": down, "down_until": self.clock(),
                                                "outage_s": round(self.clock() - down, 3), "transport": self.transport.name,
                                                "refused_buffer_full": self.refused})
                try:
                    self.transport.send([ev.to_dict()])
                except AdapterError:
                    self.db.execute("INSERT OR IGNORE INTO outbox(event_id, body, queued_at) VALUES (?,?,?)",
                                    (ev.event_id, json.dumps(ev.to_dict()), self.clock()))
        return {"sent": sent, "pending": self.pending(), "link": "UP"}

    def status(self) -> dict:
        return {"edge": self.id.device_id, "pending": self.pending(), "delivered": self.delivered, "refused_buffer_full": self.refused,
                "link": "DOWN" if self.down_since is not None else "UP", "down_since": self.down_since, "transport": self.transport.status()}

    def close(self):
        self.db.close()
