"""Optional MQTT ingestion: subscribes to ghostpaper/devices/+/events on Mosquitto and feeds
the same verification pipeline as HTTPS ingestion. Enabled when GP_MQTT_HOST is set.
A broker outage stops delivery but loses nothing: edge agents keep events buffered until
the broker acknowledges them (QoS 1), and the bridge's verify step deduplicates."""
from __future__ import annotations

import asyncio
import json
import logging
import os
import time

log = logging.getLogger("ghostpaper.cps.mqtt")


class MqttBridge:
    def __init__(self):
        self.host = os.environ.get("GP_MQTT_HOST")
        self.port = int(os.environ.get("GP_MQTT_PORT", "1883"))
        self.state = "DISABLED" if not self.host else "STARTING"
        self.received = 0
        self.last_error: str | None = None
        self.last_message_at: float | None = None
        self.client = None

    def status(self) -> dict:
        return {"enabled": bool(self.host), "broker": f"{self.host}:{self.port}" if self.host else None, "state": self.state,
                "received": self.received, "last_error": self.last_error, "last_message_at": self.last_message_at}

    def start(self, loop: asyncio.AbstractEventLoop, write_lock: asyncio.Lock):
        if not self.host:
            return
        import paho.mqtt.client as mqtt

        from ..db import db_session
        from .middleware import ingest

        c = mqtt.Client(mqtt.CallbackAPIVersion.VERSION2, client_id="ghostpaper-bridge", clean_session=False)
        ca = os.environ.get("GP_MQTT_CA")
        if ca:
            c.tls_set(ca_certs=ca, certfile=os.environ.get("GP_MQTT_CERT"), keyfile=os.environ.get("GP_MQTT_KEY"))
        user = os.environ.get("GP_MQTT_USERNAME")
        if user:
            c.username_pw_set(user, os.environ.get("GP_MQTT_PASSWORD", ""))

        def on_connect(cl, _u, _f, rc, _p=None):
            self.state = "CONNECTED" if not rc.is_failure else f"REFUSED ({rc})"
            cl.subscribe("ghostpaper/devices/+/events", qos=1)

        def on_disconnect(_c, _u, _f, rc, _p=None):
            self.state = "DISCONNECTED"
            self.last_error = f"broker connection lost ({rc}); devices keep buffering"

        def on_message(_c, _u, msg):
            try:
                ev = json.loads(msg.payload)
            except ValueError:
                return

            async def go():
                async with write_lock:
                    def work():
                        with db_session() as db:
                            ingest(db, ev, transport="MQTT")
                    await asyncio.to_thread(work)

            self.received += 1
            self.last_message_at = time.time()
            asyncio.run_coroutine_threadsafe(go(), loop)

        c.on_connect, c.on_disconnect, c.on_message = on_connect, on_disconnect, on_message
        c.reconnect_delay_set(1, 30)
        try:
            c.connect_async(self.host, self.port, keepalive=30)
            c.loop_start()
        except Exception as e:
            self.state, self.last_error = "ERROR", str(e)
        self.client = c


bridge = MqttBridge()
