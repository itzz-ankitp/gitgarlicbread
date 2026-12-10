"""Telemetry transports. Every transport carries already-signed events; security never
depends on the link (application-level Ed25519 signatures + optional mTLS stay in force
over LAN, MQTT or a private 5G UE data path).
"""
from __future__ import annotations

import json
import ssl
import time

import numpy as np

from .adapters import AdapterError, NetworkAdapter


class DirectTransport(NetworkAdapter):
    """In-process delivery into the middleware (edge agent co-located with the server)."""
    name = "DIRECT"

    def __init__(self, deliver):
        self.deliver = deliver  # callable(list[dict], transport_name) -> list[dict]

    def send(self, events: list[dict]) -> list[dict]:
        return self.deliver(events, self.name)

    def status(self) -> dict:
        return {"transport": self.name, "up": True}


class HttpTransport(NetworkAdapter):
    """HTTPS POST to /api/cps/ingest. cert=(client.crt, client.key) enables mTLS;
    local_address binds to a UE tunnel IP (e.g. UERANSIM uesimtun0) so traffic takes the 5G path."""
    name = "HTTPS"

    def __init__(self, url: str, *, ca: str | bool = True, cert: tuple[str, str] | None = None, local_address: str | None = None, timeout: float = 5.0,
                 client=None):
        import httpx

        if client is None:
            tr = httpx.HTTPTransport(local_address=local_address, verify=ca, cert=cert, retries=0)
            client = httpx.Client(transport=tr, timeout=timeout)
        self.c = client
        self.url, self.local_address = url, local_address
        if local_address:
            self.name = "HTTPS_UE"

    def send(self, events: list[dict]) -> list[dict]:
        import httpx

        try:
            r = self.c.post(self.url, json={"events": events})
        except httpx.HTTPError as e:
            raise AdapterError(f"link down: {e.__class__.__name__}") from e
        if r.status_code >= 500:
            raise AdapterError(f"server unavailable ({r.status_code})")
        r.raise_for_status()
        return r.json()["results"]

    def status(self) -> dict:
        return {"transport": self.name, "url": self.url, "bound_to": self.local_address}


class MqttTransport(NetworkAdapter):
    """Publishes to Mosquitto at QoS 1 on ghostpaper/devices/<device_id>/events. Delivery to
    the broker is not delivery to the backend: the edge keeps events buffered until the
    broker acknowledges, and the backend bridge deduplicates (DUPLICATE_SUPPRESSED)."""
    name = "MQTT"

    def __init__(self, host: str, port: int = 1883, *, tls_ca: str | None = None, cert: tuple[str, str] | None = None,
                 client_id: str = "gp-edge", topic_prefix: str = "ghostpaper/devices"):
        try:
            import paho.mqtt.client as mqtt
        except ImportError as e:
            raise AdapterError("paho-mqtt not installed") from e
        self.mqtt = mqtt
        self.c = mqtt.Client(mqtt.CallbackAPIVersion.VERSION2, client_id=client_id)
        if tls_ca:
            self.c.tls_set(ca_certs=tls_ca, certfile=cert[0] if cert else None, keyfile=cert[1] if cert else None,
                           tls_version=ssl.PROTOCOL_TLS_CLIENT)
        # paho's default reconnect backoff grows to 120 s; measured against a real Mosquitto restart it delayed
        # resumption by ~56 s. Cap it so buffered events drain within seconds of the broker returning.
        self.c.reconnect_delay_set(min_delay=1, max_delay=5)
        self.host, self.port, self.prefix = host, port, topic_prefix
        self.connected = False

    def _ensure(self):
        if self.connected:
            return
        try:
            self.c.connect(self.host, self.port, keepalive=30)
            self.c.loop_start()
            self.connected = True
        except OSError as e:
            raise AdapterError(f"MQTT broker unreachable: {e}") from e

    def send(self, events: list[dict]) -> list[dict]:
        self._ensure()
        out = []
        for ev in events:
            info = self.c.publish(f"{self.prefix}/{ev['device_id']}/events", json.dumps(ev), qos=1)
            try:
                info.wait_for_publish(timeout=5)
            except (RuntimeError, ValueError) as e:
                self.connected = False
                raise AdapterError(f"MQTT publish failed: {e}") from e
            if not info.is_published():
                self.connected = False
                raise AdapterError("MQTT broker did not acknowledge (QoS 1)")
            out.append({"status": "PUBLISHED_TO_BROKER", "event_id": ev["event_id"]})
        return out

    def status(self) -> dict:
        return {"transport": self.name, "broker": f"{self.host}:{self.port}", "connected": self.connected}


class SimulatedLinkTransport(NetworkAdapter):
    """Wraps another transport with a SIMULATED link model: a private-5G UE (attach/detach,
    latency, loss, scheduled outages) or a lossy LAN. Clearly labelled simulated."""

    def __init__(self, inner: NetworkAdapter, *, name: str = "SIM_5G_UE", seed: int = 1, loss: float = 0.0, latency_ms: float = 25.0,
                 outages: list[tuple[float, float]] | None = None, clock=time.time):
        self.inner, self.name = inner, name
        self.rng = np.random.default_rng(seed)
        self.loss, self.latency_ms = loss, latency_ms
        self.outages = outages or []
        self.clock = clock
        self.forced_down = False
        self.counters = {"sent": 0, "lost": 0, "refused_down": 0}

    def up(self) -> bool:
        t = self.clock()
        return not self.forced_down and not any(a <= t < b for a, b in self.outages)

    def send(self, events: list[dict]) -> list[dict]:
        if not self.up():
            self.counters["refused_down"] += len(events)
            raise AdapterError(f"{self.name}: no PDU session (UE detached / radio link failure)")
        if self.loss and self.rng.random() < self.loss:
            self.counters["lost"] += len(events)
            raise AdapterError(f"{self.name}: transmission lost (no transport ack)")
        self.counters["sent"] += len(events)
        return self.inner.send(events)

    def status(self) -> dict:
        return {"transport": self.name, "simulated": True, "up": self.up(), "latency_ms": self.latency_ms, "loss": self.loss, **self.counters}
