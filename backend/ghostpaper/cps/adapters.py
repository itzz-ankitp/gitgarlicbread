"""Hardware abstraction. Physical adapters and software twins implement the same
interface and emit the same normalised events; `source_mode` says which produced them."""
from __future__ import annotations

from abc import ABC, abstractmethod

import numpy as np


class AdapterError(Exception):
    pass


class DeviceDisconnected(AdapterError):
    pass


class SDRAdapter(ABC):
    source_mode: str
    device_label: str

    @abstractmethod
    def open(self) -> dict: ...  # -> device info
    @abstractmethod
    def configure(self, cfg) -> list[str]: ...  # -> warnings; raises specs.ConfigInvalid
    @abstractmethod
    def tune(self, centre_hz: float) -> float: ...  # -> retune time actually spent (s)
    @abstractmethod
    def read(self, n: int) -> tuple[np.ndarray, dict]: ...  # -> (complex64 IQ, {overflows, dropped, t_start})
    @abstractmethod
    def status(self) -> dict: ...
    @abstractmethod
    def close(self) -> None: ...


class RFIDReaderAdapter(ABC):
    source_mode: str

    @abstractmethod
    def inventory(self) -> dict: ...  # one inventory round: {reader, antenna, observations:[{epc, tid?, rssi_dbm, count}], ok}
    @abstractmethod
    def status(self) -> dict: ...


class SmartLockAdapter(ABC):
    source_mode: str

    @abstractmethod
    def telemetry(self) -> dict: ...
    @abstractmethod
    def request_unlock(self, authorization: dict | None) -> dict: ...
    @abstractmethod
    def status(self) -> dict: ...


class NetworkAdapter(ABC):
    name: str

    @abstractmethod
    def send(self, events: list[dict]) -> list[dict]: ...  # raises AdapterError when the link is down
    @abstractmethod
    def status(self) -> dict: ...


class EvidenceCaptureAdapter(ABC):
    @abstractmethod
    def put(self, data: bytes, *, kind: str, source_mode: str, device_id: str | None, meta: dict) -> dict: ...
    @abstractmethod
    def get(self, sha256: str) -> bytes: ...
