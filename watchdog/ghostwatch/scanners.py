"""Wi-Fi and Bluetooth presence scanners (laptop radios, no root needed).

They complement the SDR: the SDR sees *energy* (any transmitter, even
non-standard ones) but cannot name it; these scanners name standard devices
(SSID/BSSID, Bluetooth address and name) and give RSSI for proximity.
"""
from __future__ import annotations

import re
import shutil
import subprocess
import threading
import time
from dataclasses import dataclass, field

HOTSPOT_HINTS = re.compile(r"iphone|android|androidap|galaxy|redmi|oppo|vivo|realme|oneplus|poco|moto|pixel|nokia|jio|hotspot|5g|mi ", re.I)
ANSI = re.compile(r"\x1b\[[0-9;]*[A-Za-z]|\x01|\x02")


def locally_administered(mac: str) -> bool:
    """Second-least-significant bit of the first octet: randomised / software MACs
    (phone hotspots and privacy addresses) set it; fixed infrastructure APs usually don't."""
    try:
        return bool(int(mac.split(":")[0], 16) & 0x02)
    except ValueError:
        return False


@dataclass
class WifiAP:
    bssid: str
    ssid: str
    chan: str
    freq: str
    signal: int
    security: str
    first_seen: float
    last_seen: float
    in_baseline: bool = False
    history: list = field(default_factory=list)

    @property
    def hotspot_score(self) -> int:
        s = 0
        if HOTSPOT_HINTS.search(self.ssid or ""):
            s += 2
        if locally_administered(self.bssid):
            s += 1
        if not self.ssid:
            s += 1
        return s


def _split_nmcli(line: str) -> list[str]:
    out, cur, esc = [], "", False
    for ch in line:
        if esc:
            cur += ch
            esc = False
        elif ch == "\\":
            esc = True
        elif ch == ":":
            out.append(cur)
            cur = ""
        else:
            cur += ch
    out.append(cur)
    return out


class WifiScanner(threading.Thread):
    def __init__(self, on_update, interval: float = 12.0):
        super().__init__(daemon=True)
        self.on_update = on_update
        self.interval = interval
        self.aps: dict[str, WifiAP] = {}
        self.stop_evt = threading.Event()
        self.available = shutil.which("nmcli") is not None
        self.error: str | None = None if self.available else "nmcli not found"

    def scan_once(self) -> list[WifiAP]:
        r = subprocess.run(["nmcli", "-t", "-f", "BSSID,SSID,CHAN,FREQ,SIGNAL,SECURITY", "dev", "wifi", "list", "--rescan", "yes"],
                           capture_output=True, text=True, timeout=25)
        if r.returncode != 0:
            raise RuntimeError(r.stderr.strip() or "nmcli failed")
        now = time.time()
        seen = []
        for line in r.stdout.splitlines():
            p = _split_nmcli(line)
            if len(p) < 6:
                continue
            bssid, ssid, chan, freq, sig, sec = p[:6]
            ap = self.aps.get(bssid)
            if ap is None:
                ap = WifiAP(bssid, ssid, chan, freq, int(sig or 0), sec, now, now)
                self.aps[bssid] = ap
            ap.signal, ap.last_seen, ap.ssid = int(sig or 0), now, ssid
            ap.history = (ap.history + [ap.signal])[-30:]
            seen.append(ap)
        return seen

    def run(self):
        while not self.stop_evt.is_set():
            try:
                self.scan_once()
                self.error = None
            except Exception as e:
                self.error = str(e)
            self.on_update()
            self.stop_evt.wait(self.interval)

    def mark_baseline(self):
        for ap in self.aps.values():
            ap.in_baseline = True

    def stop(self):
        self.stop_evt.set()


@dataclass
class BtDevice:
    addr: str
    name: str
    rssi: int | None
    first_seen: float
    last_seen: float
    in_baseline: bool = False


class BluetoothScanner(threading.Thread):
    """Drives `bluetoothctl` in discovery mode and parses NEW/CHG events."""

    RE_NEW = re.compile(r"\[NEW\] Device ([0-9A-F:]{17}) ?(.*)", re.I)
    RE_RSSI = re.compile(r"\[CHG\] Device ([0-9A-F:]{17}) RSSI: (?:0x[0-9a-f]+ )?\(?(-?\d+)\)?", re.I)
    RE_NAME = re.compile(r"\[CHG\] Device ([0-9A-F:]{17}) (?:Name|Alias): (.*)", re.I)

    def __init__(self, on_update):
        super().__init__(daemon=True)
        self.on_update = on_update
        self.devices: dict[str, BtDevice] = {}
        self.stop_evt = threading.Event()
        self.available = shutil.which("bluetoothctl") is not None
        self.error: str | None = None if self.available else "bluetoothctl not found"
        self.proc = None

    def _touch(self, addr, name=None, rssi=None):
        now = time.time()
        d = self.devices.get(addr)
        if d is None:
            d = BtDevice(addr, name or "", rssi, now, now)
            self.devices[addr] = d
        if name and name.replace("-", ":") != addr:
            d.name = name
        if rssi is not None:
            d.rssi = rssi
        d.last_seen = now

    def run(self):
        while not self.stop_evt.is_set():
            try:
                subprocess.run(["bluetoothctl", "power", "on"], capture_output=True, timeout=8)
                self.proc = subprocess.Popen(["bluetoothctl"], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, bufsize=1)
                self.proc.stdin.write("scan on\n")
                self.proc.stdin.flush()
                last = 0.0
                for raw in self.proc.stdout:
                    if self.stop_evt.is_set():
                        break
                    line = ANSI.sub("", raw).strip()
                    if "NotReady" in line or "Failed to start discovery" in line:
                        self.error = "Bluetooth controller not ready (is Bluetooth switched on?)"
                        break
                    m = self.RE_NEW.search(line)
                    if m:
                        self._touch(m.group(1).upper(), m.group(2).strip())
                    m = self.RE_RSSI.search(line)
                    if m:
                        self._touch(m.group(1).upper(), rssi=int(m.group(2)))
                    m = self.RE_NAME.search(line)
                    if m:
                        self._touch(m.group(1).upper(), m.group(2).strip())
                    if "Discovery started" in line:
                        self.error = None
                    if time.time() - last > 1.0:
                        last = time.time()
                        self.on_update()
            except Exception as e:
                self.error = str(e)
            finally:
                self._kill()
            self.on_update()
            self.stop_evt.wait(5)

    def _kill(self):
        if self.proc and self.proc.poll() is None:
            try:
                self.proc.stdin.write("scan off\nquit\n")
                self.proc.stdin.flush()
                self.proc.wait(2)
            except Exception:
                self.proc.kill()

    def mark_baseline(self):
        for d in self.devices.values():
            d.in_baseline = True

    def stop(self):
        self.stop_evt.set()
        self._kill()
