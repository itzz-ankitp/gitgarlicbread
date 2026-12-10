"""Station integrity checks, reported to the master with every heartbeat.

These target the ways CBT centres have actually been compromised: remote-desktop tools letting an
outside "solver" answer for the candidate, a second screen or capture device mirroring the question,
USB devices and tethering phones, and virtual machines hiding a second environment.
Checks are best-effort signals for the invigilator, not proof; each says what it saw.
"""
from __future__ import annotations

import hashlib
import os
import re
import shutil
import subprocess
from pathlib import Path

REMOTE_ACCESS = {
    "anydesk": "AnyDesk", "teamviewer": "TeamViewer", "rustdesk": "RustDesk", "x11vnc": "x11vnc", "vncserver": "VNC server",
    "xvnc": "VNC server", "tigervnc": "TigerVNC", "vino-server": "Vino (GNOME VNC)", "gnome-remote-desktop-daemon": "GNOME Remote Desktop",
    "krfb": "KDE Desktop Sharing", "remmina": "Remmina", "chrome-remote-desktop": "Chrome Remote Desktop", "ultraviewer": "UltraViewer",
    "ammyy": "Ammyy Admin", "getscreen": "Getscreen", "parsecd": "Parsec", "sunshine": "Sunshine streaming", "nomachine": "NoMachine",
    "nxserver": "NoMachine", "meshagent": "MeshCentral agent", "ngrok": "ngrok tunnel", "frpc": "frp tunnel", "obs": "OBS screen capture",
    "ffmpeg": "ffmpeg (possible screen capture)", "simplescreenrecorder": "screen recorder", "kazam": "screen recorder",
}
ROOT = Path(os.environ.get("GP_LAB_SYSROOT", "/"))  # tests point this at a fake /proc /sys tree


def _f(code: str, sev: str, detail: str) -> dict:
    return {"code": code, "severity": sev, "detail": detail}


def processes() -> list[tuple[int, str, str]]:
    out = []
    for d in (ROOT / "proc").glob("[0-9]*"):
        try:
            comm = (d / "comm").read_text().strip()
            cmd = (d / "cmdline").read_bytes().replace(b"\0", b" ").decode(errors="replace").strip()
            out.append((int(d.name), comm, cmd))
        except OSError:
            continue
    return out


def remote_access_tools() -> list[dict]:
    found = {}
    for pid, comm, cmd in processes():
        exe = Path(cmd.split(" ")[0]).name.lower() if cmd else comm.lower()
        for key, name in REMOTE_ACCESS.items():
            if comm.lower().startswith(key) or exe.startswith(key):
                found[name] = pid
    return [_f("REMOTE_ACCESS_TOOL", "CRITICAL", f"{n} running (pid {p})") for n, p in found.items()]


def listening_ports(allowed: set[int]) -> list[dict]:
    ports = set()
    for name in ("tcp", "tcp6"):
        try:
            for line in (ROOT / "proc/net" / name).read_text().splitlines()[1:]:
                parts = line.split()
                if parts[3] == "0A":  # LISTEN
                    local = parts[1]
                    port = int(local.rsplit(":", 1)[1], 16)
                    addr = local.rsplit(":", 1)[0]
                    # 127.0.0.0/8 (e.g. systemd-resolved on 127.0.0.53), ::1 and ::ffff:127.x are local-only
                    loopback = (len(addr) == 8 and addr.endswith("7F")) or addr == "00000000000000000000000001000000" or \
                        (len(addr) == 32 and addr.startswith("0000000000000000FFFF0000") and addr.endswith("7F"))
                    if not loopback and port not in allowed:
                        ports.add(port)
        except OSError:
            continue
    return [_f("UNEXPECTED_LISTENER", "HIGH", f"a program accepts network connections on port {p}") for p in sorted(ports)]


def displays() -> tuple[int, list[dict]]:
    n = 0
    for st in (ROOT / "sys/class/drm").glob("card*-*/status"):
        try:
            if st.read_text().strip() == "connected":
                n += 1
        except OSError:
            continue
    return n, ([_f("SECOND_DISPLAY", "HIGH", f"{n} displays connected - the question may be mirrored")] if n > 1 else [])


def usb_devices() -> dict[str, str]:
    out = {}
    for d in (ROOT / "sys/bus/usb/devices").glob("*"):
        try:
            vid, pid = (d / "idVendor").read_text().strip(), (d / "idProduct").read_text().strip()
        except OSError:
            continue
        prod = ""
        try:
            prod = (d / "product").read_text().strip()
        except OSError:
            pass
        out[d.name] = f"{vid}:{pid} {prod}".strip()
    return out


def net_interfaces() -> dict[str, str]:
    out = {}
    for d in (ROOT / "sys/class/net").glob("*"):
        if d.name == "lo":
            continue
        try:
            out[d.name] = (d / "operstate").read_text().strip()
        except OSError:
            out[d.name] = "?"
    return out


def virtualization() -> list[dict]:
    if ROOT != Path("/") or not shutil.which("systemd-detect-virt"):
        return []
    r = subprocess.run(["systemd-detect-virt", "--vm"], capture_output=True, text=True)
    v = r.stdout.strip()
    return [_f("VIRTUAL_MACHINE", "HIGH", f"station is a virtual machine ({v})")] if r.returncode == 0 and v and v != "none" else []


def firewall_digest() -> str | None:
    if not shutil.which("nft"):
        return None
    r = subprocess.run(["nft", "list", "table", "inet", "ghostpaper_lab"], capture_output=True, text=True)
    if r.returncode != 0:
        return None
    body = re.sub(r"(packets|bytes) \d+", "", r.stdout)  # counters change; rules must not
    return hashlib.sha256(body.encode()).hexdigest()


class Monitor:
    """Baselines USB devices / interfaces when the station is locked down; reports anything new."""

    def __init__(self, allowed_ports: set[int]):
        self.allowed = allowed_ports
        self.usb0, self.if0, self.fw0 = usb_devices(), net_interfaces(), None

    def rebaseline(self, fw_digest: str | None = None):
        self.usb0, self.if0, self.fw0 = usb_devices(), net_interfaces(), fw_digest

    def scan(self) -> list[dict]:
        f = remote_access_tools() + listening_ports(self.allowed) + displays()[1] + virtualization()
        for k, v in usb_devices().items():
            if k not in self.usb0:
                f.append(_f("NEW_USB_DEVICE", "HIGH", f"USB device plugged in: {v}"))
        for k, v in net_interfaces().items():
            if k not in self.if0:
                f.append(_f("NEW_NETWORK_INTERFACE", "HIGH", f"new network interface {k} ({v}) - phone tethering or USB adapter?"))
            elif v == "up" and self.if0.get(k) != "up" and k.startswith(("wl", "ww")):
                f.append(_f("WIRELESS_UP", "HIGH", f"wireless interface {k} came up"))
        if self.fw0:
            d = firewall_digest()
            if d != self.fw0:
                f.append(_f("LOCKDOWN_TAMPERED", "CRITICAL", "station firewall rules changed or removed"))
        return f
