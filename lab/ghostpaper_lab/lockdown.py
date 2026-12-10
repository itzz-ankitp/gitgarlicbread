"""Exam-station lockdown for Ubuntu 24.04 (applied by the root station service; fully reversible).

apply():
  * nftables table `ghostpaper_lab`: drop everything except DHCP, the master's beacon and the master's
    station API. Its drop policy wins over any other firewall table, so internet, remote desktop
    tools and other PCs are unreachable even if something else allows them.
  * USB: mass-storage, wireless-controller (Bluetooth dongles, RNDIS phone tethering) and CDC network
    interfaces are de-authorised by udev; keyboards and mice keep working; usb-storage/uas cannot load.
  * Radios: Wi-Fi and Bluetooth rfkill-blocked (unless the lab itself runs on Wi-Fi: keep_wifi=True).
  * Session: the `gp-candidate` account auto-logs-in to GNOME Kiosk (gnome-kiosk-script-session),
    which runs only Firefox in kiosk mode on the local exam screen; enterprise policy blocks every
    other URL, developer tools, printing and about: pages. No desktop, no terminal, no app launcher.
  * No text consoles (logind NAutoVTs=0) and SysRq off.
revert() restores every file it replaced and removes every file it created (manifest kept in the state dir).
Changes to the login session take effect after a reboot.
"""
from __future__ import annotations

import json
import os
import shutil
import subprocess
from pathlib import Path

from .common import BEACON_PORT, KIOSK_PORT, NODE_API_PORT, read_json, write_private

CANDIDATE = "gp-candidate"
KIOSK_SESSION = "gnome-kiosk-script-wayland"


def nft_ruleset(master_ips: list[str], port: int = NODE_API_PORT) -> str:
    masters = ", ".join(master_ips) if master_ips else ""
    elems = f"elements = {{ {masters} }}" if masters else ""
    return f"""# Ghost Paper exam station firewall - generated, do not edit (gp-lab-node lockdown revert removes it)
table inet ghostpaper_lab
delete table inet ghostpaper_lab
table inet ghostpaper_lab {{
  set masters {{ type ipv4_addr; {elems} }}
  chain input {{
    type filter hook input priority filter - 10; policy drop;
    iif "lo" accept
    ct state established,related accept
    udp sport 67 udp dport 68 accept
    udp dport {BEACON_PORT} accept
    meta l4proto ipv6-icmp icmpv6 type {{ nd-neighbor-solicit, nd-neighbor-advert, nd-router-advert }} accept
  }}
  chain output {{
    type filter hook output priority filter - 10; policy drop;
    oif "lo" accept
    ct state established,related accept
    udp sport 68 udp dport 67 accept
    ip daddr @masters tcp dport {port} accept
    meta l4proto ipv6-icmp icmpv6 type {{ nd-neighbor-solicit, nd-neighbor-advert, nd-router-solicit }} accept
  }}
  chain forward {{
    type filter hook forward priority filter - 10; policy drop;
  }}
}}
"""


UDEV = """# Ghost Paper exam station: refuse storage and network-capable USB interfaces (keyboards/mice unaffected)
ACTION=="add", SUBSYSTEM=="usb", ENV{DEVTYPE}=="usb_interface", ATTR{bInterfaceClass}=="08", ATTR{authorized}="0"
ACTION=="add", SUBSYSTEM=="usb", ENV{DEVTYPE}=="usb_interface", ATTR{bInterfaceClass}=="e0", ATTR{authorized}="0"
ACTION=="add", SUBSYSTEM=="usb", ENV{DEVTYPE}=="usb_interface", ATTR{bInterfaceClass}=="02", ATTR{authorized}="0"
ACTION=="add", SUBSYSTEM=="usb", ENV{DEVTYPE}=="usb_interface", ATTR{bInterfaceClass}=="0a", ATTR{authorized}="0"
"""

FIREFOX_POLICY = {"policies": {
    "WebsiteFilter": {"Block": ["<all_urls>"], "Exceptions": [f"http://127.0.0.1:{KIOSK_PORT}/*"]},
    "Homepage": {"URL": f"http://127.0.0.1:{KIOSK_PORT}/", "Locked": True, "StartPage": "homepage"},
    "BlockAboutConfig": True, "BlockAboutProfiles": True, "BlockAboutSupport": True, "BlockAboutAddons": True,
    "DisableDeveloperTools": True, "DisableFirefoxAccounts": True, "DisablePocket": True, "DisableTelemetry": True,
    "DisableFormHistory": True, "OfferToSaveLogins": False, "PasswordManagerEnabled": False, "PrintingEnabled": False,
    "DisableSetDesktopBackground": True, "DisableFirefoxScreenshots": True, "NoDefaultBookmarks": True,
    "DontCheckDefaultBrowser": True, "OverrideFirstRunPage": "", "OverridePostUpdatePage": "", "SearchSuggestEnabled": False,
    "ExtensionSettings": {"*": {"installation_mode": "blocked"}}, "DisableProfileImport": True, "Permissions": {
        "Camera": {"BlockNewRequests": True}, "Microphone": {"BlockNewRequests": True}, "Location": {"BlockNewRequests": True},
        "Notifications": {"BlockNewRequests": True}}}}

KIOSK_SCRIPT = f"""#!/bin/sh
# Ghost Paper exam station: the only program this session runs. If it is closed it starts again.
while true; do
  firefox --kiosk --private-window "http://127.0.0.1:{KIOSK_PORT}/"
  sleep 1
done
"""


def _files(master_ips: list[str]) -> dict[str, tuple[str, int]]:
    home = f"/home/{CANDIDATE}"
    return {
        "/etc/ghostpaper-lab/nftables.conf": (nft_ruleset(master_ips), 0o600),
        "/etc/udev/rules.d/90-ghostpaper-lab-usb.rules": (UDEV, 0o644),
        "/etc/modprobe.d/90-ghostpaper-lab.conf": ("# Ghost Paper exam station\ninstall usb_storage /bin/false\ninstall uas /bin/false\n", 0o644),
        "/etc/systemd/logind.conf.d/90-ghostpaper-lab.conf": ("[Login]\nNAutoVTs=0\nReserveVT=0\n", 0o644),
        "/etc/sysctl.d/90-ghostpaper-lab.conf": ("kernel.sysrq = 0\n", 0o644),
        "/etc/firefox/policies/policies.json": (json.dumps(FIREFOX_POLICY, indent=1), 0o644),
        f"/var/lib/AccountsService/users/{CANDIDATE}": (f"[User]\nSession={KIOSK_SESSION}\nSystemAccount=false\n", 0o600),
        f"{home}/.local/bin/gnome-kiosk-script": (KIOSK_SCRIPT, 0o755),
    }


def _gdm(text: str) -> str:
    """Set GDM auto-login to the candidate account, keeping the rest of custom.conf."""
    out, in_daemon, done = [], False, False
    for line in text.splitlines():
        s = line.strip()
        if s.startswith("["):
            if in_daemon and not done:
                out += ["AutomaticLoginEnable=true", f"AutomaticLogin={CANDIDATE}"]
                done = True
            in_daemon = s == "[daemon]"
        elif in_daemon and s.split("=")[0].strip() in ("AutomaticLoginEnable", "AutomaticLogin", "#AutomaticLoginEnable", "#AutomaticLogin"):
            continue
        out.append(line)
    if in_daemon and not done:
        out += ["AutomaticLoginEnable=true", f"AutomaticLogin={CANDIDATE}"]
        done = True
    if not done:
        out += ["", "[daemon]", "AutomaticLoginEnable=true", f"AutomaticLogin={CANDIDATE}"]
    return "\n".join(out) + "\n"


def _run(cmd: list[str], live: bool, log: list, failed: list | None = None):
    log.append(" ".join(cmd))
    if not live:
        return
    if not shutil.which(cmd[0]):
        if failed is not None:
            failed.append(f"{' '.join(cmd)}: {cmd[0]} not installed")
        return
    r = subprocess.run(cmd, capture_output=True, text=True)
    if r.returncode != 0 and failed is not None:
        failed.append(f"{' '.join(cmd)}: {(r.stderr or r.stdout).strip()[:160]}")


def apply(state_dir: Path, master_ips: list[str], keep_wifi: bool = False, root: str = "/", dry_run: bool = False) -> dict:
    state_dir, R = Path(state_dir), Path(root)
    live = root == "/" and not dry_run
    man_path = state_dir / "lockdown.json"
    if read_json(man_path):
        raise RuntimeError("lockdown already applied - revert first")
    if live and os.geteuid() != 0:
        raise PermissionError("lockdown must run as root (sudo gp-lab-node lockdown apply)")
    man = {"created": [], "backups": {}, "commands": [], "failed": [], "keep_wifi": keep_wifi, "master_ips": master_ips}
    files = _files(master_ips)
    gdm = R / "etc/gdm3/custom.conf"
    if gdm.exists() or not live:
        files["/etc/gdm3/custom.conf"] = (_gdm(gdm.read_text() if gdm.exists() else ""), 0o644)
    if dry_run:
        return {"would_write": sorted(files), "would_run": ["nft -f /etc/ghostpaper-lab/nftables.conf", "udevadm control --reload",
                                                            "sysctl --system", *([] if keep_wifi else ["rfkill block wifi", "rfkill block bluetooth"])]}
    for path, (content, mode) in files.items():
        p = R / path.lstrip("/")
        if p.exists():
            bak = state_dir / "backup" / path.lstrip("/")
            bak.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(p, bak)
            man["backups"][path] = str(bak)
        else:
            man["created"].append(path)
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(content)
        os.chmod(p, mode)
    if live:
        shutil.chown(R / f"home/{CANDIDATE}/.local/bin/gnome-kiosk-script", CANDIDATE, CANDIDATE)
    _run(["nft", "-f", str(R / "etc/ghostpaper-lab/nftables.conf")], live, man["commands"], man["failed"])
    _run(["systemctl", "enable", "ghostpaper-lab-firewall.service"], live, man["commands"], man["failed"])
    _run(["udevadm", "control", "--reload"], live, man["commands"], man["failed"])
    _run(["sysctl", "--system"], live, man["commands"], man["failed"])
    if not keep_wifi:
        _run(["rfkill", "block", "wifi"], live, man["commands"], man["failed"])
        _run(["rfkill", "block", "bluetooth"], live, man["commands"], man["failed"])
    write_private(man_path, json.dumps(man, indent=1))
    return {"applied": True, "complete": not man["failed"], "failed": man["failed"], "files": sorted(files), "reboot_required": True}


def revert(state_dir: Path, root: str = "/") -> dict:
    state_dir, R = Path(state_dir), Path(root)
    live = root == "/"
    man = read_json(state_dir / "lockdown.json")
    if not man:
        return {"reverted": False, "reason": "not applied"}
    log = []
    _run(["nft", "delete", "table", "inet", "ghostpaper_lab"], live, log)
    _run(["systemctl", "disable", "ghostpaper-lab-firewall.service"], live, log)
    for path in man["created"]:
        (R / path.lstrip("/")).unlink(missing_ok=True)
    for path, bak in man["backups"].items():
        shutil.copy2(bak, R / path.lstrip("/"))
    _run(["udevadm", "control", "--reload"], live, log)
    _run(["sysctl", "--system"], live, log)
    if not man["keep_wifi"]:
        _run(["rfkill", "unblock", "wifi"], live, log)
        _run(["rfkill", "unblock", "bluetooth"], live, log)
    (state_dir / "lockdown.json").unlink()
    shutil.rmtree(state_dir / "backup", ignore_errors=True)
    return {"reverted": True, "restored": sorted(man["backups"]), "removed": sorted(man["created"]), "reboot_required": True}


def status(state_dir: Path) -> dict:
    man = read_json(Path(state_dir) / "lockdown.json")
    if not man:
        return {"applied": False, "state": "OFF", "keep_wifi": None, "master_ips": [], "failed": []}
    # The firewall is the part that matters most: if a step failed, say PARTIAL rather than claim protection.
    return {"applied": True, "state": "PARTIAL" if man.get("failed") else "ON", "keep_wifi": man["keep_wifi"], "master_ips": man["master_ips"],
            "failed": man.get("failed", [])}


def set_master_ips(state_dir: Path, ips: list[str]) -> None:
    """Keep the firewall's master set current if the master's DHCP address changes."""
    man = read_json(Path(state_dir) / "lockdown.json")
    if not man or sorted(ips) == sorted(man["master_ips"]):
        return
    man["master_ips"] = ips
    Path("/etc/ghostpaper-lab/nftables.conf").write_text(nft_ruleset(ips))
    subprocess.run(["nft", "-f", "/etc/ghostpaper-lab/nftables.conf"], capture_output=True)
    write_private(Path(state_dir) / "lockdown.json", json.dumps(man, indent=1))
