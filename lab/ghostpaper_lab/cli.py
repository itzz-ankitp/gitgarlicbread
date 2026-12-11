"""Command-line entry points: gp-lab-master and gp-lab-node."""
from __future__ import annotations

import argparse
import getpass
import json
import sys
from pathlib import Path

from . import lockdown
from .common import ADMIN_PORT, KIOSK_PORT, NODE_API_PORT, VERSION, data_dir


def _passphrase(confirm: bool) -> str:
    if not sys.stdin.isatty():
        return sys.stdin.readline().rstrip("\n")
    p = getpass.getpass("Lab passphrase (12+ characters, never written to disk): ")
    if confirm and getpass.getpass("Repeat passphrase: ") != p:
        sys.exit("passphrases do not match")
    return p


def master_main(argv=None):
    ap = argparse.ArgumentParser(prog="gp-lab-master", description="Ghost Paper CBT lab master (invigilator console)")
    ap.add_argument("--version", action="version", version=VERSION)
    sub = ap.add_subparsers(dest="cmd")
    i = sub.add_parser("init", help="create this lab's two-factor vault and write the key to a pendrive")
    i.add_argument("--usb", required=True, help="mount point of the pendrive, e.g. /media/$USER/LABKEY")
    i.add_argument("--lab-name", required=True)
    i.add_argument("--import-centre-key", help="(demo) centre device key file issued by Ghost Paper; production enrols from the console")
    i.add_argument("--portable", action="store_true", help="also put the encrypted vault on the pendrive, so the lab master can be set up on another PC")
    cp = sub.add_parser("change-passphrase", help="replace the passphrase (pendrive must be inserted)")
    cp.add_argument("--usb", help="pendrive mount point (default: auto-detect)")
    r = sub.add_parser("run", help="start the console (default)")
    r.add_argument("--admin-port", type=int, default=ADMIN_PORT)
    r.add_argument("--node-port", type=int, default=NODE_API_PORT)
    r.add_argument("--no-browser", action="store_true")
    r.add_argument("--no-beacon", action="store_true", help="do not broadcast (stations use --master HOST)")
    ve = sub.add_parser("verify-export", help="(exam board) open a sealed response file and check it against the attendance sheet")
    ve.add_argument("file")
    ve.add_argument("--release-key", required=True, help="file with the release service's X25519 secret (base64)")
    ve.add_argument("--exam-id", type=int, required=True)
    ve.add_argument("--centre-id", type=int, required=True)
    ve.add_argument("--sheet", help="CSV roll,receipt typed from the signed attendance sheet")
    v = sub.add_parser("verify-ledger", help="check the hash chain of the lab ledger")
    v.add_argument("file", nargs="?")
    a = ap.parse_args(argv)
    ddir = data_dir("master")
    if a.cmd == "init":
        from .master import init
        from .vault import VaultError
        usb = Path(a.usb)
        if not usb.is_dir():
            sys.exit(f"{usb} is not a mounted directory")
        try:
            out = init(ddir, usb, _passphrase(True), a.lab_name, json.loads(Path(a.import_centre_key).read_text()) if a.import_centre_key else None,
                       portable=a.portable)
        except VaultError as e:
            sys.exit(str(e))
        print(json.dumps({**out, "vault": str(ddir / "vault.json"), "usb_key": str(usb / "ghostpaper-lab.usbkey")}, indent=1))
        print("Keep the pendrive and the passphrase with different people. Either one alone opens nothing.")
    elif a.cmd == "change-passphrase":
        from . import vault as V
        keys = [Path(a.usb) / V.USB_FILE] if a.usb else V.find_usb_keys()
        if not keys:
            sys.exit("insert the lab key pendrive")
        old = getpass.getpass("Current passphrase: ") if sys.stdin.isatty() else sys.stdin.readline().rstrip("\n")
        new = _passphrase(True)
        try:
            n = V.change_passphrase([ddir / "vault.json", keys[0].parent / V.USB_VAULT], keys[0], old, new)
        except V.VaultError as e:
            sys.exit(str(e))
        print(f"passphrase changed ({n} vault cop{'y' if n == 1 else 'ies'} re-encrypted)")
    elif a.cmd == "verify-export":
        from .board import check, open_export
        from .common import b64d
        try:
            o = open_export(Path(a.file), b64d(Path(a.release_key).read_text().strip()), a.exam_id, a.centre_id)
        except ValueError as e:
            sys.exit(f"REJECT: {e}")
        r = check(o["signed"], Path(a.sheet).read_text() if a.sheet else None)
        print(json.dumps({"file_sha256": o["sha256"], **r}, indent=1))
        sys.exit(0 if r["verdict"] == "OK" else 2)
    elif a.cmd == "verify-ledger":
        from .ledger import Ledger, verify
        print(json.dumps(verify(Ledger(Path(a.file) if a.file else ddir / "ledger.jsonl").entries()), indent=1))
    else:
        from .master import serve, wait_forever
        a2 = a if a.cmd == "run" else argparse.Namespace(admin_port=ADMIN_PORT, node_port=NODE_API_PORT, no_browser=False, no_beacon=False)
        if not (ddir / "vault.json").exists():
            print("This machine is not a lab master yet. Insert a pendrive and run:\n  gp-lab-master init --usb /media/$USER/<PENDRIVE> --lab-name \"Lab 1\"")
        wait_forever(serve(ddir, a2.admin_port, a2.node_port, beacon=not a2.no_beacon, open_browser=not a2.no_browser))


def node_main(argv=None):
    ap = argparse.ArgumentParser(prog="gp-lab-node", description="Ghost Paper CBT exam station")
    ap.add_argument("--version", action="version", version=VERSION)
    sub = ap.add_subparsers(dest="cmd")
    r = sub.add_parser("run", help="run the station service (systemd does this)")
    r.add_argument("--master", help="HOST[:PORT] when broadcasts do not cross the network (routed / VLAN)")
    r.add_argument("--kiosk-port", type=int, default=KIOSK_PORT)
    c = sub.add_parser("config", help="set station options")
    c.add_argument("--master", help="fixed master address HOST[:PORT] ('' to clear)")
    c.add_argument("--keep-wifi", choices=["yes", "no"], help="the lab network itself is Wi-Fi: do not switch the radio off")
    ld = sub.add_parser("lockdown", help="apply / revert / show exam lockdown")
    ld.add_argument("action", choices=["apply", "revert", "status", "plan"])
    ld.add_argument("--keep-wifi", action="store_true")
    ej = sub.add_parser("export-journal", help="copy this station's signed answer journals (recovery copy)")
    ej.add_argument("dir")
    sub.add_parser("unpair", help="forget the paired lab master")
    sub.add_parser("status")
    a = ap.parse_args(argv)
    ddir = data_dir("node")
    cfg_path = ddir / "config.json"
    cfg = json.loads(cfg_path.read_text()) if cfg_path.exists() else {}
    if a.cmd == "config":
        if a.master is not None:
            cfg["master"] = a.master or None
        if a.keep_wifi:
            cfg["keep_wifi"] = a.keep_wifi == "yes"
        cfg_path.write_text(json.dumps(cfg))
        print(json.dumps(cfg))
    elif a.cmd == "lockdown":
        pair = json.loads((ddir / "pair.json").read_text()) if (ddir / "pair.json").exists() else None
        ips = [pair["host"]] if pair else []
        keep = a.keep_wifi or bool(cfg.get("keep_wifi"))
        if a.action == "status":
            print(json.dumps(lockdown.status(ddir), indent=1))
        elif a.action == "plan":
            print(json.dumps(lockdown.apply(ddir, ips, keep, dry_run=True), indent=1))
        elif a.action == "apply":
            if not ips:
                sys.exit("pair this station with the lab master first (the firewall must know which master to allow)")
            print(json.dumps(lockdown.apply(ddir, ips, keep), indent=1))
        else:
            print(json.dumps(lockdown.revert(ddir), indent=1))
    elif a.cmd == "export-journal":
        from .node import Node
        print(json.dumps(Node(ddir, listen_beacons=False).export_journal(Path(a.dir)), indent=1))
    elif a.cmd == "unpair":
        (ddir / "pair.json").unlink(missing_ok=True)
        print("unpaired")
    elif a.cmd == "status":
        print(json.dumps({"lockdown": lockdown.status(ddir), "paired": (ddir / "pair.json").exists(), "config": cfg}, indent=1))
    else:
        from .node import serve, wait_forever
        master = getattr(a, "master", None) or cfg.get("master")
        wait_forever(serve(ddir, master, getattr(a, "kiosk_port", KIOSK_PORT)))


if __name__ == "__main__":
    {"master": master_main, "node": node_main}[sys.argv.pop(1)]()
