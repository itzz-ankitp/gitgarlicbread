"""Two-factor master vault: pendrive secret (something you have) + passphrase (something you know).

    KEK = HKDF-SHA256( usb_secret(32 B) || scrypt(passphrase, salt, N=2^17) , salt, "ghostpaper/lab/kek/v1")
    vault = AES-256-GCM(KEK, secrets, aad = vault header)

Neither factor is "half a key": each is full strength, and the vault opens only when both are present.
The pendrive alone, or the disk plus the passphrase, reveals nothing. The vault holds the centre device
keys and the master's own signing / TLS keys. It deliberately does NOT hold anything that opens the
question paper: that still needs the 3-of-5 trustee release token, which exists only after time T.
"""
from __future__ import annotations

import json
import os
from pathlib import Path

from cryptography.hazmat.primitives.kdf.scrypt import Scrypt

from .common import P, b64d, b64e, canonical_json, now, read_json, sha256, write_private

USB_FILE = "ghostpaper-lab.usbkey"
USB_VAULT = "ghostpaper-lab.vault"  # portable copy: lets any PC with the package become this lab's master
MIN_PASSPHRASE = 12
MAX_FAILS, LOCKOUT_S = 5, 300
SCRYPT_N = int(os.environ.get("GP_LAB_SCRYPT_N", 2**17))  # tests may lower it; production default ~128 MiB


class VaultError(Exception):
    def __init__(self, code: str, msg: str):
        super().__init__(msg)
        self.code = code


def _kek(usb_secret: bytes, passphrase: str, salt: bytes, n: int) -> bytes:
    s = Scrypt(salt=salt, length=32, n=n, r=8, p=1).derive(passphrase.encode())
    return P.hkdf(usb_secret + s, salt=salt, info=b"ghostpaper/lab/kek/v1")


def find_usb_keys(roots=None) -> list[Path]:
    """Mounted pendrives carrying a lab key file (udisks mounts at /media/<user>/<label>).
    GP_LAB_USB_ROOTS (colon-separated) adds other mount locations."""
    roots = roots or (*[r for r in os.environ.get("GP_LAB_USB_ROOTS", "").split(":") if r], "/media", "/run/media", "/mnt")
    out = []
    for r in roots:
        for depth in ("*", "*/*", "*/*/*"):
            out += Path(r).glob(f"{depth}/{USB_FILE}") if Path(r).is_dir() else []
    return sorted(set(out))


def create(vault_path: Path, usb_dir: Path, passphrase: str, lab_id: str, secrets: dict, portable: bool = False) -> dict:
    if len(passphrase) < MIN_PASSPHRASE:
        raise VaultError("WEAK_PASSPHRASE", f"passphrase must be at least {MIN_PASSPHRASE} characters")
    if Path(vault_path).exists():
        raise VaultError("EXISTS", f"{vault_path} already exists - refusing to overwrite a lab vault")
    usb_secret, salt = P.random_bytes(32), P.random_bytes(16)
    usb_id = sha256(b"GP-LAB-USB-v1|" + usb_secret).hex()[:16]
    write_private(Path(usb_dir) / USB_FILE, json.dumps({"v": 1, "kind": "ghostpaper-lab-usbkey", "lab_id": lab_id, "usb_id": usb_id,
                                                         "secret": b64e(usb_secret), "created": now()}, indent=1))
    header = {"v": 1, "lab_id": lab_id, "usb_id": usb_id, "salt": b64e(salt), "scrypt_n": SCRYPT_N}
    kek = _kek(usb_secret, passphrase, salt, SCRYPT_N)
    _write(vault_path, header, kek, secrets)
    if portable:
        _write(Path(usb_dir) / USB_VAULT, header, kek, secrets)
    return header


def _write(vault_path: Path, header: dict, kek: bytes, secrets: dict) -> None:
    nonce, ct = P.aead_encrypt(kek, canonical_json(secrets), aad=canonical_json(header))
    write_private(vault_path, json.dumps({**header, "nonce": b64e(nonce), "ct": b64e(ct)}))


class Vault:
    """An opened vault. Keeps the KEK in memory only while the console is unlocked."""

    def __init__(self, path: Path, header: dict, kek: bytes, secrets: dict):
        self.path, self.header, self._kek, self.secrets = path, header, kek, secrets

    def save(self) -> None:
        _write(self.path, self.header, self._kek, self.secrets)

    def wipe(self) -> None:
        self._kek = b""
        self.secrets = {}


def _fails_path(vault_path: Path) -> Path:
    return Path(vault_path).with_name("unlock-failures.json")


def open_vault(vault_path: Path, usb_file: Path, passphrase: str) -> Vault:
    vault_path = Path(vault_path)
    v = read_json(vault_path)
    if not v:
        raise VaultError("NO_VAULT", "this machine has not been initialised as a lab master")
    fp = _fails_path(vault_path)
    st = read_json(fp, {"n": 0, "until": 0})
    if st["until"] > now():
        raise VaultError("LOCKED_OUT", f"too many failed unlocks - wait {st['until'] - now()} s")
    try:
        u = json.loads(Path(usb_file).read_text())
        usb_secret = b64d(u["secret"])
    except Exception as e:
        raise VaultError("NO_USB", "lab key pendrive not found or unreadable") from e
    header = {k: v[k] for k in ("v", "lab_id", "usb_id", "salt", "scrypt_n")}
    if sha256(b"GP-LAB-USB-v1|" + usb_secret).hex()[:16] != v["usb_id"]:
        raise VaultError("WRONG_USB", "this pendrive belongs to a different lab")
    kek = _kek(usb_secret, passphrase, b64d(v["salt"]), v["scrypt_n"])
    try:
        pt = P.aead_decrypt(kek, b64d(v["nonce"]), b64d(v["ct"]), aad=canonical_json(header))
    except P.CryptoError:
        st["n"] += 1
        if st["n"] >= MAX_FAILS:
            st = {"n": 0, "until": now() + LOCKOUT_S}
        write_private(fp, json.dumps(st))
        raise VaultError("BAD_PASSPHRASE", "passphrase incorrect")
    write_private(fp, json.dumps({"n": 0, "until": 0}))
    return Vault(vault_path, header, kek, json.loads(pt))


def vault_for(local: Path, usb_file: Path) -> Path | None:
    """The machine's own vault, or (first use on a new PC) the portable copy on the pendrive."""
    if Path(local).exists():
        return Path(local)
    p = Path(usb_file).parent / USB_VAULT
    return p if p.exists() else None


def change_passphrase(vault_paths: list[Path], usb_file: Path, old: str, new: str) -> int:
    """Re-encrypt under a new passphrase (fresh salt). The pendrive secret stays the same."""
    if len(new) < MIN_PASSPHRASE:
        raise VaultError("WEAK_PASSPHRASE", f"passphrase must be at least {MIN_PASSPHRASE} characters")
    usb_secret = b64d(json.loads(Path(usb_file).read_text())["secret"])
    n = 0
    for vp in vault_paths:
        if not Path(vp).exists():
            continue
        v = open_vault(vp, usb_file, old)
        salt = P.random_bytes(16)
        header = {**v.header, "salt": b64e(salt), "scrypt_n": SCRYPT_N}
        _write(vp, header, _kek(usb_secret, new, salt, SCRYPT_N), v.secrets)
        n += 1
    return n
