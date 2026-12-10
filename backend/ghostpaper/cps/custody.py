"""RFID paper custody (UHF, EPC Gen2 model) and page-level serialised watermarks.

* An EPC is an IDENTIFIER. Ordinary Gen2 tags can be cloned; a matching EPC is never
  treated as proof of authenticity. Cross-checks (TID, location consistency, tamper loop,
  packet counts) raise suspicion, they do not prove anything.
* Page serials are separate from RFID: each printed page carries an unguessable serial
  whose association (exam, paper, centre, booklet, page, manifest) is signed by the
  custody key. A serial links a page to its registered origin; it does not establish who
  disclosed the page.
"""
from __future__ import annotations

import hashlib
import json
import secrets
import time

import numpy as np
from sqlalchemy import select
from sqlalchemy.orm import Session

from ..crypto.primitives import b64d, b64e, canonical_json, ed25519_verify
from ..keystore import get_keystore
from ..models import CpsPacket, CpsPageSerial
from .adapters import AdapterError, RFIDReaderAdapter

SERIAL_DOMAIN = b"GP-PAGE-SERIAL-v1|"
MAX_SERIALS_PER_CALL = 20000


def make_epc(examination_id: str, centre_id: str, packet_no: int, salt: str = "") -> str:
    """96-bit EPC (24 hex). Derived for readability; NOT a secret and NOT an authenticator."""
    return "E2" + hashlib.sha256(f"{examination_id}|{centre_id}|{packet_no}|{salt}".encode()).hexdigest()[:22].upper()


def register_packet(db: Session, *, examination_id: str, centre_id: str, shipment_id: str, packet_no: int, booklets: tuple[int, int],
                    tid: str | None = None, source_mode: str = "SIMULATED", scenario_run: str | None = None) -> CpsPacket:
    p = CpsPacket(epc=make_epc(examination_id, centre_id, packet_no, scenario_run or ""),
                  tid=tid or ("E280" + secrets.token_hex(10).upper()), examination_id=examination_id, centre_id=centre_id,
                  shipment_id=shipment_id, booklet_from=booklets[0], booklet_to=booklets[1], source_mode=source_mode,
                  created_at=time.time(), scenario_run=scenario_run)
    db.add(p)
    db.flush()
    return p


# ------------------------------------------------------------------ page serials
def _statement(serial: str, exam: str, paper: str, centre: str, booklet: int, page: int, manifest_ref: str) -> dict:
    return {"domain": "GP-PAGE-SERIAL-v1", "serial": serial, "examination_id": exam, "paper_id": paper, "centre_id": centre,
            "booklet_id": booklet, "page_number": page, "manifest_reference": manifest_ref}


def new_serial() -> str:
    raw = secrets.token_hex(10).upper()  # 80 random bits: cannot be guessed to point at another centre
    return "GPS-" + "-".join(raw[i:i + 5] for i in range(0, 20, 5))


def register_page_serials(db: Session, *, examination_id: str, paper_id: str, centre_id: str, booklets: list[int], pages: int,
                          manifest_ref: str, scenario_run: str | None = None) -> list[dict]:
    if len(booklets) * pages > MAX_SERIALS_PER_CALL:
        raise ValueError(f"at most {MAX_SERIALS_PER_CALL} serials per call")
    ks = get_keystore()
    signer, fp = ks.signer("custody_sign"), ks.fingerprint("custody_sign")
    out = []
    for b in booklets:
        for pg in range(1, pages + 1):
            s = new_serial()
            st = _statement(s, examination_id, paper_id, centre_id, b, pg, manifest_ref)
            sig = b64e(signer.sign(SERIAL_DOMAIN + canonical_json(st)))
            db.add(CpsPageSerial(serial=s, statement_json=json.dumps(st, sort_keys=True), signature=sig, key_fp=fp, created_at=time.time(),
                                 scenario_run=scenario_run))
            out.append({"serial": s, "statement": st, "signature": sig})
    db.flush()
    return out


def verify_statement(st: dict, sig: str) -> bool:
    try:
        return ed25519_verify(get_keystore().public("custody_sign"), SERIAL_DOMAIN + canonical_json(st), b64d(sig))
    except Exception:
        return False


def lookup_page(db: Session, serial: str, claimed: dict | None = None) -> dict:
    """Leak / check-in lookup. claimed = where the page was found or is supposed to be
    (e.g. {"centre_id": "C005", "examination_id": "GP26-LIVE"})."""
    serial = serial.strip().upper()
    row = db.execute(select(CpsPageSerial).where(CpsPageSerial.serial == serial)).scalar_one_or_none()
    if not row:
        return {"serial": serial, "result": "UNREGISTERED", "registered": False,
                "interpretation": "No such serial was issued. The page may be fabricated, misread, or from another system."}
    st = json.loads(row.statement_json)
    if not verify_statement(st, row.signature):
        return {"serial": serial, "result": "SIGNATURE_INVALID", "registered": True, "provenance": st,
                "interpretation": "The stored association does not verify - the custody registry itself may have been altered."}
    mism = {k: {"claimed": v, "registered": st.get(k)} for k, v in (claimed or {}).items() if k in st and str(st[k]) != str(v)}
    res = {"serial": serial, "registered": True, "provenance": st, "signature": row.signature, "key_fp": row.key_fp, "signature_valid": True}
    if mism:
        res.update(result="CONTEXT_MISMATCH", mismatches=mism,
                   interpretation="This page was registered for a different context - possible substitution or misrouting.")
    else:
        res.update(result="MATCH", interpretation="The page matches its registered origin. This links the page to where it was issued; "
                                                  "it does not identify who disclosed it (serials can be photographed or copied).")
    return res


# ------------------------------------------------------------------ readers
class SimulatedRFIDReader(RFIDReaderAdapter):
    """UHF Gen2 reader twin. RSSI values are simulated, labelled dBm-equivalent."""
    source_mode = "SIMULATED"

    def __init__(self, reader_id: str, location: str, seed: int = 1, read_prob: float = 0.97, antenna: int = 1):
        self.reader_id, self.location, self.antenna = reader_id, location, antenna
        self.rng = np.random.default_rng(seed)
        self.read_prob = read_prob
        self.field: dict[str, dict] = {}  # epc -> {tid, rssi_dbm}
        self.failed = False
        self.rounds = 0

    def place(self, epc: str, tid: str, rssi_dbm: float = -55.0):
        self.field[epc] = {"tid": tid, "rssi_dbm": rssi_dbm}

    def remove(self, epc: str):
        self.field.pop(epc, None)

    def inventory(self) -> dict:
        if self.failed:
            raise AdapterError(f"reader {self.reader_id} not responding")
        self.rounds += 1
        obs = []
        for epc, t in sorted(self.field.items()):
            if self.rng.random() < self.read_prob:
                obs.append({"epc": epc, "tid": t["tid"], "rssi_dbm_sim": round(t["rssi_dbm"] + self.rng.normal(0, 2), 1),
                            "count": int(self.rng.integers(1, 6))})
        return {"reader": self.reader_id, "location": self.location, "antenna": self.antenna, "round": self.rounds, "observations": obs}

    def status(self) -> dict:
        return {"reader": self.reader_id, "location": self.location, "ok": not self.failed, "source_mode": self.source_mode, "rounds": self.rounds}


class LLRPReaderAdapter(RFIDReaderAdapter):
    """Physical UHF reader over LLRP (e.g. Impinj, Zebra). Requires the 'sllurp' library.
    An LF/HF/NFC reader is NOT a UHF reader and must not be wired in here."""
    source_mode = "PHYSICAL"

    def __init__(self, host: str, port: int = 5084):
        try:
            import sllurp  # noqa: F401
        except ImportError as e:
            raise AdapterError("LLRP support needs the 'sllurp' package; no physical UHF reader is configured") from e
        self.host, self.port = host, port

    def inventory(self) -> dict:  # pragma: no cover - requires hardware
        raise AdapterError("physical LLRP inventory not available in this build; see docs/HIL_INTEGRATION.md")

    def status(self) -> dict:  # pragma: no cover
        return {"reader": f"llrp://{self.host}:{self.port}", "ok": False, "source_mode": self.source_mode}
