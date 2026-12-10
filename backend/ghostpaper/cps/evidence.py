"""Content-addressed evidence storage (IQ captures, reader logs, photos).

LocalEvidenceStore: files under <data>/cps_evidence/<sha[:2]>/<sha>, written once, never
overwritten; a byte budget refuses new captures instead of deleting old evidence.
MinioEvidenceStore: optional (MinIO / S3), used when GP_EVIDENCE_S3_ENDPOINT is set and
the 'minio' client library is installed.
"""
from __future__ import annotations

import hashlib
import json
import os
import time
from pathlib import Path

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from ..config import get_settings
from ..models import CpsEvidence
from .adapters import AdapterError, EvidenceCaptureAdapter

DEFAULT_BUDGET = int(os.environ.get("GP_EVIDENCE_BUDGET_BYTES", str(512 * 1024 * 1024)))


class BudgetExceeded(AdapterError):
    pass


class LocalEvidenceStore(EvidenceCaptureAdapter):
    name = "LOCAL"

    def __init__(self, root: Path | None = None, budget: int = DEFAULT_BUDGET):
        self.root = root or (get_settings().data_dir / "cps_evidence")
        self.root.mkdir(parents=True, exist_ok=True)
        self.budget = budget

    def _path(self, sha: str) -> Path:
        if len(sha) != 64 or not all(c in "0123456789abcdef" for c in sha):
            raise AdapterError("bad evidence reference")
        return self.root / sha[:2] / sha

    def used(self) -> int:
        return sum(p.stat().st_size for p in self.root.rglob("*") if p.is_file())

    def put(self, data: bytes, *, kind: str, source_mode: str, device_id: str | None, meta: dict) -> dict:
        sha = hashlib.sha256(data).hexdigest()
        p = self._path(sha)
        if not p.exists():
            if self.used() + len(data) > self.budget:
                raise BudgetExceeded(f"evidence budget of {self.budget} bytes reached; capture refused (old evidence is never deleted automatically)")
            p.parent.mkdir(parents=True, exist_ok=True)
            tmp = p.with_suffix(".tmp")
            fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            with os.fdopen(fd, "wb") as f:
                f.write(data)
            os.replace(tmp, p)
        return {"sha256": sha, "size": len(data), "store": self.name, "location": str(p.relative_to(self.root))}

    def get(self, sha256: str) -> bytes:
        p = self._path(sha256)
        if not p.exists():
            raise AdapterError("evidence object missing")
        return p.read_bytes()


class MinioEvidenceStore(EvidenceCaptureAdapter):
    name = "MINIO"

    def __init__(self):
        try:
            from minio import Minio
        except ImportError as e:
            raise AdapterError("minio client library not installed (pip install minio)") from e
        ep = os.environ["GP_EVIDENCE_S3_ENDPOINT"]
        self.bucket = os.environ.get("GP_EVIDENCE_S3_BUCKET", "ghostpaper-evidence")
        self.c = Minio(ep, access_key=os.environ["GP_EVIDENCE_S3_ACCESS_KEY"], secret_key=os.environ["GP_EVIDENCE_S3_SECRET_KEY"],
                       secure=os.environ.get("GP_EVIDENCE_S3_TLS", "true") == "true")
        if not self.c.bucket_exists(self.bucket):
            self.c.make_bucket(self.bucket)

    def put(self, data: bytes, *, kind: str, source_mode: str, device_id: str | None, meta: dict) -> dict:
        import io

        sha = hashlib.sha256(data).hexdigest()
        self.c.put_object(self.bucket, sha, io.BytesIO(data), len(data), metadata={"kind": kind, "source_mode": source_mode})
        return {"sha256": sha, "size": len(data), "store": self.name, "location": f"s3://{self.bucket}/{sha}"}

    def get(self, sha256: str) -> bytes:
        r = self.c.get_object(self.bucket, sha256)
        try:
            data = r.read()
        finally:
            r.close()
        return data


_store: EvidenceCaptureAdapter | None = None


def get_store() -> EvidenceCaptureAdapter:
    global _store
    if _store is None or (isinstance(_store, LocalEvidenceStore) and _store.root != get_settings().data_dir / "cps_evidence"):
        _store = MinioEvidenceStore() if os.environ.get("GP_EVIDENCE_S3_ENDPOINT") else LocalEvidenceStore()
    return _store


def reset_store():
    global _store
    _store = None


def store_evidence(db: Session, data: bytes, *, kind: str, source_mode: str, device_id: str | None = None, meta: dict | None = None,
                   scenario_run: str | None = None) -> CpsEvidence:
    info = get_store().put(data, kind=kind, source_mode=source_mode, device_id=device_id, meta=meta or {})
    row = db.execute(select(CpsEvidence).where(CpsEvidence.sha256 == info["sha256"])).scalar_one_or_none()
    if row:
        return row
    row = CpsEvidence(sha256=info["sha256"], kind=kind, size=info["size"], store=info["store"], location=info["location"],
                      source_mode=source_mode, device_id=device_id, meta_json=json.dumps(meta or {}, default=str), created_at=time.time(),
                      scenario_run=scenario_run)
    db.add(row)
    db.flush()
    return row


def verify_evidence(db: Session, sha256: str) -> dict:
    row = db.execute(select(CpsEvidence).where(CpsEvidence.sha256 == sha256)).scalar_one_or_none()
    if not row:
        return {"sha256": sha256, "registered": False, "intact": False}
    try:
        data = get_store().get(sha256)
    except AdapterError as e:
        return {"sha256": sha256, "registered": True, "intact": False, "error": str(e)}
    actual = hashlib.sha256(data).hexdigest()
    return {"sha256": sha256, "registered": True, "intact": actual == sha256, "actual_sha256": actual, "size": len(data),
            "kind": row.kind, "source_mode": row.source_mode}


def evidence_stats(db: Session) -> dict:
    n, total = db.execute(select(func.count(CpsEvidence.id), func.coalesce(func.sum(CpsEvidence.size), 0))).one()
    st = get_store()
    return {"objects": n, "bytes": int(total), "store": getattr(st, "name", "?"), "budget_bytes": getattr(st, "budget", None)}
