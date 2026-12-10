"""Safe, additive, idempotent schema migrations.

The project creates tables with SQLAlchemy `create_all`, which never alters
existing tables. These steps bring an existing (pre-remediation) database up to
date without deleting anything:

  0001  add new nullable columns (calibration metadata, trustee key versioning,
        exam protocol version)
  0002  mark records created under the legacy protocol so they are never
        silently treated as having the new guarantees:
          * sealed exams without a protocol version   -> protocol_version = 1
          * trustees with server-generated keys        -> enrollment_method = LEGACY_SERVER_GENERATED
          * questions without calibration provenance   -> calibration_status = UNCALIBRATED
"""
from __future__ import annotations

import logging

from sqlalchemy import inspect, text
from sqlalchemy.engine import Engine

log = logging.getLogger("ghostpaper.migrations")


def _add_missing_columns(engine: Engine) -> list[str]:
    from .db import Base

    insp = inspect(engine)
    added = []
    existing_tables = set(insp.get_table_names())
    for table in Base.metadata.sorted_tables:
        if table.name not in existing_tables:
            continue
        have = {c["name"] for c in insp.get_columns(table.name)}
        for col in table.columns:
            if col.name in have:
                continue
            if not col.nullable and col.server_default is None:
                raise RuntimeError(f"refusing to add NOT NULL column {table.name}.{col.name} without a default")
            ddl_type = col.type.compile(dialect=engine.dialect)
            with engine.begin() as conn:
                conn.execute(text(f'ALTER TABLE {table.name} ADD COLUMN {col.name} {ddl_type}'))
            added.append(f"{table.name}.{col.name}")
    return added


def run_migrations(engine: Engine) -> list[str]:
    applied: list[str] = []
    added = _add_missing_columns(engine)
    with engine.begin() as conn:
        done = {r[0] for r in conn.execute(text("SELECT id FROM schema_migrations"))}

        def mark(mid: str, note: str):
            conn.execute(text("INSERT INTO schema_migrations (id, applied_at, note) VALUES (:i, CAST(strftime('%s','now') AS INTEGER), :n)")
                         if engine.dialect.name == "sqlite" else
                         text("INSERT INTO schema_migrations (id, applied_at, note) VALUES (:i, CAST(EXTRACT(EPOCH FROM NOW()) AS BIGINT), :n)"),
                         {"i": mid, "n": note})
            applied.append(mid)

        if "0001_remediation_columns" not in done:
            mark("0001_remediation_columns", "added: " + (", ".join(added) or "none (fresh schema)"))
        if "0002_mark_legacy_records" not in done:
            n_exam = conn.execute(text("UPDATE exams SET protocol_version = 1 WHERE seal_json IS NOT NULL AND protocol_version IS NULL")).rowcount
            n_tr = conn.execute(text("UPDATE trustees SET enrollment_method = 'LEGACY_SERVER_GENERATED' WHERE enrollment_method IS NULL AND ed25519_pk <> ''")).rowcount
            n_q = conn.execute(text("UPDATE questions SET calibration_status = 'UNCALIBRATED' WHERE calibration_status IS NULL")).rowcount
            mark("0002_mark_legacy_records", f"legacy exams={n_exam} trustees={n_tr} questions={n_q}")
            if n_exam or n_tr:
                log.warning("legacy records marked: %d exams, %d trustees - these do NOT carry the remediated guarantees; reseal/re-enrol", n_exam, n_tr)
    return applied
