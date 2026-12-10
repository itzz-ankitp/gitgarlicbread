"""Relational model. Timestamps are integer unix seconds (UTC) taken from the
server clock (never from clients). Historical rows are append-only by design:
questions are versioned, approvals/release events/evidence are never updated
in place except for explicit status columns, and every change is mirrored in
the hash-chained audit log."""
from __future__ import annotations

import time

from sqlalchemy import (
    BigInteger,
    Boolean,
    CheckConstraint,
    Float,
    ForeignKey,
    Index,
    Integer,
    String,
    Text,
    UniqueConstraint,
)
from sqlalchemy.orm import Mapped, mapped_column, relationship

from .db import Base


def now() -> int:
    return int(time.time())


ROLES = ("ADMIN", "SETTER", "REVIEWER", "TRUSTEE", "CENTRE", "INVESTIGATOR")


class User(Base):
    __tablename__ = "users"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    username: Mapped[str] = mapped_column(String(64), unique=True, index=True)
    display_name: Mapped[str] = mapped_column(String(128))
    role: Mapped[str] = mapped_column(String(16), index=True)
    password_hash: Mapped[str] = mapped_column(String(256))
    active: Mapped[bool] = mapped_column(Boolean, default=True)
    centre_id: Mapped[int | None] = mapped_column(ForeignKey("centres.id"), nullable=True)
    setter_code: Mapped[str | None] = mapped_column(String(16), unique=True, nullable=True)
    created_at: Mapped[int] = mapped_column(BigInteger, default=now)
    __table_args__ = (CheckConstraint(f"role IN {ROLES}", name="ck_user_role"),)


class SessionRow(Base):
    __tablename__ = "sessions"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    token_hash: Mapped[str] = mapped_column(String(64), unique=True, index=True)
    csrf_hash: Mapped[str] = mapped_column(String(64))
    user_id: Mapped[int] = mapped_column(ForeignKey("users.id"), index=True)
    created_at: Mapped[int] = mapped_column(BigInteger, default=now)
    expires_at: Mapped[int] = mapped_column(BigInteger)
    revoked: Mapped[bool] = mapped_column(Boolean, default=False)
    ip: Mapped[str | None] = mapped_column(String(64), nullable=True)


class Topic(Base):
    __tablename__ = "topics"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    code: Mapped[str] = mapped_column(String(8), unique=True)
    name: Mapped[str] = mapped_column(String(128))


class Question(Base):
    __tablename__ = "questions"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    topic_id: Mapped[int] = mapped_column(ForeignKey("topics.id"), index=True)
    setter_id: Mapped[int] = mapped_column(ForeignKey("users.id"), index=True)
    status: Mapped[str] = mapped_column(String(16), index=True, default="DRAFT")
    current_version: Mapped[int] = mapped_column(Integer, default=1)
    approved_version: Mapped[int | None] = mapped_column(Integer, nullable=True)
    # Rasch difficulty (logits). Setter proposes, reviewer calibrates.
    difficulty_b: Mapped[float] = mapped_column(Float, default=0.0)
    difficulty_label: Mapped[str] = mapped_column(String(8), default="MEDIUM")
    # Calibration provenance (audit P2-4). A difficulty without a standard error is NOT treated as precise.
    difficulty_se: Mapped[float | None] = mapped_column(Float, nullable=True)
    calibration_status: Mapped[str | None] = mapped_column(String(16), nullable=True)  # UNCALIBRATED | SYNTHETIC | PROVISIONAL | CALIBRATED
    calibration_sample_size: Mapped[int | None] = mapped_column(Integer, nullable=True)
    calibration_method: Mapped[str | None] = mapped_column(String(64), nullable=True)
    calibration_version: Mapped[str | None] = mapped_column(String(32), nullable=True)
    calibrated_at: Mapped[int | None] = mapped_column(BigInteger, nullable=True)
    created_at: Mapped[int] = mapped_column(BigInteger, default=now)
    updated_at: Mapped[int] = mapped_column(BigInteger, default=now)
    versions = relationship("QuestionVersion", back_populates="question", order_by="QuestionVersion.version")
    topic = relationship("Topic")
    setter = relationship("User")
    __table_args__ = (
        CheckConstraint("status IN ('DRAFT','SUBMITTED','APPROVED','REJECTED','RETIRED')", name="ck_q_status"),
    )


class QuestionVersion(Base):
    __tablename__ = "question_versions"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    question_id: Mapped[int] = mapped_column(ForeignKey("questions.id"), index=True)
    version: Mapped[int] = mapped_column(Integer)
    body_enc: Mapped[str] = mapped_column(Text)  # vault-sealed {stem, options, answer, explanation}
    content_hash: Mapped[str] = mapped_column(String(64))
    created_by: Mapped[int] = mapped_column(ForeignKey("users.id"))
    created_at: Mapped[int] = mapped_column(BigInteger, default=now)
    question = relationship("Question", back_populates="versions")
    __table_args__ = (UniqueConstraint("question_id", "version"),)


class QuestionReview(Base):
    __tablename__ = "question_reviews"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    question_id: Mapped[int] = mapped_column(ForeignKey("questions.id"), index=True)
    version: Mapped[int] = mapped_column(Integer)
    reviewer_id: Mapped[int] = mapped_column(ForeignKey("users.id"))
    decision: Mapped[str] = mapped_column(String(16))
    comment: Mapped[str] = mapped_column(Text, default="")
    calibrated_b: Mapped[float | None] = mapped_column(Float, nullable=True)
    created_at: Mapped[int] = mapped_column(BigInteger, default=now)


class Centre(Base):
    __tablename__ = "centres"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    code: Mapped[str] = mapped_column(String(16), unique=True)
    name: Mapped[str] = mapped_column(String(128))
    region: Mapped[str] = mapped_column(String(64))
    ed25519_pk: Mapped[str] = mapped_column(String(64))
    x25519_pk: Mapped[str] = mapped_column(String(64))
    status: Mapped[str] = mapped_column(String(16), default="ACTIVE")
    connectivity: Mapped[str] = mapped_column(String(16), default="ONLINE")
    sms_number: Mapped[str] = mapped_column(String(32), default="")
    credential_issued_at: Mapped[int] = mapped_column(BigInteger, default=now)
    revoked_at: Mapped[int | None] = mapped_column(BigInteger, nullable=True)
    last_seen_at: Mapped[int | None] = mapped_column(BigInteger, nullable=True)
    enrollment_hash: Mapped[str | None] = mapped_column(String(64), nullable=True)
    enrollment_expires: Mapped[int | None] = mapped_column(BigInteger, nullable=True)
    __table_args__ = (
        CheckConstraint("status IN ('ACTIVE','REVOKED','PENDING')", name="ck_centre_status"),
        CheckConstraint("connectivity IN ('ONLINE','OFFLINE')", name="ck_centre_conn"),
    )


class Trustee(Base):
    __tablename__ = "trustees"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    user_id: Mapped[int] = mapped_column(ForeignKey("users.id"), unique=True)
    slot: Mapped[int] = mapped_column(Integer, unique=True)
    ed25519_pk: Mapped[str] = mapped_column(String(64))
    x25519_pk: Mapped[str] = mapped_column(String(64))
    status: Mapped[str] = mapped_column(String(16), default="ACTIVE")  # PENDING | ACTIVE | REVOKED
    key_version: Mapped[int | None] = mapped_column(Integer, nullable=True, default=1)
    enrolled_at: Mapped[int | None] = mapped_column(BigInteger, nullable=True)
    enrollment_method: Mapped[str | None] = mapped_column(String(24), nullable=True)  # DEVICE_CEREMONY | DEMO_SIMULATED | LEGACY_SERVER_GENERATED
    revoked_at: Mapped[int | None] = mapped_column(BigInteger, nullable=True)
    user = relationship("User")
    __table_args__ = (CheckConstraint("slot BETWEEN 1 AND 5", name="ck_trustee_slot"),)


class TrusteeEnrollment(Base):
    """One-time, expiring trustee enrolment invitation (audit P1-1). Only the
    SHA-256 of the invitation code is stored."""

    __tablename__ = "trustee_enrollments"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    trustee_id: Mapped[int] = mapped_column(ForeignKey("trustees.id"), index=True)
    code_hash: Mapped[str] = mapped_column(String(64), unique=True)
    expires_at: Mapped[int] = mapped_column(BigInteger)
    used_at: Mapped[int | None] = mapped_column(BigInteger, nullable=True)
    key_version: Mapped[int] = mapped_column(Integer)
    created_by: Mapped[int] = mapped_column(ForeignKey("users.id"))
    created_at: Mapped[int] = mapped_column(BigInteger, default=now)


class Exam(Base):
    __tablename__ = "exams"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    code: Mapped[str] = mapped_column(String(32), unique=True)
    title: Mapped[str] = mapped_column(String(200))
    status: Mapped[str] = mapped_column(String(24), default="DRAFT")
    release_epoch: Mapped[int] = mapped_column(BigInteger)
    not_after: Mapped[int] = mapped_column(BigInteger)
    config_json: Mapped[str] = mapped_column(Text)
    generation_report: Mapped[str | None] = mapped_column(Text, nullable=True)
    seal_json: Mapped[str | None] = mapped_column(Text, nullable=True)  # pinned keys, commitments
    manifest_root: Mapped[str | None] = mapped_column(String(64), nullable=True)
    manifest_size: Mapped[int | None] = mapped_column(Integer, nullable=True)
    manifest_sig: Mapped[str | None] = mapped_column(String(128), nullable=True)
    manifest_timestamp: Mapped[str | None] = mapped_column(Text, nullable=True)
    # 1 = legacy (server-recoverable composition escrow, server-only trustee envelopes); 2 = remediated.
    protocol_version: Mapped[int | None] = mapped_column(Integer, nullable=True)
    created_by: Mapped[int] = mapped_column(ForeignKey("users.id"))
    created_at: Mapped[int] = mapped_column(BigInteger, default=now)
    __table_args__ = (
        CheckConstraint(
            "status IN ('DRAFT','GENERATED','SEALED','RELEASED','CANCELLED')", name="ck_exam_status"
        ),
    )


class Paper(Base):
    __tablename__ = "papers"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    exam_id: Mapped[int] = mapped_column(ForeignKey("exams.id"), index=True)
    centre_id: Mapped[int] = mapped_column(ForeignKey("centres.id"), index=True)
    paper_code: Mapped[str] = mapped_column(String(32), unique=True)
    # Vault-sealed ordered [(qid, version)] ONLY between generation and sealing. Erased ("") when the
    # exam is sealed under protocol v2; the mapping then exists only inside the investigation package.
    composition_enc: Mapped[str] = mapped_column(Text)
    paper_hash: Mapped[str | None] = mapped_column(String(64), nullable=True)
    stats_json: Mapped[str] = mapped_column(Text)
    created_at: Mapped[int] = mapped_column(BigInteger, default=now)
    __table_args__ = (UniqueConstraint("exam_id", "centre_id"),)


class PackageRow(Base):
    __tablename__ = "packages"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    exam_id: Mapped[int] = mapped_column(ForeignKey("exams.id"), index=True)
    centre_id: Mapped[int] = mapped_column(ForeignKey("centres.id"), index=True)
    paper_id: Mapped[int] = mapped_column(ForeignKey("papers.id"))
    package_json: Mapped[str] = mapped_column(Text)
    package_hash: Mapped[str] = mapped_column(String(64))
    leaf_index: Mapped[int] = mapped_column(Integer)
    provisioned_at: Mapped[int | None] = mapped_column(BigInteger, nullable=True)
    created_at: Mapped[int] = mapped_column(BigInteger, default=now)
    __table_args__ = (UniqueConstraint("exam_id", "centre_id"),)


class InvestigationPackage(Base):
    """Encrypted question-to-paper mapping + generation evidence (audit P0-2).
    Opening needs the investigation-office key, the beacon secret for T and the
    trustee-derived investigation key; none of them is available to the API host before T."""

    __tablename__ = "investigation_packages"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    exam_id: Mapped[int] = mapped_column(ForeignKey("exams.id"), unique=True)
    package_json: Mapped[str] = mapped_column(Text)
    package_hash: Mapped[str] = mapped_column(String(64))
    signature: Mapped[str] = mapped_column(String(128))  # manifest key over GP-INVPKG-v1 || package_hash
    # Investigation key sealed to the office public key at release execution (after T only).
    release_key_sealed: Mapped[str | None] = mapped_column(Text, nullable=True)
    created_at: Mapped[int] = mapped_column(BigInteger, default=now)


class TrusteeShare(Base):
    __tablename__ = "trustee_shares"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    exam_id: Mapped[int] = mapped_column(ForeignKey("exams.id"), index=True)
    trustee_id: Mapped[int] = mapped_column(ForeignKey("trustees.id"))
    share_index: Mapped[int] = mapped_column(Integer)
    sealed_share: Mapped[str] = mapped_column(Text)  # sealed to trustee X25519 key
    __table_args__ = (UniqueConstraint("exam_id", "trustee_id"),)


class ReleaseRequest(Base):
    __tablename__ = "release_requests"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    exam_id: Mapped[int] = mapped_column(ForeignKey("exams.id"), index=True)
    nonce: Mapped[str] = mapped_column(String(32), unique=True)
    status: Mapped[str] = mapped_column(String(16), default="OPEN")
    opens_at: Mapped[int] = mapped_column(BigInteger)
    expires_at: Mapped[int] = mapped_column(BigInteger)
    created_by: Mapped[int] = mapped_column(ForeignKey("users.id"))
    created_at: Mapped[int] = mapped_column(BigInteger, default=now)


class TrusteeApproval(Base):
    __tablename__ = "trustee_approvals"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    request_id: Mapped[int] = mapped_column(ForeignKey("release_requests.id"), index=True)
    trustee_id: Mapped[int] = mapped_column(ForeignKey("trustees.id"))
    decision: Mapped[str] = mapped_column(String(8))
    message: Mapped[str] = mapped_column(Text)  # canonical signed statement
    signature: Mapped[str] = mapped_column(String(128))
    resealed_share: Mapped[str | None] = mapped_column(Text, nullable=True)  # sealed to release_dh key
    created_at: Mapped[int] = mapped_column(BigInteger, default=now)
    __table_args__ = (UniqueConstraint("request_id", "trustee_id", name="uq_one_vote_per_trustee"),)


class ReleaseExecution(Base):
    __tablename__ = "release_executions"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    exam_id: Mapped[int] = mapped_column(ForeignKey("exams.id"), unique=True)
    request_id: Mapped[int] = mapped_column(ForeignKey("release_requests.id"))
    trustee_bitmap: Mapped[int] = mapped_column(Integer)
    time_key_verified: Mapped[bool] = mapped_column(Boolean)
    tokens_issued: Mapped[int] = mapped_column(Integer)
    executed_at: Mapped[int] = mapped_column(BigInteger, default=now)
    beacon_time: Mapped[int] = mapped_column(BigInteger)


class ReleaseTokenRow(Base):
    __tablename__ = "release_tokens"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    exam_id: Mapped[int] = mapped_column(ForeignKey("exams.id"), index=True)
    centre_id: Mapped[int] = mapped_column(ForeignKey("centres.id"), index=True)
    token: Mapped[str] = mapped_column(String(256))
    nonce: Mapped[str] = mapped_column(String(16))
    size_bytes: Mapped[int] = mapped_column(Integer)
    channel: Mapped[str] = mapped_column(String(8))
    issued_at: Mapped[int] = mapped_column(BigInteger, default=now)
    fetched_at: Mapped[int | None] = mapped_column(BigInteger, nullable=True)
    __table_args__ = (UniqueConstraint("exam_id", "centre_id"),)


class SmsOutbox(Base):
    __tablename__ = "sms_outbox"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    centre_id: Mapped[int] = mapped_column(ForeignKey("centres.id"), index=True)
    exam_id: Mapped[int] = mapped_column(ForeignKey("exams.id"))
    to_number: Mapped[str] = mapped_column(String(32))
    body: Mapped[str] = mapped_column(String(256))
    created_at: Mapped[int] = mapped_column(BigInteger, default=now)
    status: Mapped[str] = mapped_column(String(16), default="SIMULATED_SENT")


class CentreEvent(Base):
    """Events recorded locally on a centre terminal (hash-chained, signed with
    the centre's Ed25519 key) and synchronised on reconnection."""

    __tablename__ = "centre_events"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    centre_id: Mapped[int] = mapped_column(ForeignKey("centres.id"), index=True)
    seq: Mapped[int] = mapped_column(Integer)
    event_type: Mapped[str] = mapped_column(String(32))
    payload: Mapped[str] = mapped_column(Text)
    device_time: Mapped[int] = mapped_column(BigInteger)
    prev_hash: Mapped[str] = mapped_column(String(64))
    hash: Mapped[str] = mapped_column(String(64))
    signature: Mapped[str] = mapped_column(String(128))
    received_at: Mapped[int] = mapped_column(BigInteger, default=now)
    __table_args__ = (UniqueConstraint("centre_id", "seq"),)


class WatchdogEvent(Base):
    """Hall watchdog (RF / Wi-Fi / Bluetooth) events: a separate signed hash
    chain per centre, domain-separated from the terminal log."""

    __tablename__ = "watchdog_events"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    centre_id: Mapped[int] = mapped_column(ForeignKey("centres.id"), index=True)
    seq: Mapped[int] = mapped_column(Integer)
    event_type: Mapped[str] = mapped_column(String(32), index=True)
    payload: Mapped[str] = mapped_column(Text)
    device_time: Mapped[int] = mapped_column(BigInteger)
    prev_hash: Mapped[str] = mapped_column(String(64))
    hash: Mapped[str] = mapped_column(String(64))
    signature: Mapped[str] = mapped_column(String(128))
    received_at: Mapped[int] = mapped_column(BigInteger, default=now)
    # Dedicated watchdog device that signed this event (P2-8). NULL only for legacy rows.
    device_id: Mapped[int | None] = mapped_column(Integer, nullable=True, index=True)
    __table_args__ = (UniqueConstraint("centre_id", "device_id", "seq", name="uq_watchdog_dev_seq"),)


class DeviceSyncConflict(Base):
    """Evidence preserved when a device submits a log that conflicts with what
    was already synchronised (fork, sequence reset, restored backup, clone) or
    re-uses a release-token nonce. Never discarded (audit P2-1)."""

    __tablename__ = "device_sync_conflicts"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    centre_id: Mapped[int] = mapped_column(ForeignKey("centres.id"), index=True)
    stream: Mapped[str] = mapped_column(String(16))  # TERMINAL | WATCHDOG
    kind: Mapped[str] = mapped_column(String(32))  # FORK | SEQUENCE_RESET | NONCE_REUSE | GAP | BAD_LINK | BAD_SIGNATURE | HASH_MISMATCH
    seq: Mapped[int] = mapped_column(Integer)
    existing_hash: Mapped[str | None] = mapped_column(String(64), nullable=True)
    submitted_event: Mapped[str] = mapped_column(Text)
    signature_valid: Mapped[bool] = mapped_column(Boolean, default=False)
    detail: Mapped[str] = mapped_column(Text, default="")
    created_at: Mapped[int] = mapped_column(BigInteger, default=now)


class AuthChallenge(Base):
    """Single-use device-authentication challenges, shared by all API workers (audit P2-7)."""

    __tablename__ = "auth_challenges"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    challenge: Mapped[str] = mapped_column(String(64), unique=True)
    purpose: Mapped[str] = mapped_column(String(32))
    subject_id: Mapped[int] = mapped_column(Integer)
    scope: Mapped[str] = mapped_column(String(64), default="")
    expires_at: Mapped[int] = mapped_column(BigInteger)
    consumed_at: Mapped[int | None] = mapped_column(BigInteger, nullable=True)


class RateLimitHit(Base):
    """Sliding-window rate-limit counters shared by all API workers (audit P2-3/P2-7)."""

    __tablename__ = "rate_limit_hits"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    bucket: Mapped[str] = mapped_column(String(160), index=True)
    at: Mapped[float] = mapped_column(Float, index=True)


class WatchdogDevice(Base):
    """Dedicated hall-watchdog identity, enrolled separately from the centre
    unlocking key (audit P2-8)."""

    __tablename__ = "watchdog_devices"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    centre_id: Mapped[int] = mapped_column(ForeignKey("centres.id"), index=True)
    ed25519_pk: Mapped[str] = mapped_column(String(64), unique=True)
    status: Mapped[str] = mapped_column(String(16), default="ACTIVE")
    enrolled_at: Mapped[int] = mapped_column(BigInteger, default=now)
    revoked_at: Mapped[int | None] = mapped_column(BigInteger, nullable=True)


class SchemaMigration(Base):
    __tablename__ = "schema_migrations"
    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    applied_at: Mapped[int] = mapped_column(BigInteger, default=now)
    note: Mapped[str] = mapped_column(Text, default="")


class Case(Base):
    __tablename__ = "cases"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    code: Mapped[str] = mapped_column(String(32), unique=True)
    title: Mapped[str] = mapped_column(String(200))
    exam_id: Mapped[int | None] = mapped_column(ForeignKey("exams.id"), nullable=True)
    status: Mapped[str] = mapped_column(String(16), default="OPEN")
    created_by: Mapped[int] = mapped_column(ForeignKey("users.id"))
    created_at: Mapped[int] = mapped_column(BigInteger, default=now)


class Evidence(Base):
    __tablename__ = "evidence"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    code: Mapped[str] = mapped_column(String(32), unique=True)
    case_id: Mapped[int] = mapped_column(ForeignKey("cases.id"), index=True)
    sha256: Mapped[str] = mapped_column(String(64), index=True)
    filename: Mapped[str] = mapped_column(String(256))
    mime: Mapped[str] = mapped_column(String(128))
    size: Mapped[int] = mapped_column(BigInteger)
    kind: Mapped[str] = mapped_column(String(16))
    storage_path: Mapped[str] = mapped_column(String(512))
    source_note: Mapped[str] = mapped_column(Text, default="")
    submitted_by: Mapped[int] = mapped_column(ForeignKey("users.id"))
    submitted_at: Mapped[int] = mapped_column(BigInteger, default=now)


class EvidenceDerivation(Base):
    __tablename__ = "evidence_derivations"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    evidence_id: Mapped[int] = mapped_column(ForeignKey("evidence.id"), index=True)
    kind: Mapped[str] = mapped_column(String(32))
    tool: Mapped[str] = mapped_column(String(64))
    params: Mapped[str] = mapped_column(Text, default="{}")
    output_path: Mapped[str] = mapped_column(String(512))
    output_sha256: Mapped[str] = mapped_column(String(64))
    created_at: Mapped[int] = mapped_column(BigInteger, default=now)


class Analysis(Base):
    __tablename__ = "analyses"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    code: Mapped[str] = mapped_column(String(32), unique=True)
    case_id: Mapped[int] = mapped_column(ForeignKey("cases.id"), index=True)
    evidence_id: Mapped[int] = mapped_column(ForeignKey("evidence.id"), index=True)
    exam_id: Mapped[int] = mapped_column(ForeignKey("exams.id"))
    analyzer_version: Mapped[str] = mapped_column(String(32))
    params: Mapped[str] = mapped_column(Text)
    input_sha256: Mapped[str] = mapped_column(String(64))
    result_json: Mapped[str] = mapped_column(Text)
    result_sha256: Mapped[str] = mapped_column(String(64))
    signature: Mapped[str] = mapped_column(String(128))
    classification: Mapped[str] = mapped_column(String(40))
    created_by: Mapped[int] = mapped_column(ForeignKey("users.id"))
    created_at: Mapped[int] = mapped_column(BigInteger, default=now)


class AuditEvent(Base):
    __tablename__ = "audit_events"
    seq: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=False)
    ts: Mapped[int] = mapped_column(BigInteger)
    actor_id: Mapped[int | None] = mapped_column(Integer, nullable=True)
    actor: Mapped[str] = mapped_column(String(64))
    event_type: Mapped[str] = mapped_column(String(48), index=True)
    entity_type: Mapped[str] = mapped_column(String(32), default="")
    entity_id: Mapped[str] = mapped_column(String(64), default="", index=True)
    outcome: Mapped[str] = mapped_column(String(16))
    details: Mapped[str] = mapped_column(Text, default="{}")
    prev_hash: Mapped[str] = mapped_column(String(64))
    hash: Mapped[str] = mapped_column(String(64), unique=True)


Index("ix_audit_entity", AuditEvent.entity_type, AuditEvent.entity_id)


class AuditCheckpoint(Base):
    __tablename__ = "audit_checkpoints"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    seq: Mapped[int] = mapped_column(Integer)
    head_hash: Mapped[str] = mapped_column(String(64))
    signature: Mapped[str] = mapped_column(String(128))
    beacon_receipt: Mapped[str | None] = mapped_column(Text, nullable=True)
    created_at: Mapped[int] = mapped_column(BigInteger, default=now)


class KeyMetadata(Base):
    __tablename__ = "key_metadata"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    purpose: Mapped[str] = mapped_column(String(32))
    owner: Mapped[str] = mapped_column(String(64))
    algorithm: Mapped[str] = mapped_column(String(16))
    public_key: Mapped[str] = mapped_column(String(64))
    fingerprint: Mapped[str] = mapped_column(String(32))
    status: Mapped[str] = mapped_column(String(16), default="ACTIVE")
    created_at: Mapped[int] = mapped_column(BigInteger, default=now)
    __table_args__ = (UniqueConstraint("purpose", "owner", "public_key"),)


# ====================================================================== cyber-physical security (cps)
# Device events, alerts and incidents from RF sentinels, RFID readers and transit locks.
# Every row carries source_mode (SIMULATED / HARDWARE_IN_LOOP / PHYSICAL). Rows are append-only:
# rejected events are kept as evidence, never silently discarded or rewritten.
SOURCE_MODES = ("SIMULATED", "HARDWARE_IN_LOOP", "PHYSICAL")


class CpsDevice(Base):
    __tablename__ = "cps_devices"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    device_id: Mapped[str] = mapped_column(String(64), unique=True)
    device_type: Mapped[str] = mapped_column(String(24))  # SDR / RFID_READER / SMART_LOCK / EDGE_AGENT / CAPTURE
    source_mode: Mapped[str] = mapped_column(String(20))
    ed25519_pk: Mapped[str] = mapped_column(String(64), unique=True)
    centre_code: Mapped[str | None] = mapped_column(String(16), nullable=True)
    location: Mapped[str] = mapped_column(String(128), default="")
    status: Mapped[str] = mapped_column(String(16), default="ACTIVE")
    enrolled_at: Mapped[int] = mapped_column(BigInteger, default=now)
    enrolled_by: Mapped[str] = mapped_column(String(64), default="system")
    revoked_at: Mapped[int | None] = mapped_column(BigInteger, nullable=True)
    revoke_reason: Mapped[str] = mapped_column(String(200), default="")
    last_seq: Mapped[int] = mapped_column(BigInteger, default=0)
    last_event_hash: Mapped[str] = mapped_column(String(64), default="")
    last_seen_at: Mapped[int | None] = mapped_column(BigInteger, nullable=True)
    meta_json: Mapped[str] = mapped_column(Text, default="{}")
    scenario_run: Mapped[str | None] = mapped_column(String(32), nullable=True, index=True)
    __table_args__ = (
        CheckConstraint("status IN ('ACTIVE','REVOKED')", name="ck_cps_device_status"),
        CheckConstraint(f"source_mode IN {SOURCE_MODES}", name="ck_cps_device_mode"),
    )


class CpsEvent(Base):
    """Every event that reached the middleware, accepted or not (ingest order)."""
    __tablename__ = "cps_events"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    event_id: Mapped[str] = mapped_column(String(64), index=True)
    event_type: Mapped[str] = mapped_column(String(40), index=True)
    device_id: Mapped[str] = mapped_column(String(64), index=True)
    device_type: Mapped[str] = mapped_column(String(24))
    examination_id: Mapped[str | None] = mapped_column(String(32), nullable=True, index=True)
    shipment_id: Mapped[str | None] = mapped_column(String(32), nullable=True, index=True)
    centre_id: Mapped[str | None] = mapped_column(String(16), nullable=True, index=True)
    source_mode: Mapped[str] = mapped_column(String(20))
    observed_at: Mapped[float] = mapped_column(Float)
    received_at: Mapped[float] = mapped_column(Float)
    trusted_time_status: Mapped[str] = mapped_column(String(24))
    sequence_number: Mapped[int] = mapped_column(BigInteger)
    previous_event_hash: Mapped[str] = mapped_column(String(64))
    payload_json: Mapped[str] = mapped_column(Text)
    payload_hash: Mapped[str] = mapped_column(String(64))
    evidence_reference: Mapped[str | None] = mapped_column(String(80), nullable=True)
    signature: Mapped[str] = mapped_column(String(100))
    event_hash: Mapped[str] = mapped_column(String(64))
    verification_status: Mapped[str] = mapped_column(String(32), index=True)
    flags_json: Mapped[str] = mapped_column(Text, default="[]")
    transport: Mapped[str] = mapped_column(String(24), default="DIRECT")
    scenario_run: Mapped[str | None] = mapped_column(String(32), nullable=True, index=True)


class CpsAlert(Base):
    __tablename__ = "cps_alerts"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    rule: Mapped[str] = mapped_column(String(48), index=True)
    severity: Mapped[str] = mapped_column(String(12))  # INFO / LOW / MEDIUM / HIGH / CRITICAL
    control: Mapped[str] = mapped_column(String(16))  # PREVENTED / DETECTED / INVESTIGATIVE
    title: Mapped[str] = mapped_column(String(200))
    detail: Mapped[str] = mapped_column(Text, default="")
    interpretation: Mapped[str] = mapped_column(Text, default="")
    evidentiary_strength: Mapped[str] = mapped_column(String(32))
    source_mode: Mapped[str] = mapped_column(String(20))
    device_id: Mapped[str | None] = mapped_column(String(64), nullable=True)
    examination_id: Mapped[str | None] = mapped_column(String(32), nullable=True)
    shipment_id: Mapped[str | None] = mapped_column(String(32), nullable=True)
    centre_id: Mapped[str | None] = mapped_column(String(16), nullable=True)
    event_ids_json: Mapped[str] = mapped_column(Text, default="[]")
    observed_at: Mapped[float] = mapped_column(Float)
    created_at: Mapped[float] = mapped_column(Float)
    incident_id: Mapped[int | None] = mapped_column(ForeignKey("cps_incidents.id"), nullable=True, index=True)
    scenario_run: Mapped[str | None] = mapped_column(String(32), nullable=True, index=True)


class CpsIncident(Base):
    __tablename__ = "cps_incidents"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    code: Mapped[str] = mapped_column(String(24), unique=True)
    title: Mapped[str] = mapped_column(String(200))
    status: Mapped[str] = mapped_column(String(16), default="OPEN")  # OPEN / CONTAINED / CLOSED
    severity: Mapped[str] = mapped_column(String(12))
    correlation_key: Mapped[str] = mapped_column(String(96), index=True)
    opened_at: Mapped[float] = mapped_column(Float)
    updated_at: Mapped[float] = mapped_column(Float)
    notes_json: Mapped[str] = mapped_column(Text, default="[]")
    scenario_run: Mapped[str | None] = mapped_column(String(32), nullable=True, index=True)


class CpsEvidence(Base):
    """Content-addressed evidence objects (IQ captures, photos, raw reader logs)."""
    __tablename__ = "cps_evidence"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    sha256: Mapped[str] = mapped_column(String(64), unique=True)
    kind: Mapped[str] = mapped_column(String(24))
    size: Mapped[int] = mapped_column(BigInteger)
    store: Mapped[str] = mapped_column(String(16))  # LOCAL / MINIO
    location: Mapped[str] = mapped_column(String(255))
    source_mode: Mapped[str] = mapped_column(String(20))
    device_id: Mapped[str | None] = mapped_column(String(64), nullable=True)
    meta_json: Mapped[str] = mapped_column(Text, default="{}")
    created_at: Mapped[float] = mapped_column(Float)
    scenario_run: Mapped[str | None] = mapped_column(String(32), nullable=True, index=True)


class CpsPacket(Base):
    """A sealed paper packet registered for custody, carrying one UHF RFID tag."""
    __tablename__ = "cps_packets"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    epc: Mapped[str] = mapped_column(String(32), index=True)
    tid: Mapped[str] = mapped_column(String(32), default="")
    examination_id: Mapped[str] = mapped_column(String(32))
    centre_id: Mapped[str] = mapped_column(String(16))
    shipment_id: Mapped[str] = mapped_column(String(32), index=True)
    booklet_from: Mapped[int] = mapped_column(Integer)
    booklet_to: Mapped[int] = mapped_column(Integer)
    status: Mapped[str] = mapped_column(String(16), default="REGISTERED")
    source_mode: Mapped[str] = mapped_column(String(20))
    created_at: Mapped[float] = mapped_column(Float)
    scenario_run: Mapped[str | None] = mapped_column(String(32), nullable=True, index=True)


class CpsPageSerial(Base):
    """Signed association page-serial -> (exam, paper, centre, booklet, page, manifest)."""
    __tablename__ = "cps_page_serials"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    serial: Mapped[str] = mapped_column(String(40), unique=True)
    statement_json: Mapped[str] = mapped_column(Text)
    signature: Mapped[str] = mapped_column(String(100))
    key_fp: Mapped[str] = mapped_column(String(16))
    created_at: Mapped[float] = mapped_column(Float)
    scenario_run: Mapped[str | None] = mapped_column(String(32), nullable=True, index=True)


class CpsShipment(Base):
    __tablename__ = "cps_shipments"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    shipment_id: Mapped[str] = mapped_column(String(32), unique=True)
    examination_id: Mapped[str] = mapped_column(String(32))
    centre_id: Mapped[str] = mapped_column(String(16))
    lock_device_id: Mapped[str] = mapped_column(String(64))
    route_json: Mapped[str] = mapped_column(Text)
    status: Mapped[str] = mapped_column(String(20), default="PLANNED")
    source_mode: Mapped[str] = mapped_column(String(20))
    created_at: Mapped[float] = mapped_column(Float)
    scenario_run: Mapped[str | None] = mapped_column(String(32), nullable=True, index=True)


class CpsScenarioRun(Base):
    __tablename__ = "cps_scenario_runs"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    run_id: Mapped[str] = mapped_column(String(32), unique=True)
    scenario_id: Mapped[str] = mapped_column(String(16))
    seed: Mapped[int] = mapped_column(Integer)
    status: Mapped[str] = mapped_column(String(16))
    started_at: Mapped[float] = mapped_column(Float)
    finished_at: Mapped[float | None] = mapped_column(Float, nullable=True)
    result_json: Mapped[str] = mapped_column(Text, default="{}")
    started_by: Mapped[str] = mapped_column(String(64), default="system")
