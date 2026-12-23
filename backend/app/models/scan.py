"""ORM models for URL scans, findings, evidence provenance, redirects, requests, and downloads."""

from datetime import datetime
from enum import StrEnum
from typing import Any
from uuid import UUID, uuid4

from sqlalchemy import (
    BigInteger,
    Boolean,
    CheckConstraint,
    DateTime,
    Enum,
    Float,
    ForeignKey,
    Integer,
    String,
    Text,
    UniqueConstraint,
    Uuid,
)
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.models.base import Base, TimestampMixin, json_column_type, utc_now


class ScanStatus(StrEnum):
    """Canonical lifecycle states for an asynchronous SafeScope URL scan."""

    QUEUED = "queued"
    VALIDATING = "validating"
    ANALYZING_STATIC = "analyzing_static"
    SANDBOXING = "sandboxing"
    CORRELATING = "correlating"
    COMPLETED = "completed"
    BLOCKED = "blocked"
    FAILED = "failed"
    TIMED_OUT = "timed_out"


class RiskClassification(StrEnum):
    """Risk categories aligned with 0-19 Low, 20-39 Moderate, 40-69 High, 70-100 Critical."""

    LOW = "low"
    MODERATE = "moderate"
    HIGH = "high"
    CRITICAL = "critical"
    INCONCLUSIVE = "inconclusive"


class FindingSeverity(StrEnum):
    """Severity level of an individual security finding."""

    INFO = "info"
    LOW = "low"
    MODERATE = "moderate"
    HIGH = "high"
    CRITICAL = "critical"


class FindingConfidence(StrEnum):
    """Confidence level of a rule-based finding."""

    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"


class EvidenceCollectionStatus(StrEnum):
    """Explicit collection outcome distinguishing missing evidence from safety."""

    COLLECTED = "collected"
    UNAVAILABLE = "unavailable"
    FAILED = "failed"
    BLOCKED = "blocked"
    NOT_APPLICABLE = "not_applicable"


def _str_enum_column(enum_cls: type[StrEnum], name: str) -> Enum:
    return Enum(
        enum_cls,
        name=name,
        native_enum=False,
        validate_strings=True,
        values_callable=lambda items: [member.value for member in items],
    )


class Scan(TimestampMixin, Base):
    """Primary record representing a submitted URL analysis job and its verdict."""

    __tablename__ = "scans"
    __table_args__ = (
        CheckConstraint(
            "risk_score IS NULL OR (risk_score >= 0 AND risk_score <= 100)",
            name="risk_score_range",
        ),
        CheckConstraint(
            "evidence_coverage IS NULL OR (evidence_coverage >= 0.0 AND evidence_coverage <= 1.0)",
            name="evidence_coverage_range",
        ),
    )

    id: Mapped[UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=uuid4)
    submitted_url: Mapped[str] = mapped_column(Text, nullable=False)
    normalized_url: Mapped[str | None] = mapped_column(Text, nullable=True)
    final_url: Mapped[str | None] = mapped_column(Text, nullable=True)
    domain: Mapped[str | None] = mapped_column(String(255), nullable=True, index=True)
    page_title: Mapped[str | None] = mapped_column(String(512), nullable=True)
    http_status_code: Mapped[int | None] = mapped_column(Integer, nullable=True)
    status: Mapped[ScanStatus] = mapped_column(
        _str_enum_column(ScanStatus, "scan_status"),
        nullable=False,
        default=ScanStatus.QUEUED,
        index=True,
    )
    celery_task_id: Mapped[str | None] = mapped_column(
        String(255), nullable=True, index=True
    )
    risk_score: Mapped[int | None] = mapped_column(Integer, nullable=True)
    risk_classification: Mapped[RiskClassification | None] = mapped_column(
        _str_enum_column(RiskClassification, "risk_classification"),
        nullable=True,
        index=True,
    )
    evidence_coverage: Mapped[float | None] = mapped_column(Float, nullable=True)
    risk_summary: Mapped[dict[str, Any] | None] = mapped_column(
        json_column_type(), nullable=True
    )
    error_message: Mapped[str | None] = mapped_column(Text, nullable=True)
    started_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    completed_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )

    findings: Mapped[list["Finding"]] = relationship(
        back_populates="scan",
        cascade="all, delete-orphan",
        passive_deletes=True,
        order_by="Finding.score_impact.desc()",
    )
    evidence_records: Mapped[list["EvidenceRecord"]] = relationship(
        back_populates="scan",
        cascade="all, delete-orphan",
        passive_deletes=True,
        order_by="EvidenceRecord.collected_at",
    )
    redirect_hops: Mapped[list["RedirectHop"]] = relationship(
        back_populates="scan",
        cascade="all, delete-orphan",
        passive_deletes=True,
        order_by="RedirectHop.hop_index",
    )
    network_requests: Mapped[list["NetworkRequest"]] = relationship(
        back_populates="scan",
        cascade="all, delete-orphan",
        passive_deletes=True,
    )
    downloads: Mapped[list["DownloadArtifact"]] = relationship(
        back_populates="scan",
        cascade="all, delete-orphan",
        passive_deletes=True,
    )


class Finding(Base):
    """Explainable security indicator produced by the rule-based threat engine."""

    __tablename__ = "findings"
    __table_args__ = (
        CheckConstraint(
            "score_impact >= 0 AND score_impact <= 100",
            name="score_impact_range",
        ),
    )

    id: Mapped[UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=uuid4)
    scan_id: Mapped[UUID] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("scans.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    name: Mapped[str] = mapped_column(String(200), nullable=False)
    category: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    severity: Mapped[FindingSeverity] = mapped_column(
        _str_enum_column(FindingSeverity, "finding_severity"),
        nullable=False,
        index=True,
    )
    confidence: Mapped[FindingConfidence] = mapped_column(
        _str_enum_column(FindingConfidence, "finding_confidence"),
        nullable=False,
    )
    score_impact: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    explanation: Mapped[str] = mapped_column(Text, nullable=False)
    supporting_evidence: Mapped[dict[str, Any] | list[Any] | None] = mapped_column(
        json_column_type(), nullable=True
    )
    recommended_action: Mapped[str] = mapped_column(Text, nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=utc_now
    )

    scan: Mapped[Scan] = relationship(back_populates="findings")


class EvidenceRecord(Base):
    """Provenance-tracked signal produced by an inspection module or provider."""

    __tablename__ = "evidence_records"

    id: Mapped[UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=uuid4)
    scan_id: Mapped[UUID] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("scans.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    source_module: Mapped[str] = mapped_column(String(100), nullable=False, index=True)
    evidence_type: Mapped[str] = mapped_column(String(100), nullable=False)
    collection_status: Mapped[EvidenceCollectionStatus] = mapped_column(
        _str_enum_column(EvidenceCollectionStatus, "evidence_collection_status"),
        nullable=False,
        index=True,
    )
    collected_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=utc_now
    )
    payload: Mapped[dict[str, Any] | None] = mapped_column(
        json_column_type(), nullable=True
    )
    error_reason: Mapped[str | None] = mapped_column(Text, nullable=True)

    scan: Mapped[Scan] = relationship(back_populates="evidence_records")


class RedirectHop(Base):
    """Single HTTP redirect hop captured and validated during inspection."""

    __tablename__ = "redirect_hops"
    __table_args__ = (
        UniqueConstraint("scan_id", "hop_index", name="scan_hop_index"),
        CheckConstraint("hop_index >= 0", name="hop_index_non_negative"),
    )

    id: Mapped[UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=uuid4)
    scan_id: Mapped[UUID] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("scans.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    hop_index: Mapped[int] = mapped_column(Integer, nullable=False)
    from_url: Mapped[str] = mapped_column(Text, nullable=False)
    to_url: Mapped[str] = mapped_column(Text, nullable=False)
    status_code: Mapped[int | None] = mapped_column(Integer, nullable=True)
    resolved_ip: Mapped[str | None] = mapped_column(String(64), nullable=True)
    blocked: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=utc_now
    )

    scan: Mapped[Scan] = relationship(back_populates="redirect_hops")


class NetworkRequest(Base):
    """Outbound HTTP(S) request observed during an isolated browser session."""

    __tablename__ = "network_requests"

    id: Mapped[UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=uuid4)
    scan_id: Mapped[UUID] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("scans.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    method: Mapped[str] = mapped_column(String(16), nullable=False)
    url: Mapped[str] = mapped_column(Text, nullable=False)
    domain: Mapped[str | None] = mapped_column(String(255), nullable=True, index=True)
    resource_type: Mapped[str | None] = mapped_column(String(64), nullable=True)
    status_code: Mapped[int | None] = mapped_column(Integer, nullable=True)
    is_external: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    blocked: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=utc_now
    )

    scan: Mapped[Scan] = relationship(back_populates="network_requests")


class DownloadArtifact(Base):
    """Metadata for a quarantined download attempt (never executes payload)."""

    __tablename__ = "download_artifacts"
    __table_args__ = (
        CheckConstraint("size_bytes >= 0", name="size_bytes_non_negative"),
    )

    id: Mapped[UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=uuid4)
    scan_id: Mapped[UUID] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("scans.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    filename: Mapped[str] = mapped_column(String(255), nullable=False)
    mime_type: Mapped[str | None] = mapped_column(String(128), nullable=True)
    size_bytes: Mapped[int] = mapped_column(BigInteger, nullable=False, default=0)
    sha256: Mapped[str | None] = mapped_column(String(64), nullable=True, index=True)
    quarantined: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    blocked_reason: Mapped[str | None] = mapped_column(Text, nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=utc_now
    )

    scan: Mapped[Scan] = relationship(back_populates="downloads")
