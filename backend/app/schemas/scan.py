"""Pydantic v2 schemas for URL scans, findings, evidence, history, and dashboard stats."""

from datetime import datetime
from typing import Any
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field

from app.models.scan import (
    EvidenceCollectionStatus,
    FindingConfidence,
    FindingSeverity,
    RiskClassification,
    ScanStatus,
)


class ScanCreateRequest(BaseModel):
    """Request body for submitting a URL for isolated browser analysis."""

    url: str = Field(..., min_length=1, max_length=2048, description="HTTP(S) URL to inspect.")


class ScanCreateResponse(BaseModel):
    """Accepted scan job response."""

    scan_id: UUID
    submitted_url: str
    normalized_url: str
    status: ScanStatus
    celery_task_id: str | None = None
    created_at: datetime


class ScanStatusResponse(BaseModel):
    """Lightweight polling response for scan progress."""

    scan_id: UUID
    status: ScanStatus
    risk_score: int | None = None
    risk_classification: RiskClassification | None = None
    evidence_coverage: float | None = None
    error_message: str | None = None
    started_at: datetime | None = None
    completed_at: datetime | None = None
    updated_at: datetime


class FindingResponse(BaseModel):
    """Explainable security finding record."""

    model_config = ConfigDict(from_attributes=True)

    id: UUID
    name: str
    category: str
    severity: FindingSeverity
    confidence: FindingConfidence
    score_impact: int
    explanation: str
    supporting_evidence: dict[str, Any] | list[Any] | None = None
    recommended_action: str
    created_at: datetime


class EvidenceRecordResponse(BaseModel):
    """Provenance-tracked evidence record."""

    model_config = ConfigDict(from_attributes=True)

    id: UUID
    source_module: str
    evidence_type: str
    collection_status: EvidenceCollectionStatus
    collected_at: datetime
    payload: dict[str, Any] | None = None
    error_reason: str | None = None


class RedirectHopResponse(BaseModel):
    """Single HTTP redirect hop record."""

    model_config = ConfigDict(from_attributes=True)

    id: UUID
    hop_index: int
    from_url: str
    to_url: str
    status_code: int | None = None
    resolved_ip: str | None = None
    blocked: bool
    created_at: datetime


class NetworkRequestResponse(BaseModel):
    """Observed outbound request metadata."""

    model_config = ConfigDict(from_attributes=True)

    id: UUID
    method: str
    url: str
    domain: str | None = None
    resource_type: str | None = None
    status_code: int | None = None
    is_external: bool
    blocked: bool
    created_at: datetime


class DownloadArtifactResponse(BaseModel):
    """Metadata of a quarantined download attempt."""

    model_config = ConfigDict(from_attributes=True)

    id: UUID
    filename: str
    mime_type: str | None = None
    size_bytes: int
    sha256: str | None = None
    quarantined: bool
    blocked_reason: str | None = None
    created_at: datetime


class ScanSummaryResponse(BaseModel):
    """Compact scan representation for history lists and recent activity."""

    model_config = ConfigDict(from_attributes=True)

    id: UUID
    submitted_url: str
    normalized_url: str | None = None
    final_url: str | None = None
    domain: str | None = None
    page_title: str | None = None
    http_status_code: int | None = None
    status: ScanStatus
    risk_score: int | None = None
    risk_classification: RiskClassification | None = None
    evidence_coverage: float | None = None
    error_message: str | None = None
    created_at: datetime
    completed_at: datetime | None = None


class ScanDetailResponse(ScanSummaryResponse):
    """Full investigation result for a single scan."""

    celery_task_id: str | None = None
    risk_summary: dict[str, Any] | None = None
    started_at: datetime | None = None
    updated_at: datetime
    findings: list[FindingResponse] = Field(default_factory=list)
    evidence_records: list[EvidenceRecordResponse] = Field(default_factory=list)
    redirect_hops: list[RedirectHopResponse] = Field(default_factory=list)
    network_requests: list[NetworkRequestResponse] = Field(default_factory=list)
    downloads: list[DownloadArtifactResponse] = Field(default_factory=list)


class ScanListResponse(BaseModel):
    """Paginated list of scan history items."""

    items: list[ScanSummaryResponse]
    total: int
    page: int
    page_size: int
    total_pages: int


class RiskDistributionBucket(BaseModel):
    """Bucket entry for dashboard risk distribution visualization."""

    category: str
    count: int


class DashboardStatsResponse(BaseModel):
    """Aggregated statistics powering the SafeScope Dashboard."""

    total_scans: int
    low_risk_scans: int
    moderate_risk_scans: int
    high_risk_scans: int
    critical_risk_scans: int
    inconclusive_scans: int
    active_scans: int
    failed_or_blocked_scans: int
    risk_distribution: list[RiskDistributionBucket]
    recent_scans: list[ScanSummaryResponse]
