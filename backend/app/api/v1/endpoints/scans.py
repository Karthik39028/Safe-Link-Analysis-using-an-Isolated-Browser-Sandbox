"""REST API endpoints for URL scan submission, status, results, history, and evidence."""

import math
from uuid import UUID

from fastapi import APIRouter, Depends, Query, status
from sqlalchemy import func, or_, select
from sqlalchemy.orm import Session, selectinload

from app.core.config import Settings, get_settings
from app.core.exceptions import AppException
from app.core.logging import get_logger
from app.models.scan import (
    EvidenceCollectionStatus,
    EvidenceRecord,
    RiskClassification,
    Scan,
    ScanStatus,
)
from app.models.session import get_db
from app.schemas.scan import (
    EvidenceRecordResponse,
    ScanCreateRequest,
    ScanCreateResponse,
    ScanDetailResponse,
    ScanListResponse,
    ScanStatusResponse,
    ScanSummaryResponse,
)
from app.services.url_intelligence.validator import (
    InvalidUrlError,
    validate_and_normalize_url,
)
from app.workers.tasks import run_url_scan

logger = get_logger("api.scans")

router = APIRouter(prefix="/scans", tags=["scans"])


@router.post(
    "",
    response_model=ScanCreateResponse,
    status_code=status.HTTP_202_ACCEPTED,
    summary="Submit a URL for isolated sandbox analysis",
)
def create_scan(
    payload: ScanCreateRequest,
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_settings),
) -> ScanCreateResponse:
    """Validate URL syntax/scheme, persist a Scan job, and enqueue Celery processing."""
    try:
        analysis = validate_and_normalize_url(payload.url)
    except InvalidUrlError as exc:
        raise AppException(
            str(exc),
            code="INVALID_URL",
            status_code=status.HTTP_400_BAD_REQUEST,
        ) from exc

    scan = Scan(
        submitted_url=analysis.original_url,
        normalized_url=analysis.normalized_url,
        domain=analysis.registrable_domain,
        status=ScanStatus.QUEUED,
    )
    db.add(scan)
    db.commit()
    db.refresh(scan)

    try:
        async_result = run_url_scan.delay(str(scan.id))
        scan.celery_task_id = str(async_result.id)
        db.commit()
        db.refresh(scan)
    except Exception as exc:
        logger.error(
            "Failed to enqueue scan job",
            extra={"context": {"scan_id": str(scan.id), "error_type": type(exc).__name__}},
        )
        scan.status = ScanStatus.FAILED
        scan.error_message = "Scan queue is temporarily unavailable."
        db.commit()
        raise AppException(
            "Failed to queue scan job; background queue unavailable.",
            code="QUEUE_UNAVAILABLE",
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
        ) from exc

    return ScanCreateResponse(
        scan_id=scan.id,
        submitted_url=scan.submitted_url,
        normalized_url=scan.normalized_url or scan.submitted_url,
        status=scan.status,
        celery_task_id=scan.celery_task_id,
        created_at=scan.created_at,
    )


@router.get(
    "",
    response_model=ScanListResponse,
    summary="List scan history with search, filters, and pagination",
)
def list_scans(
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=15, ge=1, le=100),
    search: str | None = Query(default=None, max_length=200),
    scan_status: ScanStatus | None = Query(default=None, alias="status"),
    risk_classification: RiskClassification | None = Query(default=None),
    db: Session = Depends(get_db),
) -> ScanListResponse:
    """Return paginated scan history ordered newest first."""
    stmt = select(Scan)
    count_stmt = select(func.count(Scan.id))

    filters = []
    if search and search.strip():
        pattern = f"%{search.strip()}%"
        filters.append(
            or_(
                Scan.submitted_url.ilike(pattern),
                Scan.domain.ilike(pattern),
                Scan.page_title.ilike(pattern),
            )
        )
    if scan_status is not None:
        filters.append(Scan.status == scan_status)
    if risk_classification is not None:
        filters.append(Scan.risk_classification == risk_classification)

    if filters:
        stmt = stmt.where(*filters)
        count_stmt = count_stmt.where(*filters)

    total = int(db.scalar(count_stmt) or 0)
    total_pages = max(1, math.ceil(total / page_size)) if total > 0 else 1
    offset = (page - 1) * page_size

    rows = db.scalars(
        stmt.order_by(Scan.created_at.desc()).offset(offset).limit(page_size)
    ).all()

    return ScanListResponse(
        items=[ScanSummaryResponse.model_validate(row) for row in rows],
        total=total,
        page=page,
        page_size=page_size,
        total_pages=total_pages,
    )


@router.get(
    "/{scan_id}",
    response_model=ScanDetailResponse,
    summary="Get complete scan results and findings",
)
def get_scan_detail(
    scan_id: UUID,
    db: Session = Depends(get_db),
) -> ScanDetailResponse:
    """Return full investigation details including findings, redirects, requests, downloads, and evidence."""
    scan = db.scalars(
        select(Scan)
        .where(Scan.id == scan_id)
        .options(
            selectinload(Scan.findings),
            selectinload(Scan.evidence_records),
            selectinload(Scan.redirect_hops),
            selectinload(Scan.network_requests),
            selectinload(Scan.downloads),
        )
    ).first()
    if scan is None:
        raise AppException(
            "Scan not found.",
            code="SCAN_NOT_FOUND",
            status_code=status.HTTP_404_NOT_FOUND,
        )
    return ScanDetailResponse.model_validate(scan)


@router.get(
    "/{scan_id}/status",
    response_model=ScanStatusResponse,
    summary="Poll scan execution status",
)
def get_scan_status(
    scan_id: UUID,
    db: Session = Depends(get_db),
) -> ScanStatusResponse:
    """Return lightweight status payload suitable for frontend polling."""
    scan = db.get(Scan, scan_id)
    if scan is None:
        raise AppException(
            "Scan not found.",
            code="SCAN_NOT_FOUND",
            status_code=status.HTTP_404_NOT_FOUND,
        )
    return ScanStatusResponse(
        scan_id=scan.id,
        status=scan.status,
        risk_score=scan.risk_score,
        risk_classification=scan.risk_classification,
        evidence_coverage=scan.evidence_coverage,
        error_message=scan.error_message,
        started_at=scan.started_at,
        completed_at=scan.completed_at,
        updated_at=scan.updated_at,
    )


@router.get(
    "/{scan_id}/evidence",
    response_model=list[EvidenceRecordResponse],
    summary="List evidence records for a scan",
)
def list_scan_evidence(
    scan_id: UUID,
    source_module: str | None = Query(default=None, max_length=100),
    collection_status: EvidenceCollectionStatus | None = Query(default=None),
    db: Session = Depends(get_db),
) -> list[EvidenceRecordResponse]:
    """Return provenance-tracked evidence records with optional filtering."""
    if db.get(Scan, scan_id) is None:
        raise AppException(
            "Scan not found.",
            code="SCAN_NOT_FOUND",
            status_code=status.HTTP_404_NOT_FOUND,
        )

    stmt = select(EvidenceRecord).where(EvidenceRecord.scan_id == scan_id)
    if source_module and source_module.strip():
        stmt = stmt.where(EvidenceRecord.source_module == source_module.strip())
    if collection_status is not None:
        stmt = stmt.where(EvidenceRecord.collection_status == collection_status)

    records = db.scalars(stmt.order_by(EvidenceRecord.collected_at.asc())).all()
    return [EvidenceRecordResponse.model_validate(item) for item in records]
